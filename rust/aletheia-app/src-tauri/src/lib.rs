//! Thin asynchronous IPC surface over the reusable analysis engine.
//!
//! Heavy work runs on bounded blocking workers. Static requests carry an
//! immutable snapshot ID so changed on-disk bytes never contaminate a view.

mod annotation_export;
mod arm64_pane;
mod backend_annotations;
mod backend_decompilation;
mod capture_export;
mod coverage;
mod file_access;
mod job_cancellation;
mod pdb_types;
mod project;
mod snapshot;
#[cfg(windows)]
#[doc(hidden)]
pub mod static_worker;
mod workspace;

#[cfg(windows)]
#[doc(hidden)]
pub use static_worker::run_static_worker;

use aletheia_core::analysis::DisasmView;
use aletheia_core::engines::EngineSection;
use aletheia_core::pe::PeInfo;
use job_cancellation::JobCancellation;
use snapshot::{DecompileOptions, Snapshot};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tauri::{ipc::JavaScriptChannelId, Manager, Webview};
use tauri_plugin_dialog::{
    DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
};
use workspace::{Analysis, JobGate, Workspace};

const MAX_STATIC_JOBS: usize = 2;
const MAX_DYNAMIC_JOBS: usize = 1;
const MAX_JS_INTEGER: u64 = (1u64 << 53) - 1;
const MAX_STIX_BYTES: usize = 3 * 1024 * 1024;

type AppState = Arc<Workspace>;

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum InputKind {
    Sample,
    Project,
    Relink,
    Recovered,
    Pdb,
    YaraRules,
    CapaReport,
    BackendAnnotations,
    BackendDecompilation,
    Drcov,
}

#[tauri::command]
async fn pick_input(
    kind: InputKind,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    if matches!(kind, InputKind::YaraRules) && !aletheia_core::triage::yara::AVAILABLE {
        return Err(aletheia_core::triage::yara::Error::Disabled.to_string());
    }
    let workspace = state.inner().clone();
    blocking_job(workspace.file_dialogs.clone(), 1, move || {
        let mut picker = app.dialog().file();
        if let Some(window) = app.get_webview_window("main") {
            picker = picker.set_parent(&window);
        }
        picker = match kind {
            InputKind::Sample => picker
                .set_title("Open sample or analysis artifact")
                .add_filter(
                    "Samples and analysis artifacts",
                    &[
                        "exe", "dll", "sys", "cpl", "ocx", "elf", "so", "dylib", "macho", "bundle",
                        "alrec", "alvm",
                    ],
                )
                .add_filter("All files", &["*"]),
            InputKind::Project => picker
                .set_title("Open Aletheia Project")
                .add_filter("Aletheia project", &["aletheia"]),
            InputKind::Relink => picker.set_title("Choose the original PE at its new location"),
            InputKind::Recovered => picker
                .set_title("Attach recovered artifact")
                .add_filter("Recovered artifacts", &["alrec"]),
            InputKind::Pdb => picker
                .set_title("Choose a matching PDB")
                .add_filter("Program databases", &["pdb"]),
            InputKind::YaraRules => picker
                .set_title("Choose a YARA rule file")
                .add_filter("YARA rule files", &["yar", "yara"]),
            InputKind::CapaReport => picker
                .set_title("Choose an Aletheia capa report")
                .add_filter("capa report JSON", &["json"]),
            InputKind::BackendAnnotations => picker
                .set_title("Choose a backend annotation report")
                .add_filter("Backend annotation JSON", &["json"]),
            InputKind::BackendDecompilation => picker
                .set_title("Choose a backend pseudocode report")
                .add_filter("Backend pseudocode JSON", &["json"]),
            InputKind::Drcov => picker
                .set_title("Choose a binary DynamoRIO coverage log")
                .add_filter("DynamoRIO coverage logs", &["log", "drcov"])
                .add_filter("All files", &["*"]),
        };
        let Some(file) = picker.blocking_pick_file() else {
            return Ok(None);
        };
        let path = file.into_path().map_err(|error| error.to_string())?;
        workspace.selected_files.remember(&path)?;
        Ok(Some(path.to_string_lossy().into_owned()))
    })
    .await
}

fn authorize_read(
    workspace: &Workspace,
    app: &tauri::AppHandle,
    path: &Path,
    cancel: Option<&JobCancellation>,
) -> Result<PathBuf, String> {
    job_cancellation::check(cancel)?;
    if let Some(approved) = workspace.selected_files.remembered(path)? {
        return Ok(approved);
    }
    // Typed, recent, and project-linked paths are data from the renderer or
    // a project file. The broker obtains consent before resolving them.
    if !native_confirmation(
        workspace,
        app,
        "Allow Aletheia File Access",
        format!(
            "Allow Aletheia to read this local file?\n\n{}",
            file_access::confirmation_path(path)
        ),
        "Allow",
    )? {
        return Err("File access was canceled.".into());
    }
    job_cancellation::check(cancel)?;
    workspace.selected_files.remember(path)
}

fn native_confirmation(
    workspace: &Workspace,
    app: &tauri::AppHandle,
    title: &str,
    message: String,
    action: &str,
) -> Result<bool, String> {
    let _permit = workspace.file_dialogs.try_enter(1)?;
    let mut dialog = app
        .dialog()
        .message(message)
        .title(title)
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::OkCancelCustom(
            "Cancel".into(),
            action.into(),
        ));
    if let Some(window) = app.get_webview_window("main") {
        dialog = dialog.parent(&window);
    }
    // The Windows task dialog focuses the first button by default.
    Ok(matches!(dialog.blocking_show_with_result(),
        MessageDialogResult::Custom(choice) if choice == action))
}

async fn blocking_job<T, F>(gate: JobGate, maximum: usize, operation: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, String> + Send + 'static,
{
    let permit = gate.try_enter(maximum)?;
    tauri::async_runtime::spawn_blocking(move || {
        let _permit = permit;
        operation()
    })
    .await
    .map_err(|e| format!("analysis worker failed: {e}"))?
}

async fn static_job<T, F>(
    workspace: AppState,
    webview: Webview,
    on_started: Option<JavaScriptChannelId>,
    operation: F,
) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(Option<&JobCancellation>) -> Result<T, String> + Send + 'static,
{
    let owner = webview.label().to_owned();
    let started = on_started.map(|id| id.channel_on::<_, u32>(webview));
    blocking_job(workspace.static_jobs.clone(), MAX_STATIC_JOBS, move || {
        if let Some(started) = started {
            let cancel = JobCancellation::new()?;
            let registration = workspace.cancellations.register(owner, cancel.clone())?;
            started
                .send(registration.id)
                .map_err(|error| error.to_string())?;
            operation(Some(&cancel))
        } else {
            operation(None)
        }
    })
    .await
}

#[tauri::command]
fn cancel_static(
    request_id: u32,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<(), String> {
    state.cancellations.cancel(webview.label(), request_id)
}

fn ensure_display_addresses(pe: &PeInfo) -> Result<(), String> {
    if pe.ok
        && (pe.image_base > MAX_JS_INTEGER
            || pe
                .image_base
                .checked_add(pe.entry_rva as u64)
                .is_none_or(|entry| entry > MAX_JS_INTEGER)
            || pe.sections.iter().any(|s| {
                pe.image_base
                    .checked_add(s.vaddr as u64)
                    .and_then(|base| base.checked_add(s.vsize.max(s.raw_size) as u64))
                    .is_none_or(|end| end > MAX_JS_INTEGER)
            }))
    {
        return Err("image addresses exceed the exact JavaScript integer range; use the Rust or Python engine API".into());
    }
    Ok(())
}

fn ensure_local_execution_path(path: &Path) -> Result<(), String> {
    let rendered = path.to_string_lossy();
    let bytes = rendered.as_bytes();
    let verbatim_drive = rendered.starts_with(r"\\?\")
        && bytes.get(4).is_some_and(u8::is_ascii_alphabetic)
        && bytes.get(5) == Some(&b':')
        && bytes.get(6) == Some(&b'\\');
    if rendered.starts_with(r"\\") && !verbatim_drive {
        return Err("dynamic analysis refuses UNC/network paths; copy the sample into the disposable VM first".into());
    }
    Ok(())
}

fn bounded_option(
    value: Option<u32>,
    default: u32,
    minimum: u32,
    maximum: u32,
    name: &str,
) -> Result<u32, String> {
    let value = value.unwrap_or(default);
    if !(minimum..=maximum).contains(&value) {
        return Err(format!("{name} must be between {minimum} and {maximum}"));
    }
    Ok(value)
}

#[tauri::command]
async fn parse_pe(
    path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<PeInfo, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let path = authorize_read(&workspace, &app, Path::new(&path), cancel)?;
        let (_, raw) = workspace::read_bounded_file(&path.to_string_lossy())?;
        let info = snapshot::inspect_pe(&raw, cancel)?;
        ensure_display_addresses(&info)?;
        Ok(info)
    })
    .await
}

#[tauri::command]
async fn analyze(
    path: String,
    expected_sha256: Option<String>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<Analysis, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let approved = authorize_read(&workspace, &app, Path::new(&path), cancel)?;
        workspace.analyze(
            &approved.to_string_lossy(),
            expected_sha256.as_deref(),
            None,
            cancel,
            |snapshot| snapshot.validate_display(),
        )
    })
    .await
}

#[derive(Debug, serde::Serialize)]
struct OpenedProject {
    analysis: Analysis,
    function_names: Vec<project::FunctionName>,
    function_comments: Vec<project::FunctionComment>,
    function_signatures: Vec<project::FunctionSignature>,
    saved_sample_path: String,
    call_references: Vec<project::CallReference>,
    function_visits: Vec<project::FunctionVisit>,
    recovered_artifacts: Vec<project::RecoveredArtifact>,
    bookmarks: Vec<project::Bookmark>,
}

fn open_project_file(
    workspace: &Workspace,
    path: &Path,
    sample_override: Option<&str>,
    comparison_base_session_id: Option<&str>,
    cancel: Option<&JobCancellation>,
    authorize: impl Fn(&Path) -> Result<PathBuf, String>,
) -> Result<OpenedProject, String> {
    job_cancellation::check(cancel)?;
    let project = project::read(&authorize(path)?)?;
    let sample_path = sample_override.unwrap_or(&project.sample_path);
    let approved_sample = authorize(Path::new(sample_path))?;
    let analysis = workspace.analyze(
        &approved_sample.to_string_lossy(),
        Some(&project.sample_sha256),
        comparison_base_session_id,
        cancel,
        |snapshot| {
            snapshot.validate_display()?;
            project::validate_sample(&project, snapshot, cancel)
        },
    )?;
    let saved_sample_path = if sample_override.is_some() {
        project.sample_path
    } else {
        analysis.canonical_path.clone()
    };
    Ok(OpenedProject {
        analysis,
        function_names: project.function_names,
        function_comments: project.function_comments,
        function_signatures: project.function_signatures,
        saved_sample_path,
        call_references: project.call_references,
        function_visits: project.function_visits,
        recovered_artifacts: project.recovered_artifacts,
        bookmarks: project.bookmarks,
    })
}

#[tauri::command]
async fn open_project(
    path: String,
    sample_override: Option<String>,
    comparison_base_session_id: Option<String>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<OpenedProject, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        open_project_file(
            &workspace,
            Path::new(&path),
            sample_override.as_deref(),
            comparison_base_session_id.as_deref(),
            cancel,
            |path| authorize_read(&workspace, &app, path, cancel),
        )
    })
    .await
}

fn open_recovered_attachment_file(
    workspace: &Workspace,
    parent_path: &str,
    parent_session_id: &str,
    path: &Path,
    expected_sha256: Option<&str>,
    cancel: Option<&JobCancellation>,
    authorize: impl Fn(&Path) -> Result<PathBuf, String>,
) -> Result<Analysis, String> {
    let parent = workspace.resolve(parent_path, Some(parent_session_id), cancel)?;
    if !parent.snapshot.metadata().pe.ok || parent.sample_sha256.is_empty() {
        return Err("Open an original PE before attaching recovered bytes.".into());
    }
    let approved = authorize(path)?;
    workspace.analyze(
        &approved.to_string_lossy(),
        expected_sha256,
        Some(parent_session_id),
        cancel,
        |snapshot| {
            snapshot.validate_display()?;
            let metadata = snapshot
                .metadata()
                .recovered
                .ok_or_else(|| "The selected file is not a recovered artifact.".to_string())?;
            let digest = metadata
                .manifest
                .capture
                .as_ref()
                .and_then(|capture| capture.parent_sha256.as_deref())
                .ok_or_else(|| {
                    "The recovered artifact has no reported parent SHA-256.".to_string()
                })?;
            if !digest.eq_ignore_ascii_case(&parent.sample_sha256) {
                return Err("The recovered artifact belongs to a different parent sample.".into());
            }
            Ok(())
        },
    )
}

#[tauri::command]
async fn open_recovered_attachment(
    path: String,
    parent_path: String,
    parent_session_id: String,
    expected_sha256: Option<String>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<Analysis, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        open_recovered_attachment_file(
            &workspace,
            &parent_path,
            &parent_session_id,
            Path::new(&path),
            expected_sha256.as_deref(),
            cancel,
            |path| authorize_read(&workspace, &app, path, cancel),
        )
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Preserve the flat project-save IPC arguments.
async fn save_project(
    app: tauri::AppHandle,
    path: String,
    session_id: String,
    function_names: Vec<project::FunctionName>,
    function_comments: Option<Vec<project::FunctionComment>>,
    function_signatures: Option<Vec<project::FunctionSignature>>,
    call_references: Option<Vec<project::CallReference>>,
    function_visits: Option<Vec<project::FunctionVisit>>,
    recovered_artifacts: Option<Vec<project::RecoveredArtifact>>,
    bookmarks: Option<Vec<project::Bookmark>>,
    previous_destination: Option<String>,
) -> Result<Option<String>, String> {
    let workspace = app.state::<AppState>().inner().clone();
    blocking_job(workspace.project_saves.clone(), 1, move || {
        let session = static_snapshot(&workspace, &path, Some(&session_id), None, None)?;
        let mut project = project::from_session(
            &session,
            function_names,
            function_comments.unwrap_or_default(),
            function_signatures.unwrap_or_default(),
            call_references.unwrap_or_default(),
            function_visits.unwrap_or_default(),
            bookmarks.unwrap_or_default(),
        )?;
        project::set_recovered_artifacts(&mut project, recovered_artifacts.unwrap_or_default())?;
        let suggested_path = previous_destination
            .as_deref()
            .and_then(|path| {
                workspace
                    .selected_files
                    .remembered(Path::new(path))
                    .ok()
                    .flatten()
            })
            .filter(|path| {
                path.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("aletheia"))
            });
        let suggested_path = suggested_path.as_deref();
        let suggested_name = suggested_path
            .and_then(Path::file_stem)
            .or_else(|| session.canonical_path.file_stem())
            .and_then(|name| name.to_str())
            .unwrap_or("project");
        let dialog = app
            .dialog()
            .file()
            .set_title("Save Aletheia Project")
            .add_filter("Aletheia project", &["aletheia"])
            .set_file_name(format!("{suggested_name}.aletheia"));
        let dialog = match suggested_path.and_then(Path::parent) {
            Some(directory) => dialog.set_directory(directory),
            None => dialog,
        };
        let _permit = workspace.file_dialogs.try_enter(1)?;
        let Some(destination) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let selected = destination.into_path().map_err(|error| error.to_string())?;
        let mut destination = file_access::selected_save_destination(&selected)?;
        if destination.extension().is_none() {
            destination.set_extension("aletheia");
            if destination.exists() {
                return Err("Choose the existing .aletheia file explicitly to replace it.".into());
            }
        }
        project::save(&destination, &project)?;
        workspace
            .selected_files
            .record(&destination, &destination)?;
        Ok(Some(destination.to_string_lossy().into_owned()))
    })
    .await
}

#[derive(serde::Serialize)]
struct AnnotationExportResult {
    destination: String,
    names: usize,
    comments: usize,
    omitted_comments: usize,
}

#[tauri::command]
async fn export_project_annotations(
    app: tauri::AppHandle,
    path: String,
    session_id: String,
    format: annotation_export::Format,
    function_names: Vec<project::FunctionName>,
    function_comments: Vec<project::FunctionComment>,
) -> Result<Option<AnnotationExportResult>, String> {
    let workspace = app.state::<AppState>().inner().clone();
    blocking_job(workspace.project_saves.clone(), 1, move || {
        let session = static_snapshot(&workspace, &path, Some(&session_id), None, None)?;
        let project = project::from_session(
            &session,
            function_names,
            function_comments,
            Vec::new(),
            Vec::new(),
            Vec::new(),
            Vec::new(),
        )?;
        let module = session
            .canonical_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or("The sample has no Unicode filename.")?;
        let export = annotation_export::encode(&project, module, format)?;
        let extension = format.extension(session.snapshot.metadata().pe.machine);
        let mut dialog = app
            .dialog()
            .file()
            .set_title(format!("Export {}", format.label()))
            .add_filter(format.label(), &[extension])
            .set_file_name(format!("{module}-annotations.{extension}"));
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let _permit = workspace.file_dialogs.try_enter(1)?;
        let Some(destination) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let selected = destination.into_path().map_err(|error| error.to_string())?;
        let mut destination = file_access::selected_save_destination(&selected)?;
        if destination.extension().is_none() {
            destination.set_extension(extension);
        }
        if !destination
            .extension()
            .and_then(|part| part.to_str())
            .is_some_and(|part| part.eq_ignore_ascii_case(extension))
        {
            return Err(format!("Choose a .{extension} filename for this export."));
        }
        file_access::write_new(&destination, &export.bytes)
            .map_err(|error| format!("Could not save a new annotation file: {error}"))?;
        Ok(Some(AnnotationExportResult {
            destination: destination.to_string_lossy().into_owned(),
            names: export.names,
            comments: export.comments,
            omitted_comments: export.omitted_comments,
        }))
    })
    .await
}

fn static_snapshot(
    workspace: &Workspace,
    path: &str,
    session_id: Option<&str>,
    cancel: Option<&JobCancellation>,
    app: Option<&tauri::AppHandle>,
) -> Result<Arc<workspace::Session>, String> {
    let session = if session_id.is_some() {
        workspace.resolve(path, session_id, cancel)?
    } else {
        let app = app.ok_or("Analyze the sample before using this command.")?;
        let approved = authorize_read(workspace, app, Path::new(path), cancel)?;
        workspace.resolve(&approved.to_string_lossy(), None, cancel)?
    };
    session.snapshot.validate_display()?;
    Ok(session)
}

fn desktop_disasm(mut view: DisasmView) -> DisasmView {
    let mut omitted = std::collections::BTreeSet::new();
    for instruction in &mut view.instructions {
        if let Some(target) = instruction.target.filter(|&target| target > MAX_JS_INTEGER) {
            omitted.insert(target);
            instruction.target = None;
        }
        if let Some(target) = instruction
            .data_target
            .filter(|&target| target > MAX_JS_INTEGER)
        {
            omitted.insert(target);
            instruction.data_target = None;
        }
    }
    view.references.retain(|reference| {
        if reference.target > MAX_JS_INTEGER {
            omitted.insert(reference.target);
            false
        } else {
            true
        }
    });
    for block in &mut view.blocks {
        block.succs.retain(|&target| {
            if target > MAX_JS_INTEGER {
                omitted.insert(target);
                false
            } else {
                true
            }
        });
    }
    if !omitted.is_empty() {
        view.warnings.push(format!(
            "{} external target(s) exceed exact JavaScript integers and were omitted from numeric navigation; assembly operands retain their exact text.",
            omitted.len()
        ));
    }
    view
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Preserve the flat disassembly IPC arguments.
async fn disasm_at(
    path: String,
    addr: u64,
    count: u32,
    session_id: Option<String>,
    function_scope: Option<bool>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<DisasmView, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session =
            static_snapshot(&workspace, &path, session_id.as_deref(), cancel, Some(&app))?;
        session
            .snapshot
            .disassemble(addr, count, function_scope == Some(true), cancel)
            .map(desktop_disasm)
    })
    .await
}

#[tauri::command]
async fn arm64_at(
    path: String,
    session_id: String,
    address: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<arm64_pane::Report, String> {
    let digits = address
        .strip_prefix("0x")
        .filter(|digits| {
            !digits.is_empty()
                && digits.len() <= 16
                && digits.bytes().all(|digit| digit.is_ascii_hexdigit())
        })
        .ok_or("Enter a hexadecimal ARM64 virtual address or RVA.")?;
    let address = u64::from_str_radix(digits, 16).map_err(|_| "ARM64 address is out of range.")?;
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        session.snapshot.arm64(address, 400, cancel)
    })
    .await
}

#[derive(serde::Deserialize)]
struct PinnedPdbInput {
    path: String,
    sha256: String,
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Keep the flat decompilation IPC arguments.
async fn decompile_at(
    path: String,
    addr: u64,
    count: u32,
    session_id: Option<String>,
    simplify_predicates: Option<bool>,
    c_preview: Option<bool>,
    pdb: Option<PinnedPdbInput>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::decompile::DecompileReport, String> {
    let workspace = state.inner().clone();
    let app = webview.app_handle().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session =
            static_snapshot(&workspace, &path, session_id.as_deref(), cancel, Some(&app))?;
        let pdb = pdb
            .map(|pdb| read_pdb_with_digest(&workspace, &pdb.path, Some(&pdb.sha256), cancel))
            .transpose()?;
        session.snapshot.decompile(
            addr,
            count,
            DecompileOptions {
                simplify_predicates: simplify_predicates.unwrap_or_default(),
                c_preview: c_preview.unwrap_or_default(),
            },
            pdb.as_ref().map(|(bytes, _)| bytes.as_slice()),
            cancel,
        )
    })
    .await
}

#[tauri::command]
async fn backend_decompilation_at(
    path: String,
    session_id: String,
    addr: u64,
    report_path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<backend_decompilation::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let selected = workspace
            .selected_files
            .remembered(Path::new(&report_path))?
            .ok_or("Choose a backend pseudocode report with the file picker.")?;
        let (_, bytes) = workspace::read_file_with_limit(
            &selected.to_string_lossy(),
            backend_decompilation::MAX_REPORT_BYTES,
        )?;
        backend_decompilation::Report::read(&bytes, &session, addr, cancel)
    })
    .await
}

#[tauri::command]
async fn pe_metadata_at(
    path: String,
    session_id: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::pe::metadata::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?
            .snapshot
            .pe_metadata(cancel)
    })
    .await
}

#[tauri::command]
async fn pe_triage_at(
    path: String,
    session_id: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::triage::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?
            .snapshot
            .pe_triage(cancel)
    })
    .await
}

#[tauri::command]
async fn image_strings_at(
    path: String,
    session_id: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<EngineSection<aletheia_core::strings::Report>, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?
            .snapshot
            .image_strings(cancel)
    })
    .await
}

#[tauri::command]
async fn yara_rules_at(
    path: String,
    session_id: String,
    rule_path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::triage::yara::Report, String> {
    use aletheia_core::triage::yara;

    if !yara::AVAILABLE {
        return Err(yara::Error::Disabled.to_string());
    }
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let selected = workspace
            .selected_files
            .remembered(Path::new(&rule_path))?
            .ok_or("Choose a local YARA rule file with the file picker.")?;
        let (_, bytes) = workspace::read_file_with_limit(
            &selected.to_string_lossy(),
            yara::MAX_SOURCE_BYTES as u64,
        )?;
        let source = String::from_utf8(bytes).map_err(|_| yara::Error::SourceSize.to_string())?;
        session.snapshot.yara_rules(source, cancel)
    })
    .await
}

#[tauri::command]
async fn capa_report_at(
    path: String,
    session_id: String,
    report_path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::triage::capa::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let selected = workspace
            .selected_files
            .remembered(Path::new(&report_path))?
            .ok_or("Choose a local capa JSON report with the file picker.")?;
        let (_, bytes) = workspace::read_file_with_limit(
            &selected.to_string_lossy(),
            aletheia_core::triage::capa::MAX_REPORT_BYTES as u64,
        )?;
        session.snapshot.import_capa_report(&bytes, cancel)
    })
    .await
}

#[tauri::command]
async fn drcov_at(
    path: String,
    session_id: String,
    coverage: coverage::Request,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<coverage::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let selected = workspace
            .selected_files
            .remembered(Path::new(&coverage.log_path))?
            .ok_or("Choose a local DynamoRIO coverage log with the file picker.")?;
        let (_, bytes) = workspace::read_file_with_limit(
            &selected.to_string_lossy(),
            aletheia_core::analysis::drcov::MAX_BYTES as u64,
        )?;
        session
            .snapshot
            .drcov(coverage.addr, coverage.module_id, &bytes, cancel)
    })
    .await
}

#[tauri::command]
async fn backend_annotations_at(
    path: String,
    session_id: String,
    report_path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<backend_annotations::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let selected = workspace
            .selected_files
            .remembered(Path::new(&report_path))?
            .ok_or("Choose a local backend annotation report with the file picker.")?;
        let (_, bytes) = workspace::read_file_with_limit(
            &selected.to_string_lossy(),
            backend_annotations::MAX_REPORT_BYTES,
        )?;
        backend_annotations::Report::read(&bytes, &session, cancel)
    })
    .await
}

#[tauri::command]
async fn library_functions_at(
    path: String,
    session_id: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::library_functions::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?
            .snapshot
            .library_functions(cancel)
    })
    .await
}

#[tauri::command]
async fn function_fingerprints_at(
    path: String,
    session_id: String,
    rvas: Vec<u32>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::fingerprints::Index, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?
            .snapshot
            .function_fingerprints(rvas, cancel)
    })
    .await
}

#[tauri::command]
async fn pdb_symbols_at(
    path: String,
    session_id: String,
    pdb_path: String,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<aletheia_core::debug_types::PublicSymbols, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let pdb = read_selected_pdb(&workspace, &pdb_path)?;
        session.snapshot.pdb_symbols(&pdb, cancel)
    })
    .await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)] // Keep the flat IPC arguments used by the pinned static views.
async fn pdb_types_at(
    path: String,
    session_id: String,
    addr: u64,
    pdb_path: String,
    pdb_sha256: Option<String>,
    on_started: Option<JavaScriptChannelId>,
    webview: Webview,
    state: tauri::State<'_, AppState>,
) -> Result<pdb_types::Report, String> {
    let workspace = state.inner().clone();
    static_job(workspace.clone(), webview, on_started, move |cancel| {
        let session = static_snapshot(&workspace, &path, Some(&session_id), cancel, None)?;
        let (pdb, sha256) =
            read_pdb_with_digest(&workspace, &pdb_path, pdb_sha256.as_deref(), cancel)?;
        let types = session.snapshot.pdb_types(addr, &pdb, cancel)?;
        Ok(pdb_types::Report {
            pdb_sha256: sha256,
            types,
        })
    })
    .await
}

fn read_pdb_with_digest(
    workspace: &Workspace,
    path: &str,
    expected: Option<&str>,
    cancel: Option<&JobCancellation>,
) -> Result<(Vec<u8>, String), String> {
    use sha2::{Digest, Sha256};
    job_cancellation::check(cancel)?;
    let bytes = read_selected_pdb(workspace, path)?;
    let mut digest = Sha256::new();
    for chunk in bytes.chunks(1024 * 1024) {
        job_cancellation::check(cancel)?;
        digest.update(chunk);
    }
    job_cancellation::check(cancel)?;
    let actual = format!("{:x}", digest.finalize());
    if expected.is_some_and(|expected| expected != actual) {
        return Err(
            "The selected PDB's SHA-256 changed. Choose the PDB again to use its current bytes."
                .into(),
        );
    }
    Ok((bytes, actual))
}

fn read_selected_pdb(workspace: &Workspace, path: &str) -> Result<Vec<u8>, String> {
    let selected = workspace
        .selected_files
        .remembered(Path::new(path))?
        .ok_or("Choose a local PDB with the file picker.")?;
    workspace::read_file_with_limit(
        &selected.to_string_lossy(),
        aletheia_core::debug_types::MAX_PDB_BYTES,
    )
    .map(|(_, bytes)| bytes)
}

#[tauri::command]
fn sample_bytes(
    path: String,
    session_id: String,
    offset: usize,
    count: usize,
    state: tauri::State<'_, AppState>,
) -> Result<Vec<u8>, String> {
    static_snapshot(state.inner(), &path, Some(&session_id), None, None)?
        .snapshot
        .byte_window(offset, count)
}

#[derive(serde::Serialize)]
struct UnpackReport {
    #[serde(flatten)]
    result: aletheia_core::unpack::UnpackResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture: Option<capture_export::Summary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    capture_error: Option<String>,
}

#[tauri::command]
async fn run_unpack(
    path: String,
    timeout_ms: Option<u32>,
    max_steps: Option<u32>,
    session_id: Option<String>,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<UnpackReport, String> {
    let workspace = state.inner().clone();
    blocking_job(
        workspace.dynamic_jobs.clone(),
        MAX_DYNAMIC_JOBS,
        move || {
            use aletheia_core::unpack::{run_unpack_with_capture, UnpackOptions};
            use sha2::{Digest, Sha256};
            let timeout_ms = bounded_option(timeout_ms, 30_000, 1_000, 120_000, "timeout_ms")?;
            let max_steps = bounded_option(max_steps, 200_000, 1_000, 2_000_000, "max_steps")?;
            let opts = UnpackOptions {
                max_steps,
                timeout_ms,
                ..Default::default()
            };
            // DLLs can't be CreateProcess'd (Windows error 193 / BAD_EXE_FORMAT).
            // Detect from the on-disk headers and auto-wrap in rundll32 so the DLL's
            // DllMain runs — that's where cheat / packed-DLL initialization lives,
            // and the write-then-execute detector fires from there just as well.
            // Ordinal #1 is the standard rundll32 target; if the DLL has no export
            // with that ordinal, rundll32's own LoadLibrary still triggers DllMain
            // before it gives up, which is what we want to observe.
            ensure_local_execution_path(Path::new(&path))?;
            let pinned = session_id
                .as_deref()
                .map(|id| workspace.resolve(&path, Some(id), None))
                .transpose()?;
            if pinned.as_ref().is_some_and(|session| session.snapshot.is_static_artifact()) {
                return Err("Recovered artifacts, VM fixtures, and ELF or Mach-O images support static inspection only.".into());
            }
            let approved = match &pinned {
                Some(session) => session.canonical_path.clone(),
                None => authorize_read(&workspace, &app, Path::new(&path), None)?,
            };
            if !native_confirmation(
                &workspace,
                &app,
                "Run sample in a disposable VM",
                format!(
                    "This action executes the selected file on this machine. Continue only inside a disposable VM. A detected entry can produce a bounded memory capture for optional export.\n\n{}",
                    file_access::confirmation_path(&approved)
                ),
                "Run sample",
            )? {
                return Err("Dynamic analysis was canceled.".into());
            }
            let (canonical, raw) = workspace::read_bounded_file(&approved.to_string_lossy())?;
            ensure_local_execution_path(&canonical)?;
            if let Some(session) = pinned {
                ensure_execution_snapshot(&session.snapshot, &raw)?;
            }
            let info = snapshot::inspect_pe(&raw, None)?;
            if !info.ok {
                return Err(info
                    .error
                    .unwrap_or_else(|| "the selected file is not a valid PE".into()));
            }
            if info.machine != 0x8664 {
                return Err("dynamic analysis currently supports Windows x64 images only".into());
            }
            let cmd = if info.ok && info.is_dll {
                let system_root = std::env::var_os("SystemRoot")
                    .ok_or_else(|| "SystemRoot is not defined".to_string())?;
                let rundll32 = PathBuf::from(system_root)
                    .join("System32")
                    .join("rundll32.exe");
                if !rundll32.is_file() {
                    return Err(format!(
                        "trusted rundll32 host is missing: {}",
                        rundll32.display()
                    ));
                }
                format!("\"{}\" \"{}\",#1", rundll32.display(), canonical.display())
            } else {
                format!("\"{}\"", canonical.display())
            };
            let parent_sha256 = format!("{:x}", Sha256::digest(&raw));
            drop(raw);
            workspace.captures.clear()?;
            let run = run_unpack_with_capture(&cmd, &opts, &parent_sha256).map_err(|error| error.to_string())?;
            let mut result = run.result;
            if info.ok && info.is_dll {
                result.reason = format!(
                    "(target is a DLL — hosted via rundll32.exe ordinal #1) {}",
                    result.reason
                );
            }
            let (capture, capture_error) = match run.capture {
                Ok(Some(capture)) => (Some(workspace.captures.remember(path, session_id, capture)?), None),
                Ok(None) => (None, None),
                Err(error) => (None, Some(error)),
            };
            Ok(UnpackReport { result, capture, capture_error })
        },
    )
    .await
}

#[tauri::command]
async fn export_recovered_capture(
    path: String,
    session_id: Option<String>,
    capture_id: String,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    let workspace = state.inner().clone();
    blocking_job(
        workspace.dynamic_jobs.clone(),
        MAX_DYNAMIC_JOBS,
        move || {
            let artifact =
                workspace
                    .captures
                    .artifact(&capture_id, &path, session_id.as_deref())?;
            let name = Path::new(&path)
                .file_stem()
                .and_then(|name| name.to_str())
                .unwrap_or("sample");
            let _permit = workspace.file_dialogs.try_enter(1)?;
            let Some(destination) = app
                .dialog()
                .file()
                .set_title("Export Recovered Capture")
                .add_filter("Recovered artifact", &["alrec"])
                .set_file_name(format!("{name}-recovered.alrec"))
                .blocking_save_file()
            else {
                return Ok(None);
            };
            let path = destination.into_path().map_err(|error| error.to_string())?;
            capture_export::save(&path, &artifact)
                .map(|saved| Some(saved.to_string_lossy().into_owned()))
        },
    )
    .await
}

fn stix_bytes(
    bundle: &serde_json::Value,
    sample_sha256: &str,
    sample_size: usize,
) -> Result<Vec<u8>, String> {
    let invalid = "The STIX bundle does not describe the selected sample.";
    let objects = bundle["objects"].as_array().ok_or(invalid)?;
    let (file, notes) = objects.split_first().ok_or(invalid)?;
    let file_id = file["id"].as_str().ok_or(invalid)?;
    if bundle["type"] != "bundle"
        || !bundle["id"]
            .as_str()
            .is_some_and(|id| id.starts_with("bundle--"))
        || file["type"] != "file"
        || file["spec_version"] != "2.1"
        || !file_id.starts_with("file--")
        || file["hashes"]["SHA-256"] != sample_sha256
        || file["size"].as_u64() != Some(sample_size as u64)
        || !(1..=7).contains(&notes.len())
    {
        return Err(invalid.into());
    }
    for note in notes {
        let refs = note["object_refs"].as_array().ok_or(invalid)?;
        if note["type"] != "note"
            || note["spec_version"] != "2.1"
            || !note["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("note--"))
            || refs.len() != 1
            || refs[0] != file_id
            || !note["content"].is_string()
        {
            return Err(invalid.into());
        }
    }
    let bytes = serde_json::to_vec(bundle).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_STIX_BYTES {
        return Err("The STIX bundle exceeds its 3 MiB export limit.".into());
    }
    Ok(bytes)
}

#[tauri::command]
async fn export_stix_evidence(
    path: String,
    session_id: String,
    bundle: serde_json::Value,
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<Option<String>, String> {
    let workspace = state.inner().clone();
    blocking_job(workspace.file_dialogs.clone(), 1, move || {
        let session = static_snapshot(&workspace, &path, Some(&session_id), None, None)?;
        if !session.snapshot.metadata().pe.ok {
            return Err("Open a PE snapshot before exporting triage evidence.".into());
        }
        let bytes = stix_bytes(&bundle, &session.sample_sha256, session.snapshot.byte_len())?;
        let name = session
            .canonical_path
            .file_stem()
            .and_then(|name| name.to_str())
            .unwrap_or("sample");
        let mut dialog = app
            .dialog()
            .file()
            .set_title("Export STIX Evidence")
            .add_filter("STIX 2.1 JSON", &["json"])
            .set_file_name(format!("{name}-evidence.json"));
        if let Some(window) = app.get_webview_window("main") {
            dialog = dialog.set_parent(&window);
        }
        let Some(destination) = dialog.blocking_save_file() else {
            return Ok(None);
        };
        let selected = destination.into_path().map_err(|error| error.to_string())?;
        let mut destination = file_access::selected_save_destination(&selected)?;
        if destination.extension().is_none() {
            destination.set_extension("json");
        }
        if !destination
            .extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            return Err("Choose a .json filename for the STIX bundle.".into());
        }
        file_access::write_new(&destination, &bytes)
            .map_err(|error| format!("Could not save a new STIX bundle: {error}"))?;
        Ok(Some(destination.to_string_lossy().into_owned()))
    })
    .await
}

fn permitted_ipc(command: &str, body: &tauri::ipc::InvokeBody) -> bool {
    struct ByteBudget(usize);

    impl std::io::Write for ByteBudget {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_sub(bytes.len())
                .ok_or_else(|| std::io::Error::other("IPC message exceeded its byte budget"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let max = match command {
        "export_stix_evidence" => MAX_STIX_BYTES + 128 * 1024,
        "save_project" | "export_project_annotations" => 3 * 1024 * 1024 + 128 * 1024,
        _ => 128 * 1024,
    };
    matches!(body, tauri::ipc::InvokeBody::Json(value) if value.is_object()
        && serde_json::to_writer(ByteBudget(max), value).is_ok())
}

fn bounded_ipc(
    dispatch: impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static,
) -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    move |call| {
        if !permitted_ipc(call.message.command(), call.message.payload()) {
            call.resolver
                .reject("The command requires a JSON object within its IPC byte limit.");
            return true;
        }
        dispatch(call)
    }
}

fn record_drop(workspace: &Workspace, label: &str, event: &tauri::DragDropEvent) {
    if label != "main" {
        return;
    }
    if let tauri::DragDropEvent::Drop { paths, .. } = event {
        if let Some(path) = paths.first() {
            // Defer opening to the bounded handler. A drop grants only the
            // exact file the workbench acts on.
            let _ = workspace.selected_files.record(path, path);
        }
    }
}

fn ensure_execution_snapshot(snapshot: &Snapshot, current: &[u8]) -> Result<(), String> {
    if !snapshot.matches_bytes(current) {
        return Err("the file changed since analysis; reanalyze before dynamic execution".into());
    }
    Ok(())
}

#[tauri::command]
fn engine_info() -> serde_json::Value {
    serde_json::json!({
        "engine": "aletheia-core",
        "version": env!("CARGO_PKG_VERSION"),
        "target_arch": std::env::consts::ARCH,
        "target_os": std::env::consts::OS,
        "capabilities": {
            "static_architectures": ["x86", "x64"],
            "dynamic_architectures": ["x64"],
            "immutable_snapshots": true,
            "max_file_bytes": workspace::MAX_PE_BYTES,
            "max_static_jobs": MAX_STATIC_JOBS,
            "max_dynamic_jobs": MAX_DYNAMIC_JOBS,
            "engines": aletheia_core::engines::capabilities(),
        }
    })
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(Arc::new(Workspace::default()))
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::DragDrop(event) = event {
                record_drop(&window.state::<AppState>(), window.label(), event);
            }
        })
        .on_webview_event(|webview, event| {
            if let tauri::WebviewEvent::DragDrop(event) = event {
                record_drop(&webview.state::<AppState>(), webview.label(), event);
            }
        })
        .setup(|app| {
            if cfg!(debug_assertions) {
                app.handle().plugin(
                    tauri_plugin_log::Builder::default()
                        .level(log::LevelFilter::Info)
                        .build(),
                )?;
            }
            Ok(())
        })
        .invoke_handler(bounded_ipc(tauri::generate_handler![
            pick_input,
            parse_pe,
            cancel_static,
            analyze,
            open_project,
            open_recovered_attachment,
            save_project,
            export_project_annotations,
            disasm_at,
            arm64_at,
            decompile_at,
            backend_decompilation_at,
            pe_metadata_at,
            pe_triage_at,
            image_strings_at,
            yara_rules_at,
            capa_report_at,
            drcov_at,
            backend_annotations_at,
            pdb_symbols_at,
            pdb_types_at,
            library_functions_at,
            function_fingerprints_at,
            sample_bytes,
            run_unpack,
            export_recovered_capture,
            export_stix_evidence,
            engine_info,
        ]))
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approved_fixture(path: &Path) -> Result<PathBuf, String> {
        file_access::open_local_file(path).map(|(canonical, _)| canonical)
    }

    #[test]
    fn renderer_ipc_rejects_nonobjects_and_bounds_each_payload() {
        use serde_json::json;
        use tauri::ipc::InvokeBody;

        assert!(permitted_ipc("engine_info", &InvokeBody::Json(json!({}))));
        assert!(!permitted_ipc("analyze", &InvokeBody::Raw(vec![1])));
        assert!(!permitted_ipc(
            "analyze",
            &InvokeBody::Json(json!(["sample.exe"]))
        ));
        let too_large = InvokeBody::Json(json!({"path": "x".repeat(128 * 1024)}));
        assert!(!permitted_ipc("analyze", &too_large));
        assert!(permitted_ipc("save_project", &too_large));
        assert!(permitted_ipc("export_stix_evidence", &too_large));
        let too_large = InvokeBody::Json(json!({"annotations": "x".repeat(4 * 1024 * 1024)}));
        assert!(!permitted_ipc("save_project", &too_large));
        assert!(!permitted_ipc("export_stix_evidence", &too_large));
        assert!(serde_json::from_value::<InputKind>(json!("directory")).is_err());
    }

    #[test]
    fn pinned_pdb_rejects_unselected_and_replaced_files() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct FixtureFile(PathBuf);
        impl Drop for FixtureFile {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let file = FixtureFile(std::env::temp_dir().join(format!(
            "aletheia-pdb-test-{}-{stamp}.pdb",
            std::process::id()
        )));
        fs::write(&file.0, b"selected bytes").unwrap();
        let workspace = Workspace::default();
        let path = file.0.to_str().unwrap();
        assert!(read_pdb_with_digest(&workspace, path, None, None)
            .unwrap_err()
            .contains("file picker"));
        workspace.selected_files.remember(&file.0).unwrap();
        let (initial, hash) = read_pdb_with_digest(&workspace, path, None, None).unwrap();
        assert_eq!(initial, b"selected bytes");
        assert_eq!(
            read_pdb_with_digest(&workspace, path, Some(&hash), None)
                .unwrap()
                .0,
            initial
        );
        fs::write(&file.0, b"replaced bytes").unwrap();
        assert!(read_pdb_with_digest(&workspace, path, Some(&hash), None)
            .unwrap_err()
            .contains("SHA-256 changed"));
        assert_eq!(
            read_pdb_with_digest(&workspace, path, None, None)
                .unwrap()
                .0,
            b"replaced bytes"
        );
    }

    #[test]
    fn stix_export_requires_the_pinned_hash_size_and_note_reference() {
        use serde_json::json;
        let sha256 = "a".repeat(64);
        let file_id = "file--07025e2a-ac5f-5fb7-9f2d-9b5b0ec3f459";
        let mut bundle = json!({
            "type": "bundle", "id": "bundle--c208deb6-5802-4a35-98c9-a38c4924b328", "objects": [
                {"type":"file", "spec_version":"2.1", "id":file_id, "size":512,"hashes":{"SHA-256":sha256}},
                {"type":"note", "spec_version":"2.1", "id":"note--62468c7c-87cb-4aa6-a02b-108959cf7b9f",
                    "object_refs":[file_id], "content":"fixture evidence"}
            ]
        });
        let bytes = stix_bytes(&bundle, &sha256, 512).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            bundle
        );
        assert!(stix_bytes(&bundle, &"b".repeat(64), 512).is_err());
        assert!(stix_bytes(&bundle, &sha256, 513).is_err());
        bundle["objects"][1]["object_refs"][0] = json!("file--unrelated");
        assert!(stix_bytes(&bundle, &sha256, 512).is_err());
    }

    #[test]
    fn project_round_trip_relinks_equal_bytes_and_preserves_annotations_and_calls() {
        use std::fs;
        use std::time::{SystemTime, UNIX_EPOCH};

        struct FixtureDirectory(PathBuf);
        impl Drop for FixtureDirectory {
            fn drop(&mut self) {
                for file in [
                    "probe.exe",
                    "moved.exe",
                    "notes.aletheia",
                    "unrelated.aletheia",
                ] {
                    let _ = fs::remove_file(self.0.join(file));
                }
                let _ = fs::remove_dir(&self.0);
            }
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "aletheia-project-test-{}-{time}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        let directory = FixtureDirectory(directory);
        let sample = directory.0.join("probe.exe");
        let moved = directory.0.join("moved.exe");
        let destination = directory.0.join("notes.aletheia");
        let unrelated = directory.0.join("unrelated.aletheia");

        // Minimal x64 PE with a direct call and returns in .text.
        let mut raw = vec![0u8; 0x400];
        raw[..2].copy_from_slice(b"MZ");
        raw[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        raw[0x80..0x84].copy_from_slice(b"PE\0\0");
        raw[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
        raw[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        raw[0x94..0x96].copy_from_slice(&112u16.to_le_bytes());
        raw[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        raw[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[0xb0..0xb8].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        raw[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        raw[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        raw[0x108..0x10d].copy_from_slice(b".text");
        raw[0x110..0x114].copy_from_slice(&0x200u32.to_le_bytes());
        raw[0x114..0x118].copy_from_slice(&0x1000u32.to_le_bytes());
        raw[0x118..0x11c].copy_from_slice(&0x200u32.to_le_bytes());
        raw[0x11c..0x120].copy_from_slice(&0x200u32.to_le_bytes());
        raw[0x12c..0x130].copy_from_slice(&0x6000_0020u32.to_le_bytes());
        raw[0x200..0x207].copy_from_slice(&[0xe8, 1, 0, 0, 0, 0xc3, 0xc3]);
        fs::write(&sample, &raw).unwrap();
        let workspace = Workspace::default();
        let sample_text = sample.to_str().unwrap();
        let analysis = workspace
            .analyze(sample_text, None, None, None, |snapshot| {
                snapshot.validate_display()
            })
            .unwrap();
        let session = workspace
            .resolve(sample_text, Some(&analysis.session_id), None)
            .unwrap();
        let name = project::FunctionName {
            rva: 0x1000,
            name: "entry_probe".into(),
        };
        let call = project::CallReference {
            context_rva: 0x1000,
            site_rva: 0x1000,
            target_rva: 0x1006,
        };
        let forged = project::CallReference {
            target_rva: 0x1005,
            ..call
        };
        assert!(project::from_session(
            &session,
            vec![name.clone(), name.clone()],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![]
        )
        .is_err());
        assert!(project::from_session(
            &session,
            vec![],
            vec![],
            vec![],
            vec![forged],
            vec![],
            vec![]
        )
        .unwrap_err()
        .contains("does not match"));
        assert!(project::from_session(
            &session,
            vec![],
            vec![],
            vec![],
            vec![call, call],
            vec![],
            vec![]
        )
        .unwrap_err()
        .contains("duplicate"));
        let comment = project::FunctionComment {
            rva: 0x1006,
            text: "Callee notes\n  checks café".into(),
        };
        assert!(project::from_session(
            &session,
            vec![],
            vec![comment.clone(), comment.clone()],
            vec![],
            vec![],
            vec![],
            vec![]
        )
        .unwrap_err()
        .contains("duplicate"));
        let invalid_comment = project::FunctionComment {
            rva: 0x1006,
            text: "é".repeat(513),
        };
        assert!(project::from_session(
            &session,
            vec![],
            vec![invalid_comment],
            vec![],
            vec![],
            vec![],
            vec![]
        )
        .is_err());
        let parameter = project::SignatureParameter {
            ty: "uint32_t*".into(),
            name: "values".into(),
        };
        let signature = project::FunctionSignature {
            rva: 0x1006,
            return_type: "int32_t".into(),
            parameters: vec![parameter.clone()],
        };
        let invalid_signature = project::FunctionSignature {
            parameters: vec![parameter.clone(), parameter],
            ..signature.clone()
        };
        assert!(project::from_session(
            &session,
            vec![],
            vec![],
            vec![invalid_signature],
            vec![],
            vec![],
            vec![]
        )
        .unwrap_err()
        .contains("Invalid user signature"));
        let visit = project::FunctionVisit {
            rva: 0x1006,
            partial: true,
        };
        assert!(project::from_session(
            &session,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![visit, visit],
            vec![]
        )
        .is_err());
        let outside = project::FunctionVisit {
            rva: 0x2000,
            ..visit
        };
        assert!(project::from_session(
            &session,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![outside],
            vec![]
        )
        .unwrap_err()
        .contains("outside file-backed executable code"));
        use project::Bookmark;
        let instruction = Bookmark::Code {
            entry_rva: 0x1000,
            instruction_rva: Some(0x1005),
        };
        let header = Bookmark::Hex { file_offset: 0 };
        let bookmarks = vec![instruction, header];
        let try_bookmarks = |bookmarks| {
            project::from_session(&session, vec![], vec![], vec![], vec![], vec![], bookmarks)
        };
        assert!(try_bookmarks(vec![header; 129])
            .unwrap_err()
            .contains("up to 128"));
        assert!(try_bookmarks(vec![instruction, instruction])
            .unwrap_err()
            .contains("duplicate"));
        assert!(try_bookmarks(vec![Bookmark::Hex { file_offset: 0x400 }])
            .unwrap_err()
            .contains("outside the pinned sample"));
        assert!(try_bookmarks(vec![Bookmark::Code {
            entry_rva: 0x1000,
            instruction_rva: Some(0x2000)
        }])
        .unwrap_err()
        .contains("outside file-backed executable code"));
        let mut project = project::from_session(
            &session,
            vec![name],
            vec![comment],
            vec![signature],
            vec![call],
            vec![visit],
            bookmarks.clone(),
        )
        .unwrap();
        let attachment = directory.0.join("payload.alrec");
        let artifact_bytes = |parent: &str, value: u8| {
            let manifest = serde_json::json!({
                "machine": "x64", "entry_va": 0x1000_0000_1000u64,
                "mappings": [{
                    "base_va": 0x1000_0000_1000u64, "memory_size": 32,
                    "readable": true, "writable": false, "executable": true,
                    "payload": { "offset": 0, "byte_len": 6 }
                }],
                "capture": { "parent_sha256": parent, "event": "Project test" },
                "imports": { "coverage": "partial", "entries": [] }
            });
            aletheia_core::recovered::encode(
                &serde_json::to_vec(&manifest).unwrap(),
                &[0xb8, value, 0, 0, 0, 0xc3],
            )
            .unwrap()
        };
        fs::write(&attachment, artifact_bytes(&"0".repeat(64), 42)).unwrap();
        let returned = open_recovered_attachment_file(
            &workspace,
            sample_text,
            &analysis.session_id,
            &attachment,
            None,
            None,
            approved_fixture,
        );
        assert!(returned.unwrap_err().contains("different parent sample"));
        fs::write(&attachment, artifact_bytes(&analysis.sample_sha256, 42)).unwrap();
        let artifact = open_recovered_attachment_file(
            &workspace,
            sample_text,
            &analysis.session_id,
            &attachment,
            None,
            None,
            approved_fixture,
        )
        .unwrap();
        let link = project::RecoveredArtifact {
            path: artifact.canonical_path,
            sha256: artifact.sample_sha256,
        };
        assert!(
            project::set_recovered_artifacts(&mut project, vec![link.clone(), link.clone()])
                .is_err()
        );
        project::set_recovered_artifacts(&mut project, vec![link.clone()]).unwrap();
        project::save(&destination, &project).unwrap();
        let refused = open_project_file(&workspace, &destination, None, None, None, |path| {
            if file_access::same_path(path, &destination) {
                approved_fixture(path)
            } else {
                Err("Linked sample approval was declined.".into())
            }
        });
        assert_eq!(refused.unwrap_err(), "Linked sample approval was declined.");
        assert!(Arc::ptr_eq(
            &session,
            &workspace
                .resolve(sample_text, Some(&analysis.session_id), None)
                .unwrap()
        ));
        let reopened = open_project_file(
            &workspace,
            &destination,
            None,
            Some(&analysis.session_id),
            None,
            |path| {
                assert!(
                    !file_access::same_path(path, &attachment),
                    "opening a project must not open a linked artifact"
                );
                approved_fixture(path)
            },
        )
        .unwrap();
        assert_eq!(reopened.analysis.sample_sha256, analysis.sample_sha256);
        assert_ne!(reopened.analysis.session_id, analysis.session_id);
        let retained = workspace
            .resolve(sample_text, Some(&analysis.session_id), None)
            .unwrap();
        assert_eq!(retained.sample_sha256, analysis.sample_sha256);
        assert_eq!(reopened.function_names, project.function_names);
        assert_eq!(reopened.function_comments, project.function_comments);
        assert_eq!(reopened.bookmarks, bookmarks);
        assert_eq!(reopened.function_signatures, project.function_signatures);
        assert_eq!(reopened.call_references, [call]);
        assert_eq!(reopened.function_visits, [visit]);
        assert_eq!(
            reopened.recovered_artifacts.as_slice(),
            std::slice::from_ref(&link)
        );
        let open_persisted = |authorize: fn(&Path) -> Result<PathBuf, String>| {
            open_recovered_attachment_file(
                &workspace,
                &reopened.analysis.canonical_path,
                &reopened.analysis.session_id,
                Path::new(&link.path),
                Some(&link.sha256),
                None,
                authorize,
            )
        };
        assert_eq!(
            open_persisted(|_| Err("Artifact approval declined.".into())).unwrap_err(),
            "Artifact approval declined."
        );
        let artifact = open_persisted(approved_fixture).unwrap();
        let artifact_metadata = artifact.metadata.recovered.unwrap();
        assert_eq!(artifact_metadata.sha256, link.sha256);
        assert!(artifact_metadata.partial_mappings);
        let captured = workspace
            .resolve(&artifact.canonical_path, Some(&artifact.session_id), None)
            .unwrap();
        let offset = artifact_metadata.payload_file_offset;
        assert_eq!(
            captured.snapshot.byte_window(offset, 6).unwrap(),
            [0xb8, 42, 0, 0, 0, 0xc3]
        );
        assert!(captured.snapshot.byte_window(offset - 1, 2).is_err());
        assert!(captured.snapshot.byte_window(offset + 5, 2).is_err());
        assert!(captured
            .snapshot
            .decompile(0, 32, DecompileOptions::default(), None, None)
            .unwrap()
            .decompiled
            .source
            .contains("0x2a"));
        fs::write(&attachment, artifact_bytes(&analysis.sample_sha256, 27)).unwrap();
        assert_eq!(captured.snapshot.byte_window(offset + 1, 1).unwrap(), [42]);
        assert!(open_persisted(approved_fixture)
            .unwrap_err()
            .contains("SHA-256 has changed"));
        assert!(captured
            .snapshot
            .decompile(0, 32, DecompileOptions::default(), None, None)
            .unwrap()
            .decompiled
            .source
            .contains("0x2a"));
        fs::write(&attachment, artifact_bytes(&analysis.sample_sha256, 42)).unwrap();

        let mut bad_project = serde_json::to_value(&project).unwrap();
        bad_project["call_references"][0]["target_rva"] = serde_json::json!(0x1005);
        fs::write(&unrelated, serde_json::to_vec(&bad_project).unwrap()).unwrap();
        assert!(
            open_project_file(&workspace, &unrelated, None, None, None, approved_fixture)
                .unwrap_err()
                .contains("does not match")
        );

        fs::rename(&sample, &moved).unwrap();
        assert!(
            open_project_file(&workspace, &destination, None, None, None, approved_fixture)
                .is_err()
        );
        let relinked = open_project_file(
            &workspace,
            &destination,
            moved.to_str(),
            None,
            None,
            approved_fixture,
        )
        .unwrap();
        assert_eq!(relinked.saved_sample_path, reopened.analysis.canonical_path);
        assert_eq!(
            relinked.analysis.sample_sha256,
            reopened.analysis.sample_sha256
        );
        assert_ne!(relinked.analysis.canonical_path, relinked.saved_sample_path);
        assert_eq!(relinked.function_names, project.function_names);
        assert_eq!(relinked.function_comments, project.function_comments);
        assert_eq!(relinked.bookmarks, bookmarks);
        assert_eq!(relinked.function_signatures, project.function_signatures);
        assert_eq!(relinked.call_references, [call]);
        assert_eq!(relinked.function_visits, [visit]);
        let relinked_session = workspace
            .resolve(
                &relinked.analysis.canonical_path,
                Some(&relinked.analysis.session_id),
                None,
            )
            .unwrap();
        let mut to_save = project::from_session(
            &relinked_session,
            relinked.function_names,
            relinked.function_comments,
            relinked.function_signatures,
            relinked.call_references,
            relinked.function_visits,
            relinked.bookmarks,
        )
        .unwrap();
        project::set_recovered_artifacts(&mut to_save, relinked.recovered_artifacts).unwrap();
        project::save(&destination, &to_save).unwrap();
        assert_eq!(
            open_project_file(&workspace, &destination, None, None, None, approved_fixture)
                .unwrap()
                .analysis
                .canonical_path,
            relinked.analysis.canonical_path
        );

        let empty = project::from_session(
            &relinked_session,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
        )
        .unwrap();
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;

            // Permit validation reads, but deny the rename at publication time.
            const FILE_SHARE_READ: u32 = 1;
            let before = fs::read(&destination).unwrap();
            let lock = fs::OpenOptions::new()
                .read(true)
                .share_mode(FILE_SHARE_READ)
                .open(&destination)
                .unwrap();
            assert!(project::save(&destination, &empty)
                .unwrap_err()
                .starts_with("Could not save project:"));
            assert_eq!(fs::read(&destination).unwrap(), before);
            assert!(fs::read_dir(&directory.0).unwrap().all(|entry| {
                entry
                    .unwrap()
                    .path()
                    .extension()
                    .is_none_or(|extension| extension != "tmp")
            }));
            drop(lock);
        }
        project::save(&destination, &empty).unwrap();
        let reopened_empty =
            open_project_file(&workspace, &destination, None, None, None, approved_fixture)
                .unwrap();
        assert!(reopened_empty.function_names.is_empty());
        assert!(reopened_empty.function_comments.is_empty());
        assert!(reopened_empty.bookmarks.is_empty());
        assert!(reopened_empty.function_signatures.is_empty());
        assert!(reopened_empty.call_references.is_empty());
        assert!(reopened_empty.function_visits.is_empty());
        fs::write(&unrelated, b"keep these bytes").unwrap();
        assert!(project::save(&unrelated, &project).is_err());
        assert_eq!(fs::read(&unrelated).unwrap(), b"keep these bytes");

        raw[0x201] = 0x90;
        fs::write(&sample, &raw).unwrap();
        assert!(open_project_file(
            &workspace,
            &destination,
            sample.to_str(),
            None,
            None,
            approved_fixture
        )
        .unwrap_err()
        .contains("SHA-256 has changed"));
        fs::write(&moved, &raw).unwrap();
        assert!(
            open_project_file(&workspace, &destination, None, None, None, approved_fixture)
                .unwrap_err()
                .contains("SHA-256 has changed")
        );
        assert!(!session.snapshot.matches_bytes(&raw));
    }

    #[test]
    fn bounded_options_accept_edges_and_reject_outliers() {
        assert_eq!(bounded_option(None, 10, 1, 20, "value").unwrap(), 10);
        assert_eq!(bounded_option(Some(1), 10, 1, 20, "value").unwrap(), 1);
        assert_eq!(bounded_option(Some(20), 10, 1, 20, "value").unwrap(), 20);
        assert!(bounded_option(Some(0), 10, 1, 20, "value").is_err());
        assert!(bounded_option(Some(21), 10, 1, 20, "value").is_err());
    }

    #[test]
    fn dynamic_execution_rejects_network_paths() {
        assert!(ensure_local_execution_path(Path::new(r"\\server\share\sample.exe")).is_err());
        assert!(
            ensure_local_execution_path(Path::new(r"\\?\UNC\server\share\sample.exe")).is_err()
        );
        assert!(
            ensure_local_execution_path(Path::new(r"\\?\unc\server\share\sample.exe")).is_err()
        );
        assert!(ensure_local_execution_path(Path::new(
            r"\\?\GLOBALROOT\Device\Mup\server\sample.exe"
        ))
        .is_err());
        assert!(ensure_local_execution_path(Path::new(r"\\?\C:\samples\sample.exe")).is_ok());
        assert!(ensure_local_execution_path(Path::new(r"C:\samples\sample.exe")).is_ok());
    }

    #[test]
    fn desktop_rejects_addresses_javascript_would_round() {
        let mut pe = aletheia_core::analysis::AnalysisSnapshot::from_bytes(vec![]).pe;
        pe.ok = true;
        pe.image_base = 0x140000000;
        assert!(ensure_display_addresses(&pe).is_ok());
        pe.image_base = MAX_JS_INTEGER + 1;
        assert!(ensure_display_addresses(&pe).is_err());
        pe.image_base = MAX_JS_INTEGER - 1;
        pe.entry_rva = 2;
        assert!(ensure_display_addresses(&pe).is_err());
    }

    #[test]
    fn external_branch_targets_keep_exact_assembly_without_rounded_navigation() {
        let instructions =
            aletheia_core::disasm::disassemble_linear(&[0xE9, 0xF6, 0xFF, 0xFF, 0xFF], 0, 64);
        assert!(instructions[0].target.unwrap() > MAX_JS_INTEGER);
        let exact_operand = instructions[0].op_str.clone();
        let blocks = aletheia_core::disasm::build_cfg(&instructions);
        let view = desktop_disasm(DisasmView {
            base_rva: 0,
            entry_va: None,
            instructions,
            blocks,
            function_entries: vec![0],
            references: vec![aletheia_core::references::CrossReference {
                source: 0,
                target: u64::MAX,
                kind: aletheia_core::references::ReferenceKind::Jump,
                code_target: false,
                detail: None,
            }],
            diagnostics: Default::default(),
            warnings: vec![],
            jump_tables: vec![],
            indirect_targets: vec![],
            seh: None,
            cxx_eh: None,
        });
        assert!(view.instructions[0].target.is_none());
        assert!(view.references.is_empty());
        assert_eq!(view.instructions[0].op_str, exact_operand);
        assert!(view
            .blocks
            .iter()
            .all(|b| b.succs.iter().all(|&t| t <= MAX_JS_INTEGER)));
        assert!(view.warnings[0].contains("exact text"));
    }

    #[test]
    fn dynamic_preflight_rejects_changed_bytes_without_executing_a_sample() {
        let snapshot = Snapshot::from_bytes(b"analyzed bytes".to_vec(), None).unwrap();
        assert!(ensure_execution_snapshot(&snapshot, b"analyzed bytes").is_ok());
        assert!(ensure_execution_snapshot(&snapshot, b"changed bytes")
            .unwrap_err()
            .contains("reanalyze"));
        assert!(snapshot.matches_bytes(b"analyzed bytes"));
    }
}
