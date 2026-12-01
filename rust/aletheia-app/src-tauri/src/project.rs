use crate::job_cancellation::JobCancellation;
use crate::snapshot::Snapshot;
use crate::workspace::Session;
use aletheia_core::project::MAX_PROJECT_BYTES;
pub(crate) use aletheia_core::project::{is_identifier, valid_signature, SampleChecks};
pub use aletheia_core::project::{
    Bookmark, CallReference, FunctionComment, FunctionName, FunctionSignature, FunctionVisit,
    Project, RecoveredArtifact, SignatureParameter,
};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn validate_sample_path(path: &Path) -> Result<(), String> {
    crate::file_access::validate_local_path(path)
}

pub fn from_session(
    session: &Session,
    function_names: Vec<FunctionName>,
    function_comments: Vec<FunctionComment>,
    function_signatures: Vec<FunctionSignature>,
    call_references: Vec<CallReference>,
    function_visits: Vec<FunctionVisit>,
    bookmarks: Vec<Bookmark>,
) -> Result<Project, String> {
    let mut project = Project::new(
        session.canonical_path.to_string_lossy().into_owned(),
        session.sample_sha256.clone(),
    );
    project.function_names = function_names;
    project.function_comments = function_comments;
    project.function_signatures = function_signatures;
    project.call_references = call_references;
    project.function_visits = function_visits;
    project.bookmarks = bookmarks;
    project.validate()?;
    validate_sample_path(Path::new(&project.sample_path))?;
    validate_sample(&project, &session.snapshot, None)?;
    Ok(project)
}

pub fn set_recovered_artifacts(
    project: &mut Project,
    artifacts: Vec<RecoveredArtifact>,
) -> Result<(), String> {
    aletheia_core::project::validate_recovered_artifacts(&artifacts)?;
    validate_artifact_paths(&artifacts)?;
    project.recovered_artifacts = artifacts;
    Ok(())
}

pub fn validate_sample(
    project: &Project,
    snapshot: &Snapshot,
    cancel: Option<&JobCancellation>,
) -> Result<(), String> {
    snapshot.validate_project(project.sample_checks(), cancel)
}

fn validate_artifact_paths(artifacts: &[RecoveredArtifact]) -> Result<(), String> {
    for (index, artifact) in artifacts.iter().enumerate() {
        validate_sample_path(Path::new(&artifact.path))?;
        if artifacts[..index].iter().any(|other| {
            crate::file_access::same_path(Path::new(&other.path), Path::new(&artifact.path))
        }) {
            return Err("A project contains duplicate recovered artifact paths.".into());
        }
    }
    Ok(())
}

fn check_extension(path: &Path) -> Result<(), String> {
    if path
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("aletheia"))
    {
        Ok(())
    } else {
        Err("Choose an .aletheia project file.".into())
    }
}

fn validate_project_paths(project: Project) -> Result<Project, String> {
    validate_sample_path(Path::new(&project.sample_path))?;
    validate_artifact_paths(&project.recovered_artifacts)?;
    Ok(project)
}

pub fn read(path: &Path) -> Result<Project, String> {
    check_extension(path)?;
    let (_, file) = crate::file_access::reopen_selected_file(path)?;
    validate_project_paths(Project::from_file(file)?)
}

#[cfg(test)]
fn parse_project(bytes: &[u8]) -> Result<Project, String> {
    validate_project_paths(Project::from_bytes(bytes)?)
}

pub fn save(path: &Path, project: &Project) -> Result<(), String> {
    check_extension(path)?;
    let replace = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => {
            let existing = read(path)
                .map_err(|_| "The destination is not a valid Aletheia project.".to_owned())?;
            if existing.sample_sha256 != project.sample_sha256 {
                return Err("The destination is a project for different sample bytes. Choose another file name.".into());
            }
            true
        }
        Ok(_) => return Err("The project destination must be a regular file.".into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.to_string()),
    };
    let mut bytes = serde_json::to_vec_pretty(project).map_err(|error| error.to_string())?;
    bytes.push(b'\n');
    if bytes.len() as u64 > MAX_PROJECT_BYTES {
        return Err("Project exceeds 3 MiB.".into());
    }
    let parent = path
        .parent()
        .ok_or("Project destination must have a parent directory.")?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(".aletheia-{}-{stamp}.tmp", std::process::id()));
    let mut file = File::create_new(&temporary).map_err(|error| error.to_string())?;
    let written = file.write_all(&bytes).and_then(|()| file.sync_all());
    drop(file);
    let result = written.and_then(|()| {
        if replace {
            fs::rename(&temporary, path)
        } else {
            crate::file_access::publish_new(&temporary, path)
        }
    });
    if result.is_err() || (!cfg!(windows) && !replace) {
        let _ = fs::remove_file(temporary);
    }
    result.map_err(|error| format!("Could not save project: {error}"))
}

#[cfg(test)]
#[path = "../../../test-support/mutations.rs"]
mod mutations;

#[cfg(test)]
mod tests {
    use super::*;
    use aletheia_core::project::{FORMAT, SCHEMA_VERSION};
    use serde_json::{json, Value};
    use std::time::Instant;

    #[test]
    fn bounded_native_project_mutation_corpus() {
        let started = Instant::now();
        let path = if cfg!(windows) {
            r"C:\fixture\probe.exe"
        } else {
            "/fixture/probe.exe"
        };
        let legacy = json!({
            "format": FORMAT, "schema_version": SCHEMA_VERSION,
            "sample_path": path, "sample_sha256": "a".repeat(64),
            "function_names": [{ "rva": 4096, "name": "probe" }],
        });
        let mut annotated = legacy.clone();
        annotated["function_comments"] = json!([{ "rva": 4096, "text": "Notes: café" }]);
        annotated["function_signatures"] = json!([{
            "rva": 4096, "return_type": "int32_t",
            "parameters": [{ "name": "count", "ty": "uint32_t" }]
        }]);
        annotated["call_references"] = json!([{
            "site_rva": 4096, "target_rva": 4112, "context_rva": 4096
        }]);
        annotated["function_visits"] = json!([{ "rva": 4096, "partial": false }]);

        let mut accepted = 0;
        let mut rejected = 0;
        for (index, seed) in [legacy, annotated.clone()].into_iter().enumerate() {
            let seed = serde_json::to_vec_pretty(&seed).unwrap();
            assert!(parse_project(&seed).is_ok(), "seed {index}");
            for (case, bytes) in
                mutations::byte_mutations(&seed, 512, 0x2447 + index as u64).enumerate()
            {
                match parse_project(&bytes) {
                    Ok(parsed) => {
                        let encoded = serde_json::to_vec(&parsed).unwrap();
                        assert_eq!(
                            parse_project(&encoded),
                            Ok(parsed),
                            "seed {index}, case {case}"
                        );
                        accepted += 1;
                    }
                    Err(_) => rejected += 1,
                }
            }
        }
        assert!(accepted > 0 && rejected > 0);

        let limits = [
            ("/schema_version", json!(u32::MAX)),
            ("/sample_path", json!("relative.exe")),
            ("/sample_sha256", json!("A".repeat(64))),
            ("/function_names/0/rva", json!(u64::MAX)),
            ("/function_comments/0/text", json!("é".repeat(513))),
            ("/function_signatures/0/parameters/0/ty", json!("void")),
            ("/call_references/0/site_rva", json!(-1)),
            ("/function_visits/0/partial", json!(1)),
        ];
        for (pointer, value) in &limits {
            let mut changed: Value = annotated.clone();
            *changed.pointer_mut(pointer).unwrap() = value.clone();
            assert!(
                parse_project(&serde_json::to_vec(&changed).unwrap()).is_err(),
                "{pointer}"
            );
        }
        let bytes = vec![b' '; MAX_PROJECT_BYTES as usize + 1];
        assert!(parse_project(&bytes)
            .unwrap_err()
            .contains("exceeded 3 MiB"));
        eprintln!("{} native project mutations ({accepted} accepted, {rejected} rejected), eight field bounds, and the byte cap checked in {:?}", accepted + rejected, started.elapsed());
    }
}
