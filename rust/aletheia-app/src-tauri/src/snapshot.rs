//! Desktop sample identity stays with the broker. Windows analysis receives
//! only those pinned bytes and never receives the sample's filesystem path.

use crate::job_cancellation::JobCancellation;
use crate::project::SampleChecks;
use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::analysis::DisasmView;
use aletheia_core::debug_types::PublicSymbols;
use aletheia_core::decompile::{DecompileReport, Renderer};
use aletheia_core::detect::Verdict;
use aletheia_core::engines::EngineSection;
use aletheia_core::fingerprints;
use aletheia_core::ir::simplify;
use aletheia_core::pe::function_catalog::FunctionCatalog;
use aletheia_core::pe::metadata;
use aletheia_core::pe::{PeInfo, X64FunctionTable};
use aletheia_core::{cancellation::Cancellation, fixture_vm, image, recovered};
use aletheia_core::{strings, triage};
use serde::{Deserialize, Serialize};

const MAX_BYTE_WINDOW: usize = 128;
// Keep the entire JSON section below the static-worker response limit, even
// when retained literals use the maximum stored string length.
const WORKBENCH_STRING_ITEMS: usize = 512;

#[derive(Clone, Copy, Default)]
pub(crate) struct DecompileOptions {
    pub(crate) simplify_predicates: bool,
    pub(crate) c_preview: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Metadata {
    pub pe: PeInfo,
    pub verdict: Verdict,
    pub x64_function_table: X64FunctionTable,
    pub function_catalog: FunctionCatalog,
    #[serde(default)]
    pub yara_rules_available: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovered: Option<recovered::Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_vm: Option<fixture_vm::Metadata>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub portable: Option<PortableMetadata>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableMetadata {
    pub format: image::Format,
    pub images: Vec<PortableImage>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortableImage {
    pub architecture: image::Architecture,
    machine: u32,
    machine_subtype: Option<u32>,
    kind: image::Kind,
    address_bits: u8,
    byte_order: image::ByteOrder,
    entry: Option<String>,
    file_offset: String,
    file_size: String,
    segments: Vec<PortableSegment>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PortableSegment {
    index: usize,
    name: Option<String>,
    address: String,
    memory_size: String,
    backed_address: String,
    file_offset: String,
    file_size: String,
    permissions: String,
}

impl From<&image::Image> for PortableImage {
    fn from(image: &image::Image) -> Self {
        // Hex strings preserve the complete address and size through JS IPC.
        let hex = |value| format!("{value:#x}");
        Self {
            architecture: image.architecture(),
            machine: image.machine(),
            machine_subtype: image.machine_subtype(),
            kind: image.kind(),
            address_bits: image.address_bits(),
            byte_order: image.byte_order(),
            entry: image.entry().map(hex),
            file_offset: hex(image.file_span().offset),
            file_size: hex(image.file_span().length),
            segments: image
                .segments()
                .iter()
                .map(|segment| {
                    let permissions = [
                        if segment.readable { 'r' } else { '-' },
                        if segment.writable { 'w' } else { '-' },
                        if segment.executable { 'x' } else { '-' },
                    ]
                    .into_iter()
                    .collect();
                    PortableSegment {
                        index: segment.index,
                        name: segment.name.clone(),
                        address: hex(segment.virtual_address),
                        memory_size: hex(segment.memory_size),
                        backed_address: hex(segment.backed_address),
                        file_offset: hex(segment.file.offset),
                        file_size: hex(segment.file.length),
                        permissions,
                    }
                })
                .collect(),
        }
    }
}

pub(crate) enum Input {
    Pe(AnalysisSnapshot),
    Recovered(recovered::Snapshot),
    FixtureVm(Vec<u8>, fixture_vm::Metadata),
}

impl Input {
    pub(crate) fn function_fingerprints(
        &self,
        rvas: &[u32],
        cancel: Cancellation<'_>,
    ) -> Result<fingerprints::Index, String> {
        match self {
            Self::Pe(snapshot) => {
                fingerprints::index(snapshot, rvas, cancel).map_err(|error| error.to_string())
            }
            _ => Err("Function fingerprints require an original Windows x64 PE.".into()),
        }
    }

    pub(crate) fn from_bytes(raw: Vec<u8>, cancel: Cancellation<'_>) -> Result<Self, String> {
        if recovered::is_artifact(&raw) {
            recovered::Snapshot::from_bytes(raw, cancel)
                .map(Self::Recovered)
                .map_err(|error| error.to_string())
        } else if fixture_vm::is_artifact(&raw) {
            cancel.check().map_err(|error| error.to_string())?;
            let metadata = fixture_vm::Program::parse(&raw)
                .map_err(|error| error.to_string())?
                .metadata();
            Ok(Self::FixtureVm(raw, metadata))
        } else {
            AnalysisSnapshot::from_bytes_cancellable(raw, cancel)
                .map(Self::Pe)
                .map_err(|error| error.to_string())
        }
    }

    pub(crate) fn metadata(&self) -> Metadata {
        match self {
            Self::Pe(snapshot) => Metadata {
                pe: snapshot.pe.clone(),
                verdict: snapshot.verdict.clone(),
                x64_function_table: snapshot.x64_function_table.clone(),
                function_catalog: snapshot.function_catalog.clone(),
                yara_rules_available: triage::yara::AVAILABLE && snapshot.pe.ok,
                recovered: None,
                fixture_vm: None,
                portable: match snapshot.portable_images() {
                    Ok(Some(images)) => Some(PortableMetadata {
                        format: images.format(),
                        images: images.images().iter().map(PortableImage::from).collect(),
                        error: None,
                    }),
                    Ok(None) => None,
                    Err(error) => Some(PortableMetadata {
                        format: snapshot.format(),
                        images: Vec::new(),
                        error: Some(error.to_string()),
                    }),
                },
            },
            Self::Recovered(_) | Self::FixtureVm(_, _) => {
                let no_pe = AnalysisSnapshot::from_bytes(Vec::new());
                Metadata {
                    pe: no_pe.pe,
                    verdict: no_pe.verdict,
                    x64_function_table: no_pe.x64_function_table,
                    function_catalog: no_pe.function_catalog,
                    yara_rules_available: false,
                    recovered: match self {
                        Self::Recovered(snapshot) => Some(snapshot.metadata().clone()),
                        _ => None,
                    },
                    fixture_vm: match self {
                        Self::FixtureVm(_, metadata) => Some(*metadata),
                        _ => None,
                    },
                    portable: None,
                }
            }
        }
    }

    pub(crate) fn pe_metadata(&self, cancel: Cancellation<'_>) -> Result<metadata::Report, String> {
        match self {
            Self::Pe(snapshot) => snapshot
                .pe_metadata(cancel)
                .map_err(|error| error.to_string()),
            _ => Err("PE metadata requires a PE sample.".into()),
        }
    }

    pub(crate) fn pe_triage(&self, cancel: Cancellation<'_>) -> Result<triage::Report, String> {
        match self {
            Self::Pe(snapshot) if snapshot.pe.ok => snapshot
                .pe_triage(cancel)
                .map_err(|error| error.to_string()),
            _ => Err("PE triage requires a valid PE sample.".into()),
        }
    }

    pub(crate) fn image_strings(&self, cancel: Cancellation<'_>) -> EngineSection<strings::Report> {
        match self {
            Self::Pe(snapshot) => strings::engine::analyze(
                snapshot,
                &strings::engine::Request {
                    max_items: WORKBENCH_STRING_ITEMS,
                },
                cancel,
            ),
            _ => strings::engine::unsupported_input(),
        }
    }

    pub(crate) fn yara_rules(
        &self,
        source: &str,
        cancel: Cancellation<'_>,
    ) -> Result<triage::yara::Report, String> {
        match self {
            Self::Pe(snapshot) => snapshot
                .yara_rules(source, cancel)
                .map_err(|error| error.to_string()),
            _ => Err("YARA-X rules require a valid PE sample.".into()),
        }
    }

    pub(crate) fn import_capa_report(
        &self,
        report: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<triage::capa::Report, String> {
        match self {
            Self::Pe(snapshot) => triage::capa::import_report(snapshot, report, cancel)
                .map_err(|error| error.to_string()),
            _ => Err("capa reports require the original PE sample.".into()),
        }
    }

    pub(crate) fn drcov(
        &self,
        addr: u64,
        module_id: u16,
        log: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<crate::coverage::Report, String> {
        let Self::Pe(snapshot) = self else {
            return Err("DynamoRIO coverage requires the original Windows PE.".into());
        };
        snapshot
            .disassemble_with_drcov(
                addr,
                crate::coverage::FUNCTION_BUDGET,
                log,
                module_id,
                cancel,
            )
            .map(Into::into)
    }

    pub(crate) fn library_functions(
        &self,
        cancel: Cancellation<'_>,
    ) -> Result<aletheia_core::library_functions::Report, String> {
        match self {
            Self::Pe(snapshot) if snapshot.pe.ok => snapshot
                .library_functions(cancel)
                .map_err(|error| error.to_string()),
            _ => Err("Library function identification requires an original PE sample.".into()),
        }
    }

    pub(crate) fn pdb_symbols(
        &self,
        pdb: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<PublicSymbols, String> {
        match self {
            Self::Pe(snapshot) if snapshot.pe.ok => snapshot
                .pdb_public_symbols(pdb, cancel)
                .map_err(|error| error.to_string()),
            _ => Err("Public PDB symbols require an original PE sample.".into()),
        }
    }

    pub(crate) fn pdb_types(
        &self,
        addr: u64,
        pdb: &[u8],
        cancel: Cancellation<'_>,
    ) -> Result<crate::pdb_types::TypeReport, String> {
        let Self::Pe(snapshot) = self else {
            return Err("PDB type layouts require an original Windows x64 PE.".into());
        };
        let mut report = snapshot
            .debug_types_cancellable(addr, pdb, cancel)
            .map_err(|error| error.to_string())?;
        let mut warnings = Vec::new();
        if report.arguments.iter().any(|argument| {
            argument.by_pointer && argument.layout.complete && argument.layout.kind != "union"
        }) {
            match snapshot.analyze_ir_cancellable(addr, 400, cancel) {
                Ok(analysis) => report.corroborate(&analysis.frame),
                Err(aletheia_core::analysis::AnalysisError::Cancelled(error)) => {
                    return Err(error.to_string());
                }
                Err(error) => warnings.push(format!(
                    "Could not check the declared fields against code: {error}"
                )),
            }
        }
        cancel.check().map_err(|error| error.to_string())?;
        Ok(crate::pdb_types::TypeReport::from_core(report, warnings))
    }

    pub(crate) fn disassemble(
        &self,
        addr: u64,
        count: u32,
        follow_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<DisasmView, String> {
        match self {
            Self::Pe(snapshot) => snapshot
                .disassemble_cancellable(addr, count, follow_calls, cancel)
                .map_err(|error| error.to_string()),
            Self::Recovered(snapshot) => snapshot
                .disassemble(addr, count, follow_calls, cancel)
                .map_err(|error| error.to_string()),
            Self::FixtureVm(raw, _) => fixture_program(raw, addr)?
                .disassemble(cancel)
                .map_err(|error| error.to_string()),
        }
    }

    pub(crate) fn arm64(
        &self,
        addr: u64,
        count: u32,
        cancel: Cancellation<'_>,
    ) -> Result<crate::arm64_pane::Report, String> {
        let Self::Pe(snapshot) = self else {
            return Err("ARM64 instruction analysis requires an original PE.".into());
        };
        let analysis = snapshot
            .analyze_arm64(addr, count, false, cancel)
            .map_err(|error| error.to_string())?;
        crate::arm64_pane::Report::from_analysis(analysis)
    }

    pub(crate) fn decompile(
        &self,
        addr: u64,
        count: u32,
        options: DecompileOptions,
        pdb: Option<&[u8]>,
        cancel: Cancellation<'_>,
    ) -> Result<DecompileReport, String> {
        let DecompileOptions {
            simplify_predicates,
            c_preview,
        } = options;
        let simplification = simplify::Options {
            predicates: simplify_predicates,
            dispatchers: simplify_predicates,
            mba: simplify_predicates,
            strings: simplify_predicates,
        };
        if c_preview || pdb.is_some() {
            let Self::Pe(snapshot) = self else {
                let message = if pdb.is_some() {
                    "PDB pseudocode requires an original native Windows x64 PE."
                } else {
                    "The C preview requires an original native Windows x64 PE."
                };
                return Err(message.into());
            };
            let mut report = if let Some(pdb) = pdb {
                snapshot
                    .decompile_with_pdb(
                        addr,
                        count,
                        simplification,
                        c_preview.then_some(Renderer::C),
                        pdb,
                        cancel,
                    )
                    .map_err(|error| error.to_string())?
            } else {
                snapshot
                    .decompile_c_preview(addr, count, simplification, cancel)
                    .map_err(|error| error.to_string())?
            };
            // The pane uses source locations to navigate instructions.
            report.decompiled.ast = None;
            report.decompiled.tokens.clear();
            return Ok(report);
        }
        let decompiled = match self {
            Self::Pe(snapshot) => snapshot
                .decompile_with_simplifications(addr, count, simplification, cancel)
                .map_err(|error| error.to_string()),
            _ if simplify_predicates => {
                Err("Pseudocode simplification requires a native Windows x64 PE.".into())
            }
            Self::Recovered(snapshot) => snapshot
                .decompile(addr, count, cancel)
                .map_err(|error| error.to_string()),
            Self::FixtureVm(raw, _) => fixture_program(raw, addr)?
                .analyze(cancel)
                .map(|analysis| analysis.decompiled)
                .map_err(|error| error.to_string()),
        }?;
        Ok(decompiled.into())
    }

    pub(crate) fn validate_project(
        &self,
        checks: SampleChecks,
        cancel: Cancellation<'_>,
    ) -> Result<(), String> {
        match self {
            Self::Pe(snapshot) => checks.validate(snapshot, cancel),
            Self::Recovered(_) | Self::FixtureVm(_, _) => {
                Err("PE projects require an original PE sample.".into())
            }
        }
    }
}

fn fixture_program(raw: &[u8], entry: u64) -> Result<fixture_vm::Program<'_>, String> {
    if entry != 0 {
        return Err("The fixture VM has one function at bytecode offset zero.".into());
    }
    fixture_vm::Program::parse(raw).map_err(|error| error.to_string())
}

impl Metadata {
    fn validate_display(&self) -> Result<(), String> {
        if let Some(recovered) = &self.recovered {
            let exact = crate::MAX_JS_INTEGER;
            let manifest = &recovered.manifest;
            if manifest.mappings.iter().any(|mapping| {
                mapping
                    .base_va
                    .checked_add(mapping.memory_size)
                    .is_none_or(|end| end > exact)
            }) || manifest
                .capture
                .as_ref()
                .and_then(|capture| capture.observed_entry_va)
                .is_some_and(|entry| entry > exact)
                || manifest
                    .imports
                    .entries
                    .iter()
                    .any(|import| import.target_va.is_some_and(|target| target > exact))
                || manifest
                    .imports
                    .reconstruction
                    .as_ref()
                    .is_some_and(|request| {
                        request.modules.iter().any(|module| {
                            module
                                .base_va
                                .checked_add(u64::from(module.image_size))
                                .is_none_or(|end| end > exact)
                        })
                    })
            {
                return Err("recovered addresses exceed the exact JavaScript integer range; use the static CLI".into());
            }
            Ok(())
        } else if self.fixture_vm.is_some() || self.portable.is_some() {
            Ok(())
        } else {
            crate::ensure_display_addresses(&self.pe)
        }
    }
}

pub(crate) struct Snapshot {
    #[cfg(all(windows, not(test)))]
    raw: Vec<u8>,
    #[cfg(all(windows, not(test)))]
    metadata: Metadata,
    #[cfg(any(not(windows), test))]
    local: Input,
}

impl Snapshot {
    pub(crate) fn from_bytes(
        raw: Vec<u8>,
        cancel: Option<&JobCancellation>,
    ) -> Result<Self, String> {
        #[cfg(all(windows, not(test)))]
        {
            let metadata = crate::static_worker::analyze(&current_exe()?, &raw, cancel)?;
            Ok(Self { raw, metadata })
        }
        #[cfg(any(not(windows), test))]
        {
            Ok(Self {
                local: crate::job_cancellation::with_local(cancel, |cancel| {
                    Input::from_bytes(raw, cancel)
                })?,
            })
        }
    }

    pub(crate) fn metadata(&self) -> Metadata {
        #[cfg(all(windows, not(test)))]
        {
            self.metadata.clone()
        }
        #[cfg(any(not(windows), test))]
        {
            self.local.metadata()
        }
    }

    pub(crate) fn validate_display(&self) -> Result<(), String> {
        #[cfg(all(windows, not(test)))]
        {
            self.metadata.validate_display()
        }
        #[cfg(any(not(windows), test))]
        {
            self.local.metadata().validate_display()
        }
    }

    #[cfg(windows)]
    pub(crate) fn is_static_artifact(&self) -> bool {
        #[cfg(not(test))]
        {
            self.metadata.recovered.is_some()
                || self.metadata.fixture_vm.is_some()
                || self.metadata.portable.is_some()
        }
        #[cfg(test)]
        {
            match &self.local {
                Input::Pe(snapshot) => snapshot
                    .portable_images()
                    .map_or(true, |images| images.is_some()),
                Input::Recovered(_) | Input::FixtureVm(_, _) => true,
            }
        }
    }

    pub(crate) fn byte_len(&self) -> usize {
        #[cfg(all(windows, not(test)))]
        {
            self.raw.len()
        }
        #[cfg(any(not(windows), test))]
        {
            match &self.local {
                Input::Pe(snapshot) => snapshot.byte_len(),
                Input::Recovered(snapshot) => snapshot.byte_len(),
                Input::FixtureVm(raw, _) => raw.len(),
            }
        }
    }

    pub(crate) fn matches_bytes(&self, bytes: &[u8]) -> bool {
        #[cfg(all(windows, not(test)))]
        {
            self.raw == bytes
        }
        #[cfg(any(not(windows), test))]
        {
            match &self.local {
                Input::Pe(snapshot) => snapshot.matches_bytes(bytes),
                Input::Recovered(snapshot) => snapshot.matches_bytes(bytes),
                Input::FixtureVm(raw, _) => raw == bytes,
            }
        }
    }

    pub(crate) fn pe_metadata(
        &self,
        cancel: Option<&JobCancellation>,
    ) -> Result<metadata::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::pe_metadata(&current_exe()?, &self.raw, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| self.local.pe_metadata(cancel))
        }
    }

    pub(crate) fn pe_triage(
        &self,
        cancel: Option<&JobCancellation>,
    ) -> Result<triage::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::pe_triage(&current_exe()?, &self.raw, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| self.local.pe_triage(cancel))
        }
    }

    pub(crate) fn image_strings(
        &self,
        cancel: Option<&JobCancellation>,
    ) -> Result<EngineSection<strings::Report>, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::image_strings(&current_exe()?, &self.raw, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                Ok(self.local.image_strings(cancel))
            })
        }
    }

    pub(crate) fn yara_rules(
        &self,
        source: String,
        cancel: Option<&JobCancellation>,
    ) -> Result<triage::yara::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::yara_rules(&current_exe()?, &self.raw, source, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.yara_rules(&source, cancel)
            })
        }
    }

    pub(crate) fn import_capa_report(
        &self,
        report: &[u8],
        cancel: Option<&JobCancellation>,
    ) -> Result<triage::capa::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::import_capa_report(&current_exe()?, &self.raw, report, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.import_capa_report(report, cancel)
            })
        }
    }

    pub(crate) fn drcov(
        &self,
        addr: u64,
        module_id: u16,
        log: &[u8],
        cancel: Option<&JobCancellation>,
    ) -> Result<crate::coverage::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::drcov(&current_exe()?, &self.raw, addr, module_id, log, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.drcov(addr, module_id, log, cancel)
            })
        }
    }

    pub(crate) fn pdb_symbols(
        &self,
        pdb: &[u8],
        cancel: Option<&JobCancellation>,
    ) -> Result<PublicSymbols, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::pdb_symbols(&current_exe()?, &self.raw, pdb, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.pdb_symbols(pdb, cancel)
            })
        }
    }

    pub(crate) fn pdb_types(
        &self,
        addr: u64,
        pdb: &[u8],
        cancel: Option<&JobCancellation>,
    ) -> Result<crate::pdb_types::TypeReport, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::pdb_types(&current_exe()?, &self.raw, pdb, addr, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.pdb_types(addr, pdb, cancel)
            })
        }
    }

    pub(crate) fn library_functions(
        &self,
        cancel: Option<&JobCancellation>,
    ) -> Result<aletheia_core::library_functions::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::library_functions(&current_exe()?, &self.raw, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.library_functions(cancel)
            })
        }
    }

    pub(crate) fn function_fingerprints(
        &self,
        rvas: Vec<u32>,
        cancel: Option<&JobCancellation>,
    ) -> Result<fingerprints::Index, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::function_fingerprints(&current_exe()?, &self.raw, rvas, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.function_fingerprints(&rvas, cancel)
            })
        }
    }

    pub(crate) fn byte_window(&self, offset: usize, count: usize) -> Result<Vec<u8>, String> {
        let end = offset
            .checked_add(count)
            .filter(|_| (1..=MAX_BYTE_WINDOW).contains(&count))
            .ok_or_else(|| format!("A byte window must contain 1 to {MAX_BYTE_WINDOW} bytes."))?;
        #[cfg(all(windows, not(test)))]
        let bytes = {
            if self.metadata.fixture_vm.is_some() {
                return Err("PE byte windows require a PE sample.".into());
            }
            let range = offset..end;
            self.raw.get(range.clone()).filter(|_| {
                self.metadata
                    .recovered
                    .as_ref()
                    .is_none_or(|recovered| recovered.contains_captured_file_range(&range))
            })
        };
        #[cfg(any(not(windows), test))]
        let bytes = match &self.local {
            Input::Pe(snapshot) => snapshot.file_bytes(offset..end),
            Input::Recovered(snapshot) => snapshot.captured_file_bytes(offset..end),
            Input::FixtureVm(_, _) => {
                return Err("PE byte windows require a PE sample.".into());
            }
        };
        bytes
            .map(<[u8]>::to_vec)
            .ok_or_else(|| "The byte window is outside the pinned sample.".into())
    }

    pub(crate) fn disassemble(
        &self,
        addr: u64,
        count: u32,
        function_scope: bool,
        cancel: Option<&JobCancellation>,
    ) -> Result<DisasmView, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::disassemble(
                &current_exe()?,
                &self.raw,
                addr,
                count,
                function_scope,
                cancel,
            )
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.disassemble(addr, count, !function_scope, cancel)
            })
        }
    }

    pub(crate) fn decompile(
        &self,
        addr: u64,
        count: u32,
        options: DecompileOptions,
        pdb: Option<&[u8]>,
        cancel: Option<&JobCancellation>,
    ) -> Result<DecompileReport, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::decompile_report(
                &current_exe()?,
                &self.raw,
                addr,
                count,
                options,
                pdb,
                cancel,
            )
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.decompile(addr, count, options, pdb, cancel)
            })
        }
    }

    pub(crate) fn arm64(
        &self,
        addr: u64,
        count: u32,
        cancel: Option<&JobCancellation>,
    ) -> Result<crate::arm64_pane::Report, String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::arm64(&current_exe()?, &self.raw, addr, count, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.arm64(addr, count, cancel)
            })
        }
    }

    pub(crate) fn validate_project(
        &self,
        checks: SampleChecks,
        cancel: Option<&JobCancellation>,
    ) -> Result<(), String> {
        #[cfg(all(windows, not(test)))]
        {
            crate::static_worker::validate_project(&current_exe()?, &self.raw, checks, cancel)
        }
        #[cfg(any(not(windows), test))]
        {
            crate::job_cancellation::with_local(cancel, |cancel| {
                self.local.validate_project(checks, cancel)
            })
        }
    }
}

#[cfg(all(windows, not(test)))]
fn current_exe() -> Result<std::path::PathBuf, String> {
    std::env::current_exe()
        .map_err(|error| format!("could not locate the analysis worker executable: {error}"))
}

pub(crate) fn inspect_pe(raw: &[u8], cancel: Option<&JobCancellation>) -> Result<PeInfo, String> {
    #[cfg(all(windows, not(test)))]
    {
        crate::static_worker::parse_pe(&current_exe()?, raw, cancel)
    }
    #[cfg(any(not(windows), test))]
    {
        crate::job_cancellation::with_local(cancel, |cancel| {
            aletheia_core::pe::parse_bytes_cancellable(raw, cancel)
        })
        .map_err(|error| error.to_string())
    }
}
