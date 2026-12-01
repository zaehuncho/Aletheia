//! Typed report assembly shared by the single-file and batch commands.
//!
//! This is the seam for scripting and language bindings: build a [`Request`],
//! call [`analyze_path`] or [`analyze_bytes`], and serialize the [`Report`].
//! Nothing here parses command-line text or writes output.

use crate::engines::{
    DECOMPILER_SCHEMA, EngineCompleteness, EngineDiagnostic, EngineId, EngineSection,
};
use crate::{
    analysis, cancellation::Cancellation, debug_types, decompile, detect, fixture_vm, ir, pe,
    recovered,
};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

use super::publish::read_bounded;

/// Version of the single-file report envelope.
pub const SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_INSTRUCTION_COUNT: u32 = 1000;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DrcovInput {
    pub(crate) path: PathBuf,
    pub(crate) module_id: u16,
}

/// Which report a request produces. The PE modes skip code traversal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportMode {
    Code,
    Java,
    PeMetadata,
    PeTriage,
    LibraryFunctions,
    LiftCoverage,
    PdbSymbols(PathBuf),
}

impl ReportMode {
    fn stage(&self) -> &'static str {
        match self {
            ReportMode::Code => "code",
            ReportMode::Java => "java",
            ReportMode::PeMetadata => "pe_metadata",
            ReportMode::PeTriage => "pe_triage",
            ReportMode::LibraryFunctions => "library_functions",
            ReportMode::LiftCoverage => "lift_coverage",
            ReportMode::PdbSymbols(_) => "pdb_symbols",
        }
    }

    /// Stable name used when a batch report echoes its options.
    pub(crate) fn name(&self) -> &'static str {
        self.stage()
    }
}

/// Analysis options for one input. They carry no input or output location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Instruction budget. The engine clamps it to its supported range.
    pub count: u32,
    /// RVA or VA of the function to inspect; zero selects the recorded entry.
    pub address: u64,
    pub ir: bool,
    /// Opt in to native Win64 Evidence pseudocode and its AST.
    pub ast: bool,
    /// Try the C dialect and report any refusal with the resulting dialect.
    pub c_preview: bool,
    /// Compare the native AST with the original lift on this many inputs.
    pub validate: Option<u32>,
    pub mode: ReportMode,
    pub simplification: ir::simplify::Options,
    pub strings: Option<crate::strings::engine::Request>,
    /// Local PDB used for the selected procedure's code bounds and debug metadata.
    pub pdb: Option<PathBuf>,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            count: DEFAULT_INSTRUCTION_COUNT,
            address: 0,
            ir: false,
            ast: false,
            c_preview: false,
            validate: None,
            mode: ReportMode::Code,
            simplification: ir::simplify::Options::default(),
            strings: None,
            pdb: None,
        }
    }
}

impl Request {
    pub(crate) fn uses_ast(&self) -> bool {
        self.ast || self.c_preview || self.validate.is_some()
    }

    fn renderer(&self) -> Option<decompile::Renderer> {
        if self.c_preview {
            Some(decompile::Renderer::C)
        } else {
            self.uses_ast().then_some(decompile::Renderer::Ast)
        }
    }
}

#[derive(Debug, Serialize)]
pub struct StageError {
    pub stage: &'static str,
    pub message: String,
}

/// Payloads of optional engine sections. The map key identifies the payload.
#[derive(Serialize)]
#[serde(untagged)]
pub enum EngineValue {
    Strings(crate::strings::Report),
    Decompiler(decompile::CPreviewReport),
}

/// The schema-1 single-file report. A stage that did not run or failed is
/// `null` (or omitted, for optional stages) and has an entry in `errors`.
#[derive(Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub path: String,
    pub pe: Option<pe::PeInfo>,
    pub x64_function_table: Option<pe::X64FunctionTable>,
    pub function_catalog: Option<pe::function_catalog::FunctionCatalog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_metadata: Option<pe::metadata::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pe_triage: Option<crate::triage::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_functions: Option<crate::library_functions::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lift_coverage: Option<crate::lift_coverage::Census>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pdb_symbols: Option<debug_types::PublicSymbols>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub java: Option<crate::jvm::JavaReport>,
    pub verdict: Option<detect::Verdict>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovered: Option<recovered::Metadata>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixture_vm: Option<fixture_vm::Evidence>,
    pub disassembly: Option<analysis::DisasmView>,
    pub decompiled: Option<decompile::DecompiledFunction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub validation: Option<decompile::eval::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ir: Option<ir::Function>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub win64_frame: Option<ir::frame::Analysis>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debug_types: Option<debug_types::Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drcov: Option<analysis::drcov::Overlay>,
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub engines: std::collections::BTreeMap<
        crate::engines::EngineId,
        crate::engines::EngineSection<EngineValue>,
    >,
    pub errors: Vec<StageError>,
}

impl Report {
    fn empty(path: String) -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            path,
            pe: None,
            x64_function_table: None,
            function_catalog: None,
            pe_metadata: None,
            pe_triage: None,
            library_functions: None,
            lift_coverage: None,
            pdb_symbols: None,
            java: None,
            verdict: None,
            recovered: None,
            fixture_vm: None,
            disassembly: None,
            decompiled: None,
            validation: None,
            ir: None,
            win64_frame: None,
            debug_types: None,
            drcov: None,
            engines: std::collections::BTreeMap::new(),
            errors: Vec::new(),
        }
    }

    /// A report for an input whose bytes could not be read.
    pub fn read_failure(path: String, message: String) -> Self {
        let mut report = Self::empty(path);
        report.errors.push(StageError {
            stage: "read",
            message,
        });
        report
    }

    fn record_strings(&mut self, section: crate::engines::EngineSection<crate::strings::Report>) {
        if matches!(
            section.completeness,
            EngineCompleteness::Unsupported | EngineCompleteness::Failed
        ) {
            self.errors.push(StageError {
                stage: EngineId::Strings.name(),
                message: section.diagnostics.first().map_or_else(
                    || "Image strings analysis did not complete.".into(),
                    |d| d.message.clone(),
                ),
            });
        }
        self.engines
            .insert(EngineId::Strings, section.map(EngineValue::Strings));
    }

    fn record_c_error(&mut self, message: String, unsupported: bool) {
        let (completeness, code) = if unsupported {
            (
                EngineCompleteness::Unsupported,
                "decompiler.input.unsupported",
            )
        } else {
            (EngineCompleteness::Failed, "decompiler.analysis.failed")
        };
        self.engines.insert(
            EngineId::Decompiler,
            EngineSection {
                schema: DECOMPILER_SCHEMA,
                completeness,
                budget_used: Vec::new(),
                diagnostics: vec![EngineDiagnostic {
                    code: code.into(),
                    message: message.clone(),
                }],
                value: None,
            },
        );
        self.errors.push(StageError {
            stage: EngineId::Decompiler.name(),
            message,
        });
    }

    /// Stages whose results are usable but incomplete.
    pub fn limited_stages(&self) -> Vec<&'static str> {
        let mut stages = Vec::new();
        if self
            .disassembly
            .as_ref()
            .is_some_and(|view| !view.diagnostics.complete)
        {
            stages.push("disassembly");
        }
        if self
            .lift_coverage
            .as_ref()
            .is_some_and(|census| !census.complete)
        {
            stages.push("lift_coverage");
        }
        stages.extend(self.engines.iter().filter_map(|(&id, section)| {
            (section.completeness == crate::engines::EngineCompleteness::Partial)
                .then_some(id.name())
        }));
        stages
    }
}

/// Resolve `path`, read it within the engine's input limit, and analyze it.
/// Links are followed: the caller named this input explicitly.
pub fn analyze_path(path: &Path, request: &Request) -> Report {
    analyze_path_with_coverage(path, request, None)
}

pub(crate) fn analyze_path_with_coverage(
    path: &Path,
    request: &Request,
    drcov: Option<&DrcovInput>,
) -> Report {
    let canonical = fs::canonicalize(path);
    let shown = canonical
        .as_deref()
        .unwrap_or(path)
        .to_string_lossy()
        .into_owned();
    match canonical.and_then(|path| read_bounded(&path, analysis::MAX_PE_BYTES)) {
        Ok(raw) => analyze(shown, raw, request, drcov),
        Err(error) => Report::read_failure(shown, error.to_string()),
    }
}

/// Analyze bytes the caller already owns. `path` is recorded, never reopened.
pub fn analyze_bytes(path: String, raw: Vec<u8>, request: &Request) -> Report {
    analyze(path, raw, request, None)
}

fn analyze(path: String, raw: Vec<u8>, request: &Request, drcov: Option<&DrcovInput>) -> Report {
    let mut report = Report::empty(path);
    if request.mode == ReportMode::Java {
        match crate::jvm::report(&raw, sha256_hex(&raw)) {
            Ok(java) => report.java = Some(java),
            Err(error) => report.errors.push(StageError {
                stage: "java",
                message: error.to_string(),
            }),
        }
        if let Some(strings) = &request.strings {
            let snapshot = analysis::AnalysisSnapshot::from_bytes(raw);
            report.record_strings(crate::strings::engine::analyze(
                &snapshot,
                strings,
                Cancellation::NEVER,
            ));
        }
        return report;
    }
    let recovered = recovered::is_artifact(&raw);
    let fixture = fixture_vm::is_artifact(&raw);
    if (recovered || fixture) && request.c_preview {
        report.record_c_error(
            "The C preview requires an original native Windows x64 PE.".into(),
            true,
        );
    }
    if (recovered || fixture) && request.strings.is_some() {
        report.record_strings(crate::strings::engine::unsupported_input());
    }
    if request.mode != ReportMode::Code && (recovered || fixture) {
        report.errors.push(StageError {
            stage: request.mode.stage(),
            message: "This report requires an original Windows PE.".into(),
        });
        return report;
    }
    if (recovered || fixture) && request.simplification.enabled() {
        report.errors.push(StageError {
            stage: if request.simplification.strings {
                "string_recovery"
            } else if request.simplification.mba {
                "mba_reduction"
            } else if request.simplification.dispatchers {
                "dispatcher_reduction"
            } else {
                "predicate_reduction"
            },
            message: "Pseudocode simplification requires a native Windows x64 PE.".into(),
        });
    }
    if (recovered || fixture) && request.ast {
        report.errors.push(StageError {
            stage: "ast",
            message: "The Evidence AST currently requires an original native Windows x64 PE."
                .into(),
        });
    }
    if (recovered || fixture) && request.validate.is_some() {
        report.errors.push(StageError {
            stage: "validation",
            message: "AST validation requires an original native Windows x64 PE.".into(),
        });
    }
    if (recovered || fixture) && drcov.is_some() {
        report.errors.push(StageError {
            stage: "drcov",
            message: "drcov overlays require an original Windows x86 or x64 PE.".into(),
        });
    }
    if recovered {
        report_recovered(&mut report, request, raw);
        return report;
    }
    if fixture {
        report_fixture_vm(&mut report, request, &raw);
        return report;
    }
    let snapshot = analysis::AnalysisSnapshot::from_bytes(raw);
    if let Some(strings) = &request.strings {
        report.record_strings(crate::strings::engine::analyze(
            &snapshot,
            strings,
            Cancellation::NEVER,
        ));
    }
    if !snapshot.pe.ok {
        report.errors.push(StageError {
            stage: "pe",
            message: snapshot
                .pe
                .error
                .clone()
                .unwrap_or_else(|| "invalid PE image".into()),
        });
    }
    match &request.mode {
        ReportMode::PeMetadata => {
            report.pe_metadata = Some(
                snapshot
                    .pe_metadata(Cancellation::NEVER)
                    .expect("cancellation is disabled"),
            );
            return pe_summary(report, snapshot);
        }
        ReportMode::PeTriage => {
            report.pe_triage = Some(
                snapshot
                    .pe_triage(Cancellation::NEVER)
                    .expect("cancellation is disabled"),
            );
            return pe_summary(report, snapshot);
        }
        ReportMode::LibraryFunctions => {
            report.library_functions = Some(
                snapshot
                    .library_functions(Cancellation::NEVER)
                    .expect("cancellation is disabled"),
            );
            return pe_summary(report, snapshot);
        }
        ReportMode::LiftCoverage => {
            match crate::lift_coverage::analyze(
                &snapshot,
                crate::disasm::DisassemblyLimits::default(),
                Cancellation::NEVER,
            ) {
                Ok(census) => report.lift_coverage = Some(census),
                Err(error) => report.errors.push(StageError {
                    stage: request.mode.stage(),
                    message: error.to_string(),
                }),
            }
            return pe_summary(report, snapshot);
        }
        ReportMode::PdbSymbols(path) => {
            let symbols = read_bounded(path, debug_types::MAX_PDB_BYTES)
                .map_err(|error| error.to_string())
                .and_then(|pdb| {
                    snapshot
                        .pdb_public_symbols(&pdb, Cancellation::NEVER)
                        .map_err(|error| error.to_string())
                });
            match symbols {
                Ok(symbols) => report.pdb_symbols = Some(symbols),
                Err(message) => report.errors.push(StageError {
                    stage: "pdb_symbols",
                    message,
                }),
            }
            return pe_summary(report, snapshot);
        }
        ReportMode::Code => {}
        ReportMode::Java => {}
    }
    let mut matched_pdb = None;
    if let Some(path) = &request.pdb {
        let result = read_bounded(path, debug_types::MAX_PDB_BYTES)
            .map_err(|error| error.to_string())
            .and_then(|bytes| {
                snapshot
                    .debug_types(request.address, &bytes)
                    .map(|types| (types, bytes))
                    .map_err(|error| error.to_string())
            });
        match result {
            Ok((types, bytes)) => {
                report.debug_types = Some(types);
                matched_pdb = Some(bytes);
            }
            Err(message) => report.errors.push(StageError {
                stage: "debug_types",
                message,
            }),
        }
    }
    let matched_procedure = report.debug_types.is_some();
    let disassembly = match &report.debug_types {
        Some(types) => {
            snapshot.disassemble_procedure(&types.procedure, request.count, Cancellation::NEVER)
        }
        None => snapshot.disassemble(request.address, request.count),
    };
    match disassembly {
        Ok(view) => report.disassembly = Some(view),
        Err(error) => {
            let message = error.to_string();
            report.errors.push(StageError {
                stage: "disassembly",
                message: message.clone(),
            });
            if matched_procedure {
                if request.c_preview {
                    report.record_c_error(message, false);
                }
                return pe_summary(report, snapshot);
            }
        }
    }
    if let Some(input) = drcov {
        let result = report
            .disassembly
            .as_ref()
            .ok_or_else(|| "drcov overlays require a decoded code view.".to_string())
            .and_then(|view| {
                let bytes = read_bounded(&input.path, analysis::drcov::MAX_BYTES as u64)
                    .map_err(|error| error.to_string())?;
                analysis::drcov::build(
                    &snapshot,
                    view,
                    &bytes,
                    input.module_id,
                    Cancellation::NEVER,
                )
                .map_err(|error| error.to_string())
            });
        match result {
            Ok(overlay) => report.drcov = Some(overlay),
            Err(message) => report.errors.push(StageError {
                stage: "drcov",
                message,
            }),
        }
    }
    let procedure_view = report.disassembly.as_ref().filter(|_| matched_procedure);
    let decompiled = match procedure_view {
        Some(view) => snapshot.decompile_view(
            view,
            request.simplification,
            request.renderer(),
            false,
            matched_pdb.as_deref().zip(report.debug_types.as_ref()),
            Cancellation::NEVER,
        ),
        None => snapshot.decompile_and_prepare_ir(
            request.address,
            request.count,
            request.simplification,
            request.renderer(),
            Cancellation::NEVER,
        ),
    };
    let prepared_ir = match decompiled {
        Ok((function, prepared)) => {
            if request.c_preview {
                let section =
                    decompile::CPreviewReport::section(&function, prepared.as_ref(), request.count);
                report
                    .engines
                    .insert(EngineId::Decompiler, section.map(EngineValue::Decompiler));
            }
            report.decompiled = Some(function);
            prepared
        }
        Err(error) => {
            if request.c_preview {
                report.record_c_error(
                    error.to_string(),
                    matches!(error, analysis::AnalysisError::UnsupportedIrMachine(_)),
                );
            } else {
                report.errors.push(StageError {
                    stage: "decompiled",
                    message: error.to_string(),
                });
            }
            None
        }
    };
    if let Some(inputs) = request.validate {
        report_validation(&mut report, prepared_ir.as_ref(), inputs);
    }
    let procedure_view = report.disassembly.as_ref().filter(|_| matched_procedure);
    let mut prepared_ir = prepared_ir.filter(|_| request.ir || matched_procedure);
    let mut analyze_ir = || match prepared_ir.take() {
        Some(prepared) => snapshot.complete_ir_analysis(prepared, Cancellation::NEVER),
        None => match procedure_view {
            Some(view) => snapshot.analyze_ir_view(view, Cancellation::NEVER),
            None => snapshot.analyze_ir(request.address, request.count),
        },
    };
    if request.ir {
        match analyze_ir() {
            Ok(analysis) => {
                report.ir = Some(analysis.ir);
                report.win64_frame = Some(analysis.frame);
            }
            Err(error) => report.errors.push(StageError {
                stage: "ir",
                message: error.to_string(),
            }),
        }
    }
    if let Some(types) = &mut report.debug_types {
        if let Some(frame) = report.win64_frame.as_ref() {
            types.corroborate(frame);
        } else if !request.ir
            && let Ok(analysis) = analyze_ir()
        {
            types.corroborate(&analysis.frame);
        }
    }
    pe_summary(report, snapshot)
}

fn report_validation(
    report: &mut Report,
    prepared: Option<&analysis::PreparedWin64Ir>,
    inputs: u32,
) {
    use decompile::eval::Outcome;

    let validation = report
        .decompiled
        .as_ref()
        .and_then(|function| Some((function.ast.as_ref()?, &function.import_calls)))
        .zip(prepared)
        .ok_or_else(|| {
            "AST validation requires a native Win64 AST and its original lift.".to_string()
        })
        .and_then(|((ast, imports), prepared)| {
            decompile::eval::validate_with_imports(
                ast,
                prepared.function(),
                inputs,
                imports,
                Cancellation::NEVER,
            )
            .map_err(|error| error.to_string())
        });
    let error = match validation {
        Ok(validation) => {
            let error = match &validation.outcome {
                Outcome::Matched => None,
                Outcome::Diverged { input, difference } => Some(format!(
                    "AST and IR disagree on input {input} ({:?}).",
                    difference.observable
                )),
                Outcome::Inconclusive {
                    input,
                    evaluator,
                    message,
                } => Some(format!(
                    "Validation was inconclusive on input {input} ({evaluator:?}). {message}"
                )),
            };
            report.validation = Some(validation);
            error
        }
        Err(message) => Some(message),
    };
    if let Some(message) = error {
        report.errors.push(StageError {
            stage: "validation",
            message,
        });
    }
}

fn pe_summary(mut report: Report, snapshot: analysis::AnalysisSnapshot) -> Report {
    report.pe = Some(snapshot.pe);
    report.x64_function_table = Some(snapshot.x64_function_table);
    report.function_catalog = Some(snapshot.function_catalog);
    report.verdict = Some(snapshot.verdict);
    report
}

fn report_fixture_vm(report: &mut Report, request: &Request, raw: &[u8]) {
    if request.address != 0 || request.pdb.is_some() {
        report.errors.push(StageError {
            stage: "fixture_vm",
            message: "Fixture VM artifacts use entry offset zero and have no PDB information."
                .into(),
        });
        return;
    }
    match fixture_vm::Program::parse(raw).and_then(|program| program.analyze(Cancellation::NEVER)) {
        Ok(analysis) => {
            report.decompiled = Some(analysis.decompiled);
            report.fixture_vm = Some(analysis.evidence);
            if request.ir {
                report.ir = Some(analysis.ir);
            }
        }
        Err(error) => report.errors.push(StageError {
            stage: "fixture_vm",
            message: error.to_string(),
        }),
    }
}

fn report_recovered(report: &mut Report, request: &Request, raw: Vec<u8>) {
    let snapshot = match recovered::Snapshot::from_bytes(raw, Cancellation::NEVER) {
        Ok(snapshot) => snapshot,
        Err(error) => {
            report.errors.push(StageError {
                stage: "recovered",
                message: error.to_string(),
            });
            return;
        }
    };
    report.recovered = Some(snapshot.metadata().clone());
    let address = request.address;
    let count = request.count;
    let mut record = |stage, error: recovered::Error| {
        report.errors.push(StageError {
            stage,
            message: error.to_string(),
        })
    };
    match snapshot.disassemble(address, count, true, Cancellation::NEVER) {
        Ok(view) => report.disassembly = Some(view),
        Err(error) => record("disassembly", error),
    }
    match snapshot.decompile(address, count, Cancellation::NEVER) {
        Ok(source) => report.decompiled = Some(source),
        Err(error) => record("decompiled", error),
    }
    if request.ir {
        match snapshot.analyze_ir(address, count, Cancellation::NEVER) {
            Ok(analysis) => {
                report.ir = Some(analysis.ir);
                report.win64_frame = Some(analysis.frame);
            }
            Err(error) => record("ir", error),
        }
    }
    if request.pdb.is_some() {
        report.errors.push(StageError {
            stage: "debug_types",
            message: "PDB matching requires the original PE debug directory.".into(),
        });
    }
}

/// Lowercase hex SHA-256 of the artifact bytes, recorded in the Java report.
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write as _;
    let digest = Sha256::digest(bytes);
    let mut text = String::with_capacity(64);
    for byte in digest {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_failures_preserve_a_versioned_error_report() {
        let report = analyze_path(
            Path::new("this-synthetic-sample-does-not-exist.exe"),
            &Request {
                count: 10,
                ir: true,
                ..Request::default()
            },
        );
        assert_eq!(report.schema_version, 1);
        assert!(report.pe.is_none());
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].stage, "read");
        assert!(serde_json::to_value(&report).unwrap()["errors"].is_array());
        assert!(report.limited_stages().is_empty());
    }
}
