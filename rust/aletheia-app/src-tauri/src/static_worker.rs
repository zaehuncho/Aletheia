//! Path-free desktop static worker protocol for pinned analysis inputs.
//! The broker treats a failed or incomplete response as an error.

use crate::job_cancellation;
pub use crate::job_cancellation::JobCancellation;
use crate::project::SampleChecks;
use crate::snapshot::{DecompileOptions, Input, Metadata};
use aletheia_core::analysis::{DisasmView, MAX_PE_BYTES};
use aletheia_core::cancellation::{Cancellation, Cancelled};
use aletheia_core::debug_types::{PublicSymbols, MAX_PDB_BYTES};
use aletheia_core::decompile::{DecompileReport, DecompiledFunction};
use aletheia_core::engines::EngineSection;
use aletheia_core::fingerprints;
use aletheia_core::pe::{self, PeInfo};
use aletheia_core::{strings, triage};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::Path;

mod windows;
pub(crate) use windows::Event;

const REQUEST: [u8; 8] = *b"ALTH\x01\x01\0\0";
const SAMPLE: [u8; 8] = *b"ALTH\x01\x02\0\0";
const PDB: [u8; 8] = *b"ALTH\x01\x03\0\0";
const CAPA_REPORT: [u8; 8] = *b"ALTH\x01\x04\0\0";
const DRCOV: [u8; 8] = *b"ALTH\x01\x05\0\0";
const RESPONSE: [u8; 8] = *b"ALTH\x01\x81\0\0";
const MAX_REQUEST: usize = 2 * 1024 * 1024;
const MAX_RESPONSE: usize = 32 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Operation {
    Parse,
    Analyze,
    PeMetadata,
    PeTriage,
    ImageStrings,
    CapaReport,
    Drcov {
        addr: u64,
        module_id: u16,
    },
    YaraRules {
        source: String,
    },
    LibraryFunctions,
    FunctionFingerprints {
        rvas: Vec<u32>,
    },
    PdbSymbols,
    PdbTypes {
        addr: u64,
    },
    Arm64 {
        addr: u64,
        count: u32,
    },
    Disassemble {
        addr: u64,
        count: u32,
        function_scope: bool,
    },
    Decompile {
        addr: u64,
        count: u32,
        #[serde(default)]
        simplify_predicates: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        c_preview: bool,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        with_pdb: bool,
    },
    ValidateProject {
        checks: SampleChecks,
    },
}

fn read_frame(mut input: impl Read, expected: [u8; 8], maximum: usize) -> io::Result<Vec<u8>> {
    let mut header = [0; 12];
    input.read_exact(&mut header)?;
    if header[..8] != expected {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected worker frame",
        ));
    }
    let length = u32::from_le_bytes(header[8..].try_into().unwrap()) as usize;
    if length > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker frame exceeds its byte limit",
        ));
    }
    let mut data = vec![0; length];
    input.read_exact(&mut data)?;
    Ok(data)
}

fn write_frame(mut output: impl Write, kind: [u8; 8], data: &[u8]) -> io::Result<()> {
    let length = u32::try_from(data.len()).map_err(io::Error::other)?;
    output.write_all(&kind)?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(data)?;
    output.flush()
}

pub fn parse_pe(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<PeInfo, String> {
    request(executable, raw, Operation::Parse, cancel)
}

pub fn analyze(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<Metadata, String> {
    request(executable, raw, Operation::Analyze, cancel)
}

pub fn pe_metadata(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<pe::metadata::Report, String> {
    request(executable, raw, Operation::PeMetadata, cancel)
}

pub fn pe_triage(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<triage::Report, String> {
    request(executable, raw, Operation::PeTriage, cancel)
}

pub fn image_strings(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<EngineSection<strings::Report>, String> {
    request(executable, raw, Operation::ImageStrings, cancel)
}

pub fn yara_rules(
    executable: &Path,
    raw: &[u8],
    source: String,
    cancel: Option<&JobCancellation>,
) -> Result<triage::yara::Report, String> {
    if source.len() > triage::yara::MAX_SOURCE_BYTES {
        return Err(triage::yara::Error::SourceSize.to_string());
    }
    request(executable, raw, Operation::YaraRules { source }, cancel)
}

pub fn import_capa_report(
    executable: &Path,
    raw: &[u8],
    report: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<triage::capa::Report, String> {
    if report.len() > triage::capa::MAX_REPORT_BYTES {
        return Err(triage::capa::Error::Size.to_string());
    }
    request_with_payload(
        executable,
        raw,
        Operation::CapaReport,
        Some((CAPA_REPORT, report)),
        cancel,
    )
}

pub fn drcov(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    module_id: u16,
    log: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<crate::coverage::Report, String> {
    if log.len() > aletheia_core::analysis::drcov::MAX_BYTES {
        return Err("DynamoRIO coverage exceeds its byte limit.".into());
    }
    request_with_payload(
        executable,
        raw,
        Operation::Drcov { addr, module_id },
        Some((DRCOV, log)),
        cancel,
    )
}

pub fn library_functions(
    executable: &Path,
    raw: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<aletheia_core::library_functions::Report, String> {
    request(executable, raw, Operation::LibraryFunctions, cancel)
}

pub fn function_fingerprints(
    executable: &Path,
    raw: &[u8],
    rvas: Vec<u32>,
    cancel: Option<&JobCancellation>,
) -> Result<fingerprints::Index, String> {
    request(
        executable,
        raw,
        Operation::FunctionFingerprints { rvas },
        cancel,
    )
}

pub fn pdb_symbols(
    executable: &Path,
    raw: &[u8],
    pdb: &[u8],
    cancel: Option<&JobCancellation>,
) -> Result<PublicSymbols, String> {
    if pdb.len() as u64 > MAX_PDB_BYTES {
        return Err("static worker input exceeds the PDB byte limit".into());
    }
    request_with_payload(
        executable,
        raw,
        Operation::PdbSymbols,
        Some((PDB, pdb)),
        cancel,
    )
}

pub fn pdb_types(
    executable: &Path,
    raw: &[u8],
    pdb: &[u8],
    addr: u64,
    cancel: Option<&JobCancellation>,
) -> Result<crate::pdb_types::TypeReport, String> {
    if pdb.len() as u64 > MAX_PDB_BYTES {
        return Err("PDB input exceeds its byte limit.".into());
    }
    request_with_payload(
        executable,
        raw,
        Operation::PdbTypes { addr },
        Some((PDB, pdb)),
        cancel,
    )
}

pub fn disassemble(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    function_scope: bool,
    cancel: Option<&JobCancellation>,
) -> Result<DisasmView, String> {
    request(
        executable,
        raw,
        Operation::Disassemble {
            addr,
            count,
            function_scope,
        },
        cancel,
    )
}

pub fn arm64(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    cancel: Option<&JobCancellation>,
) -> Result<crate::arm64_pane::Report, String> {
    request(executable, raw, Operation::Arm64 { addr, count }, cancel)
}

pub fn decompile(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    cancel: Option<&JobCancellation>,
) -> Result<DecompiledFunction, String> {
    decompile_with_predicates(executable, raw, addr, count, false, cancel)
}

pub fn decompile_with_predicates(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    simplify_predicates: bool,
    cancel: Option<&JobCancellation>,
) -> Result<DecompiledFunction, String> {
    decompile_report(
        executable,
        raw,
        addr,
        count,
        DecompileOptions {
            simplify_predicates,
            ..Default::default()
        },
        None,
        cancel,
    )
    .map(|report| report.decompiled)
}

pub fn decompile_c_preview(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    cancel: Option<&JobCancellation>,
) -> Result<DecompileReport, String> {
    decompile_report(
        executable,
        raw,
        addr,
        count,
        DecompileOptions {
            c_preview: true,
            ..Default::default()
        },
        None,
        cancel,
    )
}

#[doc(hidden)]
pub fn decompile_with_pdb(
    executable: &Path,
    raw: &[u8],
    pdb: &[u8],
    addr: u64,
    count: u32,
    c_preview: bool,
    cancel: Option<&JobCancellation>,
) -> Result<DecompileReport, String> {
    decompile_report(
        executable,
        raw,
        addr,
        count,
        DecompileOptions {
            c_preview,
            ..Default::default()
        },
        Some(pdb),
        cancel,
    )
}

pub(crate) fn decompile_report(
    executable: &Path,
    raw: &[u8],
    addr: u64,
    count: u32,
    options: DecompileOptions,
    pdb: Option<&[u8]>,
    cancel: Option<&JobCancellation>,
) -> Result<DecompileReport, String> {
    if pdb.is_some_and(|bytes| bytes.len() as u64 > MAX_PDB_BYTES) {
        return Err("PDB input exceeds its byte limit.".into());
    }
    request_with_payload(
        executable,
        raw,
        Operation::Decompile {
            addr,
            count,
            simplify_predicates: options.simplify_predicates,
            c_preview: options.c_preview,
            with_pdb: pdb.is_some(),
        },
        pdb.map(|bytes| (PDB, bytes)),
        cancel,
    )
}

#[cfg(not(test))]
pub(crate) fn validate_project(
    executable: &Path,
    raw: &[u8],
    checks: SampleChecks,
    cancel: Option<&JobCancellation>,
) -> Result<(), String> {
    request(
        executable,
        raw,
        Operation::ValidateProject { checks },
        cancel,
    )
}

fn request<T: DeserializeOwned>(
    executable: &Path,
    raw: &[u8],
    operation: Operation,
    cancel: Option<&JobCancellation>,
) -> Result<T, String> {
    request_with_payload(executable, raw, operation, None, cancel)
}

fn request_with_payload<T: DeserializeOwned>(
    executable: &Path,
    raw: &[u8],
    operation: Operation,
    payload: Option<([u8; 8], &[u8])>,
    cancel: Option<&JobCancellation>,
) -> Result<T, String> {
    job_cancellation::check(cancel)?;
    if raw.len() as u64 > MAX_PE_BYTES {
        return Err("static worker input exceeds the sample byte limit".into());
    }
    let operation = serde_json::to_vec(&operation).map_err(|error| error.to_string())?;
    if operation.len() > MAX_REQUEST {
        return Err("static worker request exceeds its byte limit".into());
    }
    let result = windows::exchange(
        executable,
        cancel.map(JobCancellation::event),
        |mut request, response| {
            write_frame(&mut request, REQUEST, &operation)?;
            write_payload(&mut request, SAMPLE, raw, cancel)?;
            if let Some((frame, bytes)) = payload {
                write_payload(&mut request, frame, bytes, cancel)?;
            }
            drop(request);
            let bytes = read_frame(response, RESPONSE, MAX_RESPONSE)?;
            serde_json::from_slice::<Result<T, String>>(&bytes).map_err(io::Error::other)
        },
    );
    job_cancellation::check(cancel)?;
    result.map_err(|error| format!("static analysis worker failed: {error}"))?
}

fn write_payload(
    mut output: impl Write,
    frame: [u8; 8],
    bytes: &[u8],
    cancel: Option<&JobCancellation>,
) -> io::Result<()> {
    output.write_all(&frame)?;
    output.write_all(&(bytes.len() as u32).to_le_bytes())?;
    for chunk in bytes.chunks(64 * 1024) {
        if cancel.is_some_and(JobCancellation::is_cancelled) {
            return Err(io::Error::new(io::ErrorKind::Interrupted, Cancelled));
        }
        output.write_all(chunk)?;
    }
    Ok(())
}

/// Dispatch from main before the desktop or its plugins are initialized.
pub fn run_static_worker() -> i32 {
    if windows::require_app_container().is_err() {
        return 2;
    }
    let handle = std::env::args_os().nth(2);
    let handle = match handle.as_deref() {
        Some(handle) => match handle
            .to_str()
            .and_then(|value| value.parse::<usize>().ok())
        {
            Some(handle) if handle != 0 => Some(handle),
            _ => return 2,
        },
        None => None,
    };
    aletheia_core::on_analysis_stack(move || {
        let signalled = || handle.is_some_and(windows::event_signalled);
        match serve(
            io::stdin().lock(),
            io::stdout().lock(),
            Cancellation::new(&signalled),
        ) {
            Ok(()) => 0,
            Err(_) => 1,
        }
    })
}

fn serve(mut input: impl Read, output: impl Write, cancel: Cancellation<'_>) -> io::Result<()> {
    let operation = read_frame(&mut input, REQUEST, MAX_REQUEST)?;
    let operation = serde_json::from_slice::<Operation>(&operation)?;
    let raw = read_frame(&mut input, SAMPLE, MAX_PE_BYTES as usize)?;
    let payload = match operation {
        Operation::PdbSymbols
        | Operation::PdbTypes { .. }
        | Operation::Decompile { with_pdb: true, .. } => {
            read_frame(&mut input, PDB, MAX_PDB_BYTES as usize)?
        }
        Operation::CapaReport => {
            read_frame(&mut input, CAPA_REPORT, triage::capa::MAX_REPORT_BYTES)?
        }
        Operation::Drcov { .. } => {
            read_frame(&mut input, DRCOV, aletheia_core::analysis::drcov::MAX_BYTES)?
        }
        _ => Vec::new(),
    };
    drop(input);
    if matches!(operation, Operation::Parse) {
        return respond(
            output,
            pe::parse_bytes_cancellable(&raw, cancel).map_err(|error| error.to_string()),
        );
    }
    let snapshot = match Input::from_bytes(raw, cancel) {
        Ok(snapshot) => snapshot,
        Err(error) => return respond(output, Err::<(), _>(error.to_string())),
    };
    match operation {
        Operation::Parse => unreachable!("handled before constructing a snapshot"),
        Operation::Analyze => respond(output, Ok(snapshot.metadata())),
        Operation::PeMetadata => respond(output, snapshot.pe_metadata(cancel)),
        Operation::PeTriage => respond(output, snapshot.pe_triage(cancel)),
        Operation::ImageStrings => respond(output, Ok(snapshot.image_strings(cancel))),
        Operation::CapaReport => respond(output, snapshot.import_capa_report(&payload, cancel)),
        Operation::Drcov { addr, module_id } => {
            respond(output, snapshot.drcov(addr, module_id, &payload, cancel))
        }
        Operation::YaraRules { source } => respond(output, snapshot.yara_rules(&source, cancel)),
        Operation::LibraryFunctions => respond(output, snapshot.library_functions(cancel)),
        Operation::FunctionFingerprints { rvas } => {
            respond(output, snapshot.function_fingerprints(&rvas, cancel))
        }
        Operation::PdbSymbols => respond(output, snapshot.pdb_symbols(&payload, cancel)),
        Operation::PdbTypes { addr } => respond(output, snapshot.pdb_types(addr, &payload, cancel)),
        Operation::Arm64 { addr, count } => respond(output, snapshot.arm64(addr, count, cancel)),
        Operation::Disassemble {
            addr,
            count,
            function_scope,
        } => respond(
            output,
            snapshot.disassemble(addr, count, !function_scope, cancel),
        ),
        Operation::Decompile {
            addr,
            count,
            simplify_predicates,
            c_preview,
            with_pdb,
        } => respond(
            output,
            snapshot.decompile(
                addr,
                count,
                DecompileOptions {
                    simplify_predicates,
                    c_preview,
                },
                with_pdb.then_some(payload.as_slice()),
                cancel,
            ),
        ),
        Operation::ValidateProject { checks } => {
            respond(output, snapshot.validate_project(checks, cancel))
        }
    }
}

fn respond(output: impl Write, result: Result<impl Serialize, String>) -> io::Result<()> {
    let data = serde_json::to_vec(&result)?;
    if data.len() > MAX_RESPONSE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "worker response exceeds its byte limit",
        ));
    }
    write_frame(output, RESPONSE, &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_worker_frames() {
        let mut request = Vec::new();
        write_frame(&mut request, REQUEST, br#"{"operation":"parse"}"#).unwrap();
        write_frame(&mut request, SAMPLE, b"MZ").unwrap();
        let mut reply = Vec::new();
        for size in 0..request.len() {
            assert!(serve(&request[..size], &mut reply, Cancellation::NEVER).is_err());
        }
        let mut header = request.clone();
        header[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(serve(header.as_slice(), &mut reply, Cancellation::NEVER).is_err());
        header[4] = 2; // Unknown protocol version.
        assert!(serve(header.as_slice(), &mut reply, Cancellation::NEVER).is_err());
        assert!(reply.is_empty());
        serve(request.as_slice(), &mut reply, Cancellation::NEVER).unwrap();
        let bytes = read_frame(reply.as_slice(), RESPONSE, MAX_RESPONSE).unwrap();
        let pe = serde_json::from_slice::<Result<PeInfo, String>>(&bytes)
            .unwrap()
            .unwrap();
        assert!(!pe.ok);
        assert!(read_frame(reply.as_slice(), RESPONSE, 0).is_err());
    }

    #[test]
    fn pdb_operation_requires_a_separate_bounded_payload() {
        let mut request = Vec::new();
        write_frame(&mut request, REQUEST, br#"{"operation":"pdb_symbols"}"#).unwrap();
        write_frame(&mut request, SAMPLE, b"MZ").unwrap();
        let mut reply = Vec::new();
        assert!(serve(request.as_slice(), &mut reply, Cancellation::NEVER).is_err());
        let mut oversized = request.clone();
        oversized.extend(PDB);
        oversized.extend((MAX_PDB_BYTES as u32 + 1).to_le_bytes());
        assert!(serve(oversized.as_slice(), &mut reply, Cancellation::NEVER).is_err());
        let mut wrong_kind = request.clone();
        write_frame(&mut wrong_kind, SAMPLE, b"not a PDB").unwrap();
        assert!(serve(wrong_kind.as_slice(), &mut reply, Cancellation::NEVER).is_err());
        assert!(reply.is_empty());
        write_frame(&mut request, PDB, b"not a PDB").unwrap();
        serve(request.as_slice(), &mut reply, Cancellation::NEVER).unwrap();
        let response = read_frame(reply.as_slice(), RESPONSE, MAX_RESPONSE).unwrap();
        let failure: Result<PublicSymbols, String> = serde_json::from_slice(&response).unwrap();
        assert_eq!(
            failure.unwrap_err(),
            "Public PDB symbols require an original PE sample."
        );
    }
}
