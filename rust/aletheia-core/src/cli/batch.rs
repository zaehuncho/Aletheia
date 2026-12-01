//! Bounded batch analysis of the regular files directly inside one directory.
//!
//! Discovery never follows links, items are analyzed one at a time through the
//! single-file report path, and the envelope is written incrementally so the
//! aggregate report never has to fit in memory.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use super::CliError;
use super::publish::{Publication, read_bounded_no_follow, validate_destination};
use super::report::{self, Report, Request};
use crate::analysis;

/// Version of the batch envelope. Per-file reports keep their own version.
pub(crate) const BATCH_SCHEMA_VERSION: u32 = 1;
/// Discovery failures recorded verbatim; the remainder is only counted.
const MAX_RECORDED_ENTRY_ERRORS: usize = 32;
/// Room for counters in the closing section to grow after a size check.
const TAIL_SLACK_BYTES: u64 = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub(crate) struct Limits {
    pub(crate) max_scan_entries: u32,
    pub(crate) max_files: u32,
    pub(crate) max_report_bytes: u64,
}

impl Limits {
    pub(crate) const DEFAULT: Self = Self {
        max_scan_entries: 4096,
        max_files: 256,
        max_report_bytes: 64 * 1024 * 1024,
    };
    pub(crate) const MIN: Self = Self {
        max_scan_entries: 1,
        max_files: 1,
        max_report_bytes: 16 * 1024,
    };
    pub(crate) const MAX: Self = Self {
        max_scan_entries: 65_536,
        max_files: 4096,
        max_report_bytes: 1024 * 1024 * 1024,
    };
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BatchOptions {
    pub(crate) directory: PathBuf,
    pub(crate) output: Option<PathBuf>,
    pub(crate) request: Request,
    pub(crate) limits: Limits,
}

#[derive(Serialize)]
struct Head<'a> {
    batch_schema_version: u32,
    directory: String,
    options: CarriedOptions,
    limits: &'a Limits,
}

/// The per-file options every item was analyzed with.
#[derive(Serialize)]
struct CarriedOptions {
    report: &'static str,
    count: u32,
    ir: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    ast: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    c_preview: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    validate: Option<u32>,
    simplify_predicates: bool,
    simplify_dispatchers: bool,
    simplify_mba: bool,
    recover_strings: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    strings_max_items: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    /// Every requested stage succeeded and none stopped at an engine budget.
    Completed,
    /// Every requested stage returned usable results, with an incomplete stage
    /// explained by its diagnostics.
    Limited,
    /// At least one stage failed; `report.errors` says which and why.
    StageError,
}

#[derive(Serialize)]
struct Entry {
    index: usize,
    name: String,
    outcome: Outcome,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    limited_stages: Vec<&'static str>,
    /// Size and SHA-256 of the bytes that were analyzed; absent when the
    /// item could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    byte_len: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    report: Report,
}

#[derive(Debug, Clone, Serialize)]
struct EntryError {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
struct DiscoveryReport {
    /// False when the directory could not be read, the scan limit stopped
    /// enumeration, or an entry could not be classified.
    complete: bool,
    /// Set when the directory itself could not be enumerated.
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    entries_scanned: u32,
    candidates: u32,
    skipped_directories: u32,
    skipped_links: u32,
    skipped_other: u32,
    entry_errors: Vec<EntryError>,
    entry_errors_omitted: u32,
}

#[derive(Debug, Clone, Copy, Default, Serialize)]
struct Summary {
    candidates: u32,
    analyzed: u32,
    completed: u32,
    limited: u32,
    stage_error: u32,
    /// Discovered candidates with no report because a batch limit stopped first.
    not_analyzed: u32,
    /// Exit status the process reports once this envelope is published.
    exit_code: u8,
}

#[derive(Debug, Clone, Serialize)]
struct Truncation {
    reason: &'static str,
    limit: u64,
    message: String,
}

#[derive(Serialize)]
struct Tail<'a> {
    discovery: &'a DiscoveryReport,
    summary: &'a Summary,
    truncations: &'a [Truncation],
}

struct Found {
    report: DiscoveryReport,
    /// Candidate file names in analysis order.
    names: Vec<OsString>,
    scan_truncated: bool,
}

enum Kind {
    File,
    Directory,
    Link,
    Other,
}

pub(crate) fn run(options: &BatchOptions) -> Result<u8, CliError> {
    let destination = options
        .output
        .as_deref()
        .map(|output| validate_destination(&options.directory, output))
        .transpose()?;
    // Enumerate before any temporary report exists, so a report published
    // into the batch directory is never one of its own inputs.
    let (directory, found) = match fs::canonicalize(&options.directory) {
        Ok(directory) => {
            let found = discover(&directory, options.limits.max_scan_entries);
            (directory, found)
        }
        Err(error) => (options.directory.clone(), Found::failed(error.to_string())),
    };
    match destination {
        Some(destination) => {
            let publication_error = |error: io::Error| CliError {
                code: 3,
                message: format!(
                    "Report publication failed at '{}': {error}",
                    destination.display()
                ),
            };
            let mut publication = Publication::begin(&destination).map_err(publication_error)?;
            let code = write_envelope(&mut publication, &directory, found, options)
                .map_err(publication_error)?;
            publication.commit().map_err(publication_error)?;
            Ok(code)
        }
        None => {
            let stdout_error = |error: io::Error| CliError {
                code: 3,
                message: format!("JSON stdout write failed: {error}"),
            };
            let mut stdout = io::stdout().lock();
            let code =
                write_envelope(&mut stdout, &directory, found, options).map_err(stdout_error)?;
            stdout.flush().map_err(stdout_error)?;
            Ok(code)
        }
    }
}

impl Found {
    fn failed(message: String) -> Self {
        Self {
            report: DiscoveryReport {
                error: Some(message),
                ..DiscoveryReport::default()
            },
            names: Vec::new(),
            scan_truncated: false,
        }
    }
}

fn classify(entry: &fs::DirEntry) -> io::Result<Kind> {
    // Neither call follows a link.
    let file_type = entry.file_type()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Covers symbolic links, junctions, and other reparse points such as
        // cloud placeholders, whose content is not plain local file data.
        if entry.metadata()?.file_attributes() & super::publish::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(Kind::Link);
        }
    }
    Ok(if file_type.is_symlink() {
        Kind::Link
    } else if file_type.is_dir() {
        Kind::Directory
    } else if file_type.is_file() {
        Kind::File
    } else {
        Kind::Other
    })
}

fn discover(directory: &Path, max_scan_entries: u32) -> Found {
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) => return Found::failed(error.to_string()),
    };
    let mut report = DiscoveryReport::default();
    let mut names = Vec::new();
    let mut scan_truncated = false;
    let record_error = |report: &mut DiscoveryReport, name: Option<String>, message| {
        if report.entry_errors.len() < MAX_RECORDED_ENTRY_ERRORS {
            report.entry_errors.push(EntryError { name, message });
        } else {
            report.entry_errors_omitted += 1;
        }
    };
    for entry in entries {
        if report.entries_scanned == max_scan_entries {
            scan_truncated = true;
            break;
        }
        report.entries_scanned += 1;
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                record_error(&mut report, None, error.to_string());
                continue;
            }
        };
        match classify(&entry) {
            Ok(Kind::File) => names.push(entry.file_name()),
            Ok(Kind::Directory) => report.skipped_directories += 1,
            Ok(Kind::Link) => report.skipped_links += 1,
            Ok(Kind::Other) => report.skipped_other += 1,
            Err(error) => record_error(
                &mut report,
                Some(entry.file_name().to_string_lossy().into_owned()),
                error.to_string(),
            ),
        }
    }
    // The platform's enumeration order is unspecified; sorting makes the
    // order a function of the names alone whenever the whole directory fit
    // in the scan limit.
    names.sort();
    report.candidates = names.len() as u32;
    report.complete = !scan_truncated && report.entry_errors.is_empty();
    Found {
        report,
        names,
        scan_truncated,
    }
}

fn analyze_entry(index: usize, directory: &Path, name: &OsString, request: &Request) -> Entry {
    let path = directory.join(name);
    let shown = path.to_string_lossy().into_owned();
    let (report, byte_len, sha256) = match read_bounded_no_follow(&path, analysis::MAX_PE_BYTES) {
        Ok(raw) => {
            let byte_len = raw.len() as u64;
            let sha256 = format!("{:x}", Sha256::digest(&raw));
            (
                report::analyze_bytes(shown, raw, request),
                Some(byte_len),
                Some(sha256),
            )
        }
        Err(error) => (Report::read_failure(shown, error.to_string()), None, None),
    };
    let limited_stages = report.limited_stages();
    let outcome = if !report.errors.is_empty() {
        Outcome::StageError
    } else if limited_stages.is_empty() {
        Outcome::Completed
    } else {
        Outcome::Limited
    };
    Entry {
        index,
        name: name.to_string_lossy().into_owned(),
        outcome,
        limited_stages,
        byte_len,
        sha256,
        report,
    }
}

fn tail_bytes(
    discovery: &DiscoveryReport,
    summary: &Summary,
    truncations: &[Truncation],
) -> io::Result<Vec<u8>> {
    let tail = serde_json::to_vec(&Tail {
        discovery,
        summary,
        truncations,
    })?;
    // Continue the open envelope object: drop the tail's own opening brace.
    let mut bytes = b"\n],\n".to_vec();
    bytes.extend_from_slice(&tail[1..]);
    bytes.push(b'\n');
    Ok(bytes)
}

fn exit_code(discovery: &DiscoveryReport, summary: &Summary, truncations: &[Truncation]) -> u8 {
    u8::from(
        discovery.error.is_some()
            || !discovery.entry_errors.is_empty()
            || summary.stage_error > 0
            || !truncations.is_empty(),
    )
}

/// Write the whole envelope and return the batch exit status. Each item is
/// serialized, checked against the remaining byte budget, and written before
/// the next one is analyzed.
fn write_envelope<W: Write>(
    out: &mut W,
    directory: &Path,
    found: Found,
    options: &BatchOptions,
) -> io::Result<u8> {
    let limits = &options.limits;
    let request = &options.request;
    let discovery = found.report;
    let mut head = serde_json::to_vec(&Head {
        batch_schema_version: BATCH_SCHEMA_VERSION,
        directory: directory.to_string_lossy().into_owned(),
        options: CarriedOptions {
            report: request.mode.name(),
            count: request.count,
            ir: request.ir,
            ast: request.uses_ast(),
            c_preview: request.c_preview,
            validate: request.validate,
            simplify_predicates: request.simplification.predicates,
            simplify_dispatchers: request.simplification.dispatchers,
            simplify_mba: request.simplification.mba,
            recover_strings: request.simplification.strings,
            strings_max_items: request.strings.map(|options| options.effective_max_items()),
        },
        limits,
    })?;
    // Leave the envelope object open and start the streamed `files` array.
    head.pop();
    head.extend_from_slice(b",\n\"files\":[");
    out.write_all(&head)?;
    let mut written = head.len() as u64;

    let mut summary = Summary {
        candidates: discovery.candidates,
        ..Summary::default()
    };
    let mut truncations = Vec::new();
    if found.scan_truncated {
        truncations.push(Truncation {
            reason: "scan_entry_limit",
            limit: limits.max_scan_entries.into(),
            message: format!(
                "Discovery stopped after examining {} directory entries; remaining entries were not examined, and which entries were examined depends on the platform's enumeration order.",
                limits.max_scan_entries
            ),
        });
    }
    if found.names.len() > limits.max_files as usize {
        truncations.push(Truncation {
            reason: "file_limit",
            limit: limits.max_files.into(),
            message: format!(
                "{} candidates were discovered; only the first {} in file-name order were analyzed.",
                found.names.len(),
                limits.max_files
            ),
        });
    }
    let byte_limit = Truncation {
        reason: "report_byte_limit",
        limit: limits.max_report_bytes,
        message: format!(
            "The next per-file report did not fit in the {}-byte batch report; it and the remaining candidates were omitted.",
            limits.max_report_bytes
        ),
    };
    for (index, name) in found
        .names
        .iter()
        .take(limits.max_files as usize)
        .enumerate()
    {
        let entry = analyze_entry(index, directory, name, request);
        let bytes = serde_json::to_vec(&entry)?;
        let separator: &[u8] = if index == 0 { b"\n" } else { b",\n" };
        // Reserve the closing section as it would look if this item were the
        // one that did not fit, so the finished report stays within budget.
        let mut closing = truncations.clone();
        closing.push(byte_limit.clone());
        let reserve = tail_bytes(&discovery, &summary, &closing)?.len() as u64 + TAIL_SLACK_BYTES;
        let needed = written + separator.len() as u64 + bytes.len() as u64 + reserve;
        if needed > limits.max_report_bytes {
            truncations.push(byte_limit);
            break;
        }
        out.write_all(separator)?;
        out.write_all(&bytes)?;
        written += separator.len() as u64 + bytes.len() as u64;
        summary.analyzed += 1;
        match entry.outcome {
            Outcome::Completed => summary.completed += 1,
            Outcome::Limited => summary.limited += 1,
            Outcome::StageError => summary.stage_error += 1,
        }
    }
    summary.not_analyzed = summary.candidates - summary.analyzed;
    summary.exit_code = exit_code(&discovery, &summary, &truncations);
    out.write_all(&tail_bytes(&discovery, &summary, &truncations)?)?;
    Ok(summary.exit_code)
}

#[cfg(test)]
mod tests {
    use super::super::publish::tests::test_directory;
    use super::*;
    use serde_json::Value;

    fn options(directory: &Path, limits: Limits) -> BatchOptions {
        BatchOptions {
            directory: directory.to_owned(),
            output: None,
            request: Request::default(),
            limits,
        }
    }

    fn envelope(directory: &Path, limits: Limits) -> (Vec<u8>, u8) {
        let directory = fs::canonicalize(directory).unwrap();
        let found = discover(&directory, limits.max_scan_entries);
        let mut out = Vec::new();
        let code =
            write_envelope(&mut out, &directory, found, &options(&directory, limits)).unwrap();
        (out, code)
    }

    #[test]
    fn discovery_sorts_regular_files_and_counts_skipped_subdirectories() {
        let directory = test_directory("discover");
        for name in ["b.bin", "a.bin", "C.bin"] {
            fs::write(directory.join(name), name).unwrap();
        }
        fs::create_dir(directory.join("nested")).unwrap();
        fs::write(directory.join("nested").join("inner.bin"), b"inner").unwrap();
        let found = discover(&directory, 100);
        assert_eq!(found.names, ["C.bin", "a.bin", "b.bin"]);
        assert_eq!(found.report.entries_scanned, 4);
        assert_eq!(found.report.candidates, 3);
        assert_eq!(found.report.skipped_directories, 1);
        assert!(found.report.complete && !found.scan_truncated);

        let limited = discover(&directory, 2);
        assert!(limited.scan_truncated && !limited.report.complete);
        assert_eq!(limited.report.entries_scanned, 2);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn empty_and_unreadable_directories_are_distinct_envelopes() {
        let directory = test_directory("empty");
        let (out, code) = envelope(&directory, Limits::DEFAULT);
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(code, 0);
        assert_eq!(value["batch_schema_version"], 1);
        assert_eq!(value["files"], Value::Array(Vec::new()));
        assert_eq!(value["discovery"]["complete"], true);
        assert_eq!(value["summary"]["exit_code"], 0);
        assert_eq!(value["truncations"], Value::Array(Vec::new()));
        fs::remove_dir(&directory).unwrap();

        let mut out = Vec::new();
        let code = write_envelope(
            &mut out,
            &directory,
            Found::failed("directory is gone".into()),
            &options(&directory, Limits::DEFAULT),
        )
        .unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(code, 1);
        assert_eq!(value["discovery"]["complete"], false);
        assert_eq!(value["discovery"]["error"], "directory is gone");
        assert_eq!(value["summary"]["exit_code"], 1);
    }

    #[test]
    fn byte_budget_keeps_completed_items_and_a_parseable_bounded_report() {
        let directory = test_directory("budget");
        for index in 0..40 {
            fs::write(directory.join(format!("item-{index:02}.bin")), b"not a PE").unwrap();
        }
        let limits = Limits {
            max_report_bytes: Limits::MIN.max_report_bytes,
            ..Limits::DEFAULT
        };
        let (out, code) = envelope(&directory, limits);
        assert!(out.len() as u64 <= limits.max_report_bytes);
        let value: Value = serde_json::from_slice(&out).unwrap();
        let files = value["files"].as_array().unwrap();
        assert!(!files.is_empty() && files.len() < 40, "{}", files.len());
        assert_eq!(code, 1);
        assert_eq!(value["truncations"][0]["reason"], "report_byte_limit");
        assert_eq!(value["summary"]["analyzed"], files.len());
        assert_eq!(value["summary"]["not_analyzed"], 40 - files.len());
        for (index, file) in files.iter().enumerate() {
            assert_eq!(file["index"], index);
            assert_eq!(file["name"], format!("item-{index:02}.bin"));
            assert_eq!(file["outcome"], "stage_error");
            assert_eq!(file["report"]["schema_version"], 1);
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
