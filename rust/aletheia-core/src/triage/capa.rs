//! Aletheia capa report import, checked against the original snapshot bytes.

use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
    pe::codeview::mapped_offset,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const MAX_REPORT_BYTES: usize = 8 * 1024 * 1024;
const MAX_MATCHES: usize = 256;
const MAX_EVIDENCE_PER_MATCH: usize = 64;
const MAX_WARNINGS: usize = 64;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema_version: u32,
    pub sample: Sample,
    pub coverage: Coverage,
    pub matches: Vec<FunctionMatch>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub file: String,
    pub sha256: String,
    pub byte_length: usize,
    pub machine: u16,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub engine: String,
    pub engine_version: String,
    pub scope: String,
    pub rules_supplied: usize,
    pub function_rules: usize,
    pub functions_analyzed: usize,
    pub static_matches: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionMatch {
    pub rule: String,
    pub namespace: String,
    pub attack: Vec<String>,
    pub mbc: Vec<String>,
    pub rule_source: RuleSource,
    pub function: Location,
    pub evidence: Vec<FeatureMatch>,
    pub evidence_count: usize,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSource {
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FeatureMatch {
    pub feature: String,
    pub value: String,
    pub location: Location,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Location {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<usize>,
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Choose an Aletheia capa JSON report of at most {MAX_REPORT_BYTES} bytes.")]
    Size,
    #[error("The capa report format or schema is invalid.")]
    Schema,
    #[error("The capa report belongs to different sample bytes.")]
    SampleIdentity,
    #[error("capa reports require a native x86 or x64 Windows PE.")]
    UnsupportedPe,
    #[error("A capa report location does not agree with the pinned PE mapping.")]
    Location,
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

pub fn import_report(
    snapshot: &AnalysisSnapshot,
    source: &[u8],
    cancel: Cancellation<'_>,
) -> Result<Report, Error> {
    cancel.check()?;
    if source.len() > MAX_REPORT_BYTES {
        return Err(Error::Size);
    }
    if !snapshot.pe.ok || !matches!(snapshot.pe.machine, 0x014c | 0x8664) || snapshot.pe.is_dotnet {
        return Err(Error::UnsupportedPe);
    }
    let report: Report =
        serde_json::from_slice(source.strip_prefix(b"\xef\xbb\xbf").unwrap_or(source))?;
    if report.schema_version != 1
        || report.coverage.engine != "capa/vivisect"
        || report.coverage.scope != "discovered_static_functions"
        || report.coverage.function_rules > report.coverage.rules_supplied
        || report.matches.len() > report.coverage.static_matches
        || report.matches.len() > MAX_MATCHES
        || report.warnings.len() > MAX_WARNINGS
    {
        return Err(Error::Schema);
    }
    let raw = snapshot
        .file_bytes(0..snapshot.byte_len())
        .ok_or(Error::SampleIdentity)?;
    if report.sample.machine != snapshot.pe.machine
        || report.sample.byte_length != raw.len()
        || report.sample.sha256 != format!("{:x}", Sha256::digest(raw))
    {
        return Err(Error::SampleIdentity);
    }
    for hit in &report.matches {
        cancel.check()?;
        if hit.evidence.len() > hit.evidence_count
            || hit.evidence.len() > MAX_EVIDENCE_PER_MATCH
            || hit.rule_source.sha256.len() != 64
            || !hit
                .rule_source
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(Error::Schema);
        }
        verify_location(snapshot, raw, &hit.function)?;
        if hit
            .function
            .rva
            .is_some_and(|rva| !snapshot.has_file_backed_code_at(rva))
        {
            return Err(Error::Location);
        }
        for evidence in &hit.evidence {
            cancel.check()?;
            verify_location(snapshot, raw, &evidence.location)?;
        }
    }
    cancel.check()?;
    Ok(report)
}

fn verify_location(
    snapshot: &AnalysisSnapshot,
    raw: &[u8],
    location: &Location,
) -> Result<(), Error> {
    let address = || {
        location
            .address
            .as_deref()
            .and_then(|text| text.strip_prefix("0x"))
            .and_then(|digits| u64::from_str_radix(digits, 16).ok())
    };
    let mapped = match (location.kind.as_str(), location.rva, location.file_offset) {
        ("file", None, Some(offset)) => address() == Some(offset as u64) && offset < raw.len(),
        (kind @ ("absolute" | "relative"), Some(rva), Some(offset)) => {
            let expected = if kind == "absolute" {
                snapshot.pe.image_base.checked_add(u64::from(rva))
            } else {
                Some(u64::from(rva))
            };
            expected.is_some()
                && address() == expected
                && mapped_offset(raw, &snapshot.pe, rva, 1) == Some(offset)
        }
        // The exporter keeps unverified locations visible without creating links.
        ("absolute" | "relative" | "file", None, None) => address().is_some(),
        ("no address", None, None) => location.address.is_none(),
        _ => false,
    };
    mapped.then_some(()).ok_or(Error::Location)
}
