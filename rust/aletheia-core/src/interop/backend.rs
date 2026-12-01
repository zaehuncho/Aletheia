//! Wire-compatible decoders for backend annotations and pseudocode.

use super::{Error, check_identity, from_json, label, text};
use crate::project::{self, SampleChecks, SignatureParameter};
use serde::{Deserialize, Serialize};

pub const MAX_ANNOTATION_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_DECOMPILATION_BYTES: usize = 2 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 4096;
const MAX_SOURCE_BYTES: usize = 256 * 1024;
const MAX_SOURCE_LINES: usize = 4096;

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub functions_scanned: u32,
    pub functions_reported: u32,
    pub analysis_timed_out: bool,
    pub limit_reached: Option<String>,
}

impl Coverage {
    pub(super) fn valid_for(&self, functions: usize) -> bool {
        self.functions_reported as usize == functions
            && self.functions_scanned >= self.functions_reported
            && self
                .limit_reached
                .as_deref()
                .is_none_or(|reason| label(reason, 64))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnnotationReport {
    format: String,
    schema_version: u32,
    pub backend: String,
    pub backend_version: String,
    pub sample_sha256: String,
    pub pe_machine: u16,
    pub coverage: Coverage,
    pub functions: Vec<Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub rva: u32,
    pub name: Option<String>,
    pub name_source: Option<String>,
    pub signature: Option<Signature>,
    pub type_source: Option<String>,
    pub prototype: Option<String>,
    pub signature_issue: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub return_type: String,
    pub parameters: Vec<SignatureParameter>,
}

impl AnnotationReport {
    pub fn decode(bytes: &[u8], sha256: &str, machine: u16) -> Result<Self, Error> {
        let mut report: Self = from_json(bytes, "Backend annotation report", MAX_ANNOTATION_BYTES)?;
        if report.format != "aletheia-backend-annotations" || report.schema_version != 1 {
            return Err(Error::Schema("backend annotation"));
        }
        check_identity(
            (&report.sample_sha256, report.pe_machine),
            (sha256, machine),
        )?;
        if !label(&report.backend, 64)
            || !label(&report.backend_version, 64)
            || report.functions.len() > MAX_FUNCTIONS
            || !report.coverage.valid_for(report.functions.len())
        {
            return Err(Error::Invalid(
                "backend annotation origin, coverage, or function count",
            ));
        }
        report.functions.sort_unstable_by_key(|entry| entry.rva);
        if let Some(pair) = report
            .functions
            .windows(2)
            .find(|pair| pair[0].rva == pair[1].rva)
        {
            return Err(Error::DuplicateRva(pair[0].rva));
        }
        for entry in &report.functions {
            if !entry.valid() {
                return Err(Error::Annotation(entry.rva));
            }
        }
        Ok(report)
    }

    pub fn sample_checks(&self) -> SampleChecks {
        SampleChecks::annotation_addresses(self.functions.iter().map(|entry| entry.rva).collect())
    }
}

impl Entry {
    fn valid(&self) -> bool {
        let has_type = self.signature.is_some() || self.prototype.is_some();
        self.rva != 0
            && (self.name.is_some() || has_type)
            && self.name.is_some() == self.name_source.is_some()
            && has_type == self.type_source.is_some()
            && (self.signature_issue.is_none()
                || (self.signature.is_none() && self.prototype.is_some()))
            && self
                .name
                .as_deref()
                .is_none_or(|name| project::is_identifier(name, 128))
            && self.signature.as_ref().is_none_or(|signature| {
                project::valid_signature(&signature.return_type, &signature.parameters)
            })
            && self
                .prototype
                .as_deref()
                .is_none_or(|prototype| label(prototype, 2048))
            && [&self.name_source, &self.type_source, &self.signature_issue]
                .into_iter()
                .flatten()
                .all(|value| label(value, 64))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DecompilationReport {
    format: String,
    schema_version: u32,
    pub backend: String,
    pub backend_version: String,
    pub sample_sha256: String,
    pub pe_machine: u16,
    pub entry_rva: u32,
    pub name: String,
    pub source: String,
    pub source_locations: Vec<SourceLocation>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocation {
    pub line: usize,
    pub rva: u32,
}

impl DecompilationReport {
    pub fn decode(bytes: &[u8], sha256: &str, machine: u16, rva: u32) -> Result<Self, Error> {
        let mut report: Self = from_json(
            bytes,
            "Backend decompilation report",
            MAX_DECOMPILATION_BYTES,
        )?;
        if report.format != "aletheia-backend-decompilation" || report.schema_version != 1 {
            return Err(Error::Schema("backend decompilation"));
        }
        check_identity(
            (&report.sample_sha256, report.pe_machine),
            (sha256, machine),
        )?;
        if rva == 0 {
            return Err(Error::Invalid("selected function RVA"));
        }
        if report.entry_rva != rva {
            return Err(Error::Entry {
                reported: report.entry_rva,
                selected: rva,
            });
        }
        let lines = report.source.split('\n').count();
        if !label(&report.backend, 64)
            || !label(&report.backend_version, 64)
            || !label(&report.name, 1024)
            || !text(&report.source, MAX_SOURCE_BYTES, &['\n', '\t'])
            || lines > MAX_SOURCE_LINES
            || report.warnings.len() > 16
            || report
                .warnings
                .iter()
                .any(|warning| !text(warning, 4096, &['\n', '\t']))
            || report.source_locations.len() > lines
        {
            return Err(Error::Invalid(
                "backend pseudocode origin, text, or report limits",
            ));
        }
        report
            .source_locations
            .sort_unstable_by_key(|location| location.line);
        if report
            .source_locations
            .iter()
            .any(|location| location.rva == 0 || !(1..=lines).contains(&location.line))
            || report
                .source_locations
                .windows(2)
                .any(|pair| pair[0].line == pair[1].line)
        {
            return Err(Error::Invalid("backend pseudocode source locations"));
        }
        Ok(report)
    }

    pub fn sample_checks(&self) -> SampleChecks {
        SampleChecks::annotation_addresses(
            std::iter::once(self.entry_rva)
                .chain(self.source_locations.iter().map(|location| location.rva))
                .collect(),
        )
    }
}
