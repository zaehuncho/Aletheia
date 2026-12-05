//! Wire-compatible decoders for backend annotations and pseudocode.

use super::{Error, check_identity, from_json, label, text};
use crate::pe::PeInfo;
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tail_boundary: Option<TailBoundary>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocation {
    pub line: usize,
    pub rva: u32,
}

/// A Ghidra render that preserves an independently recognized tail boundary.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TailBoundary {
    pub target_rva: u32,
    pub jump_bytes: Vec<u8>,
}

impl TailBoundary {
    fn describes_jump(&self, entry: u32) -> bool {
        let displacement = match self.jump_bytes.as_slice() {
            [0xeb, offset] => i64::from(*offset as i8),
            [0xe9, a, b, c, d] => i64::from(i32::from_le_bytes([*a, *b, *c, *d])),
            _ => return false,
        };
        let Some(end) = entry.checked_add(self.jump_bytes.len() as u32) else {
            return false;
        };
        entry != 0
            && self.target_rva != 0
            && !(entry..end).contains(&self.target_rva)
            && i64::from(end) + displacement == i64::from(self.target_rva)
    }

    pub fn matches_report(
        &self,
        backend: &str,
        machine: u16,
        entry: u32,
        mut anchors: impl Iterator<Item = u32>,
    ) -> bool {
        backend == "ghidra"
            && machine == 0x8664
            && self.describes_jump(entry)
            && anchors.next() == Some(entry)
            && anchors.all(|rva| rva == entry)
    }

    /// Check every encoded byte and the branch target against the actual PE.
    pub fn matches_image(&self, entry: u32, image: &PeInfo, raw: &[u8]) -> bool {
        fn code_byte(image: &PeInfo, raw: &[u8], rva: u32) -> Option<u8> {
            if rva < image.size_of_headers {
                return None;
            }
            let mut sections = image
                .sections
                .iter()
                .filter(|section| section.contains_rva(rva));
            let section = sections.next()?;
            let delta = rva - section.vaddr;
            if sections.next().is_some()
                || !section.executable
                || section.raw_ptr == 0
                || delta >= section.raw_size
            {
                return None;
            }
            raw.get(section.raw_ptr.checked_add(delta)? as usize)
                .copied()
        }

        image.ok
            && image.machine == 0x8664
            && self.describes_jump(entry)
            && code_byte(image, raw, self.target_rva).is_some()
            && self
                .jump_bytes
                .iter()
                .enumerate()
                .all(|(index, &byte)| code_byte(image, raw, entry + index as u32) == Some(byte))
    }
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
        if report.tail_boundary.as_ref().is_some_and(|boundary| {
            !boundary.matches_report(
                &report.backend,
                report.pe_machine,
                report.entry_rva,
                report.source_locations.iter().map(|location| location.rva),
            )
        }) {
            return Err(Error::Invalid("backend pseudocode tail boundary"));
        }
        Ok(report)
    }

    pub fn sample_checks(&self) -> SampleChecks {
        SampleChecks::annotation_addresses(
            std::iter::once(self.entry_rva)
                .chain(self.source_locations.iter().map(|location| location.rva))
                .chain(
                    self.tail_boundary
                        .as_ref()
                        .map(|boundary| boundary.target_rva),
                )
                .collect(),
        )
    }
}

#[cfg(test)]
mod tail_boundary_tests {
    use super::*;

    #[test]
    fn direct_tail_boundary_requires_wrapper_anchors_and_exact_executable_bytes() {
        let entry = 0x1010;
        let target = 0x1000;
        let boundary = TailBoundary {
            target_rva: target,
            jump_bytes: vec![0xe9, 0xeb, 0xff, 0xff, 0xff],
        };
        let mut image = crate::pe::parse_bytes(&[]);
        image.ok = true;
        image.machine = 0x8664;
        image.size_of_headers = 8;
        image.sections.push(crate::pe::Section {
            name: ".text".into(),
            vaddr: target,
            vsize: 32,
            raw_ptr: 8,
            raw_size: 32,
            entropy: 0.0,
            readable: true,
            writable: false,
            executable: true,
        });
        let mut raw = [0x90; 40];
        raw[24..29].copy_from_slice(&boundary.jump_bytes);
        assert!(boundary.matches_report("ghidra", 0x8664, entry, [entry, entry].into_iter()));
        assert!(boundary.matches_image(entry, &image, &raw));
        assert!(!boundary.matches_report("ghidra", 0x8664, entry, [target].into_iter()));
        assert!(!boundary.matches_report("ghidra", 0x8664, entry, std::iter::empty()));

        let mut incorrect_target = boundary.clone();
        incorrect_target.target_rva += 1;
        assert!(!incorrect_target.matches_image(entry, &image, &raw));
        raw[24] = 0xe8;
        assert!(!boundary.matches_image(entry, &image, &raw));
        raw[24] = 0xe9;
        image.sections.push(image.sections[0].clone());
        assert!(!boundary.matches_image(entry, &image, &raw));

        assert!(
            TailBoundary {
                target_rva: target,
                jump_bytes: vec![0xeb, 0xee]
            }
            .matches_report("ghidra", 0x8664, entry, [entry].into_iter())
        );
        assert!(
            !TailBoundary {
                target_rva: entry + 1,
                jump_bytes: vec![0xeb, 0xff]
            }
            .matches_report("ghidra", 0x8664, entry, [entry].into_iter())
        );
    }
}
