use crate::job_cancellation::JobCancellation;
use crate::project::SampleChecks;
use crate::workspace::Session;
use aletheia_core::interop::backend::TailBoundary;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_REPORT_BYTES: u64 = 2 * 1024 * 1024;
const MAX_SOURCE_BYTES: usize = 256 * 1024;
const MAX_SOURCE_LINES: usize = 4096;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    format: String,
    schema_version: u32,
    backend: String,
    backend_version: String,
    sample_sha256: String,
    pe_machine: u16,
    entry_rva: u32,
    name: String,
    source: String,
    source_locations: Vec<SourceLocation>,
    warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tail_boundary: Option<TailBoundary>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SourceLocation {
    line: usize,
    rva: u32,
}

fn text_is_valid(value: &str, max_bytes: usize, multiline: bool) -> bool {
    !value.trim().is_empty()
        && value.len() <= max_bytes
        && value
            .chars()
            .all(|c| !c.is_control() || (multiline && matches!(c, '\n' | '\t')))
}

impl Report {
    pub(crate) fn read(
        bytes: &[u8],
        session: &Session,
        address: u64,
        cancel: Option<&JobCancellation>,
    ) -> Result<Self, String> {
        let pe = session.snapshot.metadata().pe;
        if !pe.ok || !matches!(pe.machine, 0x8664 | 0x014c) {
            return Err("Backend pseudocode requires an original x86 or x64 PE sample.".into());
        }
        let rva = address
            .checked_sub(pe.image_base)
            .and_then(|rva| u32::try_from(rva).ok())
            .filter(|&rva| rva != 0)
            .ok_or("Select a PE function before opening backend pseudocode.")?;
        let report = Self::decode(bytes, &session.sample_sha256, pe.machine, rva)?;
        let addresses = std::iter::once(report.entry_rva)
            .chain(report.source_locations.iter().map(|location| location.rva))
            .chain(
                report
                    .tail_boundary
                    .as_ref()
                    .map(|boundary| boundary.target_rva),
            )
            .collect();
        session
            .snapshot
            .validate_project(SampleChecks::annotation_addresses(addresses), cancel)?;
        Ok(report)
    }

    fn decode(bytes: &[u8], sha256: &str, machine: u16, rva: u32) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_REPORT_BYTES {
            return Err("Backend pseudocode reports are limited to 2 MiB.".into());
        }
        let mut report: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("Invalid backend pseudocode report: {error}"))?;
        if report.format != "aletheia-backend-decompilation" || report.schema_version != 1 {
            return Err("Unsupported backend decompilation format or schema version.".into());
        }
        if report.sample_sha256 != sha256 || report.pe_machine != machine {
            return Err("The backend pseudocode report does not match the open sample’s SHA-256 and PE machine.".into());
        }
        if report.entry_rva != rva {
            return Err(format!(
                "The report is for RVA {:#x}. The selected function is at RVA {rva:#x}.",
                report.entry_rva
            ));
        }
        let lines = report.source.split('\n').count();
        if !text_is_valid(&report.backend, 64, false)
            || !text_is_valid(&report.backend_version, 64, false)
            || !text_is_valid(&report.name, 1024, false)
            || !text_is_valid(&report.source, MAX_SOURCE_BYTES, true)
            || lines > MAX_SOURCE_LINES
            || report.warnings.len() > 16
            || report
                .warnings
                .iter()
                .any(|warning| !text_is_valid(warning, 4096, true))
            || report.source_locations.len() > lines
        {
            return Err("Invalid backend pseudocode origin, text, or report limits.".into());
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
            return Err("Invalid backend pseudocode source locations.".into());
        }
        if report.tail_boundary.as_ref().is_some_and(|boundary| {
            !boundary.matches_report(
                &report.backend,
                report.pe_machine,
                report.entry_rva,
                report.source_locations.iter().map(|location| location.rva),
            )
        }) {
            return Err("Invalid backend pseudocode tail boundary.".into());
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn requires_the_exact_function_snapshot_and_one_in_range_location_per_line() {
        let hash = "1".repeat(64);
        let mut fixture = json!({
            "format": "aletheia-backend-decompilation", "schema_version": 1,
            "backend": "ghidra", "backend_version": "12.1.2", "sample_sha256": hash,
            "pe_machine": 0x8664, "entry_rva": 0x1008, "name": "Alpha",
            "source": "int Alpha(void) {\n  return 42;\n}", "warnings": [],
            "source_locations": [{"line":2,"rva":0x100c}],
        });
        let bytes = serde_json::to_vec(&fixture).unwrap();
        let report = Report::decode(&bytes, &hash, 0x8664, 0x1008).unwrap();
        assert_eq!(report.source_locations[0].rva, 0x100c);
        assert!(Report::decode(&bytes, &hash, 0x8664, 0x100c).is_err());
        assert!(Report::decode(&bytes, &"2".repeat(64), 0x8664, 0x1008).is_err());
        assert!(Report::decode(&bytes, &hash, 0x014c, 0x1008).is_err());
        let check = |fixture: &serde_json::Value| {
            Report::decode(&serde_json::to_vec(fixture).unwrap(), &hash, 0x8664, 0x1008)
        };
        fixture["source_locations"][0]["line"] = json!(4);
        assert!(check(&fixture).is_err());
        fixture["source_locations"] = json!([{"line":2,"rva":0x100c}, {"line":2,"rva":0x100d}]);
        assert!(check(&fixture).is_err());
        fixture["source_locations"][0]["line"] = json!(1);
        fixture["source"] = json!("test\u{007f}\ncode");
        assert!(check(&fixture).is_err());
    }

    #[test]
    fn accepts_direct_tail_metadata_with_wrapper_locations() {
        let hash = "3".repeat(64);
        let mut fixture = json!({
            "format": "aletheia-backend-decompilation", "schema_version": 1,
            "backend": "ghidra", "backend_version": "12.2", "sample_sha256": hash,
            "pe_machine": 0x8664, "entry_rva": 0x1010, "name": "Wrapper",
            "source": "return Target();", "warnings": [],
            "source_locations": [{"line":1,"rva":0x1010}],
            "tail_boundary": {"target_rva":0x1000,"jump_bytes":[235,238]},
        });
        let decode = |fixture: &serde_json::Value| {
            Report::decode(&serde_json::to_vec(fixture).unwrap(), &hash, 0x8664, 0x1010)
        };
        assert_eq!(
            decode(&fixture).unwrap().tail_boundary.unwrap().target_rva,
            0x1000
        );
        fixture["source_locations"][0]["rva"] = json!(0x1000);
        assert!(decode(&fixture).is_err());
    }
}
