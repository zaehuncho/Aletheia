use crate::job_cancellation::JobCancellation;
use crate::project::{self, SampleChecks, SignatureParameter};
use crate::workspace::Session;
use serde::{Deserialize, Serialize};

pub(crate) const MAX_REPORT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_FUNCTIONS: usize = 4096;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Report {
    format: String,
    schema_version: u32,
    backend: String,
    backend_version: String,
    sample_sha256: String,
    pe_machine: u16,
    coverage: Coverage,
    functions: Vec<Entry>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Coverage {
    functions_scanned: u32,
    functions_reported: u32,
    analysis_timed_out: bool,
    limit_reached: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    rva: u32,
    name: Option<String>,
    name_source: Option<String>,
    signature: Option<Signature>,
    type_source: Option<String>,
    prototype: Option<String>,
    signature_issue: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Signature {
    return_type: String,
    parameters: Vec<SignatureParameter>,
}

fn label(value: &str, max_bytes: usize) -> bool {
    !value.trim().is_empty() && value.len() <= max_bytes && !value.chars().any(char::is_control)
}

impl Report {
    pub(crate) fn read(
        bytes: &[u8],
        session: &Session,
        cancel: Option<&JobCancellation>,
    ) -> Result<Self, String> {
        let pe = session.snapshot.metadata().pe;
        if !pe.ok || !matches!(pe.machine, 0x8664 | 0x014c) {
            return Err("Backend annotations require an original x86 or x64 PE sample.".into());
        }
        let report = Self::decode(bytes, &session.sample_sha256, pe.machine)?;
        let addresses = report.functions.iter().map(|entry| entry.rva).collect();
        session
            .snapshot
            .validate_project(SampleChecks::annotation_addresses(addresses), cancel)?;
        Ok(report)
    }

    fn decode(bytes: &[u8], sample_sha256: &str, machine: u16) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_REPORT_BYTES {
            return Err("Backend annotation reports are limited to 4 MiB.".into());
        }
        let mut report: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("Invalid backend annotation report: {error}"))?;
        if report.format != "aletheia-backend-annotations" || report.schema_version != 1 {
            return Err("Unsupported backend annotation format or schema version.".into());
        }
        if report.sample_sha256 != sample_sha256 || report.pe_machine != machine {
            return Err("The backend annotation report does not match the open sample’s SHA-256 and PE machine.".into());
        }
        if !label(&report.backend, 64)
            || !label(&report.backend_version, 64)
            || report.functions.len() > MAX_FUNCTIONS
            || report.coverage.functions_reported as usize != report.functions.len()
            || report.coverage.functions_scanned < report.coverage.functions_reported
            || report
                .coverage
                .limit_reached
                .as_deref()
                .is_some_and(|value| !label(value, 64))
        {
            return Err("Invalid backend annotation origin, coverage, or function count.".into());
        }
        report.functions.sort_unstable_by_key(|entry| entry.rva);
        if report
            .functions
            .windows(2)
            .any(|pair| pair[0].rva == pair[1].rva)
        {
            return Err("The backend annotation report contains duplicate function RVAs.".into());
        }
        for entry in &report.functions {
            if entry.rva == 0
                || (entry.name.is_none() && entry.signature.is_none() && entry.prototype.is_none())
                || entry.name.is_some() != entry.name_source.is_some()
                || (entry.signature.is_some() || entry.prototype.is_some())
                    != entry.type_source.is_some()
                || (entry.signature_issue.is_some()
                    && (entry.signature.is_some() || entry.prototype.is_none()))
                || entry
                    .name
                    .as_deref()
                    .is_some_and(|name| !project::is_identifier(name, 128))
                || entry.signature.as_ref().is_some_and(|signature| {
                    !project::valid_signature(&signature.return_type, &signature.parameters)
                })
                || entry
                    .prototype
                    .as_deref()
                    .is_some_and(|value| !label(value, 2048))
                || [
                    &entry.name_source,
                    &entry.type_source,
                    &entry.signature_issue,
                ]
                .into_iter()
                .flatten()
                .any(|value| !label(value, 64))
            {
                return Err(format!(
                    "Invalid backend annotation at RVA {:#x}.",
                    entry.rva
                ));
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn backend_report_requires_matching_identity_and_valid_name_and_type_evidence() {
        let hash = "a".repeat(64);
        let mut fixture = json!({
            "format": "aletheia-backend-annotations", "schema_version": 1,
            "backend": "ghidra", "backend_version": "12.1.2",
            "sample_sha256": hash, "pe_machine": 0x8664,
            "coverage": { "functions_scanned": 1, "functions_reported": 1, "analysis_timed_out": false },
            "functions": [{ "rva": 0x1008, "name": "ReviewedAlpha", "name_source": "user_defined",
                "signature": { "return_type": "int32_t", "parameters": [{ "name": "input", "ty": "int32_t" }] },
                "type_source": "user_defined", "prototype": "int __fastcall ReviewedAlpha(int input)" }],
        });
        let bytes = serde_json::to_vec(&fixture).unwrap();
        let report = Report::decode(&bytes, &hash, 0x8664).unwrap();
        assert_eq!(report.functions[0].rva, 0x1008);
        assert!(Report::decode(&bytes, &"b".repeat(64), 0x8664).is_err());
        assert!(Report::decode(&bytes, &hash, 0x014c).is_err());
        fixture["functions"][0]["signature"]["parameters"][0]["ty"] = json!("void");
        assert!(Report::decode(&serde_json::to_vec(&fixture).unwrap(), &hash, 0x8664).is_err());
        fixture["functions"][0]["signature"] = serde_json::Value::Null;
        fixture["functions"][0]["signature_issue"] = json!("unsupported_signature");
        assert!(Report::decode(&serde_json::to_vec(&fixture).unwrap(), &hash, 0x8664).is_ok());
        let row = fixture["functions"][0].clone();
        fixture["functions"].as_array_mut().unwrap().push(row);
        fixture["coverage"]["functions_scanned"] = json!(2);
        fixture["coverage"]["functions_reported"] = json!(2);
        assert!(Report::decode(&serde_json::to_vec(&fixture).unwrap(), &hash, 0x8664).is_err());
    }
}
