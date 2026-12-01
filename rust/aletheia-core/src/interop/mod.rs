//! Bounded, app-independent codecs for versioned annotation exchange.
//!
//! Decoding validates the document and its identity. Callers run the sample
//! checks against the snapshot that owns the original bytes.

pub mod annotations;
pub mod backend;
pub mod ida;
pub mod x64dbg;

use crate::project::{self, Project};
use serde::{Serialize, de::DeserializeOwned};

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("{format} exceeds the {limit}-byte limit.")]
    Size { format: &'static str, limit: usize },
    #[error("Invalid interop JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Unsupported {0} format or schema version.")]
    Schema(&'static str),
    #[error("Interop requires an x86 or x64 PE, got machine {0:#06x}.")]
    Machine(u16),
    #[error("Invalid SHA-256 for the original sample.")]
    Digest,
    #[error("The document does not match the sample SHA-256 and PE machine.")]
    Identity,
    #[error("The report is for RVA {reported:#x}. The selected function is at RVA {selected:#x}.")]
    Entry { reported: u32, selected: u32 },
    #[error("Invalid {0}.")]
    Invalid(&'static str),
    #[error("Invalid annotation at RVA {0:#x}.")]
    Annotation(u32),
    #[error("Duplicate annotation at RVA {0:#x}.")]
    DuplicateRva(u32),
    #[error("Reserved annotation types must be empty in schema 1.")]
    ReservedTypes,
    #[error("Add a function name or comment before exporting annotations.")]
    Empty,
    #[error("No annotations fit x64dbg's limits. Comments can contain up to 510 UTF-8 bytes.")]
    EmptyX64dbg,
    #[error(
        "Expected an uncompressed x64dbg JSON database. Use dbsave with database compression disabled."
    )]
    UncompressedX64dbg,
}

/// Encoded legacy annotations and the number written for each destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Export {
    pub bytes: Vec<u8>,
    pub names: usize,
    pub comments: usize,
    pub omitted_comments: usize,
}

fn check_size(bytes: &[u8], format: &'static str, limit: usize) -> Result<(), Error> {
    if bytes.len() > limit {
        return Err(Error::Size { format, limit });
    }
    Ok(())
}

fn from_json<T: DeserializeOwned>(
    bytes: &[u8],
    format: &'static str,
    limit: usize,
) -> Result<T, Error> {
    check_size(bytes, format, limit)?;
    Ok(serde_json::from_slice(bytes)?)
}

fn to_json<T: Serialize>(
    document: &T,
    format: &'static str,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    let bytes = serde_json::to_vec_pretty(document)?;
    check_size(&bytes, format, limit)?;
    Ok(bytes)
}

fn check_machine(machine: u16) -> Result<(), Error> {
    if matches!(machine, 0x014c | 0x8664) {
        Ok(())
    } else {
        Err(Error::Machine(machine))
    }
}

fn check_digest(sha256: &str) -> Result<(), Error> {
    if sha256.len() == 64
        && sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    {
        Ok(())
    } else {
        Err(Error::Digest)
    }
}

fn check_identity(actual: (&str, u16), expected: (&str, u16)) -> Result<(), Error> {
    check_machine(expected.1)?;
    check_digest(expected.0)?;
    if actual != expected {
        return Err(Error::Identity);
    }
    Ok(())
}

fn label(value: &str, limit: usize) -> bool {
    text(value, limit, &[])
}

fn text(value: &str, limit: usize, allowed_controls: &[char]) -> bool {
    !value.trim().is_empty()
        && value.len() <= limit
        && value
            .chars()
            .all(|ch| !ch.is_control() || allowed_controls.contains(&ch))
}

fn validate_export(project: &Project) -> Result<(), Error> {
    use std::collections::BTreeSet;

    check_digest(&project.sample_sha256)?;
    if project.function_names.is_empty() && project.function_comments.is_empty() {
        return Err(Error::Empty);
    }
    if project.function_names.len() > 4_096 || project.function_comments.len() > 256 {
        return Err(Error::Invalid("project annotation count"));
    }
    let mut seen = BTreeSet::new();
    for entry in &project.function_names {
        if entry.rva == 0 || !project::is_identifier(&entry.name, 128) {
            return Err(Error::Annotation(entry.rva));
        }
        if !seen.insert(entry.rva) {
            return Err(Error::DuplicateRva(entry.rva));
        }
    }
    seen.clear();
    for entry in &project.function_comments {
        if entry.rva == 0 || !project::valid_comment(&entry.text) {
            return Err(Error::Annotation(entry.rva));
        }
        if !seen.insert(entry.rva) {
            return Err(Error::DuplicateRva(entry.rva));
        }
    }
    Ok(())
}

#[cfg(test)]
fn sample_project(sha256: &str) -> Project {
    let mut project = Project::new("base.dll".into(), sha256.into());
    project.function_names.push(project::FunctionName {
        rva: 0x1008,
        name: "ReviewedAlpha".into(),
    });
    project.function_comments = vec![
        project::FunctionComment {
            rva: 0x1008,
            text: "line 1\nline 2".into(),
        },
        project::FunctionComment {
            rva: 0x1200,
            text: "é".repeat(256),
        },
    ];
    project
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::AnalysisSnapshot,
        cancellation::Cancellation,
        project::Bookmark,
        test_pe_builder::{CODE, PeBuilder, RDATA},
    };
    use annotations::{Origin, Report};
    use backend::{AnnotationReport, DecompilationReport};
    use serde_json::{Value, json};

    const HASH: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const X64: u16 = 0x8664;
    const X86: u16 = 0x014c;
    const ANNOTATIONS: &[u8] =
        include_bytes!("../../tests/fixtures/interop/backend-annotations.json");
    const DECOMPILATION: &[u8] =
        include_bytes!("../../tests/fixtures/interop/backend-decompilation.json");
    const NEUTRAL: &[u8] = include_bytes!("../../tests/fixtures/interop/neutral.json");
    const IDA: &[u8] = include_bytes!("../../tests/fixtures/interop/ida.json");
    const X64DBG: &[u8] = include_bytes!("../../tests/fixtures/interop/x64dbg.json");

    fn value(fixture: &[u8]) -> Value {
        serde_json::from_slice(fixture).unwrap()
    }

    fn bytes(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn snapshot() -> AnalysisSnapshot {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x80], CODE);
        builder.entry(text, 8);
        assert_eq!(builder.section_rva(text), 0x1000);
        let read_only = builder.section(".rdata", &[0; 32], RDATA);
        assert_eq!(builder.section_rva(read_only), 0x2000);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
        assert!(snapshot.pe.ok);
        snapshot
    }

    #[test]
    fn backend_report_requires_matching_identity_and_valid_name_and_type_evidence() {
        let report = AnnotationReport::decode(ANNOTATIONS, HASH, X64).unwrap();
        assert_eq!(report.functions[0].rva, 0x1008);
        assert_eq!(report.functions[0].name.as_deref(), Some("ReviewedAlpha"));
        assert!(matches!(
            AnnotationReport::decode(ANNOTATIONS, &"b".repeat(64), X64),
            Err(Error::Identity)
        ));
        assert!(matches!(
            AnnotationReport::decode(ANNOTATIONS, HASH, X86),
            Err(Error::Identity)
        ));
        assert!(matches!(
            AnnotationReport::decode(ANNOTATIONS, HASH, 0xaa64),
            Err(Error::Machine(0xaa64))
        ));
        let mut fixture = value(ANNOTATIONS);
        fixture["functions"][0]["signature"]["parameters"][0]["ty"] = json!("void");
        assert!(matches!(
            AnnotationReport::decode(&bytes(&fixture), HASH, X64),
            Err(Error::Annotation(0x1008))
        ));
        fixture["functions"][0]["signature"] = Value::Null;
        fixture["functions"][0]["signature_issue"] = json!("unsupported_signature");
        assert!(AnnotationReport::decode(&bytes(&fixture), HASH, X64).is_ok());
        let row = fixture["functions"][0].clone();
        fixture["functions"].as_array_mut().unwrap().push(row);
        fixture["coverage"]["functions_scanned"] = json!(2);
        fixture["coverage"]["functions_reported"] = json!(2);
        assert!(matches!(
            AnnotationReport::decode(&bytes(&fixture), HASH, X64),
            Err(Error::DuplicateRva(0x1008))
        ));
    }

    #[test]
    fn backend_decoders_leave_file_backing_checks_to_the_snapshot_owner() {
        let snapshot = snapshot();
        let sha256 = snapshot.sha256(Cancellation::NEVER).unwrap();
        let mut annotations = value(ANNOTATIONS);
        let mut decompilation = value(DECOMPILATION);
        annotations["sample_sha256"] = json!(sha256);
        decompilation["sample_sha256"] = json!(sha256);
        let check_annotations = |fixture: &Value| {
            AnnotationReport::decode(&bytes(fixture), sha256, X64)
                .unwrap()
                .sample_checks()
                .validate(&snapshot, Cancellation::NEVER)
        };
        let check_decompilation = |fixture: &Value| {
            DecompilationReport::decode(&bytes(fixture), sha256, X64, 0x1008)
                .unwrap()
                .sample_checks()
                .validate(&snapshot, Cancellation::NEVER)
        };
        check_annotations(&annotations).unwrap();
        check_decompilation(&decompilation).unwrap();
        annotations["functions"][0]["rva"] = json!(0x4000);
        decompilation["source_locations"][0]["rva"] = json!(0x2000);
        assert!(
            check_annotations(&annotations)
                .unwrap_err()
                .contains("0x4000")
        );
        assert!(
            check_decompilation(&decompilation)
                .unwrap_err()
                .contains("0x2000")
        );
    }

    #[test]
    fn decompilation_requires_exact_entry_valid_text_and_unique_lines() {
        let target = 0x1008;
        let mut fixture = value(DECOMPILATION);
        let check =
            |fixture: &Value| DecompilationReport::decode(&bytes(fixture), HASH, X64, target);
        let report = check(&fixture).unwrap();
        assert_eq!(report.source_locations[0].rva, 0x100c);
        assert!(matches!(
            DecompilationReport::decode(DECOMPILATION, HASH, X64, 0x100c),
            Err(Error::Entry { .. })
        ));
        assert!(matches!(
            DecompilationReport::decode(DECOMPILATION, &"b".repeat(64), X64, target),
            Err(Error::Identity)
        ));
        assert!(matches!(
            DecompilationReport::decode(DECOMPILATION, HASH, X86, target),
            Err(Error::Identity)
        ));
        fixture["source_locations"][0]["line"] = json!(4);
        assert!(check(&fixture).is_err());
        fixture["source_locations"] =
            json!([{"line": 2, "rva": 0x100c}, {"line": 2, "rva": 0x100d}]);
        assert!(check(&fixture).is_err());
        fixture["source_locations"] = json!([{"line": 1, "rva": 0x100c}]);
        fixture["source"] = json!("test\u{007f}\ncode");
        assert!(check(&fixture).is_err());
    }

    #[test]
    fn report_byte_row_and_source_limits_fail_closed() {
        let oversized = vec![b' '; backend::MAX_ANNOTATION_BYTES + 1];
        assert!(matches!(
            AnnotationReport::decode(&oversized, HASH, X64),
            Err(Error::Size { .. })
        ));
        assert!(matches!(
            DecompilationReport::decode(&oversized, HASH, X64, 0x1008),
            Err(Error::Size { .. })
        ));
        assert!(matches!(
            Report::decode(&oversized, HASH, X64),
            Err(Error::Size { .. })
        ));
        assert!(matches!(
            x64dbg::decode(&oversized),
            Err(Error::Size { .. })
        ));

        let mut fixture = value(ANNOTATIONS);
        let row = fixture["functions"][0].clone();
        fixture["functions"] = json!(vec![row; 4_097]);
        fixture["coverage"]["functions_scanned"] = json!(4_097);
        fixture["coverage"]["functions_reported"] = json!(4_097);
        assert!(matches!(
            AnnotationReport::decode(&bytes(&fixture), HASH, X64),
            Err(Error::Invalid(_))
        ));

        let mut neutral = value(NEUTRAL);
        let row = neutral["labels"][0].clone();
        neutral["labels"] = json!(vec![row; 4_097]);
        assert!(matches!(
            Report::decode(&bytes(&neutral), HASH, X64),
            Err(Error::Invalid("neutral annotation row count"))
        ));
        let mut debugger = value(X64DBG);
        let row = debugger["labels"][0].clone();
        debugger["labels"] = json!(vec![row; 4_353]);
        assert!(matches!(
            x64dbg::decode(&bytes(&debugger)),
            Err(Error::Invalid("x64dbg annotation row count"))
        ));

        let mut source = value(DECOMPILATION);
        let check =
            |fixture: &Value| DecompilationReport::decode(&bytes(fixture), HASH, X64, 0x1008);
        source["source"] = json!("line\n".repeat(4095) + "end");
        assert!(check(&source).is_ok());
        source["source"] = json!("line\n".repeat(4096) + "end");
        assert!(check(&source).is_err());
        source["source"] = json!("x".repeat(256 * 1024) + "\ny");
        assert!(check(&source).is_err());
        source["source"] = json!("x\ny");
        source["warnings"] = json!(vec!["warning"; 17]);
        assert!(check(&source).is_err());
    }

    #[test]
    fn legacy_encoders_preserve_byte_exact_workbench_output() {
        let project = sample_project(HASH);
        let ida = ida::encode(&project).unwrap();
        let x64dbg = x64dbg::encode(&project, "base.dll").unwrap();
        assert_eq!(ida.bytes, IDA.strip_suffix(b"\n").unwrap_or(IDA));
        assert_eq!(x64dbg.bytes, X64DBG.strip_suffix(b"\n").unwrap_or(X64DBG));
        assert_eq!((ida.names, ida.comments, ida.omitted_comments), (1, 2, 0));
        assert_eq!(
            (x64dbg.names, x64dbg.comments, x64dbg.omitted_comments),
            (1, 1, 1)
        );
        assert_eq!(x64dbg::extension(X64).unwrap(), "dd64");
        assert_eq!(x64dbg::extension(X86).unwrap(), "dd32");
        assert!(matches!(
            x64dbg::encode(&project, &"a".repeat(256)),
            Err(Error::Invalid(_))
        ));
        assert!(matches!(
            x64dbg::encode(&project, "base\r.dll"),
            Err(Error::Invalid(_))
        ));
    }

    #[test]
    fn debugger_database_reads_uncompressed_rows_without_binding_a_sample() {
        let database = x64dbg::decode(X64DBG).unwrap();
        assert_eq!(database.labels[0].rva, 0x1008);
        assert_eq!(database.labels[0].module, "base.dll");
        assert!(database.labels[0].manual);
        assert_eq!(database.comments[0].text, "line 1\nline 2");
        assert_eq!(database.provenance.unwrap().sample_sha256, HASH);
        let mut legacy = value(X64DBG);
        legacy.as_object_mut().unwrap().remove("aletheia");
        legacy["bookmarks"] = json!([{"module":"other.dll","address":"0x1688"}]);
        legacy["labels"][0]["address"] = json!("0x0000000000001008");
        legacy["comments"][0]["address"] = json!(0x1020);
        let decoded = x64dbg::decode(&bytes(&legacy)).unwrap();
        assert!(decoded.provenance.is_none());
        assert_eq!(decoded.labels[0].rva, 0x1008);
        assert_eq!(decoded.comments[0].rva, 0x1020);
        assert!(matches!(
            x64dbg::decode(b"\x04\x22\x4d\x18compressed"),
            Err(Error::UncompressedX64dbg)
        ));
        legacy["labels"][0]["address"] = json!("0x100000000");
        assert!(x64dbg::decode(&bytes(&legacy)).is_err());
        legacy["labels"][0]["address"] = json!("0x1008");
        legacy["comments"][0]["text"] = json!("é".repeat(256));
        assert!(x64dbg::decode(&bytes(&legacy)).is_err());
    }

    #[test]
    fn neutral_report_preserves_sources_and_rebased_addresses() {
        let report = Report::decode(NEUTRAL, HASH, X64).unwrap();
        assert_eq!(report.image_base, 0xffff_f800_0010_0000);
        assert_eq!(report.labels[0].source.origin, Origin::Assistant);
        assert_eq!(report.address_comments[1].source.origin, Origin::Import);
        assert_eq!(report.coverage.functions_reported, 1);
        let encoded = report.encode().unwrap();
        assert_eq!(value(&encoded), value(NEUTRAL));
        assert_eq!(Report::decode(&encoded, HASH, X64).unwrap(), report);
        assert!(matches!(
            Report::decode(NEUTRAL, &"b".repeat(64), X64),
            Err(Error::Identity)
        ));
        assert!(matches!(
            Report::decode(NEUTRAL, HASH, X86),
            Err(Error::Identity)
        ));

        let mut fresh = Report::new(report.producer.clone(), HASH.into(), X64, report.image_base);
        fresh.function_names = report.function_names;
        assert!(fresh.encode().is_err());
        fresh.coverage = report.coverage;
        assert!(fresh.encode().is_ok());
    }

    #[test]
    fn neutral_codec_rejects_duplicate_keys_oversize_text_and_reserved_types() {
        let mut fixture = value(NEUTRAL);
        let check = |fixture: &Value| Report::decode(&bytes(fixture), HASH, X64);
        fixture["types"] = json!([{"name": "Reserved"}]);
        assert!(matches!(check(&fixture), Err(Error::ReservedTypes)));
        fixture["types"] = json!([]);
        fixture["address_comments"][1]["value"]["slot"] = json!("eol");
        assert!(check(&fixture).is_err());
        fixture["address_comments"][1]["value"]["slot"] = json!("plate");
        fixture["address_comments"][1]["value"]["text"] = json!("x".repeat(4_097));
        assert!(check(&fixture).is_err());
        fixture["address_comments"][1]["value"]["text"] = json!("x");
        fixture["labels"][0]["source"]["tool_version"] = json!("9\n1");
        assert!(check(&fixture).is_err());
        fixture["labels"][0]["source"]["tool_version"] = json!("9.1");
        fixture["image_base"] = json!(0xffff_f800_0010_0000_u64);
        assert!(check(&fixture).is_err());

        let mut report = Report::decode(NEUTRAL, HASH, X64).unwrap();
        let bookmark = report.bookmarks[0].source.clone();
        report.bookmarks[0].value = Bookmark::Code {
            entry_rva: 0x1008,
            instruction_rva: None,
        };
        report.bookmarks.push(annotations::Sourced {
            value: Bookmark::Code {
                entry_rva: 0x1008,
                instruction_rva: Some(0x1008),
            },
            source: bookmark,
        });
        assert!(report.encode().is_err());
    }

    #[test]
    fn neutral_sample_validation_checks_bookmarks_and_annotation_bytes() {
        let mut report = Report::decode(NEUTRAL, HASH, X64).unwrap();
        let snapshot = snapshot();
        let validate = |report: &Report| report.validate_sample(&snapshot, Cancellation::NEVER);
        assert!(validate(&report).unwrap_err().contains("SHA-256"));
        report.sample_sha256 = snapshot.sha256(Cancellation::NEVER).unwrap().into();
        validate(&report).unwrap();
        report.bookmarks[1].value = Bookmark::Hex {
            file_offset: snapshot.byte_len() as u32,
        };
        assert!(validate(&report).unwrap_err().contains("hex bookmark"));
        report.bookmarks[1].value = Bookmark::Hex { file_offset: 0 };
        report.address_comments[0].value.rva = 0x2000;
        assert!(validate(&report).unwrap_err().contains("0x2000"));
    }
}
