//! IOC extraction over an MSVC-built fixture (suite plan T11-P2, the T11-M2
//! acceptance shape). `tests/fixtures/intel_iocs.c` is compiled into a DLL
//! with no entry point and no CRT and is only parsed.

#![cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    intel::ioc::{self, IocBudget, IocInputs, Source, Tag},
    pe::metadata::ExportKind,
};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, OpKind, Register};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::{fs, path::Path};

#[test]
#[ignore = "requires the MSVC x64 C++ compiler and linker"]
fn msvc_fixture_iocs_match_expected_with_spans_and_leas() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/intel_iocs.c");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_LINK,
        msvc::build_fixture(&cl, &source, scratch.path(), "/O2", false, &[], &[]),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
    let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
    let inputs = IocInputs {
        metadata: Some(&metadata),
        ..IocInputs::new(&triage)
    };
    let report = ioc::extract(
        &snapshot,
        &inputs,
        &IocBudget::default(),
        Cancellation::NEVER,
    )
    .unwrap();

    let actual = report
        .iocs
        .iter()
        .map(|ioc| json!({"kind": ioc.kind, "value": ioc.value, "tags": ioc.tags}))
        .collect::<Vec<_>>();
    let expected: Vec<Value> =
        serde_json::from_str(include_str!("fixtures/intel_iocs.expected.json")).unwrap();
    assert_eq!(actual, expected, "warnings: {:?}", report.warnings);

    let exports = metadata.exports.as_ref().expect("fixture exports");
    let export = |rva: u32| {
        exports
            .entries
            .iter()
            .find(|export| export.target_rva == rva)
    };
    let image_base = snapshot.pe.image_base;
    let mut functions = BTreeSet::new();
    for found in &report.iocs {
        assert_eq!(found.provenance.len(), 1, "{found:?}");
        let provenance = &found.provenance[0];
        let span = provenance.span;
        let bytes = snapshot
            .file_bytes(span.file_offset..span.file_offset + span.size)
            .unwrap();
        let decoded: String = match provenance.source {
            Source::Utf16leString => {
                let (units, rest) = bytes.as_chunks::<2>();
                assert!(rest.is_empty());
                units
                    .iter()
                    .map(|&[low, high]| {
                        assert_eq!(high, 0);
                        char::from(low)
                    })
                    .collect()
            }
            _ => String::from_utf8(bytes.to_vec()).unwrap(),
        };
        assert_eq!(decoded, found.value, "span of {:?}", found.kind);
        let string_rva = span.rva.expect("fixture strings are mapped");

        if found.tags.contains(&Tag::NoReferenceFound) {
            let decoy = export(string_rva).expect("the decoy is exported data");
            assert_eq!(decoy.kind, ExportKind::Data);
            assert_eq!(decoy.names[0].text, "ioc_decoy");
            continue;
        }
        let reference = provenance.references.references[0];
        assert_eq!(reference.target_rva, string_rva);
        let instruction_rva = reference.instruction.rva.unwrap();
        let code = snapshot
            .file_bytes(
                reference.instruction.file_offset
                    ..reference.instruction.file_offset + reference.instruction.size,
            )
            .unwrap();
        let mut decoder = Decoder::with_ip(
            64,
            code,
            image_base + u64::from(instruction_rva),
            DecoderOptions::NONE,
        );
        let instruction = decoder.decode();
        assert_eq!(instruction.mnemonic(), Mnemonic::Lea, "{found:?}");
        assert_eq!(instruction.op1_kind(), OpKind::Memory);
        assert_eq!(instruction.memory_base(), Register::RIP);
        assert_eq!(
            instruction.ip_rel_memory_address(),
            image_base + u64::from(string_rva)
        );
        // Each IOC comes from its own exported function.
        let function = provenance.function_rva.expect("function attribution");
        let owner = export(function).expect("an exported function");
        assert_eq!(owner.kind, ExportKind::Code);
        assert!(owner.names[0].text.starts_with("ioc_"));
        assert!(functions.insert(function), "{function:#x} returns two IOCs");
    }
    assert_eq!(functions.len(), 12);
}
