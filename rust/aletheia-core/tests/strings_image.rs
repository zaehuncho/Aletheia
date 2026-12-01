//! T18-P2: `strings::image::run` places literals found in a section, a
//! resource payload, and the overlay of a PE built with the shared builder,
//! with exact spans, region tags, and `lea` references, and `--pe-triage`
//! output stays byte-identical.

#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

use aletheia_core::{
    analysis::{self, AnalysisSnapshot},
    cancellation::{self, Cancellation},
    pe::{self, metadata::Span},
    strings::{
        Encoding, Report,
        image::{Options, place, run},
        model::{Claim, Form, RegionTag},
    },
    triage::ReferenceKind,
};
use pe_builder::{BuiltPe, CODE, PeBuilder, RDATA};
use sha2::{Digest, Sha256};

fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// `lea reg, [rip + target]` at `at`; `reg` is the ModRM byte.
fn lea(code: &mut Vec<u8>, modrm: u8, at: u32, target: u32) {
    let next = i64::from(at) + 7;
    code.extend([0x48, 0x8d, modrm]);
    code.extend(
        i32::try_from(i64::from(target) - next)
            .unwrap()
            .to_le_bytes(),
    );
}

/// `.text` (two `lea`s and `ret`), `.rdata` (one ASCII and one UTF-16LE
/// literal), one RCDATA resource, and an overlay.
fn fixture() -> BuiltPe {
    let mut builder = PeBuilder::pe32_plus();
    let mut code = Vec::new();
    lea(&mut code, 0x0d, 0x1000, 0x2010); // lea rcx, "Section literal text"
    lea(&mut code, 0x15, 0x1007, 0x2040); // lea rdx, L"Wide rdata text"
    code.push(0xc3);
    let text = builder.section(".text", &code, CODE);
    let mut rdata = vec![0u8; 0x80];
    rdata[0x10..0x24].copy_from_slice(b"Section literal text");
    let wide = utf16("Wide rdata text");
    rdata[0x40..0x40 + wide.len()].copy_from_slice(&wide);
    let rdata_id = builder.section(".rdata", &rdata, RDATA);
    assert_eq!(builder.section_rva(text), 0x1000);
    assert_eq!(builder.section_rva(rdata_id), 0x2000);
    builder.entry(text, 0);
    // An even-length narrow string and two NULs keep the UTF-16 text aligned
    // after it, so neither reading overlaps the other.
    let mut payload = b"Resource payload strings\0\0".to_vec();
    payload.extend(utf16("Wide resource"));
    payload.extend([0, 0]);
    builder.rcdata(7, &payload);
    builder.overlay(b"\0\0Overlay trailer text\0");
    builder.build()
}

fn span(rva: Option<u32>, file_offset: usize, size: usize) -> Span {
    Span {
        rva,
        file_offset,
        size,
    }
}

fn report_for(built: &BuiltPe) -> Report {
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
    run(
        &snapshot,
        &built.bytes,
        &Options::default(),
        Cancellation::NEVER,
    )
    .unwrap()
}

fn item<'a>(report: &'a Report, text: &str) -> &'a aletheia_core::strings::StringItem {
    report
        .items
        .iter()
        .find(|item| item.text == text)
        .unwrap_or_else(|| panic!("no item {text:?} in {:#?}", report.items))
}

#[test]
fn regions_follow_headers_sections_resource_and_overlay() {
    let built = fixture();
    let layout = &built.layout;
    let report = report_for(&built);
    let [text, rdata, rsrc] = layout.sections.as_slice() else {
        panic!("{:?}", layout.sections)
    };
    assert_eq!(rsrc.name, ".rsrc");
    let payload = layout.rcdata.unwrap();
    let overlay = layout.overlay.unwrap();
    let rsrc_start = rsrc.raw_ptr as usize;
    let rsrc_end = rsrc_start + rsrc.raw_size as usize;
    let expected = [
        (RegionTag::Headers, 0, layout.size_of_headers as usize),
        (
            RegionTag::Section { index: 0 },
            text.raw_ptr as usize,
            text.raw_size as usize,
        ),
        (
            RegionTag::Section { index: 1 },
            rdata.raw_ptr as usize,
            rdata.raw_size as usize,
        ),
        (
            RegionTag::Section { index: 2 },
            rsrc_start,
            payload.file_offset - rsrc_start,
        ),
        (
            RegionTag::Resource { index: 0 },
            payload.file_offset,
            payload.size,
        ),
        (
            RegionTag::Section { index: 2 },
            payload.file_offset + payload.size,
            rsrc_end - payload.file_offset - payload.size,
        ),
        (RegionTag::Overlay, overlay.file_offset, overlay.size),
    ];
    let actual: Vec<_> = report
        .coverage
        .regions
        .iter()
        .map(|region| (region.tag, region.file_offset, region.size))
        .collect();
    assert_eq!(actual, expected);
    assert_eq!(overlay.file_offset + overlay.size, built.bytes.len());
    assert!(report.coverage.regions.iter().all(|region| !region.skipped));
}

#[test]
fn literals_have_exact_spans_flags_and_references() {
    let built = fixture();
    let layout = &built.layout;
    let report = report_for(&built);
    let rdata = &layout.sections[1];
    let rdata_offset = |delta: u32| rdata.raw_ptr as usize + delta as usize;
    let payload = layout.rcdata.unwrap();
    let payload_rva = payload.rva.unwrap();
    let overlay = layout.overlay.unwrap();

    for (text, encoding, bytes, referenced_by) in [
        (
            "Section literal text",
            Encoding::Ascii,
            span(Some(0x2010), rdata_offset(0x10), 20),
            Some(0x1000),
        ),
        (
            "Wide rdata text",
            Encoding::Utf16Le,
            span(Some(0x2040), rdata_offset(0x40), 30),
            Some(0x1007),
        ),
        (
            "Resource payload strings",
            Encoding::Ascii,
            span(Some(payload_rva), payload.file_offset, 24),
            None,
        ),
        (
            "Wide resource",
            Encoding::Utf16Le,
            span(Some(payload_rva + 26), payload.file_offset + 26, 26),
            None,
        ),
        (
            "Overlay trailer text",
            Encoding::Ascii,
            span(None, overlay.file_offset + 2, 20),
            None,
        ),
    ] {
        let found = item(&report, text);
        assert_eq!(found.encoding, encoding, "{text}");
        assert_eq!(found.form, Form::Literal, "{text}");
        assert_eq!(found.claim, Claim::bounded_decode(), "{text}");
        assert_eq!(found.bytes, [bytes], "{text}");
        assert_eq!(found.units as usize, text.chars().count(), "{text}");
        assert!(!found.truncated, "{text}");
        let in_resource = text.starts_with("Resource") || text == "Wide resource";
        assert_eq!(found.flags.in_resource, in_resource, "{text}");
        assert_eq!(
            found.flags.in_overlay,
            text.starts_with("Overlay"),
            "{text}"
        );
        assert!(!found.flags.in_library, "{text}");
        match referenced_by {
            Some(instruction_rva) => {
                assert_eq!(found.references.reference_count, 1, "{text}");
                let reference = found.references.references[0];
                assert_eq!(reference.kind, ReferenceKind::Data);
                assert_eq!(
                    reference.instruction,
                    span(
                        Some(instruction_rva),
                        0x200 + (instruction_rva - 0x1000) as usize,
                        7
                    )
                );
                assert_eq!(reference.function_rva, Some(0x1000));
                assert_eq!(reference.target_rva, bytes.rva.unwrap());
                assert_eq!(reference.target_file_offset, bytes.file_offset);
            }
            None => {
                assert_eq!(found.references.reference_count, 0, "{text}");
                assert!(found.references.references.is_empty(), "{text}");
            }
        }
    }

    // Header bytes map to RVAs equal to their file offsets.
    let section_name = report
        .items
        .iter()
        .find(|item| item.text.ends_with(".text") && item.bytes[0].file_offset < 0x200)
        .unwrap();
    let name = section_name.bytes[0];
    assert_eq!(name.rva, Some(u32::try_from(name.file_offset).unwrap()));
    assert!(section_name.flags.is_empty());
}

#[test]
fn report_is_deterministic_and_reads_back() {
    let built = fixture();
    let first = report_for(&built);
    let second = report_for(&built);
    let json = serde_json::to_vec(&first).unwrap();
    assert_eq!(json, serde_json::to_vec(&second).unwrap());
    assert_eq!(Report::from_json(&json).unwrap(), first);
    let digest = Sha256::digest(&built.bytes);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(first.sample_sha256, hex);
    assert_eq!(first.coverage.kept, first.items.len() as u64);
    // Items are in file order.
    assert!(
        first
            .items
            .windows(2)
            .all(|pair| { pair[0].bytes[0].file_offset <= pair[1].bytes[0].file_offset })
    );
}

#[test]
fn placement_reports_the_reference_scan() {
    let built = fixture();
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
    let placement = place(
        &snapshot,
        &built.bytes,
        &Options::default(),
        Cancellation::NEVER,
    )
    .unwrap();
    assert_eq!(placement.reference_scan.admitted_roots, 1);
    assert_eq!(placement.reference_scan.decoded_instructions, 3);
    assert!(placement.warnings.is_empty(), "{:?}", placement.warnings);
}

#[test]
fn pe_triage_agrees_with_the_string_report() {
    let built = fixture();
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
    let triage = snapshot.pe_triage(Cancellation::NEVER).unwrap();
    let report = report_for(&built);
    let mut shared = 0;
    for found in &triage.strings {
        let Some(item) = report.items.iter().find(|item| item.text == found.text) else {
            continue;
        };
        shared += 1;
        assert_eq!(item.bytes, [found.span], "{}", found.text);
        assert_eq!(item.references, found.evidence, "{}", found.text);
    }
    assert!(shared >= 5, "{shared}");
}

/// The original RCDATA payload, kept so the pinned digest below stays the
/// one recorded before T18-P2 changed `triage/evidence.rs`.
fn triage_fixture() -> BuiltPe {
    let mut builder = PeBuilder::pe32_plus();
    let mut code = Vec::new();
    lea(&mut code, 0x0d, 0x1000, 0x2010);
    code.push(0xc3);
    let text = builder.section(".text", &code, CODE);
    let mut rdata = vec![0u8; 0x80];
    rdata[0x10..0x24].copy_from_slice(b"Section literal text");
    let wide = utf16("Wide rdata text");
    rdata[0x40..0x40 + wide.len()].copy_from_slice(&wide);
    builder.section(".rdata", &rdata, RDATA);
    builder.entry(text, 0);
    let mut payload = b"Resource payload string\0".to_vec();
    payload.extend(utf16("Wide resource"));
    payload.extend([0, 0]);
    builder.rcdata(7, &payload);
    builder.overlay(b"\0\0Overlay trailer text\0");
    builder.build()
}

/// SHA-256 of the `pe_triage` JSON for [`triage_fixture`], recorded on the
/// tree before T18-P2's visibility change (evidence log
/// `claude-evidence/T18-P2/golden-before.log`).
const TRIAGE_GOLDEN: &str = "0a5ab09170ce12d2c0562efad1e17bda9fd6487015a3ba6201ae4345820e831c";

#[test]
fn pe_triage_output_is_unchanged() {
    let built = triage_fixture();
    let snapshot = AnalysisSnapshot::from_bytes(built.bytes.clone());
    let report = snapshot.pe_triage(Cancellation::NEVER).unwrap();
    let json = serde_json::to_vec(&report).unwrap();
    let digest = Sha256::digest(&json);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, TRIAGE_GOLDEN, "{}", String::from_utf8_lossy(&json));
    let found = report
        .strings
        .iter()
        .find(|found| found.text == "Section literal text")
        .unwrap();
    assert_eq!(found.span, span(Some(0x2010), 0x410, 20));
    assert_eq!(found.evidence.reference_count, 1);
}
