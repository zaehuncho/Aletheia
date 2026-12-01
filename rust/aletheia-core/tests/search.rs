#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

use aletheia_core::{
    analysis::{self, AnalysisSnapshot},
    cancellation::{self, Cancellation},
    pe,
    search::{Budget, Encoding, Query, Report, Scope, StopReason, run},
};
use pe_builder::{BuiltPe, CODE, PeBuilder, RDATA};
use std::{cell::Cell, time::Duration};

fn search(snapshot: &AnalysisSnapshot, query: Query) -> Report {
    run(snapshot, &query, &Budget::default(), Cancellation::NEVER)
}

fn pattern(scope: Scope, pattern: &str) -> Query {
    Query::Bytes {
        scope,
        pattern: pattern.into(),
    }
}

fn text(scope: Scope, needle: &str, encodings: Vec<Encoding>, case_insensitive: bool) -> Query {
    Query::Text {
        scope,
        needle: needle.into(),
        encodings,
        case_insensitive,
    }
}

fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn two_section_pe() -> BuiltPe {
    let mut builder = PeBuilder::pe32_plus();
    let mut code = [0xc3; 0x200];
    code[0x20..0x26].copy_from_slice(b"Marker");
    code[0x1fe..].copy_from_slice(b"AB");
    let mut data = [0; 0x200];
    data[..2].copy_from_slice(b"CD");
    data[0x20..0x26].copy_from_slice(b"Marker");
    let wide = utf16("Straße😀");
    data[0x51..0x51 + wide.len()].copy_from_slice(&wide);
    let code = builder.section(".text", &code, CODE);
    builder.entry(code, 0);
    builder.section(".rdata", &data, RDATA);
    builder.overlay(b"Marker");
    let mut built = builder.build();
    built.bytes[0x50..0x56].copy_from_slice(b"Marker");
    built
}

#[test]
fn masked_byte_patterns_find_overlaps_and_verify_both_wildcard_nibbles() {
    let raw = vec![
        0x4f, 0x8b, 0x37, 0x05, 0x40, 0x8b, 0xf7, 0x05, 0x50, 0x8b, 0x07, 0x05,
    ];
    let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
    let report = search(&snapshot, pattern(Scope::File, "4? 8B ?7 05"));
    assert!(report.complete);
    assert_eq!(report.coverage.bytes_scanned, raw.len());
    assert_eq!(
        report
            .hits
            .iter()
            .map(|hit| hit.file_offset)
            .collect::<Vec<_>>(),
        [0, 4]
    );
    assert_eq!(report.hits[0].preview, raw[..4]);
    assert_eq!(report.hits[0].length, 4);
    assert!(
        report
            .hits
            .iter()
            .all(|hit| hit.rva.is_none() && hit.va.is_none())
    );
    let wildcard = search(&snapshot, pattern(Scope::File, "4? 8b ?? 05"));
    assert_eq!(wildcard.hits, report.hits);

    let snapshot = AnalysisSnapshot::from_bytes(vec![0x41; 5]);
    let report = search(&snapshot, pattern(Scope::File, "41 41 41"));
    assert_eq!(
        report
            .hits
            .iter()
            .map(|hit| hit.file_offset)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
    let report = search(&snapshot, pattern(Scope::File, "?? 41 41"));
    assert_eq!(
        report
            .hits
            .iter()
            .map(|hit| hit.file_offset)
            .collect::<Vec<_>>(),
        [0, 1, 2]
    );
}

#[test]
fn scopes_keep_offsets_and_only_attach_section_rvas_to_complete_matches() {
    let fixture = two_section_pe();
    let code = &fixture.layout.sections[0];
    let data = &fixture.layout.sections[1];
    let overlay = fixture.layout.overlay.unwrap().file_offset;
    let snapshot = AnalysisSnapshot::from_bytes(fixture.bytes);
    assert!(snapshot.pe.ok);
    let queries = [
        (
            Scope::File,
            vec![
                0x50,
                code.raw_ptr as usize + 0x20,
                data.raw_ptr as usize + 0x20,
                overlay,
            ],
        ),
        (
            Scope::MappedImage,
            vec![
                0x50,
                code.raw_ptr as usize + 0x20,
                data.raw_ptr as usize + 0x20,
            ],
        ),
        (
            Scope::ExecutableSections,
            vec![code.raw_ptr as usize + 0x20],
        ),
    ];
    for (scope, offsets) in queries {
        let report = search(
            &snapshot,
            text(scope, "Marker", vec![Encoding::Ascii], false),
        );
        assert!(report.complete, "{report:?}");
        assert_eq!(
            report
                .hits
                .iter()
                .map(|hit| hit.file_offset)
                .collect::<Vec<_>>(),
            offsets
        );
        for hit in &report.hits {
            if hit.file_offset == 0x50 || hit.file_offset == overlay {
                assert_eq!((hit.rva, hit.va), (None, None));
            } else {
                let expected = if hit.file_offset == code.raw_ptr as usize + 0x20 {
                    code.rva
                } else {
                    data.rva
                };
                assert_eq!(hit.rva, Some(expected + 0x20));
                assert_eq!(
                    hit.va,
                    Some(snapshot.pe.image_base + u64::from(expected + 0x20))
                );
            }
        }
        let expected_bytes = match scope {
            Scope::File => snapshot.byte_len(),
            Scope::MappedImage => {
                (fixture.layout.size_of_headers + code.raw_size + data.raw_size) as usize
            }
            Scope::ExecutableSections => code.raw_size as usize,
        };
        assert_eq!(report.coverage.bytes_scanned, expected_bytes);
    }
    let file = search(&snapshot, pattern(Scope::File, "41 42 43 44"));
    assert_eq!(file.hits.len(), 1);
    assert_eq!(file.hits[0].file_offset, data.raw_ptr as usize - 2);
    assert_eq!((file.hits[0].rva, file.hits[0].va), (None, None));
    let image = search(&snapshot, pattern(Scope::MappedImage, "41 42 43 44"));
    assert!(image.complete && image.hits.is_empty());
}

#[test]
fn aliased_file_bytes_are_searched_once_without_claiming_a_virtual_address() {
    let mut fixture = two_section_pe();
    let code = &fixture.layout.sections[0];
    let second_raw_pointer = fixture.layout.section_table + 40 + 20;
    fixture.bytes[second_raw_pointer..second_raw_pointer + 4]
        .copy_from_slice(&code.raw_ptr.to_le_bytes());
    let snapshot = AnalysisSnapshot::from_bytes(fixture.bytes);
    assert!(snapshot.pe.ok);
    let report = search(
        &snapshot,
        text(Scope::MappedImage, "Marker", vec![Encoding::Ascii], false),
    );
    assert!(report.complete);
    assert_eq!(
        report.coverage.bytes_scanned,
        (fixture.layout.size_of_headers + code.raw_size) as usize
    );
    assert_eq!(report.hits.len(), 2);
    assert_eq!(report.hits[1].file_offset, code.raw_ptr as usize + 0x20);
    assert_eq!((report.hits[1].rva, report.hits[1].va), (None, None));
}

#[test]
fn ascii_and_utf16le_are_raw_searches_with_case_insensitive_modes() {
    let fixture = two_section_pe();
    let expected = fixture.layout.sections[1].raw_ptr as usize + 0x51;
    let snapshot = AnalysisSnapshot::from_bytes(fixture.bytes);
    let folded = search(
        &snapshot,
        text(
            Scope::MappedImage,
            "sTRAßE😀",
            vec![Encoding::Utf16Le, Encoding::Ascii],
            true,
        ),
    );
    assert_eq!(folded.hits.len(), 1);
    let hit = &folded.hits[0];
    assert_eq!(hit.encoding, Some(Encoding::Utf16Le));
    assert_eq!(hit.file_offset, expected);
    assert_eq!(hit.length, utf16("Straße😀").len());
    assert_eq!(hit.preview, utf16("Straße😀"));
    assert!(
        search(
            &snapshot,
            text(
                Scope::MappedImage,
                "sTRAßE😀",
                vec![Encoding::Utf16Le],
                false
            )
        )
        .hits
        .is_empty()
    );
    let ascii = search(
        &snapshot,
        text(
            Scope::ExecutableSections,
            "mArKeR",
            vec![Encoding::Ascii],
            true,
        ),
    );
    assert_eq!(ascii.hits.len(), 1);
    assert_eq!(ascii.hits[0].encoding, Some(Encoding::Ascii));
    let exact = search(
        &snapshot,
        text(
            Scope::MappedImage,
            "Straße😀",
            vec![Encoding::Utf16Le],
            false,
        ),
    );
    assert_eq!(exact.hits, folded.hits);

    let snapshot = AnalysisSnapshot::from_bytes(utf16("İ"));
    let expanded = search(
        &snapshot,
        text(Scope::File, "i\u{307}", vec![Encoding::Utf16Le], true),
    );
    assert_eq!(expanded.hits[0].length, 2);
    assert_eq!(expanded.hits[0].preview, utf16("İ"));

    for (encoded, query) in [("Straße", "STRASSE"), ("ẞ", "ss"), ("ς", "Σ"), ("Ꭰ", "ꭰ")] {
        let snapshot = AnalysisSnapshot::from_bytes(utf16(encoded));
        let report = search(
            &snapshot,
            text(Scope::File, query, vec![Encoding::Utf16Le], true),
        );
        assert_eq!(report.hits.len(), 1, "{encoded} / {query}");
        assert_eq!(report.hits[0].length, utf16(encoded).len());
    }
    let snapshot = AnalysisSnapshot::from_bytes(utf16("ı"));
    let report = search(
        &snapshot,
        text(Scope::File, "i", vec![Encoding::Utf16Le], true),
    );
    assert!(report.hits.is_empty());
}

#[test]
fn overlapping_text_encodings_merge_by_offset_and_deduplicate_requested_encodings() {
    let snapshot = AnalysisSnapshot::from_bytes(b"A\0b\0AB".to_vec());
    let report = search(
        &snapshot,
        text(
            Scope::File,
            "ab",
            vec![Encoding::Utf16Le, Encoding::Ascii, Encoding::Utf16Le],
            true,
        ),
    );
    assert!(report.complete);
    let found: Vec<_> = report
        .hits
        .iter()
        .map(|hit| (hit.file_offset, hit.encoding))
        .collect();
    assert_eq!(
        found,
        [(0, Some(Encoding::Utf16Le)), (4, Some(Encoding::Ascii))]
    );
    let report = search(
        &snapshot,
        text(
            Scope::File,
            "a",
            vec![Encoding::Utf16Le, Encoding::Ascii],
            true,
        ),
    );
    let first: Vec<_> = report
        .hits
        .iter()
        .take(2)
        .map(|hit| (hit.file_offset, hit.encoding))
        .collect();
    assert_eq!(
        first,
        [(0, Some(Encoding::Ascii)), (0, Some(Encoding::Utf16Le))]
    );
}

#[test]
fn malformed_patterns_and_unavailable_scopes_return_structured_diagnostics() {
    let snapshot = AnalysisSnapshot::from_bytes(vec![0; 1024]);
    for bad in ["", "?? ?F 4?", "F", "FG 0f", "4?8B", &"00 ".repeat(257)] {
        let report = search(&snapshot, pattern(Scope::File, bad));
        assert!(!report.complete);
        assert_eq!(report.stop_reason, Some(StopReason::InvalidQuery));
        assert_eq!(report.diagnostics[0].code, "search.query.invalid");
        assert_eq!(report.coverage.bytes_scanned, 0);
    }
    for query in [
        text(Scope::File, "", vec![Encoding::Ascii], false),
        text(Scope::File, "a", vec![], false),
        text(Scope::File, "é", vec![Encoding::Ascii], true),
        text(Scope::File, &"a".repeat(1025), vec![Encoding::Ascii], false),
    ] {
        assert_eq!(
            search(&snapshot, query).stop_reason,
            Some(StopReason::InvalidQuery)
        );
    }
    let report = search(&snapshot, pattern(Scope::MappedImage, "00"));
    assert_eq!(report.stop_reason, Some(StopReason::InvalidScope));
    assert_eq!(report.coverage.bytes_scanned, 0);
}

#[test]
fn full_match_length_and_wire_provenance_survive_preview_truncation() {
    let snapshot = AnalysisSnapshot::from_bytes(vec![0x41; 256]);
    let report = search(&snapshot, pattern(Scope::File, &"41 ".repeat(256)));
    assert!(report.complete);
    assert_eq!(report.hits.len(), 1);
    assert_eq!(report.hits[0].length, 256);
    assert_eq!(report.hits[0].preview, [0x41; 32]);

    let snapshot = AnalysisSnapshot::from_bytes(two_section_pe().bytes);
    let query = serde_json::from_str(
        r#"{"kind":"text","scope":"executable_sections","needle":"Marker","encodings":["ascii"]}"#,
    )
    .unwrap();
    let report = serde_json::to_value(search(&snapshot, query)).unwrap();
    assert_eq!(report["format"], "aletheia-search");
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["hits"][0]["rva"], 0x1020);
    assert_eq!(
        report["hits"][0]["va"],
        format!("{:#x}", snapshot.pe.image_base + 0x1020)
    );
    assert_eq!(report["coverage"]["instructions_decoded"], 0);
    assert_eq!(report["coverage"]["linear_sweep"], false);
}

fn xorshift(state: &mut u64) -> u8 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state as u8
}

#[test]
fn seeded_sixteen_mib_scan_covers_each_offset_and_stops_at_the_first_budgeted_hit() {
    let mut seed = 0x8b90_c268_5535_fb42;
    let mut data: Vec<u8> = (0..16 * 1024 * 1024).map(|_| xorshift(&mut seed)).collect();
    let positions = [(64 * 1024) - 3, data.len() - 8];
    let marker = [0x7a, 0x21, 0xfa, 0x55, 0x39, 0x70, 0xb5, 0x08];
    for start in positions {
        data[start..start + marker.len()].copy_from_slice(&marker);
    }
    let snapshot = AnalysisSnapshot::from_bytes(data);
    let query = pattern(Scope::File, "7A 21 FA 55 39 70 B5 08");
    let checks = Cell::new(0);
    let observe = || {
        checks.set(checks.get() + 1);
        false
    };
    let start = std::time::Instant::now();
    let complete = run(
        &snapshot,
        &query,
        &Budget::default(),
        Cancellation::new(&observe),
    );
    eprintln!("seeded 16 MiB search in {:?}", start.elapsed());
    assert!(complete.complete, "{complete:?}");
    assert_eq!(complete.coverage.bytes_scanned, 16 * 1024 * 1024);
    assert!(checks.get() >= 256);
    assert_eq!(
        complete
            .hits
            .iter()
            .map(|hit| hit.file_offset)
            .collect::<Vec<_>>(),
        positions
    );

    let budget = Budget {
        max_hits: 1,
        ..Budget::default()
    };
    let limited = run(&snapshot, &query, &budget, Cancellation::NEVER);
    assert!(!limited.complete);
    assert_eq!(limited.hits, complete.hits[..1]);
    assert_eq!(limited.coverage.bytes_scanned, positions[0] + 1);
    assert_eq!(limited.stop_reason, Some(StopReason::HitLimit));
    assert_eq!(limited.diagnostics[0].code, "search.budget.hits");
}

#[test]
fn deadline_and_cancellation_preserve_verified_scan_coverage() {
    let snapshot = AnalysisSnapshot::from_bytes(vec![0; 3 * 64 * 1024]);
    let query = pattern(Scope::File, "41 42");
    let budget = Budget {
        timeout: Duration::ZERO,
        ..Budget::default()
    };
    let report = run(&snapshot, &query, &budget, Cancellation::NEVER);
    assert_eq!(report.stop_reason, Some(StopReason::Deadline));
    assert_eq!(report.diagnostics[0].code, "search.budget.deadline");
    assert_eq!(report.coverage.bytes_scanned, 0);
    let checks = Cell::new(0);
    let stop = || {
        checks.set(checks.get() + 1);
        checks.get() == 3
    };
    let canceled = run(
        &snapshot,
        &query,
        &Budget::default(),
        Cancellation::new(&stop),
    );
    assert_eq!(canceled.stop_reason, Some(StopReason::Cancelled));
    assert_eq!(canceled.coverage.bytes_scanned, 64 * 1024);
    assert!(canceled.hits.is_empty() && !canceled.complete);
}

#[test]
fn portable_load_segments_contribute_file_backed_link_time_addresses() {
    let mut elf = vec![0; 0x400];
    elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    for (offset, value) in [(16, 2_u16), (18, 62), (52, 64), (54, 56), (56, 1)] {
        elf[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [(20, 1_u32), (64, 1), (68, 5)] {
        elf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    for (offset, value) in [
        (24, 0x400000_u64),
        (32, 64),
        (72, 0x200),
        (80, 0x400000),
        (96, 0x20),
        (104, 0x40),
        (112, 0x100),
    ] {
        elf[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }
    elf[0x208..0x20c].copy_from_slice(b"MARK");
    elf[0x300..0x304].copy_from_slice(b"MARK");
    let snapshot = AnalysisSnapshot::from_bytes(elf);
    assert!(snapshot.portable_images().unwrap().is_some());
    let query = |scope| text(scope, "MARK", vec![Encoding::Ascii], false);
    let report = search(&snapshot, query(Scope::ExecutableSections));
    assert!(report.complete);
    assert_eq!(report.coverage.bytes_scanned, 0x20);
    assert_eq!(report.hits.len(), 1);
    assert_eq!(
        (
            report.hits[0].file_offset,
            report.hits[0].rva,
            report.hits[0].va
        ),
        (0x208, None, Some(0x400008))
    );
    let file = search(&snapshot, query(Scope::File));
    assert_eq!(file.hits.len(), 2);
    assert_eq!((file.hits[1].file_offset, file.hits[1].va), (0x300, None));
}
