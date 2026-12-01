use super::*;

const V2: &str = "DRCOV VERSION: 2\r\nDRCOV FLAVOR: drcov\r\n\
    Module Table: version 2, count 1\r\nColumns: id, base, end, entry, path\r\n\
    0, 0x180000000, 0x180004000, 0x180001000, C:\\fixtures\\branch, x64.exe\r\n";
const V5: &str = "DRCOV VERSION: 3\nDRCOV FLAVOR: drcov-64\n\
    Module Table: version 5, count 2\n\
    Columns: id, containing_id, end, start, entry, offset, preferred_base, path\n\
    0, 0, 0x17000, 0x16800, 0x18900, 0, 0x400000, /fixture/branches\n\
    1, 0, 0x19000, 0x18800, 0x18900, 0000000000001000, 0x402000, /fixture/branches\n";

fn log(header: &str, records: &[(u32, u16, u16)]) -> Vec<u8> {
    let ending = if header.ends_with("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let mut bytes = format!("{header}BB Table: {} bbs{ending}", records.len()).into_bytes();
    for &(start, size, id) in records {
        bytes.extend_from_slice(&start.to_le_bytes());
        bytes.extend_from_slice(&size.to_le_bytes());
        bytes.extend_from_slice(&id.to_le_bytes());
    }
    bytes
}

#[test]
fn parses_crlf_module_offsets_and_ignores_unknown_module_sentinel() {
    let bytes = log(V2, &[(0x3fff, 1, 0), (u32::MAX, 4, u16::MAX)]);
    let coverage = Coverage::parse(&bytes, Cancellation::NEVER).unwrap();
    assert_eq!((coverage.version, coverage.module_table_version), (2, 2));
    assert_eq!(coverage.modules()[0].path, "C:\\fixtures\\branch, x64.exe");
    assert_eq!(coverage.record_count(), 2);
    assert_eq!(coverage.unknown_module_records(), 1);
    assert_eq!(
        coverage.blocks().collect::<Vec<_>>(),
        [Block {
            segment_id: 0,
            module_id: 0,
            rva: 0x3fff,
            byte_len: 1
        }]
    );
}

#[test]
fn rebases_segment_offsets_for_current_tables_and_legacy_module_offsets() {
    let bytes = log(V5, &[(0x100, 5, 1)]);
    let coverage = Coverage::parse(&bytes, Cancellation::NEVER).unwrap();
    assert_eq!(coverage.modules()[1].file_offset, Some(0x1000));
    assert_eq!(coverage.modules()[1].preferred_base, Some(0x402000));
    let expected = Block {
        segment_id: 1,
        module_id: 0,
        rva: 0x2100,
        byte_len: 5,
    };
    assert_eq!(coverage.blocks().next(), Some(expected));
    let table_v4 = V5
        .replace("VERSION: 3", "VERSION: 2")
        .replace("version 5", "version 4")
        .replace(", preferred_base", "")
        .replace(", 0x400000", "")
        .replace(", 0x402000", "");
    let legacy = log(&table_v4, &[(0x2100, 5, 1)]);
    let legacy_coverage = Coverage::parse(&legacy, Cancellation::NEVER).unwrap();
    assert_eq!(legacy_coverage.blocks().next(), Some(expected));
    assert!(matches!(
        Coverage::parse(&log(&table_v4, &[(0x1000, 1, 0)]), Cancellation::NEVER),
        Err(Error::InvalidBlock(0)),
    ));
    let table_v3 = table_v4
        .replace("version 4", "version 3")
        .replace(", offset", "")
        .replace(", 0000000000001000, /", ", /")
        .replace(", 0, /", ", /");
    let legacy = log(&table_v3, &[(0x2100, 5, 1)]);
    assert_eq!(
        Coverage::parse(&legacy, Cancellation::NEVER)
            .unwrap()
            .blocks()
            .next(),
        Some(expected)
    );
}

#[test]
fn rejects_truncation_trailing_data_and_invalid_records() {
    let bytes = log(V2, &[(0x1000, 4, 0)]);
    for len in 0..bytes.len() {
        assert!(Coverage::parse(&bytes[..len], Cancellation::NEVER).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(matches!(
        Coverage::parse(&trailing, Cancellation::NEVER),
        Err(Error::BlockLength)
    ));
    for invalid in [(0x3000, 0, 0), (0x3fff, 2, 0), (0, 1, 1), (u32::MAX, 1, 0)] {
        assert!(matches!(
            Coverage::parse(&log(V2, &[invalid]), Cancellation::NEVER),
            Err(Error::InvalidBlock(0)),
        ));
    }
    let text = format!("{V2}BB Table: 1 bbs\nmodule id, start, size:\nmodule[  0]: 0x1000, 5\n");
    assert!(matches!(
        Coverage::parse(text.as_bytes(), Cancellation::NEVER),
        Err(Error::TextBlocks),
    ));
    let huge = format!("{V2}BB Table: {} bbs\n", MAX_BLOCKS + 1);
    assert!(matches!(
        Coverage::parse(huge.as_bytes(), Cancellation::NEVER),
        Err(Error::CountLimit("block")),
    ));
}

#[test]
fn rejects_inconsistent_module_ids_and_columns() {
    let duplicate = V5.replace("\n1, 0,", "\n0, 0,");
    let overlap = V5.replace("0x18800", "0x16900");
    let bad_root = V5.replace("\n1, 0,", "\n1, 2,");
    let bad_columns = V5.replace("preferred_base", "start");
    for (header, expected) in [
        (duplicate, "invalid fields"),
        (overlap, "overlapping segments"),
        (bad_root, "invalid containing module"),
        (bad_columns, "unsupported drcov module columns"),
    ] {
        let log = log(&header, &[]);
        assert!(
            Coverage::parse(&log, Cancellation::NEVER)
                .unwrap_err()
                .to_string()
                .contains(expected)
        );
    }
    let oversized = V2.replace("count 1", "count 4097");
    assert!(matches!(
        Coverage::parse(&log(&oversized, &[]), Cancellation::NEVER),
        Err(Error::CountLimit("module")),
    ));
    assert!(matches!(
        Coverage::parse(&log(V2, &[]), Cancellation::new(&|| true)),
        Err(Error::Cancelled(_)),
    ));
}
