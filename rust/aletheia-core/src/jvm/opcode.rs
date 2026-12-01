//! The JVM instruction table.
//!
//! The table lives in `data/jvm/opcodes.tsv`, transcribed from the Java
//! Virtual Machine Specification, chapter 6. It is embedded in the binary and
//! parsed once on first use, so the checked-in data file is the only source of
//! truth and cannot drift from the decoder.

use std::sync::OnceLock;

/// How the operands of one opcode are encoded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    /// No operands.
    None,
    /// One signed byte (`bipush`).
    I8,
    /// One signed 16-bit big-endian value (`sipush`).
    I16,
    /// One unsigned byte constant-pool index (`ldc`).
    Ldc1,
    /// One unsigned 16-bit constant-pool index (`ldc_w`, `ldc2_w`).
    Ldc2,
    /// One unsigned byte local-variable index.
    Local1,
    /// An unsigned byte local index and a signed byte increment (`iinc`).
    Iinc,
    /// A signed 16-bit branch offset.
    Branch2,
    /// A signed 32-bit branch offset (`goto_w`, `jsr_w`).
    Branch4,
    /// One unsigned 16-bit constant-pool index.
    Cp2,
    /// A constant-pool index, a count, and a reserved zero byte.
    InvokeInterface,
    /// A constant-pool index and two zero bytes.
    InvokeDynamic,
    /// One unsigned byte array type (`newarray`).
    NewArray,
    /// A constant-pool index and one unsigned byte dimension count.
    MultiANewArray,
    /// The variable-length `tableswitch`.
    TableSwitch,
    /// The variable-length `lookupswitch`.
    LookupSwitch,
    /// The `wide` prefix; the real opcode follows.
    Wide,
    /// Reserved or unassigned; never decoded.
    Reserved,
}

/// One row of the instruction table.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opcode {
    pub mnemonic: &'static str,
    pub format: Format,
    /// Total encoded length including the opcode byte; zero when variable.
    pub length: u8,
}

const INVALID: Opcode = Opcode {
    mnemonic: "reserved",
    format: Format::Reserved,
    length: 1,
};

static TABLE: OnceLock<[Opcode; 256]> = OnceLock::new();

/// The whole table, in opcode order.
pub fn table() -> &'static [Opcode; 256] {
    TABLE.get_or_init(parse_table)
}

/// The row for `opcode`.
pub fn lookup(opcode: u8) -> &'static Opcode {
    &table()[opcode as usize]
}

fn parse_table() -> [Opcode; 256] {
    let text = include_str!("../../data/jvm/opcodes.tsv");
    let mut table = [INVALID; 256];
    let mut seen = [false; 256];
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.is_empty() || line.starts_with('#') || line.starts_with("opcode\t") {
            continue;
        }
        let mut fields = line.split('\t');
        let opcode = fields
            .next()
            .and_then(|value| value.parse::<u16>().ok())
            .filter(|value| *value < 256)
            .unwrap_or_else(|| panic!("opcodes.tsv line {} has no valid opcode", number + 1));
        let mnemonic = fields
            .next()
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| panic!("opcodes.tsv line {} has no mnemonic", number + 1));
        let format = fields
            .next()
            .and_then(parse_format)
            .unwrap_or_else(|| panic!("opcodes.tsv line {} has no valid format", number + 1));
        let length = fields
            .next()
            .and_then(|value| value.parse::<u8>().ok())
            .unwrap_or_else(|| panic!("opcodes.tsv line {} has no valid length", number + 1));
        assert!(
            !seen[opcode as usize],
            "opcodes.tsv repeats opcode {opcode}"
        );
        seen[opcode as usize] = true;
        table[opcode as usize] = Opcode {
            mnemonic,
            format,
            length,
        };
    }
    assert!(
        seen.iter().all(|value| *value),
        "opcodes.tsv misses an opcode"
    );
    table
}

fn parse_format(value: &str) -> Option<Format> {
    Some(match value {
        "none" => Format::None,
        "i8" => Format::I8,
        "i16" => Format::I16,
        "ldc1" => Format::Ldc1,
        "ldc2" => Format::Ldc2,
        "local1" => Format::Local1,
        "iinc" => Format::Iinc,
        "branch2" => Format::Branch2,
        "branch4" => Format::Branch4,
        "cp2" => Format::Cp2,
        "invokeinterface" => Format::InvokeInterface,
        "invokedynamic" => Format::InvokeDynamic,
        "newarray" => Format::NewArray,
        "multianewarray" => Format::MultiANewArray,
        "tableswitch" => Format::TableSwitch,
        "lookupswitch" => Format::LookupSwitch,
        "wide" => Format::Wide,
        "reserved" => Format::Reserved,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_covers_every_opcode_and_names_the_known_ones() {
        let table = table();
        assert_eq!(table.len(), 256);
        for (opcode, row) in table.iter().enumerate() {
            assert!(!row.mnemonic.is_empty(), "opcode {opcode}");
            if row.format == Format::Reserved {
                // The specification names three reserved opcodes
                // (breakpoint, impdep1, impdep2); the rest are unassigned.
                if !matches!(row.mnemonic, "breakpoint" | "impdep1" | "impdep2") {
                    assert_eq!(row.mnemonic, "reserved", "opcode {opcode}");
                }
            } else {
                assert_ne!(row.mnemonic, "reserved", "opcode {opcode}");
            }
        }
        assert_eq!(table[0].mnemonic, "nop");
        assert_eq!(table[0x2a].mnemonic, "aload_0");
        assert_eq!(table[0x84].format, Format::Iinc);
        assert_eq!(table[0xaa].format, Format::TableSwitch);
        assert_eq!(table[0xab].format, Format::LookupSwitch);
        assert_eq!(table[0xc4].format, Format::Wide);
        assert_eq!(table[0xc5].format, Format::MultiANewArray);
        assert_eq!(table[0xb9].format, Format::InvokeInterface);
        assert_eq!(table[0xba].format, Format::InvokeDynamic);
        assert_eq!(table[0xca].mnemonic, "breakpoint");
        assert_eq!(table[0xcb].format, Format::Reserved);
        assert_eq!(table[0xfe].mnemonic, "impdep1");
    }
}
