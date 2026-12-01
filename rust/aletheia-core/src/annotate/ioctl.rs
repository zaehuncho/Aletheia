//! The one `CTL_CODE` decoder (suite plan T18 §4.8, master plan D44). T20
//! calls [`decode`] and reads [`device_type_names`] and keeps no decoder of
//! its own (T20 §4.7).
//!
//! Layout, from Windows Kits 10.0.26100.0 `shared/devioctl.h`:
//! `CTL_CODE(DeviceType, Function, Method, Access)` is
//! `(DeviceType << 16) | (Access << 14) | (Function << 2) | Method`, so the
//! device type is bits 16 to 31, the required access bits 14 and 15, the
//! function bits 2 to 13, and the transfer method bits 0 and 1. Device types
//! 0 to 32767 are Microsoft's and 32768 to 65535 are reserved for customers;
//! function codes 0 to 2047 are Microsoft's and 2048 to 4095 the customers'.
//! The `METHOD_*` and `FILE_*_ACCESS` names, with their aliases, are the
//! header's. FSCTL codes use the same layout.
//!
//! Device type names come from `data/annotate/device_types.tsv`, generated
//! from the same header (`provenance.json`). A unique `IOCTL_*` name for a
//! whole code arrives with T18-M11's `constants.tsv`; the decode is always
//! given.

use super::{RowProblem, TableError, is_identifier, row_error, table_lines};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const BUNDLED: &[u8] = include_bytes!("../../data/annotate/device_types.tsv");

/// The column header row of `device_types.tsv` format 1.
pub const HEADER: &str = "value\tname\tsource";
/// Largest device-type table [`parse_device_types`] accepts, in bytes.
pub const MAX_TABLE_BYTES: usize = 64 * 1024;
/// Most rows [`parse_device_types`] accepts (one per device type value).
pub const MAX_ROWS: usize = 4096;
/// First device type reserved for customers.
pub const CUSTOMER_DEVICE_TYPE: u16 = 0x8000;
/// First function code reserved for customers.
pub const CUSTOMER_FUNCTION: u16 = 0x800;
/// Largest function code (12 bits).
pub const MAX_FUNCTION: u16 = 0xFFF;

/// The buffer transfer method, bits 0 and 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Buffered,
    InDirect,
    OutDirect,
    Neither,
}

impl Method {
    pub const fn from_bits(bits: u32) -> Self {
        match bits & 3 {
            0 => Self::Buffered,
            1 => Self::InDirect,
            2 => Self::OutDirect,
            _ => Self::Neither,
        }
    }

    pub const fn bits(self) -> u32 {
        self as u32
    }

    /// Every header name of the method, the primary one first.
    pub const fn names(self) -> &'static [&'static str] {
        match self {
            Self::Buffered => &["METHOD_BUFFERED"],
            Self::InDirect => &["METHOD_IN_DIRECT", "METHOD_DIRECT_TO_HARDWARE"],
            Self::OutDirect => &["METHOD_OUT_DIRECT", "METHOD_DIRECT_FROM_HARDWARE"],
            Self::Neither => &["METHOD_NEITHER"],
        }
    }
}

/// The required access, bits 14 and 15.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Access {
    Any,
    Read,
    Write,
    ReadWrite,
}

impl Access {
    pub const fn from_bits(bits: u32) -> Self {
        match bits & 3 {
            0 => Self::Any,
            1 => Self::Read,
            2 => Self::Write,
            _ => Self::ReadWrite,
        }
    }

    pub const fn bits(self) -> u32 {
        self as u32
    }

    /// Every header name of the access value, the primary one first.
    /// `FILE_SPECIAL_ACCESS` is defined as `FILE_ANY_ACCESS`.
    pub const fn names(self) -> &'static [&'static str] {
        match self {
            Self::Any => &["FILE_ANY_ACCESS", "FILE_SPECIAL_ACCESS"],
            Self::Read => &["FILE_READ_ACCESS"],
            Self::Write => &["FILE_WRITE_ACCESS"],
            Self::ReadWrite => &["FILE_READ_ACCESS | FILE_WRITE_ACCESS"],
        }
    }
}

/// A decoded control code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ioctl {
    pub code: u32,
    /// Bits 16 to 31.
    pub device_type: u16,
    /// Every `FILE_DEVICE_*` name of the device type; empty for an unlisted
    /// or customer type.
    pub device_type_names: Vec<String>,
    /// The device type is in the customer range (bit 31 set).
    pub customer_device_type: bool,
    /// Bits 2 to 13.
    pub function: u16,
    /// The function is in the customer range (bit 13 set).
    pub customer_function: bool,
    pub method: Method,
    pub access: Access,
}

impl Ioctl {
    /// `CTL_CODE(FILE_DEVICE_MASS_STORAGE, 0x500, METHOD_BUFFERED,
    /// FILE_ANY_ACCESS)` form, with a hex device type when it has no name.
    pub fn ctl_code(&self) -> String {
        let device = match self.device_type_names.first() {
            Some(name) => name.clone(),
            None => format!("{:#x}", self.device_type),
        };
        format!(
            "CTL_CODE({device}, {:#x}, {}, {})",
            self.function,
            self.method.names()[0],
            self.access.names()[0]
        )
    }
}

/// Decodes any 32-bit value as a control code. Every value has a decode;
/// whether it is one depends on the basis that typed it.
pub fn decode(code: u32) -> Ioctl {
    let device_type = (code >> 16) as u16;
    let function = ((code >> 2) & 0xFFF) as u16;
    Ioctl {
        code,
        device_type,
        device_type_names: device_type_names(device_type)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        customer_device_type: device_type >= CUSTOMER_DEVICE_TYPE,
        function,
        customer_function: function >= CUSTOMER_FUNCTION,
        method: Method::from_bits(code),
        access: Access::from_bits(code >> 14),
    }
}

/// `CTL_CODE(device_type, function, method, access)`, or `None` when
/// `function` exceeds [`MAX_FUNCTION`] (the macro would carry it into the
/// access bits).
pub const fn encode(
    device_type: u16,
    function: u16,
    method: Method,
    access: Access,
) -> Option<u32> {
    if function > MAX_FUNCTION {
        return None;
    }
    Some(
        ((device_type as u32) << 16)
            | (access.bits() << 14)
            | ((function as u32) << 2)
            | method.bits(),
    )
}

/// One `device_types.tsv` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceType {
    pub value: u16,
    pub name: String,
    pub source: String,
}

/// A parsed device-type table, strictly ascending by value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceTypes {
    rows: Vec<DeviceType>,
}

impl DeviceTypes {
    /// The row for `value`.
    pub fn get(&self, value: u16) -> Option<&DeviceType> {
        self.rows
            .binary_search_by_key(&value, |row| row.value)
            .ok()
            .map(|index| &self.rows[index])
    }

    pub fn rows(&self) -> &[DeviceType] {
        &self.rows
    }
}

/// The bundled `data/annotate/device_types.tsv`, parsed on first use.
pub fn device_types() -> Result<&'static DeviceTypes, &'static TableError> {
    static TABLE: OnceLock<Result<DeviceTypes, TableError>> = OnceLock::new();
    TABLE.get_or_init(|| parse_device_types(BUNDLED)).as_ref()
}

/// Every `FILE_DEVICE_*` name of `value` in the bundled table (the header
/// gives each value one name).
pub fn device_type_names(value: u16) -> Vec<&'static str> {
    device_types()
        .ok()
        .and_then(|table| table.get(value))
        .map(|row| vec![row.name.as_str()])
        .unwrap_or_default()
}

/// Parses a `device_types.tsv` table: [`HEADER`], then rows
/// `0xNNNN\tFILE_DEVICE_NAME\tsdk:<path>` strictly ascending by value, all
/// below [`CUSTOMER_DEVICE_TYPE`]. Never panics; allocation is bounded by
/// [`MAX_TABLE_BYTES`] and [`MAX_ROWS`].
pub fn parse_device_types(bytes: &[u8]) -> Result<DeviceTypes, TableError> {
    let lines = table_lines(bytes, HEADER, MAX_TABLE_BYTES, MAX_ROWS)?;
    let mut rows: Vec<DeviceType> = Vec::with_capacity(lines.len());
    for (line, text) in lines {
        let fail = |problem| row_error(line, problem, text);
        let columns: Vec<&str> = text.splitn(4, '\t').collect();
        let [value, name, source] = columns[..] else {
            return Err(fail(RowProblem::Columns));
        };
        let digits = value
            .strip_prefix("0x")
            .filter(|d| d.len() == 4 && d.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')))
            .ok_or_else(|| fail(RowProblem::Value))?;
        let value = u16::from_str_radix(digits, 16)
            .ok()
            .filter(|v| *v < CUSTOMER_DEVICE_TYPE)
            .ok_or_else(|| fail(RowProblem::Value))?;
        if !is_identifier(name) || !name.starts_with("FILE_DEVICE_") {
            return Err(fail(RowProblem::Name));
        }
        let source_ok = source.strip_prefix("sdk:").is_some_and(|path| {
            !path.is_empty()
                && !path.starts_with('/')
                && path.split('/').all(|part| {
                    !part.is_empty()
                        && part != ".."
                        && part != "."
                        && part
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                })
        });
        if !source_ok || source.len() > super::MAX_SOURCE_BYTES {
            return Err(fail(RowProblem::Source));
        }
        if rows.last().is_some_and(|previous| previous.value >= value) {
            return Err(fail(RowProblem::Order));
        }
        rows.push(DeviceType {
            value,
            name: name.to_owned(),
            source: source.to_owned(),
        });
    }
    Ok(DeviceTypes { rows })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ctl_code_layout_and_boundaries() {
        // IOCTL_STORAGE_QUERY_PROPERTY = CTL_CODE(IOCTL_STORAGE_BASE (0x2d), 0x500,
        // METHOD_BUFFERED, FILE_ANY_ACCESS) in winioctl.h.
        let d = decode(0x002D_1400);
        assert_eq!(d.device_type, 0x2D);
        assert_eq!(d.device_type_names, ["FILE_DEVICE_MASS_STORAGE"]);
        assert_eq!(
            (d.function, d.method, d.access),
            (0x500, Method::Buffered, Access::Any)
        );
        assert!(!d.customer_device_type && !d.customer_function);
        assert_eq!(
            d.ctl_code(),
            "CTL_CODE(FILE_DEVICE_MASS_STORAGE, 0x500, METHOD_BUFFERED, FILE_ANY_ACCESS)"
        );
        // A custom code: CTL_CODE(0x8000, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS).
        let d = decode(0x8000_2004);
        assert_eq!((d.device_type, d.function), (0x8000, 0x801));
        assert!(d.customer_device_type && d.customer_function);
        assert!(d.device_type_names.is_empty());
        assert_eq!(
            d.ctl_code(),
            "CTL_CODE(0x8000, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)"
        );
        // Each field's boundary bits land only in that field.
        let d = decode(0xFFFF_FFFF);
        assert_eq!((d.device_type, d.function), (0xFFFF, 0xFFF));
        assert_eq!((d.method, d.access), (Method::Neither, Access::ReadWrite));
        assert_eq!(decode(0x0000_0003).method, Method::Neither);
        assert_eq!(decode(0x0000_0003).function, 0);
        assert_eq!(decode(0x0000_0004).function, 1);
        assert_eq!(decode(0x0000_3FFC).function, 0xFFF);
        assert_eq!(decode(0x0000_3FFC).access, Access::Any);
        assert_eq!(decode(0x0000_4000).access, Access::Read);
        assert_eq!(decode(0x0000_8000).access, Access::Write);
        assert_eq!(decode(0x0000_8000).device_type, 0);
        assert_eq!(decode(0x0001_0000).device_type, 1);
        assert_eq!(decode(0x0001_0000).access, Access::Any);
        assert!(!decode(0x7FFF_0000).customer_device_type);
        assert!(decode(0x8000_0000).customer_device_type);
        assert!(!decode(0x0000_1FFC).customer_function);
        assert!(decode(0x0000_2000).customer_function);
        assert_eq!(
            decode(0x0022_C00A).ctl_code(),
            "CTL_CODE(FILE_DEVICE_UNKNOWN, 0x2, METHOD_OUT_DIRECT, FILE_READ_ACCESS | FILE_WRITE_ACCESS)"
        );
        assert_eq!(
            Method::InDirect.names(),
            ["METHOD_IN_DIRECT", "METHOD_DIRECT_TO_HARDWARE"]
        );
        assert_eq!(
            Access::Any.names(),
            ["FILE_ANY_ACCESS", "FILE_SPECIAL_ACCESS"]
        );
    }

    #[test]
    fn encode_inverts_decode() {
        assert_eq!(
            encode(0x2D, 0x500, Method::Buffered, Access::Any),
            Some(0x002D_1400)
        );
        assert_eq!(
            encode(0x8000, 0x801, Method::Buffered, Access::Any),
            Some(0x8000_2004)
        );
        assert_eq!(encode(0, 0x1000, Method::Buffered, Access::Any), None);
        let mut state = 0x9E37_79B9_u32;
        for _ in 0..4096 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            let d = decode(state);
            assert_eq!(
                encode(d.device_type, d.function, d.method, d.access),
                Some(state)
            );
        }
    }

    #[test]
    fn bundled_device_types_parse() {
        let table = device_types().unwrap();
        assert_eq!(table.rows().len(), 93);
        assert_eq!(table.rows()[0].name, "FILE_DEVICE_BEEP");
        assert_eq!(device_type_names(0x22), ["FILE_DEVICE_UNKNOWN"]);
        assert_eq!(device_type_names(0x65), ["FILE_DEVICE_I3C"]);
        assert!(device_type_names(0).is_empty());
        assert!(device_type_names(0x3C).is_empty());
    }

    #[test]
    fn malformed_device_type_rows_are_rejected() {
        let table = |rows: &str| format!("# c\n{HEADER}\n{rows}");
        let problem = |rows: &str| match parse_device_types(table(rows).as_bytes()) {
            Err(TableError::Row { problem, line, .. }) => Some((line, problem)),
            Err(other) => panic!("unexpected {other:?}"),
            Ok(_) => None,
        };
        let ok = "0x0001\tFILE_DEVICE_BEEP\tsdk:shared/devioctl.h\n";
        assert_eq!(problem(ok), None);
        for (rows, expected) in [
            ("0x0001\tFILE_DEVICE_BEEP\n", RowProblem::Columns),
            (
                "0x0001\tFILE_DEVICE_BEEP\tsdk:a\textra\n",
                RowProblem::Columns,
            ),
            ("0x01\tFILE_DEVICE_BEEP\tsdk:a\n", RowProblem::Value),
            ("0x000a\tFILE_DEVICE_BEEP\tsdk:a\n", RowProblem::Value),
            ("1\tFILE_DEVICE_BEEP\tsdk:a\n", RowProblem::Value),
            ("0x8000\tFILE_DEVICE_BEEP\tsdk:a\n", RowProblem::Value),
            ("0x0001\tBEEP\tsdk:a\n", RowProblem::Name),
            ("0x0001\tFILE_DEVICE_BE EP\tsdk:a\n", RowProblem::Name),
            ("0x0001\tFILE_DEVICE_BEEP\twdk:a\n", RowProblem::Source),
            ("0x0001\tFILE_DEVICE_BEEP\tsdk:../a\n", RowProblem::Source),
            ("0x0001\tFILE_DEVICE_BEEP\tsdk:/a\n", RowProblem::Source),
        ] {
            assert_eq!(problem(rows), Some((3, expected)), "{rows:?}");
        }
        let unordered = "0x0002\tFILE_DEVICE_CD_ROM\tsdk:a\n0x0001\tFILE_DEVICE_BEEP\tsdk:a\n";
        assert_eq!(problem(unordered), Some((4, RowProblem::Order)));
        let duplicate = format!("{ok}{ok}");
        assert_eq!(problem(&duplicate), Some((4, RowProblem::Order)));
        assert!(matches!(
            parse_device_types(b"value\tname\tsource\n0x0001\tFILE_DEVICE_BEEP\tsdk:a"),
            Err(TableError::MissingFinalNewline)
        ));
        assert!(matches!(
            parse_device_types(b"value\tname\n"),
            Err(TableError::Header { line: 1, .. })
        ));
        assert!(matches!(
            parse_device_types(b"value\tname\tsource\r\n"),
            Err(TableError::CarriageReturn { line: 1 })
        ));
        assert!(matches!(
            parse_device_types(&vec![b'#'; MAX_TABLE_BYTES + 1]),
            Err(TableError::TooLarge { .. })
        ));
    }

    /// `cargo test -p aletheia-core annotate -- --ignored` re-reads
    /// `shared/devioctl.h` and `um/winioctl.h`: the table equals the header's
    /// `FILE_DEVICE_*` defines, and the method and access values agree.
    #[test]
    #[ignore = "reads the Windows Kits headers installed on this machine"]
    fn device_types_match_windows_kits_header() {
        let Some(root) = super::super::tests::kits_root() else {
            return;
        };
        for path in ["shared/devioctl.h", "um/winioctl.h"] {
            let defines = super::super::tests::defines(&root.join(path));
            let header: Vec<(u16, String)> = defines
                .iter()
                .filter(|(name, _)| name.starts_with("FILE_DEVICE_"))
                .map(|(name, value)| (u16::try_from(*value).unwrap(), name.clone()))
                .collect();
            let mut sorted = header.clone();
            sorted.sort_by_key(|row| row.0);
            let ours: Vec<(u16, String)> = device_types()
                .unwrap()
                .rows()
                .iter()
                .map(|row| (row.value, row.name.clone()))
                .collect();
            assert_eq!(sorted, ours, "{path}");
            let value = |name: &str| {
                defines
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, v)| *v)
                    .unwrap_or_else(|| panic!("{name} not defined in {path}"))
            };
            for method in [
                Method::Buffered,
                Method::InDirect,
                Method::OutDirect,
                Method::Neither,
            ] {
                assert_eq!(value(method.names()[0]), u64::from(method.bits()));
            }
            assert_eq!(value("FILE_ANY_ACCESS"), 0);
            assert_eq!(value("FILE_READ_ACCESS"), 1);
            assert_eq!(value("FILE_WRITE_ACCESS"), 2);
        }
    }
}
