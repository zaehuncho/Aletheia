//! Stable table identities and ordered keys.

use super::Error;
use std::fmt;

pub const SCHEMA_MAJOR: u16 = 1;
pub const SCHEMA_MINOR: u16 = 0;
pub const MAX_KEY_BYTES: usize = 512;
pub const MAX_ENGINE_VERSION_BYTES: usize = 128;
pub const MAX_FACT_PAYLOAD_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub schema_major: u16,
    pub schema_minor: u16,
    pub engine_version: String,
}

impl Metadata {
    pub fn current(engine_version: impl Into<String>) -> Self {
        Self {
            schema_major: SCHEMA_MAJOR,
            schema_minor: SCHEMA_MINOR,
            engine_version: engine_version.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum Table {
    Meta = 1,
    Program = 2,
    Segment = 3,
    Function = 4,
    Block = 5,
    InsnException = 6,
    XrefFrom = 7,
    XrefTo = 8,
    Symbol = 9,
    Binding = 10,
    DataItem = 11,
    Type = 12,
    Fact = 13,
    Annotation = 14,
    Event = 15,
    Local = 16,
    WorkQueue = 17,
    Coverage = 18,
    Log = 19,
    ProgramLink = 20,
    ResolvedBinding = 21,
    XrefExtFrom = 22,
    XrefExtTo = 23,
    Shape = 24,
}

impl Table {
    pub const fn max_record_bytes(self) -> usize {
        match self {
            Self::Meta => 256,
            Self::Program | Self::XrefFrom | Self::XrefTo => 1024,
            Self::Annotation => 4096,
            Self::Local => 64 * 1024,
            Self::Fact => MAX_FACT_PAYLOAD_BYTES + 64,
            Self::Event => 128 * 1024,
            _ => 64 * 1024,
        }
    }

    pub(crate) fn check_record_size(self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > self.max_record_bytes() {
            return Err(Error::Limit {
                field: "table record",
                limit: self.max_record_bytes(),
            });
        }
        Ok(())
    }
}

/// Program rows are scoped by the full SHA-256 of the pinned input bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProgramId([u8; 32]);

impl ProgramId {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn from_hex(text: &str) -> Result<Self, Error> {
        fn digit(byte: u8) -> Result<u8, Error> {
            match byte {
                b'0'..=b'9' => Ok(byte - b'0'),
                b'a'..=b'f' => Ok(byte - b'a' + 10),
                _ => Err(Error::Identity),
            }
        }

        let text: &[u8; 64] = text.as_bytes().try_into().map_err(|_| Error::Identity)?;
        let (pairs, _) = text.as_chunks::<2>();
        let mut hash = [0; 32];
        for (byte, &[high, low]) in hash.iter_mut().zip(pairs) {
            *byte = (digit(high)? << 4) | digit(low)?;
        }
        Ok(Self(hash))
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for ProgramId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

/// Order numeric components big-endian so prefix scans follow numeric address
/// order. Record payloads use little-endian fields.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Key {
    table: Table,
    bytes: Vec<u8>,
}

impl Key {
    pub fn new(table: Table, bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_KEY_BYTES {
            return Err(Error::Limit {
                field: "table key",
                limit: MAX_KEY_BYTES,
            });
        }
        Ok(Self {
            table,
            bytes: bytes.to_vec(),
        })
    }

    pub fn table(&self) -> Table {
        self.table
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
