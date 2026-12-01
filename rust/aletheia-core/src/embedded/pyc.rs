//! CPython bytecode file headers and the Python 3.12 marshal and listing readers.

pub mod code;
pub mod disasm;
pub mod marshal;

use crate::cancellation::Cancellation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PythonVersion {
    Py27,
    Py38,
    Py39,
    Py310,
    Py311,
    Py312,
    Py313,
    Py314,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalidation {
    Timestamp {
        modified: u32,
        source_size: Option<u32>,
    },
    Hash {
        source_hash: [u8; 8],
        checked: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Header {
    pub version: PythonVersion,
    pub invalidation: Invalidation,
    pub body_offset: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeaderError {
    Truncated,
    UnknownMagic([u8; 4]),
    InvalidFlags(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PycError {
    Header(HeaderError),
    UnsupportedVersion(PythonVersion),
    Marshal(marshal::Error),
    ExpectedCode,
}

pub fn header(bytes: &[u8]) -> Result<Header, HeaderError> {
    let magic: [u8; 4] = bytes
        .get(..4)
        .and_then(|bytes| bytes.try_into().ok())
        .ok_or(HeaderError::Truncated)?;
    if magic[2..] != *b"\r\n" {
        return Err(HeaderError::UnknownMagic(magic));
    }
    let version = match u16::from_le_bytes([magic[0], magic[1]]) {
        62211 => PythonVersion::Py27,
        3413 => PythonVersion::Py38,
        3425 => PythonVersion::Py39,
        3439 => PythonVersion::Py310,
        3495 => PythonVersion::Py311,
        3531 => PythonVersion::Py312,
        3571 => PythonVersion::Py313,
        3627 => PythonVersion::Py314,
        _ => return Err(HeaderError::UnknownMagic(magic)),
    };
    let word = |start| {
        let raw = bytes
            .get(start..start + 4)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(HeaderError::Truncated)?;
        Ok(u32::from_le_bytes(raw))
    };
    let first = word(4)?;
    if version == PythonVersion::Py27 {
        return Ok(Header {
            version,
            invalidation: Invalidation::Timestamp {
                modified: first,
                source_size: None,
            },
            body_offset: 8,
        });
    }
    let invalidation = match first {
        0 => Invalidation::Timestamp {
            modified: word(8)?,
            source_size: Some(word(12)?),
        },
        1 | 3 => Invalidation::Hash {
            source_hash: bytes
                .get(8..16)
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(HeaderError::Truncated)?,
            checked: first == 3,
        },
        flags => return Err(HeaderError::InvalidFlags(flags)),
    };
    Ok(Header {
        version,
        invalidation,
        body_offset: 16,
    })
}

pub fn read_312<'a>(
    bytes: &'a [u8],
    limits: &marshal::Limits,
    cancel: Cancellation<'_>,
) -> Result<(Header, marshal::Document<'a>), PycError> {
    let header = header(bytes).map_err(PycError::Header)?;
    if header.version != PythonVersion::Py312 {
        return Err(PycError::UnsupportedVersion(header.version));
    }
    let report = marshal::read_at(
        &bytes[header.body_offset..],
        header.body_offset,
        limits,
        cancel,
    )
    .map_err(PycError::Marshal)?;
    if !report
        .root()
        .is_some_and(|node| matches!(node.value, marshal::Value::Code(_)))
    {
        return Err(PycError::ExpectedCode);
    }
    Ok((header, report))
}

#[cfg(test)]
mod tests;
