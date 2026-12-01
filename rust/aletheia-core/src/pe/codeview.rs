//! File-backed PE CodeView records. Embedded paths are labels, never paths to open.

use super::{PeInfo, image::Image, rva_range, u16_le, u32_le};
use serde::{Deserialize, Serialize};

const DIRECTORY_INDEX: usize = 6;
const DEBUG_ENTRY_SIZE: usize = 28;
const MAX_DEBUG_ENTRIES: usize = 128;
const MAX_CODEVIEW_BYTES: usize = 4096;
const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rsds {
    pub guid: String,
    pub age: u32,
    pub name: String,
    pub record_rva: Option<u32>,
    pub file_offset: usize,
    pub record_size: usize,
    pub timestamp: u32,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("PE debug directory exceeds its entry limit or has a malformed size")]
    DirectorySize,
    #[error("PE debug directory or CodeView record has an invalid file mapping")]
    Mapping,
    #[error("PE RSDS CodeView record is malformed")]
    Record,
    #[error("PE contains conflicting RSDS identities")]
    Conflict,
}

pub(crate) fn mapped_offset(bytes: &[u8], pe: &PeInfo, rva: u32, size: usize) -> Option<usize> {
    let start = u64::from(rva);
    let end = start.checked_add(size as u64)?;
    let sections = pe.sections.iter().filter(|section| {
        let base = u64::from(section.vaddr);
        base < end && start < base + u64::from(section.vsize.max(section.raw_size))
    });
    let headers = usize::from(rva < pe.size_of_headers);
    if headers + sections.take(2).count() != 1 {
        return None;
    }
    rva_range(&pe.sections, pe.size_of_headers, rva, size, bytes.len()).map(|(offset, _)| offset)
}

pub(crate) fn read(bytes: &[u8], pe: &PeInfo) -> Result<Option<Rsds>, Error> {
    let Some((rva, size)) =
        Image::new(bytes, pe).and_then(|image| image.directory(DIRECTORY_INDEX))
    else {
        return Ok(None);
    };
    if size == 0 || size % DEBUG_ENTRY_SIZE != 0 || size / DEBUG_ENTRY_SIZE > MAX_DEBUG_ENTRIES {
        return Err(Error::DirectorySize);
    }
    let offset = mapped_offset(bytes, pe, rva, size).ok_or(Error::Mapping)?;
    let mut result: Option<Rsds> = None;
    for entry in bytes[offset..offset + size]
        .as_chunks::<DEBUG_ENTRY_SIZE>()
        .0
    {
        if u32_le(entry, 12) != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }
        let size = u32_le(entry, 16) as usize;
        if !(4..=MAX_CODEVIEW_BYTES).contains(&size) {
            return Err(Error::Record);
        }
        let rva = u32_le(entry, 20);
        let raw = u32_le(entry, 24) as usize;
        let offset = if rva != 0 {
            let offset = mapped_offset(bytes, pe, rva, size).ok_or(Error::Mapping)?;
            if raw != 0 && raw != offset {
                return Err(Error::Mapping);
            }
            offset
        } else if raw != 0 {
            raw
        } else {
            return Err(Error::Mapping);
        };
        let record = bytes
            .get(offset..offset.checked_add(size).ok_or(Error::Mapping)?)
            .ok_or(Error::Mapping)?;
        if !record.starts_with(b"RSDS") {
            continue;
        }
        let mut identity = parse_rsds(record, rva, offset)?;
        identity.timestamp = u32_le(entry, 4);
        if result
            .as_ref()
            .is_some_and(|previous| previous.guid != identity.guid || previous.age != identity.age)
        {
            return Err(Error::Conflict);
        }
        result.get_or_insert(identity);
    }
    Ok(result)
}

fn parse_rsds(record: &[u8], rva: u32, file_offset: usize) -> Result<Rsds, Error> {
    let header = record.get(..24).ok_or(Error::Record)?;
    let age = u32_le(header, 20);
    let raw_guid = &header[4..20];
    if age == 0 || raw_guid.iter().all(|&byte| byte == 0) {
        return Err(Error::Record);
    }
    let guid = format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32_le(raw_guid, 0),
        u16_le(raw_guid, 4),
        u16_le(raw_guid, 6),
        raw_guid[8],
        raw_guid[9],
        raw_guid[10],
        raw_guid[11],
        raw_guid[12],
        raw_guid[13],
        raw_guid[14],
        raw_guid[15]
    );
    let path = &record[24..];
    let end = path
        .iter()
        .position(|&byte| byte == 0)
        .ok_or(Error::Record)?;
    let name = String::from_utf8_lossy(
        path[..end]
            .rsplit(|&byte| matches!(byte, b'\\' | b'/'))
            .next()
            .unwrap_or_default(),
    )
    .chars()
    .filter(|character| !character.is_control())
    .collect();
    Ok(Rsds {
        guid,
        age,
        name,
        record_rva: (rva != 0).then_some(rva),
        file_offset,
        record_size: record.len(),
        timestamp: 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_guid_and_retains_only_the_embedded_basename() {
        let mut record = b"RSDS".to_vec();
        record.extend([
            0x78, 0x56, 0x34, 0x12, 0xbc, 0x9a, 0xf0, 0xde, 1, 2, 3, 4, 5, 6, 7, 8,
        ]);
        record.extend(2u32.to_le_bytes());
        record.extend(b"C:\\build\\private\\sample.pdb\0");
        let identity = parse_rsds(&record, 0x1234, 0x456).unwrap();
        assert_eq!(identity.guid, "12345678-9abc-def0-0102-030405060708");
        assert_eq!(
            (identity.age, identity.record_rva, identity.file_offset),
            (2, Some(0x1234), 0x456)
        );
        assert_eq!(identity.name, "sample.pdb");
        assert_eq!(
            parse_rsds(&record[..record.len() - 1], 0, 0),
            Err(Error::Record)
        );
    }
}
