//! Bounded C13 line tables for one identity-matched procedure.

mod inline;

use super::{BoundedSource, Procedure};
use crate::cancellation::{Cancellation, Cancelled};
pub use inline::{InlineLocation, InlineSite};
use pdb::{Module, PDB, PdbInternalSectionOffset, StreamIndex};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Write, ops::Range};

const MAX_C13_BYTES: usize = 8 * 1024 * 1024;
const MAX_SUBSECTIONS: usize = 65_536;
const MAX_FILES: usize = 8192;
const MAX_LINE_SCAN: usize = 65_536;
const MAX_LOCATIONS: usize = 512;
const MAX_PATH: usize = 1024;
const LINES: u32 = 0xf2;
const FILE_CHECKSUMS: u32 = 0xf4;
const INLINEE_LINES: u32 = 0xf6;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceLines {
    pub locations: Vec<SourceLine>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inline_sites: Vec<InlineSite>,
    pub skipped: usize,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warning: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceLine {
    pub rva: u32,
    pub file_offset: usize,
    pub path: String,
    pub line_start: u32,
    pub line_end: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_start: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column_end: Option<u16>,
    pub statement: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum: Option<SourceChecksum>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SourceChecksum {
    pub algorithm: ChecksumAlgorithm,
    pub digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumAlgorithm {
    Md5,
    Sha1,
    Sha256,
}

struct Target {
    section: u16,
    offsets: Range<u32>,
    rva: u32,
    file_offset: usize,
}

pub(super) struct ProcedureLocation<'a, 'b> {
    pub module: usize,
    pub descriptor: &'a Module<'b>,
    pub offset: PdbInternalSectionOffset,
    pub symbols: Option<Range<u32>>,
}

#[derive(Debug, thiserror::Error)]
pub(super) enum Error {
    #[error("Malformed PDB source data: {0}.")]
    Malformed(&'static str),
    #[error("PDB source data exceeded its {0} limit.")]
    Limit(&'static str),
    #[error(
        "PDB source lines require direct section addresses. OMAP and C11 lines are unsupported."
    )]
    Unsupported,
    #[error("PDB inline lines in separated code chunks are unsupported.")]
    SeparatedInlineCode,
    #[error("Could not read PDB source lines: {0}")]
    Pdb(#[from] pdb::Error),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

pub(super) fn read<'a>(
    pdb: &mut PDB<'a, BoundedSource<'a>>,
    location: ProcedureLocation<'_, '_>,
    procedure: &Procedure,
    file_offset: usize,
    direct_pe_rva: Option<u32>,
    cancel: Cancellation<'_>,
) -> Result<Option<SourceLines>, Error> {
    cancel.check()?;
    let dbi = pdb
        .raw_stream(StreamIndex(3))?
        .ok_or(Error::Malformed("DBI stream"))?;
    let (index, symbols, c13) = module_lines(dbi.as_slice(), location.module, cancel)?;
    if c13 == 0 {
        return Ok(None);
    }
    if direct_pe_rva != Some(procedure.rva) {
        return Err(Error::Unsupported);
    }
    if c13 > MAX_C13_BYTES {
        return Err(Error::Limit("8 MiB module line data"));
    }
    let module = pdb
        .raw_stream(index)?
        .ok_or(Error::Malformed("module stream"))?;
    let limit = symbols
        .checked_add(c13)
        .ok_or(Error::Malformed("module line extent"))?;
    let data = module
        .as_slice()
        .get(symbols..limit)
        .ok_or(Error::Malformed("module line extent"))?;
    let names = pdb.named_stream(b"/names")?;
    let names = name_buffer(names.as_slice()).ok_or(Error::Malformed("string table"))?;
    let offset = location.offset;
    let end = offset
        .offset
        .checked_add(procedure.byte_size)
        .ok_or(Error::Malformed("procedure extent"))?;
    let target = Target {
        section: offset.section,
        offsets: offset.offset..end,
        rva: procedure.rva,
        file_offset,
    };
    let (mut report, tables) = decode(data, names, &target, cancel)?;
    if let Some(tables) = tables {
        let sites = match location.symbols {
            Some(symbols) => {
                inline::read(pdb, location.descriptor, symbols, &target, tables, cancel)
            }
            None => Err(Error::Malformed("ambiguous inline procedure scope")),
        };
        match sites {
            Ok((sites, truncated)) => {
                report.inline_sites = sites;
                report.truncated |= truncated;
            }
            Err(error @ Error::Cancelled(_)) => return Err(error),
            Err(error) => report.warning = Some(error.to_string()),
        }
    }
    Ok(Some(report))
}

fn module_lines(
    bytes: &[u8],
    index: usize,
    cancel: Cancellation<'_>,
) -> Result<(StreamIndex, usize, usize), Error> {
    let header = bytes.get(..64).ok_or(Error::Malformed("DBI header"))?;
    if dword(header, 0) != u32::MAX {
        return Err(Error::Malformed("DBI header version"));
    }
    let mut payload = &bytes[64..];
    let mut modules = None;
    // The optional debug header follows the module, contributions, section map,
    // source, type server and edit-and-continue substreams.
    for offset in [24, 28, 32, 36, 40, 52] {
        let (stream, next) = payload
            .split_at_checked(dword(header, offset) as usize)
            .ok_or(Error::Malformed("DBI substreams"))?;
        if offset == 24 {
            modules = Some(stream);
        }
        payload = next;
    }
    let debug = payload
        .get(..dword(header, 48) as usize)
        .ok_or(Error::Malformed("DBI debug header"))?;
    if debug
        .get(20..22)
        .is_some_and(|slot| word(slot, 0) != u16::MAX)
    {
        return Err(Error::Unsupported);
    }
    let mut records = modules.ok_or(Error::Malformed("module descriptors"))?;
    for _ in 0..index {
        cancel.check()?;
        let names = records
            .get(64..)
            .ok_or(Error::Malformed("module descriptor"))?;
        let first = memchr::memchr(0, names).ok_or(Error::Malformed("module name"))? + 1;
        let second = memchr::memchr(0, &names[first..]).ok_or(Error::Malformed("object name"))? + 1;
        records = records
            .get((64 + first + second).next_multiple_of(4)..)
            .ok_or(Error::Malformed("module alignment"))?;
    }
    let descriptor = records
        .get(..64)
        .ok_or(Error::Malformed("module descriptor"))?;
    if dword(descriptor, 40) != 0 {
        return Err(Error::Unsupported);
    }
    Ok((
        StreamIndex(word(descriptor, 34)),
        dword(descriptor, 36) as usize,
        dword(descriptor, 44) as usize,
    ))
}

fn name_buffer(bytes: &[u8]) -> Option<&[u8]> {
    let header = bytes.get(..12)?;
    if dword(header, 0) != 0xeffe_effe || !matches!(dword(header, 4), 1 | 2) {
        return None;
    }
    bytes[12..].get(..dword(header, 8) as usize)
}

fn source_path(names: &[u8], index: usize) -> Option<&str> {
    if index > 0 && names.get(index - 1) != Some(&0) {
        return None;
    }
    let bytes = names.get(index..)?;
    let end = memchr::memchr(0, &bytes[..bytes.len().min(MAX_PATH + 1)])?;
    let path = std::str::from_utf8(&bytes[..end]).ok()?;
    (!path.is_empty() && !path.chars().any(char::is_control)).then_some(path)
}

struct File<'a> {
    path: &'a str,
    checksum: Option<SourceChecksum>,
}

struct InlineTables<'a> {
    inlinees: &'a [u8],
    files: BTreeMap<u32, File<'a>>,
}

fn files<'a>(
    mut bytes: &[u8],
    names: &'a [u8],
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u32, File<'a>>, Error> {
    let mut files = BTreeMap::new();
    let mut offset = 0;
    for count in 0..MAX_FILES {
        if bytes.is_empty() {
            return Ok(files);
        }
        if count.is_multiple_of(256) {
            cancel.check()?;
        }
        let header = bytes
            .get(..6)
            .ok_or(Error::Malformed("source file entry"))?;
        let end = 6 + usize::from(header[4]);
        let digest = bytes
            .get(6..end)
            .ok_or(Error::Malformed("source checksum"))?;
        if let Some(path) = source_path(names, dword(header, 0) as usize) {
            let algorithm = match (header[5], digest.len()) {
                (1, 16) => Some(ChecksumAlgorithm::Md5),
                (2, 20) => Some(ChecksumAlgorithm::Sha1),
                (3, 32) => Some(ChecksumAlgorithm::Sha256),
                _ => None,
            };
            let checksum = algorithm.map(|algorithm| {
                let mut hex = String::with_capacity(2 * digest.len());
                for byte in digest {
                    let _ = write!(hex, "{byte:02x}");
                }
                SourceChecksum {
                    algorithm,
                    digest: hex,
                }
            });
            files.insert(offset, File { path, checksum });
        }
        let extent = end.next_multiple_of(4);
        offset += extent as u32;
        bytes = bytes
            .get(extent..)
            .ok_or(Error::Malformed("source file alignment"))?;
    }
    if bytes.is_empty() {
        Ok(files)
    } else {
        Err(Error::Limit("8,192 source files"))
    }
}

fn decode<'a>(
    mut data: &'a [u8],
    names: &'a [u8],
    target: &Target,
    cancel: Cancellation<'_>,
) -> Result<(SourceLines, Option<InlineTables<'a>>), Error> {
    let mut checksums = None;
    let mut inlinees = None;
    let mut contributions = Vec::new();
    let mut report = SourceLines::default();
    for index in 0..MAX_SUBSECTIONS {
        if data.is_empty() {
            break;
        }
        if index.is_multiple_of(256) {
            cancel.check()?;
        }
        let (header, payload) = data
            .split_at_checked(8)
            .ok_or(Error::Malformed("line subsection header"))?;
        let (section, remaining) = payload
            .split_at_checked(dword(header, 4) as usize)
            .ok_or(Error::Malformed("line subsection extent"))?;
        data = remaining;
        match dword(header, 0) {
            FILE_CHECKSUMS => {
                if checksums.replace(section).is_some() {
                    return Err(Error::Malformed("duplicate file checksums"));
                }
            }
            INLINEE_LINES => {
                if inlinees.replace(section).is_some() {
                    report.warning =
                        Some(Error::Malformed("duplicate inlinee subsection").to_string());
                }
            }
            LINES => {
                let header = section
                    .get(..12)
                    .ok_or(Error::Malformed("line contribution"))?;
                let start = dword(header, 0);
                let size = dword(header, 8);
                let end = start
                    .checked_add(size)
                    .ok_or(Error::Malformed("line contribution range"))?;
                if word(header, 4) == target.section
                    && start < target.offsets.end
                    && end > target.offsets.start
                {
                    contributions.push((start, size, word(header, 6), &section[12..]));
                }
            }
            _ => {}
        }
    }
    if !data.is_empty() {
        report.truncated = true;
    }
    if contributions.is_empty() && inlinees.is_none() {
        return Ok((report, None));
    }
    let files = files(
        checksums.ok_or(Error::Malformed("missing file checksums"))?,
        names,
        cancel,
    )?;
    contributions.sort_by_key(|(start, _, _, _)| *start);
    let mut scanned = 0;
    'contributions: for (start, size, flags, mut blocks) in contributions {
        let columns = flags & 1 != 0;
        while !blocks.is_empty() {
            cancel.check()?;
            let (header, payload) = blocks
                .split_at_checked(12)
                .ok_or(Error::Malformed("line block header"))?;
            let count = dword(header, 4) as usize;
            let payload_len = (dword(header, 8) as usize)
                .checked_sub(12)
                .ok_or(Error::Malformed("line block size"))?;
            let (records, rest) = payload
                .split_at_checked(payload_len)
                .ok_or(Error::Malformed("line block extent"))?;
            if count.checked_mul(if columns { 12 } else { 8 }) != Some(payload_len) {
                return Err(Error::Malformed("line block count"));
            }
            blocks = rest;
            let file = files.get(&dword(header, 0));
            let (lines, _) = records[..count * 8].as_chunks::<8>();
            for (index, record) in lines.iter().enumerate() {
                if scanned == MAX_LINE_SCAN || report.locations.len() == MAX_LOCATIONS {
                    report.truncated = true;
                    break 'contributions;
                }
                scanned += 1;
                if index.is_multiple_of(256) {
                    cancel.check()?;
                }
                let offset = dword(record, 0);
                if offset >= size {
                    report.skipped += 1;
                    continue;
                }
                let absolute = start + offset;
                if !target.offsets.contains(&absolute) {
                    continue;
                }
                let flags = dword(record, 4);
                let line_start = flags & 0x00ff_ffff;
                let Some(file) =
                    file.filter(|_| !matches!(line_start, 0 | 0x00fe_efee | 0x00f0_0f00))
                else {
                    report.skipped += 1;
                    continue;
                };
                let (column_start, column_end) = if columns {
                    let column_offset = count * 8 + index * 4;
                    let start = word(records, column_offset);
                    let end = word(records, column_offset + 2);
                    ((start != 0).then_some(start), (end != 0).then_some(end))
                } else {
                    (None, None)
                };
                let delta = absolute - target.offsets.start;
                let rva = target
                    .rva
                    .checked_add(delta)
                    .ok_or(Error::Malformed("PE line address"))?;
                report.locations.push(SourceLine {
                    rva,
                    file_offset: target.file_offset + delta as usize,
                    path: file.path.to_owned(),
                    line_start,
                    line_end: line_start + ((flags >> 24) & 0x7f),
                    column_start,
                    column_end,
                    statement: flags >> 31 != 0,
                    checksum: file.checksum.clone(),
                });
            }
        }
    }
    report.locations.sort_unstable();
    report.locations.dedup();
    let tables = inlinees
        .filter(|_| report.warning.is_none())
        .map(|inlinees| InlineTables { inlinees, files });
    Ok((report, tables))
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(
        bytes[offset..offset + 2]
            .try_into()
            .expect("validated record extent"),
    )
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + 4]
            .try_into()
            .expect("validated record extent"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_section(data: &mut Vec<u8>, kind: u32, payload: &[u8]) {
        data.extend(kind.to_le_bytes());
        data.extend((payload.len() as u32).to_le_bytes());
        data.extend_from_slice(payload);
    }

    #[test]
    fn c13_columns_addresses_and_checksums_are_bounded_to_the_selected_procedure() {
        let mut data = Vec::new();
        let mut file = vec![1, 0, 0, 0, 16, 1];
        file.extend([0x5a; 16]);
        file.extend([0; 2]);
        push_section(&mut data, FILE_CHECKSUMS, &file);
        let mut contribution = Vec::new();
        // Section-relative offset, section and column flag, code size, then a file block.
        for value in [
            0x100_u32,
            0x0001_0001,
            0x30,
            0,
            3,
            48,
            0,
            1,
            0x12,
            0x8100_0007,
            0x13,
            0x00fe_efee,
        ] {
            contribution.extend(value.to_le_bytes());
        }
        for column in [0_u16, 0, 2, 9, 0, 0] {
            contribution.extend(column.to_le_bytes());
        }
        push_section(&mut data, LINES, &contribution);
        let target = Target {
            section: 1,
            offsets: 0x110..0x120,
            rva: 0x1110,
            file_offset: 0x410,
        };
        let names = b"\0C:\\src\\sample.cpp\0";
        let (report, _) = decode(&data, names, &target, Cancellation::NEVER).unwrap();
        assert!(!report.truncated);
        assert_eq!(report.skipped, 1);
        let [line] = report.locations.as_slice() else {
            panic!("expected one location: {report:?}")
        };
        assert_eq!((line.rva, line.file_offset), (0x1112, 0x412));
        assert_eq!((line.line_start, line.line_end), (7, 8));
        assert_eq!((line.column_start, line.column_end), (Some(2), Some(9)));
        assert_eq!(line.path, r"C:\src\sample.cpp");
        assert!(line.statement);
        assert_eq!(
            line.checksum,
            Some(SourceChecksum {
                algorithm: ChecksumAlgorithm::Md5,
                digest: "5a".repeat(16)
            })
        );

        assert!(matches!(
            decode(&data[..data.len() - 1], names, &target, Cancellation::NEVER),
            Err(Error::Malformed("line subsection extent"))
        ));
        let contribution_start = 8 + file.len() + 8;
        data[contribution_start + 16..contribution_start + 20]
            .copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            decode(&data, names, &target, Cancellation::NEVER),
            Err(Error::Malformed("line block count"))
        ));
        assert!(source_path(names, 2).is_none());
    }

    #[test]
    fn c13_accepts_the_selected_module_only_and_rejects_invalid_dbi_bounds() {
        let mut encoded = vec![0; 64];
        encoded[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let mut second = [0; 64];
        second[34..36].copy_from_slice(&11_u16.to_le_bytes());
        second[36..40].copy_from_slice(&100_u32.to_le_bytes());
        second[44..48].copy_from_slice(&88_u32.to_le_bytes());
        encoded.extend([0; 64]);
        encoded.extend(b"src\0obj\0");
        encoded.extend(second);
        encoded.extend(b"src2\0obj2\0\0\0");
        let size = (encoded.len() - 64) as u32;
        encoded[24..28].copy_from_slice(&size.to_le_bytes());
        assert_eq!(
            module_lines(&encoded, 1, Cancellation::NEVER).unwrap(),
            (StreamIndex(11), 100, 88)
        );
        assert!(matches!(
            module_lines(&encoded, 2, Cancellation::NEVER),
            Err(Error::Malformed("module descriptor"))
        ));
        assert!(matches!(
            module_lines(&encoded[..encoded.len() - 1], 1, Cancellation::NEVER),
            Err(Error::Malformed("DBI substreams"))
        ));
    }
}
