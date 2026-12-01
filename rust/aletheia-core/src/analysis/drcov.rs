//! Read-only import of DynamoRIO binary coverage logs.

use crate::cancellation::{Cancellation, Cancelled};
use serde::Serialize;

mod overlay;
#[cfg(test)]
mod tests;
pub(crate) use overlay::build;
pub use overlay::{ExecutedBlock, MatchFailure, Overlay, OverlayError, UnmatchedBlock};

pub const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_MODULES: usize = 4096;
const MAX_BLOCKS: usize = 4_000_000;
const MAX_LINE_BYTES: usize = 8192;
const RECORD_BYTES: usize = 8;
const UNKNOWN_MODULE: u16 = u16::MAX;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("drcov log exceeds the {MAX_BYTES}-byte limit")]
    TooLarge,
    #[error("invalid drcov {0}")]
    Invalid(&'static str),
    #[error("unsupported drcov log version, flavor, or module table version")]
    UnsupportedVersion,
    #[error("unsupported drcov module columns")]
    UnsupportedColumns,
    #[error("text drcov block tables are unsupported; use a binary log")]
    TextBlocks,
    #[error("drcov {0} count exceeds the reader limit")]
    CountLimit(&'static str),
    #[error("drcov module row {0} has invalid fields or an unexpected module ID")]
    InvalidModule(usize),
    #[error("drcov module {0} has an invalid containing module or overlapping segments")]
    InvalidGroup(u16),
    #[error("the drcov block count does not match the binary payload length")]
    BlockLength,
    #[error("drcov block record {0} has an unknown module ID or an invalid range")]
    InvalidBlock(usize),
}

/// One runtime segment from the coverage log. Its path is reported data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Module<'a> {
    pub id: u16,
    pub containing_id: u16,
    pub start: u64,
    pub end: u64,
    pub entry: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preferred_base: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timestamp: Option<u32>,
    pub path: &'a str,
}

/// One log record with an RVA relative to its containing module. DynamoRIO
/// may emit duplicate records, and the record count is not an execution count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub segment_id: u16,
    pub module_id: u16,
    pub rva: u32,
    pub byte_len: u16,
}

/// Validated coverage borrowing the block table and module path strings.
#[derive(Debug)]
pub struct Coverage<'a> {
    pub version: u8,
    pub module_table_version: u8,
    pub flavor: &'a str,
    modules: Vec<Module<'a>>,
    table: &'a [[u8; RECORD_BYTES]],
    unknown: usize,
}

impl<'a> Coverage<'a> {
    /// Parse versions 2 and 3 of the binary log and module tables 2 through 5.
    pub fn parse(bytes: &'a [u8], cancel: Cancellation<'_>) -> Result<Self, Error> {
        cancel.check()?;
        if bytes.len() > MAX_BYTES {
            return Err(Error::TooLarge);
        }
        let mut input = bytes;
        let version = field(&mut input, "DRCOV VERSION:")?
            .parse::<u8>()
            .map_err(|_| Error::Invalid("version"))?;
        let flavor = field(&mut input, "DRCOV FLAVOR:")?;
        let (table_version, count) = field(&mut input, "Module Table: version ")?
            .split_once(", count ")
            .ok_or(Error::Invalid("module table header"))?;
        let module_table_version = table_version
            .parse::<u8>()
            .map_err(|_| Error::Invalid("module table version"))?;
        if !matches!(version, 2 | 3)
            || !matches!(flavor, "drcov" | "drcov-32" | "drcov-64")
            || !(2..=5).contains(&module_table_version)
        {
            return Err(Error::UnsupportedVersion);
        }
        let module_count = count_field(count, "module", MAX_MODULES)?;
        let columns = Columns::parse(field(&mut input, "Columns:")?, module_table_version)?;
        let mut modules = Vec::with_capacity(module_count);
        for index in 0..module_count {
            cancel.check()?;
            let module = columns
                .read(line(&mut input)?)
                .filter(|module| usize::from(module.id) == index)
                .ok_or(Error::InvalidModule(index))?;
            modules.push(module);
        }
        let mut groups = vec![Vec::new(); modules.len()];
        for module in &modules {
            let root = modules
                .get(usize::from(module.containing_id))
                .filter(|root| {
                    root.containing_id == root.id
                        && root.id <= module.id
                        && root.start <= module.start
                        && root.path == module.path
                })
                .ok_or(Error::InvalidGroup(module.id))?;
            groups[usize::from(root.id)].push((module.start, module.end));
        }
        for (id, segments) in groups.iter_mut().enumerate() {
            segments.sort_unstable();
            if segments.windows(2).any(|pair| pair[0].1 > pair[1].0) {
                return Err(Error::InvalidGroup(id as u16));
            }
        }

        let block_count = field(&mut input, "BB Table:")?
            .strip_suffix(" bbs")
            .ok_or(Error::Invalid("block table header"))?;
        let block_count = count_field(block_count, "block", MAX_BLOCKS)?;
        if input.starts_with(b"module id, start, size:") {
            return Err(Error::TextBlocks);
        }
        let (table, trailing) = input.as_chunks::<RECORD_BYTES>();
        if table.len() != block_count || !trailing.is_empty() {
            return Err(Error::BlockLength);
        }

        let mut coverage = Self {
            version,
            module_table_version,
            flavor,
            modules,
            table,
            unknown: 0,
        };
        for (index, record) in table.iter().enumerate() {
            if index % 4096 == 0 {
                cancel.check()?;
            }
            let (id, offset, len) = decode(record);
            if len == 0 {
                return Err(Error::InvalidBlock(index));
            }
            if id == UNKNOWN_MODULE {
                coverage.unknown += 1;
                continue;
            }
            let (module, root, address) = coverage
                .resolve(id, offset)
                .ok_or(Error::InvalidBlock(index))?;
            let end = address
                .checked_add(u64::from(len))
                .ok_or(Error::InvalidBlock(index))?;
            let in_range = if version == 2 {
                let segments = &groups[usize::from(root.id)];
                let next = segments.partition_point(|&(start, _)| start <= address);
                next != 0 && end <= segments[next - 1].1
            } else {
                end <= module.end
            };
            if !in_range || u32::try_from(address - root.start).is_err() {
                return Err(Error::InvalidBlock(index));
            }
        }
        cancel.check()?;
        Ok(coverage)
    }

    pub fn modules(&self) -> &[Module<'a>] {
        &self.modules
    }

    pub fn record_count(&self) -> usize {
        self.table.len()
    }

    /// Unknown-module records hold truncated addresses on x64.
    pub fn unknown_module_records(&self) -> usize {
        self.unknown
    }

    /// Iterate identifiable records in their original order.
    pub fn blocks(&self) -> impl Iterator<Item = Block> + '_ {
        self.table.iter().filter_map(|record| {
            let (segment_id, offset, byte_len) = decode(record);
            let (_, root, address) = self.resolve(segment_id, offset)?;
            Some(Block {
                segment_id,
                module_id: root.id,
                rva: (address - root.start) as u32,
                byte_len,
            })
        })
    }

    fn resolve(&self, id: u16, offset: u32) -> Option<(&Module<'a>, &Module<'a>, u64)> {
        let segment = self.modules.get(usize::from(id))?;
        let root = &self.modules[usize::from(segment.containing_id)];
        let base = if self.version == 2 {
            root.start
        } else {
            segment.start
        };
        Some((segment, root, base.checked_add(u64::from(offset))?))
    }
}

fn line<'a>(input: &mut &'a [u8]) -> Result<&'a str, Error> {
    let limit = input.len().min(MAX_LINE_BYTES + 1);
    let Some(end) = input[..limit].iter().position(|&byte| byte == b'\n') else {
        return Err(Error::Invalid("header line length or terminator"));
    };
    let (raw, rest) = input.split_at(end);
    *input = &rest[1..];
    let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
    if raw
        .iter()
        .any(|byte| byte.is_ascii_control() && *byte != b'\t')
    {
        return Err(Error::Invalid("header contains control characters"));
    }
    std::str::from_utf8(raw).map_err(|_| Error::Invalid("header encoding"))
}

fn field<'a>(input: &mut &'a [u8], prefix: &'static str) -> Result<&'a str, Error> {
    line(input)?
        .strip_prefix(prefix)
        .map(str::trim)
        .ok_or(Error::Invalid(prefix))
}

fn count_field(raw: &str, label: &'static str, limit: usize) -> Result<usize, Error> {
    let count = raw.parse::<u64>().map_err(|_| Error::Invalid(label))?;
    if count > limit as u64 {
        return Err(Error::CountLimit(label));
    }
    Ok(count as usize)
}

#[derive(Debug)]
struct Columns<'a> {
    names: Vec<&'a str>,
}

impl<'a> Columns<'a> {
    fn parse(line: &'a str, version: u8) -> Result<Self, Error> {
        let accepted = [
            "id",
            "containing_id",
            "start",
            "end",
            "entry",
            "offset",
            "preferred_base",
            "checksum",
            "timestamp",
            "path",
        ];
        let mut names = Vec::new();
        for field in line.split(',') {
            let name = match field.trim() {
                "base" => "start",
                name => name,
            };
            if !accepted.contains(&name) || names.contains(&name) {
                return Err(Error::UnsupportedColumns);
            }
            names.push(name);
        }
        if names.last() != Some(&"path")
            || !["id", "start", "end", "entry"]
                .iter()
                .all(|name| names.contains(name))
            || names.contains(&"containing_id") != (version >= 3)
            || names.contains(&"offset") != (version >= 4)
            || names.contains(&"preferred_base") != (version >= 5)
        {
            return Err(Error::UnsupportedColumns);
        }
        Ok(Self { names })
    }

    fn read(&self, line: &'a str) -> Option<Module<'a>> {
        let fields: Vec<_> = line.splitn(self.names.len(), ',').map(str::trim).collect();
        if fields.len() != self.names.len() {
            return None;
        }
        let field = |name| {
            self.names
                .iter()
                .position(|&item| item == name)
                .map(|i| fields[i])
        };
        let id = field("id")?;
        let start = integer(field("start")?)?;
        let end = integer(field("end")?)?;
        let path = field("path")?;
        if end <= start || path.is_empty() {
            return None;
        }
        let optional = |name| match field(name) {
            Some(text) => integer(text).map(Some),
            None => Some(None),
        };
        let dword = |name| match optional(name)? {
            Some(number) => u32::try_from(number).ok().map(Some),
            None => Some(None),
        };
        Some(Module {
            id: id.parse().ok()?,
            containing_id: field("containing_id").unwrap_or(id).parse().ok()?,
            start,
            end,
            entry: integer(field("entry")?)?,
            file_offset: match field("offset") {
                Some(text) => Some(u64::from_str_radix(without_hex_prefix(text), 16).ok()?),
                None => None,
            },
            preferred_base: optional("preferred_base")?,
            checksum: dword("checksum")?,
            timestamp: dword("timestamp")?,
            path,
        })
    }
}

fn integer(text: &str) -> Option<u64> {
    let hex = without_hex_prefix(text);
    if hex.len() != text.len() {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

fn without_hex_prefix(text: &str) -> &str {
    text.strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text)
}

fn decode(record: &[u8; RECORD_BYTES]) -> (u16, u32, u16) {
    let [a, b, c, d, e, f, g, h] = *record;
    (
        u16::from_le_bytes([g, h]),
        u32::from_le_bytes([a, b, c, d]),
        u16::from_le_bytes([e, f]),
    )
}
