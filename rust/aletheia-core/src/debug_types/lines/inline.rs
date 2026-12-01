//! Checked evaluation of CodeView inline-site line programs.

use super::{Error, File, InlineTables, SourceLine, Target, dword};
use crate::cancellation::Cancellation;
use crate::debug_types::{BoundedSource, LF_FUNC_ID, LF_MFUNC_ID, MAX_ID_RECORDS, display_name};
use pdb::{
    BinaryAnnotation, BinaryAnnotations, FallibleIterator, IdData, Module, PDB, SymbolData,
    SymbolIndex,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

const MAX_INLINEES: usize = 8192;
const MAX_SITES: usize = 128;
const MAX_SCOPE_SYMBOLS: usize = 65_536;
const MAX_DEPTH: usize = 32;
const MAX_ANNOTATIONS: usize = 8192;
const MAX_LOCATIONS: usize = 512;
const S_END: u16 = 0x0006;
const S_INLINESITE: u16 = 0x114d;
const S_INLINESITE_END: u16 = 0x114e;
const S_PROC_ID_END: u16 = 0x114f;
const S_INLINESITE2: u16 = 0x115d;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineSite {
    pub symbol_index: u32,
    pub inlinee_id: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_site: Option<u32>,
    pub locations: Vec<InlineLocation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineLocation {
    #[serde(flatten)]
    pub source: SourceLine,
    /// Exclusive code end in the same executable PE range.
    pub end_rva: u32,
}

pub(super) fn read<'a>(
    pdb: &mut PDB<'a, BoundedSource<'a>>,
    descriptor: &Module<'_>,
    scope: Range<u32>,
    target: &Target,
    tables: InlineTables<'_>,
    cancel: Cancellation<'_>,
) -> Result<(Vec<InlineSite>, bool), Error> {
    let origins = origins(tables.inlinees, cancel)?;
    let module = pdb
        .module_info(descriptor)?
        .ok_or(Error::Malformed("inline module"))?;
    let mut symbols = module.symbols_at(SymbolIndex(scope.start))?;
    let root = symbols
        .next()?
        .ok_or(Error::Malformed("inline procedure symbol"))?;
    if root.index().0 != scope.start || scope.is_empty() {
        return Err(Error::Malformed("inline procedure scope"));
    }
    let mut scopes: Vec<(u32, u32)> = Vec::new();
    let mut sites = Vec::new();
    let mut annotations = MAX_ANNOTATIONS;
    let mut locations = MAX_LOCATIONS;
    let mut truncated = true;
    for _ in 0..MAX_SCOPE_SYMBOLS {
        cancel.check()?;
        let symbol = symbols
            .next()?
            .ok_or(Error::Malformed("unterminated inline scope"))?;
        let index = symbol.index().0;
        if index == scope.end
            && scopes.is_empty()
            && matches!(symbol.raw_kind(), S_END | S_PROC_ID_END)
        {
            truncated = false;
            break;
        }
        if index >= scope.end || scopes.last().is_some_and(|&(_, end)| index > end) {
            return Err(Error::Malformed("inline symbol range"));
        }
        match symbol.raw_kind() {
            S_INLINESITE | S_INLINESITE2 => {
                if sites.len() == MAX_SITES || scopes.len() == MAX_DEPTH {
                    break;
                }
                let SymbolData::InlineSite(site) = symbol.parse()? else {
                    return Err(Error::Malformed("inline site"));
                };
                let parent = scopes.last().map(|&(start, _)| start);
                let container_end = scopes.last().map_or(scope.end, |&(_, end)| end);
                if site.parent.map(|parent| parent.0) != Some(parent.unwrap_or(scope.start))
                    || !(index < site.end.0 && site.end.0 < container_end)
                {
                    return Err(Error::Malformed("inline parent or end symbol"));
                }
                let origin = origins
                    .get(&site.inlinee.0)
                    .ok_or(Error::Malformed("missing inlinee source"))?;
                let decoded = match ranges(
                    site.annotations,
                    origin,
                    target,
                    &tables.files,
                    &mut annotations,
                    cancel,
                ) {
                    Ok(decoded) => decoded,
                    Err(Error::Limit(_)) => break,
                    Err(error) => return Err(error),
                };
                if let Some(remaining) = locations.checked_sub(decoded.len()) {
                    locations = remaining;
                } else {
                    break;
                }
                sites.push(InlineSite {
                    symbol_index: index,
                    inlinee_id: site.inlinee.0,
                    name: None,
                    parent_site: parent,
                    locations: decoded,
                });
                scopes.push((index, site.end.0));
            }
            S_INLINESITE_END => {
                scopes
                    .pop()
                    .filter(|&(_, end)| end == index)
                    .ok_or(Error::Malformed("inline scope terminator"))?;
            }
            _ => {}
        }
    }
    if !sites.is_empty() {
        match names(pdb, &sites, cancel) {
            Ok(names) => {
                for site in &mut sites {
                    site.name = names.get(&site.inlinee_id).cloned();
                }
            }
            Err(error @ Error::Cancelled(_)) => return Err(error),
            Err(_) => {} // Address and line evidence are independent of IPI names.
        }
    }
    Ok((sites, truncated))
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Origin {
    file: u32,
    line: u32,
}

fn origins(mut bytes: &[u8], cancel: Cancellation<'_>) -> Result<BTreeMap<u32, Origin>, Error> {
    let (header, entries) = bytes
        .split_at_checked(4)
        .ok_or(Error::Malformed("inlinee subsection"))?;
    let extended = match dword(header, 0) {
        0 => false,
        1 => true,
        _ => return Err(Error::Malformed("inlinee subsection signature")),
    };
    bytes = entries;
    let mut result = BTreeMap::new();
    for _ in 0..MAX_INLINEES {
        if bytes.is_empty() {
            return Ok(result);
        }
        cancel.check()?;
        let (record, rest) = bytes
            .split_at_checked(if extended { 16 } else { 12 })
            .ok_or(Error::Malformed("inlinee source record"))?;
        let index = dword(record, 0);
        let origin = Origin {
            file: dword(record, 4),
            line: dword(record, 8),
        };
        if result
            .insert(index, origin)
            .is_some_and(|previous| previous != origin)
        {
            return Err(Error::Malformed("conflicting inlinee source"));
        }
        let extra = if extended {
            dword(record, 12) as usize
        } else {
            0
        };
        bytes = extra
            .checked_mul(4)
            .and_then(|count| rest.get(count..))
            .ok_or(Error::Malformed("inlinee extra files"))?;
    }
    if bytes.is_empty() {
        Ok(result)
    } else {
        Err(Error::Limit("8,192 inlinee records"))
    }
}

fn names<'a>(
    pdb: &mut PDB<'a, BoundedSource<'a>>,
    sites: &[InlineSite],
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u32, String>, Error> {
    let mut needed: BTreeSet<_> = sites.iter().map(|site| site.inlinee_id).collect();
    let ids = pdb.id_information()?;
    let mut iter = ids.iter();
    let mut names = BTreeMap::new();
    for _ in 0..MAX_ID_RECORDS {
        if needed.is_empty() {
            break;
        }
        cancel.check()?;
        let Some(id) = iter.next()? else { break };
        let index = id.index().0;
        if !needed.remove(&index) || !matches!(id.raw_kind(), LF_FUNC_ID | LF_MFUNC_ID) {
            continue;
        }
        let name = match id.parse()? {
            IdData::Function(data) => data.name,
            IdData::MemberFunction(data) => data.name,
            _ => continue,
        };
        let name = display_name(name.as_bytes());
        if !name.is_empty() {
            names.insert(index, name);
        }
    }
    Ok(names)
}

#[derive(Clone, Copy)]
struct Position {
    offset: u32,
    file: u32,
    line: u32,
    line_delta: u32,
    column_start: u16,
    column_end: u16,
    statement: bool,
}

fn ranges(
    binary: BinaryAnnotations<'_>,
    origin: &Origin,
    target: &Target,
    files: &BTreeMap<u32, File<'_>>,
    remaining: &mut usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<InlineLocation>, Error> {
    let mut program = binary.iter();
    let mut at = Position {
        offset: 0,
        file: origin.file,
        line: origin.line,
        line_delta: 0,
        column_start: 0,
        column_end: 0,
        statement: true,
    };
    let mut pending = None;
    let mut locations = Vec::new();
    let size = target.offsets.end - target.offsets.start;
    while let Some(annotation) = program.next()? {
        cancel.check()?;
        *remaining = remaining
            .checked_sub(1)
            .ok_or(Error::Limit("8,192 inline annotations"))?;
        use BinaryAnnotation::*;
        let advance = |value: u32, delta: u32| {
            value
                .checked_add(delta)
                .filter(|end| *end <= size)
                .ok_or(Error::Malformed("inline code range"))
        };
        let mut code_length = None;
        match annotation {
            CodeOffset(offset) => {
                at.offset = advance(0, offset)?;
                continue;
            }
            ChangeCodeOffsetBase(0) => continue,
            ChangeCodeOffsetBase(_) => return Err(Error::SeparatedInlineCode),
            ChangeCodeOffset(delta) => at.offset = advance(at.offset, delta)?,
            ChangeCodeOffsetAndLineOffset(delta, line) => {
                at.offset = advance(at.offset, delta)?;
                at.line = at
                    .line
                    .checked_add_signed(line)
                    .ok_or(Error::Malformed("inline line delta"))?;
            }
            ChangeCodeLengthAndCodeOffset(length, delta) => {
                at.offset = advance(at.offset, delta)?;
                code_length = Some(length);
            }
            ChangeCodeLength(length) => {
                at.offset = advance(at.offset, length)?;
                if let Some(previous) = pending.take() {
                    push(&mut locations, previous, at.offset, target, files)?;
                }
                continue;
            }
            ChangeFile(file) => {
                at.file = file.0;
                continue;
            }
            ChangeLineOffset(delta) => {
                at.line = at
                    .line
                    .checked_add_signed(delta)
                    .ok_or(Error::Malformed("inline line delta"))?;
                continue;
            }
            ChangeLineEndDelta(delta) => {
                at.line_delta = delta.saturating_sub(1);
                continue;
            }
            ChangeRangeKind(kind @ (0 | 1)) => {
                at.statement = kind == 1;
                continue;
            }
            ChangeRangeKind(_) => return Err(Error::Malformed("inline line kind")),
            ChangeColumnStart(column) => {
                at.column_start =
                    u16::try_from(column).map_err(|_| Error::Malformed("inline column"))?;
                continue;
            }
            ChangeColumnEnd(column) => {
                at.column_end =
                    u16::try_from(column).map_err(|_| Error::Malformed("inline column"))?;
                continue;
            }
            ChangeColumnEndDelta(delta) => {
                if at.column_end != 0 {
                    at.column_end = i32::from(at.column_end)
                        .checked_add(delta)
                        .and_then(|column| u16::try_from(column).ok())
                        .ok_or(Error::Malformed("inline column delta"))?;
                }
                continue;
            }
        }
        if let Some(previous) = pending.take() {
            push(&mut locations, previous, at.offset, target, files)?;
        }
        if let Some(length) = code_length {
            push(
                &mut locations,
                at,
                advance(at.offset, length)?,
                target,
                files,
            )?;
        } else {
            pending = Some(at);
        }
        if locations.len() > MAX_LOCATIONS {
            return Err(Error::Limit("512 inline locations"));
        }
    }
    if pending.is_some() {
        return Err(Error::Malformed("unbounded inline location"));
    }
    Ok(locations)
}

fn push(
    locations: &mut Vec<InlineLocation>,
    start: Position,
    end: u32,
    target: &Target,
    files: &BTreeMap<u32, File<'_>>,
) -> Result<(), Error> {
    if end == start.offset {
        return Ok(());
    }
    let size = target.offsets.end - target.offsets.start;
    if end < start.offset
        || end > size
        || locations
            .last()
            .is_some_and(|last| last.end_rva - target.rva > start.offset)
    {
        return Err(Error::Malformed("inline code range"));
    }
    let line_end = start
        .line
        .checked_add(start.line_delta)
        .filter(|last| *last <= 0x00ff_ffff)
        .ok_or(Error::Malformed("inline source line range"))?;
    if matches!(start.line, 0 | 0x00fe_efee | 0x00f0_0f00) {
        return Ok(());
    }
    let file = files
        .get(&start.file)
        .ok_or(Error::Malformed("inline source file"))?;
    let address = |delta| {
        target
            .rva
            .checked_add(delta)
            .ok_or(Error::Malformed("inline PE address"))
    };
    locations.push(InlineLocation {
        source: SourceLine {
            rva: address(start.offset)?,
            file_offset: target.file_offset + start.offset as usize,
            path: file.path.to_owned(),
            line_start: start.line,
            line_end,
            column_start: (start.column_start != 0).then_some(start.column_start),
            column_end: (start.column_end != 0).then_some(start.column_end),
            statement: start.statement,
            checksum: file.checksum.clone(),
        },
        end_rva: address(end)?,
    });
    Ok(())
}
