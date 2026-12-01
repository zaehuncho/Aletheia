//! Read the COFF section, symbol, and relocation tables needed for signatures.

use crate::emit::Mode;
use aletheia_core::identify::catalog::{RelocationKind, TargetClass};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};

pub const AMD64: u16 = 0x8664;
pub const I386: u16 = 0x014c;
const STANDARD_HEADER: usize = 20;
const BIG_HEADER: usize = 56;
const SECTION_BYTES: usize = 40;
const STANDARD_SYMBOL: usize = 18;
const BIG_SYMBOL: usize = 20;
const RELOCATION_BYTES: usize = 10;
const BIGOBJ_MAGIC: [u8; 16] = [
    0xc7, 0xa1, 0xba, 0xd1, 0xee, 0xba, 0xa9, 0x4b, 0xaf, 0x20, 0xfa, 0xf6, 0x6a, 0xa4, 0xdc, 0xb8,
];
const CODE: u32 = 0x2000_0020;
const COMDAT: u32 = 0x0000_1000;
const OVERFLOW: u32 = 0x0100_0000;
const DATA: u32 = 0x0000_00c0;
const MAX_SECTIONS: usize = 131_072;
const MAX_SYMBOLS: usize = 1_000_000;
const MAX_RELOCATIONS: usize = 1_000_000;
const MAX_NAME: usize = 512;
const MAX_MASKS: usize = 512;
pub const MAX_ALIASES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("truncated or invalid COFF header")]
    Header,
    #[error("invalid COFF section-table extent or count")]
    Sections,
    #[error("invalid COFF symbol-table offset or count")]
    SymbolTable,
    #[error("COFF auxiliary symbols exceed their table")]
    AuxCount,
    #[error("invalid COFF string-table extent")]
    StringTable,
    #[error("invalid COFF string-table name offset or termination")]
    StringOffset,
    #[error("COFF code section extends beyond its object")]
    SectionData,
    #[error("invalid COFF relocation table extent or overflow count")]
    RelocationTable,
    #[error("COFF relocation extends beyond its code section")]
    RelocationOffset,
    #[error("COFF relocation refers to a missing or auxiliary symbol")]
    RelocationSymbol,
    #[error("COFF object exceeds its aggregate relocation limit")]
    RelocationLimit,
}

pub enum Parsed<'a> {
    Object(Object<'a>),
    ShortImport,
    Unsupported,
}

pub struct Object<'a> {
    pub machine: u16,
    bytes: &'a [u8],
    headers_end: usize,
    symbol_offset: usize,
    sections: Vec<Section>,
    symbols: Vec<Symbol<'a>>,
    strings: &'a [u8],
}

#[derive(Clone, Copy)]
struct Section {
    flags: u32,
    raw: usize,
    size: usize,
    address: u32,
    relocations: usize,
    relocation_count: u16,
}

struct Symbol<'a> {
    index: u32,
    name_field: &'a [u8],
    value: usize,
    section: i32,
    kind: u16,
    storage: u8,
    function_size: Option<usize>,
}

impl Symbol<'_> {
    fn is_function(&self) -> bool {
        self.kind & 0x30 == 0x20
    }
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Clone, Copy)]
pub struct Mask<'a> {
    pub offset: u16,
    pub kind: RelocationKind,
    pub target: Option<&'a str>,
    pub class: TargetClass,
}

#[derive(Debug)]
pub struct Body<'a> {
    pub offset: usize,
    pub code: &'a [u8],
    pub names: Vec<&'a str>,
    pub masks: Vec<Mask<'a>>,
}

#[derive(Default)]
pub struct Bodies<'a> {
    pub bodies: Vec<Body<'a>>,
    pub skipped: usize,
}

struct Header {
    machine: u16,
    size: usize,
    section_count: usize,
    symbol_offset: usize,
    symbol_count: usize,
    symbol_size: usize,
}

enum FileHeader {
    Object(Header),
    ShortImport,
    Unsupported,
}

fn read_header(bytes: &[u8], mode: Mode) -> Result<FileHeader, Error> {
    if bytes.starts_with(&[0, 0, 0xff, 0xff]) {
        if mode == Mode::Legacy {
            return Ok(FileHeader::Unsupported);
        }
        let version = u16_at(bytes, 4).ok_or(Error::Header)?;
        let machine = u16_at(bytes, 6).ok_or(Error::Header)?;
        if !matches!(machine, AMD64 | I386) {
            return Ok(FileHeader::Unsupported);
        }
        if version == 0 {
            let header = bytes.get(..STANDARD_HEADER).ok_or(Error::Header)?;
            let size = u32_at(header, 12).ok_or(Error::Header)? as usize;
            checked_slice(bytes, STANDARD_HEADER, size).ok_or(Error::Header)?;
            return Ok(FileHeader::ShortImport);
        }
        if version < 2 || bytes.get(12..28) != Some(&BIGOBJ_MAGIC) {
            return Ok(FileHeader::Unsupported);
        }
        let header = bytes.get(..BIG_HEADER).ok_or(Error::Header)?;
        return Ok(FileHeader::Object(Header {
            machine,
            size: BIG_HEADER,
            section_count: u32_at(header, 44).ok_or(Error::Header)? as usize,
            symbol_offset: u32_at(header, 48).ok_or(Error::Header)? as usize,
            symbol_count: u32_at(header, 52).ok_or(Error::Header)? as usize,
            symbol_size: BIG_SYMBOL,
        }));
    }
    let Some(machine) = u16_at(bytes, 0) else {
        return Err(Error::Header);
    };
    if !matches!(machine, AMD64 | I386) || mode == Mode::Legacy && machine != AMD64 {
        return Ok(FileHeader::Unsupported);
    }
    let header = bytes.get(..STANDARD_HEADER).ok_or(Error::Header)?;
    if u16_at(header, 16) != Some(0) {
        return Err(Error::Header);
    }
    Ok(FileHeader::Object(Header {
        machine,
        size: STANDARD_HEADER,
        section_count: usize::from(u16_at(header, 2).ok_or(Error::Header)?),
        symbol_offset: u32_at(header, 8).ok_or(Error::Header)? as usize,
        symbol_count: u32_at(header, 12).ok_or(Error::Header)? as usize,
        symbol_size: STANDARD_SYMBOL,
    }))
}

pub fn parse(bytes: &[u8], mode: Mode) -> Result<Parsed<'_>, Error> {
    let header = match read_header(bytes, mode)? {
        FileHeader::Object(header) => header,
        FileHeader::ShortImport => return Ok(Parsed::ShortImport),
        FileHeader::Unsupported => return Ok(Parsed::Unsupported),
    };
    if header.section_count > MAX_SECTIONS {
        return Err(Error::Sections);
    }
    let section_size = header
        .section_count
        .checked_mul(SECTION_BYTES)
        .ok_or(Error::Sections)?;
    let section_bytes = checked_slice(bytes, header.size, section_size).ok_or(Error::Sections)?;
    let headers_end = header.size + section_size;
    let sections = section_bytes
        .as_chunks::<SECTION_BYTES>()
        .0
        .iter()
        .map(|item| {
            Ok(Section {
                address: u32_at(item, 12).ok_or(Error::Sections)?,
                size: u32_at(item, 16).ok_or(Error::Sections)? as usize,
                raw: u32_at(item, 20).ok_or(Error::Sections)? as usize,
                relocations: u32_at(item, 24).ok_or(Error::Sections)? as usize,
                relocation_count: u16_at(item, 32).ok_or(Error::Sections)?,
                flags: u32_at(item, 36).ok_or(Error::Sections)?,
            })
        })
        .collect::<Result<_, Error>>()?;
    if header.symbol_offset == 0 && header.symbol_count == 0 {
        return Ok(Parsed::Object(Object {
            machine: header.machine,
            bytes,
            headers_end,
            symbol_offset: bytes.len(),
            sections,
            symbols: Vec::new(),
            strings: &[],
        }));
    }
    if header.symbol_count > MAX_SYMBOLS || header.symbol_offset < headers_end {
        return Err(Error::SymbolTable);
    }
    let symbol_size = header
        .symbol_count
        .checked_mul(header.symbol_size)
        .ok_or(Error::SymbolTable)?;
    let symbol_bytes =
        checked_slice(bytes, header.symbol_offset, symbol_size).ok_or(Error::SymbolTable)?;
    let strings_at = header.symbol_offset + symbol_size;
    let strings_len = u32_at(bytes, strings_at).ok_or(Error::StringTable)? as usize;
    if strings_len < 4 {
        return Err(Error::StringTable);
    }
    let strings = checked_slice(bytes, strings_at, strings_len).ok_or(Error::StringTable)?;
    // Bound name lookups by the last terminator, even when an unused string is malformed.
    let names_end = strings
        .iter()
        .rposition(|&byte| byte == 0)
        .map_or(0, |end| end + 1);
    let strings = &strings[..names_end];
    let symbols = read_symbols(symbol_bytes, header.symbol_size)?;
    Ok(Parsed::Object(Object {
        machine: header.machine,
        bytes,
        headers_end,
        symbol_offset: header.symbol_offset,
        sections,
        symbols,
        strings,
    }))
}

fn read_symbols(table: &[u8], size: usize) -> Result<Vec<Symbol<'_>>, Error> {
    let width_delta = size - STANDARD_SYMBOL;
    let mut records = table.chunks_exact(size).enumerate();
    let mut symbols = Vec::new();
    while let Some((index, record)) = records.next() {
        let section = if width_delta == 0 {
            i32::from(u16_at(record, 12).ok_or(Error::SymbolTable)? as i16)
        } else {
            u32_at(record, 12).ok_or(Error::SymbolTable)? as i32
        };
        let kind = u16_at(record, 14 + width_delta).ok_or(Error::SymbolTable)?;
        let storage = record[16 + width_delta];
        let auxiliary = usize::from(record[17 + width_delta]);
        if auxiliary > records.len() {
            return Err(Error::AuxCount);
        }
        let mut function_size = None;
        if auxiliary != 0 {
            let (_, first) = records.next().ok_or(Error::AuxCount)?;
            if storage == 2 && section > 0 && kind & 0x30 == 0x20 {
                function_size = u32_at(first, 4)
                    .filter(|&size| size != 0)
                    .map(|size| size as usize);
            }
            if auxiliary > 1 {
                records.nth(auxiliary - 2).ok_or(Error::AuxCount)?;
            }
        }
        symbols.push(Symbol {
            index: index as u32,
            name_field: &record[..8],
            value: u32_at(record, 8).ok_or(Error::SymbolTable)? as usize,
            section,
            kind,
            storage,
            function_size,
        });
    }
    Ok(symbols)
}

impl<'a> Object<'a> {
    fn name(&self, symbol: &Symbol<'a>) -> Result<Option<&'a str>, Error> {
        let field = symbol.name_field;
        let raw = if field.starts_with(&[0; 4]) {
            let offset = u32_at(field, 4).ok_or(Error::StringOffset)? as usize;
            if offset < 4 {
                return Err(Error::StringOffset);
            }
            let tail = self
                .strings
                .get(offset..)
                .filter(|tail| !tail.is_empty())
                .ok_or(Error::StringOffset)?;
            let Some(end) = tail.iter().take(MAX_NAME + 1).position(|&byte| byte == 0) else {
                return Ok(None);
            };
            &tail[..end]
        } else {
            field
                .split(|&byte| byte == 0)
                .next()
                .ok_or(Error::StringOffset)?
        };
        Ok(std::str::from_utf8(raw)
            .ok()
            .filter(|name| !name.is_empty() && !name.chars().any(char::is_control)))
    }

    fn code(&self, section: Section) -> Result<&'a [u8], Error> {
        if section.raw < self.headers_end
            || section.raw > self.symbol_offset
            || section.size > self.symbol_offset - section.raw
        {
            return Err(Error::SectionData);
        }
        checked_slice(self.bytes, section.raw, section.size).ok_or(Error::SectionData)
    }

    pub fn bodies(&self, mode: Mode) -> Result<Bodies<'a>, Error> {
        let mut functions = BTreeMap::<usize, Vec<&Symbol<'_>>>::new();
        for symbol in self
            .symbols
            .iter()
            .filter(|symbol| symbol.section > 0 && symbol.is_function())
        {
            let section = symbol.section as usize - 1;
            if self
                .sections
                .get(section)
                .is_some_and(|section| section.flags & CODE == CODE)
            {
                functions.entry(section).or_default().push(symbol);
            }
        }
        let mut result = Bodies::default();
        let mut remaining_relocations = MAX_RELOCATIONS;
        for (index, mut aliases) in functions {
            let section = self.sections[index];
            match mode {
                Mode::Legacy => {
                    if let Some(body) = self.legacy_body(section, &aliases) {
                        result.bodies.push(body);
                    } else {
                        result.skipped += 1;
                    }
                }
                Mode::Masked => {
                    let code = self.code(section)?;
                    aliases.sort_by_key(|symbol| symbol.value);
                    let Some(extents) = self.function_extents(code.len(), &aliases)? else {
                        result.skipped += 1;
                        continue;
                    };
                    let (count, first) = self.relocation_count(section)?;
                    remaining_relocations = remaining_relocations
                        .checked_sub(count)
                        .ok_or(Error::RelocationLimit)?;
                    let relocations = self.relocations(section, count, first)?;
                    for extent in extents {
                        if !(16..=16_384).contains(&extent.range.len()) {
                            result.skipped += 1;
                            continue;
                        }
                        let Some(masks) = masks_for_body(&relocations, &extent.range) else {
                            result.skipped += 1;
                            continue;
                        };
                        result.bodies.push(Body {
                            offset: section.raw + extent.range.start,
                            code: &code[extent.range],
                            names: extent.names,
                            masks,
                        });
                    }
                }
            }
        }
        Ok(result)
    }

    fn legacy_body(&self, section: Section, aliases: &[&Symbol<'a>]) -> Option<Body<'a>> {
        if section.flags & COMDAT == 0
            || section.flags & OVERFLOW != 0
            || section.relocation_count != 0
            || !(32..=4096).contains(&section.size)
        {
            return None;
        }
        let code = self.code(section).ok()?;
        let mut names = BTreeSet::new();
        for symbol in aliases {
            if symbol.value != 0 || symbol.storage != 2 {
                return None;
            }
            let name = self.name(symbol).ok().flatten()?;
            if !name.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
                return None;
            }
            names.insert(name);
        }
        Some(Body {
            offset: section.raw,
            code,
            names: names.into_iter().collect(),
            masks: Vec::new(),
        })
    }

    fn function_extents(
        &self,
        size: usize,
        symbols: &[&Symbol<'a>],
    ) -> Result<Option<Vec<Extent<'a>>>, Error> {
        if symbols.first().is_none_or(|symbol| symbol.value != 0) {
            return Ok(None);
        }
        let mut groups = symbols.chunk_by(|a, b| a.value == b.value).peekable();
        let mut extents = Vec::new();
        while let Some(group) = groups.next() {
            let start = group[0].value;
            let next = groups.peek().map_or(size, |following| following[0].value);
            if start >= next || next > size {
                return Ok(None);
            }
            let mut names = BTreeSet::new();
            let mut declared = None;
            for symbol in group {
                if !matches!(symbol.storage, 2 | 3) {
                    return Ok(None);
                }
                let Some(name) = self.name(symbol)? else {
                    return Ok(None);
                };
                names.insert(name);
                if let Some(length) = symbol.function_size {
                    if declared.is_some_and(|prior| prior != length) {
                        return Ok(None);
                    }
                    declared = Some(length);
                }
            }
            if names.len() > MAX_ALIASES || declared.is_some_and(|length| length > next - start) {
                return Ok(None);
            }
            let end = declared.map_or(next, |length| start + length);
            extents.push(Extent {
                range: start..end,
                names: names.into_iter().collect(),
            });
        }
        Ok(Some(extents))
    }

    fn relocations(
        &self,
        section: Section,
        count: usize,
        first: usize,
    ) -> Result<Vec<SectionRelocation<'a>>, Error> {
        if count == 0 {
            return Ok(Vec::new());
        }
        let bytes = count
            .checked_mul(RELOCATION_BYTES)
            .ok_or(Error::RelocationTable)?;
        if section.relocations < self.headers_end
            || section.relocations > self.symbol_offset
            || bytes > self.symbol_offset - section.relocations
        {
            return Err(Error::RelocationTable);
        }
        let end = section.relocations + bytes;
        let code_end = section
            .raw
            .checked_add(section.size)
            .ok_or(Error::SectionData)?;
        if section.relocations < code_end && section.raw < end {
            return Err(Error::RelocationTable);
        }
        let table = self
            .bytes
            .get(section.relocations..end)
            .ok_or(Error::RelocationTable)?;
        let mut relocations = Vec::new();
        for record in table.as_chunks::<RELOCATION_BYTES>().0.iter().skip(first) {
            let kind = u16_at(record, 8).ok_or(Error::RelocationTable)?;
            if kind == 0 {
                continue;
            }
            let offset = u32_at(record, 0)
                .ok_or(Error::RelocationTable)?
                .checked_sub(section.address)
                .ok_or(Error::RelocationOffset)? as usize;
            let kind = relocation_kind(self.machine, kind);
            let width = kind.map_or(1, RelocationKind::width);
            if offset >= section.size || width > section.size - offset {
                return Err(Error::RelocationOffset);
            }
            let (target, class) = if kind.is_some() {
                self.relocation_target(u32_at(record, 4).ok_or(Error::RelocationTable)?)?
            } else {
                (None, TargetClass::Unknown)
            };
            relocations.push(SectionRelocation {
                offset,
                kind,
                target,
                class,
            });
        }
        relocations.sort_unstable_by_key(|relocation| relocation.offset);
        Ok(relocations)
    }

    fn relocation_count(&self, section: Section) -> Result<(usize, usize), Error> {
        if section.flags & OVERFLOW == 0 {
            return Ok((usize::from(section.relocation_count), 0));
        }
        if section.relocation_count != u16::MAX {
            return Err(Error::RelocationTable);
        }
        let sentinel = checked_slice(self.bytes, section.relocations, RELOCATION_BYTES)
            .ok_or(Error::RelocationTable)?;
        // The encoded count includes the sentinel itself.
        let count = u32_at(sentinel, 0).ok_or(Error::RelocationTable)? as usize;
        if !(usize::from(u16::MAX) + 1..=MAX_RELOCATIONS).contains(&count)
            || sentinel[4..] != [0; 6]
        {
            return Err(Error::RelocationTable);
        }
        Ok((count, 1))
    }

    fn relocation_target(&self, index: u32) -> Result<(Option<&'a str>, TargetClass), Error> {
        let symbol = self
            .symbols
            .binary_search_by_key(&index, |symbol| symbol.index)
            .ok()
            .and_then(|position| self.symbols.get(position))
            .ok_or(Error::RelocationSymbol)?;
        let name = self.name(symbol)?;
        if name.is_some_and(|name| name.starts_with("__imp_") || name.starts_with("_imp__")) {
            return Ok((name, TargetClass::Import));
        }
        let section = usize::try_from(symbol.section)
            .ok()
            .and_then(|section| section.checked_sub(1))
            .and_then(|section| self.sections.get(section));
        let class = match section {
            Some(section) if section.flags & CODE == CODE => TargetClass::Code,
            Some(section) if section.flags & DATA != 0 => TargetClass::Data,
            None if symbol.is_function() => TargetClass::Code,
            _ => TargetClass::Unknown,
        };
        Ok((name, class))
    }
}

struct Extent<'a> {
    range: Range<usize>,
    names: Vec<&'a str>,
}

struct SectionRelocation<'a> {
    offset: usize,
    kind: Option<RelocationKind>,
    target: Option<&'a str>,
    class: TargetClass,
}

fn masks_for_body<'a>(
    relocations: &[SectionRelocation<'a>],
    range: &Range<usize>,
) -> Option<Vec<Mask<'a>>> {
    let first = relocations.partition_point(|relocation| relocation.offset < range.start);
    // A relocation starts at most seven bytes before a boundary it crosses.
    for prior in relocations[..first]
        .iter()
        .rev()
        .take_while(|prior| range.start - prior.offset < 8)
    {
        if prior.offset + prior.kind.map_or(8, RelocationKind::width) > range.start {
            return None;
        }
    }
    let mut masks = Vec::new();
    let mut end = range.start;
    for relocation in relocations[first..]
        .iter()
        .take_while(|relocation| relocation.offset < range.end)
    {
        let kind = relocation.kind?;
        if relocation.offset < end || masks.len() == MAX_MASKS {
            return None;
        }
        end = relocation.offset + kind.width();
        if end > range.end {
            return None;
        }
        masks.push(Mask {
            offset: u16::try_from(relocation.offset - range.start).ok()?,
            kind,
            target: relocation.target,
            class: relocation.class,
        });
    }
    Some(masks)
}

fn relocation_kind(machine: u16, kind: u16) -> Option<RelocationKind> {
    use RelocationKind::*;
    Some(match (machine, kind) {
        (AMD64, 1) => Addr64,
        (AMD64, 2) => Addr32,
        (AMD64, 3) => Addr32nb,
        (AMD64, 4) | (I386, 0x14) => Rel32,
        (AMD64, 5) => Rel32Plus1,
        (AMD64, 6) => Rel32Plus2,
        (AMD64, 7) => Rel32Plus3,
        (AMD64, 8) => Rel32Plus4,
        (AMD64, 9) => Rel32Plus5,
        (AMD64 | I386, 0xa) => Section,
        (AMD64 | I386, 0xb) => Secrel,
        (I386, 6) => Dir32,
        (I386, 7) => Dir32nb,
        _ => return None,
    })
}

fn checked_slice(bytes: &[u8], offset: usize, size: usize) -> Option<&[u8]> {
    bytes.get(offset..offset.checked_add(size)?)
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        checked_slice(bytes, offset, 2)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        checked_slice(bytes, offset, 4)?.try_into().ok()?,
    ))
}

#[cfg(test)]
pub(crate) fn fixture(
    machine: u16,
    flags: u32,
    code: &[u8],
    functions: &[(&str, u32)],
    relocations: &[(u32, u32, u16)],
) -> Vec<u8> {
    let raw = STANDARD_HEADER + SECTION_BYTES;
    let reloc = raw + code.len();
    let symbols = reloc + relocations.len() * RELOCATION_BYTES;
    let mut output = vec![0; raw];
    output[..2].copy_from_slice(&machine.to_le_bytes());
    output[2..4].copy_from_slice(&1u16.to_le_bytes());
    output[8..12].copy_from_slice(&(symbols as u32).to_le_bytes());
    output[12..16].copy_from_slice(&((functions.len() + 2) as u32).to_le_bytes());
    output[36..40].copy_from_slice(&(code.len() as u32).to_le_bytes());
    output[40..44].copy_from_slice(&(raw as u32).to_le_bytes());
    output[44..48].copy_from_slice(&(reloc as u32).to_le_bytes());
    let count = u16::try_from(relocations.len()).unwrap_or(u16::MAX);
    output[52..54].copy_from_slice(&count.to_le_bytes());
    output[56..60].copy_from_slice(&flags.to_le_bytes());
    output.extend_from_slice(code);
    for &(offset, target, kind) in relocations {
        output.extend_from_slice(&offset.to_le_bytes());
        output.extend_from_slice(&target.to_le_bytes());
        output.extend_from_slice(&kind.to_le_bytes());
    }
    for &(name, offset) in functions {
        output.extend_from_slice(&symbol(name, offset, 1, 0x20));
    }
    output.extend_from_slice(&symbol("__imp_io", 0, 0, 0));
    output.extend_from_slice(&symbol("external", 0, 0, 0x20));
    output.extend_from_slice(&4u32.to_le_bytes());
    output
}

#[cfg(test)]
fn symbol(name: &str, offset: u32, section: i16, kind: u16) -> [u8; STANDARD_SYMBOL] {
    let mut entry = [0; STANDARD_SYMBOL];
    entry[..name.len()].copy_from_slice(name.as_bytes());
    entry[8..12].copy_from_slice(&offset.to_le_bytes());
    entry[12..14].copy_from_slice(&section.to_le_bytes());
    entry[14..16].copy_from_slice(&kind.to_le_bytes());
    entry[16] = 2;
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(input: &[u8], mode: Mode) -> Object<'_> {
        match parse(input, mode).unwrap() {
            Parsed::Object(object) => object,
            _ => panic!("expected COFF object"),
        }
    }

    #[test]
    fn comdat_preserves_mask_widths_and_reference_classes() {
        let code: Vec<_> = (0..64).collect();
        let bytes = fixture(
            AMD64,
            CODE | COMDAT,
            &code,
            &[("body", 0)],
            &[(40, 0, 1), (20, 1, 3), (9, 2, 4)],
        );
        let bodies = object(&bytes, Mode::Masked)
            .bodies(Mode::Masked)
            .unwrap()
            .bodies;
        let [body] = bodies.as_slice() else {
            panic!("expected one body");
        };
        assert_eq!(body.offset, 60);
        assert_eq!(body.code, code);
        assert_eq!(body.names, ["body"]);
        assert_eq!(
            body.masks,
            [
                Mask {
                    offset: 9,
                    kind: RelocationKind::Rel32,
                    target: Some("external"),
                    class: TargetClass::Code
                },
                Mask {
                    offset: 20,
                    kind: RelocationKind::Addr32nb,
                    target: Some("__imp_io"),
                    class: TargetClass::Import
                },
                Mask {
                    offset: 40,
                    kind: RelocationKind::Addr64,
                    target: Some("body"),
                    class: TargetClass::Code
                },
            ]
        );
        assert!(
            object(&bytes, Mode::Legacy)
                .bodies(Mode::Legacy)
                .unwrap()
                .bodies
                .is_empty()
        );
    }

    #[test]
    fn splits_non_comdat_at_function_symbols_and_rebases_i386_masks() {
        let code: Vec<_> = (0..64).collect();
        let bytes = fixture(
            I386,
            CODE,
            &code,
            &[("second", 32), ("first", 0)],
            &[(33, 0, 6), (42, 2, 7), (51, 3, 0x14)],
        );
        let bodies = object(&bytes, Mode::Masked)
            .bodies(Mode::Masked)
            .unwrap()
            .bodies;
        let [first, second] = bodies.as_slice() else {
            panic!("expected two bodies");
        };
        assert_eq!(
            (first.offset, first.code, first.names.as_slice()),
            (60, &code[..32], &["first"][..])
        );
        assert_eq!(
            (second.offset, second.code, second.names.as_slice()),
            (92, &code[32..], &["second"][..])
        );
        assert_eq!(
            second
                .masks
                .iter()
                .map(|mask| (mask.offset, mask.kind))
                .collect::<Vec<_>>(),
            [
                (1, RelocationKind::Dir32),
                (10, RelocationKind::Dir32nb),
                (19, RelocationKind::Rel32),
            ]
        );
        let x64 = fixture(AMD64, CODE, &code, &[("first", 0), ("second", 32)], &[]);
        assert!(
            object(&x64, Mode::Legacy)
                .bodies(Mode::Legacy)
                .unwrap()
                .bodies
                .is_empty()
        );
    }

    #[test]
    fn consumes_the_extended_relocation_sentinel() {
        let count = usize::from(u16::MAX) + 2;
        let mut relocations = vec![(0, 0, 0); count];
        relocations[0].0 = count as u32;
        relocations[count - 1] = (22, 2, 4);
        let code: Vec<_> = (0..64).collect();
        let mut bytes = fixture(
            AMD64,
            CODE | COMDAT | OVERFLOW,
            &code,
            &[("body", 0)],
            &relocations,
        );
        let bodies = object(&bytes, Mode::Masked)
            .bodies(Mode::Masked)
            .unwrap()
            .bodies;
        assert_eq!(bodies[0].masks[0].offset, 22);
        bytes[124..128].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            object(&bytes, Mode::Masked).bodies(Mode::Masked).err(),
            Some(Error::RelocationTable)
        );
    }

    #[test]
    fn rejects_bad_section_symbol_string_and_relocation_offsets() {
        let code: Vec<_> = (0..64).collect();
        let bytes = fixture(AMD64, CODE | COMDAT, &code, &[("body", 0)], &[(16, 2, 4)]);
        assert_eq!(parse(&bytes[..10], Mode::Masked).err(), Some(Error::Header));
        let mut bad = bytes.clone();
        bad[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(parse(&bad, Mode::Masked).err(), Some(Error::SymbolTable));
        let mut bad = bytes.clone();
        bad[36..40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            object(&bad, Mode::Masked).bodies(Mode::Masked).err(),
            Some(Error::SectionData)
        );
        let mut bad = bytes.clone();
        let symbols = 60 + code.len() + RELOCATION_BYTES;
        bad[symbols..symbols + 8].copy_from_slice(&[0, 0, 0, 0, 5, 0, 0, 0]);
        assert_eq!(
            object(&bad, Mode::Masked).bodies(Mode::Masked).err(),
            Some(Error::StringOffset)
        );
        let mut bad = bytes.clone();
        bad[124..128].copy_from_slice(&62u32.to_le_bytes());
        assert_eq!(
            object(&bad, Mode::Masked).bodies(Mode::Masked).err(),
            Some(Error::RelocationOffset)
        );
        let mut bad = bytes;
        bad[128..132].copy_from_slice(&3u32.to_le_bytes());
        assert_eq!(
            object(&bad, Mode::Masked).bodies(Mode::Masked).err(),
            Some(Error::RelocationSymbol)
        );
    }

    #[test]
    fn treats_overlong_symbol_names_as_unsupported_in_well_formed_objects() {
        let code: Vec<_> = (0..64).collect();
        let mut bytes = fixture(
            AMD64,
            CODE,
            &code,
            &[("long", 0), ("short", 32)],
            &[(42, 0, 4)],
        );
        let symbols = 60 + code.len() + RELOCATION_BYTES;
        bytes[symbols..symbols + 8].copy_from_slice(&[0, 0, 0, 0, 4, 0, 0, 0]);
        let strings_at = bytes.len() - 4;
        let total = 4 + MAX_NAME + 2;
        bytes[strings_at..].copy_from_slice(&(total as u32).to_le_bytes());
        bytes.resize(strings_at + total - 1, b'a');
        bytes.push(0);

        let object = object(&bytes, Mode::Masked);
        assert_eq!(object.name(&object.symbols[0]).unwrap(), None);
        assert_eq!(
            object.relocation_target(0).unwrap(),
            (None, TargetClass::Code)
        );
        let bodies = object.bodies(Mode::Masked).unwrap();
        assert!(bodies.bodies.is_empty());
        assert_eq!(bodies.skipped, 1);
    }

    #[test]
    fn reads_bigobj_with_twenty_byte_symbols() {
        let code: Vec<_> = (0..32).collect();
        let plain = fixture(AMD64, CODE | COMDAT, &code, &[("one", 0)], &[]);
        let mut big = vec![0; BIG_HEADER];
        big[2..4].copy_from_slice(&u16::MAX.to_le_bytes());
        big[4..6].copy_from_slice(&2u16.to_le_bytes());
        big[6..8].copy_from_slice(&AMD64.to_le_bytes());
        big[12..28].copy_from_slice(&BIGOBJ_MAGIC);
        big[44..48].copy_from_slice(&1u32.to_le_bytes());
        let raw = BIG_HEADER + SECTION_BYTES;
        let symbols = raw + code.len();
        big[48..52].copy_from_slice(&(symbols as u32).to_le_bytes());
        big[52..56].copy_from_slice(&3u32.to_le_bytes());
        big.extend_from_slice(&plain[STANDARD_HEADER..STANDARD_HEADER + SECTION_BYTES]);
        big[BIG_HEADER + 20..BIG_HEADER + 24].copy_from_slice(&(raw as u32).to_le_bytes());
        big.extend_from_slice(&code);
        for record in plain[60 + code.len()..].as_chunks::<STANDARD_SYMBOL>().0 {
            big.extend_from_slice(&record[..14]);
            big.extend_from_slice(&[0, 0]);
            big.extend_from_slice(&record[14..]);
        }
        big.extend_from_slice(&4u32.to_le_bytes());
        let bodies = object(&big, Mode::Masked)
            .bodies(Mode::Masked)
            .unwrap()
            .bodies;
        assert_eq!(bodies.len(), 1);
        assert_eq!(bodies[0].offset, raw);
        assert_eq!(bodies[0].names, ["one"]);
        assert_eq!(bodies[0].code, code);
        assert!(matches!(parse(&big, Mode::Legacy), Ok(Parsed::Unsupported)));
    }
}
