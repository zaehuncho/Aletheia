//! Bounded recovery of Go runtime PC/line tables in file-backed PE sections.

use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u32_le, u64_le};
use memchr::{memchr, memmem};
use serde::{Deserialize, Serialize};

const MAX_SCAN_BYTES: usize = 32 * 1024 * 1024;
const MAX_MODULE_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_HEADERS: usize = 16;
const MAX_MODULE_REFERENCES: usize = 256;
const MAX_FUNCTIONS: usize = 262_144;
const MAX_REPORTED_FUNCTIONS: usize = 8_192;
const MAX_LABEL_BYTES: usize = 1024;
const MAX_REPORTED_LABEL_BYTES: usize = 3 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Layout {
    #[serde(rename = "go_1_16")]
    Go116,
    #[serde(rename = "go_1_18")]
    Go118,
    #[serde(rename = "go_1_20")]
    Go120,
}

impl Layout {
    fn read(magic: u32) -> Option<Self> {
        match magic {
            0xffff_fffa => Some(Self::Go116),
            0xffff_fff0 => Some(Self::Go118),
            0xffff_fff1 => Some(Self::Go120),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoSymbols {
    pub layout: Layout,
    pub header: Span,
    pub function_table: Span,
    pub text_rva: u32,
    pub text_anchor: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_data: Option<Span>,
    pub declared_functions: usize,
    pub declared_files: usize,
    pub invalid_functions: usize,
    pub omitted_functions: usize,
    pub functions: Vec<GoFunction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoFunction {
    pub name: String,
    pub name_source: Span,
    pub entry_rva: u32,
    pub end_rva: u32,
    pub target: Span,
    pub table_entry: Span,
    pub record: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<GoSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoSource {
    pub path: String,
    pub path_source: Span,
    pub file_pc_data: Span,
    pub compilation_unit_entry: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_pc_data: Option<Span>,
}

#[derive(Clone, Copy)]
struct Region<'a> {
    data: &'a [u8],
    span: Span,
}

impl<'a> Region<'a> {
    fn part(self, start: usize, size: usize) -> Option<Self> {
        let data = self.data.get(start..start.checked_add(size)?)?;
        Some(Self {
            data,
            span: Span {
                rva: Some(self.span.rva?.checked_add(u32::try_from(start).ok()?)?),
                file_offset: self.span.file_offset.checked_add(start)?,
                size,
            },
        })
    }

    fn label(self, offset: usize) -> Option<(&'a str, Span)> {
        if offset > 0 && self.data.get(offset - 1) != Some(&0) {
            return None;
        }
        let bytes = self.data.get(offset..)?;
        let size = memchr(0, &bytes[..bytes.len().min(MAX_LABEL_BYTES + 1)])?;
        let text = std::str::from_utf8(&bytes[..size]).ok()?;
        if text.is_empty() || text.chars().any(char::is_control) {
            return None;
        }
        Some((text, self.part(offset, size + 1)?.span))
    }
}

struct Table<'a> {
    layout: Layout,
    header: Region<'a>,
    entry_width: usize,
    pointer_width: usize,
    declared_functions: usize,
    declared_files: usize,
    names: Region<'a>,
    compilation_units: Region<'a>,
    files: Region<'a>,
    pc_data: Region<'a>,
    func_data: Region<'a>,
    entries: Region<'a>,
}

impl<'a> Table<'a> {
    fn open(region: Region<'a>, width: usize) -> Option<Self> {
        let prefix = region.data.get(..8)?;
        let layout = Layout::read(u32_le(prefix, 0))?;
        if prefix[4..7] != [0, 0, 1] || usize::from(prefix[7]) != width {
            return None;
        }
        let relative_pcs = layout != Layout::Go116;
        let header_size = 8 + (7 + usize::from(relative_pcs)) * width;
        let header = region.part(0, header_size)?;
        let word = |i| usize::try_from(pointer(header.data, 8 + i * width, width)?).ok();
        let declared_functions = word(0)?;
        let declared_files = word(1)?;
        if !(1..=MAX_FUNCTIONS).contains(&declared_functions) || declared_files > MAX_FUNCTIONS {
            return None;
        }
        let first = 2 + usize::from(relative_pcs);
        let offsets = [
            word(first)?,
            word(first + 1)?,
            word(first + 2)?,
            word(first + 3)?,
            word(first + 4)?,
        ];
        if offsets[0] < header_size || !offsets.windows(2).all(|pair| pair[0] < pair[1]) {
            return None;
        }
        let [names, units, files, pc, functions] = offsets;
        let func_data = region.part(functions, region.data.len().checked_sub(functions)?)?;
        let entry_width = if relative_pcs { 4 } else { width };
        let entries = func_data.part(0, (2 * declared_functions + 1) * entry_width)?;
        Some(Self {
            layout,
            header,
            entry_width,
            pointer_width: width,
            declared_functions,
            declared_files,
            names: region.part(names, units - names)?,
            compilation_units: region.part(units, files - units)?,
            files: region.part(files, pc - files)?,
            pc_data: region.part(pc, functions - pc)?,
            func_data,
            entries,
        })
    }

    fn raw_pc(&self, index: usize) -> Option<u64> {
        pointer(
            self.entries.data,
            index * self.entry_width * 2,
            self.entry_width,
        )
    }

    fn entry_rva(&self, image: &Image<'_>, raw_pc: u64, text_rva: u32) -> Option<u32> {
        if self.layout == Layout::Go116 {
            image.va_to_rva(raw_pc)
        } else {
            text_rva.checked_add(u32::try_from(raw_pc).ok()?)
        }
    }

    fn function(
        &self,
        image: &Image<'_>,
        index: usize,
        entry_rva: u32,
        end_rva: u32,
    ) -> Option<GoFunction> {
        let table_entry = self
            .entries
            .part(index * self.entry_width * 2, self.entry_width * 2)?;
        let offset = usize::try_from(pointer(
            table_entry.data,
            self.entry_width,
            self.entry_width,
        )?)
        .ok()?;
        if offset < self.entries.data.len() || !offset.is_multiple_of(4) {
            return None;
        }
        let record = self.func_data.part(offset, self.entry_width + 8 * 4)?;
        let (entry, fields) = record.data.split_at(self.entry_width);
        if pointer(entry, 0, self.entry_width)? != self.raw_pc(index)? {
            return None;
        }
        let (name, name_source) = self.names.label(u32_le(fields, 0) as usize)?;
        Some(GoFunction {
            name: name.into(),
            name_source,
            entry_rva,
            end_rva,
            target: image.span(entry_rva, 1)?,
            table_entry: table_entry.span,
            record: record.span,
            source: self.source(fields, end_rva - entry_rva),
        })
    }

    fn source(&self, fields: &[u8], function_size: u32) -> Option<GoSource> {
        let (file, file_pc_data) = pc_value(self.pc_data, u32_le(fields, 16), function_size)?;
        let index = u32_le(fields, 28).checked_add(u32::try_from(file).ok()?)?;
        let compilation_unit_entry = self
            .compilation_units
            .part((index as usize).checked_mul(4)?, 4)?;
        let (path, path_source) = self
            .files
            .label(u32_le(compilation_unit_entry.data, 0) as usize)?;
        let line_info = pc_value(self.pc_data, u32_le(fields, 20), function_size)
            .and_then(|(line, span)| (line > 0).then_some((line as u32, span)));
        Some(GoSource {
            path: path.into(),
            path_source,
            file_pc_data,
            compilation_unit_entry: compilation_unit_entry.span,
            line: line_info.map(|(line, _)| line),
            line_pc_data: line_info.map(|(_, span)| span),
        })
    }
}

fn pointer(bytes: &[u8], offset: usize, width: usize) -> Option<u64> {
    let data = bytes.get(offset..offset.checked_add(width)?)?;
    match width {
        4 => Some(u64::from(u32_le(data, 0))),
        8 => Some(u64_le(data, 0)),
        _ => None,
    }
}

// Only the interval covering the physical function entry is claimed. Go uses
// signed zigzag value deltas and unsigned PC deltas (quantum 1 on x86/x64).
fn pc_value(data: Region<'_>, offset: u32, function_size: u32) -> Option<(i32, Span)> {
    if offset == 0 {
        return None;
    }
    let offset = offset as usize;
    let mut input = data.data.get(offset..)?;
    let initial_size = input.len();
    let mut value = -1i32;
    for i in 0..16 {
        let encoded = varint(&mut input)?;
        if encoded == 0 && i != 0 {
            return None;
        }
        let delta = (encoded >> 1) as i32 ^ -((encoded & 1) as i32);
        value = value.checked_add(delta)?;
        let pc_delta = varint(&mut input)?;
        if pc_delta != 0 {
            if pc_delta > function_size {
                return None;
            }
            return Some((value, data.part(offset, initial_size - input.len())?.span));
        }
    }
    None
}

fn varint(input: &mut &[u8]) -> Option<u32> {
    let mut result = 0;
    for shift in (0..=28).step_by(7) {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        if shift == 28 && byte > 15 {
            return None;
        }
        result |= u32::from(byte & 127) << shift;
        if byte & 128 == 0 {
            return Some(result);
        }
    }
    None
}

pub(super) fn read(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<GoSymbols>, Cancelled> {
    if !matches!(
        (image.pe.machine, image.pointer_size),
        (0x14c, 4) | (0x8664, 8)
    ) {
        return Ok(None);
    }
    let mut sections: Vec<_> = image
        .pe
        .sections
        .iter()
        .filter(|section| section.readable && !section.executable)
        .collect();
    sections.sort_by_key(|section| match section.name.as_str() {
        ".gopclntab" => 0,
        ".rdata" => 1,
        _ => 2,
    });
    let mut remaining = MAX_SCAN_BYTES;
    let mut candidates = 0;
    let mut invalid = 0;
    let mut found = None;
    let mut limited = false;
    'sections: for section in sections {
        cancel.check()?;
        let size = section.raw_size as usize;
        let scanned = size.min(remaining);
        limited |= scanned < size;
        if scanned == 0 {
            continue;
        }
        remaining -= scanned;
        let Some((data, span)) = image.read(section.vaddr, size.min(MAX_SCAN_BYTES)) else {
            continue;
        };
        let section = Region { data, span };
        for hit in memmem::find_iter(&data[..scanned], b"\xff\xff\0\0") {
            cancel.check()?;
            let Some(start) = hit.checked_sub(2) else {
                continue;
            };
            let Some(region) = section.part(start, data.len() - start) else {
                continue;
            };
            let Some(prefix) = region.data.get(..8) else {
                continue;
            };
            if !region
                .span
                .rva
                .is_some_and(|rva| (rva as usize).is_multiple_of(image.pointer_size))
                || Layout::read(u32_le(prefix, 0)).is_none()
                || prefix[6] != 1
                || usize::from(prefix[7]) != image.pointer_size
            {
                continue;
            }
            if candidates == MAX_HEADERS {
                limited = true;
                break 'sections;
            }
            candidates += 1;
            let Some(table) = Table::open(region, image.pointer_size) else {
                invalid += 1;
                continue;
            };
            let Some(report) = inspect_table(image, &table, cancel)? else {
                invalid += 1;
                continue;
            };
            if found.is_some() {
                warnings.push("Multiple Go PC/line tables passed validation. Names were withheld because the image has ambiguous Go function metadata.".into());
                return Ok(None);
            }
            found = Some(report);
        }
    }
    if invalid != 0 {
        warnings.push(format!("Skipped {invalid} Go PC/line table candidates with invalid bounds, function rows, or text anchors."));
    }
    if limited && (found.is_some() || candidates != 0) {
        warnings.push(
            "Go PC/line table discovery reached its section-byte or candidate budget.".into(),
        );
    }
    Ok(found)
}

struct TextAnchor {
    rva: u32,
    source: Span,
    module: Option<Span>,
}

fn inspect_table(
    image: &Image<'_>,
    table: &Table<'_>,
    cancel: Cancellation<'_>,
) -> Result<Option<GoSymbols>, Cancelled> {
    let Some(first_raw) = table.raw_pc(0) else {
        return Ok(None);
    };
    let Some(end_raw) = table
        .raw_pc(table.declared_functions)
        .filter(|&end| end > first_raw)
    else {
        return Ok(None);
    };
    let Some(anchor) = text_anchor(image, table, first_raw, end_raw, cancel)? else {
        return Ok(None);
    };
    let Some(first) = table.entry_rva(image, first_raw, anchor.rva) else {
        return Ok(None);
    };
    let Some(end) = table.entry_rva(image, end_raw, anchor.rva) else {
        return Ok(None);
    };
    if !image.executable(anchor.rva)
        || !image.executable(first)
        || !image.executable(end - 1)
        || image.span(first, (end - first) as usize).is_none()
    {
        return Ok(None);
    }
    let mut report = GoSymbols {
        layout: table.layout,
        header: table.header.span,
        function_table: table.entries.span,
        text_rva: anchor.rva,
        text_anchor: anchor.source,
        module_data: anchor.module,
        declared_functions: table.declared_functions,
        declared_files: table.declared_files,
        invalid_functions: 0,
        omitted_functions: 0,
        functions: Vec::new(),
    };
    let mut current = first;
    let mut label_bytes = 0;
    for index in 0..table.declared_functions {
        cancel.check()?;
        let Some(next) = table
            .raw_pc(index + 1)
            .and_then(|raw| table.entry_rva(image, raw, anchor.rva))
            .filter(|&next| next > current && next <= end)
        else {
            return Ok(None);
        };
        // Show both runtime and application functions if the middle of a very
        // large table exceeds the listing budget. Still validate the PC order.
        let half = MAX_REPORTED_FUNCTIONS / 2;
        if table.declared_functions > MAX_REPORTED_FUNCTIONS
            && (half..table.declared_functions - half).contains(&index)
        {
            report.omitted_functions += 1;
        } else if let Some(function) = table.function(image, index, current, next) {
            let size = function.name.len()
                + function
                    .source
                    .as_ref()
                    .map_or(0, |source| source.path.len());
            if label_bytes + size > MAX_REPORTED_LABEL_BYTES {
                report.omitted_functions += 1;
            } else {
                label_bytes += size;
                report.functions.push(function);
            }
        } else {
            report.invalid_functions += 1;
        }
        current = next;
    }
    Ok((report.functions.len() >= table.declared_functions.min(4)).then_some(report))
}

fn text_anchor(
    image: &Image<'_>,
    table: &Table<'_>,
    first: u64,
    end: u64,
    cancel: Cancellation<'_>,
) -> Result<Option<TextAnchor>, Cancelled> {
    if table.layout == Layout::Go116 {
        return Ok(image.va_to_rva(first).and_then(|rva| {
            Some(TextAnchor {
                rva,
                source: table.entries.part(0, table.entry_width)?.span,
                module: None,
            })
        }));
    }
    let width = table.pointer_width;
    let Some(field) = table.header.part(8 + 2 * width, width) else {
        return Ok(None);
    };
    let Some(text) = pointer(field.data, 0, width) else {
        return Ok(None);
    };
    if text != 0 {
        return Ok(image.va_to_rva(text).map(|rva| TextAnchor {
            rva,
            source: field.span,
            module: None,
        }));
    }
    if table.layout != Layout::Go120 {
        return Ok(None);
    }
    module_anchor(image, table, first, end, cancel)
}

fn module_anchor(
    image: &Image<'_>,
    table: &Table<'_>,
    first: u64,
    end: u64,
    cancel: Cancellation<'_>,
) -> Result<Option<TextAnchor>, Cancelled> {
    let image_base = image.pe.image_base;
    let Some(header_va) = table
        .header
        .span
        .rva
        .and_then(|rva| image_base.checked_add(u64::from(rva)))
    else {
        return Ok(None);
    };
    let width = table.pointer_width;
    let signature = header_va.to_le_bytes();
    let mut remaining = MAX_MODULE_SCAN_BYTES;
    let mut references = 0;
    let mut found = None;
    for section in image
        .pe
        .sections
        .iter()
        .filter(|section| section.readable && section.writable && !section.executable)
    {
        cancel.check()?;
        if remaining == 0 {
            break;
        }
        let size = (section.raw_size as usize).min(remaining);
        if size < 24 * width {
            continue;
        }
        remaining -= size;
        let Some((data, span)) = image.read(section.vaddr, size) else {
            continue;
        };
        let region = Region { data, span };
        for at in memmem::find_iter(data, &signature[..width]) {
            cancel.check()?;
            let Some(record) = region.part(at, 24 * width) else {
                continue;
            };
            if !record
                .span
                .rva
                .is_some_and(|rva| (rva as usize).is_multiple_of(width))
            {
                continue;
            }
            if references == MAX_MODULE_REFERENCES {
                return Ok(None);
            }
            references += 1;
            if let Some(anchor) = validate_module(image, table, record, first, end) {
                if found.is_some() {
                    return Ok(None);
                }
                found = Some(anchor);
            }
        }
    }
    Ok(found)
}

// Newer pcHeaders reserve the former textStart word. Verify the moduledata
// prefix against all of the section pointers and both PC bounds before using
// its text field. This also works when PE COFF symbols have been stripped.
fn validate_module(
    image: &Image<'_>,
    table: &Table<'_>,
    record: Region<'_>,
    first: u64,
    end: u64,
) -> Option<TextAnchor> {
    let width = table.pointer_width;
    let word = |index| pointer(record.data, index * width, width);
    for (index, region) in [
        (1, table.names),
        (4, table.compilation_units),
        (7, table.files),
        (10, table.pc_data),
        (13, table.func_data),
        (16, table.entries),
    ] {
        let va = image
            .pe
            .image_base
            .checked_add(u64::from(region.span.rva?))?;
        if word(index)? != va {
            return None;
        }
    }
    let table_count = table.declared_functions as u64 + 1;
    if word(17)? != table_count || word(18)? != table_count {
        return None;
    }
    let text = word(22)?;
    if word(20)? != text.checked_add(first)?
        || word(21)? != text.checked_add(end)?
        || word(23)? < word(21)?
    {
        return None;
    }
    Some(TextAnchor {
        rva: image.va_to_rva(text)?,
        source: record.part(22 * width, width)?.span,
        module: Some(record.span),
    })
}
