use super::{Cancellation, Cancelled, Image, Span};
use crate::pe::{u16_le, u32_le};
use serde::{Deserialize, Serialize};

const MAX_TLS_CALLBACKS: usize = 4096;
const MAX_RELOC_BLOCKS: usize = 4096;
const MAX_RELOC_SLOTS: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    pub header: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index_rva: Option<u32>,
    pub zero_fill: u32,
    pub characteristics: u32,
    pub callbacks: Vec<TlsCallback>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsCallback {
    pub slot: Span,
    pub target: Span,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardPointer {
    pub slot_rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub span: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadConfig {
    pub source: Span,
    pub declared_size: u32,
    pub timestamp: u32,
    pub version: [u16; 2],
    pub global_flags_clear: u32,
    pub global_flags_set: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub security_cookie_rva: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_check_function_pointer: Option<GuardPointer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_dispatch_function_pointer: Option<GuardPointer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_flags: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_function_count: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_function_table: Option<Span>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Relocation {
    pub source: Span,
    pub target_rva: u32,
    pub type_id: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<Span>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adjustment: Option<i16>,
}

pub(super) fn tls(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Option<Tls>, Cancelled> {
    let width = image.pointer_size;
    let header_size = 4 * width + 8;
    let Some((data, directory)) = image.directory_data(9, header_size, warnings) else {
        return Ok(None);
    };
    let pointer = |index| image.pointer(data, index * width);
    let (start, end) = (pointer(0), pointer(1));
    let template = match (start, end) {
        (0, 0) => None,
        (start, end)
            if start == end
                && image
                    .va_to_rva(start)
                    .is_some_and(|rva| rva <= image.pe.size_of_image) =>
        {
            None
        }
        (start, end) => {
            let span = image
                .va_to_rva(start)
                .zip(end.checked_sub(start))
                .and_then(|(rva, size)| image.span(rva, usize::try_from(size).ok()?));
            if span.is_none() {
                warnings.push("The TLS template range is invalid or unbacked.".into());
            }
            span
        }
    };
    let mapped_rva = |address| {
        image
            .va_to_rva(address)
            .filter(|&rva| mapped_virtual(image, rva, 4))
    };
    let index_rva = mapped_rva(pointer(2));
    if pointer(2) != 0 && index_rva.is_none() {
        warnings.push("The TLS index location is outside mapped image data.".into());
    }
    let callbacks = match pointer(3) {
        0 => Vec::new(),
        table => tls_callbacks(image, table, warnings, cancel)?,
    };
    Ok(Some(Tls {
        header: Span {
            size: header_size,
            ..directory
        },
        template,
        index_rva,
        callbacks,
        zero_fill: u32_le(data, 4 * width),
        characteristics: u32_le(data, 4 * width + 4),
    }))
}

fn tls_callbacks(
    image: &Image<'_>,
    table: u64,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<TlsCallback>, Cancelled> {
    let Some(start) = image.va_to_rva(table) else {
        warnings.push("The TLS callback table address is outside the image.".into());
        return Ok(Vec::new());
    };
    let mut callbacks = Vec::new();
    let mut terminated = false;
    let mut invalid = 0;
    let width = image.pointer_size;
    for index in 0..MAX_TLS_CALLBACKS {
        cancel.check()?;
        let Some((bytes, slot)) = start
            .checked_add((index * width) as u32)
            .and_then(|rva| image.read(rva, width))
        else {
            break;
        };
        let va = image.pointer(bytes, 0);
        if va == 0 {
            terminated = true;
            break;
        }
        let target = image
            .va_to_rva(va)
            .filter(|&rva| image.executable(rva))
            .and_then(|rva| image.span(rva, 1));
        if let Some(target) = target {
            callbacks.push(TlsCallback { slot, target });
        } else {
            invalid += 1;
        }
    }
    if !terminated {
        warnings.push(format!("TLS callback table did not terminate within file backing or the {MAX_TLS_CALLBACKS}-slot limit."));
    }
    if invalid != 0 {
        warnings.push(format!(
            "Skipped {invalid} TLS callback targets without unique file-backed code."
        ));
    }
    Ok(callbacks)
}

pub(super) fn load_config(image: &Image<'_>, warnings: &mut Vec<String>) -> Option<LoadConfig> {
    const COMMON_BYTES: usize = 20;
    let (data, source) = image.directory_data(10, COMMON_BYTES, warnings)?;
    let declared_size = u32_le(data, 0);
    if (declared_size as usize) < COMMON_BYTES {
        warnings.push("Load configuration declares a size smaller than its common fields.".into());
        return None;
    }
    if declared_size as usize > data.len() {
        warnings.push("Load configuration declares more bytes than the directory contains.".into());
    }
    let data = &data[..(declared_size as usize).min(data.len())];
    let width = image.pointer_size;
    let cookie_offset = if width == 8 { 88 } else { 60 };
    let guard_offset = if width == 8 { 128 } else { 80 };
    let pointer = |offset| {
        data.get(offset..offset + width)
            .map(|data| image.pointer(data, 0))
    };
    let security_cookie_rva = pointer(cookie_offset).filter(|&va| va != 0).and_then(|va| {
        let rva = image
            .va_to_rva(va)
            .filter(|&rva| mapped_virtual(image, rva, width));
        if rva.is_none() {
            warnings.push(
                "Load configuration security cookie location is outside mapped image data.".into(),
            );
        }
        rva
    });
    let mut guard_pointer = |offset, role| {
        let va = pointer(offset).filter(|&va| va != 0)?;
        let Some(slot_rva) = image
            .va_to_rva(va)
            .filter(|&rva| mapped_virtual(image, rva, width))
        else {
            warnings.push(format!(
                "Load configuration Guard CF {role} pointer slot is outside mapped image data."
            ));
            return None;
        };
        Some(GuardPointer {
            slot_rva,
            span: image.span(slot_rva, width),
        })
    };
    let guard_check_function_pointer = guard_pointer(guard_offset - 2 * width, "check");
    let guard_dispatch_function_pointer = guard_pointer(guard_offset - width, "dispatch");
    let guard_function_count = pointer(guard_offset + width);
    let guard_flags = data
        .get(guard_offset + 2 * width..guard_offset + 2 * width + 4)
        .map(|data| u32_le(data, 0));
    let guard_function_table = guard_flags
        .filter(|flags| flags & 0x400 != 0)
        .and_then(|flags| {
            let stride = 4 + u64::from(flags >> 28);
            let span = pointer(guard_offset).zip(guard_function_count).and_then(|(va, count)| {
                image.span(image.va_to_rva(va)?, usize::try_from(count.checked_mul(stride)?).ok()?)
            });
            if span.is_none() {
                warnings.push("The load configuration Guard CF function table has invalid bounds or file backing.".into());
            }
            span
        });
    Some(LoadConfig {
        source: Span {
            size: data.len(),
            ..source
        },
        declared_size,
        timestamp: u32_le(data, 4),
        version: [u16_le(data, 8), u16_le(data, 10)],
        global_flags_clear: u32_le(data, 12),
        global_flags_set: u32_le(data, 16),
        security_cookie_rva,
        guard_check_function_pointer,
        guard_dispatch_function_pointer,
        guard_flags,
        guard_function_count,
        guard_function_table,
    })
}

pub(super) fn relocations(
    image: &Image<'_>,
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Relocation>, Cancelled> {
    let Some((data, source)) = image.directory_data(5, 8, warnings) else {
        return Ok(Vec::new());
    };
    let mut remaining = data;
    let mut block_count = 0;
    let mut consumed = 0;
    let mut invalid_targets = 0;
    let mut relocations = Vec::new();
    'blocks: while !remaining.is_empty() {
        cancel.check()?;
        if block_count >= MAX_RELOC_BLOCKS {
            warnings.push(format!(
                "Base relocation scan stopped at {MAX_RELOC_BLOCKS} blocks."
            ));
            break;
        }
        let offset = data.len() - remaining.len();
        let Some(header) = remaining.get(..8) else {
            warnings.push("Base relocation directory ends in a truncated block header.".into());
            break;
        };
        let page = u32_le(header, 0);
        let length = u32_le(header, 4) as usize;
        if length < 8
            || !length.is_multiple_of(2)
            || length > remaining.len()
            || !offset.is_multiple_of(4)
            || !page.is_multiple_of(4096)
        {
            warnings.push(format!("Base relocation block at directory offset {offset:#x} has invalid size or alignment."));
            break;
        }
        block_count += 1;
        let (block, rest) = remaining.split_at(length);
        remaining = rest;
        let mut entries = block[8..].as_chunks::<2>().0.iter().enumerate();
        while let Some((index, bytes)) = entries.next() {
            cancel.check()?;
            if consumed == MAX_RELOC_SLOTS {
                warnings.push(format!(
                    "Base relocation scan stopped at {MAX_RELOC_SLOTS} slots."
                ));
                break 'blocks;
            }
            consumed += 1;
            let slot = u16_le(bytes, 0);
            let kind = (slot >> 12) as u8;
            if kind == 0 {
                continue;
            }
            let adjustment = if kind == 4 {
                if consumed == MAX_RELOC_SLOTS {
                    warnings.push(format!(
                        "Base relocation scan stopped at {MAX_RELOC_SLOTS} slots."
                    ));
                    break 'blocks;
                }
                let Some((_, next)) = entries.next() else {
                    warnings.push(
                        "Base relocation HIGHADJ entry is missing its adjustment word.".into(),
                    );
                    break;
                };
                consumed += 1;
                Some(u16_le(next, 0) as i16)
            } else {
                None
            };
            let delta = offset + 8 + index * 2;
            let record = Span {
                rva: source.rva.and_then(|base| base.checked_add(delta as u32)),
                file_offset: source.file_offset + delta,
                size: if adjustment.is_some() { 4 } else { 2 },
            };
            let target_width = match kind {
                1 | 2 | 4 => 2,
                3 => 4,
                10 => 8,
                _ => 1,
            };
            // The aligned 4 KiB page and a 12-bit offset cannot overflow the RVA.
            let target_rva = page + u32::from(slot & 0xfff);
            let target = image.span(target_rva, target_width);
            if target.is_none() && !mapped_virtual(image, target_rva, target_width) {
                invalid_targets += 1;
            }
            relocations.push(Relocation {
                source: record,
                target_rva,
                type_id: kind,
                target,
                adjustment,
            });
        }
    }
    if invalid_targets != 0 {
        warnings.push(format!(
            "{invalid_targets} base relocation targets fall outside unique mapped image data."
        ));
    }
    Ok(relocations)
}

fn mapped_virtual(image: &Image<'_>, rva: u32, width: usize) -> bool {
    let end = u64::from(rva) + width as u64;
    if rva == 0 || end > u64::from(image.pe.size_of_image) {
        return false;
    }
    let start = u64::from(rva);
    let mut overlaps = image.pe.sections.iter().filter_map(|section| {
        let base = u64::from(section.vaddr);
        let extent = base + u64::from(section.raw_size.max(section.vsize));
        (base < end && start < extent).then_some((base, extent))
    });
    if start < u64::from(image.pe.size_of_headers) {
        return end <= u64::from(image.pe.size_of_headers) && overlaps.next().is_none();
    }
    overlaps
        .next()
        .is_some_and(|(base, extent)| start >= base && end <= extent)
        && overlaps.next().is_none()
}
