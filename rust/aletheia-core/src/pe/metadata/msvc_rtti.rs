//! Relocation-backed MSVC x86 and x64 complete object locators and virtual table slots.

use super::{Cancellation, Cancelled, Image, Relocation, Span};
use crate::pe::u32_le;
use crate::symbols::DemangledName;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const HIGHLOW: u8 = 3;
const DIR64: u8 = 10;
const MAX_TABLES: usize = 256;
const MAX_HIERARCHY_ATTEMPTS: usize = 1024;
const MAX_BASES_PER_HIERARCHY: usize = 64;
const MAX_REPORTED_BASES: usize = 2048;
const MAX_SLOTS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TypeName {
    pub raw: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub demangled: Option<DemangledName>,
    pub descriptor: Span,
    pub name: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseClass {
    pub ty: TypeName,
    pub descriptor: Span,
    pub array_entry: Span,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    pub contained_bases: u32,
    pub member_displacement: i32,
    pub vbtable_displacement: i32,
    pub vbtable_entry: i32,
    pub attributes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualSlot {
    pub pointer: Span,
    pub relocation: Span,
    pub target: Span,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualTable {
    pub rva: u32,
    pub object_offset: u32,
    pub constructor_displacement: u32,
    pub locator: Span,
    pub locator_pointer: Span,
    pub locator_relocation: Span,
    pub hierarchy: Span,
    pub hierarchy_attributes: u32,
    /// The first entry identifies the complete type. Other entries identify its bases.
    pub bases: Vec<BaseClass>,
    /// Consecutive relocation-backed code pointers observed at the address point.
    pub slots: Vec<VirtualSlot>,
    pub slot_budget_reached: bool,
}

pub(super) fn read(
    image: &Image<'_>,
    relocations: &[Relocation],
    warnings: &mut Vec<String>,
    cancel: Cancellation<'_>,
) -> Result<Vec<VirtualTable>, Cancelled> {
    let (relocation_type, locator_size) = match (image.pe.machine, image.pointer_size) {
        (0x14c, 4) => (HIGHLOW, 20),
        (0x8664, 8) => (DIR64, 24),
        _ => return Ok(Vec::new()),
    };
    // Exclude duplicate relocations and pointers outside read-only data. Each
    // retained pointer is checked again against its complete file-backed span.
    let mut pointers = BTreeMap::new();
    for record in relocations
        .iter()
        .filter(|record| record.type_id == relocation_type)
    {
        cancel.check()?;
        if record
            .target
            .is_some_and(|span| span.size == image.pointer_size)
            && record.target_rva.is_multiple_of(image.pointer_size as u32)
            && read_only(image, record.target_rva)
        {
            pointers
                .entry(record.target_rva)
                .and_modify(|span| *span = None)
                .or_insert(Some(record.source));
        }
    }
    let mut tables = Vec::new();
    let mut bases_reported = 0;
    let mut invalid = 0;
    let mut attempts = 0;
    for (&pointer_rva, &locator_relocation) in &pointers {
        cancel.check()?;
        let Some(locator_relocation) = locator_relocation else {
            continue;
        };
        let Some((pointer, locator_pointer)) = image.read(pointer_rva, image.pointer_size) else {
            continue;
        };
        let Some(locator_rva) = image.va_to_rva(image.pointer(pointer, 0)) else {
            continue;
        };
        let Some((record, locator)) = read_only(image, locator_rva)
            .then(|| image.read(locator_rva, locator_size))
            .flatten()
        else {
            continue;
        };
        let signature_matches = match image.pointer_size {
            4 => u32_le(record, 0) == 0,
            _ => u32_le(record, 0) == 1 && u32_le(record, 20) == locator_rva,
        };
        if !signature_matches {
            continue;
        }
        let Some(rva) = pointer_rva.checked_add(image.pointer_size as u32) else {
            continue;
        };
        if slot_at(image, &pointers, rva).is_none() {
            continue;
        }
        let (Some(hierarchy_rva), Some(root_type)) = (
            data_reference(image, &pointers, locator_rva, record, 16),
            data_reference(image, &pointers, locator_rva, record, 12),
        ) else {
            continue;
        };
        if tables.len() == MAX_TABLES {
            warnings.push(format!(
                "MSVC RTTI table output stopped at {MAX_TABLES} tables."
            ));
            break;
        }
        if attempts == MAX_HIERARCHY_ATTEMPTS {
            warnings.push(format!(
                "MSVC RTTI scan stopped at {MAX_HIERARCHY_ATTEMPTS} candidate hierarchies."
            ));
            break;
        }
        attempts += 1;
        let Some((hierarchy, hierarchy_attributes, bases)) =
            hierarchy_at(image, &pointers, hierarchy_rva, root_type, cancel)?
        else {
            invalid += 1;
            continue;
        };
        if bases_reported + bases.len() > MAX_REPORTED_BASES {
            warnings.push(format!(
                "MSVC RTTI output stopped at the {MAX_REPORTED_BASES}-base budget."
            ));
            break;
        }
        bases_reported += bases.len();
        tables.push(VirtualTable {
            rva,
            object_offset: u32_le(record, 4),
            constructor_displacement: u32_le(record, 8),
            locator,
            locator_pointer,
            locator_relocation,
            hierarchy,
            hierarchy_attributes,
            bases,
            slots: Vec::new(),
            slot_budget_reached: false,
        });
    }
    if invalid != 0 {
        warnings.push(format!("Skipped {invalid} MSVC RTTI locator candidates with invalid, unbacked or oversized class hierarchies."));
    }
    let locator_pointers: BTreeSet<_> = tables
        .iter()
        .filter_map(|table| table.locator_pointer.rva)
        .collect();
    for table in &mut tables {
        for index in 0..=MAX_SLOTS {
            cancel.check()?;
            let Some(rva) = table.rva.checked_add((index * image.pointer_size) as u32) else {
                break;
            };
            // In a merged section the next locator target can also be executable.
            if locator_pointers.contains(&rva) {
                break;
            }
            let Some(slot) = slot_at(image, &pointers, rva) else {
                break;
            };
            if index == MAX_SLOTS {
                table.slot_budget_reached = true;
                break;
            }
            table.slots.push(slot);
        }
    }
    tables.retain(|table| !table.slots.is_empty());
    Ok(tables)
}

fn read_only(image: &Image<'_>, rva: u32) -> bool {
    // Some Win32 runtimes merge RTTI into .text. Their absolute metadata
    // links still require HIGHLOW relocations at each pointer field we follow.
    image.pe.sections.iter().any(|section| {
        section.contains_rva(rva)
            && section.readable
            && !section.writable
            && (image.pointer_size == 4 || !section.executable)
    })
}

fn slot_at(
    image: &Image<'_>,
    pointers: &BTreeMap<u32, Option<Span>>,
    rva: u32,
) -> Option<VirtualSlot> {
    let relocation = (*pointers.get(&rva)?)?;
    let (bytes, pointer) = image.read(rva, image.pointer_size)?;
    let target_rva = image.va_to_rva(image.pointer(bytes, 0))?;
    let target = image
        .executable(target_rva)
        .then(|| image.span(target_rva, 1))
        .flatten()?;
    Some(VirtualSlot {
        pointer,
        relocation,
        target,
    })
}

fn data_reference(
    image: &Image<'_>,
    pointers: &BTreeMap<u32, Option<Span>>,
    record_rva: u32,
    bytes: &[u8],
    offset: usize,
) -> Option<u32> {
    let value = u32_le(bytes, offset);
    if image.pointer_size == 8 {
        return Some(value);
    }
    let field_rva = record_rva.checked_add(offset as u32)?;
    (*pointers.get(&field_rva)?)?;
    image.va_to_rva(u64::from(value))
}

fn hierarchy_at(
    image: &Image<'_>,
    pointers: &BTreeMap<u32, Option<Span>>,
    rva: u32,
    root_type: u32,
    cancel: Cancellation<'_>,
) -> Result<Option<(Span, u32, Vec<BaseClass>)>, Cancelled> {
    let Some((record, source)) = image.read(rva, 16).filter(|_| read_only(image, rva)) else {
        return Ok(None);
    };
    let flags = u32_le(record, 4);
    let count = u32_le(record, 8) as usize;
    if u32_le(record, 0) != 0 || flags & !7 != 0 || !(1..=MAX_BASES_PER_HIERARCHY).contains(&count)
    {
        return Ok(None);
    }
    let Some(array_rva) = data_reference(image, pointers, rva, record, 12) else {
        return Ok(None);
    };
    let Some((array, array_source)) = image
        .read(array_rva, count * 4)
        .filter(|_| read_only(image, array_rva))
    else {
        return Ok(None);
    };
    let mut bases = Vec::with_capacity(count);
    let mut parents: Vec<(usize, usize)> = Vec::new();
    for index in 0..count {
        cancel.check()?;
        let Some(descriptor_rva) = data_reference(image, pointers, array_rva, array, index * 4)
        else {
            return Ok(None);
        };
        let Some((data, descriptor)) = image
            .read(descriptor_rva, 24)
            .filter(|_| read_only(image, descriptor_rva))
        else {
            return Ok(None);
        };
        let Some(type_rva) = data_reference(image, pointers, descriptor_rva, data, 0) else {
            return Ok(None);
        };
        let contained_bases = u32_le(data, 4);
        let Some(end) = index
            .checked_add(contained_bases as usize)
            .and_then(|end| end.checked_add(1))
        else {
            return Ok(None);
        };
        let (parent, parent_end) = {
            while parents.last().is_some_and(|&(_, end)| end <= index) {
                parents.pop();
            }
            parents
                .last()
                .map_or((None, count), |&(parent, end)| (Some(parent), end))
        };
        if end > parent_end || (index == 0 && (end != count || type_rva != root_type)) {
            return Ok(None);
        }
        let Some(ty) = type_name(image, type_rva) else {
            return Ok(None);
        };
        bases.push(BaseClass {
            ty,
            descriptor,
            array_entry: Span {
                rva: array_source.rva.map(|rva| rva + (index * 4) as u32),
                file_offset: array_source.file_offset + index * 4,
                size: 4,
            },
            parent,
            contained_bases,
            member_displacement: u32_le(data, 8) as i32,
            vbtable_displacement: u32_le(data, 12) as i32,
            vbtable_entry: u32_le(data, 16) as i32,
            attributes: u32_le(data, 20),
        });
        parents.push((index, end));
    }
    Ok(Some((source, flags, bases)))
}

fn type_name(image: &Image<'_>, rva: u32) -> Option<TypeName> {
    if !image.pe.sections.iter().any(|section| {
        section.contains_rva(rva)
            && section.readable
            && (!section.executable || (image.pointer_size == 4 && !section.writable))
    }) {
        return None;
    }
    let header_size = 2 * image.pointer_size;
    let (raw, name) = image.label(rva.checked_add(header_size as u32)?, usize::MAX)?;
    if !(raw.starts_with(".?AV") || raw.starts_with(".?AU")) || !raw.ends_with("@@") {
        return None;
    }
    let (record, descriptor) = image.read(rva, header_size + name.size)?;
    if image.pointer(record, 0) == 0 || image.pointer(record, image.pointer_size) != 0 {
        return None;
    }
    let demangled = crate::symbols::demangle(&raw);
    Some(TypeName {
        raw,
        demangled,
        descriptor,
        name,
    })
}
