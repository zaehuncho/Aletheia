//! Capture only the mapped IAT and the export metadata needed to inspect it.

use crate::recovered::imports::{MAX_MODULES, Memory, Module, Reconstruction, SlotRange};
use crate::recovered::{
    Backing, Coverage, Imports, MAX_IMPORTS, MAX_MAPPINGS, Mapping, clean_text,
};
use std::collections::BTreeSet;
use std::ops::Range;

const PAGE: u64 = 4096;
const POINTER_BYTES: u64 = 8;
const DESCRIPTOR_BYTES: u64 = 20;
const MAX_DESCRIPTORS: u64 = 128;
const MAX_MODULE_EXPORT_BYTES: u64 = 128 * 1024;
const MAX_EXPORT_BYTES: u64 = 512 * 1024;

#[derive(Default)]
pub(in crate::unpack) struct ReadPage {
    pub count: usize,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

pub(in crate::unpack) fn collect(
    mappings: &mut Vec<Mapping>,
    payload: &mut Vec<u8>,
    main_base: u64,
    images: &[(u64, u64)],
    mut read: impl FnMut(u64, u64, &mut [u8]) -> ReadPage,
) -> Imports {
    let Some(&(_, main_size)) = images.iter().find(|&&(base, _)| base == main_base) else {
        return Imports::default();
    };
    let mut header = [0; PAGE as usize];
    let count = read(main_base, main_base, &mut header).count;
    let Some(header) = header.get(..count) else {
        return Imports::default();
    };
    let ranges = if let Some(iat) = directory(header, main_size, 12)
        .filter(|range| (range.end - range.start).is_multiple_of(POINTER_BYTES))
    {
        let bytes = (iat.end - iat.start).min(MAX_IMPORTS as u64 * POINTER_BYTES);
        std::iter::once(iat.start..iat.start + bytes).collect()
    } else if let Some(descriptors) = directory(header, main_size, 1) {
        descriptor_slots(main_base, main_size, descriptors, &mut read)
    } else {
        Vec::new()
    };
    let mut slot_ranges = Vec::new();
    for range in ranges {
        let Some(start) = main_base.checked_add(range.start) else {
            break;
        };
        let Some(end) = main_base.checked_add(range.end) else {
            break;
        };
        if !capture_range(mappings, payload, main_base, start..end, &mut read) {
            break;
        }
        slot_ranges.push(SlotRange {
            start_va: start,
            count: ((end - start) / POINTER_BYTES) as u32,
        });
    }
    if slot_ranges.is_empty() {
        return Imports::default();
    }
    let memory = Memory::new(mappings, payload, 0);
    let targets: BTreeSet<_> = slot_ranges
        .iter()
        .flat_map(|range| {
            (0..u64::from(range.count)).map(move |i| range.start_va + i * POINTER_BYTES)
        })
        .filter_map(|address| memory.read(address).map(u64::from_le_bytes))
        .filter(|&target| target != 0)
        .collect();
    let mut modules = Vec::new();
    let mut remaining = MAX_EXPORT_BYTES;
    for &(base, size) in images {
        let Some(stop) = base.checked_add(size).filter(|&end| end > base) else {
            continue;
        };
        let Ok(image_size) = u32::try_from(size) else {
            continue;
        };
        if targets.range(base..stop).next().is_none()
            || images.iter().any(|&(other, len)| {
                other != base
                    && other < stop
                    && other.checked_add(len).is_some_and(|end| end > base)
            })
        {
            continue;
        }
        if modules.len() == MAX_MODULES {
            break;
        }
        let mut module = Module {
            name: format!("Loaded image at {base:#x}"),
            base_va: base,
            image_size,
        };
        // Capture the headers and the declared export range independently.
        if remaining > 0
            && capture_range(
                mappings,
                payload,
                base,
                base..stop.min(base.saturating_add(PAGE)),
                &mut read,
            )
        {
            let memory = Memory::new(mappings, payload, 0);
            let export = memory
                .bytes_at(base)
                .and_then(|header| directory(header, size, 0));
            if let Some(export) = export.filter(|range| range.end - range.start >= 40) {
                let keep = (export.end - export.start)
                    .min(MAX_MODULE_EXPORT_BYTES)
                    .min(remaining);
                remaining -= keep;
                let first = base + export.start;
                capture_range(mappings, payload, base, first..first + keep, &mut read);
                let memory = Memory::new(mappings, payload, 0);
                let name = memory
                    .read::<4>(first + 12)
                    .map(u32::from_le_bytes)
                    .filter(|&rva| export.contains(&u64::from(rva)))
                    .and_then(|rva| read_name(&memory, base + u64::from(rva), base + export.end));
                if let Some(name) = name {
                    module.name = name;
                }
            }
        }
        modules.push(module);
    }
    Imports {
        coverage: Coverage::Partial,
        entries: Vec::new(),
        reconstruction: Some(Reconstruction {
            slot_ranges,
            modules,
        }),
    }
}

fn descriptor_slots(
    base: u64,
    image_size: u64,
    descriptors: Range<u64>,
    read: &mut impl FnMut(u64, u64, &mut [u8]) -> ReadPage,
) -> Vec<Range<u64>> {
    let Some(_) = base.checked_add(image_size) else {
        return Vec::new();
    };
    let mut ranges = Vec::new();
    let mut remaining = MAX_IMPORTS as u64;
    let mut remaining_reads = remaining + MAX_DESCRIPTORS;
    let count = ((descriptors.end - descriptors.start) / DESCRIPTOR_BYTES).min(MAX_DESCRIPTORS);
    for i in 0..count {
        let descriptor = base + descriptors.start + i * DESCRIPTOR_BYTES;
        let mut data = [0; DESCRIPTOR_BYTES as usize];
        if read(base, descriptor, &mut data).count != data.len()
            || data == [0; DESCRIPTOR_BYTES as usize]
        {
            break;
        }
        let first_thunk = u64::from(u32::from_le_bytes(data[16..20].try_into().unwrap()));
        let original = u64::from(u32::from_le_bytes(data[..4].try_into().unwrap()));
        let lookup = if original == 0 { first_thunk } else { original };
        if first_thunk == 0 || first_thunk >= image_size || lookup >= image_size {
            continue;
        }
        let limit = remaining
            .min((image_size - first_thunk) / POINTER_BYTES)
            .min((image_size - lookup) / POINTER_BYTES);
        let mut slots = 0;
        for offset in (0..limit).map(|index| index * POINTER_BYTES) {
            if remaining_reads == 0 {
                break;
            }
            remaining_reads -= 1;
            let mut pointer = [0; POINTER_BYTES as usize];
            if read(base, base + lookup + offset, &mut pointer).count != pointer.len()
                || pointer == [0; POINTER_BYTES as usize]
            {
                break;
            }
            slots += 1;
        }
        if slots != 0 {
            let range = first_thunk..first_thunk + slots * POINTER_BYTES;
            if !ranges
                .iter()
                .any(|prior: &Range<u64>| prior.start < range.end && range.start < prior.end)
            {
                ranges.push(range);
                remaining -= slots;
            }
        }
        if remaining == 0 || remaining_reads == 0 {
            break;
        }
    }
    ranges.sort_unstable_by_key(|range| range.start);
    ranges
}

fn read_name(memory: &Memory<'_>, start: u64, end: u64) -> Option<String> {
    let mut bytes = Vec::new();
    for address in start..end.min(start.saturating_add(257)) {
        let [byte] = memory.read::<1>(address)?;
        if byte == 0 {
            return String::from_utf8(bytes)
                .ok()
                .filter(|name| clean_text(name));
        }
        bytes.push(byte);
    }
    None
}

fn directory(header: &[u8], image_size: u64, index: usize) -> Option<Range<u64>> {
    let u16_at = |offset: usize| {
        Some(u16::from_le_bytes(
            header
                .get(offset..offset.checked_add(2)?)?
                .try_into()
                .ok()?,
        ))
    };
    let u32_at = |offset: usize| {
        Some(u32::from_le_bytes(
            header
                .get(offset..offset.checked_add(4)?)?
                .try_into()
                .ok()?,
        ))
    };
    if header.get(..2)? != b"MZ" {
        return None;
    }
    let nt = u32_at(0x3c)? as usize;
    let optional = nt.checked_add(24)?;
    if optional > header.len()
        || header.get(nt..nt.checked_add(4)?)? != b"PE\0\0"
        || u16_at(optional)? != 0x20b
    {
        return None;
    }
    let declared = usize::from(u16_at(nt + 20)?);
    let relative = 112 + index * 8;
    if relative + 8 > declared
        || optional.checked_add(declared)? > header.len()
        || u64::from(u32_at(optional + 56)?) != image_size
        || u32_at(optional + 108)? as usize <= index
    {
        return None;
    }
    let rva = u64::from(u32_at(optional + relative)?);
    let size = u64::from(u32_at(optional + relative + 4)?);
    let end = rva + size;
    (rva != 0 && size != 0 && end <= image_size).then_some(rva..end)
}

fn capture_range(
    mappings: &mut Vec<Mapping>,
    payload: &mut Vec<u8>,
    image: u64,
    range: Range<u64>,
    read: &mut impl FnMut(u64, u64, &mut [u8]) -> ReadPage,
) -> bool {
    let mut address = range.start;
    let mut page = [0; PAGE as usize];
    while address < range.end {
        let mut end = range
            .end
            .min(address.saturating_add(PAGE - (address & (PAGE - 1))));
        let mut covered = false;
        for mapping in mappings.iter() {
            let stop = mapping.base_va + mapping.memory_size;
            if mapping.base_va <= address && address < stop {
                address = stop;
                covered = true;
                break;
            }
            if mapping.base_va > address {
                end = end.min(mapping.base_va);
            }
        }
        if covered {
            continue;
        }
        if mappings.len() == MAX_MAPPINGS {
            return false;
        }
        let requested = (end - address) as usize;
        let result = read(image, address, &mut page[..requested]);
        let got = if result.count <= requested {
            result.count
        } else {
            0
        };
        let backing = (got != 0).then_some(Backing {
            offset: payload.len() as u32,
            byte_len: got as u32,
        });
        payload.extend_from_slice(&page[..got]);
        mappings.push(Mapping {
            base_va: address,
            memory_size: end - address,
            readable: result.readable,
            writable: result.writable,
            executable: result.executable,
            payload: backing,
        });
        address = end;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        cancellation::Cancellation,
        recovered::{Snapshot, imports::Status},
    };

    const MAIN: u64 = 0x1800_0000;
    const MODULE: u64 = 0x3000_0000;
    const IMAGE_SIZE: usize = 0x4000;

    fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
        bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn image(index: usize, rva: u32, size: u32) -> Vec<u8> {
        let mut data = vec![0; IMAGE_SIZE];
        data[..2].copy_from_slice(b"MZ");
        write_u32(&mut data, 0x3c, 0x80);
        data[0x80..0x84].copy_from_slice(b"PE\0\0");
        data[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
        write_u32(&mut data, 0x98 + 56, IMAGE_SIZE as u32);
        write_u32(&mut data, 0x98 + 108, 16);
        write_u32(&mut data, 0x98 + 112 + index * 8, rva);
        write_u32(&mut data, 0x98 + 116 + index * 8, size);
        data
    }

    #[test]
    fn captures_corroborated_slots_and_keeps_unreadable_slots_explicit() {
        let mut main = image(12, 0x1ff8, 16);
        main[0x1000..0x1007].copy_from_slice(&[0xff, 0x15, 0xf2, 0x0f, 0, 0, 0xc3]);
        main[0x1ff8..0x2000].copy_from_slice(&(MODULE + 0x1000).to_le_bytes());
        let mut module = image(0, 0x2000, 0x200);
        for (offset, value) in [
            (12, 0x2060),
            (16, 1),
            (20, 1),
            (24, 1),
            (28, 0x2040),
            (32, 0x2044),
            (36, 0x2048),
            (0x40, 0x1000),
            (0x44, 0x2080),
        ] {
            write_u32(&mut module, 0x2000 + offset, value);
        }
        module[0x2060..0x206d].copy_from_slice(b"evidence.dll\0");
        module[0x2080..0x208e].copy_from_slice(b"KnownFunction\0");
        let images = [(MAIN, IMAGE_SIZE as u64), (MODULE, IMAGE_SIZE as u64)];
        let capture = super::super::encode_entry_region(
            MAIN + 0x1000..MAIN + 0x2000,
            MAIN + 0x1000,
            false,
            "fixture",
            &"a".repeat(64),
            |address, bytes| {
                let start = (address - MAIN) as usize;
                bytes.copy_from_slice(&main[start..start + bytes.len()]);
                bytes.len()
            },
            |mappings, payload| {
                collect(mappings, payload, MAIN, &images, |base, address, bytes| {
                    if address == MAIN + 0x2000 {
                        return ReadPage::default();
                    }
                    let start = (address - base) as usize;
                    let image = if base == MAIN { &main } else { &module };
                    bytes.copy_from_slice(&image[start..start + bytes.len()]);
                    ReadPage {
                        count: bytes.len(),
                        readable: true,
                        ..ReadPage::default()
                    }
                })
            },
        )
        .unwrap();
        assert_eq!(capture.payload_bytes, 0x1000);
        let snapshot = Snapshot::from_bytes(capture.artifact, Cancellation::NEVER).unwrap();
        let metadata = snapshot.metadata();
        assert_eq!(metadata.manifest.imports.coverage, Coverage::Partial);
        let [resolved, missing] = metadata.reconstructed_imports.as_slice() else {
            panic!("{metadata:?}")
        };
        assert_eq!(resolved.status, Status::ExactExport);
        assert_eq!(resolved.module.as_deref(), Some("evidence.dll"));
        assert_eq!(resolved.symbol.as_deref(), Some("KnownFunction"));
        assert!(!resolved.slot_source.is_empty());
        assert!(!resolved.export_entry_source.is_empty());
        assert!(!resolved.export_name_source.is_empty());
        assert_eq!(missing.status, Status::MissingSlotBytes);
        let view = snapshot
            .disassemble(MAIN + 0x1000, 8, false, Cancellation::NEVER)
            .unwrap();
        assert!(
            view.references
                .iter()
                .any(|edge| edge.source == MAIN + 0x1000
                    && matches!(
                        edge.detail,
                        Some(crate::references::ReferenceDetail::RecoveredImport { .. })
                    ))
        );
    }

    #[test]
    fn rejects_a_directory_outside_the_reported_image() {
        let data = image(12, 0x3ff8, 16);
        assert!(directory(&data[..0x1000], IMAGE_SIZE as u64, 12).is_none());
    }

    #[test]
    fn descriptor_slots_use_the_lookup_table_and_declared_first_thunk() {
        let mut main = image(1, 0x2100, 60);
        write_u32(&mut main, 0x2100, 0x2200);
        write_u32(&mut main, 0x2110, 0x2300);
        write_u32(&mut main, 0x2124, 0x2400);
        main[0x2200..0x2210].fill(1);
        main[0x2400..0x2408].fill(1);
        let ranges = descriptor_slots(
            MAIN,
            IMAGE_SIZE as u64,
            0x2100..0x213c,
            &mut |base, address, bytes| {
                assert_eq!(base, MAIN);
                let start = (address - base) as usize;
                bytes.copy_from_slice(&main[start..start + bytes.len()]);
                ReadPage {
                    count: bytes.len(),
                    ..ReadPage::default()
                }
            },
        );
        assert_eq!(ranges, [0x2300..0x2310, 0x2400..0x2408]);
    }
}
