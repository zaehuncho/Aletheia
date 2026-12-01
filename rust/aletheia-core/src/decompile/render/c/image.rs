//! Prove image data addresses and reads within file-backed read-only data.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{Address, AddressWidth, Function, Source, Width, selfcheck::prove_index_ranges};
use crate::pe::{PeInfo, rva_range};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};
use std::collections::BTreeSet;

#[derive(Clone, Copy)]
pub(in crate::decompile) struct Image<'a>(pub &'a [u8], pub &'a PeInfo);

impl<'a> Image<'a> {
    /// Prove a full-width RIP-relative LEA into one mapped data section.
    /// An absolute immediate with the same bits is a different operation.
    pub(super) fn pc_relative_data_rva(self, source: Source, address: Address) -> Option<u32> {
        let Self(bytes, pe) = self;
        if address.width != AddressWidth::W64 || address.base.is_some() || address.index.is_some() {
            return None;
        }
        let rva = u32::try_from(address.displacement.checked_sub(pe.image_base)?).ok()?;
        if rva < pe.size_of_headers || rva >= pe.size_of_image {
            return None;
        }
        let mut data_sections = pe
            .sections
            .iter()
            .filter(|section| section.contains_rva(rva));
        let data = data_sections.next()?;
        let virtual_size = if data.vsize == 0 {
            data.raw_size
        } else {
            data.vsize
        };
        if data_sections.next().is_some()
            || !data.readable
            || data.executable
            || rva - data.vaddr >= virtual_size
        {
            return None;
        }
        let instruction_rva = source.rva?;
        let size = source.byte_len as usize;
        if !(1..=15).contains(&size)
            || pe.image_base.checked_add(u64::from(instruction_rva))? != source.va
        {
            return None;
        }
        let end = instruction_rva.checked_add(source.byte_len)?;
        let mut code_sections = pe.sections.iter().filter(|section| {
            let extent = section.vsize.max(section.raw_size);
            extent != 0
                && section.vaddr < end
                && u64::from(section.vaddr) + u64::from(extent) > u64::from(instruction_rva)
        });
        let code = code_sections.next()?;
        if code_sections.next().is_some() || !code.executable || code.writable {
            return None;
        }
        let (start, _) = rva_range(
            std::slice::from_ref(code),
            0,
            instruction_rva,
            size,
            bytes.len(),
        )?;
        let instruction = Decoder::with_ip(
            64,
            &bytes[start..start + size],
            source.va,
            DecoderOptions::NONE,
        )
        .decode();
        (instruction.mnemonic() == Mnemonic::Lea
            && instruction.len() == size
            && instruction.op0_register().size() == 8
            && instruction.memory_base() == Register::RIP
            && instruction.ip_rel_memory_address() == address.displacement)
            .then_some(rva)
    }

    pub(super) fn read_only_bytes(self, va: u64) -> Option<&'a [u8]> {
        let Self(bytes, pe) = self;
        let rva = u32::try_from(va.checked_sub(pe.image_base)?).ok()?;
        if rva < pe.size_of_headers || rva >= pe.size_of_image {
            return None;
        }
        let mut sections = pe
            .sections
            .iter()
            .filter(|section| section.contains_rva(rva));
        let section = sections.next()?;
        if sections.next().is_some()
            || !section.readable
            || section.writable
            || section.executable
            || section.raw_ptr == 0
        {
            return None;
        }
        let offset = rva - section.vaddr;
        let mapped = if section.vsize == 0 {
            section.raw_size
        } else {
            section.vsize.min(section.raw_size)
        };
        let unambiguous_end = pe.sections.iter().fold(pe.size_of_image, |end, other| {
            if other.vaddr > rva {
                end.min(other.vaddr)
            } else {
                end
            }
        });
        let available = mapped.checked_sub(offset)?.min(unambiguous_end - rva) as usize;
        let start = (section.raw_ptr as usize).checked_add(offset as usize)?;
        let backed = bytes.get(start..)?;
        Some(&backed[..available.min(backed.len())])
    }

    pub(super) fn prove_reads(
        self,
        function: &Function,
        reads: impl Iterator<Item = Option<(usize, Address, Width)>>,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeSet<usize>, Cancelled> {
        const MAX_READS: usize = 256;
        let mut candidates = Vec::new();
        let mut registers = Vec::new();
        for read in reads {
            cancel.check()?;
            let Some((at, address, width)) = read else {
                continue;
            };
            if candidates.len() == MAX_READS {
                break;
            }
            if address.width != AddressWidth::W64 || !matches!(address.scale, 1 | 2 | 4 | 8) {
                continue;
            }
            registers.extend(
                address
                    .base
                    .into_iter()
                    .chain(address.index)
                    .map(|register| (at, register)),
            );
            candidates.push((at, address, width));
        }
        let ranges = if registers.is_empty() {
            Vec::new()
        } else {
            prove_index_ranges(function, &registers, cancel)?
        };
        let mut ranges = ranges.into_iter();
        let mut proved = BTreeSet::new();
        for (at, address, width) in candidates {
            cancel.check()?;
            let base = if address.base.is_some() {
                ranges.next().flatten()
            } else {
                Some((0, 0))
            };
            let index = if address.index.is_some() {
                ranges.next().flatten()
            } else {
                Some((0, 0))
            };
            let (Some(base), Some(index)) = (base, index) else {
                continue;
            };
            let Some((start, size)) = byte_range(address, width, base, index) else {
                continue;
            };
            if self
                .read_only_bytes(start)
                .is_some_and(|bytes| size <= bytes.len())
            {
                proved.insert(at);
            }
        }
        Ok(proved)
    }
}

fn byte_range(
    address: Address,
    width: Width,
    (base_min, base_max): (u64, u64),
    (index_min, index_max): (u64, u64),
) -> Option<(u64, usize)> {
    const MODULUS: i128 = 1 << 64;
    let displacement = i128::from(address.displacement as i64);
    let scale = i128::from(address.scale);
    let low = displacement + i128::from(base_min) + scale * i128::from(index_min);
    let high = displacement + i128::from(base_max) + scale * i128::from(index_max);
    if low.div_euclid(MODULUS) != high.div_euclid(MODULUS) {
        return None;
    }
    let start = low.rem_euclid(MODULUS) as u64;
    let size = u64::try_from(high - low + i128::from(width.bits() / 8)).ok()?;
    start.checked_add(size)?;
    Some((start, usize::try_from(size).ok()?))
}
