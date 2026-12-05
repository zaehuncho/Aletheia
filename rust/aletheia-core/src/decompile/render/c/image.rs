//! Prove image data addresses and reads within file-backed read-only data.

mod cursor;

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::graph::{ImageArgument, ImageCallFacts};
use crate::ir::calls::{MappedCopy, proven_constant};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::{
    Address, AddressWidth, Alu, Extend, Function, Gpr, Location, Operation, Register as IrRegister,
    RegisterPart, Source, Value, Width, liveness, selfcheck::prove_relocation_independent_ranges,
};
use crate::pe::{PeInfo, loader_owned_pointer_range, metadata::has_stable_code, rva_range};
use iced_x86::{Decoder, DecoderOptions, Mnemonic, Register};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Clone, Copy)]
pub(crate) struct Image<'a>(pub &'a [u8], pub &'a PeInfo);

#[derive(Clone, Copy)]
struct ImageRead {
    at: usize,
    address: Address,
    width: Width,
    base: u64,
}

impl ImageRead {
    fn span(self, index: (u64, u64)) -> Option<(u64, usize)> {
        byte_range(self.address, self.width, self.base, index)
    }
}

impl<'a> Image<'a> {
    /// Prove a full-width RIP-relative LEA into one mapped data section.
    /// An absolute immediate with the same bits is a different operation.
    pub(super) fn pc_relative_data_rva(self, source: Source, address: Address) -> Option<u32> {
        let Self(_, pe) = self;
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
        let instruction = self.decode_source(source)?;
        (instruction.mnemonic() == Mnemonic::Lea
            && instruction.op0_register().size() == 8
            && instruction.memory_base() == Register::RIP
            && instruction.ip_rel_memory_address() == address.displacement)
            .then_some(rva)
    }

    fn decode_source(self, source: Source) -> Option<iced_x86::Instruction> {
        let Self(bytes, pe) = self;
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
        (!instruction.is_invalid() && instruction.len() == size).then_some(instruction)
    }

    /// Prove the native memory operand refers to one exact mapped data span.
    /// Writes must also avoid the loader's pointer slots.
    pub(super) fn pc_relative_access_rva(
        self,
        source: Source,
        address: Address,
        bytes: u32,
        writes: bool,
        loader_slots: &mut Option<Option<Range<u64>>>,
    ) -> Option<u32> {
        if address.width != AddressWidth::W64 || address.base.is_some() || address.index.is_some() {
            return None;
        }
        let machine = self.decode_source(source)?;
        if machine.memory_base() != Register::RIP
            || machine.ip_rel_memory_address() != address.displacement
            || !matches!(machine.memory_segment(), Register::DS | Register::SS)
            || machine.memory_size().size() != bytes as usize
            || !self.mapped_data_access(address.displacement, bytes, writes)
        {
            return None;
        }
        let rva = address.displacement.checked_sub(self.1.image_base)?;
        if writes {
            let slots = loader_slots
                .get_or_insert_with(|| loader_owned_pointer_range(self.0, self.1))
                .as_ref()?;
            if !slots.is_empty() && rva < slots.end && slots.start < rva + u64::from(bytes) {
                return None;
            }
        }
        u32::try_from(rva).ok()
    }

    /// Image accesses that a local callee can perform without observing or
    /// changing the caller's frame. The C hooks execute the original access.
    pub(crate) fn call_accesses(
        self,
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeMap<u64, (Address, Width)>, Cancelled> {
        let mut proved = BTreeMap::new();
        let mut derived_reads = Vec::new();
        let mut loader_slots = None;
        let has_image_base = function.instructions.iter().any(|instruction| {
            matches!(instruction.operation, Operation::Address { address, .. }
                if self.pc_relative_data_rva(instruction.source, address).is_some())
        });
        for (at, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            let effects = liveness::effects(&instruction.operation);
            let Some((address, width)) = super::stack::memory_operand(&instruction.operation, None)
            else {
                continue;
            };
            if address.width != AddressWidth::W64
                || (!effects.reads_memory && !effects.writes_memory)
            {
                continue;
            }
            if address.base.is_none() && address.index.is_none() {
                if self
                    .pc_relative_access_rva(
                        instruction.source,
                        address,
                        width.bits() / 8,
                        effects.writes_memory,
                        &mut loader_slots,
                    )
                    .is_some()
                {
                    proved.insert(instruction.source.va, (address, width));
                }
            } else if has_image_base
                && effects.reads_memory
                && !effects.writes_memory
                && (address.base.is_some() || address.scale == 1 && address.index.is_some())
            {
                derived_reads.push((at, address, width));
            }
        }
        if !proved.is_empty() && !has_stable_code(self.0, self.1, cancel)? {
            return Ok(BTreeMap::new());
        }
        if !derived_reads.is_empty() {
            let reads =
                self.prove_reads(function, derived_reads.iter().copied().map(Some), cancel)?;
            for (at, address, width) in derived_reads {
                if reads.contains(&at) {
                    proved.insert(function.instructions[at].source.va, (address, width));
                }
            }
        }
        Ok(proved)
    }

    pub(crate) fn call_facts(
        self,
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<ImageCallFacts, Cancelled> {
        let may_write_entry_memory = function.instructions.iter().any(|instruction| {
            matches!(instruction.operation, Operation::Call { .. })
                || liveness::effects(&instruction.operation).writes_memory
                    && super::stack::memory_operand(&instruction.operation, None)
                        .is_some_and(|(address, _)| address.base != Some(Gpr::Rsp))
        });
        let code_is_read_only = may_write_entry_memory && self.has_read_only_code(cancel)?;
        Ok(ImageCallFacts {
            accesses: self.call_accesses(function, cancel)?,
            arguments: self.argument_extents(function, cancel)?,
            code_is_read_only,
            ..Default::default()
        })
    }

    pub(super) fn has_read_only_code(self, cancel: Cancellation<'_>) -> Result<bool, Cancelled> {
        Ok(self
            .1
            .sections
            .iter()
            .filter(|section| section.executable)
            .all(|section| {
                let extent = u64::from(section.vsize.max(section.raw_size));
                let start = u64::from(section.vaddr);
                extent == 0 || !crate::pe::has_writable_image_page(self.1, start, start + extent)
            })
            && has_stable_code(self.0, self.1, cancel)?)
    }

    /// Prove ranges for calls that the consumer has bound to the CRT copy contract.
    /// An unresolved source must still be proved separately by the consumer.
    pub(crate) fn mapped_copies(
        self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        calls: impl Iterator<Item = usize>,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeMap<usize, MappedCopy>, Cancelled> {
        let mut sites = BTreeMap::new();
        if layout.overlapping {
            return Ok(sites);
        }
        for at in calls {
            cancel.check()?;
            let Some((count, _)) = proven_constant(
                layout,
                ssa,
                at,
                IrRegister {
                    parent: Gpr::R8,
                    part: RegisterPart::Full64,
                },
            ) else {
                continue;
            };
            let Ok(bytes) = u32::try_from(count) else {
                continue;
            };
            if bytes == 0 {
                continue;
            }
            let Some(destination) = self.image_register(layout, ssa, at, Gpr::Rcx) else {
                continue;
            };
            let source = self.image_register(layout, ssa, at, Gpr::Rdx);
            if self.mapped_data_access(destination, bytes, true)
                && source.is_none_or(|va| self.mapped_data_access(va, bytes, false))
            {
                sites.insert(
                    at,
                    MappedCopy {
                        destination,
                        source,
                        bytes,
                    },
                );
            }
        }
        if !sites.is_empty() {
            let Some(slots) = loader_owned_pointer_range(self.0, self.1) else {
                return Ok(BTreeMap::new());
            };
            if !has_stable_code(self.0, self.1, cancel)? {
                return Ok(BTreeMap::new());
            }
            if !slots.is_empty() {
                sites.retain(|_, site| {
                    let rva = site.destination - self.1.image_base;
                    rva >= slots.end || rva + u64::from(site.bytes) <= slots.start
                });
            }
        }
        Ok(sites)
    }

    fn image_register(
        self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        at: usize,
        register: Gpr,
    ) -> Option<u64> {
        let definition = reaching_write(layout, ssa, at, register)?;
        let instruction = &layout.function.instructions[definition];
        let Operation::Address {
            destination,
            address,
        } = instruction.operation
        else {
            return None;
        };
        if destination.parent != register || destination.part != RegisterPart::Full64 {
            return None;
        }
        self.pc_relative_data_rva(instruction.source, address)?;
        Some(address.displacement)
    }

    fn mapped_data_access(self, address: u64, bytes: u32, writes: bool) -> bool {
        let Self(_, pe) = self;
        let Some(rva) = address.checked_sub(pe.image_base) else {
            return false;
        };
        let Some(end) = rva.checked_add(u64::from(bytes)) else {
            return false;
        };
        if rva < u64::from(pe.size_of_headers) || end > u64::from(pe.size_of_image) {
            return false;
        }
        let mut sections = pe.sections.iter().filter(|section| {
            let start = u64::from(section.vaddr);
            let extent = u64::from(section.vsize.max(section.raw_size));
            extent != 0 && start < end && rva < start + extent
        });
        let Some(section) = sections.next() else {
            return false;
        };
        let start = u64::from(section.vaddr);
        let mapped = if section.vsize == 0 {
            section.raw_size
        } else {
            section.vsize
        };
        sections.next().is_none()
            && section.readable
            && !section.executable
            && (!writes || section.writable)
            && start <= rva
            && end <= start + u64::from(mapped)
    }

    /// Find full-width local-call operands derived from relocatable image data.
    fn argument_extents(
        self,
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeMap<(u64, usize), ImageArgument>, Cancelled> {
        let mut result = BTreeMap::new();
        if !function.instructions.iter().any(|instruction| {
            matches!(
                instruction.operation, Operation::Address { address, .. }
                    if address.base.is_none() && address.index.is_none()
            )
        }) || !function
            .instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::Call { .. }))
        {
            return Ok(result);
        }
        let layout = Layout::new(function, cancel)?;
        if layout.overlapping {
            return Ok(result);
        }
        let ssa = Ssa::build_with_opaque_calls(&layout, cancel)?;
        let mut loader = None;
        for (at, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            if !matches!(instruction.operation, Operation::Call { .. }) {
                continue;
            }
            for register in super::calls::ARGUMENT_REGISTERS {
                let Some(address) = self.argument_address(&layout, &ssa, at, register, 16) else {
                    continue;
                };
                let Some((rva, end, writable)) = self.mapped_remaining(address) else {
                    continue;
                };
                let slots =
                    loader.get_or_insert_with(|| loader_owned_pointer_range(self.0, self.1));
                let write_end = if !writable {
                    rva
                } else if let Some(slots) = slots {
                    if slots.is_empty() || rva >= slots.end {
                        end
                    } else {
                        end.min(slots.start).max(rva)
                    }
                } else {
                    rva
                };
                result.insert(
                    (instruction.source.va, register as usize),
                    ImageArgument {
                        readable: (end - rva) as u32,
                        writable: (write_end - rva) as u32,
                    },
                );
            }
        }
        if !result.is_empty() && !has_stable_code(self.0, self.1, cancel)? {
            result.clear();
        }
        Ok(result)
    }

    fn argument_address(
        self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        at: usize,
        register: Gpr,
        remaining: u8,
    ) -> Option<u64> {
        let remaining = remaining.checked_sub(1)?;
        let definition = reaching_write(layout, ssa, at, register)?;
        let instruction = &layout.function.instructions[definition];
        let full = IrRegister {
            parent: register,
            part: RegisterPart::Full64,
        };
        match instruction.operation {
            Operation::Address {
                destination,
                address,
            } if destination == full => {
                self.pc_relative_data_rva(instruction.source, address)?;
                Some(address.displacement)
            }
            Operation::Move {
                destination:
                    Location::Register {
                        register: destination,
                    },
                source:
                    Value::Read {
                        location: Location::Register { register: source },
                    },
                extend: Extend::None,
            } if destination == full && source.part == RegisterPart::Full64 => {
                self.argument_address(layout, ssa, definition, source.parent, remaining)
            }
            Operation::Update {
                destination:
                    Location::Register {
                        register: destination,
                    },
                source:
                    Value::Immediate {
                        width: Width::W64,
                        bits,
                    },
                operator,
                ..
            } if destination == full => {
                let delta = match operator {
                    Alu::Add => bits as i64,
                    Alu::Subtract => (bits as i64).checked_neg()?,
                    _ => return None,
                };
                self.argument_address(layout, ssa, definition, register, remaining)?
                    .checked_add_signed(delta)
            }
            _ => None,
        }
    }

    /// The remaining mapped range from an address, ending at the next
    /// competing section, the section's mapped end, or the image boundary.
    fn mapped_remaining(self, address: u64) -> Option<(u64, u64, bool)> {
        if !self.mapped_data_access(address, 1, false) {
            return None;
        }
        let pe = self.1;
        let rva = u32::try_from(address.checked_sub(pe.image_base)?).ok()?;
        let section = pe
            .sections
            .iter()
            .find(|section| section.contains_rva(rva))?;
        let extent = if section.vsize == 0 {
            section.raw_size
        } else {
            section.vsize
        };
        let end = (u64::from(section.vaddr) + u64::from(extent)).min(u64::from(pe.size_of_image));
        let end = pe
            .sections
            .iter()
            .filter(|other| other.vaddr > rva && other.vsize.max(other.raw_size) != 0)
            .fold(end, |end, other| end.min(u64::from(other.vaddr)));
        Some((u64::from(rva), end, section.writable))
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
        let available = available.min(backed.len());
        let start = u64::from(rva);
        (!crate::pe::has_writable_image_page(pe, start, start + available as u64))
            .then_some(&backed[..available])
    }

    pub(super) fn prove_reads(
        self,
        function: &Function,
        reads: impl Iterator<Item = Option<(usize, Address, Width)>>,
        cancel: Cancellation<'_>,
    ) -> Result<BTreeSet<usize>, Cancelled> {
        const MAX_READS: usize = 256;
        let layout = Layout::new(function, cancel)?;
        if layout.overlapping {
            return Ok(BTreeSet::new());
        }
        let ssa = Ssa::build_with_opaque_calls(&layout, cancel)?;
        let image_base = |at, register| {
            let definition = reaching_write(&layout, &ssa, at, register)?;
            let instruction = &function.instructions[definition];
            let Operation::Address {
                destination,
                address: lea,
            } = instruction.operation
            else {
                return None;
            };
            if destination.parent != register || destination.part != RegisterPart::Full64 {
                return None;
            }
            self.pc_relative_data_rva(instruction.source, lea)?;
            Some(lea.displacement)
        };
        let mut candidates = Vec::new();
        let mut registers = Vec::new();
        for read in reads {
            cancel.check()?;
            let Some((at, mut address, width)) = read else {
                continue;
            };
            if candidates.len() == MAX_READS {
                break;
            }
            if address.width != AddressWidth::W64 || !matches!(address.scale, 1 | 2 | 4 | 8) {
                continue;
            }
            let base = address.base.and_then(|register| image_base(at, register));
            // The encoded roles are interchangeable for the proof when both
            // registers have coefficient one. The caller keeps the machine operand.
            let base = base.or_else(|| {
                if address.scale != 1 {
                    return None;
                }
                let base = image_base(at, address.index?)?;
                std::mem::swap(&mut address.base, &mut address.index);
                Some(base)
            });
            let Some(base) = base else {
                continue;
            };
            registers.extend(address.index.map(|index| (at, index)));
            candidates.push(ImageRead {
                at,
                address,
                width,
                base,
            });
        }
        if candidates.is_empty() || !has_stable_code(self.0, self.1, cancel)? {
            return Ok(BTreeSet::new());
        }
        let ranges = if registers.is_empty() {
            Vec::new()
        } else {
            prove_relocation_independent_ranges(function, &registers, cancel)?
        };
        let mut ranges = ranges.into_iter();
        let mut proved = BTreeSet::new();
        let mut seeds = Vec::new();
        for &read in &candidates {
            cancel.check()?;
            let index = if read.address.index.is_some() {
                ranges.next().flatten()
            } else {
                Some((0, 0))
            };
            let Some(index) = index else {
                continue;
            };
            let Some((start, size)) = read.span(index) else {
                continue;
            };
            if self
                .read_only_bytes(start)
                .is_some_and(|bytes| size <= bytes.len())
            {
                proved.insert(read.at);
                if let Some(selector) = read.address.index {
                    seeds.push(cursor::Seed {
                        read,
                        selector,
                        range: index,
                    });
                }
            }
        }
        if proved.len() < candidates.len() {
            cursor::prove(self, &layout, &candidates, &seeds, &mut proved, cancel)?;
        }
        Ok(proved)
    }
}

/// Loops and joins can introduce phis even for an invariant register. Every
/// reachable input must ultimately name one write, with no entry-value path.
fn reaching_write(layout: &Layout<'_>, ssa: &Ssa, at: usize, register: Gpr) -> Option<usize> {
    let initial = ssa.register(at, register)?;
    if let Definition::Write(write) = initial {
        return Some(write);
    }
    const MAX_INPUTS: usize = 64;
    let mut remaining = MAX_INPUTS;
    let entry = layout.index(layout.function.entry_va)?;
    let mut pending = vec![initial];
    let mut visited = BTreeSet::new();
    let mut write = None;
    while let Some(definition) = pending.pop() {
        match definition {
            Definition::Entry => return None,
            Definition::Write(at) => {
                if write.replace(at).is_some_and(|previous| previous != at) {
                    return None;
                }
            }
            Definition::Phi(at) if visited.insert(at) => {
                if at == entry {
                    return None;
                }
                let inputs = &layout.predecessors[at];
                remaining = remaining.checked_sub(inputs.len())?;
                pending.extend(
                    inputs
                        .iter()
                        .filter_map(|&at| ssa.register_after(at, register)),
                );
            }
            Definition::Phi(_) => {}
        }
    }
    write
}

fn byte_range(
    address: Address,
    width: Width,
    base: u64,
    (index_min, index_max): (u64, u64),
) -> Option<(u64, usize)> {
    const MODULUS: i128 = 1 << 64;
    let displacement = i128::from(address.displacement as i64);
    let scale = i128::from(address.scale);
    let base = displacement + i128::from(base);
    let low = base + scale * i128::from(index_min);
    let high = base + scale * i128::from(index_max);
    if low.div_euclid(MODULUS) != high.div_euclid(MODULUS) {
        return None;
    }
    let start = low.rem_euclid(MODULUS) as u64;
    let size = u64::try_from(high - low + i128::from(width.bits() / 8)).ok()?;
    start.checked_add(size)?;
    Some((start, usize::try_from(size).ok()?))
}
