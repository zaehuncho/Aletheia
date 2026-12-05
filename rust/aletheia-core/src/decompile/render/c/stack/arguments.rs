//! Bind address-only uses of a Win64 frame to closed local calls.

use super::{
    StackEvidence,
    calls::{ARGUMENT_REGISTERS, Argument, Call, Calls, HOME_BYTES},
    register_home_span, stack_offset,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::{ByteFill, ValueOrigin, proven_constant, value_origin};
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{AccessKind, StackRegion, StackSlot, VOLATILE_REGS};
use crate::ir::liveness::{self, Liveness};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, Register, RegisterPart, Target, Value,
    Width,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Default)]
pub(super) struct PrivateArguments {
    sites: BTreeMap<u64, BTreeMap<usize, Object>>,
    definitions: BTreeSet<u64>,
    scalar_copies: BTreeMap<u64, ScalarCopy>,
}

pub(super) struct Object {
    pub(super) span: Range<i64>,
    pub(super) definitions: Vec<u64>,
    pub(super) terminator: Option<Width>,
    pub(super) writes_before_read: bool,
    pub(super) fill: Option<ByteFill>,
    pub(super) tagged: bool,
}

pub(super) struct ScalarCopy {
    pub(super) position: usize,
    pub(super) offset: i64,
    pub(super) width: Width,
    pub(super) definitions: Vec<u64>,
}

impl PrivateArguments {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        stack: &StackEvidence<'_>,
        calls: &Calls,
        live: &Liveness,
        frame_pointer: Option<Gpr>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut out = Self::default();
        let mut zero_stores = None;
        let states = stack.states;
        let frame_limit = stack.frame_limit();
        for (va, call) in calls.sites() {
            cancel.check()?;
            if call.copies_memory()
                && let Some(at) = layout.index(va)
                && let Some(copy) =
                    scalar_copy(layout, ssa, stack, call, (at, live, frame_pointer), cancel)?
            {
                out.definitions.extend(copy.definitions.iter().copied());
                out.scalar_copies.insert(va, copy);
            }
            let Some(memory) = call.pointer_memory else {
                continue;
            };
            let Some(at) = layout.index(va) else { continue };
            let Some(rsp) = states[at]
                .rsp
                .filter(|rsp| (-frame_limit..=0).contains(rsp))
            else {
                continue;
            };
            for (position, argument) in call.arguments.iter().enumerate() {
                let Argument::Pointer {
                    register,
                    minimum_size,
                    relocatable_size,
                    nul_terminated_unit,
                    writes_before_read,
                    ..
                } = *argument
                else {
                    continue;
                };
                let fill = call.byte_fill.filter(|_| {
                    position == 0
                        && call.returns_with_abi_frame(layout, states, at)
                        && !live.live_out(at).contains_gpr(Gpr::Rax)
                });
                let tagged = call.tagged_output.as_ref().is_some_and(|output| {
                    usize::from(output.position) == position + 1
                        && call.returns_with_abi_frame(layout, states, at)
                        && matches!(
                            layout.function.instructions[at].operation,
                            Operation::Call {
                                target: Target::Direct { .. },
                                ..
                            }
                        )
                });
                let relocatable_size = fill
                    .map(|fill| u32::from(fill.count))
                    .or(relocatable_size)
                    .or(tagged.then_some(minimum_size));
                if fill.is_some() && nul_terminated_unit.is_some() {
                    continue;
                }
                if (relocatable_size.is_none() && nul_terminated_unit.is_none())
                    || (memory.writes && !writes_before_read && !tagged)
                {
                    continue;
                }
                let Some(setup) = prove_setup(
                    layout,
                    ssa,
                    live,
                    (at, register),
                    frame_pointer,
                    tagged,
                    cancel,
                )?
                else {
                    continue;
                };
                let definition = setup.instructions[0];
                let address = setup.address;
                if states[definition].rsp != Some(rsp) {
                    continue;
                }
                let base = match address.base {
                    Some(Gpr::Rsp) => Some(rsp),
                    Some(base) if Some(base) == frame_pointer => states[definition].frame_base,
                    _ => None,
                };
                let Some(start) =
                    base.and_then(|base| base.checked_add(address.displacement as i64))
                else {
                    continue;
                };
                if start < rsp + call.reserved_bytes() {
                    continue;
                }
                let end = if let Some(unit) = nul_terminated_unit {
                    if zero_stores.is_none() {
                        zero_stores = Some(static_writes(layout, ssa, stack.slots, cancel)?);
                    }
                    candidate_end(
                        start,
                        unit,
                        zero_stores.as_deref().unwrap_or_default(),
                        cancel,
                    )?
                } else {
                    relocatable_size.and_then(|bytes| start.checked_add(i64::from(bytes)))
                };
                let Some(end) = end.filter(|&end| start < end) else {
                    continue;
                };
                // A returning call has its own home space. A tail transfer
                // inherits ours and could access the original bytes directly.
                if end > 0
                    && (call.tail
                        || memory.writes
                        || nul_terminated_unit.is_some()
                        || !register_home_span(start, end))
                {
                    continue;
                }
                let definitions: Vec<_> = setup
                    .instructions
                    .into_iter()
                    .map(|index| layout.va(index))
                    .collect();
                out.definitions.extend(definitions.iter().copied());
                out.sites.entry(va).or_default().insert(
                    position,
                    Object {
                        span: start..end,
                        definitions,
                        terminator: nul_terminated_unit,
                        writes_before_read: writes_before_read || tagged,
                        fill,
                        tagged,
                    },
                );
            }
        }
        Ok(out)
    }

    pub(super) fn at(&self, call: u64, position: usize) -> Option<&Object> {
        self.sites.get(&call)?.get(&position)
    }

    pub(super) fn fill(&self, call: u64) -> Option<&Object> {
        self.at(call, 0).filter(|object| object.fill.is_some())
    }

    pub(super) fn defines(&self, va: u64) -> bool {
        self.definitions.contains(&va)
    }

    pub(super) fn tagged_definition(&self, va: u64) -> bool {
        self.tagged_object(va).is_some()
    }

    pub(super) fn tagged_object(&self, va: u64) -> Option<&Object> {
        self.objects().find_map(|(_, object)| {
            (object.tagged && object.definitions.contains(&va)).then_some(object)
        })
    }

    pub(super) fn objects(&self) -> impl Iterator<Item = (u64, &Object)> + '_ {
        self.sites
            .iter()
            .flat_map(|(&call, objects)| objects.values().map(move |object| (call, object)))
    }

    pub(super) fn scalar_copy(&self, call: u64) -> Option<&ScalarCopy> {
        self.scalar_copies.get(&call)
    }

    pub(super) fn copy_sources(&self) -> impl Iterator<Item = &ScalarCopy> {
        self.scalar_copies
            .values()
            .filter(|copy| copy.position == 1)
    }
}

fn scalar_copy(
    layout: &Layout<'_>,
    ssa: &Ssa,
    stack: &StackEvidence<'_>,
    call: &Call,
    (at, live, frame_pointer): (usize, &Liveness, Option<Gpr>),
    cancel: Cancellation<'_>,
) -> Result<Option<ScalarCopy>, Cancelled> {
    let [
        Argument::Register(dst),
        Argument::Register(src),
        Argument::Register(count),
    ] = call.arguments.as_slice()
    else {
        return Ok(None);
    };
    if call.tail
        || [dst, src, count]
            .into_iter()
            .any(|arg| arg.part != RegisterPart::Full64)
    {
        return Ok(None);
    }
    let Some((length, _)) = proven_constant(layout, ssa, at, *count) else {
        return Ok(None);
    };
    let width = match length {
        1 => Width::W8,
        2 => Width::W16,
        4 => Width::W32,
        8 => Width::W64,
        _ => return Ok(None),
    };
    let Some(rsp) = stack.states[at]
        .rsp
        .filter(|rsp| (-stack.frame_limit()..=0).contains(rsp))
    else {
        return Ok(None);
    };
    for (position, private, external) in [(1, *src, *dst), (0, *dst, *src)] {
        // A copy returns its destination. Relocating a destination is
        // valid only if no part of the resulting pointer is observed.
        if position == 0 && live.live_out(at).contains_gpr(Gpr::Rax) {
            continue;
        }
        let Some(setup) = prove_setup(
            layout,
            ssa,
            live,
            (at, private),
            frame_pointer,
            false,
            cancel,
        )?
        else {
            continue;
        };
        let definition = stack.states[setup.instructions[0]];
        let Some(offset) = stack_offset(setup.address, frame_pointer, definition) else {
            continue;
        };
        if definition.rsp != Some(rsp)
            || offset < rsp + call.reserved_bytes()
            || private_scalar(stack.slots, offset, width).is_none()
            || !external_pointer(layout, ssa, stack, frame_pointer, at, external)
        {
            continue;
        }
        return Ok(Some(ScalarCopy {
            position,
            offset,
            width,
            definitions: setup
                .instructions
                .into_iter()
                .map(|at| layout.va(at))
                .collect(),
        }));
    }
    Ok(None)
}

fn private_scalar(slots: &[StackSlot], offset: i64, width: Width) -> Option<&StackSlot> {
    let end = offset.checked_add(i64::from(width.bits() / 8))?;
    slots.iter().find(|slot| {
        slot.entry_offset == offset
            && slot.width == Some(width)
            && match slot.region {
                StackRegion::Local => end <= 0,
                StackRegion::RegisterHome { .. } => offset >= 8 && end <= HOME_BYTES + 8,
                _ => false,
            }
    })
}

fn external_pointer(
    layout: &Layout<'_>,
    ssa: &Ssa,
    stack: &StackEvidence<'_>,
    frame_pointer: Option<Gpr>,
    at: usize,
    register: Register,
) -> bool {
    let entry_pointer = |at, register: Register| {
        let origin = value_origin(layout, ssa, at, register);
        let input = match origin {
            ValueOrigin::Forwarded => register,
            ValueOrigin::ForwardedRegister { input, .. } => input,
            _ => return false,
        };
        input.part == RegisterPart::Full64 && ARGUMENT_REGISTERS.contains(&input.parent)
    };
    if entry_pointer(at, register) {
        return true;
    }
    let Some(Definition::Write(load)) = ssa.register(at, register.parent) else {
        return false;
    };
    let Operation::Move {
        destination: Location::Register { register: written },
        source:
            Value::Read {
                location:
                    Location::Memory {
                        address,
                        width: Width::W64,
                    },
            },
        extend: Extend::None,
    } = layout.function.instructions[load].operation
    else {
        return false;
    };
    let Some(offset) = stack_offset(address, frame_pointer, stack.states[load]) else {
        return false;
    };
    let Some(slot) = private_scalar(stack.slots, offset, Width::W64) else {
        return false;
    };
    if written != register
        || !slot
            .accesses
            .iter()
            .any(|access| access.source.va == layout.va(load) && access.kind == AccessKind::Read)
    {
        return false;
    }
    // Stack initialization checks the reaching stores and call clobbers on
    // every path. Require every possible store to carry an entry pointer.
    slot.accesses.iter().all(|access| {
        if access.kind == AccessKind::Read {
            return true;
        }
        access.kind == AccessKind::Write
            && layout.index(access.source.va).is_some_and(|store| {
                matches!(layout.function.instructions[store].operation, Operation::Move {
                    destination: Location::Memory { width: Width::W64, .. },
                    source: Value::Read { location: Location::Register { register } },
                    extend: Extend::None,
                } if register.part == RegisterPart::Full64 && entry_pointer(store, register))
            })
    })
}

struct Setup {
    address: Address,
    instructions: Vec<usize>,
}

fn prove_setup(
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
    (call, mut register): (usize, Register),
    frame_pointer: Option<Gpr>,
    tagged: bool,
    cancel: Cancellation<'_>,
) -> Result<Option<Setup>, Cancelled> {
    const MAX_COPIES: usize = 16;
    let mut consumer = call;
    let mut copies = Vec::new();
    let (root, address) = loop {
        cancel.check()?;
        // Folding setup must not hide changes to a saved register or the frame.
        if register.part != RegisterPart::Full64
            || register.parent == Gpr::Rsp
            || Some(register.parent) == frame_pointer
            || !tagged && !VOLATILE_REGS.contains(&register.parent)
        {
            return Ok(None);
        }
        let Some(Definition::Write(definition)) = ssa.register(consumer, register.parent) else {
            return Ok(None);
        };
        if !layout.straight(definition, consumer) {
            return Ok(None);
        }
        match layout.function.instructions[definition].operation {
            Operation::Address {
                destination,
                address,
            } if destination == register
                && address.width == AddressWidth::W64
                && address.index.is_none() =>
            {
                break (definition, address);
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
            } if destination == register
                && copies.len() < MAX_COPIES
                && (tagged && !VOLATILE_REGS.contains(&source.parent)
                    || !live.live_out(definition).contains_gpr(source.parent)) =>
            {
                // A tagged result can reuse a saved address for proved
                // memory operands. Other setups consume the source here.
                copies.push((definition, register));
                register = source;
                consumer = definition;
            }
            _ => return Ok(None),
        }
    };
    if !layout.straight(root, call) {
        return Ok(None);
    }
    let mut remaining = copies.iter().rev().peekable();
    for at in root + 1..call {
        cancel.check()?;
        if let Some(&(_, destination)) = remaining.next_if(|&&(index, _)| index == at) {
            register = destination;
            continue;
        }
        let effect = liveness::effects(&layout.function.instructions[at].operation);
        if effect.untracked
            || effect.uses.union(effect.defs).contains_gpr(register.parent)
            || effect.defs.contains_gpr(Gpr::Rsp)
            || frame_pointer.is_some_and(|register| effect.defs.contains_gpr(register))
        {
            return Ok(None);
        }
    }
    let mut instructions = vec![root];
    instructions.extend(copies.into_iter().rev().map(|(at, _)| at));
    Ok(Some(Setup {
        address,
        instructions,
    }))
}

fn static_writes(
    layout: &Layout<'_>,
    ssa: &Ssa,
    slots: &[StackSlot],
    cancel: Cancellation<'_>,
) -> Result<Vec<(i64, Width, u64)>, Cancelled> {
    let mut writes = Vec::new();
    for slot in slots {
        cancel.check()?;
        let Some(width) = slot.width.filter(|_| slot.region == StackRegion::Local) else {
            continue;
        };
        for access in &slot.accesses {
            cancel.check()?;
            if access.kind == AccessKind::Write
                && let Some(at) = layout.index(access.source.va)
                && let Some(bits) = constant_store(layout, ssa, at)
            {
                writes.push((slot.entry_offset, width, bits));
            }
        }
    }
    Ok(writes)
}

// These stores only supply an allocation bound. The dataflow still checks
// for a live zero element and all preceding initialized bytes at the call.
fn candidate_end(
    start: i64,
    unit: Width,
    writes: &[(i64, Width, u64)],
    cancel: Cancellation<'_>,
) -> Result<Option<i64>, Cancelled> {
    let size = i64::from(unit.bits() / 8);
    let mut last = None;
    for &(offset, width, bits) in writes {
        cancel.check()?;
        for byte in 0..=i64::from(width.bits() / 8) - size {
            let Some(at) = offset.checked_add(byte).filter(|&at| at >= start) else {
                continue;
            };
            if (at - start) % size == 0
                && let Some(end) = at.checked_add(size).filter(|&end| end <= 0)
                && (bits >> (byte * 8)) & unit.mask() == 0
            {
                last = Some(last.map_or(end, |previous: i64| previous.max(end)));
            }
        }
    }
    Ok(last)
}

pub(super) fn constant_store(layout: &Layout<'_>, ssa: &Ssa, at: usize) -> Option<u64> {
    let Operation::Move {
        destination: Location::Memory { .. },
        source,
        extend: Extend::None,
    } = layout.function.instructions[at].operation
    else {
        return None;
    };
    match source {
        Value::Immediate { bits, .. } => Some(bits),
        Value::Read {
            location: Location::Register { register },
        } => proven_constant(layout, ssa, at, register).map(|(bits, _)| bits),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::AnalysisSnapshot;
    use crate::decompile::{Renderer, render::Dialect};
    use crate::test_pe_builder::{CODE, Format, Import, PeBuilder};

    const COPY_SOURCE: [u8; 53] = [
        0x89, 0x54, 0x24, 0x10, // mov [rsp+16], edx
        0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], rcx
        0x48, 0x83, 0xec, 40, // sub rsp, 40
        0x8b, 0x4c, 0x24, 56, // mov ecx, [rsp+56]
        0xe8, 0x2a, 0, 0, 0, // call byte-swap thunk at +64
        0x89, 0x44, 0x24, 56, // mov [rsp+56], eax
        0x41, 0xb8, 4, 0, 0, 0, // mov r8d, 4
        0x48, 0x8d, 0x54, 0x24, 56, // lea rdx, [rsp+56]
        0x48, 0x8b, 0x4c, 0x24, 48, // mov rcx, [rsp+48]
        0xe8, 0x19, 0, 0, 0, // call memcpy thunk at +72
        0x48, 0x83, 0xc4, 40,   // add rsp, 40
        0xc3, // ret
        0xcc, // padding
    ];

    const COPY_DESTINATION: [u8; 34] = [
        0x48, 0x89, 0xca, // mov rdx, rcx
        0x48, 0x83, 0xec, 56, // sub rsp, 56
        0x48, 0x8d, 0x4c, 0x24, 32, // lea rcx, [rsp+32]
        0x41, 0xb8, 4, 0, 0, 0, // mov r8d, 4
        0xe8, 0x31, 0, 0, 0, // call memcpy thunk at +72
        0x8b, 0x44, 0x24, 32, // mov eax, [rsp+32]
        0x90, 0x90, 0x48, 0x83, 0xc4, 56,   // add rsp, 56
        0xc3, // ret
    ];

    fn render_copy_fixture(code: &[u8], scalar: bool) -> crate::decompile::DecompiledFunction {
        let mut builder = PeBuilder::new(Format::Pe32Plus);
        let mut text = [0xcc; 78];
        text[..code.len()].copy_from_slice(code);
        let section = builder.section(".text", &text, CODE);
        let entry = builder.section_rva(section);
        let (library, symbol) = if scalar {
            ("api-ms-win-crt-utility-l1-1-0.dll", "_byteswap_ulong")
        } else {
            ("api-ms-win-crt-heap-l1-1-0.dll", "malloc")
        };
        builder
            .entry(section, 0)
            .import(library, &[Import::named(symbol)])
            .import("vcruntime140.dll", &[Import::named("memcpy")]);
        let mut file = builder.build();
        for (index, displacement) in [64, 72].into_iter().enumerate() {
            let address = entry + displacement;
            let slot = file.layout.imports[index].slots[0].slot_rva;
            let relative = i32::try_from(i64::from(slot) - i64::from(address + 6)).unwrap();
            let mut thunk = vec![0xff, 0x25];
            thunk.extend_from_slice(&relative.to_le_bytes());
            file.patch(address, &thunk);
        }
        AnalysisSnapshot::from_bytes(file.bytes)
            .decompile_with_renderer(
                entry.into(),
                64,
                crate::ir::simplify::Options::default(),
                Renderer::C,
                Cancellation::NEVER,
            )
            .unwrap()
    }

    #[test]
    fn copy_import_reads_an_initialized_home_scalar() {
        let rendered = render_copy_fixture(&COPY_SOURCE, true);
        assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);
        assert!(
            rendered.source.contains("(uint64_t)&local_home_10"),
            "{}",
            rendered.source
        );
    }

    #[test]
    fn keeps_evidence_when_a_scalar_copy_cannot_move_its_source() {
        let mut wider_copy = COPY_SOURCE;
        wider_copy[28] = 8;
        let mut shifted_source = COPY_SOURCE;
        shifted_source[36] = 57;
        let mut opaque_destination = COPY_SOURCE;
        opaque_destination[37..42].copy_from_slice(&[0x48, 0x89, 0xc1, 0x90, 0x90]);
        for (code, scalar) in [
            (wider_copy, true),
            (shifted_source, true),
            (opaque_destination, true),
            (COPY_SOURCE, false),
        ] {
            let rendered = render_copy_fixture(&code, scalar);
            assert_eq!(
                rendered.dialect,
                Some(Dialect::Evidence),
                "{}",
                rendered.source
            );
        }
    }

    #[test]
    fn copy_import_initializes_a_private_destination_only_at_the_proven_width() {
        let rendered = render_copy_fixture(&COPY_DESTINATION, true);
        assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);
        assert!(
            rendered.source.contains("memcpy((uint64_t)&local_18"),
            "{}",
            rendered.source
        );
        let mut short_copy = COPY_DESTINATION;
        short_copy[14] = 2;
        let mut observed_return = COPY_DESTINATION;
        observed_return[24] = 0x54; // Load EDX instead of EAX.
        observed_return[27..29].copy_from_slice(&[0x31, 0xd0]); // xor eax, edx
        for code in [short_copy, observed_return] {
            let rendered = render_copy_fixture(&code, true);
            assert_eq!(
                rendered.dialect,
                Some(Dialect::Evidence),
                "{}",
                rendered.source
            );
        }
    }

    #[test]
    fn private_addresses_follow_only_exclusive_full_width_copies() {
        let cases: &[(&str, &[u8], bool)] = &[
            (
                "two copies",
                &[
                    0x48, 0x8d, 0x44, 0x24, 0x20, 0x49, 0x89, 0xc2, 0x4c, 0x89, 0xd1,
                ],
                true,
            ),
            (
                "source read before copy",
                &[
                    0x48, 0x8d, 0x44, 0x24, 0x20, 0x48, 0x85, 0xc0, 0x48, 0x89, 0xc1,
                ],
                false,
            ),
            (
                "source read after copy",
                &[
                    0x48, 0x8d, 0x44, 0x24, 0x20, 0x48, 0x89, 0xc1, 0x48, 0x85, 0xc0,
                ],
                false,
            ),
            (
                "32-bit copy",
                &[0x48, 0x8d, 0x44, 0x24, 0x20, 0x89, 0xc1],
                false,
            ),
            (
                "nonvolatile temporary",
                &[0x48, 0x8d, 0x5c, 0x24, 0x20, 0x48, 0x89, 0xd9],
                false,
            ),
            (
                "stack change before copy",
                &[
                    0x48, 0x8d, 0x44, 0x24, 0x20, 0x48, 0x83, 0xec, 8, 0x48, 0x89, 0xc1,
                ],
                false,
            ),
        ];
        for &(name, setup, accepted) in cases {
            let mut bytes = setup.to_vec();
            // Consume RCX, with RAX serving as the result.
            bytes.extend_from_slice(&[0x48, 0x89, 0xc8, 0xc3]);
            let entry = 0x1000;
            let decoded = crate::disasm::disassemble_linear(&bytes, entry, 64);
            let function = crate::ir::lift_function(
                Some(entry),
                entry,
                &decoded,
                Vec::new(),
                Cancellation::NEVER,
            )
            .unwrap();
            let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
            let ssa = Ssa::build(&layout, Cancellation::NEVER).unwrap();
            let live = Liveness::compute(&layout, Cancellation::NEVER).unwrap();
            let consumer = function.instructions.len() - 2;
            let argument = Register {
                parent: Gpr::Rcx,
                part: RegisterPart::Full64,
            };
            let result = prove_setup(
                &layout,
                &ssa,
                &live,
                (consumer, argument),
                None,
                false,
                Cancellation::NEVER,
            )
            .unwrap();
            assert_eq!(result.is_some(), accepted, "{name}");
            if let Some(result) = result {
                assert_eq!(result.instructions, [0, 1, 2]);
                assert_eq!(result.address.base, Some(Gpr::Rsp));
                assert_eq!(result.address.displacement, 32);
            }
        }
    }
}
