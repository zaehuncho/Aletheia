//! Bind address-only uses of a Win64 frame to closed local calls.

use super::{
    StackEvidence,
    calls::{Argument, Calls},
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::proven_constant;
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::frame::{AccessKind, StackRegion, StackSlot};
use crate::ir::liveness::{self, Liveness};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, Register, RegisterPart, Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Default)]
pub(super) struct PrivateArguments {
    sites: BTreeMap<u64, BTreeMap<usize, Object>>,
    definitions: BTreeSet<u64>,
}

pub(super) struct Object {
    pub(super) span: Range<i64>,
    pub(super) definitions: Vec<u64>,
    pub(super) terminator: Option<Width>,
    pub(super) writes_before_read: bool,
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
                    relocatable_size,
                    nul_terminated_unit,
                    writes_before_read,
                } = *argument
                else {
                    continue;
                };
                if (relocatable_size.is_none() && nul_terminated_unit.is_none())
                    || (memory.writes && !writes_before_read)
                {
                    continue;
                }
                let Some(setup) =
                    prove_setup(layout, ssa, live, (at, register), frame_pointer, cancel)?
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
                let Some(end) = end.filter(|&end| start < end && end <= 0) else {
                    continue;
                };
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
                        writes_before_read,
                    },
                );
            }
        }
        Ok(out)
    }

    pub(super) fn at(&self, call: u64, position: usize) -> Option<&Object> {
        self.sites.get(&call)?.get(&position)
    }

    pub(super) fn defines(&self, va: u64) -> bool {
        self.definitions.contains(&va)
    }

    pub(super) fn objects(&self) -> impl Iterator<Item = (u64, &Object)> + '_ {
        self.sites
            .iter()
            .flat_map(|(&call, objects)| objects.values().map(move |object| (call, object)))
    }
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
    cancel: Cancellation<'_>,
) -> Result<Option<Setup>, Cancelled> {
    const MAX_COPIES: usize = 16;
    let mut consumer = call;
    let mut copies = Vec::new();
    let (root, address) = loop {
        cancel.check()?;
        // Folding setup must not hide changes to a saved register or the frame.
        if register.part != RegisterPart::Full64
            || !matches!(
                register.parent,
                Gpr::Rax | Gpr::Rcx | Gpr::Rdx | Gpr::R8 | Gpr::R9 | Gpr::R10 | Gpr::R11
            )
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
                && !live.live_out(definition).contains_gpr(source.parent) =>
            {
                // The copy consumes the source. Another use, including a
                // second call argument, would still need its native address.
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
