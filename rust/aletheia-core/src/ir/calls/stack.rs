use super::super::frame::{AccessKind, StackRegion, StackSlot, StackState, WIN64_HOME_BYTES};
use super::{CallSite, StackArgument, ValueOrigin, proven_constant};
use crate::cancellation::{Cancellation, Cancelled};
use crate::indirect::Kind;
use crate::ir::flow::{Layout, Ssa};
use crate::ir::{Extend, Gpr, Location, Operation, Source, Target, Value, Width};
use std::collections::BTreeSet;
use std::ops::Range;

const RETURN_ADDRESS_BYTES: i64 = 8;
const MAX_ARGUMENT_SLICES: usize = 32;
const MAX_EDGES: usize = 256;

#[derive(Debug)]
pub(crate) struct Incoming {
    pub(crate) position: u64,
    pub(crate) offset: i64,
    pub(crate) width: Width,
    reads: Vec<Source>,
}

pub(crate) fn incoming_arguments(
    layout: &Layout<'_>,
    ssa: &Ssa,
    states: &[StackState],
    slots: &[StackSlot],
    call_sites: &[CallSite],
    cancel: Cancellation<'_>,
) -> Result<Vec<Incoming>, Cancelled> {
    if !slots.iter().any(|slot| {
        slot.width.is_some() && matches!(slot.region, StackRegion::IncomingArgument { .. })
    }) {
        return Ok(Vec::new());
    }
    let accesses = Accesses::new(layout, ssa, states, slots, cancel)?;
    let mut inputs = Vec::new();
    for slot in slots {
        let (StackRegion::IncomingArgument { position }, Some(width)) = (slot.region, slot.width)
        else {
            continue;
        };
        if inputs.len() >= MAX_ARGUMENT_SLICES {
            break;
        }
        let bytes = byte_range(slot.entry_offset, width);
        let mut reads = Vec::new();
        for access in &slot.accesses {
            cancel.check()?;
            if matches!(access.kind, AccessKind::Read | AccessKind::ReadWrite)
                && let Some(at) = layout.index(access.source.va)
                && accesses.reaching(at, &bytes, &[], call_sites, cancel)? == Origin::Entry
            {
                reads.push(access.source);
            }
        }
        if !reads.is_empty() {
            inputs.push(Incoming {
                position,
                offset: slot.entry_offset,
                width,
                reads,
            });
        }
    }
    Ok(inputs)
}

#[derive(PartialEq, Eq)]
enum Origin {
    Entry,
    Store { index: usize, offset: i64 },
    Merged,
    Unknown,
}

pub(crate) struct Accesses<'a> {
    layout: &'a Layout<'a>,
    ssa: &'a Ssa,
    states: &'a [StackState],
    writes: Vec<Vec<Range<i64>>>,
}

impl<'a> Accesses<'a> {
    pub(crate) fn new(
        layout: &'a Layout<'a>,
        ssa: &'a Ssa,
        states: &'a [StackState],
        slots: &[StackSlot],
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut writes = vec![Vec::new(); states.len()];
        for slot in slots {
            let Some(end) = slot
                .bytes()
                .and_then(|bytes| slot.entry_offset.checked_add(i64::from(bytes)))
            else {
                continue;
            };
            for access in &slot.accesses {
                cancel.check()?;
                if matches!(access.kind, AccessKind::Write | AccessKind::ReadWrite)
                    && let Some(index) = layout.index(access.source.va)
                {
                    writes[index].push(slot.entry_offset..end);
                }
            }
        }
        Ok(Self {
            layout,
            ssa,
            states,
            writes,
        })
    }

    pub(super) fn outgoing(
        &self,
        index: usize,
        input: &Incoming,
        cancel: Cancellation<'_>,
    ) -> Result<StackArgument, Cancelled> {
        let mut argument = input.at_call();
        (argument.caller_entry_offset, argument.value) =
            self.outgoing_slice(index, argument.caller_rsp_offset, input.width, cancel)?;
        Ok(argument)
    }

    pub(super) fn outgoing_tail(
        &self,
        index: usize,
        input: &Incoming,
        cancel: Cancellation<'_>,
    ) -> Result<StackArgument, Cancelled> {
        let mut argument = input.at_call();
        argument.caller_rsp_offset = input.offset;
        if input.offset >= 40
            && input.offset % 8 == 0
            && self.reaching(
                index,
                &byte_range(input.offset, input.width),
                &[],
                &[],
                cancel,
            )? == Origin::Entry
        {
            // The C call forwards the incoming slot. A write to the caller's
            // argument area requires a separate observable-effects proof.
            argument.value = ValueOrigin::Forwarded;
            argument.caller_entry_offset = Some(input.offset);
        }
        Ok(argument)
    }

    pub(super) fn initialized(
        &self,
        at: usize,
        offset: i64,
        width: Width,
        disjoint_writes: &[bool],
        call_sites: &[CallSite],
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        Ok(matches!(
            self.reaching(
                at,
                &byte_range(offset, width),
                disjoint_writes,
                call_sites,
                cancel
            )?,
            Origin::Store { .. } | Origin::Merged
        ))
    }

    pub(crate) fn outgoing_slice(
        &self,
        index: usize,
        caller_rsp_offset: i64,
        width: Width,
        cancel: Cancellation<'_>,
    ) -> Result<(Option<i64>, ValueOrigin), Cancelled> {
        let unknown = (None, ValueOrigin::Unknown);
        let Some(rsp) = self.states[index]
            .rsp
            .filter(|rsp| rsp.rem_euclid(16) == RETURN_ADDRESS_BYTES)
        else {
            return Ok(unknown);
        };
        let Some(start) = rsp.checked_add(caller_rsp_offset) else {
            return Ok(unknown);
        };
        let bytes = byte_range(start, width);
        if bytes.end > 0 {
            return Ok(unknown);
        }
        Ok((Some(start), self.value_at(index, start, width, cancel)?))
    }

    /// Inspect a canonical incoming slot forwarded at a restored-frame tail jump.
    pub(crate) fn tail_slot_value(
        &self,
        index: usize,
        offset: i64,
        width: Width,
        cancel: Cancellation<'_>,
    ) -> Result<ValueOrigin, Cancelled> {
        if self.states[index].rsp != Some(0) || offset < 40 || offset % 8 != 0 {
            return Ok(ValueOrigin::Unknown);
        }
        self.value_at(index, offset, width, cancel)
    }

    fn value_at(
        &self,
        index: usize,
        start: i64,
        width: Width,
        cancel: Cancellation<'_>,
    ) -> Result<ValueOrigin, Cancelled> {
        Ok(
            match self.reaching(index, &byte_range(start, width), &[], &[], cancel)? {
                Origin::Store { index, offset } => self.store_value(index, start - offset, width),
                Origin::Merged => ValueOrigin::Merged,
                _ => ValueOrigin::Unknown,
            },
        )
    }

    fn reaching(
        &self,
        at: usize,
        bytes: &Range<i64>,
        disjoint_writes: &[bool],
        call_sites: &[CallSite],
        cancel: Cancellation<'_>,
    ) -> Result<Origin, Cancelled> {
        let mut pending = vec![at];
        let mut visited = BTreeSet::new();
        let mut result = None;
        let mut edges_left = MAX_EDGES;
        while let Some(index) = pending.pop() {
            cancel.check()?;
            if !visited.insert(index) {
                continue;
            }
            if !self.active(index, bytes.start) {
                return Ok(Origin::Unknown);
            }
            if self.layout.va(index) == self.layout.function.entry_va
                && (bytes.start < 0 || !merge(&mut result, Origin::Entry))
            {
                return Ok(Origin::Unknown);
            }
            let predecessors = &self.layout.predecessors[index];
            if predecessors.len() + 1 > edges_left {
                return Ok(Origin::Unknown);
            }
            edges_left -= predecessors.len() + 1;
            for &previous in predecessors {
                if self.ssa.register(previous, Gpr::Rsp).is_none() {
                    continue;
                }
                let operation = &self.layout.function.instructions[previous].operation;
                if (self.states[previous].opaque_write
                    && !disjoint_writes.get(previous).copied().unwrap_or(false))
                    || matches!(
                        *operation,
                        Operation::Call { target, .. }
                            if !self.call_preserves(previous, target, bytes.start, call_sites)
                    )
                    || !self.active(previous, bytes.start)
                {
                    return Ok(Origin::Unknown);
                }
                let mut stores = self.writes[previous]
                    .iter()
                    .filter(|range| range.start < bytes.end && bytes.start < range.end);
                let Some(store) = stores.next() else {
                    pending.push(previous);
                    continue;
                };
                if store.start > bytes.start
                    || store.end < bytes.end
                    || stores.next().is_some()
                    || !matches!(
                        operation,
                        Operation::Move {
                            extend: Extend::None,
                            ..
                        }
                    )
                    || !merge(
                        &mut result,
                        Origin::Store {
                            index: previous,
                            offset: store.start,
                        },
                    )
                {
                    return Ok(Origin::Unknown);
                }
            }
        }
        Ok(result.unwrap_or(Origin::Unknown))
    }

    fn active(&self, at: usize, address: i64) -> bool {
        self.states[at].rsp.is_some_and(|rsp| rsp <= address)
    }

    fn call_preserves(&self, at: usize, target: Target, offset: i64, sites: &[CallSite]) -> bool {
        let source = self.layout.function.instructions[at].source;
        let Ok(site) = sites.binary_search_by_key(&source.va, |site| site.source.va) else {
            return false;
        };
        let site = &sites[site];
        if site.source != source
            || !site.has_closed_integer_proof()
            || site.pointer_memory.is_some_and(|memory| memory.writes)
        {
            return false;
        }
        let destination = match target {
            Target::Direct { va } => Some(va),
            Target::Indirect { .. } => self
                .layout
                .function
                .indirect_target(source.va)
                .filter(|proof| proof.kind == Kind::Call)
                .map(|proof| proof.target_va),
        };
        let (Some(rsp), [next]) = (self.states[at].rsp, self.layout.successors(at)) else {
            return false;
        };
        // This proof restricts writes to the call's own frame and home space.
        // Its home space ends 32 bytes above caller RSP.
        destination == Some(site.target_va)
            && rsp.rem_euclid(16) == RETURN_ADDRESS_BYTES
            && self.states[*next].rsp == Some(rsp)
            && rsp
                .checked_add(WIN64_HOME_BYTES)
                .is_some_and(|end| end <= offset.min(0))
    }

    fn store_value(&self, index: usize, byte_offset: i64, width: Width) -> ValueOrigin {
        let instruction = &self.layout.function.instructions[index];
        let Operation::Move { source, .. } = instruction.operation else {
            return ValueOrigin::Unknown;
        };
        let bits = match source {
            Value::Immediate { bits, width } => Some(bits & width.mask()),
            Value::Read {
                location: Location::Register { register },
            } => proven_constant(self.layout, self.ssa, index, register).map(|(bits, _)| bits),
            _ => None,
        };
        let definition = instruction.source;
        bits.map_or(ValueOrigin::Computed { definition }, |bits| {
            ValueOrigin::Constant {
                bits: (bits >> (byte_offset * 8)) & width.mask(),
                definition,
            }
        })
    }
}

impl Incoming {
    pub(super) fn at_call(&self) -> StackArgument {
        StackArgument {
            position: self.position,
            width: self.width,
            callee_entry_offset: self.offset,
            callee_reads: self.reads.clone(),
            caller_rsp_offset: self.offset - RETURN_ADDRESS_BYTES,
            caller_entry_offset: None,
            value: ValueOrigin::Unknown,
        }
    }
}

fn byte_range(start: i64, width: Width) -> Range<i64> {
    start..start.saturating_add(i64::from(width.bits() / 8))
}

fn merge(existing: &mut Option<Origin>, next: Origin) -> bool {
    match existing {
        None => *existing = Some(next),
        Some(prior) if *prior == next => {}
        Some(Origin::Entry) => return false,
        Some(prior) if next != Origin::Entry => *prior = Origin::Merged,
        Some(_) => return false,
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::calls::PointerMemory;

    #[test]
    fn incoming_stack_argument_crosses_only_a_call_proved_to_preserve_it() {
        let entry = 0x1400_01000;
        let decoded = crate::disasm::disassemble_linear(
            &[
                0x48, 0x83, 0xec, 40, // sub rsp, 40
                0xe8, 0xf7, 0x0f, 0, 0, // call entry + 0x1000
                0x8b, 0x44, 0x24, 80, // mov eax, [rsp+80]
                0x48, 0x83, 0xc4, 40, 0xc3, // add rsp, 40; ret
            ],
            entry,
            64,
        );
        let cancel = Cancellation::NEVER;
        let function = crate::ir::lift_function(None, entry, &decoded, Vec::new(), cancel).unwrap();
        let (frame, states) = crate::ir::frame::recover(&function, Ok(None), cancel).unwrap();
        let layout = Layout::new(&function, cancel).unwrap();
        let ssa = Ssa::build(&layout, cancel).unwrap();
        let incoming = |sites: &[CallSite]| {
            incoming_arguments(&layout, &ssa, &states, &frame.stack_slots, sites, cancel).unwrap()
        };
        assert!(incoming(&[]).is_empty());
        let mut site = CallSite {
            source: function.instructions[1].source,
            target_va: entry + 0x1000,
            target_rva: 0x2000,
            tail: false,
            arguments: Vec::new(),
            scalar_arguments: Vec::new(),
            stack_arguments: Vec::new(),
            observed_result: None,
            observed_scalar_result: None,
            closed_integer_leaf: true,
            closed_integer_summary: false,
            pointer_memory: Some(PointerMemory {
                reads: true,
                writes: false,
            }),
        };
        let inputs = incoming(std::slice::from_ref(&site));
        let [input] = inputs.as_slice() else {
            panic!("{inputs:?}");
        };
        assert_eq!(
            (input.position, input.offset, input.width),
            (5, 40, Width::W32)
        );
        assert_eq!(input.reads, [function.instructions[2].source]);

        site.pointer_memory.as_mut().unwrap().writes = true;
        assert!(incoming(std::slice::from_ref(&site)).is_empty());
        site.pointer_memory = None;
        site.target_va += 1;
        assert!(incoming(&[site]).is_empty());
    }
}
