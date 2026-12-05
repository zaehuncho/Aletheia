//! Verify private Win64 nonvolatile saves made with PUSH, POP, or stack MOVs.

use super::LocalFunction;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::{AccessKind, StackRegion, StackSlot, WIN64_HOME_BYTES};
use crate::ir::liveness::{self, Effects, Liveness, RegSet};
use crate::ir::{
    Address, AddressWidth, Extend, Gpr, Location, Operation, RegisterPart, Value, Width,
};
use std::collections::{BTreeSet, VecDeque};

pub(super) const NONVOLATILE: RegSet =
    RegSet::WIN64_RETURN.difference(RegSet::gpr(Gpr::Rax).union(RegSet::gpr(Gpr::Rsp)));

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Save,
    Restore,
}

#[derive(Clone, Copy)]
pub(super) struct Action {
    kind: Kind,
    register: Gpr,
    offset: i64,
}

impl Action {
    pub(super) fn matches_slot(self, slot: &StackSlot, kind: AccessKind) -> bool {
        let expected = match self.kind {
            Kind::Save => AccessKind::Write,
            Kind::Restore => AccessKind::Read,
        };
        kind == expected
            && slot.entry_offset == self.offset
            && slot.width == Some(Width::W64)
            && (slot.region == StackRegion::Local
                || matches!(slot.region, StackRegion::RegisterHome { .. })
                || slot.region
                    == (StackRegion::SavedRegister {
                        register: self.register,
                    }))
    }
}

pub(super) struct Plan {
    pub(super) actions: Vec<Option<Action>>,
    offsets: BTreeSet<i64>,
}

impl Plan {
    pub(super) fn collect(
        callee: &LocalFunction,
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        let instructions = &callee.function.instructions;
        let mut actions = vec![None; instructions.len()];
        let mut offsets = BTreeSet::new();
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            let (kind, register, delta) = match instruction.operation {
                Operation::Push { source } => (Kind::Save, source, -8),
                Operation::Pop { destination } => (Kind::Restore, destination, 8),
                _ => continue,
            };
            let (Some(rsp), [next]) = (callee.stack_states[at].rsp, layout.successors(at)) else {
                return Ok(None);
            };
            let Some(after) = rsp.checked_add(delta) else {
                return Ok(None);
            };
            let offset = rsp.min(after);
            if register.part != RegisterPart::Full64
                || !NONVOLATILE.contains_gpr(register.parent)
                || offset > -8
                || callee.stack_states[*next].rsp != Some(after)
            {
                return Ok(None);
            }
            offsets.insert(offset);
            actions[at] = Some(Action {
                kind,
                register: register.parent,
                offset,
            });
        }
        for slot in &callee.frame.stack_slots {
            cancel.check()?;
            let Some(moves) = fixed_slot_moves(callee, layout, slot, &actions) else {
                continue;
            };
            offsets.insert(slot.entry_offset);
            for (at, action) in moves {
                actions[at] = Some(action);
            }
        }
        Ok(Some(Self { actions, offsets }))
    }

    pub(super) fn active(&self) -> bool {
        !self.offsets.is_empty()
    }

    pub(super) fn overlaps(&self, start: i64, end: i64) -> bool {
        self.offsets
            .range(start.saturating_sub(7)..end)
            .next()
            .is_some()
    }

    pub(super) fn liveness_effect(&self, at: usize, operation: &Operation) -> Option<Effects> {
        let Action {
            kind: Kind::Save,
            register,
            ..
        } = self.actions[at]?
        else {
            return None;
        };
        let mut effect = liveness::effects(operation);
        // Only the private save consumes the caller's preserved bits.
        effect.uses = effect.uses.difference(RegSet::gpr(register));
        Some(effect)
    }

    pub(super) fn proves(
        &self,
        callee: &LocalFunction,
        layout: &Layout<'_>,
        live: &Liveness,
        nested_calls: &[Option<Effects>],
        pointer_may_alias_frame: impl Fn(usize) -> bool,
        cancel: Cancellation<'_>,
    ) -> Result<bool, Cancelled> {
        let Some(entry) = layout.index(callee.function.entry_va) else {
            return Ok(false);
        };
        let mut incoming = vec![None; self.actions.len()];
        incoming[entry] = Some([None; 16]);
        let mut pending = VecDeque::from([entry]);
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            let mut saved = incoming[at].expect("queued reachable instruction");
            let Some(rsp) = callee.stack_states[at].rsp else {
                return Ok(false);
            };
            if saved.iter().flatten().any(|&offset| offset < rsp) {
                return Ok(false);
            }
            let operation = &callee.function.instructions[at].operation;
            if let Some(action) = self.actions[at] {
                let slot = &mut saved[action.register as usize];
                match action.kind {
                    Kind::Save if slot.is_none() => *slot = Some(action.offset),
                    Kind::Restore
                        if *slot == Some(action.offset)
                            && !live.live_out(at).contains_gpr(action.register) =>
                    {
                        *slot = None;
                    }
                    _ => return Ok(false),
                }
            } else {
                let active = saved.iter().any(Option::is_some);
                if active
                    && (pointer_may_alias_frame(at)
                        || matches!(operation, Operation::Return { .. }))
                {
                    return Ok(false);
                }
                if nested_calls.get(at).is_some_and(Option::is_some) {
                    if saved
                        .iter()
                        .flatten()
                        .any(|&offset| offset < rsp + WIN64_HOME_BYTES)
                    {
                        return Ok(false);
                    }
                } else if liveness::effects(operation)
                    .defs
                    .intersection(NONVOLATILE)
                    .gprs()
                    .any(|register| saved[register as usize].is_none())
                {
                    return Ok(false);
                }
            }
            for &next in layout.successors(at) {
                if let Some(previous) = incoming[next] {
                    if previous != saved {
                        return Ok(false);
                    }
                } else {
                    incoming[next] = Some(saved);
                    pending.push_back(next);
                }
            }
        }
        Ok(true)
    }
}

fn fixed_slot_moves(
    callee: &LocalFunction,
    layout: &Layout<'_>,
    slot: &StackSlot,
    actions: &[Option<Action>],
) -> Option<Vec<(usize, Action)>> {
    let start = slot.entry_offset;
    let end = start.checked_add(8)?;
    if slot.width != Some(Width::W64)
        || start.rem_euclid(8) != 0
        || !(end <= 0 || start >= 8 && end <= 8 + WIN64_HOME_BYTES)
        || slot.accesses.len() < 2
    {
        return None;
    }
    let moves = slot
        .accesses
        .iter()
        .map(|access| {
            let at = layout.index(access.source.va)?;
            let instruction = &callee.function.instructions[at];
            let rsp = callee.stack_states[at].rsp?;
            if actions[at].is_some()
                || instruction.source != access.source
                || start < rsp
                || !layout.falls_through(at)
                || callee.stack_states[at + 1].rsp != Some(rsp)
            {
                return None;
            }
            let Operation::Move {
                destination,
                source: Value::Read { location: source },
                extend: Extend::None,
            } = instruction.operation
            else {
                return None;
            };
            let (kind, memory, operand) = match access.kind {
                AccessKind::Write => (Kind::Save, destination, source),
                AccessKind::Read => (Kind::Restore, source, destination),
                _ => return None,
            };
            let (
                Location::Memory {
                    address:
                        Address {
                            width: AddressWidth::W64,
                            base: Some(Gpr::Rsp),
                            index: None,
                            displacement,
                            ..
                        },
                    width: Width::W64,
                },
                Location::Register { register },
            ) = (memory, operand)
            else {
                return None;
            };
            let action = Action {
                kind,
                register: register.parent,
                offset: start,
            };
            (rsp.checked_add(displacement as i64) == Some(start)
                && register.part == RegisterPart::Full64
                && NONVOLATILE.contains_gpr(register.parent)
                && action.matches_slot(slot, access.kind))
            .then_some((at, action))
        })
        .collect::<Option<Vec<_>>>()?;
    let first = moves.first()?.1;
    (moves
        .iter()
        .all(|(_, action)| action.register == first.register)
        && moves.iter().any(|(_, action)| action.kind != first.kind))
    .then_some(moves)
}
