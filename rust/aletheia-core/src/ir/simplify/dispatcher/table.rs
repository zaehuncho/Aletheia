use super::{
    Layout, MAX_PROOF_DEPTH, Proof, REGISTERS, Register, RegisterPart, Route, SnapshotRead, Step,
    TableEvidence, bit, location_inputs, whole_register,
};
use crate::ir::{Location, Operation, Target, evaluate::Machine};
use crate::switches::{GuardedIndex, JumpTable, MAX_SETUP_INSTRUCTIONS, guarded_operations};
use std::collections::BTreeSet;

pub(super) struct GuardedTable<'a> {
    guard: GuardedIndex,
    table: &'a JumpTable,
    branch: usize,
    dispatch: usize,
}

impl<'a> GuardedTable<'a> {
    pub(super) fn read(layout: &Layout<'_>, start: usize, table: &'a JumpTable) -> Option<Self> {
        let compare = &layout.function.instructions[start];
        let guard_va = table.guard_va?;
        let branch = layout.index(guard_va)?;
        let dispatch = layout.index(table.dispatch_va)?;
        if compare.source.next_va() != Some(guard_va) || !layout.has_incoming(branch, &[start]) {
            return None;
        }
        let guard = guarded_operations(
            &compare.operation,
            &layout.function.instructions[branch].operation,
        )?;
        if guard.selector
            != (Location::Register {
                register: table.selector,
            })
            || guard.count != table.cases.len()
            || Some(guard.default_va) != table.default_va
        {
            return None;
        }
        Some(Self {
            guard,
            table,
            branch,
            dispatch,
        })
    }

    pub(super) fn selector(&self) -> Register {
        self.table.selector
    }

    pub(super) fn route(
        &self,
        layout: &Layout<'_>,
        start: usize,
        incoming: usize,
        state: u64,
        proof: &mut Proof<'_>,
    ) -> Option<Route> {
        let mut route = Route {
            target: layout.index(self.guard.default_va)?,
            matched_case: false,
            bypassed: vec![start, self.branch],
            reads: Vec::new(),
            writes: 0,
            definitions: BTreeSet::new(),
            table: Some(TableEvidence {
                dispatch: layout.function.instructions[self.dispatch].source,
                case: None,
            }),
            indirect: None,
        };
        if state >= self.guard.count as u64 {
            return Some(route);
        }
        if !self.table.outside_loader_slots {
            return None;
        }
        let case = self.table.cases.get(state as usize)?;
        if u64::from(case.index) != state {
            return None;
        }
        let mut model = Machine::default();
        model
            .map_memory(case.entry_va, case.bytes.clone(), false)
            .ok()?;
        route
            .reads
            .push(SnapshotRead::from_bytes(case.entry_va, &case.bytes)?);
        if let Some(remap) = &case.remap {
            remap.width()?;
            model
                .map_memory(remap.entry_va, remap.bytes.clone(), false)
                .ok()?;
            route
                .reads
                .push(SnapshotRead::from_bytes(remap.entry_va, &remap.bytes)?);
        }

        let mut replay = Replay {
            model,
            known: 0,
            incoming,
            proof,
            definitions: &mut route.definitions,
        };
        let mut prior = self.branch;
        let mut next = self.guard.setup_va;
        for _ in 0..MAX_SETUP_INSTRUCTIONS {
            let index = layout.index(next)?;
            if !layout.has_incoming(index, &[prior]) {
                return None;
            }
            let instruction = &layout.function.instructions[index];
            route.bypassed.push(index);
            if index == self.dispatch {
                let Operation::Jump {
                    target: Target::Indirect { location },
                } = instruction.operation
                else {
                    return None;
                };
                replay.require_inputs(location_inputs(location, true)?)?;
                if replay.model.read(location).ok()? != case.target_va {
                    return None;
                }
                route.matched_case = true;
                route.target = layout.index(case.target_va)?;
                route.table.as_mut()?.case = Some(case.clone());
                return Some(route);
            }
            let step = Step::read(&instruction.operation, true)?;
            if let Some(register) = step.written {
                if !whole_register(register) {
                    return None;
                }
                route.writes |= bit(register.parent);
            }
            replay.require_inputs(step.inputs)?;
            replay.model.apply_setup(&instruction.operation).ok()?;
            if let Some(register) = step.written {
                replay.known |= bit(register.parent);
            }
            prior = index;
            next = instruction.source.next_va()?;
        }
        None
    }
}

struct Replay<'a, 'input> {
    model: Machine,
    known: u16,
    incoming: usize,
    proof: &'a mut Proof<'input>,
    definitions: &'a mut BTreeSet<usize>,
}

impl Replay<'_, '_> {
    fn require_inputs(&mut self, inputs: u16) -> Option<()> {
        let mut missing = inputs & !self.known;
        while missing != 0 {
            let mask = 1 << missing.trailing_zeros();
            let register = REGISTERS[missing.trailing_zeros() as usize];
            let constant = self.proof.register(
                self.incoming,
                Register {
                    parent: register,
                    part: RegisterPart::Full64,
                },
                MAX_PROOF_DEPTH,
            )?;
            self.definitions.extend(constant.definitions);
            self.model.set_register(register, constant.bits);
            self.known |= mask;
            missing &= !mask;
        }
        Some(())
    }
}
