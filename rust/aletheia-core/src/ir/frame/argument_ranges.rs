//! Unsigned bounds through branches and loops in a closed C projection.
//!
//! The caller checks every non-frame operand before using these bounds.
//! Only fixed frame slots participate in the dataflow. Other accepted stores
//! are through caller objects, which are separate from this frame under A1.

use super::{ARG_REGS, ENCODED_REGS, IndexEvidence, State, private_slot};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::{
    Address, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Source, Value, Width,
    liveness,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_SLOTS: usize = 24;
const MAX_INSTRUCTIONS: usize = 4096;
const ALL_ARGUMENTS: u8 = (1 << ARG_REGS.len()) - 1;

#[derive(Default)]
pub(super) struct Ranges {
    bytes: Bounds,
    words: Bounds,
}

type Bounds = BTreeMap<u64, (Source, [u8; 16])>;

impl Ranges {
    pub(super) fn recover(
        layout: &Layout<'_>,
        frame: &[Option<State>],
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let instructions = &layout.function.instructions;
        if layout.overlapping
            || instructions.len() > MAX_INSTRUCTIONS
            || !instructions.iter().any(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Move {
                        destination: Location::Memory {
                            address: Address {
                                index: Some(_),
                                scale: 4,
                                ..
                            },
                            width: Width::W32,
                        },
                        ..
                    }
                )
            })
        {
            return Ok(Self::default());
        }
        Ok(Self {
            bytes: Analysis::new(layout, frame, Width::W64).run(cancel)?,
            words: Analysis::new(layout, frame, Width::W32).run(cancel)?,
        })
    }

    pub(super) fn contains(
        &self,
        index: IndexEvidence,
        width: Width,
        offset: i64,
        pointer_argument: u8,
    ) -> bool {
        if offset != 0 {
            return false;
        }
        let bounds = match (width, index.stride) {
            (Width::W8, 1) => &self.bytes,
            (Width::W32, 4) => &self.words,
            _ => return false,
        };
        bounds.get(&index.source.va).is_some_and(|(source, masks)| {
            *source == index.source
                && masks[index.register as usize] & !(1 << (pointer_argument - 1)) != 0
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.bytes.is_empty() && self.words.is_empty()
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Fact {
    // A capped unsigned lower bound is sufficient for depth-minus-one and
    // depth-minus-two. Capping also keeps the loop lattice small.
    floor: u8,
    below: u8,
    at_most: u8,
    argument: u8,
}

impl Fact {
    fn constant(value: u64) -> Self {
        Self {
            floor: value.min(2) as u8,
            at_most: if value == 0 { ALL_ARGUMENTS } else { 0 },
            ..Self::default()
        }
    }

    fn join(self, incoming: Self) -> Self {
        Self {
            floor: self.floor.min(incoming.floor),
            below: self.below & incoming.below,
            at_most: self.at_most & incoming.at_most,
            argument: self.argument & incoming.argument,
        }
    }

    fn update(self, operator: Alu, count: u64) -> Self {
        match (operator, count) {
            (Alu::Add, 1) if self.below != 0 => Self {
                floor: (self.floor + 1).min(2),
                at_most: self.below,
                ..Self::default()
            },
            (Alu::Subtract, 1 | 2) if u64::from(self.floor) >= count => Self {
                floor: self.floor - count as u8,
                below: self.at_most,
                at_most: self.at_most,
                ..Self::default()
            },
            _ => Self::default(),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Facts {
    registers: [Fact; 16],
    slots: [Fact; MAX_SLOTS],
    zero_extended: u16,
}

impl Facts {
    fn join(&mut self, incoming: Self) -> bool {
        let prior = *self;
        for (left, right) in self.registers.iter_mut().zip(incoming.registers) {
            *left = left.join(right);
        }
        for (left, right) in self.slots.iter_mut().zip(incoming.slots) {
            *left = left.join(right);
        }
        self.zero_extended &= incoming.zero_extended;
        *self != prior
    }
}

struct Analysis<'a, 'f> {
    layout: &'a Layout<'f>,
    frame: &'a [Option<State>],
    width: Width,
    slots: Vec<i64>,
}

#[derive(Clone, Copy)]
enum Place {
    Register(Gpr),
    Slot(usize),
}

impl Place {
    fn get(self, facts: &Facts) -> Fact {
        match self {
            Self::Register(register) => facts.registers[register as usize],
            Self::Slot(index) => facts.slots[index],
        }
    }

    fn get_mut(self, facts: &mut Facts) -> &mut Fact {
        match self {
            Self::Register(register) => &mut facts.registers[register as usize],
            Self::Slot(index) => &mut facts.slots[index],
        }
    }
}

impl<'a, 'f> Analysis<'a, 'f> {
    fn new(layout: &'a Layout<'f>, frame: &'a [Option<State>], width: Width) -> Self {
        let mut slots = BTreeSet::new();
        for (index, instruction) in layout.function.instructions.iter().enumerate() {
            let (Operation::Move {
                destination,
                source,
                ..
            }
            | Operation::Update {
                destination,
                source,
                ..
            }) = instruction.operation
            else {
                continue;
            };
            let read = match source {
                Value::Read { location } => Some(location),
                Value::Immediate { .. } => None,
            };
            for location in std::iter::once(destination).chain(read) {
                if let Location::Memory {
                    address,
                    width: actual,
                } = location
                    && actual == width
                    && let Some(offset) =
                        frame[index].and_then(|state| private_slot(state, address, width))
                {
                    slots.insert(offset);
                }
            }
        }
        Self {
            layout,
            frame,
            width,
            slots: slots.into_iter().take(MAX_SLOTS).collect(),
        }
    }

    fn place(&self, index: usize, location: Location) -> Option<Place> {
        match location {
            Location::Register { register } if register.part.width() == self.width => {
                Some(Place::Register(register.parent))
            }
            Location::Memory { address, width } if width == self.width => self
                .slots
                .binary_search(&private_slot(self.frame[index]?, address, width)?)
                .ok()
                .map(Place::Slot),
            _ => None,
        }
    }

    fn value(&self, index: usize, state: &Facts, value: Value) -> Fact {
        match value {
            Value::Read { location } => self.place(index, location).map(|place| place.get(state)),
            Value::Immediate { width, bits } if width == self.width => {
                Some(Fact::constant(bits & width.mask()))
            }
            _ => None,
        }
        .unwrap_or_default()
    }

    fn refine(&self, branch: usize, next: usize, mut facts: Facts) -> Facts {
        let instructions = &self.layout.function.instructions;
        let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = instructions[branch].operation
        else {
            return facts;
        };
        if target_va == fallthrough_va {
            return facts;
        }
        let Some(compare) = branch.checked_sub(1) else {
            return facts;
        };
        if !self.layout.has_incoming(branch, &[compare]) || !self.layout.falls_through(compare) {
            return facts;
        }
        let Operation::Compare {
            left,
            operator: Alu::Subtract,
            right,
            flags: FlagEffects::Arithmetic,
        } = instructions[compare].operation
        else {
            return facts;
        };
        if left.width() != self.width || right.width() != self.width {
            return facts;
        }
        let taken = target_va == self.layout.va(next);
        let refine = |facts: &mut Facts, tested, limit, strict: bool| {
            let Value::Read { location } = tested else {
                return;
            };
            let Some(place) = self.place(compare, location) else {
                return;
            };
            let limit = self.value(compare, facts, limit);
            let fact = place.get_mut(facts);
            fact.at_most |= limit.argument;
            if strict {
                fact.below |= limit.argument;
            }
        };
        match (condition, taken) {
            (Condition::Below, true) | (Condition::AboveOrEqual, false) => {
                refine(&mut facts, left, right, true);
                self.raise_floor(compare, &mut facts, right, left, 1);
            }
            (Condition::BelowOrEqual, true) | (Condition::Above, false) => {
                refine(&mut facts, left, right, false);
                self.raise_floor(compare, &mut facts, right, left, 0);
            }
            (Condition::Above, true) | (Condition::BelowOrEqual, false) => {
                refine(&mut facts, right, left, true);
                self.raise_floor(compare, &mut facts, left, right, 1);
            }
            (Condition::AboveOrEqual, true) | (Condition::Below, false) => {
                refine(&mut facts, right, left, false);
                self.raise_floor(compare, &mut facts, left, right, 0);
            }
            (Condition::NotEqual, true) | (Condition::Equal, false)
                if matches!(right, Value::Immediate { bits: 0, .. }) =>
            {
                self.raise_floor(compare, &mut facts, left, right, 1);
            }
            _ => {}
        }
        facts
    }

    fn raise_floor(&self, index: usize, facts: &mut Facts, tested: Value, limit: Value, delta: u8) {
        let Value::Read { location } = tested else {
            return;
        };
        if let Some(place) = self.place(index, location) {
            let floor = (self.value(index, facts, limit).floor + delta).min(2);
            let fact = place.get_mut(facts);
            fact.floor = fact.floor.max(floor);
        }
    }

    fn transfer(&self, index: usize, mut facts: Facts) -> Facts {
        let operation = &self.layout.function.instructions[index].operation;
        let effects = liveness::effects(operation);
        if effects.untracked || matches!(operation, Operation::Call { .. }) {
            return Facts::default();
        }
        let mut written = None;
        let mut result = Fact::default();
        match *operation {
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                written = Some(destination);
                if extend == Extend::None {
                    result = self.value(index, &facts, source);
                }
            }
            Operation::Update {
                destination,
                operator,
                source,
                ..
            } => {
                written = Some(destination);
                if let Value::Immediate { width, bits } = source
                    && width == self.width
                    && let Some(place) = self.place(index, destination)
                {
                    result = place.get(&facts).update(operator, bits);
                }
            }
            Operation::SetCondition { destination, .. } | Operation::Shift { destination, .. } => {
                written = Some(destination);
            }
            _ => {}
        }
        for (index, register) in facts.registers.iter_mut().enumerate() {
            if effects.defs.contains_gpr(ENCODED_REGS[index]) {
                *register = Fact::default();
                facts.zero_extended &= !(1 << index);
            }
        }
        if effects.writes_memory {
            match written {
                Some(Location::Memory { address, width }) => {
                    // A1 and the final operand check protect private slots from
                    // any store for which we cannot resolve a frame address.
                    if let Some(start) =
                        self.frame[index].and_then(|frame| frame.effective_stack(address))
                    {
                        let end = start.saturating_add(i64::from(width.bits() / 8));
                        let size = i64::from(self.width.bits() / 8);
                        for (&offset, fact) in self.slots.iter().zip(&mut facts.slots) {
                            if offset < end && start < offset.saturating_add(size) {
                                *fact = Fact::default();
                            }
                        }
                    }
                }
                // An unfamiliar write may touch any tracked slot.
                _ => facts.slots.fill(Fact::default()),
            }
        }
        if let Some(place) = written.and_then(|location| self.place(index, location)) {
            *place.get_mut(&mut facts) = result;
            if self.width == Width::W32
                && let Place::Register(register) = place
            {
                facts.zero_extended |= 1 << (register as usize);
            }
        }
        facts
    }

    fn run(&self, cancel: Cancellation<'_>) -> Result<Bounds, Cancelled> {
        let instructions = &self.layout.function.instructions;
        let Some(entry) = self.layout.index(self.layout.function.entry_va) else {
            return Ok(Bounds::new());
        };
        let mut state = Facts::default();
        for (position, register) in ARG_REGS.into_iter().enumerate() {
            let argument = 1 << position;
            state.registers[register as usize] = Fact {
                at_most: argument,
                argument,
                ..Fact::default()
            };
        }
        let mut before = vec![None; instructions.len()];
        before[entry] = Some(state);
        let mut pending = VecDeque::from([entry]);
        let mut queued = vec![false; instructions.len()];
        queued[entry] = true;
        let mut budget = instructions.len() * 32;
        while let Some(index) = pending.pop_front() {
            cancel.check()?;
            queued[index] = false;
            let successors = self.layout.successors(index);
            if successors.len() + 1 > budget {
                return Ok(Bounds::new());
            }
            budget -= successors.len() + 1;
            let state = self.transfer(index, before[index].expect("queued states are reached"));
            for &next in successors {
                let mut incoming = self.refine(index, next, state);
                let Some(rsp) = self.frame[next].and_then(|frame| frame.alias(Gpr::Rsp)) else {
                    return Ok(Bounds::new());
                };
                for (&offset, fact) in self.slots.iter().zip(&mut incoming.slots) {
                    if offset < rsp {
                        *fact = Fact::default();
                    }
                }
                let changed = match &mut before[next] {
                    Some(previous) => previous.join(incoming),
                    empty @ None => {
                        *empty = Some(incoming);
                        true
                    }
                };
                if changed && !queued[next] {
                    pending.push_back(next);
                    queued[next] = true;
                }
            }
        }
        Ok(instructions
            .iter()
            .zip(before)
            .filter_map(|(instruction, facts)| {
                let facts = facts?;
                let masks = std::array::from_fn(|index| {
                    if self.width == Width::W64 || facts.zero_extended & (1 << index) != 0 {
                        facts.registers[index].below
                    } else {
                        0
                    }
                });
                masks
                    .iter()
                    .any(|&mask| mask != 0)
                    .then_some((instruction.source.va, (instruction.source, masks)))
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{AddressWidth, Function, Instruction, SCHEMA_VERSION, frame::StackAlias};

    #[test]
    fn a_partial_stack_store_clears_the_overlapping_slot_bound() {
        let store = |at, displacement, width| Instruction {
            source: Source {
                va: at,
                rva: None,
                byte_len: 1,
            },
            operation: Operation::Move {
                destination: Location::Memory {
                    address: Address {
                        width: AddressWidth::W64,
                        base: Some(Gpr::Rsp),
                        index: None,
                        scale: 1,
                        displacement,
                    },
                    width,
                },
                source: Value::Immediate { bits: 0, width },
                extend: Extend::None,
            },
        };
        let function = Function {
            schema_version: SCHEMA_VERSION,
            entry_va: 1,
            instructions: vec![
                store(1, 12, Width::W32),
                store(2, 15, Width::W8),
                store(3, 16, Width::W8),
            ],
            warnings: Vec::new(),
            jump_tables: Vec::new(),
            indirect_targets: Vec::new(),
            shortcut_reads: Vec::new(),
            seh: None,
            cxx_eh: None,
        };
        let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
        let mut frame = State::entry();
        frame.stack_alias[Gpr::Rsp as usize] = StackAlias::Exact(-24);
        let states = [Some(frame); 3];
        let analysis = Analysis::new(&layout, &states, Width::W32);
        assert_eq!(analysis.slots, [-12]);

        let mut incoming = Facts::default();
        incoming.slots[0] = Fact {
            below: 1,
            at_most: 1,
            ..Fact::default()
        };
        assert_eq!(analysis.transfer(1, incoming).slots[0].below, 0);
        assert_eq!(analysis.transfer(1, incoming).slots[0].at_most, 0);
        assert_eq!(analysis.transfer(2, incoming).slots[0].below, 1);
    }
}
