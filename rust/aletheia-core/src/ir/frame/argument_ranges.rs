//! Unsigned bounds through branches and loops in a closed C projection.
//!
//! The caller checks every non-frame operand before using these bounds.
//! Only fixed frame slots participate in the dataflow. Other accepted stores
//! are through caller objects, which are separate from this frame under A1.

use super::{
    ARG_REGS, CallSpillBoundary, ENCODED_REGS, IndexEvidence, PrivateWriteBounds, State,
    WIN64_HOME_BYTES, private_slot,
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::proven_constant;
use crate::ir::flow::{Layout, Ssa, constant_written};
use crate::ir::hardware_divide::is_division;
use crate::ir::liveness::{Flag, RegSet};
use crate::ir::{
    Address, Alu, Condition, Extend, FlagEffects, Gpr, Location, Operation, Register, RegisterPart,
    Source, Value, Width, liveness,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_SLOTS: usize = 24;
const MAX_INSTRUCTIONS: usize = 4096;
const ALL_ARGUMENTS: u8 = (1 << ARG_REGS.len()) - 1;
const MAX_FLOOR: u8 = 4;

#[derive(Default)]
pub(super) struct Ranges {
    full: Bounds,
    low: Bounds,
}

#[derive(Clone, Copy)]
struct Bound {
    strict: u8,
    adjacent: u8,
    at_most: u8,
    floor: u8,
}

type Bounds = BTreeMap<u64, (Source, [Bound; 16])>;

impl Ranges {
    pub(super) fn recover(
        layout: &Layout<'_>,
        frame: &[Option<State>],
        call_boundary: Option<CallSpillBoundary<'_>>,
        private_writes: Option<PrivateWriteBounds<'_>>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let instructions = &layout.function.instructions;
        if layout.overlapping
            || instructions.len() > MAX_INSTRUCTIONS
            || !instructions
                .iter()
                .any(|instruction| indexed_operand(&instruction.operation))
        {
            return Ok(Self::default());
        }
        let divisors = instructions
            .iter()
            .enumerate()
            .filter_map(|(at, instruction)| match instruction.operation {
                Operation::UnsignedDivide {
                    divisor: Location::Register { register },
                } if register.part == RegisterPart::Full64 => Some((at, register)),
                _ => None,
            })
            .collect::<Vec<_>>();
        let mut divides_by_two = BTreeSet::new();
        if !divisors.is_empty() {
            let ssa = Ssa::build(layout, cancel)?;
            for (at, register) in divisors {
                cancel.check()?;
                if proven_constant(layout, &ssa, at, register).is_some_and(|(bits, _)| bits == 2) {
                    divides_by_two.insert(at);
                }
            }
        }
        Ok(Self {
            full: Analysis::new(layout, frame, Width::W64, call_boundary, private_writes)
                .run(&divides_by_two, cancel)?,
            low: Analysis::new(layout, frame, Width::W32, call_boundary, private_writes)
                .run(&divides_by_two, cancel)?,
        })
    }

    pub(super) fn contains(
        &self,
        index: IndexEvidence,
        width: Width,
        offset: i64,
        pointer_argument: u8,
    ) -> bool {
        let adjacent = offset == 1 && width == Width::W8 && index.stride == 1;
        if offset < 0 {
            return width == Width::W8
                && index.stride == 1
                && self
                    .full
                    .get(&index.source.va)
                    .is_some_and(|(source, bounds)| {
                        let bound = bounds[index.register as usize];
                        // The index is at most the original count. Subtracting
                        // a positive bias leaves a strict bound only if it
                        // cannot first underflow.
                        *source == index.source
                            && offset.unsigned_abs() <= u64::from(bound.floor)
                            && bound.at_most & !(1 << (pointer_argument - 1)) != 0
                    });
        }
        if offset != 0 && !adjacent {
            return false;
        }
        let proves = |bounds: &Bounds| {
            bounds
                .get(&index.source.va)
                .is_some_and(|(source, bounds)| {
                    let bound = bounds[index.register as usize];
                    let arguments = if adjacent {
                        bound.adjacent
                    } else {
                        bound.strict
                    };
                    *source == index.source && arguments & !(1 << (pointer_argument - 1)) != 0
                })
        };
        match (width, index.stride) {
            (Width::W8, 1) => proves(&self.full),
            (Width::W32, 4) => proves(&self.full) || proves(&self.low),
            _ => false,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.full.is_empty() && self.low.is_empty()
    }
}

pub(super) fn prove_entry_partition(
    layout: &Layout<'_>,
    frame: &[Option<State>],
    (subtract, capacity, used): (usize, Gpr, Gpr),
    (add, destination): (usize, Gpr),
    call_boundary: CallSpillBoundary<'_>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    if layout.overlapping || layout.function.instructions.len() > MAX_INSTRUCTIONS {
        return Ok(false);
    }
    let analysis = Analysis::new(layout, frame, Width::W64, Some(call_boundary), None);
    let before = analysis.solve(&BTreeSet::new(), cancel)?;
    let (Some(before_subtract), Some(before_add)) = (
        before.get(subtract).copied().flatten(),
        before.get(add).copied().flatten(),
    ) else {
        return Ok(false);
    };
    let capacity = before_subtract.registers[capacity as usize].argument;
    let used = before_subtract.registers[used as usize].below;
    let destination = before_add.registers[destination as usize].argument;
    Ok(capacity & used != 0 && destination != 0 && destination & capacity == 0)
}

fn indexed_operand(operation: &Operation) -> bool {
    let indexed = |location| {
        matches!(
            location,
            Location::Memory {
                address: Address {
                    index: Some(_),
                    scale: 1,
                    ..
                },
                width: Width::W8
            } | Location::Memory {
                address: Address {
                    index: Some(_),
                    scale: 4,
                    ..
                },
                width: Width::W32
            }
        )
    };
    let read = |value| matches!(value, Value::Read { location } if indexed(location));
    match *operation {
        Operation::Address {
            address: Address { index: Some(_), .. },
            ..
        } => true,
        // Compilers also materialize an indexed address in a register before
        // the memory operand. The range pass does not certify this ADD as an
        // address. The provenance pass checks its exact argument base and use.
        Operation::Update {
            destination: Location::Register { register: target },
            operator: Alu::Add,
            source:
                Value::Read {
                    location: Location::Register { register: input },
                },
            ..
        } if target.part == RegisterPart::Full64 && input.part == RegisterPart::Full64 => true,
        Operation::Move {
            destination,
            source,
            ..
        }
        | Operation::Update {
            destination,
            source,
            ..
        } => indexed(destination) || read(source),
        Operation::Compare { left, right, .. } | Operation::Multiply { left, right, .. } => {
            read(left) || read(right)
        }
        _ => false,
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Fact {
    // Capping keeps the loop lattice small while proving short end offsets.
    floor: u8,
    below: u8,
    at_most: u8,
    argument: u8,
    zero: bool,
    even: bool,
    low_bit_of: u8,
}

impl Fact {
    fn constant(value: u64) -> Self {
        Self {
            floor: value.min(u64::from(MAX_FLOOR)) as u8,
            at_most: if value == 0 { ALL_ARGUMENTS } else { 0 },
            zero: value == 0,
            even: value.is_multiple_of(2),
            ..Self::default()
        }
    }

    fn join(self, incoming: Self) -> Self {
        Self {
            floor: self.floor.min(incoming.floor),
            below: self.below & incoming.below,
            at_most: self.at_most & incoming.at_most,
            argument: self.argument & incoming.argument,
            zero: self.zero && incoming.zero,
            even: self.even && incoming.even,
            low_bit_of: self.low_bit_of & incoming.low_bit_of,
        }
    }

    fn update(self, operator: Alu, count: u64) -> Self {
        let mut result = match (operator, count) {
            (Alu::Add, 1) if self.below != 0 => Self {
                floor: (self.floor + 1).min(MAX_FLOOR),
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
        };
        result.even =
            self.even && count.is_multiple_of(2) && matches!(operator, Alu::Add | Alu::Subtract);
        result
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Facts {
    registers: [Fact; 16],
    slots: [Fact; MAX_SLOTS],
    zero_extended: u16,
    positive_arguments: u8,
    even_arguments: u8,
    // Equal at this point at the analysis width. Each mask excludes itself.
    copies: [u16; 16],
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
        for (left, right) in self.copies.iter_mut().zip(incoming.copies) {
            *left &= right;
        }
        self.zero_extended &= incoming.zero_extended;
        self.positive_arguments &= incoming.positive_arguments;
        self.even_arguments &= incoming.even_arguments;
        *self != prior
    }

    fn mark_positive(&mut self, arguments: u8) {
        if arguments & !self.positive_arguments == 0 {
            return;
        }
        self.positive_arguments |= arguments;
        for fact in self.registers.iter_mut().chain(&mut self.slots) {
            if fact.zero {
                fact.below |= arguments;
            }
        }
    }

    fn refine_place(&mut self, place: Place, mut refine: impl FnMut(&mut Fact)) {
        match place {
            Place::Register(register) => {
                let peers = self.copies[register as usize] | (1 << (register as usize));
                for (index, fact) in self.registers.iter_mut().enumerate() {
                    if peers & (1 << index) != 0 {
                        refine(fact);
                    }
                }
            }
            Place::Slot(index) => refine(&mut self.slots[index]),
        }
    }
}

struct Analysis<'a, 'f> {
    layout: &'a Layout<'f>,
    frame: &'a [Option<State>],
    width: Width,
    slots: Vec<i64>,
    call_boundary: Option<CallSpillBoundary<'a>>,
    private_writes: Option<PrivateWriteBounds<'a>>,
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
    fn new(
        layout: &'a Layout<'f>,
        frame: &'a [Option<State>],
        width: Width,
        call_boundary: Option<CallSpillBoundary<'a>>,
        private_writes: Option<PrivateWriteBounds<'a>>,
    ) -> Self {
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
            call_boundary,
            private_writes,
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
        let taken = target_va == self.layout.va(next);
        let nonzero = matches!(
            (condition, taken),
            (Condition::NotEqual, true) | (Condition::Equal, false)
        );
        if nonzero && let Some(register) = self.decrement_before(branch) {
            facts.refine_place(Place::Register(register), |fact| {
                fact.floor = fact.floor.max(1)
            });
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
            operator,
            right,
            flags,
        } = instructions[compare].operation
        else {
            return facts;
        };
        if left.width() != self.width || right.width() != self.width {
            return facts;
        }
        let zero = matches!(
            (condition, taken),
            (Condition::Equal, true) | (Condition::NotEqual, false)
        );
        if zero && self.width == Width::W64 {
            let value = self.value(compare, &facts, left);
            match (operator, flags) {
                (Alu::And, FlagEffects::Logical) if left == right => {
                    facts.even_arguments |= value.low_bit_of;
                }
                (Alu::And, FlagEffects::Logical)
                    if matches!(right, Value::Immediate { bits: 1, .. }) =>
                {
                    facts.even_arguments |= value.argument;
                }
                (Alu::Subtract, FlagEffects::Arithmetic)
                    if matches!(right, Value::Immediate { bits: 0, .. }) =>
                {
                    facts.even_arguments |= value.low_bit_of;
                }
                _ => {}
            }
        }
        if operator == Alu::And && flags == FlagEffects::Logical && left == right && nonzero {
            self.raise_floor(
                compare,
                &mut facts,
                left,
                Value::Immediate {
                    width: self.width,
                    bits: 0,
                },
                1,
            );
            return facts;
        }
        if operator != Alu::Subtract || flags != FlagEffects::Arithmetic {
            return facts;
        }
        let refine = |facts: &mut Facts, tested, limit, strict: bool| {
            let Value::Read { location } = tested else {
                return;
            };
            let Some(place) = self.place(compare, location) else {
                return;
            };
            let limit = self.value(compare, facts, limit);
            facts.refine_place(place, |fact| {
                let upper = limit.argument | limit.at_most | limit.below;
                fact.at_most |= upper;
                fact.below |= if strict { upper } else { limit.below };
            });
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

    /// Follow a cleanup loop's zero flag through intervening stores. A
    /// nonzero edge also establishes a lower bound on the decremented
    /// register when nothing between the decrement and branch writes it.
    fn decrement_before(&self, branch: usize) -> Option<Gpr> {
        const MAX_PREDECESSORS: usize = 8;
        let instructions = &self.layout.function.instructions;
        let mut at = branch;
        let mut clobbered = RegSet::EMPTY;
        for _ in 0..MAX_PREDECESSORS {
            let previous = at.checked_sub(1)?;
            if !self.layout.has_incoming(at, &[previous]) || !self.layout.falls_through(previous) {
                return None;
            }
            let operation = &instructions[previous].operation;
            let effects = liveness::effects(operation);
            if effects.untracked || matches!(operation, Operation::Call { .. }) {
                return None;
            }
            if effects.defs.contains_flag(Flag::Zero) {
                let Operation::Update {
                    destination: Location::Register { register },
                    operator: Alu::Subtract,
                    source: Value::Immediate { width, bits: 1 | 2 },
                    flags: FlagEffects::Arithmetic | FlagEffects::PreserveCarry,
                } = *operation
                else {
                    return None;
                };
                return (width == self.width
                    && register.part.width() == self.width
                    && !clobbered.contains_gpr(register.parent))
                .then_some(register.parent);
            }
            clobbered = clobbered.union(effects.defs);
            at = previous;
        }
        None
    }

    fn raise_floor(&self, index: usize, facts: &mut Facts, tested: Value, limit: Value, delta: u8) {
        let Value::Read { location } = tested else {
            return;
        };
        if let Some(place) = self.place(index, location) {
            let floor = (self.value(index, facts, limit).floor + delta).min(MAX_FLOOR);
            if floor > 0 {
                facts.mark_positive(place.get(facts).argument);
                facts.refine_place(place, |fact| fact.floor = fact.floor.max(floor));
            }
        }
    }

    fn transfer(&self, index: usize, mut facts: Facts, divides_by_two: bool) -> Facts {
        let instruction = &self.layout.function.instructions[index];
        let operation = &instruction.operation;
        if matches!(operation, Operation::Call { .. }) {
            let boundary = self
                .call_boundary
                .and_then(|prove| prove(instruction.source.va));
            let minimum = self.frame[index]
                .and_then(|state| state.alias(Gpr::Rsp))
                .and_then(|rsp| rsp.checked_add(WIN64_HOME_BYTES));
            let (Some(boundary), Some(minimum)) = (boundary, minimum) else {
                return Facts::default();
            };
            if boundary < minimum || boundary > 0 {
                return Facts::default();
            }
            // A proved return may rewrite its entire outgoing area. Keep
            // only slots above it and facts about the immutable inputs.
            for (&offset, fact) in self.slots.iter().zip(&mut facts.slots) {
                if offset < boundary {
                    *fact = Fact::default();
                }
            }
            return Facts {
                slots: facts.slots,
                positive_arguments: facts.positive_arguments,
                even_arguments: facts.even_arguments,
                ..Facts::default()
            };
        }
        let effects = liveness::effects(operation);
        // On the successful edge of a divide, private slots and registers
        // outside the architectural result retain their facts.
        if effects.untracked && !is_division(operation) {
            return Facts::default();
        }
        let low_bit_of = if divides_by_two
            && self.width == Width::W64
            && facts.registers[Gpr::Rdx as usize].zero
        {
            facts.registers[Gpr::Rax as usize].argument
        } else {
            0
        };
        let mut written = None;
        let mut result = Fact::default();
        let mut copy_peers = 0;
        match *operation {
            Operation::Move {
                destination,
                source,
                extend,
            } => {
                written = Some(destination);
                if extend == Extend::None {
                    result = self.value(index, &facts, source);
                    if let (
                        Location::Register { register: target },
                        Value::Read {
                            location: Location::Register { register: input },
                        },
                    ) = (destination, source)
                    {
                        let source_index = input.parent as usize;
                        if target.part.width() == self.width && input.part.width() == self.width {
                            copy_peers = facts.copies[source_index] | (1 << source_index);
                        } else if self.width == Width::W64
                            && target.part == RegisterPart::Low32
                            && facts.registers[source_index].zero
                        {
                            result = Fact::constant(0);
                        }
                    }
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
            Operation::SetCondition { destination, .. }
            | Operation::Shift { destination, .. }
            | Operation::DoubleShift { destination, .. }
            | Operation::CarryRotate { destination, .. } => {
                written = Some(destination);
            }
            _ => {}
        }
        let mut clobbered = 0;
        for (index, register) in facts.registers.iter_mut().enumerate() {
            if effects.defs.contains_gpr(ENCODED_REGS[index]) {
                *register = Fact::default();
                facts.zero_extended &= !(1 << index);
                facts.copies[index] = 0;
                clobbered |= 1 << index;
            }
        }
        if clobbered != 0 {
            for peers in &mut facts.copies {
                *peers &= !clobbered;
            }
        }
        if low_bit_of != 0 {
            facts.registers[Gpr::Rdx as usize].low_bit_of = low_bit_of;
        }
        if effects.writes_memory {
            let fixed = match written {
                Some(Location::Memory { address, width }) => self.frame[index]
                    .and_then(|frame| frame.effective_stack(address))
                    .map(|start| (start, start.saturating_add(i64::from(width.bits() / 8)))),
                _ => None,
            };
            let bounded = self.private_writes.and_then(|prove| {
                let (start, end) = prove(instruction.source)?;
                let rsp = self.frame[index]?.alias(Gpr::Rsp)?;
                (rsp <= start && start < end && end <= 0).then_some((start, end))
            });
            if let Some((start, end)) = fixed.or(bounded) {
                let size = i64::from(self.width.bits() / 8);
                for (&offset, fact) in self.slots.iter().zip(&mut facts.slots) {
                    if offset < end && start < offset.saturating_add(size) {
                        *fact = Fact::default();
                    }
                }
            } else if self.private_writes.is_some()
                || !matches!(
                    written,
                    Some(Location::Memory {
                        address: Address { base: Some(_), .. },
                        ..
                    })
                )
            {
                // Indexed private buffers may alias a spill. The other
                // guarded walks separately confine register-based stores
                // outside the frame under A1.
                facts.slots.fill(Fact::default());
            }
        }
        if let Some(place) = written.and_then(|location| match location {
            Location::Register { register }
                if self.width == Width::W64 && register.part == RegisterPart::Low32 =>
            {
                Some(Place::Register(register.parent))
            }
            _ => self.place(index, location),
        }) {
            if let Place::Register(register) = place {
                let parent = register as usize;
                let target = Register {
                    parent: register,
                    part: if self.width == Width::W64 {
                        RegisterPart::Full64
                    } else {
                        RegisterPart::Low32
                    },
                };
                if let Some(bits) = constant_written(operation, target) {
                    result = Fact::constant(bits);
                }
                copy_peers &= !clobbered;
                facts.copies[parent] = copy_peers;
                for (index, peers) in facts.copies.iter_mut().enumerate() {
                    if copy_peers & (1 << index) != 0 {
                        *peers |= 1 << parent;
                    }
                }
                if self.width == Width::W32 {
                    facts.zero_extended |= 1 << parent;
                }
            }
            if result.zero {
                result.below |= facts.positive_arguments;
            }
            *place.get_mut(&mut facts) = result;
        }
        facts
    }

    fn solve(
        &self,
        divides_by_two: &BTreeSet<usize>,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<Option<Facts>>, Cancelled> {
        let instructions = &self.layout.function.instructions;
        let Some(entry) = self.layout.index(self.layout.function.entry_va) else {
            return Ok(Vec::new());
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
                return Ok(Vec::new());
            }
            budget -= successors.len() + 1;
            let state = self.transfer(
                index,
                before[index].expect("queued states are reached"),
                divides_by_two.contains(&index),
            );
            for &next in successors {
                let mut incoming = self.refine(index, next, state);
                let Some(rsp) = self.frame[next].and_then(|frame| frame.alias(Gpr::Rsp)) else {
                    return Ok(Vec::new());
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
        Ok(before)
    }

    fn run(
        &self,
        divides_by_two: &BTreeSet<usize>,
        cancel: Cancellation<'_>,
    ) -> Result<Bounds, Cancelled> {
        let before = self.solve(divides_by_two, cancel)?;
        Ok(self
            .layout
            .function
            .instructions
            .iter()
            .zip(before)
            .filter_map(|(instruction, facts)| {
                let facts = facts?;
                let bounds = std::array::from_fn(|index| {
                    let fact = facts.registers[index];
                    let strict =
                        if self.width == Width::W64 || facts.zero_extended & (1 << index) != 0 {
                            fact.below
                        } else {
                            0
                        };
                    // Two even values with a strict ordering differ by at
                    // least two. The byte at index + 1 is still in bounds.
                    let adjacent = if fact.even || fact.argument & facts.even_arguments != 0 {
                        strict & facts.even_arguments
                    } else {
                        0
                    };
                    Bound {
                        strict,
                        adjacent,
                        at_most: fact.at_most,
                        floor: fact.floor,
                    }
                });
                bounds
                    .iter()
                    .any(|bound| {
                        bound.strict != 0
                            || self.width == Width::W64 && bound.at_most != 0 && bound.floor != 0
                    })
                    .then_some((instruction.source.va, (instruction.source, bounds)))
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{AddressWidth, Function, Instruction, SCHEMA_VERSION, frame::StackAlias};

    #[test]
    fn partial_stack_and_absolute_stores_clear_affected_slot_bounds() {
        let store = |at, base, index, displacement, width| Instruction {
            source: Source {
                va: at,
                rva: None,
                byte_len: 1,
            },
            operation: Operation::Move {
                destination: Location::Memory {
                    address: Address {
                        width: AddressWidth::W64,
                        base,
                        index,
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
                store(1, Some(Gpr::Rsp), None, 12, Width::W32),
                store(2, Some(Gpr::Rsp), None, 15, Width::W8),
                store(3, Some(Gpr::Rsp), None, 16, Width::W8),
                store(4, None, None, 0x123400, Width::W8),
                store(5, Some(Gpr::Rsp), Some(Gpr::Rax), 0, Width::W8),
            ],
            warnings: Vec::new(),
            jump_tables: Vec::new(),
            indirect_targets: Vec::new(),
            shortcut_reads: Vec::new(),
            seh: None,
            cxx_eh: None,
            call_effects: Vec::new(),
        };
        let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
        let mut frame = State::entry();
        frame.stack_alias[Gpr::Rsp as usize] = StackAlias::Exact(-24);
        let states = [Some(frame); 5];
        let analysis = Analysis::new(&layout, &states, Width::W32, None, None);
        assert_eq!(analysis.slots, [-12]);

        let mut incoming = Facts::default();
        incoming.slots[0] = Fact {
            below: 1,
            at_most: 1,
            ..Fact::default()
        };
        assert_eq!(analysis.transfer(1, incoming, false).slots[0].below, 0);
        assert_eq!(analysis.transfer(1, incoming, false).slots[0].at_most, 0);
        assert_eq!(analysis.transfer(2, incoming, false).slots[0].below, 1);
        assert!(analysis.transfer(3, incoming, false).slots[0] == Fact::default());

        for (end, expected) in [(-12, 1), (-11, 0)] {
            let span = |source: Source| (source.va == 5).then_some((-24, end));
            let buffered = Analysis::new(&layout, &states, Width::W32, None, Some(&span));
            assert_eq!(
                buffered.transfer(4, incoming, false).slots[0].below,
                expected
            );
        }
        let unproved = Analysis::new(&layout, &states, Width::W32, None, Some(&|_| None));
        assert_eq!(unproved.transfer(4, incoming, false).slots[0].below, 0);
    }
}
