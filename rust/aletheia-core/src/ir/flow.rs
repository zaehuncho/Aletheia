use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{
    Alu, Extend, Function, Gpr, Location, MaskLocation, Operation, Register, RegisterPart,
    RepeatByteOperator, ShiftCount, Value, Width, accumulator_halves,
};
use std::collections::VecDeque;

pub(crate) struct Layout<'a> {
    pub function: &'a Function,
    successors: Vec<Vec<usize>>,
    pub predecessors: Vec<Vec<usize>>,
    bad_linears: Vec<usize>,
    joins: Vec<usize>,
    pub overlapping: bool,
}

impl<'a> Layout<'a> {
    pub fn new(function: &'a Function, cancel: Cancellation<'_>) -> Result<Self, Cancelled> {
        let len = function.instructions.len();
        let mut layout = Self {
            function,
            successors: vec![Vec::new(); len],
            predecessors: vec![Vec::new(); len],
            bad_linears: Vec::with_capacity(len + 1),
            joins: Vec::with_capacity(len + 1),
            overlapping: false,
        };
        layout.bad_linears.push(0);
        let mut previous_end = None;
        for (index, instruction) in function.instructions.iter().enumerate() {
            cancel.check()?;
            layout.overlapping |= previous_end.is_some_and(|end| end > instruction.source.va);
            previous_end = instruction.source.next_va();
            let successors = function.successors(instruction);
            let mut resolved: Vec<_> = successors
                .addresses()
                .filter_map(|va| layout.index(va))
                .collect();
            resolved.sort_unstable();
            resolved.dedup();
            for &next in &resolved {
                layout.predecessors[next].push(index);
            }
            let invalid = !successors.linear || resolved.as_slice() != [index + 1];
            layout.successors[index] = resolved;
            layout
                .bad_linears
                .push(layout.bad_linears[index] + usize::from(invalid));
        }
        layout.joins.push(0);
        for (index, predecessors) in layout.predecessors.iter().enumerate() {
            let incoming = predecessors.len() + usize::from(layout.va(index) == function.entry_va);
            layout
                .joins
                .push(layout.joins[index] + usize::from(incoming != 1));
        }
        Ok(layout)
    }

    pub fn va(&self, index: usize) -> u64 {
        self.function.instructions[index].source.va
    }

    pub fn index(&self, va: u64) -> Option<usize> {
        self.function
            .instructions
            .binary_search_by_key(&va, |instruction| instruction.source.va)
            .ok()
    }

    /// The instructions in [start, end) fall through in order to `end`.
    /// The region has no independent entry after its first instruction.
    pub fn straight(&self, start: usize, end: usize) -> bool {
        start < end
            && self.bad_linears[start] == self.bad_linears[end]
            && self.joins[start + 1] == self.joins[end]
    }

    pub fn falls_through(&self, at: usize) -> bool {
        self.bad_linears[at] == self.bad_linears[at + 1]
    }

    pub fn successors(&self, at: usize) -> &[usize] {
        &self.successors[at]
    }

    pub fn has_incoming(&self, at: usize, from: &[usize]) -> bool {
        self.va(at) != self.function.entry_va
            && self.predecessors[at].len() == from.len()
            && from
                .iter()
                .all(|source| self.predecessors[at].contains(source))
    }

    pub fn needs_label(&self, index: usize) -> bool {
        if index == 0 {
            return !self.predecessors[0].is_empty();
        }
        self.predecessors[index].as_slice() != [index - 1]
            || self.bad_linears[index] != self.bad_linears[index - 1]
            || self.va(index) == self.function.entry_va
    }

    pub fn straight_end(&self, start: usize) -> usize {
        let operation_end = self
            .bad_linears
            .partition_point(|count| *count <= self.bad_linears[start])
            - 1;
        let join = self
            .joins
            .partition_point(|count| *count <= self.joins[start + 1])
            - 1;
        operation_end.min(join)
    }
}

const FLAGS: usize = 16;
const COUNT: usize = FLAGS + 1;

/// Identities of the register and flag definitions. Each CFG join has stable
/// phi definitions (one variable per column) before processing any predecessor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Definition {
    Entry,
    Write(usize),
    Phi(usize),
}

type State = [Definition; COUNT];

pub(crate) struct Ssa {
    before: Vec<Option<State>>,
    after: Vec<Option<State>>,
}

impl Ssa {
    pub fn build(layout: &Layout<'_>, cancel: Cancellation<'_>) -> Result<Self, Cancelled> {
        Self::build_with_calls(layout, false, cancel)
    }

    pub fn build_with_opaque_calls(
        layout: &Layout<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        Self::build_with_calls(layout, true, cancel)
    }

    fn build_with_calls(
        layout: &Layout<'_>,
        opaque_calls: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let len = layout.function.instructions.len();
        let mut result = Self {
            before: vec![None; len],
            after: vec![None; len],
        };
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(result);
        };
        let entry_definition = if layout.predecessors[entry].is_empty() {
            Definition::Entry
        } else {
            Definition::Phi(entry)
        };
        result.before[entry] = Some([entry_definition; COUNT]);
        let mut queue = VecDeque::from([entry]);
        while let Some(index) = queue.pop_front() {
            cancel.check()?;
            let mut state = result.before[index].expect("only reached instructions are queued");
            define(
                &layout.function.instructions[index].operation,
                &mut state,
                index,
                opaque_calls,
            );
            result.after[index] = Some(state);
            for &successor in &layout.successors[index] {
                if result.before[successor].is_none() {
                    // Phi identities do not depend on visit order. One visit
                    // per instruction suffices, including back edges.
                    let incoming = if layout.predecessors[successor].len() > 1 {
                        [Definition::Phi(successor); COUNT]
                    } else {
                        state
                    };
                    result.before[successor] = Some(incoming);
                    queue.push_back(successor);
                }
            }
        }
        Ok(result)
    }

    pub fn register(&self, at: usize, register: Gpr) -> Option<Definition> {
        self.before[at].map(|versions| versions[register as usize])
    }

    pub fn flags(&self, at: usize) -> Option<Definition> {
        self.before[at].map(|versions| versions[FLAGS])
    }

    pub(crate) fn flags_after(&self, at: usize) -> Option<Definition> {
        self.after[at].map(|versions| versions[FLAGS])
    }

    pub fn register_after(&self, at: usize, register: Gpr) -> Option<Definition> {
        self.after[at].map(|versions| versions[register as usize])
    }
}

pub(crate) fn written_registers(operation: &Operation) -> [Option<Register>; 3] {
    let single = match *operation {
        Operation::RepeatByte { operator } => {
            return [
                Some(RepeatByteOperator::COUNT),
                Some(RepeatByteOperator::DESTINATION),
                (operator == RepeatByteOperator::Copy).then_some(operator.source()),
            ];
        }
        Operation::Move {
            destination: Location::Register { register },
            ..
        }
        | Operation::Update {
            destination: Location::Register { register },
            ..
        }
        | Operation::CarryArithmetic {
            destination: Location::Register { register },
            ..
        }
        | Operation::Shift {
            destination: Location::Register { register },
            ..
        }
        | Operation::DoubleShift {
            destination: Location::Register { register },
            ..
        }
        | Operation::CarryRotate {
            destination: Location::Register { register },
            ..
        }
        | Operation::Negate {
            destination: Location::Register { register },
        }
        | Operation::SetCondition {
            destination: Location::Register { register },
            ..
        }
        | Operation::XmmToBits {
            destination: Location::Register { register },
            ..
        }
        | Operation::MoveMask {
            destination: MaskLocation::Gpr { register },
            ..
        } => Some(register),
        Operation::Address { destination, .. }
        | Operation::ConditionalMove { destination, .. }
        | Operation::ScalarToSigned { destination, .. }
        | Operation::ScalarToUnsigned { destination, .. }
        | Operation::HalfToInteger { destination, .. }
        | Operation::Multiply { destination, .. }
        | Operation::BitScanForward { destination, .. }
        | Operation::BitScanReverse { destination, .. }
        | Operation::BitComplement { destination, .. }
        | Operation::BitReset { destination, .. }
        | Operation::BitSet { destination, .. }
        | Operation::BitNot { destination, .. }
        | Operation::FlaglessShift { destination, .. }
        | Operation::FlaglessRotateRight { destination, .. }
        | Operation::Pop { destination } => Some(destination),
        Operation::SignExtendDividend { width: Width::W8 } => Some(Register {
            parent: Gpr::Rax,
            part: RegisterPart::Low16,
        }),
        Operation::SignExtendDividend { width } => Some(accumulator_halves(width).1),
        Operation::SignedDivide { divisor: operand }
        | Operation::UnsignedDivide { divisor: operand }
        | Operation::WideMultiply {
            factor: operand, ..
        } => {
            if operand.width() == Width::W8 {
                return [
                    Some(Register {
                        parent: Gpr::Rax,
                        part: RegisterPart::Low16,
                    }),
                    None,
                    None,
                ];
            }
            let (low, high) = accumulator_halves(operand.width());
            return [Some(low), Some(high), None];
        }
        _ => None,
    };
    [single, None, None]
}

pub(crate) fn written_register(operation: &Operation, parent: Gpr) -> Option<Register> {
    written_registers(operation)
        .into_iter()
        .flatten()
        .find(|register| register.parent == parent)
}

fn bit_offset(part: RegisterPart) -> u32 {
    if part == RegisterPart::High8 { 8 } else { 0 }
}

pub(crate) fn covers_register(written: Register, read: Register) -> bool {
    if written.parent != read.parent {
        return false;
    }
    let written_mask = match written.part {
        RegisterPart::Low32 | RegisterPart::Full64 => u64::MAX,
        _ => written.part.width().mask() << bit_offset(written.part),
    };
    let read_mask = read.part.width().mask() << bit_offset(read.part);
    (written_mask & read_mask) == read_mask
}

pub(crate) fn constant_written(operation: &Operation, read: Register) -> Option<u64> {
    let written = written_register(operation, read.parent)?;
    let bits = match *operation {
        Operation::Move {
            source: Value::Immediate { width, bits },
            extend: Extend::None,
            ..
        } if width == written.part.width() => bits & width.mask(),
        Operation::Update {
            destination,
            operator: Alu::Xor | Alu::Subtract,
            source: Value::Read { location },
            ..
        } if destination == location && matches!(destination, Location::Register { .. }) => 0,
        _ => return None,
    };
    register_projection(bits, written, read)
}

/// Follow width-preserving register copies to their reaching definition.
pub(crate) fn full_register_origin(
    layout: &Layout<'_>,
    ssa: &Ssa,
    mut register: Gpr,
    mut definition: Definition,
) -> Option<(Gpr, Definition)> {
    for _ in 0..16 {
        definition = super::calls::definition_at_join(layout, ssa, register, definition);
        if let Definition::Write(write) = definition
            && let Operation::Move {
                destination: Location::Register { register: target },
                source:
                    Value::Read {
                        location: Location::Register { register: source },
                    },
                extend: Extend::None,
            } = layout.function.instructions[write].operation
            && target.parent == register
            && target.part == RegisterPart::Full64
            && source.part == RegisterPart::Full64
        {
            register = source.parent;
            definition = ssa.register(write, register)?;
            continue;
        }
        return Some((register, definition));
    }
    None
}

/// Project an exact value written to `written` onto the lanes needed by `read`.
pub(crate) fn register_projection(bits: u64, written: Register, read: Register) -> Option<u64> {
    covers_register(written, read).then(|| {
        (((bits & written.part.width().mask()) << bit_offset(written.part))
            >> bit_offset(read.part))
            & read.part.width().mask()
    })
}

fn define(operation: &Operation, state: &mut State, at: usize, opaque_calls: bool) {
    let definition = Definition::Write(at);
    for register in written_registers(operation).into_iter().flatten() {
        state[register.parent as usize] = definition;
    }
    match operation {
        Operation::Push { .. } | Operation::Pop { .. } => state[Gpr::Rsp as usize] = definition,
        Operation::Call { .. } if opaque_calls => state.fill(definition),
        Operation::Call { .. } => {
            for register in [
                Gpr::Rax,
                Gpr::Rcx,
                Gpr::Rdx,
                Gpr::R8,
                Gpr::R9,
                Gpr::R10,
                Gpr::R11,
            ] {
                state[register as usize] = definition;
            }
            state[FLAGS] = definition;
        }
        Operation::Shift {
            count: ShiftCount::Immediate(0),
            ..
        }
        | Operation::DoubleShift {
            count: ShiftCount::Immediate(0),
            ..
        }
        | Operation::CarryRotate {
            count: ShiftCount::Immediate(0),
            ..
        } => {}
        Operation::Compare { .. }
        | Operation::ScalarCompare { .. }
        | Operation::Update { .. }
        | Operation::CarryArithmetic { .. }
        | Operation::Multiply { .. }
        | Operation::WideMultiply { .. }
        | Operation::SignedDivide { .. }
        | Operation::UnsignedDivide { .. }
        | Operation::BitTest { .. }
        | Operation::BitScanForward { .. }
        | Operation::BitScanReverse { .. }
        | Operation::BitComplement { .. }
        | Operation::BitReset { .. }
        | Operation::BitSet { .. }
        | Operation::Negate { .. }
        // A CL shift may keep its flags, and a rotate preserves some flags.
        // The aggregate SSA column still changes on a possible write.
        | Operation::Shift { .. }
        | Operation::DoubleShift { .. }
        | Operation::CarryRotate { .. }
        | Operation::CarryControl { .. } => state[FLAGS] = definition,
        _ => {}
    }
}
