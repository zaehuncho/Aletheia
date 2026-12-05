//! C projections for Win64 carry arithmetic, controls and rotations.

use super::{
    Builder, double_shift, memory_operand,
    predicates::{CapturedFlag, reaching_flag_sources},
};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{BranchPredicate, CompareOperator, PredicateOperation};
use crate::decompile::native::comparison_predicate;
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::{self, Flag, RegSet};
use crate::ir::{
    Alu, CarryControl, CarryOp, CarryRotateDirection, Condition, FlagEffects, Gpr, Location,
    Operation, ShiftCount, Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CARRY: RegSet = RegSet::flag(Flag::Carry);
pub(super) const ROTATE_RESULT: &str = "carry_rotate_result";
pub(super) const LEFT: &str = "carry_left";
pub(super) const RIGHT: &str = "carry_right";
pub(super) const RESULT: &str = "carry_result";

pub(super) fn register_update(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::Update {
            destination: Location::Register { register },
            operator: Alu::Add | Alu::Subtract,
            flags: FlagEffects::Arithmetic,
            ..
        } if register.parent != Gpr::Rsp
    )
}

#[derive(Default)]
pub(super) struct ArithmeticInputs {
    consumers: BTreeMap<u64, BTreeSet<u64>>,
    sources: BTreeSet<u64>,
}

impl ArithmeticInputs {
    pub(super) fn collect(
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Result<Self, u64>, Cancelled> {
        let instructions = &layout.function.instructions;
        let source = |at: usize| match instructions[at].operation {
            Operation::CarryControl { .. }
            | Operation::CarryRotate { .. }
            | Operation::CarryArithmetic { .. }
            | Operation::BitTest { .. }
            | Operation::Compare {
                flags: FlagEffects::Logical,
                ..
            }
            | Operation::Negate {
                destination: Location::Register { .. },
            }
            | Operation::Update {
                destination: Location::Register { .. },
                flags: FlagEffects::Logical,
                ..
            }
            | Operation::Update {
                destination: Location::Register { .. },
                operator: Alu::Add | Alu::Subtract,
                flags: FlagEffects::Arithmetic,
                ..
            } => true,
            Operation::Compare {
                left,
                right,
                flags: FlagEffects::Arithmetic,
                operator: Alu::Subtract,
            } => left.width() == right.width(),
            Operation::DoubleShift { .. } => double_shift::distance(layout, ssa, at).is_some(),
            _ => false,
        };
        let mut inputs = Self::default();
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            if !matches!(instruction.operation, Operation::CarryArithmetic { .. })
                || ssa.flags(at).is_none()
            {
                continue;
            }
            let va = instruction.source.va;
            let Some(sources) =
                reaching_flag_sources(layout, ssa, at, Some(CARRY), source, cancel)?
            else {
                return Ok(Err(va));
            };
            inputs.sources.extend(&sources);
            inputs.consumers.insert(va, sources);
        }
        Ok(Ok(inputs))
    }

    pub(super) fn publishes(&self, va: u64) -> bool {
        self.sources.contains(&va)
    }

    pub(super) fn memory_comparisons<'a>(
        &'a self,
        layout: &'a Layout<'_>,
    ) -> impl Iterator<Item = (u64, Width)> + 'a {
        self.sources.iter().filter_map(move |&va| {
            let Operation::Compare { left, right, .. } =
                layout.function.instructions[layout.index(va)?].operation
            else {
                return None;
            };
            memory_operand(left, right).map(|_| (va, left.width()))
        })
    }
}

pub(super) enum Input {
    Clear,
    Predicate(BranchPredicate),
    Captured(u64),
    DoubleShift(u64),
}

pub(super) fn incoming(layout: &Layout<'_>, ssa: &Ssa, consumer: usize) -> Option<Input> {
    let mut definition = ssa.flags(consumer)?;
    for _ in 0..32 {
        let Definition::Write(at) = definition else {
            return None;
        };
        let instruction = &layout.function.instructions[at];
        let operation = &instruction.operation;
        if !liveness::effects(operation).defs.intersects(CARRY) {
            definition = ssa.flags(at)?;
            continue;
        }
        return match *operation {
            Operation::CarryControl { .. }
            | Operation::CarryRotate { .. }
            | Operation::CarryArithmetic { .. } => Some(Input::Captured(instruction.source.va)),
            Operation::DoubleShift { .. } if double_shift::distance(layout, ssa, at).is_some() => {
                Some(Input::DoubleShift(instruction.source.va))
            }
            Operation::Compare {
                flags: FlagEffects::Logical,
                ..
            }
            | Operation::Update {
                flags: FlagEffects::Logical,
                ..
            } => Some(Input::Clear),
            _ if at + 1 == consumer
                && instruction.source.next_va() == Some(layout.va(consumer))
                && layout.has_incoming(consumer, &[at]) =>
            {
                let predicate = if let Operation::BitTest { base, bit } = *operation {
                    BranchPredicate {
                        source: instruction.source,
                        left: Value::Read {
                            location: Location::Register { register: base },
                        },
                        right: bit,
                        operation: PredicateOperation::SelectedBit,
                        comparison: CompareOperator::NotEqual,
                        signed: false,
                    }
                } else {
                    comparison_predicate(instruction, Condition::Below)?
                };
                memory_operand(predicate.left, predicate.right)
                    .is_none()
                    .then_some(Input::Predicate(predicate))
            }
            _ => None,
        };
    }
    None
}

impl Builder<'_> {
    fn incoming_carry(&mut self, va: u64) -> Option<String> {
        match incoming(self.layout, self.ssa, self.layout.index(va)?)? {
            Input::Clear => Some("0ULL".into()),
            Input::Predicate(predicate) => {
                self.references.folded.push(predicate.source.va);
                self.predicate(&predicate)
            }
            Input::Captured(va) => {
                self.references.folded.push(va);
                self.captures.need_flag(va, CapturedFlag::Carry);
                Some(CapturedFlag::Carry.name().into())
            }
            Input::DoubleShift(va) => {
                self.references.folded.push(va);
                self.captures.need_flag(va, CapturedFlag::DoubleShift);
                Some(double_shift::flag_test(
                    CapturedFlag::DoubleShift.name(),
                    1,
                    false,
                ))
            }
        }
    }

    pub(super) fn publish_carry(&mut self, va: u64, expression: &str) -> String {
        let carry = CapturedFlag::Carry;
        self.references.required = true;
        self.captures.emit_flag(va, carry);
        format!("{} = {expression}", carry.name())
    }

    // Compare and BT do not write integer registers. Capture their CF at
    // the producer, before a reused C variable can overwrite an operand.
    pub(super) fn register_carry_capture(
        &mut self,
        va: u64,
        operation: &Operation,
    ) -> Option<Option<String>> {
        if !self.carry_inputs.publishes(va) {
            return None;
        }
        let value = match *operation {
            Operation::Compare {
                left, right, flags, ..
            } if memory_operand(left, right).is_none() => {
                self.compare_carry_value(va, left, right, flags)
            }
            Operation::BitTest { base, bit } => {
                let predicate = BranchPredicate {
                    source: self.layout.function.instructions[self.layout.index(va)?].source,
                    left: Value::Read {
                        location: Location::Register { register: base },
                    },
                    right: bit,
                    operation: PredicateOperation::SelectedBit,
                    comparison: CompareOperator::NotEqual,
                    signed: false,
                };
                self.predicate(&predicate)
            }
            _ => return None,
        };
        Some(value.map(|value| self.publish_carry(va, &value)))
    }

    fn compare_carry_value(
        &mut self,
        va: u64,
        left: Value,
        right: Value,
        flags: FlagEffects,
    ) -> Option<String> {
        if flags == FlagEffects::Logical {
            return Some("0u".to_owned());
        }
        let left = self.operand_value(va, 0, left)?;
        let right = self.operand_value(va, 1, right)?;
        Some(format!("((uint64_t)({left}) < (uint64_t)({right}))"))
    }

    pub(super) fn update_carry(
        &mut self,
        va: u64,
        destination: Location,
        operator: Alu,
        source: Value,
        flags: FlagEffects,
    ) -> Option<String> {
        if flags == FlagEffects::Logical
            || operator == Alu::Subtract
                && source
                    == (Value::Read {
                        location: destination,
                    })
        {
            let assignment =
                self.assignment_without_carry_update(va, destination, operator, source)?;
            let carry = self.publish_carry(va, "0u");
            return Some(format!("{carry}, {assignment}"));
        }
        let left = self.value(
            va,
            Value::Read {
                location: destination,
            },
        )?;
        let right = self.operand_value(va, 1, source)?;
        let mask = destination.width().mask();
        let (syntax, carry) = match operator {
            Alu::Add => ("+", format!("({RIGHT} > ({mask:#x}ULL - {LEFT}))")),
            Alu::Subtract => ("-", format!("({LEFT} < {RIGHT})")),
            _ => return None,
        };
        self.carry_operands = true;
        let carry = self.publish_carry(va, &carry);
        let assignment = self.write(va, destination, format!("{LEFT} {syntax} {RIGHT}"))?;
        Some(format!(
            "{LEFT} = (uint64_t)({left}), {RIGHT} = (uint64_t)({right}), {carry}, {assignment}"
        ))
    }

    pub(super) fn arithmetic(
        &mut self,
        va: u64,
        destination: Location,
        operator: CarryOp,
        source: Value,
    ) -> Option<String> {
        let producers = self.carry_inputs.consumers.get(&va)?;
        self.references.folded.extend(producers);
        for &source in producers {
            self.captures.need_flag(source, CapturedFlag::Carry);
        }
        let carry = CapturedFlag::Carry.name();
        let packed = CapturedFlag::CarryArithmetic;
        let live = self.live_out(va).intersection(RegSet::FLAGS);
        let width = destination.width();
        let bits = width.bits();
        let rhs = if operator.operands_cancel(destination, source) {
            "0ULL".to_owned()
        } else {
            self.operand_value(va, 1, source)?
        };
        let carry_used = live.intersects(CARRY);
        let capture = |builder: &mut Self, expression: &str| {
            if !live.has_flags() {
                return None;
            }
            builder.captures.emit_flag(va, packed);
            let flags = packed.name();
            let copy = if carry_used {
                let copy = builder.publish_carry(va, &format!("{flags} & 1u"));
                format!(", {copy}")
            } else {
                String::new()
            };
            Some(format!("{flags} = {expression}{copy}"))
        };
        if let Location::Memory { address, .. } = destination
            && self.stack.local(self.layout.index(va)?, width).is_none()
        {
            let address = self.address(va, address)?;
            let name = match operator {
                CarryOp::Add => "adc",
                CarryOp::Subtract => "sbb",
            };
            let hook = format!("aletheia_mem_{name}_u{bits}");
            self.memory_shifts.insert(format!(
                "extern uint32_t {hook}(uint64_t address, uint64_t source, uint32_t carry);"
            ));
            self.references.required = true;
            let call = format!("{hook}({address}, (uint64_t)({rhs}), (uint32_t){carry})");
            let statement = capture(self, &call).unwrap_or_else(|| format!("(void){call}"));
            return Some(format!("{statement};"));
        }

        let lhs = if operator.operands_cancel(destination, source) {
            "0ULL".to_owned()
        } else {
            self.value(
                va,
                Value::Read {
                    location: destination,
                },
            )?
        };
        let syntax = match operator {
            CarryOp::Add => "+",
            CarryOp::Subtract => "-",
        };
        if !live.has_flags() {
            return self.write(
                va,
                destination,
                format!("(uint64_t)({lhs}) {syntax} (uint64_t)({rhs}) {syntax} (uint64_t){carry}"),
            );
        }
        self.carry_operands = true;
        self.carry_arithmetic_result = true;
        self.references.required = true;
        let flags = capture(self, &arithmetic_flags(operator, width, live))?;
        let mut text = format!(
            "{LEFT} = (uint64_t)({lhs}), {RIGHT} = (uint64_t)({rhs}), {RESULT} = ({LEFT} {syntax} {RIGHT} {syntax} (uint64_t){carry}) & {:#x}ULL, {flags}",
            width.mask(),
        );
        if !matches!(destination, Location::Register { register }
            if !self.live_out(va).intersects(RegSet::register_write(register)))
        {
            let assignment = self.write(va, destination, RESULT.to_owned())?;
            text.push_str(", ");
            text.push_str(assignment.strip_suffix(';')?);
        }
        text.push(';');
        Some(text)
    }

    pub(super) fn carry_control(&mut self, va: u64, control: CarryControl) -> Option<String> {
        let value = match control {
            CarryControl::Clear => "0".into(),
            CarryControl::Set => "1".into(),
            CarryControl::Complement => format!("!({})", self.incoming_carry(va)?),
        };
        self.references.required = true;
        self.captures.emit_flag(va, CapturedFlag::Carry);
        Some(format!("{} = {value};", CapturedFlag::Carry.name()))
    }

    pub(super) fn carry_rotate(
        &mut self,
        va: u64,
        destination: Location,
        direction: CarryRotateDirection,
        count: ShiftCount,
    ) -> Option<String> {
        let width = destination.width();
        let bits = width.bits();
        let raw_count = self.shift_count(va, count)?;
        let distance = count
            .immediate()
            .map(|count| ShiftCount::carry_rotation_distance(width, count));
        let incoming = if distance == Some(0) {
            "0ULL".into()
        } else {
            self.incoming_carry(va)?
        };
        let capture = distance != Some(0) && self.live_out(va).intersects(CARRY);
        let carry = CapturedFlag::Carry.name();
        if let Location::Memory { address, .. } = destination
            && self.stack.local(self.layout.index(va)?, width).is_none()
        {
            let address = self.address(va, address)?;
            let hook = format!("aletheia_mem_{}_u{bits}", direction.mnemonic());
            self.memory_shifts.insert(format!(
                "extern uint32_t {hook}(uint64_t address, uint32_t count, uint32_t carry);"
            ));
            self.references.required = true;
            let call =
                format!("{hook}({address}, (uint32_t)({raw_count}), (uint32_t)({incoming}))");
            if capture {
                self.captures.emit_flag(va, CapturedFlag::Carry);
                return Some(format!("{carry} = (uint8_t){call};"));
            }
            return Some(format!("(void){call};"));
        }
        let original = self.value(
            va,
            Value::Read {
                location: destination,
            },
        )?;
        if distance == Some(0) {
            return self.write(va, destination, original);
        }
        let original = format!("((uint64_t)({original}))");
        let incoming = format!("((uint64_t)({incoming}))");
        let distance_text = match distance {
            Some(distance) => distance.to_string(),
            None => {
                let mask = ShiftCount::mask(width);
                let masked = format!("((uint64_t)({raw_count}) & {mask}ULL)");
                if bits < 32 {
                    format!("({masked} % {}ULL)", bits + 1)
                } else {
                    masked
                }
            }
        };
        let complement = format!("({bits}ULL - {distance_text})");
        let previous = format!("({distance_text} - 1ULL)");
        let (shift, wrap_shift, carry_distance, outgoing_distance) = match direction {
            CarryRotateDirection::Left => ("<<", ">>", &previous, &complement),
            CarryRotateDirection::Right => (">>", "<<", &complement, &previous),
        };
        let wrap = format!("({original} {wrap_shift} ({complement} + 1ULL))");
        // At distance one no operand bit has wrapped past CF. In the
        // qword form that shift would also exceed the C operand width.
        let wrap = match distance {
            Some(1) => "0ULL".into(),
            Some(_) => wrap,
            None => format!("({distance_text} == 1 ? 0ULL : {wrap})"),
        };
        let value = format!(
            "({original} {shift} {distance_text}) | ({incoming} << {carry_distance}) | {wrap}"
        );
        let when_zero = |unchanged: &str, changed: String| {
            if distance.is_none() {
                format!("({distance_text} == 0 ? {unchanged} : ({changed}))")
            } else {
                changed
            }
        };
        let value = when_zero(&original, value);
        if !capture {
            return self.write(va, destination, value);
        }
        let outgoing = when_zero(
            &incoming,
            format!("({original} >> {outgoing_distance}) & 1ULL"),
        );
        // Keep both original inputs available until the result and the
        // new carry have been computed, including for a chained rotate.
        let assignment = self.write(va, destination, ROTATE_RESULT.to_owned())?;
        self.references.required = true;
        self.carry_result = true;
        self.captures.emit_flag(va, CapturedFlag::Carry);
        Some(format!(
            "{ROTATE_RESULT} = {value}, {carry} = (uint8_t)({outgoing}), {assignment}"
        ))
    }
}

fn arithmetic_flags(operator: CarryOp, width: Width, live: RegSet) -> String {
    let mut terms = Vec::new();
    let carry = CapturedFlag::Carry.name();
    if live.intersects(CARRY) {
        terms.push(match operator {
            CarryOp::Add => format!("(({RESULT} < {LEFT}) || ({RESULT} == {LEFT} && {carry}))"),
            CarryOp::Subtract => format!("(({LEFT} < {RIGHT}) || ({LEFT} == {RIGHT} && {carry}))"),
        });
    }
    if live.intersects(RegSet::flag(Flag::Parity)) {
        terms.push(format!(
            "(((0x9669u >> (({RESULT} ^ ({RESULT} >> 4)) & 15u)) & 1u) << 2)"
        ));
    }
    if live.intersects(RegSet::flag(Flag::Auxiliary)) {
        terms.push(format!("(({LEFT} ^ {RIGHT} ^ {RESULT}) & 16u)"));
    }
    if live.intersects(RegSet::flag(Flag::Zero)) {
        terms.push(format!("((uint32_t)({RESULT} == 0) << 6)"));
    }
    if live.intersects(RegSet::flag(Flag::Sign)) {
        terms.push(format!("((({RESULT} >> {}) & 1u) << 7)", width.bits() - 1));
    }
    if live.intersects(RegSet::flag(Flag::Overflow)) {
        let negate = if operator == CarryOp::Add { "~" } else { "" };
        terms.push(format!(
            "(((({negate}({LEFT} ^ {RIGHT}) & ({LEFT} ^ {RESULT})) >> {}) & 1u) << 11)",
            width.bits() - 1,
        ));
    }
    terms.join(" | ")
}
