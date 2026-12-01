//! Fixed-width value proofs for render-time simplification. The original
//! instruction stream remains authoritative for values used to produce flags.

use crate::analysis::MAX_INSTRUCTION_COUNT;
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{
    flow::{Definition, Layout, Ssa, written_register},
    *,
};
use std::collections::BTreeSet;

const MAX_DEPTH: u8 = 8;
const MAX_VISITS: u8 = 96;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbaReport {
    pub changes: Vec<MbaChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbaChange {
    pub source: Source,
    pub destination: Register,
    pub width: Width,
    pub rule: MbaRule,
    pub operands: Vec<MbaOperand>,
    pub contributors: Vec<Source>,
    pub original_flag_effects: Option<FlagEffects>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MbaOperand {
    Immediate { bits: u64 },
    Register { at: Source, register: Register },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MbaRule {
    NotPlusOne,
    XorPlusDoubleAnd,
    OrPlusAnd,
    DoubleOrMinusXor,
    XorPlusAnd,
    OrMinusAnd,
    OrMinusXor,
    OppositeMasks,
    OrAndNotAnd,
    XorMinusDoubleNotAnd,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MbaOperator {
    Negate,
    Add,
    Subtract,
    Or,
    Xor,
    And,
}

impl MbaRule {
    pub const fn operator(self) -> MbaOperator {
        use MbaOperator::*;
        match self {
            Self::NotPlusOne => Negate,
            Self::XorPlusDoubleAnd | Self::OrPlusAnd | Self::DoubleOrMinusXor => Add,
            Self::XorPlusAnd => Or,
            Self::OrMinusAnd | Self::OppositeMasks | Self::OrAndNotAnd => Xor,
            Self::OrMinusXor => And,
            Self::XorMinusDoubleNotAnd => Subtract,
        }
    }

    pub fn evaluate(self, width: Width, left: u64, right: u64) -> u64 {
        let value = match self.operator() {
            MbaOperator::Negate => 0_u64.wrapping_sub(left),
            MbaOperator::Add => left.wrapping_add(right),
            MbaOperator::Subtract => left.wrapping_sub(right),
            MbaOperator::Or => left | right,
            MbaOperator::Xor => left ^ right,
            MbaOperator::And => left & right,
        };
        value & width.mask()
    }
}

pub fn mixed_boolean_arithmetic(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<MbaReport, Cancelled> {
    let skipped = |reason: &str| MbaReport {
        changes: Vec::new(),
        skipped: Some(reason.into()),
    };
    cancel.check()?;
    if !crate::ir::supports_schema(function.schema_version)
        || function.instructions.len() > MAX_INSTRUCTION_COUNT as usize
        || function
            .instructions
            .iter()
            .any(|i| i.source.byte_len == 0 || i.source.next_va().is_none())
    {
        return Ok(skipped("Unsupported IR version or instruction span."));
    }
    if function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(skipped("Exception edges limit expression proofs."));
    }
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping || layout.index(function.entry_va).is_none() {
        return Ok(skipped(
            "Function entry or instruction boundaries could not be verified.",
        ));
    }
    let ssa = Ssa::build(&layout, cancel)?;
    let mut changes = Vec::new();
    let mut after_call = 0;
    for (index, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        if ssa.flags(index).is_none() {
            continue;
        }
        let edges = function.successors(instruction);
        if edges.unresolved
            || edges
                .addresses()
                .any(|target| layout.index(target).is_none())
        {
            return Ok(skipped("Unresolved control flow limits expression proofs."));
        }
        if matches!(instruction.operation, Operation::Call { .. }) {
            after_call = index + 1;
            continue;
        }
        let (destination, flags) = match instruction.operation {
            Operation::Update {
                destination: Location::Register { register },
                flags,
                ..
            } => (register, Some(flags)),
            Operation::Address { destination, .. } => (destination, None),
            _ => continue,
        };
        let width = destination.part.width();
        let mut trace = Trace {
            layout: &layout,
            ssa: &ssa,
            width,
            first: after_call,
            remaining: MAX_VISITS,
        };
        let Some(kind @ ExpressionKind::Binary(..)) = trace.definition(index, MAX_DEPTH) else {
            continue;
        };
        let expression = Expression {
            value: None,
            kind,
            at: Some(index),
            copies: Vec::new(),
        };
        for (rule, pattern) in RULES {
            let mut bindings = Bindings::default();
            if !bindings.matches(pattern, &expression, width) {
                continue;
            }
            let operands = bindings
                .values
                .into_iter()
                .flatten()
                .map(|operand| match operand.key {
                    Key::Immediate(bits) => MbaOperand::Immediate { bits },
                    Key::Register {
                        register,
                        definition,
                    } => {
                        let at = if ssa.register(index, register.parent) == Some(definition) {
                            index
                        } else {
                            operand.at
                        };
                        MbaOperand::Register {
                            at: function.instructions[at].source,
                            register,
                        }
                    }
                })
                .collect();
            let contributors = bindings
                .contributors
                .into_iter()
                .map(|i| function.instructions[i].source)
                .collect();
            changes.push(MbaChange {
                source: instruction.source,
                destination,
                width,
                rule,
                operands,
                contributors,
                original_flag_effects: flags,
            });
            break;
        }
    }
    Ok(MbaReport {
        changes,
        skipped: None,
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Immediate(u64),
    Register {
        register: Register,
        definition: Definition,
    },
}

#[derive(Clone, Copy)]
struct Operand {
    key: Key,
    at: usize,
}

struct Expression {
    value: Option<Operand>,
    kind: ExpressionKind,
    at: Option<usize>,
    copies: Vec<usize>,
}

enum ExpressionKind {
    Value,
    Binary(Alu, Box<Expression>, Box<Expression>),
    Not(Box<Expression>),
    Double(Box<Expression>),
}

impl Expression {
    fn immediate(&self) -> Option<u64> {
        let Key::Immediate(bits) = self.value?.key else {
            return None;
        };
        Some(bits)
    }
}

struct Trace<'a, 'input> {
    layout: &'a Layout<'input>,
    ssa: &'a Ssa,
    width: Width,
    first: usize,
    remaining: u8,
}

impl Trace<'_, '_> {
    fn value(&mut self, at: usize, value: Value, depth: u8) -> Option<Expression> {
        self.remaining = self.remaining.checked_sub(1)?;
        if value.width() != self.width {
            return None;
        }
        let register = match value {
            Value::Immediate { bits, .. } => {
                return Some(Expression {
                    value: Some(Operand {
                        key: Key::Immediate(bits & self.width.mask()),
                        at,
                    }),
                    kind: ExpressionKind::Value,
                    at: None,
                    copies: Vec::new(),
                });
            }
            Value::Read {
                location: Location::Register { register },
            } => register,
            _ => return None,
        };
        let definition = self.ssa.register(at, register.parent)?;
        let mut expression = Expression {
            value: Some(Operand {
                key: Key::Register {
                    register,
                    definition,
                },
                at,
            }),
            kind: ExpressionKind::Value,
            at: None,
            copies: Vec::new(),
        };
        if let (Some(depth), Definition::Write(index)) = (depth.checked_sub(1), definition)
            && (self.first..at).contains(&index)
            && self.layout.straight(index, at)
        {
            let operation = &self.layout.function.instructions[index].operation;
            if written_register(operation, register.parent) == Some(register) {
                if let Operation::Move {
                    source,
                    extend: Extend::None,
                    ..
                } = *operation
                    && let Some(mut copy) = self.value(index, source, depth)
                {
                    copy.copies.push(index);
                    return Some(copy);
                }
                if let Some(kind) = self.definition(index, depth) {
                    expression.kind = kind;
                    expression.at = Some(index);
                }
            }
        }
        Some(expression)
    }

    fn definition(&mut self, at: usize, depth: u8) -> Option<ExpressionKind> {
        let operation = &self.layout.function.instructions[at].operation;
        let read = |register| Value::Read {
            location: Location::Register { register },
        };
        match *operation {
            Operation::Update {
                destination: Location::Register { register },
                operator,
                source,
                ..
            } => {
                let left = self.value(at, read(register), depth)?;
                let right = self.value(at, source, depth)?;
                Some(ExpressionKind::Binary(
                    operator,
                    Box::new(left),
                    Box::new(right),
                ))
            }
            Operation::BitNot {
                destination,
                operator: BitwiseUnary::Not,
            } => Some(ExpressionKind::Not(Box::new(self.value(
                at,
                read(destination),
                depth,
            )?))),
            Operation::Shift {
                destination: Location::Register { register },
                operator: Shift::Left,
                count: ShiftCount::Immediate(1),
            } => Some(ExpressionKind::Double(Box::new(self.value(
                at,
                read(register),
                depth,
            )?))),
            Operation::Multiply { left, right, .. } => {
                let operand = [left, right].into_iter().find(
                    |v| matches!(v, Value::Immediate { bits: 2, width } if *width == self.width),
                )?;
                let inner = if operand == left { right } else { left };
                Some(ExpressionKind::Double(Box::new(
                    self.value(at, inner, depth)?,
                )))
            }
            Operation::Address { address, .. } => self.address(at, address, depth),
            _ => None,
        }
    }

    fn address(&mut self, at: usize, address: Address, depth: u8) -> Option<ExpressionKind> {
        if address.displacement & self.width.mask() != 0 || !matches!(address.scale, 1 | 2) {
            return None;
        }
        let part = match self.width {
            Width::W16 => RegisterPart::Low16,
            Width::W32 => RegisterPart::Low32,
            Width::W64 if address.width == AddressWidth::W64 => RegisterPart::Full64,
            _ => return None,
        };
        let mut read = |parent| {
            self.value(
                at,
                Value::Read {
                    location: Location::Register {
                        register: Register { parent, part },
                    },
                },
                depth,
            )
        };
        let right = Box::new(read(address.index?)?);
        let right = if address.scale == 1 {
            right
        } else {
            Box::new(Expression {
                value: None,
                kind: ExpressionKind::Double(right),
                at: None,
                copies: Vec::new(),
            })
        };
        match address.base {
            Some(base) => Some(ExpressionKind::Binary(
                Alu::Add,
                Box::new(read(base)?),
                right,
            )),
            None if address.scale == 2 => Some(right.kind),
            _ => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Pattern {
    Variable(usize),
    Immediate(u64),
    Binary(Alu, &'static Pattern, &'static Pattern),
    Not(&'static Pattern),
    Double(&'static Pattern),
}

const X: Pattern = Pattern::Variable(0);
const Y: Pattern = Pattern::Variable(1);
const ONE: Pattern = Pattern::Immediate(1);
const NOT_X: Pattern = Pattern::Not(&X);
const NOT_Y: Pattern = Pattern::Not(&Y);
const XOR: Pattern = Pattern::Binary(Alu::Xor, &X, &Y);
const OR: Pattern = Pattern::Binary(Alu::Or, &X, &Y);
const AND: Pattern = Pattern::Binary(Alu::And, &X, &Y);
const NOT_AND: Pattern = Pattern::Not(&AND);
const DOUBLE_AND: Pattern = Pattern::Double(&AND);
const DOUBLE_OR: Pattern = Pattern::Double(&OR);
const LEFT_MASK: Pattern = Pattern::Binary(Alu::And, &X, &NOT_Y);
const RIGHT_MASK: Pattern = Pattern::Binary(Alu::And, &NOT_X, &Y);
const BORROW: Pattern = Pattern::Double(&RIGHT_MASK);

const RULES: [(MbaRule, Pattern); 10] = [
    (MbaRule::NotPlusOne, Pattern::Binary(Alu::Add, &NOT_X, &ONE)),
    (
        MbaRule::XorPlusDoubleAnd,
        Pattern::Binary(Alu::Add, &XOR, &DOUBLE_AND),
    ),
    (MbaRule::OrPlusAnd, Pattern::Binary(Alu::Add, &OR, &AND)),
    (
        MbaRule::DoubleOrMinusXor,
        Pattern::Binary(Alu::Subtract, &DOUBLE_OR, &XOR),
    ),
    (MbaRule::XorPlusAnd, Pattern::Binary(Alu::Add, &XOR, &AND)),
    (
        MbaRule::OrMinusAnd,
        Pattern::Binary(Alu::Subtract, &OR, &AND),
    ),
    (
        MbaRule::OrMinusXor,
        Pattern::Binary(Alu::Subtract, &OR, &XOR),
    ),
    (
        MbaRule::OppositeMasks,
        Pattern::Binary(Alu::Or, &LEFT_MASK, &RIGHT_MASK),
    ),
    (
        MbaRule::OrAndNotAnd,
        Pattern::Binary(Alu::And, &OR, &NOT_AND),
    ),
    (
        MbaRule::XorMinusDoubleNotAnd,
        Pattern::Binary(Alu::Subtract, &XOR, &BORROW),
    ),
];

#[derive(Clone, Default)]
struct Bindings {
    values: [Option<Operand>; 2],
    contributors: BTreeSet<usize>,
}

impl Bindings {
    fn matches(&mut self, pattern: Pattern, expr: &Expression, width: Width) -> bool {
        self.contributors.extend(&expr.copies);
        match pattern {
            Pattern::Variable(key) => {
                let Some(value) = expr.value else {
                    return false;
                };
                self.values[key].get_or_insert(value).key == value.key
            }
            Pattern::Immediate(expected) => expr.immediate() == Some(expected),
            _ => {
                self.contributors.extend(expr.at);
                self.matches_operation(pattern, expr, width)
            }
        }
    }

    fn matches_operation(&mut self, pattern: Pattern, expr: &Expression, width: Width) -> bool {
        match (pattern, &expr.kind) {
            (Pattern::Binary(expected, a, b), ExpressionKind::Binary(op, left, right))
                if expected == *op =>
            {
                // A directed borrow identity binds the complemented operand
                // on the right before matching the commutative left side.
                if *op == Alu::Subtract {
                    return self.matches(*b, right, width) && self.matches(*a, left, width);
                }
                let before = self.clone();
                if self.matches(*a, left, width) && self.matches(*b, right, width) {
                    return true;
                }
                *self = before;
                self.matches(*a, right, width) && self.matches(*b, left, width)
            }
            (Pattern::Not(inner), ExpressionKind::Not(value))
            | (Pattern::Double(inner), ExpressionKind::Double(value)) => {
                self.matches(*inner, value, width)
            }
            (Pattern::Not(inner), ExpressionKind::Binary(Alu::Xor, left, right)) => {
                let inner_value = if left.immediate() == Some(width.mask()) {
                    right
                } else if right.immediate() == Some(width.mask()) {
                    left
                } else {
                    return false;
                };
                self.matches(*inner, inner_value, width)
            }
            (Pattern::Double(inner), ExpressionKind::Binary(Alu::Add, left, right)) => {
                if left.value.is_none() || left.value.map(|v| v.key) != right.value.map(|v| v.key) {
                    return false;
                }
                self.contributors.extend(&right.copies);
                self.matches(*inner, left, width)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_rule_matches_its_fixed_width_identity() {
        let check = |width: Width, x: u64, y: u64| {
            let a = x & width.mask();
            let b = y & width.mask();
            let original = [
                (!a).wrapping_add(1),
                (a ^ b).wrapping_add((a & b).wrapping_mul(2)),
                (a | b).wrapping_add(a & b),
                (a | b).wrapping_mul(2).wrapping_sub(a ^ b),
                (a ^ b).wrapping_add(a & b),
                (a | b).wrapping_sub(a & b),
                (a | b).wrapping_sub(a ^ b),
                (a & !b) | (!a & b),
                (a | b) & !(a & b),
                (a ^ b).wrapping_sub((!a & b).wrapping_mul(2)),
            ];
            for ((rule, _), reference) in RULES.into_iter().zip(original) {
                assert_eq!(
                    rule.evaluate(width, a, b),
                    reference & width.mask(),
                    "{rule:?} {width:?} {a:#x} {b:#x}"
                );
            }
        };
        for a in 0..=255 {
            for b in 0..=255 {
                check(Width::W8, a, b);
            }
        }
        for width in [Width::W16, Width::W32, Width::W64] {
            let sign = 1_u64 << (width.bits() - 1);
            let values = [
                0,
                1,
                2,
                sign - 1,
                sign,
                sign + 1,
                width.mask(),
                0xabab_abab_abab_abab,
            ];
            for a in values {
                for b in values {
                    check(width, a, b);
                }
            }
        }
    }

    #[test]
    fn an_external_call_separates_register_expression_defs() {
        let entry = 0x1000;
        let code = [
            0x8b, 0xde, // mov ebx, esi
            0x09, 0xfb, // or ebx, edi
            0xe8, 0, 0x10, 0, 0, // call external leaf
            0x21, 0xfe, // and esi, edi
            0x01, 0xf3, // add ebx, esi
            0xc3,
        ];
        let decoded = crate::disasm::disassemble_linear(&code, entry, 64);
        let function = lift_function(
            Some(entry),
            entry,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap();
        let report = mixed_boolean_arithmetic(&function, Cancellation::NEVER).unwrap();
        assert!(report.changes.is_empty());
        assert!(report.skipped.is_none());
    }
}
