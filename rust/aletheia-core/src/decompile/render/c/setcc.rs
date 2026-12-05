//! C predicates for `setcc` and register-source `cmovcc`.
//!
//! A `SetCondition` renders in C only when SSA's exact reaching flag
//! definition is an integer `Compare` and the condition maps to a typed
//! [`BranchPredicate`]. The branch and SETcc renderers share the predicate table
//! ([`comparison_predicate`]). The destination is either a byte register, written
//! through the existing lane merge, or a projected byte store. Every other
//! case has a named [`Reason`], and the function falls back to Evidence.
//!
//! When every operand still holds its compare-time value at the consumer, the
//! predicate is evaluated there from the compare's own reads. When an operand
//! register is redefined in between, an operand is in memory, or a partial
//! register write sits in between, the compare instead captures one boolean
//! (`cond_<consumer va> = ...;`) at the flag definition. Memory is therefore
//! read once, in its original order.
//!
//! This slice uses no 0/1 fact about the byte. A later zero extension renders
//! as an ordinary cast, so no fact has to hold across phi edges or memory.
//!
//! A subtraction comparison of a register with itself has constant flags,
//! including parity and overflow. Multiple conditions can read that result.
//! Other parity and overflow cases, floating-point flags, joins, arithmetic
//! updates, and compound uses of nonconstant flags still use Evidence.
//!
//! Ghidra 12.2 reference (Apache-2.0). The rules below were re-derived for
//! this design and no code was copied:
//! - `ruleaction.cc` `RuleSborrow` and `RuleLessEqual`/`RuleLessNotEqual`:
//!   the signed and compound relations of a subtraction's flags are the
//!   relations [`comparison_predicate`] already maps (`setl` is `a < b`).
//! - `ruleaction.cc` `RuleRangeMeld`: `test x,x` clears CF and OF, so the
//!   signed orderings become comparisons of `x` with zero (`setle` is
//!   `(intN)x <= 0`), and `setbe`/`seta` become `x == 0`/`x != 0`. This is
//!   what [`comparison_predicate`] encodes.
//! - Ghidra evaluates a condition as an SSA value at its flag definition.
//!   The boolean capture follows that model when operands are clobbered,
//!   instead of re-reading registers that no longer hold the compared values.
//! - Ghidra's `RuleIgnoreNan` assumes NaN never occurs, and its
//!   `get_booleanflip` (`opcodes.cc`) negates float comparisons. Both are
//!   wrong for unordered inputs, so this slice refuses floating-point flags.

use super::{Builder, memory_operand, valid_address};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{BranchPredicate, ExprKind, FunctionAst, NativeIntrinsic};
use crate::decompile::native::comparison_predicate;
use crate::decompile::{CRefusal, SetConditionRefusal as Reason};
use crate::ir::flow::{Definition, Layout, Ssa, written_registers};
use crate::ir::{
    Alu, Condition, FlagEffects, Gpr, Location, Operation, RegisterPart, Value, Width,
};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

/// How an admitted instruction gets its condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::decompile) enum Plan {
    /// Every operand reaches the conditional instruction unchanged.
    Direct,
    /// Capture the boolean at the flag definition.
    Captured,
    /// The flag definition compares identical register operands.
    Constant(bool),
}

/// A conditional instruction's predicate and plan, or why it stays in Evidence.
pub(in crate::decompile) type Classified = Result<(BranchPredicate, Plan), Reason>;

/// The predicate and plan of each supported conditional instruction, by its VA.
#[derive(Default)]
pub(super) struct Conditions {
    plans: BTreeMap<u64, Classified>,
    /// The captured consumer VA for each compare VA.
    captures: BTreeMap<u64, u64>,
    needed: BTreeSet<u64>,
    emitted: BTreeSet<u64>,
}

impl Conditions {
    pub(super) fn collect(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut result = Self::default();
        let plans = classify(layout, ssa, cancel)?;
        if plans.is_empty() {
            return Ok(result);
        }
        let mut in_conditions = BTreeSet::new();
        for expr in &ast.exprs {
            cancel.check()?;
            let ExprKind::Comma(items) = &expr.kind else {
                continue;
            };
            for item in items.split_last().map_or(&[][..], |(_, effects)| effects) {
                cancel.check()?;
                if let ExprKind::Intrinsic {
                    native: Some(NativeIntrinsic::IntegerEffect { source, .. }),
                    ..
                } = &ast.exprs[item.0 as usize].kind
                {
                    in_conditions.insert(source.va);
                }
            }
        }
        for (va, plan) in plans {
            cancel.check()?;
            let plan = match plan {
                Ok((predicate, Plan::Captured)) if in_conditions.contains(&predicate.source.va) => {
                    Err(Reason::CaptureInCondition)
                }
                Ok((predicate, Plan::Captured)) => {
                    result.captures.insert(predicate.source.va, va);
                    Ok((predicate, Plan::Captured))
                }
                other => other,
            };
            result.plans.insert(va, plan);
        }
        Ok(result)
    }

    pub(super) fn refusal(&self, address: u64, operation: &Operation) -> Option<CRefusal> {
        let reason = self.plans.get(&address)?.as_ref().err().copied()?;
        match operation {
            Operation::SetCondition { .. } => Some(CRefusal::SetCondition { address, reason }),
            Operation::ConditionalMove { .. } => Some(CRefusal::UnsupportedInstruction { address }),
            _ => None,
        }
    }
}

/// Classify every `setcc` and `cmovcc` in the function, by VA.
pub(in crate::decompile) fn classify(
    layout: &Layout<'_>,
    ssa: &Ssa,
    cancel: Cancellation<'_>,
) -> Result<BTreeMap<u64, Classified>, Cancelled> {
    let instructions = &layout.function.instructions;
    let mut readers = BTreeMap::<usize, usize>::new();
    let mut consumers = Vec::new();
    for (index, instruction) in instructions.iter().enumerate() {
        cancel.check()?;
        let condition = match instruction.operation {
            Operation::SetCondition { condition, .. }
            | Operation::ConditionalMove { condition, .. } => condition,
            _ => continue,
        };
        consumers.push((index, instruction.source.va, condition));
        if let Some(Definition::Write(definition)) = ssa.flags(index) {
            *readers.entry(definition).or_default() += 1;
        }
    }
    let mut plans = BTreeMap::new();
    for (index, va, condition) in consumers {
        cancel.check()?;
        plans.insert(va, plan(layout, ssa, index, condition, &readers));
    }
    Ok(plans)
}

fn plan(
    layout: &Layout<'_>,
    ssa: &Ssa,
    index: usize,
    condition: Condition,
    readers: &BTreeMap<usize, usize>,
) -> Classified {
    let Some(Definition::Write(definition)) = ssa.flags(index) else {
        return Err(Reason::FlagsNotDefined);
    };
    let instruction = &layout.function.instructions[definition];
    match instruction.operation {
        Operation::ScalarCompare { .. } => return Err(Reason::FloatingPoint),
        Operation::Compare { .. } => {}
        _ => return Err(Reason::NotComparison),
    }
    let constant = self_comparison(&instruction.operation, condition);
    if constant.is_none() && matches!(condition, Condition::Parity | Condition::NoParity) {
        return Err(Reason::Parity);
    }
    // The same adjacency rule as a native branch predicate.
    if definition >= index
        || !layout.has_incoming(index, &[index - 1])
        || (definition + 1 != index
            && (!layout.straight(definition + 1, index)
                || !layout.has_incoming(definition + 1, &[definition])))
    {
        return Err(Reason::NotStraight);
    }
    if let Some(value) = constant {
        let predicate =
            comparison_predicate(instruction, Condition::Equal).ok_or(Reason::Condition)?;
        return Ok((predicate, Plan::Constant(value)));
    }
    if readers.get(&definition).copied().unwrap_or_default() != 1 {
        return Err(Reason::SharedFlags);
    }
    let predicate = comparison_predicate(instruction, condition).ok_or(Reason::Condition)?;
    // A partial register write updates the C variable of its register class
    // in place. Recovery may coalesce a copy of an operand into that class,
    // because the operand is dead in the machine after the compare. Capture
    // instead of proving that no class shares an operand's variable.
    let mut plan = if (definition + 1..index).any(|at| {
        written_registers(&layout.function.instructions[at].operation)
            .into_iter()
            .flatten()
            .any(|register| !matches!(register.part, RegisterPart::Low32 | RegisterPart::Full64))
    }) {
        Plan::Captured
    } else {
        Plan::Direct
    };
    for operand in [predicate.left, predicate.right] {
        match operand {
            Value::Immediate { .. } => {}
            Value::Read {
                location: Location::Register { register },
            } if ssa.register(definition, register.parent)
                == ssa.register(index, register.parent) => {}
            Value::Read { .. } => plan = Plan::Captured,
        }
    }
    Ok((predicate, plan))
}

fn self_comparison(operation: &Operation, condition: Condition) -> Option<bool> {
    let Operation::Compare {
        left: left @ Value::Read {
            location: Location::Register { .. },
        },
        right,
        operator: Alu::Subtract,
        flags: FlagEffects::Arithmetic,
    } = operation
    else {
        return None;
    };
    if left != right {
        return None;
    }
    use Condition::*;
    Some(matches!(
        condition,
        NoOverflow
            | AboveOrEqual
            | Equal
            | BelowOrEqual
            | NoSign
            | Parity
            | GreaterOrEqual
            | LessOrEqual
    ))
}

/// Admit a byte of a writable register or a byte store at a projected address.
pub(super) fn admits(destination: Location) -> bool {
    destination.width() == Width::W8
        && match destination {
            Location::Register { register } => register.parent != Gpr::Rsp,
            Location::Memory { address, .. } => valid_address(address),
        }
}

fn capture_name(va: u64) -> String {
    format!("cond_{va:x}")
}

impl Builder<'_> {
    /// The condition used at `va`. `None` falls back to Evidence.
    pub(super) fn condition_value(&mut self, va: u64) -> Option<String> {
        if let Some(captured) = self.captured_flag_condition(va) {
            return Some(captured);
        }
        let (predicate, plan) = *self.conditions.plans.get(&va)?.as_ref().ok()?;
        let compare = predicate.source.va;
        let text = match plan {
            Plan::Direct => self.predicate(&predicate)?,
            Plan::Constant(value) => String::from(if value { "1" } else { "0" }),
            Plan::Captured => {
                self.conditions.needed.insert(va);
                capture_name(va)
            }
        };
        // The compare has no text of its own here, so the consumer cites it.
        if !self.references.folded.contains(&compare) {
            self.references.folded.push(compare);
        }
        Some(text)
    }

    /// The text of a compare whose flags a conditional instruction captures. `None`
    /// when no capture applies; `Some(None)` falls back to Evidence.
    pub(super) fn condition_capture(
        &mut self,
        va: u64,
        operation: &Operation,
    ) -> Option<Option<String>> {
        let &consumer = self.conditions.captures.get(&va)?;
        let Operation::Compare { left, right, .. } = *operation else {
            return Some(None);
        };
        let Some(&Ok((predicate, Plan::Captured))) = self.conditions.plans.get(&consumer) else {
            return Some(None);
        };
        let mut text = Vec::with_capacity(2);
        let test = match memory_operand(left, right) {
            // A branch also captures these operands. Read memory only once.
            Some(memory) if self.captures.definitions.contains_key(&va) => {
                let Some(operands) = self.capture_comparison(va, left, right, memory) else {
                    return Some(None);
                };
                text.push(operands);
                Self::comparison_text(
                    &predicate,
                    format!("cmp_{va:x}_left"),
                    format!("cmp_{va:x}_right"),
                )
            }
            _ => {
                let Some(test) = self.predicate(&predicate) else {
                    return Some(None);
                };
                test
            }
        };
        self.conditions.emitted.insert(consumer);
        text.push(format!("{} = {test};", capture_name(consumer)));
        Some(Some(text.join(" ")))
    }

    /// Every captured condition read has its capture.
    pub(super) fn conditions_complete(&self) -> bool {
        self.conditions.needed.is_subset(&self.conditions.emitted)
    }

    pub(super) fn condition_declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.conditions
            .emitted
            .iter()
            .map(|&va| format!("uint8_t {};", capture_name(va)))
    }
}
