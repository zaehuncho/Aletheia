use super::{Builder, double_shift, memory_operand, shift_zero_branch_register};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::{BranchPredicate, ExprId, ExprKind, FunctionAst, NativeIntrinsic};
use crate::decompile::native::comparison_predicate;
use crate::ir::flow::{Definition, Layout, Ssa};
use crate::ir::liveness::{self, Flag, RegSet};
use crate::ir::{Condition, Operation, Width};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const MAX_JOIN_EDGES: usize = 256;
pub(super) const PRODUCT_FLAGS: RegSet =
    RegSet::flag(Flag::Carry).union(RegSet::flag(Flag::Overflow));

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum CapturedFlag {
    ProductOverflow,
    ScanZero,
    ScalarComparison,
    Carry,
    CarryArithmetic,
    DoubleShift,
}

impl CapturedFlag {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::ProductOverflow => "wide_multiply_overflow",
            Self::ScanZero => "bit_scan_zero",
            Self::ScalarComparison => "scalar_compare_flags",
            Self::Carry => "integer_carry",
            Self::CarryArithmetic => "carry_arithmetic_flags",
            Self::DoubleShift => "double_shift_flags",
        }
    }

    fn defines(self, operation: &Operation) -> bool {
        if self == Self::Carry {
            return super::carry::register_update(operation)
                || matches!(
                    operation,
                    Operation::CarryControl { .. }
                        | Operation::CarryRotate { .. }
                        | Operation::CarryArithmetic { .. }
                ) && liveness::effects(operation)
                    .defs
                    .intersects(super::carry::CARRY);
        }
        matches!(
            (self, operation),
            (Self::ProductOverflow, Operation::WideMultiply { .. })
                | (
                    Self::ScanZero,
                    Operation::BitScanForward { .. } | Operation::BitScanReverse { .. }
                )
                | (Self::ScalarComparison, Operation::ScalarCompare { .. })
                | (Self::CarryArithmetic, Operation::CarryArithmetic { .. })
                | (Self::DoubleShift, Operation::DoubleShift { .. })
        )
    }
}

struct FlagCondition {
    sources: BTreeSet<u64>,
    flag: CapturedFlag,
    inverted: bool,
    condition: Condition,
}

#[derive(Default)]
pub(super) struct Captures {
    pub(super) branches: HashMap<ExprId, BranchPredicate>,
    pub(super) definitions: BTreeMap<u64, Width>,
    joined_branches: BTreeMap<u64, Vec<u64>>,
    joined_definitions: BTreeMap<u64, Vec<(u64, BranchPredicate)>>,
    needed: BTreeSet<(u64, u64)>,
    emitted: BTreeSet<(u64, u64)>,
    pub(super) suppressed: BTreeSet<u64>,
    flag_conditions: BTreeMap<u64, FlagCondition>,
    needed_flags: BTreeSet<(CapturedFlag, u64)>,
    emitted_flags: BTreeSet<(CapturedFlag, u64)>,
    carry_updates: BTreeSet<u64>,
    double_shift_sources: BTreeSet<u64>,
}

impl Captures {
    pub(super) fn collect(
        ast: &FunctionAst,
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let mut result = Self::default();
        result.collect_flag_conditions(layout, ssa, cancel)?;
        for (index, expr) in ast.exprs.iter().enumerate() {
            cancel.check()?;
            let ExprKind::Intrinsic {
                native:
                    Some(NativeIntrinsic::Branch {
                        condition,
                        predicate: None,
                        ..
                    }),
                ..
            } = &expr.kind
            else {
                continue;
            };
            let Some(branch) = expr
                .origins
                .first()
                .and_then(|origin| layout.index(origin.va))
            else {
                continue;
            };
            if result.flag_conditions.contains_key(&layout.va(branch)) {
                continue;
            }
            let reaches_partial_flags = matches!(ssa.flags(branch), Some(Definition::Write(at))
                if partial_flag_write(&layout.function.instructions[at].operation));
            if reaches_partial_flags || matches!(ssa.flags(branch), Some(Definition::Phi(_))) {
                let va = layout.va(branch);
                if !result.joined_branches.contains_key(&va)
                    && let Some(predicates) =
                        reaching_comparisons(layout, ssa, branch, *condition, cancel)?
                {
                    let mut sources = Vec::new();
                    for predicate in predicates {
                        let source = predicate.source.va;
                        sources.push(source);
                        result
                            .joined_definitions
                            .entry(source)
                            .or_default()
                            .push((va, predicate));
                    }
                    result.joined_branches.insert(va, sources);
                }
                continue;
            }
            let Some(Definition::Write(definition)) = ssa.flags(branch) else {
                continue;
            };
            let instruction = &layout.function.instructions[definition];
            let Some(predicate) = comparison_predicate(instruction, *condition) else {
                continue;
            };
            if matches!(instruction.operation, Operation::Compare { .. })
                && memory_operand(predicate.left, predicate.right).is_some()
            {
                result
                    .definitions
                    .insert(instruction.source.va, predicate.left.width());
                result.branches.insert(ExprId(index as u32), predicate);
            }
        }
        Ok(result)
    }

    fn collect_flag_conditions(
        &mut self,
        layout: &Layout<'_>,
        ssa: &Ssa,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled> {
        let instructions = &layout.function.instructions;
        let mut product = false;
        let mut scan = false;
        let mut scalar = false;
        let mut carry = false;
        let mut carry_arithmetic = false;
        let mut double_shift = false;
        for instruction in instructions {
            cancel.check()?;
            product |= CapturedFlag::ProductOverflow.defines(&instruction.operation);
            scan |= CapturedFlag::ScanZero.defines(&instruction.operation);
            scalar |= CapturedFlag::ScalarComparison.defines(&instruction.operation);
            carry |= CapturedFlag::Carry.defines(&instruction.operation);
            carry_arithmetic |= CapturedFlag::CarryArithmetic.defines(&instruction.operation);
            double_shift |= CapturedFlag::DoubleShift.defines(&instruction.operation);
        }
        if !product && !scan && !scalar && !carry && !carry_arithmetic && !double_shift {
            return Ok(());
        }
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            let (Operation::Branch { condition, .. }
            | Operation::SetCondition { condition, .. }
            | Operation::ConditionalMove { condition, .. }) = instruction.operation
            else {
                continue;
            };
            if double_shift
                && let Some(sources) =
                    reaching_flag_writes(layout, ssa, at, CapturedFlag::DoubleShift, cancel)?
                && sources.iter().all(|&source| {
                    layout.index(source).is_some_and(|at| {
                        RegSet::condition(condition)
                            .difference(double_shift::defined_flags(layout, ssa, at))
                            .is_empty()
                    })
                })
            {
                // Keep the direct result comparison for an adjacent JZ/JNZ.
                let legacy_zero = at.checked_sub(1).is_some_and(|prior| {
                    sources.len() == 1
                        && sources.contains(&layout.va(prior))
                        && shift_zero_branch_register(layout, prior).is_some()
                });
                if !legacy_zero {
                    self.double_shift_sources.extend(&sources);
                    self.flag_conditions.insert(
                        instruction.source.va,
                        FlagCondition {
                            sources,
                            flag: CapturedFlag::DoubleShift,
                            inverted: false,
                            condition,
                        },
                    );
                }
                continue;
            }
            if scalar
                && let Some(sources) =
                    reaching_flag_writes(layout, ssa, at, CapturedFlag::ScalarComparison, cancel)?
            {
                self.flag_conditions.insert(
                    instruction.source.va,
                    FlagCondition {
                        sources,
                        flag: CapturedFlag::ScalarComparison,
                        inverted: false,
                        condition,
                    },
                );
                continue;
            }
            if carry_arithmetic
                && let Some(sources) = reaching_flag_sources(
                    layout,
                    ssa,
                    at,
                    Some(RegSet::condition(condition)),
                    |at| CapturedFlag::CarryArithmetic.defines(&instructions[at].operation),
                    cancel,
                )?
            {
                self.flag_conditions.insert(
                    instruction.source.va,
                    FlagCondition {
                        sources,
                        flag: CapturedFlag::CarryArithmetic,
                        inverted: false,
                        condition,
                    },
                );
                continue;
            }
            if carry
                && matches!(condition, Condition::Below | Condition::AboveOrEqual)
                && let Some(sources) =
                    reaching_flag_writes(layout, ssa, at, CapturedFlag::Carry, cancel)?
            {
                self.carry_updates
                    .extend(sources.iter().copied().filter(|&source| {
                        layout.index(source).is_some_and(|at| {
                            super::carry::register_update(&instructions[at].operation)
                        })
                    }));
                self.flag_conditions.insert(
                    instruction.source.va,
                    FlagCondition {
                        sources,
                        flag: CapturedFlag::Carry,
                        inverted: condition == Condition::AboveOrEqual,
                        condition,
                    },
                );
                continue;
            }
            let (flag, inverted) = match condition {
                Condition::Below | Condition::Overflow if product => {
                    (CapturedFlag::ProductOverflow, false)
                }
                Condition::AboveOrEqual | Condition::NoOverflow if product => {
                    (CapturedFlag::ProductOverflow, true)
                }
                Condition::Equal if scan => (CapturedFlag::ScanZero, false),
                Condition::NotEqual if scan => (CapturedFlag::ScanZero, true),
                _ => continue,
            };
            if let Some(sources) = reaching_flag_writes(layout, ssa, at, flag, cancel)? {
                self.flag_conditions.insert(
                    instruction.source.va,
                    FlagCondition {
                        sources,
                        flag,
                        inverted,
                        condition,
                    },
                );
            }
        }
        Ok(())
    }

    pub(super) fn joined_complete(&self) -> bool {
        self.needed.is_subset(&self.emitted)
            && self.needed_flags.is_subset(&self.emitted_flags)
            && self
                .needed
                .iter()
                .all(|(_, source)| !self.suppressed.contains(source))
    }

    pub(super) fn uses_joined_capture(&self, site: u64) -> bool {
        self.joined_definitions.contains_key(&site)
    }

    pub(super) fn publishes_update_carry(&self, site: u64) -> bool {
        self.carry_updates.contains(&site)
    }

    pub(super) fn uses_double_shift_flags(&self, site: u64) -> bool {
        self.double_shift_sources.contains(&site)
    }

    pub(super) fn emit_flag(&mut self, va: u64, flag: CapturedFlag) {
        self.emitted_flags.insert((flag, va));
    }

    pub(super) fn need_flag(&mut self, va: u64, flag: CapturedFlag) {
        self.needed_flags.insert((flag, va));
    }

    pub(super) fn emitted_flag(&self, va: u64, flag: CapturedFlag) -> bool {
        self.emitted_flags.contains(&(flag, va))
    }

    pub(super) fn declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.joined_branches
            .iter()
            .filter(|&(&va, sources)| {
                sources
                    .iter()
                    .any(|&source| self.emitted.contains(&(va, source)))
            })
            .map(|(&va, _)| format!("uint8_t {};", joined_name(va)))
            .chain(
                [
                    CapturedFlag::ProductOverflow,
                    CapturedFlag::ScanZero,
                    CapturedFlag::ScalarComparison,
                    CapturedFlag::Carry,
                    CapturedFlag::CarryArithmetic,
                    CapturedFlag::DoubleShift,
                ]
                .into_iter()
                .filter(|flag| {
                    self.emitted_flags
                        .iter()
                        .any(|&(emitted, _)| emitted == *flag)
                })
                .map(|flag| {
                    let ty = if matches!(
                        flag,
                        CapturedFlag::ScalarComparison
                            | CapturedFlag::CarryArithmetic
                            | CapturedFlag::DoubleShift
                    ) {
                        "uint32_t"
                    } else {
                        "uint8_t"
                    };
                    format!("{ty} {};", flag.name())
                }),
            )
    }
}

// A shared C temporary is valid when every reaching flag definition assigns
// the same kind of flag value, including on loop and join edges.
fn reaching_flag_writes(
    layout: &Layout<'_>,
    ssa: &Ssa,
    consumer: usize,
    flag: CapturedFlag,
    cancel: Cancellation<'_>,
) -> Result<Option<BTreeSet<u64>>, Cancelled> {
    reaching_flag_sources(
        layout,
        ssa,
        consumer,
        (flag == CapturedFlag::Carry).then_some(super::carry::CARRY),
        |at| flag.defines(&layout.function.instructions[at].operation),
        cancel,
    )
}

pub(super) fn reaching_flag_sources(
    layout: &Layout<'_>,
    ssa: &Ssa,
    consumer: usize,
    tested: Option<RegSet>,
    defines: impl Fn(usize) -> bool,
    cancel: Cancellation<'_>,
) -> Result<Option<BTreeSet<u64>>, Cancelled> {
    let Some(initial) = ssa.flags(consumer) else {
        return Ok(None);
    };
    let mut pending = vec![initial];
    let mut joins = BTreeSet::new();
    let mut sources = BTreeSet::new();
    let mut remaining = MAX_JOIN_EDGES;
    while let Some(definition) = pending.pop() {
        cancel.check()?;
        match definition {
            Definition::Entry => return Ok(None),
            Definition::Write(at) => {
                let instruction = &layout.function.instructions[at];
                if tested.is_some_and(|tested| {
                    !liveness::effects(&instruction.operation)
                        .defs
                        .intersects(tested)
                }) {
                    if remaining == 0 {
                        return Ok(None);
                    }
                    remaining -= 1;
                    let Some(prior) = ssa.flags(at) else {
                        return Ok(None);
                    };
                    pending.push(prior);
                    continue;
                }
                if !defines(at) {
                    return Ok(None);
                }
                sources.insert(instruction.source.va);
            }
            Definition::Phi(join) if joins.insert(join) => {
                let edges = &layout.predecessors[join];
                if layout.va(join) == layout.function.entry_va || edges.len() > remaining {
                    return Ok(None);
                }
                remaining -= edges.len();
                pending.extend(edges.iter().filter_map(|&edge| ssa.flags_after(edge)));
            }
            Definition::Phi(_) => {}
        }
    }
    Ok((!sources.is_empty()).then_some(sources))
}

fn partial_flag_write(operation: &Operation) -> bool {
    matches!(operation, Operation::Shift { operator, .. } if operator.rotates())
        || matches!(
            operation,
            Operation::CarryRotate { .. } | Operation::CarryControl { .. }
        )
}

// Stop at the first possible write to the flags the branch tests on each
// reachable path. A rotate can preserve the condition even though it changes
// the aggregate flag definition. Capture the comparison before its operands
// can be overwritten.
fn reaching_comparisons(
    layout: &Layout<'_>,
    ssa: &Ssa,
    branch: usize,
    condition: Condition,
    cancel: Cancellation<'_>,
) -> Result<Option<Vec<BranchPredicate>>, Cancelled> {
    let function = layout.function;
    if layout.overlapping
        || !matches!(function.instructions[branch].operation, Operation::Branch { condition: decoded, .. } if decoded == condition)
    {
        return Ok(None);
    }
    let mut queue = vec![branch];
    let mut visited = BTreeSet::new();
    let mut comparisons = BTreeMap::new();
    let mut remaining = MAX_JOIN_EDGES;
    let tested = RegSet::condition(condition);
    while let Some(at) = queue.pop() {
        cancel.check()?;
        if !visited.insert(at) || ssa.flags(at).is_none() {
            continue;
        }
        let instruction = &function.instructions[at];
        let flags = liveness::effects(&instruction.operation).defs;
        let preserves_condition =
            partial_flag_write(&instruction.operation) && !flags.intersects(tested);
        if flags.has_flags() && !preserves_condition {
            if !matches!(instruction.operation, Operation::Compare { .. }) {
                return Ok(None);
            }
            let Some(predicate) = comparison_predicate(instruction, condition)
                .filter(|p| memory_operand(p.left, p.right).is_none())
            else {
                return Ok(None);
            };
            comparisons.insert(instruction.source.va, predicate);
            continue;
        }
        let sources = &layout.predecessors[at];
        if instruction.source.va == function.entry_va
            || sources.is_empty()
            || sources.len() > remaining
        {
            return Ok(None);
        }
        remaining -= sources.len();
        queue.extend(sources);
    }
    Ok((!comparisons.is_empty()).then(|| comparisons.into_values().collect()))
}

fn joined_name(branch: u64) -> String {
    format!("branch_cond_{branch:x}")
}

impl Builder<'_> {
    pub(super) fn captured_flag_condition(&mut self, va: u64) -> Option<String> {
        let condition = self.captures.flag_conditions.get(&va)?;
        self.references.folded.extend(&condition.sources);
        self.captures.needed_flags.extend(
            condition
                .sources
                .iter()
                .map(|&source| (condition.flag, source)),
        );
        if condition.flag == CapturedFlag::ScalarComparison {
            return Some(scalar_compare_condition(condition.condition));
        }
        if matches!(
            condition.flag,
            CapturedFlag::DoubleShift | CapturedFlag::CarryArithmetic
        ) {
            return Some(double_shift::condition(
                condition.flag.name(),
                condition.condition,
            ));
        }
        let negation = if condition.inverted { "!" } else { "" };
        Some(format!("{negation}{}", condition.flag.name()))
    }

    pub(super) fn joined_branch_value(&mut self, va: u64) -> Option<String> {
        let sources = self.captures.joined_branches.get(&va)?;
        self.references.folded.extend(sources);
        self.captures
            .needed
            .extend(sources.iter().map(|&source| (va, source)));
        Some(joined_name(va))
    }

    pub(super) fn joined_capture(&mut self, va: u64) -> Option<String> {
        let captures = self.captures.joined_definitions.get(&va)?.clone();
        let mut assignments = Vec::with_capacity(captures.len());
        for (branch, predicate) in captures {
            let test = self.predicate(&predicate)?;
            assignments.push(format!("{} = {test}", joined_name(branch)));
            self.captures.emitted.insert((branch, va));
        }
        Some(assignments.join(", ") + ";")
    }
}

fn scalar_compare_condition(condition: Condition) -> String {
    use Condition::*;
    // The native helper packs CF, PF and ZF in bits 0, 1 and 2. COMI
    // and UCOMI clear OF and SF on completion, including unordered inputs.
    let (mask, inverted) = match condition {
        Overflow | Sign | Less => return "0".into(),
        NoOverflow | NoSign | GreaterOrEqual => return "1".into(),
        Below => (1, false),
        AboveOrEqual => (1, true),
        Equal | LessOrEqual => (4, false),
        NotEqual | Greater => (4, true),
        BelowOrEqual => (5, false),
        Above => (5, true),
        Parity => (2, false),
        NoParity => (2, true),
    };
    let relation = if inverted { "==" } else { "!=" };
    format!(
        "({} & {mask}u) {relation} 0u",
        CapturedFlag::ScalarComparison.name()
    )
}
