//! Analysis-only rewriting of control flow with proven outcomes.

mod dispatcher;
pub mod linear_mba;
mod mba;

pub use dispatcher::{
    DispatcherChange, DispatcherReduction, DispatcherReport, RegisterOverwrite, TableEvidence,
    dispatchers,
};
pub use mba::{MbaChange, MbaOperand, MbaOperator, MbaReport, MbaRule, mixed_boolean_arithmetic};

use super::evaluate::{
    Flags, constant_alu, sign_extension_half, signed_division, unsigned_division, wide_product,
};
use super::flow::{
    Definition, Layout, Ssa, constant_written, register_projection, written_register,
};
use super::*;
use crate::analysis::MAX_INSTRUCTION_COUNT;
use crate::cancellation::{Cancellation, Cancelled};
use std::collections::BTreeSet;

const MAX_PROOF_DEPTH: u8 = 12;
const MAX_PROOF_VISITS: u16 = 256;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    pub predicates: bool,
    pub dispatchers: bool,
    pub mba: bool,
    pub strings: bool,
}

impl Options {
    pub fn enabled(self) -> bool {
        self.predicates || self.dispatchers || self.mba || self.strings
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PredicateReport {
    pub changes: Vec<BranchChange>,
    pub pruned: Vec<Source>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub skipped: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BranchChange {
    pub branch: Source,
    pub producer: Source,
    pub condition: Condition,
    pub rule: PredicateRule,
    pub taken: bool,
    pub kept_target: u64,
    pub removed_target: u64,
    pub definitions: Vec<Source>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PredicateRule {
    ConstantOperands,
    ConstantSignedDivision,
    ConstantUnsignedDivision,
    IdenticalRegisterOperands,
    ZeroAndOperand,
}

/// Proven changes are applied to a separate IR. Absence means the original IR
/// is still the best available result. Sources always describe original bytes.
pub struct PredicateReduction {
    pub simplified: Option<Function>,
    pub report: PredicateReport,
}

pub fn opaque_predicates(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<PredicateReduction, Cancelled> {
    let skipped = |reason: &str| PredicateReduction {
        simplified: None,
        report: PredicateReport {
            changes: Vec::new(),
            pruned: Vec::new(),
            skipped: Some(reason.into()),
        },
    };
    let (layout, ssa) = match graph_layout(function, GraphMode::Predicates, cancel)? {
        Ok(graph) => graph,
        Err(reason) => return Ok(skipped(reason)),
    };

    let mut changes = Vec::new();
    let mut simplified = None;
    for (index, instruction) in function.instructions.iter().enumerate() {
        cancel.check()?;
        let Operation::Branch {
            condition,
            target_va,
            fallthrough_va,
        } = instruction.operation
        else {
            continue;
        };
        // A malformed fallthrough cannot become valid by rewriting it.
        if instruction.source.next_va() != Some(fallthrough_va) {
            continue;
        }
        if target_va == fallthrough_va {
            continue;
        }
        let Some(Definition::Write(producer)) = ssa.flags(index) else {
            continue;
        };
        let mut proof = Proof {
            function,
            ssa: &ssa,
            budget: MAX_PROOF_VISITS,
        };
        let Some((flags, rule, definitions)) = proof.flags(producer) else {
            continue;
        };
        let Ok(taken) = flags.test(condition) else {
            continue;
        };
        let (kept_target, removed_target) = if taken {
            (target_va, fallthrough_va)
        } else {
            (fallthrough_va, target_va)
        };
        simplified
            .get_or_insert_with(|| function.clone())
            .instructions[index]
            .operation = Operation::Jump {
            target: Target::Direct { va: kept_target },
        };
        changes.push(BranchChange {
            branch: instruction.source,
            producer: function.instructions[producer].source,
            condition,
            rule,
            taken,
            kept_target,
            removed_target,
            definitions: definitions
                .iter()
                .map(|&index| function.instructions[index].source)
                .collect(),
        });
    }
    if let Some(reduced) = &simplified {
        let (reduced_layout, reduced_ssa) =
            match graph_layout(reduced, GraphMode::Predicates, cancel)? {
                Ok(graph) => graph,
                Err(reason) => return Ok(skipped(reason)),
            };
        // Publish only when the retained graph is closed. Calls outside the
        // function are kept and their return state is opaque to the proof.
        if let Some(reason) =
            graph_error(&reduced_layout, &reduced_ssa, GraphMode::Predicates, cancel)?
        {
            return Ok(skipped(reason));
        }
        changes.retain(|change| {
            reduced_layout
                .index(change.branch.va)
                .is_some_and(|index| reduced_ssa.flags(index).is_some())
        });
    } else if let Some(reason) = graph_error(&layout, &ssa, GraphMode::Predicates, cancel)? {
        return Ok(skipped(reason));
    }
    let pruned = prune(&mut simplified, cancel)?;
    Ok(PredicateReduction {
        simplified,
        report: PredicateReport {
            changes,
            pruned,
            skipped: None,
        },
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum GraphMode {
    Predicates,
    Dispatchers,
}

fn closed_graph<'a>(
    function: &'a Function,
    cancel: Cancellation<'_>,
) -> Result<Result<(Layout<'a>, Ssa), &'static str>, Cancelled> {
    let graph = match graph_layout(function, GraphMode::Dispatchers, cancel)? {
        Ok(graph) => graph,
        Err(reason) => return Ok(Err(reason)),
    };
    if let Some(reason) = graph_error(&graph.0, &graph.1, GraphMode::Dispatchers, cancel)? {
        return Ok(Err(reason));
    }
    Ok(Ok(graph))
}

fn graph_layout<'a>(
    function: &'a Function,
    mode: GraphMode,
    cancel: Cancellation<'_>,
) -> Result<Result<(Layout<'a>, Ssa), &'static str>, Cancelled> {
    cancel.check()?;
    if !crate::ir::supports_schema(function.schema_version)
        || function.instructions.len() > MAX_INSTRUCTION_COUNT as usize
        || function
            .instructions
            .iter()
            .any(|item| item.source.byte_len == 0 || item.source.next_va().is_none())
    {
        return Ok(Err("Unsupported IR version or instruction span."));
    }
    if function.seh.is_some() || function.cxx_eh.is_some() {
        return Ok(Err(
            "This pass requires control flow without exception edges.",
        ));
    }
    if mode == GraphMode::Predicates
        && (!function.jump_tables.is_empty() || !function.indirect_targets.is_empty())
    {
        return Ok(Err("This pass requires direct control flow."));
    }
    let layout = Layout::new(function, cancel)?;
    if layout.overlapping || layout.index(function.entry_va).is_none() {
        return Ok(Err(
            "Function entry or instruction boundaries could not be verified.",
        ));
    }
    let ssa = match mode {
        GraphMode::Predicates => Ssa::build_with_opaque_calls(&layout, cancel)?,
        GraphMode::Dispatchers => Ssa::build(&layout, cancel)?,
    };
    Ok(Ok((layout, ssa)))
}

fn graph_error(
    layout: &Layout<'_>,
    ssa: &Ssa,
    mode: GraphMode,
    cancel: Cancellation<'_>,
) -> Result<Option<&'static str>, Cancelled> {
    let instructions = &layout.function.instructions;
    let (Some(first), Some(last)) = (instructions.first(), instructions.last()) else {
        return Ok(None);
    };
    let code = first.source.va
        ..last
            .source
            .next_va()
            .expect("the layout checked instruction spans");
    for (index, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        if ssa.flags(index).is_none() {
            continue;
        }
        let edges = layout.function.successors(instruction);
        let unsupported = match instruction.operation {
            Operation::Call {
                target: Target::Direct { va },
                return_va,
            } if mode == GraphMode::Predicates => {
                code.contains(&va) || instruction.source.next_va() != Some(return_va)
            }
            Operation::Call { .. } | Operation::Unknown { .. } => true,
            _ => false,
        };
        if unsupported
            || matches!(instruction.operation, Operation::Branch { fallthrough_va, .. }
                if instruction.source.next_va() != Some(fallthrough_va))
            || edges.unresolved
            || edges
                .addresses()
                .any(|target| layout.index(target).is_none())
        {
            return Ok(Some(
                "The reachable function has calls, unsupported effects, or unresolved control flow.",
            ));
        }
    }
    Ok(None)
}

fn prune(
    simplified: &mut Option<Function>,
    cancel: Cancellation<'_>,
) -> Result<Vec<Source>, Cancelled> {
    let Some(reduced) = simplified else {
        return Ok(Vec::new());
    };
    let changed_layout = Layout::new(reduced, cancel)?;
    let reachable = Ssa::build(&changed_layout, cancel)?;
    let mut pruned = Vec::new();
    let mut index = 0;
    reduced.instructions.retain(|instruction| {
        let now_reachable = reachable.flags(index).is_some();
        if !now_reachable {
            pruned.push(instruction.source);
        }
        index += 1;
        now_reachable
    });
    let live = |address| {
        reduced
            .instructions
            .binary_search_by_key(&address, |instruction| instruction.source.va)
            .is_ok()
    };
    reduced.jump_tables.retain(|table| live(table.dispatch_va));
    reduced
        .indirect_targets
        .retain(|target| live(target.source_va));
    reduced
        .shortcut_reads
        .retain(|requirements| live(requirements.jump_va));
    Ok(pruned)
}

struct Constant {
    bits: u64,
    definitions: BTreeSet<usize>,
}

impl Constant {
    fn immediate(bits: u64) -> Self {
        Self {
            bits,
            definitions: BTreeSet::new(),
        }
    }
}

struct Proof<'a> {
    function: &'a Function,
    ssa: &'a Ssa,
    budget: u16,
}

impl Proof<'_> {
    fn flags(&mut self, at: usize) -> Option<(Flags, PredicateRule, BTreeSet<usize>)> {
        let (left, right, operator, effects) = match self.function.instructions[at].operation {
            Operation::Compare {
                left,
                right,
                operator,
                flags,
            } => (left, right, operator, flags),
            Operation::Update {
                destination,
                source,
                operator,
                flags,
            } => (
                Value::Read {
                    location: destination,
                },
                source,
                operator,
                flags,
            ),
            _ => return None,
        };
        let (a, b, mut rule, definitions) =
            self.operands(at, left, right, operator, MAX_PROOF_DEPTH)?;
        let (_, flags) = constant_alu(operator, effects, left.width(), a, b).ok()?;
        if rule == PredicateRule::ConstantOperands {
            rule = definitions
                .iter()
                .find_map(|&index| match self.function.instructions[index].operation {
                    Operation::SignedDivide { .. } => Some(PredicateRule::ConstantSignedDivision),
                    Operation::UnsignedDivide { .. } => {
                        Some(PredicateRule::ConstantUnsignedDivision)
                    }
                    _ => None,
                })
                .unwrap_or(rule);
        }
        Some((flags, rule, definitions))
    }

    fn operands(
        &mut self,
        at: usize,
        left: Value,
        right: Value,
        operator: Alu,
        depth: u8,
    ) -> Option<(u64, u64, PredicateRule, BTreeSet<usize>)> {
        let uses_memory = |value| {
            matches!(
                value,
                Value::Read {
                    location: Location::Memory { .. }
                }
            )
        };
        if left.width() != right.width() || uses_memory(left) || uses_memory(right) {
            return None;
        }
        if left == right
            && matches!(
                left,
                Value::Read {
                    location: Location::Register { .. }
                }
            )
            && matches!(operator, Alu::Subtract | Alu::Xor)
        {
            // Equal bit patterns give exactly the same modeled flags as zero minus/xor zero.
            return Some((
                0,
                0,
                PredicateRule::IdenticalRegisterOperands,
                BTreeSet::new(),
            ));
        }
        let a = self.value(at, left, depth);
        let b = self.value(at, right, depth);
        match (a, b) {
            (Some(mut a), Some(b)) => {
                a.definitions.extend(b.definitions);
                Some((
                    a.bits,
                    b.bits,
                    PredicateRule::ConstantOperands,
                    a.definitions,
                ))
            }
            (Some(value), None) | (None, Some(value))
                if operator == Alu::And && value.bits == 0 =>
            {
                Some((0, 0, PredicateRule::ZeroAndOperand, value.definitions))
            }
            _ => None,
        }
    }

    fn value(&mut self, at: usize, value: Value, depth: u8) -> Option<Constant> {
        self.budget = self.budget.checked_sub(1)?;
        match value {
            Value::Immediate { width, bits } => Some(Constant::immediate(bits & width.mask())),
            Value::Read {
                location: Location::Register { register },
            } => self.register(at, register, depth.checked_sub(1)?),
            _ => None,
        }
    }

    fn register(&mut self, at: usize, read: Register, depth: u8) -> Option<Constant> {
        let Definition::Write(index) = self.ssa.register(at, read.parent)? else {
            return None;
        };
        let operation = &self.function.instructions[index].operation;
        if let Some(bits) = constant_written(operation, read) {
            return Some(Constant {
                bits,
                definitions: BTreeSet::from([index]),
            });
        }
        let written = written_register(operation, read.parent)?;
        let mut result = match *operation {
            Operation::Address { address, .. }
                if address.base.is_none()
                    && address.index.is_none()
                    && matches!(address.scale, 1 | 2 | 4 | 8) =>
            {
                Constant::immediate(match address.width {
                    AddressWidth::W64 => address.displacement,
                    AddressWidth::W32 => address.displacement & Width::W32.mask(),
                })
            }
            Operation::Move {
                source,
                extend: Extend::None,
                ..
            } if source.width() == written.part.width() => self.value(index, source, depth)?,
            Operation::Update {
                destination,
                operator,
                source,
                flags,
            } => {
                let (a, b, _, definitions) = self.operands(
                    index,
                    Value::Read {
                        location: destination,
                    },
                    source,
                    operator,
                    depth,
                )?;
                Constant {
                    bits: constant_alu(operator, flags, destination.width(), a, b)
                        .ok()?
                        .0,
                    definitions,
                }
            }
            Operation::Multiply { left, right, .. }
                if left.width() == right.width() && left.width() == written.part.width() =>
            {
                let a = self.value(index, left, depth);
                let b = self.value(index, right, depth);
                match (a, b) {
                    (Some(mut a), Some(b)) => {
                        a.bits = a.bits.wrapping_mul(b.bits) & written.part.width().mask();
                        a.definitions.extend(b.definitions);
                        a
                    }
                    (Some(value), None) | (None, Some(value)) if value.bits == 0 => value,
                    _ => return None,
                }
            }
            Operation::WideMultiply { factor, signed } => {
                let width = factor.width();
                let mut left =
                    self.value(index, register_value(accumulator_halves(width).0), depth)?;
                let right = self.value(index, Value::Read { location: factor }, depth)?;
                let (low, high, _) = wide_product(width, left.bits, right.bits, signed);
                left.definitions.extend(right.definitions);
                left.bits = if width == Width::W8 {
                    low | (high << 8)
                } else if read.parent == Gpr::Rdx {
                    high
                } else {
                    low
                };
                left
            }
            Operation::SignExtendDividend { width } => {
                let (low, _) = accumulator_halves(width);
                let mut value = self.value(index, register_value(low), depth)?;
                let high = sign_extension_half(width, value.bits);
                value.bits = if width == Width::W8 {
                    value.bits | (high << 8)
                } else {
                    high
                };
                value
            }
            Operation::SignedDivide { divisor } | Operation::UnsignedDivide { divisor } => {
                let width = divisor.width();
                let (low, high) = accumulator_halves(width);
                let mut low_value = self.value(index, register_value(low), depth)?;
                let high_value = self.value(index, register_value(high), depth)?;
                let divisor = self.value(index, Value::Read { location: divisor }, depth)?;
                let divide = if matches!(operation, Operation::SignedDivide { .. }) {
                    signed_division
                } else {
                    unsigned_division
                };
                let (quotient, remainder) = divide(
                    width,
                    low_value.bits,
                    high_value.bits,
                    divisor.bits,
                    self.function.instructions[index].source.va,
                )
                .ok()?;
                low_value.definitions.extend(high_value.definitions);
                low_value.definitions.extend(divisor.definitions);
                low_value.bits = if width == Width::W8 {
                    quotient | (remainder << 8)
                } else if read.parent == Gpr::Rdx {
                    remainder
                } else {
                    quotient
                };
                low_value
            }
            _ => return None,
        };
        result.bits = register_projection(result.bits, written, read)?;
        result.definitions.insert(index);
        Some(result)
    }
}

fn register_value(register: Register) -> Value {
    Value::Read {
        location: Location::Register { register },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENTRY: u64 = 0x1400_01000;
    const STACK: u64 = 0x2000;

    fn lift(bytes: &[u8]) -> Function {
        let decoded = crate::disasm::disassemble_linear(bytes, ENTRY, 64);
        lift_function(
            Some(0x1400_00000),
            ENTRY,
            &decoded,
            Vec::new(),
            Cancellation::NEVER,
        )
        .unwrap()
    }

    fn run(function: &Function, input: u32) -> (u64, Flags) {
        let mut machine = super::super::evaluate::Machine::default();
        machine.set_register(Gpr::Rcx, input.into());
        machine.set_register(Gpr::Rsp, STACK);
        machine
            .map_memory(STACK, u64::MAX.to_le_bytes().to_vec(), false)
            .unwrap();
        let result = machine.run(function, 64).unwrap();
        (result.machine.register(Gpr::Rax), result.machine.flags)
    }

    #[test]
    fn preserves_original_and_removes_only_the_proven_edge() {
        // cmp ecx,ecx; jne dead; mov eax,ecx; ret; dead: mov eax,0xdead; ret
        let original = lift(&[
            0x39, 0xc9, 0x75, 0x03, 0x89, 0xc8, 0xc3, 0xb8, 0xad, 0xde, 0, 0, 0xc3,
        ]);
        let reduction = opaque_predicates(&original, Cancellation::NEVER).unwrap();
        let changed = reduction.simplified.unwrap();
        let [proof] = reduction.report.changes.as_slice() else {
            panic!("missing branch proof")
        };
        assert_eq!(proof.rule, PredicateRule::IdenticalRegisterOperands);
        assert_eq!(proof.producer.va, ENTRY);
        assert_eq!(
            (proof.kept_target, proof.removed_target),
            (ENTRY + 4, ENTRY + 7)
        );
        assert!(!proof.taken);
        assert!(matches!(
            original.instructions[1].operation,
            Operation::Branch { .. }
        ));
        assert_eq!(reduction.report.pruned.len(), 2);
        for input in [0, 1, 0x7fff_ffff, 0x8000_0000, u32::MAX] {
            let expected = run(&original, input);
            assert_eq!(expected.0, u64::from(input));
            assert_eq!(run(&changed, input), expected);
        }
        assert!(
            opaque_predicates(&changed, Cancellation::NEVER)
                .unwrap()
                .simplified
                .is_none()
        );
    }

    #[test]
    fn follows_register_copies_and_exact_low_width_wraparound() {
        // mov eax,0xffffffff; add eax,1; mov edx,eax; cmp rdx,0; jne dead
        let function = lift(&[
            0xb8, 0xff, 0xff, 0xff, 0xff, 0x83, 0xc0, 1, 0x89, 0xc2, 0x48, 0x83, 0xfa, 0, 0x75,
            0x01, 0xc3, 0xb8, 0xad, 0xde, 0, 0, 0xc3,
        ]);
        let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
        let proof = &reduction.report.changes[0];
        assert_eq!(proof.rule, PredicateRule::ConstantOperands);
        assert_eq!(
            proof
                .definitions
                .iter()
                .map(|source| source.va - ENTRY)
                .collect::<Vec<_>>(),
            [0, 5, 8]
        );
        assert_eq!(
            run(reduction.simplified.as_ref().unwrap(), 123),
            run(&function, 123)
        );
    }

    #[test]
    fn proves_a_nonfaulting_signed_remainder_and_prunes_an_unknown_alternate() {
        // mov eax,-8; cdq; mov ecx,2; idiv ecx; cmp edx,0; jne trap; ret; trap: int3
        let function = lift(&[
            0xb8, 0xf8, 0xff, 0xff, 0xff, 0x99, 0xb9, 2, 0, 0, 0, 0xf7, 0xf9, 0x83, 0xfa, 0, 0x75,
            1, 0xc3, 0xcc,
        ]);
        let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
        let [change] = reduction.report.changes.as_slice() else {
            panic!("{:#?}", reduction.report)
        };
        assert_eq!(change.rule, PredicateRule::ConstantSignedDivision);
        assert!(
            change
                .definitions
                .iter()
                .any(|source| source.va == ENTRY + 11)
        );
        assert_eq!(reduction.report.pruned[0].va, ENTRY + 19);
        assert_eq!(
            run(reduction.simplified.as_ref().unwrap(), 0).0,
            u64::from(0xffff_fffc_u32)
        );

        let mut bad_divisor = function.clone();
        let Operation::Move { source, .. } = &mut bad_divisor.instructions[2].operation else {
            unreachable!()
        };
        *source = Value::Immediate {
            width: Width::W32,
            bits: 0,
        };
        assert!(
            opaque_predicates(&bad_divisor, Cancellation::NEVER)
                .unwrap()
                .report
                .changes
                .is_empty()
        );
    }

    #[test]
    fn proves_a_comparison_against_the_high_product_half() {
        // mov eax,-1; mov ecx,2; mul ecx; cmp edx,1; jne trap; ret; trap: int3
        let function = lift(&[
            0xb8, 0xff, 0xff, 0xff, 0xff, 0xb9, 2, 0, 0, 0, 0xf7, 0xe1, 0x83, 0xfa, 1, 0x75, 1,
            0xc3, 0xcc,
        ]);
        let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
        let [change] = reduction.report.changes.as_slice() else {
            panic!("{:#?}", reduction.report)
        };
        assert_eq!(change.rule, PredicateRule::ConstantOperands);
        assert!(
            change
                .definitions
                .iter()
                .any(|source| source.va == ENTRY + 10)
        );
        assert_eq!(reduction.report.pruned[0].va, ENTRY + 18);
        let result = run(reduction.simplified.as_ref().unwrap(), 0).0;
        assert_eq!(result, 0xffff_fffe);
        assert_eq!(result, run(&function, 0).0);
    }

    #[test]
    fn proves_unsigned_remainder_only_when_division_cannot_fault() {
        // mov eax,1; mov edx,1; mov ecx,3; div ecx; cmp edx,2; jne trap; ret; trap: int3
        let function = lift(&[
            0xb8, 1, 0, 0, 0, 0xba, 1, 0, 0, 0, 0xb9, 3, 0, 0, 0, 0xf7, 0xf1, 0x83, 0xfa, 2, 0x75,
            1, 0xc3, 0xcc,
        ]);
        let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
        let [change] = reduction.report.changes.as_slice() else {
            panic!("{:#?}", reduction.report)
        };
        assert_eq!(change.rule, PredicateRule::ConstantUnsignedDivision);
        assert!(
            change
                .definitions
                .iter()
                .any(|source| source.va == ENTRY + 15)
        );
        assert_eq!(reduction.report.pruned[0].va, ENTRY + 23);
        assert_eq!(
            run(reduction.simplified.as_ref().unwrap(), 0).0,
            0x5555_5555
        );

        for bits in [0, 1] {
            let mut faulting = function.clone();
            let Operation::Move { source, .. } = &mut faulting.instructions[2].operation else {
                unreachable!()
            };
            *source = Value::Immediate {
                width: Width::W32,
                bits,
            };
            assert!(
                opaque_predicates(&faulting, Cancellation::NEVER)
                    .unwrap()
                    .report
                    .changes
                    .is_empty()
            );
        }
    }

    #[test]
    fn retains_direct_callees_and_restarts_proofs_after_them() {
        // mov ebx,0; call external; cmp ebx,0; jne ret; cmp edx,edx; jne trap; ret; trap: int3
        let function = lift(&[
            0xbb, 0, 0, 0, 0, 0xe8, 0, 0x10, 0, 0, 0x83, 0xfb, 0, 0x75, 4, 0x39, 0xd2, 0x75, 1,
            0xc3, 0xcc,
        ]);
        let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
        let [change] = reduction.report.changes.as_slice() else {
            panic!("{:#?}", reduction.report)
        };
        assert_eq!(change.branch.va, ENTRY + 17);
        let reduced = reduction.simplified.unwrap();
        assert!(matches!(
            reduced.instructions[1].operation,
            Operation::Call { .. }
        ));
        assert!(matches!(
            reduced.instructions[3].operation,
            Operation::Branch { .. }
        ));
    }

    #[test]
    fn rejects_phi_flags_unresolved_edges_and_unknown_effects() {
        // test ecx,ecx; je join; cmp ecx,ecx; join: jne exit; ret; exit: ret
        let merged = lift(&[0x85, 0xc9, 0x74, 2, 0x39, 0xc9, 0x75, 1, 0xc3, 0xc3]);
        let unknown = lift(&[0x39, 0xc9, 0x74, 1, 0xc3, 0xcc]);
        let missing = lift(&[0x39, 0xc9, 0x74, 0x10, 0xc3]);
        assert!(
            opaque_predicates(&merged, Cancellation::NEVER)
                .unwrap()
                .report
                .changes
                .is_empty()
        );
        for function in [unknown, missing] {
            let reduction = opaque_predicates(&function, Cancellation::NEVER).unwrap();
            assert!(reduction.simplified.is_none() && reduction.report.skipped.is_some());
        }
    }

    #[test]
    fn tests_zero_and_without_assuming_input_or_signed_square() {
        // test ecx,0; jne dead; mov eax,ecx; ret; dead: ret
        let zero = lift(&[0xf7, 0xc1, 0, 0, 0, 0, 0x75, 3, 0x89, 0xc8, 0xc3, 0xc3]);
        let reduced = opaque_predicates(&zero, Cancellation::NEVER).unwrap();
        assert_eq!(
            reduced.report.changes[0].rule,
            PredicateRule::ZeroAndOperand
        );
        assert_eq!(
            run(reduced.simplified.as_ref().unwrap(), u32::MAX),
            run(&zero, u32::MAX)
        );

        // mov eax,ecx; imul eax,eax; cmp eax,0; jl neg; ret; neg: ret
        let square = lift(&[
            0x89, 0xc8, 0x0f, 0xaf, 0xc0, 0x83, 0xf8, 0, 0x7c, 1, 0xc3, 0xc3,
        ]);
        assert!(
            opaque_predicates(&square, Cancellation::NEVER)
                .unwrap()
                .simplified
                .is_none()
        );
        assert_eq!(
            run(&square, 46_341).0,
            u64::from(46_341u32.wrapping_mul(46_341))
        );
    }
}
