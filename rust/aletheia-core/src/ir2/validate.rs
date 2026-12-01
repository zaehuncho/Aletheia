//! Structural checks for IR2 functions and the named register spaces.

use super::{
    FlagKind, Function, MAX_OPS_PER_INSTRUCTION, Op, Opcode, SCHEMA_VERSION, Semantics, Space,
    TargetKind, Var,
};
use crate::arch::ArchId;
use serde::{Deserialize, Serialize};
use std::ops::{Range, RangeInclusive};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Violation {
    pub instruction: Option<usize>,
    pub op: Option<usize>,
    pub issue: Issue,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Issue {
    SchemaVersion { found: u32 },
    InvalidSource,
    InvalidOpRange,
    TooManyOps,
    MissingOpSource,
    UnknownCount { declared: u32, actual: usize },
    BadEffectReference,
    InvalidIntrinsic { index: usize },
    InvalidShuffle { index: usize },
    OperandCount,
    OperandSize,
    InvalidVariable { var: Var },
    IllegalSpace { var: Var },
    UndefinedTemp { var: Var },
    InvalidBranchTarget,
}

/// Validate structure, operand representations, and instruction-local
/// temporary definition order. Execution also checks which definitions were
/// reached when internal branches take different paths.
pub fn validate(function: &Function) -> Vec<Violation> {
    let mut violations = Vec::new();
    if function.schema_version != SCHEMA_VERSION {
        violations.push(global(Issue::SchemaVersion {
            found: function.schema_version,
        }));
    }
    let unknown = function
        .insns
        .iter()
        .filter(|insn| matches!(insn.semantics, Semantics::Unknown))
        .count();
    if usize::try_from(function.coverage.unknown_instructions).ok() != Some(unknown) {
        violations.push(global(Issue::UnknownCount {
            declared: function.coverage.unknown_instructions,
            actual: unknown,
        }));
    }
    validate_effects(function, &mut violations);

    let mut next_op = 0;
    let mut temps = Temps::default();
    for (instruction, insn) in function.insns.iter().enumerate() {
        let mut report = |op, issue| {
            violations.push(Violation {
                instruction: Some(instruction),
                op,
                issue,
            })
        };
        if insn.source.byte_len == 0
            || insn
                .source
                .va
                .checked_add(u64::from(insn.source.byte_len))
                .is_none()
        {
            report(None, Issue::InvalidSource);
        }
        let range = insn.ops.start as usize..insn.ops.end as usize;
        if range.start < next_op || range.start > range.end || range.end > function.ops.len() {
            report(None, Issue::InvalidOpRange);
            continue;
        }
        for op in next_op..range.start {
            report(Some(op), Issue::MissingOpSource);
        }
        next_op = range.end;
        if insn.ops.end - insn.ops.start > MAX_OPS_PER_INSTRUCTION {
            report(None, Issue::TooManyOps);
            continue;
        }
        temps.0.clear();
        for (op_index, op) in function.ops[range.clone()].iter().enumerate() {
            let at = range.start + op_index;
            if let Err(issue) = validate_op(function, op, at, &range, &temps) {
                report(Some(at), issue);
            } else if let Some(out) = op.out.filter(|out| out.space == Space::Temp) {
                temps.write(out);
            }
        }
    }
    violations.extend((next_op..function.ops.len()).map(|op| Violation {
        instruction: None,
        op: Some(op),
        issue: Issue::MissingOpSource,
    }));
    violations
}

fn global(issue: Issue) -> Violation {
    Violation {
        instruction: None,
        op: None,
        issue,
    }
}

fn validate_effects(function: &Function, violations: &mut Vec<Violation>) {
    for (index, spec) in function.effects.intrinsics.iter().enumerate() {
        if spec.input_count > 3 {
            violations.push(global(Issue::InvalidIntrinsic { index }));
        }
        for (&var, write) in spec
            .reads
            .iter()
            .map(|var| (var, false))
            .chain(spec.writes.iter().map(|var| (var, true)))
        {
            if let Err(issue) = effect_var(function.arch, var, write) {
                violations.push(global(issue));
            }
        }
    }
    for clobbers in &function.effects.clobbers {
        for &var in &clobbers.writes {
            if let Err(issue) = effect_var(function.arch, var, true) {
                violations.push(global(issue));
            }
        }
    }
    for (index, pattern) in function.effects.shuffles.iter().enumerate() {
        if !(1..=64).contains(&pattern.lane_bytes) || !(1..=64).contains(&pattern.lanes.len()) {
            violations.push(global(Issue::InvalidShuffle { index }));
        }
    }
}

fn effect_var(arch: ArchId, var: Var, write: bool) -> Result<(), Issue> {
    if !matches!(var.space, Space::Register | Space::Ram(_)) {
        return Err(Issue::IllegalSpace { var });
    }
    validate_var(arch, var, write)
}

fn validate_var(arch: ArchId, var: Var, write: bool) -> Result<(), Issue> {
    if !(1..=64).contains(&var.size) {
        return Err(Issue::InvalidVariable { var });
    }
    let valid = match var.space {
        Space::Const if write => return Err(Issue::IllegalSpace { var }),
        Space::Const => fits_unsigned(var.offset, var.size),
        Space::Register => arch.registers().containing(var.offset, var.size).is_some(),
        Space::Ram(id) => {
            let Some(space) = arch.ram(id) else {
                return Err(Issue::IllegalSpace { var });
            };
            var.last_byte()
                .is_some_and(|end| fits_unsigned(end, space.address_bytes))
        }
        Space::Temp => var.last_byte().is_some(),
    };
    if valid {
        Ok(())
    } else {
        Err(Issue::InvalidVariable { var })
    }
}

fn fits_unsigned(value: u64, bytes: u16) -> bool {
    value
        .checked_shr(u32::from(bytes) * 8)
        .is_none_or(|high| high == 0)
}

fn validate_op(
    function: &Function,
    op: &Op,
    at: usize,
    range: &Range<usize>,
    temps: &Temps,
) -> Result<(), Issue> {
    let (count, has_output) = operand_shape(function, op)?;
    if op.inputs.len() != count || op.out.is_some() != has_output {
        return Err(Issue::OperandCount);
    }
    if let Some(out) = op.out {
        validate_var(function.arch, out, true)?;
    }
    for var in op.inputs.iter() {
        validate_var(function.arch, var, false)?;
        if var.space == Space::Temp && !temps.contains(var) {
            return Err(Issue::UndefinedTemp { var });
        }
    }
    validate_sizes(function, op, at, range)
}

fn operand_shape(function: &Function, op: &Op) -> Result<(usize, bool), Issue> {
    use Opcode::*;
    let count = op.inputs.len();
    Ok(match op.opcode {
        Copy
        | Load { .. }
        | IntNeg
        | IntNot
        | ZExt
        | SExt
        | PopCount
        | LzCount
        | TzCount
        | FloatSqrt
        | FloatNeg
        | FloatAbs
        | FloatNan
        | Int2Float
        | Float2Float
        | Float2Int { .. }
        | Broadcast
        | Cond { .. }
        | FlagBit { .. } => (1, true),
        Store { .. } | CBranch { .. } => (2, false),
        Branch { .. } | BranchInd | Call | CallInd => (1, false),
        Return => (count.min(1), false),
        IntAdd
        | IntSub
        | IntMul
        | IntDiv
        | IntSDiv
        | IntRem
        | IntSRem
        | IntAnd
        | IntOr
        | IntXor
        | IntCarry
        | IntSCarry
        | IntSBorrow
        | IntLeft
        | IntRight
        | IntSRight
        | RotateLeft
        | RotateRight
        | Piece
        | Subpiece
        | IntEq
        | IntNe
        | IntLt
        | IntSLt
        | IntLe
        | IntSLe
        | FloatAdd
        | FloatSub
        | FloatMul
        | FloatDiv
        | FloatEq
        | FloatNe
        | FloatLt
        | FloatLe
        | Lane { .. }
        | Extract
        | Mask { .. }
        | Flags {
            kind: FlagKind::Logic,
            ..
        } => (2, true),
        FloatFma | Insert | Flags { .. } => (3, true),
        Shuffle { pattern } => {
            function
                .effects
                .shuffles
                .get(usize::from(pattern.0))
                .ok_or(Issue::BadEffectReference)?;
            (count.clamp(1, 2), true)
        }
        Intrinsic { id } => {
            let spec = function
                .effects
                .intrinsics
                .get(usize::from(id.0))
                .ok_or(Issue::BadEffectReference)?;
            (usize::from(spec.input_count), spec.has_output)
        }
        Undefined => (0, true),
        Unknown { clobbers } => {
            if clobbers.is_some_and(|id| usize::from(id.0) >= function.effects.clobbers.len()) {
                return Err(Issue::BadEffectReference);
            }
            (0, false)
        }
    })
}

fn validate_sizes(
    function: &Function,
    op: &Op,
    at: usize,
    range: &Range<usize>,
) -> Result<(), Issue> {
    use Opcode::*;
    let size = |index| op.inputs.get(index).map_or(0, |var| var.size);
    let output = op.out.map_or(0, |var| var.size);
    let (a, b, c) = (size(0), size(1), size(2));
    let address = function.arch.address_bytes();
    let floating = |bytes| matches!(bytes, 2 | 4 | 8 | 10 | 16);
    let valid = match op.opcode {
        Copy | IntNeg | IntNot | IntLeft | IntRight | IntSRight | RotateLeft | RotateRight => {
            output == a
        }
        Load { space } | Store { space } => {
            let ram = function.arch.ram(space).ok_or(Issue::IllegalSpace {
                var: Var::new(Space::Ram(space), 0, a),
            })?;
            a == ram.address_bytes
        }
        Branch { target } | CBranch { target } => {
            validate_target(
                target,
                op.inputs.get(0).ok_or(Issue::OperandCount)?,
                address,
                at,
                range,
            )?;
            !matches!(op.opcode, CBranch { .. }) || b == 1
        }
        Call => op
            .inputs
            .get(0)
            .is_some_and(|target| target.space == Space::Const && target.size == address),
        BranchInd | CallInd => a == address,
        Return => a == 0 || a == address,
        IntAdd | IntSub | IntMul | IntDiv | IntSDiv | IntRem | IntSRem | IntAnd | IntOr
        | IntXor => output == a && a == b,
        IntCarry | IntSCarry | IntSBorrow | IntEq | IntNe | IntLt | IntSLt | IntLe | IntSLe => {
            output == 1 && a == b
        }
        ZExt | SExt => output >= a,
        Piece => output == a + b,
        Subpiece => op.inputs.get(1).is_some_and(|offset| {
            offset.space == Space::Const
                && offset
                    .offset
                    .checked_add(u64::from(output))
                    .is_some_and(|end| end <= u64::from(a))
        }),
        FloatAdd | FloatSub | FloatMul | FloatDiv => floating(a) && a == b && a == output,
        FloatSqrt | FloatNeg | FloatAbs => floating(a) && a == output,
        FloatFma => floating(a) && a == b && a == c && a == output,
        FloatEq | FloatNe | FloatLt | FloatLe => output == 1 && floating(a) && a == b,
        FloatNan => output == 1 && floating(a),
        Int2Float => floating(output),
        Float2Int { .. } => floating(a),
        Float2Float => floating(a) && floating(output),
        Lane { op, lane_bytes } => {
            use super::LaneOperator::*;
            let lane = u16::from(lane_bytes);
            let is_float = matches!(op, FloatAdd | FloatSubtract | FloatMultiply | FloatDivide);
            a == b && a == output && divisible(output, lane) && (!is_float || floating(lane))
        }
        Shuffle { pattern } => {
            let pattern = &function.effects.shuffles[usize::from(pattern.0)];
            let lane = u16::from(pattern.lane_bytes);
            divisible(a, lane)
                && (b == 0 || divisible(b, lane))
                && divisible(output, lane)
                && usize::from(output / lane) == pattern.lanes.len()
                && pattern
                    .lanes
                    .iter()
                    .all(|&index| u16::from(index) < (a + b) / lane)
        }
        Broadcast => divisible(output, a),
        Extract => divisible(a, output) && valid_lane_index(op.inputs.get(1), a, output),
        Insert => output == a && divisible(a, b) && valid_lane_index(op.inputs.get(2), a, b),
        Mask { k } => {
            k < 8
                && matches!(function.arch, ArchId::X86_64 | ArchId::X86_32)
                && output == a
                && a == b
        }
        Flags { kind, width } => {
            let width = u16::from(width);
            a == width
                && match kind {
                    FlagKind::Logic => b == width,
                    FlagKind::Add | FlagKind::Subtract => b == width && c == width,
                    _ => c == width,
                }
        }
        Cond { .. } | FlagBit { .. } => output == 1,
        PopCount | LzCount | TzCount | Intrinsic { .. } | Undefined | Unknown { .. } => true,
    };
    if valid {
        Ok(())
    } else {
        Err(Issue::OperandSize)
    }
}

fn validate_target(
    kind: TargetKind,
    target: Var,
    address: u16,
    at: usize,
    range: &Range<usize>,
) -> Result<(), Issue> {
    let valid = target.space == Space::Const
        && match kind {
            TargetKind::Address => target.size == address,
            TargetKind::RelativeOp => {
                let displacement = target.offset as u32 as i32;
                target.size == 4
                    && at
                        .checked_add_signed(displacement as isize)
                        .is_some_and(|target| range.contains(&target))
            }
        };
    if valid {
        Ok(())
    } else {
        Err(Issue::InvalidBranchTarget)
    }
}

fn divisible(total: u16, lane: u16) -> bool {
    lane != 0 && total >= lane && total.is_multiple_of(lane)
}

fn valid_lane_index(index: Option<Var>, total: u16, lane: u16) -> bool {
    index.is_some_and(|index| index.space != Space::Const || index.offset < u64::from(total / lane))
}

#[derive(Default)]
struct Temps(Vec<RangeInclusive<u64>>);

impl Temps {
    fn contains(&self, var: Var) -> bool {
        let end = var.last_byte().expect("temporary range was validated");
        self.0
            .iter()
            .any(|defined| defined.contains(&var.offset) && defined.contains(&end))
    }

    fn write(&mut self, var: Var) {
        let start = var.offset;
        let end = var.last_byte().expect("temporary range was validated");
        let before = self
            .0
            .partition_point(|range| range.end().saturating_add(1) < start);
        let after = self
            .0
            .partition_point(|range| *range.start() <= end.saturating_add(1));
        let merged = &self.0[before..after];
        let start = merged
            .first()
            .map_or(start, |range| start.min(*range.start()));
        let end = merged.last().map_or(end, |range| end.max(*range.end()));
        self.0.splice(before..after, std::iter::once(start..=end));
    }
}
