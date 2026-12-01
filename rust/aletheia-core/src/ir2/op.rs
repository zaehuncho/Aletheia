use super::Var;
use crate::arch::SpaceId;
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{IgnoredAny, SeqAccess, Visitor},
};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Op {
    pub opcode: Opcode,
    pub out: Option<Var>,
    pub inputs: Inputs,
}

impl Op {
    pub fn new(opcode: Opcode, out: Option<Var>, inputs: impl Into<Inputs>) -> Self {
        Self {
            opcode,
            out,
            inputs: inputs.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Inputs([Option<Var>; 3]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("An IR2 operation takes at most three inputs.")]
pub struct TooManyInputs;

impl Inputs {
    pub fn len(&self) -> usize {
        self.iter().count()
    }

    pub fn is_empty(&self) -> bool {
        self.0[0].is_none()
    }

    pub fn get(&self, index: usize) -> Option<Var> {
        self.0.get(index).copied().flatten()
    }

    pub fn iter(&self) -> impl Iterator<Item = Var> + '_ {
        self.0.iter().flatten().copied()
    }
}

impl TryFrom<&[Var]> for Inputs {
    type Error = TooManyInputs;

    fn try_from(vars: &[Var]) -> Result<Self, Self::Error> {
        if vars.len() > 3 {
            return Err(TooManyInputs);
        }
        let mut inputs = Self::default();
        for (slot, var) in inputs.0.iter_mut().zip(vars) {
            *slot = Some(*var);
        }
        Ok(inputs)
    }
}

impl From<[Var; 0]> for Inputs {
    fn from(_: [Var; 0]) -> Self {
        Self::default()
    }
}

impl From<[Var; 1]> for Inputs {
    fn from([a]: [Var; 1]) -> Self {
        Self([Some(a), None, None])
    }
}

impl From<[Var; 2]> for Inputs {
    fn from([a, b]: [Var; 2]) -> Self {
        Self([Some(a), Some(b), None])
    }
}

impl From<[Var; 3]> for Inputs {
    fn from([a, b, c]: [Var; 3]) -> Self {
        Self([Some(a), Some(b), Some(c)])
    }
}

impl Serialize for Inputs {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for Inputs {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct InputVisitor;

        impl<'de> Visitor<'de> for InputVisitor {
            type Value = Inputs;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an array of at most three IR2 variables")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Inputs, A::Error> {
                let mut inputs = Inputs::default();
                for slot in &mut inputs.0 {
                    let Some(var) = seq.next_element()? else {
                        return Ok(inputs);
                    };
                    *slot = Some(var);
                }
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    return Err(serde::de::Error::custom(TooManyInputs));
                }
                Ok(inputs)
            }
        }

        deserializer.deserialize_seq(InputVisitor)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Opcode {
    Copy,
    /// Inputs are the address in the named memory space.
    Load {
        space: SpaceId,
    },
    /// Inputs are the address and then the value.
    Store {
        space: SpaceId,
    },
    Branch {
        target: TargetKind,
    },
    /// Inputs are the taken target and then the condition.
    CBranch {
        target: TargetKind,
    },
    BranchInd,
    Call,
    CallInd,
    Return,
    IntAdd,
    IntSub,
    IntMul,
    IntDiv,
    IntSDiv,
    IntRem,
    IntSRem,
    IntNeg,
    IntNot,
    IntAnd,
    IntOr,
    IntXor,
    IntCarry,
    IntSCarry,
    IntSBorrow,
    IntLeft,
    IntRight,
    IntSRight,
    RotateLeft,
    RotateRight,
    ZExt,
    SExt,
    /// Concatenate the high and low operands in that order.
    Piece,
    /// Extract bytes starting at the constant low-byte offset.
    Subpiece,
    IntEq,
    IntNe,
    IntLt,
    IntSLt,
    IntLe,
    IntSLe,
    PopCount,
    LzCount,
    TzCount,
    FloatAdd,
    FloatSub,
    FloatMul,
    FloatDiv,
    FloatSqrt,
    FloatNeg,
    FloatAbs,
    FloatFma,
    FloatEq,
    FloatNe,
    FloatLt,
    FloatLe,
    FloatNan,
    Int2Float,
    Float2Float,
    Float2Int {
        rounding: Rounding,
    },
    Lane {
        op: LaneOperator,
        lane_bytes: u8,
    },
    Shuffle {
        pattern: ShuffleId,
    },
    Broadcast,
    Extract,
    Insert,
    Mask {
        k: u8,
    },
    /// Inputs are the two operands and result, except for the documented
    /// two-input logic form (value and result).
    Flags {
        #[serde(rename = "flag_kind")]
        kind: FlagKind,
        width: u8,
    },
    Cond {
        cc: Condition,
    },
    FlagBit {
        flag: Flag,
    },
    Intrinsic {
        id: IntrinsicId,
    },
    Undefined,
    Unknown {
        clobbers: Option<ClobberSetId>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Address,
    /// Signed i32 displacement from this operation, measured in operations.
    RelativeOp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rounding {
    Current,
    NearestEven,
    Down,
    Up,
    TowardZero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaneOperator {
    Add,
    Subtract,
    Multiply,
    And,
    Or,
    Xor,
    FloatAdd,
    FloatSubtract,
    FloatMultiply,
    FloatDivide,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FlagKind {
    Add,
    Subtract,
    Logic,
    ShiftLeft,
    ShiftRight,
    ShiftRightArithmetic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Condition {
    Equal,
    NotEqual,
    Carry,
    NotCarry,
    Sign,
    NotSign,
    Overflow,
    NotOverflow,
    Parity,
    NotParity,
    UnsignedAbove,
    UnsignedBelowOrEqual,
    SignedLess,
    SignedGreaterOrEqual,
    SignedLessOrEqual,
    SignedGreater,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Flag {
    Carry,
    Parity,
    AuxiliaryCarry,
    Zero,
    Sign,
    Overflow,
    Direction,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct IntrinsicId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ClobberSetId(pub u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ShuffleId(pub u16);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IntrinsicSpec {
    pub name: String,
    pub input_count: u8,
    pub has_output: bool,
    pub reads: Vec<Var>,
    pub writes: Vec<Var>,
    pub memory: MemoryEffect,
    pub control: ControlEffect,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClobberSet {
    pub writes: Vec<Var>,
    pub memory: MemoryEffect,
    pub control: ControlEffect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemoryEffect {
    None,
    Read,
    Write,
    ReadWrite,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlEffect {
    Fallthrough,
    Transfer,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShufflePattern {
    pub lane_bytes: u8,
    pub lanes: Vec<u8>,
}
