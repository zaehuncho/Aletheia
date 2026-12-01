//! Experimental architecture-neutral IR with instruction-level provenance.

mod op;
mod validate;
mod var;

pub use op::{
    ClobberSet, ClobberSetId, Condition, ControlEffect, Flag, FlagKind, Inputs, IntrinsicId,
    IntrinsicSpec, LaneOperator, MemoryEffect, Op, Opcode, Rounding, ShuffleId, ShufflePattern,
    TargetKind, TooManyInputs,
};
pub use validate::{Issue, Violation, validate};
pub use var::{Space, Var};

use crate::{arch::ArchId, ir::Source};
use serde::{Deserialize, Serialize};
use std::ops::Range;

pub const SCHEMA_VERSION: u32 = 2;
pub const MAX_OPS_PER_INSTRUCTION: u32 = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub schema_version: u32,
    pub arch: ArchId,
    pub entry_va: u64,
    pub insns: Vec<InsnRecord>,
    pub ops: Vec<Op>,
    pub coverage: Coverage,
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Effects::is_empty")]
    pub effects: Effects,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effects {
    pub intrinsics: Vec<IntrinsicSpec>,
    pub clobbers: Vec<ClobberSet>,
    pub shuffles: Vec<ShufflePattern>,
}

impl Effects {
    fn is_empty(&self) -> bool {
        self.intrinsics.is_empty() && self.clobbers.is_empty() && self.shuffles.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsnRecord {
    pub source: Source,
    pub origin: SourceOrigin,
    /// Half-open indices into the function's operation arena.
    pub ops: Range<u32>,
    pub semantics: Semantics,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idiom: Option<Idiom>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SourceOrigin {
    Native,
    Recovered { artifact_sha256: String },
    Bytecode { vm_id: String, offset: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Semantics {
    Exact,
    Sleigh { spec: String },
    Intrinsic,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Idiom {
    RepString {
        op: StringOperator,
        elem: u8,
        uses_df: bool,
    },
    Atomic,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringOperator {
    Move,
    Store,
    Load,
    Compare,
    Scan,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    /// Whether the input traversal reached its configured bounds without a stop.
    pub complete: bool,
    pub unknown_instructions: u32,
}
