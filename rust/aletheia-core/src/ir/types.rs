//! Evidence and conservative type recovery for native functions.

mod facts;
pub(crate) mod solve;
#[cfg(test)]
mod tests;

use super::{Gpr, Source, Xmm, frame};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::VarAnchor;
use serde::{Deserialize, Serialize};

const MAX_SUBJECTS: usize = 16_384;
const MAX_FACTS: usize = 65_536;

pub use facts::FactCollector;

/// A lifter adapter that emits facts without exposing its IR to consumers.
pub trait FactSource {
    fn collect(
        &self,
        into: &mut FactCollector<'_>,
        cancel: Cancellation<'_>,
    ) -> Result<(), Cancelled>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Subject {
    Variable {
        anchor: VarAnchor,
    },
    /// A definition without an image RVA, such as a lifted raw region.
    RegisterVa {
        register: Gpr,
        va: u64,
    },
    Phi {
        register: Gpr,
        source: Source,
    },
    Entry {
        register: Gpr,
    },
    VectorLane {
        register: Xmm,
        source: Source,
        written: bool,
    },
    UnmappedMemory {
        va: u64,
    },
    Call {
        source: Source,
    },
    Return,
}

impl From<VarAnchor> for Subject {
    fn from(anchor: VarAnchor) -> Self {
        Self::Variable { anchor }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScalarKind {
    Bits,
    Signed,
    Unsigned,
    Float,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Scalar {
    pub kind: ScalarKind,
    pub bits: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Shape {
    Scalar { value: Scalar },
    Array { element: Scalar, lanes: u8 },
}

impl Shape {
    fn bits(self) -> u16 {
        match self {
            Self::Scalar { value } => value.bits,
            Self::Array { element, lanes } => element.bits.saturating_mul(u16::from(lanes)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    Weak,
    Observed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rule {
    Move,
    Extend,
    Phi,
    Memory,
    Address,
    Arithmetic,
    Compare,
    Shift,
    Multiply,
    Divide,
    Float,
    Convert,
    VectorMove,
    Return,
    Call,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    Op { source: Source, rule: Rule },
    Access { access: frame::FieldAccess },
    Frame { source: Option<Source> },
    CallSite { site: Source, callee_rva: u32 },
    Copy { source: Source, from: Subject },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    Field { bits: u16 },
    Unobserved,
    Overlap,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FactKind {
    Shape {
        shape: Shape,
        strength: Strength,
    },
    Copy {
        from: Subject,
        bits: u16,
    },
    Truncate {
        from: Subject,
        from_bits: u16,
        to_bits: u16,
    },
    PhiInput {
        from: Subject,
        predecessor: Option<Source>,
    },
    Field {
        displacement: i64,
        shape: Shape,
        strength: Strength,
        access: frame::AccessKind,
        index_scale: Option<u8>,
    },
    ArrayIndex {
        scale: u8,
        bits: u16,
    },
    AddressOf {
        target: Subject,
    },
    InteriorPointer {
        base: Subject,
        displacement: i64,
    },
    PointerArithmetic {
        base: Subject,
    },
    LayoutRegion {
        offset: u32,
        bytes: u32,
        region: RegionKind,
    },
    ReturnValue {
        from: Subject,
    },
    CallArgument {
        position: u64,
        bits: u16,
        definition: Option<Source>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub subject: Subject,
    pub kind: FactKind,
    pub evidence: Evidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactReport {
    pub facts: Vec<Fact>,
    pub partial: bool,
    pub budget_exhausted: bool,
}

/// Collect evidence for one function. Cancellation yields a partial report
/// with any evidence already collected.
pub fn facts(
    source: &dyn FactSource,
    frame: &frame::Analysis,
    cancel: Cancellation<'_>,
) -> FactReport {
    let mut collector = FactCollector::new(frame);
    let collected = cancel
        .check()
        .and_then(|()| collector.collect_frame(cancel))
        .and_then(|()| source.collect(&mut collector, cancel));
    collector.finish(collected.is_err(), cancel)
}

pub(crate) fn facts_with_flow(
    layout: &super::flow::Layout<'_>,
    ssa: &super::flow::Ssa,
    frame: &frame::Analysis,
    cancel: Cancellation<'_>,
) -> FactReport {
    let mut collector = FactCollector::new(frame);
    let collected = cancel
        .check()
        .and_then(|()| collector.collect_frame(cancel))
        .and_then(|()| facts::v1::collect_using(layout, ssa, &mut collector, cancel));
    collector.finish(collected.is_err(), cancel)
}
