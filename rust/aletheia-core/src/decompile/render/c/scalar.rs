//! C text for scalar XMM moves: `movss`/`movsd` and their VEX forms.
//!
//! Representation A (bus #368): every accepted scalar definition is one
//! integer bit carrier, a `uint32_t` or `uint64_t` local named after its
//! defining instruction (`lane_<va>`). Loads and stores go through the
//! existing `load_uN`/`store_uN` hooks, so each memory access keeps its width,
//! its order, and the origin of its instruction. A move is a bit copy, so the
//! C never touches a floating-point value: NaN payloads, signalling NaNs,
//! denormals and `-0.0` pass through unchanged, and MXCSR plays no part.
//!
//! Admission is a whole-function proof kept in this module. No public IR
//! liveness, SSA, or AST schema changes. The function must be one reachable
//! straight-line Win64 leaf: the entry is its first instruction, each
//! instruction falls through to the next, a single `ret` ends it, and it has
//! no call and no stack access. Every XMM operation must be one of
//! `ScalarMove`, `MergeAvxScalar`, `LoadAvxScalar` or `ZeroVectorUpper`.
//!
//! The proof tracks the low 128 bits of XMM0-15 as four dword lanes. Each
//! lane holds an entry value (unknown), a part of an accepted definition, or
//! the bits above the scalar of a write: zero after a load, or bits taken from
//! the merge operand of a VEX move. A scalar read of width `w` is accepted
//! only when its lanes are exactly one earlier definition of width `w`. Every
//! other read falls back with a named [`Reason`]:
//! - an entry lane is [`Reason::UndefinedSource`]. Typed scalar parameters
//!   are out of scope;
//! - a lane of a definition of the other width is [`Reason::MixedWidth`];
//! - a 64-bit read of the bits above a 32-bit write, or a full-register read
//!   by another XMM operation after a scalar write, is
//!   [`Reason::UpperLaneObserved`].
//!
//! Because no accepted operation reads above the scalar, the upper lanes kept
//! by a legacy register move, or taken from a VEX merge operand, are never
//! observed by the C, so the text does not need them. The same holds for bits
//! above 127, so `vzeroupper` is elided as a dead register write. A write to
//! XMM6-15 is [`Reason::NonvolatileWrite`]: the caller observes those registers.
//!
//! Any other XMM operation that does not observe a scalar write here stops
//! the proof without a reason of its own. The generic instruction check then
//! refuses it with its address, as it does in a function without scalar moves.
//!
//! Out of scope, and kept in Evidence with a reason: branches and joins, calls,
//! typed scalar ABI entry and return (the existing signature check refuses a
//! scalar result), packed and other vector operations, MXCSR, and
//! floating-point arithmetic.
//!
//! Ghidra 12.2 reference (Apache-2.0). The techniques below were re-derived
//! for this design, and no code was copied:
//! - `ia.sinc` `MOVSS`/`MOVSD` and `avx.sinc` `VMOVSS` give the lane semantics
//!   mirrored here: a legacy load zeroes bits 127:w, a register move writes
//!   only the low lane, and a VEX merge takes bits 127:w from its second
//!   operand. They agree with the IR evaluator (`ir/evaluate/vector_effects.rs`).
//! - `heritage.cc` `Heritage::refineRead`, `Heritage::refineWrite` and
//!   `Heritage::splitByRefinement` split a large register into the sizes the
//!   function actually reads and writes. The dword lanes here are that
//!   refinement for XMM, with one local per definition instead of SUBPIECE
//!   and PIECE ops.
//! - `heritage.cc` `Heritage::normalizeReadSize` lets a read of another width
//!   become a SUBPIECE of a larger value. This slice refuses that case instead
//!   ([`Reason::MixedWidth`]), as the decision requires.
//! - `subflow.cc` `LaneDivide::traceForward` gives up on a lane split when an
//!   operation it does not model reads the value. An unmodeled XMM operation
//!   stops the proof for the whole function here in the same way.

use super::{Builder, valid_address};
use crate::cancellation::{Cancellation, Cancelled};
use crate::decompile::ast::ElisionReason;
use crate::decompile::{CRefusal, ScalarMoveRefusal as Reason};
use crate::ir::liveness::{self, Control, RegSet};
use crate::ir::{
    Address, Function, Gpr, Location, Operation, ScalarLocation, ScalarWidth, Value, Xmm,
};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod tests;

/// XMM registers the proof tracks. Legacy and VEX encodings reach no others.
const TRACKED: usize = 16;

/// One dword of the low 128 bits of an XMM register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    /// The caller's value: no accepted instruction has written it.
    Entry,
    /// Dword `part` of the definition at `def`.
    Value { def: u64, part: u8 },
    /// Bits above the scalar of the write at `def`.
    Above { def: u64 },
}

type Register = [Lane; 4];

/// What one accepted instruction renders.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::decompile) enum Plan {
    /// `lane_<va> = load_uN(address);`
    Load { width: ScalarWidth },
    /// `lane_<va> = lane_<source>;`
    Copy { source: u64, width: ScalarWidth },
    /// `store_uN(address, lane_<source>);`
    Store { source: u64 },
    /// A register move onto itself.
    Same,
    /// `vzeroupper`, whose bits no accepted operation reads.
    ZeroUpper,
}

/// The accepted plan of every scalar XMM instruction, by VA.
#[derive(Default)]
pub(super) struct Lanes {
    plans: BTreeMap<u64, Plan>,
    needed: BTreeSet<u64>,
    emitted: BTreeSet<u64>,
}

/// The plans, or the first instruction that keeps the function in Evidence.
pub(in crate::decompile) type Classified = Result<BTreeMap<u64, Plan>, (u64, Reason)>;

/// A function this slice concerns: it has an operation of the slice.
fn in_slice(operation: &Operation) -> bool {
    matches!(
        operation,
        Operation::ScalarMove { .. }
            | Operation::MergeAvxScalar { .. }
            | Operation::LoadAvxScalar { .. }
            | Operation::ZeroVectorUpper
    )
}

/// Admit an operation of the slice whose operands the projection can write.
/// The whole-function proof ([`refusal`]) runs first.
pub(super) fn admits(operation: &Operation) -> bool {
    let register = |register: Xmm| (register as usize) < TRACKED;
    let scalar = |location: ScalarLocation| match location {
        ScalarLocation::Xmm { register: xmm } => register(xmm),
        ScalarLocation::Memory { address } => valid_address(address),
    };
    match *operation {
        Operation::ScalarMove {
            destination,
            source,
            ..
        } => {
            // A move has at most one memory operand.
            scalar(destination)
                && scalar(source)
                && !matches!(
                    (destination, source),
                    (ScalarLocation::Memory { .. }, ScalarLocation::Memory { .. })
                )
        }
        Operation::MergeAvxScalar {
            destination,
            merge,
            source,
            ..
        } => register(destination) && register(merge) && register(source),
        Operation::LoadAvxScalar {
            destination,
            address,
            ..
        } => register(destination) && valid_address(address),
        Operation::ZeroVectorUpper => true,
        _ => false,
    }
}

/// The typed refusal for a function this slice cannot render, if any. `None`
/// for a function without a scalar XMM move or `vzeroupper`, for an accepted
/// one, and for one whose first problem the generic checks already report
/// (an instruction with unknown effects, or an XMM operation outside the slice
/// that observes no scalar write).
pub(super) fn refusal(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<Option<CRefusal>, Cancelled> {
    Ok(match classify(function, cancel)? {
        Some(Err((address, reason))) => Some(CRefusal::ScalarMove { address, reason }),
        _ => None,
    })
}

/// Classify a function that contains an operation of the slice. `None` when
/// it has none, or when an instruction with unknown effects or an XMM
/// operation outside the slice stops the proof.
pub(in crate::decompile) fn classify(
    function: &Function,
    cancel: Cancellation<'_>,
) -> Result<Option<Classified>, Cancelled> {
    let mut any = false;
    for instruction in &function.instructions {
        cancel.check()?;
        any |= in_slice(&instruction.operation);
    }
    if !any {
        return Ok(None);
    }
    let mut proof = Proof {
        registers: [[Lane::Entry; 4]; TRACKED],
        widths: BTreeMap::new(),
        plans: BTreeMap::new(),
    };
    let instructions = &function.instructions;
    let Some(first) = instructions.first() else {
        return Ok(None);
    };
    if first.source.va != function.entry_va {
        return Ok(Some(Err((first.source.va, Reason::ControlFlow))));
    }
    let stack = RegSet::gpr(Gpr::Rsp);
    for (index, instruction) in instructions.iter().enumerate() {
        cancel.check()?;
        let va = instruction.source.va;
        let operation = &instruction.operation;
        let effects = liveness::effects(operation);
        let next = instructions.get(index + 1);
        match effects.control {
            Control::Return => {
                let complete =
                    next.is_none() && matches!(operation, Operation::Return { stack_adjust: 0 });
                return Ok(Some(if complete {
                    Ok(proof.plans)
                } else {
                    Err((va, Reason::ControlFlow))
                }));
            }
            Control::Transfer => return Ok(Some(Err((va, Reason::ControlFlow)))),
            Control::Barrier if matches!(operation, Operation::Call { .. }) => {
                return Ok(Some(Err((va, Reason::Call))));
            }
            // Unknown effects: the generic instruction check names it.
            Control::Barrier => return Ok(None),
            Control::Next => {}
        }
        // The next instruction must be the fallthrough, with no gap.
        if next.map(|next| next.source.va) != instruction.source.next_va() {
            return Ok(Some(Err((va, Reason::ControlFlow))));
        }
        if effects.uses.intersects(stack) || effects.defs.intersects(stack) {
            return Ok(Some(Err((va, Reason::StackEscape))));
        }
        if !crate::ir::evaluate::supports_vector_effect(operation) {
            continue;
        }
        match proof.step(va, operation) {
            Ok(()) => {}
            Err(Some(reason)) => return Ok(Some(Err((va, reason)))),
            // Not this slice's operation: the generic check names it.
            Err(None) => return Ok(None),
        }
    }
    // The last instruction falls through past the function.
    Ok(Some(Err((
        instructions
            .last()
            .map_or(function.entry_va, |last| last.source.va),
        Reason::ControlFlow,
    ))))
}

struct Proof {
    registers: [Register; TRACKED],
    widths: BTreeMap<u64, ScalarWidth>,
    plans: BTreeMap<u64, Plan>,
}

impl Proof {
    /// The lanes of `register`. `Err(None)` for a register no legacy or VEX
    /// encoding reaches, which the generic check refuses.
    fn register(&self, register: Xmm) -> Result<Register, Option<Reason>> {
        self.registers.get(register as usize).copied().ok_or(None)
    }

    /// The definition whose `width` bits the low lane of `register` holds.
    fn read(&self, register: Xmm, width: ScalarWidth) -> Result<u64, Option<Reason>> {
        let lanes = self.register(register)?;
        let Lane::Value { def, part: 0 } = lanes[0] else {
            return Err(Some(match lanes[0] {
                Lane::Entry => Reason::UndefinedSource,
                _ => Reason::MixedWidth,
            }));
        };
        let defined = *self.widths.get(&def).ok_or(Some(Reason::UndefinedSource))?;
        let read = match (width, defined, lanes[1]) {
            (ScalarWidth::W32, ScalarWidth::W32, _) => Ok(def),
            (ScalarWidth::W64, ScalarWidth::W64, Lane::Value { def: high, part: 1 })
                if high == def =>
            {
                Ok(def)
            }
            (ScalarWidth::W64, _, Lane::Above { .. }) => Err(Reason::UpperLaneObserved),
            (ScalarWidth::W64, _, Lane::Entry) => Err(Reason::UndefinedSource),
            _ => Err(Reason::MixedWidth),
        };
        read.map_err(Some)
    }

    /// Define the low `width` bits of `register` as a new value at `va`. The
    /// lanes above come from `above`.
    fn define(
        &mut self,
        va: u64,
        register: Xmm,
        width: ScalarWidth,
        above: Register,
        source: Option<u64>,
    ) -> Result<(), Option<Reason>> {
        let index = register as usize;
        if index >= TRACKED {
            return Err(None);
        }
        if index >= Xmm::Xmm6 as usize {
            return Err(Some(Reason::NonvolatileWrite));
        }
        let mut lanes = above;
        lanes[0] = Lane::Value { def: va, part: 0 };
        if width == ScalarWidth::W64 {
            lanes[1] = Lane::Value { def: va, part: 1 };
        }
        self.registers[index] = lanes;
        self.widths.insert(va, width);
        let plan = match source {
            Some(source) => Plan::Copy { source, width },
            None => Plan::Load { width },
        };
        self.plans.insert(va, plan);
        Ok(())
    }

    /// Apply one XMM operation. `Err(None)` stops the proof at an operation
    /// outside the slice that observes no scalar write.
    fn step(&mut self, va: u64, operation: &Operation) -> Result<(), Option<Reason>> {
        let zeroed = |def| [Lane::Above { def }; 4];
        match *operation {
            Operation::ScalarMove {
                destination: ScalarLocation::Xmm { register },
                source: ScalarLocation::Memory { .. },
                width,
            }
            | Operation::LoadAvxScalar {
                destination: register,
                width,
                ..
            } => self.define(va, register, width, zeroed(va), None),
            Operation::ScalarMove {
                destination:
                    ScalarLocation::Xmm {
                        register: destination,
                    },
                source: ScalarLocation::Xmm { register: source },
                width,
            } => {
                let value = self.read(source, width)?;
                if destination == source {
                    self.plans.insert(va, Plan::Same);
                    return Ok(());
                }
                // A legacy register move keeps the destination's other lanes.
                let kept = self.register(destination)?;
                self.define(va, destination, width, kept, Some(value))
            }
            Operation::ScalarMove {
                destination: ScalarLocation::Memory { .. },
                source: ScalarLocation::Xmm { register },
                width,
            } => {
                let value = self.read(register, width)?;
                self.plans.insert(va, Plan::Store { source: value });
                Ok(())
            }
            Operation::MergeAvxScalar {
                destination,
                merge,
                source,
                width,
            } => {
                // The low source bits must be known. The merge operand's bits
                // above the scalar move into the destination unread.
                let value = self.read(source, width)?;
                let above = self.register(merge)?;
                self.define(va, destination, width, above, Some(value))
            }
            Operation::ZeroVectorUpper => {
                self.plans.insert(va, Plan::ZeroUpper);
                Ok(())
            }
            _ => match full_read(operation) {
                Some(register)
                    if self
                        .register(register)
                        .is_ok_and(|lanes| lanes != [Lane::Entry; 4]) =>
                {
                    Err(Some(Reason::UpperLaneObserved))
                }
                _ => Err(None),
            },
        }
    }
}

/// The register whose whole 128 or more bits an unmodeled operation reads.
fn full_read(operation: &Operation) -> Option<Xmm> {
    match *operation {
        Operation::StoreXmm { source, .. }
        | Operation::StoreVector { source, .. }
        | Operation::CopyXmm { source, .. }
        | Operation::CopyVector { source, .. } => Some(source),
        _ => None,
    }
}

fn lane_name(va: u64) -> String {
    format!("lane_{va:x}")
}

fn unsigned(width: ScalarWidth) -> &'static str {
    super::unsigned_type(width.width())
}

impl Lanes {
    pub(super) fn collect(
        function: &Function,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        Ok(match classify(function, cancel)? {
            Some(Ok(plans)) => Self {
                plans,
                ..Self::default()
            },
            _ => Self::default(),
        })
    }
}

impl Builder<'_> {
    /// The text of an accepted scalar XMM instruction. `None` falls back to
    /// Evidence; `Some(None)` records an elision.
    pub(super) fn scalar_effect(
        &mut self,
        va: u64,
        operation: &Operation,
        elided: &mut BTreeMap<u64, ElisionReason>,
    ) -> Option<Option<String>> {
        let plan = *self.scalars.plans.get(&va)?;
        let memory = |address: Address, width: ScalarWidth| Location::Memory {
            address,
            width: width.width(),
        };
        match (plan, operation) {
            (
                Plan::Load { .. },
                &Operation::ScalarMove {
                    source: ScalarLocation::Memory { address },
                    width,
                    ..
                }
                | &Operation::LoadAvxScalar { address, width, .. },
            ) => {
                let value = self.value(
                    va,
                    Value::Read {
                        location: memory(address, width),
                    },
                )?;
                self.scalars.emitted.insert(va);
                Some(Some(format!("{} = {value};", lane_name(va))))
            }
            (
                Plan::Copy { source, .. },
                &Operation::ScalarMove { .. } | &Operation::MergeAvxScalar { .. },
            ) => {
                self.scalars.needed.insert(source);
                self.scalars.emitted.insert(va);
                Some(Some(format!("{} = {};", lane_name(va), lane_name(source))))
            }
            (
                Plan::Store { source },
                &Operation::ScalarMove {
                    destination: ScalarLocation::Memory { address },
                    width,
                    ..
                },
            ) => {
                self.scalars.needed.insert(source);
                self.write(va, memory(address, width), lane_name(source))
                    .map(Some)
            }
            (Plan::Same, &Operation::ScalarMove { .. }) => {
                elided.insert(va, ElisionReason::Nop);
                Some(None)
            }
            (Plan::ZeroUpper, &Operation::ZeroVectorUpper) => {
                elided.insert(va, ElisionReason::DeadRegister);
                Some(None)
            }
            _ => None,
        }
    }

    /// Every lane a copy or store reads has its definition.
    pub(super) fn scalars_complete(&self) -> bool {
        self.scalars.needed.is_subset(&self.scalars.emitted)
    }

    pub(super) fn scalar_declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.scalars
            .emitted
            .iter()
            .filter_map(|&va| match self.scalars.plans.get(&va)? {
                Plan::Load { width } | Plan::Copy { width, .. } => {
                    Some(format!("{} {};", unsigned(*width), lane_name(va)))
                }
                _ => None,
            })
    }
}
