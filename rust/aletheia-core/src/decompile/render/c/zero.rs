//! Lower whole zeroed XMM stores whose bytes belong solely to this frame.

mod flow;

use super::{StackEvidence, scalar};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::Layout;
use crate::ir::frame::{AccessKind, StackRegion};
use crate::ir::{AddressWidth, Gpr, Operation, liveness};
use flow::{Op, prove_zero_before};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

#[derive(Default)]
pub(super) struct Zeroes {
    elided: BTreeSet<u64>,
    pub(super) stores: BTreeMap<usize, Range<i64>>,
}

impl Zeroes {
    pub(super) fn collect(
        layout: &Layout<'_>,
        evidence: &StackEvidence<'_>,
        integer_abi: bool,
        cancel: Cancellation<'_>,
    ) -> Result<Self, Cancelled> {
        let instructions = &layout.function.instructions;
        if instructions.len() != evidence.states.len()
            || !instructions
                .iter()
                .any(|instruction| matches!(instruction.operation, Operation::StoreXmm { .. }))
        {
            return Ok(Self::default());
        }

        let mut candidate = Self::default();
        let mut operations = Vec::with_capacity(instructions.len());
        for (at, instruction) in instructions.iter().enumerate() {
            cancel.check()?;
            let op = &instruction.operation;
            if scalar::admits(op)
                || matches!(op, Operation::Call { .. })
                || matches!(op, Operation::Jump { .. }) && layout.successors(at).is_empty()
            {
                return Ok(Self::default());
            }
            let effect = match *op {
                // XMM0 may be an ABI result, including when RAX also happens
                // to be defined. A matched integer prototype excludes that.
                Operation::ZeroXmm { destination }
                    if (destination as u8) < 6 && (destination as u8 != 0 || integer_abi) =>
                {
                    candidate.elided.insert(instruction.source.va);
                    Op::Zero(destination as u8)
                }
                Operation::ZeroXmm { .. } => return Ok(Self::default()),
                Operation::StoreXmm {
                    address, aligned, ..
                } => {
                    let Some(rsp) = evidence.states[at].rsp else {
                        return Ok(Self::default());
                    };
                    let Some(start) = rsp.checked_add(address.displacement as i64) else {
                        return Ok(Self::default());
                    };
                    let Some(end) = start.checked_add(16) else {
                        return Ok(Self::default());
                    };
                    if address.width != AddressWidth::W64
                        || address.base != Some(Gpr::Rsp)
                        || address.index.is_some()
                        || start < rsp
                        || start < -evidence.frame_limit()
                        || end > 0
                        || aligned && start.rem_euclid(16) != 8
                        || !evidence.slots.iter().any(|slot| {
                            slot.region == StackRegion::Local
                                && slot.entry_offset == start
                                && slot.byte_width == Some(16)
                                && slot.accesses.iter().any(|access| {
                                    access.source == instruction.source
                                        && access.kind == AccessKind::Write
                                })
                        })
                    {
                        return Ok(Self::default());
                    }
                    candidate.stores.insert(at, start..end);
                    Op::Keep
                }
                Operation::LoadXmm { destination, .. } | Operation::CopyXmm { destination, .. } => {
                    Op::Kill(destination as u8)
                }
                _ if liveness::effects(op).untracked => Op::Barrier,
                _ => Op::Keep,
            };
            operations.push(effect);
        }
        let Some(before) = prove_zero_before(&operations, layout, cancel)? else {
            return Ok(Self::default());
        };
        for &at in candidate.stores.keys() {
            cancel.check()?;
            let Operation::StoreXmm { source, .. } = instructions[at].operation else {
                return Ok(Self::default());
            };
            if source as u8 >= 16 || before[at].is_none_or(|bits| bits & (1 << source as u8) == 0) {
                return Ok(Self::default());
            }
        }
        Ok(candidate)
    }

    pub(super) fn elides(&self, address: u64) -> bool {
        self.elided.contains(&address)
    }

    pub(super) fn represents(&self, at: usize, address: u64) -> bool {
        self.elides(address) || self.stores.contains_key(&at)
    }
}
