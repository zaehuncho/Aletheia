//! Bit scan projection with proof that undefined results are unobserved.

use super::{Builder, predicates::CapturedFlag};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::flow::{Layout, Ssa};
use crate::ir::hardware_divide::Nonzero;
use crate::ir::liveness::{Control, Flag, Liveness, RegSet};
use crate::ir::{Condition, Location, Operation, Register, RegisterPart, Value};
use std::collections::{BTreeMap, HashSet};

const MAX_ZERO_PATH_EDGES: usize = 4096;

pub(super) fn refusal(
    layout: &Layout<'_>,
    ssa: &Ssa,
    live: &Liveness,
    cancel: Cancellation<'_>,
) -> Result<Option<u64>, Cancelled> {
    let mut table_reads = BTreeMap::<u64, RegSet>::new();
    for table in &layout.function.jump_tables {
        if let Some(va) = table.selector_va() {
            let reads = table_reads.entry(va).or_default();
            *reads = reads.union(RegSet::register(table.selector));
        }
    }
    let mut nonzero = None;
    for (at, instruction) in layout.function.instructions.iter().enumerate() {
        cancel.check()?;
        let (Operation::BitScanForward {
            destination,
            source,
        }
        | Operation::BitScanReverse {
            destination,
            source,
        }) = instruction.operation
        else {
            continue;
        };
        // A zero-input 32-bit scan does not guarantee zero extension.
        let undefined = if destination.part == RegisterPart::Low16 {
            RegSet::register(destination)
        } else {
            RegSet::gpr(destination.parent)
        };
        let needed = live.live_out(at);
        if needed.difference(RegSet::flag(Flag::Zero)).has_flags() {
            return Ok(Some(instruction.source.va));
        }
        if !needed.intersects(undefined) {
            continue;
        }
        if let Location::Register { register } = source {
            let facts = match &mut nonzero {
                Some(facts) => facts,
                slot @ None => slot.insert(Nonzero::collect(layout, ssa, cancel)?),
            };
            if facts.proves(at, register) {
                continue;
            }
        }
        if !zero_path_is_unobserved(layout, live, at, undefined, &table_reads, cancel)? {
            return Ok(Some(instruction.source.va));
        }
    }
    Ok(None)
}

fn zero_path_is_unobserved(
    layout: &Layout<'_>,
    live: &Liveness,
    scan: usize,
    undefined: RegSet,
    table_reads: &BTreeMap<u64, RegSet>,
    cancel: Cancellation<'_>,
) -> Result<bool, Cancelled> {
    let instructions = &layout.function.instructions;
    let Some(next) = instructions[scan]
        .source
        .next_va()
        .and_then(|va| layout.index(va))
    else {
        return Ok(false);
    };
    let mut pending = vec![(next, undefined, true)];
    let mut visited = HashSet::new();
    let mut remaining = MAX_ZERO_PATH_EDGES;
    while let Some((at, undefined, zero_flag)) = pending.pop() {
        cancel.check()?;
        let undefined = undefined.intersection(live.live_in(at));
        if undefined.is_empty() || !visited.insert((at, undefined, zero_flag)) {
            continue;
        }
        let instruction = &instructions[at];
        let effect = live.effects_at(at);
        if effect.uses.intersects(undefined)
            || table_reads
                .get(&instruction.source.va)
                .is_some_and(|read| read.intersects(undefined))
            || matches!(effect.control, Control::Return | Control::Barrier)
        {
            return Ok(false);
        }
        let undefined = undefined.difference(effect.kills);
        if undefined.is_empty() {
            continue;
        }
        // This proof follows only executions where the source of the scan was
        // zero. A later flag write loses that fact until the undefined lanes die.
        let zero_flag = zero_flag && !effect.defs.contains_flag(Flag::Zero);
        if zero_flag
            && let Operation::Branch {
                condition: condition @ (Condition::Equal | Condition::NotEqual),
                target_va,
                fallthrough_va,
            } = instruction.operation
        {
            let zero = if condition == Condition::Equal {
                target_va
            } else {
                fallthrough_va
            };
            let Some(next) = layout.index(zero) else {
                return Ok(false);
            };
            let Some(budget) = remaining.checked_sub(1) else {
                return Ok(false);
            };
            remaining = budget;
            pending.push((next, undefined, zero_flag));
            continue;
        }
        let successors = layout.function.successors(instruction);
        let mut addresses = successors.addresses().peekable();
        if successors.unresolved || addresses.peek().is_none() {
            return Ok(false);
        }
        for va in addresses {
            let (Some(next), Some(budget)) = (layout.index(va), remaining.checked_sub(1)) else {
                return Ok(false);
            };
            remaining = budget;
            pending.push((next, undefined, zero_flag));
        }
    }
    Ok(true)
}

fn isolated_bit(va: u64, reverse: bool) -> String {
    let mnemonic = if reverse { "bsr" } else { "bsf" };
    format!("{mnemonic}_{va:x}_bit")
}

impl Builder<'_> {
    pub(super) fn scan_assignment(
        &mut self,
        va: u64,
        destination: Register,
        source: Location,
        reverse: bool,
    ) -> Option<String> {
        let source = self.value(va, Value::Read { location: source })?;
        let bit = isolated_bit(va, reverse);
        let mut effects = vec![format!("{bit} = (uint64_t)({source})")];
        if reverse {
            // Fill the positions below the highest bit, then isolate that bit.
            for shift in [1, 2, 4, 8, 16, 32] {
                if shift < destination.part.width().bits() {
                    effects.push(format!("{bit} = {bit} | ({bit} >> {shift}u)"));
                }
            }
            effects.push(format!("{bit} = {bit} ^ ({bit} >> 1u)"));
        } else {
            effects.push(format!("{bit} = {bit} & (0ULL - {bit})"));
        }
        if self.live_out(va).contains_flag(Flag::Zero) {
            effects.push(format!("{} = ({bit} == 0)", CapturedFlag::ScanZero.name()));
            self.captures.emit_flag(va, CapturedFlag::ScanZero);
        }
        // With one set bit left, each mask reconstructs one bit of its index.
        // The admission proof accounts for a zero source.
        let result = [
            (0xaaaa_aaaa_aaaa_aaaa, 1),
            (0xcccc_cccc_cccc_cccc, 2),
            (0xf0f0_f0f0_f0f0_f0f0, 4),
            (0xff00_ff00_ff00_ff00, 8),
            (0xffff_0000_ffff_0000, 16),
            (0xffff_ffff_0000_0000, 32),
        ]
        .into_iter()
        .map(|(mask, index_bit)| (mask & destination.part.width().mask(), index_bit))
        .filter(|&(mask, _)| mask != 0)
        .map(|(mask, index_bit)| format!("(({bit} & {mask:#x}ULL) ? {index_bit}u : 0u)"))
        .collect::<Vec<_>>()
        .join(" | ");
        let assignment = self.assign(va, destination, result)?;
        // A source read and flag capture survive even when the index is dead.
        let (written, _) = self.references.assignment.take()?;
        self.references.variables.push(written);
        self.bit_scans.insert(va, reverse);
        effects.push(assignment.strip_suffix(';')?.to_owned());
        Some(effects.join(", ") + ";")
    }

    pub(super) fn scan_declarations(&self) -> impl Iterator<Item = String> + '_ {
        self.bit_scans
            .iter()
            .map(|(&va, &reverse)| format!("uint64_t {};", isolated_bit(va, reverse)))
    }
}
