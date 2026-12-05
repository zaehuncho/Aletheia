//! Bound image reads reachable after a table lookup with a small selector range.
//!
//! The analysis enumerates every selector value admitted by the integer proof.
//! It folds scalar values only inside the loader-checked table span. Other
//! registers and image values start unknown. Unknown branches explore both
//! successors, and no footprint is published from a partial traversal.

use super::{Image, ImageRead};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::evaluate::probe::{IntegerProbe, IntegerState};
use crate::ir::flow::Layout;
use crate::ir::{Gpr, Location, Operation, Target, Value, Width, liveness};
use crate::pe::metadata::has_stable_win64_data;
use std::collections::{BTreeMap, BTreeSet};

const MAX_INSTRUCTIONS: usize = 512;
const MAX_SELECTORS: u64 = 64;
const MAX_SEEDS: usize = 4;
const MAX_STEPS: u32 = 65_536;
const MAX_PENDING: usize = 2_048;

#[derive(Clone, Copy)]
pub(super) struct Seed {
    pub read: ImageRead,
    pub selector: Gpr,
    pub range: (u64, u64),
}

pub(super) fn prove(
    image: Image<'_>,
    layout: &Layout<'_>,
    reads: &[ImageRead],
    seeds: &[Seed],
    proved: &mut BTreeSet<usize>,
    cancel: Cancellation<'_>,
) -> Result<(), Cancelled> {
    let function = layout.function;
    if seeds.is_empty()
        || function.instructions.len() > MAX_INSTRUCTIONS
        || function.seh.is_some()
        || function.cxx_eh.is_some()
    {
        return Ok(());
    }
    for instruction in &function.instructions {
        cancel.check()?;
        let edges = function.successors(instruction);
        if edges.unresolved
            || edges.addresses().any(|va| layout.index(va).is_none())
            || matches!(instruction.operation, Operation::Call { .. })
            || liveness::effects(&instruction.operation).writes_memory
        {
            return Ok(());
        }
    }
    let Some(entry) = layout.index(function.entry_va) else {
        return Ok(());
    };
    let reads: BTreeMap<_, _> = reads.iter().map(|&read| (read.at, read)).collect();
    let mut steps = MAX_STEPS;
    for seed in seeds
        .iter()
        .rev()
        .filter(|seed| seed.range.1 - seed.range.0 < MAX_SELECTORS)
        .take(MAX_SEEDS)
    {
        cancel.check()?;
        let bypass = bypasses(layout, entry, seed.read.at, cancel)?;
        if reads.keys().all(|at| proved.contains(at) || bypass[*at]) {
            continue;
        }
        let Some(table) = stable_table(image, *seed, cancel)? else {
            continue;
        };
        let mut walk = Walk {
            image,
            layout,
            reads: &reads,
            table,
            steps: &mut steps,
            visited_reads: BTreeSet::new(),
        };
        if walk.complete(*seed, cancel)? {
            proved.extend(walk.visited_reads.into_iter().filter(|&at| !bypass[at]));
        }
        if steps == 0 || proved.len() == reads.len() {
            break;
        }
    }
    Ok(())
}

/// Mark every instruction reachable without executing the seed.
fn bypasses(
    layout: &Layout<'_>,
    entry: usize,
    seed: usize,
    cancel: Cancellation<'_>,
) -> Result<Vec<bool>, Cancelled> {
    let mut visited = vec![false; layout.function.instructions.len()];
    let mut pending = vec![entry];
    while let Some(at) = pending.pop() {
        cancel.check()?;
        if at != seed && !std::mem::replace(&mut visited[at], true) {
            pending.extend_from_slice(layout.successors(at));
        }
    }
    Ok(visited)
}

#[derive(Clone, Copy)]
struct Table<'a> {
    start: u64,
    bytes: &'a [u8],
}

impl Table<'_> {
    fn scalar(self, start: u64, size: usize) -> Option<u64> {
        let offset = usize::try_from(start.checked_sub(self.start)?).ok()?;
        let mut bytes = [0; 8];
        bytes
            .get_mut(..size)?
            .copy_from_slice(self.bytes.get(offset..offset.checked_add(size)?)?);
        Some(u64::from_le_bytes(bytes))
    }
}

fn stable_table<'a>(
    image: Image<'a>,
    seed: Seed,
    cancel: Cancellation<'_>,
) -> Result<Option<Table<'a>>, Cancelled> {
    let Some((start, extent)) = seed.read.span(seed.range) else {
        return Ok(None);
    };
    let Some(backing) = image.read_only_bytes(start) else {
        return Ok(None);
    };
    let Some(rva) = start.checked_sub(image.1.image_base) else {
        return Ok(None);
    };
    // Adjacent-row loops may load the word after the last selectable row.
    let extended = extent.saturating_add(usize::from(seed.read.address.scale));
    for size in [extended, extent] {
        let Some(bytes) = backing.get(..size) else {
            continue;
        };
        if has_stable_win64_data(image.0, image.1, rva..rva + size as u64, cancel)? {
            return Ok(Some(Table { start, bytes }));
        }
    }
    Ok(None)
}

struct Walk<'a, 'f> {
    image: Image<'a>,
    layout: &'f Layout<'f>,
    reads: &'f BTreeMap<usize, ImageRead>,
    table: Table<'a>,
    steps: &'f mut u32,
    visited_reads: BTreeSet<usize>,
}

impl Walk<'_, '_> {
    fn complete(&mut self, seed: Seed, cancel: Cancellation<'_>) -> Result<bool, Cancelled> {
        let mut probe = IntegerProbe::new();
        let initial = probe.state();
        let mut pending: Vec<(usize, IntegerState)> = Vec::new();
        for value in seed.range.0..=seed.range.1 {
            probe.restore(initial);
            probe.seed(seed.selector, value);
            pending.push((seed.read.at, probe.state()));
            while let Some((mut at, state)) = pending.pop() {
                probe.restore(state);
                loop {
                    cancel.check()?;
                    if *self.steps == 0 {
                        return Ok(false);
                    }
                    *self.steps -= 1;
                    let instruction = &self.layout.function.instructions[at];
                    match instruction.operation {
                        Operation::Return { .. } => break,
                        Operation::Jump {
                            target: Target::Direct { va },
                        } => {
                            let Some(target) = self.layout.index(va) else {
                                return Ok(false);
                            };
                            if self.layout.successors(at) != [target] {
                                return Ok(false);
                            }
                            at = target;
                        }
                        Operation::Branch {
                            condition,
                            target_va,
                            fallthrough_va,
                        } => {
                            let Some(target) = self.layout.index(target_va) else {
                                return Ok(false);
                            };
                            let Some(fallthrough) = self.layout.index(fallthrough_va) else {
                                return Ok(false);
                            };
                            if ![target, fallthrough]
                                .iter()
                                .all(|to| self.layout.successors(at).contains(to))
                            {
                                return Ok(false);
                            }
                            at = match probe.condition(condition) {
                                Some(true) => target,
                                Some(false) => fallthrough,
                                None if target == fallthrough => target,
                                None => {
                                    if pending.len() == MAX_PENDING {
                                        return Ok(false);
                                    }
                                    pending.push((target, probe.state()));
                                    fallthrough
                                }
                            };
                        }
                        _ => {
                            if !self.layout.falls_through(at)
                                || !self.effect(at, &instruction.operation, &mut probe)
                            {
                                return Ok(false);
                            }
                            at += 1;
                        }
                    }
                }
            }
        }
        Ok(true)
    }

    fn effect(&mut self, at: usize, operation: &Operation, probe: &mut IntegerProbe) -> bool {
        if let Some(&read) = self.reads.get(&at) {
            let index = match read.address.index {
                Some(register) => probe.known(register),
                None => Some(0),
            };
            let Some((start, size)) = index.and_then(|value| read.span((value, value))) else {
                return false;
            };
            if self
                .image
                .read_only_bytes(start)
                .is_none_or(|bytes| size > bytes.len())
            {
                return false;
            }
            let value = self.table.scalar(start, size);
            let Some(integer) = with_read_value(operation, read.width, value.unwrap_or(0)) else {
                return false;
            };
            self.visited_reads.insert(at);
            return if value.is_some() {
                probe.step(self.layout.va(at), &integer)
            } else {
                probe.forget(&integer);
                true
            };
        }
        if matches!(operation, Operation::Address { address, .. }
            if address.base.is_none() && address.index.is_none())
        {
            // A lifted RIP-relative address has nominal bits. Only the
            // separate image operand proof can use it as a relocated base.
            probe.forget(operation);
            return true;
        }
        probe.step(self.layout.va(at), operation)
    }
}

fn with_read_value(operation: &Operation, width: Width, bits: u64) -> Option<Operation> {
    let mut replaced = 0;
    let mut scalar = |value| match value {
        Value::Read {
            location: Location::Memory { width: actual, .. },
        } if actual == width => {
            replaced += 1;
            Value::Immediate { width, bits }
        }
        other => other,
    };
    let result = match *operation {
        Operation::Move {
            destination,
            source,
            extend,
        } => Operation::Move {
            destination,
            source: scalar(source),
            extend,
        },
        Operation::Update {
            destination,
            operator,
            source,
            flags,
        } => Operation::Update {
            destination,
            operator,
            source: scalar(source),
            flags,
        },
        Operation::Compare {
            left,
            operator,
            right,
            flags,
        } => Operation::Compare {
            left: scalar(left),
            operator,
            right: scalar(right),
            flags,
        },
        _ => return None,
    };
    (replaced == 1 && !liveness::effects(&result).reads_memory).then_some(result)
}
