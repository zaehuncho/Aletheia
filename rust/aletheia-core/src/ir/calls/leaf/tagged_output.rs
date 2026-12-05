//! Definite byte writes grouped by a byte tag on returning paths.

use super::{AccessKind, ArgumentAccess, TaggedOutput};
use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::calls::constant_written;
use crate::ir::flow::Layout;
use crate::ir::liveness::{self, RegSet};
use crate::ir::{Extend, Location, Operation, Value, Width};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

type Paths = BTreeMap<(Option<u8>, Option<u8>), u64>;

pub(super) fn prove(
    layout: &Layout<'_>,
    accesses: &[Option<ArgumentAccess>],
    position: u8,
    size: u32,
    cancel: Cancellation<'_>,
) -> Result<Option<TaggedOutput>, Cancelled> {
    let mut writes = BTreeMap::new();
    let mut candidates = BTreeSet::new();
    for (at, access) in accesses.iter().enumerate() {
        cancel.check()?;
        let Some(access) = access.filter(|access| access.position == position) else {
            continue;
        };
        let field = access.field;
        let bytes = field.width.bits() / 8;
        if access.indirect || field.kind != AccessKind::Write || field.offset + bytes > size {
            return Ok(None);
        }
        let operation = &layout.function.instructions[at].operation;
        if field.width == Width::W8 && byte_source(operation).is_some() {
            candidates.insert(field.offset);
        }
        writes.insert(at, (field.offset, bytes));
    }
    for offset in candidates {
        if let Some(initialized) = by_tag(layout, &writes, offset, cancel)? {
            return Ok(Some(TaggedOutput {
                position,
                tag_offset: offset,
                initialized,
            }));
        }
    }
    Ok(None)
}

fn by_tag(
    layout: &Layout<'_>,
    writes: &BTreeMap<usize, (u32, u32)>,
    offset: u32,
    cancel: Cancellation<'_>,
) -> Result<Option<BTreeMap<u8, u64>>, Cancelled> {
    const MAX_PATHS: usize = 32;
    const MAX_VISITS: usize = 4096;
    let instructions = &layout.function.instructions;
    let mut carrier = None;
    let mut tags = BTreeMap::new();
    for (&at, &(start, width)) in writes {
        if !(start..start + width).contains(&offset) {
            continue;
        }
        let source = byte_source(&instructions[at].operation);
        if let Some(Value::Read {
            location: Location::Register { register },
        }) = source
        {
            if carrier.is_some_and(|previous| previous != register) {
                return Ok(None);
            }
            carrier = Some(register);
        }
        tags.insert(at, source);
    }
    let Some(entry) = layout.index(layout.function.entry_va) else {
        return Ok(None);
    };
    let mut incoming = vec![Paths::new(); instructions.len()];
    incoming[entry].insert((None, None), 0);
    let mut pending = VecDeque::from([entry]);
    let mut queued = vec![false; instructions.len()];
    let mut visits = 0;
    let mut returned = BTreeMap::new();
    while let Some(at) = pending.pop_front() {
        cancel.check()?;
        queued[at] = false;
        visits += 1;
        if visits > MAX_VISITS || incoming[at].len() > MAX_PATHS {
            return Ok(None);
        }
        let operation = &instructions[at].operation;
        let carried = carrier
            .filter(|&register| {
                liveness::effects(operation)
                    .defs
                    .intersects(RegSet::register(register))
            })
            .map(|register| constant_written(operation, register).map(|bits| bits as u8));
        let written = writes
            .get(&at)
            .map_or(0, |&(start, width)| ((1_u64 << width) - 1) << start);
        for ((tag, value), bytes) in incoming[at].clone() {
            let tag = match tags.get(&at) {
                Some(Some(Value::Immediate { bits, .. })) => Some(*bits as u8),
                Some(Some(Value::Read { .. })) => value,
                Some(None) => None,
                None => tag,
            };
            let bytes = bytes | written;
            if matches!(operation, Operation::Return { stack_adjust: 0 }) {
                let Some(tag) = tag else {
                    return Ok(None);
                };
                merge(&mut returned, tag, bytes);
                continue;
            }
            for &next in layout.successors(at) {
                if merge(&mut incoming[next], (tag, carried.unwrap_or(value)), bytes)
                    && !queued[next]
                {
                    queued[next] = true;
                    pending.push_back(next);
                }
            }
        }
    }
    Ok((returned.len() > 1).then_some(returned))
}

fn byte_source(operation: &Operation) -> Option<Value> {
    match *operation {
        Operation::Move {
            destination: Location::Memory {
                width: Width::W8, ..
            },
            source,
            extend: Extend::None,
        } if matches!(
            source,
            Value::Immediate {
                width: Width::W8,
                ..
            } | Value::Read {
                location: Location::Register { .. }
            }
        ) =>
        {
            (source.width() == Width::W8).then_some(source)
        }
        _ => None,
    }
}

fn merge<K: Ord>(paths: &mut BTreeMap<K, u64>, key: K, bytes: u64) -> bool {
    use std::collections::btree_map::Entry;
    match paths.entry(key) {
        Entry::Vacant(slot) => {
            slot.insert(bytes);
            true
        }
        Entry::Occupied(mut slot) => {
            let previous = *slot.get();
            *slot.get_mut() &= bytes;
            previous != *slot.get()
        }
    }
}
