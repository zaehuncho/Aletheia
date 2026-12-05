//! Definite byte initialization for bounded private stack storage.

use crate::cancellation::{Cancellation, Cancelled};
use crate::ir::{Width, flow::Layout};
use std::collections::{BTreeMap, VecDeque};
use std::ops::Range;

pub(crate) type Sweeps = BTreeMap<(usize, usize), Vec<Range<i64>>>;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Byte {
    Uninitialized,
    Written,
    Zero,
}

#[derive(Default)]
pub(crate) struct Writes {
    pub(crate) clear: Range<i64>,
    pub(crate) fill: Option<(Range<i64>, Byte)>,
    pub(crate) store: Option<Store>,
}

pub(crate) struct Store {
    pub(crate) span: Range<i64>,
    pub(crate) width: Width,
    pub(crate) bits: Option<u64>,
}

pub(crate) struct Memory {
    span: Range<i64>,
    incoming: Vec<Option<Vec<Byte>>>,
}

impl Memory {
    pub(crate) fn analyze(
        layout: &Layout<'_>,
        span: Range<i64>,
        writes: impl Fn(usize) -> Writes,
        sweeps: &Sweeps,
        cancel: Cancellation<'_>,
    ) -> Result<Option<Self>, Cancelled> {
        const MAX_STATE_BYTES: usize = 8 * 1024 * 1024;
        const MAX_WORK_BYTES: usize = 32 * 1024 * 1024;
        let Some(width) = span
            .end
            .checked_sub(span.start)
            .and_then(|width| usize::try_from(width).ok())
        else {
            return Ok(None);
        };
        let instructions = layout.function.instructions.len();
        if width == 0 || instructions.saturating_mul(width) > MAX_STATE_BYTES {
            return Ok(None);
        }
        let Some(entry) = layout.index(layout.function.entry_va) else {
            return Ok(None);
        };
        let mut incoming = vec![None; instructions];
        incoming[entry] = Some(vec![Byte::Uninitialized; width]);
        let mut pending = VecDeque::from([entry]);
        let mut queued = vec![false; instructions];
        queued[entry] = true;
        let mut work = 0usize;
        while let Some(at) = pending.pop_front() {
            cancel.check()?;
            queued[at] = false;
            let successors = layout.successors(at);
            work = work.saturating_add(width.saturating_mul(successors.len() + 2));
            if work > MAX_WORK_BYTES {
                return Ok(None);
            }
            let mut outgoing = incoming[at].as_ref().expect("queued state").clone();
            let Writes { clear, fill, store } = writes(at);
            let clear = clear.start.max(span.start)..clear.end.min(span.end);
            if let Some(range) = indices(&span, &clear) {
                outgoing[range].fill(Byte::Uninitialized);
            }
            if let Some((fill, byte)) = fill {
                let Some(range) = indices(&span, &fill) else {
                    return Ok(None);
                };
                outgoing[range].fill(byte);
            }
            if let Some(store) = store {
                let Some(range) = indices(&span, &store.span) else {
                    return Ok(None);
                };
                let bytes = &mut outgoing[range];
                if bytes.len() == store.width.bits() as usize / 8 {
                    bytes.fill(Byte::Written);
                    if let Some(bits) = store.bits {
                        for (byte, value) in bytes.iter_mut().zip(bits.to_le_bytes()) {
                            if value == 0 {
                                *byte = Byte::Zero;
                            }
                        }
                    }
                } else {
                    // An indexed store may write any part of its envelope.
                    // It does not initialize the whole envelope.
                    for byte in bytes {
                        *byte = (*byte).min(Byte::Written);
                    }
                }
            }
            for &next in successors {
                let mut completed;
                let outgoing = if let Some(spans) = sweeps.get(&(at, next)) {
                    completed = outgoing.clone();
                    for swept in spans {
                        let Some(range) = indices(&span, swept) else {
                            return Ok(None);
                        };
                        completed[range].fill(Byte::Written);
                    }
                    &completed
                } else {
                    &outgoing
                };
                let changed = if let Some(existing) = &mut incoming[next] {
                    let mut changed = false;
                    for (byte, &written) in existing.iter_mut().zip(outgoing) {
                        changed |= *byte > written;
                        *byte = (*byte).min(written);
                    }
                    changed
                } else {
                    incoming[next] = Some(outgoing.clone());
                    true
                };
                if changed && !queued[next] {
                    queued[next] = true;
                    pending.push_back(next);
                }
            }
        }
        Ok(Some(Self { span, incoming }))
    }

    pub(crate) fn before(&self, at: usize, read: &Range<i64>) -> Option<&[Byte]> {
        let range = indices(&self.span, read)?;
        self.incoming.get(at)?.as_ref()?.get(range)
    }
}

fn indices(span: &Range<i64>, range: &Range<i64>) -> Option<Range<usize>> {
    (span.start <= range.start && range.start < range.end && range.end <= span.end)
        .then(|| (range.start - span.start) as usize..(range.end - span.start) as usize)
}
