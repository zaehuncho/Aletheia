//! Writing new ops on top of a materialized journal.

use super::bind::SampleRanges;
use super::kinds::KindSpec;
use super::merge::merge_inner;
use super::{
    ActorId, AnnotationKey, Error, MAX_LAMPORT, MAX_LAMPORT_STEP, MAX_PARENTS, Merged, Op, OpId,
    Origin, Value,
};
use crate::cancellation::Cancellation;

impl Merged {
    /// The largest Lamport value of an active op, or 0.
    pub(super) fn active_clock(&self) -> u64 {
        self.ops
            .iter()
            .zip(&self.status)
            .filter(|(_, status)| status.is_none())
            .map(|(op, _)| op.lamport)
            .max()
            .unwrap_or(0)
    }

    /// The next global Lamport value: one more than every active op's.
    /// Inactive ops are never parents of a new op, so they need not be
    /// exceeded, and an inactive op at [`MAX_LAMPORT`] does not exhaust the
    /// clock. A new op takes [`Merged::next_lamport_on`], which also bounds
    /// the value by its parents.
    pub fn next_lamport(&self) -> Result<u64, Error> {
        let next = self.active_clock() + 1;
        if next > MAX_LAMPORT {
            return Err(Error::LamportExhausted);
        }
        Ok(next)
    }

    /// The Lamport value of a new op on `key`: [`Merged::next_lamport`],
    /// lowered to at most the largest head's value plus
    /// [`MAX_LAMPORT_STEP`] (0 plus the step when the key has no heads), so
    /// the op is never [`super::Reason::LamportJump`] and an active op that
    /// raised the global clock cannot push it out of range. The result is
    /// always above every head's value.
    pub fn next_lamport_on(&self, key: &AnnotationKey) -> Result<u64, Error> {
        self.next_lamport_on_with(key, self.active_clock())
    }

    /// [`Merged::next_lamport_on`] with the active clock computed once by the
    /// caller, so a save that writes many ops scans the journal once instead
    /// of once per op.
    pub(super) fn next_lamport_on_with(
        &self,
        key: &AnnotationKey,
        active_clock: u64,
    ) -> Result<u64, Error> {
        // Heads are active, so `base <= active_clock` and the result exceeds
        // every head.
        let base = self
            .history(key)
            .into_iter()
            .filter(|entry| entry.head)
            .map(|entry| entry.op.lamport)
            .max()
            .unwrap_or(0);
        let next = active_clock
            .saturating_add(1)
            .min(base.saturating_add(MAX_LAMPORT_STEP));
        if next > MAX_LAMPORT {
            return Err(Error::LamportExhausted);
        }
        Ok(next)
    }

    /// The next sequence number for `actor`: one more than its watermark,
    /// the highest sequence number of that actor in any op this journal or
    /// a journal it was applied onto saw, stored or rejected. So a new op
    /// never reuses the id of an op a peer may still hold. The watermark is
    /// not saved with the journal; see "Sequence numbers" in the module docs.
    pub fn next_seq(&self, actor: ActorId) -> Result<u32, Error> {
        match self.watermarks.get(&actor) {
            None => Ok(1),
            Some(&u32::MAX) => Err(Error::SequenceExhausted(actor)),
            Some(&seq) => Ok(seq + 1),
        }
    }

    /// The highest sequence number of `actor` seen, stored or rejected, or
    /// raised by [`Merged::raise_seq_watermark`].
    pub fn seq_watermark(&self, actor: ActorId) -> Option<u32> {
        self.watermarks.get(&actor).copied()
    }

    /// Never hand out a sequence number at or below `seq` for `actor`: for a
    /// caller that keeps its actor's last issued number outside the journal
    /// and restores it after a reopen. Lowering is ignored.
    pub fn raise_seq_watermark(&mut self, actor: ActorId, seq: u32) {
        let mark = self.watermarks.entry(actor).or_insert(seq);
        *mark = (*mark).max(seq);
    }

    /// The active heads of `key`, ascending by id: the parents a new op on
    /// the key lists. Listing every head settles a conflict.
    pub fn heads_of(&self, key: &AnnotationKey) -> Vec<OpId> {
        let mut heads: Vec<OpId> = self
            .history(key)
            .into_iter()
            .filter(|entry| entry.head)
            .map(|entry| entry.op.id)
            .collect();
        heads.sort_unstable();
        heads
    }

    /// A new op by `actor` on `key` whose parents are the key's current
    /// heads, with [`Merged::next_lamport_on`] and the next sequence number.
    /// `value: None` is a deletion. The op is not added; pass it to
    /// [`apply`].
    pub fn next_op(
        &self,
        actor: ActorId,
        key: AnnotationKey,
        value: Option<Value>,
        origin: Origin,
    ) -> Result<Op, Error> {
        let parents = self.heads_of(&key);
        if parents.len() > MAX_PARENTS {
            return Err(Error::TooManyHeads {
                count: parents.len(),
            });
        }
        Ok(Op {
            id: OpId {
                actor,
                seq: self.next_seq(actor)?,
            },
            lamport: self.next_lamport_on(&key)?,
            parents,
            key,
            value,
            origin,
            confidence: None,
            wall_time: None,
            signature: None,
        })
    }
}

/// Add `ops` to a materialized journal and rematerialize. Report counts are
/// relative to `previous`, so `report.added` counts the new ops kept and
/// `report.rejected` names each new op that was refused, with its reason.
/// With `ranges`, the targets of every op are checked as in
/// [`super::load_bound`]. The sequence watermarks of `previous` carry over,
/// so an id `previous` rejected is never handed out again.
pub fn apply(
    previous: &Merged,
    ops: &[Op],
    kinds: &[KindSpec],
    ranges: Option<&SampleRanges>,
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_inner(
        &[&previous.ops, ops],
        kinds,
        ranges,
        &previous.watermarks,
        cancel,
    )
}
