//! Frame-address contents of the fixed frame.
//!
//! [`Contents`] says which frame bytes may hold frame-address bits: exact
//! eight-byte slots that hold one known frame address, ranges that may hold
//! some, whole regions that became unknown, and a capacity overflow after
//! which every frame load is `Possible`.
//!
//! Invariant I(b): a frame byte that no entry, unknown region or overflow
//! covers holds no frame-address bits, and an `Exact(p)` entry's eight bytes
//! equal entry RSP + p. A never-written frame byte starts with no
//! frame-address bits (A2); every consumer that could use such a value checks
//! that the byte was initialized first.

use super::StackAlias;

/// The ordinary-v1 corpus needs at most 14 entries (qsort_r /O2).
pub(super) const MAX_CONTENTS: usize = 16;
/// The low end of the range an indexed store of a callee-derived value may
/// reach: the range proof confines it to the locals, but not to known bounds.
pub(super) const INDEXED_LOCALS_START: i64 = -(1 << 40);

/// Entry-RSP-relative frame regions.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Regions(u8);

impl Regions {
    /// Below entry RSP: locals, push saves and the outgoing area.
    pub(super) const LOCALS: Self = Self(1);
    /// Entry RSP + 8 and above: home slots and incoming stack arguments.
    pub(super) const CALLER: Self = Self(2);
    /// Every frame byte, including the return-address slot.
    pub(super) const ANY: Self = Self(4);

    pub(super) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(super) fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Whether these regions may contain a byte of `[start, end)`.
    pub(super) fn covers(self, start: i64, end: i64) -> bool {
        self.0 & Self::ANY.0 != 0
            || (self.0 & Self::LOCALS.0 != 0 && start < 0)
            || (self.0 & Self::CALLER.0 != 0 && end > 8)
    }

    /// The regions an escaped value can reach. No escape has a proved byte
    /// footprint, and pointer arithmetic on an escaped address can cross the
    /// return-address slot, so every escape reaches every frame byte (A5).
    pub(super) fn escape(alias: StackAlias) -> Self {
        match alias {
            // The incoming RBP is the caller's own address, not one this
            // function created (see `StackAlias::Caller`).
            StackAlias::Unrelated | StackAlias::Callee | StackAlias::Caller => Self::default(),
            StackAlias::Possible | StackAlias::Exact(_) | StackAlias::Indexed(_) => Self::ANY,
        }
    }
}

/// `[start, end)` may hold frame-address bits. `alias` is never `Unrelated`,
/// and it is `Exact` only for an eight-byte entry.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Content {
    start: i64,
    end: i64,
    alias: StackAlias,
    /// A range an unproved callee could write, with alias `Callee`: it may
    /// hold an address the callee derived from its own stack pointer. A
    /// later store to some of the bytes clears those bytes. Membership does
    /// not prove that a complete value was written, so a load from such a
    /// range is `Possible` (Codex #895).
    callee: bool,
    /// Bytes RSP left (a pop, an RSP increase, or the area below a call's
    /// RSP): exception dispatch or the callee may have rewritten them, so they
    /// hold anything, possibly a frame address, until stored again
    /// (re-review 5). Always a `callee` range.
    freed: bool,
}

impl Content {
    fn key(&self) -> (i64, i64, bool, bool) {
        (self.start, self.end, self.callee, self.freed)
    }

    fn overlaps(&self, start: i64, end: i64) -> bool {
        self.start < end && start < self.end
    }
}

/// Entries are packed at the front and sorted by `(start, end)`, so equal
/// contents compare equal and the dataflow detects its fixed point.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Contents {
    entries: [Option<Content>; MAX_CONTENTS],
    /// Every byte of these regions may hold frame-address bits.
    unknown: Regions,
    /// Capacity was exceeded or a store had an unknown address: every frame
    /// load is `Possible`. It is sticky along a path.
    overflow: bool,
}

impl Contents {
    fn iter(&self) -> impl Iterator<Item = Content> + '_ {
        self.entries.iter().map_while(|entry| *entry)
    }

    fn len(&self) -> usize {
        self.iter().count()
    }

    /// Keep the entries `keep` accepts, after it may have changed them.
    fn retain(&mut self, mut keep: impl FnMut(&mut Content) -> bool) {
        let mut kept = 0;
        for index in 0..MAX_CONTENTS {
            let Some(mut entry) = self.entries[index] else {
                break;
            };
            if keep(&mut entry) {
                self.entries[kept] = Some(entry);
                kept += 1;
            }
        }
        self.entries[kept..].fill(None);
    }

    fn insert(&mut self, content: Content) {
        let length = self.len();
        if length == MAX_CONTENTS {
            self.set_overflow();
            return;
        }
        let at = self.entries[..length]
            .partition_point(|entry| entry.is_some_and(|entry| entry.key() < content.key()));
        self.entries.copy_within(at..length, at + 1);
        self.entries[at] = Some(content);
    }

    /// Every frame load is `Possible` from now on along this path.
    pub(super) fn set_overflow(&mut self) {
        self.overflow = true;
        self.entries = [None; MAX_CONTENTS];
    }

    /// Restore the sorted, duplicate-free order after entries changed.
    fn normalize(&mut self) {
        let length = self.len();
        self.entries[..length].sort_unstable_by_key(|entry| entry.map(|entry| entry.key()));
        let mut kept = 0;
        for index in 0..length {
            let entry = self.entries[index].expect("packed");
            match self.entries[..kept].last_mut() {
                Some(Some(previous)) if previous.key() == entry.key() => {
                    previous.alias = previous.alias.join(entry.alias);
                }
                _ => {
                    self.entries[kept] = Some(entry);
                    kept += 1;
                }
            }
        }
        self.entries[kept..].fill(None);
    }

    /// Whether a frame byte a callee entered at `rsp` (`None`: unknown) could
    /// read may hold a frame address this function created or received
    /// through an escape. Freed bytes still below `rsp` are the callee's own
    /// area, which it writes before it can read them.
    pub(super) fn may_hold_frame_bits(&self, rsp: Option<i64>) -> bool {
        self.overflow
            || !self.unknown.is_empty()
            || self.iter().any(|entry| {
                if entry.freed {
                    rsp.is_none_or(|rsp| entry.end > rsp)
                } else {
                    !matches!(entry.alias, StackAlias::Callee | StackAlias::Caller)
                }
            })
    }

    /// Whether a frame byte may hold an address an unproved callee derived
    /// from its stack pointer.
    pub(super) fn may_hold_callee_values(&self) -> bool {
        self.iter()
            .any(|entry| entry.alias == StackAlias::Callee && !entry.freed)
    }

    /// The alias of a value loaded from the fixed frame bytes `[start, end)`.
    pub(super) fn load(&self, start: i64, end: i64) -> StackAlias {
        if self.overflow || self.unknown.covers(start, end) {
            return StackAlias::Possible;
        }
        let mut overlapping = self.iter().filter(|entry| entry.overlaps(start, end));
        match (overlapping.next(), overlapping.next()) {
            (None, _) => StackAlias::Unrelated,
            // One whole stored value, unchanged, reloaded at its own offset.
            // A callee-writable range proves no complete value: the callee
            // may have written part of a lane, keeping earlier bytes, or two
            // calls may have written its halves (Codex #895). Bytes of
            // different stored values may form a new value as well.
            (Some(entry), None)
                if !entry.callee
                    && (entry.start, entry.end) == (start, end)
                    && end - start == 8 =>
            {
                entry.alias
            }
            _ => StackAlias::Possible,
        }
    }

    /// The alias of bytes read from `start` upward, to an unknown end. They
    /// may split stored values, so no exact frame address survives; a
    /// callee-derived or incoming-RBP value keeps its kind, which no split
    /// turns into an address this function created.
    pub(super) fn load_upward(&self, start: i64) -> StackAlias {
        if self.overflow || !self.unknown.is_empty() {
            return StackAlias::Possible;
        }
        self.iter()
            .filter(|entry| entry.end > start)
            .fold(StackAlias::Unrelated, |alias, entry| {
                // Freed bytes hold anything until stored again.
                alias.join(if entry.freed {
                    StackAlias::Possible
                } else {
                    entry.alias.overwritten()
                })
            })
    }

    /// Store `value` to the bytes from `start` upward, to an unknown end.
    /// Every entry reaching above `start` may have been overwritten, in part
    /// or whole, and a value with any frame-address claim may now sit
    /// anywhere at or above `start`.
    pub(super) fn store_upward(&mut self, start: i64, value: StackAlias) {
        self.retain(|entry| {
            if entry.end > start {
                entry.alias = entry.alias.overwritten();
            }
            true
        });
        if value != StackAlias::Unrelated {
            self.unknown = self.unknown.union(Regions::ANY);
        }
        self.normalize();
    }

    /// The alias of a value loaded through an indexed address whose range
    /// proof confines the access to the locals.
    pub(super) fn load_indexed(&self) -> StackAlias {
        // An indexed load may straddle entries or read a callee-writable
        // range, so no entry establishes one whole value here.
        if self.overflow
            || self.unknown.covers(i64::MIN, 0)
            || self.iter().any(|entry| entry.start < 0)
        {
            StackAlias::Possible
        } else {
            StackAlias::Unrelated
        }
    }

    /// The alias of `bytes` bytes loaded somewhere in `[start, end)`, the
    /// extent an indexed range proof gave the access. By I(b) bytes no entry
    /// or unknown region covers hold no frame-address bits; bytes an entry
    /// covers may be part of any stored value.
    pub(super) fn load_within(&self, start: i64, end: i64, bytes: u32) -> StackAlias {
        if end - start == i64::from(bytes) {
            return self.load(start, end);
        }
        if self.overflow
            || self.unknown.covers(start, end)
            || self.iter().any(|entry| entry.overlaps(start, end))
        {
            StackAlias::Possible
        } else {
            StackAlias::Unrelated
        }
    }

    /// Store `value` to `bytes` bytes somewhere in `[start, end)`, the extent
    /// an indexed range proof gave the access. Unlike `store_indexed`, which
    /// knows only that the store stays in the locals, this leaves every entry
    /// outside the extent as it was.
    pub(super) fn store_within(&mut self, start: i64, end: i64, bytes: u32, value: StackAlias) {
        if end - start == i64::from(bytes) {
            // One possible position: the store is exact.
            self.store(start, end, value);
            return;
        }
        // Any entry in the extent may have lost some or all of its bytes.
        self.retain(|entry| {
            if entry.overlaps(start, end) {
                entry.alias = entry.alias.overwritten();
            }
            true
        });
        match value {
            StackAlias::Unrelated => {}
            // As in `store_indexed`: the value's bytes may be anywhere in the
            // extent, so no load there sees it whole.
            StackAlias::Callee => self.insert(Content {
                start,
                end,
                alias: StackAlias::Callee,
                callee: true,
                freed: false,
            }),
            _ => self.insert(Content {
                start,
                end,
                alias: StackAlias::Possible,
                callee: false,
                freed: false,
            }),
        }
        self.normalize();
    }

    /// Store `value` to the fixed frame bytes `[start, end)`.
    pub(super) fn store(&mut self, start: i64, end: i64, value: StackAlias) {
        let mut upper = [None; MAX_CONTENTS];
        let mut pieces = 0;
        self.retain(|entry| {
            if !entry.overlaps(start, end) {
                return true;
            }
            if start <= entry.start && entry.end <= end {
                return false;
            }
            if entry.callee {
                // The stored bytes no longer hold what the callee left.
                if entry.start < start && end < entry.end {
                    upper[pieces] = Some(Content {
                        start: end,
                        ..*entry
                    });
                    pieces += 1;
                    entry.end = start;
                } else if entry.start < start {
                    entry.end = start;
                } else {
                    entry.start = end;
                }
                return true;
            }
            entry.alias = entry.alias.weaken();
            true
        });
        for piece in upper.into_iter().take(pieces).flatten() {
            self.insert(piece);
        }
        if value != StackAlias::Unrelated && !self.overflow {
            let alias = if end - start == 8 {
                value
            } else {
                value.weaken()
            };
            self.insert(Content {
                start,
                end,
                alias,
                callee: false,
                freed: false,
            });
        }
        self.normalize();
    }

    /// Store `value` through an indexed address whose range proof confines
    /// the access to the locals. Any local entry may have been overwritten.
    pub(super) fn store_indexed(&mut self, value: StackAlias) {
        self.retain(|entry| {
            if entry.start < 0 {
                entry.alias = entry.alias.overwritten();
            }
            true
        });
        match value {
            StackAlias::Unrelated => {}
            // Any local may now hold the callee-derived value.
            StackAlias::Callee if !self.overflow => {
                self.insert(Content {
                    start: INDEXED_LOCALS_START,
                    end: 0,
                    alias: StackAlias::Callee,
                    callee: true,
                    freed: false,
                });
                self.normalize();
            }
            _ => self.unknown = self.unknown.union(Regions::LOCALS),
        }
    }

    /// A call may overwrite any slot, and an escaped region may receive frame
    /// addresses anywhere. `callee` lists the ranges the unproved callee may
    /// write with callee-derived values, when the call's RSP is known.
    pub(super) fn clobber(&mut self, escaped: Regions, callee: Option<&[(i64, i64)]>) {
        self.retain(|entry| {
            entry.alias = entry.alias.overwritten();
            true
        });
        self.unknown = self.unknown.union(escaped);
        let Some(ranges) = callee else {
            // The callee-writable bytes cannot be placed.
            self.set_overflow();
            return;
        };
        for &(mut start, mut end) in ranges {
            if start >= end || self.overflow {
                continue;
            }
            // Merge with the callee ranges this one overlaps or touches. No
            // load from a callee range is `Callee`, so merging the ranges of
            // different calls joins no halves into a claimed value; keeping
            // them apart would only exhaust the entries sooner. Freed bytes
            // stay apart: the callee may leave them as they were.
            self.retain(|entry| {
                if entry.callee && !entry.freed && entry.start <= end && start <= entry.end {
                    start = start.min(entry.start);
                    end = end.max(entry.end);
                    return false;
                }
                true
            });
            self.insert(Content {
                start,
                end,
                alias: StackAlias::Callee,
                callee: true,
                freed: false,
            });
        }
    }

    /// RSP left the bytes `[start, end)`: they hold anything until stored
    /// again (re-review 5, M3).
    pub(super) fn free(&mut self, start: i64, end: i64) {
        if start >= end || self.overflow {
            return;
        }
        // Drop what was there, carving callee ranges as a store does.
        self.store(start, end, StackAlias::Unrelated);
        let (mut start, mut end) = (start, end);
        self.retain(|entry| {
            if entry.freed && entry.start <= end && start <= entry.end {
                start = start.min(entry.start);
                end = end.max(entry.end);
                return false;
            }
            true
        });
        self.insert(Content {
            start,
            end,
            alias: StackAlias::Callee,
            callee: true,
            freed: true,
        });
        self.normalize();
    }

    pub(super) fn join(&mut self, other: &Self) {
        self.unknown = self.unknown.union(other.unknown);
        if self.overflow || other.overflow {
            self.set_overflow();
            return;
        }
        let mut merged = [None; MAX_CONTENTS];
        let mut length = 0;
        let (mine, theirs) = (*self, *other);
        let (mut left, mut right) = (mine.iter().peekable(), theirs.iter().peekable());
        loop {
            let next = match (left.peek().copied(), right.peek().copied()) {
                (None, None) => break,
                (Some(mine), Some(theirs)) if mine.key() == theirs.key() => {
                    left.next();
                    right.next();
                    Content {
                        alias: mine.alias.join(theirs.alias),
                        ..mine
                    }
                }
                // An entry present on one side only meets `Unrelated` on the other.
                (Some(mine), theirs) if theirs.is_none_or(|theirs| mine.key() < theirs.key()) => {
                    left.next();
                    Content {
                        alias: mine.alias.join(StackAlias::Unrelated),
                        ..mine
                    }
                }
                (_, Some(theirs)) => {
                    right.next();
                    Content {
                        alias: theirs.alias.join(StackAlias::Unrelated),
                        ..theirs
                    }
                }
                (Some(_), None) => unreachable!("handled by the one-sided arm"),
            };
            if length == MAX_CONTENTS {
                self.set_overflow();
                return;
            }
            merged[length] = Some(next);
            length += 1;
        }
        self.entries = merged;
    }
}

/// Most stored ranges [`Stored`] keeps apart before it keeps their hull.
pub(super) const MAX_STORED: usize = 8;

/// The entry-RSP-relative frame bytes below entry RSP stored since the last
/// call, including pushes. The next call decides which of them its callee may
/// rewrite, at the RSP of the call (re-review 4, H). Beyond [`MAX_STORED`]
/// ranges it keeps their hull, which only adds callee-writable bytes.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Stored {
    /// Sorted, disjoint and non-adjacent ranges, packed at the front.
    ranges: [Option<(i64, i64)>; MAX_STORED],
}

impl Stored {
    pub(super) fn iter(&self) -> impl Iterator<Item = (i64, i64)> + '_ {
        self.ranges.iter().map_while(|range| *range)
    }

    /// Record the stored bytes `[start, end)` that lie below entry RSP.
    pub(super) fn add(&mut self, start: i64, end: i64) {
        let end = end.min(0);
        if start >= end {
            return;
        }
        let (mut start, mut end) = (start, end);
        let mut kept = [None; MAX_STORED];
        let mut length = 0;
        for (low, high) in self.iter() {
            if low <= end && start <= high {
                start = start.min(low);
                end = end.max(high);
            } else {
                kept[length] = Some((low, high));
                length += 1;
            }
        }
        if length == MAX_STORED {
            let low = self.iter().map(|range| range.0).fold(start, i64::min);
            let high = self.iter().map(|range| range.1).fold(end, i64::max);
            self.ranges = [None; MAX_STORED];
            self.ranges[0] = Some((low, high));
            return;
        }
        let at = kept[..length].partition_point(|range| range.is_some_and(|range| range.0 < start));
        kept.copy_within(at..length, at + 1);
        kept[at] = Some((start, end));
        self.ranges = kept;
    }

    pub(super) fn join(&mut self, other: &Self) {
        for (start, end) in other.iter() {
            self.add(start, end);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_ranges_merge_and_fall_back_to_their_hull() {
        let mut stored = Stored::default();
        stored.add(-16, -8);
        stored.add(-40, -32);
        stored.add(-8, 8);
        assert_eq!(stored.iter().collect::<Vec<_>>(), [(-40, -32), (-16, 0)]);
        let mut other = Stored::default();
        other.add(-32, -24);
        stored.join(&other);
        assert_eq!(stored.iter().collect::<Vec<_>>(), [(-40, -24), (-16, 0)]);
        let mut many = Stored::default();
        for slot in 0..9 {
            many.add(-16 * slot - 8, -16 * slot - 4);
        }
        assert_eq!(many.iter().collect::<Vec<_>>(), [(-136, -4)]);
    }

    const FRAME: StackAlias = StackAlias::Exact(8);

    #[test]
    fn exact_slots_survive_only_full_width_reloads() {
        let mut contents = Contents::default();
        contents.store(16, 24, FRAME);
        assert!(contents.load(16, 24) == FRAME);
        assert!(contents.load(16, 20) == StackAlias::Possible);
        assert!(contents.load(20, 28) == StackAlias::Possible);
        assert!(contents.load(24, 32) == StackAlias::Unrelated);
        // A narrow store over the slot leaves only a possible frame address.
        contents.store(16, 18, StackAlias::Unrelated);
        assert!(contents.load(16, 24) == StackAlias::Possible);
        // A covering store of a non-frame value clears it.
        contents.store(16, 24, StackAlias::Unrelated);
        assert!(contents.load(16, 24) == StackAlias::Unrelated);
        assert!(!contents.may_hold_frame_bits(None));
        // A narrow frame-address store records a possible entry.
        contents.store(-8, -4, FRAME);
        assert!(contents.load(-8, 0) == StackAlias::Possible);
    }

    #[test]
    fn a_proved_extent_confines_an_indexed_store() {
        let mut contents = Contents::default();
        contents.store(-48, -40, FRAME);
        contents.store(-24, -16, FRAME);
        contents.store(-8, 0, FRAME);
        contents.store_within(-40, -8, 8, StackAlias::Possible);
        // Slots outside the extent keep their values; inside, any byte may
        // now hold the stored value or part of it.
        assert!(contents.load(-48, -40) == FRAME);
        assert!(contents.load(-8, 0) == FRAME);
        assert!(contents.load(-24, -16) == StackAlias::Possible);
        assert!(contents.load(-40, -32) == StackAlias::Possible);
        assert!(contents.load_within(-40, -8, 8) == StackAlias::Possible);
        // An unrelated value may still have overwritten part of an entry.
        let mut clean = Contents::default();
        clean.store(-24, -16, FRAME);
        clean.store_within(-40, -8, 8, StackAlias::Unrelated);
        assert!(clean.load(-24, -16) == StackAlias::Possible);
        assert!(clean.load_within(-64, -40, 8) == StackAlias::Unrelated);
        assert!(clean.load_within(-40, -8, 8) == StackAlias::Possible);
        // One possible position is an exact store and load.
        let mut exact = Contents::default();
        exact.store_within(-16, -8, 8, FRAME);
        assert!(exact.load(-16, -8) == FRAME);
        assert!(exact.load_within(-16, -8, 8) == FRAME);
        // A callee-derived value claims no whole value and no frame bits,
        // and a later exact store carves its range.
        let mut callee = Contents::default();
        callee.store_within(-40, -8, 8, StackAlias::Callee);
        assert!(callee.load(-40, -32) == StackAlias::Possible);
        assert!(!callee.may_hold_frame_bits(None));
        callee.store(-24, -16, StackAlias::Unrelated);
        assert!(callee.load(-24, -16) == StackAlias::Unrelated);
        assert!(callee.load(-16, -8) == StackAlias::Possible);
        let mut narrow = Contents::default();
        narrow.store_within(-16, -8, 4, StackAlias::Callee);
        assert!(narrow.load(-16, -8) == StackAlias::Possible);
    }

    #[test]
    fn joins_keep_equal_entries_and_weaken_the_rest() {
        let mut left = Contents::default();
        left.store(-16, -8, FRAME);
        left.store(16, 24, FRAME);
        let mut right = Contents::default();
        right.store(16, 24, FRAME);
        right.store(24, 32, StackAlias::Exact(-8));
        let mut joined = left;
        joined.join(&right);
        assert!(joined.load(16, 24) == FRAME);
        assert!(joined.load(-16, -8) == StackAlias::Possible);
        assert!(joined.load(24, 32) == StackAlias::Possible);
        let mut again = joined;
        again.join(&left);
        assert!(again == joined, "the join is idempotent on its result");
        let mut reversed = right;
        reversed.join(&left);
        assert!(reversed == joined, "the join does not depend on order");
    }

    #[test]
    fn overflow_and_unknown_regions_make_frame_loads_possible() {
        let mut contents = Contents::default();
        for slot in 0..MAX_CONTENTS as i64 {
            contents.store(-8 * (slot + 1), -8 * slot, FRAME);
        }
        assert!(!contents.overflow);
        contents.store(100, 108, FRAME);
        assert!(contents.overflow);
        assert!(contents.load(200, 208) == StackAlias::Possible);
        contents.store(-8, 0, StackAlias::Unrelated);
        assert!(
            contents.load(-8, 0) == StackAlias::Possible,
            "overflow is sticky"
        );

        let mut indexed = Contents::default();
        indexed.store(16, 24, FRAME);
        indexed.store_indexed(StackAlias::Unrelated);
        assert!(
            indexed.load(16, 24) == FRAME,
            "only local entries are weakened"
        );
        assert!(indexed.load_indexed() == StackAlias::Unrelated);
        indexed.store(-16, -8, FRAME);
        indexed.store_indexed(StackAlias::Unrelated);
        assert!(indexed.load(-16, -8) == StackAlias::Possible);
        indexed.store_indexed(FRAME);
        assert!(indexed.load(-32, -24) == StackAlias::Possible);
        assert!(indexed.load(32, 40) == StackAlias::Unrelated);

        let mut called = Contents::default();
        called.store(16, 24, FRAME);
        called.clobber(Regions::default(), Some(&[(-64, -32)]));
        assert!(called.load(16, 24) == StackAlias::Possible);
        assert!(called.load(-8, 0) == StackAlias::Unrelated);
        called.clobber(Regions::ANY, Some(&[(-64, -32)]));
        assert!(called.load(-8, 0) == StackAlias::Possible);
        assert!(Regions::CALLER.covers(4, 12) && !Regions::CALLER.covers(0, 8));
        assert!(Regions::LOCALS.covers(-1, 7) && !Regions::LOCALS.covers(0, 8));
    }

    #[test]
    fn callee_writable_bytes_load_possible_values_until_rewritten() {
        let mut contents = Contents::default();
        contents.clobber(Regions::default(), Some(&[(-64, -32)]));
        assert!(
            !contents.may_hold_frame_bits(None),
            "callee bytes are not an escape"
        );
        assert!(contents.may_hold_callee_values());
        // Membership proves no whole value (Codex #895).
        assert!(contents.load(-64, -56) == StackAlias::Possible);
        assert!(contents.load(-32, -24) == StackAlias::Unrelated);
        // A store in the middle clears only its own bytes.
        contents.store(-48, -40, StackAlias::Unrelated);
        assert!(contents.load(-48, -40) == StackAlias::Unrelated);
        assert!(contents.load(-56, -48) == StackAlias::Possible);
        assert!(contents.load(-40, -32) == StackAlias::Possible);
        // Overlapping and touching ranges merge.
        contents.clobber(Regions::default(), Some(&[(-40, -24)]));
        assert!(contents.load(-32, -24) == StackAlias::Possible);
        assert!(contents.load(-48, -40) == StackAlias::Unrelated);
        let mut joined = contents;
        joined.join(&Contents::default());
        assert!(joined.load(-56, -48) == StackAlias::Possible);
        assert!(!joined.may_hold_frame_bits(None));
        // A callee-derived value stored to a slot is no escape either; joined
        // with a frame address it is.
        let mut stored = Contents::default();
        stored.store(-16, -8, StackAlias::Callee);
        assert!(stored.load(-16, -8) == StackAlias::Callee);
        assert!(!stored.may_hold_frame_bits(None));
        let mut framed = Contents::default();
        framed.store(-16, -8, FRAME);
        stored.join(&framed);
        assert!(stored.load(-16, -8) == StackAlias::Possible);
        assert!(stored.may_hold_frame_bits(None));
        // An indexed store of one reaches every local.
        let mut indexed = Contents::default();
        indexed.store_indexed(StackAlias::Callee);
        assert!(indexed.load(-200, -192) == StackAlias::Possible);
        assert!(indexed.load_indexed() == StackAlias::Possible);
        assert!(!indexed.may_hold_frame_bits(None));
        // A call whose RSP is unknown cannot place them and fails closed.
        let mut unplaced = Contents::default();
        unplaced.clobber(Regions::default(), None);
        assert!(unplaced.load(8, 16) == StackAlias::Possible);
    }

    #[test]
    fn a_reload_of_callee_writable_bytes_is_possible() {
        let mut contents = Contents::default();
        contents.clobber(Regions::default(), Some(&[(-64, -60)]));
        // Bytes -60..-56 were never written by the callee.
        assert!(contents.load(-64, -56) == StackAlias::Possible);
        // Even fully covered, the lane may join the halves of two calls
        // (Codex #895, formerly pinned as `Callee`).
        contents.clobber(Regions::default(), Some(&[(-60, -56)]));
        assert!(contents.load(-64, -56) == StackAlias::Possible);
        contents.clobber(Regions::default(), Some(&[(-64, -48)]));
        assert!(contents.load(-60, -52) == StackAlias::Possible);
        assert!(contents.load(-56, -48) == StackAlias::Possible);
    }

    /// Re-review 4 (M2): a reload is `Callee` only for one stored value,
    /// unmodified, at the offset it was stored.
    #[test]
    fn a_reload_joining_two_stored_callee_values_is_possible() {
        let mut contents = Contents::default();
        contents.store(-16, -8, StackAlias::Callee);
        contents.store(-8, 0, StackAlias::Callee);
        assert!(contents.load(-16, -8) == StackAlias::Callee);
        assert!(contents.load(-12, -4) == StackAlias::Possible);
        // A callee range next to a stored value is two values as well.
        let mut mixed = Contents::default();
        mixed.clobber(Regions::default(), Some(&[(-32, -12)]));
        mixed.store(-12, -4, StackAlias::Callee);
        assert!(mixed.load(-16, -8) == StackAlias::Possible);
    }

    /// Codex #895: membership in a callee-writable range proves no complete
    /// value, whether one call wrote part of a lane or two calls its halves;
    /// a whole stored value stays `Callee`.
    #[test]
    fn callee_ranges_prove_no_whole_value() {
        let mut partial = Contents::default();
        partial.clobber(Regions::default(), Some(&[(-16, -8)]));
        assert!(partial.load(-16, -8) == StackAlias::Possible);
        let mut halves = Contents::default();
        halves.clobber(Regions::default(), Some(&[(-16, -12)]));
        halves.clobber(Regions::default(), Some(&[(-12, -8)]));
        assert!(halves.load(-16, -8) == StackAlias::Possible);
        let mut whole = Contents::default();
        whole.store(-16, -8, StackAlias::Callee);
        assert!(whole.load(-16, -8) == StackAlias::Callee);
    }

    /// Re-review 5 (M3): freed bytes hold anything until stored again, and a
    /// callee entered below them cannot read them.
    #[test]
    fn freed_bytes_hold_anything_until_stored_again() {
        let mut contents = Contents::default();
        contents.store(-16, -8, FRAME);
        contents.free(-16, -8);
        assert!(contents.load(-16, -8) == StackAlias::Possible);
        assert!(!contents.may_hold_callee_values());
        assert!(!contents.may_hold_frame_bits(Some(-8)));
        assert!(contents.may_hold_frame_bits(Some(-24)));
        contents.store(-16, -8, StackAlias::Unrelated);
        assert!(contents.load(-16, -8) == StackAlias::Unrelated);
    }
}
