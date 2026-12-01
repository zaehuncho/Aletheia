//! A bounded reader for the PDB TPI type stream (corpus truth-objects
//! package): enough of the CodeView type records to give a data symbol's
//! size and the offsets of the address-sized pointers its type declares.
//!
//! The format is the one LLVM documents (`llvm/docs/PDB/TpiStream.rst` and
//! `llvm/docs/PDB/CodeViewTypes.rst`), following Microsoft's published
//! `cvinfo.h`. Records read: `LF_MODIFIER`, `LF_POINTER`, `LF_ARRAY`,
//! `LF_CLASS`, `LF_STRUCTURE`, `LF_UNION`, `LF_ENUM`, and the members of
//! `LF_FIELDLIST` (`LF_MEMBER`, `LF_STMEMBER`, `LF_NESTTYPE`, `LF_INDEX`,
//! `LF_BCLASS`, `LF_VFUNCTAB`, `LF_ONEMETHOD`, `LF_METHOD`); simple
//! (built-in) type indices below `0x1000` are sized from their kind and
//! mode. Anything else is a [`PdbError::BadType`], never a guess.
//!
//! Hostile input is bounded: at most [`MAX_TYPE_RECORDS`] records; a chain
//! of modifiers, enums, and forward references is followed at most
//! [`MAX_TYPE_CHAIN`] steps; the pointer walk visits at most
//! [`MAX_POINTER_WALK`] (type, offset) pairs and returns at most
//! [`MAX_POINTER_FIELDS`] offsets, and all walks on one table together visit
//! at most [`MAX_TOTAL_POINTER_WALK`] pairs. Nothing recurses: nested
//! aggregates are walked with an explicit work list.
//!
//! Pairs alone do not bound the work: every visit to an aggregate scans its
//! whole field list (with up to [`MAX_TYPE_CHAIN`] `LF_INDEX` continuations
//! of up to 64 KiB each), and members that are not data (`LF_NESTTYPE`,
//! `LF_STMEMBER`, `LF_METHOD`, `LF_ONEMETHOD`, padding) add no pair. So each
//! visit is also charged the bytes of every field-list record it scans,
//! before scanning it: one walk may scan at most [`MAX_POINTER_WALK_BYTES`]
//! field-list bytes, and all walks on one table together at most
//! [`MAX_TOTAL_POINTER_WALK_BYTES`]. A walk over either limit is refused with
//! [`PdbError::TooMany`]. A refused walk's pairs and bytes still count
//! towards the table's totals ([`TypeTable::walk_spend`]).

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};

use super::pdb::PdbError;

/// Most type records read.
pub const MAX_TYPE_RECORDS: usize = 1_000_000;
/// Most steps through modifiers, enums, and forward references.
pub const MAX_TYPE_CHAIN: usize = 64;
/// Most (type, offset) pairs one pointer walk visits.
pub const MAX_POINTER_WALK: usize = 65_536;
/// Most pointer offsets one pointer walk returns.
pub const MAX_POINTER_FIELDS: usize = 65_536;
/// Most (type, offset) pairs all pointer walks on one table visit together.
pub const MAX_TOTAL_POINTER_WALK: usize = 4 * 1024 * 1024;
/// Most field-list bytes one pointer walk scans, counted over every visit
/// to an aggregate (a field list visited twice is charged twice): four
/// visits of the largest field list a chain of [`MAX_TYPE_CHAIN`] 64 KiB
/// records can form.
pub const MAX_POINTER_WALK_BYTES: usize = 16 * 1024 * 1024;
/// Most field-list bytes all pointer walks on one table scan together: four
/// walks at [`MAX_POINTER_WALK_BYTES`].
pub const MAX_TOTAL_POINTER_WALK_BYTES: usize = 64 * 1024 * 1024;

/// What the pointer walks on one [`TypeTable`] have spent so far, refused
/// walks included.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WalkSpend {
    /// (type, offset) pairs visited, against [`MAX_TOTAL_POINTER_WALK`].
    pub pairs: usize,
    /// Field-list bytes scanned, against [`MAX_TOTAL_POINTER_WALK_BYTES`].
    pub field_list_bytes: usize,
}

/// One pointer walk's spend, checked against the per-walk limits and what
/// is left of the table's totals.
struct Walk {
    /// The table's totals before this walk.
    before: WalkSpend,
    /// Pairs visited by this walk.
    steps: usize,
    /// Field-list bytes charged to this walk.
    bytes: usize,
}

impl Walk {
    /// Charges `bytes` field-list bytes that are about to be scanned.
    fn charge_bytes(&mut self, bytes: usize) -> Result<(), PdbError> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_POINTER_WALK_BYTES {
            return Err(PdbError::TooMany("pointer walk field-list bytes"));
        }
        if self.before.field_list_bytes.saturating_add(self.bytes) > MAX_TOTAL_POINTER_WALK_BYTES {
            return Err(PdbError::TooMany(
                "pointer walk field-list bytes in all objects",
            ));
        }
        Ok(())
    }
}

/// The first non-simple type index.
pub const FIRST_TYPE_INDEX: u32 = 0x1000;
const TPI_HEADER_BYTES: usize = 56;
const TPI_VERSION_V80: u32 = 20_040_203;

const LF_MODIFIER: u16 = 0x1001;
const LF_POINTER: u16 = 0x1002;
const LF_FIELDLIST: u16 = 0x1203;
const LF_BCLASS: u16 = 0x1400;
const LF_INDEX: u16 = 0x1404;
const LF_VFUNCTAB: u16 = 0x1409;
const LF_ARRAY: u16 = 0x1503;
const LF_CLASS: u16 = 0x1504;
const LF_STRUCTURE: u16 = 0x1505;
const LF_UNION: u16 = 0x1506;
const LF_ENUM: u16 = 0x1507;
const LF_MEMBER: u16 = 0x150d;
const LF_STMEMBER: u16 = 0x150e;
const LF_METHOD: u16 = 0x150f;
const LF_NESTTYPE: u16 = 0x1510;
const LF_ONEMETHOD: u16 = 0x1511;

/// `CV_prop_t` bits.
const PROP_FORWARD_REF: u16 = 0x0080;
const PROP_HAS_UNIQUE_NAME: u16 = 0x0200;

/// The address size this reader treats as a pointer slot (x64).
pub const POINTER_BYTES: u64 = 8;

/// Which aggregate a definition is, for forward-reference lookup.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Tag {
    Record,
    Union,
    Enum,
}

/// A definition found under one name: its index, or a conflict between
/// differing definitions of the same name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Definition {
    One(u32),
    Ambiguous,
}

/// The parsed TPI stream.
#[derive(Debug, Clone)]
pub struct TypeTable {
    begin: u32,
    /// `(kind, body start, body end)` into `bytes`, one per index.
    records: Vec<(u16, usize, usize)>,
    bytes: Vec<u8>,
    definitions: BTreeMap<(Tag, String), Definition>,
    /// What every pointer walk on this table has spent.
    walked: Cell<WalkSpend>,
}

impl TypeTable {
    /// Parses a TPI stream: its header, then one record per index from
    /// `TypeIndexBegin` to `TypeIndexEnd`. An empty stream is an empty
    /// table.
    pub fn parse(stream: &[u8]) -> Result<Self, PdbError> {
        if stream.is_empty() {
            // No type stream: only simple types can be sized.
            return Ok(Self {
                begin: FIRST_TYPE_INDEX,
                records: Vec::new(),
                bytes: Vec::new(),
                definitions: BTreeMap::new(),
                walked: Cell::new(WalkSpend::default()),
            });
        }
        let field = |offset| u32_at(stream, offset).ok_or(PdbError::Truncated("TPI header"));
        if field(0)? != TPI_VERSION_V80 {
            return Err(PdbError::Unsupported("TPI version"));
        }
        let header = field(4)? as usize;
        let begin = field(8)?;
        let end = field(12)?;
        let record_bytes = field(16)? as usize;
        if header < TPI_HEADER_BYTES || begin != FIRST_TYPE_INDEX || end < begin {
            return Err(PdbError::Unsupported("TPI header"));
        }
        let count = (end - begin) as usize;
        if count > MAX_TYPE_RECORDS {
            return Err(PdbError::TooMany("type records"));
        }
        let data = stream
            .get(header..header.saturating_add(record_bytes))
            .ok_or(PdbError::Truncated("TPI records"))?;
        let mut records = Vec::with_capacity(count);
        let mut at = 0usize;
        while records.len() < count {
            let length = usize::from(u16_at(data, at).ok_or(PdbError::Truncated("type record"))?);
            let kind = u16_at(data, at + 2).ok_or(PdbError::Truncated("type record"))?;
            if length < 2 {
                return Err(PdbError::Truncated("type record length"));
            }
            let body_end = at + 2 + length;
            if body_end > data.len() {
                return Err(PdbError::Truncated("type record"));
            }
            records.push((kind, at + 4, body_end));
            at = body_end;
        }
        if at != data.len() {
            return Err(PdbError::BadType("record bytes after TypeIndexEnd"));
        }
        let mut table = Self {
            begin,
            records,
            bytes: data.to_vec(),
            definitions: BTreeMap::new(),
            walked: Cell::new(WalkSpend::default()),
        };
        table.index_definitions();
        Ok(table)
    }

    /// Number of type records.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the stream has no records.
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// What the pointer walks on this table have spent so far.
    pub fn walk_spend(&self) -> WalkSpend {
        self.walked.get()
    }

    /// Size in bytes of an object of type `index`.
    pub fn size_of(&self, index: u32) -> Result<u64, PdbError> {
        let index = self.resolve(index)?;
        if index < FIRST_TYPE_INDEX {
            return simple_size(index).ok_or(PdbError::BadType("unsized simple type"));
        }
        let (kind, body) = self.record(index)?;
        match kind {
            LF_POINTER => Ok(pointer_size(body)?),
            LF_ARRAY => {
                let (size, _) = numeric(body, 8)?;
                Ok(size)
            }
            LF_CLASS | LF_STRUCTURE => {
                let (size, _) = numeric(body, 16)?;
                Ok(size)
            }
            LF_UNION => {
                let (size, _) = numeric(body, 8)?;
                Ok(size)
            }
            _ => Err(PdbError::BadType("type has no data size")),
        }
    }

    /// Offsets, from the start of an object of type `index`, of every
    /// address-sized pointer its type declares (a pointer, an array of
    /// pointers, a pointer member of a structure or union at any depth, a
    /// virtual table pointer), sorted and without duplicates.
    ///
    /// The walk is bounded by [`MAX_POINTER_WALK`] pairs and
    /// [`MAX_POINTER_WALK_BYTES`] field-list bytes, and by what is left of
    /// the table's [`MAX_TOTAL_POINTER_WALK`] and
    /// [`MAX_TOTAL_POINTER_WALK_BYTES`]; what it spends is added to the
    /// table's totals whether it succeeds or not.
    pub fn pointer_offsets(&self, index: u32) -> Result<Vec<u64>, PdbError> {
        let mut walk = Walk {
            before: self.walked.get(),
            steps: 0,
            bytes: 0,
        };
        let result = self.walk(index, &mut walk);
        self.walked.set(WalkSpend {
            pairs: walk.before.pairs.saturating_add(walk.steps),
            field_list_bytes: walk.before.field_list_bytes.saturating_add(walk.bytes),
        });
        result
    }

    /// The walk of [`Self::pointer_offsets`], spending into `walk`.
    fn walk(&self, index: u32, walk: &mut Walk) -> Result<Vec<u64>, PdbError> {
        let mut found: BTreeSet<u64> = BTreeSet::new();
        let mut work: Vec<(u32, u64)> = vec![(index, 0)];
        while let Some((index, base)) = work.pop() {
            walk.steps += 1;
            let steps = walk.steps;
            if steps > MAX_POINTER_WALK {
                return Err(PdbError::TooMany("pointer walk steps"));
            }
            if walk.before.pairs.saturating_add(steps) > MAX_TOTAL_POINTER_WALK {
                return Err(PdbError::TooMany("pointer walk steps in all objects"));
            }
            let index = self.resolve(index)?;
            if index < FIRST_TYPE_INDEX {
                if simple_pointer_size(index) == Some(POINTER_BYTES) {
                    add_pointer(&mut found, base)?;
                }
                continue;
            }
            let (kind, body) = self.record(index)?;
            match kind {
                LF_POINTER => {
                    if pointer_size(body)? == POINTER_BYTES {
                        add_pointer(&mut found, base)?;
                    }
                }
                LF_ARRAY => {
                    let element = u32_at(body, 0).ok_or(PdbError::Truncated("array"))?;
                    let (total, _) = numeric(body, 8)?;
                    let element_size = self.size_of(element)?;
                    if element_size == 0 {
                        if total == 0 {
                            continue;
                        }
                        return Err(PdbError::BadType("array of zero-size elements"));
                    }
                    let count = total / element_size;
                    let resolved = self.resolve(element)?;
                    if resolved < FIRST_TYPE_INDEX && simple_pointer_size(resolved).is_none() {
                        // An array of plain scalars holds no pointer.
                        continue;
                    }
                    let remaining = MAX_POINTER_WALK.saturating_sub(steps + work.len());
                    if count > remaining as u64 {
                        return Err(PdbError::TooMany("pointer walk steps"));
                    }
                    for slot in 0..count {
                        let offset = base
                            .checked_add(slot * element_size)
                            .ok_or(PdbError::BadType("array offset"))?;
                        work.push((element, offset));
                    }
                }
                LF_CLASS | LF_STRUCTURE | LF_UNION => {
                    let fields = u32_at(body, 4).ok_or(PdbError::Truncated("aggregate"))?;
                    self.members(fields, base, &mut work, &mut found, walk)?;
                    if found.len() > MAX_POINTER_FIELDS {
                        return Err(PdbError::TooMany("pointer fields"));
                    }
                }
                _ => {}
            }
        }
        Ok(found.into_iter().collect())
    }

    /// Pushes every data member of field list `index` (and its `LF_INDEX`
    /// continuations) onto `work` at `base` plus its offset; a virtual table
    /// pointer goes straight into `found`. Each list's bytes are charged to
    /// `walk` before the list is scanned.
    fn members(
        &self,
        index: u32,
        base: u64,
        work: &mut Vec<(u32, u64)>,
        found: &mut BTreeSet<u64>,
        walk: &mut Walk,
    ) -> Result<(), PdbError> {
        let steps = walk.steps;
        let mut lists = vec![index];
        let mut seen: BTreeSet<u32> = BTreeSet::new();
        while let Some(list) = lists.pop() {
            if !seen.insert(list) || seen.len() > MAX_TYPE_CHAIN {
                return Err(PdbError::BadType(
                    "field list continuations loop or are too many",
                ));
            }
            let (kind, body) = self.record(list)?;
            if kind != LF_FIELDLIST {
                return Err(PdbError::BadType(
                    "aggregate field list is not LF_FIELDLIST",
                ));
            }
            walk.charge_bytes(body.len())?;
            let mut at = 0usize;
            while at < body.len() {
                if body[at] >= 0xf0 {
                    // LF_PAD0..LF_PAD15: the low nibble is the bytes to skip.
                    let skip = usize::from(body[at] & 0x0f).max(1);
                    at += skip;
                    continue;
                }
                if steps + work.len() > MAX_POINTER_WALK {
                    return Err(PdbError::TooMany("pointer walk steps"));
                }
                let leaf = u16_at(body, at).ok_or(PdbError::Truncated("member"))?;
                at = match leaf {
                    LF_MEMBER => {
                        let member = u32_at(body, at + 4).ok_or(PdbError::Truncated("member"))?;
                        let (offset, after) = numeric(body, at + 8)?;
                        let offset = base
                            .checked_add(offset)
                            .ok_or(PdbError::BadType("member offset"))?;
                        // A bit-field member's type is LF_BITFIELD, which
                        // the walk ignores.
                        work.push((member, offset));
                        skip_name(body, after)?
                    }
                    LF_BCLASS => {
                        let class = u32_at(body, at + 4).ok_or(PdbError::Truncated("base"))?;
                        let (offset, after) = numeric(body, at + 8)?;
                        let offset = base
                            .checked_add(offset)
                            .ok_or(PdbError::BadType("base offset"))?;
                        work.push((class, offset));
                        after
                    }
                    LF_VFUNCTAB => {
                        add_pointer(found, base)?;
                        at + 8
                    }
                    LF_INDEX => {
                        let next = u32_at(body, at + 4).ok_or(PdbError::Truncated("index"))?;
                        lists.push(next);
                        at + 8
                    }
                    LF_STMEMBER | LF_NESTTYPE => skip_name(body, at + 8)?,
                    LF_METHOD => skip_name(body, at + 8)?,
                    LF_ONEMETHOD => {
                        let attributes =
                            u16_at(body, at + 2).ok_or(PdbError::Truncated("method"))?;
                        // An introducing (pure) virtual method carries a
                        // virtual table offset.
                        let property = (attributes >> 2) & 0x7;
                        let name = if matches!(property, 4 | 6) {
                            at + 12
                        } else {
                            at + 8
                        };
                        skip_name(body, name)?
                    }
                    _ => return Err(PdbError::BadType("unsupported field list member")),
                };
            }
        }
        Ok(())
    }

    /// Follows modifiers, enums (to their underlying type), and forward
    /// references (to their one definition).
    fn resolve(&self, mut index: u32) -> Result<u32, PdbError> {
        for _ in 0..MAX_TYPE_CHAIN {
            if index < FIRST_TYPE_INDEX {
                return Ok(index);
            }
            let (kind, body) = self.record(index)?;
            index = match kind {
                LF_MODIFIER => u32_at(body, 0).ok_or(PdbError::Truncated("modifier"))?,
                LF_ENUM => u32_at(body, 4).ok_or(PdbError::Truncated("enum"))?,
                LF_CLASS | LF_STRUCTURE | LF_UNION => {
                    let property = u16_at(body, 2).ok_or(PdbError::Truncated("aggregate"))?;
                    if property & PROP_FORWARD_REF == 0 {
                        return Ok(index);
                    }
                    let (tag, key) = aggregate_key(kind, body)?;
                    match self.definitions.get(&(tag, key)) {
                        Some(Definition::One(definition)) => *definition,
                        Some(Definition::Ambiguous) => {
                            return Err(PdbError::BadType("ambiguous forward reference"));
                        }
                        None => {
                            return Err(PdbError::BadType("forward reference without definition"));
                        }
                    }
                }
                _ => return Ok(index),
            };
        }
        Err(PdbError::BadType("type chain too long"))
    }

    /// Indexes every complete structure, class, union, and enum by its
    /// unique name (or name). Two complete definitions under one key that
    /// differ in size or field list (or underlying type) make the key
    /// ambiguous.
    fn index_definitions(&mut self) {
        let mut definitions: BTreeMap<(Tag, String), (Definition, Vec<u8>)> = BTreeMap::new();
        for (slot, &(kind, start, end)) in self.records.iter().enumerate() {
            if !matches!(kind, LF_CLASS | LF_STRUCTURE | LF_UNION | LF_ENUM) {
                continue;
            }
            let body = &self.bytes[start..end];
            if u16_at(body, 2).is_none_or(|property| property & PROP_FORWARD_REF != 0) {
                continue;
            }
            // A record whose name or size cannot be read is left out of the
            // index; it is refused when a data symbol uses it.
            let (Ok((tag, key)), Ok(shape)) = (aggregate_key(kind, body), shape(kind, body)) else {
                continue;
            };
            let index = self.begin + slot as u32;
            match definitions.get_mut(&(tag, key.clone())) {
                None => {
                    definitions.insert((tag, key), (Definition::One(index), shape));
                }
                Some((definition, known)) => {
                    if *known != shape {
                        *definition = Definition::Ambiguous;
                    }
                }
            }
        }
        self.definitions = definitions
            .into_iter()
            .map(|(key, (definition, _))| (key, definition))
            .collect();
    }

    fn record(&self, index: u32) -> Result<(u16, &[u8]), PdbError> {
        let slot = index
            .checked_sub(self.begin)
            .ok_or(PdbError::BadType("type index below the first record"))?;
        let &(kind, start, end) = self
            .records
            .get(slot as usize)
            .ok_or(PdbError::BadType("type index beyond the last record"))?;
        Ok((kind, &self.bytes[start..end]))
    }
}

/// Records `offset` as a pointer field, refusing more than
/// [`MAX_POINTER_FIELDS`].
fn add_pointer(found: &mut BTreeSet<u64>, offset: u64) -> Result<(), PdbError> {
    found.insert(offset);
    if found.len() > MAX_POINTER_FIELDS {
        return Err(PdbError::TooMany("pointer fields"));
    }
    Ok(())
}

/// The lookup key of an aggregate or enum record: its unique name when it
/// has one, else its name.
fn aggregate_key(kind: u16, body: &[u8]) -> Result<(Tag, String), PdbError> {
    let property = u16_at(body, 2).ok_or(PdbError::Truncated("aggregate"))?;
    let (tag, name_at) = match kind {
        LF_CLASS | LF_STRUCTURE => (Tag::Record, numeric(body, 16)?.1),
        LF_UNION => (Tag::Union, numeric(body, 8)?.1),
        LF_ENUM => (Tag::Enum, 12),
        _ => return Err(PdbError::BadType("not an aggregate")),
    };
    let (name, after) = c_string(body, name_at)?;
    if property & PROP_HAS_UNIQUE_NAME != 0 {
        let (unique, _) = c_string(body, after)?;
        return Ok((tag, unique));
    }
    Ok((tag, name))
}

/// The size and field list (or underlying type) of a definition.
fn shape(kind: u16, body: &[u8]) -> Result<Vec<u8>, PdbError> {
    let mut shape = Vec::new();
    match kind {
        LF_CLASS | LF_STRUCTURE => {
            shape.extend_from_slice(body.get(4..8).ok_or(PdbError::Truncated("aggregate"))?);
            shape.extend_from_slice(&numeric(body, 16)?.0.to_le_bytes());
        }
        LF_UNION => {
            shape.extend_from_slice(body.get(4..8).ok_or(PdbError::Truncated("aggregate"))?);
            shape.extend_from_slice(&numeric(body, 8)?.0.to_le_bytes());
        }
        _ => {
            shape.extend_from_slice(body.get(4..12).ok_or(PdbError::Truncated("enum"))?);
        }
    }
    Ok(shape)
}

/// `LF_POINTER` size from its attributes (bits 13 to 18).
fn pointer_size(body: &[u8]) -> Result<u64, PdbError> {
    let attributes = u32_at(body, 4).ok_or(PdbError::Truncated("pointer"))?;
    Ok(u64::from((attributes >> 13) & 0x3f))
}

/// The pointer size of a simple type index with a pointer mode, or `None`
/// for a direct (non-pointer) simple type.
fn simple_pointer_size(index: u32) -> Option<u64> {
    match (index >> 8) & 0xf {
        0 => None,
        1 => Some(2),
        2..=4 => Some(4),
        5 => Some(6),
        6 => Some(8),
        7 => Some(16),
        _ => Some(0),
    }
}

/// Size of a simple type index (`cvinfo.h` `CV_type_e` kinds).
fn simple_size(index: u32) -> Option<u64> {
    if index >= FIRST_TYPE_INDEX {
        return None;
    }
    if let Some(size) = simple_pointer_size(index) {
        return (size != 0).then_some(size);
    }
    let size = match index & 0xff {
        0x08 => 4, // HRESULT
        0x10 | 0x20 | 0x30 | 0x68 | 0x69 | 0x70 | 0x7c => 1,
        0x11 | 0x21 | 0x31 | 0x46 | 0x71 | 0x72 | 0x73 | 0x7a => 2,
        0x12 | 0x22 | 0x32 | 0x40 | 0x74 | 0x75 | 0x7b => 4,
        0x13 | 0x23 | 0x33 | 0x41 | 0x76 | 0x77 => 8,
        0x42 => 10,
        0x14 | 0x24 | 0x43 | 0x78 | 0x79 => 16,
        _ => return None,
    };
    Some(size)
}

/// A CodeView numeric leaf at `at`: its non-negative value and the offset
/// after it.
fn numeric(body: &[u8], at: usize) -> Result<(u64, usize), PdbError> {
    let leaf = u16_at(body, at).ok_or(PdbError::Truncated("numeric leaf"))?;
    if leaf < 0x8000 {
        return Ok((u64::from(leaf), at + 2));
    }
    let value = at + 2;
    let read = |width: usize| -> Result<u64, PdbError> {
        let bytes = body
            .get(value..value + width)
            .ok_or(PdbError::Truncated("numeric leaf"))?;
        let mut word = [0u8; 8];
        word[..width].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(word))
    };
    let negative = || PdbError::BadType("negative size or offset");
    let (number, width) = match leaf {
        0x8000 => {
            let byte = read(1)? as u8 as i8;
            (u64::try_from(byte).map_err(|_| negative())?, 1)
        }
        0x8001 => {
            let word = read(2)? as u16 as i16;
            (u64::try_from(word).map_err(|_| negative())?, 2)
        }
        0x8002 => (read(2)?, 2),
        0x8003 => {
            let word = read(4)? as u32 as i32;
            (u64::try_from(word).map_err(|_| negative())?, 4)
        }
        0x8004 => (read(4)?, 4),
        0x8009 => {
            let word = read(8)? as i64;
            (u64::try_from(word).map_err(|_| negative())?, 8)
        }
        0x800a => (read(8)?, 8),
        _ => return Err(PdbError::BadType("unsupported numeric leaf")),
    };
    Ok((number, value + width))
}

/// The offset after the NUL-terminated name at `at`.
/// Checks the name at `at` as [`c_string`] does, without copying it.
fn skip_name(body: &[u8], at: usize) -> Result<usize, PdbError> {
    name_str(body, at).map(|(_, after)| after)
}

fn c_string(body: &[u8], at: usize) -> Result<(String, usize), PdbError> {
    name_str(body, at).map(|(text, after)| (text.to_owned(), after))
}

/// The NUL-terminated UTF-8 name (at most 4096 bytes) at `at`, and the
/// offset after it.
fn name_str(body: &[u8], at: usize) -> Result<(&str, usize), PdbError> {
    let rest = body.get(at..).ok_or(PdbError::Truncated("type name"))?;
    let length = rest
        .iter()
        .take(4097)
        .position(|&byte| byte == 0)
        .ok_or(PdbError::BadName("type name"))?;
    let text = std::str::from_utf8(&rest[..length]).map_err(|_| PdbError::BadName("type name"))?;
    Ok((text, at + length + 1))
}

fn u16_at(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    let slice = bytes.get(offset..offset.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
