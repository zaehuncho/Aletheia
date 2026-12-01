//! Structural validation, merge, materialization, conflicts, and history.

use super::bind::{self, SampleRanges};
use super::canonical::{self, MAX_VALUE_DEPTH};
use super::kinds::{self, KindSpec};
use super::{
    ActorId, AnnotationKey, CANCEL_INTERVAL, Error, LabelKind, MAX_ACTORS, MAX_JOURNAL_BYTES,
    MAX_LAMPORT, MAX_LAMPORT_STEP, MAX_OPS, MAX_PARENTS, Op, OpId, Origin, Reason, Target, Value,
};
use crate::cancellation::Cancellation;
use crate::project::{self, Bookmark, FunctionComment, FunctionName, FunctionSignature, Project};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// Longest function name in a journal, as in schema-1 projects.
const MAX_NAME_BYTES: usize = 128;
const MAX_LABELS: usize = 16;
const MAX_LABEL_BYTES: usize = 128;
const MAX_DISPLAY_NAME_BYTES: usize = 64;
const MAX_TARGET_NAME_BYTES: usize = 256;
const MAX_TOOL_BYTES: usize = 64;
const MAX_PROPOSAL_ID_BYTES: usize = 128;
const MAX_PROPOSER_BYTES: usize = 256;
const MAX_WALL_TIME_BYTES: usize = 64;
const MAX_SIGNATURE_TEXT_BYTES: usize = 256;

/// One op that was dropped or left inactive, with the reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Rejection {
    pub id: OpId,
    pub reason: Reason,
}

/// One head of a conflicted key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Head {
    pub id: OpId,
    pub actor: ActorId,
    pub lamport: u64,
    /// `None` is a deletion.
    pub value: Option<Value>,
}

/// A key whose heads hold different values.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Conflict {
    pub key: AnnotationKey,
    /// The head the view shows, flagged as conflicted: the largest
    /// `(lamport, id)`.
    pub winner: OpId,
    /// Every head, ascending by `(lamport, id)`.
    pub heads: Vec<Head>,
}

/// Diagnostics for one extension kind this build does not know.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OpaqueKind {
    pub kind: String,
    pub ops: usize,
    pub bytes: usize,
}

/// What a merge did. Counts are relative to the first input.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MergeReport {
    /// Stored ops whose id the first input did not hold.
    pub added: usize,
    /// Input copies byte-identical to an op already seen.
    pub duplicate: usize,
    /// Ops dropped from the journal, ascending by id.
    pub rejected: Vec<Rejection>,
    /// Ops stored but excluded from the view, ascending by id.
    pub inactive: Vec<Rejection>,
    /// Conflicted keys, ascending by canonical key bytes.
    pub conflicts: Vec<Conflict>,
    /// Unknown kinds kept opaque, ascending by name.
    pub opaque_kinds: Vec<OpaqueKind>,
}

/// The current display name of an actor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ActorName {
    pub id: ActorId,
    pub display_name: String,
}

/// The current value of one extension key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtEntry {
    pub kind: String,
    pub target: Target,
    pub value: serde_json::Value,
    /// False for an opaque kind this build does not know.
    pub known: bool,
    pub conflicted: bool,
}

/// The materialized annotations: the winner of every key that is not a
/// tombstone. The first four vectors have the schema-1 [`Project`] shape and
/// order.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct View {
    pub function_names: Vec<FunctionName>,
    pub function_comments: Vec<FunctionComment>,
    pub function_signatures: Vec<FunctionSignature>,
    pub bookmarks: Vec<Bookmark>,
    pub family: Vec<String>,
    pub tags: Vec<String>,
    pub actors: Vec<ActorName>,
    /// Ascending by kind, then canonical target bytes.
    pub ext: Vec<ExtEntry>,
    /// Keys whose shown value is a conflicted winner (including deletions),
    /// ascending by canonical key bytes.
    pub conflicted: Vec<AnnotationKey>,
}

impl View {
    /// Replace the schema-1 annotation vectors of `project` with this view.
    /// Observations (call references, visits, artifacts) are not touched.
    pub fn write_v1(&self, project: &mut Project) {
        project.function_names = self.function_names.clone();
        project.function_comments = self.function_comments.clone();
        project.function_signatures = self.function_signatures.clone();
        project.bookmarks = self.bookmarks.clone();
    }
}

/// One op in a key's history.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryEntry<'a> {
    pub op: &'a Op,
    pub head: bool,
    /// Why the op is excluded from the view, if it is.
    pub inactive: Option<Reason>,
}

/// A merged journal with its report and view.
#[derive(Debug, Clone)]
pub struct Merged {
    /// Stored ops, ascending by `(lamport, id)`.
    pub ops: Vec<Op>,
    pub report: MergeReport,
    pub view: View,
    pub(super) status: Vec<Option<Reason>>,
    heads: Vec<bool>,
    groups: BTreeMap<Vec<u8>, Vec<usize>>,
    /// Per actor, the highest sequence number seen in any input op (stored
    /// or rejected) or carried in by [`super::apply`].
    pub(super) watermarks: BTreeMap<ActorId, u32>,
}

impl Merged {
    /// Every stored op on `key`, ascending by `(lamport, id)`.
    pub fn history(&self, key: &AnnotationKey) -> Vec<HistoryEntry<'_>> {
        let Ok(bytes) = canonical::key_bytes(key) else {
            return Vec::new();
        };
        self.groups
            .get(&bytes)
            .into_iter()
            .flatten()
            .map(|&index| HistoryEntry {
                op: &self.ops[index],
                head: self.heads[index],
                inactive: self.status[index],
            })
            .collect()
    }

    /// Every stored op, ascending by `(lamport, id)`, with its head flag and
    /// inactive reason: the whole-journal log.
    pub fn log(&self) -> Vec<HistoryEntry<'_>> {
        self.ops
            .iter()
            .enumerate()
            .map(|(index, op)| HistoryEntry {
                op,
                head: self.heads[index],
                inactive: self.status[index],
            })
            .collect()
    }

    /// The conflict on `key`, if there is one.
    pub fn conflict(&self, key: &AnnotationKey) -> Option<&Conflict> {
        self.report.conflicts.iter().find(|c| &c.key == key)
    }

    /// The canonical journal bytes.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        canonical::journal_bytes(&self.ops)
    }
}

/// Validate and materialize one journal.
pub fn load(ops: &[Op], kinds: &[KindSpec], cancel: Cancellation<'_>) -> Result<Merged, Error> {
    merge_inner(&[ops], kinds, None, &BTreeMap::new(), cancel)
}

/// [`load`], and drop every op whose target fails [`bind::check_target`]
/// against the bound sample, listing it in [`MergeReport::rejected`].
pub fn load_bound(
    ops: &[Op],
    kinds: &[KindSpec],
    ranges: &SampleRanges,
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_inner(&[ops], kinds, Some(ranges), &BTreeMap::new(), cancel)
}

/// Merge two journals. `merge(a, b)` and `merge(b, a)` store the same ops.
pub fn merge(
    a: &[Op],
    b: &[Op],
    kinds: &[KindSpec],
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_all(&[a, b], kinds, cancel)
}

/// Merge any number of journals into one. Report counts are relative to the
/// first input.
pub fn merge_all(
    inputs: &[&[Op]],
    kinds: &[KindSpec],
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_inner(inputs, kinds, None, &BTreeMap::new(), cancel)
}

/// [`merge_all`] with the target checks of [`load_bound`].
pub fn merge_all_bound(
    inputs: &[&[Op]],
    kinds: &[KindSpec],
    ranges: &SampleRanges,
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_inner(inputs, kinds, Some(ranges), &BTreeMap::new(), cancel)
}

/// The three-way merge a git merge driver runs (`%O %A %B`). The journal is
/// an append-only set, so the result is the union of all three and does not
/// depend on which side is `ours`; report counts are relative to `ours`.
/// Target checks are left to the next bound open.
pub fn merge3(
    base: &[Op],
    ours: &[Op],
    theirs: &[Op],
    kinds: &[KindSpec],
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    merge_inner(&[ours, theirs, base], kinds, None, &BTreeMap::new(), cancel)
}

/// The shared merge. `carried` holds sequence watermarks to keep on top of
/// the ones the inputs give (see [`Merged::next_seq`]).
pub(super) fn merge_inner(
    inputs: &[&[Op]],
    kinds: &[KindSpec],
    ranges: Option<&SampleRanges>,
    carried: &BTreeMap<ActorId, u32>,
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    kinds::check_table(kinds).map_err(Error::KindTable)?;
    if let Some(input) = inputs.iter().find(|input| input.len() > MAX_OPS) {
        return Err(Error::TooManyOps(input.len()));
    }
    let first_ids: BTreeSet<OpId> = inputs
        .first()
        .map(|input| input.iter().map(|op| op.id).collect())
        .unwrap_or_default();

    let mut stored: BTreeMap<OpId, (Vec<u8>, &Op)> = BTreeMap::new();
    let mut rejected = BTreeSet::new();
    let mut duplicate = 0usize;
    let mut seen = 0usize;
    let mut watermarks = carried.clone();
    for op in inputs.iter().flat_map(|input| input.iter()) {
        seen += 1;
        if seen.is_multiple_of(CANCEL_INTERVAL) {
            cancel.check()?;
        }
        // Every input id counts, whether the op is kept or dropped below.
        let mark = watermarks.entry(op.id.actor).or_insert(op.id.seq);
        *mark = (*mark).max(op.id.seq);
        let checked = check_op(op, kinds).and_then(|()| {
            ranges.map_or(Ok(()), |ranges| bind::check_target(&op.key, kinds, ranges))
        });
        if let Err(reason) = checked {
            rejected.insert(Rejection { id: op.id, reason });
            continue;
        }
        let bytes = canonical::op_bytes(op)?;
        match stored.entry(op.id) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert((bytes, op));
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                if slot.get().0 == bytes {
                    duplicate += 1;
                } else {
                    rejected.insert(Rejection {
                        id: op.id,
                        reason: Reason::Equivocation,
                    });
                    if bytes < slot.get().0 {
                        slot.insert((bytes, op));
                    }
                }
            }
        }
    }

    if stored.len() > MAX_OPS {
        return Err(Error::TooManyOps(stored.len()));
    }
    let actors: BTreeSet<ActorId> = stored.keys().map(|id| id.actor).collect();
    if actors.len() > MAX_ACTORS {
        return Err(Error::TooManyActors(actors.len()));
    }
    let journal_len = stored.values().fold(4usize, |total, (bytes, _)| {
        total.saturating_add(bytes.len() + 2)
    });
    if journal_len > MAX_JOURNAL_BYTES {
        return Err(Error::TooLarge);
    }
    let opaque_kinds = check_kind_totals(stored.values().map(|(_, op)| *op), kinds)?;

    let mut ordered: Vec<&Op> = stored.values().map(|(_, op)| *op).collect();
    ordered.sort_by_key(|op| (op.lamport, op.id));
    let ops: Vec<Op> = ordered.into_iter().cloned().collect();
    drop(stored);

    let index: BTreeMap<OpId, usize> = ops.iter().enumerate().map(|(i, op)| (op.id, i)).collect();
    let mut keys = Vec::with_capacity(ops.len());
    for op in &ops {
        keys.push(canonical::key_bytes(&op.key)?);
    }
    let mut status: Vec<Option<Reason>> = vec![None; ops.len()];
    for (position, op) in ops.iter().enumerate() {
        if (position + 1).is_multiple_of(CANCEL_INTERVAL) {
            cancel.check()?;
        }
        status[position] = op
            .parents
            .iter()
            .find_map(|parent| match index.get(parent) {
                None => Some(Reason::DanglingParent),
                Some(&p) if ops[p].lamport >= op.lamport => Some(Reason::LamportOrder),
                Some(&p) if keys[p] != keys[position] => Some(Reason::ParentKeyMismatch),
                // `p < position`: its lamport is smaller, so its status is final.
                Some(&p) if status[p].is_some() => Some(Reason::InactiveParent),
                Some(_) => None,
            })
            .or_else(|| {
                // Every parent is present here; 0 stands in for none.
                let base = op
                    .parents
                    .iter()
                    .filter_map(|parent| index.get(parent).map(|&p| ops[p].lamport))
                    .max()
                    .unwrap_or(0);
                (op.lamport > base.saturating_add(MAX_LAMPORT_STEP)).then_some(Reason::LamportJump)
            });
    }

    let mut groups: BTreeMap<Vec<u8>, Vec<usize>> = BTreeMap::new();
    for (position, key) in keys.into_iter().enumerate() {
        groups.entry(key).or_default().push(position);
    }

    let mut heads = vec![false; ops.len()];
    let mut view = View::default();
    let mut conflicts = Vec::new();
    for members in groups.values() {
        cancel.check()?;
        let referenced: BTreeSet<OpId> = members
            .iter()
            .filter(|&&m| status[m].is_none())
            .flat_map(|&m| ops[m].parents.iter().copied())
            .collect();
        let key_heads: Vec<usize> = members
            .iter()
            .copied()
            .filter(|&m| status[m].is_none() && !referenced.contains(&ops[m].id))
            .collect();
        let Some(&winner) = key_heads.last() else {
            continue;
        };
        for &head in &key_heads {
            heads[head] = true;
        }
        let conflicted = key_heads
            .iter()
            .any(|&head| ops[head].value != ops[winner].value);
        if conflicted {
            conflicts.push(Conflict {
                key: ops[winner].key.clone(),
                winner: ops[winner].id,
                heads: key_heads
                    .iter()
                    .map(|&head| Head {
                        id: ops[head].id,
                        actor: ops[head].id.actor,
                        lamport: ops[head].lamport,
                        value: ops[head].value.clone(),
                    })
                    .collect(),
            });
            view.conflicted.push(ops[winner].key.clone());
        }
        apply(&mut view, &ops[winner], kinds, conflicted);
    }
    finish_view(&mut view, kinds)?;

    let inactive = status
        .iter()
        .zip(&ops)
        .filter_map(|(reason, op)| reason.map(|reason| Rejection { id: op.id, reason }))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let report = MergeReport {
        added: ops.iter().filter(|op| !first_ids.contains(&op.id)).count(),
        duplicate,
        rejected: rejected.into_iter().collect(),
        inactive,
        conflicts,
        opaque_kinds,
    };
    Ok(Merged {
        ops,
        report,
        view,
        status,
        heads,
        groups,
        watermarks,
    })
}

fn check_kind_totals<'a>(
    ops: impl Iterator<Item = &'a Op>,
    kinds: &[KindSpec],
) -> Result<Vec<OpaqueKind>, Error> {
    let mut known: BTreeMap<&str, usize> = BTreeMap::new();
    let mut families: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut opaque: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    let mut opaque_total = 0usize;
    for op in ops {
        let AnnotationKey::Ext { ext, .. } = &op.key else {
            continue;
        };
        let bytes = match &op.value {
            Some(value) => canonical::value_len(value).unwrap_or(usize::MAX),
            None => 0,
        };
        match kinds::lookup(kinds, ext) {
            Some(spec) => {
                let total = known.entry(spec.kind).or_default();
                *total = total.saturating_add(bytes);
                if let Some(family) = spec.family {
                    let entry = families
                        .entry(family.prefix)
                        .or_insert((0, family.total_cap));
                    entry.0 = entry.0.saturating_add(bytes);
                }
            }
            None => {
                let entry = opaque.entry(ext).or_default();
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(bytes);
                opaque_total = opaque_total.saturating_add(bytes);
            }
        }
    }
    for (kind, bytes) in known {
        let cap = kinds::lookup(kinds, kind).map_or(0, |spec| spec.total_cap);
        if bytes > cap {
            return Err(Error::KindTotal {
                kind: kind.to_string(),
                bytes,
                cap,
            });
        }
    }
    for (prefix, (bytes, cap)) in families {
        if bytes > cap {
            return Err(Error::KindTotal {
                kind: format!("{prefix}*"),
                bytes,
                cap,
            });
        }
    }
    if opaque_total > kinds::OPAQUE_TOTAL_CAP {
        return Err(Error::KindTotal {
            kind: "opaque".into(),
            bytes: opaque_total,
            cap: kinds::OPAQUE_TOTAL_CAP,
        });
    }
    Ok(opaque
        .into_iter()
        .map(|(kind, (ops, bytes))| OpaqueKind {
            kind: kind.to_string(),
            ops,
            bytes,
        })
        .collect())
}

fn apply(view: &mut View, op: &Op, kinds: &[KindSpec], conflicted: bool) {
    let Some(value) = &op.value else {
        return;
    };
    match (&op.key, value) {
        (AnnotationKey::FunctionName { rva }, Value::Name { name }) => {
            view.function_names.push(FunctionName {
                rva: *rva,
                name: name.clone(),
            });
        }
        (AnnotationKey::FunctionComment { rva }, Value::Comment { text }) => {
            view.function_comments.push(FunctionComment {
                rva: *rva,
                text: text.clone(),
            });
        }
        (
            AnnotationKey::FunctionSignature { rva },
            Value::Signature {
                return_type,
                parameters,
            },
        ) => view.function_signatures.push(FunctionSignature {
            rva: *rva,
            return_type: return_type.clone(),
            parameters: parameters.clone(),
        }),
        (AnnotationKey::Bookmark { bookmark }, Value::Bookmark) => view.bookmarks.push(*bookmark),
        (AnnotationKey::SampleLabel { label }, Value::Labels { names }) => match label {
            LabelKind::Family => view.family = names.clone(),
            LabelKind::Tag => view.tags = names.clone(),
        },
        (AnnotationKey::Actor { id }, Value::Actor { display_name }) => {
            view.actors.push(ActorName {
                id: *id,
                display_name: display_name.clone(),
            });
        }
        (AnnotationKey::Ext { ext, target }, Value::Ext(value)) => view.ext.push(ExtEntry {
            kind: ext.clone(),
            target: target.clone(),
            value: value.clone(),
            known: kinds::lookup(kinds, ext).is_some(),
            conflicted,
        }),
        // `check_op` refuses every other pairing.
        _ => {}
    }
}

fn finish_view(view: &mut View, kinds: &[KindSpec]) -> Result<(), Error> {
    view.function_names.sort_unstable_by_key(|entry| entry.rva);
    view.function_comments
        .sort_unstable_by_key(|entry| entry.rva);
    view.function_signatures
        .sort_unstable_by_key(|entry| entry.rva);
    view.bookmarks.sort_unstable();
    view.actors.sort_unstable_by_key(|entry| entry.id);
    view.ext.sort_by_cached_key(|entry| {
        (
            entry.kind.clone(),
            serde_json::to_vec(&entry.target).unwrap_or_default(),
        )
    });
    let caps = [
        (
            "function_name",
            view.function_names.len(),
            kinds::VIEW_CAP_FUNCTION_NAMES,
        ),
        (
            "function_comment",
            view.function_comments.len(),
            kinds::VIEW_CAP_FUNCTION_COMMENTS,
        ),
        (
            "function_signature",
            view.function_signatures.len(),
            kinds::VIEW_CAP_FUNCTION_SIGNATURES,
        ),
        ("bookmark", view.bookmarks.len(), kinds::VIEW_CAP_BOOKMARKS),
    ];
    for (kind, count, cap) in caps {
        if count > cap {
            return Err(Error::ViewCap {
                kind: kind.into(),
                count,
                cap,
            });
        }
    }
    for spec in kinds {
        let count = view
            .ext
            .iter()
            .filter(|entry| entry.kind == spec.kind)
            .count();
        if count > spec.view_cap {
            return Err(Error::ViewCap {
                kind: spec.kind.into(),
                count,
                cap: spec.view_cap,
            });
        }
    }
    Ok(())
}

/// Structural checks that need no other op and no sample.
fn check_op(op: &Op, kinds: &[KindSpec]) -> Result<(), Reason> {
    if op.lamport == 0 || op.lamport > MAX_LAMPORT {
        return Err(Reason::LamportOutOfRange);
    }
    if op.parents.len() > MAX_PARENTS {
        return Err(Reason::TooManyParents);
    }
    for pair in op.parents.windows(2) {
        if pair[0] == pair[1] {
            return Err(Reason::DuplicateParent);
        }
        if pair[0] > pair[1] {
            return Err(Reason::UnsortedParents);
        }
    }
    if op.parents.contains(&op.id) {
        return Err(Reason::SelfParent);
    }
    check_origin(op)?;
    if op
        .wall_time
        .as_deref()
        .is_some_and(|time| !valid_wall_time(time))
    {
        return Err(Reason::InvalidWallTime);
    }
    if op
        .signature
        .as_deref()
        .is_some_and(|text| !valid_signature_text(text))
    {
        return Err(Reason::InvalidSignatureText);
    }
    match &op.key {
        AnnotationKey::Bookmark {
            bookmark:
                Bookmark::Code {
                    entry_rva,
                    instruction_rva: Some(instruction),
                },
        } if instruction == entry_rva => return Err(Reason::InvalidBookmark),
        AnnotationKey::Actor { id } if *id != op.id.actor => return Err(Reason::ForeignActorKey),
        AnnotationKey::Ext { ext, target } => {
            if !kinds::valid_kind_name(ext) {
                return Err(Reason::InvalidKind);
            }
            if let Target::Name { name } = target
                && !plain_text(name, MAX_TARGET_NAME_BYTES)
            {
                return Err(Reason::InvalidTarget);
            }
        }
        _ => {}
    }
    let Some(value) = &op.value else {
        return Ok(());
    };
    let valid = match (&op.key, value) {
        (AnnotationKey::FunctionName { .. }, Value::Name { name }) => {
            project::is_identifier(name, MAX_NAME_BYTES)
                .then_some(())
                .ok_or(Reason::InvalidName)
        }
        (AnnotationKey::FunctionComment { .. }, Value::Comment { text }) => {
            project::valid_comment(text)
                .then_some(())
                .ok_or(Reason::InvalidComment)
        }
        (
            AnnotationKey::FunctionSignature { .. },
            Value::Signature {
                return_type,
                parameters,
            },
        ) => project::valid_signature(return_type, parameters)
            .then_some(())
            .ok_or(Reason::InvalidSignature),
        (AnnotationKey::Bookmark { .. }, Value::Bookmark) => Ok(()),
        (AnnotationKey::SampleLabel { .. }, Value::Labels { names }) => valid_labels(names)
            .then_some(())
            .ok_or(Reason::InvalidLabel),
        (AnnotationKey::Actor { .. }, Value::Actor { display_name }) => {
            plain_text(display_name, MAX_DISPLAY_NAME_BYTES)
                .then_some(())
                .ok_or(Reason::InvalidDisplayName)
        }
        (AnnotationKey::Ext { ext, target }, Value::Ext(json)) => {
            return check_ext_value(ext, target, json, value, kinds);
        }
        _ => Err(Reason::ValueKindMismatch),
    };
    valid?;
    match canonical::value_len(value) {
        Some(len) if len <= kinds::DEFAULT_VALUE_CAP => Ok(()),
        _ => Err(Reason::ValueTooLarge),
    }
}

fn check_ext_value(
    ext: &str,
    target: &Target,
    json: &serde_json::Value,
    value: &Value,
    kinds: &[KindSpec],
) -> Result<(), Reason> {
    if canonical::depth_exceeds(json, MAX_VALUE_DEPTH) {
        return Err(Reason::ValueTooDeep);
    }
    let len = canonical::value_len(value).ok_or(Reason::ValueTooDeep)?;
    match kinds::lookup(kinds, ext) {
        Some(spec) => {
            if len > spec.value_cap {
                return Err(Reason::ValueTooLarge);
            }
            (spec.validate)(target, json).map_err(Reason::InvalidValue)
        }
        None if len > kinds::OPAQUE_VALUE_CAP => Err(Reason::OpaqueTooLarge),
        None => Ok(()),
    }
}

fn check_origin(op: &Op) -> Result<(), Reason> {
    let valid = match &op.origin {
        Origin::Manual | Origin::Resolve | Origin::Legacy => true,
        Origin::Undo { of } => *of != op.id,
        Origin::Import {
            tool,
            report_sha256,
        } => {
            plain_text(tool, MAX_TOOL_BYTES)
                && report_sha256.len() == 64
                && report_sha256
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        }
        Origin::Accepted {
            proposal_id,
            proposer,
        } => {
            !proposal_id.is_empty()
                && proposal_id.len() <= MAX_PROPOSAL_ID_BYTES
                && proposal_id.bytes().all(|b| b.is_ascii_graphic())
                && plain_text(proposer, MAX_PROPOSER_BYTES)
        }
    };
    valid.then_some(()).ok_or(Reason::InvalidOrigin)
}

/// Non-empty text of at most `max` bytes, without control characters or
/// surrounding whitespace.
fn plain_text(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.trim() == text
        && !text.chars().any(char::is_control)
}

fn valid_labels(names: &[String]) -> bool {
    !names.is_empty()
        && names.len() <= MAX_LABELS
        && names.iter().all(|name| plain_text(name, MAX_LABEL_BYTES))
        && names
            .windows(2)
            .all(|pair| pair[0].as_bytes() < pair[1].as_bytes())
}

/// `YYYY-MM-DDTHH:MM:SS` followed by an optional fraction and an offset.
fn valid_wall_time(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 20 || bytes.len() > MAX_WALL_TIME_BYTES {
        return false;
    }
    let digit = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);
    digit(0..4)
        && bytes[4] == b'-'
        && digit(5..7)
        && bytes[7] == b'-'
        && digit(8..10)
        && matches!(bytes[10], b'T' | b't')
        && digit(11..13)
        && bytes[13] == b':'
        && digit(14..16)
        && bytes[16] == b':'
        && digit(17..19)
        && bytes[19..]
            .iter()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b':' | b'+' | b'-' | b'Z' | b'z'))
}

fn valid_signature_text(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= MAX_SIGNATURE_TEXT_BYTES
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cancellation::Cancellation;
    use crate::journal::kinds::Family;

    const VALUE_CAP: usize = 64 * 1024;
    /// The A4 rule: 4 MiB over every `type.*` value.
    const TYPE_FAMILY: Family = Family {
        prefix: "type.",
        total_cap: 4 * 1024 * 1024,
    };

    fn strings_only(_: &Target, value: &serde_json::Value) -> Result<(), &'static str> {
        value.is_string().then_some(()).ok_or("expected a string")
    }

    const fn spec(kind: &'static str, family: Option<Family>) -> KindSpec {
        KindSpec {
            kind,
            owner: "T11",
            value_cap: VALUE_CAP,
            // Each kind alone may hold the whole family total, so only the
            // family sum can refuse the merges below.
            total_cap: TYPE_FAMILY.total_cap,
            view_cap: 128,
            family,
            validate: strings_only,
        }
    }

    static TABLE: &[KindSpec] = &[
        spec("type.def", Some(TYPE_FAMILY)),
        spec("type.layout", Some(TYPE_FAMILY)),
        spec("abi.note", None),
    ];

    /// `count` ops of `kind`, each holding one value of exactly
    /// [`VALUE_CAP`] canonical bytes, with sequence numbers from `first`.
    fn full_values(kind: &str, first: u32, count: u32) -> Vec<Op> {
        (first..first + count)
            .map(|seq| Op {
                id: OpId {
                    actor: ActorId([0xaa; 16]),
                    seq,
                },
                lamport: 1,
                parents: Vec::new(),
                key: AnnotationKey::Ext {
                    ext: kind.into(),
                    target: Target::Rva { rva: seq },
                },
                value: Some(Value::Ext(serde_json::Value::String(
                    "x".repeat(VALUE_CAP - 2),
                ))),
                origin: Origin::Manual,
                confidence: None,
                wall_time: None,
                signature: None,
            })
            .collect()
    }

    #[test]
    fn the_type_family_total_spans_every_type_kind_in_a_merge() {
        let defs = full_values("type.def", 1, 40);
        let layouts = full_values("type.layout", 100, 24);
        let notes = full_values("abi.note", 200, 30);
        let one_more = full_values("type.layout", 124, 1);
        let never = Cancellation::NEVER;
        assert_eq!(
            canonical::value_len(defs[0].value.as_ref().unwrap()),
            Some(VALUE_CAP)
        );

        // 64 full values are exactly the family total; values of a kind
        // outside the family do not count toward it.
        let at_cap = merge(&defs, &layouts, TABLE, never).unwrap();
        assert_eq!(at_cap.ops.len(), 64);
        assert!(at_cap.report.rejected.is_empty());
        let mut with_notes = layouts.clone();
        with_notes.extend(notes.iter().cloned());
        assert_eq!(
            merge(&defs, &with_notes, TABLE, never).unwrap().ops.len(),
            94
        );

        // One more `type.*` value from either side exceeds it, in either
        // merge order, although neither kind exceeds its own total.
        let mut over = layouts.clone();
        over.extend(one_more.iter().cloned());
        for (a, b) in [(&defs, &over), (&over, &defs)] {
            match merge(a, b, TABLE, never) {
                Err(Error::KindTotal { kind, bytes, cap }) => {
                    assert_eq!(
                        (kind.as_str(), bytes, cap),
                        ("type.*", 65 * VALUE_CAP, TYPE_FAMILY.total_cap)
                    );
                }
                Err(error) => panic!("{error}"),
                Ok(merged) => panic!("merged {} ops past the family total", merged.ops.len()),
            }
        }
        assert!(load(&over, TABLE, never).is_ok());
        assert!(load(&defs, TABLE, never).is_ok());
    }
}
