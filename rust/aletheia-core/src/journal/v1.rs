//! Schema-1 projects in journal form: the Legacy load, one op per net change
//! on save, and the report for saving as schema 1.

use super::bind::SampleRanges;
use super::canonical;
use super::kinds::{self, KindSpec};
use super::merge::merge_inner;
use super::{
    ActorId, AnnotationKey, Error, LabelKind, MAX_PARENTS, Merged, Op, OpId, Origin, Value, View,
};
use crate::cancellation::Cancellation;
use crate::project::{Bookmark, FunctionComment, FunctionName, FunctionSignature, Project};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt;

/// Display name of the synthetic actor that holds a schema-1 project's
/// annotations.
pub const LEGACY_DISPLAY_NAME: &str = "schema-1 project";

/// Domain separator for [`legacy_actor`].
const LEGACY_DOMAIN: &[u8] = b"aletheia-journal-legacy-v1\n";

/// The schema-1 annotation vectors, borrowed from a [`Project`] or a
/// [`View`].
#[derive(Debug, Clone, Copy)]
pub struct V1Annotations<'a> {
    pub function_names: &'a [FunctionName],
    pub function_comments: &'a [FunctionComment],
    pub function_signatures: &'a [FunctionSignature],
    pub bookmarks: &'a [Bookmark],
}

impl<'a> From<&'a Project> for V1Annotations<'a> {
    fn from(project: &'a Project) -> Self {
        Self {
            function_names: &project.function_names,
            function_comments: &project.function_comments,
            function_signatures: &project.function_signatures,
            bookmarks: &project.bookmarks,
        }
    }
}

impl<'a> From<&'a View> for V1Annotations<'a> {
    fn from(view: &'a View) -> Self {
        Self {
            function_names: &view.function_names,
            function_comments: &view.function_comments,
            function_signatures: &view.function_signatures,
            bookmarks: &view.bookmarks,
        }
    }
}

/// Keyed entries, ascending by canonical key bytes. Duplicate keys and counts
/// over the view caps are refused; a code bookmark whose instruction is its
/// entry is written without the instruction, as schema 1 normalizes it.
fn entries(
    annotations: V1Annotations<'_>,
) -> Result<BTreeMap<Vec<u8>, (AnnotationKey, Value)>, Error> {
    if annotations.function_names.len() > kinds::VIEW_CAP_FUNCTION_NAMES
        || annotations.function_comments.len() > kinds::VIEW_CAP_FUNCTION_COMMENTS
        || annotations.function_signatures.len() > kinds::VIEW_CAP_FUNCTION_SIGNATURES
        || annotations.bookmarks.len() > kinds::VIEW_CAP_BOOKMARKS
    {
        return Err(Error::V1("more annotations than the schema-1 caps"));
    }
    let names = annotations.function_names.iter().map(|entry| {
        (
            AnnotationKey::FunctionName { rva: entry.rva },
            Value::Name {
                name: entry.name.clone(),
            },
        )
    });
    let comments = annotations.function_comments.iter().map(|entry| {
        (
            AnnotationKey::FunctionComment { rva: entry.rva },
            Value::Comment {
                text: entry.text.clone(),
            },
        )
    });
    let signatures = annotations.function_signatures.iter().map(|entry| {
        (
            AnnotationKey::FunctionSignature { rva: entry.rva },
            Value::Signature {
                return_type: entry.return_type.clone(),
                parameters: entry.parameters.clone(),
            },
        )
    });
    let bookmarks = annotations.bookmarks.iter().map(|bookmark| {
        let bookmark = match *bookmark {
            Bookmark::Code {
                entry_rva,
                instruction_rva: Some(instruction),
            } if instruction == entry_rva => Bookmark::Code {
                entry_rva,
                instruction_rva: None,
            },
            other => other,
        };
        (AnnotationKey::Bookmark { bookmark }, Value::Bookmark)
    });
    let mut out = BTreeMap::new();
    for (key, value) in names.chain(comments).chain(signatures).chain(bookmarks) {
        let bytes = canonical::key_bytes(&key)?;
        if out.insert(bytes, (key, value)).is_some() {
            return Err(Error::V1("two annotations of one kind at one location"));
        }
    }
    Ok(out)
}

fn valid_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The synthetic actor of a schema-1 project: the first 16 bytes of SHA-256
/// over a domain tag, the sample hash, and every annotation's canonical key
/// and value bytes in key order. Equal annotations on one sample give one
/// actor on every machine, whatever their input order; any difference gives
/// another actor, so two diverged schema-1 copies merge as concurrent edits.
pub fn legacy_actor(sample_sha256: &str, annotations: V1Annotations<'_>) -> Result<ActorId, Error> {
    if !valid_sha256(sample_sha256) {
        return Err(Error::V1(
            "the sample SHA-256 is not 64 lowercase hex digits",
        ));
    }
    let mut hash = Sha256::new();
    hash.update(LEGACY_DOMAIN);
    hash.update(sample_sha256.as_bytes());
    for (key, (_, value)) in entries(annotations)? {
        let value = serde_json::to_vec(&value)?;
        for part in [&key, &value] {
            hash.update((part.len() as u64).to_le_bytes());
            hash.update(part);
        }
    }
    let digest = hash.finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&digest[..16]);
    Ok(ActorId(id))
}

/// A schema-1 project's annotations as journal ops: one `actor` op naming
/// [`LEGACY_DISPLAY_NAME`] (seq 1), then one op per annotation in canonical
/// key order (seq 2, 3, ...), all with Lamport 1, no parents, origin
/// [`Origin::Legacy`], and the actor of [`legacy_actor`]. Observations (call
/// references, visits, artifacts) are not annotations and are not included.
pub fn legacy_ops(sample_sha256: &str, annotations: V1Annotations<'_>) -> Result<Vec<Op>, Error> {
    let actor = legacy_actor(sample_sha256, annotations)?;
    let op = |seq: u32, key: AnnotationKey, value: Value| Op {
        id: OpId { actor, seq },
        lamport: 1,
        parents: Vec::new(),
        key,
        value: Some(value),
        origin: Origin::Legacy,
        confidence: None,
        wall_time: None,
        signature: None,
    };
    let mut ops = vec![op(
        1,
        AnnotationKey::Actor { id: actor },
        Value::Actor {
            display_name: LEGACY_DISPLAY_NAME.into(),
        },
    )];
    // At most 4,736 entries, so the sequence numbers fit.
    for (seq, (_, (key, value))) in (2u32..).zip(entries(annotations)?) {
        ops.push(op(seq, key, value));
    }
    Ok(ops)
}

/// Load a schema-1 project's annotations as a journal of [`legacy_ops`],
/// with the target checks of [`super::load_bound`] when `ranges` is given.
pub fn load_legacy(
    sample_sha256: &str,
    annotations: V1Annotations<'_>,
    kinds: &[KindSpec],
    ranges: Option<&SampleRanges>,
    cancel: Cancellation<'_>,
) -> Result<Merged, Error> {
    let ops = legacy_ops(sample_sha256, annotations)?;
    merge_inner(&[&ops], kinds, ranges, &BTreeMap::new(), cancel)
}

/// One op per net change from `previous`'s view to `current`, by `actor`:
/// a key whose value differs from the value the view shows (including a
/// conflicted winner) gets one op whose parents are all the key's heads, so
/// it settles any conflict there; a key the view shows but `current` lacks
/// gets a deletion. Unchanged keys, including conflicted ones whose shown
/// value is kept, get no op. Each op takes [`Merged::next_lamport_on`] for
/// its key, which is the shared [`Merged::next_lamport`] unless that is more
/// than [`super::MAX_LAMPORT_STEP`] above the key's heads; the ops take
/// consecutive sequence numbers, in canonical key order. Only the four
/// schema-1 annotation kinds are compared; other keys are untouched.
pub fn diff_into_ops(
    previous: &Merged,
    current: V1Annotations<'_>,
    actor: ActorId,
    wall_time: Option<&str>,
) -> Result<Vec<Op>, Error> {
    let before = entries(V1Annotations::from(&previous.view))?;
    let after = entries(current)?;
    let mut changes: BTreeMap<&[u8], (&AnnotationKey, Option<&Value>)> = BTreeMap::new();
    for (bytes, (key, value)) in &after {
        if before.get(bytes).map(|(_, old)| old) != Some(value) {
            changes.insert(bytes, (key, Some(value)));
        }
    }
    for (bytes, (key, _)) in &before {
        if !after.contains_key(bytes) {
            changes.insert(bytes, (key, None));
        }
    }
    if changes.is_empty() {
        return Ok(Vec::new());
    }
    let mut seq = previous.next_seq(actor)?;
    // One scan for the active clock: each new op's lamport depends only on it
    // and its own key's heads, which `previous` does not change in this loop.
    let active_clock = previous.active_clock();
    let mut ops = Vec::with_capacity(changes.len());
    for (index, (key, value)) in changes.into_values().enumerate() {
        if index > 0 {
            seq = seq.checked_add(1).ok_or(Error::SequenceExhausted(actor))?;
        }
        let parents = previous.heads_of(key);
        if parents.len() > MAX_PARENTS {
            return Err(Error::TooManyHeads {
                count: parents.len(),
            });
        }
        ops.push(Op {
            id: OpId { actor, seq },
            lamport: previous.next_lamport_on_with(key, active_clock)?,
            parents,
            key: key.clone(),
            value: value.cloned(),
            origin: Origin::Manual,
            confidence: None,
            wall_time: wall_time.map(str::to_owned),
            signature: None,
        });
    }
    Ok(ops)
}

/// What a schema-1 file cannot hold.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DroppedKind {
    /// Values of one extension kind (known or opaque).
    Ext { ext: String },
    /// The analyst family or tag labels.
    SampleLabel { label: LabelKind },
    /// Conflicted schema-1 keys: only the shown winner is written and the
    /// other heads are lost.
    Conflict,
}

impl fmt::Display for DroppedKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ext { ext } => write!(f, "{ext}"),
            Self::SampleLabel {
                label: LabelKind::Family,
            } => f.write_str("sample_label family"),
            Self::SampleLabel {
                label: LabelKind::Tag,
            } => f.write_str("sample_label tag"),
            Self::Conflict => f.write_str("conflicted"),
        }
    }
}

/// One dropped kind and how many view entries it has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Dropped {
    pub what: DroppedKind,
    pub count: usize,
}

/// Everything saving a view as schema 1 would drop, ascending by kind.
/// History, attribution, and actor names are always dropped by that export
/// and are not listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct DowngradeReport {
    pub dropped: Vec<Dropped>,
}

impl DowngradeReport {
    /// Nothing but history would be lost.
    pub fn is_lossless(&self) -> bool {
        self.dropped.is_empty()
    }
}

impl fmt::Display for DowngradeReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.dropped.is_empty() {
            return f.write_str("nothing");
        }
        for (index, entry) in self.dropped.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{} {}", entry.count, entry.what)?;
        }
        Ok(())
    }
}

impl View {
    /// What [`View::write_v1_checked`] would drop.
    pub fn downgrade_report(&self) -> DowngradeReport {
        let mut counts: BTreeMap<DroppedKind, usize> = BTreeMap::new();
        for entry in &self.ext {
            *counts
                .entry(DroppedKind::Ext {
                    ext: entry.kind.clone(),
                })
                .or_default() += 1;
        }
        for (label, names) in [
            (LabelKind::Family, &self.family),
            (LabelKind::Tag, &self.tags),
        ] {
            if !names.is_empty() {
                counts.insert(DroppedKind::SampleLabel { label }, 1);
            }
        }
        let conflicts = self
            .conflicted
            .iter()
            .filter(|key| {
                matches!(
                    key,
                    AnnotationKey::FunctionName { .. }
                        | AnnotationKey::FunctionComment { .. }
                        | AnnotationKey::FunctionSignature { .. }
                        | AnnotationKey::Bookmark { .. }
                )
            })
            .count();
        if conflicts > 0 {
            counts.insert(DroppedKind::Conflict, conflicts);
        }
        DowngradeReport {
            dropped: counts
                .into_iter()
                .map(|(what, count)| Dropped { what, count })
                .collect(),
        }
    }

    /// Save as schema 1: write the four annotation vectors into `project`
    /// and return what was dropped. When something would be dropped and
    /// `drop_unsupported` is false, `project` is left untouched and the
    /// result is [`Error::DowngradeRefused`] with the full report.
    pub fn write_v1_checked(
        &self,
        project: &mut Project,
        drop_unsupported: bool,
    ) -> Result<DowngradeReport, Error> {
        let report = self.downgrade_report();
        if !report.is_lossless() && !drop_unsupported {
            return Err(Error::DowngradeRefused(report));
        }
        self.write_v1(project);
        Ok(report)
    }
}
