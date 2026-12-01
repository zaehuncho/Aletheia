//! Per-annotation operation journal: the merge model for collaborative projects.
//!
//! Every analyst edit is an [`Op`] on one [`AnnotationKey`]. Each key is a
//! multi-value register: its heads are the active ops on the key that no other
//! active op lists as a parent. One head, or several heads with byte-identical
//! values, is a settled value; differing heads are a [`Conflict`] that is shown
//! with every head's value and actor and is never resolved silently. An op
//! whose parents are all the heads (normally a [`Origin::Resolve`] op) clears
//! the conflict.
//!
//! ## Merge is a set union
//!
//! The stored journal is the set of structurally valid ops, one version per
//! [`OpId`]. Merging is a union of those sets, so it is commutative,
//! associative, and idempotent on every input whose union stays below the
//! caps. Two rules keep that exact on hostile input:
//!
//! - Two versions of one `OpId` (equivocation) keep the version whose
//!   canonical bytes sort first and report the id as
//!   [`Reason::Equivocation`].
//! - Causal problems, which depend on the other ops present (a dangling
//!   parent, a Lamport-order violation, a Lamport jump, a parent on another
//!   key, or an inactive parent), do not drop the op. It stays stored as
//!   *inactive*, never reaches the view, and is listed in
//!   [`MergeReport::inactive`]. A dangling op becomes active once its parent
//!   arrives.
//!
//! Set-level caps (op count, actors, per-kind byte totals, view sizes) are
//! typed errors for the whole merge, never truncation.
//!
//! ## Lamport clock
//!
//! The clock must guarantee one thing: an op's Lamport value exceeds each
//! parent's ([`Reason::LamportOrder`] otherwise). Values are compared only
//! between ops of one key (parent order and the conflict winner), so the
//! clock need not be global. Two rules keep one hostile op from exhausting
//! it:
//!
//! - An op whose value is more than [`MAX_LAMPORT_STEP`] (2^32) above its
//!   largest parent's, or above 0 when it has no parents, is inactive as
//!   [`Reason::LamportJump`]. The check reads only the op and its parents,
//!   so merge stays a set union. An active op at parent-chain depth `d`
//!   therefore has a value of at most `d * 2^32`, and a key's chain is at
//!   most [`MAX_OPS`] (2^17) long, so no active op exceeds 2^49, far below
//!   [`MAX_LAMPORT`]. In a journal of honest ops every value is at most the
//!   number of ops ever written, far below the step.
//! - A new op ([`Merged::next_op`], [`diff_into_ops`]) takes
//!   [`Merged::next_lamport_on`]: one more than every *active* op's value
//!   (the familiar global clock), but never more than its largest parent's
//!   plus [`MAX_LAMPORT_STEP`], so an active hostile op that raised the
//!   global clock cannot push honest ops past the step. Inactive ops are
//!   never parents of a new op, so they need not be exceeded. Together the
//!   two rules make [`Error::LamportExhausted`] unreachable while the caps
//!   hold, and an op at `MAX_LAMPORT` blocks no key, including its own.
//!
//! ## Sequence numbers
//!
//! [`Merged::next_seq`] never returns an id at or below the actor's
//! *watermark*: the highest sequence number of that actor in any input op,
//! stored or rejected, carried forward by [`apply`]. Reusing a rejected id
//! would make an equivocation with a peer that still holds the original.
//! The watermark is not written into the journal bytes (the schema-2
//! envelope has no journal-owned field for it), so after a save and reopen
//! it falls back to the highest stored sequence number per actor: an id
//! that was only ever rejected, above every stored id of its actor, is
//! forgotten. A caller that must survive that keeps its own actor's last
//! issued sequence number with the actor id and restores it with
//! [`Merged::raise_seq_watermark`].
//!
//! ## Scope
//!
//! This module is pure data with no I/O. Checks that need the sample (an RVA
//! that must be file-backed code, a file offset inside the file) take a
//! [`SampleRanges`] from the caller, normally built from the bound snapshot
//! with [`SampleRanges::from_snapshot`]; the `*_bound` entry points drop an op
//! whose target fails, with a typed [`Reason`]. Wall times are display-only
//! and never used for ordering. Unsigned ops carry claimed attribution only.
//!
//! ## Schema 1
//!
//! A schema-1 project's annotations load as [`Origin::Legacy`] ops from a
//! synthetic actor derived from the sample hash and the annotations
//! ([`legacy_ops`]), so two analysts who upgrade the same file get identical
//! ops. [`diff_into_ops`] turns an edited schema-1-shaped view into one op per
//! net change. [`View::write_v1_checked`] writes the view back as schema-1
//! vectors and refuses, with a [`DowngradeReport`], when that would drop data.

mod author;
mod bind;
mod canonical;
mod key;
pub mod kinds;
mod merge;
mod v1;

pub use author::apply;
pub use bind::{MAX_RANGES, SampleRanges, check_target};
pub use canonical::{journal_bytes, key_bytes, op_bytes, parse_journal, signing_bytes};
pub use key::{ActorId, AnnotationKey, LabelKind, OpId, Target};
pub use merge::{
    ActorName, Conflict, ExtEntry, Head, HistoryEntry, MergeReport, Merged, OpaqueKind, Rejection,
    View, load, load_bound, merge, merge_all, merge_all_bound, merge3,
};
pub use v1::{
    DowngradeReport, Dropped, DroppedKind, LEGACY_DISPLAY_NAME, V1Annotations, diff_into_ops,
    legacy_actor, legacy_ops, load_legacy,
};

use crate::cancellation::Cancelled;
use crate::project::SignatureParameter;
use serde::{Deserialize, Serialize};

/// Largest serialized journal, in bytes.
pub const MAX_JOURNAL_BYTES: usize = 16 * 1024 * 1024;
/// Largest number of stored ops in one journal.
pub const MAX_OPS: usize = 131_072;
/// Largest number of distinct actors in one journal.
pub const MAX_ACTORS: usize = 256;
/// Largest number of parents one op may list.
pub const MAX_PARENTS: usize = 8;
/// Largest Lamport value, so every value stays exact in a JavaScript number.
pub const MAX_LAMPORT: u64 = (1 << 53) - 1;
/// Largest amount an op's Lamport value may exceed its largest parent's (0
/// without parents) and stay active; past it the op is
/// [`Reason::LamportJump`]. See "Lamport clock" in the module docs.
pub const MAX_LAMPORT_STEP: u64 = 1 << 32;
/// Ops between cancellation checks.
pub const CANCEL_INTERVAL: usize = 4096;

/// Analyst-set confidence in an annotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Verified,
    Likely,
    Guess,
}

/// Why an op exists.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Origin {
    Manual,
    Undo {
        of: OpId,
    },
    Import {
        tool: String,
        report_sha256: String,
    },
    Accepted {
        proposal_id: String,
        proposer: String,
    },
    Resolve,
    Legacy,
}

/// The value an op writes. Its shape is fixed by the key kind; `None` on an
/// [`Op`] is a tombstone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// `function_name`: `{"name": …}`.
    Name { name: String },
    /// `function_comment`: `{"text": …}`.
    Comment { text: String },
    /// `function_signature`: `{"return_type": …, "parameters": […]}`.
    Signature {
        return_type: String,
        parameters: Vec<SignatureParameter>,
    },
    /// `bookmark`: `{}`. The key holds the location.
    Bookmark,
    /// `sample_label`: `{"names": […]}`, strictly sorted.
    Labels { names: Vec<String> },
    /// `actor`: `{"display_name": …}`.
    Actor { display_name: String },
    /// `ext`: any JSON the kind's validator accepts, or opaque JSON for a kind
    /// this build does not know. Serialized with object keys sorted.
    Ext(serde_json::Value),
}

/// One journal operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawOp")]
pub struct Op {
    pub id: OpId,
    /// Greater than every parent's Lamport value; the only ordering input.
    pub lamport: u64,
    /// Heads of the same key the author saw, strictly ascending, at most
    /// [`MAX_PARENTS`].
    pub parents: Vec<OpId>,
    pub key: AnnotationKey,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<Value>,
    pub origin: Origin,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<Confidence>,
    /// RFC 3339, display only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wall_time: Option<String>,
    /// Reserved for signed ops; not verified by this module.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawOp {
    id: OpId,
    lamport: u64,
    #[serde(default)]
    parents: Vec<OpId>,
    key: AnnotationKey,
    #[serde(default)]
    value: Option<serde_json::Value>,
    origin: Origin,
    #[serde(default)]
    confidence: Option<Confidence>,
    #[serde(default)]
    wall_time: Option<String>,
    #[serde(default)]
    signature: Option<String>,
}

impl TryFrom<RawOp> for Op {
    type Error = serde_json::Error;

    fn try_from(raw: RawOp) -> Result<Self, Self::Error> {
        let value = raw
            .value
            .map(|value| canonical::decode_value(&raw.key, value))
            .transpose()?;
        Ok(Self {
            id: raw.id,
            lamport: raw.lamport,
            parents: raw.parents,
            key: raw.key,
            value,
            origin: raw.origin,
            confidence: raw.confidence,
            wall_time: raw.wall_time,
            signature: raw.signature,
        })
    }
}

/// Why one op was rejected or left inactive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    // Structural: the op is dropped.
    LamportOutOfRange,
    TooManyParents,
    UnsortedParents,
    DuplicateParent,
    SelfParent,
    ValueKindMismatch,
    InvalidName,
    InvalidComment,
    InvalidSignature,
    InvalidBookmark,
    InvalidLabel,
    InvalidDisplayName,
    ForeignActorKey,
    InvalidKind,
    InvalidTarget,
    InvalidOrigin,
    InvalidWallTime,
    InvalidSignatureText,
    ValueTooDeep,
    ValueTooLarge,
    OpaqueTooLarge,
    /// The kind's validator refused the value.
    InvalidValue(&'static str),
    /// Another version of this id was kept; this version was dropped.
    Equivocation,
    // Target: checked only against a bound sample; the op is dropped.
    /// An RVA that must be file-backed executable code is not (or is 0).
    NotCode,
    /// An RVA that must lie inside a section does not.
    OutsideImage,
    /// A file offset is at or past the end of the sample.
    OutsideFile,
    // Causal: the op stays stored but inactive.
    DanglingParent,
    LamportOrder,
    ParentKeyMismatch,
    InactiveParent,
    /// The op's Lamport value is more than [`MAX_LAMPORT_STEP`] above its
    /// largest parent's (0 without parents).
    LamportJump,
}

impl Reason {
    /// The stable snake_case code, equal to the serialized name. For
    /// [`Reason::InvalidValue`] the validator's text is in [`Reason::detail`].
    pub fn code(&self) -> &'static str {
        match self {
            Self::LamportOutOfRange => "lamport_out_of_range",
            Self::TooManyParents => "too_many_parents",
            Self::UnsortedParents => "unsorted_parents",
            Self::DuplicateParent => "duplicate_parent",
            Self::SelfParent => "self_parent",
            Self::ValueKindMismatch => "value_kind_mismatch",
            Self::InvalidName => "invalid_name",
            Self::InvalidComment => "invalid_comment",
            Self::InvalidSignature => "invalid_signature",
            Self::InvalidBookmark => "invalid_bookmark",
            Self::InvalidLabel => "invalid_label",
            Self::InvalidDisplayName => "invalid_display_name",
            Self::ForeignActorKey => "foreign_actor_key",
            Self::InvalidKind => "invalid_kind",
            Self::InvalidTarget => "invalid_target",
            Self::InvalidOrigin => "invalid_origin",
            Self::InvalidWallTime => "invalid_wall_time",
            Self::InvalidSignatureText => "invalid_signature_text",
            Self::ValueTooDeep => "value_too_deep",
            Self::ValueTooLarge => "value_too_large",
            Self::OpaqueTooLarge => "opaque_too_large",
            Self::InvalidValue(_) => "invalid_value",
            Self::Equivocation => "equivocation",
            Self::NotCode => "not_code",
            Self::OutsideImage => "outside_image",
            Self::OutsideFile => "outside_file",
            Self::DanglingParent => "dangling_parent",
            Self::LamportOrder => "lamport_order",
            Self::ParentKeyMismatch => "parent_key_mismatch",
            Self::InactiveParent => "inactive_parent",
            Self::LamportJump => "lamport_jump",
        }
    }

    /// The kind validator's text for [`Reason::InvalidValue`].
    pub fn detail(&self) -> Option<&'static str> {
        match self {
            Self::InvalidValue(detail) => Some(detail),
            _ => None,
        }
    }

    /// True for causal reasons: the op stays stored but is excluded from the
    /// view ([`MergeReport::inactive`]). Every other reason drops the op
    /// ([`MergeReport::rejected`]).
    pub fn is_causal(&self) -> bool {
        matches!(
            self,
            Self::DanglingParent
                | Self::LamportOrder
                | Self::ParentKeyMismatch
                | Self::InactiveParent
                | Self::LamportJump
        )
    }
}

/// Set-level failures. A merge that hits one returns no journal.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("a journal is limited to {MAX_JOURNAL_BYTES} bytes")]
    TooLarge,
    #[error("a journal supports at most {MAX_OPS} operations (found {0})")]
    TooManyOps(usize),
    #[error("a journal supports at most {MAX_ACTORS} actors (found {0})")]
    TooManyActors(usize),
    #[error("kind {kind:?} holds {bytes} value bytes; its cap is {cap}")]
    KindTotal {
        kind: String,
        bytes: usize,
        cap: usize,
    },
    #[error("the view holds {count} {kind:?} entries; its cap is {cap}")]
    ViewCap {
        kind: String,
        count: usize,
        cap: usize,
    },
    #[error("invalid kinds table: {0}")]
    KindTable(&'static str),
    #[error("the key has {count} heads; one op may list at most {MAX_PARENTS} parents")]
    TooManyHeads { count: usize },
    #[error("actor {0} has no sequence numbers left")]
    SequenceExhausted(ActorId),
    #[error("the journal's Lamport clock is exhausted")]
    LamportExhausted,
    #[error("invalid schema-1 annotations: {0}")]
    V1(&'static str),
    #[error("invalid sample ranges: {0}")]
    Ranges(&'static str),
    #[error("saving as schema 1 would drop {0}; confirm dropping to proceed")]
    DowngradeRefused(DowngradeReport),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("invalid journal: {0}")]
    Json(#[from] serde_json::Error),
}

impl Error {
    /// A stable snake_case code for machine-readable output.
    pub fn code(&self) -> &'static str {
        match self {
            Self::TooLarge => "too_large",
            Self::TooManyOps(_) => "too_many_ops",
            Self::TooManyActors(_) => "too_many_actors",
            Self::KindTotal { .. } => "kind_total",
            Self::ViewCap { .. } => "view_cap",
            Self::KindTable(_) => "kind_table",
            Self::TooManyHeads { .. } => "too_many_heads",
            Self::SequenceExhausted(_) => "sequence_exhausted",
            Self::LamportExhausted => "lamport_exhausted",
            Self::V1(_) => "invalid_v1",
            Self::Ranges(_) => "invalid_ranges",
            Self::DowngradeRefused(_) => "downgrade_refused",
            Self::Cancelled(_) => "cancelled",
            Self::Json(_) => "invalid_json",
        }
    }
}
