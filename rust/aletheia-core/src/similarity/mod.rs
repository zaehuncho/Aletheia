//! Deterministic comparison of versioned function fingerprints.

pub mod evidence;
pub mod features;
pub mod matcher;

use evidence::{AmbiguousMatch, Confidence, Coverage, SignalEvidence, Stage, Stop};
use matcher::MatchOptions;
use serde::Serialize;

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Unchanged,
    Modified,
    Uncompared,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PairMatch {
    pub base_rva: u32,
    pub comparison_rva: u32,
    pub status: Status,
    pub moved: bool,
    pub confidence: Confidence,
    pub similarity: Option<f64>,
    pub stage: Stage,
    pub evidence: Vec<SignalEvidence>,
    /// The next best comparison-side candidate, if the pair was scored.
    pub runner_up: Option<(u32, f64)>,
    pub inputs_partial: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MatchResult {
    pub schema_version: u32,
    pub feature_scheme: u32,
    pub normalizer: Option<String>,
    pub options: MatchOptions,
    pub pairs: Vec<PairMatch>,
    pub ambiguous: Vec<AmbiguousMatch>,
    /// Unpaired comparison RVAs after a complete search, including ambiguous RVAs.
    pub added: Vec<u32>,
    /// Unpaired base RVAs after a complete search, including ambiguous RVAs.
    pub removed: Vec<u32>,
    /// Operations in unchanged pairs as a share of the indexed operations
    /// on both sides. A complete fingerprint population is required.
    pub program_similarity: Option<f64>,
    pub coverage: Coverage,
    pub pairs_scored: usize,
    pub complete: bool,
    pub stopped_by: Vec<Stop>,
}
