//! Evidence carried by v1 comparison and occurrence results.

use crate::fingerprints::Omission;
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Exact,
    Strong,
    Weak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Anchor {
    Export,
    Name,
    IrCfg,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Identity,
    Anchor(Anchor),
    Fuzzy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Ir,
    Cfg,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SignalEvidence {
    Snapshot {
        sha256: String,
    },
    Export {
        label: String,
    },
    Name {
        label: String,
    },
    IrCfg {
        ir_sha256: String,
        cfg_sha256: String,
    },
    Overlap {
        family: Family,
        shared: usize,
        total: usize,
        weight: f64,
        exact_hash: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AmbiguityReason {
    CompetingAnchors,
    InsufficientLead,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CandidateMatch {
    pub comparison_rva: u32,
    pub similarity: Option<f64>,
    pub evidence: Vec<SignalEvidence>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AmbiguousMatch {
    pub base_rva: u32,
    pub reason: AmbiguityReason,
    pub candidates: Vec<CandidateMatch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SideCoverage {
    /// Distinct known RVAs. Omitted addresses can also appear in the name or
    /// export maps, so the index's omitted count is reported separately.
    pub total: usize,
    pub featurized: usize,
    pub omitted_by_limit: usize,
    pub missing_fingerprints: usize,
    pub conflicting_fingerprints: Vec<u32>,
    pub skipped: Vec<Omission>,
}

impl SideCoverage {
    pub(crate) fn partial(&self) -> bool {
        self.omitted_by_limit != 0 || self.missing_fingerprints != 0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub base: SideCoverage,
    pub comparison: SideCoverage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "budget", rename_all = "snake_case")]
pub enum Stop {
    Pairs { limit: usize, at: usize },
    Cancelled { at: usize },
    FingerprintSchema { base: u32, comparison: u32 },
}
