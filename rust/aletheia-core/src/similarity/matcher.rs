//! Match v1 fingerprint indexes using snapshot identity, unique anchors,
//! and reciprocal similarity. Inputs stay in RVA order through every stage.

use super::evidence::{
    AmbiguityReason, AmbiguousMatch, Anchor, CandidateMatch, Confidence, Coverage, Family,
    SideCoverage, SignalEvidence, Stage, Stop,
};
use super::{MatchResult, PairMatch, SCHEMA_VERSION, Status};
use crate::cancellation::Cancellation;
use crate::fingerprints::{self, Fingerprint, Index, OmissionReason};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_SCORED_PAIRS: usize = 4_000_000;
const SCORE_FLOOR: f64 = 0.80;
const LEAD: f64 = 0.05;
const STRONG_SCORE: f64 = 0.90;
const STRONG_LEAD: f64 = 0.10;
const MAX_AMBIGUOUS: usize = 4;
const IR_WEIGHT: f64 = 0.7;
const CFG_WEIGHT: f64 = 0.3;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Anchors {
    #[default]
    All,
    StructuralOnly,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct MatchOptions {
    pub anchors: Anchors,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchBudgets {
    pub max_pairs: usize,
}

impl Default for MatchBudgets {
    fn default() -> Self {
        Self {
            max_pairs: MAX_SCORED_PAIRS,
        }
    }
}

/// Identity from a pinned sample. Export maps contain code exports by RVA.
/// Fingerprints, omissions, and the two maps define the available function set.
pub struct Side<'a> {
    pub sha256: &'a str,
    pub fingerprints: &'a Index,
    pub names: &'a BTreeMap<u32, String>,
    pub exports: &'a BTreeMap<u32, Vec<String>>,
}

struct Prepared<'a> {
    functions: BTreeMap<u32, Option<&'a Fingerprint>>,
    coverage: SideCoverage,
}

impl<'a> Prepared<'a> {
    fn new(index: &'a Index, extra_rvas: impl Iterator<Item = u32>) -> Self {
        let mut functions = BTreeMap::new();
        for fingerprint in index
            .fingerprints
            .iter()
            .filter(|fingerprint| fingerprint.rva != 0)
        {
            functions
                .entry(fingerprint.rva)
                .and_modify(|value| {
                    if *value != Some(fingerprint) {
                        *value = None;
                    }
                })
                .or_insert(Some(fingerprint));
        }
        let conflicting_fingerprints = functions
            .iter()
            .filter_map(|(&rva, fp)| fp.is_none().then_some(rva))
            .collect();
        let featurized = functions.values().filter(|fp| fp.is_some()).count();
        let skipped_functions = index
            .skipped
            .iter()
            .filter(|item| item.reason != OmissionReason::UnmappedEntry)
            .map(|item| item.rva);
        for rva in skipped_functions.chain(extra_rvas).filter(|rva| *rva != 0) {
            functions.entry(rva).or_default();
        }
        let mut skipped = index.skipped.clone();
        skipped.sort_unstable_by_key(|item| (item.rva, item.reason as u8));
        skipped.dedup();
        let coverage = SideCoverage {
            total: functions.len(),
            featurized,
            omitted_by_limit: index.omitted_by_limit,
            missing_fingerprints: functions.len() - featurized,
            conflicting_fingerprints,
            skipped,
        };
        Self {
            functions,
            coverage,
        }
    }

    fn fingerprint(&self, rva: u32) -> Option<&'a Fingerprint> {
        self.functions.get(&rva).copied().flatten()
    }
}

/// Compare the known function sets. A stopped fuzzy scan preserves the
/// completed anchor decisions and withholds reciprocal fuzzy decisions.
pub fn match_programs(
    base: &Side<'_>,
    comparison: &Side<'_>,
    options: &MatchOptions,
    budgets: &MatchBudgets,
    cancel: Cancellation<'_>,
) -> MatchResult {
    let left = Prepared::new(
        base.fingerprints,
        base.names.keys().chain(base.exports.keys()).copied(),
    );
    let right = Prepared::new(
        comparison.fingerprints,
        comparison
            .names
            .keys()
            .chain(comparison.exports.keys())
            .copied(),
    );
    let mut result = MatchResult {
        schema_version: SCHEMA_VERSION,
        feature_scheme: fingerprints::SCHEMA_VERSION,
        normalizer: None,
        options: *options,
        pairs: Vec::new(),
        ambiguous: Vec::new(),
        added: Vec::new(),
        removed: Vec::new(),
        program_similarity: None,
        coverage: Coverage {
            base: left.coverage.clone(),
            comparison: right.coverage.clone(),
        },
        pairs_scored: 0,
        complete: true,
        stopped_by: Vec::new(),
    };
    let mut scan = Scan::new(budgets, cancel);
    let stop = schema_stop(
        base.fingerprints.schema_version,
        comparison.fingerprints.schema_version,
    )
    .or_else(|| scan.check().err());
    if let Some(stop) = stop {
        result.complete = false;
        result.stopped_by.push(stop);
        return result;
    }

    let indexed = IndexedPair {
        left: &left,
        right: &right,
    };
    if !base.sha256.is_empty() && base.sha256 == comparison.sha256 {
        for &rva in left.functions.keys() {
            if right.functions.contains_key(&rva) {
                result.pairs.push(indexed.anchored(
                    rva,
                    rva,
                    Stage::Identity,
                    vec![SignalEvidence::Snapshot {
                        sha256: base.sha256.into(),
                    }],
                ));
            }
        }
    } else {
        let left_keys = unique_anchors(base, &left, options.anchors);
        let right_keys = unique_anchors(comparison, &right, options.anchors);
        let excluded = match_anchors(&indexed, left_keys, &right_keys, &mut result);
        if let Err(stop) = match_fuzzy(&indexed, &excluded, &mut scan, &mut result) {
            result.complete = false;
            result.stopped_by.push(stop);
        }
    }
    result.pairs_scored = scan.scored;
    if result.complete
        && let Err(stop) = scan.check()
    {
        result.complete = false;
        result.stopped_by.push(stop);
    }

    result.pairs.sort_unstable_by_key(|pair| pair.base_rva);
    result.ambiguous.sort_unstable_by_key(|item| item.base_rva);
    if result.complete {
        finish(&indexed, &mut result);
    }
    result
}

fn schema_stop(base: u32, comparison: u32) -> Option<Stop> {
    (base != fingerprints::SCHEMA_VERSION || comparison != fingerprints::SCHEMA_VERSION)
        .then_some(Stop::FingerprintSchema { base, comparison })
}

struct IndexedPair<'a> {
    left: &'a Prepared<'a>,
    right: &'a Prepared<'a>,
}

impl IndexedPair<'_> {
    fn fingerprints(&self, left: u32, right: u32) -> Option<(&Fingerprint, &Fingerprint)> {
        self.left
            .fingerprint(left)
            .zip(self.right.fingerprint(right))
    }

    fn partial(&self, left: u32, right: u32) -> bool {
        self.fingerprints(left, right).is_none()
            || self.left.coverage.omitted_by_limit != 0
            || self.right.coverage.omitted_by_limit != 0
    }

    fn anchored(
        &self,
        left: u32,
        right: u32,
        stage: Stage,
        mut evidence: Vec<SignalEvidence>,
    ) -> PairMatch {
        let fingerprints = self.fingerprints(left, right);
        let unchanged =
            stage == Stage::Identity || fingerprints.is_some_and(|(a, b)| exact_hashes(a, b));
        if stage == Stage::Anchor(Anchor::IrCfg)
            && let Some((a, b)) = fingerprints
        {
            evidence.extend(Score::new(a, b).evidence());
        }
        let status = if unchanged {
            Status::Unchanged
        } else if fingerprints.is_some() {
            Status::Modified
        } else {
            Status::Uncompared
        };
        PairMatch {
            base_rva: left,
            comparison_rva: right,
            status,
            moved: left != right,
            confidence: if matches!(stage, Stage::Identity | Stage::Anchor(Anchor::IrCfg)) {
                Confidence::Exact
            } else {
                Confidence::Strong
            },
            similarity: unchanged.then_some(1.0),
            stage,
            evidence,
            runner_up: None,
            inputs_partial: self.partial(left, right),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Key<'a> {
    Export(&'a str),
    Name(&'a str),
    IrCfg(&'a str, &'a str),
}

impl Key<'_> {
    fn anchor(self) -> Anchor {
        match self {
            Self::Export(_) => Anchor::Export,
            Self::Name(_) => Anchor::Name,
            Self::IrCfg(..) => Anchor::IrCfg,
        }
    }

    fn evidence(self) -> SignalEvidence {
        match self {
            Self::Export(label) => SignalEvidence::Export {
                label: label.into(),
            },
            Self::Name(label) => SignalEvidence::Name {
                label: label.into(),
            },
            Self::IrCfg(ir, cfg) => SignalEvidence::IrCfg {
                ir_sha256: ir.into(),
                cfg_sha256: cfg.into(),
            },
        }
    }
}

fn unique_anchors<'a>(
    side: &Side<'a>,
    input: &Prepared<'a>,
    options: Anchors,
) -> BTreeMap<Key<'a>, Option<u32>> {
    let mut keys = BTreeMap::new();
    let mut insert = |key, rva| {
        keys.entry(key)
            .and_modify(|previous| {
                if *previous != Some(rva) {
                    *previous = None;
                }
            })
            .or_insert(Some(rva));
    };
    if options == Anchors::All {
        for (&rva, name) in side.names {
            if rva != 0 && !name.is_empty() {
                insert(Key::Name(name), rva);
            }
        }
        for (&rva, names) in side.exports {
            if rva == 0 {
                continue;
            }
            for name in names.iter().filter(|name| !name.is_empty()) {
                insert(Key::Export(name), rva);
            }
        }
    }
    for (&rva, fingerprint) in &input.functions {
        if let Some(fp) = fingerprint.filter(|fp| eligible(fp) && has_hashes(fp)) {
            insert(Key::IrCfg(&fp.ir_sha256, &fp.cfg_sha256), rva);
        }
    }
    keys
}

#[derive(Default)]
struct Excluded {
    left: BTreeSet<u32>,
    right: BTreeSet<u32>,
}

fn match_anchors(
    indexed: &IndexedPair<'_>,
    left: BTreeMap<Key<'_>, Option<u32>>,
    right: &BTreeMap<Key<'_>, Option<u32>>,
    result: &mut MatchResult,
) -> Excluded {
    let mut choices = BTreeMap::<u32, BTreeMap<u32, Vec<Key<'_>>>>::new();
    for (key, rva) in left {
        if let Some((left, right)) = rva.zip(right.get(&key).copied().flatten()) {
            choices
                .entry(left)
                .or_default()
                .entry(right)
                .or_default()
                .push(key);
        }
    }
    let mut right_counts = BTreeMap::<u32, usize>::new();
    for candidates in choices.values() {
        for &rva in candidates.keys() {
            *right_counts.entry(rva).or_default() += 1;
        }
    }
    let mut excluded = Excluded::default();
    for (base_rva, matches) in choices {
        excluded.left.insert(base_rva);
        excluded.right.extend(matches.keys().copied());
        if matches.len() == 1
            && let Some((&rva, keys)) = matches.first_key_value()
            && right_counts[&rva] == 1
        {
            let anchor = if keys.iter().any(|key| key.anchor() == Anchor::IrCfg) {
                Anchor::IrCfg
            } else {
                keys[0].anchor()
            };
            result.pairs.push(indexed.anchored(
                base_rva,
                rva,
                Stage::Anchor(anchor),
                keys.iter().map(|key| key.evidence()).collect(),
            ));
        } else {
            result.ambiguous.push(AmbiguousMatch {
                base_rva,
                reason: AmbiguityReason::CompetingAnchors,
                candidates: matches
                    .into_iter()
                    .take(MAX_AMBIGUOUS)
                    .map(|(rva, keys)| CandidateMatch {
                        comparison_rva: rva,
                        similarity: keys
                            .iter()
                            .any(|key| key.anchor() == Anchor::IrCfg)
                            .then_some(1.0),
                        evidence: keys.into_iter().map(Key::evidence).collect(),
                    })
                    .collect(),
            });
        }
    }
    excluded
}

fn eligible(fingerprint: &Fingerprint) -> bool {
    fingerprint.rva != 0 && fingerprint.operations >= 2
}

fn has_hashes(fingerprint: &Fingerprint) -> bool {
    !fingerprint.ir_sha256.is_empty() && !fingerprint.cfg_sha256.is_empty()
}

fn exact_hashes(left: &Fingerprint, right: &Fingerprint) -> bool {
    has_hashes(left) && left.ir_sha256 == right.ir_sha256 && left.cfg_sha256 == right.cfg_sha256
}

#[derive(Clone, Copy)]
struct Overlap {
    shared: usize,
    total: usize,
}

impl Overlap {
    fn new(left: &[String], right: &[String]) -> Self {
        let (mut a, mut b, mut shared) = (0, 0, 0);
        while let Some((lhs, rhs)) = left.get(a).zip(right.get(b)) {
            match lhs.cmp(rhs) {
                std::cmp::Ordering::Less => a += 1,
                std::cmp::Ordering::Greater => b += 1,
                std::cmp::Ordering::Equal => {
                    a += 1;
                    b += 1;
                    shared += 1;
                }
            }
        }
        Self {
            shared,
            total: left.len() + right.len() - shared,
        }
    }

    fn fraction(self) -> f64 {
        if self.total == 0 {
            0.0
        } else {
            self.shared as f64 / self.total as f64
        }
    }

    fn evidence(self, family: Family, weight: f64, exact_hash: bool) -> SignalEvidence {
        SignalEvidence::Overlap {
            family,
            shared: self.shared,
            total: self.total,
            weight,
            exact_hash,
        }
    }
}

#[derive(Clone, Copy)]
struct Score {
    value: f64,
    ir: Overlap,
    cfg: Overlap,
    exact_ir: bool,
    exact_cfg: bool,
}

impl Score {
    fn new(left: &Fingerprint, right: &Fingerprint) -> Self {
        let ir = Overlap::new(&left.ir_features, &right.ir_features);
        let cfg = Overlap::new(&left.cfg_features, &right.cfg_features);
        let exact_ir = !left.ir_sha256.is_empty() && left.ir_sha256 == right.ir_sha256;
        let exact_cfg = !left.cfg_sha256.is_empty() && left.cfg_sha256 == right.cfg_sha256;
        let value = if exact_ir && exact_cfg {
            1.0
        } else {
            (IR_WEIGHT * ir.fraction() + CFG_WEIGHT * cfg.fraction()).min(0.99)
        };
        Self {
            value,
            ir,
            cfg,
            exact_ir,
            exact_cfg,
        }
    }

    fn evidence(self) -> Vec<SignalEvidence> {
        vec![
            self.ir.evidence(Family::Ir, IR_WEIGHT, self.exact_ir),
            self.cfg.evidence(Family::Cfg, CFG_WEIGHT, self.exact_cfg),
        ]
    }
}

#[derive(Clone, Copy)]
struct Ranked {
    rva: u32,
    score: Score,
}

impl Ranked {
    fn candidate(self) -> CandidateMatch {
        CandidateMatch {
            comparison_rva: self.rva,
            similarity: Some(self.score.value),
            evidence: self.score.evidence(),
        }
    }
}

fn record(ranks: &mut BTreeMap<u32, Vec<Ranked>>, rva: u32, candidate: Ranked) {
    let ranks = ranks.entry(rva).or_default();
    let i = ranks.partition_point(|previous| {
        previous.score.value > candidate.score.value
            || (previous.score.value == candidate.score.value && previous.rva < candidate.rva)
    });
    if i < MAX_AMBIGUOUS {
        if ranks.len() == MAX_AMBIGUOUS {
            ranks.pop();
        }
        ranks.insert(i, candidate);
    }
}

fn scan_inputs<'a>(input: &Prepared<'a>, excluded: &BTreeSet<u32>) -> Vec<&'a Fingerprint> {
    input
        .functions
        .iter()
        .filter_map(|(rva, fp)| fp.filter(|fp| eligible(fp) && !excluded.contains(rva)))
        .collect()
}

fn match_fuzzy(
    indexed: &IndexedPair<'_>,
    excluded: &Excluded,
    scan: &mut Scan<'_>,
    result: &mut MatchResult,
) -> Result<(), Stop> {
    let left = scan_inputs(indexed.left, &excluded.left);
    let right = scan_inputs(indexed.right, &excluded.right);
    let (mut by_left, mut by_right) = (BTreeMap::new(), BTreeMap::new());
    for lhs in left {
        for rhs in &right {
            scan.charge()?;
            let score = Score::new(lhs, rhs);
            record(
                &mut by_left,
                lhs.rva,
                Ranked {
                    rva: rhs.rva,
                    score,
                },
            );
            record(
                &mut by_right,
                rhs.rva,
                Ranked {
                    rva: lhs.rva,
                    score,
                },
            );
        }
    }
    scan.check()?;
    for (base_rva, choices) in by_left {
        let best = choices[0];
        if best.score.value < SCORE_FLOOR {
            continue;
        }
        let reverse = &by_right[&best.rva];
        let runner_up = choices.get(1).map(|item| (item.rva, item.score.value));
        let nearest_score = runner_up
            .map_or(0.0, |(_, score)| score)
            .max(reverse.get(1).map_or(0.0, |item| item.score.value));
        let lead = best.score.value - nearest_score;
        if reverse[0].rva == base_rva && lead >= LEAD {
            let unchanged = best.score.exact_ir && best.score.exact_cfg;
            result.pairs.push(PairMatch {
                base_rva,
                comparison_rva: best.rva,
                status: if unchanged {
                    Status::Unchanged
                } else {
                    Status::Modified
                },
                moved: base_rva != best.rva,
                confidence: if best.score.value >= STRONG_SCORE && lead >= STRONG_LEAD {
                    Confidence::Strong
                } else {
                    Confidence::Weak
                },
                similarity: Some(best.score.value),
                stage: Stage::Fuzzy,
                evidence: best.score.evidence(),
                runner_up,
                inputs_partial: indexed.partial(base_rva, best.rva),
            });
        } else {
            result.ambiguous.push(AmbiguousMatch {
                base_rva,
                reason: AmbiguityReason::InsufficientLead,
                candidates: choices
                    .into_iter()
                    .take_while(|item| item.score.value >= SCORE_FLOOR)
                    .map(Ranked::candidate)
                    .collect(),
            });
        }
    }
    Ok(())
}

fn finish(indexed: &IndexedPair<'_>, result: &mut MatchResult) {
    let matched_left: BTreeSet<_> = result.pairs.iter().map(|pair| pair.base_rva).collect();
    let matched_right: BTreeSet<_> = result
        .pairs
        .iter()
        .map(|pair| pair.comparison_rva)
        .collect();
    result.removed = indexed
        .left
        .functions
        .keys()
        .copied()
        .filter(|rva| !matched_left.contains(rva))
        .collect();
    result.added = indexed
        .right
        .functions
        .keys()
        .copied()
        .filter(|rva| !matched_right.contains(rva))
        .collect();
    if indexed.left.coverage.partial() || indexed.right.coverage.partial() {
        return;
    }
    let total: f64 = indexed
        .left
        .functions
        .values()
        .chain(indexed.right.functions.values())
        .flatten()
        .map(|fp| fp.operations as f64)
        .sum();
    if total > 0.0 {
        let unchanged: f64 = result
            .pairs
            .iter()
            .filter(|pair| pair.status == Status::Unchanged)
            .filter_map(|pair| indexed.fingerprints(pair.base_rva, pair.comparison_rva))
            .map(|(left, right)| left.operations as f64 + right.operations as f64)
            .sum();
        result.program_similarity = Some(unchanged / total);
    }
}

struct Scan<'a> {
    scored: usize,
    limit: usize,
    cancel: Cancellation<'a>,
}

impl<'a> Scan<'a> {
    fn new(budgets: &MatchBudgets, cancel: Cancellation<'a>) -> Self {
        Self {
            scored: 0,
            limit: budgets.max_pairs.min(MAX_SCORED_PAIRS),
            cancel,
        }
    }

    fn check(&self) -> Result<(), Stop> {
        self.cancel
            .check()
            .map_err(|_| Stop::Cancelled { at: self.scored })
    }

    fn charge(&mut self) -> Result<(), Stop> {
        self.check()?;
        if self.scored == self.limit {
            return Err(Stop::Pairs {
                limit: self.limit,
                at: self.scored,
            });
        }
        self.scored += 1;
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Occurrence {
    pub comparison_rva: u32,
    pub score: f64,
    pub evidence: Vec<SignalEvidence>,
    pub may_suggest_name: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct OccurrenceResult {
    pub base_rva: u32,
    pub occurrences: Vec<Occurrence>,
    pub coverage: SideCoverage,
    pub pairs_scored: usize,
    pub complete: bool,
    pub stopped_by: Vec<Stop>,
}

pub fn find_occurrences(
    query: &Fingerprint,
    index: &Index,
    budgets: &MatchBudgets,
    cancel: Cancellation<'_>,
) -> OccurrenceResult {
    let input = Prepared::new(index, std::iter::empty());
    let mut scan = Scan::new(budgets, cancel);
    let mut scores = Vec::new();
    let mut stop = schema_stop(fingerprints::SCHEMA_VERSION, index.schema_version)
        .or_else(|| scan.check().err());
    if stop.is_none() && eligible(query) {
        for candidate in input.functions.values().flatten().filter(|fp| eligible(fp)) {
            if let Err(reason) = scan.charge() {
                stop = Some(reason);
                break;
            }
            scores.push(Ranked {
                rva: candidate.rva,
                score: Score::new(query, candidate),
            });
        }
    }
    stop = stop.or_else(|| scan.check().err());
    scores.sort_unstable_by(|a, b| {
        b.score
            .value
            .total_cmp(&a.score.value)
            .then(a.rva.cmp(&b.rva))
    });
    let lead = scores.first().map_or(0.0, |item| item.score.value)
        - scores.get(1).map_or(0.0, |item| item.score.value);
    let occurrences = scores
        .into_iter()
        .take_while(|item| item.score.value >= SCORE_FLOOR)
        .enumerate()
        .map(|(i, item)| Occurrence {
            comparison_rva: item.rva,
            score: item.score.value,
            evidence: item.score.evidence(),
            may_suggest_name: i == 0 && lead >= LEAD && stop.is_none(),
        })
        .collect();
    OccurrenceResult {
        base_rva: query.rva,
        occurrences,
        coverage: input.coverage,
        pairs_scored: scan.scored,
        complete: stop.is_none(),
        stopped_by: stop.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprints::{Omission, OmissionReason};

    const NEVER: Cancellation<'_> = Cancellation::NEVER;

    fn features(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).into()).collect()
    }

    fn fp(rva: u32) -> Fingerprint {
        Fingerprint {
            rva,
            ir_sha256: "ir".into(),
            cfg_sha256: "cfg".into(),
            ir_features: features(&["a", "a", "b", "c", "d", "e"]),
            cfg_features: features(&["n", "o"]),
            operations: 4,
            blocks: 2,
            edges: 1,
        }
    }

    fn changed(rva: u32, hash: &str, ir: &[&str]) -> Fingerprint {
        Fingerprint {
            ir_sha256: hash.into(),
            ir_features: features(ir),
            ..fp(rva)
        }
    }

    fn index(fingerprints: Vec<Fingerprint>) -> Index {
        Index {
            schema_version: fingerprints::SCHEMA_VERSION,
            fingerprints,
            skipped: Vec::new(),
            omitted_by_limit: 0,
        }
    }

    fn match_indexes(left: &Index, right: &Index) -> MatchResult {
        match_indexes_with_budget(left, right, MatchBudgets::default(), NEVER)
    }

    fn match_indexes_with_budget(
        left: &Index,
        right: &Index,
        budgets: MatchBudgets,
        cancel: Cancellation<'_>,
    ) -> MatchResult {
        let (names, exports) = (BTreeMap::new(), BTreeMap::new());
        let base = Side {
            sha256: "base",
            fingerprints: left,
            names: &names,
            exports: &exports,
        };
        let comparison = Side {
            sha256: "comparison",
            fingerprints: right,
            names: &names,
            exports: &exports,
        };
        match_programs(
            &base,
            &comparison,
            &MatchOptions::default(),
            &budgets,
            cancel,
        )
    }

    fn named(items: &[(u32, &str)]) -> BTreeMap<u32, String> {
        items
            .iter()
            .map(|&(rva, name)| (rva, name.into()))
            .collect()
    }

    fn exported(items: &[(u32, &[&str])]) -> BTreeMap<u32, Vec<String>> {
        items
            .iter()
            .map(|&(rva, names)| (rva, features(names)))
            .collect()
    }

    #[test]
    fn exact_matches_and_overlap_count_repeated_features() {
        let source = index(vec![fp(0x1000)]);
        let exact = match_indexes(&source, &index(vec![fp(0x3000)]));
        let [pair] = exact.pairs.as_slice() else {
            panic!("expected one exact pair")
        };
        assert_eq!(pair.status, Status::Unchanged);
        assert_eq!(pair.stage, Stage::Anchor(Anchor::IrCfg));
        assert_eq!(pair.confidence, Confidence::Exact);
        assert_eq!(pair.similarity, Some(1.0));
        assert!(pair.moved);
        assert_eq!(exact.program_similarity, Some(1.0));
        assert!(pair.evidence.contains(&SignalEvidence::Overlap {
            family: Family::Ir,
            shared: 6,
            total: 6,
            weight: IR_WEIGHT,
            exact_hash: true,
        }));

        let edited = match_indexes(
            &source,
            &index(vec![changed(
                0x3000,
                "different",
                &["a", "b", "c", "d", "e"],
            )]),
        );
        let [pair] = edited.pairs.as_slice() else {
            panic!("expected one fuzzy pair")
        };
        assert_eq!(pair.status, Status::Modified);
        assert_eq!(pair.stage, Stage::Fuzzy);
        let similarity = pair.similarity.unwrap();
        assert!(similarity > 0.80 && similarity < 1.0);
        assert!(pair.evidence.contains(&SignalEvidence::Overlap {
            family: Family::Ir,
            shared: 5,
            total: 6,
            weight: IR_WEIGHT,
            exact_hash: false,
        }));

        let reordered = match_indexes(
            &source,
            &index(vec![Fingerprint {
                ir_sha256: "order".into(),
                ..fp(0x3000)
            }]),
        );
        assert_eq!(reordered.pairs[0].similarity, Some(0.99));
    }

    #[test]
    fn ties_dissimilar_code_short_functions_and_unknown_schemes_do_not_pair() {
        let source = index(vec![fp(1)]);
        let tie = match_indexes(&source, &index(vec![fp(2), fp(3)]));
        assert!(tie.pairs.is_empty());
        assert_eq!(tie.ambiguous[0].reason, AmbiguityReason::InsufficientLead);
        assert_eq!(
            tie.ambiguous[0]
                .candidates
                .iter()
                .map(|item| item.comparison_rva)
                .collect::<Vec<_>>(),
            [2, 3]
        );
        let reverse_tie = match_indexes(&index(vec![fp(1), fp(2)]), &index(vec![fp(3)]));
        assert!(reverse_tie.pairs.is_empty());
        assert_eq!(reverse_tie.ambiguous.len(), 2);

        let dissimilar = match_indexes(&source, &index(vec![changed(2, "changed", &["q"])]));
        assert!(dissimilar.pairs.is_empty());
        assert!(dissimilar.ambiguous.is_empty());
        let small = match_indexes(
            &source,
            &index(vec![Fingerprint {
                operations: 1,
                ..fp(2)
            }]),
        );
        assert!(small.pairs.is_empty());
        assert_eq!(small.pairs_scored, 0);

        let unknown = match_indexes(
            &source,
            &Index {
                schema_version: 2,
                ..index(vec![fp(2)])
            },
        );
        assert!(unknown.pairs.is_empty());
        assert!(!unknown.complete);
        assert_eq!(
            unknown.stopped_by,
            [Stop::FingerprintSchema {
                base: 1,
                comparison: 2
            }]
        );
    }

    #[test]
    fn occurrence_ties_are_ordered_and_suppress_name_offers() {
        let budgets = MatchBudgets::default();
        let query = fp(1);
        let tie = find_occurrences(&query, &index(vec![fp(3), fp(2)]), &budgets, NEVER);
        let [first, second] = tie.occurrences.as_slice() else {
            panic!("expected both candidates")
        };
        assert_eq!((first.comparison_rva, second.comparison_rva), (2, 3));
        assert_eq!(first.score, 1.0);
        assert!(!first.may_suggest_name && !second.may_suggest_name);

        let clear = find_occurrences(
            &query,
            &index(vec![changed(4, "changed", &["x"]), fp(8)]),
            &budgets,
            NEVER,
        );
        let [best] = clear.occurrences.as_slice() else {
            panic!("expected the distinct best candidate")
        };
        assert_eq!(best.comparison_rva, 8);
        assert!(best.may_suggest_name);
    }

    #[test]
    fn same_snapshot_identity_beats_renamed_and_conflicting_labels() {
        let left = Index {
            skipped: vec![Omission {
                rva: 0x3000,
                reason: OmissionReason::UnmappedEntry,
            }],
            ..index(Vec::new())
        };
        let right = left.clone();
        let base = Side {
            sha256: "same",
            fingerprints: &left,
            names: &named(&[(0, "invalid"), (0x1000, "old"), (0x2000, "other")]),
            exports: &BTreeMap::new(),
        };
        let comparison = Side {
            sha256: "same",
            fingerprints: &right,
            names: &named(&[(0, "invalid"), (0x1000, "new"), (0x2000, "old")]),
            exports: &BTreeMap::new(),
        };
        let result = match_programs(
            &base,
            &comparison,
            &MatchOptions::default(),
            &MatchBudgets::default(),
            NEVER,
        );
        let selected: Vec<_> = result
            .pairs
            .iter()
            .map(|pair| (pair.base_rva, pair.comparison_rva, pair.stage))
            .collect();
        assert_eq!(
            selected,
            [
                (0x1000, 0x1000, Stage::Identity),
                (0x2000, 0x2000, Stage::Identity)
            ]
        );
        assert!(
            result.pairs.iter().all(
                |pair| pair.status == Status::Unchanged && pair.confidence == Confidence::Exact
            )
        );
    }

    #[test]
    fn moved_functions_keep_unique_export_and_name_evidence() {
        let empty = index(Vec::new());
        let base = Side {
            sha256: "first",
            fingerprints: &empty,
            names: &named(&[(0x1000, "entry")]),
            exports: &exported(&[(0x1000, &["Exported", "Exported"])]),
        };
        let comparison = Side {
            sha256: "second",
            fingerprints: &empty,
            names: &named(&[(0x3000, "entry")]),
            exports: &exported(&[(0x3000, &["Exported"])]),
        };
        let budgets = MatchBudgets::default();
        let result = match_programs(
            &base,
            &comparison,
            &MatchOptions::default(),
            &budgets,
            NEVER,
        );
        let [pair] = result.pairs.as_slice() else {
            panic!("expected name and export to agree")
        };
        assert_eq!(pair.comparison_rva, 0x3000);
        assert_eq!(pair.stage, Stage::Anchor(Anchor::Export));
        assert_eq!(pair.status, Status::Uncompared);
        assert!(pair.inputs_partial);
        assert_eq!(
            pair.evidence,
            [
                SignalEvidence::Export {
                    label: "Exported".into()
                },
                SignalEvidence::Name {
                    label: "entry".into()
                }
            ]
        );
        let structural = match_programs(
            &base,
            &comparison,
            &MatchOptions {
                anchors: Anchors::StructuralOnly,
            },
            &budgets,
            NEVER,
        );
        assert!(structural.pairs.is_empty());
    }

    #[test]
    fn competing_and_duplicate_identities_stay_unmatched() {
        let empty = index(Vec::new());
        let base = Side {
            sha256: "first",
            fingerprints: &empty,
            names: &named(&[
                (0x1000, "analyst"),
                (0x2000, "duplicate"),
                (0x3000, "duplicate"),
                (0x4000, "only_first"),
            ]),
            exports: &exported(&[(0x1000, &["Exported"])]),
        };
        let comparison = Side {
            sha256: "second",
            fingerprints: &empty,
            names: &named(&[
                (0x2000, "analyst"),
                (0x3000, "duplicate"),
                (0x4000, "only_second"),
            ]),
            exports: &exported(&[(0x5000, &["Exported"])]),
        };
        let result = match_programs(
            &base,
            &comparison,
            &MatchOptions::default(),
            &MatchBudgets::default(),
            NEVER,
        );
        assert!(result.pairs.is_empty());
        assert_eq!(result.removed, [0x1000, 0x2000, 0x3000, 0x4000]);
        assert_eq!(result.added, [0x2000, 0x3000, 0x4000, 0x5000]);
        assert_eq!(result.ambiguous.len(), 1);
        let ambiguity = &result.ambiguous[0];
        assert_eq!(ambiguity.reason, AmbiguityReason::CompetingAnchors);
        assert_eq!(
            ambiguity
                .candidates
                .iter()
                .map(|item| item.comparison_rva)
                .collect::<Vec<_>>(),
            [0x2000, 0x5000]
        );
    }

    #[test]
    fn shuffled_inputs_produce_identical_report_bytes() {
        let mut source = index(vec![
            fp(1),
            changed(2, "base", &["a", "a", "b", "c", "d", "e"]),
            fp(3),
        ]);
        source.skipped = vec![
            Omission {
                rva: 5,
                reason: OmissionReason::PartialTraversal,
            },
            Omission {
                rva: 4,
                reason: OmissionReason::UnsupportedEffects,
            },
        ];
        let mut comparison = index(vec![
            fp(8),
            changed(7, "changed", &["a", "b", "c", "d", "e"]),
            fp(6),
        ]);
        let expected = serde_json::to_vec(&match_indexes(&source, &comparison)).unwrap();
        source.fingerprints.reverse();
        source.skipped.reverse();
        comparison.fingerprints.rotate_left(1);
        let actual = serde_json::to_vec(&match_indexes(&source, &comparison)).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn pair_budget_preserves_anchors_and_withholds_fuzzy_decisions() {
        let left = index(vec![
            fp(1),
            changed(2, "left", &["a", "a", "b", "c", "d", "e"]),
        ]);
        let right = index(vec![
            fp(3),
            changed(4, "close", &["a", "b", "c", "d", "e"]),
            changed(5, "far", &["q"]),
        ]);
        let limited =
            match_indexes_with_budget(&left, &right, MatchBudgets { max_pairs: 1 }, NEVER);
        assert!(!limited.complete);
        assert_eq!(limited.pairs_scored, 1);
        assert_eq!(limited.stopped_by, [Stop::Pairs { limit: 1, at: 1 }]);
        assert_eq!(limited.pairs.len(), 1);
        assert_eq!(limited.pairs[0].stage, Stage::Anchor(Anchor::IrCfg));
        assert!(limited.added.is_empty() && limited.removed.is_empty());

        let exact_budget =
            match_indexes_with_budget(&left, &right, MatchBudgets { max_pairs: 2 }, NEVER);
        assert!(exact_budget.complete);
        assert_eq!(exact_budget.pairs_scored, 2);
        assert_eq!(exact_budget.pairs[1].stage, Stage::Fuzzy);

        let query = fp(1);
        let occurrence = find_occurrences(&query, &right, &MatchBudgets { max_pairs: 1 }, NEVER);
        assert!(!occurrence.complete);
        assert_eq!(occurrence.occurrences.len(), 1);
        assert!(!occurrence.occurrences[0].may_suggest_name);
    }

    #[test]
    fn cancellation_during_scoring_withholds_partial_rankings() {
        let left = index(vec![changed(1, "left", &["a", "b", "c", "d", "e"])]);
        let right = index(vec![fp(2), fp(3)]);
        let checks = std::cell::Cell::new(0);
        let interrupted = || {
            checks.set(checks.get() + 1);
            checks.get() >= 3
        };
        let result = match_indexes_with_budget(
            &left,
            &right,
            MatchBudgets::default(),
            Cancellation::new(&interrupted),
        );
        assert!(!result.complete);
        assert_eq!(result.stopped_by, [Stop::Cancelled { at: 1 }]);
        assert!(result.pairs.is_empty() && result.ambiguous.is_empty());
    }

    #[test]
    fn conflicting_fingerprints_for_one_rva_are_unavailable() {
        let left = index(vec![fp(1), changed(1, "conflict", &["x"])]);
        let right = index(vec![fp(2)]);
        let report = match_indexes(&left, &right);
        assert_eq!(report.coverage.base.conflicting_fingerprints, [1]);
        assert_eq!(report.coverage.base.missing_fingerprints, 1);
        assert!(report.pairs.is_empty());
        assert_eq!(report.program_similarity, None);
    }
}
