//! The validated-row baseline (decompiler completion map, P0.2).
//!
//! A baseline names, for one scorecard format of one frozen corpus, the
//! rows the last accepted score validated and the rows it recorded as
//! diverging. A later scorecard may gain validated rows and clear
//! divergences. The gate fails when a baseline-validated row is no longer
//! validated, or when a row diverges that the baseline did not record.
//!
//! The files hold row identities only, so they carry no time, path, or host
//! value. They live under [`BASELINE_DIR`], outside the scorer's source sets
//! and the manifest digest, so updating one changes neither the decompiler
//! identity nor the frozen corpus. A score run writes the baseline its own
//! scorecard would set next to the scorecard. Copying that file over the
//! checked-in one ratchets the gate after a gain.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use super::outcome::RowOutcome;
use super::scorecard::{SCORECARD_FORMAT, SUPPLEMENTAL_FORMAT, Scorecard, ScoredRow};

pub const BASELINE_FORMAT: &str = "aletheia.score_baseline";
pub const BASELINE_VERSION: u32 = 1;

/// The repository-relative directory of the checked-in baselines.
pub const BASELINE_DIR: &str = "test-corpus/scores";

/// The repository-relative path of the baseline that gates `scorecard`
/// (a scorecard format) on `corpus`, or `None` for an unknown format.
pub fn baseline_path(corpus: &str, scorecard: &str) -> Option<String> {
    match scorecard {
        SCORECARD_FORMAT => Some(format!("{BASELINE_DIR}/{corpus}.json")),
        SUPPLEMENTAL_FORMAT => Some(format!("{BASELINE_DIR}/{corpus}.matching-pdb.json")),
        _ => None,
    }
}

/// One row's identity: the frozen variant, the export, and its RVA.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RowKey {
    pub variant: String,
    pub export: String,
    pub rva: u64,
}

impl RowKey {
    pub fn of(row: &ScoredRow) -> Self {
        RowKey {
            variant: row.variant.clone(),
            export: row.export.clone(),
            rva: row.rva,
        }
    }
}

impl std::fmt::Display for RowKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {} {:#x}", self.variant, self.export, self.rva)
    }
}

/// The validated and diverging rows of one scorecard format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub format: String,
    pub version: u32,
    /// The scorecard format this baseline gates ([`SCORECARD_FORMAT`] or
    /// [`SUPPLEMENTAL_FORMAT`]).
    pub scorecard: String,
    pub corpus: String,
    /// The scorecard header's digest of the freeze record: a refrozen
    /// corpus needs a new baseline.
    pub freeze_sha256: String,
    pub rows: u32,
    pub validated: BTreeSet<RowKey>,
    pub diverge: BTreeSet<RowKey>,
}

/// A row whose outcome moved, with both outcome labels.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RowChange {
    #[serde(flatten)]
    pub key: RowKey,
    pub old: String,
    pub new: String,
}

/// How a scorecard's rows differ from a baseline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delta {
    /// The validated-row counts of the baseline and of the scorecard.
    pub baseline_validated: u32,
    pub validated: u32,
    /// Rows validated now and not in the baseline.
    pub gains: Vec<RowKey>,
    /// Baseline-validated rows that are no longer validated.
    pub losses: Vec<RowChange>,
    /// Diverging rows the baseline did not record.
    pub new_diverges: Vec<RowChange>,
    /// Baseline divergences that no longer diverge.
    pub cleared_diverges: Vec<RowChange>,
}

impl Delta {
    /// True when the scorecard lost a validated row or diverged anew.
    pub fn is_regression(&self) -> bool {
        !self.losses.is_empty() || !self.new_diverges.is_empty()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("a delta always serializes");
        bytes.push(b'\n');
        bytes
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BaselineError {
    /// The baseline is of another format or version, or gates another
    /// scorecard format, corpus, or freeze.
    #[error("the baseline's {field} is {baseline:?} but the scorecard's is {scorecard:?}")]
    Mismatch {
        field: &'static str,
        baseline: String,
        scorecard: String,
    },
    /// The scorecard has a different number of rows.
    #[error("the baseline has {baseline} rows but the scorecard has {scorecard}")]
    RowCount { baseline: u32, scorecard: u32 },
    /// A baseline row is missing from the scorecard.
    #[error("baseline row {0} is not in the scorecard")]
    MissingRow(RowKey),
    /// The scorecard holds the same row twice.
    #[error("scorecard row {0} appears twice")]
    DuplicateRow(RowKey),
}

impl Baseline {
    /// The baseline a scorecard would set.
    pub fn of(card: &Scorecard) -> Result<Self, BaselineError> {
        Self::from_rows(
            &card.format,
            &card.header.corpus,
            &card.header.freeze_sha256,
            &card.rows,
        )
    }

    /// Compares a scorecard with this baseline.
    pub fn check(&self, card: &Scorecard) -> Result<Delta, BaselineError> {
        self.compare(
            &card.format,
            &card.header.corpus,
            &card.header.freeze_sha256,
            &card.rows,
        )
    }

    /// The baseline that rows of the scorecard format `scorecard` would set.
    pub fn from_rows(
        scorecard: &str,
        corpus: &str,
        freeze_sha256: &str,
        rows: &[ScoredRow],
    ) -> Result<Self, BaselineError> {
        let outcomes = index(rows)?;
        let pick = |test: fn(&RowOutcome) -> bool| -> BTreeSet<RowKey> {
            outcomes
                .iter()
                .filter(|&(_, &outcome)| test(outcome))
                .map(|(key, _)| key.clone())
                .collect()
        };
        Ok(Baseline {
            format: BASELINE_FORMAT.to_owned(),
            version: BASELINE_VERSION,
            scorecard: scorecard.to_owned(),
            corpus: corpus.to_owned(),
            freeze_sha256: freeze_sha256.to_owned(),
            rows: count(rows.len()),
            validated: pick(RowOutcome::is_validated),
            diverge: pick(is_diverge),
        })
    }

    /// Compares rows of the scorecard format `scorecard` with this baseline.
    pub fn compare(
        &self,
        scorecard: &str,
        corpus: &str,
        freeze_sha256: &str,
        rows: &[ScoredRow],
    ) -> Result<Delta, BaselineError> {
        let (version, expected_version) = (self.version.to_string(), BASELINE_VERSION.to_string());
        for (field, baseline, actual) in [
            ("format", self.format.as_str(), BASELINE_FORMAT),
            ("version", version.as_str(), expected_version.as_str()),
            ("scorecard format", self.scorecard.as_str(), scorecard),
            ("corpus", self.corpus.as_str(), corpus),
            ("freeze digest", self.freeze_sha256.as_str(), freeze_sha256),
        ] {
            if baseline != actual {
                return Err(BaselineError::Mismatch {
                    field,
                    baseline: baseline.to_owned(),
                    scorecard: actual.to_owned(),
                });
            }
        }
        if self.rows != count(rows.len()) {
            return Err(BaselineError::RowCount {
                baseline: self.rows,
                scorecard: count(rows.len()),
            });
        }
        let outcomes = index(rows)?;
        if let Some(key) = self
            .validated
            .iter()
            .chain(&self.diverge)
            .find(|key| !outcomes.contains_key(*key))
        {
            return Err(BaselineError::MissingRow(key.clone()));
        }
        let change = |key: &RowKey, old: &str, outcome: &RowOutcome| RowChange {
            key: key.clone(),
            old: old.to_owned(),
            new: outcome.label(),
        };
        let mut delta = Delta {
            baseline_validated: count(self.validated.len()),
            ..Delta::default()
        };
        for (key, &outcome) in &outcomes {
            let was_validated = self.validated.contains(key);
            let was_diverge = self.diverge.contains(key);
            if outcome.is_validated() {
                delta.validated += 1;
                if !was_validated {
                    delta.gains.push(key.clone());
                }
            } else if was_validated {
                delta.losses.push(change(key, "validated", outcome));
            }
            if is_diverge(outcome) && !was_diverge {
                let old = if was_validated {
                    "validated"
                } else {
                    "not diverging"
                };
                delta.new_diverges.push(change(key, old, outcome));
            }
            if was_diverge && !is_diverge(outcome) {
                delta.cleared_diverges.push(change(key, "diverge", outcome));
            }
        }
        Ok(delta)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("a baseline always serializes");
        bytes.push(b'\n');
        bytes
    }
}

fn is_diverge(outcome: &RowOutcome) -> bool {
    matches!(outcome, RowOutcome::Diverge { .. })
}

fn count(len: usize) -> u32 {
    u32::try_from(len).expect("a scorecard holds fewer than 2^32 rows")
}

fn index(rows: &[ScoredRow]) -> Result<BTreeMap<RowKey, &RowOutcome>, BaselineError> {
    let mut outcomes = BTreeMap::new();
    for row in rows {
        let key = RowKey::of(row);
        if outcomes.insert(key.clone(), &row.outcome).is_some() {
            return Err(BaselineError::DuplicateRow(key));
        }
    }
    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::build::sha256_hex;
    use crate::freeze::{FreezeRecord, RECORD_PATH};
    use crate::score::outcome::Level;
    use crate::truth::Truth;

    const CORPUS: &str = "ordinary-v1";
    const FREEZE: &str = "f";

    fn row(export: &str, rva: u64, outcome: RowOutcome) -> ScoredRow {
        ScoredRow {
            variant: "ord_a@msvc-o2-ord".to_owned(),
            program: "ord_a".to_owned(),
            export: export.to_owned(),
            family: None,
            input_level: Level::O2,
            rva,
            planned_cases: 4,
            outcome,
            tested_on: None,
            c_sha256: None,
            local_callees: Vec::new(),
        }
    }

    fn validated() -> RowOutcome {
        RowOutcome::Validated { cases: 4 }
    }

    fn fallback() -> RowOutcome {
        RowOutcome::EvidenceFallback {
            refusal: "partial_frame".to_owned(),
        }
    }

    fn diverge() -> RowOutcome {
        RowOutcome::Diverge {
            level: Level::O2,
            field: "result".to_owned(),
            case: "c1".to_owned(),
            detail: "1 != 2".to_owned(),
        }
    }

    fn baseline(rows: &[ScoredRow]) -> Baseline {
        Baseline::from_rows(SCORECARD_FORMAT, CORPUS, FREEZE, rows).unwrap()
    }

    fn compare(baseline: &Baseline, rows: &[ScoredRow]) -> Result<Delta, BaselineError> {
        baseline.compare(SCORECARD_FORMAT, CORPUS, FREEZE, rows)
    }

    fn key(export: &str, rva: u64) -> RowKey {
        RowKey {
            variant: "ord_a@msvc-o2-ord".to_owned(),
            export: export.to_owned(),
            rva,
        }
    }

    #[test]
    fn a_baseline_names_validated_and_diverging_rows() {
        let rows = [
            row("a", 0x1000, validated()),
            row("b", 0x1010, fallback()),
            row("c", 0x1020, diverge()),
        ];
        let set = baseline(&rows);
        assert_eq!(set.rows, 3);
        assert_eq!(set.validated, [key("a", 0x1000)].into());
        assert_eq!(set.diverge, [key("c", 0x1020)].into());
        let delta = compare(&set, &rows).unwrap();
        assert!(!delta.is_regression());
        assert_eq!(delta.baseline_validated, 1);
        assert_eq!(delta.validated, 1);
        assert!(delta.gains.is_empty() && delta.cleared_diverges.is_empty());
    }

    #[test]
    fn gains_and_cleared_divergences_pass() {
        let set = baseline(&[
            row("a", 0x1000, validated()),
            row("b", 0x1010, fallback()),
            row("c", 0x1020, diverge()),
        ]);
        let delta = compare(
            &set,
            &[
                row("a", 0x1000, validated()),
                row("b", 0x1010, validated()),
                row("c", 0x1020, fallback()),
            ],
        )
        .unwrap();
        assert!(!delta.is_regression());
        assert_eq!(delta.gains, [key("b", 0x1010)]);
        assert_eq!(delta.validated, 2);
        assert_eq!(delta.cleared_diverges.len(), 1);
        assert_eq!(delta.cleared_diverges[0].old, "diverge");
        assert_eq!(
            delta.cleared_diverges[0].new,
            "evidence_fallback{partial_frame}"
        );
    }

    #[test]
    fn a_lost_row_or_a_new_divergence_is_a_regression() {
        let set = baseline(&[
            row("a", 0x1000, validated()),
            row("b", 0x1010, validated()),
            row("c", 0x1020, fallback()),
        ]);
        let delta = compare(
            &set,
            &[
                row("a", 0x1000, fallback()),
                row("b", 0x1010, diverge()),
                row("c", 0x1020, validated()),
            ],
        )
        .unwrap();
        assert!(delta.is_regression());
        assert_eq!(delta.gains, [key("c", 0x1020)]);
        let lost: Vec<_> = delta.losses.iter().map(|c| c.key.export.as_str()).collect();
        assert_eq!(lost, ["a", "b"]);
        assert_eq!(delta.losses[0].new, "evidence_fallback{partial_frame}");
        assert_eq!(delta.new_diverges.len(), 1);
        assert_eq!(delta.new_diverges[0].old, "validated");

        // A divergence on a row that was never validated is new too.
        let set = baseline(&[row("a", 0x1000, fallback())]);
        let delta = compare(&set, &[row("a", 0x1000, diverge())]).unwrap();
        assert!(delta.is_regression());
        assert!(delta.losses.is_empty());
        assert_eq!(delta.new_diverges[0].old, "not diverging");

        // A recorded divergence that still diverges is not.
        let set = baseline(&[row("a", 0x1000, diverge())]);
        let delta = compare(&set, &[row("a", 0x1000, diverge())]).unwrap();
        assert!(!delta.is_regression());
    }

    #[test]
    fn rows_are_keyed_by_variant_export_and_rva() {
        // The same export at another RVA is another row.
        let set = baseline(&[row("a", 0x1000, validated())]);
        assert_eq!(
            compare(&set, &[row("a", 0x2000, validated())]),
            Err(BaselineError::MissingRow(key("a", 0x1000)))
        );
        let mut other = row("a", 0x1000, validated());
        other.variant = "ord_a@msvc-od-ord".to_owned();
        assert_eq!(
            compare(&set, &[other]),
            Err(BaselineError::MissingRow(key("a", 0x1000)))
        );
    }

    #[test]
    fn a_baseline_refuses_another_card() {
        let rows = [row("a", 0x1000, validated())];
        let set = baseline(&rows);
        let mismatch = |result: Result<Delta, BaselineError>| match result {
            Err(BaselineError::Mismatch { field, .. }) => field,
            other => panic!("{other:?}"),
        };
        assert_eq!(
            mismatch(set.compare(SUPPLEMENTAL_FORMAT, CORPUS, FREEZE, &rows)),
            "scorecard format"
        );
        assert_eq!(
            mismatch(set.compare(SCORECARD_FORMAT, "other", FREEZE, &rows)),
            "corpus"
        );
        assert_eq!(
            mismatch(set.compare(SCORECARD_FORMAT, CORPUS, "g", &rows)),
            "freeze digest"
        );
        let mut old = set.clone();
        old.version = 0;
        assert_eq!(mismatch(compare(&old, &rows)), "version");
        let mut foreign = set.clone();
        foreign.format = "aletheia.scorecard".to_owned();
        assert_eq!(mismatch(compare(&foreign, &rows)), "format");
        assert_eq!(
            compare(&set, &[]),
            Err(BaselineError::RowCount {
                baseline: 1,
                scorecard: 0
            })
        );
        let twice = [row("a", 0x1000, validated()), row("a", 0x1000, fallback())];
        assert_eq!(
            Baseline::from_rows(SCORECARD_FORMAT, CORPUS, FREEZE, &twice),
            Err(BaselineError::DuplicateRow(key("a", 0x1000)))
        );
        let two = baseline(&[row("a", 0x1000, validated()), row("b", 0x1010, fallback())]);
        assert_eq!(
            compare(&two, &twice),
            Err(BaselineError::DuplicateRow(key("a", 0x1000)))
        );
    }

    #[test]
    fn a_baseline_round_trips_and_refuses_unknown_fields() {
        let set = baseline(&[row("a", 0x1000, validated()), row("c", 0x1020, diverge())]);
        let bytes = set.to_bytes();
        let parsed: Baseline = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(parsed, set);
        assert_eq!(parsed.to_bytes(), bytes);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["extra"] = serde_json::json!(1);
        assert!(serde_json::from_value::<Baseline>(value).is_err());
    }

    #[test]
    fn baseline_paths_follow_the_scorecard_format() {
        assert_eq!(
            baseline_path(CORPUS, SCORECARD_FORMAT).unwrap(),
            "test-corpus/scores/ordinary-v1.json"
        );
        assert_eq!(
            baseline_path(CORPUS, SUPPLEMENTAL_FORMAT).unwrap(),
            "test-corpus/scores/ordinary-v1.matching-pdb.json"
        );
        assert_eq!(baseline_path(CORPUS, "aletheia.other"), None);
    }

    /// The checked-in baselines parse, are in canonical form, gate their
    /// own scorecard format, and name the current freeze record. A refrozen
    /// corpus fails here until its baselines are set again from a score.
    #[test]
    fn checked_in_baselines_are_canonical_and_current() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
        let freeze = sha256_hex(&record.to_bytes());
        let mut truths = BTreeMap::new();
        for format in [SCORECARD_FORMAT, SUPPLEMENTAL_FORMAT] {
            let path = baseline_path(CORPUS, format).unwrap();
            let bytes = std::fs::read(root.join(&path)).unwrap();
            let set: Baseline = serde_json::from_slice(&bytes).unwrap();
            assert!(set.to_bytes() == bytes, "{path} is not in canonical form");
            assert_eq!(set.format, BASELINE_FORMAT, "{path}");
            assert_eq!(set.version, BASELINE_VERSION, "{path}");
            assert_eq!(set.scorecard, format, "{path}");
            assert_eq!(set.corpus, CORPUS, "{path}");
            assert_eq!(set.freeze_sha256, freeze, "{path} names another freeze");
            assert_eq!(set.rows, 470, "{path}");
            assert!(
                set.validated.is_disjoint(&set.diverge),
                "{path}: a row is both validated and diverging"
            );
            // Every key names a frozen identity: its variant's truth has a
            // function of that name at that RVA.
            for key in set.validated.iter().chain(&set.diverge) {
                let frozen = record
                    .variants
                    .iter()
                    .find(|frozen| frozen.variant.to_string() == key.variant)
                    .unwrap_or_else(|| panic!("{path}: {key} names no frozen variant"));
                let truth = truths
                    .entry(key.variant.clone())
                    .or_insert_with(|| Truth::load(root.join(&frozen.truth.path)).unwrap());
                assert!(
                    truth
                        .functions
                        .iter()
                        .any(|function| function.name == key.export && function.rva == key.rva),
                    "{path}: {key} is not a frozen identity"
                );
            }
        }
    }
}
