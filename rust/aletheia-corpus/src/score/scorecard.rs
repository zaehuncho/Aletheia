//! The scorecard, format `aletheia.scorecard` v1 (design section 5): every
//! frozen row with its one outcome, and the counts per input optimization
//! level, variant, family, and family by level. Coverage is validated rows
//! over all frozen rows; the 80% bar applies to each input optimization
//! level on its own (Codex decision D3), and pooled coverage is published
//! too. Percentages are truncated, never rounded up, so a published figure
//! never overstates.
//!
//! The document holds no time, path, or host-dependent value, so two
//! scorer runs over the same tree give the same bytes ([`Scorecard::to_bytes`]).
//!
//! The supplemental "with matching PDB" scorecard ([`build_supplemental`],
//! format [`SUPPLEMENTAL_FORMAT`]) has the same shape with its own format
//! name and a [`MatchingPdb`] section: the verified PDB identity of every
//! variant and the denominator at each level. Its counts are its own and
//! are never pooled with the headline's (its `pooled` coverage pools its own
//! two levels only).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::outcome::{Level, RowOutcome};
use crate::manifest::Family;

pub const SCORECARD_FORMAT: &str = "aletheia.scorecard";
pub const SCORECARD_VERSION: u32 = 1;
/// The supplemental scorecard's format: stages 1 to 7 with each frozen
/// variant's matching PDB passed to the decompiler.
pub const SUPPLEMENTAL_FORMAT: &str = "aletheia.scorecard.matching_pdb";

/// The matching PDB of one frozen variant, as verified before use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdbIdentity {
    pub variant: String,
    /// The CodeView GUID (hex, file byte order) the DLL and the PDB share.
    pub guid: String,
    pub age: u32,
    /// SHA-256 of the PDB bytes passed to the decompiler.
    pub sha256: String,
    pub bytes: u64,
    /// SHA-256 of the truth the WP5 extractor gives from the frozen DLL,
    /// this PDB, and the frozen MAP: the frozen truth's.
    pub truth_sha256: String,
}

/// The supplemental scorecard's own section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchingPdb {
    pub label: String,
    /// Rows per input level (every frozen row counts).
    pub denominators: BTreeMap<Level, u32>,
    pub pdbs: Vec<PdbIdentity>,
}
/// The Tier 1 bar for ordinary code (22-engine-stages section 6.3).
pub const BAR_PERCENT: u64 = 80;

/// One scored `(identity, variant)` row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScoredRow {
    pub variant: String,
    pub program: String,
    pub export: String,
    pub family: Option<Family>,
    /// The optimization level of the scored (input) binary.
    pub input_level: Level,
    pub rva: u64,
    /// The identity's frozen case count.
    pub planned_cases: u32,
    #[serde(flatten)]
    pub outcome: RowOutcome,
    /// For a validated row: "tested on N inputs (recompiled at /Od and /O2)".
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tested_on: Option<String>,
    /// SHA-256 of the emitted C, when the row reached C.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_sha256: Option<String>,
    /// The non-identity callees whose C the row's candidate held when it
    /// ran (round 6, the supplemental scorecard only): never rows
    /// themselves.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_callees: Vec<LocalCallee>,
}

/// A non-identity callee a row ran with (round 6): its RVA, its PDB name,
/// the chunks that bounded its C ([`crate::identity::local_procedure`]),
/// and the SHA-256 of that C.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalCallee {
    pub rva: u64,
    pub name: String,
    pub chunks: Vec<crate::truth::Range>,
    pub c_sha256: String,
}

/// Counts of one group of rows.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub rows: u32,
    pub validated: u32,
    /// By outcome kind (`validated`, `evidence_fallback`, ...).
    pub kinds: BTreeMap<String, u32>,
    /// By outcome with its typed reason ([`RowOutcome::label`]).
    pub outcomes: BTreeMap<String, u32>,
}

impl Counts {
    fn add(&mut self, row: &ScoredRow) {
        self.rows += 1;
        if row.outcome.is_validated() {
            self.validated += 1;
        }
        *self.kinds.entry(row.outcome.kind().to_owned()).or_insert(0) += 1;
        *self.outcomes.entry(row.outcome.label()).or_insert(0) += 1;
    }
}

/// Validated over all rows of a scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub validated: u32,
    pub rows: u32,
    /// Truncated to two decimals.
    pub percent: String,
    pub meets_bar: bool,
    /// "X of Y functions validated C, tested on N_min to N_max inputs
    /// (median M)".
    pub line: String,
}

/// The corpus coverage: per input level (the bar) and pooled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoverageSet {
    pub od: Coverage,
    pub o2: Coverage,
    pub pooled: Coverage,
    pub bar_percent: u64,
    pub bar_applies_to: String,
    /// Both levels meet the bar.
    pub bar_met: bool,
}

/// A candidate DLL built for one variant at one recompile level.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateBuild {
    pub variant: String,
    pub level: Level,
    pub functions: u32,
    /// Non-identity callees linked in (round 6; never exported, never rows).
    #[serde(default)]
    pub local_callees: u32,
    pub dll_sha256: Option<String>,
}

/// The inputs of the run that the scorecard names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub corpus: String,
    pub producer: String,
    pub scorer_version: u32,
    pub manifest_sha256: String,
    pub freeze_sha256: String,
    /// `corpus`: the frozen toolchain id; `recompile`: the toolchain the
    /// emitted C was built with (the scorer refuses any other).
    pub toolchain_ids: BTreeMap<String, String>,
    /// The oracle harness of every executed record (runner version, child
    /// SHA-256, `VCRUNTIME140.dll` digests).
    pub harness: BTreeMap<String, Vec<String>>,
    /// The decompiler source the run scored ([`super::decompiler_identity`]).
    pub decompiler: DecompilerIdentity,
    /// Every source set the scorer binary was built from
    /// ([`super::source_set::SETS`]: the decompiler, the scorer crate, the
    /// MSVC helper, the oracle child, `Cargo.lock`, the workspace
    /// `Cargo.toml`, and `rust-toolchain.toml`), equal at build time
    /// ([`super::BUILD_IDENTITY`]), when the run started, and when it ended.
    pub sources: Vec<SourceDigest>,
    /// What was compiled into the scorer binary
    /// ([`super::provenance::verify_binary`]): its PDB binding, the checked
    /// file checksums, and the dep-info file set with its digest, equal
    /// when the run started and when it ended.
    pub provenance: super::provenance::Provenance,
    /// The git tree of exactly the scored sources ([`super::tree::pin`]),
    /// the same when the run started and when it ended.
    pub tree: super::tree::TreePin,
    pub function_timeout_seconds: u64,
    pub instruction_count: u32,
    /// The macro names of the emitted C's translation unit (round 7): the
    /// prelude's under `cl /E /d1PP` and the `/D` flags'; the C may use
    /// none of them (`c_invalid{construct:macro_name}`).
    #[serde(default)]
    pub prelude_macros: Vec<String>,
    /// The two arena base lists every row runs at (round 7): native and
    /// candidate at the recorded list, then both at the second base.
    #[serde(default)]
    pub arena_bases: ArenaBases,
}

/// [`Header::arena_bases`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArenaBases {
    /// The recorded base list (the native run takes the first free one and
    /// the candidate must get the same index).
    pub first: Vec<String>,
    /// The extra bases every row also runs at (round 8): the second (bits
    /// 16 to 42 non-zero, bit 31 set) and its complement in bits 23 to 46,
    /// both 64 KiB aligned.
    pub extra: Vec<String>,
}

/// The decompiler source a run scored: `HEAD` and the SHA-256 over every
/// tracked and untracked (not ignored) file under `source`. A scorecard is
/// reproduced only by a scorer built from the same identity.
///
/// `head` names the checkout's last commit only: the scored work tree may
/// differ from it (`dirty`). The reproducible identity of the scored
/// sources is the tree pin ([`Header::tree`]), which `git archive` gives
/// back byte for byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecompilerIdentity {
    pub head: String,
    /// Whether the scored `source` differs from `head`'s: its object in the
    /// tree pin is not `head:<source>` (round 6, review Low).
    #[serde(default)]
    pub dirty: bool,
    /// What reproduces the scored sources: always
    /// [`REPRODUCIBLE_IDENTITY`].
    #[serde(default)]
    pub reproducible: String,
    pub source: String,
    pub files: u32,
    pub source_sha256: String,
}

/// [`DecompilerIdentity::reproducible`]: the tree pin, not `head`, names
/// the scored sources exactly.
pub const REPRODUCIBLE_IDENTITY: &str =
    "tree (the pinned git tree of exactly the scored sources); head names the last commit only";

/// One source set of [`Header::sources`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceDigest {
    pub path: String,
    pub files: u32,
    pub sha256: String,
}

/// `aletheia.scorecard` v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Scorecard {
    pub format: String,
    pub version: u32,
    #[serde(flatten)]
    pub header: Header,
    pub coverage: CoverageSet,
    pub totals: Counts,
    pub by_level: BTreeMap<Level, Counts>,
    pub by_variant: BTreeMap<String, Counts>,
    pub by_family: BTreeMap<String, Counts>,
    pub by_family_level: BTreeMap<String, BTreeMap<Level, Counts>>,
    pub candidates: Vec<CandidateBuild>,
    /// Only in the supplemental scorecard ([`SUPPLEMENTAL_FORMAT`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matching_pdb: Option<MatchingPdb>,
    pub rows: Vec<ScoredRow>,
}

impl Scorecard {
    /// Pretty JSON with a final newline.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = serde_json::to_vec_pretty(self).expect("a scorecard always serializes");
        bytes.push(b'\n');
        bytes
    }
}

fn family_name(family: Option<Family>) -> String {
    family
        .and_then(|family| serde_json::to_value(family).ok())
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unlabelled".to_owned())
}

/// `validated / rows` as a percentage truncated to two decimals.
pub fn percent(validated: u32, rows: u32) -> String {
    if rows == 0 {
        return "0.00".to_owned();
    }
    let hundredths = u64::from(validated) * 10_000 / u64::from(rows);
    format!("{}.{:02}", hundredths / 100, hundredths % 100)
}

/// The corpus line over `rows`.
pub fn corpus_line(rows: &[&ScoredRow]) -> String {
    let mut tested: Vec<u32> = rows
        .iter()
        .filter_map(|row| match row.outcome {
            RowOutcome::Validated { cases } => Some(cases),
            _ => None,
        })
        .collect();
    tested.sort_unstable();
    let total = rows.len();
    match (tested.first(), tested.last()) {
        (Some(min), Some(max)) => {
            let middle = tested.len() / 2;
            let median = if tested.len() % 2 == 1 {
                tested[middle].to_string()
            } else {
                let sum = u64::from(tested[middle - 1]) + u64::from(tested[middle]);
                if sum % 2 == 0 {
                    (sum / 2).to_string()
                } else {
                    format!("{}.5", sum / 2)
                }
            };
            format!(
                "{} of {total} functions validated C, tested on {min} to {max} inputs (median {median})",
                tested.len()
            )
        }
        _ => format!("0 of {total} functions validated C (no validated function, so no inputs)"),
    }
}

fn coverage(rows: &[&ScoredRow]) -> Coverage {
    let total = rows.len() as u32;
    let validated = rows.iter().filter(|row| row.outcome.is_validated()).count() as u32;
    Coverage {
        validated,
        rows: total,
        percent: percent(validated, total),
        meets_bar: total > 0 && u64::from(validated) * 100 >= BAR_PERCENT * u64::from(total),
        line: corpus_line(rows),
    }
}

/// Builds the scorecard. `rows` are in frozen order.
pub fn build(header: Header, rows: Vec<ScoredRow>, candidates: Vec<CandidateBuild>) -> Scorecard {
    let mut totals = Counts::default();
    let mut by_level: BTreeMap<Level, Counts> = BTreeMap::new();
    let mut by_variant: BTreeMap<String, Counts> = BTreeMap::new();
    let mut by_family: BTreeMap<String, Counts> = BTreeMap::new();
    let mut by_family_level: BTreeMap<String, BTreeMap<Level, Counts>> = BTreeMap::new();
    for row in &rows {
        totals.add(row);
        by_level.entry(row.input_level).or_default().add(row);
        by_variant.entry(row.variant.clone()).or_default().add(row);
        let family = family_name(row.family);
        by_family.entry(family.clone()).or_default().add(row);
        by_family_level
            .entry(family)
            .or_default()
            .entry(row.input_level)
            .or_default()
            .add(row);
    }
    let of_level = |level: Level| -> Vec<&ScoredRow> {
        rows.iter().filter(|row| row.input_level == level).collect()
    };
    let od = coverage(&of_level(Level::Od));
    let o2 = coverage(&of_level(Level::O2));
    let pooled = coverage(&rows.iter().collect::<Vec<_>>());
    let bar_met = od.meets_bar && o2.meets_bar;
    Scorecard {
        format: SCORECARD_FORMAT.to_owned(),
        version: SCORECARD_VERSION,
        header,
        coverage: CoverageSet {
            od,
            o2,
            pooled,
            bar_percent: BAR_PERCENT,
            bar_applies_to: "each input optimization level on its own (Codex decision D3); pooled is informational".to_owned(),
            bar_met,
        },
        totals,
        by_level,
        by_variant,
        by_family,
        by_family_level,
        candidates,
        matching_pdb: None,
        rows,
    }
}

/// The words every supplemental coverage line carries after "validated C"
/// (round 6, review Low), so a line quoted alone still says it is not the
/// headline.
pub const SUPPLEMENTAL_LINE: &str = "with matching PDB";

/// Builds the supplemental "with matching PDB" scorecard: the same counts
/// over its own rows, its own format name, the PDB identities, and coverage
/// lines that say "validated C with matching PDB".
pub fn build_supplemental(
    header: Header,
    pdbs: Vec<PdbIdentity>,
    rows: Vec<ScoredRow>,
    candidates: Vec<CandidateBuild>,
) -> Scorecard {
    let mut card = build(header, rows, candidates);
    card.format = SUPPLEMENTAL_FORMAT.to_owned();
    card.coverage.bar_applies_to = "supplemental: stages 1 to 7 with each frozen variant's matching PDB; never pooled with the headline (which has no PDB); pooled here pools this scorecard's two levels only".to_owned();
    for coverage in [
        &mut card.coverage.od,
        &mut card.coverage.o2,
        &mut card.coverage.pooled,
    ] {
        coverage.line = coverage.line.replacen(
            " validated C",
            &format!(" validated C {SUPPLEMENTAL_LINE}"),
            1,
        );
    }
    let denominators = [Level::Od, Level::O2]
        .into_iter()
        .map(|level| {
            (
                level,
                card.rows
                    .iter()
                    .filter(|row| row.input_level == level)
                    .count() as u32,
            )
        })
        .collect();
    card.matching_pdb = Some(MatchingPdb {
        label: "with matching PDB (supplemental; the headline scorecard has no PDB)".to_owned(),
        denominators,
        pdbs,
    });
    card
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(variant: &str, export: &str, level: Level, outcome: RowOutcome) -> ScoredRow {
        ScoredRow {
            variant: variant.to_owned(),
            program: variant.split('@').next().unwrap().to_owned(),
            export: export.to_owned(),
            family: Some(Family::Ctype),
            input_level: level,
            rva: 0x1000,
            planned_cases: match outcome {
                RowOutcome::Validated { cases } => cases,
                _ => 7,
            },
            outcome,
            tested_on: None,
            c_sha256: None,
            local_callees: Vec::new(),
        }
    }

    fn header() -> Header {
        Header {
            corpus: "ordinary-v1".to_owned(),
            producer: "aletheia".to_owned(),
            scorer_version: 1,
            manifest_sha256: "m".to_owned(),
            freeze_sha256: "f".to_owned(),
            toolchain_ids: [("corpus".to_owned(), "t".to_owned())].into(),
            harness: BTreeMap::new(),
            decompiler: DecompilerIdentity {
                head: "h".to_owned(),
                dirty: false,
                reproducible: REPRODUCIBLE_IDENTITY.to_owned(),
                source: "rust/aletheia-core".to_owned(),
                files: 1,
                source_sha256: "s".to_owned(),
            },
            sources: vec![SourceDigest {
                path: "rust/aletheia-core".to_owned(),
                files: 1,
                sha256: "s".to_owned(),
            }],
            provenance: super::super::provenance::Provenance {
                binary: "score-0.exe".to_owned(),
                pdb: "00:1".to_owned(),
                checked_checksums: 1,
                stale_checksums: 0,
                dependency_checksums: 1,
                toolchain_checksums: 1,
                vendored_checksums: 0,
                registry_checksums: 0,
                modules: BTreeMap::new(),
                linker_files: 0,
                no_code: Vec::new(),
                unverified_registry: Vec::new(),
                dep_info: Vec::new(),
                dep_info_sha256: "d".to_owned(),
            },
            tree: super::super::tree::TreePin {
                tree: "t".repeat(40),
                files: 1,
                paths: Vec::new(),
            },
            function_timeout_seconds: 30,
            instruction_count: 10_000,
            prelude_macros: vec!["ALETHEIA_RT_LEVEL".to_owned(), "NDEBUG".to_owned()],
            arena_bases: ArenaBases::default(),
        }
    }

    /// Four /Od rows (3 validated) and five /O2 rows (4 validated): /Od is
    /// 75% (below the bar), /O2 80% (at the bar), pooled 7/9.
    fn sample() -> Vec<ScoredRow> {
        let mut rows = Vec::new();
        for (index, cases) in [10, 30, 20].into_iter().enumerate() {
            rows.push(row(
                "p@msvc-od-ord",
                &format!("v{index}"),
                Level::Od,
                RowOutcome::Validated { cases },
            ));
        }
        rows.push(row(
            "p@msvc-od-ord",
            "fallback",
            Level::Od,
            RowOutcome::EvidenceFallback {
                refusal: "partial_frame".to_owned(),
            },
        ));
        for (index, cases) in [5, 6, 7, 8].into_iter().enumerate() {
            rows.push(row(
                "p@msvc-o2-ord",
                &format!("v{index}"),
                Level::O2,
                RowOutcome::Validated { cases },
            ));
        }
        rows.push(row(
            "p@msvc-o2-ord",
            "diverges",
            Level::O2,
            RowOutcome::Diverge {
                level: Level::O2,
                field: "memory".to_owned(),
                case: "c3".to_owned(),
                detail: "arena offset 0x10".to_owned(),
            },
        ));
        rows
    }

    #[test]
    fn per_level_and_pooled_arithmetic() {
        let card = build(header(), sample(), Vec::new());
        let coverage = &card.coverage;
        assert_eq!((coverage.od.validated, coverage.od.rows), (3, 4));
        assert_eq!(coverage.od.percent, "75.00");
        assert!(!coverage.od.meets_bar);
        assert_eq!((coverage.o2.validated, coverage.o2.rows), (4, 5));
        assert_eq!(coverage.o2.percent, "80.00");
        assert!(coverage.o2.meets_bar);
        assert_eq!((coverage.pooled.validated, coverage.pooled.rows), (7, 9));
        // 77.777...: truncated, never rounded up.
        assert_eq!(coverage.pooled.percent, "77.77");
        assert!(!coverage.bar_met, "the bar applies to each level");
        assert_eq!(
            coverage.od.line,
            "3 of 4 functions validated C, tested on 10 to 30 inputs (median 20)"
        );
        assert_eq!(
            coverage.o2.line,
            "4 of 5 functions validated C, tested on 5 to 8 inputs (median 6.5)"
        );
        assert_eq!(
            coverage.pooled.line,
            "7 of 9 functions validated C, tested on 5 to 30 inputs (median 8)"
        );
        assert_eq!(card.totals.rows, 9);
        assert_eq!(card.totals.validated, 7);
        assert_eq!(card.totals.outcomes["validated"], 7);
        assert_eq!(card.totals.outcomes["evidence_fallback{partial_frame}"], 1);
        assert_eq!(card.totals.outcomes["diverge{o2,memory}"], 1);
        assert_eq!(card.totals.kinds["diverge"], 1);
        assert_eq!(card.by_level[&Level::Od].rows, 4);
        assert_eq!(card.by_level[&Level::O2].validated, 4);
        assert_eq!(card.by_variant["p@msvc-od-ord"].validated, 3);
        assert_eq!(card.by_family["ctype"].rows, 9);
        assert_eq!(card.by_family_level["ctype"][&Level::O2].rows, 5);
        // Every row is counted once in every breakdown.
        let sum = |counts: &BTreeMap<String, u32>| counts.values().sum::<u32>();
        assert_eq!(sum(&card.totals.outcomes), 9);
        assert_eq!(sum(&card.totals.kinds), 9);
        assert_eq!(
            card.by_level
                .values()
                .map(|counts| counts.rows)
                .sum::<u32>(),
            9
        );
    }

    #[test]
    fn coverage_edges() {
        assert_eq!(percent(0, 0), "0.00");
        assert_eq!(percent(1, 3), "33.33");
        assert_eq!(percent(2, 3), "66.66");
        assert_eq!(percent(235, 235), "100.00");
        // 188 of 235 is 80.0%, 187 is 79.57%.
        let rows = |validated: usize| -> Vec<ScoredRow> {
            (0..235)
                .map(|index| {
                    row(
                        "p@msvc-od-ord",
                        &format!("f{index}"),
                        Level::Od,
                        if index < validated {
                            RowOutcome::Validated { cases: 1 }
                        } else {
                            RowOutcome::Timeout
                        },
                    )
                })
                .collect()
        };
        assert!(build(header(), rows(188), Vec::new()).coverage.od.meets_bar);
        assert!(!build(header(), rows(187), Vec::new()).coverage.od.meets_bar);
        let empty = build(header(), Vec::new(), Vec::new());
        assert!(!empty.coverage.od.meets_bar);
        assert_eq!(
            empty.coverage.pooled.line,
            "0 of 0 functions validated C (no validated function, so no inputs)"
        );
    }

    #[test]
    fn the_scorecard_bytes_are_deterministic_and_round_trip() {
        let first = build(header(), sample(), Vec::new());
        let second = build(header(), sample(), Vec::new());
        assert_eq!(first.to_bytes(), second.to_bytes());
        let parsed: Scorecard = serde_json::from_slice(&first.to_bytes()).unwrap();
        assert_eq!(parsed, first);
        assert_eq!(parsed.format, SCORECARD_FORMAT);
        assert_eq!(parsed.version, SCORECARD_VERSION);
        let text = String::from_utf8(first.to_bytes()).unwrap();
        assert!(text.ends_with("}\n"));
        assert!(text.contains("\"manifest_sha256\": \"m\""));
        assert!(text.contains("\"toolchain_ids\""));
        assert!(text.contains("\"freeze_sha256\": \"f\""));
        assert!(!text.contains("matching_pdb"));
    }

    /// The supplemental scorecard: its own format and label, the PDB
    /// identities and per-level denominators, its own counts.
    #[test]
    fn the_supplemental_scorecard_is_labelled_apart() {
        let pdb = PdbIdentity {
            variant: "p@msvc-od-ord".to_owned(),
            guid: "00".repeat(16),
            age: 1,
            sha256: "a".repeat(64),
            bytes: 4096,
            truth_sha256: "b".repeat(64),
        };
        let card = build_supplemental(header(), vec![pdb.clone()], sample(), Vec::new());
        assert_eq!(card.format, SUPPLEMENTAL_FORMAT);
        assert_ne!(card.format, SCORECARD_FORMAT);
        let section = card.matching_pdb.as_ref().unwrap();
        assert_eq!(section.pdbs, [pdb]);
        assert_eq!(section.denominators[&Level::Od], 4);
        assert_eq!(section.denominators[&Level::O2], 5);
        assert_eq!(
            (card.coverage.od.validated, card.coverage.o2.validated),
            (3, 4)
        );
        assert!(
            card.coverage
                .bar_applies_to
                .contains("never pooled with the headline")
        );
        // Round 6: every coverage line says it is the PDB scorecard.
        assert_eq!(
            card.coverage.od.line,
            "3 of 4 functions validated C with matching PDB, tested on 10 to 30 inputs (median 20)"
        );
        for coverage in [&card.coverage.o2, &card.coverage.pooled] {
            assert!(
                coverage
                    .line
                    .contains("validated C with matching PDB, tested on"),
                "{}",
                coverage.line
            );
        }
        let empty = build_supplemental(header(), Vec::new(), Vec::new(), Vec::new());
        assert_eq!(
            empty.coverage.od.line,
            "0 of 0 functions validated C with matching PDB (no validated function, so no inputs)"
        );
        // The headline's lines never do.
        let headline = build(header(), sample(), Vec::new());
        assert!(!headline.coverage.od.line.contains(SUPPLEMENTAL_LINE));
        let text = String::from_utf8(card.to_bytes()).unwrap();
        assert!(text.contains("\"format\": \"aletheia.scorecard.matching_pdb\""));
        let parsed: Scorecard = serde_json::from_slice(&card.to_bytes()).unwrap();
        assert_eq!(parsed, card);
    }
}
