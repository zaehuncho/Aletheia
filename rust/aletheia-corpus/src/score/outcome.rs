//! The one outcome of each scored `(identity, variant)` row, in the order of
//! design section 5: the first stage that fails names the outcome, and a
//! row is `validated` only when every frozen case of the identity matched
//! the native record at both recompile levels.

use serde::{Deserialize, Serialize};

use super::emit::Emitted;
use crate::oracle::compare::{CaseOutcome, Field, Outcome};

/// A recompile level of the emitted C (both are required for every row).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Od,
    O2,
}

impl Level {
    pub const ALL: [Level; 2] = [Level::Od, Level::O2];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Od => "od",
            Self::O2 => "o2",
        }
    }

    /// The MSVC optimization flag.
    pub fn flag(self) -> &'static str {
        match self {
            Self::Od => "/Od",
            Self::O2 => "/O2",
        }
    }

    /// The value of the `ALETHEIA_RT_LEVEL` macro the harness defines.
    pub fn macro_value(self) -> u32 {
        match self {
            Self::Od => 0,
            Self::O2 => 2,
        }
    }

    pub fn index(self) -> usize {
        match self {
            Self::Od => 0,
            Self::O2 => 1,
        }
    }
}

/// The outcome of one row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum RowOutcome {
    /// 1. The analysis failed at `stage`.
    AnalysisError { stage: String, detail: String },
    /// 1. The analysis took longer than 30 s.
    Timeout,
    /// 2. `decompile_c_preview` returned Evidence.
    EvidenceFallback { refusal: String },
    /// 3. The C failed the AST, origin, machine identifier, construct
    ///    (`construct:<kind>`), or (last) signature check (`void` or a
    ///    narrower result over the frozen return).
    CInvalid { check: String, detail: String },
    /// 4. The C (with the harness runtime) did not build at `level`.
    RecompileError { level: Level, detail: String },
    /// 5. The oracle cannot decide the row.
    OracleUnavailable {
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        level: Option<Level>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        case: Option<String>,
    },
    /// 6. A frozen case differs from the native record at `level`.
    Diverge {
        level: Level,
        field: String,
        case: String,
        detail: String,
    },
    /// 7. Every frozen case matched at both levels.
    Validated { cases: u32 },
}

impl RowOutcome {
    /// The position in the design's outcome order (1 to 7).
    pub fn rank(&self) -> u8 {
        match self {
            Self::AnalysisError { .. } | Self::Timeout => 1,
            Self::EvidenceFallback { .. } => 2,
            Self::CInvalid { .. } => 3,
            Self::RecompileError { .. } => 4,
            Self::OracleUnavailable { .. } => 5,
            Self::Diverge { .. } => 6,
            Self::Validated { .. } => 7,
        }
    }

    /// The outcome kind (`validated`, `diverge`, ...).
    pub fn kind(&self) -> &'static str {
        match self {
            Self::AnalysisError { .. } => "analysis_error",
            Self::Timeout => "timeout",
            Self::EvidenceFallback { .. } => "evidence_fallback",
            Self::CInvalid { .. } => "c_invalid",
            Self::RecompileError { .. } => "recompile_error",
            Self::OracleUnavailable { .. } => "oracle_unavailable",
            Self::Diverge { .. } => "diverge",
            Self::Validated { .. } => "validated",
        }
    }

    /// The outcome with its typed reason, as counted in the scorecard:
    /// `analysis_error{decompile}`, `evidence_fallback{partial_frame}`,
    /// `diverge{o2,memory}`, ...
    pub fn label(&self) -> String {
        match self {
            Self::AnalysisError { stage, .. } => format!("analysis_error{{{stage}}}"),
            Self::Timeout => "timeout".to_owned(),
            Self::EvidenceFallback { refusal } => format!("evidence_fallback{{{refusal}}}"),
            Self::CInvalid { check, .. } => format!("c_invalid{{{check}}}"),
            Self::RecompileError { level, .. } => format!("recompile_error{{{}}}", level.as_str()),
            Self::OracleUnavailable { reason, .. } => format!("oracle_unavailable{{{reason}}}"),
            Self::Diverge { level, field, .. } => {
                format!("diverge{{{},{field}}}", level.as_str())
            }
            Self::Validated { .. } => "validated".to_owned(),
        }
    }

    pub fn is_validated(&self) -> bool {
        matches!(self, Self::Validated { .. })
    }
}

/// What the execution stage produced at one level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LevelRun {
    /// The level could not run at all (runner refusal, missing record).
    Unavailable { reason: String },
    /// The comparator's outcome of every case the native record holds for
    /// this identity, in plan order.
    Compared(Vec<CaseOutcome>),
}

/// Everything the scorer learned about one row, stage by stage. A stage
/// that did not run is `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowEvidence {
    /// Stages 1 to 3.
    pub emitted: Emitted,
    /// Stage 4, per [`Level::index`]: `Err` holds the build diagnostic.
    pub compile: [Option<Result<(), String>>; 2],
    /// Whether the identity has a native oracle (`oracle: true`).
    pub oracle: bool,
    /// The frozen case ids of the identity, in plan order.
    pub planned: Vec<String>,
    /// A typed reason the harness cannot run this C (an emitted hook
    /// family it does not provide), if any.
    pub harness: Option<String>,
    /// Stage 6, per [`Level::index`].
    pub runs: [Option<LevelRun>; 2],
}

/// Assigns the single outcome of a row (design section 5 order).
pub fn assign(evidence: &RowEvidence) -> RowOutcome {
    // 1 to 3.
    match &evidence.emitted {
        Emitted::AnalysisError { stage, detail } => {
            return RowOutcome::AnalysisError {
                stage: (*stage).to_owned(),
                detail: detail.clone(),
            };
        }
        Emitted::Timeout => return RowOutcome::Timeout,
        Emitted::Fallback { refusal } => {
            return RowOutcome::EvidenceFallback {
                refusal: refusal.clone(),
            };
        }
        Emitted::Invalid { kind, detail } => {
            return RowOutcome::CInvalid {
                check: kind.as_str().to_owned(),
                detail: detail.clone(),
            };
        }
        Emitted::C(_) => {}
    }
    // 4: both levels must build; /Od is reported first.
    for level in Level::ALL {
        match &evidence.compile[level.index()] {
            Some(Ok(())) => {}
            Some(Err(detail)) => {
                return RowOutcome::RecompileError {
                    level,
                    detail: detail.clone(),
                };
            }
            None => {
                return RowOutcome::RecompileError {
                    level,
                    detail: "not built".to_owned(),
                };
            }
        }
    }
    // 5: anything that keeps the oracle from deciding, at either level.
    let unavailable =
        |reason: &str, level: Option<Level>, case: Option<&str>| RowOutcome::OracleUnavailable {
            reason: reason.to_owned(),
            level,
            case: case.map(str::to_owned),
        };
    if !evidence.oracle {
        return unavailable("no_oracle", None, None);
    }
    if evidence.planned.is_empty() {
        return unavailable("no_plan", None, None);
    }
    if let Some(reason) = &evidence.harness {
        return unavailable(reason, None, None);
    }
    let mut compared: Vec<(Level, &[CaseOutcome])> = Vec::with_capacity(2);
    for level in Level::ALL {
        let cases = match &evidence.runs[level.index()] {
            None => return unavailable("not_executed", Some(level), None),
            Some(LevelRun::Unavailable { reason }) => {
                return unavailable(reason, Some(level), None);
            }
            Some(LevelRun::Compared(cases)) => cases.as_slice(),
        };
        // Exactly the frozen cases, in plan order: a missing, extra, or
        // reordered case is never silently accepted.
        for (index, planned) in evidence.planned.iter().enumerate() {
            match cases.get(index) {
                Some(item) if item.case == *planned => {}
                _ => return unavailable("missing_case", Some(level), Some(planned)),
            }
        }
        if let Some(extra) = cases.get(evidence.planned.len()) {
            return unavailable("extra_case", Some(level), Some(&extra.case));
        }
        for item in cases {
            match &item.outcome {
                Outcome::Unavailable { reason } => {
                    return unavailable(reason, Some(level), Some(&item.case));
                }
                Outcome::NotRun => {
                    return unavailable("not_run", Some(level), Some(&item.case));
                }
                Outcome::Validated | Outcome::Diverge { .. } | Outcome::Timeout => {}
            }
        }
        compared.push((level, cases));
    }
    // 6: the first differing case, /Od first.
    for (level, cases) in &compared {
        for item in *cases {
            match &item.outcome {
                Outcome::Validated => {}
                Outcome::Diverge { field, detail } => {
                    return RowOutcome::Diverge {
                        level: *level,
                        field: field_name(*field).to_owned(),
                        case: item.case.clone(),
                        detail: detail.clone(),
                    };
                }
                Outcome::Timeout => {
                    return RowOutcome::Diverge {
                        level: *level,
                        field: "timeout".to_owned(),
                        case: item.case.clone(),
                        detail: "the candidate child timed out in this case".to_owned(),
                    };
                }
                Outcome::Unavailable { .. } | Outcome::NotRun => {
                    unreachable!("checked above")
                }
            }
        }
    }
    // 7.
    let all = compared
        .iter()
        .all(|(_, cases)| cases.iter().all(|item| item.outcome == Outcome::Validated));
    if compared.len() == 2 && all {
        RowOutcome::Validated {
            cases: evidence.planned.len() as u32,
        }
    } else {
        unavailable("incomplete", None, None)
    }
}

/// The comparator field as the scorecard names it.
pub fn field_name(field: Field) -> &'static str {
    match field {
        Field::Fault => "fault",
        Field::Events => "events",
        Field::Return => "return",
        Field::Memory => "memory",
        Field::ModuleData => "module_data",
        Field::Fp => "fp",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::emit::{EmittedC, Invalid};

    fn case(id: &str, outcome: Outcome) -> CaseOutcome {
        CaseOutcome {
            export: "f".to_owned(),
            case: id.to_owned(),
            outcome,
        }
    }

    fn validated_cases() -> Vec<CaseOutcome> {
        ["c0", "c1", "c2"]
            .into_iter()
            .map(|id| case(id, Outcome::Validated))
            .collect()
    }

    /// A row that reaches C, builds at both levels, and validates every
    /// one of its three frozen cases at both levels.
    fn passing() -> RowEvidence {
        RowEvidence {
            emitted: Emitted::C(EmittedC {
                name: "func_1000".to_owned(),
                source: "uint32_t func_1000(void) {\n    return 0;\n}\n".to_owned(),
            }),
            compile: [Some(Ok(())), Some(Ok(()))],
            oracle: true,
            planned: vec!["c0".to_owned(), "c1".to_owned(), "c2".to_owned()],
            harness: None,
            runs: [
                Some(LevelRun::Compared(validated_cases())),
                Some(LevelRun::Compared(validated_cases())),
            ],
        }
    }

    fn diverging(field: Field) -> Outcome {
        Outcome::Diverge {
            field,
            detail: "arena offset 0x40".to_owned(),
        }
    }

    #[test]
    fn a_fully_matching_row_is_validated_with_its_case_count() {
        let outcome = assign(&passing());
        assert_eq!(outcome, RowOutcome::Validated { cases: 3 });
        assert_eq!(outcome.label(), "validated");
        assert_eq!(outcome.rank(), 7);
    }

    #[test]
    fn a_diverging_case_is_never_validated() {
        for level in Level::ALL {
            for field in [
                Field::Fault,
                Field::Events,
                Field::Return,
                Field::Memory,
                Field::ModuleData,
                Field::Fp,
            ] {
                let mut evidence = passing();
                let mut cases = validated_cases();
                cases[2] = case("c2", diverging(field));
                evidence.runs[level.index()] = Some(LevelRun::Compared(cases));
                let outcome = assign(&evidence);
                assert!(!outcome.is_validated(), "{level:?} {field:?}");
                assert_eq!(
                    outcome,
                    RowOutcome::Diverge {
                        level,
                        field: field_name(field).to_owned(),
                        case: "c2".to_owned(),
                        detail: "arena offset 0x40".to_owned(),
                    }
                );
            }
        }
        // A candidate timeout is a divergence too.
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases[0] = case("c0", Outcome::Timeout);
        evidence.runs[1] = Some(LevelRun::Compared(cases));
        assert_eq!(assign(&evidence).label(), "diverge{o2,timeout}");
    }

    #[test]
    fn divergence_reports_od_before_o2() {
        let mut evidence = passing();
        let mut od = validated_cases();
        od[2] = case("c2", diverging(Field::Return));
        let mut o2 = validated_cases();
        o2[0] = case("c0", diverging(Field::Memory));
        evidence.runs = [Some(LevelRun::Compared(od)), Some(LevelRun::Compared(o2))];
        assert_eq!(assign(&evidence).label(), "diverge{od,return}");
    }

    #[test]
    fn missing_extra_reordered_and_unavailable_cases_are_not_validated() {
        // A missing case.
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases.pop();
        evidence.runs[1] = Some(LevelRun::Compared(cases));
        assert_eq!(
            assign(&evidence),
            RowOutcome::OracleUnavailable {
                reason: "missing_case".to_owned(),
                level: Some(Level::O2),
                case: Some("c2".to_owned()),
            }
        );
        // An extra case.
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases.push(case("c3", Outcome::Validated));
        evidence.runs[0] = Some(LevelRun::Compared(cases));
        assert_eq!(assign(&evidence).label(), "oracle_unavailable{extra_case}");
        // Reordered.
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases.swap(0, 1);
        evidence.runs[0] = Some(LevelRun::Compared(cases));
        assert_eq!(
            assign(&evidence).label(),
            "oracle_unavailable{missing_case}"
        );
        // Not run by the candidate.
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases[1] = case("c1", Outcome::NotRun);
        evidence.runs[0] = Some(LevelRun::Compared(cases));
        assert_eq!(assign(&evidence).label(), "oracle_unavailable{not_run}");
        // A case the comparator could not decide (a native timeout, say).
        let mut evidence = passing();
        let mut cases = validated_cases();
        cases[1] = case(
            "c1",
            Outcome::Unavailable {
                reason: "timeout".to_owned(),
            },
        );
        evidence.runs[1] = Some(LevelRun::Compared(cases));
        assert_eq!(assign(&evidence).label(), "oracle_unavailable{timeout}");
        // A level that did not run at all.
        let mut evidence = passing();
        evidence.runs[1] = None;
        assert_eq!(
            assign(&evidence).label(),
            "oracle_unavailable{not_executed}"
        );
        let mut evidence = passing();
        evidence.runs[0] = Some(LevelRun::Unavailable {
            reason: "candidate_runner:image".to_owned(),
        });
        assert_eq!(
            assign(&evidence).label(),
            "oracle_unavailable{candidate_runner:image}"
        );
    }

    #[test]
    fn unavailable_at_one_level_ranks_before_a_divergence_at_the_other() {
        let mut evidence = passing();
        let mut od = validated_cases();
        od[0] = case("c0", diverging(Field::Return));
        let mut o2 = validated_cases();
        o2[2] = case(
            "c2",
            Outcome::Unavailable {
                reason: "partial_state:heap".to_owned(),
            },
        );
        evidence.runs = [Some(LevelRun::Compared(od)), Some(LevelRun::Compared(o2))];
        assert_eq!(
            assign(&evidence).label(),
            "oracle_unavailable{partial_state:heap}"
        );
    }

    #[test]
    fn earlier_stages_win_in_design_order() {
        // 1: analysis error and timeout.
        let mut evidence = passing();
        evidence.emitted = Emitted::AnalysisError {
            stage: "decompile",
            detail: "x".to_owned(),
        };
        assert_eq!(assign(&evidence).label(), "analysis_error{decompile}");
        evidence.emitted = Emitted::Timeout;
        assert_eq!(assign(&evidence).label(), "timeout");
        assert_eq!(assign(&evidence).rank(), 1);
        // 2: an Evidence fallback with its typed refusal, whatever later
        // stages hold.
        evidence.emitted = Emitted::Fallback {
            refusal: "unsupported_instruction:call".to_owned(),
        };
        assert_eq!(
            assign(&evidence).label(),
            "evidence_fallback{unsupported_instruction:call}"
        );
        // 3: invalid C, each check.
        for (kind, label) in [
            (Invalid::Ast, "c_invalid{ast}"),
            (Invalid::Origin, "c_invalid{origin}"),
            (Invalid::MachineIdentifier, "c_invalid{machine_identifier}"),
            (Invalid::Signature, "c_invalid{signature}"),
            (
                Invalid::Construct(crate::score::contract::Construct::FunctionPointer),
                "c_invalid{construct:function_pointer}",
            ),
            (
                Invalid::Construct(crate::score::contract::Construct::Include),
                "c_invalid{construct:include}",
            ),
        ] {
            evidence.emitted = Emitted::Invalid {
                kind,
                detail: "identifier ecx".to_owned(),
            };
            assert_eq!(assign(&evidence).label(), label);
        }
        // 4: a build failure at one level only; /Od is reported first.
        let mut evidence = passing();
        evidence.compile[1] = Some(Err("compile:C2065".to_owned()));
        assert_eq!(
            assign(&evidence),
            RowOutcome::RecompileError {
                level: Level::O2,
                detail: "compile:C2065".to_owned(),
            }
        );
        evidence.compile[0] = Some(Err("link:LNK2019".to_owned()));
        assert_eq!(assign(&evidence).label(), "recompile_error{od}");
        let mut evidence = passing();
        evidence.compile[0] = None;
        assert_eq!(assign(&evidence).label(), "recompile_error{od}");
        // 5: before any comparison.
        let mut evidence = passing();
        evidence.oracle = false;
        assert_eq!(assign(&evidence).label(), "oracle_unavailable{no_oracle}");
        let mut evidence = passing();
        evidence.planned.clear();
        assert_eq!(assign(&evidence).label(), "oracle_unavailable{no_plan}");
        let mut evidence = passing();
        evidence.harness = Some("image_address_value".to_owned());
        assert_eq!(
            assign(&evidence).label(),
            "oracle_unavailable{image_address_value}"
        );
        // A recompile error outranks a missing oracle.
        let mut evidence = passing();
        evidence.oracle = false;
        evidence.compile[1] = Some(Err("compile:C2143".to_owned()));
        assert_eq!(assign(&evidence).label(), "recompile_error{o2}");
    }

    #[test]
    fn ranks_follow_the_design_order() {
        let outcomes = [
            RowOutcome::Timeout,
            RowOutcome::EvidenceFallback {
                refusal: "partial_frame".to_owned(),
            },
            RowOutcome::CInvalid {
                check: "ast".to_owned(),
                detail: String::new(),
            },
            RowOutcome::RecompileError {
                level: Level::Od,
                detail: String::new(),
            },
            RowOutcome::OracleUnavailable {
                reason: "no_oracle".to_owned(),
                level: None,
                case: None,
            },
            RowOutcome::Diverge {
                level: Level::Od,
                field: "return".to_owned(),
                case: "c0".to_owned(),
                detail: String::new(),
            },
            RowOutcome::Validated { cases: 1 },
        ];
        for (index, outcome) in outcomes.iter().enumerate() {
            assert_eq!(usize::from(outcome.rank()), index + 1, "{outcome:?}");
        }
    }
}
