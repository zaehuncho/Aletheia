//! Corpus WP8: the ordinary-code scorer on the frozen corpus.
//!
//! The scorer tests are ignored by default: they need MSVC (the frozen
//! DLLs, the FP probe, and the recompiled C), a 64-bit Windows Python
//! (`ALETHEIA_PYTHON`, else `python` on `PATH`), and `ALETHEIA_CORPUS_DIR`
//! (the WP4 build cache). Outputs go to `ALETHEIA_SCORE_OUT` when it is set,
//! else to `<cache>/score`. The two compiler tests need MSVC only and run
//! by default. Without a tool a test prints `NOT RUN` (or fails under
//! `ALETHEIA_REQUIRE_TOOLCHAIN`).
//!
//! They execute only the frozen, hash-verified corpus DLLs, the in-repo FP
//! probe, and candidate DLLs built from Aletheia's emitted C or from the C
//! bodies written in this file, in the oracle child.

#[path = "../../test-support/corpus.rs"]
mod corpus_support;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_corpus::build::msvc::{self, MsvcToolchain, ORDINARY_LIBRARIES, ToolchainId};
use aletheia_corpus::freeze::{FreezeRecord, RECORD_PATH};
use aletheia_corpus::identity::image::ImageLayout;
use aletheia_corpus::manifest::{Corpus, VariantId};
use aletheia_corpus::oracle::probe::build_probe;
use aletheia_corpus::oracle::record::CaseStatus;
use aletheia_corpus::oracle::runner::{
    self, ARENA_BASES, DEFAULT_CASE_TIMEOUT, DEFAULT_LIMITS, DEFAULT_WALL, NativeSelection,
    OracleConfig, frozen_dll,
};
use aletheia_corpus::score::baseline::{self, Baseline};
use aletheia_corpus::score::contract::image_address_calls;
use aletheia_corpus::score::emit::{self, Emitted, EmittedC, Invalid};
use aletheia_corpus::score::outcome::{Level, RowOutcome};
use aletheia_corpus::score::recompile::{self, Compiler};
use aletheia_corpus::score::scorecard::{SUPPLEMENTAL_FORMAT, Scorecard, ScoredRow};
use aletheia_corpus::score::{self, ScoreConfig, ScoreEnv, provenance};
use aletheia_corpus::truth::Truth;

struct Env {
    root: PathBuf,
    corpus: Corpus,
    record: FreezeRecord,
    toolchain: MsvcToolchain,
    id: ToolchainId,
    cache: PathBuf,
    out: PathBuf,
    python: PathBuf,
}

impl Env {
    fn score_env(&self) -> ScoreEnv<'_> {
        ScoreEnv {
            corpus: &self.corpus,
            record: &self.record,
            toolchain: &self.toolchain,
            toolchain_id: &self.id,
            cache_root: &self.cache,
        }
    }

    fn config(&self, run: &str) -> ScoreConfig {
        let probe = build_probe(&self.toolchain, &self.out.join("probe")).unwrap();
        let out = self.out.join(run);
        let _ = fs::remove_dir_all(&out);
        ScoreConfig::new(self.python.clone(), probe, out)
    }
}

fn env(test: &str) -> Option<Env> {
    let found = MsvcToolchain::locate().unwrap();
    corpus_support::require_found(
        "the MSVC x64 toolchain (cl.exe, link.exe, ml64.exe) and a Windows SDK with ucrt.lib",
        found.as_ref().map(|toolchain| toolchain.cl.clone()),
    )?;
    let toolchain = found?;
    let python = std::env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus_support::require_tool("python"))?;
    let Some(cache) = msvc::cache_root_from_env().unwrap() else {
        eprintln!("NOT RUN: {test} needs ALETHEIA_CORPUS_DIR");
        return None;
    };
    let out = std::env::var_os("ALETHEIA_SCORE_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| cache.join("score"));
    fs::create_dir_all(&out).unwrap();
    let root = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    let corpus = Corpus::load(&root).unwrap();
    let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
    let id = toolchain.identify(&ORDINARY_LIBRARIES).unwrap();
    Some(Env {
        root,
        corpus,
        record,
        toolchain,
        id,
        cache,
        out,
        python,
    })
}

fn c(rva: u64, body: &str) -> Emitted {
    Emitted::C(EmittedC {
        name: format!("func_{rva:x}"),
        source: format!("uint32_t func_{rva:x}(uint32_t arg1) {{\n{body}\n}}\n"),
    })
}

/// Stages 4 to 7 on real candidates: the decompiler's own C validates; a
/// deliberately wrong body that builds diverges; a body that builds at
/// `/Od` only is a `/O2` recompile error; an image address used as a value
/// is refused; a refusal and an invalid identifier keep their outcomes.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_stages_on_real_candidates() {
    let Some(env) = env("scorer_stages_on_real_candidates") else {
        return;
    };
    let variant = "ord_musl_ctype@msvc-o2-ord";
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    let rva = |name: &str| {
        truth
            .functions
            .iter()
            .find(|function| function.name == name)
            .unwrap()
            .rva
    };
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let function = truth
        .functions
        .iter()
        .find(|function| function.name == "isdigit")
        .unwrap();
    let real = emit::emit(&snapshot, function, emit::FUNCTION_TIMEOUT);
    assert!(matches!(real, Emitted::C(_)), "{real:?}");
    let mut chosen = BTreeMap::new();
    chosen.insert("isdigit".to_owned(), real);
    // isalpha: right for 'A' only.
    chosen.insert(
        "isalpha".to_owned(),
        c(rva("isalpha"), "    return arg1 == 65u;"),
    );
    // islower: builds at /Od, not at /O2.
    chosen.insert(
        "islower".to_owned(),
        c(
            rva("islower"),
            "#if ALETHEIA_RT_LEVEL == 2\n    return arg1 +;\n#endif\n    return (arg1 | 32u) - 97u < 26u;",
        ),
    );
    // isblank: an image address used as a value.
    chosen.insert(
        "isblank".to_owned(),
        c(
            rva("isblank"),
            "    uint64_t v1 = (uint64_t)0x180001000ULL;\n    return (uint32_t)(v1 == (uint64_t)arg1);",
        ),
    );
    // isgraph (Gap A): right at /Od, `return 0` at /O2 only, so a
    // candidate of one level run at both would hide it.
    chosen.insert(
        "isgraph".to_owned(),
        c(
            rva("isgraph"),
            "#if ALETHEIA_RT_LEVEL == 2\n    return 0u;\n#endif\n    return arg1 - 33u < 94u;",
        ),
    );
    // isprint (H1): a void definition over an int return.
    chosen.insert(
        "isprint".to_owned(),
        Emitted::C(EmittedC {
            name: format!("func_{:x}", rva("isprint")),
            source: format!(
                "void func_{:x}(uint32_t arg1) {{\n    (void)arg1;\n}}\n",
                rva("isprint")
            ),
        }),
    );
    // isxdigit (H1): an 8-bit result over an int return.
    chosen.insert(
        "isxdigit".to_owned(),
        Emitted::C(EmittedC {
            name: format!("func_{:x}", rva("isxdigit")),
            source: format!(
                "uint8_t func_{:x}(uint32_t arg1) {{\n    return (uint8_t)(arg1 - 48u < 10u);\n}}\n",
                rva("isxdigit")
            ),
        }),
    );
    // iscntrl (H1, accepted): a wider uint64_t result over an int return.
    chosen.insert(
        "iscntrl".to_owned(),
        Emitted::C(EmittedC {
            name: format!("func_{:x}", rva("iscntrl")),
            source: format!(
                "uint64_t func_{:x}(uint32_t arg1) {{\n    return (uint64_t)(arg1 < 32u || arg1 == 127u);\n}}\n",
                rva("iscntrl")
            ),
        }),
    );
    chosen.insert(
        "isupper".to_owned(),
        Emitted::Fallback {
            refusal: "partial_frame".to_owned(),
        },
    );
    chosen.insert(
        "isspace".to_owned(),
        Emitted::Invalid {
            kind: Invalid::MachineIdentifier,
            detail: emit::identifier_issue(false, &["arg1", "ecx"]).unwrap(),
        },
    );
    let config = env.config("stages");
    let (rows, built) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
    let by_name: BTreeMap<&str, &ScoredRow> =
        rows.iter().map(|row| (row.export.as_str(), row)).collect();
    for row in &rows {
        println!("{} {}", row.export, row.outcome.label());
    }
    assert_eq!(rows.len(), chosen.len());
    assert_eq!(
        by_name["isdigit"].outcome,
        RowOutcome::Validated {
            cases: by_name["isdigit"].planned_cases
        }
    );
    assert_eq!(
        by_name["isdigit"].tested_on.as_deref(),
        Some(
            format!(
                "tested on {} inputs (recompiled at /Od and /O2)",
                by_name["isdigit"].planned_cases
            )
            .as_str()
        )
    );
    match &by_name["isalpha"].outcome {
        RowOutcome::Diverge { level, field, .. } => {
            assert_eq!(*level, Level::Od);
            assert_eq!(field, "return");
        }
        other => panic!("isalpha: {other:?}"),
    }
    assert_eq!(by_name["islower"].outcome.label(), "recompile_error{o2}");
    match &by_name["isgraph"].outcome {
        RowOutcome::Diverge { level, field, .. } => {
            assert_eq!((*level, field.as_str()), (Level::O2, "return"));
        }
        other => panic!("isgraph: {other:?}"),
    }
    assert_eq!(by_name["isprint"].outcome.label(), "c_invalid{signature}");
    assert_eq!(by_name["isxdigit"].outcome.label(), "c_invalid{signature}");
    assert!(
        by_name["iscntrl"].outcome.is_validated(),
        "{:?}",
        by_name["iscntrl"].outcome
    );
    assert_eq!(
        by_name["isblank"].outcome.label(),
        "oracle_unavailable{image_address_value}"
    );
    assert_eq!(
        by_name["isupper"].outcome.label(),
        "evidence_fallback{partial_frame}"
    );
    assert_eq!(
        by_name["isspace"].outcome.label(),
        "c_invalid{machine_identifier}"
    );
    // The candidate holds the five rows that built at both levels and
    // passed the signature check.
    assert!(built.iter().all(|build| build.functions == 5), "{built:?}");
    assert!(built.iter().all(|build| build.dll_sha256.is_some()));
}

/// The real scorer over all 38 frozen variants, twice: the two scorecards
/// must be byte-identical.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; scores all 470 frozen rows twice"]
fn ordinary_scorecard_twice() {
    let Some(env) = env("ordinary_scorecard_twice") else {
        return;
    };
    let mut cards: Vec<(Scorecard, Vec<u8>)> = Vec::new();
    for run in ["run1", "run2"] {
        let config = env.config(run);
        let card = score::score(&env.score_env(), &config).unwrap();
        let bytes = card.to_bytes();
        fs::write(env.out.join(format!("{run}.scorecard.json")), &bytes).unwrap();
        cards.push((card, bytes));
    }
    let (card, first) = &cards[0];
    assert!(first == &cards[1].1, "the two scorecards differ");
    assert_eq!(
        card.format,
        aletheia_corpus::score::scorecard::SCORECARD_FORMAT
    );
    assert!(card.matching_pdb.is_none(), "the headline has no PDB");
    report_card(card);
    gate_on_baseline(&env, card, "run1");
}

/// The scorecard delta gate (completion map P0.2): compares `card` with the
/// checked-in baseline of its format, writes `<run>.delta.json` and the
/// baseline `card` would set (`<run>.baseline.json`) next to the
/// scorecard, and fails on a lost validated row or a new divergence. Gains
/// pass; copying `<run>.baseline.json` over the checked-in file ratchets
/// the gate (`test-corpus/scores/README.md`).
fn gate_on_baseline(env: &Env, card: &Scorecard, run: &str) {
    let own = Baseline::of(card).unwrap();
    fs::write(env.out.join(format!("{run}.baseline.json")), own.to_bytes()).unwrap();
    // A refused baseline must not leave an earlier run's delta looking
    // current.
    let delta_path = env.out.join(format!("{run}.delta.json"));
    match fs::remove_file(&delta_path) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            panic!("{}: {error}", delta_path.display())
        }
        _ => {}
    }
    let path = baseline::baseline_path(&card.header.corpus, &card.format).unwrap();
    let bytes = fs::read(env.root.join(&path)).unwrap_or_else(|error| panic!("{path}: {error}"));
    let set: Baseline =
        serde_json::from_slice(&bytes).unwrap_or_else(|error| panic!("{path}: {error}"));
    let delta = set
        .check(card)
        .unwrap_or_else(|error| panic!("{path}: {error}"));
    fs::write(&delta_path, delta.to_bytes()).unwrap();
    println!(
        "baseline {path}: {} validated, now {}; {} gained, {} lost, {} new divergences, {} cleared",
        delta.baseline_validated,
        delta.validated,
        delta.gains.len(),
        delta.losses.len(),
        delta.new_diverges.len(),
        delta.cleared_diverges.len()
    );
    for change in &delta.losses {
        println!("  LOST {}: now {}", change.key, change.new);
    }
    for change in &delta.new_diverges {
        println!(
            "  NEW DIVERGENCE {}: was {}, now {}",
            change.key, change.old, change.new
        );
    }
    // Gains and cleared divergences both leave the checked-in file stale.
    // A cleared divergence left in it would let the row diverge again
    // unnoticed.
    if own != set {
        println!("  to ratchet the gate, copy {run}.baseline.json over {path}");
    }
    assert!(
        !delta.is_regression(),
        "{run}: {} validated rows lost and {} new divergences against {path}",
        delta.losses.len(),
        delta.new_diverges.len()
    );
}

/// The common checks and summary lines of a scorecard (headline or
/// supplemental).
fn report_card(card: &Scorecard) {
    assert_eq!(card.rows.len(), 470);
    assert_eq!(card.coverage.od.rows, 235);
    assert_eq!(card.coverage.o2.rows, 235);
    println!(
        "tree {} ({} files)",
        card.header.tree.tree, card.header.tree.files
    );
    let control = card
        .rows
        .iter()
        .find(|row| row.export == "XXH32_digest" && row.variant == "ord_xxhash@msvc-o2-ord")
        .unwrap();
    println!(
        "control XXH32_digest /O2: {}",
        serde_json::to_string(&control.outcome).unwrap()
    );
    for row in &card.rows {
        assert_eq!(row.outcome.is_validated(), row.tested_on.is_some());
        if let RowOutcome::Validated { cases } = row.outcome {
            assert_eq!(cases, row.planned_cases, "{}", row.export);
            assert!(cases > 0);
        }
    }
    let reached_c = |level: Level| {
        card.rows
            .iter()
            .filter(|row| row.input_level == level && row.outcome.rank() >= 3)
            .count()
    };
    println!(
        "rows reaching C: /Od {} /O2 {}",
        reached_c(Level::Od),
        reached_c(Level::O2)
    );
    println!(
        "od: {} ({}%)",
        card.coverage.od.line, card.coverage.od.percent
    );
    println!(
        "o2: {} ({}%)",
        card.coverage.o2.line, card.coverage.o2.percent
    );
    println!(
        "pooled: {} ({}%)",
        card.coverage.pooled.line, card.coverage.pooled.percent
    );
    for (label, count) in &card.totals.outcomes {
        println!("  {count:4} {label}");
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen CRT tail calls"]
fn win64_crt_tail_thunks_match_native() {
    let Some(env) = env("win64_crt_tail_thunks_match_native") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        for (variant, expected) in [
            (
                "ord_xxhash@msvc-o2-ord",
                ["XXH32_createState", "XXH64_createState"],
            ),
            (
                "ord_rxi_vec@msvc-o2-ord",
                ["vec_splice_", "vec_swapsplice_"],
            ),
            (
                "ord_rxi_vec@msvc-od-ord",
                ["vec_splice_", "vec_swapsplice_"],
            ),
        ] {
            let config = env.config(&format!("crt-tails-{mode}-{variant}"));
            let (rows, _) = score::score_variant_decompiled(
                &env.score_env(),
                &config,
                variant,
                matching,
                &BTreeSet::new(),
            )
            .unwrap();
            for name in expected {
                let row = rows.iter().find(|row| row.export == name).unwrap();
                println!("{mode} {variant} {name}: {:?}", row.outcome);
                assert_eq!(
                    row.outcome,
                    RowOutcome::Validated {
                        cases: row.planned_cases,
                    },
                    "{mode} {variant} {name}"
                );
            }
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen loop control"]
fn win64_scorecard_recompiles_continue() {
    let Some(env) = env("win64_scorecard_recompiles_continue") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let config = env.config(&format!("loop-continue-{mode}"));
        let (rows, _) = score::score_variant_decompiled(
            &env.score_env(),
            &config,
            "ord_gap_switch@msvc-od-ord",
            matching,
            &BTreeSet::new(),
        )
        .unwrap();
        for (export, cases) in [
            ("run_stack_machine", 56),
            ("count_char_classes", 56),
            ("parse_mode_flags", 53),
        ] {
            let row = rows.iter().find(|row| row.export == export).unwrap();
            println!("{mode} {export}: {:?}", row.outcome);
            assert_eq!(
                row.outcome,
                RowOutcome::Validated { cases },
                "{mode} {export}"
            );
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen loop control"]
fn win64_scorecard_recompiles_effectful_loop_condition() {
    let Some(env) = env("win64_scorecard_recompiles_effectful_loop_condition") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let config = env.config(&format!("scan-frame-{mode}"));
        let (rows, _) = score::score_variant_decompiled(
            &env.score_env(),
            &config,
            "ord_gap_loops@msvc-o2-ord",
            matching,
            &BTreeSet::new(),
        )
        .unwrap();
        let row = rows.iter().find(|row| row.export == "scan_frame").unwrap();
        println!("{mode} scan_frame: {:?}", row.outcome);
        assert_eq!(row.outcome, RowOutcome::Validated { cases: 49 }, "{mode}");
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen register bit tests"]
fn win64_scorecard_recompiles_register_bit_test() {
    let Some(env) = env("win64_scorecard_recompiles_register_bit_test") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let config = env.config(&format!("header-bits-{mode}"));
        let (rows, _) = score::score_variant_decompiled(
            &env.score_env(),
            &config,
            "ord_gap_records@msvc-o2-ord",
            matching,
            &BTreeSet::new(),
        )
        .unwrap();
        let row = rows
            .iter()
            .find(|row| row.export == "header_bits_check")
            .unwrap();
        println!("{mode} header_bits_check: {:?}", row.outcome);
        assert_eq!(row.outcome, RowOutcome::Validated { cases: 44 }, "{mode}");
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen integer functions"]
fn win64_scorecard_recompiles_checked_divisions_and_stack_aggregates() {
    let Some(env) = env("win64_scorecard_recompiles_checked_divisions_and_stack_aggregates") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let expected: [(&str, &[(&str, u32)]); 3] = [
            (
                "ord_gap_records@msvc-od-ord",
                &[("array_min_max", 50), ("rect_intersect", 98)],
            ),
            (
                "ord_musl_stdlib@msvc-od-ord",
                &[
                    ("musl_div", 112),
                    ("musl_ldiv", 112),
                    ("musl_lldiv", 101),
                    ("musl_imaxdiv", 101),
                ],
            ),
            (
                "ord_musl_stdlib@msvc-o2-ord",
                &[
                    ("musl_div", 112),
                    ("musl_ldiv", 112),
                    ("musl_lldiv", 101),
                    ("musl_imaxdiv", 101),
                ],
            ),
        ];
        for (variant, exports) in expected {
            let config = env.config(&format!("joined-frame-{mode}-{variant}"));
            let (rows, _) = score::score_variant_decompiled(
                &env.score_env(),
                &config,
                variant,
                matching,
                &BTreeSet::new(),
            )
            .unwrap();
            for &(export, cases) in exports {
                let row = rows.iter().find(|row| row.export == export).unwrap();
                println!("{mode} {variant} {export}: {:?}", row.outcome);
                assert_eq!(
                    row.outcome,
                    RowOutcome::Validated { cases },
                    "{mode} {variant} {export}"
                );
            }
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen vector memory functions"]
fn win64_scorecard_recompiles_packed_memory_effects() {
    let Some(env) = env("win64_scorecard_recompiles_packed_memory_effects") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let config = env.config(&format!("packed-memory-{mode}"));
        let (rows, _) = score::score_variant_decompiled(
            &env.score_env(),
            &config,
            "ord_xxhash@msvc-o2-ord",
            matching,
            &BTreeSet::new(),
        )
        .unwrap();
        for (export, cases) in [
            ("XXH32_copyState", 18),
            ("XXH64_reset", 22),
            ("XXH64_copyState", 18),
        ] {
            let row = rows.iter().find(|row| row.export == export).unwrap();
            println!("{mode} {export}: {:?}", row.outcome);
            assert_eq!(row.outcome, RowOutcome::Validated { cases }, "{mode}");
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen integer arithmetic"]
fn win64_scorecard_recompiles_local_forward_join() {
    let Some(env) = env("win64_scorecard_recompiles_local_forward_join") else {
        return;
    };
    for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
        let config = env.config(&format!("saturating-add-join-{mode}"));
        let (rows, _) = score::score_variant_decompiled(
            &env.score_env(),
            &config,
            "ord_gap_integer@msvc-od-ord",
            matching,
            &BTreeSet::new(),
        )
        .unwrap();
        let row = rows
            .iter()
            .find(|row| row.export == "saturating_add_i32")
            .unwrap();
        println!("{mode} saturating_add_i32: {:?}", row.outcome);
        assert_eq!(row.outcome, RowOutcome::Validated { cases: 112 }, "{mode}");
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen compound joins"]
fn win64_scorecard_recompiles_compound_forward_joins() {
    let Some(env) = env("win64_scorecard_recompiles_compound_forward_joins") else {
        return;
    };
    for (variant, export, cases) in [
        ("ord_gap_switch@msvc-o2-ord", "month_from_abbrev", 66),
        ("ord_musl_string@msvc-o2-ord", "musl_strncmp", 112),
        ("ord_zlib_inflate@msvc-o2-ord", "inflatePrime", 20),
    ] {
        for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
            let config = env.config(&format!("{export}-{mode}"));
            let emitted = if matching {
                pdb_c(&env, &config, variant, export)
            } else {
                let (dll, truth) = frozen_function(&env, variant, export);
                emit::emit(
                    &AnalysisSnapshot::from_bytes(dll),
                    &truth,
                    emit::FUNCTION_TIMEOUT,
                )
            };
            let chosen = BTreeMap::from([(export.to_owned(), emitted)]);
            let (rows, _) = if matching {
                score::score_rows_with_matching_pdb(
                    &env.score_env(),
                    &config,
                    variant,
                    &chosen,
                    &BTreeMap::new(),
                    None,
                )
            } else {
                score::score_rows(&env.score_env(), &config, variant, &chosen)
            }
            .unwrap();
            let row = rows.iter().find(|row| row.export == export).unwrap();
            println!("{mode} {export}: {:?}", row.outcome);
            assert_eq!(
                row.outcome,
                RowOutcome::Validated { cases },
                "{mode} {export}"
            );
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen conditional arms"]
fn win64_scorecard_recompiles_multi_region_arms() {
    let Some(env) = env("win64_scorecard_recompiles_multi_region_arms") else {
        return;
    };
    for (variant, export, expected) in [
        (
            "ord_rxi_map@msvc-o2-ord",
            "map_next_",
            RowOutcome::Validated { cases: 86 },
        ),
        (
            "ord_zlib_inflate@msvc-o2-ord",
            "inflatePrime",
            RowOutcome::Validated { cases: 20 },
        ),
        (
            "ord_gap_calls@msvc-o2-ord",
            "dispatch_sample",
            RowOutcome::Validated { cases: 87 },
        ),
        (
            "ord_gap_loops@msvc-o2-ord",
            "scan_frame",
            RowOutcome::Validated { cases: 49 },
        ),
        (
            "ord_gap_loops@msvc-od-ord",
            "parse_decimal_u32",
            RowOutcome::Validated { cases: 50 },
        ),
        (
            "ord_zlib_inflate@msvc-o2-ord",
            "crc32_combine_op",
            // This frozen case passes a zero polynomial and the native oracle times out.
            RowOutcome::OracleUnavailable {
                reason: "timeout".into(),
                level: Some(Level::Od),
                case: Some("b007".into()),
            },
        ),
    ] {
        for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
            let config = env.config(&format!("{variant}-{export}-{mode}"));
            let emitted = if matching {
                pdb_c(&env, &config, variant, export)
            } else {
                let (dll, truth) = frozen_function(&env, variant, export);
                emit::emit(
                    &AnalysisSnapshot::from_bytes(dll),
                    &truth,
                    emit::FUNCTION_TIMEOUT,
                )
            };
            let chosen = BTreeMap::from([(export.to_owned(), emitted)]);
            let (rows, _) = if matching {
                score::score_rows_with_matching_pdb(
                    &env.score_env(),
                    &config,
                    variant,
                    &chosen,
                    &BTreeMap::new(),
                    None,
                )
            } else {
                score::score_rows(&env.score_env(), &config, variant, &chosen)
            }
            .unwrap();
            let row = rows.iter().find(|row| row.export == export).unwrap();
            println!("{variant} {mode} {export}: {:?}", row.outcome);
            assert_eq!(row.outcome, expected, "{variant} {mode} {export}");
        }
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen nested exits"]
fn win64_scorecard_recompiles_nested_early_exits() {
    let Some(env) = env("win64_scorecard_recompiles_nested_early_exits") else {
        return;
    };
    let groups: &[(&str, &[(&str, u32)])] = &[
        ("ord_gap_calls@msvc-o2-ord", &[("dispatch_sample", 87)]),
        ("ord_gap_integer@msvc-od-ord", &[("checked_mul_u32", 81)]),
        ("ord_gap_loops@msvc-o2-ord", &[("scan_frame", 49)]),
        ("ord_gap_loops@msvc-od-ord", &[("parse_decimal_u32", 50)]),
        ("ord_gap_records@msvc-o2-ord", &[("list_remove_key", 42)]),
        (
            "ord_musl_ctype@msvc-od-ord",
            &[
                ("isalnum", 256),
                ("ispunct", 256),
                ("isspace", 256),
                ("isxdigit", 256),
            ],
        ),
        (
            "ord_musl_string@msvc-o2-ord",
            &[
                ("musl_memccpy", 46),
                ("musl_memcmp", 65),
                ("musl___memrchr", 98),
            ],
        ),
        ("ord_rxi_map@msvc-o2-ord", &[("map_next_", 86)]),
        ("ord_zlib_inflate@msvc-od-ord", &[("inflateSyncPoint", 11)]),
        ("ord_zlib_inflate@msvc-o2-ord", &[("crc32_combine_op", 48)]),
    ];
    for &(variant, exports) in groups {
        for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
            if !matching && variant == "ord_gap_integer@msvc-od-ord" {
                continue;
            }
            let config = env.config(&format!("{variant}-{mode}"));
            let rows = if variant == "ord_musl_ctype@msvc-od-ord" {
                // Retain the identity callees of the changed ctype functions.
                score::score_variant_decompiled(
                    &env.score_env(),
                    &config,
                    variant,
                    matching,
                    &BTreeSet::new(),
                )
                .unwrap()
                .0
            } else {
                score_nested_exit_rows(&env, &config, variant, matching, exports)
            };
            for &(export, cases) in exports {
                let row = rows.iter().find(|row| row.export == export).unwrap();
                let expected = match export {
                    "crc32_combine_op" => RowOutcome::OracleUnavailable {
                        reason: "timeout".into(),
                        level: Some(Level::Od),
                        case: Some("b007".into()),
                    },
                    "inflateSyncPoint" if !matching => RowOutcome::OracleUnavailable {
                        reason: "direct_call:not_identity".into(),
                        level: None,
                        case: None,
                    },
                    _ => RowOutcome::Validated { cases },
                };
                println!("{variant} {mode} {export}: {:?}", row.outcome);
                assert_eq!(row.outcome, expected, "{variant} {mode} {export}");
            }
        }
    }
}

fn score_nested_exit_rows(
    env: &Env,
    config: &ScoreConfig,
    variant: &str,
    matching: bool,
    exports: &[(&str, u32)],
) -> Vec<ScoredRow> {
    let mut chosen = BTreeMap::new();
    for &(export, _) in exports {
        let emitted = if matching {
            pdb_c(env, config, variant, export)
        } else {
            let (dll, truth) = frozen_function(env, variant, export);
            emit::emit(
                &AnalysisSnapshot::from_bytes(dll),
                &truth,
                emit::FUNCTION_TIMEOUT,
            )
        };
        chosen.insert(export.to_owned(), emitted);
    }
    if matching {
        score::score_rows_with_matching_pdb(
            &env.score_env(),
            config,
            variant,
            &chosen,
            &BTreeMap::new(),
            None,
        )
    } else {
        score::score_rows(&env.score_env(), config, variant, &chosen)
    }
    .unwrap()
    .0
}

/// Replay the frozen observations for each changed C output when a case
/// shares a default continuation or exits directly to its epilogue.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn win64_scorecard_recompiles_shared_switch_defaults() {
    let Some(env) = env("win64_scorecard_recompiles_shared_switch_defaults") else {
        return;
    };
    for (recipe, export, cases) in [
        ("msvc-od-ord", "month_from_abbrev", 66),
        ("msvc-o2-ord", "month_from_abbrev", 66),
        ("msvc-od-ord", "count_char_classes", 56),
    ] {
        let variant = format!("ord_gap_switch@{recipe}");
        for (matching, mode) in [(false, "default"), (true, "matching-pdb")] {
            let config = env.config(&format!("{export}-{recipe}-{mode}"));
            let emitted = if matching {
                pdb_c(&env, &config, &variant, export)
            } else {
                let (dll, truth) = frozen_function(&env, &variant, export);
                emit::emit(
                    &AnalysisSnapshot::from_bytes(dll),
                    &truth,
                    emit::FUNCTION_TIMEOUT,
                )
            };
            let chosen = BTreeMap::from([(export.to_owned(), emitted)]);
            let (rows, _) = if matching {
                score::score_rows_with_matching_pdb(
                    &env.score_env(),
                    &config,
                    &variant,
                    &chosen,
                    &BTreeMap::new(),
                    None,
                )
            } else {
                score::score_rows(&env.score_env(), &config, &variant, &chosen)
            }
            .unwrap();
            let row = rows.iter().find(|row| row.export == export).unwrap();
            println!("{recipe} {mode} {export}: {:?}", row.outcome);
            assert_eq!(
                row.outcome,
                RowOutcome::Validated { cases },
                "{recipe} {mode} {export}"
            );
        }
    }
}

/// The supplemental "with matching PDB" scorecard over all 470 frozen
/// rows, twice: byte-identical, its own format and label, a verified PDB
/// identity for each of the 38 variants, and the denominators 235 and 235.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; scores all 470 frozen rows twice with their PDBs"]
fn ordinary_matching_pdb_scorecard_twice() {
    let Some(env) = env("ordinary_matching_pdb_scorecard_twice") else {
        return;
    };
    let mut cards: Vec<(Scorecard, Vec<u8>)> = Vec::new();
    for run in ["pdb1", "pdb2"] {
        let config = env.config(run);
        let card = score::score_with_matching_pdb(&env.score_env(), &config).unwrap();
        let bytes = card.to_bytes();
        fs::write(env.out.join(format!("{run}.scorecard.json")), &bytes).unwrap();
        cards.push((card, bytes));
    }
    let (card, first) = &cards[0];
    assert!(
        first == &cards[1].1,
        "the two supplemental scorecards differ"
    );
    assert_eq!(card.format, SUPPLEMENTAL_FORMAT);
    let section = card.matching_pdb.as_ref().unwrap();
    assert_eq!(section.pdbs.len(), 38);
    assert_eq!(section.denominators[&Level::Od], 235);
    assert_eq!(section.denominators[&Level::O2], 235);
    for pdb in &section.pdbs {
        let frozen = env
            .record
            .variants
            .iter()
            .find(|item| item.variant.to_string() == pdb.variant)
            .unwrap();
        assert_eq!(pdb.truth_sha256, frozen.truth.sha256, "{}", pdb.variant);
        println!(
            "pdb {} guid {} age {} sha256 {} bytes {}",
            pdb.variant, pdb.guid, pdb.age, pdb.sha256, pdb.bytes
        );
    }
    report_card(card);
    gate_on_baseline(&env, card, "pdb1");
}

/// The matching PDB of a frozen variant is verified before use: the build
/// cache's PDB of XXH32 /O2 passes (its identity names the frozen truth);
/// the same PDB with its GUID changed, the other level's PDB, a PDB name
/// the DLL does not record, and another variant's MAP are refused.
#[test]
#[ignore = "needs MSVC and ALETHEIA_CORPUS_DIR (the WP4 build cache)"]
fn the_matching_pdb_is_verified_before_use() {
    let Some(env) = env("the_matching_pdb_is_verified_before_use") else {
        return;
    };
    let files = |variant: &str| {
        let id = VariantId::parse(variant).unwrap();
        let frozen = env
            .record
            .variants
            .iter()
            .find(|item| item.variant == id)
            .unwrap()
            .clone();
        let dll = frozen_dll(
            &env.corpus,
            &env.record,
            &id,
            &env.toolchain,
            &env.id,
            &env.cache,
        )
        .unwrap();
        let name = dll
            .with_extension("pdb")
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        (
            frozen,
            fs::read(&dll).unwrap(),
            name,
            fs::read(dll.with_extension("pdb")).unwrap(),
            fs::read(dll.with_extension("map")).unwrap(),
        )
    };
    let (frozen, dll, name, pdb, map) = files("ord_xxhash@msvc-o2-ord");
    let identity =
        score::verify_matching_pdb(&env.corpus, &frozen, &dll, &name, &pdb, &map).unwrap();
    println!("{}", serde_json::to_string(&identity).unwrap());
    assert_eq!(identity.truth_sha256, frozen.truth.sha256);
    assert_eq!(identity.sha256, aletheia_corpus::build::sha256_hex(&pdb));
    // The GUID changed wherever the PDB holds it.
    let (guid, _, _) = provenance::codeview(&dll).unwrap();
    let mut tampered = pdb.clone();
    let mut changed = 0;
    let mut at = 0;
    while at + 16 <= tampered.len() {
        if tampered[at..at + 16] == guid {
            tampered[at] ^= 0xff;
            changed += 1;
            at += 16;
        } else {
            at += 1;
        }
    }
    assert!(changed > 0);
    let error =
        score::verify_matching_pdb(&env.corpus, &frozen, &dll, &name, &tampered, &map).unwrap_err();
    assert!(error.contains("GUID"), "{error}");
    let (_, _, _, other_pdb, other_map) = files("ord_xxhash@msvc-od-ord");
    let error = score::verify_matching_pdb(&env.corpus, &frozen, &dll, &name, &other_pdb, &map)
        .unwrap_err();
    assert!(error.contains("GUID"), "{error}");
    let error = score::verify_matching_pdb(&env.corpus, &frozen, &dll, "other.pdb", &pdb, &map)
        .unwrap_err();
    assert!(error.contains("names"), "{error}");
    let error = score::verify_matching_pdb(&env.corpus, &frozen, &dll, &name, &pdb, &other_map)
        .unwrap_err();
    assert!(error.contains("MAP"), "{error}");
}

/// Gap B: direct calls forward to the recompiled callee, and a caller whose
/// callee is unavailable or refused is refused itself.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_direct_call_forwarding_and_refusal() {
    let Some(env) = env("scorer_direct_call_forwarding_and_refusal") else {
        return;
    };
    let variant = "ord_gap_calls@msvc-od-ord";
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let real = |name: &str| {
        let function = truth
            .functions
            .iter()
            .find(|function| function.name == name)
            .unwrap();
        let emitted = emit::emit(&snapshot, function, emit::FUNCTION_TIMEOUT);
        assert!(matches!(emitted, Emitted::C(_)), "{name}: {emitted:?}");
        (function.rva, emitted)
    };
    let (callee_rva, callee) = real("weighted_sum6");
    let (_, caller) = real("blend8");
    let Emitted::C(caller_c) = &caller else {
        unreachable!()
    };
    assert!(
        caller_c
            .source
            .contains(&format!("aletheia_call_{callee_rva:x}(")),
        "{}",
        caller_c.source
    );
    let six = |body: &str| {
        Emitted::C(EmittedC {
            name: format!("func_{callee_rva:x}"),
            source: format!(
                "uint64_t func_{callee_rva:x}(uint32_t arg1, uint32_t arg2, uint32_t arg3, uint32_t arg4, uint32_t arg5, uint32_t arg6) {{\n{body}\n}}\n"
            ),
        })
    };
    let unused = "    (void)arg2; (void)arg3; (void)arg4; (void)arg5; (void)arg6;\n";
    let cases: [(&str, Emitted, &str, &str); 4] = [
        ("forward", callee, "validated", "validated"),
        (
            "wrong_callee",
            six(&format!("{unused}    return (uint64_t)arg1;")),
            "diverge{od,return}",
            "diverge{od,return}",
        ),
        (
            "callee_fallback",
            Emitted::Fallback {
                refusal: "partial_frame".to_owned(),
            },
            "evidence_fallback{partial_frame}",
            "oracle_unavailable{direct_call:callee_unavailable}",
        ),
        (
            "callee_refused",
            six(&format!(
                "{unused}    uint64_t v1 = (uint64_t)0x180001000ULL;\n    return v1 + arg1;"
            )),
            "oracle_unavailable{image_address_value}",
            "oracle_unavailable{direct_call:callee_refused}",
        ),
    ];
    for (name, callee, expect_callee, expect_caller) in cases {
        let mut chosen = BTreeMap::new();
        chosen.insert("weighted_sum6".to_owned(), callee);
        chosen.insert("blend8".to_owned(), caller.clone());
        let config = env.config(&format!("direct-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
        let label = |export: &str| {
            rows.iter()
                .find(|row| row.export == export)
                .unwrap()
                .outcome
                .label()
        };
        println!(
            "{name}: weighted_sum6 {} blend8 {}",
            label("weighted_sum6"),
            label("blend8")
        );
        assert_eq!(label("weighted_sum6"), expect_callee, "{name}");
        assert_eq!(label("blend8"), expect_caller, "{name}");
    }
}

/// The frozen DLL bytes and truth function of `export` in `variant`.
fn frozen_function(
    env: &Env,
    variant: &str,
    export: &str,
) -> (Vec<u8>, aletheia_corpus::truth::FunctionTruth) {
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    let function = truth
        .functions
        .iter()
        .find(|function| function.name == export)
        .unwrap()
        .clone();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    (fs::read(dll).unwrap(), function)
}

/// The decompiler's C of `export` in `variant` with its verified matching
/// PDB (as the supplemental scorecard emits it).
fn pdb_c(env: &Env, config: &ScoreConfig, variant: &str, export: &str) -> Emitted {
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let (_, pdb) = score::matching_pdb(&env.score_env(), config, frozen).unwrap();
    let (dll, function) = frozen_function(env, variant, export);
    let emitted = emit::emit_with_pdb(&dll, &pdb, &function, emit::FUNCTION_TIMEOUT);
    assert!(matches!(emitted, Emitted::C(_)), "{export}: {emitted:?}");
    emitted
}

/// WP8 round 6, task B on real candidates: a direct call to a non-identity
/// callee has a defined path in the matching-PDB mode. `XXH32_digest` at
/// /O2 calls the static `XXH32_finalize` (RVA 0x1170) and zlib's
/// `crc32_combine_op` at /Od calls the static `multmodp`: with the
/// decompiler's own C for the callee (bounded by the verified PDB and the
/// MAP), the caller validates and its row names the callee (for
/// `crc32_combine_op` over the 47 frozen cases the native run decides: its
/// own native run times out on case b007, so over all 48 it stays
/// `oracle_unavailable{timeout}`); with a deliberately wrong callee body,
/// the caller diverges. A callee the decompiler gives no C for, a target
/// that is no procedure start (directly and one hop down), a callee named
/// other than `func_<rva>`, one whose hook prototype conflicts, one the
/// harness refuses, one that does not build, and the headline mode (no
/// PDB, so nothing but the decompiler bounds the callee) refuse the caller.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_local_callees_on_real_candidates() {
    let Some(env) = env("scorer_local_callees_on_real_candidates") else {
        return;
    };
    let row = |rows: &[ScoredRow], export: &str| {
        rows.iter()
            .find(|row| row.export == export)
            .unwrap()
            .clone()
    };
    let show = |name: &str, rows: &[ScoredRow]| {
        for row in rows {
            println!(
                "{name}: {} {} locals {:?}",
                row.export,
                serde_json::to_string(&row.outcome).unwrap(),
                row.local_callees
                    .iter()
                    .map(|local| format!("{}@{:#x}", local.name, local.rva))
                    .collect::<Vec<_>>()
            );
        }
    };
    // ord_xxhash at /O2: XXH32_digest -> XXH32_finalize.
    let xxhash = "ord_xxhash@msvc-o2-ord";
    let config = env.config("local-xxhash-right");
    let digest = pdb_c(&env, &config, xxhash, "XXH32_digest");
    let Emitted::C(digest_c) = &digest else {
        unreachable!()
    };
    assert!(
        digest_c.source.contains("aletheia_call_1170("),
        "{}",
        digest_c.source
    );
    let chosen = BTreeMap::from([("XXH32_digest".to_owned(), digest.clone())]);
    let (rows, built) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        xxhash,
        &chosen,
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    show("right", &rows);
    let right = row(&rows, "XXH32_digest");
    assert!(right.outcome.is_validated(), "{:?}", right.outcome);
    assert_eq!(right.local_callees.len(), 1);
    assert_eq!(right.local_callees[0].rva, 0x1170);
    assert_eq!(right.local_callees[0].name, "XXH32_finalize");
    assert_eq!(right.local_callees[0].chunks[0].start, 0x1170);
    assert!(
        built.iter().all(|build| build.local_callees == 1),
        "{built:?}"
    );
    let local_c =
        fs::read_to_string(config.out_dir.join(xxhash).join("c").join("local_1170.c")).unwrap();
    assert!(local_c.starts_with("uint32_t func_1170("), "{local_c}");
    assert!(
        matches!(emit::checked_c("func_1170", &local_c), Emitted::C(_)),
        "the callee's C passed stage 3"
    );
    // A deliberately wrong callee body: the caller diverges.
    let wrong = |body: &str| {
        Emitted::C(EmittedC {
            name: "func_1170".to_owned(),
            source: format!(
                "uint32_t func_1170(uint32_t arg1, void *arg2, uint32_t arg3) {{\n{body}\n}}\n"
            ),
        })
    };
    let config = env.config("local-xxhash-wrong");
    let locals = BTreeMap::from([(0x1170u64, wrong("    return arg1 ^ arg3;"))]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        xxhash,
        &chosen,
        &locals,
        None,
    )
    .unwrap();
    show("wrong", &rows);
    assert_eq!(
        row(&rows, "XXH32_digest").outcome.label(),
        "diverge{od,return}"
    );
    // No C for the callee; a direct target that is no procedure start.
    let xxh32 = truth_rva(&env, xxhash, "XXH32");
    let mut refusals = chosen.clone();
    refusals.insert(
        "XXH32".to_owned(),
        c_fn(
            "uint32_t",
            xxh32,
            "uint64_t arg1, uint64_t arg2, uint32_t arg3",
            "    extern uint32_t aletheia_call_1171(uint32_t);\n    (void)arg1; (void)arg2;\n    return aletheia_call_1171(arg3);",
        ),
    );
    // XXH64_digest calls the static XXH64_finalize (RVA 0x1730).
    let xxh64 = |body: &str| {
        c_fn(
            "uint64_t",
            truth_rva(&env, xxhash, "XXH64_digest"),
            "uint64_t arg1",
            &format!(
                "    extern uint64_t aletheia_call_1730(uint64_t, uint64_t, uint64_t);\n{body}\n    return aletheia_call_1730(arg1, arg1, arg1);"
            ),
        )
    };
    refusals.insert("XXH64_digest".to_owned(), xxh64(""));
    let config = env.config("local-xxhash-refused");
    let locals = BTreeMap::from([
        (
            0x1170u64,
            Emitted::Fallback {
                refusal: "partial_frame".to_owned(),
            },
        ),
        // A callee whose definition is not func_<its RVA>.
        (
            0x1730u64,
            Emitted::C(EmittedC {
                name: "func_1731".to_owned(),
                source: "uint64_t func_1731(uint64_t arg1, uint64_t arg2, uint64_t arg3) {\n    return arg1 + arg2 + arg3;\n}\n".to_owned(),
            }),
        ),
    ]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        xxhash,
        &refusals,
        &locals,
        None,
    )
    .unwrap();
    show("refused", &rows);
    assert_eq!(
        row(&rows, "XXH32_digest").outcome.label(),
        "oracle_unavailable{direct_call:local_emit:evidence_fallback:partial_frame}"
    );
    assert_eq!(
        row(&rows, "XXH32").outcome.label(),
        "oracle_unavailable{direct_call:local_boundary:pdb_count}"
    );
    assert_eq!(
        row(&rows, "XXH64_digest").outcome.label(),
        "oracle_unavailable{direct_call:local_name}"
    );
    // One hop down: the callee's own callee has no boundary. A callee that
    // declares a hook with another prototype than the batch's conflicts.
    let config = env.config("local-xxhash-transitive");
    let mut both = chosen.clone();
    both.insert("XXH64_digest".to_owned(), xxh64(""));
    let locals = BTreeMap::from([
        (
            0x1170u64,
            wrong("    extern uint32_t aletheia_call_1171(uint32_t);\n    (void)arg2; (void)arg3;\n    return aletheia_call_1171(arg1);"),
        ),
        (
            0x1730u64,
            Emitted::C(EmittedC {
                name: "func_1730".to_owned(),
                source: "uint64_t func_1730(uint64_t arg1, uint64_t arg2, uint64_t arg3) {\n    extern uint32_t aletheia_call_1170(uint32_t);\n    return arg1 + arg2 + arg3 + aletheia_call_1170((uint32_t)arg1);\n}\n".to_owned(),
            }),
        ),
    ]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        xxhash,
        &both,
        &locals,
        None,
    )
    .unwrap();
    show("transitive", &rows);
    assert_eq!(
        row(&rows, "XXH32_digest").outcome.label(),
        "oracle_unavailable{direct_call:local_boundary:pdb_count}"
    );
    assert_eq!(
        row(&rows, "XXH64_digest").outcome.label(),
        "oracle_unavailable{direct_call:hook_conflict}"
    );

    // ord_zlib_inflate at /Od: crc32_combine_op -> multmodp.
    let zlib = "ord_zlib_inflate@msvc-od-ord";
    let config = env.config("local-zlib-right");
    let combine = pdb_c(&env, &config, zlib, "crc32_combine_op");
    let Emitted::C(combine_c) = &combine else {
        unreachable!()
    };
    let marker = "aletheia_call_";
    let at = combine_c.source.find(marker).unwrap() + marker.len();
    let hex: String = combine_c.source[at..]
        .chars()
        .take_while(char::is_ascii_hexdigit)
        .collect();
    let callee_rva = u64::from_str_radix(&hex, 16).unwrap();
    let chosen = BTreeMap::from([("crc32_combine_op".to_owned(), combine.clone())]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        zlib,
        &chosen,
        &BTreeMap::new(),
        None,
    )
    .unwrap();
    show("zlib right", &rows);
    // The native run of crc32_combine_op itself times out on case b007 (its
    // multmodp loops forever when the first operand is 0), so over every
    // frozen case the row is undecidable, never validated.
    let right = row(&rows, "crc32_combine_op");
    assert_eq!(
        right.outcome,
        RowOutcome::OracleUnavailable {
            reason: "timeout".to_owned(),
            level: Some(Level::Od),
            case: Some("b007".to_owned()),
        }
    );
    let native = fs::read(
        config
            .out_dir
            .join(zlib)
            .join("records")
            .join("crc32_combine_op.native.json"),
    )
    .unwrap();
    let native: serde_json::Value = serde_json::from_slice(&native).unwrap();
    let undecided: Vec<&str> = native["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|case| case["status"] != "recorded")
        .map(|case| case["case"].as_str().unwrap())
        .collect();
    assert_eq!(undecided, ["b007"]);
    // Over the other 47 frozen cases, the callee's own C validates the
    // caller, and a wrong callee body diverges.
    let plan = aletheia_corpus::inputs::InputPlan::load(
        env.root
            .join("test-corpus/plans/ord_zlib_inflate/inputs.json"),
    )
    .unwrap();
    let decided: Vec<String> = score::planned_cases(&plan, "crc32_combine_op")
        .into_iter()
        .filter(|case| case != "b007")
        .collect();
    assert_eq!(decided.len(), 47);
    let selection = BTreeMap::from([("crc32_combine_op".to_owned(), decided)]);
    let config = env.config("local-zlib-right-decided");
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        zlib,
        &chosen,
        &BTreeMap::new(),
        Some(&selection),
    )
    .unwrap();
    show("zlib right (47 cases)", &rows);
    let right = row(&rows, "crc32_combine_op");
    assert_eq!(right.outcome, RowOutcome::Validated { cases: 47 });
    assert_eq!(right.local_callees.len(), 1);
    assert_eq!(right.local_callees[0].rva, callee_rva);
    assert_eq!(right.local_callees[0].name, "multmodp");
    let config = env.config("local-zlib-wrong");
    let locals = BTreeMap::from([(
        callee_rva,
        Emitted::C(EmittedC {
            name: format!("func_{callee_rva:x}"),
            source: format!(
                "uint32_t func_{callee_rva:x}(uint32_t arg1, uint32_t arg2) {{\n    return arg1 ^ arg2;\n}}\n"
            ),
        }),
    )]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        zlib,
        &chosen,
        &locals,
        Some(&selection),
    )
    .unwrap();
    show("zlib wrong", &rows);
    assert_eq!(
        row(&rows, "crc32_combine_op").outcome.label(),
        "diverge{od,return}"
    );
    // A callee the harness refuses (an image address as a value), and one
    // that does not build: their callers are refused, never run.
    // crc32_combine_gen64 calls the static x2nmodp.
    let x2nmodp = 0x1df0u64;
    let mut refused = chosen.clone();
    refused.insert(
        "crc32_combine_gen64".to_owned(),
        c_fn(
            "uint32_t",
            truth_rva(&env, zlib, "crc32_combine_gen64"),
            "uint64_t arg1",
            &format!(
                "    extern uint32_t aletheia_call_{x2nmodp:x}(uint64_t, uint32_t);\n    return aletheia_call_{x2nmodp:x}(arg1, 3u);"
            ),
        ),
    );
    let config = env.config("local-zlib-refused");
    let locals = BTreeMap::from([
        (
            callee_rva,
            Emitted::C(EmittedC {
                name: format!("func_{callee_rva:x}"),
                source: format!(
                    "uint32_t func_{callee_rva:x}(uint32_t arg1, uint32_t arg2) {{\n    uint64_t v1 = (uint64_t)0x180001000ULL;\n    return (uint32_t)(v1 + arg1 + arg2);\n}}\n"
                ),
            }),
        ),
        (
            x2nmodp,
            Emitted::C(EmittedC {
                name: format!("func_{x2nmodp:x}"),
                source: format!(
                    "uint32_t func_{x2nmodp:x}(uint64_t arg1, uint32_t arg2) {{\n    return arg1 +;\n}}\n"
                ),
            }),
        ),
    ]);
    let (rows, _) = score::score_rows_with_matching_pdb(
        &env.score_env(),
        &config,
        zlib,
        &refused,
        &locals,
        None,
    )
    .unwrap();
    show("zlib refused", &rows);
    assert_eq!(
        row(&rows, "crc32_combine_op").outcome.label(),
        "oracle_unavailable{direct_call:local_harness:image_address_value}"
    );
    assert_eq!(
        row(&rows, "crc32_combine_gen64").outcome.label(),
        "oracle_unavailable{direct_call:local_build:od}"
    );
    // The headline mode: no PDB bounds the callee, so the caller stays
    // refused.
    let (dll, function) = frozen_function(&env, zlib, "crc32_combine_op");
    let headline = emit::emit(
        &AnalysisSnapshot::from_bytes(dll),
        &function,
        emit::FUNCTION_TIMEOUT,
    );
    println!("headline crc32_combine_op: {headline:?}");
    if matches!(headline, Emitted::C(_)) {
        let config = env.config("local-zlib-headline");
        let chosen = BTreeMap::from([("crc32_combine_op".to_owned(), headline)]);
        let (rows, _) = score::score_rows(&env.score_env(), &config, zlib, &chosen).unwrap();
        show("zlib headline", &rows);
        let headline = row(&rows, "crc32_combine_op");
        assert_eq!(
            headline.outcome.label(),
            "oracle_unavailable{direct_call:not_identity}"
        );
        assert!(headline.local_callees.is_empty());
    }
}

/// The RVA literal of the first `aletheia_image_address` call of `source`
/// replaced by `rva`.
fn with_image_rva(source: &str, rva: u64) -> String {
    let marker = "aletheia_image_address((uint32_t)0x";
    let start = source.find(marker).expect("an image-address call") + marker.len() - 2;
    let end = start + source[start..].find("ULL").unwrap();
    format!("{}{rva:#x}{}", &source[..start], &source[end..])
}

/// The real emitted C of `export` in `variant` (it must use the
/// image-address hook), its source, the identity's RVA, and the frozen
/// DLL's `SizeOfImage`.
fn image_c(env: &Env, variant: &str, export: &str) -> (Emitted, String, u64, u64) {
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    let function = truth
        .functions
        .iter()
        .find(|function| function.name == export)
        .unwrap();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    let bytes = fs::read(&dll).unwrap();
    let size = u64::from(ImageLayout::parse(&bytes).unwrap().size_of_image);
    let emitted = emit::emit(
        &AnalysisSnapshot::from_bytes(bytes),
        function,
        emit::FUNCTION_TIMEOUT,
    );
    let Emitted::C(c) = &emitted else {
        panic!("{variant} {export}: {emitted:?}");
    };
    assert!(
        c.source.contains("aletheia_image_address((uint32_t)0x"),
        "{}",
        c.source
    );
    let source = c.source.clone();
    (emitted, source, function.rva, size)
}

/// `emitted` with its source replaced.
fn replaced(emitted: &Emitted, source: String) -> Emitted {
    let Emitted::C(c) = emitted else {
        unreachable!()
    };
    Emitted::C(EmittedC {
        name: c.name.clone(),
        source,
    })
}

/// The `module load base` lines of the run logs in `dir`.
fn load_bases(dir: &Path) -> Vec<String> {
    let mut bases = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|ext| ext == "log") {
            let text = fs::read_to_string(&path).unwrap();
            bases.extend(
                text.lines()
                    .filter(|line| line.starts_with("module load base"))
                    .map(str::to_owned),
            );
        }
    }
    bases
}

/// Task B on real candidates: the image-address hook. The decompiler's own
/// C of zlib `get_crc_table` and `zlibVersion` at /O2 (an image pointer
/// returned), musl `seed48` at /O2 (absolute load/store addressing and the
/// hook in one function, returning an image pointer), and musl `lcong48` at
/// /Od (an image address passed to the `memcpy` import) validate; the same
/// C with a wrong RVA diverges; an RVA inside an executable section or at
/// `SizeOfImage` faults (`ud2`) and diverges on the fault. The module copy
/// is loaded away from the native module (checked in the run logs), so
/// these validations compare image addresses by module and RVA only.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_image_address_hook_on_real_candidates() {
    let Some(env) = env("scorer_image_address_hook_on_real_candidates") else {
        return;
    };
    let zlib = "ord_zlib_inflate@msvc-o2-ord";
    let (crc, crc_c, crc_rva, size) = image_c(&env, zlib, "get_crc_table");
    let (version, version_c, _, _) = image_c(&env, zlib, "zlibVersion");
    println!("get_crc_table:\n{crc_c}\nzlibVersion:\n{version_c}");
    let crc_table = image_address_calls(&crc_c).unwrap()[0];
    let version_text = image_address_calls(&version_c).unwrap()[0];
    let rounds = [
        (
            "right",
            crc.clone(),
            version.clone(),
            "validated",
            "validated",
        ),
        (
            "wrong-rva",
            replaced(&crc, with_image_rva(&crc_c, crc_table + 8)),
            // The function's own entry: inside an executable section.
            replaced(&version, with_image_rva(&version_c, crc_rva)),
            "diverge{od,return}",
            "diverge{od,fault}",
        ),
        (
            "out-of-image",
            replaced(&crc, with_image_rva(&crc_c, size)),
            replaced(&version, with_image_rva(&version_c, version_text + 1)),
            "diverge{od,fault}",
            "diverge{od,return}",
        ),
    ];
    for (name, crc_emitted, version_emitted, expect_crc, expect_version) in rounds {
        let mut chosen = BTreeMap::new();
        chosen.insert("get_crc_table".to_owned(), crc_emitted);
        chosen.insert("zlibVersion".to_owned(), version_emitted);
        let config = env.config(&format!("image-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, zlib, &chosen).unwrap();
        let label = |export: &str| {
            rows.iter()
                .find(|row| row.export == export)
                .unwrap()
                .outcome
                .clone()
        };
        println!(
            "{name}: get_crc_table {} zlibVersion {}",
            serde_json::to_string(&label("get_crc_table")).unwrap(),
            serde_json::to_string(&label("zlibVersion")).unwrap()
        );
        assert_eq!(label("get_crc_table").label(), expect_crc, "{name}");
        assert_eq!(label("zlibVersion").label(), expect_version, "{name}");
        // The module copy never sat where the native module was.
        for export in ["get_crc_table", "zlibVersion"] {
            let work = config.out_dir.join(zlib).join("work").join(export);
            let native = load_bases(&work.join("native"));
            assert!(!native.is_empty(), "{name} {export}");
            for level in ["od", "o2"] {
                let candidate = load_bases(&work.join(level));
                assert!(!candidate.is_empty(), "{name} {export} {level}");
                assert!(
                    candidate.iter().all(|line| !native.contains(line)),
                    "{name} {export} {level}: {native:?} {candidate:?}"
                );
            }
        }
        if name == "right" {
            // The candidate's return is the module class at the native
            // RVA.
            let record = fs::read(
                config
                    .out_dir
                    .join(zlib)
                    .join("records")
                    .join("get_crc_table.o2.json"),
            )
            .unwrap();
            let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
            let case = record["cases"]
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["export"] == "get_crc_table")
                .unwrap();
            let ret = &case["result"]["return"];
            assert_eq!(ret["kind"], "pointer", "{ret}");
            assert_eq!(ret["value"]["class"], "module", "{ret}");
            assert_eq!(ret["value"]["rva"], crc_table, "{ret}");
        }
    }

    // musl seed48 at /O2: absolute addressing and the hook together.
    let prng = "ord_musl_prng@msvc-o2-ord";
    let (seed, seed_c, _, _) = image_c(&env, prng, "musl_seed48");
    assert!(
        seed_c.contains("load_u32((uint64_t)(uint64_t)((uint64_t)0x18"),
        "{seed_c}"
    );
    let seed_rva = image_address_calls(&seed_c).unwrap()[0];
    for (name, emitted, expect) in [
        ("right", seed.clone(), "validated"),
        (
            "wrong-rva",
            replaced(&seed, with_image_rva(&seed_c, seed_rva + 2)),
            "diverge{od,return}",
        ),
    ] {
        let chosen = BTreeMap::from([("musl_seed48".to_owned(), emitted)]);
        let config = env.config(&format!("image-seed48-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, prng, &chosen).unwrap();
        println!(
            "seed48 {name}: {}",
            serde_json::to_string(&rows[0].outcome).unwrap()
        );
        assert_eq!(rows[0].outcome.label(), expect, "seed48 {name}");
    }

    // musl lcong48 at /Od: the image address goes to memcpy.
    let prng_od = "ord_musl_prng@msvc-od-ord";
    let (lcong, lcong_c, _, _) = image_c(&env, prng_od, "musl_lcong48");
    assert!(lcong_c.contains("memcpy"), "{lcong_c}");
    let lcong_rva = image_address_calls(&lcong_c).unwrap()[0];
    for (name, emitted, validated) in [
        ("right", lcong.clone(), true),
        (
            "wrong-rva",
            replaced(&lcong, with_image_rva(&lcong_c, lcong_rva + 2)),
            false,
        ),
    ] {
        let chosen = BTreeMap::from([("musl_lcong48".to_owned(), emitted)]);
        let config = env.config(&format!("image-lcong48-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, prng_od, &chosen).unwrap();
        let outcome = &rows[0].outcome;
        println!(
            "lcong48 {name}: {}",
            serde_json::to_string(outcome).unwrap()
        );
        if validated {
            assert!(outcome.is_validated(), "lcong48 {name}: {outcome:?}");
        } else {
            assert!(
                outcome.label().starts_with("diverge{od,"),
                "lcong48 {name}: {outcome:?}"
            );
        }
    }
}

/// The oracle configuration of a scorer configuration's harness.
fn oracle_config(config: &ScoreConfig, work: &Path) -> OracleConfig {
    OracleConfig {
        python: config.python.clone(),
        work_dir: work.to_path_buf(),
        probe: config.probe.clone(),
        limits: DEFAULT_LIMITS,
        wall: DEFAULT_WALL,
        case_timeout: DEFAULT_CASE_TIMEOUT,
        arena_bases: runner::ARENA_BASES.to_vec(),
    }
}

/// WP8 round 5, review M1 on real candidates: an image address stored to
/// caller memory, zlib `strm->msg` style. zlib `inflate_fast` at /O2, case
/// `b020` (a back-reference past the start of the output and window): the
/// native code stores the address of its "invalid distance too far back"
/// message into `strm->msg`, in the arena. The stand-in replays that
/// case's native arena writes through the memory hooks and stores the
/// message's address from the image-address hook: it validates, and its
/// record names the same module word. The same stand-in storing
/// `preferred base + RVA` (computed, so no image literal is a value)
/// diverges on memory at that word: no module sits at its preferred base,
/// and the module words are in the digests and compared. (Round-4
/// mutation #3, the hook returning `preferred base + RVA`, makes the right
/// stand-in diverge, so this test fails.)
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_stored_image_address_on_real_candidates() {
    let Some(env) = env("scorer_stored_image_address_on_real_candidates") else {
        return;
    };
    let variant = "ord_zlib_inflate@msvc-o2-ord";
    let (export, case) = ("inflate_fast", "b020");
    let id = VariantId::parse(variant).unwrap();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    let layout = ImageLayout::parse(&fs::read(&dll).unwrap()).unwrap();
    let (preferred, size) = (layout.image_base, u64::from(layout.size_of_image));
    let probe_config = env.config("stored-native");
    let native = runner::run_native_selected(
        &oracle_config(&probe_config, &probe_config.out_dir.join("work")),
        &env.corpus,
        &env.record,
        &id,
        &dll,
        &NativeSelection {
            exports: Some(vec![export.to_owned()]),
            cases: Some(vec![(export.to_owned(), case.to_owned())]),
        },
    )
    .unwrap();
    assert_eq!(native.cases.len(), 1);
    let recorded = &native.cases[0];
    assert_eq!(recorded.status, CaseStatus::Recorded, "{recorded:?}");
    let result = recorded.result.as_ref().unwrap();
    let memory = &result.memory;
    println!("native {case}: {}", serde_json::to_string(memory).unwrap());
    assert!(memory.changed && !memory.truncated, "{memory:?}");
    assert!(
        result.events.count == 0 && result.fault.is_none(),
        "{result:?}"
    );
    assert!(
        !memory.module_words.is_empty(),
        "the native case stores no image address: {memory:?}"
    );
    assert!(native.arena.base_index.is_some());
    // Round 7: the stand-in addresses the arena relative to its argument
    // (the `strm` block, at its plan layout offset), never by a raw arena
    // address of the first base: the scorer runs it at the second arena
    // base too.
    let plan = aletheia_corpus::inputs::InputPlan::load(
        env.root
            .join("test-corpus/plans/ord_zlib_inflate/inputs.json"),
    )
    .unwrap();
    let strm = plan
        .exports
        .iter()
        .find(|item| item.name == export)
        .and_then(|item| item.cases.iter().find(|item| item.id == case))
        .map(|item| item.layout().0[0])
        .unwrap();
    let at = |offset: u64| -> String {
        if offset >= strm {
            format!("(uint64_t)arg1 + (uint64_t){:#x}ULL", offset - strm)
        } else {
            format!("(uint64_t)arg1 - (uint64_t){:#x}ULL", strm - offset)
        }
    };
    let mut bytes: BTreeMap<u64, u8> = BTreeMap::new();
    for run in &memory.runs {
        for (at, pair) in run.hex.as_bytes().chunks(2).enumerate() {
            let byte = u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap();
            bytes.insert(run.offset + at as u64, byte);
        }
    }
    // Each module word in preferred-base form (bytes the case left equal
    // to the zeroed field are zero).
    let words: Vec<(u64, u64)> = memory
        .module_words
        .iter()
        .map(|&word| {
            let value = (0..8).fold(0u64, |value, at| {
                value | u64::from(bytes.get(&(word + at)).copied().unwrap_or(0)) << (8 * at)
            });
            assert!(
                value >= preferred && value - preferred < size,
                "{word:#x}: {value:#x}"
            );
            (word, value - preferred)
        })
        .collect();
    let in_word = |offset: u64| {
        words
            .iter()
            .any(|(word, _)| offset >= *word && offset < word + 8)
    };
    let rva = truth_rva(&env, variant, export);
    let stand_in = |stored: &dyn Fn(u64) -> String| {
        let mut body = String::from(
            "    extern void store_u8(uint64_t address, uint8_t value);\n    extern void store_u64(uint64_t address, uint64_t value);\n    extern uint64_t aletheia_image_address(uint32_t rva);\n    (void)arg2;\n",
        );
        for (offset, byte) in &bytes {
            if !in_word(*offset) {
                body.push_str(&format!(
                    "    store_u8({}, (uint8_t){byte:#x}u);\n",
                    at(*offset)
                ));
            }
        }
        for (word, word_rva) in &words {
            body.push_str(&format!(
                "    store_u64({}, {});\n",
                at(*word),
                stored(*word_rva)
            ));
        }
        Emitted::C(EmittedC {
            name: format!("func_{rva:x}"),
            source: format!("void func_{rva:x}(void *arg1, uint32_t arg2) {{\n{body}}}\n"),
        })
    };
    let right = stand_in(&|rva| format!("aletheia_image_address((uint32_t){rva:#x}ULL)"));
    // preferred - 1 and rva + 1 are no image addresses; their sum is
    // preferred + rva, the raw value the hook exists to avoid.
    let wrong = stand_in(&|rva| {
        format!(
            "(uint64_t){:#x}ULL + (uint64_t){:#x}ULL",
            preferred - 1,
            rva + 1
        )
    });
    let selected = BTreeMap::from([(export.to_owned(), vec![case.to_owned()])]);
    for (name, emitted, expect) in [
        ("right", right, "validated"),
        ("wrong", wrong, "diverge{od,memory}"),
    ] {
        if let Emitted::C(c) = &emitted {
            println!("{name}:\n{}", c.source);
        }
        let config = env.config(&format!("stored-{name}"));
        let chosen = BTreeMap::from([(export.to_owned(), emitted)]);
        let (rows, _) = score::score_rows_selected(
            &env.score_env(),
            &config,
            variant,
            &chosen,
            Some(&selected),
        )
        .unwrap();
        let outcome = &rows[0].outcome;
        println!("stored {name}: {}", serde_json::to_string(outcome).unwrap());
        assert_eq!(rows[0].planned_cases, 1);
        assert_eq!(outcome.label(), expect, "{name}: {outcome:?}");
        let records = config.out_dir.join(variant).join("records");
        let read = |file: &str| -> serde_json::Value {
            serde_json::from_slice(&fs::read(records.join(file)).unwrap()).unwrap()
        };
        let scorer_native = read(&format!("{export}.native.json"));
        // Both bases ran; the second at the second base.
        assert!(scorer_native["arena"]["base_index"].is_u64());
        let second = read(&format!("{export}.base2.native.json"));
        assert_eq!(
            second["arena"]["bases"],
            serde_json::json!([format!("{:#018x}", runner::SECOND_ARENA_BASE)])
        );
        let words_of = |record: &serde_json::Value| {
            record["cases"][0]["result"]["memory"]["module_words"].clone()
        };
        let candidate = read(&format!("{export}.o2.json"));
        if name == "right" {
            assert_eq!(words_of(&candidate), words_of(&scorer_native));
        } else {
            assert!(
                outcome_detail(outcome).starts_with("image address at arena offset"),
                "{outcome:?}"
            );
            assert_ne!(words_of(&candidate), words_of(&scorer_native));
        }
    }
}

/// The detail of a divergence.
fn outcome_detail(outcome: &RowOutcome) -> &str {
    match outcome {
        RowOutcome::Diverge { detail, .. } => detail,
        _ => "",
    }
}

/// WP8 round 5, review L2(c): a candidate whose module copy is loaded at
/// the native run's module base (the runner is not told to avoid it, and
/// the image is held mapped, [`hold_image`], so the loader gives the copy
/// the native module's base) is refused
/// by the scorer itself, never validated; a scorecard refuses to run
/// without the avoidance at all. The decompiler's own C of musl `isdigit`
/// at /O2 validates with the default configuration.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_refuses_a_module_copy_at_the_native_base() {
    let Some(env) = env("scorer_refuses_a_module_copy_at_the_native_base") else {
        return;
    };
    let variant = "ord_musl_ctype@msvc-o2-ord";
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    let function = truth
        .functions
        .iter()
        .find(|function| function.name == "isdigit")
        .unwrap();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    let emitted = emit::emit(
        &AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap()),
        function,
        emit::FUNCTION_TIMEOUT,
    );
    assert!(matches!(emitted, Emitted::C(_)), "{emitted:?}");
    let chosen = BTreeMap::from([("isdigit".to_owned(), emitted)]);
    let config = env.config("copy-avoided");
    let (rows, _) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
    assert_eq!(
        rows[0].outcome.label(),
        "validated",
        "{:?}",
        rows[0].outcome
    );
    let mut config = env.config("copy-at-native-base");
    config.avoid_native_module = false;
    let _hold = hold_image(&env.python, &dll);
    let refused = score::score(&env.score_env(), &config).unwrap_err();
    assert!(
        refused.to_string().contains("keeps every module copy away"),
        "{refused}"
    );
    let (rows, _) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
    println!(
        "copy at the native base: {}",
        serde_json::to_string(&rows[0].outcome).unwrap()
    );
    let work = config.out_dir.join(variant).join("work").join("isdigit");
    let native = load_bases(&work.join("native"));
    let candidate = load_bases(&work.join("od"));
    println!("native {native:?} candidate {candidate:?}");
    assert!(
        !native.is_empty() && candidate.iter().all(|line| native.contains(line)),
        "the copy did not load at the native base: {native:?} {candidate:?}"
    );
    assert_eq!(
        rows[0].outcome.label(),
        "oracle_unavailable{module_copy:native_base}"
    );
}

/// Holds the image section of `dll` mapped in a helper Python process
/// (`LoadLibraryExW` with `DONT_RESOLVE_DLL_REFERENCES`: no code of the DLL
/// runs and no import is resolved) until the guard is dropped. While the
/// section lives, the loader gives every process that loads the same file
/// the same image base, so a module copy whose child does not avoid the
/// native module's range lands exactly where the native module was (the
/// case the avoidance checks exist for), deterministically.
struct ImageHold(std::process::Child);

impl Drop for ImageHold {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn hold_image(python: &Path, dll: &Path) -> ImageHold {
    use std::io::BufRead as _;
    let script = "import ctypes, sys\nk = ctypes.WinDLL('kernel32', use_last_error=True)\nk.LoadLibraryExW.restype = ctypes.c_void_p\nk.LoadLibraryExW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p, ctypes.c_uint32]\nh = k.LoadLibraryExW(sys.argv[1], None, 1)\nprint(hex(h or 0), flush=True)\nsys.stdin.read()\n";
    let mut child = std::process::Command::new(python)
        .arg("-I")
        .arg("-c")
        .arg(script)
        .arg(dll)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    println!("image held at {}", line.trim());
    assert!(
        line.trim().starts_with("0x") && line.trim() != "0x0",
        "{line}"
    );
    ImageHold(child)
}

/// Review M1 on a real binary: a binary linked against an aletheia-core
/// rlib that another worktree compiled (`ALETHEIA_FOREIGN_BINARY`, for
/// example `aletheia.exe` of that worktree's own target) is refused, naming
/// the foreign source path its PDB records (`ALETHEIA_FOREIGN_TREE`, by
/// default `Aletheia-worktrees`).
#[test]
#[ignore = "needs ALETHEIA_FOREIGN_BINARY: a binary built in another worktree"]
fn a_binary_built_from_another_worktree_is_refused() {
    let Some(binary) = std::env::var_os("ALETHEIA_FOREIGN_BINARY").map(PathBuf::from) else {
        eprintln!(
            "NOT RUN: a_binary_built_from_another_worktree_is_refused needs ALETHEIA_FOREIGN_BINARY"
        );
        return;
    };
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let error = provenance::verify_binary(&binary, &root).unwrap_err();
    println!("{error}");
    assert!(error.contains("refused"), "{error}");
    let foreign =
        std::env::var("ALETHEIA_FOREIGN_TREE").unwrap_or_else(|_| "Aletheia-worktrees".to_owned());
    assert!(error.contains(&foreign), "{error}");
}

/// The `.c` files of `dir`, sorted.
fn c_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|entries| {
            entries
                .filter_map(|entry| entry.ok().map(|entry| entry.path()))
                .filter(|path| path.extension().is_some_and(|ext| ext == "c"))
                .collect()
        })
        .unwrap_or_default();
    files.sort();
    files
}

/// WP8 round 6, task A: the positive C subset newly refuses none of the
/// emitted C that round 5 accepted. `ALETHEIA_ROUND5_C` names round 5's
/// full rescore directory; every `<run>/<variant>/c/*.c` there (the scorer
/// writes one only for a row whose C passed stage 3) goes through stage 3's
/// last check ([`emit::checked_c`]) again, and the contract read from the
/// tokens must find exactly the extern declarations the subset's parse
/// reads.
#[test]
#[ignore = "needs ALETHEIA_ROUND5_C: round 5's full rescore directory"]
fn round5_emitted_c_is_not_newly_refused() {
    use aletheia_corpus::score::{contract, subset};
    let Some(dir) = std::env::var_os("ALETHEIA_ROUND5_C").map(PathBuf::from) else {
        eprintln!("NOT RUN: round5_emitted_c_is_not_newly_refused needs ALETHEIA_ROUND5_C");
        return;
    };
    let mut checked = 0usize;
    let mut unique = std::collections::BTreeSet::new();
    let mut refused = Vec::new();
    for run in ["run1", "run2", "pdb1", "pdb2"] {
        let mut variants: Vec<PathBuf> = fs::read_dir(dir.join(run))
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.join("c").is_dir())
            .collect();
        variants.sort();
        for variant in variants {
            for file in c_files(&variant.join("c")) {
                let source = fs::read_to_string(&file).unwrap();
                checked += 1;
                unique.insert(aletheia_corpus::build::sha256_hex(source.as_bytes()));
                match emit::checked_c("func", &source) {
                    Emitted::C(_) => {}
                    other => {
                        refused.push(format!("{}: {other:?}", file.display()));
                        continue;
                    }
                }
                let parsed = subset::check(&source).unwrap();
                let read = contract::read(&source, 0x1_8000_0000, 0x10_0000).unwrap();
                let from_read: Vec<&contract::Prototype> =
                    read.hooks.iter().map(|hook| &hook.prototype).collect();
                let from_parse: Vec<&contract::Prototype> = parsed.externs.iter().collect();
                assert_eq!(from_read, from_parse, "{}", file.display());
                assert_eq!(read.definition, parsed.definition, "{}", file.display());
            }
        }
    }
    println!(
        "round 5 emitted C: {checked} files ({} distinct sources), {} newly refused",
        unique.len(),
        refused.len()
    );
    for line in &refused {
        println!("REFUSED {line}");
    }
    assert!(checked >= 500, "{checked}");
    assert!(refused.is_empty());
}

/// WP8 round 6, task A: the round 5 reviewer's evasion samples
/// (`ALETHEIA_REVIEW_L1`, the review's `l1` directory) as files: every
/// `w_*.c` and every `c_*.c` but the comment-only `c_comment.c` is refused
/// at stage 3 with a typed `c_invalid{construct:<kind>}`.
#[test]
#[ignore = "needs ALETHEIA_REVIEW_L1: the round 5 review's l1 directory"]
fn round5_review_samples_are_refused_as_files() {
    let Some(dir) = std::env::var_os("ALETHEIA_REVIEW_L1").map(PathBuf::from) else {
        eprintln!("NOT RUN: round5_review_samples_are_refused_as_files needs ALETHEIA_REVIEW_L1");
        return;
    };
    let files = c_files(&dir);
    assert!(files.len() >= 24, "{files:?}");
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().into_owned();
        let source = fs::read_to_string(&file).unwrap();
        let emitted = emit::checked_c("func_1000", &source);
        let label = match &emitted {
            Emitted::Invalid { kind, detail } => format!("c_invalid{{{}}} {detail}", kind.as_str()),
            Emitted::C(_) => "C".to_owned(),
            other => format!("{other:?}"),
        };
        println!("{name}: {label}");
        if name == "c_comment.c" {
            assert!(matches!(emitted, Emitted::C(_)), "{name}");
        } else {
            assert!(
                matches!(&emitted, Emitted::Invalid { kind, .. } if kind.as_str().starts_with("construct:")),
                "{name}: {label}"
            );
        }
    }
}

/// The scorer test binary itself, built from this checkout, passes the
/// provenance check and links aletheia-core and aletheia-corpus as rlibs.
#[test]
fn this_scorer_binary_was_compiled_from_this_checkout() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    if !root.join(".git").exists() {
        eprintln!("NOT RUN: this_scorer_binary_was_compiled_from_this_checkout needs the checkout");
        return;
    }
    let own = provenance::verify_running_binary(&root).unwrap();
    println!("{}", serde_json::to_string_pretty(&own).unwrap());
    for name in ["aletheia_core", "aletheia_corpus"] {
        assert!(
            own.dep_info
                .iter()
                .any(|entry| entry.crate_name == name && entry.linked_as == "rlib"),
            "{name}"
        );
    }
    assert!(
        own.dep_info
            .iter()
            .any(|entry| entry.crate_name == "score" && entry.linked_as == "binary")
    );
}

/// The MSVC toolchain alone (no Python or corpus cache), or `None` with a
/// `NOT RUN` line.
fn compiler(test: &str) -> Option<(Compiler, PathBuf)> {
    let found = MsvcToolchain::locate().unwrap();
    corpus_support::require_found(
        "the MSVC x64 toolchain (cl.exe, link.exe, ml64.exe) and a Windows SDK with ucrt.lib",
        found.as_ref().map(|toolchain| toolchain.cl.clone()),
    )?;
    let toolchain = found?;
    let out = std::env::temp_dir().join(format!("aletheia-score-{test}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    Some((Compiler::new(&toolchain).unwrap(), out))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

/// Follow-up (4): each level really compiles at its optimization level.
/// The logged `cl` command line names exactly one of `/Od` and `/O2`, and
/// the code shows it: `return a + 1` is `lea eax, [rcx+1]; ret` at `/O2`,
/// while `/Od` spills the argument to its home slot (`mov [rsp+8], ecx`).
#[test]
fn candidates_compile_at_the_named_level() {
    let Some((compiler, out)) = compiler("levels") else {
        return;
    };
    let unit = recompile::unit("uint32_t func_1000(uint32_t arg1) {\n    return arg1 + 1u;\n}\n");
    let lea_ret: &[u8] = &[0x8d, 0x41, 0x01, 0xc3];
    let spill: &[u8] = &[0x89, 0x4c, 0x24, 0x08];
    for level in Level::ALL {
        let dir = out.join(level.as_str());
        let object = compiler.compile(&dir, "f_1000", &unit, level).unwrap();
        let log = fs::read_to_string(dir.join("f_1000.cl.log")).unwrap();
        let command = log.lines().next().unwrap();
        println!("{command}");
        let args: Vec<&str> = command.split(' ').collect();
        assert_eq!(args[..2], ["command:", "cl.exe"], "{command}");
        for flag in ["/nologo", "/c", "/GS-", "/Zl", "/std:c17", "/W3", "/we4013"] {
            assert!(args.contains(&flag), "{flag}: {command}");
        }
        let (want, other) = match level {
            Level::Od => ("/Od", "/O2"),
            Level::O2 => ("/O2", "/Od"),
        };
        assert_eq!(
            args.iter().filter(|arg| **arg == want).count(),
            1,
            "{command}"
        );
        assert!(!args.contains(&other), "{command}");
        assert!(args.contains(&format!("/DALETHEIA_RT_LEVEL={}", level.macro_value()).as_str()));
        let bytes = fs::read(&object).unwrap();
        match level {
            Level::O2 => {
                assert!(contains(&bytes, lea_ret), "/O2 code is not optimized");
                assert!(!contains(&bytes, spill), "/O2 code spills its argument");
            }
            Level::Od => {
                assert!(contains(&bytes, spill), "/Od code does not spill");
                assert!(!contains(&bytes, lea_ret), "/Od code looks optimized");
            }
        }
    }
    let _ = fs::remove_dir_all(&out);
}

/// The round 6 review's evasion samples e01 and e02 (byte for byte).
const E01: &str = "uint64_t func_1000(uint64_t arg1) {\n    uint64_t CONCURRENCYSAL_H;\n    uint8_t v1;\n    v1 = 0u;\n    return CONCURRENCYSAL_H * (CONCURRENCYSAL_H & v1 + (arg1 - (uint64_t)(CONCURRENCYSAL_H & v1)));\n}\n";
const E02: &str = "void func_1000(uint64_t arg1, uint64_t arg2) {\n    uint64_t CONCURRENCYSAL_H;\n    uint8_t v1;\n    v1 = 0u;\n    CONCURRENCYSAL_H * (CONCURRENCYSAL_H & v1 + (arg1 - (uint64_t)(CONCURRENCYSAL_H & v1))) = (uint8_t)arg2;\n}\n";

/// WP8 round 7, the review's must-fix, at the compiler: the emitted C's
/// translation unit holds no system header, so the only macros it can see
/// are the `/D` flags' (`cl /E /d1PP` of the exact prelude under the exact
/// flags defines nothing). e01's `CONCURRENCYSAL_H` is then an ordinary
/// name that survives preprocessing at both levels (its `*` and `&` stay
/// binary: no raw memory access; and since round 8 it does not compile, as
/// it reads that local uninitialized, `/we4700`), e02 is refused by the subset
/// (`construct:lvalue`) and does not compile either, and a source that uses
/// a flag macro is caught twice: by its name and by `cl /E` giving other
/// tokens.
#[test]
fn the_emitted_unit_sees_only_the_flag_macros() {
    use aletheia_corpus::score::subset::{self, Construct};
    let Some((compiler, out)) = compiler("macros") else {
        return;
    };
    let macros = compiler.macro_names(&out.join("prelude")).unwrap();
    assert_eq!(
        macros.iter().map(String::as_str).collect::<Vec<_>>(),
        ["ALETHEIA_RT_LEVEL", "NDEBUG"]
    );
    assert!(subset::check(E01).is_ok());
    assert_eq!(subset::macro_issue(E01, &macros), None);
    for level in Level::ALL {
        let dir = out.join(level.as_str());
        assert_eq!(
            compiler
                .preprocessed_issue(&dir, "e01", E01, level)
                .unwrap(),
            None,
            "{level:?}"
        );
        // Round 8: it reads its local before writing it, which `/we4700`
        // makes a compile error at both levels.
        let failure = compiler
            .compile(&dir, "e01", &recompile::unit(E01), level)
            .unwrap_err();
        assert!(failure.codes.contains("C4700"), "{}", failure.log);
        let failure = compiler
            .compile(&dir, "e02", &recompile::unit(E02), level)
            .unwrap_err();
        assert!(failure.codes.contains("C2106"), "{}", failure.log);
    }
    assert_eq!(
        subset::check(E02).map(|_| ()).unwrap_err().0,
        Construct::Lvalue
    );
    let flag = "uint64_t func_1000(uint64_t arg1) {\n    return arg1 + NDEBUG;\n}\n";
    assert_eq!(
        subset::macro_issue(flag, &macros).map(|(kind, _)| kind),
        Some(Construct::MacroName)
    );
    let detail = compiler
        .preprocessed_issue(&out.join("flag"), "flag", flag, Level::Od)
        .unwrap()
        .expect("NDEBUG expands");
    assert!(detail.contains("other tokens"), "{detail}");
    let _ = fs::remove_dir_all(&out);
}

/// WP8 round 7: every evasion sample of the round 6 review
/// (`ALETHEIA_REVIEW_EVADE`, its `evade/` directory) through stage 3 as the
/// scorer runs it on the decompiler's C: the subset ([`emit::checked_c`]),
/// the unit's macro set, and `cl /E` at both levels. The samples the round 6
/// subset accepted and that could mislead it (e01 under the old header,
/// e02, e03, e07, e15) are now each refused or, for e01, compile to exactly
/// the checked tokens (a sample passes only when `cl /E` gives back exactly
/// the tokens the subset read).
#[test]
#[ignore = "needs MSVC and ALETHEIA_REVIEW_EVADE: the round 6 review's evade directory"]
fn round6_review_evasions_as_files() {
    use aletheia_corpus::score::subset;
    let Some(dir) = std::env::var_os("ALETHEIA_REVIEW_EVADE").map(PathBuf::from) else {
        eprintln!("NOT RUN: round6_review_evasions_as_files needs ALETHEIA_REVIEW_EVADE");
        return;
    };
    let Some((compiler, out)) = compiler("evade") else {
        return;
    };
    let macros = compiler.macro_names(&out.join("prelude")).unwrap();
    let files: Vec<PathBuf> = c_files(&dir)
        .into_iter()
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with('e'))
        })
        .collect();
    assert_eq!(files.len(), 21, "{files:?}");
    let mut verdicts = BTreeMap::new();
    for file in files {
        let name = file.file_stem().unwrap().to_string_lossy().into_owned();
        let source = fs::read_to_string(&file).unwrap();
        let verdict = match emit::checked_c("func_1000", &source) {
            Emitted::Invalid { kind, .. } => kind.as_str().to_owned(),
            Emitted::C(_) => match subset::macro_issue(&source, &macros) {
                Some((kind, _)) => kind.as_str().to_owned(),
                None => {
                    let mut verdict = "C".to_owned();
                    for level in Level::ALL {
                        match compiler.preprocessed_issue(
                            &out.join(level.as_str()),
                            &name,
                            &source,
                            level,
                        ) {
                            Ok(None) => {}
                            Ok(Some(detail)) => {
                                verdict = format!("construct:preprocessed ({detail})");
                            }
                            Err(failure) => {
                                verdict =
                                    format!("construct:preprocessed (cl /E: {})", failure.codes);
                            }
                        }
                    }
                    verdict
                }
            },
            other => format!("{other:?}"),
        };
        println!("{name}: {verdict}");
        verdicts.insert(name, verdict);
    }
    for (name, expected) in [
        ("e01_vanish_read", "C"),
        ("e02_vanish_write", "construct:lvalue"),
        ("e03_sibling_protos", "construct:redeclared"),
        ("e07_shadow_sibling", "construct:redeclared"),
        ("e15_label_macro", "construct:macro_name"),
        ("e16_vanish_param", "C"),
        ("e14_csalcat", "construct:undeclared"),
        ("e21_dup_same_scope", "construct:redeclared"),
    ] {
        assert_eq!(verdicts[name], expected, "{name}");
    }
    let _ = fs::remove_dir_all(&out);
}

/// WP8 round 7, review part (a): a stand-in for musl `strlen` (ord_musl_string
/// at /O2) that is right and then adds bits 32 to 42 of its argument, an
/// arena address. Those bits are zero at every recorded arena base, so at
/// the first base it matches the native run by construction; at the second
/// base (bits 16 to 42 non-zero) it does not, and the row now diverges
/// there. Round 8 (review Low 2): a stand-in that adds bit 34 alone, which
/// the first base (0x2000...) and the second share, matches at both and
/// diverges only at the third base. The same stand-in without the added
/// bits validates at all three.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn an_address_dependent_result_diverges_at_the_second_arena_base() {
    let Some(env) = env("an_address_dependent_result_diverges_at_the_second_arena_base") else {
        return;
    };
    assert_ne!((runner::SECOND_ARENA_BASE >> 32) & 0x7ff, 0);
    assert_eq!(runner::SECOND_ARENA_BASE & 0xffff, 0);
    assert_ne!(runner::SECOND_ARENA_BASE & (1 << 31), 0);
    for base in ARENA_BASES {
        assert_eq!(base & ((1 << 43) - 1), 0, "{base:#x}");
    }
    let variant = "ord_musl_string@msvc-o2-ord";
    let rva = truth_rva(&env, variant, "musl_strlen");
    let strlen = |extra: &str| {
        c_fn(
            "uint64_t",
            rva,
            "uint64_t arg1",
            &format!(
                "    extern uint8_t load_u8(uint64_t address);\n    uint64_t n = 0u;\n    while (load_u8(arg1 + n) != 0u) {{\n        n = n + 1u;\n    }}\n    return n{extra};"
            ),
        )
    };
    for (name, extra, expected) in [
        ("plain", "", "validated"),
        (
            "address",
            " + ((arg1 >> 32) & 0x7ffu)",
            "diverge{od,return}",
        ),
        ("bit34", " + ((arg1 >> 34) & 1u)", "diverge{od,return}"),
    ] {
        let chosen = BTreeMap::from([("musl_strlen".to_owned(), strlen(extra))]);
        let config = env.config(&format!("arena-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
        let row = rows.iter().find(|row| row.export == "musl_strlen").unwrap();
        println!("{name}: {}", serde_json::to_string(&row.outcome).unwrap());
        assert_eq!(row.outcome.label(), expected, "{name}");
        if let RowOutcome::Diverge { detail, .. } = &row.outcome {
            let at = if name == "bit34" {
                runner::THIRD_ARENA_BASE
            } else {
                runner::SECOND_ARENA_BASE
            };
            assert!(
                detail.contains(&format!("extra arena base {at:#x}")),
                "{detail}"
            );
        }
        // Every base ran: a record of each, the extra ones at their base.
        let records = config.out_dir.join(variant).join("records");
        for (tag, base) in [
            ("base2", runner::SECOND_ARENA_BASE),
            ("base3", runner::THIRD_ARENA_BASE),
        ] {
            let record: serde_json::Value = serde_json::from_slice(
                &fs::read(records.join(format!("musl_strlen.{tag}.native.json"))).unwrap(),
            )
            .unwrap();
            assert_eq!(
                record["arena"]["bases"],
                serde_json::json!([format!("{base:#018x}")])
            );
        }
        assert!(records.join("musl_strlen.native.json").is_file());
    }
}

/// WP8 round 8 (review Low 3): the decompiler path of the scorer (no test
/// stand-in) runs the round 7 translation checks on every row's C. One
/// real variant, ord_musl_ctype at /O2, scored as a scorecard scores it:
/// every row that reached C leaves the `cl /E` artefact of each level
/// (`build/<level>/pp_<rva>.c`, the unit the check preprocessed), and an
/// injected macro name (`arg1`, added to the unit's macro set) refuses
/// every row whose C uses it as `c_invalid{construct:macro_name}` before
/// any build. With the matching PDB, ord_xxhash at /O2 runs the same check
/// on its local callee (`pp_local_1170.c`).
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn the_decompiler_path_runs_the_translation_checks() {
    let Some(env) = env("the_decompiler_path_runs_the_translation_checks") else {
        return;
    };
    let variant = "ord_musl_ctype@msvc-o2-ord";
    let none = std::collections::BTreeSet::new();
    let config = env.config("decompiled-ctype");
    let (rows, _) =
        score::score_variant_decompiled(&env.score_env(), &config, variant, false, &none).unwrap();
    let reached: Vec<&ScoredRow> = rows.iter().filter(|row| row.c_sha256.is_some()).collect();
    assert!(reached.len() >= 10, "{}", reached.len());
    for row in &reached {
        for level in Level::ALL {
            let unit = config
                .out_dir
                .join(variant)
                .join("build")
                .join(level.as_str())
                .join(format!("pp_{:x}.c", row.rva));
            let text = fs::read_to_string(&unit)
                .unwrap_or_else(|_| panic!("{}: no {}", row.export, unit.display()));
            assert!(text.starts_with(recompile::PRELUDE), "{}", unit.display());
        }
    }
    println!(
        "{} of {} rows reached C and were preprocessed at both levels",
        reached.len(),
        rows.len()
    );
    let injected = std::collections::BTreeSet::from(["arg1".to_owned()]);
    let config = env.config("decompiled-ctype-injected");
    let (refused, built) =
        score::score_variant_decompiled(&env.score_env(), &config, variant, false, &injected)
            .unwrap();
    let mut count = 0;
    for (row, before) in refused.iter().zip(&rows) {
        if before.c_sha256.is_some() {
            assert_eq!(
                row.outcome.label(),
                "c_invalid{construct:macro_name}",
                "{}",
                row.export
            );
            count += 1;
        }
    }
    assert_eq!(count, reached.len());
    assert!(built.iter().all(|build| build.functions == 0), "{built:?}");
    // The local-callee path, with the matching PDB.
    let xxhash = "ord_xxhash@msvc-o2-ord";
    let config = env.config("decompiled-xxhash");
    let (rows, _) =
        score::score_variant_decompiled(&env.score_env(), &config, xxhash, true, &none).unwrap();
    let digest = rows
        .iter()
        .find(|row| row.export == "XXH32_digest")
        .unwrap();
    println!(
        "XXH32_digest with its PDB: {}",
        serde_json::to_string(&digest.outcome).unwrap()
    );
    assert!(digest.outcome.is_validated(), "{:?}", digest.outcome);
    for level in Level::ALL {
        let unit = config
            .out_dir
            .join(xxhash)
            .join("build")
            .join(level.as_str())
            .join("pp_local_1170.c");
        assert!(unit.is_file(), "{}", unit.display());
    }
}

/// WP8 round 8 (review Low 4): candidates compile with `/we4700` (reading
/// an uninitialized local is an error). A local read before any write is
/// refused at both levels; every distinct emitted C of a scorecard
/// directory (`ALETHEIA_ROUND5_C`, its `<run>/<variant>/c/*.c`) still
/// compiles at both levels, so the flag refuses no row the decompiler gave
/// before.
#[test]
fn uninitialized_locals_do_not_compile() {
    let Some((compiler, out)) = compiler("we4700") else {
        return;
    };
    let source =
        "uint64_t func_1000(uint64_t arg1) {\n    uint64_t v1;\n    return v1 + arg1;\n}\n";
    for level in Level::ALL {
        let failure = compiler
            .compile(
                &out.join(level.as_str()),
                "uninit",
                &recompile::unit(source),
                level,
            )
            .unwrap_err();
        assert!(failure.codes.contains("C4700"), "{}", failure.log);
    }
    let Some(dir) = std::env::var_os("ALETHEIA_ROUND5_C").map(PathBuf::from) else {
        eprintln!(
            "NOT RUN (corpus part): uninitialized_locals_do_not_compile needs ALETHEIA_ROUND5_C"
        );
        let _ = fs::remove_dir_all(&out);
        return;
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut failed = Vec::new();
    for run in ["run1", "pdb1"] {
        let mut variants: Vec<PathBuf> = fs::read_dir(dir.join(run))
            .unwrap()
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| path.join("c").is_dir())
            .collect();
        variants.sort();
        for variant in variants {
            for file in c_files(&variant.join("c")) {
                let source = fs::read_to_string(&file).unwrap();
                if !seen.insert(aletheia_corpus::build::sha256_hex(source.as_bytes())) {
                    continue;
                }
                for level in Level::ALL {
                    let stem = format!("c{}", seen.len());
                    if let Err(failure) = compiler.compile(
                        &out.join(level.as_str()),
                        &stem,
                        &recompile::unit(&source),
                        level,
                    ) {
                        failed.push(format!("{} {level:?}: {}", file.display(), failure.codes));
                    }
                }
            }
        }
    }
    println!("{} distinct emitted C compiled with /we4700", seen.len());
    for line in &failed {
        println!("FAILED {line}");
    }
    let _ = fs::remove_dir_all(&out);
    assert!(
        failed.iter().all(|line| !line.contains("C4700")),
        "{failed:#?}"
    );
}

/// Follow-up (5), at the compiler: `/we4013` makes an implicitly declared
/// call an error at both levels, and a DLL that calls the C runtime has an
/// import table, which [`score::candidate_imports`] reports (the scorer
/// refuses any candidate for which it is not empty).
#[test]
fn implicit_calls_fail_and_runtime_calls_import() {
    let Some((compiler, out)) = compiler("refusals") else {
        return;
    };
    let implicit =
        recompile::unit("uint32_t func_1000(uint32_t arg1) {\n    return helper(arg1);\n}\n");
    for level in Level::ALL {
        let failure = compiler
            .compile(&out.join(level.as_str()), "implicit", &implicit, level)
            .unwrap_err();
        assert_eq!(failure.codes, "C4013", "{}", failure.log);
    }
    let runtime = recompile::unit(
        "uint32_t toupper(uint32_t);\nuint32_t func_1000(uint32_t arg1) {\n    return toupper(arg1);\n}\n#pragma comment(linker, \"/EXPORT:f=func_1000\")\n",
    );
    let dir = out.join("import");
    let object = compiler
        .compile(&dir, "calls", &runtime, Level::Od)
        .unwrap();
    let dll = compiler.link(&dir, "calls", &[object]).unwrap();
    let imports = score::candidate_imports(&fs::read(&dll).unwrap()).unwrap();
    assert_eq!(imports, ["api-ms-win-crt-string-l1-1-0.dll!toupper"]);
    let log = fs::read_to_string(dir.join("calls.link.log")).unwrap();
    assert!(
        log.starts_with("command: link.exe /NOLOGO /DLL /NOENTRY /NODEFAULTLIB"),
        "{log}"
    );
    let _ = fs::remove_dir_all(&out);
}

/// The emitted C of `rva` with the given prototype line parts.
fn c_fn(result: &str, rva: u64, params: &str, body: &str) -> Emitted {
    Emitted::C(EmittedC {
        name: format!("func_{rva:x}"),
        source: format!("{result} func_{rva:x}({params}) {{\n{body}\n}}\n"),
    })
}

/// The truth RVA of `export` in `variant`.
fn truth_rva(env: &Env, variant: &str, export: &str) -> u64 {
    let id = VariantId::parse(variant).unwrap();
    let frozen = env
        .record
        .variants
        .iter()
        .find(|item| item.variant == id)
        .unwrap();
    let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
    truth
        .functions
        .iter()
        .find(|function| function.name == export)
        .unwrap()
        .rva
}

/// The `(dll, symbol)` imports of the frozen DLL of `variant`.
fn frozen_imports(env: &Env, variant: &str) -> std::collections::BTreeSet<(String, String)> {
    let id = VariantId::parse(variant).unwrap();
    let dll = frozen_dll(
        &env.corpus,
        &env.record,
        &id,
        &env.toolchain,
        &env.id,
        &env.cache,
    )
    .unwrap();
    score::imports::image_imports(&fs::read(dll).unwrap()).unwrap()
}

const HEAP_FREE: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__free";
const HEAP_MALLOC: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__malloc";
const STRING_STRLEN: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dstring_2dl1_2d1_2d0__strlen";
const STRING_TOUPPER: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dstring_2dl1_2d1_2d0__toupper";
const STRING_STRCMP: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dstring_2dl1_2d1_2d0__strcmp";
const VCRT_MEMSET: &str = "aletheia_import_vcruntime140__memset";
const UTILITY_ABS: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dutility_2dl1_2d1_2d0__abs";

/// Task A on real candidates: import hooks reach the frozen DLL's own
/// interposed imports through the dispatch table. In ord_xxhash at /O2
/// (heap imports, ordered events): a correct `free` and `malloc` validate,
/// a `free` of a wrong pointer diverges on events, and an unknown import,
/// an allowlisted import the DLL does not have, and a declaration that is
/// not the pinned prototype are refused. In ord_gap_crt at /Od: `strlen`,
/// `memset` (forwarded, memory effect only), `toupper` (logged events),
/// and `strcmp` validate when right and diverge when an argument is wrong.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and candidates"]
fn scorer_import_hooks_on_real_candidates() {
    let Some(env) = env("scorer_import_hooks_on_real_candidates") else {
        return;
    };
    let heap = "api-ms-win-crt-heap-l1-1-0.dll";
    // ord_xxhash at /O2.
    let xxhash = "ord_xxhash@msvc-o2-ord";
    let imports = frozen_imports(&env, xxhash);
    println!("{xxhash} imports {imports:?}");
    for symbol in ["free", "malloc"] {
        assert!(
            imports.contains(&(heap.to_owned(), symbol.to_owned())),
            "{symbol}"
        );
    }
    let rva = |export: &str| truth_rva(&env, xxhash, export);
    let free_decl = format!("    extern void {HEAP_FREE}(uint64_t p_memory);\n");
    let malloc_decl = format!("    extern uint64_t {HEAP_MALLOC}(uint64_t size);\n");
    let mut chosen = BTreeMap::new();
    chosen.insert(
        "XXH32_freeState".to_owned(),
        c_fn(
            "uint32_t",
            rva("XXH32_freeState"),
            "uint64_t arg1",
            &format!("{free_decl}    {HEAP_FREE}(arg1);\n    return 0u;"),
        ),
    );
    // A wrong argument: the free event names another pointer.
    chosen.insert(
        "XXH64_freeState".to_owned(),
        c_fn(
            "uint32_t",
            rva("XXH64_freeState"),
            "uint64_t arg1",
            &format!("{free_decl}    {HEAP_FREE}(arg1 + 16u);\n    return 0u;"),
        ),
    );
    // malloc of sizeof(XXH32_state_t) (48 bytes): a bump-allocator block.
    chosen.insert(
        "XXH32_createState".to_owned(),
        c_fn(
            "uint64_t",
            rva("XXH32_createState"),
            "void",
            &format!("{malloc_decl}    return {HEAP_MALLOC}(48u);"),
        ),
    );
    // The pinned malloc takes a 64-bit size: a 32-bit one is refused.
    chosen.insert(
        "XXH64_createState".to_owned(),
        c_fn(
            "uint64_t",
            rva("XXH64_createState"),
            "void",
            &format!(
                "    extern uint64_t {HEAP_MALLOC}(uint32_t size);\n    return {HEAP_MALLOC}(88u);"
            ),
        ),
    );
    // Not on the D1 allowlist.
    chosen.insert(
        "XXH32_copyState".to_owned(),
        c_fn(
            "void",
            rva("XXH32_copyState"),
            "uint64_t arg1, uint64_t arg2",
            "    extern void aletheia_import_kernel32__Sleep(uint32_t);\n    (void)arg1; (void)arg2;\n    aletheia_import_kernel32__Sleep(0u);",
        ),
    );
    // Allowlisted, but this frozen DLL does not import it.
    chosen.insert(
        "XXH64_copyState".to_owned(),
        c_fn(
            "void",
            rva("XXH64_copyState"),
            "uint64_t arg1, uint64_t arg2",
            &format!(
                "    extern uint32_t {UTILITY_ABS}(uint32_t);\n    (void)arg2;\n    (void){UTILITY_ABS}((uint32_t)arg1);"
            ),
        ),
    );
    let config = env.config("imports-xxhash");
    let (rows, built) = score::score_rows(&env.score_env(), &config, xxhash, &chosen).unwrap();
    let label = |export: &str| {
        rows.iter()
            .find(|row| row.export == export)
            .unwrap()
            .outcome
            .label()
    };
    for row in &rows {
        println!(
            "{} {}",
            row.export,
            serde_json::to_string(&row.outcome).unwrap()
        );
    }
    assert_eq!(label("XXH32_freeState"), "validated");
    assert_eq!(label("XXH64_freeState"), "diverge{od,events}");
    assert_eq!(label("XXH32_createState"), "validated");
    assert_eq!(
        label("XXH64_createState"),
        format!("oracle_unavailable{{hook:import:parameter:{heap}!malloc}}")
    );
    assert_eq!(
        label("XXH32_copyState"),
        "oracle_unavailable{hook:import:not_allowed:kernel32!Sleep}"
    );
    assert_eq!(
        label("XXH64_copyState"),
        "oracle_unavailable{hook:import:not_imported:api-ms-win-crt-utility-l1-1-0!abs}"
    );
    // All six link (refused hooks are stubs), and the candidates carry no
    // import table.
    assert!(built.iter().all(|build| build.functions == 6), "{built:?}");
    for level in ["od", "o2"] {
        let dll = config
            .out_dir
            .join(xxhash)
            .join("build")
            .join(level)
            .join("candidate.dll");
        let bytes = fs::read(&dll).unwrap();
        assert!(score::candidate_imports(&bytes).unwrap().is_empty());
        let runtime = fs::read_to_string(dll.with_file_name("candidate_runtime.c")).unwrap();
        assert!(
            runtime.contains(&format!(
                "aletheia_rt_import_names[] = \"{heap}!free\\000{heap}!malloc\\000\";"
            )),
            "{runtime}"
        );
    }
    // The candidate record lists the dispatch slots with the module's
    // dispositions.
    let record = fs::read(
        config
            .out_dir
            .join(xxhash)
            .join("records")
            .join("XXH32_freeState.od.json"),
    )
    .unwrap();
    let record: serde_json::Value = serde_json::from_slice(&record).unwrap();
    let dispatch: Vec<(String, String, String)> = record["imports"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["image"] == "candidate_dispatch")
        .map(|item| {
            (
                item["dll"].as_str().unwrap().to_owned(),
                item["symbol"].as_str().unwrap().to_owned(),
                item["disposition"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        dispatch,
        [
            (heap.to_owned(), "free".to_owned(), "heap".to_owned()),
            (heap.to_owned(), "malloc".to_owned(), "heap".to_owned()),
        ]
    );

    // ord_gap_crt at /Od: forwarded and logged imports, right and wrong.
    let crt = "ord_gap_crt@msvc-od-ord";
    let imports = frozen_imports(&env, crt);
    println!("{crt} imports {imports:?}");
    let rva = |export: &str| truth_rva(&env, crt, export);
    let upper = |argument: &str| {
        c_fn(
            "uint64_t",
            rva("upper_pad_copy"),
            "uint64_t arg1, uint64_t arg2, uint64_t arg3",
            &format!(
                "    extern uint64_t {STRING_STRLEN}(uint64_t);\n\
                 \x20   extern uint32_t {STRING_TOUPPER}(uint32_t);\n\
                 \x20   extern uint64_t {VCRT_MEMSET}(uint64_t, uint32_t, uint64_t);\n\
                 \x20   extern uint8_t load_u8(uint64_t address);\n\
                 \x20   extern void store_u8(uint64_t address, uint8_t value);\n\
                 \x20   uint64_t length;\n\
                 \x20   uint64_t i;\n\
                 \x20   if (arg2 == 0u) {{\n        return 0u;\n    }}\n\
                 \x20   length = {STRING_STRLEN}(arg3);\n\
                 \x20   if (length >= arg2) {{\n        length = arg2 - 1u;\n    }}\n\
                 \x20   for (i = 0u; i < length; i++) {{\n\
                 \x20       store_u8(arg1 + i, (uint8_t){STRING_TOUPPER}({argument}));\n\
                 \x20   }}\n\
                 \x20   (void){VCRT_MEMSET}(arg1 + length, 0u, arg2 - length);\n\
                 \x20   return length;"
            ),
        )
    };
    let names = |offset: &str| {
        c_fn(
            "uint32_t",
            rva("count_name_matches"),
            "uint64_t arg1, uint64_t arg2, uint64_t arg3, uint64_t arg4",
            &format!(
                "    extern uint32_t {STRING_STRCMP}(uint64_t, uint64_t);\n\
                 \x20   uint32_t matches = 0u;\n\
                 \x20   uint64_t i;\n\
                 \x20   for (i = 0u; i < arg3; i++) {{\n\
                 \x20       if ({STRING_STRCMP}(arg1 + i * arg2{offset}, arg4) == 0u) {{\n\
                 \x20           matches++;\n\
                 \x20       }}\n\
                 \x20   }}\n\
                 \x20   return matches;"
            ),
        )
    };
    let cases = [
        (
            "right",
            upper("(uint32_t)load_u8(arg3 + i)"),
            names(""),
            "validated",
            "validated",
        ),
        (
            "wrong",
            upper("(uint32_t)load_u8(arg3 + i) ^ 1u"),
            names(" + 1u"),
            "diverge{od,events}",
            "diverge{od,return}",
        ),
    ];
    for (name, upper_c, names_c, expect_upper, expect_names) in cases {
        let mut chosen = BTreeMap::new();
        chosen.insert("upper_pad_copy".to_owned(), upper_c);
        chosen.insert("count_name_matches".to_owned(), names_c);
        let config = env.config(&format!("imports-crt-{name}"));
        let (rows, _) = score::score_rows(&env.score_env(), &config, crt, &chosen).unwrap();
        let label = |export: &str| {
            rows.iter()
                .find(|row| row.export == export)
                .unwrap()
                .outcome
                .clone()
        };
        println!(
            "{name}: upper_pad_copy {} count_name_matches {}",
            serde_json::to_string(&label("upper_pad_copy")).unwrap(),
            serde_json::to_string(&label("count_name_matches")).unwrap()
        );
        assert_eq!(label("upper_pad_copy").label(), expect_upper, "{name}");
        assert_eq!(label("count_name_matches").label(), expect_names, "{name}");
    }
}

/// Follow-up (5): an implicitly declared call fails to build (`/we4013`),
/// and C that links against a C runtime import (here a non-`extern`
/// block-scope prototype the contract does not read) is refused for its
/// import table, at both stages of the real scorer.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; builds candidates"]
fn scorer_build_refusals() {
    let Some(env) = env("scorer_build_refusals") else {
        return;
    };
    let variant = "ord_musl_ctype@msvc-o2-ord";
    let rva = |export: &str| truth_rva(&env, variant, export);
    let mut chosen = BTreeMap::new();
    chosen.insert(
        "isalnum".to_owned(),
        c(rva("isalnum"), "    return undeclared_helper(arg1);"),
    );
    chosen.insert(
        "ispunct".to_owned(),
        c(
            rva("ispunct"),
            "    uint32_t toupper(uint32_t);\n    return toupper(arg1) == arg1 ? 0u : 1u;",
        ),
    );
    chosen.insert(
        "isdigit".to_owned(),
        c(rva("isdigit"), "    return arg1 - 48u < 10u;"),
    );
    let config = env.config("build-refusals");
    let (rows, built) = score::score_rows(&env.score_env(), &config, variant, &chosen).unwrap();
    let outcome = |export: &str| {
        rows.iter()
            .find(|row| row.export == export)
            .unwrap()
            .outcome
            .clone()
    };
    for row in &rows {
        println!(
            "{} {}",
            row.export,
            serde_json::to_string(&row.outcome).unwrap()
        );
    }
    assert_eq!(
        outcome("isalnum"),
        RowOutcome::RecompileError {
            level: Level::Od,
            detail: "compile:C4013".to_owned(),
        }
    );
    match outcome("ispunct") {
        RowOutcome::RecompileError { level, detail } => {
            assert_eq!(level, Level::Od);
            assert!(
                detail.starts_with("link:imports:") && detail.contains("!toupper"),
                "{detail}"
            );
        }
        other => panic!("ispunct: {other:?}"),
    }
    assert!(outcome("isdigit").is_validated());
    assert!(built.iter().all(|build| build.functions == 1), "{built:?}");
}

/// Codex's focused return rerun (D:/Aletheia-build/c-return-width-20261129):
/// the projected C of the five /O2 identities that diverged on a void
/// result, read from the preview reports in `ALETHEIA_RETURN_REPORTS`,
/// through stages 3 to 7 as the scorer runs them.
#[test]
#[ignore = "needs MSVC, Python, ALETHEIA_CORPUS_DIR, and ALETHEIA_RETURN_REPORTS"]
fn focused_return_rerun() {
    use aletheia_core::decompile::{DecompileReport, DecompiledFunction};
    use aletheia_core::ir;
    let Some(env) = env("focused_return_rerun") else {
        return;
    };
    let Some(reports) = std::env::var_os("ALETHEIA_RETURN_REPORTS").map(PathBuf::from) else {
        eprintln!("NOT RUN: focused_return_rerun needs ALETHEIA_RETURN_REPORTS");
        return;
    };
    let targets = [
        ("ord_musl_string@msvc-o2-ord", "musl_strncmp"),
        ("ord_musl_string@msvc-o2-ord", "musl___memrchr"),
        ("ord_gap_records@msvc-o2-ord", "list_reverse"),
        ("ord_gap_records@msvc-o2-ord", "list_remove_key"),
        ("ord_rxi_map@msvc-o2-ord", "map_next_"),
    ];
    let mut by_variant: BTreeMap<&str, BTreeMap<String, Emitted>> = BTreeMap::new();
    for (variant, export) in targets {
        let id = VariantId::parse(variant).unwrap();
        let frozen = env
            .record
            .variants
            .iter()
            .find(|item| item.variant == id)
            .unwrap();
        let truth = Truth::load(env.root.join(&frozen.truth.path)).unwrap();
        let function = truth
            .functions
            .iter()
            .find(|function| function.name == export)
            .unwrap();
        let text = fs::read(reports.join(format!("return-{export}.json"))).unwrap();
        let report: serde_json::Value = serde_json::from_slice(&text).unwrap();
        // The report is of the frozen DLL.
        let path = report["path"].as_str().unwrap();
        let bytes = fs::read(path).unwrap();
        assert_eq!(
            aletheia_corpus::build::sha256_hex(&bytes),
            frozen.dll_sha256,
            "{export}"
        );
        let decompiled: DecompiledFunction =
            serde_json::from_value(report["decompiled"].clone()).unwrap();
        let lifted: ir::Function = serde_json::from_value(report["ir"].clone()).unwrap();
        let emitted = emit::classify(&DecompileReport::from(decompiled), &lifted, function);
        assert!(matches!(emitted, Emitted::C(_)), "{export}: {emitted:?}");
        by_variant
            .entry(variant)
            .or_default()
            .insert(export.to_owned(), emitted);
    }
    let mut summary = String::new();
    for (variant, chosen) in &by_variant {
        let config = env.config(&format!("returns-{variant}"));
        let (rows, built) = score::score_rows(&env.score_env(), &config, variant, chosen).unwrap();
        for build in &built {
            summary.push_str(&format!(
                "{variant} candidate {:?}: {} functions, {:?}\n",
                build.level, build.functions, build.dll_sha256
            ));
        }
        for row in rows {
            summary.push_str(&format!(
                "{variant} {} planned {}: {}\n",
                row.export,
                row.planned_cases,
                serde_json::to_string(&row.outcome).unwrap()
            ));
        }
    }
    println!("{summary}");
    fs::write(env.out.join("focused-returns.txt"), summary).unwrap();
}
