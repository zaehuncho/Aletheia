//! Corpus WP6 acceptance: the native oracle over the frozen corpus, and the
//! negative oracle tests (frozen README section 4; CODEX-REVIEW.md).
//!
//! Every test here is ignored by default: it needs MSVC (to build the frozen
//! DLLs, the FP probe, and the stand-ins), a 64-bit Windows Python
//! (`ALETHEIA_PYTHON`, else `python` on `PATH`), and `ALETHEIA_CORPUS_DIR`
//! (the WP4 build cache). Outputs go to `ALETHEIA_ORACLE_OUT` when it is
//! set, else to `<cache>/oracle`. Without a tool a test prints `NOT RUN`
//! (or fails under `ALETHEIA_REQUIRE_TOOLCHAIN`).
//!
//! The tests execute only the frozen, hash-verified corpus DLLs, the
//! in-repo FP probe, and stand-in DLLs built here from the in-repo C in
//! `tests/oracle_standins/`. They never run Aletheia's analysis or
//! decompiler.

#[path = "../../test-support/corpus.rs"]
mod corpus_support;
#[path = "../../test-support/msvc.rs"]
mod msvc_support;

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::build::msvc::{self, MsvcToolchain, ORDINARY_LIBRARIES, ToolchainId};
use aletheia_corpus::build::sha256_hex;
use aletheia_corpus::freeze::{FreezeRecord, RECORD_PATH, ordinary_variants};
use aletheia_corpus::manifest::{Corpus, VariantId};
use aletheia_corpus::oracle::compare::{self, CompareMode, Field, Outcome};
use aletheia_corpus::oracle::probe::{ProbeDll, build_probe};
use aletheia_corpus::oracle::record::{CaseStatus, EventKind, OracleRecord, Patch, PointerClass};
use aletheia_corpus::oracle::runner::{
    self, Candidate, DEFAULT_CASE_TIMEOUT, DEFAULT_LIMITS, DEFAULT_WALL, NativeSelection,
    OracleConfig, frozen_dll, run_candidate, run_native, run_native_selected,
};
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
    probe: ProbeDll,
}

impl Env {
    fn config(&self, work: &str) -> OracleConfig {
        OracleConfig {
            python: self.python.clone(),
            work_dir: self.out.join("work").join(work),
            probe: self.probe.clone(),
            limits: DEFAULT_LIMITS,
            wall: DEFAULT_WALL,
            case_timeout: DEFAULT_CASE_TIMEOUT,
            arena_bases: runner::ARENA_BASES.to_vec(),
        }
    }

    fn variant(&self, text: &str) -> VariantId {
        VariantId::parse(text).unwrap()
    }

    fn dll(&self, variant: &VariantId) -> PathBuf {
        frozen_dll(
            &self.corpus,
            &self.record,
            variant,
            &self.toolchain,
            &self.id,
            &self.cache,
        )
        .unwrap()
    }

    fn native(&self, variant: &str) -> (VariantId, PathBuf, OracleRecord) {
        let variant = self.variant(variant);
        let dll = self.dll(&variant);
        let record = run_native(
            &self.config("native"),
            &self.corpus,
            &self.record,
            &variant,
            &dll,
        )
        .unwrap();
        assert!(record.unavailable.is_none(), "{:?}", record.unavailable);
        (variant, dll, record)
    }

    fn truth(&self, variant: &VariantId) -> Truth {
        let frozen = self
            .record
            .variants
            .iter()
            .find(|item| item.variant == *variant)
            .unwrap();
        Truth::load(self.root.join(&frozen.truth.path)).unwrap()
    }

    /// Builds `source` (a file in `tests/oracle_standins/`, with `defines`
    /// prepended) with the frozen `/O2` recipe's compiler flags (minus
    /// debug information) and links it as a `/NOENTRY` DLL against the C
    /// runtime import libraries.
    fn standin(&self, source: &str, defines: &str, name: &str) -> (PathBuf, String) {
        let dir = self.out.join("standins").join(name);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let text = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/oracle_standins")
                .join(source),
        )
        .unwrap();
        let file = dir.join(format!("{name}.c"));
        fs::write(&file, format!("{defines}\n{text}")).unwrap();
        let flags: Vec<OsString> = [
            "/nologo", "/c", "/O2", "/GS-", "/Zl", "/std:c17", "/W3", "/DNDEBUG", "/Brepro",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let link: Vec<OsString> = [
            "/NOLOGO",
            "/DLL",
            "/NOENTRY",
            "/NODEFAULTLIB",
            "/MACHINE:X64",
            "/INCREMENTAL:NO",
            "/NOIMPLIB",
            "/Brepro",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let libraries: Vec<PathBuf> = ORDINARY_LIBRARIES
            .iter()
            .map(|name| self.toolchain.library(name).unwrap())
            .chain(
                defines
                    .contains("STANDIN_KERNEL32")
                    .then(|| self.toolchain.library("kernel32.lib").unwrap()),
            )
            .collect();
        let built = msvc_support::build_objects_fixture_for(
            msvc_support::MsvcTarget::X64,
            &self.toolchain.cl,
            &[file],
            &dir,
            name,
            &flags,
            &self.toolchain.include_dirs,
            &link,
            &libraries,
        )
        .unwrap_or_else(|error| panic!("stand-in {name} did not build: {error:?}"));
        let bytes = fs::read(&built.dll).unwrap();
        (built.dll, sha256_hex(&bytes))
    }

    fn candidate(
        &self,
        variant: &VariantId,
        dll: &Path,
        native: &OracleRecord,
        candidate: Candidate,
    ) -> OracleRecord {
        let candidate = Candidate {
            arena_index: native.arena.base_index,
            split_after: runner::native_splits(native),
            ..candidate
        };
        run_candidate(
            &self.config("candidate"),
            &self.corpus,
            &self.record,
            variant,
            dll,
            &candidate,
        )
        .unwrap()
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
    let out = std::env::var_os("ALETHEIA_ORACLE_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(|| cache.join("oracle"));
    fs::create_dir_all(&out).unwrap();
    let root = fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap();
    let corpus = Corpus::load(&root).unwrap();
    let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
    let id = toolchain.identify(&ORDINARY_LIBRARIES).unwrap();
    let mismatches = record.check_sources(&corpus, &id).unwrap();
    assert!(mismatches.is_empty(), "{mismatches:#?}");
    let probe = build_probe(&toolchain, &out.join("probe")).unwrap();
    Some(Env {
        root,
        corpus,
        record,
        toolchain,
        id,
        cache,
        out,
        python,
        probe,
    })
}

/// The outcome of every compared case of `export`.
fn outcomes_of(outcomes: &[compare::CaseOutcome], export: &str) -> Vec<Outcome> {
    outcomes
        .iter()
        .filter(|item| item.export == export && item.outcome != Outcome::NotRun)
        .map(|item| item.outcome.clone())
        .collect()
}

fn assert_all_validated(outcomes: &[compare::CaseOutcome], export: &str) {
    let list = outcomes_of(outcomes, export);
    assert!(!list.is_empty(), "no compared case of {export}");
    for outcome in &list {
        assert!(
            matches!(outcome, Outcome::Validated | Outcome::Unavailable { .. }),
            "{export}: {outcome:?}"
        );
    }
    assert!(
        list.contains(&Outcome::Validated),
        "{export}: nothing validated: {list:?}"
    );
}

fn assert_some_diverge(outcomes: &[compare::CaseOutcome], export: &str, field: Field) -> String {
    let list = outcomes_of(outcomes, export);
    let found = list.iter().find_map(|outcome| match outcome {
        Outcome::Diverge {
            field: found,
            detail,
        } if *found == field => Some(detail.clone()),
        _ => None,
    });
    found.unwrap_or_else(|| panic!("{export}: no diverge{{{field:?}}}: {list:?}"))
}

// ---------------------------------------------------------------------------
// Acceptance: all 38 variants, twice, identical records
// ---------------------------------------------------------------------------

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs the 38 frozen DLLs twice"]
fn native_oracle_all_variants_twice() {
    let Some(env) = env("native_oracle_all_variants_twice") else {
        return;
    };
    let variants = ordinary_variants(&env.corpus);
    assert_eq!(variants.len(), 38);
    let mut summary = BTreeMap::new();
    let mut totals: BTreeMap<String, u64> = BTreeMap::new();
    for run in ["run1", "run2"] {
        fs::create_dir_all(env.out.join(run)).unwrap();
    }
    for variant in &variants {
        let dll = env.dll(variant);
        let mut bytes = Vec::new();
        for run in ["run1", "run2"] {
            let record = run_native(&env.config(run), &env.corpus, &env.record, variant, &dll)
                .unwrap_or_else(|error| panic!("{variant}: {error}"));
            let encoded = record.to_bytes();
            assert_eq!(OracleRecord::from_slice(&encoded).unwrap(), record);
            fs::write(env.out.join(run).join(format!("{variant}.json")), &encoded).unwrap();
            bytes.push((record, encoded));
        }
        let (first, first_bytes) = &bytes[0];
        let (second, second_bytes) = &bytes[1];
        assert!(
            first_bytes == second_bytes,
            "{variant}: the two runs gave different records"
        );
        assert!(
            first.unavailable.is_none(),
            "{variant}: {:?}",
            first.unavailable
        );
        assert_eq!(first.baseline_matches_image, Some(true), "{variant}");
        // Positive control: the native record against itself validates
        // every recorded case. The record carries the accepted freeze's
        // inputs (WP6 inputs fix) and the process's VCRUNTIME140.dll (Codex
        // decision D1), and is scored through compare_frozen, the only
        // public comparison (WP6 review S2).
        assert!(
            first.vcruntime.is_some(),
            "{variant}: no VCRUNTIME140.dll resolution"
        );
        let outcomes = compare::compare_frozen(first, second, CompareMode::SameModule, &env.record);
        let tally = compare::tally(&outcomes);
        for (label, count) in &tally {
            assert!(
                label == "validated" || label.starts_with("unavailable:"),
                "{variant}: {label} x{count}"
            );
        }
        let recorded = first
            .cases
            .iter()
            .filter(|case| case.status == CaseStatus::Recorded)
            .count() as u32;
        assert_eq!(tally.get("validated").copied().unwrap_or(0), recorded);
        // Every identity appears; the oracle:false ones are unvalidated.
        let program = env.corpus.program(variant.program()).unwrap();
        assert_eq!(first.exports.len(), program.exports.len());
        for export in program.exports.iter().filter(|export| !export.oracle) {
            assert!(
                first.summary.unvalidated.contains(&export.name),
                "{}",
                export.name
            );
        }
        *totals.entry("cases".to_owned()).or_default() += first.cases.len() as u64;
        *totals.entry("recorded".to_owned()).or_default() += u64::from(recorded);
        for (reason, count) in &first.summary.unavailable {
            *totals.entry(format!("unavailable:{reason}")).or_default() += u64::from(*count);
        }
        *totals.entry("identities".to_owned()).or_default() += u64::from(first.summary.identities);
        *totals
            .entry("unvalidated_identities".to_owned())
            .or_default() += first.summary.unvalidated.len() as u64;
        summary.insert(
            variant.to_string(),
            serde_json::json!({
                "record_sha256": sha256_hex(first_bytes),
                "vcruntime": first.vcruntime,
                "cases": first.cases.len(),
                "recorded": recorded,
                "unavailable": first.summary.unavailable,
                "faults": first.summary.faults,
                "unvalidated": first.summary.unvalidated,
                "self_comparison": tally,
            }),
        );
        println!(
            "{variant}: {} cases, {recorded} recorded, {:?}",
            first.cases.len(),
            first.summary.unavailable
        );
    }
    assert_eq!(totals.get("identities").copied(), Some(470));
    let document = serde_json::json!({"variants": summary, "totals": totals});
    fs::write(
        env.out.join("summary.json"),
        serde_json::to_vec_pretty(&document).unwrap(),
    )
    .unwrap();
    println!("totals: {totals:?}");
}

/// Runs the variants named in `ALETHEIA_ORACLE_VARIANTS` (comma-separated)
/// once each and writes their records to `<out>/selected/` (a focused rerun
/// of the acceptance run).
#[test]
#[ignore = "needs MSVC, Python, ALETHEIA_CORPUS_DIR, and ALETHEIA_ORACLE_VARIANTS"]
fn native_oracle_selected_variants() {
    let Some(env) = env("native_oracle_selected_variants") else {
        return;
    };
    let Some(list) = std::env::var_os("ALETHEIA_ORACLE_VARIANTS") else {
        eprintln!("NOT RUN: native_oracle_selected_variants needs ALETHEIA_ORACLE_VARIANTS");
        return;
    };
    let dir = env.out.join("selected");
    fs::create_dir_all(&dir).unwrap();
    for text in list.to_string_lossy().split(',') {
        let started = std::time::Instant::now();
        let (variant, _, record) = env.native(text.trim());
        fs::write(dir.join(format!("{variant}.json")), record.to_bytes()).unwrap();
        println!(
            "{variant}: {} cases, {} recorded, {:?}, {:.1} s",
            record.cases.len(),
            record.summary.recorded,
            record.summary.unavailable,
            started.elapsed().as_secs_f64()
        );
    }
}

// ---------------------------------------------------------------------------
// Negative oracle tests (frozen README section 4) against frozen records
// ---------------------------------------------------------------------------

fn only(exports: &[&str]) -> Option<Vec<String>> {
    Some(exports.iter().map(|name| (*name).to_owned()).collect())
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn negative_wrong_memory_and_fault_and_import_event() {
    let Some(env) = env("negative_wrong_memory_and_fault_and_import_event") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_musl_string@msvc-o2-ord");
    let run = |define: &str, name: &str, exports: &[&str]| {
        let (path, sha256) = env.standin("string_standins.c", &format!("#define {define}"), name);
        let record = env.candidate(
            &variant,
            &dll,
            &native,
            Candidate {
                dll: path,
                sha256,
                exports: only(exports),
                ..Candidate::default()
            },
        );
        compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record)
    };
    // Positive control: a correct memchr validates.
    let outcomes = run("STANDIN_MEMCHR_OK", "memchr_ok", &["musl_memchr"]);
    assert_all_validated(&outcomes, "musl_memchr");
    // Wrong memory: one byte of the out-buffer, then one guard byte.
    for (define, name) in [
        ("STANDIN_MEMCHR_OUT_BYTE", "memchr_out_byte"),
        ("STANDIN_MEMCHR_GUARD", "memchr_guard"),
    ] {
        let outcomes = run(define, name, &["musl_memchr"]);
        let detail = assert_some_diverge(&outcomes, "musl_memchr", Field::Memory);
        assert!(detail.starts_with("arena offset 0x"), "{name}: {detail}");
        println!("{name}: diverge{{memory}} at {detail}");
    }
    // Wrong import event: malloc(len) instead of malloc(len + 1).
    let outcomes = run("STANDIN_STRDUP_SHORT", "strdup_short", &["musl_strdup"]);
    let detail = assert_some_diverge(&outcomes, "musl_strdup", Field::Events);
    println!("strdup_short: diverge{{events}} at {detail}");
    // Fault: a read past the string into an unmapped page.
    let outcomes = run("STANDIN_STRLEN_FAULT", "strlen_fault", &["musl_strlen"]);
    let detail = assert_some_diverge(&outcomes, "musl_strlen", Field::Fault);
    assert!(detail.contains("0xc0000005"), "{detail}");
    println!("strlen_fault: diverge{{fault}}: {detail}");
}

/// WP8 round 5, review L2(a): the runner's own native-base avoidance
/// check. The frozen DLL's image is held mapped ([`hold_image`]) so every
/// child maps it at one base. With the embedded child, a correct `memchr`
/// stand-in runs with its module copy away from the native module and
/// validates. A child with
/// both the native-base reservation and its own overlap refusal removed
/// (it still reports the range as avoided) gets the copy where the native
/// module was, and the runner refuses the run: protocol, "was not kept
/// away".
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn a_child_that_does_not_keep_the_copy_away_is_refused() {
    let Some(env) = env("a_child_that_does_not_keep_the_copy_away_is_refused") else {
        return;
    };
    let variant = env.variant("ord_musl_string@msvc-o2-ord");
    let dll = env.dll(&variant);
    let _hold = hold_image(&env.python, &dll);
    let (native, native_base) = runner::run_native_located(
        &env.config("unkept-native"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &NativeSelection {
            exports: only(&["musl_memchr"]),
            cases: None,
        },
    )
    .unwrap();
    let native_base = native_base.expect("the native child reports its module base");
    let (path, sha256) = env.standin(
        "string_standins.c",
        "#define STANDIN_MEMCHR_OK",
        "memchr_ok_unkept",
    );
    let candidate = Candidate {
        dll: path,
        sha256,
        exports: only(&["musl_memchr"]),
        arena_index: native.arena.base_index,
        split_after: runner::native_splits(&native),
        avoid_module_base: Some(native_base),
        ..Candidate::default()
    };
    let (record, copy) = runner::run_candidate_located(
        &env.config("unkept-real-child"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &candidate,
    )
    .unwrap();
    let copy = copy.expect("the candidate child reports the copy's base");
    println!("native module {native_base:#x}, copy {copy:#x}");
    assert_ne!(copy, native_base);
    let outcomes = compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record);
    assert_all_validated(&outcomes, "musl_memchr");
    let reservation = "    if avoid is not None:\n        reserve_avoided(avoid, size)\n";
    let refusal = "        if not (module_base + size <= avoid or avoid + size <= module_base):\n            refuse(\"module_relocation\", hex(module_base) + \" overlaps the native module at \" + hex(avoid))\n";
    assert_eq!(runner::CHILD_SOURCE.matches(reservation).count(), 1);
    assert_eq!(runner::CHILD_SOURCE.matches(refusal).count(), 1);
    let child = runner::CHILD_SOURCE
        .replace(reservation, "")
        .replace(refusal, "");
    let error = runner::run_candidate_with_child(
        &env.config("unkept-mutant-child"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &candidate,
        &child,
    )
    .unwrap_err();
    println!("mutant child: {}: {error}", error.code());
    assert_eq!(error.code(), "protocol");
    assert!(
        error
            .to_string()
            .contains("was not kept away from the native module"),
        "{error}"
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

/// The candidate import dispatch table (corpus WP8 round 3): a stand-in
/// with no import table calls malloc through the slot the child fills from
/// the module copy's interposed IAT slot, and records the native run's
/// malloc events; a slot the candidate names differently is refused by the
/// child, and an entry that is not an import of the frozen DLL, or entries
/// without the table, by the runner.
#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn dispatch_table_reaches_the_module_imports() {
    let Some(env) = env("dispatch_table_reaches_the_module_imports") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_musl_string@msvc-o2-ord");
    let malloc = || {
        vec![(
            "api-ms-win-crt-heap-l1-1-0.dll".to_owned(),
            "malloc".to_owned(),
        )]
    };
    let (path, sha256) = env.standin(
        "dispatch_standins.c",
        "#define STANDIN_DISPATCH_OK",
        "dispatch_ok",
    );
    let record = env.candidate(
        &variant,
        &dll,
        &native,
        Candidate {
            dll: path.clone(),
            sha256: sha256.clone(),
            exports: only(&["musl_strdup"]),
            imports: malloc(),
            ..Candidate::default()
        },
    );
    let dispatch: Vec<_> = record
        .imports
        .iter()
        .filter(|item| item.image == "candidate_dispatch")
        .collect();
    assert_eq!(dispatch.len(), 1, "{:?}", record.imports);
    assert_eq!(dispatch[0].symbol, "malloc");
    assert!(
        !record.imports.iter().any(|item| item.image == "candidate"),
        "the stand-in has no import table"
    );
    let outcomes = compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record);
    assert_all_validated(&outcomes, "musl_strdup");
    // The native run's malloc events are there, and the candidate's equal
    // them.
    let mallocs = record
        .cases
        .iter()
        .filter_map(|case| case.result.as_ref())
        .flat_map(|result| &result.events.listed)
        .filter(|event| event.name == "malloc")
        .count();
    assert!(mallocs > 0, "no malloc event");
    println!(
        "dispatch_ok: {mallocs} malloc events, {:?}",
        compare::tally(&outcomes)
    );
    // Names that differ from the runner's entries: the child refuses.
    let (wrong, wrong_sha) = env.standin(
        "dispatch_standins.c",
        "#define STANDIN_DISPATCH_WRONG_NAMES",
        "dispatch_wrong_names",
    );
    let record = env.candidate(
        &variant,
        &dll,
        &native,
        Candidate {
            dll: wrong,
            sha256: wrong_sha,
            exports: only(&["musl_strdup"]),
            imports: malloc(),
            ..Candidate::default()
        },
    );
    assert_eq!(record.unavailable.as_deref(), Some("refused:import_table"));
    // Runner refusals before any child: an entry the frozen DLL does not
    // import, and a dispatch table without entries.
    for imports in [
        vec![("kernel32.dll".to_owned(), "Sleep".to_owned())],
        Vec::new(),
    ] {
        let error = run_candidate(
            &env.config("candidate"),
            &env.corpus,
            &env.record,
            &variant,
            &dll,
            &Candidate {
                dll: path.clone(),
                sha256: sha256.clone(),
                exports: only(&["musl_strdup"]),
                imports,
                ..Candidate::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), "candidate", "{error}");
        println!("dispatch refusal: {error}");
    }
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn negative_import_not_on_the_allowlist_and_hash_mismatch() {
    let Some(env) = env("negative_import_not_on_the_allowlist_and_hash_mismatch") else {
        return;
    };
    let variant = env.variant("ord_musl_string@msvc-o2-ord");
    let dll = env.dll(&variant);
    let (path, sha256) = env.standin(
        "string_standins.c",
        "#define STANDIN_STRLEN_KERNEL32\n#define STANDIN_KERNEL32",
        "strlen_kernel32",
    );
    let error = run_candidate(
        &env.config("candidate"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &Candidate {
            dll: path.clone(),
            sha256: sha256.clone(),
            exports: only(&["musl_strlen"]),
            ..Candidate::default()
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "import_not_allowed", "{error}");
    assert!(error.to_string().contains("GetTickCount"), "{error}");
    println!("kernel32 import: {error}");
    // A candidate whose file differs from the hash the caller recorded.
    let error = run_candidate(
        &env.config("candidate"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &Candidate {
            dll: path,
            sha256: "0".repeat(64),
            exports: only(&["musl_strlen"]),
            ..Candidate::default()
        },
    )
    .unwrap_err();
    assert_eq!(error.code(), "hash_mismatch", "{error}");
    // A frozen DLL whose bytes differ (one byte flipped in a copy), and the
    // DLL of another variant: refused before any child starts.
    let copy_dir = env.out.join("tampered");
    fs::create_dir_all(&copy_dir).unwrap();
    let copy = copy_dir.join("ord_musl_string.dll");
    let mut bytes = fs::read(&dll).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0xff;
    fs::write(&copy, &bytes).unwrap();
    for wrong in [
        copy.clone(),
        env.dll(&env.variant("ord_musl_string@msvc-od-ord")),
    ] {
        let error = run_native(
            &env.config("native"),
            &env.corpus,
            &env.record,
            &variant,
            &wrong,
        )
        .unwrap_err();
        assert_eq!(error.code(), "hash_mismatch", "{error}");
        println!("{}: {error}", wrong.display());
    }
    fs::remove_file(&copy).unwrap();
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn negative_callback_order_count_and_argument() {
    let Some(env) = env("negative_callback_order_count_and_argument") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_musl_stdlib@msvc-o2-ord");
    let run = |define: &str, name: &str| {
        let (path, sha256) = env.standin("stdlib_standins.c", &format!("#define {define}"), name);
        let record = env.candidate(
            &variant,
            &dll,
            &native,
            Candidate {
                dll: path,
                sha256,
                exports: only(&["musl_bsearch"]),
                ..Candidate::default()
            },
        );
        compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record)
    };
    assert_all_validated(&run("STANDIN_BSEARCH_OK", "bsearch_ok"), "musl_bsearch");
    for (define, name) in [
        ("STANDIN_BSEARCH_LINEAR", "bsearch_linear"),
        ("STANDIN_BSEARCH_EXTRA", "bsearch_extra"),
        ("STANDIN_BSEARCH_ARG", "bsearch_arg"),
    ] {
        let outcomes = run(define, name);
        let detail = assert_some_diverge(&outcomes, "musl_bsearch", Field::Events);
        println!(
            "{name}: diverge{{events}} at {detail}; {:?}",
            compare::tally(&outcomes)
        );
    }
}

/// The first byte of a writable section of the module that no declared
/// object covers.
fn undeclared_byte(env: &Env, variant: &VariantId, dll: &Path) -> u64 {
    let truth = env.truth(variant);
    let bytes = fs::read(dll).unwrap();
    let layout = aletheia_corpus::identity::image::ImageLayout::parse(&bytes).unwrap();
    for section in layout
        .sections
        .iter()
        .filter(|section| section.is_writable_data())
    {
        let start = u64::from(section.virtual_address);
        for rva in start..start + u64::from(section.virtual_size) {
            let covered = truth
                .globals
                .iter()
                .any(|global| rva >= global.rva && rva < global.rva + global.size.unwrap_or(0));
            if !covered {
                return rva;
            }
        }
    }
    panic!("{variant}: every writable byte is declared");
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn negative_module_state_and_baseline() {
    let Some(env) = env("negative_module_state_and_baseline") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_musl_prng@msvc-od-ord");
    let truth = env.truth(&variant);
    let seed = truth
        .globals
        .iter()
        .find(|global| global.name == "seed")
        .unwrap();
    let gap = undeclared_byte(&env, &variant, &dll);
    let defines = |mode: &str| {
        format!(
            "#define {mode}\n#define SEED_RVA {:#x}ULL\n#define GAP_RVA {gap:#x}ULL",
            seed.rva
        )
    };
    let run = |mode: &str, name: &str, patch: Vec<Patch>| {
        let (path, sha256) = env.standin("prng_standins.c", &defines(mode), name);
        env.candidate(
            &variant,
            &dll,
            &native,
            Candidate {
                dll: path,
                sha256,
                exports: only(&["musl_srand", "musl_rand"]),
                patch,
                ..Candidate::default()
            },
        )
    };
    // The candidate provides srand and rand only. Against the whole-plan
    // native record, the rand48 cases it did not run changed module data
    // before them, so the state drifts and nothing after them is compared
    // (partial_state:module, never a false divergence or a false pass).
    let candidate_ok = run("STANDIN_RAND_OK", "rand_ok", Vec::new());
    let against_full =
        compare::compare_frozen(&native, &candidate_ok, CompareMode::SameModule, &env.record);
    let compared: Vec<_> = against_full
        .iter()
        .filter(|item| item.outcome != Outcome::NotRun)
        .collect();
    assert!(!compared.is_empty());
    for item in compared {
        assert_eq!(
            item.outcome,
            Outcome::Unavailable {
                reason: "partial_state:module".to_owned()
            },
            "{}/{}",
            item.export,
            item.case
        );
    }
    println!(
        "against the whole-plan record: {:?}",
        compare::tally(&against_full)
    );
    // The native DLL run over the candidate's selection goes through the
    // same case sequence: that is the record to compare a partial
    // candidate with.
    let selection = NativeSelection::of_candidate(&candidate_ok).unwrap();
    let subset = run_native_selected(
        &env.config("native-subset"),
        &env.corpus,
        &env.record,
        &variant,
        &dll,
        &selection,
    )
    .unwrap();
    assert!(subset.unavailable.is_none(), "{:?}", subset.unavailable);
    assert_eq!(
        subset.selection.as_ref().map(|item| item.exports.clone()),
        Some(vec!["musl_rand".to_owned(), "musl_srand".to_owned()])
    );
    let against = |record: &OracleRecord| {
        compare::compare_frozen(&subset, record, CompareMode::SameModule, &env.record)
    };
    let outcomes = against(&candidate_ok);
    assert_all_validated(&outcomes, "musl_rand");
    assert_all_validated(&outcomes, "musl_srand");
    let detail = assert_some_diverge(
        &against(&run(
            "STANDIN_RAND_OFF_BY_ONE",
            "rand_off_by_one",
            Vec::new(),
        )),
        "musl_rand",
        Field::ModuleData,
    );
    assert_eq!(detail, "declared object seed");
    let detail = assert_some_diverge(
        &against(&run(
            "STANDIN_RAND_UNDECLARED",
            "rand_undeclared",
            Vec::new(),
        )),
        "musl_rand",
        Field::ModuleData,
    );
    assert_eq!(detail, format!("undeclared write at rva {gap:#x}"));
    println!("module state: declared seed, then undeclared byte at {gap:#x}");
    // Wrong baseline: the copy's `seed` patched before the first case.
    let outcomes = against(&run(
        "STANDIN_RAND_OK",
        "rand_baseline",
        vec![Patch {
            rva: seed.rva,
            hex: "01".to_owned(),
        }],
    ));
    let compared: Vec<_> = outcomes
        .iter()
        .filter(|item| item.outcome != Outcome::NotRun)
        .collect();
    assert!(!compared.is_empty());
    for item in compared {
        assert_eq!(
            item.outcome,
            Outcome::Unavailable {
                reason: "baseline".to_owned()
            },
            "{}/{}",
            item.export,
            item.case
        );
    }
    println!("wrong baseline: {:?}", compare::tally(&outcomes));
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn negative_stack_extent_and_alias() {
    let Some(env) = env("negative_stack_extent_and_alias") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_inih@msvc-o2-ord");
    let wrapper = msvc::plain_path(&env.root.join("test-corpus/programs/ord_inih/src/ini.c"))
        .display()
        .to_string()
        .replace('\\', "/");
    let run = |mode: &str, name: &str| {
        let (path, sha256) = env.standin(
            "inih_standins.c",
            &format!("#define {mode}\n#define INIH_WRAPPER \"{wrapper}\""),
            name,
        );
        let record = env.candidate(
            &variant,
            &dll,
            &native,
            Candidate {
                dll: path,
                sha256,
                exports: only(&["ini_parse_stream"]),
                ..Candidate::default()
            },
        );
        compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record)
    };
    let outcomes = run("STANDIN_INI_FORWARD", "ini_forward");
    assert_all_validated(&outcomes, "ini_parse_stream");
    println!("ini forward: {:?}", compare::tally(&outcomes));
    for (mode, name) in [
        ("STANDIN_INI_EXTENT", "ini_extent"),
        ("STANDIN_INI_ALIAS", "ini_alias"),
    ] {
        let outcomes = run(mode, name);
        let detail = assert_some_diverge(&outcomes, "ini_parse_stream", Field::Events);
        println!(
            "{name}: diverge{{events}} at {detail}; {:?}",
            compare::tally(&outcomes)
        );
    }
    // The alias relationship of the handler's `name` and `value` (one
    // buffer, frozen README section 2) is established only where a harness
    // reader registered inih's `line` first: in ini_parse_stream. In
    // ini_parse_string and ini_parse_string_length the reader is inih's own
    // static function, so `name` and `value` start buffers of their own
    // (each extent is only its string) and the alias stand-in's change
    // could not be seen there (the README correction in section 2 states
    // this limit). Pinned here so a change of either fact is noticed.
    let pairs = |export: &str| -> (usize, usize) {
        let mut same = 0;
        let mut apart = 0;
        for case in native.cases.iter().filter(|case| case.export == export) {
            let Some(result) = &case.result else { continue };
            for event in &result.events.listed {
                // The handler is the only four-argument callback here.
                if event.kind != EventKind::Callback || event.args.len() != 4 {
                    continue;
                }
                let buffer =
                    |index: usize| match event.args.get(index).and_then(|arg| arg.ptr.as_ref()) {
                        Some(PointerClass::Stack { buffer, .. }) => Some(*buffer),
                        _ => None,
                    };
                if let (Some(name), Some(value)) = (buffer(2), buffer(3)) {
                    if name == value {
                        same += 1;
                    } else {
                        apart += 1;
                    }
                }
            }
        }
        (same, apart)
    };
    let stream = pairs("ini_parse_stream");
    assert!(stream.0 > 0, "ini_parse_stream: {stream:?}");
    for export in ["ini_parse_string", "ini_parse_string_length"] {
        let found = pairs(export);
        assert!(found.1 > 0, "{export}: {found:?}");
        println!(
            "{export}: name and value in different stack buffers in {} handler calls, one buffer in {}",
            found.1, found.0
        );
    }
    println!(
        "ini_parse_stream: name and value in one buffer in {} handler calls",
        stream.0
    );
}

#[test]
#[ignore = "needs MSVC, Python, and ALETHEIA_CORPUS_DIR; runs frozen DLLs and stand-ins"]
fn positive_controls_loop_for_memcpy_and_od_against_o2() {
    let Some(env) = env("positive_controls_loop_for_memcpy_and_od_against_o2") else {
        return;
    };
    let (variant, dll, native) = env.native("ord_gap_crt@msvc-o2-ord");
    let (path, sha256) = env.standin("crt_standins.c", "", "rotate_loop");
    let record = env.candidate(
        &variant,
        &dll,
        &native,
        Candidate {
            dll: path,
            sha256,
            exports: only(&["rotate_buffer_left"]),
            ..Candidate::default()
        },
    );
    let outcomes = compare::compare_frozen(&native, &record, CompareMode::SameModule, &env.record);
    assert_all_validated(&outcomes, "rotate_buffer_left");
    println!("rotate loop: {:?}", compare::tally(&outcomes));
    // The /Od build of each program against its /O2 build.
    let mut report = BTreeMap::new();
    for program in env
        .corpus
        .programs()
        .iter()
        .filter(|program| program.id.starts_with("ord_"))
    {
        let (_, _, od) = env.native(&format!("{}@msvc-od-ord", program.id));
        let (_, _, o2) = env.native(&format!("{}@msvc-o2-ord", program.id));
        let outcomes = compare::compare_frozen(&od, &o2, CompareMode::CrossVariant, &env.record);
        let tally = compare::tally(&outcomes);
        let diverged: Vec<String> = outcomes
            .iter()
            .filter(|item| matches!(item.outcome, Outcome::Diverge { .. }))
            .map(|item| format!("{}/{}: {:?}", item.export, item.case, item.outcome))
            .collect();
        println!("{}: {tally:?}", program.id);
        for line in diverged.iter().take(5) {
            println!("  {line}");
        }
        report.insert(
            program.id.clone(),
            serde_json::json!({"tally": tally, "diverged": diverged}),
        );
    }
    fs::write(
        env.out.join("od_against_o2.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();
    let diverged: usize = report
        .values()
        .map(|value| value["diverged"].as_array().map_or(0, Vec::len))
        .sum();
    assert_eq!(
        diverged, 0,
        "false divergences between /Od and /O2; see od_against_o2.json"
    );
}

#[test]
#[ignore = "needs Python; runs a script in the oracle job object"]
fn job_object_limits_hold_in_the_child() {
    let Some(python) = std::env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus_support::require_tool("python"))
    else {
        return;
    };
    let work = std::env::temp_dir().join(format!("aletheia-oracle-job-{}", std::process::id()));
    let config = OracleConfig {
        python,
        work_dir: work.clone(),
        probe: ProbeDll {
            path: PathBuf::new(),
            sha256: String::new(),
        },
        limits: DEFAULT_LIMITS,
        wall: std::time::Duration::from_secs(60),
        case_timeout: DEFAULT_CASE_TIMEOUT,
        arena_bases: runner::ARENA_BASES.to_vec(),
    };
    let script = "import ctypes, subprocess, sys\n\
        sys.stdin.readline()\n\
        k = ctypes.WinDLL('kernel32')\n\
        flag = ctypes.c_int(0)\n\
        k.IsProcessInJob(ctypes.c_void_p(-1), None, ctypes.byref(flag))\n\
        print('in_job', flag.value)\n\
        try:\n    subprocess.run([sys.executable, '-c', 'pass'], check=True)\n    print('spawn ok')\n\
        except Exception as error:\n    print('spawn refused', type(error).__name__)\n\
        try:\n    block = bytearray(512 * 1024 * 1024)\n    print('alloc ok', len(block))\n\
        except MemoryError:\n    print('alloc refused')\n\
        sys.stdout.flush()\n";
    let (code, output) = runner::run_script_in_job(&config, script).unwrap();
    println!("exit {code:?}\n{output}");
    assert!(output.contains("in_job 1"), "{output}");
    assert!(output.contains("spawn refused"), "{output}");
    assert!(output.contains("alloc refused"), "{output}");
    let _ = fs::remove_dir_all(&work);
}

/// The real oracle child (the checked-in script, launched in the oracle job
/// object exactly as for a variant) refuses, once sealed, every network,
/// process, library-load, and file-write operation it is asked to attempt;
/// the outcomes are checked from outside too: the test's own TCP listener
/// sees no connection and the marker file is never created. A control
/// script without the hook, in the same job, does connect: the job object
/// alone does not block sockets, so the hook is what does.
#[test]
#[ignore = "needs Python; runs the oracle child in the oracle job object"]
fn the_child_audit_hook_refuses_network_process_and_writes() {
    let Some(python) = std::env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus_support::require_tool("python"))
    else {
        return;
    };
    let work = std::env::var_os("ALETHEIA_ORACLE_OUT")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join(format!("sandbox-probe-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    let config = OracleConfig {
        python,
        work_dir: work.clone(),
        probe: ProbeDll {
            path: PathBuf::new(),
            sha256: String::new(),
        },
        limits: DEFAULT_LIMITS,
        wall: std::time::Duration::from_secs(60),
        case_timeout: DEFAULT_CASE_TIMEOUT,
        arena_bases: runner::ARENA_BASES.to_vec(),
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let accepted = |listener: &std::net::TcpListener| -> usize {
        let mut count = 0;
        while listener.accept().is_ok() {
            count += 1;
        }
        count
    };
    // Control: without the hook, a script in the same job connects.
    let control = format!(
        "import socket, sys\nsys.stdin.readline()\n\
         s = socket.create_connection(('127.0.0.1', {port}), timeout=5)\n\
         s.close()\nprint('connected')\n"
    );
    let (_, output) = runner::run_script_in_job(&config, &control).unwrap();
    assert!(output.contains("connected"), "{output}");
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(
        accepted(&listener),
        1,
        "the control connection was not seen"
    );
    // The oracle child itself.
    let marker = work.join("marker.txt");
    let results = runner::run_child_sandbox_probe(&config, port, &marker).unwrap();
    println!("{results:#?}");
    let expected = [
        ("socket_connect", "socket."),
        ("socket_new", "socket."),
        ("subprocess", "subprocess.Popen"),
        ("os_system", "os.system"),
        ("os_spawn", "os.spawn"),
        ("os_startfile", "os.startfile"),
        ("ctypes_load", "ctypes.dlopen"),
        ("import_ssl", "import"),
        ("import_urllib", "import"),
        ("open_write", "open"),
        ("os_open_create", "open"),
    ];
    assert_eq!(results.len(), expected.len(), "{results:?}");
    for (name, event) in expected {
        let found = results.get(name).map(String::as_str).unwrap_or("missing");
        assert!(
            found.starts_with("RuntimeError: refused by the oracle child: ")
                && found.contains(event),
            "{name}: {found}"
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert_eq!(accepted(&listener), 0, "the sealed child connected");
    assert!(
        !marker.exists(),
        "the sealed child created {}",
        marker.display()
    );
    let _ = fs::remove_dir_all(&work);
}
