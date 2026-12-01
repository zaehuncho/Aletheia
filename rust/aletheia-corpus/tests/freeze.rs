//! Corpus WP5: the proposed freeze record and the identity truth.
//!
//! `checked_in_freeze_record_matches_the_sources` re-hashes every frozen
//! source (manifests, recipes, program and vendor locks, selections, input
//! plans, truth documents) against `test-corpus/frozen/ordinary-v1.json`
//! and compares its toolchain id with the local MSVC's (so it needs MSVC);
//! the fixture tests show that [`FreezeRecord::check_sources`] reports each
//! kind of drift, a stale driver or extractor version or toolchain, an
//! omitted or duplicated recipe, program, or variant, a variant that
//! disagrees with its program row or truth, and inconsistent totals, and
//! that the reader refuses malformed records.
//!
//! `ordinary_identities_and_freeze` is the WP5 acceptance run, ignored by
//! default: it needs MSVC and `ALETHEIA_CORPUS_DIR`, builds every `-ord`
//! variant in two cache roots, extracts and checks the identities of both
//! builds (they must give byte-identical truth although the PDBs differ),
//! writes the truth documents, the extraction reports, and the record under
//! the cache root, and requires them to equal the checked-in files when
//! those exist. It executes no built DLL and runs no Aletheia analysis.

#[path = "../../test-support/corpus.rs"]
mod corpus_support;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;
mod wp5_fixture;

// pe_builder's self-tests reach the core parsers through these paths; they
// run on the builder's synthetic images only, never on a corpus binary.
#[allow(unused_imports)]
use aletheia_core::{analysis, cancellation, pe};

use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::build::lock::InputFile;
use aletheia_corpus::build::lock::LockEntry;
use aletheia_corpus::build::msvc::DRIVER_VERSION;
use aletheia_corpus::build::msvc::{
    self, BuildOptions, MsvcToolchain, ORDINARY_LIBRARIES, ToolchainId,
};
use aletheia_corpus::build::sha256_hex;
use aletheia_corpus::freeze::{
    ACCEPTED, FreezeRecord, PROPOSED, RECORD_PATH, VariantRecord, ordinary_variants,
};
use aletheia_corpus::identity::{self, EXTRACTOR_VERSION, VariantFiles};
use aletheia_corpus::manifest::{Corpus, VariantId};
use serde_json::{Value, json};
use wp5_fixture::{Knobs, Repo, build};

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

/// The toolchain id of the local MSVC, or `None` (with a `NOT RUN` line,
/// or a panic under `ALETHEIA_REQUIRE_TOOLCHAIN`) when there is none.
#[track_caller]
fn local_toolchain_id() -> Option<ToolchainId> {
    let found = MsvcToolchain::locate().unwrap();
    corpus_support::require_found(
        "the MSVC x64 toolchain (cl.exe, link.exe, c1.dll, c2.dll) and a Windows SDK with ucrt.lib",
        found.as_ref().map(|toolchain| toolchain.cl.clone()),
    )?;
    Some(found?.identify(&ORDINARY_LIBRARIES).unwrap())
}

#[test]
fn checked_in_freeze_record_matches_the_sources() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
    assert!(matches!(record.status.as_str(), PROPOSED | ACCEPTED));
    assert!(!record.status_note.trim().is_empty());
    assert_eq!(record.variants.len(), 38);
    assert_eq!(record.programs.len(), 19);
    // Source locks can still be checked on hosts without MSVC. There
    // the recorded identity is available for the internal digest check.
    let toolchain = local_toolchain_id();
    let checked_id = toolchain.as_ref().unwrap_or(&record.toolchain);
    let mismatches = record.check_sources(&corpus, checked_id).unwrap();
    assert!(
        mismatches.is_empty(),
        "the corpus drifted from {RECORD_PATH}; rerun the WP5 acceptance run and resubmit the \
         proposal: {mismatches:#?}"
    );
    // Every listed source and declared definition site is in a lock.
    for program in corpus.programs() {
        if !program.id.starts_with("ord_") {
            continue;
        }
        let frozen = record
            .programs
            .iter()
            .find(|frozen| frozen.id == program.id)
            .unwrap();
        for source in &program.sources {
            assert!(
                frozen.lock.iter().any(|file| file.path == *source),
                "{source}"
            );
        }
        for export in &program.exports {
            let site = &export.source.as_ref().unwrap().path;
            assert!(frozen.lock.iter().any(|file| file.path == *site), "{site}");
        }
        let gap = program.id.starts_with("ord_gap_");
        assert_eq!(frozen.selection.is_none(), gap, "{}", program.id);
    }
    assert_eq!(
        record.totals.rows,
        record.variants.iter().map(|v| v.identities).sum::<u32>()
    );
    assert_eq!(record.totals.rows, 2 * record.totals.identities);
}

#[test]
#[ignore = "needs MSVC and ALETHEIA_CORPUS_DIR; builds 76 DLLs"]
fn ordinary_identities_and_freeze() {
    let found = MsvcToolchain::locate().unwrap();
    let Some(_) = corpus_support::require_found(
        "the MSVC x64 toolchain (cl.exe, link.exe, c1.dll, c2.dll) and a Windows SDK with ucrt.lib",
        found.as_ref().map(|toolchain| toolchain.cl.clone()),
    ) else {
        return;
    };
    let toolchain = found.unwrap();
    let Some(cache) = msvc::cache_root_from_env().unwrap() else {
        println!("NOT RUN: ordinary_identities_and_freeze needs ALETHEIA_CORPUS_DIR");
        return;
    };
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let id = toolchain.identify(&ORDINARY_LIBRARIES).unwrap();
    let variants = ordinary_variants(&corpus);
    assert_eq!(variants.len(), 38);

    let out = cache.join("frozen");
    let truth_dir = out.join("ordinary-v1").join("truth");
    let reports = cache.join("reports");
    fs::create_dir_all(&truth_dir).unwrap();
    fs::create_dir_all(&reports).unwrap();
    let (first, second) = (cache.join("a"), cache.join("b"));
    fs::create_dir_all(&first).unwrap();
    fs::create_dir_all(&second).unwrap();

    let mut records = Vec::new();
    for variant in &variants {
        let mut extractions = Vec::new();
        let mut lock: Option<LockEntry> = None;
        for cache_root in [&first, &second] {
            let (plan, built) = msvc::build(
                &corpus,
                variant,
                &toolchain,
                &id,
                cache_root,
                BuildOptions::default(),
            )
            .unwrap_or_else(|error| panic!("{variant}: {error}"));
            let dll = fs::read(&built.dll).unwrap();
            let pdb = fs::read(built.pdb.as_ref().unwrap()).unwrap();
            let map = fs::read(built.map.as_ref().unwrap()).unwrap();
            let extraction = identity::extract(
                &corpus,
                variant,
                VariantFiles {
                    dll: &dll,
                    pdb: &pdb,
                    map: &map,
                },
            )
            .unwrap_or_else(|error| panic!("{variant}: {error} ({})", error.code()));
            match &lock {
                Some(previous) => {
                    assert_eq!(previous.dll_sha256, built.dll_sha256, "{variant}");
                    assert_eq!(previous.map_sha256, built.map_sha256, "{variant}");
                }
                None => lock = Some(built.lock_entry(&plan, &id)),
            }
            extractions.push((extraction, sha256_hex(&pdb)));
        }
        let (a, a_pdb) = &extractions[0];
        let (b, b_pdb) = &extractions[1];
        assert_eq!(a, b, "{variant}: the two builds give different identities");
        assert_eq!(a.truth_bytes(), b.truth_bytes(), "{variant}");
        println!(
            "{variant}: {} identities, PDB bytes {} between the two builds",
            a.identities.len(),
            if a_pdb == b_pdb { "equal" } else { "differ" }
        );
        fs::write(truth_dir.join(format!("{variant}.json")), a.truth_bytes()).unwrap();
        fs::write(
            reports.join(format!("{variant}.json")),
            serde_json::to_vec_pretty(a).unwrap(),
        )
        .unwrap();
        records.push(VariantRecord {
            lock: lock.unwrap(),
            extraction: a.clone(),
        });
    }
    let record = FreezeRecord::new(&corpus, &id, &records).unwrap();
    fs::write(out.join("ordinary-v1.json"), record.to_bytes()).unwrap();
    println!("totals: {}", serde_json::to_string(&record.totals).unwrap());

    // Acceptance is a manual change to the two review fields. All
    // generated fields and the serialization must remain reproducible.
    let checked_in = root.join(RECORD_PATH);
    if checked_in.is_file() {
        let on_disk = FreezeRecord::load(&checked_in).unwrap();
        let mut expected = record.clone();
        if on_disk.status == ACCEPTED {
            assert!(!on_disk.status_note.trim().is_empty());
            expected.status = ACCEPTED.into();
            expected.status_note = on_disk.status_note;
        }
        assert!(
            fs::read(&checked_in).unwrap() == expected.to_bytes(),
            "{RECORD_PATH} differs from this run"
        );
        for (variant, source) in record.variants.iter().zip(&records) {
            let bytes = fs::read(root.join(&variant.truth.path)).unwrap();
            assert_eq!(
                bytes,
                source.extraction.truth_bytes(),
                "{}",
                variant.truth.path
            );
        }
        assert!(record.check_sources(&corpus, &id).unwrap().is_empty());
        println!("{RECORD_PATH} generated fields and truth files match this run");
    } else {
        println!("NOTE: {RECORD_PATH} is not checked in; nothing compared");
    }
}

fn fake_toolchain() -> ToolchainId {
    serde_json::from_value(json!({
        "cl_version": "19.44.35228", "link_version": "14.44.35228.0",
        "toolset": "14.44.35207", "windows_sdk": "10.0.26100.0", "target": "x64",
        "files": [{"name": "cl.exe", "bytes": 6, "sha256": sha256_hex(b"cl.exe")}]
    }))
    .unwrap()
}

/// The fixture's two variants, extracted from its synthetic build, with
/// lock entries whose output hashes are stand-ins.
fn fixture_records(corpus: &Corpus) -> Vec<VariantRecord> {
    let built = build(&Knobs::default());
    ["p_one@msvc-o2-ord", "p_one@msvc-od-ord"]
        .into_iter()
        .map(|text| {
            let variant = VariantId::parse(text).unwrap();
            let extraction = identity::extract(
                corpus,
                &variant,
                VariantFiles {
                    dll: &built.dll,
                    pdb: &built.pdb,
                    map: &built.map,
                },
            )
            .unwrap();
            let hash = sha256_hex(text.as_bytes());
            let lock = LockEntry {
                variant,
                input_digest: hash.clone(),
                toolchain_id: fake_toolchain().digest(),
                inputs: Vec::new(),
                dll_sha256: sha256_hex(&built.dll),
                text_sha256: hash.clone(),
                map_sha256: Some(sha256_hex(&built.map)),
                exports_sha256: hash.clone(),
                exports: 2,
                imports: Vec::new(),
                build_log_sha256: hash,
            };
            VariantRecord { lock, extraction }
        })
        .collect()
}

/// A fixture repository with a proposed record and its truth files.
fn frozen_fixture(name: &str) -> (Repo, FreezeRecord) {
    let repo = Repo::new(name);
    let corpus = Corpus::load(&repo.0).unwrap();
    let records = fixture_records(&corpus);
    let record = FreezeRecord::new(&corpus, &fake_toolchain(), &records).unwrap();
    for (frozen, source) in record.variants.iter().zip(&records) {
        assert_eq!(frozen.variant, source.lock.variant);
        repo.write(&frozen.truth.path, &source.extraction.truth_bytes());
    }
    repo.write(RECORD_PATH, &record.to_bytes());
    (repo, record)
}

fn drift(repo: &Repo, record: &FreezeRecord) -> Vec<(String, String)> {
    drift_with(repo, record, &fake_toolchain())
}

fn drift_with(
    repo: &Repo,
    record: &FreezeRecord,
    toolchain: &ToolchainId,
) -> Vec<(String, String)> {
    let corpus = Corpus::load(&repo.0).unwrap();
    record
        .check_sources(&corpus, toolchain)
        .unwrap()
        .into_iter()
        .map(|mismatch| (mismatch.path, mismatch.what))
        .collect()
}

#[test]
fn a_fresh_record_has_the_frozen_facts_and_reads_back() {
    let (repo, record) = frozen_fixture("fresh");
    assert_eq!(record.status, PROPOSED);
    assert_eq!(record.format, "aletheia.freeze");
    assert_eq!(record.toolchain_id, fake_toolchain().digest());
    assert_eq!(record.recipes.len(), 2);
    assert_eq!(record.programs.len(), 1);
    let program = &record.programs[0];
    let paths: Vec<&str> = program.lock.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "test-corpus/programs/p_one/program.json",
            "test-corpus/programs/p_one/src/one.c",
            "test-corpus/vendor/p_one/selection.json",
            "test-corpus/vendor/p_one/upstream/one.h",
        ]
    );
    assert_eq!(
        program.selection.as_ref().unwrap().sha256,
        sha256_hex(b"{\"draft\": true}\n")
    );
    assert_eq!(program.inputs.sha256, sha256_hex(b"{\"plan\": 1}\n"));
    let variant = &record.variants[1];
    assert_eq!(variant.variant.to_string(), "p_one@msvc-od-ord");
    assert_eq!(variant.identities, 2);
    assert_eq!(variant.lines_exact, 2);
    assert_eq!(variant.checksums_sha256, 2);
    assert_eq!(variant.static_functions, ["helper"]);
    assert_eq!(
        variant.truth.path,
        "test-corpus/frozen/ordinary-v1/truth/p_one@msvc-od-ord.json"
    );
    assert_eq!(record.totals.identities, 2);
    assert_eq!(record.totals.rows, 4);
    assert!(drift(&repo, &record).is_empty());
    let loaded = FreezeRecord::load(repo.0.join(RECORD_PATH)).unwrap();
    assert_eq!(loaded, record);

    // Every variant must be present, once.
    let corpus = Corpus::load(&repo.0).unwrap();
    let mut records = fixture_records(&corpus);
    records.pop();
    assert_eq!(
        FreezeRecord::new(&corpus, &fake_toolchain(), &records)
            .unwrap_err()
            .code(),
        "unknown_variant"
    );
}

type Change = Box<dyn Fn(&Repo)>;
/// A drift case: its name, the change, and the expected `(path, what)` list.
type DriftCase = (&'static str, Change, Vec<(&'static str, &'static str)>);

#[test]
fn check_sources_reports_each_kind_of_drift() {
    const HEADER: &str = "test-corpus/vendor/p_one/upstream/one.h";
    const TRUTH: &str = "test-corpus/frozen/ordinary-v1/truth/p_one@msvc-o2-ord.json";
    let cases: Vec<DriftCase> = vec![
        (
            "vendor-changed",
            Box::new(|repo: &Repo| {
                repo.write(HEADER, b"int alpha(long);\n");
            }),
            vec![(HEADER, "locked file changed")],
        ),
        (
            "vendor-added",
            Box::new(|repo: &Repo| {
                repo.write("test-corpus/vendor/p_one/upstream/extra.c", b"int x;\n");
            }),
            vec![(
                "test-corpus/vendor/p_one/upstream/extra.c",
                "file added after the freeze",
            )],
        ),
        (
            "vendor-removed",
            Box::new(|repo: &Repo| fs::remove_file(repo.0.join(HEADER)).unwrap()),
            vec![(HEADER, "locked file removed")],
        ),
        (
            "plan",
            Box::new(|repo: &Repo| {
                repo.write("test-corpus/plans/p_one/inputs.json", b"{\"plan\": 2}\n");
            }),
            vec![("test-corpus/plans/p_one/inputs.json", "inputs.json differs")],
        ),
        (
            "selection",
            Box::new(|repo: &Repo| {
                repo.write("test-corpus/vendor/p_one/selection.json", b"{}\n");
            }),
            vec![
                ("p_one", "selection.json differs"),
                (
                    "test-corpus/vendor/p_one/selection.json",
                    "locked file changed",
                ),
            ],
        ),
        (
            "truth",
            Box::new(|repo: &Repo| {
                let text = fs::read_to_string(repo.0.join(TRUTH)).unwrap();
                repo.write(TRUTH, text.replace("4096", "4097").as_bytes());
            }),
            vec![(TRUTH, "truth hash differs")],
        ),
        (
            "source",
            Box::new(|repo: &Repo| {
                repo.write(wp5_fixture::SOURCE, b"int alpha(int x) { return x; }\n");
            }),
            vec![(wp5_fixture::SOURCE, "locked file changed")],
        ),
        (
            "recipe",
            Box::new(|repo: &Repo| {
                let path = "test-corpus/recipes/msvc-o2-ord.json";
                let text = fs::read_to_string(repo.0.join(path)).unwrap();
                repo.write(path, text.replace("/Z7", "/Zi").as_bytes());
            }),
            vec![
                ("test-corpus", "manifest_sha256 differs"),
                (
                    "test-corpus/recipes/msvc-o2-ord.json",
                    "recipe hash differs",
                ),
            ],
        ),
    ];
    for (name, change, expected) in cases {
        let (repo, record) = frozen_fixture(name);
        change(&repo);
        let found = drift(&repo, &record);
        let expected: Vec<(String, String)> = expected
            .into_iter()
            .map(|(path, what)| (path.to_owned(), what.to_owned()))
            .collect();
        assert_eq!(found, expected, "{name}");
    }
}

#[test]
fn the_record_reader_refuses_malformed_records() {
    let (_repo, record) = frozen_fixture("reader");
    let text = String::from_utf8(record.to_bytes()).unwrap();
    let parse = |text: &str| {
        FreezeRecord::from_slice(text.as_bytes(), Path::new("record.json"))
            .unwrap_err()
            .to_string()
    };
    assert!(parse(&text.replace("aletheia.freeze", "aletheia.truth")).contains("format"));
    let extra = text.replacen("\"corpus\": ", "\"extra\": 1,\n  \"corpus\": ", 1);
    assert!(parse(&extra).contains("unknown field"));
    assert!(parse(&text.replace("ordinary-v1\"", "ordinary-v2\"")).contains("corpus"));
    let hash = &record.variants[0].dll_sha256;
    assert!(parse(&text.replace(hash.as_str(), &hash.to_uppercase())).contains("hash"));
    assert!(parse(&text.replace("19.44.35228\"", "19.44.35229\"")).contains("toolchain_id"));

    // Hashes that appear only once in the record, each in its own field.
    let value: Value = serde_json::from_str(&text).unwrap();
    let pointers = [
        "/programs/0/selection/sha256",
        "/recipes/0/file/sha256",
        "/variants/0/selection_sha256",
        "/toolchain/files/0/sha256",
    ];
    for pointer in pointers {
        let mut edited = value.clone();
        let field = edited.pointer_mut(pointer).unwrap();
        let upper = field.as_str().unwrap().to_uppercase();
        *field = Value::String(upper);
        let edited = serde_json::to_string_pretty(&edited).unwrap();
        assert!(parse(&edited).contains("hash"), "{pointer}");
    }
}

type Edit = Box<dyn Fn(&Repo, &mut FreezeRecord)>;
/// A record edit: its name, the edit, and the expected `(path, what)` list.
type EditCase = (&'static str, Edit, Vec<(String, String)>);

fn at(path: &str, what: &str) -> (String, String) {
    (path.to_owned(), what.to_owned())
}

const O2: &str = "p_one@msvc-o2-ord";
const OD: &str = "p_one@msvc-od-ord";
const O2_TRUTH: &str = "test-corpus/frozen/ordinary-v1/truth/p_one@msvc-o2-ord.json";
const O2_RECIPE: &str = "test-corpus/recipes/msvc-o2-ord.json";
const OD_RECIPE: &str = "test-corpus/recipes/msvc-od-ord.json";

fn run_edit_cases(cases: Vec<EditCase>) {
    for (name, edit, expected) in cases {
        let (repo, mut record) = frozen_fixture(name);
        edit(&repo, &mut record);
        assert_eq!(drift(&repo, &record), expected, "{name}");
    }
}

#[test]
fn check_sources_compares_versions_and_the_current_toolchain() {
    let (repo, record) = frozen_fixture("current-toolchain");
    let mut other = fake_toolchain();
    other.cl_version = "19.44.35229".to_owned();
    assert_eq!(
        drift_with(&repo, &record, &other),
        [at(
            RECORD_PATH,
            "toolchain_id is not the current toolchain's"
        )]
    );
    run_edit_cases(vec![
        (
            "driver-version",
            Box::new(|_, record| record.driver_version = DRIVER_VERSION + 1),
            vec![at(
                RECORD_PATH,
                &format!(
                    "driver_version {} is not the current {DRIVER_VERSION}",
                    DRIVER_VERSION + 1
                ),
            )],
        ),
        (
            "extractor-version",
            Box::new(|_, record| record.extractor_version = EXTRACTOR_VERSION + 1),
            vec![at(
                RECORD_PATH,
                &format!(
                    "extractor_version {} is not the current {EXTRACTOR_VERSION}",
                    EXTRACTOR_VERSION + 1
                ),
            )],
        ),
        (
            "toolchain-digest",
            Box::new(|_, record| record.toolchain.cl_version = "19.44.35229".to_owned()),
            vec![at(
                RECORD_PATH,
                "toolchain_id is not the digest of toolchain",
            )],
        ),
        (
            "toolchain-id",
            Box::new(|_, record| {
                let mut other = fake_toolchain();
                other.cl_version = "19.44.35229".to_owned();
                record.toolchain_id = other.digest();
                record.toolchain = other;
            }),
            vec![at(
                RECORD_PATH,
                "toolchain_id is not the current toolchain's",
            )],
        ),
    ]);
}

#[test]
fn check_sources_requires_each_recipe_once() {
    run_edit_cases(vec![
        (
            "recipes-omitted",
            Box::new(|_, record| record.recipes.clear()),
            vec![
                at(OD_RECIPE, "recipe not in the freeze record"),
                at(O2_RECIPE, "recipe not in the freeze record"),
            ],
        ),
        (
            "recipe-omitted",
            Box::new(|_, record| {
                record.recipes.retain(|recipe| recipe.id != "msvc-o2-ord");
            }),
            vec![at(O2_RECIPE, "recipe not in the freeze record")],
        ),
        (
            "recipe-duplicated",
            Box::new(|_, record| {
                let first = record.recipes[0].clone();
                record.recipes.push(first);
            }),
            vec![at("msvc-o2-ord", "recipe listed twice")],
        ),
        (
            "recipe-foreign",
            Box::new(|_, record| {
                let mut extra = record.recipes[0].clone();
                extra.id = "msvc-o1-ord".to_owned();
                record.recipes.push(extra);
            }),
            vec![at("msvc-o1-ord", "not an ordinary-code recipe")],
        ),
        (
            "recipe-path",
            Box::new(|_, record| {
                record.recipes[0].file.path = OD_RECIPE.to_owned();
            }),
            vec![at(OD_RECIPE, "recipe path is not the recipe's")],
        ),
    ]);
}

#[test]
fn check_sources_requires_each_program_once() {
    run_edit_cases(vec![
        (
            "programs-omitted",
            Box::new(|_, record| record.programs.clear()),
            vec![
                at("p_one", "program not in the freeze record"),
                at(O2, "variant has no program row"),
                at(OD, "variant has no program row"),
                at(RECORD_PATH, "totals.programs is 1, inconsistent with 0"),
            ],
        ),
        (
            "program-duplicated",
            Box::new(|_, record| {
                let first = record.programs[0].clone();
                record.programs.push(first);
            }),
            vec![
                at("p_one", "program listed twice"),
                at(RECORD_PATH, "totals.programs is 1, inconsistent with 2"),
            ],
        ),
        (
            "program-foreign",
            Box::new(|_, record| {
                let mut extra = record.programs[0].clone();
                extra.id = "p_two".to_owned();
                record.programs.push(extra);
            }),
            vec![
                at("p_two", "frozen program no longer in the corpus"),
                at(RECORD_PATH, "totals.programs is 1, inconsistent with 2"),
            ],
        ),
        (
            "locked-file-duplicated",
            Box::new(|_, record| {
                let first = record.programs[0].lock[0].clone();
                record.programs[0].lock.push(first);
            }),
            vec![at(
                "test-corpus/programs/p_one/program.json",
                "locked file listed twice",
            )],
        ),
    ]);
}

#[test]
fn check_sources_requires_each_variant_once() {
    run_edit_cases(vec![
        (
            "variants-omitted",
            Box::new(|_, record| record.variants.clear()),
            vec![
                at(O2, "variant not in the freeze record"),
                at(OD, "variant not in the freeze record"),
                at(RECORD_PATH, "totals.variants is 2, inconsistent with 0"),
                at(RECORD_PATH, "totals.rows is 4, inconsistent with 0"),
                at(RECORD_PATH, "totals.lines_exact is 4, inconsistent with 0"),
            ],
        ),
        (
            "variant-omitted",
            Box::new(|_, record| {
                record.variants.remove(1);
            }),
            vec![
                at(OD, "variant not in the freeze record"),
                at(RECORD_PATH, "totals.variants is 2, inconsistent with 1"),
                at(RECORD_PATH, "totals.rows is 4, inconsistent with 2"),
                at(RECORD_PATH, "totals.lines_exact is 4, inconsistent with 2"),
            ],
        ),
        (
            "variant-duplicated",
            Box::new(|_, record| {
                let first = record.variants[0].clone();
                record.variants.push(first);
            }),
            vec![
                at(O2, "variant listed twice"),
                at(RECORD_PATH, "totals.variants is 2, inconsistent with 3"),
                at(RECORD_PATH, "totals.rows is 4, inconsistent with 6"),
                at(RECORD_PATH, "totals.lines_exact is 4, inconsistent with 6"),
            ],
        ),
        (
            "variant-foreign",
            Box::new(|_, record| {
                let mut extra = record.variants[0].clone();
                extra.variant = VariantId::parse("p_one@msvc-o1-ord").unwrap();
                record.variants.push(extra);
            }),
            vec![
                at(
                    "p_one@msvc-o1-ord",
                    "frozen variant no longer in the corpus",
                ),
                at(RECORD_PATH, "totals.variants is 2, inconsistent with 3"),
                at(RECORD_PATH, "totals.rows is 4, inconsistent with 6"),
                at(RECORD_PATH, "totals.lines_exact is 4, inconsistent with 6"),
            ],
        ),
    ]);
}

#[test]
fn check_sources_cross_checks_variants_with_programs_truth_and_totals() {
    run_edit_cases(vec![
        (
            "variant-inputs",
            Box::new(|_, record| record.variants[0].inputs_sha256 = sha256_hex(b"other")),
            vec![at(
                O2,
                "inputs_sha256 is not its program's inputs.json hash",
            )],
        ),
        (
            "variant-selection",
            Box::new(|_, record| record.variants[1].selection_sha256 = None),
            vec![at(
                OD,
                "selection_sha256 is not its program's selection.json hash",
            )],
        ),
        (
            "variant-identities",
            Box::new(|_, record| {
                record.variants[0].identities = 3;
                record.variants[0].lines_exact = 3;
            }),
            vec![
                at(
                    O2_TRUTH,
                    "identities is not the exact truth's function count",
                ),
                at(RECORD_PATH, "totals.rows is 4, inconsistent with 5"),
                at(RECORD_PATH, "totals.lines_exact is 4, inconsistent with 5"),
            ],
        ),
        (
            "variant-lines",
            Box::new(|_, record| record.variants[0].lines_approximate = 1),
            vec![
                at(O2, "line counts do not add up to the identities"),
                at(
                    RECORD_PATH,
                    "totals.lines_approximate is 0, inconsistent with 1",
                ),
            ],
        ),
        (
            "variant-checksums",
            Box::new(|_, record| record.variants[0].checksums_sha256 = 3),
            vec![at(O2, "more checksum matches than identities")],
        ),
        (
            // A truth file whose hash is in the record, but whose
            // functions are not all exact.
            "truth-approximate",
            Box::new(|repo, record| {
                let text = fs::read_to_string(repo.0.join(O2_TRUTH)).unwrap();
                let text = text.replacen("\"exact\"", "\"approximate\"", 1);
                repo.write(O2_TRUTH, text.as_bytes());
                record.variants[0].truth = InputFile {
                    path: O2_TRUTH.to_owned(),
                    bytes: text.len() as u64,
                    sha256: sha256_hex(text.as_bytes()),
                };
            }),
            vec![
                at(O2_TRUTH, "a truth function is not exact"),
                at(
                    O2_TRUTH,
                    "identities is not the exact truth's function count",
                ),
            ],
        ),
        (
            "totals-identities",
            Box::new(|_, record| record.totals.identities = 3),
            vec![at(
                RECORD_PATH,
                "totals.identities is 3, inconsistent with 2",
            )],
        ),
        (
            "totals-rows",
            Box::new(|_, record| record.totals.rows = 5),
            vec![at(RECORD_PATH, "totals.rows is 5, inconsistent with 4")],
        ),
        (
            "totals-programs",
            Box::new(|_, record| record.totals.programs = 0),
            vec![at(RECORD_PATH, "totals.programs is 0, inconsistent with 1")],
        ),
        (
            "totals-approximate",
            Box::new(|_, record| record.totals.lines_approximate = 1),
            vec![at(
                RECORD_PATH,
                "totals.lines_approximate is 1, inconsistent with 0",
            )],
        ),
    ]);
}
