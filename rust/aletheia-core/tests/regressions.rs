//! Stable replay of the fuzz regressions (suite plan T17-P5, section 4.9).
//!
//! Every `tests/regressions/<target>/*.hex` file is decoded and run through
//! the entry of the same name in `rust/test-support/fuzz_entries.rs`, the
//! function the coverage-guided target in `rust/fuzz` calls, so a finding
//! replays byte for byte without a nightly toolchain or libFuzzer. The format
//! is described in `tests/regressions/README.md` and in `fuzz_entries.rs`.
//!
//! The inventory test keeps `rust/fuzz/targets.json` honest: every listed
//! parser has a target or a deferral reason, and every target has its source
//! file, its `[[bin]]` in the fuzz workspace, and its entry function.

#[path = "../../test-support/fuzz_entries.rs"]
mod fuzz_entries;

use std::collections::BTreeSet;
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use aletheia_core::{fixture_vm, pe, recovered};
use fuzz_entries::{Case, Expect, HEX_NAME_LEN, MAX_INPUT_BYTES};
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Upper bound on files per target directory, so a stray tree cannot make
/// the replay run unbounded.
const MAX_FILES_PER_TARGET: usize = 4096;

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn regressions_dir() -> PathBuf {
    manifest_dir().join("tests").join("regressions")
}

fn fuzz_dir() -> PathBuf {
    manifest_dir().join("..").join("fuzz")
}

fn sorted_entries(dir: &Path) -> Vec<PathBuf> {
    let mut paths: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("directory entry").path())
        .collect();
    paths.sort();
    paths
}

/// One regression file, decoded and checked against its file name.
struct Regression {
    target: String,
    path: PathBuf,
    case: Case,
}

/// Read every regression, failing on anything that is not a well-formed,
/// correctly named `.hex` file under a known target's directory.
fn load_regressions() -> Vec<Regression> {
    let mut regressions = Vec::new();
    for dir in sorted_entries(&regressions_dir()) {
        let name = dir.file_name().unwrap().to_string_lossy().into_owned();
        if dir.is_file() {
            assert_eq!(name, "README.md", "unexpected file {}", dir.display());
            continue;
        }
        assert!(
            fuzz_entries::entry(&name).is_some(),
            "regressions/{name} does not name a fuzz target"
        );
        let files = sorted_entries(&dir);
        assert!(
            files.len() <= MAX_FILES_PER_TARGET,
            "regressions/{name} holds more than {MAX_FILES_PER_TARGET} files"
        );
        for path in files {
            assert_eq!(
                path.extension().and_then(|ext| ext.to_str()),
                Some("hex"),
                "{} is not a .hex regression",
                path.display()
            );
            let text = fs::read_to_string(&path)
                .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
            let case = fuzz_entries::parse_case(&text)
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let digest = format!("{:x}", Sha256::digest(&case.bytes));
            let stem = path.file_stem().unwrap().to_string_lossy();
            assert_eq!(
                stem,
                &digest[..HEX_NAME_LEN],
                "{} must be named after the SHA-256 of its bytes",
                path.display()
            );
            regressions.push(Regression {
                target: name.clone(),
                path,
                case,
            });
        }
    }
    regressions
}

#[test]
fn every_regression_replays_through_its_fuzz_entry() {
    let regressions = load_regressions();
    assert!(
        regressions.len() >= 3,
        "the replay must see at least the three truncated-PE seeds"
    );
    let mut failures = Vec::new();
    for regression in &regressions {
        let entry = fuzz_entries::entry(&regression.target).unwrap();
        let label = format!("{}", regression.path.display());
        match panic::catch_unwind(AssertUnwindSafe(|| {
            fuzz_entries::check_case(entry, &regression.case)
        })) {
            Ok(Ok(outcome)) => println!("{label}: {outcome}"),
            Ok(Err(mismatch)) => failures.push(format!("{label}: {mismatch}")),
            Err(_) => failures.push(format!("{label}: the entry panicked")),
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    println!("{} regressions replayed", regressions.len());
}

fn truncated_pe_seeds() -> Vec<Regression> {
    load_regressions()
        .into_iter()
        .filter(|regression| {
            regression.target == "pe_parse" && matches!(regression.case.expect, Expect::Reject(_))
        })
        .collect()
}

#[test]
fn truncated_pe_seeds_fail_closed_in_the_parser() {
    let seeds = truncated_pe_seeds();
    assert!(seeds.len() >= 3, "three hand-made truncated-PE seeds");
    let mut reasons = BTreeSet::new();
    for seed in &seeds {
        let bytes = &seed.case.bytes;
        assert!(bytes.starts_with(b"MZ"), "{}", seed.path.display());
        // Call the parser directly too, so an entry that rejected everything
        // could not make these pass.
        let info = pe::parse_bytes(bytes);
        assert!(!info.ok, "{} parsed", seed.path.display());
        let Expect::Reject(text) = &seed.case.expect else {
            unreachable!()
        };
        let error = info.error.expect("a rejected PE carries its reason");
        assert!(error.contains(text.as_str()), "{error:?} vs {text:?}");
        reasons.insert(error);
    }
    assert!(
        reasons.len() >= 3,
        "the seeds hit distinct checks: {reasons:?}"
    );
}

#[test]
fn completing_the_cut_section_table_makes_the_seed_parse() {
    // The section-table seed declares two sections and carries one. Declaring
    // one instead must leave a PE the parser accepts, which shows that the
    // truncation is the seed's only defect.
    let seed = truncated_pe_seeds()
        .into_iter()
        .find(|seed| seed.case.expect == Expect::Reject("section table runs past EOF".into()))
        .expect("the cut section table seed");
    let mut bytes = seed.case.bytes;
    let sections = 0x40 + 4 + 2;
    assert_eq!(&bytes[sections..sections + 2], &2u16.to_le_bytes());
    bytes[sections..sections + 2].copy_from_slice(&1u16.to_le_bytes());
    let info = pe::parse_bytes(&bytes);
    assert!(info.ok, "{:?}", info.error);
    assert_eq!(info.entry_section.as_deref(), Some(".text"));
    assert_eq!(fuzz_entries::pe_parse(&bytes), Ok(()));
}

#[test]
fn entries_accept_valid_inputs_and_reject_invalid_ones() {
    assert_eq!(fuzz_entries::alvm(&fixture_vm::reference_fixture()), Ok(()));
    let rejected = fuzz_entries::alvm(b"ALVM").unwrap_err();
    assert!(rejected.contains("header"), "{rejected}");

    // 64-bit, follow calls, one entry at offset 0: push rbp; mov rbp, rsp; ret.
    let code = [1, 1, 0, 0, 0x55, 0x48, 0x89, 0xe5, 0xc3];
    assert_eq!(fuzz_entries::disasm_recursive(&code), Ok(()));
    // The same code at the top of the address space overflows the region.
    let mut overflowing = code;
    overflowing[0] |= 4;
    assert_eq!(fuzz_entries::disasm_recursive(&overflowing), Ok(()));
    assert!(fuzz_entries::disasm_recursive(&[1]).is_err());
    assert!(fuzz_entries::disasm_recursive(&[1, 3, 0]).is_err());

    // A schema-1 project written by hand from the documented fields, and
    // the same project broken one field at a time.
    let project = |path: &str, sha256: &str, extra: &str| {
        format!(
            r#"{{"format":"aletheia-native-project","schema_version":1,"sample_path":{path:?},"sample_sha256":"{sha256}","function_names":[{{"rva":4096,"name":"entry_main"}}]{extra}}}"#
        )
        .into_bytes()
    };
    let sha256 = "0123456789abcdef".repeat(4);
    assert_eq!(
        fuzz_entries::project_read(&project(r"C:\samples\a.exe", &sha256, "")),
        Ok(())
    );
    assert_eq!(
        fuzz_entries::project_read(&project("/samples/a.out", &sha256, "")),
        Ok(())
    );
    for (input, reason) in [
        (
            project(r"C:\samples\a.exe", &sha256.to_uppercase(), ""),
            "SHA-256",
        ),
        (project(r"samples\a.exe", &sha256, ""), "absolute"),
        (
            project(r"C:\samples\a.exe", &sha256, r#","extra":1"#),
            "unknown field",
        ),
        (b"{}".to_vec(), "Invalid project file"),
    ] {
        let rejected = fuzz_entries::project_read(&input).unwrap_err();
        assert!(rejected.contains(reason), "{reason}: {rejected}");
    }

    // An ALTR artifact assembled by hand (magic, manifest length, manifest,
    // payload) holding mov eax, 42; ret at its entry. The crate's encoder
    // writes the same bytes.
    let manifest = br#"{"machine":"x64","entry_va":1610616832,"mappings":[{"base_va":1610616832,"memory_size":16,"readable":true,"writable":false,"executable":true,"payload":{"offset":0,"byte_len":6}}],"imports":{"coverage":"unavailable"}}"#;
    let payload = [0xb8, 42, 0, 0, 0, 0xc3];
    let mut artifact = b"ALTR\x01\r\n\0".to_vec();
    artifact.extend_from_slice(&(manifest.len() as u32).to_le_bytes());
    artifact.extend_from_slice(manifest);
    artifact.extend_from_slice(&payload);
    assert_eq!(
        recovered::encode(manifest, &payload).unwrap(),
        artifact,
        "the hand-built artifact follows the ALTR layout"
    );
    assert_eq!(fuzz_entries::alrec(&artifact), Ok(()));
    let mut version = artifact.clone();
    version[4] = 2;
    let mut short = artifact.clone();
    short.pop();
    let mut long_manifest = artifact.clone();
    long_manifest[8] += 1;
    for (name, input, reason) in [
        ("text", b"not an artifact".to_vec(), "artifact header"),
        ("version", version, "artifact header"),
        ("payload", short, ""),
        ("manifest length", long_manifest, ""),
    ] {
        let rejected = fuzz_entries::alrec(&input).unwrap_err();
        assert!(rejected.contains(reason), "{name}: {rejected}");
    }

    let oversized = vec![0; MAX_INPUT_BYTES + 1];
    for (name, entry) in fuzz_entries::TARGETS {
        let error = entry(&oversized).unwrap_err();
        assert!(error.contains("fuzz entry limit"), "{name}: {error}");
    }
}

#[test]
fn hex_cases_round_trip_and_malformed_text_is_rejected() {
    let bytes: Vec<u8> = (0..=255).collect();
    for expect in [
        Expect::Any,
        Expect::Accept,
        Expect::Reject("section table runs past EOF".into()),
    ] {
        let text = fuzz_entries::encode_case(&bytes, "first line\nsecond line", &expect);
        assert!(text.starts_with("# first line\n# second line\n"), "{text}");
        let case = fuzz_entries::parse_case(&text).unwrap();
        assert_eq!(
            case,
            Case {
                bytes: bytes.clone(),
                expect
            }
        );
    }
    let case = fuzz_entries::parse_case("4D5a # trailing comment\n\n  00ff\n").unwrap();
    assert_eq!(case.bytes, [0x4d, 0x5a, 0x00, 0xff]);
    assert_eq!(case.expect, Expect::Any);
    for (text, problem) in [
        ("4d5", "odd number"),
        ("4d zz", "not a hex digit"),
        ("4 d", "split by whitespace"),
        ("# expect: crash\n00", "unknown expectation"),
        ("# expect-error:\n00", "empty expected error"),
        ("# expect: accept\n# expect: accept\n", "second expectation"),
    ] {
        let error = fuzz_entries::parse_case(text).unwrap_err();
        assert!(error.contains(problem), "{text:?}: {error}");
    }
}

#[test]
fn check_case_reports_a_broken_expectation() {
    let seed = truncated_pe_seeds().remove(0);
    let entry: fuzz_entries::Entry = fuzz_entries::pe_parse;
    assert!(fuzz_entries::check_case(entry, &seed.case).is_ok());
    for expect in [
        Expect::Accept,
        Expect::Reject("no such parser message".into()),
    ] {
        let case = Case {
            bytes: seed.case.bytes.clone(),
            expect,
        };
        assert!(fuzz_entries::check_case(entry, &case).is_err());
    }
    let accepted = Case {
        bytes: fixture_vm::reference_fixture(),
        expect: Expect::Reject("header".into()),
    };
    assert!(fuzz_entries::check_case(fuzz_entries::alvm, &accepted).is_err());
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    schema_version: u32,
    #[allow(dead_code)]
    notes: String,
    parsers: Vec<InventoryEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InventoryEntry {
    name: String,
    parser: String,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    deferred: Option<String>,
}

/// `(name, path)` of each `[[bin]]` in the fuzz workspace manifest.
fn fuzz_bins(manifest: &str) -> Vec<(String, String)> {
    let value = |block: &str, key: &str| {
        block.lines().find_map(|line| {
            let rest = line
                .trim()
                .strip_prefix(key)?
                .trim_start()
                .strip_prefix('=')?;
            Some(rest.trim().trim_matches('"').to_owned())
        })
    };
    manifest
        .split("[[bin]]")
        .skip(1)
        .map(|block| {
            let block = block.split("\n[").next().unwrap();
            (
                value(block, "name").expect("[[bin]] name"),
                value(block, "path").expect("[[bin]] path"),
            )
        })
        .collect()
}

/// Everything wrong with an inventory, given the fuzz workspace's `[[bin]]`s
/// and a reader for target sources (relative to `rust/fuzz`).
fn inventory_problems(
    inventory: &Inventory,
    bins: &[(String, String)],
    read_source: impl Fn(&str) -> Option<String>,
) -> Vec<String> {
    let mut problems = Vec::new();
    if inventory.schema_version != 1 {
        problems.push(format!("schema_version {}", inventory.schema_version));
    }
    let mut names = BTreeSet::new();
    let mut targets = BTreeSet::new();
    for parser in &inventory.parsers {
        let name = &parser.name;
        if !names.insert(name.as_str()) {
            problems.push(format!("{name} is listed twice"));
        }
        if parser.parser.trim().is_empty() {
            problems.push(format!("{name} does not say which parser it covers"));
        }
        match (&parser.target, &parser.deferred) {
            (Some(target), None) => {
                targets.insert(name.clone());
                if *target != format!("fuzz_targets/{name}.rs") {
                    problems.push(format!(
                        "{name}: target {target} is not fuzz_targets/{name}.rs"
                    ));
                }
                match read_source(target) {
                    Some(source)
                        if source.contains(&format!("fuzz_entries::{name}(data)"))
                            && source
                                .contains("#[path = \"../../test-support/fuzz_entries.rs\"]") => {}
                    Some(_) => problems.push(format!("{target} does not call its shared entry")),
                    None => problems.push(format!("{target} is missing")),
                }
                if !bins.contains(&(name.clone(), target.clone())) {
                    problems.push(format!("rust/fuzz/Cargo.toml has no [[bin]] for {name}"));
                }
                if fuzz_entries::entry(name).is_none() {
                    problems.push(format!("fuzz_entries.rs has no entry {name}"));
                }
            }
            (None, Some(reason)) if !reason.trim().is_empty() => {}
            _ => problems.push(format!(
                "{name} needs exactly one of a target or a nonempty deferral reason"
            )),
        }
    }
    let entries: BTreeSet<_> = fuzz_entries::TARGETS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .collect();
    if targets != entries {
        problems.push(format!(
            "targets {targets:?} differ from fuzz_entries.rs {entries:?}"
        ));
    }
    let bin_names: BTreeSet<_> = bins.iter().map(|(name, _)| name.clone()).collect();
    if bin_names != entries {
        problems.push(format!(
            "[[bin]]s {bin_names:?} differ from fuzz_entries.rs {entries:?}"
        ));
    }
    problems
}

#[test]
fn targets_json_lists_every_parser_with_a_target_or_a_reason() {
    let fuzz = fuzz_dir();
    let inventory: Inventory =
        serde_json::from_slice(&fs::read(fuzz.join("targets.json")).unwrap()).unwrap();
    let bins = fuzz_bins(&fs::read_to_string(fuzz.join("Cargo.toml")).unwrap());
    let problems = inventory_problems(&inventory, &bins, |target| {
        fs::read_to_string(fuzz.join(target)).ok()
    });
    assert!(
        problems.is_empty(),
        "{}",
        problems.join(
            "
"
        )
    );
    assert!(
        inventory
            .parsers
            .iter()
            .any(|parser| parser.deferred.is_some())
    );
}

#[test]
fn inventory_check_fails_a_parser_without_a_target_or_a_reason() {
    let bins: Vec<_> = fuzz_entries::TARGETS
        .iter()
        .map(|(name, _)| ((*name).to_owned(), format!("fuzz_targets/{name}.rs")))
        .collect();
    let source = |target: &str| {
        let name = target.strip_prefix("fuzz_targets/")?.strip_suffix(".rs")?;
        Some(format!(
            "#[path = \"../../test-support/fuzz_entries.rs\"]
fuzz_entries::{name}(data)"
        ))
    };
    let listed = |extra: Vec<InventoryEntry>| Inventory {
        schema_version: 1,
        notes: String::new(),
        parsers: fuzz_entries::TARGETS
            .iter()
            .map(|(name, _)| InventoryEntry {
                name: (*name).to_owned(),
                parser: "p".into(),
                target: Some(format!("fuzz_targets/{name}.rs")),
                deferred: None,
            })
            .chain(extra)
            .collect(),
    };
    assert_eq!(
        inventory_problems(&listed(Vec::new()), &bins, source),
        Vec::<String>::new()
    );
    let unlisted = |target: Option<&str>, deferred: Option<&str>| InventoryEntry {
        name: "new_parser".into(),
        parser: "new::parse".into(),
        target: target.map(str::to_owned),
        deferred: deferred.map(str::to_owned),
    };
    for (entry, problem) in [
        (unlisted(None, None), "exactly one"),
        (unlisted(None, Some("  ")), "exactly one"),
        (
            unlisted(Some("fuzz_targets/new_parser.rs"), Some("later")),
            "exactly one",
        ),
        (
            unlisted(Some("fuzz_targets/new_parser.rs"), None),
            "no [[bin]] for new_parser",
        ),
    ] {
        let problems = inventory_problems(&listed(vec![entry]), &bins, source);
        assert!(problems.iter().any(|p| p.contains(problem)), "{problems:?}");
    }
    assert!(
        serde_json::from_str::<InventoryEntry>(r#"{"name": "x", "parser": "y", "fuzz": 1}"#)
            .is_err()
    );
}

#[test]
fn fuzz_bins_reads_name_and_path_of_each_bin() {
    let manifest = "[package]
name = \"pkg\"
[[bin]]
name = \"a\"
path = \"fuzz_targets/a.rs\"
                    test = false

[[bin]]
name = \"b\"
path = \"p\"

[workspace]
";
    assert_eq!(
        fuzz_bins(manifest),
        [
            ("a".to_owned(), "fuzz_targets/a.rs".to_owned()),
            ("b".to_owned(), "p".to_owned())
        ]
    );
}
