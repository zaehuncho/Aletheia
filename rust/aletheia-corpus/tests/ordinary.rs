//! Checked-in ordinary-code corpus (corpus design sections 1 to 3, WP4):
//! each vendored program's manifest agrees with its WP1 selection, its
//! `exports.c`, its wrappers, and its upstream sources; each gap program
//! exports exactly what it declares; and the corpus keeps the design's
//! family and in-repo shares. Every check reads sources and manifests only,
//! never a build output.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::manifest::{Corpus, Family, Program};
use serde_json::Value;

const VENDORED: [&str; 12] = [
    "ord_inih",
    "ord_jsmn",
    "ord_musl_ctype",
    "ord_musl_prng",
    "ord_musl_search",
    "ord_musl_stdlib",
    "ord_musl_string",
    "ord_rxi_map",
    "ord_rxi_vec",
    "ord_siphash",
    "ord_xxhash",
    "ord_zlib_inflate",
];
const GAP: [&str; 7] = [
    "ord_gap_calls",
    "ord_gap_crt",
    "ord_gap_integer",
    "ord_gap_loops",
    "ord_gap_records",
    "ord_gap_recursion",
    "ord_gap_switch",
];

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn text(root: &Path, relative: &str) -> String {
    fs::read_to_string(root.join(relative)).unwrap()
}

/// The names in `#pragma comment(linker, "/EXPORT:<name>")` lines, in order.
fn pragma_exports(source: &str) -> Vec<String> {
    const OPEN: &str = "#pragma comment(linker, \"/EXPORT:";
    source
        .lines()
        .filter_map(|line| line.trim().strip_prefix(OPEN))
        .map(|rest| rest.strip_suffix("\")").unwrap().to_owned())
        .collect()
}

/// Whether `line` names `function` followed (after spaces) by `(`.
fn defines(line: &str, function: &str) -> bool {
    line.match_indices(function).any(|(at, _)| {
        let before = line[..at].chars().next_back();
        let after = line[at + function.len()..].trim_start();
        before.is_none_or(|ch| !(ch.is_ascii_alphanumeric() || ch == '_')) && after.starts_with('(')
    })
}

fn ordinary(corpus: &Corpus) -> Vec<&Program> {
    corpus
        .programs()
        .iter()
        .filter(|program| program.id.starts_with("ord_"))
        .collect()
}

#[test]
fn the_corpus_has_the_twelve_vendored_and_seven_gap_programs() {
    let corpus = Corpus::load(repo_root()).unwrap();
    let ids: Vec<&str> = ordinary(&corpus).iter().map(|p| p.id.as_str()).collect();
    let mut expected: Vec<&str> = VENDORED.iter().chain(&GAP).copied().collect();
    expected.sort_unstable();
    assert_eq!(ids, expected);
    for program in ordinary(&corpus) {
        assert_eq!(
            program.recipes,
            ["msvc-od-ord", "msvc-o2-ord"],
            "{}",
            program.id
        );
    }
    assert!(!repo_root().join("test-corpus/pending").exists());
}

#[test]
fn vendored_manifests_match_their_selection_and_upstream_sources() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    for id in VENDORED {
        let program = corpus.program(id).unwrap();
        let selection = read_json(&root.join(format!("test-corpus/vendor/{id}/selection.json")));
        let selected = selection["selected"].as_array().unwrap();
        assert_eq!(program.exports.len(), selected.len(), "{id}");
        let prelude = root.join(format!("test-corpus/programs/{id}/shim/prelude.h"));
        let prelude = fs::read_to_string(prelude).unwrap_or_default();
        for (export, chosen) in program.exports.iter().zip(selected) {
            let upstream = chosen["name"].as_str().unwrap();
            // A shim rename is declared in the prelude, and only there.
            if export.name != upstream {
                assert_eq!(export.name, format!("musl_{upstream}"), "{id}");
                assert!(
                    prelude
                        .lines()
                        .any(|line| line == format!("#define {upstream} {}", export.name)),
                    "{id}: {upstream} is not renamed by the prelude"
                );
            }
            let source = export.source.as_ref().unwrap();
            assert_eq!(
                source.path,
                format!(
                    "test-corpus/vendor/{id}/{}",
                    chosen["file"].as_str().unwrap()
                )
            );
            assert_eq!(u64::from(source.line), chosen["line"].as_u64().unwrap());
            let family = serde_json::to_value(export.family.unwrap()).unwrap();
            assert_eq!(family, chosen["family"], "{id} {upstream}");
            // The declared line is the definition in the upstream file.
            let file = text(&root, &source.path);
            let line = file.lines().nth(source.line as usize - 1).unwrap();
            assert!(
                defines(line, upstream),
                "{id}: {upstream} not at {source:?}: {line}"
            );
            assert_eq!(
                export.oracle,
                !(id == "ord_musl_search" && upstream == "__tsearch_balance"),
                "{id} {upstream}"
            );
        }
        // Nothing excluded by the selection is exported.
        let names: BTreeSet<&str> = program.exports.iter().map(|e| e.name.as_str()).collect();
        for excluded in selection["excluded"].as_array().unwrap() {
            let name = excluded["name"].as_str().unwrap();
            assert!(!names.contains(name) && !names.contains(format!("musl_{name}").as_str()));
        }
    }
}

#[test]
fn vendored_exports_c_lists_exactly_the_manifest_exports() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    for id in VENDORED {
        let program = corpus.program(id).unwrap();
        let exports_c = format!("test-corpus/programs/{id}/exports.c");
        assert!(program.sources.contains(&exports_c), "{id}");
        let listed = pragma_exports(&text(&root, &exports_c));
        let declared: Vec<String> = program.exports.iter().map(|e| e.name.clone()).collect();
        assert_eq!(listed, declared, "{id}");
        for source in program.sources.iter().filter(|s| **s != exports_c) {
            assert!(
                !text(&root, source).contains("/EXPORT:"),
                "{source} exports outside exports.c"
            );
        }
    }
}

#[test]
fn vendored_wrappers_include_only_their_prelude_and_upstream_file() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    for id in VENDORED {
        let program = corpus.program(id).unwrap();
        let record = read_json(&root.join(format!("test-corpus/vendor/{id}/UPSTREAM.json")));
        let vendored: BTreeSet<&str> = record["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|file| file["file"].as_str().unwrap())
            .collect();
        let prefix = format!("test-corpus/programs/{id}/");
        let mut upstream_included = BTreeSet::new();
        for source in &program.sources {
            assert!(source.starts_with(&prefix), "{source}");
            let relative = &source[prefix.len()..];
            assert!(
                relative == "exports.c"
                    || (relative.starts_with("src/") && relative.ends_with(".c"))
                    || (relative.starts_with("shim/") && relative.ends_with(".h")),
                "{source}"
            );
            if !relative.starts_with("src/") {
                continue;
            }
            let body = text(&root, source);
            assert!(
                body.starts_with("/* SPDX-License-Identifier: MIT */"),
                "{source}"
            );
            let quoted: Vec<&str> = body
                .lines()
                .filter_map(|line| line.strip_prefix("#include \""))
                .map(|rest| rest.strip_suffix('"').unwrap())
                .collect();
            let upstream: Vec<&str> = quoted
                .iter()
                .filter_map(|path| path.strip_prefix(&format!("../../../vendor/{id}/")))
                .collect();
            assert_eq!(upstream.len(), 1, "{source}: {quoted:?}");
            assert!(vendored.contains(upstream[0]), "{source}: {}", upstream[0]);
            assert!(upstream_included.insert(upstream[0].to_owned()), "{source}");
            for path in quoted {
                assert!(
                    path == "../shim/prelude.h"
                        || path.starts_with(&format!("../../../vendor/{id}/")),
                    "{source}: {path}"
                );
            }
        }
        // Every selected upstream file is built.
        for export in &program.exports {
            let path = &export.source.as_ref().unwrap().path;
            let file = path
                .strip_prefix(&format!("test-corpus/vendor/{id}/"))
                .unwrap();
            assert!(
                upstream_included.contains(file),
                "{id}: {file} has no wrapper"
            );
        }
    }
}

#[test]
fn gap_programs_export_exactly_what_they_declare() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    for id in GAP {
        let program = corpus.program(id).unwrap();
        assert_eq!(program.license, "MIT");
        let mut listed = Vec::new();
        for source in &program.sources {
            assert!(
                source.starts_with(&format!("test-corpus/programs/{id}/src/")),
                "{source}"
            );
            listed.extend(pragma_exports(&text(&root, source)));
        }
        let declared: Vec<String> = program.exports.iter().map(|e| e.name.clone()).collect();
        assert_eq!(listed, declared, "{id}");
        let family = format!("\"{}\"", &id["ord_".len()..]);
        for export in &program.exports {
            assert_eq!(
                serde_json::to_string(&export.family.unwrap()).unwrap(),
                family
            );
            let source = export.source.as_ref().unwrap();
            let line = text(&root, &source.path)
                .lines()
                .nth(source.line as usize - 1)
                .unwrap()
                .to_owned();
            assert!(defines(&line, &export.name), "{id}: {line}");
        }
    }
}

#[test]
fn families_and_in_repo_share_stay_within_the_design_limits() {
    // Design section 2, rule 5: no family above 20% of the selected
    // functions, in-repo code below 30%.
    let corpus = Corpus::load(repo_root()).unwrap();
    let exports: Vec<(&str, Family)> = ordinary(&corpus)
        .iter()
        .flat_map(|program| {
            program
                .exports
                .iter()
                .map(|export| (program.id.as_str(), export.family.unwrap()))
        })
        .collect();
    assert_eq!(exports.len(), 169 + 66);
    let in_repo = exports
        .iter()
        .filter(|(id, _)| id.starts_with("ord_gap_"))
        .count();
    assert_eq!(in_repo, 66);
    assert!(in_repo * 100 < exports.len() * 30);
    let families: BTreeSet<Family> = exports.iter().map(|(_, family)| *family).collect();
    assert_eq!(families.len(), 14);
    for family in families {
        let count = exports.iter().filter(|(_, f)| *f == family).count();
        assert!(count * 100 <= exports.len() * 20, "{family:?}: {count}");
    }
}
