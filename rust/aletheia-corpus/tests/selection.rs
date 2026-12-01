//! The 12 vendored programs' final `selection.json` files (corpus
//! truth-objects package; design section 2) agree exactly with their
//! `program.json` manifests and wrapper sources.
//!
//! [`selection_problems`] lists every disagreement between one selection
//! and its program: the status must be `final` with no draft note; every
//! file's compile status must be `ok` (it has a wrapper in `program.json`),
//! `error` (a compile exclusion with diagnostics, every definition excluded
//! for `compile`), or `not_built` (no wrapper, every definition excluded
//! for another reason), never `pending_shim`; `selected` must be the
//! program's exports in order (name, after the prelude's `musl_` rename;
//! declared file and line; family), each from an `ok` file; no excluded or
//! alias name may be exported; and the counts must be exact. The checked-in
//! files give no problem, and each kind of disagreement, made in a copy,
//! gives at least one. It reads sources and manifests only, never a build
//! output (the build side is `tests/objects.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::manifest::{Corpus, Program};
use serde_json::{Value, json};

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
const REASONS: [&str; 4] = ["forwarder", "floating_point", "os_or_locale", "compile"];

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn read_selection(root: &Path, id: &str) -> Value {
    let path = root.join(format!("test-corpus/vendor/{id}/selection.json"));
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// Upstream file (relative to the vendor directory) to the wrapper source
/// that includes it, from the program's listed sources.
fn wrappers(root: &Path, program: &Program) -> BTreeMap<String, String> {
    let marker = format!("../../../vendor/{}/", program.id);
    let mut found = BTreeMap::new();
    for source in &program.sources {
        if !source.ends_with(".c") || source.ends_with("/exports.c") {
            continue;
        }
        let text = fs::read_to_string(root.join(source)).unwrap();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("#include \"")
                && let Some(path) = rest.strip_suffix('"')
                && let Some(upstream) = path.strip_prefix(&marker)
            {
                found.insert(upstream.to_owned(), source.clone());
            }
        }
    }
    found
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

/// Counts of `key` over `items`, as a JSON object.
fn tally<'a>(items: impl Iterator<Item = &'a Value>, key: &str) -> Value {
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    for item in items {
        let mut value = &item[key];
        if key == "status" {
            value = &item["compile"]["status"];
        }
        *counts.entry(text(value).to_owned()).or_default() += 1;
    }
    json!(counts)
}

/// Every disagreement between `selection` and `program` (see the module
/// documentation). `prelude` is the program's `shim/prelude.h`, if any.
fn selection_problems(
    root: &Path,
    program: &Program,
    selection: &Value,
    prelude: &str,
) -> Vec<String> {
    let id = program.id.as_str();
    let mut problems = Vec::new();
    let mut problem = |what: String| problems.push(format!("{id}: {what}"));
    if selection["format"] != "aletheia.selection" || selection["version"] != 1 {
        problem("not an aletheia.selection v1 file".into());
    }
    if selection["program"] != id {
        problem("names another program".into());
    }
    if selection["status"] != "final" {
        problem(format!("status is {}, not final", selection["status"]));
    }
    if selection.get("status_note").is_some() {
        problem("still carries the draft status_note".into());
    }
    let empty = Vec::new();
    let files = selection["files"].as_array().unwrap_or(&empty);
    let selected = selection["selected"].as_array().unwrap_or(&empty);
    let excluded = selection["excluded"].as_array().unwrap_or(&empty);
    let aliases = selection["aliases"].as_array().unwrap_or(&empty);
    let wrapped = wrappers(root, program);

    // Files.
    let mut statuses: BTreeMap<&str, &str> = BTreeMap::new();
    for file in files {
        let name = text(&file["file"]);
        let status = text(&file["compile"]["status"]);
        if statuses.insert(name, status).is_some() {
            problem(format!("{name} listed twice"));
        }
        if !root
            .join(format!("test-corpus/vendor/{id}/{name}"))
            .is_file()
        {
            problem(format!("{name} is not a vendored file"));
        }
        if text(&file["compile"]["evidence"]).is_empty() {
            problem(format!("{name} has no compile evidence"));
        }
        let chosen: Vec<&Value> = selected.iter().filter(|e| e["file"] == name).collect();
        let dropped: Vec<&Value> = excluded.iter().filter(|e| e["file"] == name).collect();
        match status {
            "ok" => {
                if !wrapped.contains_key(name) {
                    problem(format!(
                        "{name} is ok but program.json builds no wrapper for it"
                    ));
                }
            }
            "error" => {
                if wrapped.contains_key(name) {
                    problem(format!("{name} failed to compile but is built"));
                }
                if file["compile"]["diagnostics"]
                    .as_array()
                    .is_none_or(Vec::is_empty)
                {
                    problem(format!("{name} is a compile error without diagnostics"));
                }
                if !chosen.is_empty()
                    || dropped.is_empty()
                    || dropped.iter().any(|entry| entry["reason"] != "compile")
                {
                    problem(format!(
                        "{name}: a compile error must exclude every definition as compile"
                    ));
                }
            }
            "not_built" => {
                if wrapped.contains_key(name) {
                    problem(format!("{name} is not_built but program.json builds it"));
                }
                if !chosen.is_empty()
                    || dropped.is_empty()
                    || dropped.iter().any(|entry| entry["reason"] == "compile")
                {
                    problem(format!(
                        "{name}: an unbuilt file must have every definition excluded, not for compile"
                    ));
                }
            }
            other => problem(format!("{name} has compile status {other:?}")),
        }
    }
    for upstream in wrapped.keys() {
        if !statuses.contains_key(upstream.as_str()) {
            problem(format!("built file {upstream} is not in files"));
        }
    }

    // Selected functions are the program's exports, in order.
    if selected.len() != program.exports.len() {
        problem(format!(
            "{} selected, {} exported",
            selected.len(),
            program.exports.len()
        ));
    }
    for (export, chosen) in program.exports.iter().zip(selected) {
        let upstream = text(&chosen["name"]);
        let renamed = format!("musl_{upstream}");
        if export.name != upstream {
            let declared = format!("#define {upstream} {}", export.name);
            if export.name != renamed || !prelude.lines().any(|line| line == declared) {
                problem(format!("export {} is not selected {upstream}", export.name));
            }
        }
        let file = text(&chosen["file"]);
        if statuses.get(file) != Some(&"ok") {
            problem(format!(
                "{upstream} is selected from {file}, which is not built"
            ));
        }
        let source = export.source.as_ref();
        if source.map(|s| s.path.as_str()) != Some(&format!("test-corpus/vendor/{id}/{file}")) {
            problem(format!("{upstream}: declared file differs"));
        }
        if source.map(|s| u64::from(s.line)) != chosen["line"].as_u64() {
            problem(format!("{upstream}: declared line differs"));
        }
        let family = export.family.map(|f| serde_json::to_value(f).unwrap());
        if family.as_ref() != Some(&chosen["family"]) {
            problem(format!("{upstream}: family differs"));
        }
    }

    // Nothing excluded or aliased is exported; reasons are the design's.
    let exported: BTreeSet<&str> = program.exports.iter().map(|e| e.name.as_str()).collect();
    let selected_names: BTreeSet<&str> = selected.iter().map(|e| text(&e["name"])).collect();
    let mut names: BTreeSet<&str> = selected_names.clone();
    for entry in excluded {
        let name = text(&entry["name"]);
        if exported.contains(name) || exported.contains(format!("musl_{name}").as_str()) {
            problem(format!("excluded {name} is exported"));
        }
        if !names.insert(name) {
            problem(format!(
                "{name} is both selected and excluded, or excluded twice"
            ));
        }
        if !REASONS.contains(&text(&entry["reason"])) {
            problem(format!("{name}: reason {}", entry["reason"]));
        }
        if text(&entry["detail"]).is_empty() {
            problem(format!("{name}: no detail"));
        }
        if !statuses.contains_key(text(&entry["file"])) {
            problem(format!("{name}: file not in files"));
        }
    }
    for alias in aliases {
        let name = text(&alias["name"]);
        if exported.contains(name) || exported.contains(format!("musl_{name}").as_str()) {
            problem(format!("alias {name} is exported"));
        }
        // A target is a selected or excluded function, or a static one of
        // the alias's own file (design section 2, rule 4: not counted).
        let target = text(&alias["target"]);
        let file = root.join(format!("test-corpus/vendor/{id}/{}", text(&alias["file"])));
        let is_static = fs::read_to_string(file).is_ok_and(|source| {
            source
                .lines()
                .any(|line| line.starts_with("static ") && line.contains(&format!(" {target}(")))
        });
        if !names.contains(target) && !is_static {
            problem(format!(
                "alias {name} targets no selected, excluded, or static function"
            ));
        }
    }

    // Exact counts.
    let counts = &selection["counts"];
    let expected = json!({
        "selected": selected.len(),
        "excluded": excluded.len(),
        "aliases": aliases.len(),
        "families": tally(selected.iter(), "family"),
        "exclusion_reasons": tally(excluded.iter(), "reason"),
        "files": tally(files.iter(), "status"),
    });
    if *counts != expected {
        problem(format!("counts {counts} are not {expected}"));
    }
    problems
}

fn prelude(root: &Path, id: &str) -> String {
    fs::read_to_string(root.join(format!("test-corpus/programs/{id}/shim/prelude.h")))
        .unwrap_or_default()
}

#[test]
fn every_vendored_selection_is_final_and_agrees_with_its_program() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let mut problems = Vec::new();
    let mut totals = (0usize, 0usize, BTreeMap::<String, usize>::new());
    for id in VENDORED {
        let program = corpus.program(id).unwrap();
        let selection = read_selection(&root, id);
        problems.extend(selection_problems(
            &root,
            program,
            &selection,
            &prelude(&root, id),
        ));
        totals.0 += selection["selected"].as_array().unwrap().len();
        totals.1 += selection["excluded"].as_array().unwrap().len();
        for file in selection["files"].as_array().unwrap() {
            *totals
                .2
                .entry(text(&file["compile"]["status"]).to_owned())
                .or_default() += 1;
        }
    }
    assert!(problems.is_empty(), "{problems:#?}");
    // 169 selected external functions (design section 1.1, as built); no
    // file is left pending.
    assert_eq!(totals.0, 169);
    assert_eq!(totals.1, 36);
    assert_eq!(
        totals.2,
        BTreeMap::from([
            ("error".to_owned(), 2),
            ("not_built".to_owned(), 6),
            ("ok".to_owned(), 101),
        ])
    );
}

type SelectionEdit = fn(&mut Value);
type ProgramEdit = fn(&mut Program);

#[test]
fn a_selection_that_disagrees_with_its_program_is_reported() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let id = "ord_musl_string";
    let program = corpus.program(id).unwrap();
    let selection = read_selection(&root, id);
    let shim = prelude(&root, id);
    assert!(selection_problems(&root, program, &selection, &shim).is_empty());

    let edits: Vec<(&str, SelectionEdit)> = vec![
        ("draft status", |s| s["status"] = json!("draft")),
        ("draft note", |s| s["status_note"] = json!("Not frozen.")),
        ("pending file", |s| {
            s["files"][1]["compile"]["status"] = json!("pending_shim")
        }),
        ("built file marked not_built", |s| {
            s["files"][1]["compile"]["status"] = json!("not_built");
        }),
        ("unbuilt file marked ok", |s| {
            s["files"][0]["compile"]["status"] = json!("ok")
        }),
        ("file dropped", |s| {
            s["files"].as_array_mut().unwrap().remove(1);
        }),
        ("selected line moved", |s| {
            s["selected"][0]["line"] = json!(1)
        }),
        ("selected file changed", |s| {
            s["selected"][0]["file"] = json!("upstream/memchr.c")
        }),
        ("family changed", |s| {
            s["selected"][0]["family"] = json!("ctype")
        }),
        ("selected function dropped", |s| {
            s["selected"].as_array_mut().unwrap().pop();
        }),
        ("selected functions reordered", |s| {
            s["selected"].as_array_mut().unwrap().swap(0, 1);
        }),
        ("extra selected function", |s| {
            let extra =
                json!({"name": "bcmp", "file": "upstream/bcmp.c", "line": 5, "family": "string"});
            s["selected"].as_array_mut().unwrap().push(extra);
        }),
        ("exported function excluded", |s| {
            let first = s["selected"][0].clone();
            let entry = json!({"name": first["name"], "file": first["file"], "line": first["line"],
                               "reason": "forwarder", "detail": "x"});
            s["excluded"].as_array_mut().unwrap().push(entry);
        }),
        ("unknown reason", |s| {
            s["excluded"][0]["reason"] = json!("too_hard")
        }),
        ("alias to nothing", |s| {
            s["aliases"][0]["target"] = json!("nothing")
        }),
        ("selected count off by one", |s| {
            s["counts"]["selected"] = json!(41)
        }),
        ("family count off by one", |s| {
            s["counts"]["families"]["string"] = json!(39)
        }),
        ("file counts missing", |s| {
            s["counts"].as_object_mut().unwrap().remove("files");
        }),
        ("compile error without diagnostics", |s| {
            let files = s["files"].as_array_mut().unwrap();
            let error = files
                .iter_mut()
                .find(|f| f["compile"]["status"] == "error")
                .unwrap();
            error["compile"]
                .as_object_mut()
                .unwrap()
                .remove("diagnostics");
        }),
    ];
    for (name, edit) in edits {
        let mut wrong = selection.clone();
        edit(&mut wrong);
        assert!(
            !selection_problems(&root, program, &wrong, &shim).is_empty(),
            "not reported: {name}"
        );
    }

    // The same check fails when program.json moves instead.
    let program_edits: Vec<(&str, ProgramEdit)> = vec![
        ("export line", |p| {
            p.exports[0].source.as_mut().unwrap().line += 1
        }),
        ("export renamed", |p| p.exports[0].name.push('x')),
        ("export removed", |p| {
            p.exports.pop();
        }),
        ("wrapper removed", |p| {
            p.sources.retain(|s| !s.ends_with("/src/memchr.c"))
        }),
    ];
    for (name, edit) in program_edits {
        let mut wrong = program.clone();
        edit(&mut wrong);
        assert!(
            !selection_problems(&root, &wrong, &selection, &shim).is_empty(),
            "not reported: {name}"
        );
    }
}
