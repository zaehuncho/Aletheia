//! Corpus WP3 manifest additions: `Export.source`, `Export.family`, the
//! pointer, callback, and record value kinds, and `Recipe.link_flags`. The
//! additions are optional, so manifests and truth written before WP3 load
//! and serialize exactly as before, and the corpus digest is unchanged.

use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::manifest::{
    Corpus, Family, ManifestError, Program, Recipe, ValueKind, manifest_digest,
};
use aletheia_corpus::truth::Truth;
use serde_json::{Value, json};

const IR_PROGRAMS: [&str; 10] = [
    "ir_call_chain",
    "ir_calls",
    "ir_constant_division",
    "ir_indexed",
    "ir_integer",
    "ir_mapped_switch",
    "ir_nested_switch",
    "ir_record",
    "ir_stack_calls",
    "ir_switch",
];
const RECIPES: [&str; 3] = ["ml64", "msvc-o2", "msvc-od"];

/// `manifest_sha256` of the ten `ir_*` programs and three recipes as
/// committed before WP3, computed outside this crate (a Python
/// implementation of the documented framing over the same 13 files). If one
/// of those manifests is edited on purpose, recompute it.
const PRE_WP3_DIGEST: &str = "cda247ac2fc1f3c1a33f02a21eeab141aa520ed75c6990f8deda6186ccb62a57";

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn origin() -> &'static Path {
    Path::new("case/program.json")
}

fn parse_program(value: &Value) -> Result<Program, ManifestError> {
    let program = Program::from_slice(&serde_json::to_vec(value).unwrap(), origin())?;
    program.check_files(&repo_root(), origin())?;
    Ok(program)
}

fn parse_recipe(value: &Value) -> Result<Recipe, ManifestError> {
    Recipe::from_slice(
        &serde_json::to_vec(value).unwrap(),
        Path::new("case/recipe.json"),
    )
}

#[test]
fn wp3_program_fields_round_trip_and_read_back() {
    let value = read_json(&data("program_wp3.json"));
    let program = parse_program(&value).unwrap();
    assert_eq!(serde_json::to_value(&program).unwrap(), value);

    let span = &program.exports[0];
    assert_eq!(span.family, Some(Family::GapRecords));
    let source = span.source.as_ref().unwrap();
    assert_eq!(source.path, "rust/aletheia-core/tests/fixtures/ir_record.c");
    assert_eq!(source.line, 10);
    assert_eq!(
        span.signature.params,
        [
            ValueKind::Pointer {},
            ValueKind::Int {
                bits: 64,
                signed: false
            },
            ValueKind::Callback {},
            ValueKind::Record { bytes: 8 },
            ValueKind::Buffer { bytes: 16 },
        ]
    );
    assert_eq!(span.signature.returns, ValueKind::Record { bytes: 16 });
    assert_eq!(program.exports[1].family, Some(Family::String));
    assert_eq!(program.exports[1].signature.returns, ValueKind::Pointer {});
    assert_eq!(program.exports[2].family, None);
    assert_eq!(program.exports[2].source, None);

    // Every family label of design section 2, rule 6, and nothing else.
    let labels = [
        "string",
        "ctype",
        "checksum_hash",
        "sort_search",
        "parse_state_machine",
        "data_structure",
        "integer_arith",
        "gap_switch",
        "gap_loops",
        "gap_recursion",
        "gap_records",
        "gap_calls",
        "gap_crt",
        "gap_integer",
    ];
    for label in labels {
        let family: Family = serde_json::from_value(json!(label)).unwrap();
        assert_eq!(serde_json::to_value(family).unwrap(), json!(label));
    }
    assert!(serde_json::from_value::<Family>(json!("gap_float")).is_err());
}

#[test]
fn link_flags_stay_apart_from_compiler_flags() {
    let value = read_json(&data("recipe_wp3.json"));
    let recipe = parse_recipe(&value).unwrap();
    assert_eq!(serde_json::to_value(&recipe).unwrap(), value);
    let link = recipe.link_flags.as_deref().unwrap();
    assert_eq!(link.first().map(String::as_str), Some("/NOLOGO"));
    assert!(link.iter().any(|flag| flag == "/OPT:NOICF"));
    assert!(link.iter().any(|flag| flag == "ucrt.lib"));
    assert!(
        !recipe
            .toolchain
            .flags
            .iter()
            .any(|flag| flag == "/OPT:NOICF")
    );
    assert!(recipe.toolchain.flags.iter().any(|flag| flag == "/Od"));
}

type Edit = fn(&mut Value);

#[test]
fn each_invalid_wp3_field_fails_with_its_own_variant() {
    let program_cases: Vec<(&str, &str, Edit)> = vec![
        ("empty record parameter", "invalid_signature", |v| {
            v["exports"][0]["signature"]["params"][3]["bytes"] = json!(0);
        }),
        ("record return over 4096 bytes", "invalid_signature", |v| {
            v["exports"][0]["signature"]["returns"]["bytes"] = json!(4097);
        }),
        ("callback return", "invalid_signature", |v| {
            v["exports"][1]["signature"]["returns"] = json!({"kind": "callback"});
        }),
        ("field on a pointer kind", "unknown_field", |v| {
            v["exports"][0]["signature"]["params"][0]["bytes"] = json!(8);
        }),
        ("field on a source location", "unknown_field", |v| {
            v["exports"][0]["source"]["column"] = json!(1);
        }),
        ("unknown family", "invalid", |v| {
            v["exports"][0]["family"] = json!("gap_float");
        }),
        ("record without a size", "invalid", |v| {
            v["exports"][0]["signature"]["params"][3] = json!({"kind": "record"});
        }),
        ("line 0", "invalid_value", |v| {
            v["exports"][0]["source"]["line"] = json!(0);
        }),
        ("source path escaping the root", "path_escape", |v| {
            v["exports"][0]["source"]["path"] = json!("../outside.c");
        }),
        ("absolute source path", "absolute_path", |v| {
            v["exports"][0]["source"]["path"] = json!("C:/outside.c");
        }),
        ("missing source file", "missing_source", |v| {
            v["exports"][0]["source"]["path"] = json!("rust/aletheia-core/tests/fixtures/none.c");
        }),
    ];
    for (name, wanted, edit) in program_cases {
        let mut value = read_json(&data("program_wp3.json"));
        edit(&mut value);
        let error = parse_program(&value).unwrap_err();
        assert_eq!(error.code(), wanted, "{name}: {error}");
    }

    let recipe_cases: Vec<(&str, &str, Edit)> = vec![
        ("empty link flag", "invalid_value", |v| {
            v["link_flags"][0] = json!("");
        }),
        ("129 link flags", "too_many", |v| {
            v["link_flags"] = Value::Array(vec![json!("/DLL"); 129]);
        }),
        ("link flags not a list", "invalid", |v| {
            v["link_flags"] = json!("/DLL");
        }),
    ];
    for (name, wanted, edit) in recipe_cases {
        let mut value = read_json(&data("recipe_wp3.json"));
        edit(&mut value);
        let error = parse_recipe(&value).unwrap_err();
        assert_eq!(error.code(), wanted, "{name}: {error}");
    }
}

/// A throwaway repository tree under Cargo's per-target temp directory,
/// removed on drop.
struct TempTree(PathBuf);

impl TempTree {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("aletheia-corpus-wp3-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("test-corpus/recipes")).unwrap();
        fs::create_dir_all(path.join("test-corpus/programs")).unwrap();
        Self(path)
    }

    fn write(&self, relative: &str, bytes: &[u8]) {
        let path = self.0.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn pre_wp3_manifests_and_truth_load_unchanged() {
    // A copy of the committed `ir_*` corpus (manifests and the sources they
    // name), so programs other packages are adding to the live tree do not
    // change what this test sees.
    let root = repo_root();
    let tree = TempTree::new("unchanged");
    for id in IR_PROGRAMS {
        let relative = format!("test-corpus/programs/{id}/program.json");
        let bytes = fs::read(root.join(&relative)).unwrap();
        let program = Program::from_slice(&bytes, Path::new(&relative)).unwrap();
        // Serialization adds no WP3 field to a manifest that has none.
        assert_eq!(
            serde_json::to_value(&program).unwrap(),
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            "{relative}"
        );
        for export in &program.exports {
            assert!(export.source.is_none() && export.family.is_none());
        }
        for source in &program.sources {
            tree.write(source, &fs::read(root.join(source)).unwrap());
        }
        tree.write(&relative, &bytes);
    }
    for id in RECIPES {
        let relative = format!("test-corpus/recipes/{id}.json");
        let bytes = fs::read(root.join(&relative)).unwrap();
        let recipe = Recipe::from_slice(&bytes, Path::new(&relative)).unwrap();
        assert!(recipe.link_flags.is_none());
        assert_eq!(
            serde_json::to_value(&recipe).unwrap(),
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            "{relative}"
        );
        tree.write(&relative, &bytes);
    }
    let corpus = Corpus::load(&tree.0).unwrap();
    assert_eq!(corpus.programs().len(), 10);
    assert_eq!(corpus.recipes().len(), 3);
    assert_eq!(corpus.manifest_sha256(), PRE_WP3_DIGEST);

    for name in ["program_full.json", "recipe_full.json"] {
        let value = read_json(&data(name));
        let bytes = serde_json::to_vec(&value).unwrap();
        let reserialized = if name.starts_with("program") {
            serde_json::to_value(Program::from_slice(&bytes, origin()).unwrap()).unwrap()
        } else {
            serde_json::to_value(Recipe::from_slice(&bytes, origin()).unwrap()).unwrap()
        };
        assert_eq!(reserialized, value, "{name}");
    }
    let truth = Truth::load(data("truth_full.json")).unwrap();
    assert_eq!(
        serde_json::to_value(truth).unwrap(),
        read_json(&data("truth_full.json"))
    );
}

#[test]
fn corpus_digest_feeds_files_in_path_order() {
    // `a-b/` and `a_b/` sort around `a/` differently from the bare names
    // ('-' < '/' < '_'), so a digest fed in name order would differ.
    let tree = TempTree::new("order");
    tree.write("src/a.c", b"int a(void) { return 1; }\n");
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for recipe in ["r", "r-2"] {
        let bytes = serde_json::to_vec(&json!({
            "format": "aletheia.recipe", "version": 1, "id": recipe, "tier": "A",
            "target": {"format": "pe", "arch": "x64"},
            "toolchain": {"kind": "msvc", "min_version": "14.44", "flags": ["/O2"]},
            "link_flags": ["/DLL"],
            "deterministic": true, "produces_pdb": false, "needs_network": false,
        }))
        .unwrap();
        let relative = format!("test-corpus/recipes/{recipe}.json");
        tree.write(&relative, &bytes);
        files.push((relative, bytes));
    }
    for id in ["a", "a-b", "a_b", "b0"] {
        let bytes = serde_json::to_vec(&json!({
            "format": "aletheia.program", "version": 1, "id": id, "license": "MIT",
            "language": "c", "sources": ["src/a.c"], "execution": "none", "exports": [],
            "recipes": ["r"],
        }))
        .unwrap();
        let relative = format!("test-corpus/programs/{id}/program.json");
        tree.write(&relative, &bytes);
        files.push((relative, bytes));
    }
    let corpus = Corpus::load(&tree.0).unwrap();
    let ids: Vec<&str> = corpus.programs().iter().map(|p| p.id.as_str()).collect();
    assert_eq!(ids, ["a", "a-b", "a_b", "b0"]);
    assert_eq!(corpus.manifest_sha256(), manifest_digest(&mut files));
}
