//! Manifest reader tests (suite plan T17-P2): the checked-in corpus loads,
//! every manifest round-trips, each class of invalid manifest fails with its
//! own `ManifestError` variant, and byte mutations never panic.

#[path = "../../test-support/mutations.rs"]
mod mutations;

use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::manifest::{
    Arch, Corpus, Execution, Filter, ManifestError, Program, Recipe, TargetFormat, Tier, VariantId,
    manifest_digest,
};
use aletheia_corpus::{ALLOWED_LICENSES, license_allowed};
use serde_json::{Value, json};

const PROGRAM_IDS: [&str; 29] = [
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
    "ord_gap_calls",
    "ord_gap_crt",
    "ord_gap_integer",
    "ord_gap_loops",
    "ord_gap_records",
    "ord_gap_recursion",
    "ord_gap_switch",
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
/// The `ir_*` programs: in-repo fixtures referenced in place (T17-P2).
const IR_PROGRAM_COUNT: usize = 10;
/// The ordinary-code programs whose sources are vendored upstream code
/// (`test-corpus/vendor/<id>/`, corpus WP1 and WP4).
const VENDORED_IDS: [&str; 12] = [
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
const RECIPE_IDS: [&str; 5] = ["ml64", "msvc-o2", "msvc-o2-ord", "msvc-od", "msvc-od-ord"];

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn program_files() -> Vec<PathBuf> {
    let root = repo_root();
    PROGRAM_IDS
        .iter()
        .map(|id| root.join(format!("test-corpus/programs/{id}/program.json")))
        .collect()
}

fn recipe_files() -> Vec<PathBuf> {
    let root = repo_root();
    RECIPE_IDS
        .iter()
        .map(|id| root.join(format!("test-corpus/recipes/{id}.json")))
        .collect()
}

fn valid_program() -> Value {
    serde_json::from_slice(&fs::read(&program_files()[4]).unwrap()).unwrap()
}

fn parse_program(value: &Value) -> Result<Program, ManifestError> {
    let program = Program::from_slice(
        &serde_json::to_vec(value).unwrap(),
        Path::new("case/program.json"),
    )?;
    program.check_files(&repo_root(), Path::new("case/program.json"))?;
    Ok(program)
}

fn parse_recipe(value: &Value) -> Result<Recipe, ManifestError> {
    Recipe::from_slice(
        &serde_json::to_vec(value).unwrap(),
        Path::new("case/recipe.json"),
    )
}

#[test]
fn checked_in_corpus_loads_29_programs_5_recipes_and_58_variants() {
    let corpus = Corpus::load(repo_root()).unwrap();
    let programs: Vec<&str> = corpus.programs().iter().map(|p| p.id.as_str()).collect();
    assert_eq!(programs, PROGRAM_IDS);
    let recipes: Vec<&str> = corpus.recipes().iter().map(|r| r.id.as_str()).collect();
    assert_eq!(recipes, RECIPE_IDS);

    let all: Vec<String> = corpus
        .variants(&Filter::default())
        .map(|variant| variant.id.to_string())
        .collect();
    assert_eq!(all.len(), 58);
    assert_eq!(all[0], "ir_call_chain@msvc-o2");
    assert_eq!(all[1], "ir_call_chain@msvc-od");
    assert!(all.windows(2).all(|pair| pair[0] < pair[1]));

    for variant in corpus.variants(&Filter::default()) {
        assert_eq!(variant.tier, Tier::A);
        assert_eq!(variant.target.format, TargetFormat::Pe);
        assert_eq!(variant.target.arch, Arch::X64);
        assert_eq!(variant.execution, Execution::Oracle);
        assert!(variant.deterministic);
        assert!(!variant.needs_network);
        // The ordinary-code recipes link /DEBUG:FULL; the older ones do not.
        let ordinary = variant.id.recipe().ends_with("-ord");
        assert_eq!(variant.produces_pdb, ordinary, "{}", variant.id);
        assert_eq!(
            ordinary,
            variant.id.program().starts_with("ord_"),
            "{}",
            variant.id
        );
    }

    let o2 = Filter {
        recipe: Some("msvc-o2".to_owned()),
        ..Filter::default()
    };
    assert_eq!(corpus.variants(&o2).count(), 10);
    for recipe in ["msvc-od-ord", "msvc-o2-ord"] {
        let ordinary = Filter {
            recipe: Some(recipe.to_owned()),
            ..Filter::default()
        };
        assert_eq!(corpus.variants(&ordinary).count(), 19, "{recipe}");
    }
    let one = Filter {
        program: Some("ir_switch".to_owned()),
        ..Filter::default()
    };
    let ids: Vec<String> = corpus.variants(&one).map(|v| v.id.to_string()).collect();
    assert_eq!(ids, ["ir_switch@msvc-o2", "ir_switch@msvc-od"]);
    let tier_b = Filter {
        tier: Some(Tier::B),
        ..Filter::default()
    };
    assert_eq!(corpus.variants(&tier_b).count(), 0);
    let masm = Filter {
        recipe: Some("ml64".to_owned()),
        ..Filter::default()
    };
    assert_eq!(corpus.variants(&masm).count(), 0);

    assert_eq!(corpus.manifest_sha256().len(), 64);
    assert_eq!(
        corpus.manifest_sha256(),
        Corpus::load(repo_root()).unwrap().manifest_sha256()
    );
    assert!(corpus.program("ir_record").is_some());
    assert!(corpus.recipe("ml64").is_some());
    assert!(corpus.program("missing").is_none());
}

/// The source as a corpus build compiles it. Blocks under
/// `ALETHEIA_TRACE_CALLS`, which only `ir_msvc.rs` defines to record native
/// call traces, are dropped; inside one, the only directive allowed is the
/// test-only recorder include.
fn corpus_view(text: &str, source: &str) -> String {
    let mut view = String::new();
    let mut traced = false;
    for line in text.lines() {
        match line.trim() {
            "#ifdef ALETHEIA_TRACE_CALLS" => {
                assert!(!traced, "{source}: nested trace block");
                traced = true;
            }
            "#endif" if traced => traced = false,
            directive if traced => assert!(
                !directive.starts_with('#') || directive == "#include \"ir_call_trace.h\"",
                "{source}: unexpected directive in a trace block: {directive}"
            ),
            _ => {
                view.push_str(line);
                view.push('\n');
            }
        }
    }
    assert!(!traced, "{source}: unterminated trace block");
    view
}

#[test]
fn every_referenced_source_exists_and_declares_its_exports() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    for program in &corpus.programs()[..IR_PROGRAM_COUNT] {
        assert!(program.id.starts_with("ir_"), "{}", program.id);
        assert!(!program.sources.is_empty());
        for source in &program.sources {
            let path = root.join(source);
            assert!(path.is_file(), "{}: {source} is not a file", program.id);
            assert!(
                source.starts_with("rust/aletheia-core/tests/fixtures/ir_"),
                "{source}"
            );
            let text = corpus_view(&fs::read_to_string(&path).unwrap(), source);
            // Every declared export is defined and exported by the source,
            // and the source exports nothing the manifest leaves out.
            for export in &program.exports {
                assert!(
                    text.contains(&format!("{}(", export.name)),
                    "{}: {} not in {source}",
                    program.id,
                    export.name
                );
            }
            assert_eq!(
                text.matches("__declspec(dllexport)").count(),
                program.exports.len(),
                "{}",
                program.id
            );
            assert!(!text.contains("#include"), "{source} must be import-free");
        }
    }
}

#[test]
fn every_program_licence_is_on_the_allowlist() {
    let corpus = Corpus::load(repo_root()).unwrap();
    for program in corpus.programs() {
        assert!(license_allowed(&program.license), "{}", program.id);
        for alternative in program.license.split(" OR ") {
            assert!(ALLOWED_LICENSES.contains(&alternative), "{}", program.id);
        }
    }
    // The repository licence is MIT, and every in-repo fixture inherits it:
    // every program except the vendored ones, whose licence is the one
    // their UPSTREAM.json records.
    let root = repo_root();
    let license = fs::read_to_string(root.join("LICENSE")).unwrap();
    assert!(license.starts_with("MIT License"));
    for program in corpus.programs() {
        if VENDORED_IDS.contains(&program.id.as_str()) {
            let record: Value = serde_json::from_slice(
                &fs::read(root.join(format!("test-corpus/vendor/{}/UPSTREAM.json", program.id)))
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(record["program"], json!(program.id));
            assert_eq!(record["license"], json!(program.license), "{}", program.id);
        } else {
            assert_eq!(program.license, "MIT", "{}", program.id);
        }
    }
    let vendored = corpus
        .programs()
        .iter()
        .filter(|program| root.join("test-corpus/vendor").join(&program.id).is_dir())
        .count();
    assert_eq!(vendored, VENDORED_IDS.len());
}

#[test]
fn every_manifest_round_trips() {
    let mut programs = program_files();
    programs.push(data("program_full.json"));
    for path in programs {
        let bytes = fs::read(&path).unwrap();
        let program = Program::from_slice(&bytes, &path).unwrap();
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(&program).unwrap(),
            original,
            "{}",
            path.display()
        );
        let again = Program::from_slice(&serde_json::to_vec(&program).unwrap(), &path).unwrap();
        assert_eq!(again, program);
    }
    let mut recipes = recipe_files();
    recipes.push(data("recipe_full.json"));
    for path in recipes {
        let bytes = fs::read(&path).unwrap();
        let recipe = Recipe::from_slice(&bytes, &path).unwrap();
        let original: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            serde_json::to_value(&recipe).unwrap(),
            original,
            "{}",
            path.display()
        );
        let again = Recipe::from_slice(&serde_json::to_vec(&recipe).unwrap(), &path).unwrap();
        assert_eq!(again, recipe);
    }
}

type Edit = fn(&mut Value);

fn program_cases() -> Vec<(&'static str, &'static str, Edit)> {
    vec![
        ("unknown top-level field", "unknown_field", |v| {
            v["extra"] = json!(1);
        }),
        ("unknown field in a parameter", "unknown_field", |v| {
            v["exports"][0]["signature"]["params"][0]["width"] = json!(4);
        }),
        ("unknown field in an export", "unknown_field", |v| {
            v["exports"][0]["ordinal"] = json!(1);
        }),
        ("wrong format", "wrong_format", |v| {
            v["format"] = json!("aletheia.recipe");
        }),
        ("missing format", "wrong_format", |v| {
            v.as_object_mut().unwrap().remove("format");
        }),
        ("wrong version", "wrong_version", |v| {
            v["version"] = json!(2);
        }),
        ("string version", "wrong_version", |v| {
            v["version"] = json!("1");
        }),
        ("`..` escape", "path_escape", |v| {
            v["sources"] = json!(["rust/../../outside.c"]);
        }),
        ("leading `..`", "path_escape", |v| {
            v["sources"] = json!(["../outside.c"]);
        }),
        ("absolute drive path", "absolute_path", |v| {
            v["sources"] = json!(["C:/Windows/win.ini"]);
        }),
        ("absolute root path", "absolute_path", |v| {
            v["sources"] = json!(["/etc/hosts"]);
        }),
        ("backslash separators", "malformed_path", |v| {
            v["sources"] = json!(["rust\\aletheia-core\\tests\\fixtures\\ir_integer.c"]);
        }),
        ("missing source", "missing_source", |v| {
            v["sources"] = json!(["rust/aletheia-core/tests/fixtures/no_such_fixture.c"]);
        }),
        ("missing inputs file", "missing_source", |v| {
            v["inputs"] = json!("inputs.json");
        }),
        ("directory as source", "not_a_file", |v| {
            v["sources"] = json!(["rust/aletheia-core"]);
        }),
        ("missing required field", "invalid", |v| {
            v.as_object_mut().unwrap().remove("sources");
        }),
        ("unknown enum value", "invalid", |v| {
            v["execution"] = json!("always");
        }),
        ("invalid id", "invalid_id", |v| {
            v["id"] = json!("Bad Id");
        }),
        ("invalid recipe id", "invalid_id", |v| {
            v["recipes"] = json!(["msvc/od"]);
        }),
        ("disallowed licence", "license_not_allowed", |v| {
            v["license"] = json!("GPL-3.0-only");
        }),
        ("mixed licence expression", "license_not_allowed", |v| {
            v["license"] = json!("MIT OR GPL-2.0-only");
        }),
        ("void parameter", "invalid_signature", |v| {
            v["exports"][0]["signature"]["params"][0] = json!({"kind": "void"});
        }),
        ("buffer return", "invalid_signature", |v| {
            v["exports"][0]["signature"]["returns"] = json!({"kind": "buffer", "bytes": 4});
        }),
        ("odd integer width", "invalid_signature", |v| {
            v["exports"][0]["signature"]["params"][0] =
                json!({"kind": "int", "bits": 24, "signed": false});
        }),
        ("empty buffer", "invalid_signature", |v| {
            v["exports"][0]["signature"]["params"][2] = json!({"kind": "buffer", "bytes": 0});
        }),
        ("real domain IOC", "invalid_ioc", |v| {
            v["iocs"] = json!([{"kind": "domain", "value": "update.windows.com"}]);
        }),
        ("public address IOC", "invalid_ioc", |v| {
            v["iocs"] = json!([{"kind": "ipv4", "value": "8.8.8.8"}]);
        }),
        ("API without module", "invalid_api", |v| {
            v["api_calls"] = json!([{"function": "f", "source_line": 1, "api": "GetTickCount"}]);
        }),
        ("duplicate recipe", "duplicate_id", |v| {
            v["recipes"] = json!(["msvc-od", "msvc-od"]);
        }),
        ("duplicate export", "duplicate_id", |v| {
            let export = v["exports"][0].clone();
            v["exports"].as_array_mut().unwrap().push(export);
        }),
        ("no recipes", "invalid_value", |v| {
            v["recipes"] = json!([]);
        }),
        ("no sources", "invalid_value", |v| {
            v["sources"] = json!([]);
        }),
        ("export name not an identifier", "invalid_value", |v| {
            v["exports"][0]["name"] = json!("not-an-identifier");
        }),
        ("too many sources", "too_many", |v| {
            let many: Vec<String> = (0..257).map(|i| format!("s/{i}.c")).collect();
            v["sources"] = json!(many);
        }),
    ]
}

#[test]
fn each_invalid_program_fails_with_its_own_variant() {
    for (name, code, edit) in program_cases() {
        let mut value = valid_program();
        edit(&mut value);
        let error = parse_program(&value).expect_err(name);
        assert_eq!(error.code(), code, "{name}: {error}");
    }
}

#[test]
fn the_six_named_manifest_failures_are_distinct_variants() {
    // T17-M2's list: unknown field, wrong format, wrong version, a `..`
    // escape, an absolute path, and a missing source.
    let wanted = [
        "unknown_field",
        "wrong_format",
        "wrong_version",
        "path_escape",
        "absolute_path",
        "missing_source",
    ];
    let cases = program_cases();
    let mut codes = Vec::new();
    for wanted_code in wanted {
        let (_, _, edit) = cases.iter().find(|case| case.1 == wanted_code).unwrap();
        let mut value = valid_program();
        edit(&mut value);
        codes.push(parse_program(&value).unwrap_err().code());
    }
    assert_eq!(codes, wanted);
    let mut unique = codes.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), codes.len());
}

#[test]
fn byte_level_failures() {
    let origin = Path::new("case/program.json");
    let code = |bytes: &[u8]| Program::from_slice(bytes, origin).unwrap_err().code();
    assert_eq!(code(b"{"), "syntax");
    assert_eq!(code(b""), "syntax");
    assert_eq!(code(b"[]"), "not_an_object");
    assert_eq!(code(b"\"aletheia.program\""), "not_an_object");
    let mut huge = serde_json::to_vec(&valid_program()).unwrap();
    huge.resize(1024 * 1024 + 1, b' ');
    assert_eq!(code(&huge), "too_large");
    let deep = "[".repeat(10_000);
    assert_eq!(code(deep.as_bytes()), "syntax");
}

#[test]
fn each_invalid_recipe_fails_with_its_own_variant() {
    let valid: Value =
        serde_json::from_slice(&fs::read(data("recipe_full.json")).unwrap()).unwrap();
    let cases: Vec<(&str, &str, Edit)> = vec![
        ("unknown field in toolchain", "unknown_field", |v| {
            v["toolchain"]["path"] = json!("cl.exe");
        }),
        ("unknown field in transform", "unknown_field", |v| {
            v["transform"]["url"] = json!("x");
        }),
        ("program format", "wrong_format", |v| {
            v["format"] = json!("aletheia.program");
        }),
        ("version 0", "wrong_version", |v| {
            v["version"] = json!(0);
        }),
        ("unknown tier", "invalid", |v| {
            v["tier"] = json!("C");
        }),
        ("unknown toolchain", "invalid", |v| {
            v["toolchain"]["kind"] = json!("tcc");
        }),
        ("uppercase id", "invalid_id", |v| {
            v["id"] = json!("MSVC-OD");
        }),
        ("bad tool digest", "invalid_value", |v| {
            v["transform"]["sha256_of_tool"] = json!("ABC");
        }),
        ("empty flag", "invalid_value", |v| {
            v["toolchain"]["flags"] = json!([""]);
        }),
        ("too many flags", "too_many", |v| {
            v["toolchain"]["flags"] = json!(vec!["/O2"; 129]);
        }),
    ];
    for (name, code, edit) in cases {
        let mut value = valid.clone();
        edit(&mut value);
        let error = parse_recipe(&value).expect_err(name);
        assert_eq!(error.code(), code, "{name}: {error}");
    }
}

#[test]
fn ioc_values_must_be_reserved_documentation_names() {
    let accepted = [
        ("domain", "c2.invalid"),
        ("domain", "example.com"),
        ("domain", "a.b.example.net"),
        ("domain", "host.example"),
        ("ipv4", "192.0.2.1"),
        ("ipv4", "198.51.100.254"),
        ("ipv4", "203.0.113.0"),
        ("url", "http://example.org/a"),
        ("url", "https://user@beacon.invalid:443/x?y#z"),
        ("url", "tcp://203.0.113.9:4444"),
        ("email", "a@example.com"),
    ];
    let refused = [
        ("domain", "example.co"),
        ("domain", "notexample.com"),
        ("domain", "example.com.evil.org"),
        ("domain", "EXAMPLE.COM"),
        ("domain", "invalid.com"),
        ("ipv4", "192.0.3.1"),
        ("ipv4", "10.0.0.1"),
        ("ipv4", "203.0.113"),
        ("url", "https://evil.org/example.com"),
        ("url", "https://example.com@evil.org/"),
        ("url", "example.com"),
        ("email", "a@evil.org"),
        ("email", "@example.com"),
    ];
    for (kind, value, ok) in accepted
        .iter()
        .map(|(k, v)| (k, v, true))
        .chain(refused.iter().map(|(k, v)| (k, v, false)))
    {
        let mut program = valid_program();
        program["iocs"] = json!([{"kind": kind, "value": value}]);
        let result = parse_program(&program);
        assert_eq!(result.is_ok(), ok, "{kind} {value}: {result:?}");
        if !ok {
            assert_eq!(result.unwrap_err().code(), "invalid_ioc");
        }
    }
}

#[test]
fn two_hundred_mutations_of_each_valid_manifest_never_panic() {
    let root = repo_root();
    let mut files: Vec<(PathBuf, bool)> = program_files().into_iter().map(|p| (p, true)).collect();
    files.push((data("program_full.json"), true));
    files.extend(recipe_files().into_iter().map(|p| (p, false)));
    files.push((data("recipe_full.json"), false));
    assert_eq!(files.len(), PROGRAM_IDS.len() + RECIPE_IDS.len() + 2);
    for (index, (path, is_program)) in files.iter().enumerate() {
        let seed = fs::read(path).unwrap();
        let mut refused = 0usize;
        for (case, bytes) in
            mutations::byte_mutations(&seed, 200, 0x9e37_79b9 + index as u64).enumerate()
        {
            let outcome = std::panic::catch_unwind(|| {
                if *is_program {
                    Program::from_slice(&bytes, path)
                        .and_then(|program| program.check_files(&root, path))
                        .is_err()
                } else {
                    Recipe::from_slice(&bytes, path).is_err()
                }
            });
            match outcome {
                Ok(error) => refused += usize::from(error),
                Err(_) => panic!("{} mutation {case} panicked", path.display()),
            }
        }
        // The mutator really changes the documents: most cases are refused.
        assert!(
            refused >= 100,
            "{}: only {refused} of 200 refused",
            path.display()
        );
    }
}

#[test]
fn variant_ids() {
    let id = VariantId::parse("ir_switch@msvc-o2").unwrap();
    assert_eq!(id.program(), "ir_switch");
    assert_eq!(id.recipe(), "msvc-o2");
    assert_eq!(id.to_string(), "ir_switch@msvc-o2");
    for bad in ["ir_switch", "@msvc", "a@", "a@b@c", "A@b", "a b@c", "-a@b"] {
        assert!(VariantId::parse(bad).is_none(), "{bad}");
    }
    assert_eq!(
        serde_json::to_value(&id).unwrap(),
        json!("ir_switch@msvc-o2")
    );
    assert!(serde_json::from_value::<VariantId>(json!("nope")).is_err());
}

#[test]
fn manifest_digest_ignores_order_and_sees_every_byte() {
    let a = || {
        vec![
            ("b".to_owned(), b"two".to_vec()),
            ("a".to_owned(), b"one".to_vec()),
        ]
    };
    let mut first = a();
    let mut second: Vec<_> = a().into_iter().rev().collect();
    let digest = manifest_digest(&mut first);
    assert_eq!(digest, manifest_digest(&mut second));
    let mut changed = a();
    changed[0].1[0] ^= 1;
    assert_ne!(digest, manifest_digest(&mut changed));
    // Framing: moving a byte from a path into its content changes the digest.
    let mut moved = vec![("ab".to_owned(), b"c".to_vec())];
    let mut other = vec![("a".to_owned(), b"bc".to_vec())];
    assert_ne!(manifest_digest(&mut moved), manifest_digest(&mut other));
    // Known answer: SHA-256 of an empty input.
    assert_eq!(
        manifest_digest(&mut []),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

/// A throwaway repository tree under Cargo's per-target temp directory,
/// removed on drop.
struct TempTree(PathBuf);

impl TempTree {
    fn new(name: &str) -> Self {
        let path = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("aletheia-corpus-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(path.join("src")).unwrap();
        fs::create_dir_all(path.join("test-corpus/recipes")).unwrap();
        fs::create_dir_all(path.join("test-corpus/programs")).unwrap();
        fs::write(path.join("src/a.c"), "int a(void) { return 1; }\n").unwrap();
        Self(path)
    }

    fn recipe(&self, file: &str, id: &str) {
        let mut recipe: Value =
            serde_json::from_slice(&fs::read(data("recipe_full.json")).unwrap()).unwrap();
        recipe["id"] = json!(id);
        fs::write(
            self.0.join("test-corpus/recipes").join(file),
            serde_json::to_vec(&recipe).unwrap(),
        )
        .unwrap();
    }

    fn program(&self, dir: &str, id: &str, recipes: &[&str]) {
        let program = json!({
            "format": "aletheia.program", "version": 1, "id": id, "license": "MIT",
            "language": "c", "sources": ["src/a.c"], "execution": "none", "exports": [],
            "recipes": recipes,
        });
        let dir = self.0.join("test-corpus/programs").join(dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("program.json"),
            serde_json::to_vec(&program).unwrap(),
        )
        .unwrap();
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn corpus_level_failures_in_a_temporary_tree() {
    let tree = TempTree::new("levels");
    tree.recipe("upx-5.json", "upx-5");
    tree.recipe("README.md", "ignored");
    tree.program("p1", "p1", &["upx-5"]);
    let corpus = Corpus::load(&tree.0).unwrap();
    assert_eq!(corpus.programs().len(), 1);
    assert_eq!(corpus.recipes().len(), 1);
    let variants: Vec<String> = corpus
        .variants(&Filter::default())
        .map(|v| v.id.to_string())
        .collect();
    assert_eq!(variants, ["p1@upx-5"]);
    let before = corpus.manifest_sha256().to_owned();

    tree.program("p2", "p2", &["missing-recipe"]);
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "unknown_recipe");
    fs::remove_dir_all(tree.0.join("test-corpus/programs/p2")).unwrap();

    tree.program("p3", "other", &["upx-5"]);
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "id_mismatch");
    fs::remove_dir_all(tree.0.join("test-corpus/programs/p3")).unwrap();

    tree.recipe("upx-6.json", "upx-5");
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "id_mismatch");
    fs::remove_file(tree.0.join("test-corpus/recipes/upx-6.json")).unwrap();

    fs::create_dir_all(tree.0.join("test-corpus/programs/empty")).unwrap();
    assert_eq!(
        Corpus::load(&tree.0).unwrap_err().code(),
        "missing_manifest"
    );
    fs::remove_dir_all(tree.0.join("test-corpus/programs/empty")).unwrap();

    // Back to the valid tree; a changed manifest byte changes the digest.
    assert_eq!(Corpus::load(&tree.0).unwrap().manifest_sha256(), before);
    tree.program("p1", "p1", &["upx-5", "upx-5"]);
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "duplicate_id");
    let mut program: Value = serde_json::from_slice(
        &fs::read(tree.0.join("test-corpus/programs/p1/program.json")).unwrap(),
    )
    .unwrap();
    program["recipes"] = json!(["upx-5"]);
    program["notes"] = json!("changed");
    fs::write(
        tree.0.join("test-corpus/programs/p1/program.json"),
        serde_json::to_vec(&program).unwrap(),
    )
    .unwrap();
    assert_ne!(Corpus::load(&tree.0).unwrap().manifest_sha256(), before);

    assert_eq!(
        Corpus::load(tree.0.join("no-such-root"))
            .unwrap_err()
            .code(),
        "root_unavailable"
    );
    fs::remove_dir_all(tree.0.join("test-corpus/recipes")).unwrap();
    assert_eq!(
        Corpus::load(&tree.0).unwrap_err().code(),
        "missing_manifest"
    );
}

#[cfg(windows)]
#[test]
fn links_are_refused() {
    let tree = TempTree::new("links");
    tree.recipe("upx-5.json", "upx-5");
    tree.program("p1", "p1", &["upx-5"]);
    let set_source = |source: &str| {
        let program = json!({
            "format": "aletheia.program", "version": 1, "id": "p1", "license": "MIT",
            "language": "c", "sources": [source], "execution": "none", "exports": [],
            "recipes": ["upx-5"],
        });
        fs::write(
            tree.0.join("test-corpus/programs/p1/program.json"),
            serde_json::to_vec(&program).unwrap(),
        )
        .unwrap();
    };

    // A directory junction needs no privilege, so this half always runs: a
    // source reached through a junction is refused, while the same file
    // reached directly is accepted.
    let real = tree.0.join("src/real");
    fs::create_dir_all(&real).unwrap();
    fs::write(real.join("b.c"), "int b(void) { return 2; }\n").unwrap();
    let junction = tree.0.join("src/junction");
    // `mklink` needs backslash separators; CARGO_TARGET_TMPDIR may use `/`.
    let native = |path: &Path| path.to_string_lossy().replace('/', "\\");
    let output = std::process::Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(native(&junction))
        .arg(native(&real))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "mklink /J failed: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(junction.join("b.c").is_file());
    set_source("src/real/b.c");
    assert!(Corpus::load(&tree.0).is_ok());
    set_source("src/junction/b.c");
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "link_refused");

    let link = tree.0.join("src/link.c");
    if let Err(error) = std::os::windows::fs::symlink_file(tree.0.join("src/a.c"), &link) {
        // A file symbolic link needs Developer Mode or the
        // SeCreateSymbolicLinkPrivilege; without it only the junction half
        // above is exercised.
        eprintln!(
            "NOT RUN: links_are_refused (file symlink half) needs symbolic-link creation ({error})"
        );
        return;
    }
    set_source("src/link.c");
    assert_eq!(Corpus::load(&tree.0).unwrap_err().code(), "link_refused");
}
