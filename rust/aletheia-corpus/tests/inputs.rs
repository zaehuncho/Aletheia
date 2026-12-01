//! Input-plan reader tests (corpus WP3): the full-coverage plan round-trips
//! and reads back the values written, each class of invalid plan fails with
//! its own `InputsProblem` code, every count and size limit is refused as a
//! typed error, and 200 seeded byte mutations never panic. Record
//! relocations (an address written into a by-value record argument) round-
//! trip, leave plain records and the checked-in plans unchanged, refuse
//! each kind of bad relocation with its own code, and survive 200 byte and
//! 200 structural mutations without a panic or an unsound acceptance.

#[path = "../../test-support/mutations.rs"]
mod mutations;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::inputs::{
    ARENA_BYTES, Arg, Block, CallbackKind, CaseClass, InputPlan, InputsError, MAX_INPUTS_BYTES,
    RecordReloc, derived_seed,
};
use aletheia_corpus::manifest::Program;
use serde_json::{Value, json};

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

fn plan_value() -> Value {
    serde_json::from_slice(&fs::read(data("inputs_full.json")).unwrap()).unwrap()
}

fn program() -> Program {
    let path = data("program_wp3.json");
    let program = Program::from_slice(&fs::read(&path).unwrap(), &path).unwrap();
    program.check_files(&repo_root(), &path).unwrap();
    program
}

fn origin() -> &'static Path {
    Path::new("case/inputs.json")
}

/// Reads `bytes` as a plan and checks it against the WP3 test program.
fn read(bytes: &[u8]) -> Result<InputPlan, InputsError> {
    let plan = InputPlan::from_slice(bytes, origin())?;
    plan.check_against(&program(), origin())?;
    Ok(plan)
}

fn read_value(value: &Value) -> Result<InputPlan, InputsError> {
    read(&serde_json::to_vec(value).unwrap())
}

#[test]
fn full_plan_round_trips_and_reads_back_its_values() {
    let plan = InputPlan::load(data("inputs_full.json")).unwrap();
    plan.check_against(&program(), origin()).unwrap();
    assert_eq!(serde_json::to_value(&plan).unwrap(), plan_value());
    let again = InputPlan::from_slice(&serde_json::to_vec(&plan).unwrap(), origin()).unwrap();
    assert_eq!(again, plan);

    assert_eq!(plan.program, "wp3_demo");
    let span = &plan.exports[0];
    assert_eq!(span.name, "span_sum");
    // Known answer computed outside this crate: the first 16 hex digits of
    // SHA-256("wp3_demo/span_sum").
    assert_eq!(span.seed.as_deref(), Some("f6c34e66798fb154"));
    assert_eq!(derived_seed("wp3_demo", "span_sum"), 0xf6c3_4e66_798f_b154);
    assert_eq!(derived_seed("wp3_demo", "find"), 0x9316_acfb_9f3d_af73);

    let case = &span.cases[0];
    assert_eq!(case.class, CaseClass::Boundary);
    assert_eq!(span.cases[1].class, CaseClass::Deterministic);
    assert_eq!(
        case.args[1],
        Arg::Int {
            value: i128::from(u64::MAX)
        }
    );
    assert_eq!(
        case.args[4],
        Arg::Pointer {
            block: "out".to_owned(),
            offset: 16
        }
    );
    assert_eq!(span.cases[1].args[0], Arg::Null);
    assert_eq!(plan.exports[1].cases[0].args[1], Arg::Int { value: -128 });

    // Document order is arena order: `node` is written before `list`.
    let names: Vec<&str> = case
        .blocks
        .entries()
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, ["node", "list", "out", "src"]);
    // Guard 64, then 64-aligned starts each followed by a 64-byte guard:
    // node 64..80, list 192..208, out 320..352, src 448..452, end 516.
    assert_eq!(case.layout(), (vec![64, 192, 320, 448], 516));
    assert_eq!(
        case.blocks.get("out").unwrap().bytes().unwrap(),
        vec![0xa5; 32]
    );
    assert_eq!(
        case.blocks.get("src").unwrap().bytes().unwrap(),
        b"hi\n\0".to_vec()
    );
    assert!(matches!(case.blocks.get("node"), Some(Block::Hex(_))));
    assert_eq!(case.relocs[1].target, "out");
    assert_eq!(case.relocs[1].offset, 32);

    let kinds: Vec<CallbackKind> = case
        .callbacks
        .entries()
        .iter()
        .map(|(_, callback)| callback.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            CallbackKind::CompareBytes,
            CallbackKind::Record,
            CallbackKind::Reader,
            CallbackKind::ArenaAlloc,
            CallbackKind::ArenaFree,
            CallbackKind::CompareU32,
        ]
    );
    assert_eq!(case.callbacks.get("cmp").unwrap().width, Some(4));
    assert_eq!(case.callbacks.get("log").unwrap().returns, Some(-1));
    assert_eq!(
        case.callbacks.get("rd").unwrap().block.as_deref(),
        Some("src")
    );
}

#[test]
fn repeated_names_are_kept_and_refused_not_merged() {
    // A JSON map type would keep only the last `s`; the reader keeps both
    // and refuses the repeat.
    let text = r#"{"format":"aletheia.inputs","version":1,"program":"wp3_demo","exports":[
        {"name":"find","cases":[{"id":"b0","class":"boundary",
        "args":[{"kind":"pointer","block":"s","offset":0},{"kind":"int","value":1}],
        "blocks":{"s":{"hex":"00"},"s":{"hex":"0000"}}}]}]}"#;
    let error = InputPlan::from_slice(text.as_bytes(), origin()).unwrap_err();
    assert_eq!(error.code(), "duplicate_name");
    assert!(error.to_string().contains("block"), "{error}");
}

type Edit = fn(&mut Value);

fn case0(value: &mut Value) -> &mut Value {
    &mut value["exports"][0]["cases"][0]
}

#[test]
fn each_invalid_plan_fails_with_its_own_problem() {
    let value_cases: Vec<(&str, &str, Edit)> = vec![
        ("wrong format", "wrong_format", |v| {
            v["format"] = json!("aletheia.program");
        }),
        ("wrong version", "wrong_version", |v| {
            v["version"] = json!(2)
        }),
        ("unknown field in an argument", "unknown_field", |v| {
            case0(v)["args"][0]["width"] = json!(4);
        }),
        ("unknown case class", "invalid", |v| {
            case0(v)["class"] = json!("random");
        }),
        ("257 cases", "too_many", |v| {
            let case = v["exports"][0]["cases"][0].clone();
            v["exports"][0]["cases"] = Value::Array(vec![case; 257]);
        }),
        ("a 257-byte export name", "too_long", |v| {
            v["exports"][0]["name"] = json!("a".repeat(257));
        }),
        ("program id with a space", "invalid_name", |v| {
            v["program"] = json!("wp3 demo");
        }),
        ("repeated case id", "duplicate_name", |v| {
            v["exports"][0]["cases"][1]["id"] = json!("c0");
        }),
        ("uppercase hex", "invalid_hex", |v| {
            case0(v)["blocks"]["node"]["hex"] = json!("ABCD");
        }),
        ("fill longer than a block", "invalid_value", |v| {
            case0(v)["blocks"]["out"]["fill"]["len"] = json!(65537);
        }),
        ("pointer into a missing block", "unknown_block", |v| {
            case0(v)["args"][0]["block"] = json!("nope");
        }),
        ("missing callback", "unknown_callback", |v| {
            case0(v)["args"][2]["id"] = json!("nope");
        }),
        ("pointer past its block", "out_of_bounds", |v| {
            case0(v)["args"][0]["offset"] = json!(17);
        }),
        ("overlapping relocations", "reloc_overlap", |v| {
            case0(v)["relocs"][1]["at"] = json!(4);
        }),
        ("a misaligned record relocation", "reloc_misaligned", |v| {
            case0(v)["args"][3]["relocs"] = json!([{"at": 4, "target": "out", "offset": 0}]);
        }),
        (
            "overlapping record relocations",
            "record_reloc_overlap",
            |v| {
                let reloc = json!({"at": 0, "target": "out", "offset": 0});
                case0(v)["args"][3]["relocs"] = json!([reloc.clone(), reloc]);
            },
        ),
        ("blocks beyond the arena", "arena_overflow", |v| {
            let blocks = case0(v)["blocks"].as_object_mut().unwrap();
            for index in 0..16 {
                blocks.insert(
                    format!("big{index}"),
                    json!({"fill": {"pattern": "00", "len": 65536}}),
                );
            }
        }),
        ("compare_bytes without a width", "invalid_callback", |v| {
            case0(v)["callbacks"]["cmp"]
                .as_object_mut()
                .unwrap()
                .remove("width");
        }),
        ("deterministic cases without a seed", "missing_seed", |v| {
            v["exports"][0].as_object_mut().unwrap().remove("seed");
        }),
        ("a seed that is not the derived one", "wrong_seed", |v| {
            v["exports"][0]["seed"] = json!("0000000000000000");
        }),
        ("plan for another program", "program_mismatch", |v| {
            // The seed follows the program id, so the plan alone stays valid.
            v["program"] = json!("other");
            v["exports"][0]["seed"] = json!(format!("{:016x}", derived_seed("other", "span_sum")));
        }),
        ("export the program lacks", "unknown_export", |v| {
            v["exports"][1]["name"] = json!("missing");
        }),
        (
            "export not marked for the oracle",
            "not_an_oracle_export",
            |v| {
                v["exports"][1]["name"] = json!("untested");
            },
        ),
        ("one argument short", "arg_count", |v| {
            case0(v)["args"].as_array_mut().unwrap().pop();
        }),
        ("int for a pointer parameter", "arg_mismatch", |v| {
            case0(v)["args"][0] = json!({"kind": "int", "value": 1});
        }),
    ];
    let mut codes = Vec::new();
    for (name, wanted, edit) in &value_cases {
        let mut value = plan_value();
        edit(&mut value);
        let error = read_value(&value).unwrap_err();
        assert_eq!(error.code(), *wanted, "{name}: {error}");
        codes.push(error.code());
    }

    // Cases a `Value` cannot express.
    let valid = fs::read(data("inputs_full.json")).unwrap();
    let text = String::from_utf8(valid.clone()).unwrap();
    let byte_cases: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "truncated document",
            "syntax",
            valid[..valid.len() / 2].to_vec(),
        ),
        ("a list at the top", "not_an_object", b"[]".to_vec()),
        (
            "2^64 does not fit 64 bits",
            "int_out_of_range",
            text.replace("18446744073709551615", "18446744073709551616")
                .into_bytes(),
        ),
        ("file over the size limit", "too_large", {
            let mut huge = valid.clone();
            huge.resize(MAX_INPUTS_BYTES as usize + 1, b' ');
            huge
        }),
    ];
    for (name, wanted, bytes) in &byte_cases {
        let error = read(bytes).unwrap_err();
        assert_eq!(error.code(), *wanted, "{name}: {error}");
        codes.push(error.code());
    }
    let missing = InputPlan::load(data("no-such-inputs.json")).unwrap_err();
    assert_eq!(missing.code(), "io");
    codes.push(missing.code());

    // One problem per case, and every problem class is exercised.
    let unique: BTreeSet<&str> = codes.iter().copied().collect();
    assert_eq!(unique.len(), codes.len(), "{codes:?}");
    assert_eq!(unique.len(), 30);
}

#[test]
fn signature_checks_use_the_declared_width_and_sizes() {
    let cases: Vec<(&str, &str, Edit)> = vec![
        (
            "-129 for a signed 8-bit parameter",
            "int_out_of_range",
            |v| {
                v["exports"][1]["cases"][0]["args"][1]["value"] = json!(-129);
            },
        ),
        (
            "128 for a signed 8-bit parameter",
            "int_out_of_range",
            |v| {
                v["exports"][1]["cases"][0]["args"][1]["value"] = json!(128);
            },
        ),
        (
            "-1 for an unsigned 64-bit parameter",
            "int_out_of_range",
            |v| {
                case0(v)["args"][1]["value"] = json!(-1);
            },
        ),
        ("record one byte short", "arg_mismatch", |v| {
            case0(v)["args"][3]["hex"] = json!("01000000020000");
        }),
        ("buffer too short after the pointer", "arg_mismatch", |v| {
            case0(v)["args"][4]["offset"] = json!(17);
        }),
        ("null for a buffer parameter", "arg_mismatch", |v| {
            case0(v)["args"][4] = json!({"kind": "null"});
        }),
        ("pointer for a callback parameter", "arg_mismatch", |v| {
            case0(v)["args"][2] = json!({"kind": "pointer", "block": "list", "offset": 0});
        }),
    ];
    for (name, wanted, edit) in cases {
        let mut value = plan_value();
        edit(&mut value);
        let plan = InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin())
            .unwrap_or_else(|error| panic!("{name}: the plan alone is valid: {error}"));
        let error = plan.check_against(&program(), origin()).unwrap_err();
        assert_eq!(error.code(), wanted, "{name}: {error}");
    }
    // The edges themselves are accepted.
    let mut value = plan_value();
    value["exports"][1]["cases"][0]["args"][1]["value"] = json!(127);
    read_value(&value).unwrap();
    value["exports"][1]["cases"][0]["args"][1]["value"] = json!(-128);
    case0(&mut value)["args"][1]["value"] = json!(0);
    read_value(&value).unwrap();
    case0(&mut value)["args"][4]["offset"] = json!(16);
    case0(&mut value)["args"][2] = json!({"kind": "null"});
    read_value(&value).unwrap();
}

#[test]
fn every_limit_is_a_typed_refusal() {
    let arg = json!({"kind": "null"});
    type BoxedEdit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, &str, &str, BoxedEdit)> = vec![
        (
            "1025 exports",
            "too_many",
            "exports",
            Box::new(|v| {
                let export = v["exports"][1].clone();
                v["exports"] = Value::Array(vec![export; 1025]);
            }),
        ),
        (
            "17 arguments",
            "too_many",
            "arguments",
            Box::new(move |v| case0(v)["args"] = Value::Array(vec![arg.clone(); 17])),
        ),
        (
            "65 blocks",
            "too_many",
            "blocks",
            Box::new(|v| {
                let blocks = case0(v)["blocks"].as_object_mut().unwrap();
                for index in 0..61 {
                    blocks.insert(format!("b{index}"), json!({"hex": ""}));
                }
            }),
        ),
        (
            "257 relocations",
            "too_many",
            "relocations",
            Box::new(|v| {
                let reloc = case0(v)["relocs"][0].clone();
                case0(v)["relocs"] = Value::Array(vec![reloc; 257]);
            }),
        ),
        (
            "17 callbacks",
            "too_many",
            "callbacks",
            Box::new(|v| {
                let callbacks = case0(v)["callbacks"].as_object_mut().unwrap();
                for index in 0..11 {
                    callbacks.insert(format!("f{index}"), json!({"kind": "arena_free"}));
                }
            }),
        ),
        (
            "a 257-byte block name",
            "too_long",
            "name",
            Box::new(|v| {
                let blocks = case0(v)["blocks"].as_object_mut().unwrap();
                blocks.insert("n".repeat(257), json!({"hex": ""}));
            }),
        ),
        (
            "a block of 65537 bytes",
            "too_long",
            "block",
            Box::new(|v| case0(v)["blocks"]["node"]["hex"] = json!("00".repeat(65537))),
        ),
        (
            "a record of 4097 bytes",
            "too_long",
            "record",
            Box::new(|v| case0(v)["args"][3]["hex"] = json!("00".repeat(4097))),
        ),
        (
            "a 17-byte fill pattern",
            "too_long",
            "pattern",
            Box::new(|v| case0(v)["blocks"]["out"]["fill"]["pattern"] = json!("00".repeat(17))),
        ),
        (
            "4097 bytes of notes",
            "too_long",
            "notes",
            Box::new(|v| v["notes"] = json!("n".repeat(4097))),
        ),
    ];
    for (name, wanted, what, edit) in cases {
        let mut value = plan_value();
        edit(&mut value);
        let error =
            InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin()).unwrap_err();
        assert_eq!(error.code(), wanted, "{name}: {error}");
        assert!(error.to_string().contains(what), "{name}: {error}");
    }
    // A case at every limit but the arena is accepted.
    let mut value = plan_value();
    let blocks = case0(&mut value)["blocks"].as_object_mut().unwrap();
    for index in 0..60 {
        blocks.insert(format!("b{index}"), json!({"hex": ""}));
    }
    read_value(&value).unwrap();
}

#[test]
fn the_arena_limit_is_exact() {
    // Blocks whose layout ends exactly `len` bytes into the arena.
    let at = |len: u64| {
        let mut value = plan_value();
        value["exports"][1]["cases"][0]["blocks"]["s"] =
            json!({"fill": {"pattern": "00", "len": 65536}});
        let blocks = value["exports"][1]["cases"][0]["blocks"]
            .as_object_mut()
            .unwrap();
        // Fifteen 64 KiB blocks (`s` and f00..f13) plus `zz`, sized so the
        // layout ends at exactly `len`.
        let mut used = 64 + 65536 + 64;
        for index in 0..14 {
            blocks.insert(
                format!("f{index:02}"),
                json!({"fill": {"pattern": "00", "len": 65536}}),
            );
            used += 65536 + 64;
        }
        let last = len - used - 64;
        blocks.insert(
            "zz".to_owned(),
            json!({"fill": {"pattern": "00", "len": last}}),
        );
        InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin())
    };
    // serde_json maps are ordered by key, so the blocks are laid out as
    // f00..f13, s, zz; every 65536-byte block keeps the cursor 64-aligned.
    assert!(at(ARENA_BYTES).is_ok());
    assert_eq!(at(ARENA_BYTES + 1).unwrap_err().code(), "arena_overflow");
}

#[test]
fn two_hundred_seeded_mutations_never_panic() {
    let seed = fs::read(data("inputs_full.json")).unwrap();
    let program = program();
    let mut refused = 0;
    for (case, bytes) in mutations::byte_mutations(&seed, 200, 0x5eed_1a7e_57c0_ffee).enumerate() {
        let outcome = std::panic::catch_unwind(|| {
            InputPlan::from_slice(&bytes, origin())
                .and_then(|plan| plan.check_against(&program, origin()).map(|()| plan))
                .map(|plan| {
                    // Accepted plans also lay out and materialize without
                    // panicking.
                    for export in &plan.exports {
                        for case in &export.cases {
                            let (_, end) = case.layout();
                            assert!(end <= ARENA_BYTES);
                            for (_, block) in case.blocks.entries() {
                                assert!(block.bytes().is_some());
                            }
                        }
                    }
                })
        });
        match outcome {
            Ok(Ok(())) => {}
            Ok(Err(_)) => refused += 1,
            Err(_) => panic!("mutation {case} panicked"),
        }
    }
    assert!(refused >= 100, "only {refused} of 200 refused");
}

// ---------------------------------------------------------------------------
// Record relocations: addresses written into a by-value record argument
// ---------------------------------------------------------------------------

/// A two-case plan for musl's `hsearch(ENTRY item, ACTION action)`: the
/// 16-byte `ENTRY { char *key; void *data; }` gets its pointers from record
/// relocations. Checked against the real `ord_musl_search` manifest.
const HSEARCH_SEED: &str = r#"{"format":"aletheia.inputs","version":1,"program":"ord_musl_search","exports":[
{"name":"musl_hsearch","cases":[
{"id":"b000","class":"boundary","args":[{"kind":"record","hex":"00000000000000000000000000000000","relocs":[{"at":0,"target":"keys","offset":0},{"at":8,"target":"keys","offset":2}]},{"kind":"int","value":1}],"blocks":{"keys":{"hex":"610062630000"}}},
{"id":"b001","class":"boundary","args":[{"kind":"record","hex":"00000000000000000000000000000000","relocs":[{"at":8,"target":"probe","offset":3},{"at":0,"target":"probe","offset":0}]},{"kind":"int","value":0}],"blocks":{"keys":{"hex":"610062630000"},"probe":{"hex":"62630000"}}}
]}]}"#;

fn musl_search() -> Program {
    let path = repo_root().join("test-corpus/programs/ord_musl_search/program.json");
    Program::from_slice(&fs::read(&path).unwrap(), &path).unwrap()
}

fn hsearch_value() -> Value {
    serde_json::from_str(HSEARCH_SEED).unwrap()
}

fn hsearch_relocs(value: &mut Value) -> &mut Value {
    &mut value["exports"][0]["cases"][0]["args"][0]["relocs"]
}

fn reloc(at: u64, target: &str, offset: u64) -> RecordReloc {
    RecordReloc {
        at: at as u32,
        target: target.to_owned(),
        offset: offset as u32,
    }
}

/// Re-checks, without the reader, that every record relocation of an
/// accepted plan has an existing target with the offset inside it, an
/// 8-aligned site whose 8 bytes are inside the record, and no overlap.
fn record_relocs_are_sound(plan: &InputPlan) -> bool {
    plan.exports.iter().flat_map(|e| &e.cases).all(|case| {
        case.args.iter().all(|arg| {
            let Arg::Record { hex, relocs } = arg else {
                return true;
            };
            let len = (hex.len() / 2) as u64;
            let mut sites: Vec<u64> = Vec::new();
            for reloc in relocs {
                let Some(target) = case.blocks.get(&reloc.target) else {
                    return false;
                };
                let site = u64::from(reloc.at);
                if site % 8 != 0 || site + 8 > len || u64::from(reloc.offset) > target.len() {
                    return false;
                }
                sites.push(site);
            }
            sites.sort_unstable();
            sites.windows(2).all(|pair| pair[0] + 8 <= pair[1])
        })
    })
}

#[test]
fn record_relocations_round_trip_and_plain_records_are_unchanged() {
    // The full-coverage plan: case d0's record carries a relocation, c0's
    // does not and serializes without the field, as before the extension.
    let plan = InputPlan::load(data("inputs_full.json")).unwrap();
    plan.check_against(&program(), origin()).unwrap();
    let span = &plan.exports[0];
    assert_eq!(
        span.cases[1].args[3],
        Arg::Record {
            hex: "ffffffffffffffff".to_owned(),
            relocs: vec![reloc(0, "out", 8)],
        }
    );
    assert_eq!(
        span.cases[0].args[3],
        Arg::Record {
            hex: "0100000002000000".to_owned(),
            relocs: Vec::new(),
        }
    );
    let value = serde_json::to_value(&plan).unwrap();
    assert_eq!(
        value["exports"][0]["cases"][0]["args"][3],
        json!({"kind": "record", "hex": "0100000002000000"})
    );
    assert_eq!(
        value["exports"][0]["cases"][1]["args"][3]["relocs"],
        json!([{"at": 0, "target": "out", "offset": 8}])
    );

    // A 16-byte ENTRY with two pointers, in either order, against the real
    // musl manifest; it round-trips through serialization.
    let plan = InputPlan::from_slice(HSEARCH_SEED.as_bytes(), origin()).unwrap();
    plan.check_against(&musl_search(), origin()).unwrap();
    let case = &plan.exports[0].cases[1];
    let Arg::Record { relocs, .. } = &case.args[0] else {
        panic!("record")
    };
    assert_eq!(relocs, &[reloc(8, "probe", 3), reloc(0, "probe", 0)]);
    let again = InputPlan::from_slice(&serde_json::to_vec(&plan).unwrap(), origin()).unwrap();
    assert_eq!(again, plan);
    assert_eq!(serde_json::to_value(&again).unwrap(), hsearch_value());

    // An empty list reads as no relocations; a target offset equal to the
    // block's length (one past the end) is accepted.
    let mut value = hsearch_value();
    *hsearch_relocs(&mut value) = json!([]);
    let plan = InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin()).unwrap();
    assert!(
        matches!(&plan.exports[0].cases[0].args[0], Arg::Record { relocs, .. } if relocs.is_empty())
    );
    let mut value = hsearch_value();
    hsearch_relocs(&mut value)[1]["offset"] = json!(6);
    InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin()).unwrap();
}

#[test]
fn existing_plans_read_and_write_unchanged() {
    // Every checked-in plan reads with the extended reader and serializes
    // back to the same JSON value: a record without relocations gains no
    // field, and no other argument form changed.
    let dir = repo_root().join("test-corpus/plans");
    let mut checked = 0;
    let mut with_record_relocs = Vec::new();
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path().join("inputs.json");
        if !path.is_file() {
            continue;
        }
        let plan = InputPlan::load(&path).unwrap_or_else(|error| panic!("{error}"));
        let on_disk: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(
            serde_json::to_value(&plan).unwrap() == on_disk,
            "{}: the reader does not write the plan back unchanged",
            path.display()
        );
        let relocated = plan
            .exports
            .iter()
            .flat_map(|e| &e.cases)
            .flat_map(|c| &c.args)
            .any(|arg| matches!(arg, Arg::Record { relocs, .. } if !relocs.is_empty()));
        if relocated {
            with_record_relocs.push(plan.program.clone());
        }
        checked += 1;
    }
    assert_eq!(checked, 19);
    // Only the hsearch plan uses the new form.
    assert_eq!(with_record_relocs, ["ord_musl_search"]);
}

#[test]
fn each_invalid_record_relocation_is_a_typed_error() {
    type BoxedEdit = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(&str, &str, &str, BoxedEdit)> = vec![
        (
            "a target block the case lacks",
            "unknown_block",
            "nope",
            Box::new(|v| hsearch_relocs(v)[0]["target"] = json!("nope")),
        ),
        (
            "a site past the record",
            "out_of_bounds",
            "record relocation site",
            Box::new(|v| hsearch_relocs(v)[1]["at"] = json!(16)),
        ),
        (
            "the largest aligned site",
            "out_of_bounds",
            "record relocation site",
            Box::new(|v| hsearch_relocs(v)[1]["at"] = json!(4_294_967_288u64)),
        ),
        (
            "a site off the pointer width",
            "reloc_misaligned",
            "aligned",
            Box::new(|v| hsearch_relocs(v)[1]["at"] = json!(4)),
        ),
        (
            "the largest site",
            "reloc_misaligned",
            "aligned",
            Box::new(|v| hsearch_relocs(v)[1]["at"] = json!(4_294_967_295u64)),
        ),
        (
            "a target offset past its block",
            "out_of_bounds",
            "record relocation target offset",
            Box::new(|v| hsearch_relocs(v)[1]["offset"] = json!(7)),
        ),
        (
            "two relocations at one site",
            "record_reloc_overlap",
            "overlap",
            Box::new(|v| hsearch_relocs(v)[1]["at"] = json!(0)),
        ),
        (
            "an unknown field in a relocation",
            "unknown_field",
            "block",
            Box::new(|v| hsearch_relocs(v)[0]["block"] = json!("keys")),
        ),
        (
            "a relocation without a target",
            "invalid",
            "target",
            Box::new(|v| {
                hsearch_relocs(v)[0]
                    .as_object_mut()
                    .unwrap()
                    .remove("target");
            }),
        ),
        (
            "a negative site",
            "invalid",
            "-8",
            Box::new(|v| hsearch_relocs(v)[0]["at"] = json!(-8)),
        ),
        (
            "relocations on a pointer argument",
            "invalid",
            "a pointer argument takes exactly",
            Box::new(|v| {
                let arg = &mut v["exports"][0]["cases"][0]["args"][0];
                let relocs = arg["relocs"].clone();
                *arg = json!({"kind": "pointer", "block": "keys", "offset": 0, "relocs": relocs});
            }),
        ),
        (
            "513 relocations in one record",
            "too_many",
            "relocations in one record",
            Box::new(|v| {
                let one = hsearch_relocs(v)[0].clone();
                *hsearch_relocs(v) = Value::Array(vec![one; 513]);
            }),
        ),
        (
            "a 257-byte target name",
            "too_long",
            "name",
            Box::new(|v| hsearch_relocs(v)[0]["target"] = json!("k".repeat(257))),
        ),
    ];
    for (name, wanted, text, edit) in cases {
        let mut value = hsearch_value();
        edit(&mut value);
        let error =
            InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin()).unwrap_err();
        assert_eq!(error.code(), wanted, "{name}: {error}");
        assert!(error.to_string().contains(text), "{name}: {error}");
    }

    // The 512 aligned sites of the largest record are accepted.
    let mut value = hsearch_value();
    let arg = &mut value["exports"][0]["cases"][0]["args"][0];
    arg["hex"] = json!("00".repeat(4096));
    arg["relocs"] = Value::Array(
        (0..512)
            .map(|i| json!({"at": 8 * i, "target": "keys", "offset": 0}))
            .collect(),
    );
    let plan = InputPlan::from_slice(&serde_json::to_vec(&value).unwrap(), origin()).unwrap();
    // The manifest's ENTRY is 16 bytes, so this record no longer fits it.
    let error = plan.check_against(&musl_search(), origin()).unwrap_err();
    assert_eq!(error.code(), "arg_mismatch");
}

#[test]
fn two_hundred_record_relocation_mutations_never_panic() {
    let program = musl_search();
    let check = |bytes: &[u8]| {
        std::panic::catch_unwind(|| {
            InputPlan::from_slice(bytes, origin())
                .and_then(|plan| plan.check_against(&program, origin()).map(|()| plan))
                .map(|plan| record_relocs_are_sound(&plan))
        })
    };

    // Seeded byte mutations of a plan made of record relocations.
    let seed = HSEARCH_SEED.as_bytes();
    let (mut accepted, mut refused) = (0, 0);
    for (case, bytes) in mutations::byte_mutations(seed, 200, 0x7ec0_4d5e_1f00_c0de).enumerate() {
        match check(&bytes) {
            Ok(Ok(sound)) => {
                assert!(
                    sound,
                    "byte mutation {case}: accepted an unsound relocation"
                );
                accepted += 1;
            }
            Ok(Err(_)) => refused += 1,
            Err(_) => panic!("byte mutation {case} panicked"),
        }
    }
    assert!(refused >= 100, "only {refused} of 200 refused");
    assert_eq!(accepted + refused, 200);

    // Seeded structural mutations of the relocation fields: each one is
    // accepted only when an independent check finds it sound, and refused
    // with one of the relocation problem codes otherwise.
    let allowed: BTreeSet<&str> = [
        "unknown_block",
        "out_of_bounds",
        "reloc_misaligned",
        "record_reloc_overlap",
        "invalid",
        "too_many",
        "too_long",
    ]
    .into();
    const SITES: [u64; 7] = [0, 4, 8, 12, 16, 24, 4_294_967_288];
    const TARGETS: [&str; 4] = ["keys", "probe", "nope", ""];
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let (mut accepted, mut refused) = (0, 0);
    for case in 0..200 {
        let mut value = hsearch_value();
        let target_case = (next() % 2) as usize;
        let relocs = &mut value["exports"][0]["cases"][target_case]["args"][0]["relocs"];
        let list = relocs.as_array_mut().unwrap();
        for _ in 0..1 + next() % 3 {
            let index = (next() % list.len().max(1) as u64) as usize;
            match next() % 7 {
                0 => list[index]["at"] = json!(SITES[(next() % 7) as usize]),
                1 => list[index]["offset"] = json!(next() % 10),
                2 => list[index]["target"] = json!(TARGETS[(next() % 4) as usize]),
                3 => {
                    let copy = list[index].clone();
                    list.push(copy);
                }
                4 => {
                    if !list.is_empty() {
                        list.remove(index);
                    }
                }
                5 => list[index]["at"] = json!(next() % 32),
                _ => list[index]["offset"] = json!(u64::from(u32::MAX) - next() % 2),
            }
            if list.is_empty() {
                break;
            }
        }
        let bytes = serde_json::to_vec(&value).unwrap();
        match check(&bytes) {
            Ok(Ok(sound)) => {
                assert!(
                    sound,
                    "structural mutation {case}: accepted an unsound relocation"
                );
                accepted += 1;
            }
            Ok(Err(error)) => {
                assert!(
                    allowed.contains(error.code()),
                    "structural mutation {case}: {error}"
                );
                refused += 1;
            }
            Err(_) => panic!("structural mutation {case} panicked"),
        }
    }
    assert!(
        accepted > 0 && refused > 0,
        "{accepted} accepted, {refused} refused"
    );
}
