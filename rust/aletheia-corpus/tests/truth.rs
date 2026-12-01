//! Truth v1 reader tests (suite plan T17-P2).

#[path = "../../test-support/mutations.rs"]
mod mutations;

use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::truth::{Confidence, StringStorage, Truth, TruthSource};
use serde_json::{Value, json};

fn full_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/truth_full.json")
}

fn full_value() -> Value {
    serde_json::from_slice(&fs::read(full_path()).unwrap()).unwrap()
}

fn parse(value: &Value) -> Result<Truth, aletheia_corpus::truth::TruthError> {
    Truth::from_slice(
        &serde_json::to_vec(value).unwrap(),
        Path::new("case/truth.json"),
    )
}

#[test]
fn full_truth_round_trips_and_keeps_every_section() {
    let truth = Truth::load(full_path()).unwrap();
    assert_eq!(truth.variant.to_string(), "ir_switch@msvc-o2");
    assert_eq!(truth.functions.len(), 2);
    assert_eq!(truth.functions[0].params[0].type_name, "unsigned int");
    assert_eq!(truth.functions[1].confidence, Confidence::Approximate);
    assert_eq!(truth.functions[1].source, TruthSource::Map);
    assert_eq!(truth.types[1].enumerators[1].value, i128::from(u64::MAX));
    assert_eq!(truth.types[1].enumerators[0].value, -1);
    assert_eq!(truth.strings[0].storage, StringStorage::Literal);
    assert!(truth.strings[0].encoding.is_none());
    assert_eq!(truth.strings[1].encoding.as_ref().unwrap().layers.len(), 2);
    for (name, present) in [
        ("vm", truth.vm.is_some()),
        ("packing", truth.packing.is_some()),
        ("managed", truth.managed.is_some()),
        ("pyc", truth.pyc.is_some()),
        ("driver", truth.driver.is_some()),
        ("rpc", truth.rpc.is_some()),
        ("crash", truth.crash.is_some()),
        ("memory", truth.memory.is_some()),
        ("net", truth.net.is_some()),
    ] {
        assert!(present, "{name}");
    }
    for (name, len) in [
        ("cfi", truth.cfi.len()),
        ("globals", truth.globals.len()),
        ("pointer_slots", truth.pointer_slots.len()),
        ("api_calls", truth.api_calls.len()),
        ("structure", truth.structure.len()),
        ("sites", truth.sites.len()),
        ("components", truth.components.len()),
        ("reach", truth.reach.len()),
    ] {
        assert!(len > 0, "{name}");
    }

    assert_eq!(serde_json::to_value(&truth).unwrap(), full_value());
    let again = Truth::from_slice(&serde_json::to_vec(&truth).unwrap(), &full_path()).unwrap();
    assert_eq!(again, truth);
}

#[test]
fn minimal_truth_has_empty_sections() {
    let truth = parse(&json!({
        "format": "aletheia.truth", "version": 1, "variant": "ir_integer@msvc-od"
    }))
    .unwrap();
    assert!(truth.functions.is_empty() && truth.types.is_empty() && truth.reach.is_empty());
    assert!(truth.vm.is_none() && truth.packing.is_none() && truth.net.is_none());
    assert_eq!(
        serde_json::to_value(&truth).unwrap(),
        json!({
            "format": "aletheia.truth", "version": 1, "variant": "ir_integer@msvc-od",
            "functions": [], "types": [], "globals": [], "pointer_slots": [], "cfi": [], "strings": [],
            "api_calls": [], "structure": [], "sites": [], "components": [], "reach": []
        })
    );
}

type Edit = fn(&mut Value);

#[test]
fn each_invalid_truth_fails_with_its_own_variant() {
    let cases: Vec<(&str, &str, Edit)> = vec![
        ("unknown top-level field", "unknown_field", |v| {
            v["extra"] = json!([]);
        }),
        ("unknown field in a function", "unknown_field", |v| {
            v["functions"][0]["size"] = json!(1);
        }),
        ("unknown field in a nested range", "unknown_field", |v| {
            v["functions"][0]["chunks"][0]["end"] = json!(1);
        }),
        (
            "unknown field in a singleton section",
            "unknown_field",
            |v| {
                v["crash"]["thread"] = json!(1);
            },
        ),
        ("program format", "wrong_format", |v| {
            v["format"] = json!("aletheia.program");
        }),
        ("version 2", "wrong_version", |v| {
            v["version"] = json!(2);
        }),
        ("bad variant id", "invalid", |v| {
            v["variant"] = json!("ir_switch");
        }),
        ("unknown confidence", "invalid", |v| {
            v["functions"][0]["confidence"] = json!("likely");
        }),
        ("negative rva", "invalid", |v| {
            v["functions"][0]["rva"] = json!(-1);
        }),
        ("fractional rva", "invalid", |v| {
            v["functions"][0]["rva"] = json!(1.5);
        }),
        ("missing item source", "invalid", |v| {
            v["globals"][0].as_object_mut().unwrap().remove("source");
        }),
        ("bad section digest", "invalid_value", |v| {
            v["packing"]["sections"][0]["sha256"] = json!("00");
        }),
        ("bad dump digest", "invalid_value", |v| {
            v["crash"]["dump_sha256"] = json!("Z".repeat(64));
        }),
        ("odd hex input", "invalid_value", |v| {
            v["reach"][0]["input_hex"] = json!("123");
        }),
        ("non-hex hook bytes", "invalid_value", |v| {
            v["memory"]["hooks"][0]["patched_hex"] = json!("zz");
        }),
        ("API without module", "invalid_value", |v| {
            v["api_calls"][0]["api"] = json!("GetTickCount");
        }),
        ("duplicate site id", "invalid_value", |v| {
            let site = v["sites"][0].clone();
            v["sites"].as_array_mut().unwrap().push(site);
        }),
        ("duplicate pointer slot", "invalid_value", |v| {
            let slot = v["pointer_slots"][0].clone();
            v["pointer_slots"].as_array_mut().unwrap().push(slot);
        }),
        ("empty pointer slot", "invalid_value", |v| {
            v["pointer_slots"][0]["size"] = json!(0);
        }),
        (
            "pointer slot past the address space",
            "invalid_value",
            |v| {
                v["pointer_slots"][0]["rva"] = json!(u64::MAX);
            },
        ),
        ("unsorted pointer fields", "invalid_value", |v| {
            v["globals"][0]["pointer_fields"] = json!([8, 0]);
        }),
        ("repeated pointer field", "invalid_value", |v| {
            v["globals"][0]["pointer_fields"] = json!([0, 0]);
        }),
        ("pointer field past the object", "invalid_value", |v| {
            v["globals"][0]["pointer_fields"] = json!([0, 25]);
        }),
        ("unknown data origin", "invalid", |v| {
            v["globals"][0]["origin"] = json!("heap");
        }),
        ("unknown field in a pointer slot", "unknown_field", |v| {
            v["pointer_slots"][0]["kind"] = json!("dir64");
        }),
        ("pointer slot without writable", "invalid", |v| {
            v["pointer_slots"][0]
                .as_object_mut()
                .unwrap()
                .remove("writable");
        }),
    ];
    for (name, code, edit) in cases {
        let mut value = full_value();
        edit(&mut value);
        let error = parse(&value).expect_err(name);
        assert_eq!(error.code(), code, "{name}: {error}");
    }
    let origin = Path::new("case/truth.json");
    assert_eq!(
        Truth::from_slice(b"{", origin).unwrap_err().code(),
        "syntax"
    );
    assert_eq!(
        Truth::from_slice(b"[1]", origin).unwrap_err().code(),
        "not_an_object"
    );
    assert_eq!(
        Truth::load(Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-such-truth.json"))
            .unwrap_err()
            .code(),
        "io"
    );
}

#[test]
fn two_hundred_mutations_of_the_full_truth_never_panic() {
    let seed = fs::read(full_path()).unwrap();
    let mut refused = 0usize;
    for (case, bytes) in mutations::byte_mutations(&seed, 200, 0x51ed_270b).enumerate() {
        let outcome = std::panic::catch_unwind(|| Truth::from_slice(&bytes, &full_path()).is_err());
        match outcome {
            Ok(error) => refused += usize::from(error),
            Err(_) => panic!("truth mutation {case} panicked"),
        }
    }
    assert!(refused >= 100, "only {refused} of 200 refused");
}
