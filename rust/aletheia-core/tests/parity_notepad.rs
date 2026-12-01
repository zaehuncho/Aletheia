//! Actual cross-language parser and detector parity on deterministic bytes.
//! Python is required; ALETHEIA_PYTHON selects a specific interpreter.

use serde_json::{Value, json};
use std::{path::Path, process::Command, time::Instant};

fn assert_equivalent(actual: &Value, expected: &Value, path: &str) {
    match (actual, expected) {
        (Value::Object(a), Value::Object(e)) => {
            assert_eq!(a.len(), e.len(), "{path}: object field count differs");
            for (key, value) in e {
                let next = format!("{path}.{key}");
                assert_equivalent(
                    a.get(key).unwrap_or_else(|| panic!("{next}: missing")),
                    value,
                    &next,
                );
            }
        }
        (Value::Array(a), Value::Array(e)) => {
            assert_eq!(a.len(), e.len(), "{path}: array length differs");
            for (i, (a, e)) in a.iter().zip(e).enumerate() {
                assert_equivalent(a, e, &format!("{path}[{i}]"));
            }
        }
        (Value::Number(a), Value::Number(e)) => {
            if a.is_u64() && e.is_u64() {
                assert_eq!(a.as_u64(), e.as_u64(), "{path}: integer mismatch");
                return;
            }
            let (a, e) = (a.as_f64().unwrap(), e.as_f64().unwrap());
            assert!((a - e).abs() <= 1e-10, "{path}: Rust={a}, Python={e}");
        }
        _ => assert_eq!(actual, expected, "{path}"),
    }
}

fn run_python_reference(args: &[&str]) -> Vec<u8> {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/pe_parity.py");
    let candidates = std::env::var_os("ALETHEIA_PYTHON")
        .map(|python| vec![python])
        .unwrap_or_else(|| vec!["python3".into(), "python".into()]);
    let python = candidates
        .iter()
        .find(|python| {
            Command::new(python)
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success())
        })
        .expect("Python 3 is required for real cross-language parity; set ALETHEIA_PYTHON");
    let output = Command::new(python)
        .arg(&script)
        .args(args)
        .output()
        .expect("launch Python reference");
    assert!(
        output.status.success(),
        "Python reference failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn compare_case(case: &Value) {
    let name = case["name"].as_str().unwrap();
    let hex = case["hex"].as_str().unwrap();
    let bytes: Vec<_> = hex
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let pe = aletheia_core::pe::parse_bytes(&bytes);
    if let Some(valid) = case["valid"].as_bool() {
        assert_eq!(pe.ok, valid, "{name}: expected validity");
    }
    let actual = if pe.ok {
        json!({"pe": pe, "verdict": aletheia_core::detect::analyze(&pe, Some(&bytes))})
    } else {
        json!({"pe": {"ok": false, "error": pe.error}, "verdict": null})
    };
    assert_equivalent(&actual["pe"], &case["pe"], &format!("{name}.pe"));
    assert_equivalent(
        &actual["verdict"],
        &case["verdict"],
        &format!("{name}.verdict"),
    );
}

#[test]
fn python_rust_parser_and_verdict_parity() {
    let cases: Vec<Value> = serde_json::from_slice(&run_python_reference(&[])).unwrap();
    assert!(
        cases.len() >= 28,
        "parity fixture coverage unexpectedly reduced"
    );
    for case in &cases {
        compare_case(case);
    }
    eprintln!(
        "{} shared PE fixtures: serialized parser fields and detector verdicts match Python",
        cases.len()
    );
}

#[test]
fn bounded_pe_and_import_mutation_corpus_matches_python() {
    let started = Instant::now();
    let corpus = run_python_reference(&["--fuzz"]);
    let mut count = 0;
    for case in serde_json::Deserializer::from_slice(&corpus).into_iter::<Value>() {
        compare_case(&case.expect("mutation corpus JSON"));
        count += 1;
    }
    assert_eq!(count, 768);
    eprintln!(
        "{count} PE and import mutations matched Python in {:?}",
        started.elapsed()
    );
}

#[test]
fn all_prefix_truncations_fail_closed_without_panicking() {
    let mut bytes = vec![0u8; 0x400];
    bytes[..2].copy_from_slice(b"MZ");
    bytes[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    bytes[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    bytes[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    bytes[0x98..0x9A].copy_from_slice(&0x20Bu16.to_le_bytes());
    bytes[0x188..0x18D].copy_from_slice(b".text");
    bytes[0x190..0x194].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x194..0x198].copy_from_slice(&0x1000u32.to_le_bytes());
    bytes[0x198..0x19C].copy_from_slice(&0x200u32.to_le_bytes());
    bytes[0x19C..0x1A0].copy_from_slice(&0x200u32.to_le_bytes());
    assert!(aletheia_core::pe::parse_bytes(&bytes).ok);
    for length in 0..bytes.len() {
        assert!(
            !aletheia_core::pe::parse_bytes(&bytes[..length]).ok,
            "prefix {length} accepted"
        );
    }
}
