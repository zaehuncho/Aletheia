use super::*;
use serde_json::{Value, json};

pub(in crate::identify) fn v2(
    body: &[u8],
    prefix: usize,
    relocations: &[Relocation],
    names: &[&str],
) -> Value {
    let mut normalized = body.to_vec();
    for relocation in relocations {
        normalized[relocation.bytes()].fill(0);
    }
    let keyed = if prefix == 0 {
        &normalized[..body.len().min(32)]
    } else {
        &body[..prefix]
    };
    let hash = format!("{:x}", Sha256::digest(&normalized));
    json!({
        "schema": 2, "format": "aletheia-signatures", "set": {
            "id": "fixture-x64", "component": "fixture", "version": "1", "kind": "library", "machine": AMD64,
            "toolchain": {"compiler": "msvc", "build": 0, "flags": ["/O2"]}, "license": "MIT",
            "mask_source": "coff_relocations", "generator": {"name": "test", "version": "1", "sha256": "00".repeat(32)},
            "inputs": [{"name": "fixture.lib", "sha256": "77".repeat(32)}], "recipe": "fixture.c"
        },
        "names": names,
        "signatures": [{"len": body.len(), "prefix": prefix, "key": format!("{:016x}", digest_key(keyed)),
            "hash": &hash[..32], "mask": relocations, "names": (0..names.len()).collect::<Vec<_>>(), "src": [[0, 64]]}]
    })
}

pub(in crate::identify) fn v1(body: &[u8], names: &[&str]) -> Value {
    let key = format!("{:016x}", digest_key(&body[..32]));
    let hash = format!("{:x}", Sha256::digest(body));
    let records: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(index, name)| json!([key, body.len(), hash, name, 0, 100 + index]))
        .collect();
    json!({"schema": 1, "machine": AMD64, "toolset": "test", "sdk": "test", "libraries": [
        {"name": "fixture.lib", "sha256": "77".repeat(32)}
    ], "records": records})
}

pub(in crate::identify) fn collection(documents: &[Value]) -> SetCollection {
    let mut sets = SetCollection::default();
    for document in documents {
        assert_eq!(
            sets.add(&serde_json::to_vec(document).unwrap(), Origin::Local),
            SetStatus::Loaded
        );
    }
    sets
}

#[test]
fn bundled_schema1_loads_and_groups_duplicate_bodies() {
    let sets = SetCollection::bundled().unwrap();
    let [set] = sets.sets() else {
        panic!("one bundled set")
    };
    assert_eq!(set.schema, 1);
    assert_eq!(set.origin, Origin::Bundled);
    assert!(!set.toolset.is_empty() && !set.sdk.is_empty());
    assert!(!set.signatures().is_empty());
    assert!(
        set.signatures()
            .iter()
            .any(|record| record.names.len() > 1 && record.sources.len() > 1)
    );
}

#[test]
fn hostile_sets_have_distinct_statuses_and_leave_previous_sets_usable() {
    let body: Vec<_> = (0..64u8).collect();
    let document = v2(&body, 32, &[], &["example"]);
    let cases = [
        (
            "/set/generator",
            "unknown",
            json!(true),
            SetStatus::UnknownField,
        ),
        ("", "schema", json!(3), SetStatus::Schema),
        ("/set", "machine", json!(0xaa64), SetStatus::Machine),
        (
            "/signatures/0",
            "mask",
            json!([[62, "rel32", null, "code"]]),
            SetStatus::MaskOutOfBounds,
        ),
        (
            "/signatures/0",
            "mask",
            json!([[17, "rel32", null, "code"], [20, "rel32", null, "data"]]),
            SetStatus::OverlappingMasks,
        ),
        ("/signatures/0", "len", json!(20_000), SetStatus::BodyLength),
        ("", "names", json!(["bad\nname"]), SetStatus::Name),
        (
            "/signatures/0",
            "names",
            json!([0; 65].to_vec()),
            SetStatus::AliasLimit,
        ),
        (
            "/signatures/0",
            "src",
            json!([[5, 1]]),
            SetStatus::Reference,
        ),
        ("/signatures/0", "prefix", json!(24), SetStatus::Prefix),
    ];
    let mut sets = collection(std::slice::from_ref(&document));
    for (parent, key, value, expected) in cases {
        let mut bad = document.clone();
        bad.pointer_mut(parent).unwrap()[key] = value;
        assert_eq!(
            sets.add(&serde_json::to_vec(&bad).unwrap(), Origin::Local),
            expected
        );
    }
    assert_eq!(
        sets.add(&serde_json::to_vec(&document).unwrap(), Origin::Local),
        SetStatus::DuplicateSet
    );
    assert_eq!(sets.sets()[0].signatures().len(), 1);
    assert_eq!(sets.sets().len(), 1);
}

#[test]
fn duplicate_rows_merge_sources_and_normalize_names() {
    let body: Vec<_> = (0..64u8).collect();
    let mut document = v2(&body, 32, &[], &["same", "same", "alternate"]);
    document["signatures"][0]["names"] = json!([0]);
    let mut alternate = document["signatures"][0].clone();
    alternate["names"] = json!([1, 2]);
    alternate["src"] = json!([[0, 144], [0, 64]]);
    document["signatures"]
        .as_array_mut()
        .unwrap()
        .push(alternate);
    let sets = collection(&[document]);
    let [signature] = sets.sets()[0].signatures() else {
        panic!("one merged signature")
    };
    assert_eq!(signature.names, [0, 2]);
    assert_eq!(signature.sources(), [(0, 64), (0, 144)]);
}
