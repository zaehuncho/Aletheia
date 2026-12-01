//! Corpus WP6: the oracle record, its schema, the comparator, the fixed
//! tables, and the runner's refusals, without running any DLL.
//!
//! - the record round-trips, and a full-coverage record and every
//!   mutation of it agree between `test-corpus/schemas/oracle.schema.json`
//!   and the `deny_unknown_fields` reader;
//! - the comparator gives the documented outcome for each negative case of
//!   the frozen README section 4 (wrong memory, callback order, callback
//!   argument, module state, baseline, import event, stack extent, stack
//!   alias, fault) on synthetic records, and `validated` for equal ones;
//! - every import of the 38 frozen variants has a disposition, every
//!   callback site of the frozen plans has a shape, and anything else is
//!   refused;
//! - the runner refuses a DLL whose SHA-256 differs from the freeze record,
//!   an unaccepted record, an unknown variant, and an image with an import
//!   that is not on the allowlist, before any child starts.
//!
//! The toolchain-gated end-to-end runs are in `tests/oracle_native.rs`.

#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

// pe_builder's self-tests reach the core parsers through these paths; they
// run on the builder's synthetic images only, never on a corpus binary.
#[allow(unused_imports)]
use aletheia_core::{analysis, cancellation, pe};

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use aletheia_corpus::build::sha256_hex;
use aletheia_corpus::freeze::{ACCEPTED, FreezeRecord, PROPOSED, RECORD_PATH};
use aletheia_corpus::inputs::{Arg, InputPlan};
use aletheia_corpus::manifest::{Corpus, VariantId};
use aletheia_corpus::oracle::compare::{
    CaseOutcome, CompareMode, Field, HarnessField, InputField, InputMismatch, Outcome, class_eq,
    compare_frozen, input_mismatch, tally,
};
use aletheia_corpus::oracle::record::*;
use aletheia_corpus::oracle::runner::{
    ALLOCATOR_RULES, ARENA_BASES, ARENA_LAYOUT, CHILD_SOURCE, check_dll_image, verify_native,
};
use aletheia_corpus::oracle::sites::{
    CALLBACK_SITES, FORWARDED, LOGGED, SUBSTITUTED, callback_shape, import_disposition,
};
use aletheia_corpus::truth::DataOrigin;
use pe_builder::{CODE, Import, PeBuilder};
use serde_json::{Map, Value, json};

fn repo_root() -> PathBuf {
    fs::canonicalize(Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")).unwrap()
}

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SHA_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const SHA_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

fn stack(buffer: u64, offset: u64) -> PointerClass {
    PointerClass::Stack { buffer, offset }
}

fn ptr(class: PointerClass) -> EventValue {
    EventValue {
        int: None,
        ptr: Some(class),
        data: None,
        after: None,
        after_ptr: None,
        state: None,
    }
}

fn int(value: i128) -> EventValue {
    EventValue {
        int: Some(Int(value)),
        ptr: None,
        data: None,
        after: None,
        after_ptr: None,
        state: None,
    }
}

fn with_data(mut value: EventValue, data: &str) -> EventValue {
    value.data = Some(data.to_owned());
    value
}

fn callback(name: &str, args: Vec<EventValue>, result: Option<EventValue>) -> Event {
    Event {
        kind: EventKind::Callback,
        name: name.to_owned(),
        args,
        result,
    }
}

fn import(name: &str, args: Vec<EventValue>, result: Option<EventValue>) -> Event {
    Event {
        kind: EventKind::Import,
        name: name.to_owned(),
        args,
        result,
    }
}

/// The child's event digest is over its own canonical JSON; for synthetic
/// records any digest that changes with the events will do.
fn events(listed: Vec<Event>) -> EventLog {
    let digest =
        aletheia_corpus::build::sha256_hex(serde_json::to_string(&listed).unwrap().as_bytes());
    EventLog {
        count: listed.len() as u64,
        digest,
        listed,
        truncated: false,
    }
}

fn object(name: &str, rva: u64, hex: &str, pointers: Vec<PointerField>) -> DataState {
    DataState {
        name: Some(name.to_owned()),
        origin: Some(DataOrigin::Corpus),
        rva,
        hex: hex.to_owned(),
        pointers,
    }
}

fn result(ret: ReturnValue) -> CaseResult {
    CaseResult {
        ret,
        memory: MemoryDiff {
            changed: false,
            digest: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned(),
            runs: Vec::new(),
            truncated: false,
            module_words: Vec::new(),
            masked_digest: None,
        },
        module_data: ModuleDiff {
            changed: Vec::new(),
            undeclared: Vec::new(),
        },
        events: events(Vec::new()),
        fp: FpCall {
            mxcsr_before: 0x1f80,
            mxcsr_after: 0x1f80,
            x87_before: 0x27f,
            x87_after: 0x27f,
        },
        fault: None,
        limits: Vec::new(),
    }
}

fn recorded(export: &str, case: &str, result: CaseResult) -> CaseRecord {
    CaseRecord {
        export: export.to_owned(),
        case: case.to_owned(),
        status: CaseStatus::Recorded,
        reason: None,
        result: Some(result),
    }
}

/// A native record with one case per entry of `cases`.
fn record(mode: OracleMode, cases: Vec<CaseRecord>) -> OracleRecord {
    let exports: BTreeSet<String> = cases.iter().map(|case| case.export.clone()).collect();
    OracleRecord {
        format: ORACLE_FORMAT.to_owned(),
        version: ORACLE_VERSION,
        corpus: "ordinary-v1".to_owned(),
        variant: WITH_SELECTION.to_owned(),
        mode,
        // Scoring compares only through compare_frozen, so synthetic
        // records carry the accepted freeze record's inputs.
        sources: frozen_sources(freeze(), WITH_SELECTION),
        selection: None,
        candidate: None,
        harness: HarnessRecord {
            runner_version: 1,
            protocol: 1,
            child_sha256: SHA_A.to_owned(),
            probe_sha256: SHA_B.to_owned(),
            python: Some("3.12.10".to_owned()),
            job: Some(JobReport {
                flags: 0x2f0a,
                active_processes: 1,
                user_time_100ns: 1_200_000_000,
                process_memory: 268_435_456,
            }),
            locale: Some("C".to_owned()),
        },
        arena: ArenaRecord {
            bases: ARENA_BASES
                .iter()
                .map(|base| format!("{base:#018x}"))
                .collect(),
            base_index: Some(0),
            reserve: ARENA_LAYOUT.reserve,
            plan_bytes: ARENA_LAYOUT.plan_bytes,
            scratch_offset: ARENA_LAYOUT.scratch_offset,
            scratch_bytes: ARENA_LAYOUT.scratch_bytes,
            heap_offset: ARENA_LAYOUT.heap_offset,
            heap_bytes: ARENA_LAYOUT.heap_bytes,
            guard_fill: 0xa5,
        },
        allocator: AllocatorRecord {
            kind: "bump".to_owned(),
            version: 1,
            alignment: 16,
            malloc_fill: 0xcd,
            free_fill: 0xdd,
            rules: ALLOCATOR_RULES
                .iter()
                .map(|rule| (*rule).to_owned())
                .collect(),
        },
        module: ModuleRecord {
            preferred_base: 0x1_8000_0000,
            image_size: 0x6000,
        },
        imports: vec![ImportRecord {
            image: "module".to_owned(),
            dll: "api-ms-win-crt-heap-l1-1-0.dll".to_owned(),
            symbol: "malloc".to_owned(),
            disposition: Disposition::Heap,
            module: Some("ucrtbase.dll".to_owned()),
            location: Some("system32".to_owned()),
        }],
        runtime: vec![RuntimeModule {
            module: "ucrtbase.dll".to_owned(),
            location: "system32".to_owned(),
            sha256: SHA_C.to_owned(),
        }],
        vcruntime: Some(RuntimeModule {
            module: VCRUNTIME.to_owned(),
            location: "python".to_owned(),
            sha256: SHA_B.to_owned(),
        }),
        fp_initial: Some(FpInitial {
            mxcsr: 0x1f80,
            x87_control: 0x27f,
        }),
        baseline: Some(Baseline {
            sha256: SHA_A.to_owned(),
            objects: vec![object("seed", 0x3000, "0000000000000000", Vec::new())],
            gaps: vec![DataState {
                name: None,
                origin: None,
                rva: 0x3008,
                hex: "0000".to_owned(),
                pointers: Vec::new(),
            }],
        }),
        baseline_matches_image: Some(true),
        exports: exports
            .into_iter()
            .map(|name| ExportEntry {
                name,
                oracle: true,
                planned_cases: 1,
                status: ExportStatus::Planned,
            })
            .collect(),
        cases,
        unavailable: None,
        restarts: Vec::new(),
        summary: Summary {
            identities: 1,
            planned_cases: 1,
            recorded: 1,
            unavailable: BTreeMap::new(),
            faults: 0,
            unvalidated: Vec::new(),
        },
    }
}

/// The checked-in accepted freeze record, read once.
fn freeze() -> &'static FreezeRecord {
    static FREEZE: OnceLock<FreezeRecord> = OnceLock::new();
    FREEZE.get_or_init(accepted_freeze)
}

/// The scorer's comparison: [`compare_frozen`] against the accepted freeze
/// record (the only public comparison, WP6 review S2).
fn score(native: &OracleRecord, candidate: &OracleRecord, mode: CompareMode) -> Vec<CaseOutcome> {
    compare_frozen(native, candidate, mode, freeze())
}

fn single(result: CaseResult) -> OracleRecord {
    record(OracleMode::Native, vec![recorded("f", "c0", result)])
}

fn outcome_of(native: &OracleRecord, candidate: &OracleRecord) -> Outcome {
    let outcomes = score(native, candidate, CompareMode::SameModule);
    assert_eq!(outcomes.len(), native.cases.len());
    outcomes[0].outcome.clone()
}

fn diverges(outcome: &Outcome, field: Field) -> String {
    match outcome {
        Outcome::Diverge {
            field: found,
            detail,
        } if *found == field => detail.clone(),
        other => panic!("expected diverge{{{field:?}}}, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Record and schema
// ---------------------------------------------------------------------------

/// A record that uses every field and every enum member of the format.
fn full_record() -> OracleRecord {
    let classes = vec![
        PointerClass::Null {},
        PointerClass::Arena { offset: 64 },
        PointerClass::Heap {
            alloc: 2,
            offset: 8,
        },
        PointerClass::Module {
            rva: 0x3010,
            object: Some("init".to_owned()),
            object_offset: Some(4),
        },
        PointerClass::Code {
            export: "f".to_owned(),
        },
        PointerClass::CodeInternal {},
        stack(1, 16),
        PointerClass::Callback {
            id: "cmp".to_owned(),
        },
        PointerClass::Unmatched {},
    ];
    let mut value = with_data(ptr(stack(0, 0)), "6100");
    value.after = Some("6200".to_owned());
    value.after_ptr = Some(PointerClass::Arena { offset: 128 });
    let mut freed = ptr(PointerClass::Heap {
        alloc: 1,
        offset: 0,
    });
    freed.state = Some("freed".to_owned());
    let mut first = result(ReturnValue::Int { value: Int(-1) });
    first.events = events(vec![
        callback(
            "cmp",
            classes.iter().cloned().map(ptr).collect(),
            Some(int(1)),
        ),
        import("free", vec![freed], None),
        import("malloc", vec![int(u64::MAX.into())], Some(value)),
    ]);
    first.memory = MemoryDiff {
        changed: true,
        digest: SHA_B.to_owned(),
        runs: vec![ByteRun {
            offset: 64,
            hex: "01".to_owned(),
        }],
        truncated: true,
        module_words: vec![0x48],
        masked_digest: Some(SHA_C.to_owned()),
    };
    first.module_data = ModuleDiff {
        changed: vec![object(
            "x",
            0x3018,
            "0000000000000000",
            vec![PointerField {
                at: 0,
                value: classes[3].clone(),
            }],
        )],
        undeclared: vec![DataState {
            name: None,
            origin: None,
            rva: 0x3008,
            hex: "01".to_owned(),
            pointers: Vec::new(),
        }],
    };
    first.fault = Some(Fault {
        code: 0xc000_0005,
        during: "call".to_owned(),
        access: Some("read".to_owned()),
        address: Some(PointerClass::Arena { offset: 0x48_0000 }),
    });
    first.limits = vec!["native_fault".to_owned()];
    let returns = [
        ReturnValue::None {},
        ReturnValue::Void {},
        ReturnValue::Pointer {
            value: classes[3].clone(),
            cstr: Some("312e332e3100".to_owned()),
        },
        ReturnValue::Record {
            hex: "0100000002000000".to_owned(),
        },
    ];
    let mut cases = vec![recorded("f", "c0", first)];
    for (index, ret) in returns.into_iter().enumerate() {
        cases.push(recorded("f", &format!("c{}", index + 1), result(ret)));
    }
    cases.push(CaseRecord {
        export: "g".to_owned(),
        case: "u0".to_owned(),
        status: CaseStatus::Unavailable,
        reason: Some("callback_shape".to_owned()),
        result: None,
    });
    let mut full = record(OracleMode::Candidate, cases);
    full.candidate = Some(CandidateSource {
        dll_sha256: SHA_C.to_owned(),
        exports: vec!["f".to_owned()],
        cases: Some(vec!["f/c0".to_owned()]),
        patched: vec![Patch {
            rva: 0x3000,
            hex: "01".to_owned(),
        }],
    });
    full.selection = Some(Selection {
        exports: vec!["f".to_owned()],
        cases: Some(vec!["f/c0".to_owned()]),
    });
    full.imports.push(ImportRecord {
        image: "candidate".to_owned(),
        dll: "VCRUNTIME140.dll".to_owned(),
        symbol: "memcpy".to_owned(),
        disposition: Disposition::Forward,
        module: Some("vcruntime140.dll".to_owned()),
        location: Some("python".to_owned()),
    });
    full.imports.push(ImportRecord {
        image: "candidate".to_owned(),
        dll: "api-ms-win-crt-string-l1-1-0.dll".to_owned(),
        symbol: "isdigit".to_owned(),
        disposition: Disposition::Log,
        module: None,
        location: None,
    });
    full.runtime.push(RuntimeModule {
        module: "vcruntime140.dll".to_owned(),
        location: "python".to_owned(),
        sha256: SHA_B.to_owned(),
    });
    if let Some(baseline) = &mut full.baseline {
        for origin in [
            DataOrigin::Literal,
            DataOrigin::Compiler,
            DataOrigin::Crt,
            DataOrigin::Linker,
        ] {
            baseline.objects.push(DataState {
                origin: Some(origin),
                ..object("o", 0x4000, "00", Vec::new())
            });
        }
    }
    for status in [
        ExportStatus::NoOracle,
        ExportStatus::NoPlan,
        ExportStatus::NotSelected,
    ] {
        full.exports.push(ExportEntry {
            name: format!("{status:?}"),
            oracle: status != ExportStatus::NoOracle,
            planned_cases: 0,
            status,
        });
    }
    full.unavailable = Some("arena".to_owned());
    full.restarts = vec!["f/c9".to_owned()];
    full.summary
        .unavailable
        .insert("callback_shape".to_owned(), 1);
    full.summary.unvalidated.push("g".to_owned());
    full
}

#[test]
fn record_round_trips_and_reader_checks_the_envelope() {
    let full = full_record();
    let bytes = full.to_bytes();
    assert_eq!(OracleRecord::from_slice(&bytes).unwrap(), full);
    assert_eq!(full.to_bytes(), bytes, "serialization is deterministic");
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    value["format"] = json!("aletheia.truth");
    assert!(OracleRecord::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    value["format"] = json!(ORACLE_FORMAT);
    // Version 1 records (no freeze, selection, or VCRUNTIME140 fields) are
    // refused, as is any other version.
    assert_eq!(ORACLE_VERSION, 2);
    value["version"] = json!(1);
    assert!(OracleRecord::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    value["version"] = json!(3);
    assert!(OracleRecord::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    // Integers span i64::MIN to u64::MAX and nothing beyond.
    for (text, ok) in [
        ("-9223372036854775808", true),
        ("18446744073709551615", true),
        ("18446744073709551616", false),
    ] {
        let parsed: Result<Int, _> = serde_json::from_str(text);
        assert_eq!(parsed.is_ok(), ok, "{text}");
        if let Ok(parsed) = parsed {
            assert_eq!(serde_json::to_string(&parsed).unwrap(), text);
        }
    }
}

// A validator for exactly the keywords oracle.schema.json uses; any other
// keyword fails the test, so the schema cannot rely on an unchecked one.
struct Validator<'a> {
    root: &'a Value,
    seen_properties: BTreeSet<String>,
}

const KEYWORDS: &[&str] = &[
    "$schema",
    "title",
    "description",
    "$defs",
    "pattern",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "$ref",
    "enum",
    "const",
    "oneOf",
    "minimum",
    "maximum",
    "maxItems",
    "maxLength",
];

/// The schema's `pattern`s, each checked by its own matcher: a pattern not
/// listed here fails the test, so no pattern goes unchecked.
fn pattern_matches(pattern: &str, text: &str) -> bool {
    let hex = |text: &str| {
        text.bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let part = |part: &str| {
        let bytes = part.as_bytes();
        (1..=64).contains(&bytes.len())
            && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
            && bytes.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
    };
    match pattern {
        "^[0-9a-f]{64}$" => text.len() == 64 && hex(text),
        "^([0-9a-f]{2})*$" => text.len().is_multiple_of(2) && hex(text),
        "^0x[0-9a-f]{16}$" => text.len() == 18 && text.starts_with("0x") && hex(&text[2..]),
        "^[a-z0-9][a-z0-9_-]{0,63}@[a-z0-9][a-z0-9_-]{0,63}$" => text
            .split_once('@')
            .is_some_and(|(left, right)| part(left) && part(right)),
        other => panic!("pattern {other} has no matcher in this test"),
    }
}

impl Validator<'_> {
    fn check(
        &mut self,
        schema: &Value,
        value: &Value,
        at: &str,
        depth: usize,
    ) -> Result<(), String> {
        assert!(depth < 64, "schema too deep at {at}");
        let schema = schema.as_object().expect("schema object");
        for key in schema.keys() {
            assert!(
                KEYWORDS.contains(&key.as_str()),
                "unchecked keyword {key} at {at}"
            );
        }
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            let name = reference.strip_prefix("#/$defs/").expect("local $ref");
            let target = &self.root["$defs"][name];
            assert!(target.is_object(), "dangling $ref {reference}");
            // 2020-12: the referenced schema and the sibling keywords both
            // apply.
            self.check(target, value, at, depth + 1)?;
        }
        if let Some(pattern) = schema.get("pattern").and_then(Value::as_str)
            && let Some(text) = value.as_str()
            && !pattern_matches(pattern, text)
        {
            return Err(format!("{at}: {text:?} does not match {pattern}"));
        }
        if let Some(max) = schema.get("maxLength").and_then(Value::as_u64)
            && let Some(text) = value.as_str()
            && text.chars().count() as u64 > max
        {
            return Err(format!("{at}: longer than {max}"));
        }
        if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
            let matching = options
                .iter()
                .filter(|option| {
                    let mut probe = Validator {
                        root: self.root,
                        seen_properties: BTreeSet::new(),
                    };
                    probe.check(option, value, at, depth + 1).is_ok()
                })
                .count();
            if matching != 1 {
                return Err(format!("{at}: {matching} oneOf branches match"));
            }
            for option in options {
                let _ = self.check(option, value, at, depth + 1);
            }
            return Ok(());
        }
        if let Some(expected) = schema.get("const")
            && expected != value
        {
            return Err(format!("{at}: not {expected}"));
        }
        if let Some(options) = schema.get("enum").and_then(Value::as_array)
            && !options.contains(value)
        {
            return Err(format!("{at}: {value} not in enum"));
        }
        if let Some(kind) = schema.get("type").and_then(Value::as_str) {
            let ok = match kind {
                "object" => value.is_object(),
                "array" => value.is_array(),
                "string" => value.is_string(),
                "integer" => value.is_i64() || value.is_u64(),
                "boolean" => value.is_boolean(),
                "null" => value.is_null(),
                other => panic!("type {other}"),
            };
            if !ok {
                return Err(format!("{at}: not {kind}"));
            }
        }
        if let Some(minimum) = schema.get("minimum").and_then(Value::as_i64) {
            let below = value.as_i64().is_some_and(|number| number < minimum);
            if below {
                return Err(format!("{at}: below {minimum}"));
            }
        }
        if let Some(maximum) = schema.get("maximum").and_then(Value::as_u64)
            && value.as_u64().is_some_and(|number| number > maximum)
        {
            return Err(format!("{at}: above {maximum}"));
        }
        if let Some(items) = schema.get("items") {
            let array = value.as_array().unwrap();
            if let Some(max) = schema.get("maxItems").and_then(Value::as_u64)
                && array.len() as u64 > max
            {
                return Err(format!("{at}: more than {max} items"));
            }
            for (index, item) in array.iter().enumerate() {
                self.check(items, item, &format!("{at}/{index}"), depth + 1)?;
            }
        }
        // Object keywords apply only where the schema states them (a bare
        // `$ref` with siblings leaves them to the referenced schema).
        let object_rules = ["properties", "additionalProperties", "required"]
            .iter()
            .any(|key| schema.contains_key(*key));
        if let Some(map) = value.as_object().filter(|_| object_rules) {
            let properties = schema.get("properties").and_then(Value::as_object);
            if let Some(required) = schema.get("required").and_then(Value::as_array) {
                for key in required {
                    let key = key.as_str().unwrap();
                    if !map.contains_key(key) {
                        return Err(format!("{at}: missing {key}"));
                    }
                }
            }
            for (key, item) in map {
                match properties.and_then(|properties| properties.get(key)) {
                    Some(property) => {
                        self.seen_properties.insert(format!("{at}.{key}"));
                        self.check(property, item, &format!("{at}/{key}"), depth + 1)?;
                    }
                    None => match schema.get("additionalProperties") {
                        Some(Value::Bool(false)) | None if properties.is_some() => {
                            return Err(format!("{at}: unknown property {key}"));
                        }
                        Some(extra @ Value::Object(_)) => {
                            self.check(extra, item, &format!("{at}/{key}"), depth + 1)?;
                        }
                        _ => return Err(format!("{at}: unknown property {key}")),
                    },
                }
            }
        }
        Ok(())
    }
}

fn schema() -> Value {
    serde_json::from_slice(
        &fs::read(repo_root().join("test-corpus/schemas/oracle.schema.json")).unwrap(),
    )
    .unwrap()
}

fn validate(schema: &Value, value: &Value) -> Result<BTreeSet<String>, String> {
    let mut validator = Validator {
        root: schema,
        seen_properties: BTreeSet::new(),
    };
    validator.check(schema, value, "", 0)?;
    Ok(validator.seen_properties)
}

/// Every `properties` key the schema declares, by `$defs` name.
fn declared_properties(schema: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut add = |owner: &str, properties: &Map<String, Value>| {
        for key in properties.keys() {
            names.insert(format!("{owner}.{key}"));
        }
    };
    add("", schema["properties"].as_object().unwrap());
    for (name, definition) in schema["$defs"].as_object().unwrap() {
        if let Some(properties) = definition.get("properties").and_then(Value::as_object) {
            add(name, properties);
        }
        for option in definition
            .get("oneOf")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(properties) = option.get("properties").and_then(Value::as_object) {
                add(name, properties);
            }
        }
    }
    names
}

#[test]
fn schema_matches_the_record_reader() {
    let schema = schema();
    let full = full_record();
    let value: Value = serde_json::to_value(&full).unwrap();
    validate(&schema, &value).unwrap();
    // Every property the schema declares is used by the full record: each
    // property's last key component appears somewhere in the document.
    let text = serde_json::to_string(&value).unwrap();
    for name in declared_properties(&schema) {
        let key = name.rsplit('.').next().unwrap();
        assert!(
            text.contains(&format!("\"{key}\":")),
            "schema property {name} unused"
        );
    }
    // Both refuse an unknown field at every object of the document, and
    // both refuse the removal of a property exactly when the schema
    // requires it, for the record and its nested objects.
    let mut pointers = Vec::new();
    collect_objects(&value, String::new(), &mut pointers);
    assert!(pointers.len() > 40);
    for pointer in &pointers {
        let mut extra = value.clone();
        extra
            .pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unexpected_field".to_owned(), json!(1));
        assert!(
            validate(&schema, &extra).is_err(),
            "schema accepted an unknown field at {pointer}"
        );
        assert!(
            OracleRecord::from_slice(&serde_json::to_vec(&extra).unwrap()).is_err(),
            "reader accepted an unknown field at {pointer}"
        );
        let keys: Vec<String> = value
            .pointer(pointer)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for key in keys {
            let mut removed = value.clone();
            removed
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(&key);
            let schema_ok = validate(&schema, &removed).is_ok();
            let reader_ok =
                OracleRecord::from_slice(&serde_json::to_vec(&removed).unwrap()).is_ok();
            assert_eq!(
                schema_ok, reader_ok,
                "removing {pointer}/{key}: schema {schema_ok}, reader {reader_ok}"
            );
        }
    }
    // Enum and pattern-free value checks agree too.
    for (pointer, bad) in [
        ("/mode", json!("other")),
        ("/cases/0/status", json!("maybe")),
        ("/imports/0/disposition", json!("patch")),
        ("/cases/0/result/return/kind", json!("float")),
        ("/arena/guard_fill", json!(256)),
    ] {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = bad.clone();
        assert!(
            validate(&schema, &changed).is_err(),
            "schema accepted {pointer} = {bad}"
        );
        assert!(
            OracleRecord::from_slice(&serde_json::to_vec(&changed).unwrap()).is_err(),
            "reader accepted {pointer} = {bad}"
        );
    }
}

#[test]
fn schema_and_reader_agree_on_patterns_enums_and_bounds() {
    let schema = schema();
    let value: Value = serde_json::to_value(full_record()).unwrap();
    let both = |changed: &Value| {
        (
            validate(&schema, changed).is_ok(),
            OracleRecord::from_slice(&serde_json::to_vec(changed).unwrap()).is_ok(),
        )
    };
    assert_eq!(both(&value), (true, true));
    let run = |hex: String| json!({"offset": 64, "hex": hex});
    let many = |count: usize, item: Value| Value::Array(vec![item; count]);
    let event = value["cases"][0]["result"]["events"]["listed"][1].clone();
    let refused = [
        ("/variant", json!("Ord@x")),
        ("/sources/dll_sha256", json!("abc")),
        ("/sources/freeze_sha256", json!("abc")),
        ("/sources/selection_sha256", json!("abc")),
        ("/sources/selection_sha256", json!(1)),
        ("/vcruntime/module", json!("ucrtbase.dll")),
        ("/vcruntime/location", json!("temp")),
        ("/vcruntime/sha256", json!("00")),
        ("/harness/probe_sha256", json!(SHA_A.to_uppercase())),
        ("/arena/bases/0", json!("0x1")),
        ("/imports/0/image", json!("other")),
        ("/imports/0/location", json!("elsewhere")),
        ("/runtime/0/location", json!("temp")),
        ("/baseline/objects/0/hex", json!("0")),
        ("/cases/0/result/memory/digest", json!("00")),
        ("/cases/0/result/memory/runs/0/hex", json!("0")),
        ("/cases/0/result/memory/runs/0/hex", json!("AB")),
        (
            "/cases/0/result/memory/runs/0/hex",
            json!("00".repeat(4097)),
        ),
        (
            "/cases/0/result/memory/runs",
            many(65, run("00".to_owned())),
        ),
        ("/cases/0/result/memory/module_words", many(65, json!(0))),
        ("/cases/0/result/events/listed", many(257, event)),
        (
            "/cases/0/result/events/listed/1/args/0/state",
            json!("gone"),
        ),
        ("/cases/0/result/events/listed/2/result/data", json!("zz")),
        ("/cases/0/result/fault/access", json!("execute")),
        ("/cases/3/result/return/cstr", json!("123")),
    ];
    for (pointer, bad) in refused {
        let mut changed = value.clone();
        *changed
            .pointer_mut(pointer)
            .unwrap_or_else(|| panic!("{pointer}")) = bad.clone();
        let shown: String = bad.to_string().chars().take(80).collect();
        assert_eq!(both(&changed), (false, false), "{pointer} = {shown}");
    }
    // The bounds only the reader can check: the runs of one diff list at
    // most 4096 bytes in all, and every run and module word lies inside
    // the arena reservation (so no comparison can overflow).
    let reader_only = [
        (
            "/cases/0/result/memory/runs",
            json!([{"offset": 0, "hex": "00".repeat(4096)}, {"offset": 8192, "hex": "00"}]),
        ),
        (
            "/cases/0/result/memory/runs",
            json!([{"offset": u64::MAX, "hex": "0000"}]),
        ),
        (
            "/cases/0/result/memory/runs",
            json!([{"offset": ARENA_LAYOUT.reserve, "hex": "00"}]),
        ),
        ("/cases/0/result/memory/module_words", json!([u64::MAX - 3])),
    ];
    for (pointer, bad) in reader_only {
        let mut changed = value.clone();
        *changed.pointer_mut(pointer).unwrap() = bad.clone();
        let shown: String = bad.to_string().chars().take(80).collect();
        assert_eq!(both(&changed), (true, false), "{pointer} = {shown}");
    }
    // At the bounds, both accept.
    let mut edge = value.clone();
    *edge.pointer_mut("/cases/0/result/memory/runs").unwrap() = json!([
        {"offset": ARENA_LAYOUT.reserve - 4096, "hex": "00".repeat(4096)}
    ]);
    *edge
        .pointer_mut("/cases/0/result/memory/module_words")
        .unwrap() = many(64, json!(ARENA_LAYOUT.reserve - 8));
    assert_eq!(both(&edge), (true, true));
}

#[test]
fn malformed_records_compare_as_unavailable_without_panicking() {
    let mut changed = result(ReturnValue::Void {});
    changed.memory = MemoryDiff {
        changed: true,
        digest: SHA_A.to_owned(),
        runs: vec![ByteRun {
            offset: 0x40,
            hex: "01".to_owned(),
        }],
        truncated: false,
        module_words: vec![0x40],
        masked_digest: None,
    };
    let native = single(changed.clone());
    let mut hostile = changed;
    hostile.memory.digest = SHA_B.to_owned();
    hostile.memory.runs = vec![ByteRun {
        offset: u64::MAX,
        hex: "0000".to_owned(),
    }];
    hostile.memory.module_words = vec![u64::MAX];
    let candidate = OracleRecord {
        mode: OracleMode::Candidate,
        ..single(hostile.clone())
    };
    assert!(candidate.check().is_err());
    for mode in [CompareMode::SameModule, CompareMode::CrossVariant] {
        assert_eq!(
            score(&native, &candidate, mode)[0].outcome,
            Outcome::Unavailable {
                reason: "candidate:invalid_record".to_owned()
            }
        );
        assert_eq!(
            score(&candidate, &native, mode)[0].outcome,
            Outcome::Unavailable {
                reason: "invalid_record".to_owned()
            }
        );
    }
    // One run far over the byte bound: refused before any per-byte work.
    hostile.memory.runs = vec![ByteRun {
        offset: 0,
        hex: "00".repeat(64 * 1024),
    }];
    hostile.memory.module_words.clear();
    let candidate = single(hostile);
    assert_eq!(
        outcome_of(&native, &candidate),
        Outcome::Unavailable {
            reason: "candidate:invalid_record".to_owned()
        }
    );
}

fn collect_objects(value: &Value, at: String, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            // Maps keyed by data (the summary's reason counts) are not
            // records with fixed fields.
            if !at.ends_with("/summary/unavailable") {
                out.push(at.clone());
            }
            for (key, item) in map {
                collect_objects(item, format!("{at}/{key}"), out);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                collect_objects(item, format!("{at}/{index}"), out);
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------------------
// Comparator: the negative oracle tests of the frozen README section 4
// ---------------------------------------------------------------------------

#[test]
fn equal_records_validate() {
    let native = full_record();
    let mut native = OracleRecord {
        unavailable: None,
        mode: OracleMode::Native,
        candidate: None,
        ..native
    };
    native.cases[0].result.as_mut().unwrap().limits.clear();
    native.cases[0].result.as_mut().unwrap().fault = None;
    // Unmatched never compares equal, even with itself.
    let events = &mut native.cases[0].result.as_mut().unwrap().events;
    events.listed[0].args.pop();
    *events = self::events(events.listed.clone());
    let outcomes = score(&native, &native.clone(), CompareMode::SameModule);
    let counts = tally(&outcomes);
    assert_eq!(counts.get("validated"), Some(&5), "{counts:?}");
    assert_eq!(
        counts.get("unavailable:callback_shape"),
        Some(&1),
        "{counts:?}"
    );
    assert!(!class_eq(
        &PointerClass::Unmatched {},
        &PointerClass::Unmatched {},
        CompareMode::SameModule
    ));
}

#[test]
fn wrong_memory_diverges_with_the_offset() {
    let mut expected = result(ReturnValue::Int { value: Int(3) });
    expected.memory = MemoryDiff {
        changed: true,
        digest: SHA_A.to_owned(),
        runs: vec![ByteRun {
            offset: 0x80,
            hex: "6869".to_owned(),
        }],
        truncated: false,
        module_words: Vec::new(),
        masked_digest: None,
    };
    let native = single(expected.clone());
    // The out-buffer gets one more byte, then the guard gap gets one.
    for (offset, hex) in [(0x80, "686921"), (0x7f, "a56869")] {
        let mut found = expected.clone();
        found.memory.digest = SHA_B.to_owned();
        found.memory.runs = vec![ByteRun {
            offset,
            hex: hex.to_owned(),
        }];
        let detail = diverges(&outcome_of(&native, &single(found)), Field::Memory);
        let expected_offset = if offset == 0x80 { 0x82 } else { 0x7f };
        assert_eq!(detail, format!("arena offset {expected_offset:#x}"));
    }
    // An untouched case that suddenly writes is also a memory divergence.
    let mut found = expected.clone();
    found.memory = result(ReturnValue::Void {}).memory;
    diverges(&outcome_of(&native, &single(found)), Field::Memory);
}

/// WP8 round 5, review M1: the module words are compared in every mode.
/// A candidate whose arena bytes and digest equal the native's but that
/// stored no image address where the native did (a raw preferred-base
/// value, which no module's address ever is) diverges on memory at that
/// word; the same words validate.
#[test]
fn module_words_are_compared_in_every_mode() {
    let mut expected = result(ReturnValue::Void {});
    expected.memory = MemoryDiff {
        changed: true,
        digest: SHA_A.to_owned(),
        runs: vec![ByteRun {
            offset: 0x40,
            hex: "a030008001".to_owned(),
        }],
        truncated: false,
        module_words: vec![0x40],
        masked_digest: Some(SHA_C.to_owned()),
    };
    let native = single(expected.clone());
    assert_eq!(
        outcome_of(&native, &single(expected.clone())),
        Outcome::Validated
    );
    for words in [Vec::new(), vec![0x48], vec![0x40, 0x48]] {
        let mut found = expected.clone();
        found.memory.module_words = words.clone();
        if words.is_empty() {
            found.memory.masked_digest = None;
        }
        let detail = diverges(&outcome_of(&native, &single(found.clone())), Field::Memory);
        let first = if words == [0x40, 0x48] { 0x48 } else { 0x40 };
        assert_eq!(
            detail,
            format!("image address at arena offset {first:#x}"),
            "{words:?}"
        );
        // The cross-variant control compares them too.
        let mut cross = native.clone();
        cross.variant = "ord_inih@msvc-od-ord".to_owned();
        cross.sources = frozen_sources(freeze(), "ord_inih@msvc-od-ord");
        let mut other = single(found);
        other.variant = "ord_inih@msvc-o2-ord".to_owned();
        other.sources = frozen_sources(freeze(), "ord_inih@msvc-o2-ord");
        assert!(
            matches!(
                score(&cross, &other, CompareMode::CrossVariant)[0].outcome,
                Outcome::Diverge {
                    field: Field::Memory,
                    ..
                }
            ),
            "{words:?}"
        );
    }
}

fn compare_call(left: u64, right: u64) -> Event {
    callback(
        "cmp",
        vec![
            with_data(ptr(PointerClass::Arena { offset: left }), "01000000"),
            with_data(ptr(PointerClass::Arena { offset: right }), "02000000"),
        ],
        Some(int(-1)),
    )
}

#[test]
fn wrong_callback_order_or_count_or_argument_diverges_on_events() {
    let mut expected = result(ReturnValue::Void {});
    expected.events = events(vec![
        compare_call(0, 4),
        compare_call(4, 8),
        compare_call(0, 8),
    ]);
    let native = single(expected.clone());
    // Another order with the same result.
    let mut found = expected.clone();
    found.events = events(vec![
        compare_call(4, 8),
        compare_call(0, 4),
        compare_call(0, 8),
    ]);
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::Events),
        "event 0"
    );
    // One extra call.
    let mut found = expected.clone();
    let mut listed = expected.events.listed.clone();
    listed.push(compare_call(0, 4));
    found.events = events(listed);
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::Events),
        "event 3"
    );
    // The same calls, one with a different element pointer.
    let mut found = expected.clone();
    found.events = events(vec![
        compare_call(0, 4),
        compare_call(4, 12),
        compare_call(0, 8),
    ]);
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::Events),
        "event 1"
    );
}

#[test]
fn mismatched_module_state_diverges_on_module_data() {
    let mut expected = result(ReturnValue::Int { value: Int(7) });
    expected.module_data.changed = vec![object("seed", 0x3000, "0100000000000000", Vec::new())];
    let native = single(expected.clone());
    // A seed update that differs by one.
    let mut found = expected.clone();
    found.module_data.changed = vec![object("seed", 0x3000, "0200000000000000", Vec::new())];
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::ModuleData),
        "declared object seed"
    );
    // A write to an undeclared .data byte.
    let mut found = expected.clone();
    found.module_data.undeclared = vec![DataState {
        name: None,
        origin: None,
        rva: 0x3008,
        hex: "0100".to_owned(),
        pointers: Vec::new(),
    }];
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::ModuleData),
        "undeclared write at rva 0x3008"
    );
    // A declared pointer that names another module address.
    let pointer = |rva| {
        vec![PointerField {
            at: 0,
            value: PointerClass::Module {
                rva,
                object: Some("init".to_owned()),
                object_offset: Some(rva - 0x3010),
            },
        }]
    };
    let mut expected = result(ReturnValue::Void {});
    expected.module_data.changed = vec![object("x", 0x3018, "0000000000000000", pointer(0x3014))];
    let mut found = expected.clone();
    found.module_data.changed = vec![object("x", 0x3018, "0000000000000000", pointer(0x3018))];
    diverges(
        &outcome_of(&single(expected), &single(found)),
        Field::ModuleData,
    );
}

#[test]
fn wrong_baseline_arena_or_runtime_is_unavailable_for_every_case() {
    let native = record(
        OracleMode::Native,
        vec![
            recorded("f", "c0", result(ReturnValue::Void {})),
            recorded("f", "c1", result(ReturnValue::Void {})),
        ],
    );
    let unavailable = |candidate: &OracleRecord| -> BTreeSet<String> {
        score(&native, candidate, CompareMode::SameModule)
            .into_iter()
            .map(|item| match item.outcome {
                Outcome::Unavailable { reason } => reason,
                other => panic!("{other:?}"),
            })
            .collect()
    };
    let mut patched = native.clone();
    patched.baseline.as_mut().unwrap().sha256 = SHA_B.to_owned();
    patched.baseline_matches_image = Some(false);
    assert_eq!(
        unavailable(&patched),
        BTreeSet::from(["baseline".to_owned()])
    );
    let mut other_base = native.clone();
    other_base.arena.base_index = Some(1);
    assert_eq!(
        unavailable(&other_base),
        BTreeSet::from(["arena".to_owned()])
    );
    let mut other_runtime = native.clone();
    other_runtime.runtime[0].sha256 = SHA_A.to_owned();
    assert_eq!(
        unavailable(&other_runtime),
        BTreeSet::from(["runtime".to_owned()])
    );
    let mut no_arena = native.clone();
    no_arena.unavailable = Some("arena".to_owned());
    no_arena.arena.base_index = None;
    assert_eq!(unavailable(&no_arena), BTreeSet::from(["arena".to_owned()]));
}

#[test]
fn wrong_import_event_diverges_on_events() {
    let mut expected = result(ReturnValue::Pointer {
        value: PointerClass::Heap {
            alloc: 0,
            offset: 0,
        },
        cstr: None,
    });
    let malloc = |size: i128| {
        import(
            "malloc",
            vec![int(size)],
            Some(ptr(PointerClass::Heap {
                alloc: 0,
                offset: 0,
            })),
        )
    };
    expected.events = events(vec![malloc(6)]);
    let mut found = expected.clone();
    found.events = events(vec![malloc(5)]);
    assert_eq!(
        diverges(
            &outcome_of(&single(expected), &single(found)),
            Field::Events
        ),
        "event 0"
    );
}

fn handler(section: PointerClass, name: PointerClass, value: PointerClass, text: &str) -> Event {
    callback(
        "handler",
        vec![
            ptr(PointerClass::Arena { offset: 64 }),
            with_data(ptr(section), "00"),
            with_data(ptr(name), "6b00"),
            with_data(ptr(value), text),
        ],
        Some(int(1)),
    )
}

#[test]
fn stack_extent_and_alias_differences_diverge_on_events() {
    let reader = callback(
        "reader",
        vec![ptr(stack(0, 0)), int(200), ptr(PointerClass::Null {})],
        Some(ptr(stack(0, 0))),
    );
    let mut expected = result(ReturnValue::Int { value: Int(0) });
    expected.events = events(vec![
        reader.clone(),
        handler(stack(1, 0), stack(0, 0), stack(0, 4), "7600"),
    ]);
    let native = single(expected.clone());
    // A different string in the same buffer at the same offset.
    let mut found = expected.clone();
    found.events = events(vec![
        reader.clone(),
        handler(stack(1, 0), stack(0, 0), stack(0, 4), "7700"),
    ]);
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::Events),
        "event 1"
    );
    // The same strings, but the value from a second buffer.
    let mut found = expected.clone();
    found.events = events(vec![
        reader,
        handler(stack(1, 0), stack(0, 0), stack(2, 0), "7600"),
    ]);
    assert_eq!(
        diverges(&outcome_of(&native, &single(found)), Field::Events),
        "event 1"
    );
    // A frame laid out differently but with the same buffers and offsets
    // is equal: placement is never compared.
    assert_eq!(outcome_of(&native, &single(expected)), Outcome::Validated);
}

#[test]
fn faults_fp_returns_and_missing_cases() {
    let expected = result(ReturnValue::Int { value: Int(1) });
    let native = single(expected.clone());
    let mut found = expected.clone();
    found.ret = ReturnValue::None {};
    found.fault = Some(Fault {
        code: 0xc000_0005,
        during: "call".to_owned(),
        access: Some("read".to_owned()),
        address: Some(PointerClass::Arena { offset: 0x48_0000 }),
    });
    let detail = diverges(&outcome_of(&native, &single(found)), Field::Fault);
    assert!(detail.contains("0xc0000005"), "{detail}");
    let mut found = expected.clone();
    found.fp.mxcsr_after = 0x9f80;
    diverges(&outcome_of(&native, &single(found)), Field::Fp);
    let mut found = expected.clone();
    found.ret = ReturnValue::Int { value: Int(2) };
    diverges(&outcome_of(&native, &single(found)), Field::Return);
    // Unmatched on both sides is never equal.
    let unmatched = result(ReturnValue::Pointer {
        value: PointerClass::Unmatched {},
        cstr: None,
    });
    diverges(
        &outcome_of(&single(unmatched.clone()), &single(unmatched)),
        Field::Return,
    );
    // A case the candidate did not run, a candidate timeout, and a child
    // that died in the case.
    let other = record(OracleMode::Candidate, vec![recorded("f", "c9", expected)]);
    assert_eq!(outcome_of(&native, &other), Outcome::NotRun);
    for (reason, outcome) in [
        ("timeout", Outcome::Timeout),
        (
            "child_exit",
            Outcome::Diverge {
                field: Field::Fault,
                detail: "the candidate child exited during the case".to_owned(),
            },
        ),
    ] {
        let dead = record(
            OracleMode::Candidate,
            vec![CaseRecord {
                export: "f".to_owned(),
                case: "c0".to_owned(),
                status: CaseStatus::Unavailable,
                reason: Some(reason.to_owned()),
                result: None,
            }],
        );
        assert_eq!(outcome_of(&native, &dead), outcome);
    }
    // A native case without evidence stays unavailable.
    let mut native = native;
    native.cases[0].status = CaseStatus::Unavailable;
    native.cases[0].reason = Some("unmatched_pointer".to_owned());
    assert_eq!(
        outcome_of(&native, &native.clone()),
        Outcome::Unavailable {
            reason: "unmatched_pointer".to_owned()
        }
    );
}

#[test]
fn cross_variant_mode_compares_module_pointers_by_object() {
    let module = |rva, object: Option<&str>| PointerClass::Module {
        rva,
        object: object.map(str::to_owned),
        object_offset: object.map(|_| 4),
    };
    assert!(class_eq(
        &module(0x3014, Some("init")),
        &module(0x2014, Some("init")),
        CompareMode::CrossVariant
    ));
    assert!(!class_eq(
        &module(0x3014, Some("init")),
        &module(0x2014, Some("init")),
        CompareMode::SameModule
    ));
    assert!(!class_eq(
        &module(0x3014, None),
        &module(0x2014, None),
        CompareMode::CrossVariant
    ));
    let version = |rva, cstr: &str| {
        result(ReturnValue::Pointer {
            value: module(rva, None),
            cstr: Some(cstr.to_owned()),
        })
    };
    let mut native = single(version(0x4000, "312e3300"));
    native.variant = "ord_inih@msvc-od-ord".to_owned();
    native.sources = frozen_sources(freeze(), "ord_inih@msvc-od-ord");
    let same = single(version(0x5000, "312e3300"));
    let other = single(version(0x5000, "312e3400"));
    assert_eq!(
        score(&native, &same, CompareMode::CrossVariant)[0].outcome,
        Outcome::Validated
    );
    assert!(matches!(
        score(&native, &other, CompareMode::CrossVariant)[0].outcome,
        Outcome::Diverge {
            field: Field::Return,
            ..
        }
    ));
    // Different variants never compare in the scoring mode: their frozen
    // DLLs differ, so no case is compared.
    assert_eq!(
        score(&native, &same, CompareMode::SameModule)[0].outcome,
        Outcome::Unavailable {
            reason: "mismatched_inputs:dll_sha256".to_owned()
        }
    );
}

// ---------------------------------------------------------------------------
// Comparator: both records must come from the same frozen inputs, harness,
// and VCRUNTIME140.dll (WP6 review should-fix; Codex decisions D1 and
// "before meaningful scoring", bus #556)
// ---------------------------------------------------------------------------

/// A vendored variant with a `selection.json`.
const WITH_SELECTION: &str = "ord_inih@msvc-o2-ord";
/// A gap variant without one.
const WITHOUT_SELECTION: &str = "ord_gap_calls@msvc-o2-ord";

fn accepted_freeze() -> FreezeRecord {
    FreezeRecord::load(repo_root().join(RECORD_PATH)).unwrap()
}

/// The sources the runner writes for `variant` of `freeze`.
fn frozen_sources(freeze: &FreezeRecord, variant: &str) -> RecordSources {
    let frozen = freeze
        .variants
        .iter()
        .find(|frozen| frozen.variant.to_string() == variant)
        .unwrap();
    RecordSources {
        freeze_sha256: sha256_hex(&freeze.to_bytes()),
        manifest_sha256: freeze.manifest_sha256.clone(),
        toolchain_id: freeze.toolchain_id.clone(),
        dll_sha256: frozen.dll_sha256.clone(),
        truth_sha256: frozen.truth.sha256.clone(),
        inputs_sha256: frozen.inputs_sha256.clone(),
        selection_sha256: frozen.selection_sha256.clone(),
    }
}

/// A native and a candidate record of `variant` made from the freeze
/// record's inputs. The native record has four cases: two the candidate
/// matches, one the candidate did not run, and one without native evidence.
fn frozen_pair(freeze: &FreezeRecord, variant: &str) -> (OracleRecord, OracleRecord) {
    let mut native = record(
        OracleMode::Native,
        vec![
            recorded("f", "c0", result(ReturnValue::Void {})),
            recorded("f", "c1", result(ReturnValue::Int { value: Int(7) })),
            recorded("g", "c0", result(ReturnValue::Void {})),
            CaseRecord {
                export: "h".to_owned(),
                case: "u0".to_owned(),
                status: CaseStatus::Unavailable,
                reason: Some("callback_shape".to_owned()),
                result: None,
            },
        ],
    );
    native.variant = variant.to_owned();
    native.sources = frozen_sources(freeze, variant);
    let mut candidate = native.clone();
    candidate.mode = OracleMode::Candidate;
    candidate.cases.remove(2);
    (native, candidate)
}

/// The outcomes of a [`frozen_pair`] whose inputs match.
fn normal_outcomes() -> Vec<Outcome> {
    vec![
        Outcome::Validated,
        Outcome::Validated,
        Outcome::NotRun,
        Outcome::Unavailable {
            reason: "callback_shape".to_owned(),
        },
    ]
}

fn plain(outcomes: Vec<aletheia_corpus::oracle::compare::CaseOutcome>) -> Vec<Outcome> {
    outcomes.into_iter().map(|item| item.outcome).collect()
}

/// Every native case, also the one the candidate did not run and the one
/// without native evidence, is `unavailable{reason}`: none is compared and
/// none is dropped.
fn assert_every_case_unavailable(
    native: &OracleRecord,
    outcomes: Vec<aletheia_corpus::oracle::compare::CaseOutcome>,
    reason: &str,
) {
    assert_eq!(outcomes.len(), native.cases.len(), "a case was dropped");
    for (item, case) in outcomes.iter().zip(&native.cases) {
        assert_eq!((&item.export, &item.case), (&case.export, &case.case));
        assert_eq!(
            item.outcome,
            Outcome::Unavailable {
                reason: reason.to_owned()
            },
            "{}/{}",
            item.export,
            item.case
        );
    }
}

/// One `sources` field: when the candidate alone differs, every case is
/// `unavailable{mismatched_inputs:<field>}`; when both records differ alike
/// from the freeze record (they agree with each other), [`compare_frozen`],
/// the only public comparison, still gives the same reason for every case.
fn check_input_field(
    variant: &str,
    field: InputField,
    name: &str,
    set: impl Fn(&mut RecordSources),
) {
    let freeze = accepted_freeze();
    let (native, candidate) = frozen_pair(&freeze, variant);
    let reason = format!("mismatched_inputs:{name}");
    assert_eq!(field.as_str(), name);
    assert_eq!(InputMismatch::Inputs(field).reason(), reason);
    let mut other = candidate.clone();
    set(&mut other.sources);
    assert_ne!(other.sources, candidate.sources, "{name}: no change");
    assert!(other.check().is_ok(), "{name}: the changed record is valid");
    assert_eq!(
        input_mismatch(&native, &other, CompareMode::SameModule, None),
        Some(InputMismatch::Inputs(field))
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &other, CompareMode::SameModule, &freeze),
        &reason,
    );
    // The other way round (the stored native record is the stale one).
    let mut stale = native.clone();
    set(&mut stale.sources);
    assert_every_case_unavailable(
        &stale,
        score(&stale, &candidate, CompareMode::SameModule),
        &reason,
    );
    // Both stale alike: they agree with each other, not with the freeze.
    let mut both = candidate.clone();
    set(&mut both.sources);
    assert_eq!(
        input_mismatch(&stale, &both, CompareMode::SameModule, None),
        None
    );
    assert_eq!(
        input_mismatch(&stale, &both, CompareMode::SameModule, Some(&freeze)),
        Some(InputMismatch::Inputs(field))
    );
    assert_every_case_unavailable(
        &stale,
        compare_frozen(&stale, &both, CompareMode::SameModule, &freeze),
        &reason,
    );
}

#[test]
fn mismatched_freeze_sha256_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::FreezeSha256,
        "freeze_sha256",
        |sources| sources.freeze_sha256 = SHA_A.to_owned(),
    );
}

#[test]
fn mismatched_manifest_sha256_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::ManifestSha256,
        "manifest_sha256",
        |sources| sources.manifest_sha256 = SHA_A.to_owned(),
    );
}

#[test]
fn mismatched_toolchain_id_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::ToolchainId,
        "toolchain_id",
        |sources| sources.toolchain_id = SHA_A.to_owned(),
    );
}

#[test]
fn mismatched_plan_sha256_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::InputsSha256,
        "inputs_sha256",
        |sources| sources.inputs_sha256 = SHA_A.to_owned(),
    );
}

#[test]
fn mismatched_selection_sha256_is_unavailable_for_every_case() {
    // Another selection, no selection where the freeze has one, and a
    // selection where it has none.
    check_input_field(
        WITH_SELECTION,
        InputField::SelectionSha256,
        "selection_sha256",
        |sources| sources.selection_sha256 = Some(SHA_A.to_owned()),
    );
    check_input_field(
        WITH_SELECTION,
        InputField::SelectionSha256,
        "selection_sha256",
        |sources| sources.selection_sha256 = None,
    );
    check_input_field(
        WITHOUT_SELECTION,
        InputField::SelectionSha256,
        "selection_sha256",
        |sources| sources.selection_sha256 = Some(SHA_A.to_owned()),
    );
}

#[test]
fn mismatched_dll_sha256_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::DllSha256,
        "dll_sha256",
        |sources| sources.dll_sha256 = SHA_A.to_owned(),
    );
}

#[test]
fn mismatched_truth_sha256_is_unavailable_for_every_case() {
    check_input_field(
        WITH_SELECTION,
        InputField::TruthSha256,
        "truth_sha256",
        |sources| sources.truth_sha256 = SHA_A.to_owned(),
    );
}

#[test]
fn an_unaccepted_freeze_record_is_unavailable_for_every_case() {
    let mut freeze = accepted_freeze();
    let (native, candidate) = frozen_pair(&freeze, WITH_SELECTION);
    freeze.status = PROPOSED.to_owned();
    assert_eq!(
        InputMismatch::Inputs(InputField::FreezeStatus).reason(),
        "mismatched_inputs:freeze_status"
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &candidate, CompareMode::SameModule, &freeze),
        "mismatched_inputs:freeze_status",
    );
}

#[test]
fn a_variant_outside_the_freeze_record_is_unavailable_for_every_case() {
    let freeze = accepted_freeze();
    let (mut native, mut candidate) = frozen_pair(&freeze, WITH_SELECTION);
    native.variant = "ord_test@msvc-o2-ord".to_owned();
    candidate.variant = native.variant.clone();
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &candidate, CompareMode::SameModule, &freeze),
        "mismatched_inputs:freeze_variant",
    );
}

fn check_harness_field(field: HarnessField, name: &str, set: impl Fn(&mut HarnessRecord)) {
    let freeze = accepted_freeze();
    let (native, mut candidate) = frozen_pair(&freeze, WITH_SELECTION);
    set(&mut candidate.harness);
    let reason = format!("mismatched_harness:{name}");
    assert_eq!(field.as_str(), name);
    assert_eq!(
        input_mismatch(&native, &candidate, CompareMode::SameModule, Some(&freeze)),
        Some(InputMismatch::Harness(field))
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &candidate, CompareMode::SameModule, &freeze),
        &reason,
    );
}

#[test]
fn mismatched_runner_version_is_unavailable_for_every_case() {
    check_harness_field(HarnessField::RunnerVersion, "runner_version", |harness| {
        harness.runner_version += 1;
    });
}

#[test]
fn mismatched_child_protocol_is_unavailable_for_every_case() {
    check_harness_field(HarnessField::Protocol, "protocol", |harness| {
        harness.protocol += 1;
    });
}

#[test]
fn mismatched_child_script_is_unavailable_for_every_case() {
    check_harness_field(HarnessField::ChildSha256, "child_sha256", |harness| {
        harness.child_sha256 = SHA_C.to_owned();
    });
}

#[test]
fn mismatched_or_missing_vcruntime_is_unavailable_for_every_case() {
    let freeze = accepted_freeze();
    let (native, candidate) = frozen_pair(&freeze, WITH_SELECTION);
    let reason = "mismatched_runtime:vcruntime140";
    assert_eq!(InputMismatch::Vcruntime.reason(), reason);
    // Another digest.
    let mut other = candidate.clone();
    other.vcruntime.as_mut().unwrap().sha256 = SHA_A.to_owned();
    assert_every_case_unavailable(
        &native,
        score(&native, &other, CompareMode::SameModule),
        reason,
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &other, CompareMode::SameModule, &freeze),
        reason,
    );
    // No resolution recorded, on either side.
    let mut missing = candidate.clone();
    missing.vcruntime = None;
    assert_every_case_unavailable(
        &native,
        score(&native, &missing, CompareMode::SameModule),
        reason,
    );
    let mut native_missing = native.clone();
    native_missing.vcruntime = None;
    assert_every_case_unavailable(
        &native_missing,
        score(&native_missing, &candidate, CompareMode::SameModule),
        reason,
    );
    // The same file from the other approved location compares: D1 requires
    // matching digests, not a single install path.
    let mut moved = candidate.clone();
    moved.vcruntime.as_mut().unwrap().location = "system32".to_owned();
    assert_eq!(
        plain(compare_frozen(
            &native,
            &moved,
            CompareMode::SameModule,
            &freeze
        )),
        normal_outcomes()
    );
}

/// WP6 review S2: two records stale in the same way agree with each other
/// in every `sources` field, so only the freeze record can refuse them;
/// the scoring entry does, for every case. (That there is no public
/// pairwise-only `compare` is the `compile_fail` doctest on
/// [`compare_frozen`].)
#[test]
fn records_stale_alike_never_score() {
    let freeze = accepted_freeze();
    let (mut native, mut candidate) = frozen_pair(&freeze, WITH_SELECTION);
    for record in [&mut native, &mut candidate] {
        record.sources.freeze_sha256 = SHA_A.to_owned();
        record.sources.inputs_sha256 = SHA_B.to_owned();
        record.sources.dll_sha256 = SHA_C.to_owned();
    }
    assert_eq!(
        input_mismatch(&native, &candidate, CompareMode::SameModule, None),
        None,
        "the two records agree with each other"
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &candidate, CompareMode::SameModule, &freeze),
        "mismatched_inputs:freeze_sha256",
    );
    assert_every_case_unavailable(
        &native,
        score(&native, &candidate, CompareMode::CrossVariant),
        "mismatched_inputs:freeze_sha256",
    );
}

/// WP6 review S3: a record of another format or version, built in memory
/// or parsed with plain serde (not [`OracleRecord::from_slice`]), makes
/// every case `unavailable{mismatched_harness:format_version}`, on either
/// side, also when the stale record fails this version's value checks.
#[test]
fn a_stale_record_format_or_version_is_unavailable_for_every_case() {
    let freeze = accepted_freeze();
    let (native, candidate) = frozen_pair(&freeze, WITH_SELECTION);
    let reason = "mismatched_harness:format_version";
    assert_eq!(HarnessField::FormatVersion.as_str(), "format_version");
    assert_eq!(
        InputMismatch::Harness(HarnessField::FormatVersion).reason(),
        reason
    );
    type Stale = (&'static str, fn(&mut OracleRecord));
    let stale: [Stale; 3] = [
        ("older version", |record| {
            record.version = ORACLE_VERSION - 1
        }),
        ("newer version", |record| {
            record.version = ORACLE_VERSION + 1
        }),
        ("other format", |record| {
            record.format = "aletheia.oracle.old".to_owned()
        }),
    ];
    for (what, set) in stale {
        let mut old_candidate = candidate.clone();
        set(&mut old_candidate);
        assert!(old_candidate.check().is_ok(), "{what}: otherwise valid");
        assert_eq!(
            input_mismatch(&native, &old_candidate, CompareMode::SameModule, None),
            Some(InputMismatch::Harness(HarnessField::FormatVersion)),
            "{what}"
        );
        assert_every_case_unavailable(
            &native,
            compare_frozen(&native, &old_candidate, CompareMode::SameModule, &freeze),
            reason,
        );
        let mut old_native = native.clone();
        set(&mut old_native);
        assert_every_case_unavailable(
            &old_native,
            compare_frozen(&old_native, &candidate, CompareMode::CrossVariant, &freeze),
            reason,
        );
        // Plain serde reads any version; the comparator still refuses it.
        let value = serde_json::to_value(&old_candidate).unwrap();
        let parsed: OracleRecord = serde_json::from_value(value.clone()).unwrap();
        assert!(OracleRecord::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
        assert_every_case_unavailable(
            &native,
            compare_frozen(&native, &parsed, CompareMode::SameModule, &freeze),
            reason,
        );
        // Stale and invalid: the format is reported, not this version's
        // value checks.
        let mut broken = old_candidate.clone();
        broken.harness.child_sha256 = "not a digest".to_owned();
        assert!(broken.check().is_err());
        assert_every_case_unavailable(
            &native,
            compare_frozen(&native, &broken, CompareMode::SameModule, &freeze),
            reason,
        );
    }
}

/// WP6 review L2: two records that both lack the `VCRUNTIME140.dll`
/// resolution never compare; every case is
/// `unavailable{mismatched_runtime:vcruntime140}`.
#[test]
fn vcruntime_missing_on_both_sides_never_compares() {
    let freeze = accepted_freeze();
    let (mut native, mut candidate) = frozen_pair(&freeze, WITH_SELECTION);
    native.vcruntime = None;
    candidate.vcruntime = None;
    assert_eq!(
        input_mismatch(&native, &candidate, CompareMode::SameModule, Some(&freeze)),
        Some(InputMismatch::Vcruntime)
    );
    for mode in [CompareMode::SameModule, CompareMode::CrossVariant] {
        assert_every_case_unavailable(
            &native,
            compare_frozen(&native, &candidate, mode, &freeze),
            "mismatched_runtime:vcruntime140",
        );
    }
}

#[test]
fn matching_frozen_inputs_still_compare_normally() {
    let freeze = accepted_freeze();
    for variant in [WITH_SELECTION, WITHOUT_SELECTION] {
        let (native, candidate) = frozen_pair(&freeze, variant);
        assert_eq!(
            input_mismatch(&native, &candidate, CompareMode::SameModule, Some(&freeze)),
            None
        );
        assert_eq!(
            plain(compare_frozen(
                &native,
                &candidate,
                CompareMode::SameModule,
                &freeze
            )),
            normal_outcomes(),
            "{variant}"
        );
        // A real difference is still found.
        let mut wrong = candidate.clone();
        wrong.cases[1].result.as_mut().unwrap().ret = ReturnValue::Int { value: Int(8) };
        let outcomes = plain(compare_frozen(
            &native,
            &wrong,
            CompareMode::SameModule,
            &freeze,
        ));
        diverges(&outcomes[1], Field::Return);
        assert_eq!(outcomes[0], Outcome::Validated);
    }
    // Cross-variant control (/Od against /O2): the two DLLs and truths
    // differ, and each must still be its own variant's frozen one.
    let (native, _) = frozen_pair(&freeze, "ord_inih@msvc-o2-ord");
    let (_, od) = frozen_pair(&freeze, "ord_inih@msvc-od-ord");
    assert_ne!(native.sources.dll_sha256, od.sources.dll_sha256);
    assert_eq!(
        plain(compare_frozen(
            &native,
            &od,
            CompareMode::CrossVariant,
            &freeze
        )),
        normal_outcomes()
    );
    let mut swapped = od.clone();
    swapped.sources.dll_sha256 = native.sources.dll_sha256.clone();
    assert_eq!(
        input_mismatch(&native, &swapped, CompareMode::CrossVariant, None),
        None
    );
    assert_every_case_unavailable(
        &native,
        compare_frozen(&native, &swapped, CompareMode::CrossVariant, &freeze),
        "mismatched_inputs:dll_sha256",
    );
}

#[test]
fn the_recorded_freeze_sha256_is_the_checked_in_files() {
    let freeze = accepted_freeze();
    let bytes = fs::read(repo_root().join(RECORD_PATH)).unwrap();
    assert_eq!(sha256_hex(&freeze.to_bytes()), sha256_hex(&bytes));
    assert_eq!(freeze.status, ACCEPTED);
    // A null selection is a valid value; a missing one is refused by both
    // the schema and the reader.
    let schema = schema();
    let (native, _) = frozen_pair(&freeze, WITHOUT_SELECTION);
    let value = serde_json::to_value(&native).unwrap();
    assert_eq!(value["sources"]["selection_sha256"], Value::Null);
    validate(&schema, &value).unwrap();
    assert_eq!(
        OracleRecord::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap(),
        native
    );
    let mut removed = value.clone();
    removed["sources"]
        .as_object_mut()
        .unwrap()
        .remove("selection_sha256");
    assert!(validate(&schema, &removed).is_err());
    assert!(OracleRecord::from_slice(&serde_json::to_vec(&removed).unwrap()).is_err());
}

// ---------------------------------------------------------------------------
// Fixed tables
// ---------------------------------------------------------------------------

/// A case of export `export` whose only observation is `ret`, optionally
/// changing the declared object `seed` and optionally allocating.
fn stateful(export: &str, case: &str, module: bool, heap: bool) -> CaseRecord {
    let mut item = result(ReturnValue::Int { value: Int(7) });
    if module {
        item.module_data.changed = vec![object("seed", 0x3000, "0100000000000000", Vec::new())];
    }
    if heap {
        item.events = events(vec![import(
            "malloc",
            vec![int(16)],
            Some(ptr(PointerClass::Heap {
                alloc: 0,
                offset: 0,
            })),
        )]);
    }
    recorded(export, case, item)
}

fn outcomes(native: &OracleRecord, candidate: &OracleRecord) -> Vec<(String, Outcome)> {
    score(native, candidate, CompareMode::SameModule)
        .into_iter()
        .map(|item| (format!("{}/{}", item.export, item.case), item.outcome))
        .collect()
}

fn partial(why: &str) -> Outcome {
    Outcome::Unavailable {
        reason: format!("partial_state:{why}"),
    }
}

#[test]
fn a_partial_candidate_never_compares_cases_its_missing_state_may_reach() {
    let candidate_of = |cases: Vec<CaseRecord>| OracleRecord {
        mode: OracleMode::Candidate,
        ..record(OracleMode::Candidate, cases)
    };
    // A skipped case that changed module data: every later case is
    // unavailable, because reads of module data are not observable.
    let native = record(
        OracleMode::Native,
        vec![
            stateful("a", "0", true, false),
            stateful("b", "0", false, false),
            stateful("b", "1", false, true),
        ],
    );
    let candidate = candidate_of(vec![
        stateful("b", "0", false, false),
        stateful("b", "1", false, true),
    ]);
    assert_eq!(
        outcomes(&native, &candidate),
        vec![
            ("a/0".to_owned(), Outcome::NotRun),
            ("b/0".to_owned(), partial("module")),
            ("b/1".to_owned(), partial("module")),
        ]
    );
    // The same sequence on both sides (a native run over the candidate's
    // selection) compares normally.
    let subset = record(
        OracleMode::Native,
        vec![
            stateful("b", "0", false, false),
            stateful("b", "1", false, true),
        ],
    );
    assert_eq!(
        outcomes(&subset, &candidate),
        vec![
            ("b/0".to_owned(), Outcome::Validated),
            ("b/1".to_owned(), Outcome::Validated),
        ]
    );
    // A skipped case that only used the heap: later cases that use the
    // heap on either side are unavailable, the others are compared.
    let native = record(
        OracleMode::Native,
        vec![
            stateful("a", "0", false, true),
            stateful("b", "0", false, false),
            stateful("b", "1", false, true),
        ],
    );
    let mut wrong = stateful("b", "0", false, false);
    wrong.result.as_mut().unwrap().ret = ReturnValue::Int { value: Int(8) };
    let candidate = candidate_of(vec![wrong, stateful("b", "1", false, true)]);
    let found = outcomes(&native, &candidate);
    assert!(
        matches!(
            &found[1].1,
            Outcome::Diverge {
                field: Field::Return,
                ..
            }
        ),
        "{found:?}"
    );
    assert_eq!(found[2].1, partial("heap"));
    // Cases that ran in the candidate only drift the state as well.
    let native = record(
        OracleMode::Native,
        vec![
            stateful("b", "0", false, false),
            stateful("b", "1", false, false),
        ],
    );
    let candidate = candidate_of(vec![
        stateful("a", "0", true, false),
        stateful("b", "0", false, false),
        stateful("b", "1", false, false),
    ]);
    assert_eq!(
        outcomes(&native, &candidate)
            .into_iter()
            .map(|item| item.1)
            .collect::<Vec<_>>(),
        vec![partial("module"), partial("module")]
    );
}

#[test]
fn restarts_on_one_side_only_drift_the_state_and_shared_restarts_reset_it() {
    let lost = |export: &str, case: &str, reason: &str| CaseRecord {
        export: export.to_owned(),
        case: case.to_owned(),
        status: CaseStatus::Unavailable,
        reason: Some(reason.to_owned()),
        result: None,
    };
    let mut native = record(
        OracleMode::Native,
        vec![
            stateful("a", "0", true, false),
            lost("b", "0", "timeout"),
            stateful("b", "1", false, false),
        ],
    );
    native.restarts = vec!["b/0".to_owned()];
    // The candidate skipped a/0 (module drift) but restarted at b/0 as the
    // native run did: both continue from a fresh child, so b/1 compares.
    let mut candidate = record(
        OracleMode::Candidate,
        vec![
            lost(
                "b",
                "0",
                aletheia_corpus::oracle::compare::SKIPPED_NATIVE_RESTART,
            ),
            stateful("b", "1", false, false),
        ],
    );
    assert_eq!(
        outcomes(&native, &candidate)
            .into_iter()
            .map(|item| item.1)
            .collect::<Vec<_>>(),
        vec![
            Outcome::NotRun,
            Outcome::Unavailable {
                reason: "timeout".to_owned()
            },
            Outcome::Validated
        ]
    );
    // A candidate that ran b/0 in the same child (no restart there) has
    // state the native fresh child does not.
    candidate.cases[0] = stateful("b", "0", false, false);
    assert_eq!(outcomes(&native, &candidate)[2].1, partial("restart"));
    // A restart in the candidate only.
    let native = record(
        OracleMode::Native,
        vec![
            stateful("b", "0", false, false),
            stateful("b", "1", false, false),
        ],
    );
    let mut candidate = record(
        OracleMode::Candidate,
        vec![lost("b", "0", "timeout"), stateful("b", "1", false, false)],
    );
    candidate.restarts = vec!["b/0".to_owned()];
    let found = outcomes(&native, &candidate);
    assert_eq!(found[0].1, Outcome::Timeout);
    assert_eq!(found[1].1, partial("restart"));
}

#[test]
fn every_frozen_import_has_a_disposition_and_others_are_refused() {
    let record = FreezeRecord::load(repo_root().join(RECORD_PATH)).unwrap();
    let mut seen = BTreeSet::new();
    for variant in &record.variants {
        for module in &variant.imports {
            for symbol in &module.symbols {
                let aletheia_corpus::build::pe::ImportedSymbol::Name(name) = symbol else {
                    panic!("{} imports by ordinal", variant.variant);
                };
                let disposition = import_disposition(&module.dll, name)
                    .unwrap_or_else(|| panic!("{}: {}!{name}", variant.variant, module.dll));
                seen.insert((name.clone(), disposition));
            }
        }
    }
    for name in ["malloc", "calloc", "realloc", "free"] {
        assert!(
            seen.contains(&(name.to_owned(), Disposition::Heap)),
            "{name}"
        );
    }
    assert!(seen.contains(&("qsort".to_owned(), Disposition::Log)));
    assert!(seen.contains(&("memcpy".to_owned(), Disposition::Forward)));
    // The three lists are disjoint and only name allowlisted symbols.
    let all: Vec<&str> = FORWARDED
        .iter()
        .chain(LOGGED)
        .chain(SUBSTITUTED)
        .copied()
        .collect();
    let unique: BTreeSet<&str> = all.iter().copied().collect();
    assert_eq!(unique.len(), all.len());
    // Default refusal: other modules, other symbols, the right symbol from
    // the wrong module, and case variants.
    for (dll, symbol) in [
        ("kernel32.dll", "GetTickCount"),
        ("KERNEL32.dll", "VirtualAlloc"),
        ("VCRUNTIME140.dll", "malloc"),
        ("api-ms-win-crt-heap-l1-1-0.dll", "memcpy"),
        ("vcruntime140.dll", "memcpy"),
        ("api-ms-win-crt-string-l1-1-0.dll", "strncpy"),
        ("ws2_32.dll", "socket"),
    ] {
        assert_eq!(import_disposition(dll, symbol), None, "{dll}!{symbol}");
    }
}

#[test]
fn every_frozen_callback_site_has_a_shape() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
    let mut used = BTreeSet::new();
    let mut cases = 0;
    for frozen in &record.programs {
        let program = corpus.program(&frozen.id).unwrap();
        let plan = InputPlan::load(root.join(&frozen.inputs.path)).unwrap();
        for export in &plan.exports {
            for case in &export.cases {
                for (index, arg) in case.args.iter().enumerate() {
                    if let Arg::Callback { id } = arg {
                        let kind = case.callbacks.get(id).unwrap().kind;
                        assert!(
                            callback_shape(&program.id, &export.name, index, kind).is_some(),
                            "{}/{}/{}: parameter {index} ({kind:?}) has no shape",
                            program.id,
                            export.name,
                            case.id
                        );
                        used.insert((program.id.clone(), export.name.clone(), index));
                        cases += 1;
                    }
                }
            }
        }
    }
    // 837 callback arguments in the frozen plans (ordinary-v1).
    assert_eq!(cases, 837);
    // Every listed site is used by a frozen plan, so the table holds no
    // guess.
    for (program, export, index, _, _) in CALLBACK_SITES {
        assert!(
            used.contains(&((*program).to_owned(), (*export).to_owned(), *index)),
            "{program}/{export}/{index} is not used"
        );
    }
    // Default refusal for any other site or kind.
    assert!(
        callback_shape(
            "ord_inih",
            "ini_parse_stream",
            1,
            aletheia_corpus::inputs::CallbackKind::Reader
        )
        .is_none()
    );
    assert!(
        callback_shape(
            "ord_zlib_inflate",
            "inflateBack",
            1,
            aletheia_corpus::inputs::CallbackKind::Record
        )
        .is_none()
    );
}

/// A lint over the child's source, not a proof of its behaviour (that is
/// `oracle_native.rs` `the_child_audit_hook_refuses_network_process_and_writes`,
/// which runs the real child): every module-level import is from a fixed
/// standard-library list, the network and process modules are named only
/// inside the audit hook's refusal list and the sandbox self-test, and no
/// dynamic import is used anywhere else.
#[test]
fn the_child_imports_only_its_fixed_modules() {
    const ALLOWED: &[&str] = &[
        "bisect", "ctypes", "hashlib", "json", "os", "re", "struct", "sys",
    ];
    let mut block = String::new();
    let mut seen = BTreeSet::new();
    let mut in_docstring = false;
    for (number, line) in CHILD_SOURCE.lines().enumerate() {
        let number = number + 1;
        // Docstrings are prose: skipped (a line that opens or closes one
        // holds no code in this file).
        let quotes = line.matches("\"\"\"").count();
        if in_docstring || quotes > 0 {
            if !quotes.is_multiple_of(2) {
                in_docstring = !in_docstring;
            }
            continue;
        }
        if let Some(name) = line
            .strip_prefix("def ")
            .and_then(|rest| rest.split('(').next())
        {
            block = name.to_owned();
        } else if !line.is_empty() && !line.starts_with([' ', '#', ')', ']', '}']) {
            block.clear();
        }
        let code = line.split('#').next().unwrap_or_default();
        let trimmed = code.trim_start();
        if let Some(rest) = trimmed
            .strip_prefix("import ")
            .or_else(|| trimmed.strip_prefix("from "))
        {
            let module = rest
                .split([' ', ',', '.'])
                .next()
                .unwrap_or_default()
                .to_owned();
            if line.starts_with(' ') {
                assert_eq!(
                    block, "sandbox_probe",
                    "line {number}: local import {module}"
                );
                assert!(
                    ["socket", "subprocess"].contains(&module.as_str()),
                    "line {number}: {module}"
                );
            } else {
                assert!(
                    ALLOWED.contains(&module.as_str()),
                    "line {number}: {module}"
                );
                seen.insert(module);
            }
        }
        for word in ["socket", "subprocess", "urllib", "__import__", "importlib"] {
            if code.contains(word) {
                assert!(
                    block == "sandbox_probe"
                        || block == "audit"
                        || line.starts_with("REFUSED_IMPORTS"),
                    "line {number} names {word} outside the refusal list and the self-test"
                );
            }
        }
    }
    assert_eq!(seen.len(), ALLOWED.len(), "{seen:?}");
    assert!(CHILD_SOURCE.contains("\nsys.addaudithook(audit)\n"));
}

// ---------------------------------------------------------------------------
// Runner refusals (no child is started)
// ---------------------------------------------------------------------------

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aletheia-oracle-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn runner_refuses_a_dll_whose_hash_differs() {
    let root = repo_root();
    let corpus = Corpus::load(&root).unwrap();
    let record = FreezeRecord::load(root.join(RECORD_PATH)).unwrap();
    let variant = VariantId::parse("ord_gap_integer@msvc-o2-ord").unwrap();
    let dir = scratch("hash");
    let dll = dir.join("ord_gap_integer.dll");
    let (bytes, _) = sample_dll(&[("VCRUNTIME140.dll", "memcpy")]);
    fs::write(&dll, &bytes).unwrap();
    let error = verify_native(&corpus, &record, &variant, &dll).unwrap_err();
    assert_eq!(error.code(), "hash_mismatch", "{error}");
    // An unaccepted record and an unknown variant are refused before the
    // DLL is even opened.
    let mut proposed = record.clone();
    proposed.status = "proposed, awaiting review".to_owned();
    let error = verify_native(&corpus, &proposed, &variant, &dll).unwrap_err();
    assert_eq!(error.code(), "not_accepted");
    let unknown = VariantId::parse("ir_switch@msvc-o2").unwrap();
    let error = verify_native(&corpus, &record, &unknown, &dll).unwrap_err();
    assert_eq!(error.code(), "unknown_variant");
    let mut drifted = record.clone();
    drifted.manifest_sha256 = SHA_A.to_owned();
    let error = verify_native(&corpus, &drifted, &variant, &dll).unwrap_err();
    assert_eq!(error.code(), "manifest_mismatch");
    // A frozen DLL hash that matches the file passes the hash check and
    // reaches the image checks.
    let mut matching = record.clone();
    let digest = aletheia_corpus::build::sha256_hex(&bytes);
    for frozen in &mut matching.variants {
        if frozen.variant == variant {
            frozen.dll_sha256 = digest.clone();
        }
    }
    assert!(verify_native(&corpus, &matching, &variant, &dll).is_ok());
    fs::remove_dir_all(&dir).unwrap();
}

fn sample_dll(imports: &[(&str, &str)]) -> (Vec<u8>, Vec<u8>) {
    let code = vec![0xc3u8, 0x90, 0x90, 0xcc];
    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &code, CODE);
    builder.dll();
    let mut by_dll: BTreeMap<&str, Vec<Import>> = BTreeMap::new();
    for (dll, symbol) in imports {
        by_dll.entry(dll).or_default().push(Import::named(symbol));
    }
    for (dll, symbols) in &by_dll {
        builder.import(dll, symbols);
    }
    builder.export("first", text, 0);
    (builder.build().bytes, code)
}

#[test]
fn runner_refuses_an_import_not_on_the_allowlist() {
    let (good, _) = sample_dll(&[
        ("VCRUNTIME140.dll", "memcpy"),
        ("api-ms-win-crt-heap-l1-1-0.dll", "malloc"),
        ("api-ms-win-crt-utility-l1-1-0.dll", "qsort"),
    ]);
    let imports = check_dll_image(&good).unwrap();
    assert_eq!(
        imports
            .iter()
            .map(|(_, symbol, disposition)| (symbol.as_str(), *disposition))
            .collect::<Vec<_>>(),
        vec![
            ("memcpy", Disposition::Forward),
            ("malloc", Disposition::Heap),
            ("qsort", Disposition::Log)
        ]
    );
    for (dll, symbol) in [
        ("KERNEL32.dll", "GetTickCount"),
        ("VCRUNTIME140.dll", "malloc"),
    ] {
        let (bad, _) = sample_dll(&[("VCRUNTIME140.dll", "memcpy"), (dll, symbol)]);
        let error = check_dll_image(&bad).unwrap_err();
        assert_eq!(
            error.code(),
            "import_not_allowed",
            "{dll}!{symbol}: {error}"
        );
        assert!(error.to_string().contains(symbol));
    }
    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &[0xc3], CODE);
    builder
        .dll()
        .import("api-ms-win-crt-heap-l1-1-0.dll", &[Import::Ordinal(3)])
        .export("first", text, 0);
    let error = check_dll_image(&builder.build().bytes).unwrap_err();
    assert_eq!(error.code(), "import_not_allowed");
    // Not a DLL, or an x86 image.
    let mut builder = PeBuilder::pe32_plus();
    builder.section(".text", &[0xc3], CODE);
    assert_eq!(
        check_dll_image(&builder.build().bytes).unwrap_err().code(),
        "image"
    );
    let mut builder = PeBuilder::pe32();
    let text = builder.section(".text", &[0xc3], CODE);
    builder.dll().export("first", text, 0);
    assert_eq!(
        check_dll_image(&builder.build().bytes).unwrap_err().code(),
        "image"
    );
}
