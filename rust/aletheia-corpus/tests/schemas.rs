//! The JSON Schemas in `test-corpus/schemas/` agree with the Rust readers
//! (suite plan T17-P2).
//!
//! A small validator below implements exactly the JSON Schema keywords the
//! four schemas use (`type`, `properties`, `required`,
//! `additionalProperties: false`, `items`, `$ref` into `$defs`, `enum`,
//! `const`, `oneOf`, `minimum`, `maximum`, `minLength`, `maxLength`,
//! `minItems`, `maxItems`, and, for objects used as maps, which declare no
//! `properties`, `additionalProperties` as a schema and `maxProperties`)
//! and refuses any other keyword, so a schema edit
//! that relies on an unchecked keyword fails here. `pattern` is accepted as
//! an annotation and not evaluated; the Rust readers check those formats.
//!
//! The checks run in both directions:
//! - every checked-in manifest, the full-coverage test documents, and the
//!   Rust serialization of each validate against their schema;
//! - every property a schema declares is exercised by those documents, and
//!   the documents were accepted by the `deny_unknown_fields` readers, so a
//!   schema property unknown to Rust cannot exist;
//! - for every property of every object in those documents, removing it
//!   makes the Rust reader fail exactly when the schema lists it as
//!   required.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use aletheia_corpus::inputs::InputPlan;
use aletheia_corpus::manifest::{Program, Recipe};
use aletheia_corpus::truth::Truth;
use serde_json::{Map, Value};

const ANNOTATIONS: &[&str] = &["$schema", "title", "description", "pattern", "$defs"];
const MAX_DEPTH: usize = 64;

/// One object instance met during validation.
struct ObjectVisit {
    pointer: String,
    required: BTreeSet<String>,
    keys: Vec<String>,
}

struct Validator<'a> {
    root: &'a Value,
    record: bool,
    visited: BTreeSet<String>,
    objects: Vec<ObjectVisit>,
}

impl<'a> Validator<'a> {
    fn new(root: &'a Value, record: bool) -> Self {
        Self {
            root,
            record,
            visited: BTreeSet::new(),
            objects: Vec::new(),
        }
    }

    fn validate(
        &mut self,
        schema: &Value,
        location: &str,
        instance: &Value,
        pointer: &str,
        depth: usize,
    ) -> Result<(), String> {
        if depth > MAX_DEPTH {
            return Err(format!("{pointer}: schema nesting too deep"));
        }
        let schema = schema
            .as_object()
            .ok_or_else(|| format!("{location}: schema is not an object"))?;
        for keyword in schema.keys() {
            let known = ANNOTATIONS.contains(&keyword.as_str())
                || [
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
                    "minLength",
                    "maxLength",
                    "minItems",
                    "maxItems",
                    "maxProperties",
                ]
                .contains(&keyword.as_str());
            if !known {
                return Err(format!("{location}: unsupported keyword {keyword}"));
            }
        }
        if let Some(reference) = schema.get("$ref") {
            let name = reference
                .as_str()
                .and_then(|text| text.strip_prefix("#/$defs/"))
                .ok_or_else(|| format!("{location}: unsupported $ref"))?;
            let target = &self.root["$defs"][name];
            if target.is_null() {
                return Err(format!("{location}: dangling $ref {name}"));
            }
            return self.validate(
                target,
                &format!("#/$defs/{name}"),
                instance,
                pointer,
                depth + 1,
            );
        }
        if let Some(types) = schema.get("type") {
            let allowed: Vec<&str> = match types {
                Value::String(one) => vec![one.as_str()],
                Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
                _ => return Err(format!("{location}: bad type")),
            };
            if !allowed.iter().any(|kind| type_matches(kind, instance)) {
                return Err(format!("{pointer}: {instance} is not {allowed:?}"));
            }
        }
        if let Some(Value::Array(options)) = schema.get("enum")
            && !options.contains(instance)
        {
            return Err(format!("{pointer}: {instance} not in enum"));
        }
        if let Some(expected) = schema.get("const")
            && expected != instance
        {
            return Err(format!("{pointer}: {instance} is not {expected}"));
        }
        if let Some(number) = integer(instance) {
            if let Some(minimum) = schema.get("minimum").and_then(integer)
                && number < minimum
            {
                return Err(format!("{pointer}: below minimum"));
            }
            if let Some(maximum) = schema.get("maximum").and_then(integer)
                && number > maximum
            {
                return Err(format!("{pointer}: above maximum"));
            }
        }
        if let Value::String(text) = instance {
            let length = text.chars().count() as u64;
            if let Some(minimum) = schema.get("minLength").and_then(Value::as_u64)
                && length < minimum
            {
                return Err(format!("{pointer}: string too short"));
            }
            if let Some(maximum) = schema.get("maxLength").and_then(Value::as_u64)
                && length > maximum
            {
                return Err(format!("{pointer}: string too long"));
            }
        }
        if let Value::Array(items) = instance {
            let length = items.len() as u64;
            if let Some(minimum) = schema.get("minItems").and_then(Value::as_u64)
                && length < minimum
            {
                return Err(format!("{pointer}: too few items"));
            }
            if let Some(maximum) = schema.get("maxItems").and_then(Value::as_u64)
                && length > maximum
            {
                return Err(format!("{pointer}: too many items"));
            }
            if let Some(item_schema) = schema.get("items") {
                for (index, item) in items.iter().enumerate() {
                    self.validate(
                        item_schema,
                        &format!("{location}/items"),
                        item,
                        &format!("{pointer}/{index}"),
                        depth + 1,
                    )?;
                }
            }
        }
        if let Some(Value::Array(options)) = schema.get("oneOf") {
            let mut matching = Vec::new();
            for (index, option) in options.iter().enumerate() {
                let branch = format!("{location}/oneOf/{index}");
                let mut trial = Validator::new(self.root, false);
                if trial
                    .validate(option, &branch, instance, pointer, depth + 1)
                    .is_ok()
                {
                    matching.push((index, branch));
                }
            }
            if matching.len() != 1 {
                return Err(format!(
                    "{pointer}: matches {} oneOf branches",
                    matching.len()
                ));
            }
            let (index, branch) = &matching[0];
            self.validate(&options[*index], branch, instance, pointer, depth + 1)?;
        }
        if let Value::Object(object) = instance
            && let Some(Value::Object(properties)) = schema.get("properties")
        {
            self.validate_object(schema, properties, location, object, pointer, depth)?;
        }
        if let Value::Object(object) = instance
            && schema.get("properties").is_none()
        {
            if let Some(maximum) = schema.get("maxProperties").and_then(Value::as_u64)
                && object.len() as u64 > maximum
            {
                return Err(format!("{pointer}: too many properties"));
            }
            if let Some(values @ Value::Object(_)) = schema.get("additionalProperties") {
                for (key, value) in object {
                    self.validate(
                        values,
                        &format!("{location}/additionalProperties"),
                        value,
                        &format!("{pointer}/{key}"),
                        depth + 1,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn validate_object(
        &mut self,
        schema: &Map<String, Value>,
        properties: &Map<String, Value>,
        location: &str,
        object: &Map<String, Value>,
        pointer: &str,
        depth: usize,
    ) -> Result<(), String> {
        if schema.get("additionalProperties") != Some(&Value::Bool(false)) {
            return Err(format!(
                "{location}: objects must set additionalProperties false"
            ));
        }
        let required: BTreeSet<String> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|names| {
                names
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        for name in &required {
            if !properties.contains_key(name) {
                return Err(format!("{location}: required {name} is not a property"));
            }
            if !object.contains_key(name) {
                return Err(format!("{pointer}: missing required {name}"));
            }
        }
        for (key, value) in object {
            let Some(property) = properties.get(key) else {
                return Err(format!("{pointer}: unknown property {key}"));
            };
            let property_location = format!("{location}/properties/{key}");
            if self.record {
                self.visited.insert(property_location.clone());
            }
            self.validate(
                property,
                &property_location,
                value,
                &format!("{pointer}/{key}"),
                depth + 1,
            )?;
        }
        if self.record {
            self.objects.push(ObjectVisit {
                pointer: pointer.to_owned(),
                required,
                keys: object.keys().cloned().collect(),
            });
        }
        Ok(())
    }
}

fn type_matches(kind: &str, value: &Value) -> bool {
    match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "integer" => value.is_i64() || value.is_u64(),
        _ => false,
    }
}

fn integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

/// Every property location a schema declares, named as the validator names
/// them.
fn declared_properties(schema: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut stack: Vec<(String, &Value)> = vec![("#".to_owned(), schema)];
    if let Some(Value::Object(defs)) = schema.get("$defs") {
        for (name, def) in defs {
            stack.push((format!("#/$defs/{name}"), def));
        }
    }
    while let Some((location, node)) = stack.pop() {
        if let Some(Value::Object(properties)) = node.get("properties") {
            for (name, property) in properties {
                let child = format!("{location}/properties/{name}");
                found.insert(child.clone());
                stack.push((child, property));
            }
        }
        if let Some(items) = node.get("items") {
            stack.push((format!("{location}/items"), items));
        }
        if let Some(values @ Value::Object(_)) = node.get("additionalProperties") {
            stack.push((format!("{location}/additionalProperties"), values));
        }
        if let Some(Value::Array(options)) = node.get("oneOf") {
            for (index, option) in options.iter().enumerate() {
                stack.push((format!("{location}/oneOf/{index}"), option));
            }
        }
    }
    found
}

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap())
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn schema(name: &str) -> Value {
    read_json(&repo_root().join("test-corpus/schemas").join(name))
}

fn programs() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(repo_root().join("test-corpus/programs"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("program.json"))
        .collect();
    paths.sort();
    // 10 in-repo `ir_*` fixtures and 19 ordinary-code programs (corpus WP4).
    assert_eq!(paths.len(), 29);
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    // program_wp3.json carries the corpus WP3 fields (export source and
    // family; pointer, callback, and record kinds), so the schema must
    // declare them and agree with the reader on each.
    paths.push(data.join("program_full.json"));
    paths.push(data.join("program_wp3.json"));
    paths
}

fn recipes() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(repo_root().join("test-corpus/recipes"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    paths.sort();
    // ml64, msvc-od, msvc-o2, and the ordinary-code msvc-od-ord and
    // msvc-o2-ord (corpus WP4, with link_flags).
    assert_eq!(paths.len(), 5);
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    // recipe_wp3.json carries Recipe.link_flags (corpus WP3).
    paths.push(data.join("recipe_full.json"));
    paths.push(data.join("recipe_wp3.json"));
    paths
}

/// The full-coverage input plan, plus every checked-in plan.
fn input_plans() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = fs::read_dir(repo_root().join("test-corpus/programs"))
        .unwrap()
        .map(|entry| entry.unwrap().path().join("inputs.json"))
        .filter(|path| path.is_file())
        .collect();
    paths.sort();
    paths.push(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/inputs_full.json"));
    paths
}

fn truths() -> Vec<PathBuf> {
    vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data/truth_full.json")]
}

type Reader = fn(&[u8]) -> Result<Value, String>;

fn read_program(bytes: &[u8]) -> Result<Value, String> {
    Program::from_slice(bytes, Path::new("program.json"))
        .map(|program| serde_json::to_value(program).unwrap())
        .map_err(|error| error.to_string())
}

fn read_recipe(bytes: &[u8]) -> Result<Value, String> {
    Recipe::from_slice(bytes, Path::new("recipe.json"))
        .map(|recipe| serde_json::to_value(recipe).unwrap())
        .map_err(|error| error.to_string())
}

fn read_truth(bytes: &[u8]) -> Result<Value, String> {
    Truth::from_slice(bytes, Path::new("truth.json"))
        .map(|truth| serde_json::to_value(truth).unwrap())
        .map_err(|error| error.to_string())
}

/// The input-plan shape only: the typed serde parse, without the
/// cross-reference checks of `InputPlan::from_slice`. The schema describes
/// shape, so removing a block that an argument points into must count as
/// accepted here, as the schema accepts it.
fn read_inputs_shape(bytes: &[u8]) -> Result<Value, String> {
    serde_json::from_slice::<InputPlan>(bytes)
        .map(|plan| serde_json::to_value(plan).unwrap())
        .map_err(|error| error.to_string())
}

fn remove_at(document: &mut Value, pointer: &str, key: &str) {
    let parent = if pointer.is_empty() {
        Some(document)
    } else {
        document.pointer_mut(pointer)
    };
    parent
        .and_then(Value::as_object_mut)
        .and_then(|object| object.remove(key))
        .unwrap_or_else(|| panic!("no {key} at {pointer:?}"));
}

fn check_family(schema_name: &str, files: Vec<PathBuf>, reader: Reader) {
    let schema = schema(schema_name);
    let mut visited = BTreeSet::new();
    for path in &files {
        let document = read_json(path);
        // The checked-in document and the reader's serialization of it.
        let serialized = reader(&fs::read(path).unwrap())
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        for instance in [&document, &serialized] {
            let mut validator = Validator::new(&schema, true);
            validator
                .validate(&schema, "#", instance, "", 0)
                .unwrap_or_else(|error| panic!("{} vs {schema_name}: {error}", path.display()));
            visited.extend(validator.visited);
        }

        let mut validator = Validator::new(&schema, true);
        validator.validate(&schema, "#", &document, "", 0).unwrap();
        for visit in &validator.objects {
            for key in &visit.keys {
                let mut edited = document.clone();
                remove_at(&mut edited, &visit.pointer, key);
                let accepted = reader(&serde_json::to_vec(&edited).unwrap()).is_ok();
                let required = visit.required.contains(key);
                assert_eq!(
                    accepted,
                    !required,
                    "{}: removing {}/{key}: schema says required={required}, reader accepted={accepted}",
                    path.display(),
                    visit.pointer
                );
            }
        }
    }
    let declared = declared_properties(&schema);
    let unexercised: Vec<&String> = declared.difference(&visited).collect();
    assert!(
        unexercised.is_empty(),
        "{schema_name}: properties no test document uses: {unexercised:?}"
    );
}

#[test]
fn program_schema_matches_the_reader() {
    check_family("program.schema.json", programs(), read_program);
}

#[test]
fn recipe_schema_matches_the_reader() {
    check_family("recipe.schema.json", recipes(), read_recipe);
}

#[test]
fn truth_schema_matches_the_reader() {
    check_family("truth.schema.json", truths(), read_truth);
}

#[test]
fn inputs_schema_matches_the_reader() {
    // Every document also passes the full reader, not just its shape.
    for path in input_plans() {
        InputPlan::load(&path).unwrap_or_else(|error| panic!("{error}"));
    }
    check_family("inputs.schema.json", input_plans(), read_inputs_shape);
}

#[test]
fn inputs_schema_refuses_unknown_fields_and_bad_values() {
    let schema = schema("inputs.schema.json");
    let plan = read_json(&input_plans()[input_plans().len() - 1]);
    let check = |value: &Value| Validator::new(&schema, false).validate(&schema, "#", value, "", 0);
    assert!(check(&plan).is_ok());
    type Edit = fn(&mut Value);
    let edits: Vec<(&str, Edit)> = vec![
        ("extra top-level field", |v| v["extra"] = Value::Bool(true)),
        ("extra field in an argument", |v| {
            v["exports"][0]["cases"][0]["args"][0]["width"] = Value::from(4);
        }),
        ("pointer without offset", |v| {
            v["exports"][0]["cases"][0]["args"][0]
                .as_object_mut()
                .unwrap()
                .remove("offset");
        }),
        ("unknown argument kind", |v| {
            v["exports"][0]["cases"][0]["args"][1]["kind"] = Value::from("float");
        }),
        ("block with both forms", |v| {
            v["exports"][0]["cases"][0]["blocks"]["list"]["fill"] =
                serde_json::json!({"pattern": "00", "len": 1});
        }),
        ("fill longer than a block", |v| {
            v["exports"][0]["cases"][0]["blocks"]["out"]["fill"]["len"] = Value::from(65537);
        }),
        ("unknown callback kind", |v| {
            v["exports"][0]["cases"][0]["callbacks"]["cmp"]["kind"] = Value::from("sort");
        }),
        ("too many callbacks", |v| {
            let callbacks = v["exports"][0]["cases"][0]["callbacks"]
                .as_object_mut()
                .unwrap();
            for index in 0..11 {
                callbacks.insert(
                    format!("extra{index}"),
                    serde_json::json!({"kind": "arena_free"}),
                );
            }
        }),
        ("no cases", |v| {
            v["exports"][0]["cases"] = Value::Array(Vec::new())
        }),
        ("wrong format", |v| {
            v["format"] = Value::from("aletheia.truth")
        }),
    ];
    for (name, edit) in edits {
        let mut edited = plan.clone();
        edit(&mut edited);
        assert!(check(&edited).is_err(), "{name}: the schema accepted it");
    }
}

#[test]
fn schemas_refuse_unknown_fields_and_bad_values() {
    let program_schema = schema("program.schema.json");
    let program = read_json(&programs()[0]);
    let check = |schema: &Value, value: &Value| {
        Validator::new(schema, false).validate(schema, "#", value, "", 0)
    };
    assert!(check(&program_schema, &program).is_ok());
    let mut extra = program.clone();
    extra["extra"] = Value::Bool(true);
    assert!(check(&program_schema, &extra).is_err());
    let mut nested = program.clone();
    nested["exports"][0]["signature"]["returns"]["width"] = Value::from(4);
    assert!(check(&program_schema, &nested).is_err());
    let mut format = program.clone();
    format["format"] = Value::from("aletheia.recipe");
    assert!(check(&program_schema, &format).is_err());
    let mut execution = program.clone();
    execution["execution"] = Value::from("always");
    assert!(check(&program_schema, &execution).is_err());
    let mut kind = program;
    kind["exports"][0]["signature"]["params"][0] =
        serde_json::json!({"kind": "int", "bits": 24, "signed": true});
    assert!(check(&program_schema, &kind).is_err());

    let truth_schema = schema("truth.schema.json");
    let truth = read_json(&truths()[0]);
    assert!(check(&truth_schema, &truth).is_ok());
    let mut deep = truth.clone();
    deep["functions"][0]["locals"][0]["register_ranges"][0]["range"]["end"] = Value::from(1);
    assert!(check(&truth_schema, &deep).is_err());
    let mut negative = truth;
    negative["functions"][0]["rva"] = Value::from(-1);
    assert!(check(&truth_schema, &negative).is_err());
}

/// Values of the corpus WP3 fields that the reader refuses must be refused by
/// the schema too, so the two cannot drift apart on them.
#[test]
fn schemas_and_readers_refuse_the_same_wp3_values() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/data");
    let check = |schema: &Value, value: &Value| {
        Validator::new(schema, false).validate(schema, "#", value, "", 0)
    };
    type Edit = fn(&mut Value);

    let program_schema = schema("program.schema.json");
    let program = read_json(&data.join("program_wp3.json"));
    assert!(check(&program_schema, &program).is_ok());
    assert!(read_program(&serde_json::to_vec(&program).unwrap()).is_ok());
    let program_edits: Vec<(&str, Edit)> = vec![
        ("record of 0 bytes", |v| {
            v["exports"][0]["signature"]["params"][3]["bytes"] = Value::from(0);
        }),
        ("record of 4097 bytes", |v| {
            v["exports"][0]["signature"]["returns"]["bytes"] = Value::from(4097);
        }),
        ("record without bytes", |v| {
            v["exports"][0]["signature"]["params"][3] = serde_json::json!({"kind": "record"});
        }),
        // Buffers and callbacks are parameters only, void is a return only.
        ("buffer return", |v| {
            v["exports"][0]["signature"]["returns"] =
                serde_json::json!({"kind": "buffer", "bytes": 16});
        }),
        ("callback return", |v| {
            v["exports"][0]["signature"]["returns"] = serde_json::json!({"kind": "callback"});
        }),
        ("void parameter", |v| {
            v["exports"][0]["signature"]["params"][0] = serde_json::json!({"kind": "void"});
        }),
        ("pointer with a field", |v| {
            v["exports"][0]["signature"]["params"][0]["bytes"] = Value::from(8);
        }),
        ("callback with a field", |v| {
            v["exports"][0]["signature"]["params"][2]["target"] = Value::from("cmp");
        }),
        ("unknown family", |v| {
            v["exports"][0]["family"] = Value::from("gap_float");
        }),
        ("source line 0", |v| {
            v["exports"][0]["source"]["line"] = Value::from(0);
        }),
        ("source line above u32", |v| {
            v["exports"][0]["source"]["line"] = Value::from(4_294_967_296_u64);
        }),
        ("source without line", |v| {
            v["exports"][0]["source"]
                .as_object_mut()
                .unwrap()
                .remove("line");
        }),
        ("source with an extra field", |v| {
            v["exports"][0]["source"]["column"] = Value::from(1);
        }),
        ("empty source path", |v| {
            v["exports"][0]["source"]["path"] = Value::from("");
        }),
    ];
    for (name, edit) in program_edits {
        let mut edited = program.clone();
        edit(&mut edited);
        assert!(
            check(&program_schema, &edited).is_err(),
            "{name}: the schema accepted it"
        );
        assert!(
            read_program(&serde_json::to_vec(&edited).unwrap()).is_err(),
            "{name}: the reader accepted it"
        );
    }

    let recipe_schema = schema("recipe.schema.json");
    let recipe = read_json(&data.join("recipe_wp3.json"));
    assert!(check(&recipe_schema, &recipe).is_ok());
    let recipe_edits: Vec<(&str, Edit)> = vec![
        ("link flag not a string", |v| {
            v["link_flags"][0] = Value::from(1);
        }),
        ("empty link flag", |v| v["link_flags"][0] = Value::from("")),
        ("link flag over 4096 characters", |v| {
            v["link_flags"][0] = Value::from("x".repeat(4097));
        }),
        ("too many link flags", |v| {
            v["link_flags"] = Value::from(vec!["/DLL"; 129]);
        }),
        ("link flags not a list", |v| {
            v["link_flags"] = Value::from("/DLL");
        }),
    ];
    for (name, edit) in recipe_edits {
        let mut edited = recipe.clone();
        edit(&mut edited);
        assert!(
            check(&recipe_schema, &edited).is_err(),
            "{name}: the schema accepted it"
        );
        assert!(
            read_recipe(&serde_json::to_vec(&edited).unwrap()).is_err(),
            "{name}: the reader accepted it"
        );
    }
}
