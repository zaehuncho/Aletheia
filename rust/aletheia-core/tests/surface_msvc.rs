//! Benign user-mode fixtures and manifests for the attack-surface track
//! (suite plan T20-P3). T20-M1, M2, M4, and M10 accept against them.
//!
//! The sources under `tests/fixtures/surface/` are built here, then only
//! read: no DLL is loaded, run, or registered. Each source has a manifest in
//! `tests/fixtures/surface/expected/` that names functions, never RVAs, so it
//! holds for every build.
//!
//! Two kinds of test:
//! - **Always run.** The manifests are checked against themselves and against
//!   public constants: every referenced function is listed, GUIDs parse, IOCTL
//!   codes equal their `CTL_CODE` fields, named flags equal their values, and
//!   the harness seeds follow the record format documented in
//!   `harness_target.c`. The sources include no header, so no Windows SDK is
//!   needed to build them.
//! - **Ignored, MSVC-gated.** Each source is built at `/Od` and `/O2` with
//!   `/Z7` and a full PDB. Every manifest function name resolves through
//!   `pdb_public_symbols` to one RVA in code, and the facts the image
//!   declares (exports, entry, TLS callbacks, imports, interface structures,
//!   GUIDs, vtables, strings) equal the manifest. Each endpoint's numbers,
//!   strings, structures, and function references are also read as the
//!   arguments of its import call, by a forward scan of the site function's
//!   code. Each test prints the tool
//!   versions it used, and prints `NOT RUN` for each missing tool (`cl`,
//!   `link`, or `lib`).
//!
//! Builds use `test-support/msvc.rs`. `exports.c` is the exception: it needs a
//! real entry point, and `msvc::build_fixture` always links `/NOENTRY`, so
//! [`build_with_entry`] repeats its commands without that switch. The
//! endpoints fixture links against import libraries this test makes with
//! `lib /DEF` from the manifest's import table.

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::guid::Guid;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

/// Each fixture source with its manifest stem.
const FIXTURES: [(&str, &str); 4] = [
    ("exports.c", "exports"),
    ("endpoints.c", "endpoints"),
    ("com_server.cpp", "com_server"),
    ("harness_target.c", "harness_target"),
];

const MANIFEST_KIND: &str = "aletheia-surface-fixture";
const BUILDS: [&str; 2] = ["/Od", "/O2"];
/// The NDR transfer syntax, version 2.0 (`rpcdcep.h`).
const NDR_SYNTAX: &str = "8a885d04-1ceb-11c9-9fe8-08002b104860";
/// `sizeof(RPC_SERVER_INTERFACE)` on x64.
const RPC_SERVER_INTERFACE_X64: u64 = 0x60;

/// Public Win32 constants the manifests name, from the Windows headers'
/// documentation (`winbase.h`, `rpcdce.h`, `objbase.h`, `winioctl.h`).
const NAMED_CONSTANTS: &[(&str, u64)] = &[
    ("PIPE_ACCESS_INBOUND", 0x1),
    ("PIPE_ACCESS_OUTBOUND", 0x2),
    ("PIPE_ACCESS_DUPLEX", 0x3),
    ("PIPE_TYPE_BYTE", 0x0),
    ("PIPE_READMODE_BYTE", 0x0),
    ("PIPE_WAIT", 0x0),
    ("PIPE_READMODE_MESSAGE", 0x2),
    ("PIPE_TYPE_MESSAGE", 0x4),
    ("PIPE_REJECT_REMOTE_CLIENTS", 0x8),
    ("RPC_IF_AUTOLISTEN", 0x1),
    ("RPC_IF_OLE", 0x2),
    ("RPC_IF_ALLOW_UNKNOWN_AUTHORITY", 0x4),
    ("RPC_IF_ALLOW_SECURE_ONLY", 0x8),
    ("RPC_IF_ALLOW_CALLBACKS_WITH_NO_AUTH", 0x10),
    ("RPC_IF_ALLOW_LOCAL_ONLY", 0x20),
    ("CLSCTX_INPROC_SERVER", 0x1),
    ("CLSCTX_LOCAL_SERVER", 0x4),
    ("REGCLS_SINGLEUSE", 0x0),
    ("REGCLS_MULTIPLEUSE", 0x1),
    ("METHOD_BUFFERED", 0),
    ("METHOD_IN_DIRECT", 1),
    ("METHOD_OUT_DIRECT", 2),
    ("METHOD_NEITHER", 3),
    ("FILE_ANY_ACCESS", 0),
    ("FILE_READ_ACCESS", 1),
    ("FILE_WRITE_ACCESS", 2),
];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface")
}

fn manifest(stem: &str) -> Value {
    let path = fixture_dir().join("expected").join(format!("{stem}.json"));
    let text = fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()));
    serde_json::from_str(&text)
        .unwrap_or_else(|error| panic!("{} is not JSON: {error}", path.display()))
}

fn field<'a>(value: &'a Value, key: &str) -> &'a Value {
    value
        .get(key)
        .unwrap_or_else(|| panic!("missing field {key:?} in {value}"))
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    field(value, key)
        .as_str()
        .unwrap_or_else(|| panic!("field {key:?} is not a string in {value}"))
}

fn number(value: &Value, key: &str) -> u64 {
    field(value, key)
        .as_u64()
        .unwrap_or_else(|| panic!("field {key:?} is not an unsigned number in {value}"))
}

fn array<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    field(value, key)
        .as_array()
        .unwrap_or_else(|| panic!("field {key:?} is not an array in {value}"))
}

fn strings<'a>(value: &'a Value, key: &str) -> Vec<&'a str> {
    array(value, key)
        .iter()
        .map(|item| {
            item.as_str()
                .unwrap_or_else(|| panic!("{key:?} holds a non-string {item}"))
        })
        .collect()
}

fn guid(value: &Value, key: &str) -> Guid {
    let raw = text(value, key);
    raw.parse()
        .unwrap_or_else(|error| panic!("{key:?} = {raw:?} is not a GUID: {error}"))
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    assert!(
        hex.len().is_multiple_of(2) && hex.bytes().all(|byte| byte.is_ascii_hexdigit()),
        "{hex:?} is not an even-length hex string"
    );
    (0..hex.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&hex[index..index + 2], 16).unwrap())
        .collect()
}

fn named_value(name: &str) -> u64 {
    NAMED_CONSTANTS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, value)| *value)
        .unwrap_or_else(|| panic!("{name} is not a known Win32 constant"))
}

/// Asserts that the bitwise OR of the constants named by `names_key` equals
/// the number at `value_key`.
fn assert_names_match(value: &Value, value_key: &str, names_key: &str) {
    let combined = strings(value, names_key)
        .into_iter()
        .fold(0, |bits, name| bits | named_value(name));
    assert_eq!(
        combined,
        number(value, value_key),
        "{names_key} does not spell {value_key} in {value}"
    );
}

/// The import table a manifest declares, as `dll -> names`.
fn imports(manifest: &Value) -> BTreeMap<String, BTreeSet<String>> {
    field(manifest, "imports")
        .as_object()
        .expect("imports is an object")
        .iter()
        .map(|(dll, names)| {
            let names = names
                .as_array()
                .expect("import names are an array")
                .iter()
                .map(|name| name.as_str().expect("import name").to_owned())
                .collect();
            (dll.clone(), names)
        })
        .collect()
}

/// Every function name a manifest refers to outside its `functions` list.
fn referenced_functions(stem: &str, manifest: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut add = |name: &str| {
        names.insert(name.to_owned());
    };
    match stem {
        "exports" => {
            add(text(field(manifest, "entry"), "function"));
            for callback in array(manifest, "tls_callbacks") {
                add(text(callback, "function"));
            }
            for export in array(manifest, "exports") {
                if let Some(function) = export.get("function") {
                    add(function.as_str().expect("export function"));
                }
            }
        }
        "endpoints" => {
            for name in strings(manifest, "exports") {
                add(name);
            }
            for endpoint in array(manifest, "endpoints") {
                add(text(endpoint, "site_function"));
                for key in ["window_proc", "service_main", "handler", "callback"] {
                    if let Some(name) = endpoint.get(key) {
                        add(name.as_str().expect("function name"));
                    }
                }
                for key in ["dispatch", "class_factory_vtable"] {
                    if endpoint.get(key).is_some() {
                        for name in strings(endpoint, key) {
                            add(name);
                        }
                    }
                }
            }
        }
        "com_server" => {
            for name in strings(manifest, "exports") {
                add(name);
            }
            for class in array(manifest, "classes") {
                let factory = field(class, "factory");
                add(text(factory, "create_instance"));
                for part in [factory, field(class, "object")] {
                    for vtable in array(part, "vtables") {
                        for slot in strings(vtable, "slots") {
                            add(slot);
                        }
                    }
                }
            }
        }
        "harness_target" => {
            for name in strings(manifest, "exports") {
                add(name);
            }
            for target in array(manifest, "harness_targets") {
                add(text(target, "export"));
                add(text(target, "function"));
            }
        }
        other => panic!("no reference rules for manifest {other}"),
    }
    names
}

#[test]
fn surface_manifests_are_consistent() {
    for (source, stem) in FIXTURES {
        let manifest = manifest(stem);
        assert_eq!(text(&manifest, "manifest"), MANIFEST_KIND, "{stem}");
        assert_eq!(number(&manifest, "version"), 1, "{stem}");
        assert_eq!(text(&manifest, "source"), source, "{stem}");
        assert!(fixture_dir().join(source).is_file(), "{source} is missing");
        assert_eq!(strings(&manifest, "builds"), BUILDS, "{stem}");
        assert_eq!(text(&manifest, "target_kind"), "UserDll", "{stem}");
        assert_eq!(text(field(&manifest, "image"), "machine"), "x64", "{stem}");
        assert_eq!(text(field(&manifest, "image"), "kind"), "dll", "{stem}");

        let functions = strings(&manifest, "functions");
        assert!(
            functions.windows(2).all(|pair| pair[0] < pair[1]),
            "{stem}: functions must be sorted and unique"
        );
        let listed: BTreeSet<String> = functions.iter().map(|name| (*name).to_owned()).collect();
        let referenced = referenced_functions(stem, &manifest);
        let unlisted: Vec<_> = referenced.difference(&listed).collect();
        assert!(
            unlisted.is_empty(),
            "{stem}: unlisted functions {unlisted:?}"
        );
        for dll_names in imports(&manifest).values() {
            assert!(!dll_names.is_empty(), "{stem}: an import DLL with no names");
        }
    }
}

#[test]
fn exports_manifest_declares_each_entry_kind() {
    let manifest = manifest("exports");
    assert!(field(field(&manifest, "image"), "entry_point").as_bool() == Some(true));
    assert_eq!(text(field(&manifest, "entry"), "kind"), "DllMain");
    let exports = array(&manifest, "exports");
    let ordinals: Vec<u64> = exports
        .iter()
        .map(|export| number(export, "ordinal"))
        .collect();
    assert!(
        ordinals.windows(2).all(|pair| pair[0] < pair[1]),
        "ordinals sorted"
    );
    let unused: Vec<u64> = array(&manifest, "unused_ordinals")
        .iter()
        .map(|ordinal| ordinal.as_u64().unwrap())
        .collect();
    assert!(unused.iter().all(|ordinal| !ordinals.contains(ordinal)));

    let directory = field(&manifest, "export_directory");
    let base = number(directory, "ordinal_base");
    let highest = *ordinals.last().unwrap();
    assert_eq!(
        number(directory, "declared_address_count"),
        highest - base + 1
    );
    let named = exports
        .iter()
        .filter(|export| !field(export, "name").is_null())
        .count();
    assert_eq!(number(directory, "declared_name_count"), named as u64);

    let mut kinds = BTreeSet::new();
    for export in exports {
        let kind = text(export, "kind");
        kinds.insert(kind);
        let key = text(export, "entry_id_key");
        let unnamed = field(export, "name").is_null();
        assert_eq!(key, if unnamed { "ordinal" } else { "name" }, "{export}");
        match kind {
            "code" => assert!(export.get("function").is_some(), "{export}"),
            "data" => assert!(!hex_bytes(text(export, "bytes_hex")).is_empty()),
            "forwarder" => {
                let target = text(export, "forwarder");
                assert!(target.contains('.') && export.get("function").is_none());
            }
            other => panic!("unknown export kind {other}"),
        }
    }
    assert_eq!(kinds, BTreeSet::from(["code", "data", "forwarder"]));
    assert!(exports.iter().any(|export| field(export, "name").is_null()));
    assert!(!array(&manifest, "tls_callbacks").is_empty());
    // Two names for one function: the alias case.
    let mut by_function = BTreeMap::<&str, usize>::new();
    for export in exports {
        if let Some(function) = export.get("function").and_then(Value::as_str) {
            *by_function.entry(function).or_default() += 1;
        }
    }
    assert!(by_function.values().any(|&count| count > 1));
}

#[test]
fn endpoints_manifest_values_follow_their_definitions() {
    let manifest = manifest("endpoints");
    let declared = imports(&manifest);
    let mut kinds = BTreeSet::new();
    for endpoint in array(&manifest, "endpoints") {
        let kind = text(endpoint, "kind");
        kinds.insert(kind);
        // Every API the manifest names is in its import table.
        let mut apis = vec![text(endpoint, "api")];
        if let Some(api) = endpoint.get("name_builder") {
            apis.push(api.as_str().expect("name_builder"));
        }
        if let Some(ioctl) = endpoint.get("ioctl") {
            apis.push(text(ioctl, "api"));
        }
        for api in apis {
            let (dll, name) = api.split_once('!').expect("api is dll!name");
            assert!(
                declared
                    .get(&format!("{dll}.dll"))
                    .is_some_and(|names| names.contains(name)),
                "{api} is not in the import table"
            );
        }
        match kind {
            "named_pipe" => {
                assert_names_match(endpoint, "open_mode", "open_mode_names");
                assert_names_match(endpoint, "pipe_mode", "pipe_mode_names");
                let reject =
                    number(endpoint, "pipe_mode") & named_value("PIPE_REJECT_REMOTE_CLIENTS");
                assert_eq!(
                    field(endpoint, "reject_remote_clients").as_bool(),
                    Some(reject != 0)
                );
                let unresolved = field(endpoint, "name").is_null();
                assert_eq!(
                    endpoint.get("diagnostic").and_then(Value::as_str),
                    unresolved.then_some("NameUnresolved"),
                    "a pipe has a diagnostic exactly when its name is unresolved"
                );
                if !unresolved {
                    assert!(text(endpoint, "name").starts_with(r"\\.\pipe\"));
                }
            }
            "rpc_interface" => {
                assert_names_match(endpoint, "flags", "flag_names");
                assert_eq!(
                    guid(endpoint, "transfer_syntax"),
                    NDR_SYNTAX.parse().unwrap()
                );
                assert_eq!(
                    number(endpoint, "structure_length"),
                    RPC_SERVER_INTERFACE_X64
                );
                assert!(!guid(endpoint, "interface").is_nil());
                assert_eq!(array(endpoint, "interface_version").len(), 2);
            }
            "com_class_object" => {
                assert!(!guid(endpoint, "clsid").is_nil());
                assert_names_match(endpoint, "cls_context", "cls_context_names");
                assert_names_match(endpoint, "registration_flags", "registration_flag_names");
                assert_eq!(strings(endpoint, "class_factory_vtable").len(), 5);
            }
            "device_client" => {
                let ioctl = field(endpoint, "ioctl");
                let code = number(ioctl, "code");
                let fields = (number(ioctl, "device_type") << 16)
                    | (number(ioctl, "access") << 14)
                    | (number(ioctl, "function") << 2)
                    | number(ioctl, "method");
                assert_eq!(code, fields, "CTL_CODE fields of {ioctl}");
                assert_eq!(text(ioctl, "code_hex"), format!("{code:#x}"));
                assert_eq!(
                    named_value(text(ioctl, "method_name")),
                    number(ioctl, "method")
                );
                assert_eq!(
                    named_value(text(ioctl, "access_name")),
                    number(ioctl, "access")
                );
                assert!(text(endpoint, "device_path").starts_with(r"\\.\"));
            }
            _ => {}
        }
    }
    let expected = [
        "com_class_object",
        "device_client",
        "named_pipe",
        "rpc_interface",
        "rpc_protseq",
        "service",
        "service_handler",
        "window_class",
    ];
    assert_eq!(kinds, BTreeSet::from(expected));
}

#[test]
fn com_server_manifest_slots_follow_their_interfaces() {
    let manifest = manifest("com_server");
    let interfaces: BTreeMap<&str, &Value> = array(&manifest, "interfaces")
        .iter()
        .map(|interface| (text(interface, "name"), interface))
        .collect();
    let mut guids = BTreeSet::new();
    for interface in interfaces.values() {
        assert!(guids.insert(guid(interface, "iid")), "duplicate IID");
        let methods = strings(interface, "methods");
        assert_eq!(&methods[..3], ["QueryInterface", "AddRef", "Release"]);
    }
    let custom = interfaces
        .values()
        .filter(|interface| field(interface, "system").as_bool() == Some(false))
        .count();
    let classes = array(&manifest, "classes");
    assert_eq!(
        (classes.len(), custom),
        (2, 3),
        "two classes, three interfaces"
    );
    for class in classes {
        assert!(guids.insert(guid(class, "clsid")), "duplicate CLSID");
        let name = text(class, "name");
        let factory = field(class, "factory");
        let object = field(class, "object");
        let factory_vtables = array(factory, "vtables");
        assert_eq!(factory_vtables.len(), 1);
        assert_eq!(text(&factory_vtables[0], "interface"), "IClassFactory");
        assert_eq!(
            strings(&factory_vtables[0], "slots")[3],
            text(factory, "create_instance")
        );
        assert_eq!(text(object, "rtti_type"), format!(".?AV{name}@@"));
        let implemented = strings(object, "interfaces");
        let mut offsets = BTreeSet::new();
        for (owner, vtable) in factory_vtables
            .iter()
            .map(|vtable| (text(factory, "rtti_type"), vtable))
            .chain(
                array(object, "vtables")
                    .iter()
                    .map(|vtable| (text(object, "rtti_type"), vtable)),
            )
        {
            let interface = text(vtable, "interface");
            let methods = strings(interfaces[interface], "methods");
            let slots = strings(vtable, "slots");
            assert_eq!(slots.len(), methods.len(), "{owner} {interface}");
            // `?Method@Class@@` names each slot's method and owning class.
            let class = owner.trim_start_matches(".?AV").trim_end_matches("@@");
            for (slot, method) in slots.iter().zip(&methods) {
                assert!(
                    slot.starts_with(&format!("?{method}@{class}@@")),
                    "{slot} is not {class}::{method}"
                );
            }
            if owner == text(object, "rtti_type") {
                assert!(implemented.contains(&interface), "{name} lists {interface}");
                assert!(offsets.insert(number(vtable, "object_offset")));
            }
        }
    }
}

/// The record format documented at the top of `harness_target.c`, written
/// from that comment rather than from the C code.
fn parse_record_model(data: &[u8], results: &Value) -> i64 {
    let error = |name: &str| {
        field(results, name)
            .as_i64()
            .unwrap_or_else(|| panic!("result {name} is not a number"))
    };
    let Some(header) = data.get(..4) else {
        return error("short");
    };
    if u16::from_le_bytes([header[0], header[1]]) != 0x5241 {
        return error("magic");
    }
    let version = header[2];
    if !matches!(version, 1 | 2) {
        return error("version");
    }
    let count = header[3];
    if count > 8 {
        return error("count");
    }
    let mut rest = &data[4..];
    let mut sum = 0u32;
    for _ in 0..count {
        let Some((&[_tag, length], tail)) = rest.split_first_chunk::<2>() else {
            return error("field");
        };
        let Some((bytes, tail)) = tail.split_at_checked(usize::from(length)) else {
            return error("field");
        };
        sum = bytes
            .iter()
            .fold(sum, |sum, &byte| sum.wrapping_add(u32::from(byte)));
        rest = tail;
    }
    if version == 2 {
        let Some((checksum, tail)) = rest.split_first_chunk::<4>() else {
            return error("checksum");
        };
        if u32::from_le_bytes(*checksum) != sum {
            return error("checksum");
        }
        rest = tail;
    }
    if !rest.is_empty() {
        return error("trailing");
    }
    i64::from(count)
}

#[test]
fn harness_target_seeds_follow_the_documented_format() {
    let manifest = manifest("harness_target");
    let targets = array(&manifest, "harness_targets");
    assert_eq!(targets.len(), 1);
    let target = &targets[0];
    let format = field(target, "format");
    assert_eq!(number(format, "magic"), 0x5241);
    assert_eq!(number(format, "max_fields"), 8);
    let parameters = array(target, "parameters");
    assert_eq!(parameters.len(), 2);
    assert_eq!(number(&parameters[0], "length_parameter"), 1);
    assert_eq!(text(&parameters[1], "role"), "input_length");
    assert_eq!(
        strings(target, "shapes"),
        ["libfuzzer", "persistent_loop", "replay"]
    );
    let results = field(target, "results");
    let mut outcomes = BTreeSet::new();
    for seed in array(target, "seeds") {
        let bytes = hex_bytes(text(seed, "hex"));
        let expected = field(seed, "result").as_i64().expect("seed result");
        assert_eq!(
            parse_record_model(&bytes, results),
            expected,
            "seed {}",
            text(seed, "name")
        );
        outcomes.insert(expected);
    }
    // Every error the format defines has a seed, except the null pointer,
    // which no byte string can be; and so do 0, 1, and 2 fields.
    for (name, code) in results.as_object().expect("results is an object") {
        let code = code.as_i64().expect("result code");
        assert_eq!(outcomes.contains(&code), name != "null", "seeds for {name}");
    }
    for count in 0..=2 {
        assert!(outcomes.contains(&count), "no seed with {count} fields");
    }
}

#[test]
fn surface_fixture_sources_include_no_headers() {
    for (source, _) in FIXTURES {
        let path = fixture_dir().join(source);
        let body = fs::read_to_string(&path).unwrap();
        assert!(
            !body
                .lines()
                .any(|line| line.trim_start().starts_with("#include")),
            "{source} includes a header, so its build would need a Windows SDK"
        );
        assert!(
            body.contains("never loaded or run"),
            "{source} must say that it is never loaded"
        );
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
mod builds {
    //! The ignored, MSVC-gated half: build each fixture, read the image, and
    //! compare it with the manifest.

    use super::{
        BUILDS, NDR_SYNTAX, RPC_SERVER_INTERFACE_X64, array, corpus, field, guid, hex_bytes,
        imports, manifest, msvc, number, strings, text,
    };
    use aletheia_core::analysis::AnalysisSnapshot;
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::debug_types::PublicSymbols;
    use aletheia_core::guid::Guid;
    use aletheia_core::pe::metadata::{ExportKind, ImportSymbol, Report};
    use aletheia_core::pe::{self, PeInfo};
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
        OpAccess, OpKind, Register,
    };
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    /// How a `NOT RUN` line names the librarian the endpoints build needs.
    const MSVC_X64_LIB: &str = "the MSVC x64 librarian (lib.exe beside cl.exe)";
    /// Lines of tool output searched for a version banner.
    const MAX_BANNER_LINES: usize = 8;

    struct Tools {
        cl: PathBuf,
        link: PathBuf,
    }

    /// `cl` and the `link` beside it, or `None` after a `NOT RUN` line.
    #[track_caller]
    fn tools() -> Option<Tools> {
        let cl = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl())?;
        let link = corpus::require_found(msvc::MSVC_X64_LINK, sibling(&cl, "link.exe"))?;
        Some(Tools { cl, link })
    }

    fn sibling(cl: &Path, name: &str) -> Option<PathBuf> {
        let path = cl.with_file_name(name);
        path.is_file().then_some(path)
    }

    /// The first banner line containing "Version" that `tool` prints when run
    /// with no arguments (the MSVC tools print it before their usage text).
    fn tool_version(tool: &Path) -> String {
        let output = Command::new(tool)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("LINK")
            .env_remove("_LINK_")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{} could not start: {error}", tool.display()));
        let banner = [&output.stderr, &output.stdout]
            .into_iter()
            .flat_map(|stream| {
                String::from_utf8_lossy(stream)
                    .lines()
                    .take(MAX_BANNER_LINES)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .find(|line| line.contains("Version"));
        banner.map_or_else(
            || format!("{}: no version banner", tool.display()),
            |line| line.trim().to_owned(),
        )
    }

    fn record_versions(fixture: &str, tools: &[&Path]) {
        for tool in tools {
            println!("{fixture} tool version: {}", tool_version(tool));
        }
    }

    fn run(command: &mut Command) -> Output {
        let output = command
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"));
        assert!(
            output.status.success(),
            "{command:?} exited {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        output
    }

    /// `msvc::build_fixture`'s commands without `/NOENTRY`, so the entry the
    /// source names with an `/ENTRY` directive is kept.
    fn build_with_entry(
        tools: &Tools,
        source: &Path,
        output: &Path,
        optimization: &str,
    ) -> PathBuf {
        let stem = source.file_stem().unwrap().to_str().unwrap();
        run(Command::new(&tools.cl)
            .current_dir(output)
            .env_remove("CL")
            .env_remove("_CL_")
            .args(["/nologo", "/c", optimization, "/GS-", "/Zl"])
            .arg(format!("/Fo{stem}.obj"))
            .arg(source)
            .arg("/Z7"));
        run(Command::new(&tools.link)
            .current_dir(output)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .args([
                "/NOLOGO",
                "/DLL",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
            ])
            .arg(format!("/OUT:{stem}.dll"))
            .arg(format!("{stem}.obj"))
            .arg("/DEBUG:FULL")
            .arg(format!("/PDB:{stem}.pdb")));
        output.join(format!("{stem}.dll"))
    }

    /// One import library per DLL in the manifest's import table, made with
    /// `lib /DEF` from a module-definition file written into `output`.
    fn import_libraries(lib: &Path, manifest: &Value, output: &Path) -> Vec<PathBuf> {
        imports(manifest)
            .into_iter()
            .map(|(dll, names)| {
                let stem = dll.trim_end_matches(".dll");
                let mut definition = format!("LIBRARY {dll}\nEXPORTS\n");
                for name in names {
                    definition.push_str(&format!("  {name}\n"));
                }
                fs::write(output.join(format!("{stem}.def")), definition).unwrap();
                run(Command::new(lib)
                    .current_dir(output)
                    .args(["/NOLOGO", "/MACHINE:X64"])
                    .arg(format!("/DEF:{stem}.def"))
                    .arg(format!("/OUT:{stem}.lib")));
                output.join(format!("{stem}.lib"))
            })
            .collect()
    }

    /// One built image, read back with the crate's parsers.
    struct Image {
        build: &'static str,
        raw: Vec<u8>,
        pe: PeInfo,
        metadata: Report,
        publics: PublicSymbols,
    }

    impl Image {
        fn read(dll: &Path, build: &'static str) -> Self {
            let raw = fs::read(dll).unwrap();
            let pdb = fs::read(dll.with_extension("pdb")).unwrap();
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
            let publics = snapshot
                .pdb_public_symbols(&pdb, Cancellation::NEVER)
                .unwrap();
            let pe = pe::parse_bytes(&raw);
            assert!(pe.ok, "{build}: {:?}", pe.error);
            assert_eq!(pe.machine, 0x8664, "{build}: x64");
            assert!(pe.is_dll, "{build}: a DLL");
            Self {
                build,
                raw,
                pe,
                metadata,
                publics,
            }
        }

        /// The one RVA whose PDB publics include `name`, in executable code.
        fn function(&self, name: &str) -> u32 {
            let rvas: Vec<u32> = self
                .publics
                .functions
                .iter()
                .filter(|function| function.symbols.iter().any(|symbol| symbol.name == name))
                .map(|function| function.rva)
                .collect();
            assert_eq!(
                rvas.len(),
                1,
                "{}: PDB publics for {name}: {rvas:x?}",
                self.build
            );
            let rva = rvas[0];
            assert!(
                self.pe
                    .sections
                    .iter()
                    .any(|section| section.executable && section.contains_rva(rva)),
                "{}: {name} at {rva:#x} is not in code",
                self.build
            );
            rva
        }

        /// The bytes of `name` up to the next public function or the end of
        /// its section, for searching the function's immediates.
        fn function_bytes(&self, name: &str) -> &[u8] {
            let rva = self.function(name);
            let section = self
                .pe
                .sections
                .iter()
                .find(|section| section.contains_rva(rva))
                .unwrap();
            let end = self
                .publics
                .functions
                .iter()
                .map(|function| function.rva)
                .filter(|&next| next > rva)
                .min()
                .unwrap_or(section.vaddr + section.vsize.min(section.raw_size))
                .min(section.vaddr + section.vsize.min(section.raw_size));
            let start = self.offset(rva).unwrap();
            &self.raw[start..start + (end - rva) as usize]
        }

        fn va(&self, rva: u32) -> u64 {
            self.pe.image_base + u64::from(rva)
        }

        fn offset(&self, rva: u32) -> Option<usize> {
            self.pe.sections.iter().find_map(|section| {
                let delta = rva.checked_sub(section.vaddr)?;
                (delta < section.raw_size.min(section.vsize))
                    .then(|| (section.raw_ptr + delta) as usize)
            })
        }

        fn rva_of_offset(&self, offset: usize) -> Option<u32> {
            let offset = u32::try_from(offset).ok()?;
            self.pe.sections.iter().find_map(|section| {
                let delta = offset.checked_sub(section.raw_ptr)?;
                (delta < section.raw_size).then_some(section.vaddr + delta)
            })
        }

        fn in_data(&self, offset: usize) -> bool {
            self.rva_of_offset(offset).is_some_and(|rva| {
                self.pe
                    .sections
                    .iter()
                    .any(|section| !section.executable && section.contains_rva(rva))
            })
        }

        fn u32_at(&self, offset: usize) -> u32 {
            u32::from_le_bytes(self.raw[offset..offset + 4].try_into().unwrap())
        }

        fn u64_at(&self, offset: usize) -> u64 {
            u64::from_le_bytes(self.raw[offset..offset + 8].try_into().unwrap())
        }

        /// The file offset a pointer field holds, through the preferred base.
        fn pointer_target(&self, offset: usize) -> Option<usize> {
            let va = self.u64_at(offset);
            let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
            self.offset(rva)
        }

        /// Every file offset where `needle` occurs.
        fn find_all(&self, needle: &[u8]) -> Vec<usize> {
            self.raw
                .windows(needle.len())
                .enumerate()
                .filter(|(_, window)| *window == needle)
                .map(|(offset, _)| offset)
                .collect()
        }

        /// Offsets of `text` as a NUL-terminated UTF-16LE string in data.
        fn wide_strings(&self, text: &str) -> Vec<usize> {
            let mut needle: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            needle.extend([0, 0]);
            self.find_all(&needle)
                .into_iter()
                .filter(|&offset| self.in_data(offset))
                .collect()
        }

        fn guid_offsets(&self, guid: Guid) -> Vec<usize> {
            self.find_all(&guid.to_bytes())
                .into_iter()
                .filter(|&offset| self.in_data(offset))
                .collect()
        }

        /// The import table as `dll -> names`, DLL names lower-cased.
        fn imports(&self) -> BTreeMap<String, BTreeSet<String>> {
            let mut table = BTreeMap::new();
            if let Some(fingerprint) = &self.metadata.import_fingerprint {
                for module in &fingerprint.modules {
                    let names: &mut BTreeSet<String> = table
                        .entry(module.library.to_ascii_lowercase())
                        .or_default();
                    for entry in &module.entries {
                        match &entry.symbol {
                            ImportSymbol::Name { text, .. } => {
                                names.insert(text.clone());
                            }
                            other => panic!("{}: unexpected import {other:?}", self.build),
                        }
                    }
                }
            }
            table
        }

        /// Exported names with their target RVAs.
        fn named_exports(&self) -> BTreeMap<String, u32> {
            let exports = self.metadata.exports.as_ref().expect("an export table");
            exports
                .entries
                .iter()
                .flat_map(|export| {
                    export
                        .names
                        .iter()
                        .map(move |name| (name.text.clone(), export.target_rva))
                })
                .collect()
        }

        /// Checks shared by every fixture: functions, imports, the entry.
        fn check_common(&self, manifest: &Value) {
            for name in strings(manifest, "functions") {
                self.function(name);
            }
            assert_eq!(self.imports(), imports(manifest), "{}: imports", self.build);
            let image = field(manifest, "image");
            if field(image, "entry_point").as_bool() == Some(false) {
                assert_eq!(self.pe.entry_rva, 0, "{}: no entry point", self.build);
            }
            assert!(
                !self.publics.functions.is_empty(),
                "{}: the PDB has public functions",
                self.build
            );
        }

        /// For fixtures whose `exports` is a list of code export names.
        fn check_code_exports(&self, manifest: &Value) {
            let expected: BTreeMap<String, u32> = strings(manifest, "exports")
                .into_iter()
                .map(|name| (name.to_owned(), self.function(name)))
                .collect();
            assert_eq!(self.named_exports(), expected, "{}: exports", self.build);
            let exports = self.metadata.exports.as_ref().unwrap();
            assert!(
                exports
                    .entries
                    .iter()
                    .all(|export| export.kind == ExportKind::Code),
                "{}: only code exports",
                self.build
            );
        }
    }

    /// Builds `source` at each optimization level with `build` and returns
    /// the images; the scratch directory goes when the test ends.
    fn build_all(
        source: &str,
        mut build: impl FnMut(&Path, &Path, &'static str) -> Option<PathBuf>,
    ) -> Option<Vec<Image>> {
        let scratch = msvc::new_scratch();
        let source = super::fixture_dir().join(source);
        let mut images = Vec::new();
        for optimization in BUILDS {
            let directory = scratch.join(&optimization[1..]);
            fs::create_dir(&directory).unwrap();
            let dll = build(&source, &directory, optimization)?;
            images.push(Image::read(&dll, optimization));
        }
        Some(images)
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe)"]
    fn exports_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("exports.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("exports");
        let images = build_all("exports.c", |source, directory, optimization| {
            Some(build_with_entry(&tools, source, directory, optimization))
        })
        .unwrap();
        for image in &images {
            image.check_common(&manifest);
            let build = image.build;
            let entry = field(&manifest, "entry");
            assert_eq!(
                image.pe.entry_rva,
                image.function(text(entry, "function")),
                "{build}: entry"
            );

            let tls = image.metadata.tls.as_ref().expect("a TLS directory");
            let callbacks: Vec<u32> = tls
                .callbacks
                .iter()
                .map(|callback| callback.target.rva.unwrap())
                .collect();
            let expected: Vec<u32> = array(&manifest, "tls_callbacks")
                .iter()
                .enumerate()
                .map(|(index, callback)| {
                    assert_eq!(number(callback, "index"), index as u64);
                    image.function(text(callback, "function"))
                })
                .collect();
            assert_eq!(callbacks, expected, "{build}: TLS callbacks");

            let exports = image.metadata.exports.as_ref().expect("an export table");
            let directory = field(&manifest, "export_directory");
            assert_eq!(
                u64::from(exports.declared_address_count),
                number(directory, "declared_address_count")
            );
            assert_eq!(
                u64::from(exports.declared_name_count),
                number(directory, "declared_name_count")
            );
            let listed = array(&manifest, "exports");
            let ordinals: Vec<u64> = exports
                .entries
                .iter()
                .map(|export| u64::from(export.ordinal))
                .collect();
            let expected: Vec<u64> = listed
                .iter()
                .map(|export| number(export, "ordinal"))
                .collect();
            assert_eq!(ordinals, expected, "{build}: export ordinals");
            for (export, listed) in exports.entries.iter().zip(listed) {
                let names: Vec<&str> = export.names.iter().map(|name| name.text.as_str()).collect();
                let expected: Vec<&str> = field(listed, "name").as_str().into_iter().collect();
                assert_eq!(
                    names, expected,
                    "{build}: names of ordinal {}",
                    export.ordinal
                );
                match text(listed, "kind") {
                    "code" => {
                        assert_eq!(export.kind, ExportKind::Code, "{build}: {listed}");
                        assert_eq!(export.target_rva, image.function(text(listed, "function")));
                    }
                    "data" => {
                        assert_eq!(export.kind, ExportKind::Data, "{build}: {listed}");
                        let bytes = hex_bytes(text(listed, "bytes_hex"));
                        let start = image.offset(export.target_rva).unwrap();
                        assert_eq!(&image.raw[start..start + bytes.len()], bytes.as_slice());
                    }
                    "forwarder" => {
                        assert_eq!(export.kind, ExportKind::Forwarder, "{build}: {listed}");
                        assert_eq!(export.forwarder.as_deref(), Some(text(listed, "forwarder")));
                    }
                    other => panic!("unknown export kind {other}"),
                }
            }
            println!(
                "exports.c {build}: entry {:#x}, {} exports, {} TLS callback(s)",
                image.pe.entry_rva,
                exports.entries.len(),
                callbacks.len()
            );
        }
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe, link.exe, and lib.exe)"]
    fn endpoints_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        let Some(lib) = corpus::require_found(MSVC_X64_LIB, sibling(&tools.cl, "lib.exe")) else {
            return;
        };
        record_versions("endpoints.c", &[&tools.cl, &tools.link, &lib]);
        let manifest = manifest("endpoints");
        let Some(images) = build_all("endpoints.c", |source, directory, optimization| {
            let libraries = import_libraries(&lib, &manifest, directory);
            msvc::build_fixture(
                &tools.cl,
                source,
                directory,
                optimization,
                true,
                &libraries,
                &[],
            )
        }) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        for image in &images {
            image.check_common(&manifest);
            image.check_code_exports(&manifest);
            let build = image.build;
            for endpoint in array(&manifest, "endpoints") {
                check_endpoint(image, endpoint);
            }
            println!(
                "endpoints.c {build}: {} endpoints checked",
                array(&manifest, "endpoints").len()
            );
        }
    }

    fn check_endpoint(image: &Image, endpoint: &Value) {
        let build = image.build;
        image.function(text(endpoint, "site_function"));
        check_call_site(image, endpoint);
        let mut wide = Vec::new();
        for key in [
            "name",
            "format",
            "class_name",
            "service_name",
            "protseq",
            "endpoint",
            "device_path",
        ] {
            if let Some(value) = endpoint.get(key).and_then(Value::as_str) {
                wide.push(value);
            }
        }
        for value in wide {
            assert!(
                !image.wide_strings(value).is_empty(),
                "{build}: no UTF-16 string {value:?} in data"
            );
        }
        match text(endpoint, "kind") {
            "named_pipe" if field(endpoint, "name").is_null() => {
                // Only the format exists in the image, never a whole name.
                let format = text(endpoint, "format");
                let prefix = format.split('%').next().unwrap();
                let complete = image.wide_strings(&format!("{prefix}0"));
                assert!(
                    complete.is_empty(),
                    "{build}: a built pipe name is in the image"
                );
            }
            "service" => {
                let main = image.va(image.function(text(endpoint, "service_main")));
                let found = image
                    .wide_strings(text(endpoint, "service_name"))
                    .into_iter()
                    .filter_map(|offset| image.rva_of_offset(offset))
                    .any(|rva| {
                        let mut entry = image.va(rva).to_le_bytes().to_vec();
                        entry.extend(main.to_le_bytes());
                        entry.extend([0; 16]);
                        !image.find_all(&entry).is_empty()
                    });
                assert!(
                    found,
                    "{build}: no SERVICE_TABLE_ENTRYW array for {endpoint}"
                );
            }
            "rpc_interface" => check_rpc_interface(image, endpoint),
            "com_class_object" => {
                let clsid = guid(endpoint, "clsid");
                assert_eq!(image.guid_offsets(clsid).len(), 1, "{build}: CLSID {clsid}");
                let table: Vec<u8> = strings(endpoint, "class_factory_vtable")
                    .into_iter()
                    .flat_map(|name| image.va(image.function(name)).to_le_bytes())
                    .collect();
                assert_eq!(
                    image.find_all(&table).len(),
                    1,
                    "{build}: one class-factory vtable in slot order"
                );
            }
            "device_client" => {
                let code = number(field(endpoint, "ioctl"), "code") as u32;
                let bytes = image.function_bytes(text(endpoint, "site_function"));
                assert!(
                    bytes.windows(4).any(|window| window == code.to_le_bytes()),
                    "{build}: IOCTL {code:#x} is not an immediate in its site function"
                );
            }
            _ => {}
        }
    }

    /// The hand-declared `RPC_SERVER_INTERFACE`: one copy, its length, ids,
    /// versions, and dispatch table, read field by field from the image.
    fn check_rpc_interface(image: &Image, endpoint: &Value) {
        let build = image.build;
        let interface = guid(endpoint, "interface");
        let candidates: Vec<usize> = image
            .guid_offsets(interface)
            .into_iter()
            .filter(|&offset| {
                offset >= 4 && u64::from(image.u32_at(offset - 4)) == RPC_SERVER_INTERFACE_X64
            })
            .collect();
        assert_eq!(
            candidates.len(),
            1,
            "{build}: interface structures {candidates:?}"
        );
        let start = candidates[0] - 4;
        assert_eq!(
            u64::from(image.u32_at(start)),
            number(endpoint, "structure_length")
        );
        let version = |offset: usize| {
            [
                u64::from(u16::from_le_bytes([
                    image.raw[offset],
                    image.raw[offset + 1],
                ])),
                u64::from(u16::from_le_bytes([
                    image.raw[offset + 2],
                    image.raw[offset + 3],
                ])),
            ]
        };
        let listed = |key| -> Vec<u64> {
            array(endpoint, key)
                .iter()
                .map(|value| value.as_u64().unwrap())
                .collect()
        };
        assert_eq!(version(start + 20).to_vec(), listed("interface_version"));
        let syntax = Guid::from_slice(&image.raw[start + 24..]).unwrap();
        assert_eq!(syntax, guid(endpoint, "transfer_syntax"));
        assert_eq!(syntax, NDR_SYNTAX.parse().unwrap());
        assert_eq!(
            version(start + 40).to_vec(),
            listed("transfer_syntax_version")
        );
        // DispatchTable at 0x30; InterpreterInfo at 0x50 is null (no MIDL).
        assert_eq!(
            image.u64_at(start + 0x50),
            0,
            "{build}: no MIDL server info"
        );
        let table = image
            .pointer_target(start + 0x30)
            .expect("a dispatch table pointer");
        let dispatch = strings(endpoint, "dispatch");
        assert_eq!(image.u32_at(table) as usize, dispatch.len());
        let functions = image.pointer_target(table + 8).expect("dispatch functions");
        for (index, name) in dispatch.iter().enumerate() {
            assert_eq!(
                image.u64_at(functions + 8 * index),
                image.va(image.function(name)),
                "{build}: dispatch slot {index}"
            );
        }
    }

    // ---- call-site arguments ---------------------------------------------
    //
    // The manifest's numbers and function references are the arguments of
    // one import call in the site function. A forward scan of that function's
    // code tracks constants, RIP-relative addresses, and stack bytes into
    // each call, carrying the state along forward branches, and reads the
    // Win64 arguments there: RCX, RDX, R8, R9, then the stack slots above
    // the callee's home space.

    /// What an argument holds at a call, as far as the scan tracks it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Known {
        /// A constant, or an address formed RIP-relative.
        Value(u64),
        /// An address in the site function's frame, as an offset from the
        /// stack pointer at function entry.
        Stack(i64),
    }

    /// What the scan knows at one instruction.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Frame {
        /// The stack pointer, as an offset from its value at entry.
        rsp: Option<i64>,
        /// General registers, by full 64-bit register.
        registers: BTreeMap<Register, Known>,
        /// Vector registers, by full register, as their low 16 bytes.
        vectors: BTreeMap<Register, [u8; 16]>,
        /// Known stack bytes, by offset from the stack pointer at entry.
        stack: BTreeMap<i64, u8>,
    }

    /// Where an instruction's memory operand lies.
    enum Place {
        /// Not addressed from RSP.
        Elsewhere,
        /// Addressed from RSP while its value is not known.
        UnknownStack,
        Stack(i64),
    }

    const VOLATILE: [Register; 7] = [
        Register::RAX,
        Register::RCX,
        Register::RDX,
        Register::R8,
        Register::R9,
        Register::R10,
        Register::R11,
    ];
    const ARGUMENT_REGISTERS: [Register; 4] =
        [Register::RCX, Register::RDX, Register::R8, Register::R9];

    impl Frame {
        fn entry() -> Self {
            Self {
                rsp: Some(0),
                registers: BTreeMap::new(),
                vectors: BTreeMap::new(),
                stack: BTreeMap::new(),
            }
        }

        /// What both predecessors of a join agree on.
        fn meet(&self, other: &Self) -> Self {
            fn common<K: Ord + Copy, V: PartialEq + Copy>(
                a: &BTreeMap<K, V>,
                b: &BTreeMap<K, V>,
            ) -> BTreeMap<K, V> {
                a.iter()
                    .filter(|(key, value)| b.get(key) == Some(value))
                    .map(|(key, value)| (*key, *value))
                    .collect()
            }
            Self {
                rsp: self.rsp.filter(|&rsp| other.rsp == Some(rsp)),
                registers: common(&self.registers, &other.registers),
                vectors: common(&self.vectors, &other.vectors),
                stack: common(&self.stack, &other.stack),
            }
        }

        fn stack_bytes<const N: usize>(&self, offset: i64) -> Option<[u8; N]> {
            let mut bytes = [0; N];
            for (index, byte) in bytes.iter_mut().enumerate() {
                *byte = *self.stack.get(&(offset + index as i64))?;
            }
            Some(bytes)
        }

        fn stack_u32(&self, offset: i64) -> Option<u32> {
            self.stack_bytes(offset).map(u32::from_le_bytes)
        }

        fn stack_u64(&self, offset: i64) -> Option<u64> {
            self.stack_bytes(offset).map(u64::from_le_bytes)
        }

        fn place(&self, instruction: &Instruction) -> Place {
            if instruction.memory_base() != Register::RSP
                || instruction.memory_index() != Register::None
            {
                return Place::Elsewhere;
            }
            match self.rsp {
                Some(rsp) => Place::Stack(rsp + instruction.memory_displacement64() as i64),
                None => Place::UnknownStack,
            }
        }

        /// Write `len` bytes at `place`; `bytes` of `None` makes them unknown.
        fn store(&mut self, place: Place, bytes: Option<&[u8]>, len: usize) {
            match place {
                Place::Elsewhere => {}
                Place::UnknownStack => self.stack.clear(),
                Place::Stack(offset) => {
                    for index in 0..len {
                        let at = offset + index as i64;
                        match bytes.and_then(|bytes| bytes.get(index)) {
                            Some(&byte) => {
                                self.stack.insert(at, byte);
                            }
                            None => {
                                self.stack.remove(&at);
                            }
                        }
                    }
                }
            }
        }

        /// Write a general register: a 32-bit write zero-extends, a narrower
        /// one leaves the register unknown.
        fn set(&mut self, register: Register, value: Option<Known>) {
            let full = register.full_register();
            self.vectors.remove(&full);
            if full == Register::RSP {
                self.rsp = None;
            }
            let value = match (register.size(), value) {
                (8, value) => value,
                (4, Some(Known::Value(value))) => Some(Known::Value(value & 0xffff_ffff)),
                _ => None,
            };
            match value {
                Some(value) => self.registers.insert(full, value),
                None => self.registers.remove(&full),
            };
        }

        /// The bytes a register operand holds, if known.
        fn register_bytes(&self, register: Register) -> Option<[u8; 16]> {
            let full = register.full_register();
            if let Some(vector) = self.vectors.get(&full) {
                return Some(*vector);
            }
            match self.registers.get(&full) {
                Some(Known::Value(value)) => {
                    let mut bytes = [0; 16];
                    bytes[..8].copy_from_slice(&value.to_le_bytes());
                    Some(bytes)
                }
                _ => None,
            }
        }
    }

    /// One import call in a site function.
    struct Call {
        api: String,
        /// The callee's stack pointer at its entry, as an offset from the
        /// site function's: below a `call`, or the same for a tail `jmp`.
        callee_rsp: Option<i64>,
        frame: Frame,
    }

    impl Call {
        /// Argument `index` (from 0) as a register or a stack quadword.
        fn argument(&self, index: usize) -> Option<Known> {
            match ARGUMENT_REGISTERS.get(index) {
                Some(register) => self.frame.registers.get(register).copied(),
                None => self
                    .frame
                    .stack_u64(self.stack_slot(index)?)
                    .map(Known::Value),
            }
        }

        /// Argument `index` as a 32-bit value.
        fn u32(&self, index: usize) -> Option<u64> {
            match ARGUMENT_REGISTERS.get(index) {
                Some(_) => match self.argument(index)? {
                    Known::Value(value) => Some(value & 0xffff_ffff),
                    Known::Stack(_) => None,
                },
                None => self.frame.stack_u32(self.stack_slot(index)?).map(u64::from),
            }
        }

        fn stack_slot(&self, index: usize) -> Option<i64> {
            Some(self.callee_rsp? + 0x28 + 8 * (index as i64 - 4))
        }
    }

    fn writes(access: OpAccess) -> bool {
        matches!(
            access,
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        )
    }

    impl Image {
        /// Import address table slots as `dll!name`, DLL names lower-cased
        /// without `.dll`, by slot VA.
        fn import_slots(&self) -> BTreeMap<u64, String> {
            let mut slots = BTreeMap::new();
            let Some(fingerprint) = &self.metadata.import_fingerprint else {
                return slots;
            };
            for module in &fingerprint.modules {
                let library = module.library.to_ascii_lowercase();
                let library = library.trim_end_matches(".dll");
                for entry in &module.entries {
                    if let (Some(rva), ImportSymbol::Name { text, .. }) =
                        (entry.slot_rva, &entry.symbol)
                    {
                        slots.insert(self.va(rva), format!("{library}!{text}"));
                    }
                }
            }
            slots
        }

        /// VAs of `text` as a NUL-terminated UTF-16LE string in data.
        fn string_vas(&self, text: &str) -> BTreeSet<u64> {
            self.wide_strings(text)
                .into_iter()
                .filter_map(|offset| self.rva_of_offset(offset))
                .map(|rva| self.va(rva))
                .collect()
        }

        /// The file offset of a VA in a file-backed section.
        fn va_offset(&self, va: u64) -> Option<usize> {
            let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
            self.offset(rva)
        }

        fn data_u64(&self, va: u64) -> Option<u64> {
            let offset = self.va_offset(va)?;
            self.raw
                .get(offset..offset + 8)
                .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
        }

        /// Every import call in function `name`, with what the scan knows
        /// at each.
        fn calls(&self, name: &str) -> Vec<Call> {
            let slots = self.import_slots();
            let start = self.va(self.function(name));
            let code = self.function_bytes(name);
            let end = start + code.len() as u64;
            let mut decoder = Decoder::with_ip(64, code, start, DecoderOptions::NONE);
            let mut factory = InstructionInfoFactory::new();
            let mut pending: BTreeMap<u64, Frame> = BTreeMap::new();
            let mut falls_through = Some(Frame::entry());
            let mut calls = Vec::new();
            while decoder.can_decode() {
                let instruction = decoder.decode();
                let incoming = pending.remove(&instruction.ip());
                let mut frame = match (falls_through.take(), incoming) {
                    (Some(a), Some(b)) => a.meet(&b),
                    (Some(frame), None) | (None, Some(frame)) => frame,
                    // Not reached by a forward edge: padding, or code after
                    // a loop's back edge. Nothing is known there.
                    (None, None) => Frame {
                        rsp: None,
                        ..Frame::entry()
                    },
                };
                let import = (instruction.op0_kind() == OpKind::Memory
                    && instruction.is_ip_rel_memory_operand())
                .then(|| slots.get(&instruction.ip_rel_memory_address()))
                .flatten();
                let mut forward = |frame: &Frame| {
                    let target = instruction.near_branch_target();
                    if target > instruction.ip() && target < end {
                        let joined = match pending.get(&target) {
                            Some(other) => other.meet(frame),
                            None => frame.clone(),
                        };
                        pending.insert(target, joined);
                    }
                };
                match instruction.flow_control() {
                    FlowControl::Call | FlowControl::IndirectCall => {
                        if let Some(api) = import {
                            calls.push(Call {
                                api: api.clone(),
                                callee_rsp: frame.rsp.map(|rsp| rsp - 8),
                                frame: frame.clone(),
                            });
                        }
                        for register in VOLATILE {
                            frame.set(register, None);
                        }
                        // The callee may write any vector and its own
                        // stack arguments, and the buffers it was given.
                        frame.vectors.clear();
                        frame.stack.clear();
                        falls_through = Some(frame);
                    }
                    FlowControl::IndirectBranch => {
                        if let Some(api) = import {
                            calls.push(Call {
                                api: api.clone(),
                                callee_rsp: frame.rsp,
                                frame,
                            });
                        }
                    }
                    FlowControl::UnconditionalBranch => forward(&frame),
                    FlowControl::ConditionalBranch => {
                        forward(&frame);
                        falls_through = Some(frame);
                    }
                    FlowControl::Return | FlowControl::Interrupt | FlowControl::Exception => {}
                    _ => {
                        self.apply(&mut frame, &instruction, &mut factory);
                        falls_through = Some(frame);
                    }
                }
            }
            calls
        }

        /// The effect of one straight-line instruction on `frame`.
        fn apply(
            &self,
            frame: &mut Frame,
            instruction: &Instruction,
            factory: &mut InstructionInfoFactory,
        ) {
            let kind = |operand| instruction.op_kind(operand);
            let immediate = |operand| instruction.try_immediate(operand).ok();
            let same_registers = instruction.op_count() == 2
                && kind(0) == OpKind::Register
                && kind(1) == OpKind::Register
                && instruction.op0_register() == instruction.op1_register();
            let len = instruction.memory_size().size();
            match instruction.mnemonic() {
                Mnemonic::Mov if kind(0) == OpKind::Register => {
                    let value = match kind(1) {
                        OpKind::Register => frame
                            .registers
                            .get(&instruction.op1_register().full_register())
                            .copied(),
                        OpKind::Memory => None,
                        _ => immediate(1).map(Known::Value),
                    };
                    frame.set(instruction.op0_register(), value);
                }
                Mnemonic::Mov if kind(0) == OpKind::Memory => {
                    let bytes = match kind(1) {
                        OpKind::Register => frame.register_bytes(instruction.op1_register()),
                        _ => immediate(1).map(|value| {
                            let mut bytes = [0; 16];
                            bytes[..8].copy_from_slice(&value.to_le_bytes());
                            bytes
                        }),
                    };
                    let place = frame.place(instruction);
                    frame.store(place, bytes.as_ref().map(|bytes| &bytes[..]), len);
                }
                Mnemonic::Lea => {
                    let value = if instruction.is_ip_rel_memory_operand() {
                        Some(Known::Value(instruction.ip_rel_memory_address()))
                    } else {
                        match frame.place(instruction) {
                            Place::Stack(offset) => Some(Known::Stack(offset)),
                            _ => None,
                        }
                    };
                    frame.set(instruction.op0_register(), value);
                }
                Mnemonic::Xor | Mnemonic::Sub if same_registers => {
                    frame.set(instruction.op0_register(), Some(Known::Value(0)));
                }
                Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor if same_registers => {
                    frame
                        .vectors
                        .insert(instruction.op0_register().full_register(), [0; 16]);
                }
                Mnemonic::Movups
                | Mnemonic::Movaps
                | Mnemonic::Movupd
                | Mnemonic::Movapd
                | Mnemonic::Movdqu
                | Mnemonic::Movdqa => {
                    if kind(0) == OpKind::Memory {
                        let bytes = frame.register_bytes(instruction.op1_register());
                        let place = frame.place(instruction);
                        frame.store(place, bytes.as_ref().map(|bytes| &bytes[..]), len);
                    } else {
                        let bytes = match kind(1) {
                            OpKind::Register => frame.register_bytes(instruction.op1_register()),
                            _ if instruction.is_ip_rel_memory_operand() => self
                                .va_offset(instruction.ip_rel_memory_address())
                                .and_then(|offset| self.raw.get(offset..offset + 16))
                                .map(|bytes| bytes.try_into().unwrap()),
                            _ => None,
                        };
                        let full = instruction.op0_register().full_register();
                        match bytes {
                            Some(bytes) => frame.vectors.insert(full, bytes),
                            None => frame.vectors.remove(&full),
                        };
                    }
                }
                Mnemonic::And | Mnemonic::Or
                    if kind(0) == OpKind::Memory
                        && matches!(
                            (instruction.mnemonic(), immediate(1)),
                            (Mnemonic::And, Some(0)) | (Mnemonic::Or, Some(u64::MAX))
                        ) =>
                {
                    let fill = if instruction.mnemonic() == Mnemonic::And {
                        0
                    } else {
                        0xff
                    };
                    let place = frame.place(instruction);
                    frame.store(place, Some(&[fill; 16]), len);
                }
                Mnemonic::Sub | Mnemonic::Add
                    if kind(0) == OpKind::Register
                        && instruction.op0_register() == Register::RSP
                        && immediate(1).is_some() =>
                {
                    let delta = immediate(1).unwrap() as i64;
                    frame.rsp = frame.rsp.map(|rsp| {
                        if instruction.mnemonic() == Mnemonic::Sub {
                            rsp - delta
                        } else {
                            rsp + delta
                        }
                    });
                }
                Mnemonic::Push => {
                    let bytes = match kind(0) {
                        OpKind::Register => frame.register_bytes(instruction.op0_register()),
                        _ => None,
                    };
                    frame.rsp = frame.rsp.map(|rsp| rsp - 8);
                    let place = match frame.rsp {
                        Some(rsp) => Place::Stack(rsp),
                        None => Place::UnknownStack,
                    };
                    frame.store(place, bytes.as_ref().map(|bytes| &bytes[..]), 8);
                }
                Mnemonic::Pop if kind(0) == OpKind::Register => {
                    frame.set(instruction.op0_register(), None);
                    frame.rsp = frame.rsp.map(|rsp| rsp + 8);
                }
                _ => {
                    let info = factory.info(instruction);
                    for memory in info.used_memory() {
                        if !writes(memory.access()) || memory.base() != Register::RSP {
                            continue;
                        }
                        let place = match (memory.index(), frame.rsp) {
                            (Register::None, Some(rsp)) => {
                                Place::Stack(rsp + memory.displacement() as i64)
                            }
                            _ => Place::UnknownStack,
                        };
                        frame.store(place, None, memory.memory_size().size());
                    }
                    let written: Vec<Register> = info
                        .used_registers()
                        .iter()
                        .filter(|used| writes(used.access()))
                        .map(|used| used.register())
                        .collect();
                    for register in written {
                        let full = register.full_register();
                        frame.registers.remove(&full);
                        frame.vectors.remove(&full);
                        if full == Register::RSP {
                            frame.rsp = None;
                        }
                    }
                }
            }
        }
    }

    /// The one call to `api` in `site`.
    fn only_call<'a>(calls: &'a [Call], api: &str, build: &str, site: &str) -> &'a Call {
        let found: Vec<&Call> = calls.iter().filter(|call| call.api == api).collect();
        assert_eq!(
            found.len(),
            1,
            "{build}: calls to {api} in {site}; the import calls are {:?}",
            calls.iter().map(|call| &call.api).collect::<Vec<_>>()
        );
        found[0]
    }

    /// The manifest's numbers, strings, structures, and function references
    /// are the arguments of the endpoint's import call in its site function.
    fn check_call_site(image: &Image, endpoint: &Value) {
        let build = image.build;
        let site = text(endpoint, "site_function");
        let calls = image.calls(site);
        let main = only_call(&calls, text(endpoint, "api"), build, site);
        let number_argument = |call: &Call, index: usize, value: &Value, key: &str| {
            assert_eq!(
                call.u32(index),
                Some(number(value, key)),
                "{build}: {site}: {} argument {index} is {key}",
                call.api
            );
        };
        let pointer_argument = |call: &Call, index: usize, what: &str, vas: BTreeSet<u64>| {
            let held = call.argument(index);
            assert!(
                matches!(held, Some(Known::Value(va)) if vas.contains(&va)),
                "{build}: {site}: {} argument {index} ({what}) holds {held:x?}, not one of {vas:#x?}",
                call.api
            );
        };
        let function = |key: &str| BTreeSet::from([image.va(image.function(text(endpoint, key)))]);
        let string = |key: &str| image.string_vas(text(endpoint, key));
        match text(endpoint, "kind") {
            "named_pipe" => {
                number_argument(main, 1, endpoint, "open_mode");
                number_argument(main, 2, endpoint, "pipe_mode");
                number_argument(main, 3, endpoint, "max_instances");
                if field(endpoint, "name").is_null() {
                    let buffer = main.argument(0);
                    assert!(
                        matches!(buffer, Some(Known::Stack(_))),
                        "{build}: {site}: an unresolved pipe name is a stack buffer, not {buffer:x?}"
                    );
                    let builder = only_call(&calls, text(endpoint, "name_builder"), build, site);
                    assert_eq!(
                        builder.argument(0),
                        buffer,
                        "{build}: {site}: the name is built in the buffer the pipe is created with"
                    );
                    pointer_argument(builder, 1, "format", string("format"));
                } else {
                    pointer_argument(main, 0, "name", string("name"));
                }
            }
            "window_class" => {
                assert_eq!(text(endpoint, "struct"), "stack");
                let Some(Known::Stack(at)) = main.argument(0) else {
                    panic!(
                        "{build}: {site}: WNDCLASSEXW pointer {:x?} is not on the stack",
                        main.argument(0)
                    );
                };
                let frame = &main.frame;
                assert_eq!(frame.stack_u32(at), Some(80), "{build}: cbSize");
                assert_eq!(
                    frame.stack_u32(at + 4).map(u64::from),
                    Some(number(endpoint, "style")),
                    "{build}: style"
                );
                assert!(
                    frame
                        .stack_u64(at + 8)
                        .is_some_and(|va| function("window_proc").contains(&va)),
                    "{build}: lpfnWndProc {:x?}",
                    frame.stack_u64(at + 8)
                );
                assert!(
                    frame
                        .stack_u64(at + 64)
                        .is_some_and(|va| string("class_name").contains(&va)),
                    "{build}: lpszClassName {:x?}",
                    frame.stack_u64(at + 64)
                );
            }
            "service" => {
                assert_eq!(text(endpoint, "struct"), "global");
                let Some(Known::Value(table)) = main.argument(0) else {
                    panic!(
                        "{build}: {site}: SERVICE_TABLE_ENTRYW pointer {:x?}",
                        main.argument(0)
                    );
                };
                assert!(
                    image
                        .data_u64(table)
                        .is_some_and(|va| string("service_name").contains(&va)),
                    "{build}: lpServiceName of the table at {table:#x}"
                );
                assert_eq!(
                    image
                        .data_u64(table + 8)
                        .map(|va| function("service_main").contains(&va)),
                    Some(true),
                    "{build}: lpServiceProc"
                );
                assert_eq!(
                    (image.data_u64(table + 16), image.data_u64(table + 24)),
                    (Some(0), Some(0)),
                    "{build}: the table ends with a null entry"
                );
            }
            "service_handler" => {
                pointer_argument(main, 0, "service_name", string("service_name"));
                pointer_argument(main, 1, "handler", function("handler"));
            }
            "rpc_protseq" => {
                pointer_argument(main, 0, "protseq", string("protseq"));
                number_argument(main, 1, endpoint, "max_call_requests");
                pointer_argument(main, 2, "endpoint", string("endpoint"));
            }
            "rpc_interface" => {
                let Some(Known::Value(spec)) = main.argument(0) else {
                    panic!("{build}: {site}: interface pointer {:x?}", main.argument(0));
                };
                let offset = image.va_offset(spec).expect("a file-backed interface");
                assert_eq!(
                    u64::from(image.u32_at(offset)),
                    number(endpoint, "structure_length"),
                    "{build}: the interface argument's Length"
                );
                assert_eq!(
                    Guid::from_slice(&image.raw[offset + 4..]),
                    Some(guid(endpoint, "interface")),
                    "{build}: the interface argument's id"
                );
                number_argument(main, 3, endpoint, "flags");
                number_argument(main, 4, endpoint, "max_calls");
                number_argument(main, 5, endpoint, "max_rpc_size");
                pointer_argument(main, 6, "callback", function("callback"));
                let has_descriptor = field(endpoint, "security_descriptor")
                    .as_bool()
                    .expect("security_descriptor is a boolean");
                assert_eq!(
                    main.argument(7) != Some(Known::Value(0)),
                    has_descriptor,
                    "{build}: security descriptor argument {:x?}",
                    main.argument(7)
                );
            }
            "com_class_object" => {
                let clsid = image
                    .guid_offsets(guid(endpoint, "clsid"))
                    .into_iter()
                    .filter_map(|offset| image.rva_of_offset(offset))
                    .map(|rva| image.va(rva))
                    .collect();
                pointer_argument(main, 0, "clsid", clsid);
                number_argument(main, 2, endpoint, "cls_context");
                number_argument(main, 3, endpoint, "registration_flags");
                let table: Vec<u8> = strings(endpoint, "class_factory_vtable")
                    .into_iter()
                    .flat_map(|name| image.va(image.function(name)).to_le_bytes())
                    .collect();
                let vtables: BTreeSet<u64> = image
                    .find_all(&table)
                    .into_iter()
                    .filter_map(|offset| image.rva_of_offset(offset))
                    .map(|rva| image.va(rva))
                    .collect();
                let Some(Known::Value(object)) = main.argument(1) else {
                    panic!(
                        "{build}: {site}: class object pointer {:x?}",
                        main.argument(1)
                    );
                };
                assert!(
                    image
                        .data_u64(object)
                        .is_some_and(|vtable| vtables.contains(&vtable)),
                    "{build}: the class object at {object:#x} does not point at the factory vtable"
                );
            }
            "device_client" => {
                pointer_argument(main, 0, "device_path", string("device_path"));
                let ioctl = field(endpoint, "ioctl");
                let control = only_call(&calls, text(ioctl, "api"), build, site);
                number_argument(control, 1, ioctl, "code");
                number_argument(control, 3, ioctl, "input_size");
                number_argument(control, 5, ioctl, "output_size");
            }
            other => panic!("{build}: no call-site check for endpoint kind {other}"),
        }
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe)"]
    fn com_server_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("com_server.cpp", &[&tools.cl, &tools.link]);
        let manifest = manifest("com_server");
        let flags = strings(field(&manifest, "image"), "compiler_flags");
        let Some(images) = build_all("com_server.cpp", |source, directory, optimization| {
            msvc::build_fixture(
                &tools.cl,
                source,
                directory,
                optimization,
                true,
                &[],
                &flags,
            )
        }) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        for image in &images {
            image.check_common(&manifest);
            image.check_code_exports(&manifest);
            let build = image.build;
            for interface in array(&manifest, "interfaces") {
                let iid = guid(interface, "iid");
                assert_eq!(image.guid_offsets(iid).len(), 1, "{build}: IID {iid}");
            }
            let mut vtables = 0;
            for class in array(&manifest, "classes") {
                let clsid = guid(class, "clsid");
                assert_eq!(image.guid_offsets(clsid).len(), 1, "{build}: CLSID {clsid}");
                for part in [field(class, "factory"), field(class, "object")] {
                    let rtti_type = text(part, "rtti_type");
                    for vtable in array(part, "vtables") {
                        check_vtable(image, rtti_type, vtable);
                        vtables += 1;
                    }
                }
            }
            println!("com_server.cpp {build}: {vtables} vtables checked");
        }
    }

    /// The `msvc_rtti` vtable of `rtti_type` at the manifest's object offset
    /// holds exactly the manifest's slots, in order.
    fn check_vtable(image: &Image, rtti_type: &str, vtable: &Value) {
        let build = image.build;
        let offset = number(vtable, "object_offset") as u32;
        let found: Vec<_> = image
            .metadata
            .msvc_rtti
            .iter()
            .filter(|table| {
                table.object_offset == offset
                    && table
                        .bases
                        .first()
                        .is_some_and(|base| base.ty.raw == rtti_type)
            })
            .collect();
        assert_eq!(
            found.len(),
            1,
            "{build}: {rtti_type} vtables at offset {offset}"
        );
        let slots: Vec<u32> = found[0]
            .slots
            .iter()
            .map(|slot| slot.target.rva.unwrap())
            .collect();
        let expected: Vec<u32> = strings(vtable, "slots")
            .into_iter()
            .map(|name| image.function(name))
            .collect();
        assert_eq!(
            slots, expected,
            "{build}: {rtti_type} slots at offset {offset}"
        );
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe)"]
    fn harness_target_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("harness_target.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("harness_target");
        let Some(images) = build_all("harness_target.c", |source, directory, optimization| {
            msvc::build_fixture(&tools.cl, source, directory, optimization, true, &[], &[])
        }) else {
            corpus::require_found(msvc::MSVC_X64_LINK, None);
            return;
        };
        for image in &images {
            image.check_common(&manifest);
            image.check_code_exports(&manifest);
            for target in array(&manifest, "harness_targets") {
                assert_eq!(
                    image.function(text(target, "export")),
                    image.function(text(target, "function"))
                );
            }
            println!(
                "harness_target.c {}: parse_record at {:#x}",
                image.build,
                image.function("parse_record")
            );
        }
    }
}
