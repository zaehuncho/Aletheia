//! Benign kernel, UEFI, and RPC fixtures and manifests for the
//! attack-surface track (suite plan T20-P5). T20-M3, M5, M6, and M7 accept
//! against them, and T17-M24 may reuse them as recipe inputs.
//!
//! The sources under `tests/fixtures/surface/` (`driver.c` with
//! `kernel_min.h` and `ntoskrnl_subset.def`, `uefi_module.c` with
//! `uefi_spec.h`, and `rpc_fixture.idl` with `rpc_server.c` and
//! `rpc_client.c`) are built here, then only read: no driver, UEFI image, or
//! DLL is loaded, installed, started, or run. Each has a manifest in
//! `tests/fixtures/surface/expected/` that names functions and data, never
//! RVAs, so it holds for every build.
//!
//! Two kinds of test:
//! - **Always run.** The manifests are checked against the fixture sources
//!   and against public definitions: every IOCTL code equals the `CTL_CODE`
//!   of the macro `driver.c` defines it with, the hashed code lands in the
//!   bucket the source names and no other code does, the dispatch slots
//!   equal `aletheia_core::surface::kernel::layout`, the `.def` file lists
//!   exactly the routines `kernel_min.h` declares, each UEFI service index is
//!   its position in `uefi_spec.h`, the GUIDs equal the sources, and the RPC
//!   procedures follow the IDL and the NDR attribute bits.
//! - **Ignored, MSVC-gated.** The driver is built with T20-M5's command
//!   lines (`cl /kernel /GS- /Zl /Z7` and `link /DRIVER /SUBSYSTEM:NATIVE
//!   /ENTRY:DriverEntry /NODEFAULTLIB /DEBUG` against an import library made
//!   by `lib /DEF:ntoskrnl_subset.def /MACHINE:X64`; no WDK), the UEFI
//!   module with T20-M7's (`link /SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER
//!   /ENTRY:EfiMain`; no EDK2), and the RPC fixture with MIDL `/env x64
//!   /Oicf` under `/protocol dce` and `/protocol all`. Each variant is built
//!   at `/Od` and `/O2`. Every manifest name resolves through
//!   `pdb_public_symbols` (functions) or the PDB's data publics (globals),
//!   and the facts the image declares equal the manifest. For the driver an
//!   iced-x86 read of each store function checks that every handler is
//!   stored once at its manifest offset, that the helper variant forwards at
//!   its depth, that the loop-fill default lands only through one indexed
//!   `[base + index*8 + 0x70]` store inside a loop before the first import
//!   call (at `/O2` too), and that R9 holds the device type at
//!   `IoCreateDevice`. Generated C files
//!   check `kernel_min.h` against every `layout.rs` row and this test's RPC
//!   structure offsets against the SDK's `rpcdcep.h` and `rpcndr.h` at
//!   compile time. Each test prints the tool versions it used and prints
//!   `NOT RUN` for each missing tool (`cl`, `link`, `lib`, MIDL, or the SDK
//!   headers beside MIDL), and for a `/DRIVER` or EFI link that fails, after
//!   printing the linker's output.
//!
//! Builds use `test-support/msvc.rs` for the compiler, the scratch
//! directory, and the tool descriptions. Its `build_fixture` always links a
//! DLL with `/NOENTRY`, so the driver, UEFI, and two-object RPC links are
//! spelled out here.

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::guid::Guid;
use aletheia_core::surface::kernel::layout::{self, DriverSlot};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;

const MANIFEST_KIND: &str = "aletheia-surface-fixture";
const BUILDS: [&str; 2] = ["/Od", "/O2"];
/// Each manifest stem with the sources it covers.
const MANIFESTS: [(&str, &[&str]); 3] = [
    (
        "driver",
        &["driver.c", "kernel_min.h", "ntoskrnl_subset.def"],
    ),
    ("uefi_module", &["uefi_module.c", "uefi_spec.h"]),
    ("rpc", &["rpc_fixture.idl", "rpc_server.c", "rpc_client.c"]),
];
/// Lines of a fixture source examined, at most.
const MAX_SOURCE_LINES: usize = 4096;
/// `FILE_DEVICE_SECURE_OPEN` (wdm.h).
const FILE_DEVICE_SECURE_OPEN: u64 = 0x100;
/// `EFI_TABLE_HEADER` size and the x64 service-slot size.
const EFI_TABLE_HEADER_BYTES: u64 = 24;
const EFI_SLOT_BYTES: u64 = 8;
/// `EFI_SYSTEM_TABLE.RuntimeServices` and `BootServices` on x64.
const EFI_SYSTEM_RUNTIME_SERVICES: u64 = 0x58;
const EFI_SYSTEM_BOOT_SERVICES: u64 = 0x60;
/// Routines the `.def` lists for the compiler rather than for a header.
const COMPILER_HELPERS: [&str; 1] = ["__C_specific_handler"];

/// NDR parameter attribute bits (`PARAM_ATTRIBUTES`, ndrtypes.h) with the
/// manifest's names; bits 13 to 15 hold the server allocation size in
/// 8-byte units.
const PARAM_FLAGS: [(&str, u64); 11] = [
    ("must_size", 0x1),
    ("must_free", 0x2),
    ("pipe", 0x4),
    ("in", 0x8),
    ("out", 0x10),
    ("return", 0x20),
    ("base_type", 0x40),
    ("by_value", 0x80),
    ("simple_ref", 0x100),
    ("dont_call_free_inst", 0x200),
    ("save_for_async_finish", 0x400),
];
const PARAM_SERVER_ALLOC_SHIFT: u32 = 13;

/// RPC interface and context-handle flag names (rpcdcep.h, ndrtypes.h).
const RPC_NAMED_FLAGS: [(&str, u64); 6] = [
    ("RPCFLG_HAS_MULTI_SYNTAXES", 0x0200_0000),
    ("RPCFLG_HAS_CALLBACK", 0x0400_0000),
    ("RPC_IF_ALLOW_SECURE_ONLY", 0x8),
    ("RPC_IF_ALLOW_LOCAL_ONLY", 0x20),
    ("via_pointer", 0x80),
    ("out", 0x20),
];

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/surface")
}

fn source_text(name: &str) -> String {
    let path = fixture_dir().join(name);
    fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", path.display()))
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

fn flag(value: &Value, key: &str) -> bool {
    field(value, key)
        .as_bool()
        .unwrap_or_else(|| panic!("field {key:?} is not a boolean in {value}"))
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

fn numbers(value: &Value, key: &str) -> Vec<u64> {
    array(value, key)
        .iter()
        .map(|item| {
            item.as_u64()
                .unwrap_or_else(|| panic!("{key:?} holds a non-number {item}"))
        })
        .collect()
}

fn guid(value: &Value, key: &str) -> Guid {
    let raw = text(value, key);
    raw.parse()
        .unwrap_or_else(|error| panic!("{key:?} = {raw:?} is not a GUID: {error}"))
}

/// A `dll -> names` import table from a manifest object.
fn import_table(value: &Value) -> BTreeMap<String, BTreeSet<String>> {
    value
        .as_object()
        .unwrap_or_else(|| panic!("an import table is an object: {value}"))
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

fn assert_sorted_unique(names: &[&str], what: &str) {
    assert!(
        names.windows(2).all(|pair| pair[0] < pair[1]),
        "{what} must be sorted and unique: {names:?}"
    );
}

/// The bitwise OR of the named constants.
fn named_bits(names: &[&str], table: &[(&str, u64)]) -> u64 {
    names.iter().fold(0, |bits, name| {
        let value = table
            .iter()
            .find(|(known, _)| known == name)
            .map(|(_, value)| *value)
            .unwrap_or_else(|| panic!("{name} is not a known flag"));
        bits | value
    })
}

// ---- Source parsing -----------------------------------------------------------

/// Source lines with backslash continuations joined, at most
/// [`MAX_SOURCE_LINES`].
fn logical_lines(source: &str) -> Vec<String> {
    let mut lines = Vec::new();
    let mut pending = String::new();
    for line in source.lines().take(MAX_SOURCE_LINES) {
        if let Some(head) = line.strip_suffix('\\') {
            pending.push_str(head);
            pending.push(' ');
        } else {
            pending.push_str(line);
            lines.push(std::mem::take(&mut pending));
        }
    }
    if !pending.is_empty() {
        lines.push(pending);
    }
    lines
}

/// `#define NAME value` lines (object-like macros only).
fn defines(source: &str) -> BTreeMap<String, String> {
    logical_lines(source)
        .into_iter()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("#define")?.trim_start();
            let end = rest.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))?;
            if rest[end..].starts_with('(') {
                return None;
            }
            Some((rest[..end].to_owned(), rest[end..].trim().to_owned()))
        })
        .collect()
}

/// A C integer literal with an optional `u`, `l`, or `ui64` suffix.
fn c_integer(literal: &str) -> Option<u64> {
    let digits = literal
        .trim()
        .trim_end_matches("ui64")
        .trim_end_matches(['u', 'U', 'l', 'L']);
    match digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        Some(hex) => u64::from_str_radix(hex, 16).ok(),
        None => digits.parse().ok(),
    }
}

/// A literal, or a macro whose value is one (resolved up to four levels).
fn resolve(token: &str, macros: &BTreeMap<String, String>) -> u64 {
    let mut current = token.trim().trim_matches(['(', ')']).to_owned();
    for _ in 0..4 {
        if let Some(value) = c_integer(&current) {
            return value;
        }
        let next = macros
            .get(&current)
            .unwrap_or_else(|| panic!("{current} is neither a literal nor a known macro"));
        current = next.trim().trim_matches(['(', ')']).to_owned();
    }
    panic!("{token} does not resolve to a literal");
}

/// The comma-separated arguments of `NAME(...)` in `text`.
fn call_arguments<'a>(text: &'a str, name: &str) -> Option<Vec<&'a str>> {
    let start = text.find(&format!("{name}("))? + name.len() + 1;
    let end = start + text[start..].find(')')?;
    Some(text[start..end].split(',').map(str::trim).collect())
}

/// The member names of `typedef struct { ... } NAME;` in a header.
fn struct_members(source: &str, name: &str) -> Vec<String> {
    let lines: Vec<&str> = source.lines().take(MAX_SOURCE_LINES).collect();
    let close = format!("}} {name};");
    let end = lines
        .iter()
        .position(|line| line.trim() == close)
        .unwrap_or_else(|| panic!("no {close} in the header"));
    let start = lines[..end]
        .iter()
        .rposition(|line| line.trim() == "typedef struct {")
        .unwrap_or_else(|| panic!("no typedef struct before {close}"));
    lines[start + 1..end]
        .iter()
        .filter_map(|line| {
            let line = line.trim();
            let declaration = line.strip_suffix(';')?;
            let member = declaration.rsplit([' ', '*']).next()?;
            Some(member.to_owned())
        })
        .collect()
}

/// The GUID in a `{0x..., 0x..., 0x..., {0x.., ...}}` initializer.
fn guid_initializer(text: &str) -> Guid {
    let values: Vec<u64> = text
        .split(|c: char| !(c.is_ascii_alphanumeric()))
        .filter(|token| token.starts_with("0x") || token.starts_with("0X"))
        .map(|token| c_integer(token).expect("a hex literal"))
        .collect();
    assert_eq!(
        values.len(),
        11,
        "a GUID initializer has 11 numbers: {text}"
    );
    let mut data4 = [0u8; 8];
    for (byte, value) in data4.iter_mut().zip(&values[3..]) {
        *byte = u8::try_from(*value).expect("a GUID byte");
    }
    Guid::from_fields(
        u32::try_from(values[0]).expect("Data1"),
        u16::try_from(values[1]).expect("Data2"),
        u16::try_from(values[2]).expect("Data3"),
        data4,
    )
}

/// `EFI_GUID name = { ... };` definitions in a C source, joined across lines.
fn guid_definitions(source: &str) -> BTreeMap<String, String> {
    let mut found = BTreeMap::new();
    let mut lines = source.lines().take(MAX_SOURCE_LINES);
    while let Some(line) = lines.next() {
        let Some(rest) = line.trim().strip_prefix("EFI_GUID ") else {
            continue;
        };
        let Some((name, value)) = rest.split_once('=') else {
            continue;
        };
        let mut value = value.to_owned();
        while !value.contains(';') {
            match lines.next() {
                Some(next) => value.push_str(next),
                None => break,
            }
        }
        found.insert(name.trim().to_owned(), value);
    }
    found
}

/// The model of `fixture_code_hash` in `driver.c`: the code times the
/// multiplier, modulo 2^32, shifted right.
fn code_hash(code: u64, multiplier: u64, shift: u64) -> u64 {
    let product = u32::try_from(code)
        .unwrap()
        .wrapping_mul(u32::try_from(multiplier).unwrap());
    u64::from(product >> shift)
}

// ---- Always-run checks ------------------------------------------------------------

/// Every function name a manifest refers to, by where it is used.
fn referenced_functions(stem: &str, manifest: &Value) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let mut add = |name: &str| {
        names.insert(name.to_owned());
    };
    match stem {
        "driver" => {
            add(text(field(manifest, "entry"), "function"));
            add(text(manifest, "ioctl_dispatch"));
            add(text(field(manifest, "hashed_dispatch"), "function"));
            for slot in array(manifest, "dispatch") {
                add(text(slot, "function"));
                add(text(slot, "store_function"));
            }
            for device in array(manifest, "devices") {
                add(text(device, "site_function"));
            }
            for link in array(manifest, "symbolic_links") {
                add(text(link, "site_function"));
            }
            for ioctl in array(manifest, "ioctls") {
                add(text(ioctl, "handler"));
            }
            for variant in array(manifest, "variants") {
                if let Some(name) = variant.get("default_dispatch").and_then(Value::as_str) {
                    add(name);
                }
            }
        }
        "uefi_module" => {
            add(text(field(manifest, "entry"), "function"));
            for protocol in array(manifest, "installed_protocols") {
                for member in array(protocol, "members") {
                    add(text(member, "function"));
                }
            }
        }
        "rpc" => {
            // Server-side references; the client's are checked against its
            // own list.
            let server = field(manifest, "server");
            for name in strings(server, "exports") {
                add(name);
            }
            for name in strings(server, "rundown_routines") {
                add(name);
            }
            for key in ["protseq", "registration"] {
                add(text(field(server, key), "site_function"));
            }
            add(text(field(server, "registration"), "security_callback"));
        }
        other => panic!("no reference rules for manifest {other}"),
    }
    names
}

#[test]
fn surface_target_manifests_are_consistent() {
    for (stem, sources) in MANIFESTS {
        let manifest = manifest(stem);
        assert_eq!(text(&manifest, "manifest"), MANIFEST_KIND, "{stem}");
        assert_eq!(number(&manifest, "version"), 1, "{stem}");
        assert_eq!(text(&manifest, "source"), sources[0], "{stem}");
        for source in sources {
            assert!(fixture_dir().join(source).is_file(), "{source} is missing");
        }
        assert_eq!(strings(&manifest, "builds"), BUILDS, "{stem}");
        assert_eq!(text(field(&manifest, "image"), "machine"), "x64", "{stem}");
        assert!(!strings(&manifest, "accepted_by").is_empty(), "{stem}");
        let mut listed = BTreeSet::new();
        match stem {
            "driver" => {
                let functions = strings(&manifest, "functions");
                assert_sorted_unique(&functions, "driver functions");
                listed.extend(functions.iter().map(|name| (*name).to_owned()));
            }
            "uefi_module" => {
                // Every variant lists its own functions; references must be
                // present in all of them.
                let variants = array(&manifest, "variants");
                let mut common: Option<BTreeSet<String>> = None;
                for variant in variants {
                    let functions = strings(variant, "functions");
                    assert_sorted_unique(&functions, "UEFI variant functions");
                    for call in array(variant, "calls") {
                        assert!(functions.contains(&text(call, "site_function")), "{call}");
                    }
                    for global in array(variant, "globals") {
                        assert!(functions.contains(&text(global, "set_in")), "{global}");
                    }
                    let set: BTreeSet<String> =
                        functions.iter().map(|name| (*name).to_owned()).collect();
                    common = Some(match common {
                        Some(previous) => previous.intersection(&set).cloned().collect(),
                        None => set,
                    });
                }
                listed = common.expect("at least one variant");
            }
            "rpc" => {
                for role in ["server", "client"] {
                    let functions = strings(field(&manifest, role), "functions");
                    assert_sorted_unique(&functions, role);
                    if role == "server" {
                        listed.extend(functions.iter().map(|name| (*name).to_owned()));
                    } else {
                        let set: BTreeSet<&str> = functions.iter().copied().collect();
                        for name in strings(field(&manifest, role), "exports") {
                            assert!(set.contains(name), "client export {name} is unlisted");
                        }
                    }
                }
                // Each procedure's routine is in both DLLs, its caller in the
                // client.
                let client: BTreeSet<&str> = strings(field(&manifest, "client"), "functions")
                    .into_iter()
                    .collect();
                assert!(client.contains(text(
                    field(field(&manifest, "client"), "binding"),
                    "site_function"
                )));
                for procedure in array(&manifest, "procedures") {
                    let name = text(procedure, "name");
                    assert!(listed.contains(name) && client.contains(name), "{name}");
                    assert!(client.contains(text(procedure, "client_caller")));
                }
            }
            _ => unreachable!(),
        }
        let unlisted: Vec<_> = referenced_functions(stem, &manifest)
            .into_iter()
            .filter(|name| !listed.contains(name))
            .collect();
        assert!(
            unlisted.is_empty(),
            "{stem}: unlisted functions {unlisted:?}"
        );
    }
}

#[test]
fn driver_ioctls_follow_ctl_code_and_the_source() {
    let manifest = manifest("driver");
    let source = source_text("driver.c");
    let header = source_text("kernel_min.h");
    let mut macros = defines(&header);
    macros.extend(defines(&source));
    let hashed = field(&manifest, "hashed_dispatch");
    let (multiplier, shift) = (number(hashed, "multiplier"), number(hashed, "shift"));
    let mut codes = BTreeSet::new();
    let mut shapes = BTreeMap::<&str, usize>::new();
    for ioctl in array(&manifest, "ioctls") {
        let code = number(ioctl, "code");
        assert!(codes.insert(code), "duplicate IOCTL {code:#x}");
        let fields = (number(ioctl, "device_type") << 16)
            | (number(ioctl, "access") << 14)
            | (number(ioctl, "function") << 2)
            | number(ioctl, "method");
        assert_eq!(code, fields, "CTL_CODE fields of {ioctl}");
        assert_eq!(text(ioctl, "code_hex"), format!("{code:#x}"));
        assert_eq!(
            resolve(text(ioctl, "method_name"), &macros),
            number(ioctl, "method")
        );
        assert_eq!(
            resolve(text(ioctl, "access_name"), &macros),
            number(ioctl, "access")
        );
        // The macro in driver.c spells the same code.
        let definition = macros
            .get(text(ioctl, "macro"))
            .unwrap_or_else(|| panic!("driver.c does not define {}", text(ioctl, "macro")));
        let arguments = call_arguments(definition, "CTL_CODE").expect("a CTL_CODE macro");
        let [device, function, method, access] = arguments[..] else {
            panic!("CTL_CODE takes four arguments: {definition}");
        };
        let from_source = (resolve(device, &macros) << 16)
            | (resolve(access, &macros) << 14)
            | (resolve(function, &macros) << 2)
            | resolve(method, &macros);
        assert_eq!(from_source, code, "{} in driver.c", text(ioctl, "macro"));
        // The buffer model follows the method.
        let model = field(ioctl, "buffer_model");
        let expected = match number(ioctl, "method") {
            0 => ("buffered", "SystemBuffer", "SystemBuffer"),
            1 | 2 => ("direct", "SystemBuffer", "MdlAddress"),
            3 => ("neither", "Type3InputBuffer", "UserBuffer"),
            other => panic!("method {other}"),
        };
        assert_eq!(
            (
                text(model, "kind"),
                text(model, "input"),
                text(model, "output")
            ),
            expected,
            "{ioctl}"
        );
        assert_eq!(
            strings(model, "lengths"),
            ["InputBufferLength", "OutputBufferLength"]
        );
        let shape = text(ioctl, "shape");
        *shapes.entry(shape).or_default() += 1;
        let label = text(ioctl, "expected_label");
        assert_eq!(
            label,
            if shape == "hashed" {
                "undecided"
            } else {
                "proved"
            }
        );
        if shape == "hashed" {
            assert_eq!(code, number(hashed, "code"));
        }
    }
    // Three dense switch codes, two sparse compares, one METHOD_NEITHER code
    // with FILE_ANY_ACCESS (a compare too), and one hashed code.
    assert_eq!(
        shapes,
        BTreeMap::from([("compare", 3), ("hashed", 1), ("switch", 3)])
    );
    let neither: Vec<&Value> = array(&manifest, "ioctls")
        .iter()
        .filter(|ioctl| number(ioctl, "method") == 3)
        .collect();
    assert_eq!(neither.len(), 1);
    assert_eq!(text(neither[0], "access_name"), "FILE_ANY_ACCESS");
    let mut dense: Vec<u64> = array(&manifest, "ioctls")
        .iter()
        .filter(|ioctl| text(ioctl, "shape") == "switch")
        .map(|ioctl| number(ioctl, "function"))
        .collect();
    dense.sort_unstable();
    assert!(
        dense.windows(2).all(|pair| pair[1] == pair[0] + 1),
        "dense functions"
    );

    // The hash: the bucket in driver.c is the hashed code's, and no other
    // code reaches it.
    let bucket = number(hashed, "bucket");
    assert_eq!(resolve(text(hashed, "bucket_macro"), &macros), bucket);
    assert_eq!(code_hash(number(hashed, "code"), multiplier, shift), bucket);
    for code in codes.iter().filter(|&&code| code != number(hashed, "code")) {
        assert_ne!(
            code_hash(*code, multiplier, shift),
            bucket,
            "{code:#x} collides"
        );
    }
    let body = format!("return (code * {multiplier:#X}u) >> {shift};");
    assert!(source.contains(&body), "driver.c's hash is not {body}");

    // The device: FILE_DEVICE_UNKNOWN, no characteristics, so no
    // FILE_DEVICE_SECURE_OPEN, and the IOCTL device type matches it.
    let device = &array(&manifest, "devices")[0];
    assert_eq!(
        resolve(text(device, "device_type_name"), &macros),
        number(device, "device_type")
    );
    let characteristics = number(device, "characteristics");
    let secure = characteristics & FILE_DEVICE_SECURE_OPEN != 0;
    assert_eq!(flag(device, "secure_open"), secure);
    assert_eq!(
        strings(device, "review_flags").contains(&"MissingSecureOpen"),
        !secure
    );
    assert!(
        array(&manifest, "ioctls")
            .iter()
            .all(|ioctl| number(ioctl, "device_type") == number(device, "device_type"))
    );
    let link = &array(&manifest, "symbolic_links")[0];
    assert_eq!(text(link, "target"), text(device, "name"));
    let quoted = |name: &str| format!("L\"{}\"", name.replace('\\', "\\\\"));
    assert!(source.contains(&quoted(text(device, "name"))));
    assert!(source.contains(&quoted(text(link, "name"))));

    // Variants: each define is tested in driver.c, and the mismatch variant's
    // device type differs from the IOCTL device type.
    for variant in array(&manifest, "variants") {
        for define in strings(variant, "defines") {
            assert!(
                source.contains(&format!("defined({define})")),
                "driver.c never tests {define}"
            );
        }
        if variant.get("expected_diagnostic").and_then(Value::as_str) == Some("DeviceTypeMismatch")
        {
            let device_type = number(variant, "device_type");
            assert_ne!(device_type, number(device, "device_type"));
            assert!(
                source.contains(&format!("#define FIXTURE_DEVICE_TYPE {device_type:#010x}u")),
                "driver.c's mismatched device type is not {device_type:#010x}"
            );
        }
    }
}

#[test]
fn driver_dispatch_slots_follow_the_layout_table() {
    let manifest = manifest("driver");
    let source = source_text("driver.c");
    for slot in array(&manifest, "dispatch") {
        let expected = match text(slot, "slot") {
            "major_function" => {
                let major = u8::try_from(number(slot, "major")).unwrap();
                let slot_kind = DriverSlot::MajorFunction { major };
                assert_eq!(slot_kind.major_name(), Some(text(slot, "name")));
                assert!(
                    source.contains(&format!(
                        "->MajorFunction[{}] = {};",
                        text(slot, "name"),
                        text(slot, "function")
                    )),
                    "driver.c does not store {} into {}",
                    text(slot, "function"),
                    text(slot, "name")
                );
                slot_kind
            }
            "driver_unload" => {
                assert!(source.contains(&format!("->DriverUnload = {};", text(slot, "function"))));
                DriverSlot::DriverUnload
            }
            other => panic!("unknown slot {other}"),
        };
        assert_eq!(
            expected.offset().map(u64::from),
            Some(number(slot, "offset")),
            "{slot}"
        );
        assert_eq!(
            layout::driver_slot(i64::try_from(number(slot, "offset")).unwrap()),
            Some(expected)
        );
    }
    let header = defines(&source_text("kernel_min.h"));
    assert_eq!(
        resolve("IRP_MJ_MAXIMUM_FUNCTION", &header),
        u64::from(layout::IRP_MJ_MAXIMUM_FUNCTION)
    );
    assert_eq!(
        resolve("IRP_MJ_DEVICE_CONTROL", &header),
        array(&manifest, "dispatch")
            .iter()
            .find(|slot| slot.get("name").and_then(Value::as_str) == Some("IRP_MJ_DEVICE_CONTROL"))
            .map(|slot| number(slot, "major"))
            .unwrap()
    );
}

/// Routine names `kernel_min.h` declares for ntoskrnl.exe.
fn kernel_min_routines(header: &str) -> BTreeSet<String> {
    logical_lines(header)
        .into_iter()
        .filter(|line| {
            let line = line.trim_start();
            line.starts_with("NTKERNELAPI ") || line.starts_with("void *__cdecl ")
        })
        .map(|line| {
            let open = line.find('(').expect("a prototype");
            line[..open]
                .rsplit([' ', '*'])
                .next()
                .expect("a routine name")
                .to_owned()
        })
        .collect()
}

fn def_exports(definition: &str) -> (String, BTreeSet<String>) {
    let mut library = None;
    let mut exports = BTreeSet::new();
    let mut in_exports = false;
    for line in definition.lines().take(MAX_SOURCE_LINES) {
        let line = line.split(';').next().unwrap().trim();
        if line.is_empty() {
            continue;
        }
        if let Some(name) = line.strip_prefix("LIBRARY ") {
            library = Some(name.trim().to_owned());
        } else if line == "EXPORTS" {
            in_exports = true;
        } else if in_exports {
            assert!(exports.insert(line.to_owned()), "{line} is listed twice");
        }
    }
    (library.expect("a LIBRARY line"), exports)
}

#[test]
fn ntoskrnl_def_lists_what_kernel_min_declares() {
    let (library, exports) = def_exports(&source_text("ntoskrnl_subset.def"));
    assert_eq!(library, "ntoskrnl.exe");
    let mut declared = kernel_min_routines(&source_text("kernel_min.h"));
    declared.extend(COMPILER_HELPERS.iter().map(|name| (*name).to_owned()));
    assert_eq!(
        exports, declared,
        "ntoskrnl_subset.def and kernel_min.h disagree"
    );
    let manifest = manifest("driver");
    let imports = import_table(field(&manifest, "imports"));
    assert_eq!(imports.keys().collect::<Vec<_>>(), [&library]);
    let used = &imports[&library];
    assert!(
        used.is_subset(&exports),
        "imports outside the .def: {used:?}"
    );
    let source = source_text("driver.c");
    // kernel_min.h spells two routines through the WDK's macros.
    for name in used {
        let call = match name.as_str() {
            "memcpy" => "RtlCopyMemory(",
            "IofCompleteRequest" => "IoCompleteRequest(",
            other => other,
        };
        assert!(source.contains(call), "driver.c never calls {name}");
    }
    assert!(source.contains("#include \"kernel_min.h\""));
    let definition = source_text("ntoskrnl_subset.def");
    assert!(definition.contains("lib /DEF:ntoskrnl_subset.def /MACHINE:X64"));
    let librarian = strings(
        field(field(&manifest, "build"), "import_library"),
        "librarian_flags",
    );
    assert_eq!(librarian, ["/MACHINE:X64"]);
}

#[test]
fn uefi_services_follow_the_spec_header() {
    let manifest = manifest("uefi_module");
    let header = source_text("uefi_spec.h");
    let tables = field(&manifest, "tables");
    assert_eq!(number(tables, "header_bytes"), EFI_TABLE_HEADER_BYTES);
    assert_eq!(number(tables, "slot_bytes"), EFI_SLOT_BYTES);
    let system = field(tables, "system_table");
    assert_eq!(
        number(system, "RuntimeServices"),
        EFI_SYSTEM_RUNTIME_SERVICES
    );
    assert_eq!(number(system, "BootServices"), EFI_SYSTEM_BOOT_SERVICES);
    for (member, offset) in [
        ("RuntimeServices", EFI_SYSTEM_RUNTIME_SERVICES),
        ("BootServices", EFI_SYSTEM_BOOT_SERVICES),
    ] {
        assert!(
            header.contains(&format!(
                "UEFI_SPEC_OFFSET(EFI_SYSTEM_TABLE, {member}) == {offset:#x}"
            )),
            "uefi_spec.h does not assert {member} at {offset:#x}"
        );
    }
    let system_members = struct_members(&header, "EFI_SYSTEM_TABLE");
    assert_eq!(system_members[0], "Hdr");
    assert_eq!(
        system_members
            .iter()
            .position(|member| member == "BootServices"),
        system_members
            .iter()
            .position(|member| member == "RuntimeServices")
            .map(|index| index + 1)
    );

    let mut tables_by_name = BTreeMap::new();
    for table in ["EFI_BOOT_SERVICES", "EFI_RUNTIME_SERVICES"] {
        let members = struct_members(&header, table);
        assert_eq!(members[0], "Hdr", "{table} starts with its header");
        tables_by_name.insert(table, members[1..].to_vec());
    }
    // Specification order spot checks (UEFI 2.10 sections 4.4 and 4.5).
    assert_eq!(tables_by_name["EFI_BOOT_SERVICES"].len(), 44);
    assert_eq!(tables_by_name["EFI_BOOT_SERVICES"][0], "RaiseTPL");
    assert_eq!(tables_by_name["EFI_BOOT_SERVICES"][43], "CreateEventEx");
    assert_eq!(tables_by_name["EFI_RUNTIME_SERVICES"].len(), 14);
    assert_eq!(tables_by_name["EFI_RUNTIME_SERVICES"][0], "GetTime");
    assert_eq!(
        tables_by_name["EFI_RUNTIME_SERVICES"][13],
        "QueryVariableInfo"
    );
    let mut services = BTreeSet::new();
    for service in array(&manifest, "services") {
        let name = text(service, "service");
        let members = &tables_by_name[text(service, "table")];
        let index = members
            .iter()
            .position(|member| member == name)
            .unwrap_or_else(|| panic!("{name} is not in {}", text(service, "table")));
        assert_eq!(number(service, "index"), index as u64, "{name}");
        assert_eq!(
            number(service, "offset"),
            EFI_TABLE_HEADER_BYTES + EFI_SLOT_BYTES * index as u64,
            "{name}"
        );
        services.insert(name);
    }
    let source = source_text("uefi_module.c");
    for variant in array(&manifest, "variants") {
        let called: BTreeSet<&str> = array(variant, "calls")
            .iter()
            .map(|call| text(call, "service"))
            .collect();
        assert_eq!(called, services, "variant {}", text(variant, "name"));
        for call in array(variant, "calls") {
            // The register-only variant keeps the tables in the locals
            // `boot` and `runtime`.
            let base = match text(call, "base") {
                "gBS" => "gBS",
                "gRT" => "gRT",
                "SystemTable->BootServices" => "boot",
                "SystemTable->RuntimeServices" => "runtime",
                other => panic!("unknown base {other}"),
            };
            let spelled = format!("{base}->{}(", text(call, "service"));
            assert!(
                source.contains(&spelled),
                "uefi_module.c never calls {spelled}"
            );
        }
        for define in strings(variant, "defines") {
            assert!(source.contains(&format!("defined({define})")));
        }
    }
    let base = &array(&manifest, "variants")[0];
    for global in array(base, "globals") {
        if let Some(offset) = global.get("system_table_offset").and_then(Value::as_u64) {
            let member = text(global, "holds").trim_start_matches("SystemTable->");
            let expected = match member {
                "BootServices" => EFI_SYSTEM_BOOT_SERVICES,
                "RuntimeServices" => EFI_SYSTEM_RUNTIME_SERVICES,
                other => panic!("{other}"),
            };
            assert_eq!(offset, expected);
        }
        assert!(source.contains(&format!("{} = ", text(global, "name"))));
    }
}

#[test]
fn uefi_guids_and_members_follow_the_sources() {
    let manifest = manifest("uefi_module");
    let header = defines(&source_text("uefi_spec.h"));
    let source = source_text("uefi_module.c");
    let definitions = guid_definitions(&source);
    let mut specification = BTreeSet::new();
    let mut fixture = BTreeSet::new();
    for entry in array(&manifest, "guids") {
        let value = guid(entry, "guid");
        let defined = &definitions[text(entry, "symbol")];
        match text(entry, "kind") {
            "specification" => {
                let name = text(entry, "name");
                assert!(
                    defined.contains(name),
                    "{} is initialized from {name}",
                    text(entry, "symbol")
                );
                assert_eq!(
                    guid_initializer(&header[name]),
                    value,
                    "{name} in uefi_spec.h"
                );
                specification.insert(value);
            }
            "fixture" => {
                assert!(field(entry, "name").is_null());
                assert_eq!(
                    guid_initializer(defined),
                    value,
                    "{}",
                    text(entry, "symbol")
                );
                fixture.insert(value);
            }
            other => panic!("unknown GUID kind {other}"),
        }
    }
    assert_eq!(specification.len(), 2);
    assert_eq!(fixture.len(), 2);
    assert!(specification.is_disjoint(&fixture));
    let fixture_guids = |key: &str, items: &[Value]| -> BTreeSet<Guid> {
        items.iter().map(|item| guid(item, key)).collect()
    };
    let installed = fixture_guids("guid", array(&manifest, "installed_protocols"));
    let vendors = fixture_guids("vendor_guid", array(&manifest, "variables"));
    assert!(installed.is_subset(&fixture) && vendors.is_subset(&fixture));
    for protocol in array(&manifest, "installed_protocols") {
        let mut offsets = Vec::new();
        for member in array(protocol, "members") {
            offsets.push(number(member, "offset"));
            assert!(source.contains(&format!("{};", text(member, "name"))));
        }
        // Revision is a UINT64 at 0; members follow at 8-byte steps.
        assert_eq!(
            offsets,
            (1..=offsets.len() as u64)
                .map(|slot| slot * 8)
                .collect::<Vec<_>>()
        );
        assert!(source.contains(&format!(
            "FIXTURE_PROTOCOL {} = {{",
            text(protocol, "interface")
        )));
        assert_eq!(
            resolve("FIXTURE_PROTOCOL_REVISION", &defines(&source)),
            number(protocol, "revision")
        );
    }
    for variable in array(&manifest, "variables") {
        assert!(source.contains(&format!("L\"{}\"", text(variable, "name"))));
        let names = strings(variable, "set_attribute_names");
        let bits = names
            .iter()
            .fold(0, |bits, name| bits | resolve(name, &header));
        assert_eq!(bits, number(variable, "set_attributes"));
    }
}

/// The IDL's procedures in declaration order.
fn idl_procedures(idl: &str) -> Vec<String> {
    idl.lines()
        .take(MAX_SOURCE_LINES)
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("long ")?;
            let open = rest.find('(')?;
            Some(rest[..open].trim().to_owned())
        })
        .collect()
}

#[test]
fn rpc_procedures_follow_the_idl_and_ndr_rules() {
    let manifest = manifest("rpc");
    let idl = source_text("rpc_fixture.idl");
    let interface = field(&manifest, "interface");
    let uuid = guid(interface, "uuid");
    assert!(
        idl.contains(&format!("uuid({uuid})")),
        "the IDL's uuid is not {uuid}"
    );
    let version = numbers(interface, "version");
    assert!(idl.contains(&format!("version({}.{})", version[0], version[1])));
    assert!(idl.contains(&format!("interface {}", text(interface, "name"))));
    assert_eq!(number(interface, "structure_length"), 0x60);
    assert_eq!(
        guid(interface, "transfer_syntax"),
        aletheia_core::surface::rpc::NDR20_TRANSFER_SYNTAX
    );
    assert_eq!(
        guid(interface, "ndr64_syntax"),
        aletheia_core::surface::rpc::NDR64_TRANSFER_SYNTAX
    );

    let procedures = array(&manifest, "procedures");
    let names: Vec<&str> = procedures
        .iter()
        .map(|procedure| text(procedure, "name"))
        .collect();
    assert_eq!(names, idl_procedures(&idl), "procedures in IDL order");
    for (opnum, procedure) in procedures.iter().enumerate() {
        assert_eq!(number(procedure, "opnum"), opnum as u64);
        let handle = field(procedure, "handle");
        assert_eq!(
            (text(handle, "kind"), number(handle, "stack_offset")),
            ("primitive", 0)
        );
        let parameters = array(procedure, "parameters");
        assert_eq!(
            number(procedure, "parameter_count"),
            parameters.len() as u64
        );
        // x64: the handle and each parameter take one 8-byte slot, in order.
        for (slot, parameter) in parameters.iter().enumerate() {
            assert_eq!(
                number(parameter, "stack_offset"),
                8 * (slot as u64 + 1),
                "{parameter}"
            );
            let attributes = number(parameter, "attributes");
            let low = attributes & ((1 << PARAM_SERVER_ALLOC_SHIFT) - 1);
            assert_eq!(
                named_bits(&strings(parameter, "flags"), &PARAM_FLAGS),
                low,
                "{parameter}"
            );
            assert_eq!(
                (attributes >> PARAM_SERVER_ALLOC_SHIFT) * 8,
                number(parameter, "server_alloc_size")
            );
            let base = attributes & 0x40 != 0;
            assert_eq!(parameter.get("base_type").is_some(), base, "{parameter}");
            assert_eq!(parameter.get("type").is_some(), !base, "{parameter}");
            let name = text(parameter, "name");
            if name == "return" {
                assert_eq!(slot + 1, parameters.len(), "the return value is last");
                assert!(flag(procedure, "has_return"));
            } else {
                assert!(idl.contains(name), "the IDL has no parameter {name}");
            }
        }
        assert_eq!(
            number(procedure, "stack_size"),
            8 * (parameters.len() as u64 + 1),
            "{}",
            text(procedure, "name")
        );
        for parameter in parameters {
            let Some(size_is) = parameter.get("type").and_then(|ty| ty.get("size_is")) else {
                continue;
            };
            let target = text(size_is, "parameter");
            let length = parameters
                .iter()
                .find(|other| text(other, "name") == target)
                .expect("size_is names a parameter");
            assert_eq!(
                number(size_is, "stack_offset"),
                number(length, "stack_offset")
            );
            assert!(idl.contains(&format!("size_is({target})")));
        }
        for ty in parameters
            .iter()
            .filter_map(|parameter| parameter.get("type"))
        {
            if ty.get("context_flag_names").is_some() {
                assert_eq!(
                    named_bits(&strings(ty, "context_flag_names"), &RPC_NAMED_FLAGS),
                    number(ty, "context_flags")
                );
            }
        }
    }
    let kinds: BTreeSet<&str> = procedures
        .iter()
        .flat_map(|procedure| array(procedure, "parameters"))
        .filter_map(|parameter| parameter.get("type"))
        .map(|ty| text(ty, "kind"))
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from([
            "conformant_array",
            "conformant_string",
            "context_handle",
            "struct"
        ])
    );

    for protocol in array(&manifest, "protocols") {
        for (value, names) in [
            ("server_flags", "server_flag_names"),
            ("client_flags", "client_flag_names"),
        ] {
            assert_eq!(
                named_bits(&strings(protocol, names), &RPC_NAMED_FLAGS),
                number(protocol, value),
                "{protocol}"
            );
        }
        for role in ["server_imports", "client_imports"] {
            let table = import_table(field(protocol, role));
            let rpcrt4 = &table["rpcrt4.dll"];
            let call = text(
                protocol,
                if role == "server_imports" {
                    "server_dispatch"
                } else {
                    "client_call"
                },
            );
            assert!(rpcrt4.contains(call), "{role} lacks {call}");
        }
    }
    let registration = field(field(&manifest, "server"), "registration");
    assert_eq!(
        named_bits(&strings(registration, "flag_names"), &RPC_NAMED_FLAGS),
        number(registration, "flags")
    );
    let server = source_text("rpc_server.c");
    for name in strings(registration, "flag_names") {
        assert!(server.contains(name), "rpc_server.c does not pass {name}");
    }
    assert!(server.contains(text(registration, "security_callback")));
}

#[test]
fn surface_target_sources_are_self_contained_and_never_run() {
    let allowed: BTreeMap<&str, &[&str]> = BTreeMap::from([
        ("driver.c", &["\"kernel_min.h\""][..]),
        ("kernel_min.h", &[][..]),
        ("uefi_module.c", &["\"uefi_spec.h\""][..]),
        ("uefi_spec.h", &[][..]),
        ("rpc_server.c", &["\"rpc_fixture.h\""][..]),
        ("rpc_client.c", &["\"rpc_fixture.h\""][..]),
        ("rpc_fixture.idl", &[][..]),
        ("ntoskrnl_subset.def", &[][..]),
    ]);
    for (source, includes) in &allowed {
        let body = source_text(source);
        let found: Vec<&str> = body
            .lines()
            .filter_map(|line| line.trim_start().strip_prefix("#include"))
            .map(str::trim)
            .collect();
        assert_eq!(found, *includes, "{source} includes");
        assert!(
            !body.contains("import \""),
            "{source} imports another IDL file"
        );
        // "never loaded" in the sources, "is ever loaded" after "Nothing" in
        // the headers and the .def.
        assert!(
            body.contains("never loaded") || body.contains("is ever loaded"),
            "{source} must say that nothing built from it is loaded"
        );
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
mod builds {
    //! The ignored, MSVC-gated half: build each fixture, read the images, and
    //! compare them with the manifests.

    use super::{
        BUILDS, EFI_SYSTEM_BOOT_SERVICES, array, corpus, field, fixture_dir, flag, guid,
        import_table, manifest, msvc, number, numbers, strings, text,
    };
    use aletheia_core::analysis::AnalysisSnapshot;
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::debug_types::PublicSymbols;
    use aletheia_core::guid::Guid;
    use aletheia_core::pe::metadata::{ImportSymbol, Report};
    use aletheia_core::pe::{self, PeInfo};
    use aletheia_core::surface::kernel::layout;
    use aletheia_core::surface::rpc::{NDR20_TRANSFER_SYNTAX, NDR64_TRANSFER_SYNTAX};
    use aletheia_core::surface::target;
    use iced_x86::{
        Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
        Register,
    };
    use serde_json::Value;
    use std::collections::{BTreeMap, BTreeSet};
    use std::env;
    use std::ffi::OsString;
    use std::fmt::Write as _;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output, Stdio};

    /// How `NOT RUN` lines name the tools beyond `cl` and `link`.
    const MSVC_X64_LIB: &str = "the MSVC x64 librarian (lib.exe beside cl.exe)";
    const MIDL: &str =
        "MIDL (midl.exe from ALETHEIA_TEST_MIDL or Windows Kits 10 bin/<version>/x64)";
    const SDK_HEADERS: &str = "the Windows SDK headers beside midl.exe (Include/<version>/shared, um, and ucrt) and the MSVC include directory";
    const DRIVER_LINK: &str = "a working `link /DRIVER /SUBSYSTEM:NATIVE` against an import library from ntoskrnl_subset.def";
    const EFI_LINK: &str = "a working `link /SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER /ENTRY:EfiMain`";
    /// Overrides the Windows Kits search with the path of `midl.exe`.
    const TEST_MIDL_VAR: &str = "ALETHEIA_TEST_MIDL";
    /// Lines of tool output searched for a version banner.
    const MAX_BANNER_LINES: usize = 8;
    /// Windows Kits `bin` entries examined, at most.
    const MAX_KIT_VERSIONS: usize = 256;
    /// Bytes of a procedure format string decoded, at most.
    const MAX_PROCEDURE_BYTES: usize = 512;

    const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;
    const IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER: u16 = 11;
    const IMAGE_DLLCHARACTERISTICS_WDM_DRIVER: u16 = 0x2000;

    // x64 RPC structure offsets. `rpc_layout_facts` compiles a file that
    // checks each one against the SDK headers.
    const IF_LENGTH: usize = 0x00;
    const IF_INTERFACE_ID: usize = 0x04;
    const IF_TRANSFER_SYNTAX: usize = 0x18;
    const IF_DISPATCH_TABLE: usize = 0x30;
    const IF_INTERPRETER_INFO: usize = 0x50;
    const IF_FLAGS: usize = 0x58;
    const IF_SIZE: u64 = 0x60;
    const DISPATCH_COUNT: usize = 0x00;
    const DISPATCH_TABLE: usize = 0x08;
    const SERVER_INFO_STUB_DESC: usize = 0x00;
    const SERVER_INFO_DISPATCH: usize = 0x08;
    const SERVER_INFO_PROC_STRING: usize = 0x10;
    const SERVER_INFO_OFFSETS: usize = 0x18;
    const SERVER_INFO_TRANSFER_SYNTAX: usize = 0x28;
    const SERVER_INFO_COUNT: usize = 0x30;
    const SERVER_INFO_SYNTAX_INFO: usize = 0x38;
    const PROXY_INFO_STUB_DESC: usize = 0x00;
    const PROXY_INFO_PROC_STRING: usize = 0x08;
    const PROXY_INFO_OFFSETS: usize = 0x10;
    const PROXY_INFO_COUNT: usize = 0x20;
    const PROXY_INFO_SYNTAX_INFO: usize = 0x28;
    const SYNTAX_INFO_DISPATCH: usize = 0x18;
    const SYNTAX_INFO_PROC_STRING: usize = 0x20;
    const SYNTAX_INFO_OFFSETS: usize = 0x28;
    const SYNTAX_INFO_SIZE: u64 = 0x50;
    const STUB_DESC_INTERFACE: usize = 0x00;
    const STUB_DESC_ALLOCATE: usize = 0x08;
    const STUB_DESC_FREE: usize = 0x10;
    const STUB_DESC_RUNDOWN: usize = 0x20;
    const STUB_DESC_TYPES: usize = 0x40;

    /// `(structure, member, offset)` rows the RPC facts file asserts.
    const RPC_LAYOUT: [(&str, &str, usize); 27] = [
        ("RPC_SERVER_INTERFACE", "Length", IF_LENGTH),
        ("RPC_SERVER_INTERFACE", "InterfaceId", IF_INTERFACE_ID),
        ("RPC_SERVER_INTERFACE", "TransferSyntax", IF_TRANSFER_SYNTAX),
        ("RPC_SERVER_INTERFACE", "DispatchTable", IF_DISPATCH_TABLE),
        (
            "RPC_SERVER_INTERFACE",
            "InterpreterInfo",
            IF_INTERPRETER_INFO,
        ),
        ("RPC_SERVER_INTERFACE", "Flags", IF_FLAGS),
        ("RPC_CLIENT_INTERFACE", "InterfaceId", IF_INTERFACE_ID),
        ("RPC_CLIENT_INTERFACE", "TransferSyntax", IF_TRANSFER_SYNTAX),
        (
            "RPC_CLIENT_INTERFACE",
            "InterpreterInfo",
            IF_INTERPRETER_INFO,
        ),
        ("RPC_CLIENT_INTERFACE", "Flags", IF_FLAGS),
        ("RPC_DISPATCH_TABLE", "DispatchTableCount", DISPATCH_COUNT),
        ("RPC_DISPATCH_TABLE", "DispatchTable", DISPATCH_TABLE),
        ("MIDL_SERVER_INFO", "pStubDesc", SERVER_INFO_STUB_DESC),
        ("MIDL_SERVER_INFO", "DispatchTable", SERVER_INFO_DISPATCH),
        ("MIDL_SERVER_INFO", "ProcString", SERVER_INFO_PROC_STRING),
        ("MIDL_SERVER_INFO", "FmtStringOffset", SERVER_INFO_OFFSETS),
        (
            "MIDL_SERVER_INFO",
            "pTransferSyntax",
            SERVER_INFO_TRANSFER_SYNTAX,
        ),
        ("MIDL_SERVER_INFO", "nCount", SERVER_INFO_COUNT),
        ("MIDL_SERVER_INFO", "pSyntaxInfo", SERVER_INFO_SYNTAX_INFO),
        (
            "MIDL_STUBLESS_PROXY_INFO",
            "pStubDesc",
            PROXY_INFO_STUB_DESC,
        ),
        (
            "MIDL_STUBLESS_PROXY_INFO",
            "ProcFormatString",
            PROXY_INFO_PROC_STRING,
        ),
        (
            "MIDL_STUBLESS_PROXY_INFO",
            "FormatStringOffset",
            PROXY_INFO_OFFSETS,
        ),
        ("MIDL_STUBLESS_PROXY_INFO", "nCount", PROXY_INFO_COUNT),
        (
            "MIDL_STUBLESS_PROXY_INFO",
            "pSyntaxInfo",
            PROXY_INFO_SYNTAX_INFO,
        ),
        ("MIDL_SYNTAX_INFO", "DispatchTable", SYNTAX_INFO_DISPATCH),
        ("MIDL_SYNTAX_INFO", "ProcString", SYNTAX_INFO_PROC_STRING),
        ("MIDL_SYNTAX_INFO", "FmtStringOffset", SYNTAX_INFO_OFFSETS),
    ];
    const STUB_DESC_LAYOUT: [(&str, usize); 5] = [
        ("RpcInterfaceInformation", STUB_DESC_INTERFACE),
        ("pfnAllocate", STUB_DESC_ALLOCATE),
        ("pfnFree", STUB_DESC_FREE),
        ("apfnNdrRundownRoutines", STUB_DESC_RUNDOWN),
        ("pFormatTypes", STUB_DESC_TYPES),
    ];

    /// NDR format characters this test decodes (ndrtypes.h).
    const FC_C_WSTRING: u8 = 0x25;
    const FC_CARRAY: u8 = 0x1b;
    const FC_STRUCT: u8 = 0x15;
    const FC_BIND_CONTEXT: u8 = 0x30;
    const FC_BIND_PRIMITIVE: u8 = 0x32;
    const FC_PAD: u8 = 0x5c;
    const FC_END: u8 = 0x5b;
    /// `FC_STRUCTPAD1` through `FC_STRUCTPAD7`.
    const FC_STRUCTPAD: std::ops::RangeInclusive<u8> = 0x3d..=0x43;
    const OI_HAS_RPCFLAGS: u8 = 0x08;
    const OI2_HAS_EXTENSIONS: u8 = 0x40;
    const OI2_HAS_RETURN: u8 = 0x04;
    const PARAM_IS_BASETYPE: u16 = 0x40;
    const CORRELATION_TOP_LEVEL: u8 = 0x20;

    fn base_type_name(code: u8) -> &'static str {
        match code {
            0x01 => "byte",
            0x02 => "char",
            0x03 => "small",
            0x05 => "wchar",
            0x06 => "short",
            0x07 => "ushort",
            0x08 => "long",
            0x09 => "ulong",
            0x0a => "float",
            0x0b => "hyper",
            0x0c => "double",
            other => panic!("unexpected NDR base type {other:#04x}"),
        }
    }

    struct Tools {
        cl: PathBuf,
        link: PathBuf,
        lib: PathBuf,
    }

    /// `cl`, and the `link` and `lib` beside it, or `None` after a `NOT RUN`
    /// line.
    #[track_caller]
    fn tools() -> Option<Tools> {
        let cl = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl())?;
        let link = corpus::require_found(msvc::MSVC_X64_LINK, sibling(&cl, "link.exe"))?;
        let lib = corpus::require_found(MSVC_X64_LIB, sibling(&cl, "lib.exe"))?;
        Some(Tools { cl, link, lib })
    }

    fn sibling(cl: &Path, name: &str) -> Option<PathBuf> {
        let path = cl.with_file_name(name);
        path.is_file().then_some(path)
    }

    /// `midl.exe`: `ALETHEIA_TEST_MIDL` when set and not empty, otherwise the
    /// x64 `midl.exe` of the highest Windows Kits 10 version that has one.
    ///
    /// # Panics
    ///
    /// When `ALETHEIA_TEST_MIDL` is set but does not name a file.
    fn locate_midl() -> Option<PathBuf> {
        if let Some(path) = env::var_os(TEST_MIDL_VAR).filter(|path| !path.is_empty()) {
            let path = PathBuf::from(path);
            assert!(
                path.is_file(),
                "{TEST_MIDL_VAR} must identify midl.exe, but {} is not a file",
                path.display()
            );
            return Some(path);
        }
        let program_files = env::var_os("ProgramFiles(x86)")?;
        let bin = Path::new(&program_files).join("Windows Kits/10/bin");
        let mut versions: Vec<(Vec<u32>, PathBuf)> = fs::read_dir(&bin)
            .ok()?
            .take(MAX_KIT_VERSIONS)
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                let version: Vec<u32> = name
                    .split('.')
                    .map(str::parse)
                    .collect::<Result<_, _>>()
                    .ok()?;
                let midl = entry.path().join("x64/midl.exe");
                midl.is_file().then_some((version, midl))
            })
            .collect();
        versions.sort();
        versions.pop().map(|(_, midl)| midl)
    }

    /// Include directories for compiling MIDL output: the SDK's `shared`,
    /// `um`, and `ucrt` for MIDL's kit version, and MSVC's own `include`.
    fn sdk_includes(cl: &Path, midl: &Path) -> Option<Vec<PathBuf>> {
        let version_dir = midl.parent()?.parent()?;
        let version = version_dir.file_name()?;
        let kit = version_dir.parent()?.parent()?;
        let include = kit.join("Include").join(version);
        let msvc_include = cl.parent()?.parent()?.parent()?.parent()?.join("include");
        let directories = vec![
            include.join("shared"),
            include.join("um"),
            include.join("ucrt"),
            msvc_include,
        ];
        let complete = directories.iter().all(|directory| directory.is_dir())
            && include.join("shared/rpcndr.h").is_file()
            && include.join("shared/rpc.h").is_file()
            && include.join("um/windows.h").is_file();
        complete.then_some(directories)
    }

    /// The first banner line containing "Version" that `tool` prints when run
    /// with no arguments.
    fn tool_version(tool: &Path) -> String {
        let output = Command::new(tool)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("LINK")
            .env_remove("_LINK_")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{} could not start: {error}", tool.display()));
        let banner = [&output.stdout, &output.stderr]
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

    fn describe(command: &Command, output: &Output) -> String {
        format!(
            "{command:?} exited {}\n{}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// Runs `command` and panics, with its output, unless it succeeds.
    fn run(command: &mut Command) -> Output {
        let output = command
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"));
        assert!(output.status.success(), "{}", describe(command, &output));
        output
    }

    /// Runs a link whose route T20 treats as unverified: on failure the
    /// linker output is printed and the test reports `NOT RUN` (or fails
    /// under `ALETHEIA_REQUIRE_TOOLCHAIN`).
    #[track_caller]
    fn link_route(command: &mut Command, route: &str) -> Option<()> {
        let output = command
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|error| panic!("{command:?} could not start: {error}"));
        if output.status.success() {
            return Some(());
        }
        eprintln!("linker output for {route}:\n{}", describe(command, &output));
        corpus::require_found(route, None);
        None
    }

    fn compiler(tools: &Tools, directory: &Path) -> Command {
        let mut command = Command::new(&tools.cl);
        command
            .current_dir(directory)
            .env_remove("CL")
            .env_remove("_CL_")
            .arg("/nologo");
        command
    }

    fn linker(tools: &Tools, directory: &Path) -> Command {
        let mut command = Command::new(&tools.link);
        command
            .current_dir(directory)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .arg("/NOLOGO");
        command
    }

    /// Compiles one source into `<directory>/<object>`.
    fn compile(
        tools: &Tools,
        directory: &Path,
        source: &Path,
        object: &str,
        optimization: &str,
        flags: &[&str],
        extra: &[String],
    ) {
        run(compiler(tools, directory)
            .arg("/c")
            .arg(optimization)
            .args(flags)
            .args(extra)
            .arg(format!("/Fo{object}"))
            .arg(source));
    }

    /// An import library per DLL of `table`, from a `.def` written into
    /// `directory`.
    fn import_libraries(
        tools: &Tools,
        table: &BTreeMap<String, BTreeSet<String>>,
        directory: &Path,
    ) -> Vec<PathBuf> {
        table
            .iter()
            .map(|(dll, names)| {
                let stem = dll.trim_end_matches(".dll");
                let mut definition = format!("LIBRARY {dll}\nEXPORTS\n");
                for name in names {
                    let _ = writeln!(definition, "  {name}");
                }
                fs::write(directory.join(format!("{stem}.def")), definition).unwrap();
                run(Command::new(&tools.lib)
                    .current_dir(directory)
                    .args(["/NOLOGO", "/MACHINE:X64"])
                    .arg(format!("/DEF:{stem}.def"))
                    .arg(format!("/OUT:{stem}.lib")));
                directory.join(format!("{stem}.lib"))
            })
            .collect()
    }

    /// Data (non-function) public symbols of a PDB, by name.
    fn data_publics(pdb_bytes: &[u8]) -> BTreeMap<String, u32> {
        use pdb::{FallibleIterator, PDB, SymbolData};

        let mut pdb = PDB::open(std::io::Cursor::new(pdb_bytes)).unwrap();
        let map = pdb.address_map().unwrap();
        let globals = pdb.global_symbols().unwrap();
        let mut symbols = globals.iter();
        let mut found = BTreeMap::new();
        while let Some(symbol) = symbols.next().unwrap() {
            let Ok(SymbolData::Public(public)) = symbol.parse() else {
                continue;
            };
            if public.function {
                continue;
            }
            if let Some(rva) = public.offset.to_rva(&map) {
                found.insert(public.name.to_string().into_owned(), rva.0);
            }
        }
        found
    }

    /// One built image, read back with the crate's parsers.
    struct Image {
        build: String,
        raw: Vec<u8>,
        pe: PeInfo,
        metadata: Report,
        publics: PublicSymbols,
        data: BTreeMap<String, u32>,
    }

    impl Image {
        fn read(path: &Path, build: String) -> Self {
            let raw = fs::read(path).unwrap();
            let pdb = fs::read(path.with_extension("pdb")).unwrap();
            let snapshot = AnalysisSnapshot::from_bytes(raw.clone());
            let metadata = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
            let publics = snapshot
                .pdb_public_symbols(&pdb, Cancellation::NEVER)
                .unwrap();
            let pe = pe::parse_bytes(&raw);
            assert!(pe.ok, "{build}: {:?}", pe.error);
            assert_eq!(pe.machine, 0x8664, "{build}: x64");
            Self {
                build,
                raw,
                pe,
                metadata,
                publics,
                data: data_publics(&pdb),
            }
        }

        fn has_function(&self, name: &str) -> bool {
            self.publics
                .functions
                .iter()
                .any(|function| function.symbols.iter().any(|symbol| symbol.name == name))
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

        /// The RVA of a data public, outside code.
        fn datum(&self, name: &str) -> u32 {
            let rva = *self
                .data
                .get(name)
                .unwrap_or_else(|| panic!("{}: no data public {name}", self.build));
            assert!(
                self.pe
                    .sections
                    .iter()
                    .any(|section| !section.executable && section.contains_rva(rva)),
                "{}: {name} at {rva:#x} is not in data",
                self.build
            );
            rva
        }

        /// The bytes of `name` up to the next public function or the end of
        /// its section.
        fn function_bytes(&self, name: &str) -> (u32, &[u8]) {
            let rva = self.function(name);
            let section = self
                .pe
                .sections
                .iter()
                .find(|section| section.contains_rva(rva))
                .unwrap();
            let section_end = section.vaddr + section.vsize.min(section.raw_size);
            let end = self
                .publics
                .functions
                .iter()
                .map(|function| function.rva)
                .filter(|&next| next > rva)
                .min()
                .unwrap_or(section_end)
                .min(section_end);
            let start = self.offset(rva).unwrap();
            (rva, &self.raw[start..start + (end - rva) as usize])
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

        fn u8_at(&self, offset: usize) -> u8 {
            self.raw[offset]
        }

        fn u16_at(&self, offset: usize) -> u16 {
            u16::from_le_bytes(self.raw[offset..offset + 2].try_into().unwrap())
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

        fn find_all(&self, needle: &[u8]) -> Vec<usize> {
            self.raw
                .windows(needle.len())
                .enumerate()
                .filter(|(_, window)| *window == needle)
                .map(|(offset, _)| offset)
                .collect()
        }

        fn find_in_data(&self, needle: &[u8]) -> Vec<usize> {
            self.find_all(needle)
                .into_iter()
                .filter(|&offset| self.in_data(offset))
                .collect()
        }

        /// Offsets of `text` as a NUL-terminated UTF-16LE string in data.
        fn wide_strings(&self, text: &str) -> Vec<usize> {
            let mut needle: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
            needle.extend([0, 0]);
            self.find_in_data(&needle)
        }

        fn guid_offsets(&self, guid: Guid) -> Vec<usize> {
            self.find_in_data(&guid.to_bytes())
        }

        /// `Subsystem` and `DllCharacteristics` from the optional header.
        fn header_fields(&self) -> (u16, u16) {
            let header = self.u32_at(0x3c) as usize + 24;
            (self.u16_at(header + 68), self.u16_at(header + 70))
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

        /// The IAT slot RVA of an imported name.
        fn import_slot(&self, name: &str) -> u32 {
            let fingerprint = self.metadata.import_fingerprint.as_ref().expect("imports");
            fingerprint
                .modules
                .iter()
                .flat_map(|module| &module.entries)
                .find(|entry| matches!(&entry.symbol, ImportSymbol::Name { text, .. } if text == name))
                .and_then(|entry| entry.slot_rva)
                .unwrap_or_else(|| panic!("{}: no IAT slot for {name}", self.build))
        }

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

        fn check_functions(&self, names: &[&str]) {
            for name in names {
                self.function(name);
            }
            assert!(
                !self.publics.functions.is_empty(),
                "{}: no publics",
                self.build
            );
        }

        fn check_imports(&self, expected: &BTreeMap<String, BTreeSet<String>>) {
            assert_eq!(&self.imports(), expected, "{}: imports", self.build);
        }

        fn check_target_kind(&self, expected: &Value) {
            let (classification, diagnostics) =
                target::classify(&self.raw, &self.pe, &self.metadata);
            assert_eq!(
                serde_json::to_value(classification.kind).unwrap(),
                *expected,
                "{}: target kind ({diagnostics:?})",
                self.build
            );
        }

        /// Whether `bytes` reads a service slot at `[reg + displacement]`
        /// (8- or 32-bit displacement): `call qword ptr [reg + disp]`, the
        /// /Od shape, or `mov r64, [reg + disp]` followed by `call r64`,
        /// the shape MSVC 19.44 emits at /O2.
        fn reads_slot(bytes: &[u8], displacement: u32) -> bool {
            (0..bytes.len()).any(|index| {
                let Some(&[opcode, modrm]) = bytes.get(index..index + 2) else {
                    return false;
                };
                let rex_w = index > 0 && bytes[index - 1] & 0xf8 == 0x48;
                let call = opcode == 0xff && (modrm >> 3) & 7 == 2;
                let load = opcode == 0x8b && rex_w;
                if !(call || load) {
                    return false;
                }
                let mut at = index + 2;
                if modrm & 7 == 4 {
                    at += 1; // SIB
                }
                match modrm >> 6 {
                    1 => bytes
                        .get(at)
                        .is_some_and(|&byte| u32::from(byte) == displacement),
                    2 => bytes.get(at..at + 4).is_some_and(|disp| {
                        u32::from_le_bytes(disp.try_into().unwrap()) == displacement
                    }),
                    _ => false,
                }
            })
        }

        /// Whether a function calls an import through its IAT slot `slot`:
        /// `call` or tail-call `jmp qword ptr [rip + rel32]` on the slot, or
        /// `call` or `jmp rel32` to an import-library thunk that jumps
        /// through it (MSVC tail-calls some client stubs at /O2).
        fn calls_slot(&self, name: &str, slot: u32) -> bool {
            let (rva, bytes) = self.function_bytes(name);
            let target = |index: usize, length: usize| {
                let relative = i32::from_le_bytes(
                    bytes[index + length - 4..index + length]
                        .try_into()
                        .unwrap(),
                );
                i64::from(rva) + (index + length) as i64 + i64::from(relative)
            };
            (0..bytes.len()).any(|index| match bytes[index..] {
                [0xff, 0x15 | 0x25, _, _, _, _, ..] => target(index, 6) == i64::from(slot),
                [0xe8 | 0xe9, _, _, _, _, ..] => {
                    u64::try_from(target(index, 5))
                        .ok()
                        .and_then(|thunk| self.thunk_slot(self.pe.image_base + thunk))
                        == Some(slot)
                }
                _ => false,
            })
        }

        /// The RVAs that `lea r64, [rip + rel32]` instructions in a function
        /// load.
        fn rip_relative_loads(&self, name: &str) -> BTreeSet<u32> {
            let (rva, bytes) = self.function_bytes(name);
            bytes
                .windows(7)
                .enumerate()
                .filter(|(_, window)| {
                    matches!(window[0], 0x48 | 0x4c)
                        && window[1] == 0x8d
                        && window[2] & 0xc7 == 0x05
                })
                .filter_map(|(index, window)| {
                    let relative = i32::from_le_bytes(window[3..].try_into().unwrap());
                    let next = i64::from(rva) + index as i64 + 7;
                    u32::try_from(next + i64::from(relative)).ok()
                })
                .collect()
        }

        /// The import slot an import-library thunk (`jmp qword ptr [rip +
        /// rel32]`) at `va` jumps through.
        fn thunk_slot(&self, va: u64) -> Option<u32> {
            let rva = u32::try_from(va.checked_sub(self.pe.image_base)?).ok()?;
            let offset = self.offset(rva)?;
            (self.raw.get(offset..offset + 2)? == [0xff, 0x25]).then(|| {
                let relative =
                    i32::from_le_bytes(self.raw[offset + 2..offset + 6].try_into().unwrap());
                u32::try_from(i64::from(rva) + 6 + i64::from(relative)).unwrap()
            })
        }
    }

    // ---- Driver --------------------------------------------------------------------

    /// A value a register holds on a straight-line read of a function.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Known {
        Constant(u64),
        /// An RVA a RIP-relative `lea` materialized.
        Address(u32),
    }

    /// Where a store of a code address lands: a constant offset from its
    /// base register, or `displacement + index * scale` with an index the
    /// read cannot resolve.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum StoreSlot {
        Fixed(u64),
        Indexed { displacement: u64, scale: u32 },
    }

    #[derive(Debug)]
    struct CodeStore {
        rva: u32,
        slot: StoreSlot,
        target: u32,
    }

    /// What one linear read of a function finds. Register values follow
    /// straight-line code and are not reset at branch targets, which is
    /// enough for the MSVC shapes these fixtures produce.
    #[derive(Debug, Default)]
    struct Flow {
        /// Stores of a code address through a non-stack base register.
        stores: Vec<CodeStore>,
        /// RVAs of calls through an import slot, with the import's name and
        /// the value R9 holds there.
        import_calls: Vec<(u32, String, Option<Known>)>,
        /// `(from, to)` RVAs of branches whose target lies before them.
        backward_branches: Vec<(u32, u32)>,
        /// Public functions reached by a direct `call` or `jmp rel32`.
        direct_calls: BTreeSet<u32>,
    }

    impl Image {
        fn flow(&self, name: &str) -> Flow {
            let (rva, bytes) = self.function_bytes(name);
            let imports: BTreeMap<u32, String> = self
                .metadata
                .import_fingerprint
                .iter()
                .flat_map(|fingerprint| &fingerprint.modules)
                .flat_map(|module| &module.entries)
                .filter_map(|entry| match (&entry.symbol, entry.slot_rva) {
                    (ImportSymbol::Name { text, .. }, Some(slot)) => Some((slot, text.clone())),
                    _ => None,
                })
                .collect();
            let starts: BTreeSet<u32> = self
                .publics
                .functions
                .iter()
                .map(|function| function.rva)
                .collect();
            let is_code = |target: u32| {
                self.pe
                    .sections
                    .iter()
                    .any(|section| section.executable && section.contains_rva(target))
            };
            let to_rva = |va: u64| {
                va.checked_sub(self.pe.image_base)
                    .and_then(|delta| u32::try_from(delta).ok())
            };
            let mut flow = Flow::default();
            let mut known: BTreeMap<Register, Known> = BTreeMap::new();
            let mut factory = InstructionInfoFactory::new();
            let mut decoder = Decoder::with_ip(64, bytes, self.va(rva), DecoderOptions::NONE);
            while decoder.can_decode() {
                let instruction = decoder.decode();
                if instruction.is_invalid() {
                    break;
                }
                let here = to_rva(instruction.ip()).unwrap();
                let destination = instruction.op0_register().full_register();
                let mut value = None;
                match instruction.flow_control() {
                    FlowControl::Call
                    | FlowControl::UnconditionalBranch
                    | FlowControl::ConditionalBranch => {
                        let target = to_rva(instruction.near_branch_target());
                        if let Some(target) = target {
                            if target < here {
                                flow.backward_branches.push((here, target));
                            }
                            if starts.contains(&target) && target != rva {
                                flow.direct_calls.insert(target);
                            }
                        }
                    }
                    FlowControl::IndirectCall | FlowControl::IndirectBranch
                        if instruction.is_ip_rel_memory_operand() =>
                    {
                        let slot = to_rva(instruction.ip_rel_memory_address());
                        if let Some(import) = slot.and_then(|slot| imports.get(&slot)) {
                            flow.import_calls.push((
                                here,
                                import.clone(),
                                known.get(&Register::R9).copied(),
                            ));
                        }
                    }
                    _ => {}
                }
                match instruction.mnemonic() {
                    Mnemonic::Lea
                        if instruction.is_ip_rel_memory_operand()
                            && instruction.op0_register().size() == 8 =>
                    {
                        value = to_rva(instruction.ip_rel_memory_address()).map(Known::Address);
                    }
                    Mnemonic::Mov if instruction.op_count() == 2 => {
                        match (instruction.op0_kind(), instruction.op1_kind()) {
                            (OpKind::Register, OpKind::Register) => {
                                value = known
                                    .get(&instruction.op1_register().full_register())
                                    .copied()
                                    .filter(|_| instruction.op0_register().size() == 8);
                            }
                            (
                                OpKind::Register,
                                OpKind::Immediate32 | OpKind::Immediate32to64 | OpKind::Immediate64,
                            ) => value = Some(Known::Constant(instruction.immediate(1))),
                            (OpKind::Memory, OpKind::Register)
                                if instruction.op1_register().size() == 8 =>
                            {
                                let base = instruction.memory_base();
                                let source = known.get(&instruction.op1_register().full_register());
                                if let (Some(&Known::Address(target)), false) = (
                                    source,
                                    matches!(base, Register::RSP | Register::RIP | Register::None),
                                ) && is_code(target)
                                {
                                    let displacement = instruction.memory_displacement64();
                                    let scale = instruction.memory_index_scale();
                                    let slot = match instruction.memory_index() {
                                        Register::None => StoreSlot::Fixed(displacement),
                                        index => match known.get(&index.full_register()) {
                                            Some(&Known::Constant(index)) => {
                                                StoreSlot::Fixed(displacement.wrapping_add(
                                                    index.wrapping_mul(u64::from(scale)),
                                                ))
                                            }
                                            _ => StoreSlot::Indexed {
                                                displacement,
                                                scale,
                                            },
                                        },
                                    };
                                    flow.stores.push(CodeStore {
                                        rva: here,
                                        slot,
                                        target,
                                    });
                                }
                            }
                            _ => {}
                        }
                    }
                    Mnemonic::Imul
                        if instruction.op_count() == 3
                            && instruction.op1_kind() == OpKind::Register =>
                    {
                        if let Some(&Known::Constant(factor)) =
                            known.get(&instruction.op1_register().full_register())
                        {
                            value = Some(Known::Constant(
                                factor.wrapping_mul(instruction.immediate(2)),
                            ));
                        }
                    }
                    _ => {}
                }
                for used in factory.info(&instruction).used_registers() {
                    if matches!(
                        used.access(),
                        OpAccess::Write
                            | OpAccess::CondWrite
                            | OpAccess::ReadWrite
                            | OpAccess::ReadCondWrite
                    ) {
                        known.remove(&used.register().full_register());
                    }
                }
                if matches!(
                    instruction.flow_control(),
                    FlowControl::Call | FlowControl::IndirectCall
                ) {
                    for volatile in [
                        Register::RAX,
                        Register::RCX,
                        Register::RDX,
                        Register::R8,
                        Register::R9,
                        Register::R10,
                        Register::R11,
                    ] {
                        known.remove(&volatile);
                    }
                }
                if let Some(value) = value {
                    known.insert(destination, value);
                }
            }
            flow
        }
    }

    /// Direct-call edges from `from` to `to` through public functions, when
    /// `to` is reachable within `limit` edges.
    fn call_depth(image: &Image, from: &str, to: &str, limit: usize) -> Option<usize> {
        let names: BTreeMap<u32, &str> = image
            .publics
            .functions
            .iter()
            .flat_map(|function| {
                function
                    .symbols
                    .iter()
                    .map(move |symbol| (function.rva, symbol.name.as_str()))
            })
            .collect();
        let goal = image.function(to);
        let mut frontier = vec![image.function(from)];
        let mut seen: BTreeSet<u32> = frontier.iter().copied().collect();
        for depth in 1..=limit {
            let mut next = Vec::new();
            for rva in frontier {
                for callee in image.flow(names[&rva]).direct_calls {
                    if callee == goal {
                        return Some(depth);
                    }
                    if seen.insert(callee) {
                        next.push(callee);
                    }
                }
            }
            frontier = next;
        }
        None
    }

    /// The store and loop facts of one driver build: each dispatch handler
    /// is stored by its store function at the manifest's offset, the helper
    /// variant forwards at its depth, the loop-fill variant's default lands
    /// only through an indexed store inside a loop before the first import
    /// call, and the device type reaches `IoCreateDevice` in R9.
    fn check_driver_flow(image: &Image, manifest: &Value, variant: &Value) {
        let build = &image.build;
        let entry = text(field(manifest, "entry"), "function");
        let overrides = variant.get("store_functions");
        let handlers: BTreeSet<u32> = array(manifest, "dispatch")
            .iter()
            .map(|slot| image.function(text(slot, "function")))
            .collect();
        let mut store_functions = BTreeSet::new();
        for slot in array(manifest, "dispatch") {
            let store_function = overrides
                .and_then(|map| map.get(text(slot, "slot")))
                .and_then(Value::as_str)
                .unwrap_or_else(|| text(slot, "store_function"));
            store_functions.insert(store_function);
            let handler = image.function(text(slot, "function"));
            let offset = number(slot, "offset");
            let flow = image.flow(store_function);
            let at: Vec<&CodeStore> = flow
                .stores
                .iter()
                .filter(|store| store.target == handler)
                .collect();
            assert!(
                at.len() == 1 && at[0].slot == StoreSlot::Fixed(offset),
                "{build}: {store_function} stores {} as {at:x?}, not once at {offset:#x}",
                text(slot, "function")
            );
        }
        if !store_functions.contains(entry) {
            let flow = image.flow(entry);
            assert!(
                flow.stores
                    .iter()
                    .all(|store| !handlers.contains(&store.target)),
                "{build}: {entry} stores a handler itself: {:x?}",
                flow.stores
            );
        }
        if let Some(depth) = variant.get("forwarding_depth").and_then(Value::as_u64) {
            let depth = usize::try_from(depth).unwrap();
            let major = text(overrides.expect("store_functions"), "major_function");
            assert_eq!(
                call_depth(image, entry, major, depth + 1),
                Some(depth),
                "{build}: direct calls from {entry} to {major}"
            );
        }

        let entry_flow = image.flow(entry);
        let first_import = entry_flow
            .import_calls
            .first()
            .map(|&(rva, _, _)| rva)
            .unwrap_or_else(|| panic!("{build}: {entry} calls no import"));
        let fill = variant.get("default_dispatch").and_then(Value::as_str);
        let indexed: Vec<&CodeStore> = entry_flow
            .stores
            .iter()
            .filter(|store| matches!(store.slot, StoreSlot::Indexed { .. }))
            .collect();
        match fill {
            Some(default) => {
                let target = image.function(default);
                let base = u64::from(
                    layout::DriverSlot::MajorFunction { major: 0 }
                        .offset()
                        .unwrap(),
                );
                assert!(
                    indexed.len() == 1
                        && indexed[0].target == target
                        && indexed[0].slot
                            == StoreSlot::Indexed {
                                displacement: base,
                                scale: 8,
                            },
                    "{build}: {entry} fills with {indexed:x?}, not one [base + index*8 + {base:#x}] store of {default}"
                );
                let store = indexed[0].rva;
                assert!(
                    entry_flow.stores.iter().all(|store| store.target != target
                        || matches!(store.slot, StoreSlot::Indexed { .. })),
                    "{build}: {default} is also stored at a constant slot (the loop was unrolled)"
                );
                assert_eq!(
                    store < first_import,
                    flag(variant, "fills_before_first_import"),
                    "{build}: the fill at {store:#x} and the first import call at {first_import:#x}"
                );
                assert!(
                    entry_flow
                        .backward_branches
                        .iter()
                        .any(|&(from, to)| to <= store && store < from && from < first_import),
                    "{build}: no loop around the fill at {store:#x} before {first_import:#x}: {:x?}",
                    entry_flow.backward_branches
                );
            }
            None => {
                assert!(
                    indexed.is_empty(),
                    "{build}: unexpected indexed stores {indexed:x?}"
                );
            }
        }

        let device = &array(manifest, "devices")[0];
        let device_type = variant
            .get("device_type")
            .and_then(Value::as_u64)
            .unwrap_or_else(|| number(device, "device_type"));
        let site = image.flow(text(device, "site_function"));
        let api = text(device, "api");
        let api = api.split_once('!').map_or(api, |(_, name)| name);
        let creates: Vec<Option<Known>> = site
            .import_calls
            .iter()
            .filter(|(_, name, _)| name == api)
            .map(|&(_, _, r9)| r9)
            .collect();
        assert_eq!(
            creates,
            [Some(Known::Constant(device_type))],
            "{build}: R9 (DeviceType) at each {api} call"
        );
    }

    /// A C file that checks `kernel_min.h` against every row of
    /// `aletheia_core::surface::kernel::layout`.
    fn kernel_layout_facts() -> String {
        let mut facts = String::from("#include \"kernel_min.h\"\n");
        for (index, row) in layout::FIELDS.iter().enumerate() {
            let _ = writeln!(
                facts,
                "KERNEL_MIN_ASSERT(layout_{index}_offset, KERNEL_MIN_OFFSET({}, {}) == {:#x});",
                row.structure, row.member, row.offset
            );
            let _ = writeln!(
                facts,
                "KERNEL_MIN_ASSERT(layout_{index}_size, sizeof((({} *)0)->{}) == {:#x});",
                row.structure, row.member, row.size
            );
        }
        let _ = writeln!(
            facts,
            "KERNEL_MIN_ASSERT(layout_driver_object_size, sizeof(DRIVER_OBJECT) == {:#x});",
            layout::DRIVER_OBJECT_SIZE
        );
        let _ = writeln!(
            facts,
            "KERNEL_MIN_ASSERT(layout_stack_location_size, sizeof(IO_STACK_LOCATION) == {:#x});",
            layout::IO_STACK_LOCATION_SIZE
        );
        let _ = writeln!(
            facts,
            "KERNEL_MIN_ASSERT(layout_major_count, IRP_MJ_MAXIMUM_FUNCTION + 1 == {});",
            layout::MAJOR_FUNCTION_COUNT
        );
        facts
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe, link.exe, and lib.exe); builds a driver that is never loaded"]
    fn driver_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("driver.c", &[&tools.cl, &tools.link, &tools.lib]);
        let manifest = manifest("driver");
        let build = field(&manifest, "build");
        let compiler_flags = strings(build, "compiler_flags");
        let linker_flags = strings(build, "linker_flags");
        let import_library = field(build, "import_library");
        let scratch = msvc::new_scratch();
        let fixtures = fixture_dir();
        let include = format!("/I{}", fixtures.display());

        // kernel_min.h against the layout table, at compile time.
        fs::write(scratch.join("kernel_layout_facts.c"), kernel_layout_facts()).unwrap();
        run(compiler(&tools, &scratch)
            .args(["/kernel", "/Zs", &include])
            .arg("kernel_layout_facts.c"));
        println!(
            "driver.c: kernel_min.h matches {} layout rows",
            layout::FIELDS.len()
        );

        run(Command::new(&tools.lib)
            .current_dir(&*scratch)
            .arg("/NOLOGO")
            .args(strings(import_library, "librarian_flags"))
            .arg(format!(
                "/DEF:{}",
                fixtures.join(text(import_library, "definition")).display()
            ))
            .arg("/OUT:ntoskrnl_subset.lib"));
        let library = scratch.join("ntoskrnl_subset.lib");

        let functions = strings(&manifest, "functions");
        let variant_only: BTreeSet<&str> = array(&manifest, "variants")
            .iter()
            .filter_map(|variant| variant.get("extra_functions"))
            .flat_map(|names| names.as_array().unwrap())
            .map(|name| name.as_str().unwrap())
            .collect();
        let expected_imports = import_table(field(&manifest, "imports"));
        let device = &array(&manifest, "devices")[0];
        let link_name = text(&array(&manifest, "symbolic_links")[0], "name");
        let hashed = field(&manifest, "hashed_dispatch");
        let multiplier = u32::try_from(number(hashed, "multiplier")).unwrap();
        for variant in array(&manifest, "variants") {
            let name = text(variant, "name");
            let defines: Vec<String> = strings(variant, "defines")
                .iter()
                .map(|define| format!("/D{define}"))
                .collect();
            let extra: Vec<&str> = variant
                .get("extra_functions")
                .map(|_| strings(variant, "extra_functions"))
                .unwrap_or_default();
            for optimization in BUILDS {
                let directory = scratch.join(format!("{name}-{}", &optimization[1..]));
                fs::create_dir(&directory).unwrap();
                let mut flags = compiler_flags.clone();
                flags.push(include.as_str());
                compile(
                    &tools,
                    &directory,
                    &fixtures.join("driver.c"),
                    "driver.obj",
                    optimization,
                    &flags,
                    &defines,
                );
                let linked = link_route(
                    linker(&tools, &directory)
                        .args(&linker_flags)
                        .args([
                            "/MACHINE:X64",
                            "/INCREMENTAL:NO",
                            "/OUT:driver.sys",
                            "/PDB:driver.pdb",
                        ])
                        .arg("driver.obj")
                        .arg(&library),
                    DRIVER_LINK,
                );
                if linked.is_none() {
                    return;
                }
                let image = Image::read(
                    &directory.join("driver.sys"),
                    format!("driver.c {name} {optimization}"),
                );
                let build = image.build.clone();
                let (subsystem, characteristics) = image.header_fields();
                assert_eq!(subsystem, IMAGE_SUBSYSTEM_NATIVE, "{build}");
                assert_eq!(
                    characteristics & IMAGE_DLLCHARACTERISTICS_WDM_DRIVER != 0,
                    flag(field(&manifest, "image"), "wdm_bit"),
                    "{build}: WDM bit"
                );
                assert!(!image.pe.is_dll, "{build}: a driver is not a DLL");
                image.check_target_kind(field(&manifest, "target_kind"));
                image.check_imports(&expected_imports);
                image.check_functions(&functions);
                image.check_functions(&extra);
                for absent in variant_only.iter().filter(|name| !extra.contains(name)) {
                    assert!(!image.has_function(absent), "{build}: {absent} is built");
                }
                assert_eq!(
                    image.pe.entry_rva,
                    image.function(text(field(&manifest, "entry"), "function")),
                    "{build}: entry"
                );
                for text_value in [text(device, "name"), link_name] {
                    assert_eq!(
                        image.wide_strings(text_value).len(),
                        1,
                        "{build}: UTF-16 {text_value:?}"
                    );
                }
                check_driver_flow(&image, &manifest, variant);
                let (_, hash_bytes) = image.function_bytes(text(hashed, "function"));
                assert!(
                    hash_bytes
                        .windows(4)
                        .any(|window| window == multiplier.to_le_bytes()),
                    "{build}: the hash multiplier is not in fixture_code_hash"
                );
                println!(
                    "{build}: entry {:#x}, {} functions, {} imports",
                    image.pe.entry_rva,
                    image.publics.functions.len(),
                    expected_imports.values().map(BTreeSet::len).sum::<usize>()
                );
            }
        }
    }

    // ---- UEFI ----------------------------------------------------------------------

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe and link.exe); builds a UEFI image that is never run"]
    fn uefi_module_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        record_versions("uefi_module.c", &[&tools.cl, &tools.link]);
        let manifest = manifest("uefi_module");
        let build = field(&manifest, "build");
        let compiler_flags = strings(build, "compiler_flags");
        let linker_flags = strings(build, "linker_flags");
        let scratch = msvc::new_scratch();
        let fixtures = fixture_dir();
        let include = format!("/I{}", fixtures.display());
        let services: BTreeMap<&str, u64> = array(&manifest, "services")
            .iter()
            .map(|service| (text(service, "service"), number(service, "offset")))
            .collect();
        let variants = array(&manifest, "variants");
        let all_functions: BTreeSet<&str> = variants
            .iter()
            .flat_map(|variant| strings(variant, "functions"))
            .collect();
        for variant in variants {
            let name = text(variant, "name");
            let defines: Vec<String> = strings(variant, "defines")
                .iter()
                .map(|define| format!("/D{define}"))
                .collect();
            let functions = strings(variant, "functions");
            for optimization in BUILDS {
                let directory = scratch.join(format!("{name}-{}", &optimization[1..]));
                fs::create_dir(&directory).unwrap();
                let mut flags = compiler_flags.clone();
                flags.push(include.as_str());
                compile(
                    &tools,
                    &directory,
                    &fixtures.join("uefi_module.c"),
                    "uefi_module.obj",
                    optimization,
                    &flags,
                    &defines,
                );
                if link_route(
                    linker(&tools, &directory)
                        .args(&linker_flags)
                        .args([
                            "/MACHINE:X64",
                            "/INCREMENTAL:NO",
                            "/OUT:uefi_module.efi",
                            "/PDB:uefi_module.pdb",
                        ])
                        .arg("uefi_module.obj"),
                    EFI_LINK,
                )
                .is_none()
                {
                    return;
                }
                let image = Image::read(
                    &directory.join("uefi_module.efi"),
                    format!("uefi_module.c {name} {optimization}"),
                );
                let build = image.build.clone();
                let (subsystem, _) = image.header_fields();
                assert_eq!(
                    subsystem, IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER,
                    "{build}"
                );
                assert!(
                    image.imports().is_empty(),
                    "{build}: a UEFI image imports nothing"
                );
                assert!(
                    !image.metadata.relocations.is_empty(),
                    "{build}: relocations"
                );
                image.check_target_kind(field(&manifest, "target_kind"));
                image.check_functions(&functions);
                for absent in all_functions
                    .iter()
                    .filter(|name| !functions.contains(name))
                {
                    assert!(!image.has_function(absent), "{build}: {absent} is built");
                }
                assert_eq!(
                    image.pe.entry_rva,
                    image.function(text(field(&manifest, "entry"), "function")),
                    "{build}: entry"
                );
                for global in array(variant, "globals") {
                    image.datum(text(global, "name"));
                    if global.get("system_table_offset").and_then(Value::as_u64)
                        == Some(EFI_SYSTEM_BOOT_SERVICES)
                    {
                        // The constructor reads [SystemTable + 0x60].
                        let (_, bytes) = image.function_bytes(text(global, "set_in"));
                        assert!(
                            bytes
                                .windows(2)
                                .any(|pair| pair[1] == 0x60 && pair[0] & 0xc0 == 0x40),
                            "{build}: no [reg + 0x60] operand in {}",
                            text(global, "set_in")
                        );
                    }
                }
                if let Some(absent) = variant.get("absent_globals") {
                    for global in absent.as_array().unwrap() {
                        let global = global.as_str().unwrap();
                        assert!(!image.data.contains_key(global), "{build}: {global} exists");
                    }
                }
                for call in array(variant, "calls") {
                    let service = text(call, "service");
                    let (_, bytes) = image.function_bytes(text(call, "site_function"));
                    let offset = u32::try_from(services[service]).unwrap();
                    assert!(
                        Image::reads_slot(bytes, offset),
                        "{build}: no read of [reg + {offset:#x}] for {service} in {}",
                        text(call, "site_function")
                    );
                }
                for entry in array(&manifest, "guids") {
                    let value = guid(entry, "guid");
                    let rva = image.datum(text(entry, "symbol"));
                    let offset = image.offset(rva).unwrap();
                    assert_eq!(
                        Guid::from_slice(&image.raw[offset..]),
                        Some(value),
                        "{build}: {}",
                        text(entry, "symbol")
                    );
                    assert_eq!(image.guid_offsets(value).len(), 1, "{build}: GUID {value}");
                }
                for protocol in array(&manifest, "installed_protocols") {
                    let rva = image.datum(text(protocol, "interface"));
                    let offset = image.offset(rva).unwrap();
                    assert_eq!(image.u64_at(offset), number(protocol, "revision"));
                    for member in array(protocol, "members") {
                        let at = offset + number(member, "offset") as usize;
                        assert_eq!(
                            image.u64_at(at),
                            image.va(image.function(text(member, "function"))),
                            "{build}: member {}",
                            text(member, "name")
                        );
                    }
                }
                for variable in array(&manifest, "variables") {
                    // Each call site has its own literal unless the
                    // compiler pools them, which it does not at /Od.
                    assert!(
                        !image.wide_strings(text(variable, "name")).is_empty(),
                        "{build}: variable name"
                    );
                }
                println!(
                    "{build}: entry {:#x}, {} service calls, {} relocations",
                    image.pe.entry_rva,
                    array(variant, "calls").len(),
                    image.metadata.relocations.len()
                );
            }
        }
    }

    // ---- RPC -----------------------------------------------------------------------

    /// A C file that checks this test's RPC structure offsets against the
    /// SDK headers.
    fn rpc_layout_facts() -> String {
        let mut facts = String::from(
            "#include <stddef.h>\n#include <rpc.h>\n#include <rpcndr.h>\n\
             #define FACT(name, condition) typedef char fact_##name[(condition) ? 1 : -1]\n",
        );
        for (index, (structure, member, offset)) in RPC_LAYOUT.iter().enumerate() {
            let _ = writeln!(
                facts,
                "FACT(row_{index}, offsetof({structure}, {member}) == {offset:#x});"
            );
        }
        for (index, (member, offset)) in STUB_DESC_LAYOUT.iter().enumerate() {
            let _ = writeln!(
                facts,
                "FACT(stub_{index}, offsetof(MIDL_STUB_DESC, {member}) == {offset:#x});"
            );
        }
        let _ = writeln!(
            facts,
            "FACT(server_size, sizeof(RPC_SERVER_INTERFACE) == {IF_SIZE:#x});"
        );
        let _ = writeln!(
            facts,
            "FACT(client_size, sizeof(RPC_CLIENT_INTERFACE) == {IF_SIZE:#x});"
        );
        let _ = writeln!(
            facts,
            "FACT(syntax_info_size, sizeof(MIDL_SYNTAX_INFO) == {SYNTAX_INFO_SIZE:#x});"
        );
        facts
    }

    /// One Oi2 procedure header and its parameters.
    #[derive(Debug)]
    struct Procedure {
        handle: (u8, u16),
        proc_num: u16,
        stack_size: u16,
        oi2_flags: u8,
        parameters: Vec<Parameter>,
        /// Bytes from the header's start through its last parameter.
        length: usize,
    }

    #[derive(Debug)]
    struct Parameter {
        attributes: u16,
        stack_offset: u16,
        base_type: Option<u8>,
        type_offset: Option<u16>,
    }

    /// Decodes an `/Oicf` x64 procedure header at `start`, with explicit
    /// primitive handles only (this fixture's shape).
    fn decode_procedure(image: &Image, start: usize) -> Procedure {
        /// A cursor over at most [`MAX_PROCEDURE_BYTES`] bytes.
        struct Cursor<'a> {
            image: &'a Image,
            start: usize,
            at: usize,
            end: usize,
        }
        impl Cursor<'_> {
            fn skip(&mut self, count: usize) -> usize {
                let position = self.at;
                self.at += count;
                assert!(
                    self.at <= self.end,
                    "{}: procedure at {:#x} overruns",
                    self.image.build,
                    self.start
                );
                position
            }
            fn u8(&mut self) -> u8 {
                let at = self.skip(1);
                self.image.u8_at(at)
            }
            fn u16(&mut self) -> u16 {
                let at = self.skip(2);
                self.image.u16_at(at)
            }
        }

        let end = (start + MAX_PROCEDURE_BYTES).min(image.raw.len());
        let mut cursor = Cursor {
            image,
            start,
            at: start,
            end,
        };
        let handle_type = cursor.u8();
        let oi_flags = cursor.u8();
        if oi_flags & OI_HAS_RPCFLAGS != 0 {
            cursor.skip(4);
        }
        let proc_num = cursor.u16();
        let stack_size = cursor.u16();
        assert_eq!(handle_type, 0, "{}: explicit handle", image.build);
        let kind = cursor.u8();
        assert_eq!(
            kind, FC_BIND_PRIMITIVE,
            "{}: a primitive handle",
            image.build
        );
        cursor.skip(1);
        let handle_offset = cursor.u16();
        cursor.skip(4); // client and server buffer sizes
        let oi2_flags = cursor.u8();
        let count = cursor.u8();
        if oi2_flags & OI2_HAS_EXTENSIONS != 0 {
            // The extension's size byte counts itself.
            let size = usize::from(image.u8_at(cursor.at));
            assert!(size >= 1, "{}: extension size", image.build);
            cursor.skip(size);
        }
        let mut parameters = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let attributes = cursor.u16();
            let stack_offset = cursor.u16();
            let (base_type, type_offset) = if attributes & PARAM_IS_BASETYPE != 0 {
                let base = cursor.u8();
                cursor.skip(1);
                (Some(base), None)
            } else {
                (None, Some(cursor.u16()))
            };
            parameters.push(Parameter {
                attributes,
                stack_offset,
                base_type,
                type_offset,
            });
        }
        Procedure {
            handle: (kind, handle_offset),
            proc_num,
            stack_size,
            oi2_flags,
            parameters,
            length: cursor.at - start,
        }
    }

    /// Checks a decoded procedure, and the type descriptors it points at in
    /// the type format string at `types`, against the manifest.
    fn check_procedure(image: &Image, decoded: &Procedure, expected: &Value, types: usize) {
        let build = &image.build;
        let name = text(expected, "name");
        assert_eq!(
            u64::from(decoded.proc_num),
            number(expected, "opnum"),
            "{build}: {name}"
        );
        assert_eq!(
            u64::from(decoded.stack_size),
            number(expected, "stack_size"),
            "{build}: {name}"
        );
        let handle = field(expected, "handle");
        assert_eq!(
            decoded.handle,
            (FC_BIND_PRIMITIVE, number(handle, "stack_offset") as u16)
        );
        assert_eq!(
            decoded.oi2_flags & OI2_HAS_RETURN != 0,
            flag(expected, "has_return"),
            "{build}: {name} return flag"
        );
        let parameters = array(expected, "parameters");
        assert_eq!(
            decoded.parameters.len() as u64,
            number(expected, "parameter_count")
        );
        for (decoded, expected) in decoded.parameters.iter().zip(parameters) {
            let what = format!("{build}: {name}.{}", text(expected, "name"));
            assert_eq!(
                u64::from(decoded.attributes),
                number(expected, "attributes"),
                "{what}"
            );
            assert_eq!(
                u64::from(decoded.stack_offset),
                number(expected, "stack_offset"),
                "{what}"
            );
            if let Some(base) = expected.get("base_type") {
                assert_eq!(
                    decoded.base_type.map(base_type_name),
                    base.as_str(),
                    "{what}"
                );
                continue;
            }
            let ty = field(expected, "type");
            let at = types + usize::from(decoded.type_offset.expect("a type offset"));
            let format = image.u8_at(at);
            match text(ty, "kind") {
                "conformant_string" => assert_eq!(format, FC_C_WSTRING, "{what}"),
                "conformant_array" => {
                    assert_eq!(format, FC_CARRAY, "{what}");
                    assert_eq!(u64::from(image.u16_at(at + 2)), number(ty, "element_size"));
                    let size_is = field(ty, "size_is");
                    let correlation = image.u8_at(at + 4);
                    assert_eq!(
                        correlation & 0xf0,
                        CORRELATION_TOP_LEVEL,
                        "{what}: correlation"
                    );
                    assert_eq!(
                        base_type_name(correlation & 0x0f),
                        text(size_is, "correlation_type"),
                        "{what}"
                    );
                    assert_eq!(
                        u64::from(image.u16_at(at + 6)),
                        number(size_is, "stack_offset"),
                        "{what}: size_is"
                    );
                    // A robust correlation descriptor is six bytes.
                    assert_eq!(base_type_name(image.u8_at(at + 10)), text(ty, "element"));
                }
                "struct" => {
                    assert_eq!(format, FC_STRUCT, "{what}");
                    assert_eq!(u64::from(image.u16_at(at + 2)), number(ty, "memory_size"));
                    let mut members = Vec::new();
                    for index in at + 4..at + 4 + MAX_PROCEDURE_BYTES {
                        match image.u8_at(index) {
                            FC_END => break,
                            FC_PAD => {}
                            code if FC_STRUCTPAD.contains(&code) => {}
                            code => members.push(base_type_name(code)),
                        }
                    }
                    assert_eq!(members, strings(ty, "members"), "{what}");
                }
                "context_handle" => {
                    assert_eq!(format, FC_BIND_CONTEXT, "{what}");
                    assert_eq!(u64::from(image.u8_at(at + 1)), number(ty, "context_flags"));
                }
                other => panic!("unknown type kind {other}"),
            }
        }
    }

    /// The one interface structure (`Length` 0x60 then the interface UUID)
    /// in an image.
    fn interface_structure(image: &Image, interface: &Value) -> usize {
        let uuid = guid(interface, "uuid");
        let found: Vec<usize> = image
            .guid_offsets(uuid)
            .into_iter()
            .filter(|&offset| {
                offset >= IF_INTERFACE_ID
                    && u64::from(image.u32_at(offset - IF_INTERFACE_ID)) == IF_SIZE
            })
            .map(|offset| offset - IF_INTERFACE_ID)
            .collect();
        assert_eq!(
            found.len(),
            1,
            "{}: interface structures {found:x?}",
            image.build
        );
        let start = found[0];
        let version = numbers(interface, "version");
        assert_eq!(
            [image.u16_at(start + 20), image.u16_at(start + 22)]
                .map(u64::from)
                .to_vec(),
            version,
            "{}: interface version",
            image.build
        );
        let syntax = Guid::from_slice(&image.raw[start + IF_TRANSFER_SYNTAX..]).unwrap();
        assert_eq!(syntax, guid(interface, "transfer_syntax"));
        assert_eq!(
            [image.u16_at(start + 40), image.u16_at(start + 42)]
                .map(u64::from)
                .to_vec(),
            numbers(interface, "transfer_syntax_version")
        );
        start
    }

    /// A dispatch table's entries; each must be the thunk of `import`.
    fn check_dispatch_table(image: &Image, table: usize, count: u64, import: &str) {
        assert_eq!(
            u64::from(image.u32_at(table + DISPATCH_COUNT)),
            count,
            "{}",
            image.build
        );
        let entries = image
            .pointer_target(table + DISPATCH_TABLE)
            .expect("dispatch entries");
        let slot = image.import_slot(import);
        for index in 0..count as usize {
            let va = image.u64_at(entries + 8 * index);
            assert_eq!(
                image.thunk_slot(va),
                Some(slot),
                "{}: dispatch {index} is not {import}",
                image.build
            );
        }
    }

    /// Decodes and checks each opnum's procedure through a format string and
    /// its per-opnum offset table.
    fn check_procedures(
        image: &Image,
        manifest: &Value,
        proc_string: usize,
        offsets: usize,
        types: usize,
    ) {
        for (opnum, expected) in array(manifest, "procedures").iter().enumerate() {
            let offset = usize::from(image.u16_at(offsets + 2 * opnum));
            let decoded = decode_procedure(image, proc_string + offset);
            check_procedure(image, &decoded, expected, types);
        }
    }

    struct RpcTools {
        midl: PathBuf,
        includes: Vec<String>,
    }

    #[track_caller]
    fn rpc_tools(tools: &Tools) -> Option<RpcTools> {
        let midl = corpus::require_found(MIDL, locate_midl())?;
        let Some(includes) = sdk_includes(&tools.cl, &midl) else {
            corpus::require_found(SDK_HEADERS, None);
            return None;
        };
        let includes = includes
            .iter()
            .map(|directory| format!("/I{}", directory.display()))
            .collect();
        Some(RpcTools { midl, includes })
    }

    /// Runs MIDL on a copy of the IDL in `directory`, with `cl` on `PATH` as
    /// its preprocessor (MIDL splits a `/cpp_cmd` path that has spaces).
    fn run_midl(tools: &Tools, rpc: &RpcTools, manifest: &Value, directory: &Path, protocol: &str) {
        let idl = text(field(manifest, "sources"), "idl");
        fs::copy(fixture_dir().join(idl), directory.join(idl)).unwrap();
        let mut path = OsString::from(tools.cl.parent().unwrap());
        if let Some(existing) = env::var_os("PATH") {
            path.push(";");
            path.push(existing);
        }
        run(Command::new(&rpc.midl)
            .current_dir(directory)
            .env("PATH", path)
            .env_remove("CL")
            .env_remove("_CL_")
            .arg("/nologo")
            .args(strings(field(manifest, "midl"), "flags"))
            .args(["/protocol", protocol, "/out", ".", "/h", "rpc_fixture.h"])
            .arg(idl));
        for generated in ["rpc_fixture.h", "rpc_fixture_s.c", "rpc_fixture_c.c"] {
            assert!(
                directory.join(generated).is_file(),
                "MIDL wrote no {generated}"
            );
        }
    }

    /// Builds one RPC DLL from its fixture source and MIDL's stub.
    #[allow(clippy::too_many_arguments)]
    fn build_rpc_dll(
        tools: &Tools,
        rpc: &RpcTools,
        midl_output: &Path,
        directory: &Path,
        optimization: &str,
        source: &str,
        stub: &str,
        imports: &BTreeMap<String, BTreeSet<String>>,
        flags: &[&str],
    ) -> PathBuf {
        let stem = source.trim_end_matches(".c");
        let mut extra = vec![format!("/I{}", midl_output.display())];
        extra.extend(rpc.includes.iter().cloned());
        compile(
            tools,
            directory,
            &fixture_dir().join(source),
            &format!("{stem}.obj"),
            optimization,
            flags,
            &extra,
        );
        compile(
            tools,
            directory,
            &midl_output.join(stub),
            "stub.obj",
            optimization,
            flags,
            &extra,
        );
        let libraries = import_libraries(tools, imports, directory);
        run(linker(tools, directory)
            .args([
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:X64",
                "/INCREMENTAL:NO",
                "/NOIMPLIB",
            ])
            .arg(format!("/OUT:{stem}.dll"))
            .arg(format!("{stem}.obj"))
            .arg("stub.obj")
            .args(&libraries)
            .arg("/DEBUG:FULL")
            .arg(format!("/PDB:{stem}.pdb")));
        directory.join(format!("{stem}.dll"))
    }

    fn check_exports(image: &Image, role: &Value) {
        let expected: BTreeMap<String, u32> = strings(role, "exports")
            .into_iter()
            .map(|name| (name.to_owned(), image.function(name)))
            .collect();
        assert_eq!(image.named_exports(), expected, "{}: exports", image.build);
    }

    fn check_rpc_server(image: &Image, manifest: &Value, protocol: &Value) {
        let build = &image.build;
        let server = field(manifest, "server");
        let interface = field(manifest, "interface");
        image.check_functions(&strings(server, "functions"));
        image.check_imports(&import_table(field(protocol, "server_imports")));
        check_exports(image, server);
        assert_eq!(image.pe.entry_rva, 0, "{build}: no entry point");
        image.check_target_kind(field(manifest, "target_kind"));
        let protseq = field(server, "protseq");
        for value in [text(protseq, "protseq"), text(protseq, "endpoint")] {
            assert!(
                !image.wide_strings(value).is_empty(),
                "{build}: UTF-16 {value:?}"
            );
        }
        let registration = field(server, "registration");
        let (_, site) = image.function_bytes(text(registration, "site_function"));
        for key in ["flags", "max_rpc_size"] {
            let value = u32::try_from(number(registration, key))
                .unwrap()
                .to_le_bytes();
            assert!(
                site.windows(4).any(|window| window == value),
                "{build}: {key} immediate"
            );
        }
        assert!(image.calls_slot(
            text(registration, "site_function"),
            image.import_slot("RpcServerRegisterIf3")
        ));

        let start = interface_structure(image, interface);
        let interface_va = image.va(image.rva_of_offset(start).unwrap());
        assert_eq!(
            u64::from(image.u32_at(start + IF_FLAGS)),
            number(protocol, "server_flags"),
            "{build}"
        );
        // The ifspec global that the registration site passes holds the
        // structure's address.
        let version = numbers(interface, "version");
        let ifspec = format!(
            "{}_v{}_{}_s_ifspec",
            text(interface, "name"),
            version[0],
            version[1]
        );
        let ifspec_offset = image.offset(image.datum(&ifspec)).unwrap();
        assert_eq!(
            image.u64_at(ifspec_offset),
            interface_va,
            "{build}: {ifspec}"
        );

        let opnums = array(manifest, "procedures").len() as u64;
        let dispatch = image
            .pointer_target(start + IF_DISPATCH_TABLE)
            .expect("a dispatch table");
        check_dispatch_table(image, dispatch, opnums, text(protocol, "server_dispatch"));
        let info = image
            .pointer_target(start + IF_INTERPRETER_INFO)
            .expect("MIDL_SERVER_INFO");
        let stub = image
            .pointer_target(info + SERVER_INFO_STUB_DESC)
            .expect("a stub descriptor");
        assert_eq!(image.u64_at(stub + STUB_DESC_INTERFACE), interface_va);
        assert_eq!(
            image.u64_at(stub + STUB_DESC_ALLOCATE),
            image.va(image.function("MIDL_user_allocate"))
        );
        assert_eq!(
            image.u64_at(stub + STUB_DESC_FREE),
            image.va(image.function("MIDL_user_free"))
        );
        let rundown = image
            .pointer_target(stub + STUB_DESC_RUNDOWN)
            .expect("rundown routines");
        for (index, routine) in strings(server, "rundown_routines").iter().enumerate() {
            assert_eq!(
                image.u64_at(rundown + 8 * index),
                image.va(image.function(routine))
            );
        }
        let routines = image
            .pointer_target(info + SERVER_INFO_DISPATCH)
            .expect("server routines");
        for procedure in array(manifest, "procedures") {
            let opnum = number(procedure, "opnum") as usize;
            assert_eq!(
                image.u64_at(routines + 8 * opnum),
                image.va(image.function(text(procedure, "name"))),
                "{build}: server routine {opnum}"
            );
        }
        let types = image
            .pointer_target(stub + STUB_DESC_TYPES)
            .expect("type formats");
        let proc_string = image
            .pointer_target(info + SERVER_INFO_PROC_STRING)
            .expect("procedures");
        let offsets = image
            .pointer_target(info + SERVER_INFO_OFFSETS)
            .expect("offsets");
        check_procedures(image, manifest, proc_string, offsets, types);
        check_syntaxes(
            image,
            manifest,
            protocol,
            info + SERVER_INFO_COUNT,
            info + SERVER_INFO_SYNTAX_INFO,
            Some(ServerSyntax {
                transfer_field: info + SERVER_INFO_TRANSFER_SYNTAX,
                dispatch,
            }),
        );
    }

    /// The server-only parts of a syntax check: `MIDL_SERVER_INFO`'s
    /// preferred syntax and the interface's NDR 2.0 dispatch table.
    struct ServerSyntax {
        transfer_field: usize,
        dispatch: usize,
    }

    /// `pSyntaxInfo`: absent for `/protocol dce`, NDR 2.0 then NDR64 for
    /// `/protocol all`, each with the same opnums.
    fn check_syntaxes(
        image: &Image,
        manifest: &Value,
        protocol: &Value,
        count_field: usize,
        syntax_info_field: usize,
        server: Option<ServerSyntax>,
    ) {
        let count = image.u64_at(count_field);
        let build = &image.build;
        let syntaxes = strings(protocol, "syntaxes");
        let opnums = array(manifest, "procedures").len();
        if syntaxes.len() == 1 {
            assert_eq!(count, 0, "{build}: no syntax infos");
            assert_eq!(image.u64_at(syntax_info_field), 0, "{build}: pSyntaxInfo");
            return;
        }
        assert_eq!(count, syntaxes.len() as u64, "{build}: syntax count");
        if let Some(server) = &server {
            let preferred = image
                .pointer_target(server.transfer_field)
                .expect("a preferred syntax");
            assert_eq!(
                Guid::from_slice(&image.raw[preferred..]),
                Some(NDR64_TRANSFER_SYNTAX)
            );
        }
        let infos = image
            .pointer_target(syntax_info_field)
            .expect("syntax infos");
        for (index, syntax) in syntaxes.iter().enumerate() {
            let info = infos + index * SYNTAX_INFO_SIZE as usize;
            let expected = match *syntax {
                "ndr20" => NDR20_TRANSFER_SYNTAX,
                "ndr64" => NDR64_TRANSFER_SYNTAX,
                other => panic!("unknown syntax {other}"),
            };
            assert_eq!(
                Guid::from_slice(&image.raw[info..]),
                Some(expected),
                "{build}: syntax {index}"
            );
            if *syntax == "ndr64" {
                if server.is_some() {
                    let import = text(protocol, "ndr64_server_dispatch");
                    let table = image
                        .pointer_target(info + SYNTAX_INFO_DISPATCH)
                        .expect("NDR64 dispatch");
                    check_dispatch_table(image, table, opnums as u64, import);
                }
                // NDR64 procedures are listed by opnum through a table of
                // pointers to their formats.
                let formats = image
                    .pointer_target(info + SYNTAX_INFO_OFFSETS)
                    .expect("NDR64 procedures");
                for opnum in 0..opnums {
                    let target = image.pointer_target(formats + 8 * opnum);
                    assert!(
                        target.is_some_and(|at| image.in_data(at)),
                        "{build}: NDR64 opnum {opnum}"
                    );
                }
            } else if let Some(server) = &server {
                let table = image
                    .pointer_target(info + SYNTAX_INFO_DISPATCH)
                    .expect("NDR dispatch");
                assert_eq!(table, server.dispatch, "{build}: NDR 2.0 dispatch table");
            }
        }
    }

    fn check_rpc_client(
        image: &Image,
        manifest: &Value,
        protocol: &Value,
        server_procedures: &[u8],
        server_offsets: &[usize],
    ) {
        let build = &image.build;
        let client = field(manifest, "client");
        let interface = field(manifest, "interface");
        image.check_functions(&strings(client, "functions"));
        image.check_imports(&import_table(field(protocol, "client_imports")));
        check_exports(image, client);
        assert_eq!(image.pe.entry_rva, 0, "{build}: no entry point");
        image.check_target_kind(field(manifest, "target_kind"));
        let binding = field(client, "binding");
        for value in [text(binding, "protseq"), text(binding, "endpoint")] {
            assert!(
                !image.wide_strings(value).is_empty(),
                "{build}: UTF-16 {value:?}"
            );
        }
        let start = interface_structure(image, interface);
        let interface_va = image.va(image.rva_of_offset(start).unwrap());
        assert_eq!(
            u64::from(image.u32_at(start + IF_FLAGS)),
            number(protocol, "client_flags"),
            "{build}"
        );
        assert_eq!(
            image.u64_at(start + IF_DISPATCH_TABLE),
            0,
            "{build}: a client has no dispatch table"
        );

        // Each client stub calls NdrClientCall* through its IAT slot.
        let call_slot = image.import_slot(text(protocol, "client_call"));
        for procedure in array(manifest, "procedures") {
            let stub = text(procedure, "name");
            assert!(
                image.calls_slot(stub, call_slot),
                "{build}: {stub} does not call {}",
                text(protocol, "client_call")
            );
        }

        // The procedure format string is the server's, byte for byte.
        let copies = image.find_in_data(server_procedures);
        assert_eq!(
            copies.len(),
            1,
            "{build}: copies of the procedure format string"
        );
        let proc_string = copies[0];
        // The stub descriptor points at the interface and at
        // MIDL_user_allocate (the c_ifspec global points at the interface
        // too).
        let allocate = image.va(image.function("MIDL_user_allocate"));
        let stub_descriptors: Vec<usize> = image
            .find_in_data(&interface_va.to_le_bytes())
            .into_iter()
            .filter(|&offset| image.u64_at(offset + STUB_DESC_ALLOCATE) == allocate)
            .collect();
        assert_eq!(stub_descriptors.len(), 1, "{build}: stub descriptors");
        let stub = stub_descriptors[0];
        let types = image
            .pointer_target(stub + STUB_DESC_TYPES)
            .expect("type formats");
        let info = image.u64_at(start + IF_INTERPRETER_INFO);
        if info == 0 {
            // NdrClientCall2: each stub passes &ProcFormatString[offset]
            // and no structure lists the offsets, so the server's offsets
            // are used. At /O2 the stub loads the header's address with one
            // RIP-relative `lea`; at /Od it loads the string's base and adds
            // `1 * offset`, so only "an address in the string" is checked.
            assert_eq!(text(protocol, "client_call"), "NdrClientCall2");
            let range = proc_string..proc_string + server_procedures.len();
            for (procedure, &offset) in array(manifest, "procedures").iter().zip(server_offsets) {
                let stub_name = text(procedure, "name");
                let loads = image.rip_relative_loads(stub_name);
                assert!(
                    loads
                        .iter()
                        .filter_map(|&rva| image.offset(rva))
                        .any(|at| range.contains(&at)),
                    "{build}: {stub_name} loads no address in the procedure format string"
                );
                let decoded = decode_procedure(image, proc_string + offset);
                check_procedure(image, &decoded, procedure, types);
            }
        } else {
            let info = image
                .pointer_target(start + IF_INTERPRETER_INFO)
                .expect("proxy info");
            assert_eq!(
                image.pointer_target(info + PROXY_INFO_STUB_DESC),
                Some(stub)
            );
            assert_eq!(
                image.pointer_target(info + PROXY_INFO_PROC_STRING),
                Some(proc_string)
            );
            let offsets = image
                .pointer_target(info + PROXY_INFO_OFFSETS)
                .expect("offsets");
            check_procedures(image, manifest, proc_string, offsets, types);
            check_syntaxes(
                image,
                manifest,
                protocol,
                info + PROXY_INFO_COUNT,
                info + PROXY_INFO_SYNTAX_INFO,
                None,
            );
        }
        assert_eq!(image.u64_at(stub + STUB_DESC_INTERFACE), interface_va);
    }

    #[test]
    #[ignore = "requires MSVC x64 (cl.exe, link.exe, lib.exe) and MIDL with the Windows SDK headers; builds DLLs that are never loaded"]
    fn rpc_fixture_matches_its_manifest() {
        let Some(tools) = tools() else {
            return;
        };
        let Some(rpc) = rpc_tools(&tools) else {
            return;
        };
        record_versions(
            "rpc_fixture.idl",
            &[&tools.cl, &tools.link, &tools.lib, &rpc.midl],
        );
        let manifest = manifest("rpc");
        let flags = strings(field(&manifest, "build"), "compiler_flags");
        let sources = field(&manifest, "sources");
        let scratch = msvc::new_scratch();

        // This test's structure offsets against rpcdcep.h and rpcndr.h.
        fs::write(scratch.join("rpc_layout_facts.c"), rpc_layout_facts()).unwrap();
        run(compiler(&tools, &scratch)
            .arg("/Zs")
            .args(&rpc.includes)
            .arg("rpc_layout_facts.c"));
        println!(
            "rpc_fixture.idl: {} RPC structure offsets match the SDK headers",
            RPC_LAYOUT.len() + STUB_DESC_LAYOUT.len() + 3
        );

        for protocol in array(&manifest, "protocols") {
            let name = text(protocol, "protocol");
            let midl_output = scratch.join(format!("midl-{name}"));
            fs::create_dir(&midl_output).unwrap();
            run_midl(&tools, &rpc, &manifest, &midl_output, name);
            let server_imports = import_table(field(protocol, "server_imports"));
            let client_imports = import_table(field(protocol, "client_imports"));
            for optimization in BUILDS {
                let label = format!("{name} {optimization}");
                let server_dir = scratch.join(format!("server-{name}-{}", &optimization[1..]));
                let client_dir = scratch.join(format!("client-{name}-{}", &optimization[1..]));
                fs::create_dir(&server_dir).unwrap();
                fs::create_dir(&client_dir).unwrap();
                let server_dll = build_rpc_dll(
                    &tools,
                    &rpc,
                    &midl_output,
                    &server_dir,
                    optimization,
                    text(sources, "server"),
                    "rpc_fixture_s.c",
                    &server_imports,
                    &flags,
                );
                let client_dll = build_rpc_dll(
                    &tools,
                    &rpc,
                    &midl_output,
                    &client_dir,
                    optimization,
                    text(sources, "client"),
                    "rpc_fixture_c.c",
                    &client_imports,
                    &flags,
                );
                let server = Image::read(&server_dll, format!("rpc_server.c {label}"));
                check_rpc_server(&server, &manifest, protocol);
                // The server's procedure format string, through the last
                // procedure, for finding the client's copy.
                let start = interface_structure(&server, field(&manifest, "interface"));
                let info = server.pointer_target(start + IF_INTERPRETER_INFO).unwrap();
                let proc_string = server
                    .pointer_target(info + SERVER_INFO_PROC_STRING)
                    .unwrap();
                let offsets = server.pointer_target(info + SERVER_INFO_OFFSETS).unwrap();
                let last = array(&manifest, "procedures").len() - 1;
                let server_offsets: Vec<usize> = (0..=last)
                    .map(|opnum| usize::from(server.u16_at(offsets + 2 * opnum)))
                    .collect();
                let last_offset = server_offsets[last];
                let last_length = decode_procedure(&server, proc_string + last_offset).length;
                let procedures =
                    server.raw[proc_string..proc_string + last_offset + last_length].to_vec();
                let client = Image::read(&client_dll, format!("rpc_client.c {label}"));
                check_rpc_client(&client, &manifest, protocol, &procedures, &server_offsets);
                println!(
                    "rpc_fixture.idl {label}: {} procedures checked in server and client, syntaxes {:?}",
                    last + 1,
                    strings(protocol, "syntaxes")
                );
            }
        }
    }
}
