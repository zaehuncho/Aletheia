//! System corpus generator and loader (suite plan T02-P4).
//!
//! - A synthetic ntdll, hand-built here and assembled from
//!   `tests/fixtures/api_syscall_ntdll.asm` with MASM (`#[ignore]`, MSVC x64
//!   only), yields the fixture's syscall table: `Nt`/`Zw` aliases share one
//!   number, and an `Nt` export that is not a stub, or a non-`Nt` export, has
//!   none.
//! - A module is marked truncated exactly when its export directory declares
//!   more than the 4,096-entry cap, and the kept lists stop at the cap.
//! - Forwarders, ordinal-only exports, the ordinal base, version resources,
//!   and the SHA-256 reach the corpus as the file states them.
//! - The loader rejects hostile corpus files (bad versions, names, hashes,
//!   paths, order, sizes, nesting) and keeps fields it does not know.
//!
//! No test reads a Microsoft binary; every image is built in the test.

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/msvc.rs"]
mod msvc;
#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;
#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[path = "../../test-support/corpus.rs"]
mod support_corpus;

use aletheia_core::{
    analysis::{self, AnalysisSnapshot},
    api::{
        corpus::{
            self, Corpus, CorpusError, EXPORT_CAP, Export, ExportKind, GENERATOR, GenerateError,
            MAX_CORPUS_BYTES, Module, SCHEMA_VERSION, Syscall,
        },
        hash::NameSet,
    },
    cancellation::{self, Cancellation},
    pe,
};
use pe_builder::{BuiltPe, CODE, DIR_EXPORT, DIR_RESOURCE, PeBuilder, RDATA};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The fixture build's table, shared with `api_syscall_ntdll.asm`. The numbers
/// are chosen for the fixture, not copied from a Windows build.
const FIXTURE_SYSCALLS: [(u32, &[&str]); 4] = [
    (0x0101, &["NtClose", "ZwClose"]),
    (
        0x0117,
        &["NtAllocateVirtualMemory", "ZwAllocateVirtualMemory"],
    ),
    (0x0123, &["NtOpenProcess", "ZwOpenProcess"]),
    (0x0001_2345, &["NtProtectVirtualMemory"]),
];
/// Exports with no syscall number.
const NOT_STUBS: [&str; 2] = ["NtCurrentTeb", "RtlGetVersion"];

/// `mov r10, rcx; mov eax, n; test byte ptr [7FFE0308h], 1; jne +3;
/// syscall; ret; int 2Eh; ret`.
fn stub(number: u32) -> Vec<u8> {
    let mut bytes = vec![0x4c, 0x8b, 0xd1, 0xb8];
    bytes.extend(number.to_le_bytes());
    bytes.extend([0xf6, 0x04, 0x25, 0x08, 0x03, 0xfe, 0x7f, 0x01]);
    bytes.extend([0x75, 0x03, 0x0f, 0x05, 0xc3, 0xcd, 0x2e, 0xc3]);
    bytes
}

/// `mov r10, rcx; mov eax, n; syscall; ret`.
fn legacy_stub(number: u32) -> Vec<u8> {
    let mut bytes = vec![0x4c, 0x8b, 0xd1, 0xb8];
    bytes.extend(number.to_le_bytes());
    bytes.extend([0x0f, 0x05, 0xc3]);
    bytes
}

/// `mov rax, gs:[30h]; ret`.
const NT_CURRENT_TEB: [u8; 10] = [0x65, 0x48, 0x8b, 0x04, 0x25, 0x30, 0, 0, 0, 0xc3];
/// `xor eax, eax; ret`.
const RTL_GET_VERSION: [u8; 3] = [0x31, 0xc0, 0xc3];

/// The hand-built equivalent of `api_syscall_ntdll.asm`, one function per
/// 0x20 bytes, `Zw` names exported at their `Nt` stub.
fn synthetic_ntdll(builder: &mut PeBuilder) -> BuiltPe {
    let bodies = [
        stub(0x0101),
        stub(0x0117),
        stub(0x0123),
        legacy_stub(0x0001_2345),
        NT_CURRENT_TEB.to_vec(),
        RTL_GET_VERSION.to_vec(),
    ];
    let mut code = vec![0xcc; 0x20 * bodies.len()];
    for (index, body) in bodies.iter().enumerate() {
        code[index * 0x20..index * 0x20 + body.len()].copy_from_slice(body);
    }
    let text = builder.section(".text", &code, CODE);
    builder.dll().library_name("ntdll.dll");
    for (name, offset) in [
        ("NtClose", 0x00),
        ("ZwClose", 0x00),
        ("NtAllocateVirtualMemory", 0x20),
        ("ZwAllocateVirtualMemory", 0x20),
        ("NtOpenProcess", 0x40),
        ("ZwOpenProcess", 0x40),
        ("NtProtectVirtualMemory", 0x60),
        ("NtCurrentTeb", 0x80),
        ("RtlGetVersion", 0xa0),
    ] {
        builder.export(name, text, offset);
    }
    builder.build()
}

fn generate(bytes: &[u8], source: Option<&str>) -> Result<Module, GenerateError> {
    let snapshot = AnalysisSnapshot::from_bytes(bytes.to_vec());
    corpus::generate(&snapshot, source, Cancellation::NEVER)
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The fixture table, its stub RVAs, the non-stubs, and the provenance hash.
fn assert_fixture_table(module: &Module, bytes: &[u8]) {
    let table: Vec<(u32, Vec<&str>)> = module
        .syscalls
        .iter()
        .map(|syscall| {
            (
                syscall.number,
                syscall.names.iter().map(String::as_str).collect(),
            )
        })
        .collect();
    let expected: Vec<(u32, Vec<&str>)> = FIXTURE_SYSCALLS
        .iter()
        .map(|(number, names)| (*number, names.to_vec()))
        .collect();
    assert_eq!(table, expected, "{module:#?}");
    for syscall in &module.syscalls {
        let rva = module.export_by_name(&syscall.names[0]).unwrap().rva;
        assert_eq!(syscall.rvas, [rva], "{syscall:?}");
    }
    for name in NOT_STUBS {
        assert!(module.export_by_name(name).is_some(), "{name} is exported");
        assert_eq!(module.syscall_number(name), None, "{name}");
    }
    assert_eq!(module.machine, 0x8664);
    assert_eq!(module.truncation, None);
    assert_eq!(module.provenance.sha256, sha256(bytes));
    assert_eq!(module.provenance.file_size, bytes.len() as u64);
    assert_eq!(module.provenance.generator, GENERATOR);
}

#[test]
fn synthetic_ntdll_yields_the_fixture_syscall_table() {
    let built = synthetic_ntdll(&mut PeBuilder::pe32_plus());
    let module = generate(&built.bytes, Some("ntdll.dll")).unwrap();
    assert_eq!(module.name, "ntdll.dll");
    assert_fixture_table(&module, &built.bytes);
    // Every export entry, in ordinal order, with its builder RVA.
    let exports: Vec<(u32, Vec<&str>, u32)> = module
        .exports
        .iter()
        .map(|export| {
            assert_eq!(export.kind, ExportKind::Code);
            assert_eq!(export.forwarder, None);
            (
                export.ordinal,
                export.names.iter().map(String::as_str).collect(),
                export.rva,
            )
        })
        .collect();
    let placed: Vec<(u32, Vec<&str>, u32)> = built
        .layout
        .exports
        .iter()
        .map(|export| {
            (
                export.ordinal,
                vec![export.name.as_str()],
                export.target_rva,
            )
        })
        .collect();
    assert_eq!(exports, placed);
}

#[test]
fn syscall_lookups_by_name_and_number() {
    let built = synthetic_ntdll(&mut PeBuilder::pe32_plus());
    let module = generate(&built.bytes, None).unwrap();
    assert_eq!(module.syscall_number("ZwOpenProcess"), Some(0x0123));
    assert_eq!(module.syscall_number("NtOpenProcess"), Some(0x0123));
    assert_eq!(module.syscall_number("NtMissing"), None);
    let close = module.syscall(0x0101).unwrap();
    assert_eq!(close.names, ["NtClose", "ZwClose"]);
    assert_eq!(module.syscall(0x0102), None);
    assert_eq!(
        module.syscall(0x0001_2345).unwrap().names,
        ["NtProtectVirtualMemory"]
    );
    assert_eq!(
        module.export_by_ordinal(7).unwrap().names,
        ["NtProtectVirtualMemory"]
    );
    assert_eq!(module.export_by_ordinal(10), None);
    assert_eq!(module.export_by_ordinal(0), None);
}

#[test]
fn a_prefix_without_its_immediate_or_on_x86_is_not_a_syscall() {
    // The stub prefix with only three bytes of the number before the section
    // ends: no number is read past the raw data.
    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &[0x4c, 0x8b, 0xd1, 0xb8, 0x01, 0x02, 0x03], CODE);
    builder.dll().export("NtShort", text, 0);
    let module = generate(&builder.build().bytes, Some("short.dll")).unwrap();
    assert_eq!(module.exports.len(), 1);
    assert!(module.syscalls.is_empty(), "{module:#?}");

    // The same stubs in a PE32 (x86) image are not read.
    let built = synthetic_ntdll(PeBuilder::pe32().machine(0x014c));
    let module = generate(&built.bytes, None).unwrap();
    assert_eq!(module.machine, 0x014c);
    assert_eq!(module.exports.len(), 9);
    assert!(module.syscalls.is_empty(), "{module:#?}");
}

fn many_exports(count: usize) -> BuiltPe {
    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &stub(1), CODE);
    builder.dll().library_name("many.dll");
    for index in 0..count {
        builder.export(&format!("Fn{index:05}"), text, 0);
    }
    builder.build()
}

#[test]
fn truncation_is_flagged_only_past_the_export_cap() {
    assert_eq!(EXPORT_CAP, 4096);
    let at_cap = generate(&many_exports(EXPORT_CAP).bytes, None).unwrap();
    assert_eq!(at_cap.truncation, None);
    assert_eq!(at_cap.exports.len(), EXPORT_CAP);
    assert_eq!(at_cap.exports.last().unwrap().ordinal, 4096);

    let over = generate(&many_exports(EXPORT_CAP + 1).bytes, None).unwrap();
    let truncation = over.truncation.expect("one entry over the cap");
    assert_eq!(
        (
            truncation.cap,
            truncation.declared_addresses,
            truncation.declared_names
        ),
        (4096, 4097, 4097)
    );
    assert_eq!(over.exports.len(), EXPORT_CAP);
    assert_eq!(over.exports.last().unwrap().ordinal, 4096);
    assert!(
        over.warnings.iter().any(|warning| warning.contains("4096")),
        "{:?}",
        over.warnings
    );
    // The flag survives a round trip.
    let corpus = Corpus::new(vec![over.clone()]).unwrap();
    let loaded = Corpus::from_json(corpus.to_json().unwrap().as_bytes()).unwrap();
    assert_eq!(loaded.modules[0].truncation, Some(truncation));

    // A name count alone over the cap also truncates.
    let mut built = synthetic_ntdll(&mut PeBuilder::pe32_plus());
    let directory = built.layout.directories[DIR_EXPORT].unwrap().file_offset;
    built.bytes[directory + 24..directory + 28].copy_from_slice(&5000u32.to_le_bytes());
    let module = generate(&built.bytes, None).unwrap();
    let truncation = module.truncation.expect("declared names over the cap");
    assert_eq!(
        (truncation.declared_addresses, truncation.declared_names),
        (9, 5000)
    );
}

/// A hand-written export directory at `base` (0x140 bytes): ordinal base 5,
/// a code export `NtClose`, a forwarder `HeapAlloc`, an unused slot, and an
/// ordinal-only code export.
fn export_directory(base: u32, code: u32) -> Vec<u8> {
    let mut data = vec![0u8; 0x140];
    let mut put = |offset: usize, value: u32| {
        data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    };
    put(12, base + 0x100); // Name
    put(16, 5); // Base
    put(20, 4); // NumberOfFunctions
    put(24, 2); // NumberOfNames
    put(28, base + 0x40); // AddressOfFunctions
    put(32, base + 0x60); // AddressOfNames
    put(36, base + 0x70); // AddressOfNameOrdinals
    for (index, target) in [code, base + 0x120, 0, code + 0x20].into_iter().enumerate() {
        put(0x40 + index * 4, target);
    }
    put(0x60, base + 0x80);
    put(0x64, base + 0x90);
    data[0x70..0x74].copy_from_slice(&[1, 0, 0, 0]); // HeapAlloc -> 1, NtClose -> 0
    for (offset, text) in [
        (0x80, "HeapAlloc"),
        (0x90, "NtClose"),
        (0x100, "fwd.dll"),
        (0x120, "NTDLL.RtlAllocateHeap"),
    ] {
        data[offset..offset + text.len()].copy_from_slice(text.as_bytes());
    }
    data
}

#[test]
fn forwarders_ordinal_only_exports_and_the_ordinal_base_are_kept() {
    let mut builder = PeBuilder::pe32_plus();
    let mut code = vec![0xcc; 0x40];
    code[..24].copy_from_slice(&stub(0x33));
    code[0x20] = 0xc3;
    let text = builder.section(".text", &code, CODE);
    let table = builder.section(".exp", &[0; 0x140], RDATA);
    builder.dll();
    let code_rva = builder.section_rva(text);
    let base = builder.section_rva(table);
    let mut built = builder.build();
    built.patch(base, &export_directory(base, code_rva));
    let directory = built.layout.data_directories + DIR_EXPORT * 8;
    built.bytes[directory..directory + 4].copy_from_slice(&base.to_le_bytes());
    built.bytes[directory + 4..directory + 8].copy_from_slice(&0x140u32.to_le_bytes());

    let module = generate(&built.bytes, Some("ignored.dll")).unwrap();
    assert_eq!(module.name, "fwd.dll", "the export directory name wins");
    assert_eq!(
        module.provenance.source_name.as_deref(),
        Some("ignored.dll")
    );
    assert_eq!(
        module.exports,
        [
            Export {
                ordinal: 5,
                names: vec!["NtClose".into()],
                rva: code_rva,
                kind: ExportKind::Code,
                forwarder: None,
            },
            Export {
                ordinal: 6,
                names: vec!["HeapAlloc".into()],
                rva: base + 0x120,
                kind: ExportKind::Forwarder,
                forwarder: Some("NTDLL.RtlAllocateHeap".into()),
            },
            Export {
                ordinal: 8,
                names: Vec::new(),
                rva: code_rva + 0x20,
                kind: ExportKind::Code,
                forwarder: None,
            },
        ]
    );
    assert_eq!(
        module.syscalls,
        [Syscall {
            number: 0x33,
            names: vec!["NtClose".into()],
            rvas: vec![code_rva],
        }]
    );
    assert!(module.export_by_ordinal(8).unwrap().names.is_empty());
    assert_eq!(module.export_by_ordinal(7), None);
}

/// One `VS_VERSIONINFO`-style block: header, NUL-terminated UTF-16 key,
/// padding, value, then 4-byte-aligned children.
fn version_block(key: &str, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut block = vec![0u8; 6];
    for unit in key.encode_utf16().chain([0]) {
        block.extend(unit.to_le_bytes());
    }
    while !block.len().is_multiple_of(4) {
        block.push(0);
    }
    block.extend(value);
    for child in children {
        while !block.len().is_multiple_of(4) {
            block.push(0);
        }
        block.extend(child);
    }
    let length = u16::try_from(block.len()).unwrap();
    let value_length = if text { value.len() / 2 } else { value.len() };
    block[..2].copy_from_slice(&length.to_le_bytes());
    block[2..4].copy_from_slice(&u16::try_from(value_length).unwrap().to_le_bytes());
    block[4..6].copy_from_slice(&u16::from(text).to_le_bytes());
    block
}

fn utf16z(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// A version resource stating file version 10.0.19041.1.
fn version_resource() -> Vec<u8> {
    let mut fixed = Vec::new();
    for value in [
        0xfeef_04bd_u32,
        0x0001_0000,
        10 << 16,
        (19041 << 16) | 1,
        10 << 16,
        (19041 << 16) | 1,
        0x3f,
        0,
        0x0004_0004,
        2,
        0,
        0,
        0,
    ] {
        fixed.extend(value.to_le_bytes());
    }
    let entry = version_block(
        "FileVersion",
        true,
        &utf16z("10.0.19041.1 (fixture.201231-0000)"),
        &[],
    );
    let table = version_block("040904B0", true, &[], &[entry]);
    let strings = version_block("StringFileInfo", true, &[], &[table]);
    version_block("VS_VERSION_INFO", false, &fixed, &[strings])
}

#[test]
fn version_resource_and_source_name_reach_the_provenance() {
    let mut builder = PeBuilder::pe32_plus();
    builder.rcdata(1, &version_resource());
    let mut built = synthetic_ntdll(&mut builder);
    // Retype the builder's RT_RCDATA resource as RT_VERSION (16).
    let resources = built.layout.directories[DIR_RESOURCE].unwrap().file_offset;
    assert_eq!(built.bytes[resources + 16], 10);
    built.bytes[resources + 16] = 16;

    let module = generate(&built.bytes, Some(r"C:\Analyst\builds\19041\ntdll.dll")).unwrap();
    assert_eq!(
        module.provenance.file_version.as_deref(),
        Some("10.0.19041.1")
    );
    assert_eq!(
        module.provenance.file_version_text.as_deref(),
        Some("10.0.19041.1 (fixture.201231-0000)")
    );
    assert_eq!(module.provenance.source_name.as_deref(), Some("ntdll.dll"));
    assert_fixture_table(&module, &built.bytes);

    // Without the resource, no version is invented.
    let plain = generate(&synthetic_ntdll(&mut PeBuilder::pe32_plus()).bytes, None).unwrap();
    assert_eq!(plain.provenance.file_version, None);
    assert_eq!(plain.provenance.file_version_text, None);
    assert_eq!(plain.provenance.source_name, None);
}

#[test]
fn inputs_without_exports_or_a_pe_header_are_errors() {
    assert!(matches!(
        generate(b"not a portable executable", None),
        Err(GenerateError::NotPe(_))
    ));
    assert!(matches!(generate(&[], None), Err(GenerateError::NotPe(_))));
    let mut builder = PeBuilder::pe32_plus();
    builder.section(".text", &[0xc3], CODE);
    assert!(matches!(
        generate(&builder.dll().build().bytes, Some("plain.dll")),
        Err(GenerateError::NoExports)
    ));
}

#[test]
fn malformed_images_never_panic() {
    let built = synthetic_ntdll(&mut PeBuilder::pe32_plus());
    let edata = built.layout.directories[DIR_EXPORT].unwrap();
    // Every prefix of the file.
    for cut in (0..built.bytes.len()).step_by(7) {
        let _ = generate(&built.bytes[..cut], None);
    }
    // Every byte of the export directory and its tables, set to 0xff and 0x00.
    let start = edata.file_offset;
    let end = built
        .layout
        .sections
        .iter()
        .find(|section| section.name == ".edata")
        .map(|section| (section.raw_ptr + section.raw_size) as usize)
        .unwrap();
    for offset in start..end {
        for value in [0xff, 0x00] {
            let mut bytes = built.bytes.clone();
            bytes[offset] = value;
            if let Ok(module) = generate(&bytes, None) {
                // Whatever survives still satisfies the loader's rules.
                Corpus::new(vec![module]).unwrap();
            }
        }
    }
}

fn fixture_corpus() -> Corpus {
    let built = synthetic_ntdll(&mut PeBuilder::pe32_plus());
    Corpus::new(vec![generate(&built.bytes, Some("ntdll.dll")).unwrap()]).unwrap()
}

#[test]
fn corpus_round_trips_through_a_file() {
    let corpus = fixture_corpus();
    let json = corpus.to_json().unwrap();
    let path = std::env::temp_dir().join(format!(
        "aletheia-api-corpus-{}-{:x}.json",
        std::process::id(),
        Sha256::digest(json.as_bytes())[0]
    ));
    std::fs::write(&path, &json).unwrap();
    let loaded = Corpus::load(&path);
    std::fs::remove_file(&path).unwrap();
    let loaded = loaded.unwrap();
    assert_eq!(loaded, corpus);
    assert_eq!(loaded.schema_version, SCHEMA_VERSION);

    // Lookups by module name ignore case and the extension.
    assert_eq!(loaded.modules_named("NTDLL").count(), 1);
    assert_eq!(loaded.modules_named("ntdll.DLL").count(), 1);
    assert_eq!(loaded.modules_named("kernel32").count(), 0);
    let sha = loaded.modules[0].provenance.sha256.to_ascii_uppercase();
    assert!(loaded.module_by_sha256(&sha).is_some());

    // The names feed the hash index.
    let pairs: Vec<(&str, &str)> = loaded.exports().collect();
    assert_eq!(pairs.len(), 9);
    assert!(pairs.contains(&("ntdll.dll", "ZwAllocateVirtualMemory")));
    let names = NameSet::new(loaded.exports(), []).unwrap();
    assert_eq!(names.skipped(), 0);
    assert!(
        names
            .functions()
            .any(|name| name == "NtProtectVirtualMemory")
    );
}

#[test]
fn hand_written_corpus_maps_ws2_32_ordinal_23_to_socket() {
    let json = json!({
        "schema_version": 1,
        "modules": [{
            "name": "WS2_32.dll",
            "provenance": {
                "sha256": "0".repeat(64),
                "file_size": 0,
                "generator": "hand-written",
            },
            "machine": 0x8664,
            "exports": [
                { "ordinal": 3, "names": ["closesocket"], "rva": 0x1000, "kind": "code" },
                { "ordinal": 23, "names": ["socket"], "rva": 0x2000, "kind": "code" },
            ],
        }],
    });
    let corpus = Corpus::from_json(json.to_string().as_bytes()).unwrap();
    let module = corpus.modules_named("ws2_32.dll").next().unwrap();
    assert_eq!(module.export_by_ordinal(23).unwrap().names, ["socket"]);
    assert_eq!(module.export_by_ordinal(22), None);
    assert!(module.syscalls.is_empty());
}

fn fixture_value() -> Value {
    serde_json::from_str(&fixture_corpus().to_json().unwrap()).unwrap()
}

fn load_value(value: &Value) -> Result<Corpus, CorpusError> {
    Corpus::from_json(value.to_string().as_bytes())
}

#[test]
fn hostile_corpus_files_are_rejected() {
    type Mutation = fn(&mut Value);
    let invalid: [(&str, Mutation); 14] = [
        ("257-byte name", |v| {
            v["modules"][0]["exports"][0]["names"][0] = json!("A".repeat(257));
        }),
        ("control character in a name", |v| {
            v["modules"][0]["exports"][0]["names"][0] = json!("Nt\u{7}Close");
        }),
        ("empty name", |v| {
            v["modules"][0]["exports"][0]["names"][0] = json!("");
        }),
        ("short hash", |v| {
            v["modules"][0]["provenance"]["sha256"] = json!("abc");
        }),
        ("uppercase hash", |v| {
            v["modules"][0]["provenance"]["sha256"] = json!("A".repeat(64));
        }),
        ("path as source name", |v| {
            v["modules"][0]["provenance"]["source_name"] = json!(r"C:\Windows\System32\ntdll.dll");
        }),
        ("path as module name", |v| {
            v["modules"][0]["name"] = json!("dir/ntdll.dll");
        }),
        ("descending ordinals", |v| {
            v["modules"][0]["exports"].as_array_mut().unwrap().reverse();
        }),
        ("repeated ordinal", |v| {
            let exports = v["modules"][0]["exports"].as_array_mut().unwrap();
            let first = exports[0].clone();
            exports.insert(0, first);
        }),
        ("syscall naming no export", |v| {
            v["modules"][0]["syscalls"][0]["names"] = json!(["NtMissing"]);
        }),
        ("repeated syscall number", |v| {
            let syscalls = v["modules"][0]["syscalls"].as_array_mut().unwrap();
            let first = syscalls[0].clone();
            syscalls.push(first);
        }),
        ("unsorted syscall names", |v| {
            v["modules"][0]["syscalls"][0]["names"] = json!(["ZwClose", "NtClose"]);
        }),
        ("forwarder string on a code export", |v| {
            v["modules"][0]["exports"][0]["forwarder"] = json!("NTDLL.NtClose");
        }),
        ("export entries over the cap", |v| {
            let exports: Vec<Value> = (1..=EXPORT_CAP as u32 + 1)
                .map(|ordinal| json!({ "ordinal": ordinal, "rva": 0x1000, "kind": "code" }))
                .collect();
            v["modules"][0]["exports"] = json!(exports);
            v["modules"][0]["syscalls"] = json!([]);
        }),
    ];
    for (label, mutate) in invalid {
        let mut value = fixture_value();
        mutate(&mut value);
        let result = load_value(&value);
        assert!(
            matches!(result, Err(CorpusError::Invalid(_))),
            "{label}: {result:?}"
        );
    }

    let json_errors: [(&str, Mutation); 3] = [
        ("missing provenance", |v| {
            v["modules"][0]
                .as_object_mut()
                .unwrap()
                .remove("provenance");
        }),
        ("negative machine", |v| {
            v["modules"][0]["machine"] = json!(-1)
        }),
        ("unknown export kind", |v| {
            v["modules"][0]["exports"][0]["kind"] = json!("thunk");
        }),
    ];
    for (label, mutate) in json_errors {
        let mut value = fixture_value();
        mutate(&mut value);
        let result = load_value(&value);
        assert!(
            matches!(result, Err(CorpusError::Json(_))),
            "{label}: {result:?}"
        );
    }

    let mut value = fixture_value();
    value["schema_version"] = json!(2);
    assert!(matches!(
        load_value(&value),
        Err(CorpusError::UnsupportedVersion(2))
    ));

    // Fields a later schema adds are ignored.
    let mut value = fixture_value();
    value["modules"][0]["future_field"] = json!({ "any": [1, 2, 3] });
    value["modules"][0]["exports"][0]["future_field"] = json!(true);
    assert_eq!(load_value(&value).unwrap(), fixture_corpus());
}

#[test]
fn oversized_nested_and_broken_files_are_rejected_without_panicking() {
    let oversized = vec![b' '; MAX_CORPUS_BYTES as usize + 1];
    assert!(matches!(
        Corpus::from_json(&oversized),
        Err(CorpusError::TooLarge { .. })
    ));
    let nested = format!(
        "{{\"schema_version\":1,\"modules\":{}{}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert!(matches!(
        Corpus::from_json(nested.as_bytes()),
        Err(CorpusError::Json(_))
    ));
    let json = fixture_corpus().to_json().unwrap();
    for cut in (0..json.len()).step_by(13) {
        assert!(
            Corpus::from_json(&json.as_bytes()[..cut]).is_err(),
            "cut {cut}"
        );
    }
    assert!(Corpus::from_json(b"\xff\xfe{}").is_err());
    assert!(matches!(
        Corpus::load(std::path::Path::new("missing-corpus-file.json")),
        Err(CorpusError::Io(_))
    ));
}

#[test]
fn a_corpus_holds_at_most_65536_names() {
    let mut module = generate(&many_exports(EXPORT_CAP).bytes, None).unwrap();
    module.syscalls.clear();
    // 16 modules of 4,096 names is exactly the limit; one more name is over.
    let mut modules = vec![module.clone(); 16];
    Corpus::new(modules.clone()).unwrap();
    module.exports.truncate(1);
    modules.push(module);
    assert!(matches!(Corpus::new(modules), Err(CorpusError::Invalid(_))));
}

#[cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))]
#[test]
#[ignore = "requires MSVC x64 (ml64.exe and link.exe)"]
fn masm_synthetic_ntdll_generates_the_fixture_table() {
    use std::{fs, path::Path};

    const EXPORTS: [&str; 9] = [
        "NtClose",
        "ZwClose=NtClose",
        "NtAllocateVirtualMemory",
        "ZwAllocateVirtualMemory=NtAllocateVirtualMemory",
        "NtOpenProcess",
        "ZwOpenProcess=NtOpenProcess",
        "NtProtectVirtualMemory",
        "NtCurrentTeb",
        "RtlGetVersion",
    ];
    let Some(cl) = support_corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/api_syscall_ntdll.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = support_corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &source, &scratch, &EXPORTS),
    ) else {
        return;
    };
    let bytes = fs::read(dll).unwrap();
    let module = generate(&bytes, Some("api_syscall_ntdll.dll")).unwrap();
    assert_eq!(module.name, "api_syscall_ntdll.dll");
    assert_eq!(module.exports.len(), 9);
    assert_fixture_table(&module, &bytes);
    // The table loads back from JSON unchanged.
    let corpus = Corpus::new(vec![module]).unwrap();
    assert_eq!(
        Corpus::from_json(corpus.to_json().unwrap().as_bytes()).unwrap(),
        corpus
    );
}
