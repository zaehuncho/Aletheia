use super::*;
use crate::analysis::AnalysisSnapshot;
use crate::test_mutations as mutations;
use std::cell::Cell;

const OPTIONAL: usize = 0x98;
const RAW_DATA: usize = 0x600;
const IMAGE_END: usize = 0x1000;
const GO_BUILD_HEADER: usize = RAW_DATA + 0x500;
const GO_INLINE_VERSION: &[u8] = b"go1.27.4";
const GO_INLINE_RECORDS: &[u8] = b"path\texample.test/fixture/cmd\nmod\texample.test/fixture\t(devel)\ndep\texample.test/dep\tv1.2.3\n=>\texample.test/fork\tv1.4.0\th1:sum\nbuild\t\"quoted key\"=\"a\\n\\u03bb\\x21\"\nbuild\tGOOS=windows\n";

fn put<const N: usize>(bytes: &mut [u8], offset: usize, value: [u8; N]) {
    bytes[offset..offset + N].copy_from_slice(&value);
}

fn word(bytes: &mut [u8], offset: usize, value: u16) {
    put(bytes, offset, value.to_le_bytes());
}
fn dword(bytes: &mut [u8], offset: usize, value: u32) {
    put(bytes, offset, value.to_le_bytes());
}
fn pointer(bytes: &mut [u8], offset: usize, value: u64, wide: bool) {
    if wide {
        put(bytes, offset, value.to_le_bytes());
    } else {
        dword(bytes, offset, value as u32);
    }
}
fn directory(bytes: &mut [u8], index: usize, address: u32, size: u32, wide: bool) {
    let offset = OPTIONAL + if wide { 112 } else { 96 } + 8 * index;
    dword(bytes, offset, address);
    dword(bytes, offset + 4, size);
}

fn sample(wide: bool) -> Vec<u8> {
    let mut bytes = vec![0; IMAGE_END + 24];
    let base = if wide { 0x1_4000_0000 } else { 0x40_0000 };
    let width = if wide { 8 } else { 4 };
    let optional_size: u16 = if wide { 240 } else { 224 };
    put(&mut bytes, 0, *b"MZ");
    dword(&mut bytes, 0x3c, 0x80);
    put(&mut bytes, 0x80, *b"PE\0\0");
    word(&mut bytes, 0x84, if wide { 0x8664 } else { 0x14c });
    word(&mut bytes, 0x86, 2);
    word(&mut bytes, 0x94, optional_size);
    word(&mut bytes, 0x96, 0x2002);
    word(&mut bytes, OPTIONAL, if wide { 0x20b } else { 0x10b });
    pointer(
        &mut bytes,
        OPTIONAL + if wide { 24 } else { 28 },
        base,
        wide,
    );
    dword(&mut bytes, OPTIONAL + 32, 0x1000);
    dword(&mut bytes, OPTIONAL + 36, 0x200);
    dword(&mut bytes, OPTIONAL + 56, 0x3000);
    dword(&mut bytes, OPTIONAL + 60, 0x400);
    dword(&mut bytes, OPTIONAL + if wide { 108 } else { 92 }, 16);
    let text = OPTIONAL + usize::from(optional_size);
    put(&mut bytes, text, *b".text\0\0\0");
    dword(&mut bytes, text + 8, 0x200);
    dword(&mut bytes, text + 12, 0x1000);
    dword(&mut bytes, text + 16, 0x200);
    dword(&mut bytes, text + 20, 0x400);
    dword(&mut bytes, text + 36, 0x6000_0020);
    let data = text + 40;
    put(&mut bytes, data, *b".rdata\0\0");
    dword(&mut bytes, data + 8, 0xc00);
    dword(&mut bytes, data + 12, 0x2000);
    dword(&mut bytes, data + 16, 0xa00);
    dword(&mut bytes, data + 20, RAW_DATA as u32);
    dword(&mut bytes, data + 36, 0x4000_0040);
    bytes[0x410] = 0xc3;
    directory(&mut bytes, 0, 0x2000, 0xa0, wide);
    directory(&mut bytes, 4, (IMAGE_END + 8) as u32, 16, wide);
    dword(&mut bytes, IMAGE_END + 8, 16);
    word(&mut bytes, IMAGE_END + 12, 0x0200);
    word(&mut bytes, IMAGE_END + 14, 1);
    directory(&mut bytes, 5, 0x2440, 16, wide);
    directory(&mut bytes, 6, 0x2180, 28, wide);
    directory(&mut bytes, 9, 0x2100, (width * 4 + 8) as u32, wide);
    directory(&mut bytes, 10, 0x2220, if wide { 148 } else { 92 }, wide);
    directory(&mut bytes, 13, 0x2300, 64, wide);
    let data = &mut bytes[RAW_DATA..IMAGE_END];

    dword(data, 12, 0x2050);
    dword(data, 16, 7);
    dword(data, 20, 3);
    dword(data, 24, 2);
    dword(data, 28, 0x2030);
    dword(data, 32, 0x2040);
    dword(data, 36, 0x2048);
    dword(data, 0x30, 0x1010);
    dword(data, 0x34, 0x2080);
    dword(data, 0x38, 0x2500);
    dword(data, 0x40, 0x2060);
    dword(data, 0x44, 0x2070);
    put(data, 0x50, *b"fixture.dll\0");
    put(data, 0x60, *b"Entry\0");
    put(data, 0x70, *b"EntryAlias\0");
    put(data, 0x80, *b"OTHER.Sample\0");

    for (index, value) in [0x2160, 0x2164, 0x2a40, 0x2140].into_iter().enumerate() {
        pointer(data, 0x100 + index * width, base + value, wide);
    }
    dword(data, 0x100 + 4 * width, 12);
    pointer(data, 0x140, base + 0x1010, wide);
    put(data, 0x160, *b"Data");

    let record = b"RSDS\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x01\0\0\0Z:\\fixture.pdb\0";
    dword(data, 0x180 + 12, 2);
    dword(data, 0x180 + 16, record.len() as u32);
    dword(data, 0x180 + 20, 0x21c0);
    dword(data, 0x180 + 24, (RAW_DATA + 0x1c0) as u32);
    data[0x1c0..0x1c0 + record.len()].copy_from_slice(record);

    dword(data, 0x220, if wide { 148 } else { 92 });
    word(data, 0x228, 3);
    pointer(
        data,
        0x220 + if wide { 88 } else { 60 },
        base + 0x2500,
        wide,
    );
    let guard = 0x220 + if wide { 128 } else { 80 };
    pointer(data, guard, base + 0x22d0, wide);
    pointer(data, guard + width, 1, wide);
    dword(data, guard + 2 * width, 0x400);
    dword(data, 0x2d0, 0x1010);

    let delay = |rva| {
        if wide {
            rva as u32
        } else {
            (base + rva) as u32
        }
    };
    dword(data, 0x300, u32::from(wide));
    dword(data, 0x304, delay(0x2360));
    dword(data, 0x30c, delay(0x23c0));
    dword(data, 0x310, delay(0x2390));
    put(data, 0x360, *b"delay.dll\0");
    pointer(data, 0x390, u64::from(delay(0x2370)), wide);
    pointer(data, 0x390 + width, (1u64 << (width * 8 - 1)) | 9, wide);
    word(data, 0x370, 5);
    put(data, 0x372, *b"Lookup\0");

    dword(data, 0x440, 0x1000);
    dword(data, 0x444, 16);
    word(data, 0x448, if wide { 0xa018 } else { 0x3018 });
    word(data, 0x44c, 0x401e);
    word(data, 0x44e, 0x8bcd);
    bytes
}

fn inspect_sample(bytes: Vec<u8>) -> Report {
    let snapshot = AnalysisSnapshot::from_bytes(bytes);
    assert!(snapshot.pe.ok, "{:?}", snapshot.pe.error);
    snapshot.pe_metadata(Cancellation::NEVER).unwrap()
}

#[test]
fn load_config_reports_guard_pointer_slots_on_pe32_and_pe32_plus() {
    for wide in [false, true] {
        let mut bytes = sample(wide);
        let base = if wide { 0x1_4000_0000 } else { 0x40_0000 };
        let offset = RAW_DATA + 0x220;
        let (check, dispatch, width) = if wide {
            (0x70, 0x78, 8)
        } else {
            (0x48, 0x4c, 4)
        };
        pointer(&mut bytes, offset + check, base + 0x2520, wide);
        pointer(&mut bytes, offset + dispatch, base + 0x2a80, wide);

        let report = inspect_sample(bytes.clone());
        let config = report.load_config.unwrap();
        let check_slot = config.guard_check_function_pointer.unwrap();
        assert_eq!(check_slot.slot_rva, 0x2520);
        assert_eq!(
            check_slot.span,
            Some(Span {
                rva: Some(0x2520),
                file_offset: RAW_DATA + 0x520,
                size: width
            })
        );
        let dispatch_slot = config.guard_dispatch_function_pointer.unwrap();
        assert_eq!(dispatch_slot.slot_rva, 0x2a80);
        assert_eq!(dispatch_slot.span, None);

        let mut short = bytes.clone();
        dword(&mut short, offset, check as u32);
        let report = inspect_sample(short);
        let config = report.load_config.unwrap();
        assert!(config.guard_check_function_pointer.is_none());
        assert!(config.guard_dispatch_function_pointer.is_none());
        assert!(
            !report
                .warnings
                .iter()
                .any(|warning| warning.contains("Guard CF"))
        );
        let serialized = serde_json::to_value(&config).unwrap();
        assert!(serialized.get("guard_check_function_pointer").is_none());
        assert!(serialized.get("guard_dispatch_function_pointer").is_none());
        let decoded: LoadConfig = serde_json::from_value(serialized).unwrap();
        assert_eq!(decoded, config);

        pointer(&mut bytes, offset + dispatch, base + 0x4000, wide);
        let report = inspect_sample(bytes);
        assert!(
            report
                .load_config
                .unwrap()
                .guard_dispatch_function_pointer
                .is_none()
        );
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("Guard CF dispatch pointer slot is outside"))
        );
    }
}

fn go_build_sample(wide: bool) -> Vec<u8> {
    let mut bytes = sample(wide);
    let data_header = OPTIONAL + if wide { 240 } else { 224 } + 40;
    dword(&mut bytes, data_header + 36, 0xc060_0040);
    put(&mut bytes, GO_BUILD_HEADER, *b"\xff Go buildinf:");
    bytes[GO_BUILD_HEADER + 14] = if wide { 8 } else { 4 };
    bytes
}

fn go_inline_build_sample() -> Vec<u8> {
    let mut bytes = go_build_sample(true);
    bytes[GO_BUILD_HEADER + 15] = 2;
    let version = GO_INLINE_VERSION;
    let records = GO_INLINE_RECORDS;
    let framed_size = records.len() + 32;
    assert!((128..16384).contains(&framed_size));
    let start = GO_BUILD_HEADER + 32;
    bytes[start] = version.len() as u8;
    let prefix = start + 1 + version.len();
    bytes[start + 1..prefix].copy_from_slice(version);
    bytes[prefix] = (framed_size & 0x7f) as u8 | 0x80;
    bytes[prefix + 1] = (framed_size >> 7) as u8;
    put(
        &mut bytes,
        prefix + 2,
        *b"\x30\x77\xaf\x0c\x92\x74\x08\x02\x41\xe1\xc1\x07\xe6\xd6\x18\xe6",
    );
    let body = prefix + 18;
    bytes[body..body + records.len()].copy_from_slice(records);
    put(
        &mut bytes,
        body + records.len(),
        *b"\xf9\x32\x43\x31\x86\x18\x20\x72\x00\x82\x42\x10\x41\x16\xd8\xf2",
    );
    bytes
}

#[test]
fn go_inline_build_info_links_version_and_records_to_original_bytes() {
    let mut bytes = go_inline_build_sample();
    let report = inspect_sample(bytes.clone());
    let info = report.go_build_info.unwrap();
    let raw = |span: Span| {
        assert_eq!(
            span.rva,
            Some((span.file_offset - RAW_DATA + 0x2000) as u32)
        );
        &bytes[span.file_offset..span.file_offset + span.size]
    };
    assert_eq!(info.encoding, GoBuildEncoding::Inline);
    assert_eq!(info.header.file_offset, GO_BUILD_HEADER);
    assert_eq!(raw(info.version.source), GO_INLINE_VERSION);
    let module = info.module_data.unwrap();
    assert_eq!(raw(module), GO_INLINE_RECORDS);
    let package = info.package.unwrap();
    assert_eq!(package.text, "example.test/fixture/cmd");
    assert_eq!(raw(package.source), b"path\texample.test/fixture/cmd");
    assert_eq!(
        info.main_module.unwrap().identity.path,
        "example.test/fixture"
    );
    assert_eq!(info.dependencies.len(), 1);
    assert_eq!(
        raw(info.dependencies[0].identity.source),
        b"dep\texample.test/dep\tv1.2.3"
    );
    let replacement = info.dependencies[0].replacement.as_ref().unwrap();
    assert_eq!(replacement.checksum.as_deref(), Some("h1:sum"));
    assert_eq!(
        raw(replacement.source),
        b"=>\texample.test/fork\tv1.4.0\th1:sum"
    );
    assert_eq!(info.settings[0].key, "quoted key");
    assert_eq!(info.settings[0].value, "a\nλ!");
    assert_eq!(
        raw(info.settings[0].source),
        b"build\t\"quoted key\"=\"a\\n\\u03bb\\x21\""
    );
    assert_eq!(info.settings[1].value, "windows");
    assert_eq!(info.skipped_records, 0);

    bytes[module.file_offset + module.size] = 0;
    let report = inspect_sample(bytes);
    let info = report.go_build_info.unwrap();
    assert_eq!(info.version.text, "go1.27.4");
    assert_eq!(info.module_data, None);
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("invalid bounds or framing"))
    );
}

#[test]
fn go_pointer_build_info_handles_pe32_and_pe32_plus_without_guessing() {
    for wide in [false, true] {
        let mut bytes = go_build_sample(wide);
        let base = if wide { 0x1_4000_0000 } else { 0x40_0000 };
        let width = if wide { 8 } else { 4 };
        let descriptor = RAW_DATA + 0x600;
        let version = RAW_DATA + 0x680;
        pointer(&mut bytes, GO_BUILD_HEADER + 16, base + 0x2600, wide);
        pointer(
            &mut bytes,
            GO_BUILD_HEADER + 16 + width,
            base + 0x2a20,
            wide,
        );
        pointer(&mut bytes, descriptor, base + 0x2680, wide);
        pointer(&mut bytes, descriptor + width, 9, wide);
        put(&mut bytes, version, *b"go1.16.15");
        let report = inspect_sample(bytes.clone());
        let info = report.go_build_info.unwrap();
        assert_eq!(info.encoding, GoBuildEncoding::Pointer);
        assert_eq!(info.version.text, "go1.16.15");
        assert_eq!(info.version.source.file_offset, version);
        assert_eq!(info.version.source.rva, Some(0x2680));
        assert_eq!(info.module_data, None);
        assert!(
            !report
                .warnings
                .iter()
                .any(|warning| warning.contains("Go version"))
        );

        bytes.copy_within(GO_BUILD_HEADER..GO_BUILD_HEADER + 32, GO_BUILD_HEADER + 64);
        let report = inspect_sample(bytes.clone());
        assert!(report.go_build_info.is_none());
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("identity is ambiguous"))
        );

        bytes[GO_BUILD_HEADER] = 0;
        pointer(&mut bytes, descriptor, base + 0x29fc, wide);
        assert!(inspect_sample(bytes).go_build_info.is_none());
    }
}

#[test]
fn go_inline_build_info_rejects_unaligned_and_overflowing_headers() {
    let mut bytes = go_build_sample(true);
    bytes[GO_BUILD_HEADER + 15] = 2;
    bytes[GO_BUILD_HEADER + 32..GO_BUILD_HEADER + 42].fill(0xff);
    let report = inspect_sample(bytes.clone());
    assert!(report.go_build_info.is_none());
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("invalid or unsupported fields"))
    );

    bytes[GO_BUILD_HEADER + 32] = 9;
    put(&mut bytes, GO_BUILD_HEADER + 33, *b"go1.27.40");
    bytes[GO_BUILD_HEADER + 42] = 0;
    bytes.copy_within(GO_BUILD_HEADER..GO_BUILD_HEADER + 43, GO_BUILD_HEADER + 1);
    bytes[GO_BUILD_HEADER] = 0;
    let report = inspect_sample(bytes);
    assert!(report.go_build_info.is_none());
    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.contains("Go build"))
    );
}

fn clr_sample() -> (Vec<u8>, usize) {
    clr_sample_with_imports(false)
}

#[test]
fn clr_header_reports_only_backed_vtable_and_export_address_ranges() {
    let (raw, _) = clr_sample();
    let before = serde_json::to_value(inspect_sample(raw.clone())).unwrap();
    assert!(before["clr"]["header"].get("vtable_fixups").is_none());
    assert!(
        before["clr"]["header"]
            .get("export_address_table_jumps")
            .is_none()
    );

    let cli = RAW_DATA + 0x500;
    let mut patched = raw;
    dword(&mut patched, cli + 48, 0x2460);
    dword(&mut patched, cli + 52, 8);
    dword(&mut patched, cli + 56, 0x2470);
    dword(&mut patched, cli + 60, 12);
    let mut after = serde_json::to_value(inspect_sample(patched.clone())).unwrap();
    let header = after["clr"]["header"].as_object_mut().unwrap();
    assert_eq!(
        header.remove("vtable_fixups").unwrap(),
        serde_json::json!({
            "rva": 0x2460, "file_offset": RAW_DATA + 0x460, "size": 8,
        })
    );
    assert_eq!(
        header.remove("export_address_table_jumps").unwrap(),
        serde_json::json!({
            "rva": 0x2470, "file_offset": RAW_DATA + 0x470, "size": 12,
        })
    );
    assert_eq!(after, before);

    dword(&mut patched, cli + 48, u32::MAX);
    let invalid = inspect_sample(patched);
    assert!(invalid.clr.as_ref().unwrap().header.vtable_fixups.is_none());
    assert!(
        invalid
            .warnings
            .iter()
            .any(|warning| warning.contains("CLR vtable fixups"))
    );
}

#[path = "../../../../test-support/dotnet.rs"]
mod dotnet;

#[test]
fn clr_metadata_signatures_match_the_pinned_dotnet_oracle() {
    use crate::managed::signature::{
        CallingConvention, MethodSig, decode_field, decode_locals, decode_method, print_csharp,
        print_ilasm,
    };
    use std::{
        fs,
        path::Path,
        time::{SystemTime, UNIX_EPOCH},
    };

    #[derive(serde::Deserialize)]
    struct Oracle {
        signatures: Vec<OracleRow>,
    }

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct OracleRow {
        kind: String,
        token: u32,
        types: Vec<String>,
        header: Option<u8>,
        generic_arity: Option<u32>,
        fixed_parameters: Option<usize>,
    }

    fn header(method: &MethodSig) -> u8 {
        let convention = match method.convention {
            CallingConvention::Default => 0,
            CallingConvention::Cdecl => 1,
            CallingConvention::Stdcall => 2,
            CallingConvention::Thiscall => 3,
            CallingConvention::Fastcall => 4,
            CallingConvention::Vararg => 5,
            CallingConvention::Unmanaged => 9,
            CallingConvention::NativeVararg => 11,
        };
        convention
            | (u8::from(method.generic_arity != 0) << 4)
            | (u8::from(method.has_this) << 5)
            | (u8::from(method.explicit_this) << 6)
    }

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let fixture = root.join("test-corpus/managed/cs_metadata");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let scratch = std::env::temp_dir().join(format!("aletheia-clr-{}-{stamp}", std::process::id()));
    let pin = fixture.join("global.json");
    let sdk: serde_json::Value = serde_json::from_slice(&fs::read(&pin).unwrap()).unwrap();
    assert_eq!(sdk["sdk"]["version"], dotnet::SDK_VERSION);
    let Some(dotnet) = dotnet::Dotnet::find(&scratch) else {
        return;
    };
    fs::create_dir(&scratch).unwrap();
    fs::copy(pin, scratch.join("global.json")).unwrap();
    let config = fixture.join("NuGet.Config");
    let assembly = dotnet.build(&fixture.join("MetadataFixture.csproj"), &config);
    let oracle = dotnet.build(
        &root.join("tools/corpus/managed_truth/ManagedTruth.csproj"),
        &config,
    );
    let input = fs::read(&assembly).unwrap();
    let output = dotnet::checked(dotnet.command().arg(oracle).arg(&assembly));
    assert_eq!(
        fs::read(&assembly).unwrap(),
        input,
        "fixture bytes changed during metadata extraction"
    );
    let report: Oracle = serde_json::from_slice(&output.stdout).unwrap();
    let inspected = inspect_sample(input.clone());
    let metadata = inspected.clr.unwrap().metadata.unwrap();
    let view = MetadataView::open(&input, &metadata).unwrap();
    for id in [0x14, 0x17, 0x1c, 0x1d, 0x29] {
        assert!(
            view.row_count(id).unwrap() != 0,
            "fixture table {id:#x} is empty"
        );
    }
    assert_eq!(view.user_string(1).unwrap().text, "metadata π");

    let expected = [6, 10, 17].map(|table| view.row_count(table).unwrap());
    let mut counts = [0; 3];
    let mut named = 0;
    for row in report.signatures {
        let rid = row.token & 0x00ff_ffff;
        let blob_index = match row.token >> 24 {
            6 => {
                counts[0] += 1;
                view.method_def(rid).unwrap().signature
            }
            10 => {
                counts[1] += 1;
                view.member_ref(rid).unwrap().signature
            }
            17 => {
                counts[2] += 1;
                view.stand_alone_sig(rid).unwrap().signature
            }
            table => panic!("unexpected oracle table {table:#x}"),
        };
        let (_, blob) = view.blob(blob_index).unwrap();
        let actual = match row.kind.as_str() {
            "member_field" => {
                let value = decode_field(blob).unwrap();
                vec![print_ilasm(&value.arena, value.signature, &view)]
            }
            "locals" => {
                let value = decode_locals(blob).unwrap();
                value
                    .signature
                    .into_iter()
                    .map(|ty| print_ilasm(&value.arena, ty, &view))
                    .collect()
            }
            "method" | "member_method" | "callsite" => {
                let value = decode_method(blob).unwrap();
                let method = &value.signature;
                assert_eq!(row.header, Some(header(method)));
                assert_eq!(row.generic_arity, Some(method.generic_arity));
                assert_eq!(
                    row.fixed_parameters,
                    Some(method.sentinel.map_or(method.parameters.len(), |sentinel| {
                        sentinel.before_parameter
                    }))
                );
                if row.kind == "method" {
                    let name = view.string(view.method_def(rid).unwrap().name).unwrap().1;
                    let csharp = match name {
                        "Identity" => "Known.Metadata.Outer<int>.Inner<string>",
                        "NestedWithoutOwnArguments" => "Known.Metadata.Outer<string>.Leaf",
                        "ExternalNested" => {
                            "System.Collections.Generic.Dictionary<int, string>.Enumerator"
                        }
                        _ => "",
                    };
                    if !csharp.is_empty() {
                        assert_eq!(
                            print_csharp(&value.arena, method.return_type, &view),
                            csharp
                        );
                        named += 1;
                    }
                }
                std::iter::once(method.return_type)
                    .chain(method.parameters.iter().copied())
                    .map(|ty| print_ilasm(&value.arena, ty, &view))
                    .collect()
            }
            kind => panic!("unexpected signature kind {kind}"),
        };
        assert_eq!(actual, row.types, "{} token {:#010x}", row.kind, row.token);
    }
    assert_eq!(counts, expected);
    assert_eq!(named, 3);
    println!(
        "Matched {} MethodDefs, {} MemberRefs, and {} StandAloneSigs",
        counts[0], counts[1], counts[2]
    );
}

fn clr_sample_with_imports(with_imports: bool) -> (Vec<u8>, usize) {
    clr_sample_with_tables(with_imports, false)
}

fn clr_sample_with_tables(with_imports: bool, with_resources: bool) -> (Vec<u8>, usize) {
    let mut raw = sample(true);
    let cli = RAW_DATA + 0x500;
    let metadata = RAW_DATA + 0x580;
    directory(&mut raw, 14, 0x2500, 72, true);
    dword(&mut raw, cli, 72);
    word(&mut raw, cli + 4, 2);
    word(&mut raw, cli + 6, 5);
    dword(&mut raw, cli + 8, 0x2580);
    dword(&mut raw, cli + 16, 1);
    dword(&mut raw, cli + 20, 0x0600_0001);
    put(&mut raw, 0x420, [0x0a, 0x16, 0x2a]); // tiny, two IL bytes
    put(
        &mut raw,
        0x440,
        [0x13, 0x30, 2, 0, 1, 0, 0, 0, 1, 0, 0, 0x11, 0x2a],
    );

    let mut tables = vec![0; 24];
    tables[4] = 2;
    let mut mask = 0x0000_0208_0000_0065u64; // Module, TypeDef, MethodPtr, MethodDef, AssemblyRef, NestedClass
    let mut counts = vec![1u32, 3, 2, 2];
    if with_imports {
        mask |= (1 << 26) | (1 << 28); // ModuleRef, ImplMap
        counts.extend([1, 2]);
    }
    counts.push(2); // AssemblyRef
    if with_resources {
        mask |= (1 << 38) | (1 << 40); // File, ManifestResource
        counts.extend([1, 5]);
        dword(&mut raw, cli + 24, 0x2920);
        dword(&mut raw, cli + 28, 12);
        dword(&mut raw, RAW_DATA + 0x920, 3);
        put(&mut raw, RAW_DATA + 0x924, *b"abc");
    }
    counts.push(1); // NestedClass
    put(&mut tables, 8, mask.to_le_bytes());
    let count_bytes = counts.len() * 4;
    for count in counts {
        tables.extend(count.to_le_bytes());
    }
    let mut words = |fields: &[u16]| {
        for field in fields {
            tables.extend(field.to_le_bytes());
        }
    };
    words(&[0, 1, 1, 0, 0]); // Module
    words(&[0, 0, 8, 0, 0, 1, 1]); // <Module>
    words(&[1, 0, 17, 23, 0, 1, 1]); // N.Outer
    words(&[2, 0, 25, 0, 0, 1, 2]); // N.Outer+Inner
    words(&[2, 1]); // list slot one points to MethodDef two
    let mut strings =
        b"\0m.dll\0\0<Module>\0Outer\0N\0Inner\0Tiny\0Fat\0Dependency\0en-US\0AssemblyTwo\0"
            .to_vec();
    let mut string = |value: &[u8]| {
        let offset = strings.len() as u16;
        strings.extend(value);
        offset
    };
    if with_imports {
        words(&[0, 0, 0, 0x2016, 31, 1, 1]);
        words(&[0, 0, 0, 0x2016, 36, 1, 1]);
        words(&[string(b"canary.dll\0")]);
        words(&[0x141, 3, string(b"native_one\0"), 1]);
        words(&[0x202, 5, string(b"native_two\0"), 1]);
    } else {
        words(&[0x1020, 0, 0, 0x16, 31, 1, 1]);
        words(&[0x1040, 0, 0, 0x16, 36, 1, 1]);
    }
    words(&[1, 2, 3, 4, 0, 0, 5, 40, 51, 14]); // AssemblyRef with token and hash
    words(&[2, 0, 0, 0, 1, 0, 14, 57, 0, 0]); // AssemblyRef with full public key
    if with_resources {
        words(&[1, 0, string(b"linked.bin\0"), 0]); // File without metadata
        words(&[0, 0, 1, 0, string(b"Embedded\0"), 0]);
        words(&[8, 0, 2, 0, string(b"Empty\0"), 0]);
        words(&[0, 0, 1, 0, string(b"Linked\0"), 4]);
        words(&[0, 0, 1, 0, string(b"InAssembly\0"), 5]);
        words(&[0, 0, 1, 0, string(b"Bad\0"), 6]);
    }
    words(&[3, 2]); // NestedClass

    let mut root = vec![0; 32];
    put(&mut root, 0, *b"BSJB");
    word(&mut root, 4, 1);
    word(&mut root, 6, 1);
    dword(&mut root, 12, 12);
    put(&mut root, 16, *b"v4.0.30319\0\0");
    word(&mut root, 30, 4);
    let data: [(&[u8], &[u8]); 4] = [
        (b"#-\0", &tables),
        (b"#Strings\0", &strings),
        (b"#GUID\0", &[1; 16]),
        (
            b"#Blob\0",
            &[
                0, 3, 0, 0, 8, 8, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 4, 0xaa, 0xbb, 0xcc,
                0xdd,
            ],
        ),
    ];
    let mut offset = 32
        + data
            .iter()
            .map(|(name, _)| 8 + name.len().next_multiple_of(4))
            .sum::<usize>();
    let pointer_row = metadata + offset + 24 + count_bytes + 10 + 3 * 14;
    for (name, payload) in data {
        root.extend((offset as u32).to_le_bytes());
        root.extend((payload.len() as u32).to_le_bytes());
        root.extend(name);
        root.resize(root.len().next_multiple_of(4), 0);
        offset += payload.len().next_multiple_of(4);
    }
    for (_, payload) in data {
        root.extend(payload);
        root.resize(root.len().next_multiple_of(4), 0);
    }
    dword(&mut raw, cli + 12, root.len() as u32);
    raw[metadata..metadata + root.len()].copy_from_slice(&root);
    (raw, pointer_row)
}

#[test]
fn clr_manifest_resources_keep_local_bytes_and_external_metadata_separate() {
    let (mut raw, _) = clr_sample_with_tables(false, true);
    let report = inspect_sample(raw.clone());
    let metadata = report.clr.unwrap().metadata.unwrap();
    let [embedded, empty, linked, assembly, invalid] = metadata.manifest_resources.as_slice()
    else {
        panic!("expected five resource rows")
    };
    assert_eq!(embedded.token, 0x2800_0001);
    assert_eq!(embedded.name.as_ref().unwrap().text, "Embedded");
    let ClrResourceStorage::Embedded {
        length_prefix: Some(prefix),
        declared_bytes: Some(3),
        payload: Some(payload),
    } = embedded.storage
    else {
        panic!("expected a backed payload")
    };
    assert_eq!((prefix.file_offset, prefix.size), (RAW_DATA + 0x920, 4));
    assert_eq!(
        &raw[payload.file_offset..payload.file_offset + payload.size],
        b"abc"
    );
    assert!(matches!(
        empty.storage,
        ClrResourceStorage::Embedded {
            length_prefix: Some(_),
            declared_bytes: Some(0),
            payload: None
        }
    ));
    for (item, wanted_token, wanted_name) in [
        (linked, 0x2600_0001, "linked.bin"),
        (assembly, 0x2300_0001, "Dependency"),
    ] {
        assert!(
            matches!(&item.storage, ClrResourceStorage::External { token, name: Some(name), .. }
            if *token == wanted_token && name.text == wanted_name)
        );
    }
    assert!(matches!(
        invalid.storage,
        ClrResourceStorage::Invalid { coded_index: 6 }
    ));
    dword(&mut raw, prefix.file_offset, u32::MAX);
    let damaged = inspect_sample(raw);
    assert!(
        damaged
            .warnings
            .iter()
            .any(|warning| warning.contains("2 of 5 listed rows"))
    );
    let fields = damaged.clr.unwrap().metadata.unwrap().manifest_resources;
    assert!(matches!(
        fields[0].storage,
        ClrResourceStorage::Embedded {
            length_prefix: Some(_),
            declared_bytes: Some(u32::MAX),
            payload: None
        }
    ));
    assert!(matches!(
        fields[2].storage,
        ClrResourceStorage::External { .. }
    ));
}

#[test]
fn clr_pinvoke_imports_keep_declared_names_and_row_evidence_on_partial_input() {
    let (mut raw, _) = clr_sample_with_imports(true);
    let report = inspect_sample(raw.clone());
    assert!(
        !report
            .warnings
            .iter()
            .any(|warning| warning.contains("ImplMap"))
    );
    let metadata = report.clr.unwrap().metadata.unwrap();
    let [first, second] = metadata.pinvoke_imports.as_slice() else {
        panic!("expected two ImplMap rows");
    };
    let evidence = |name: &ClrName, expected: &[u8]| {
        assert_eq!(
            &raw[name.source.file_offset..name.source.file_offset + name.source.size],
            expected
        );
    };
    assert_eq!(first.token, 0x1c00_0001);
    assert_eq!(first.source.size, 8);
    assert_eq!(first.flags, 0x141);
    let method = first.method.as_ref().unwrap();
    assert_eq!((method.token, method.source.size), (0x0600_0001, 14));
    evidence(method.name.as_ref().unwrap(), b"Tiny\0");
    let module = first.module.as_ref().unwrap();
    assert_eq!((module.token, module.source.size), (0x1a00_0001, 2));
    evidence(module.name.as_ref().unwrap(), b"canary.dll\0");
    evidence(first.import_name.as_ref().unwrap(), b"native_one\0");
    evidence(second.import_name.as_ref().unwrap(), b"native_two\0");

    word(&mut raw, first.source.file_offset + 2, 2); // Unsupported Field tag
    word(&mut raw, first.source.file_offset + 4, u16::MAX); // Unbacked name
    word(&mut raw, first.source.file_offset + 6, 0); // Missing ModuleRef
    let damaged = inspect_sample(raw);
    assert!(
        damaged
            .warnings
            .iter()
            .any(|warning| warning.contains("1 of 2 listed rows"))
    );
    let metadata = damaged.clr.unwrap().metadata.unwrap();
    let [partial, retained] = metadata.pinvoke_imports.as_slice() else {
        panic!("expected both rows after an invalid declaration");
    };
    assert_eq!((partial.source, partial.flags), (first.source, first.flags));
    assert!(partial.method.is_none() && partial.module.is_none() && partial.import_name.is_none());
    assert_eq!(retained.method.as_ref().unwrap().token, 0x0600_0002);
    assert_eq!(retained.import_name.as_ref().unwrap().text, "native_two");
}

#[test]
fn clr_assembly_references_keep_exact_heap_spans_and_survive_bad_indices() {
    let (mut raw, _) = clr_sample();
    let report = inspect_sample(raw.clone());
    let metadata = report.clr.unwrap().metadata.unwrap();
    let [token, key] = metadata.assembly_references.as_slice() else {
        panic!("expected two AssemblyRef rows")
    };
    assert_eq!(token.token, 0x2300_0001);
    assert_eq!(token.source.size, 20);
    assert_eq!(token.version, [1, 2, 3, 4]);
    assert_eq!(token.name.as_ref().unwrap().text, "Dependency");
    assert_eq!(token.culture.as_ref().unwrap().text, "en-US");
    assert_eq!(token.public_key_token.as_deref(), Some("0011223344556677"));
    let token_blob = token.public_key_or_token.unwrap();
    assert_eq!(
        &raw[token_blob.file_offset..token_blob.file_offset + token_blob.size],
        &[8, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]
    );
    let hash = token.hash_value.unwrap();
    assert_eq!(
        &raw[hash.file_offset..hash.file_offset + hash.size],
        &[4, 0xaa, 0xbb, 0xcc, 0xdd]
    );
    assert_eq!(key.token, 0x2300_0002);
    assert_eq!(key.name.as_ref().unwrap().text, "AssemblyTwo");
    assert_eq!(key.flags, 1);
    assert_eq!(key.public_key_or_token, Some(hash));
    assert!(key.public_key_token.is_none() && key.hash_value.is_none());

    word(&mut raw, token.source.file_offset + 12, 14); // Wrong-sized token
    word(&mut raw, token.source.file_offset + 14, u16::MAX); // Unbacked name
    let damaged = inspect_sample(raw);
    assert!(
        damaged
            .warnings
            .iter()
            .any(|warning| warning.contains("in 1 of 2 listed rows"))
    );
    let metadata = damaged.clr.unwrap().metadata.unwrap();
    let reference = &metadata.assembly_references[0];
    assert!(reference.name.is_none() && reference.public_key_token.is_none());
    assert_eq!(reference.public_key_or_token, Some(hash));
    assert_eq!(
        metadata.assembly_references[1].name.as_ref().unwrap().text,
        "AssemblyTwo"
    );
    assert_eq!(metadata.methods.len(), 2);
}

#[test]
fn clr_lists_unoptimized_pointer_methods_and_file_backed_il() {
    let (raw, _) = clr_sample();
    let report = inspect_sample(raw.clone());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let clr = report.clr.unwrap();
    assert!(matches!(
        clr.header.entry,
        ClrEntry::MetadataToken { token: 0x0600_0001 }
    ));
    let metadata = clr.metadata.unwrap();
    assert_eq!(
        metadata.module.unwrap().mvid.as_deref(),
        Some("01010101-0101-0101-0101-010101010101")
    );
    assert_eq!(
        metadata.types[2].qualified_name.as_deref(),
        Some("N.Outer+Inner")
    );
    assert_eq!(metadata.types[2].enclosing_type, Some(0x0200_0002));
    let [tiny, fat] = metadata.methods.as_slice() else {
        panic!("expected two methods")
    };
    assert_eq!(tiny.name.as_ref().unwrap().text, "Tiny");
    assert_eq!(tiny.declaring_type, Some(0x0200_0003));
    assert_eq!(tiny.signature.unwrap().size, 4);
    let tiny_body = tiny.il.as_ref().unwrap();
    assert_eq!(
        (tiny_body.header.file_offset, tiny_body.max_stack),
        (0x420, 8)
    );
    let code = tiny_body.code.unwrap();
    assert_eq!(
        &raw[code.file_offset..code.file_offset + code.size],
        &[0x16, 0x2a]
    );
    assert_eq!(fat.declaring_type, Some(0x0200_0002));
    let fat_body = fat.il.as_ref().unwrap();
    assert_eq!(
        (fat_body.header.size, fat_body.code_size, fat_body.max_stack),
        (12, 1, 2)
    );
    assert!(fat_body.init_locals && !fat_body.more_sections);
    assert_eq!(fat_body.local_signature_token, 0x1100_0001);
}

#[test]
fn clr_exception_sections_keep_backed_ranges_and_partial_records() {
    let (mut raw, _) = clr_sample();
    raw[0x440] |= 8;
    dword(&mut raw, 0x444, 25);
    put(&mut raw, 0x468, [0x81, 28, 0, 0]);
    put(&mut raw, 0x46c, [0, 0, 2, 0, 3, 8, 0, 4]);
    dword(&mut raw, 0x474, 0x0200_0002);
    put(&mut raw, 0x478, [1, 0, 2, 0, 3, 14, 0, 3]);
    dword(&mut raw, 0x480, 10);
    put(&mut raw, 0x484, [0x41, 52, 0, 0]);
    for (i, fields) in [2, 2, 5, 17, 3, 0, 4, 2, 5, 20, 3, 0]
        .into_iter()
        .enumerate()
    {
        dword(&mut raw, 0x488 + 4 * i, fields);
    }
    let report = inspect_sample(raw.clone());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let metadata = report.clr.unwrap().metadata.unwrap();
    let il = metadata.methods[1].il.as_ref().unwrap();
    let [catch, filter, finally, fault] = il.exception_clauses.as_slice() else {
        panic!("expected four exception clauses");
    };
    assert_eq!(il.exception_sections_complete, Some(true));
    assert!(
        matches!(catch.kind, IlExceptionKind::Catch { type_token: 0x0200_0002, type_source } if type_source == metadata.types[1].source)
    );
    assert_eq!((catch.source.file_offset, catch.source.size), (0x46c, 12));
    assert_eq!(
        (catch.try_block.rva, catch.try_block.size),
        (Some(0x104e), 3)
    );
    assert_eq!((catch.handler.file_offset, catch.handler.size), (0x454, 4));
    assert!(
        matches!(filter.kind, IlExceptionKind::Filter { filter } if (filter.file_offset, filter.size) == (0x456, 4))
    );
    assert!(matches!(finally.kind, IlExceptionKind::Finally));
    assert!(matches!(fault.kind, IlExceptionKind::Fault));
    assert_eq!((fault.source.file_offset, fault.source.size), (0x4a0, 24));

    dword(&mut raw, 0x474, 0x0200_0000);
    dword(&mut raw, 0x4b0, 26);
    let report = inspect_sample(raw);
    let metadata = report.clr.unwrap().metadata.unwrap();
    let il = metadata.methods[1].il.as_ref().unwrap();
    assert_eq!(il.exception_sections_complete, Some(false));
    assert_eq!(il.code.unwrap().size, 25);
    assert_eq!(il.exception_clauses.len(), 2);
    assert!(matches!(
        il.exception_clauses[0].kind,
        IlExceptionKind::Filter { .. }
    ));
    assert!(matches!(
        il.exception_clauses[1].kind,
        IlExceptionKind::Finally
    ));
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("exception sections are incomplete"))
    );
}

#[test]
fn clr_rejects_overlapping_streams_and_ambiguous_method_owners() {
    let (mut raw, pointer_row) = clr_sample();
    word(&mut raw, pointer_row + 2, 2);
    let report = inspect_sample(raw.clone());
    let methods = report.clr.unwrap().metadata.unwrap().methods;
    assert_eq!(methods.len(), 2);
    assert!(methods.iter().all(|method| method.declaring_type.is_none()));
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("MethodPtr"))
    );

    dword(&mut raw, RAW_DATA + 0x580 + 44, 32);
    let report = inspect_sample(raw);
    assert!(report.clr.unwrap().metadata.is_none());
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("overlapping stream"))
    );
}

#[test]
fn certificate_table_retains_records_before_a_truncated_entry() {
    let mut raw = sample(true);
    raw.extend([0; 8]);
    directory(&mut raw, 4, (IMAGE_END + 8) as u32, 24, true);
    dword(&mut raw, IMAGE_END + 24, 16);
    let report = inspect_sample(raw);
    let certificate_table = report.authenticode.unwrap();
    assert_eq!(certificate_table.table.file_offset, IMAGE_END + 8);
    assert_eq!(certificate_table.records.len(), 1);
    let record = &certificate_table.records[0];
    assert_eq!(record.source.file_offset, IMAGE_END + 8);
    assert_eq!(record.payload.unwrap().file_offset, IMAGE_END + 16);
    assert_eq!(record.certificate_type, 1);
    assert!(record.digest.is_none());
    assert!(report.warnings.iter().any(
        |warning| warning.contains("Certificate record") && warning.contains("invalid bounds")
    ));
}

#[test]
fn rich_header_records_and_checksum_are_backed_by_dos_stub_bytes() {
    let mut raw = sample(true);
    raw[OPTIONAL + 2..OPTIONAL + 4].copy_from_slice(&[14, 41]);
    let key = 0x1e0f_0401;
    for (index, value) in [u32::from_le_bytes(*b"DanS"), 0, 0, 0, 0x00f0_7816, 5]
        .into_iter()
        .enumerate()
    {
        dword(&mut raw, 0x40 + index * 4, key ^ value);
    }
    put(&mut raw, 0x58, *b"Rich");
    dword(&mut raw, 0x5c, key);
    let toolchain = inspect_sample(raw.clone()).toolchain.unwrap();
    assert_eq!((toolchain.linker.major, toolchain.linker.minor), (14, 41));
    assert_eq!(toolchain.linker.source.file_offset, OPTIONAL + 2);
    let rich = toolchain.rich.unwrap();
    assert!(rich.checksum_matches);
    assert_eq!((rich.source.file_offset, rich.source.size), (0x40, 32));
    let [entry] = rich.entries.as_slice() else {
        panic!("expected one Rich entry")
    };
    assert_eq!(
        (entry.product_id, entry.build, entry.count),
        (240, 0x7816, 5)
    );
    assert_eq!(entry.source.file_offset, 0x50);

    raw[0x10] ^= 1;
    let changed = inspect_sample(raw.clone()).toolchain.unwrap().rich.unwrap();
    assert!(!changed.checksum_matches);
    assert_eq!(changed.entries, rich.entries);
    raw[0x44] ^= 1;
    let broken = inspect_sample(raw);
    assert!(broken.toolchain.unwrap().rich.is_none());
    assert!(
        broken
            .warnings
            .iter()
            .any(|warning| warning.contains("Rich marker"))
    );
}

fn with_regular_imports(wide: bool, reordered: bool) -> Vec<u8> {
    let mut raw = sample(wide);
    directory(&mut raw, 1, 0x2500, 60, wide);
    let data = &mut raw[RAW_DATA..IMAGE_END];
    for (index, (lookup, name, iat)) in [(0x2560, 0x2540, 0x2580), (0x25a0, 0x2550, 0x25b0)]
        .into_iter()
        .enumerate()
    {
        let desc = 0x500 + index * 20;
        dword(data, desc, lookup);
        dword(data, desc + 12, name);
        dword(data, desc + 16, iat);
    }
    put(
        data,
        0x540,
        if reordered {
            *b"kernel32.dll\0"
        } else {
            *b"KERNEL32.DLL\0"
        },
    );
    put(data, 0x550, *b"User32.dll\0");
    let width = if wide { 8 } else { 4 };
    let mut entries = [0x25c0, (1u64 << (8 * width - 1)) | 9];
    if reordered {
        data[0x500..0x528].rotate_left(20);
        entries.reverse();
    }
    for (index, entry) in entries.into_iter().enumerate() {
        pointer(data, 0x560 + index * width, entry, wide);
    }
    pointer(data, 0x5a0, 0x25e0, wide);
    word(data, 0x5c0, 5);
    put(data, 0x5c2, *b"GetTickCount\0");
    word(data, 0x5e0, 6);
    put(data, 0x5e2, *b"GetMessageW\0");
    raw
}

#[test]
fn import_fingerprint_is_stable_under_reordering_and_rejects_incomplete_input() {
    for wide in [false, true] {
        let digest = "5a4d2c398d49cee8fdf4878edadb1d933c8c6a827b2bc6baff428b7feda48492";
        let raw = with_regular_imports(wide, false);
        let normal = inspect_sample(raw.clone()).import_fingerprint.unwrap();
        assert_eq!(normal.sha256, digest);
        assert_eq!(normal.entry_count, 3);
        assert_eq!(normal.source.file_offset, RAW_DATA + 0x500);
        assert_eq!(normal.modules[0].library, "kernel32.dll");
        assert_eq!(normal.modules[0].entry_count, 2);
        assert_eq!(normal.modules[0].name.file_offset, RAW_DATA + 0x540);
        let [named, ordinal] = normal.modules[0].entries.as_slice() else {
            panic!("expected ordered name and ordinal lookup evidence")
        };
        assert_eq!(named.lookup.file_offset, RAW_DATA + 0x560);
        assert_eq!(named.slot_rva, Some(0x2580));
        assert!(
            matches!(&named.symbol, ImportSymbol::Name { text, hint: 5, source, .. }
                if text == "GetTickCount" && source.file_offset == RAW_DATA + 0x5c0)
        );
        assert_eq!(ordinal.symbol, ImportSymbol::Ordinal { ordinal: 9 });
        let reordered = inspect_sample(with_regular_imports(wide, true))
            .import_fingerprint
            .unwrap();
        assert_eq!(reordered.sha256, digest);
        assert_eq!(reordered.modules[0].library, "user32.dll");

        let mut renamed = raw.clone();
        renamed[RAW_DATA + 0x5c2] = b'g';
        assert_ne!(
            inspect_sample(renamed).import_fingerprint.unwrap().sha256,
            digest
        );
        let mut truncated = raw.clone();
        directory(&mut truncated, 1, 0x2500, 40, wide);
        let report = inspect_sample(truncated);
        assert!(report.import_fingerprint.is_none());
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("Import fingerprint unavailable"))
        );

        let mut bound = raw;
        dword(&mut bound, RAW_DATA + 0x500, 0);
        dword(&mut bound, RAW_DATA + 0x504, u32::MAX);
        assert!(inspect_sample(bound).import_fingerprint.is_none());
    }
}

const GO_PCLN_OFFSET: usize = 0x650;

fn go_symbols_sample() -> Vec<u8> {
    let mut raw = sample(true);
    let data = &mut raw[RAW_DATA..IMAGE_END];
    let base = 0x1_4000_0000u64;
    let header = GO_PCLN_OFFSET;
    dword(data, header, 0xffff_fff1);
    put(data, header + 4, [0, 0, 1, 8]);
    for (index, value) in [2, 1, base + 0x1010, 0x48, 0x70, 0x80, 0xa0, 0xc0]
        .into_iter()
        .enumerate()
    {
        pointer(data, header + 8 + index * 8, value, true);
    }
    put(data, header + 0x48, *b"main.first\0main.second\0");
    put(data, header + 0x80, *b"fixture.go\0");
    put(data, header + 0xa0, [0, 2, 16, 0, 84, 16, 0]);
    for (index, value) in [0, 0x18, 16, 0x40, 32].into_iter().enumerate() {
        dword(data, header + 0xc0 + index * 4, value);
    }
    for (offset, entry, name) in [(0x18, 0, 0), (0x40, 16, 11)] {
        let record = header + 0xc0 + offset;
        dword(data, record, entry);
        dword(data, record + 4, name);
        dword(data, record + 20, 1);
        dword(data, record + 24, 4);
    }
    raw
}

#[test]
fn go_symbols_require_function_and_text_evidence_but_allow_missing_source() {
    let mut raw = go_symbols_sample();
    let header = GO_PCLN_OFFSET;
    let base = 0x1_4000_0000u64;
    let header_rva = 0x2000 + header as u64;
    let report = inspect_sample(raw.clone()).go_symbols.unwrap();
    assert_eq!(report.declared_functions, 2);
    assert_eq!(report.text_rva, 0x1010);
    assert_eq!(report.text_anchor.file_offset, RAW_DATA + header + 24);
    assert!(report.module_data.is_none());
    assert_eq!(report.functions[1].name, "main.second");
    assert_eq!(
        (report.functions[1].entry_rva, report.functions[1].end_rva),
        (0x1020, 0x1030)
    );
    let source = report.functions[1].source.as_ref().unwrap();
    assert_eq!(
        (source.path.as_str(), source.line),
        ("fixture.go", Some(41))
    );
    assert_eq!(source.file_pc_data.file_offset, RAW_DATA + header + 0xa1);

    let mut no_source = raw.clone();
    dword(&mut no_source, RAW_DATA + header + 0x70, u32::MAX);
    let report = inspect_sample(no_source).go_symbols.unwrap();
    assert!(
        report
            .functions
            .iter()
            .all(|function| function.source.is_none())
    );
    let mut unordered = raw.clone();
    dword(&mut unordered, RAW_DATA + header + 0xc0 + 8, 0);
    let bad = inspect_sample(unordered);
    assert!(bad.go_symbols.is_none());
    assert!(
        bad.warnings
            .iter()
            .any(|warning| warning.contains("Skipped 1 Go PC/line table"))
    );

    // Emulate the current header's reserved word and its separate moduledata.
    dword(&mut raw, OPTIONAL + 240 + 40 + 36, 0xc000_0040);
    let data = &mut raw[RAW_DATA..IMAGE_END];
    pointer(data, header + 24, 0, true);
    let module = 0x800;
    for (index, value) in [
        (0, base + header_rva),
        (1, base + header_rva + 0x48),
        (4, base + header_rva + 0x70),
        (7, base + header_rva + 0x80),
        (10, base + header_rva + 0xa0),
        (13, base + header_rva + 0xc0),
        (16, base + header_rva + 0xc0),
        (17, 3),
        (18, 3),
        (20, base + 0x1010),
        (21, base + 0x1030),
        (22, base + 0x1010),
        (23, base + 0x1030),
    ] {
        pointer(data, module + index * 8, value, true);
    }
    let report = inspect_sample(raw.clone()).go_symbols.unwrap();
    assert_eq!(report.module_data.unwrap().file_offset, RAW_DATA + module);
    assert_eq!(report.text_anchor.file_offset, RAW_DATA + module + 22 * 8);
    pointer(
        &mut raw,
        RAW_DATA + module + 16 * 8,
        base + header_rva,
        true,
    );
    assert!(inspect_sample(raw).go_symbols.is_none());
}

fn x64_rtti_sample() -> Vec<u8> {
    let mut raw = sample(true);
    raw[0x418] = 0xc3;
    let data = &mut raw[RAW_DATA..IMAGE_END];
    let base = 0x1_4000_0000;
    dword(data, 0x440, 0x2000);
    for (offset, relocation) in [
        (0x448, 0xa600),
        (0x44a, 0xa608),
        (0x44c, 0xa610),
        (0x44e, 0),
    ] {
        word(data, offset, relocation);
    }
    for (offset, va) in [(0x600, 0x2680), (0x608, 0x1010), (0x610, 0x1018)] {
        pointer(data, offset, base + va, true);
    }
    for (offset, fields) in [
        (0x680, &[1, 8, 0, 0x2720, 0x26a0, 0x2680][..]),
        (0x6a0, &[0, 0, 2, 0x26b0]),
        (0x6b0, &[0x26c0, 0x26e0]),
        (0x6c0, &[0x2720, 1, 0, u32::MAX, 0, 0]),
        (0x6e0, &[0x2760, 0, 8, u32::MAX, 0, 0]),
    ] {
        for (i, &value) in fields.iter().enumerate() {
            dword(data, offset + i * 4, value);
        }
    }
    pointer(data, 0x720, base + 0x2800, true);
    pointer(data, 0x760, base + 0x2800, true);
    put(data, 0x730, *b".?AVDerived@model@@\0");
    put(data, 0x770, *b".?AVBase@model@@\0");
    raw
}

#[test]
fn x64_rtti_requires_locator_hierarchy_and_slot_evidence() {
    let mut raw = x64_rtti_sample();
    let report = inspect_sample(raw.clone());
    let [table] = report.msvc_rtti.as_slice() else {
        panic!("{:?}", report.warnings)
    };
    assert_eq!((table.rva, table.object_offset), (0x2608, 8));
    assert_eq!(table.locator.file_offset, RAW_DATA + 0x680);
    assert!(
        table.bases[0]
            .ty
            .demangled
            .as_ref()
            .unwrap()
            .display
            .contains("model::Derived")
    );
    assert_eq!(table.bases[1].ty.raw, ".?AVBase@model@@");
    assert_eq!(table.bases[1].parent, Some(0));
    assert_eq!(table.bases[1].member_displacement, 8);
    assert_eq!(table.slots[0].target.rva, Some(0x1010));
    assert_eq!(table.slots[1].target.rva, Some(0x1018));
    assert_eq!(table.slots[0].relocation.file_offset, RAW_DATA + 0x44a);

    let mut wrong_self = raw.clone();
    dword(&mut wrong_self, RAW_DATA + 0x694, 0x2684);
    assert!(inspect_sample(wrong_self).msvc_rtti.is_empty());
    let mut ambiguous = raw.clone();
    word(&mut ambiguous, RAW_DATA + 0x44e, 0xa608);
    assert!(inspect_sample(ambiguous).msvc_rtti.is_empty());
    dword(&mut raw, RAW_DATA + 0x6e4, 1);
    let report = inspect_sample(raw);
    assert!(report.msvc_rtti.is_empty());
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("invalid, unbacked or oversized class hierarchies"))
    );
}

fn x86_rtti_sample() -> Vec<u8> {
    let mut raw = sample(false);
    raw[0x418] = 0xc3;
    let relocations = [
        0x3600, 0x3604, 0x3608, 0x368c, 0x3690, 0x36ac, 0x36b0, 0x36b4, 0x36c0, 0x36e0, 0, 0,
    ];
    let size = (8 + relocations.len() * 2) as u32;
    directory(&mut raw, 5, 0x2440, size, false);
    let data = &mut raw[RAW_DATA..IMAGE_END];
    let base = 0x40_0000;
    dword(data, 0x440, 0x2000);
    dword(data, 0x444, size);
    for (index, value) in relocations.into_iter().enumerate() {
        word(data, 0x448 + index * 2, value);
    }
    for (offset, rva) in [
        (0x600, 0x2680),
        (0x604, 0x1010),
        (0x608, 0x1018),
        (0x720, 0x2800),
        (0x760, 0x2800),
    ] {
        dword(data, offset, base + rva);
    }
    for (offset, fields) in [
        (0x680, &[0, 4, 0, base + 0x2720, base + 0x26a0][..]),
        (0x6a0, &[0, 0, 2, base + 0x26b0]),
        (0x6b0, &[base + 0x26c0, base + 0x26e0]),
        (0x6c0, &[base + 0x2720, 1, 0, u32::MAX, 0, 0]),
        (0x6e0, &[base + 0x2760, 0, 4, u32::MAX, 0, 0]),
    ] {
        for (index, &field) in fields.iter().enumerate() {
            dword(data, offset + index * 4, field);
        }
    }
    put(data, 0x728, *b".?AVDerived@model@@\0");
    put(data, 0x768, *b".?AVBase@model@@\0");
    raw
}

#[test]
fn x86_rtti_resolves_only_relocated_absolute_hierarchy_and_slot_pointers() {
    let mut raw = x86_rtti_sample();
    let base = 0x40_0000;
    let report = inspect_sample(raw.clone());
    let [table] = report.msvc_rtti.as_slice() else {
        panic!("{:?}", report.warnings);
    };
    assert_eq!((table.rva, table.object_offset), (0x2604, 4));
    assert_eq!(
        (table.locator.file_offset, table.locator.size),
        (RAW_DATA + 0x680, 20)
    );
    assert_eq!(table.bases[0].ty.name.file_offset, RAW_DATA + 0x728);
    assert_eq!(table.bases[0].ty.raw, ".?AVDerived@model@@");
    assert_eq!(table.bases[1].ty.raw, ".?AVBase@model@@");
    assert_eq!(table.bases[1].parent, Some(0));
    assert_eq!(table.bases[1].member_displacement, 4);
    assert_eq!(table.slots.len(), 2);
    assert_eq!(table.slots[0].pointer.size, 4);
    assert_eq!(table.slots[0].relocation.file_offset, RAW_DATA + 0x44a);
    assert_eq!(table.slots[1].target.rva, Some(0x1018));

    let mut executable_metadata = raw.clone();
    let data_flags = OPTIONAL + 224 + 40 + 36;
    dword(&mut executable_metadata, data_flags, 0x6000_0040);
    assert_eq!(
        inspect_sample(executable_metadata.clone()).msvc_rtti,
        report.msvc_rtti
    );
    let mut adjacent = executable_metadata.clone();
    word(&mut adjacent, RAW_DATA + 0x45c, 0x360c);
    word(&mut adjacent, RAW_DATA + 0x45e, 0x3610);
    dword(&mut adjacent, RAW_DATA + 0x60c, base + 0x2680);
    dword(&mut adjacent, RAW_DATA + 0x610, base + 0x1018);
    let merged = inspect_sample(adjacent);
    let [first, second] = merged.msvc_rtti.as_slice() else {
        panic!("{:?}", merged.warnings);
    };
    assert_eq!((first.rva, second.rva), (0x2604, 0x2610));
    assert_eq!((first.slots.len(), second.slots.len()), (2, 1));
    dword(&mut executable_metadata, data_flags, 0xe000_0040);
    assert!(inspect_sample(executable_metadata).msvc_rtti.is_empty());

    for index in [1, 3, 5, 7, 9] {
        let mut missing = raw.clone();
        word(&mut missing, RAW_DATA + 0x448 + index * 2, 0);
        assert!(inspect_sample(missing).msvc_rtti.is_empty());
    }
    let mut duplicate = raw.clone();
    word(&mut duplicate, RAW_DATA + 0x45c, 0x36b4);
    assert!(inspect_sample(duplicate).msvc_rtti.is_empty());
    dword(&mut raw, RAW_DATA + 0x68c, 0x2720); // An on-disk RVA is an invalid x86 pointer.
    assert!(inspect_sample(raw).msvc_rtti.is_empty());
}

#[test]
fn pe_metadata_tracks_file_backing_for_pe32_and_pe32_plus() {
    for wide in [false, true] {
        let raw = sample(wide);
        let report = inspect_sample(raw.clone());
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        let exports = report.exports.unwrap();
        let [named, forwarded, ordinal] = exports.entries.as_slice() else {
            panic!("{exports:?}")
        };
        assert_eq!(
            (named.ordinal, named.kind, named.target.unwrap().file_offset),
            (7, ExportKind::Code, 0x410)
        );
        assert_eq!(
            named
                .names
                .iter()
                .map(|name| &*name.text)
                .collect::<Vec<_>>(),
            ["Entry", "EntryAlias"]
        );
        assert_eq!(
            (forwarded.kind, forwarded.forwarder.as_deref()),
            (ExportKind::Forwarder, Some("OTHER.Sample"))
        );
        assert_eq!(
            (ordinal.ordinal, ordinal.kind, ordinal.names.len()),
            (9, ExportKind::Data, 0)
        );
        let module = &report.delay_imports[0];
        assert_eq!(module.rva_based, wide);
        assert_eq!((&*module.library, module.entries.len()), ("delay.dll", 2));
        assert!(
            matches!(module.entries[0].symbol, ImportSymbol::Name { ref text, hint: 5, .. } if text == "Lookup")
        );
        assert_eq!(
            module.entries[1].symbol,
            ImportSymbol::Ordinal { ordinal: 9 }
        );
        assert_eq!(
            module.entries[1].slot.unwrap().rva,
            Some(0x23c0 + if wide { 8 } else { 4 })
        );
        let tls = report.tls.unwrap();
        assert_eq!(tls.template.unwrap().size, 4);
        assert_eq!(tls.index_rva, Some(0x2a40)); // Mapped virtual zero-fill.
        assert_eq!(tls.zero_fill, 12);
        assert_eq!(tls.callbacks[0].target.rva, Some(0x1010));
        let config = report.load_config.unwrap();
        assert_eq!(
            (config.version, config.guard_function_count),
            ([3, 0], Some(1))
        );
        assert_eq!(config.guard_function_table.unwrap().rva, Some(0x22d0));
        let debug = report.codeview.unwrap();
        assert_eq!(
            (debug.name.as_str(), debug.file_offset, debug.age),
            ("fixture.pdb", 0x7c0, 1)
        );
        let [reloc, highadj] = report.relocations.as_slice() else {
            panic!("{:?}", report.relocations)
        };
        assert_eq!(
            (reloc.target_rva, reloc.target.unwrap().size),
            (0x1018, if wide { 8 } else { 4 })
        );
        assert_eq!(
            (highadj.type_id, highadj.source.size, highadj.adjustment),
            (4, 4, Some(0x8bcdu16 as i16))
        );
        assert_eq!(
            report.overlay,
            Some(Overlay {
                span: Span {
                    rva: None,
                    file_offset: IMAGE_END,
                    size: 24
                },
                entropy: crate::pe::shannon_entropy(&raw[IMAGE_END..]),
            })
        );
        let cert = report
            .directories
            .iter()
            .find(|dir| dir.index == 4)
            .unwrap();
        assert!(cert.uses_file_offset);
        assert_eq!(cert.span.unwrap().file_offset, IMAGE_END + 8);
    }
}

#[test]
fn malformed_directories_preserve_independent_metadata() {
    let mut raw = sample(true);
    directory(&mut raw, 4, 0x800, 16, true); // Certificate cannot borrow section bytes.
    directory(&mut raw, 6, 0x2180, 27, true);
    dword(&mut raw, RAW_DATA + 0x34, 0x209e);
    put(&mut raw, RAW_DATA + 0x9e, *b"X.Y\0");
    dword(&mut raw, RAW_DATA + 0x310, 0x2a40); // Virtual zero-fill is not a lookup table.
    dword(&mut raw, RAW_DATA + 0x444, 7);
    let report = inspect_sample(raw);
    assert!(
        report
            .directories
            .iter()
            .find(|dir| dir.index == 4)
            .unwrap()
            .span
            .is_none()
    );
    assert!(report.codeview.is_none());
    assert!(report.exports.unwrap().entries[1].forwarder.is_none());
    assert!(report.delay_imports[0].entries.is_empty());
    assert!(report.relocations.is_empty());
    assert!(report.tls.is_some() && report.load_config.is_some());
    for warning in [
        "Certificate directory",
        "PE debug directory",
        "export targets",
        "lookup",
        "relocation block",
    ] {
        assert!(
            report
                .warnings
                .iter()
                .any(|message| message.contains(warning)),
            "{warning}: {:?}",
            report.warnings
        );
    }
}

#[test]
fn pe_metadata_checks_cancellation_during_walks() {
    let snapshot = AnalysisSnapshot::from_bytes(sample(true));
    let calls = Cell::new(0);
    let cancel = || {
        calls.set(calls.get() + 1);
        calls.get() == 20
    };
    assert!(snapshot.pe_metadata(Cancellation::new(&cancel)).is_err());
    assert_eq!(calls.get(), 20);
}

fn version_block(key: &str, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    let mut block = vec![0u8; 6];
    word(
        &mut block,
        2,
        (value.len() / if text { 2 } else { 1 }) as u16,
    );
    word(&mut block, 4, u16::from(text));
    for unit in key.encode_utf16().chain([0]) {
        block.extend(unit.to_le_bytes());
    }
    block.resize(block.len().next_multiple_of(4), 0);
    block.extend(value);
    for child in children {
        block.resize(block.len().next_multiple_of(4), 0);
        block.extend(child);
    }
    let length = block.len() as u16;
    word(&mut block, 0, length);
    block
}

fn sample_with_resources() -> Vec<u8> {
    let mut raw = sample(true);
    directory(&mut raw, 2, 0x2700, 0x100, true);
    let base = RAW_DATA + 0x700;
    let resource = &mut raw[base..base + 0x100];
    word(resource, 14, 2);
    for (entry, id, subdirectory) in [(0x10, 16, 0x30), (0x18, 24, 0x50)] {
        dword(resource, entry, id);
        dword(resource, entry + 4, 0x8000_0000 | subdirectory);
    }
    word(resource, 0x3e, 1);
    dword(resource, 0x40, 1);
    dword(resource, 0x44, 0x8000_0070);
    word(resource, 0x5c, 1);
    dword(resource, 0x60, 0x8000_00d0);
    dword(resource, 0x64, 0x8000_0090);
    for (table, entry, data_entry) in [(0x70, 0x80, 0xb0), (0x90, 0xa0, 0xc0)] {
        word(resource, table + 14, 1);
        dword(resource, entry, 0x409);
        dword(resource, entry + 4, data_entry);
    }
    word(resource, 0xd0, 3);
    put(resource, 0xd2, *b"a\0p\0p\0");
    let mut fixed = [0; 52];
    dword(&mut fixed, 0, 0xfeef_04bd);
    dword(&mut fixed, 8, 0x0001_0002);
    dword(&mut fixed, 12, 0x0003_0004);
    dword(&mut fixed, 16, 0x0005_0006);
    dword(&mut fixed, 20, 0x0007_0008);
    let field = version_block("FileDescription", true, b"C\0a\0n\0a\0r\0y\0\0\0", &[]);
    let table = version_block("040904B0", true, &[], &[field]);
    let strings = version_block("StringFileInfo", true, &[], &[table]);
    let translation = version_block("Translation", false, &[9, 4, 0xb0, 4], &[]);
    let translations = version_block("VarFileInfo", true, &[], &[translation]);
    let version = version_block("VS_VERSION_INFO", false, &fixed, &[strings, translations]);
    let manifest = b"\xff\xfe<\0a\0/\0>\0";
    dword(resource, 0xb0, 0x2850);
    dword(resource, 0xb4, version.len() as u32);
    dword(resource, 0xc0, 0x2690);
    dword(resource, 0xc4, manifest.len() as u32);
    dword(resource, 0xc8, 1200);
    raw[RAW_DATA + 0x850..RAW_DATA + 0x850 + version.len()].copy_from_slice(&version);
    put(&mut raw, RAW_DATA + 0x690, *manifest);
    raw
}

#[test]
fn resource_paths_link_manifest_and_version_records_to_the_original_bytes() {
    let report = inspect_sample(sample_with_resources());
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let [version, manifest] = report.resources.as_slice() else {
        panic!("{:?}", report.resources)
    };
    assert_eq!(
        version.path,
        [
            ResourceKey::Id(16),
            ResourceKey::Id(1),
            ResourceKey::Id(0x409)
        ]
    );
    assert_eq!(version.payload.unwrap().rva, Some(0x2850));
    let version = version.version.as_ref().unwrap();
    let fixed = version.fixed.as_ref().unwrap();
    assert_eq!(fixed.file_version, [1, 2, 3, 4]);
    assert_eq!(fixed.product_version, [5, 6, 7, 8]);
    assert_eq!(version.strings[0].value, "Canary");
    assert_eq!(version.strings[0].key, "FileDescription");
    assert_eq!(
        (
            version.translations[0].language,
            version.translations[0].code_page
        ),
        (0x409, 1200)
    );
    assert_eq!(
        manifest.path,
        [
            ResourceKey::Id(24),
            ResourceKey::Name("app".into()),
            ResourceKey::Id(0x409)
        ]
    );
    assert_eq!(manifest.payload.unwrap().file_offset, RAW_DATA + 0x690);
    assert_eq!(
        manifest.manifest.as_ref().unwrap().encoding,
        ManifestEncoding::Utf16Le
    );
    assert_eq!(manifest.manifest.as_ref().unwrap().text, "<a/>");
}

#[test]
fn resource_cycles_and_malformed_version_blocks_do_not_discard_siblings() {
    let mut raw = sample_with_resources();
    let base = RAW_DATA + 0x700;
    word(&mut raw, base + 14, 3);
    dword(&mut raw, base + 0x20, 99);
    dword(&mut raw, base + 0x24, 0x8000_0000);
    word(&mut raw, RAW_DATA + 0x850, 1);
    let report = inspect_sample(raw);
    assert_eq!(report.resources.len(), 2);
    assert!(report.resources[0].version.is_none() && report.resources[1].manifest.is_some());
    assert!(
        report
            .warnings
            .iter()
            .any(|message| message.contains("cyclic or malformed"))
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|message| message.contains("malformed manifest or version"))
    );
}

#[test]
fn bounded_native_metadata_mutations_keep_reported_bytes_file_backed() {
    const CASES_PER_PASS: usize = 256;
    let seeds = [
        (
            "pe32",
            "delay_imports",
            sample(false),
            OPTIONAL..RAW_DATA + 0x450,
        ),
        (
            "pe32-plus",
            "import_fingerprint",
            with_regular_imports(true, false),
            OPTIONAL..RAW_DATA + 0x450,
        ),
        (
            "resources",
            "resources",
            sample_with_resources(),
            RAW_DATA + 0x690..IMAGE_END,
        ),
        (
            "clr",
            "clr",
            clr_sample_with_imports(true).0,
            RAW_DATA + 0x500..IMAGE_END,
        ),
        (
            "go-build",
            "go_build_info",
            go_inline_build_sample(),
            GO_BUILD_HEADER..GO_BUILD_HEADER + 0x120,
        ),
        (
            "go-symbols",
            "go_symbols",
            go_symbols_sample(),
            RAW_DATA + GO_PCLN_OFFSET..IMAGE_END,
        ),
        (
            "rtti-x86",
            "msvc_rtti",
            x86_rtti_sample(),
            RAW_DATA + 0x440..IMAGE_END,
        ),
        (
            "rtti-x64",
            "msvc_rtti",
            x64_rtti_sample(),
            RAW_DATA + 0x440..IMAGE_END,
        ),
    ];
    let start = std::time::Instant::now();
    let mut cases = 0;
    let mut spans = 0;
    for (seed_index, (name, field, seed, metadata)) in seeds.into_iter().enumerate() {
        let initial = serde_json::to_value(inspect_sample(seed.clone())).unwrap();
        assert!(
            initial.get(field).is_some(),
            "seed {name} did not exercise {field}"
        );

        for (pass, range) in [0..seed.len(), metadata].into_iter().enumerate() {
            let state = 0x294e + (seed_index * 2 + pass) as u64;
            let mutations = mutations::byte_mutations(&seed[range.clone()], CASES_PER_PASS, state);
            for (case, payload) in mutations.enumerate() {
                let label = format!("{name}, pass {pass}, case {case}");
                let bytes = [&seed[..range.start], &payload, &seed[range.end..]].concat();
                let file_len = bytes.len();
                let (pe, report) = std::panic::catch_unwind(|| {
                    let snapshot = AnalysisSnapshot::from_bytes(bytes);
                    let report = snapshot.pe_metadata(Cancellation::NEVER).unwrap();
                    (snapshot.pe, report)
                })
                .unwrap_or_else(|failure| {
                    eprintln!("Native metadata mutation failed at {label}");
                    std::panic::resume_unwind(failure)
                });
                let report = serde_json::to_value(report).unwrap();
                spans += check_report_spans(&report, &pe, file_len as u64, &label);
                cases += 1;
            }
        }
    }
    assert_eq!(cases, 4096);
    assert!(spans > cases);
    println!(
        "{cases} native metadata mutations checked {spans} file spans in {:?}",
        start.elapsed()
    );
}

fn check_report_spans(value: &serde_json::Value, pe: &PeInfo, file_len: u64, label: &str) -> usize {
    let object = match value {
        serde_json::Value::Object(object) => object,
        serde_json::Value::Array(items) => {
            return items
                .iter()
                .map(|item| check_report_spans(item, pe, file_len, label))
                .sum();
        }
        _ => return 0,
    };
    let mut checked = 0;
    if let (Some(offset), Some(size)) = (
        object
            .get("file_offset")
            .and_then(serde_json::Value::as_u64),
        object
            .get("size")
            .or_else(|| object.get("record_size"))
            .and_then(serde_json::Value::as_u64),
    ) {
        assert!(
            size != 0 && offset.checked_add(size).is_some_and(|end| end <= file_len),
            "{label}: unbacked file span {value}"
        );
        if let Some(rva) = object
            .get("rva")
            .or_else(|| object.get("record_rva"))
            .and_then(serde_json::Value::as_u64)
        {
            let end = rva.checked_add(size).filter(|&end| end <= 1u64 << 32);
            let end = end.unwrap_or_else(|| panic!("{label}: overflowing RVA in {value}"));
            assert_ne!(rva, 0, "{label}: null RVA in {value}");
            let mut overlaps = pe.sections.iter().filter(|section| {
                let base = u64::from(section.vaddr);
                let stop = base + u64::from(section.vsize.max(section.raw_size));
                base < end && rva < stop
            });
            if rva < u64::from(pe.size_of_headers) {
                assert_eq!(offset, rva, "{label}: incorrect header mapping in {value}");
                assert!(
                    end <= u64::from(pe.size_of_headers) && overlaps.next().is_none(),
                    "{label}: ambiguous header mapping in {value}"
                );
            } else {
                let section = overlaps
                    .next()
                    .unwrap_or_else(|| panic!("{label}: missing section for {value}"));
                assert!(
                    overlaps.next().is_none(),
                    "{label}: ambiguous RVA in {value}"
                );
                let base = u64::from(section.vaddr);
                assert!(
                    rva >= base
                        && end <= base + u64::from(section.raw_size)
                        && section.raw_ptr != 0,
                    "{label}: unbacked RVA in {value}"
                );
                assert_eq!(
                    offset,
                    u64::from(section.raw_ptr) + rva - base,
                    "{label}: mismatched RVA and offset for {value}"
                );
            }
        }
        checked += 1;
    }
    checked
        + object
            .values()
            .map(|item| check_report_spans(item, pe, file_len, label))
            .sum::<usize>()
}
