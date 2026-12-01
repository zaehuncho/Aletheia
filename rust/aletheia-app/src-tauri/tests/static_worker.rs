#![cfg(windows)]

use aletheia_app_lib::static_worker::{
    analyze, arm64, decompile, decompile_c_preview, decompile_with_predicates, disassemble, drcov,
    function_fingerprints, image_strings, parse_pe, pe_metadata, pe_triage, JobCancellation,
};
use aletheia_core::decompile::{render::Dialect, CRefusal, SetConditionRefusal};
use aletheia_core::engines::{EngineCompleteness, EngineId, DECOMPILER_SCHEMA};
use std::path::PathBuf;
use std::process::{Command, Stdio};

#[cfg(target_env = "msvc")]
#[rustfmt::skip]
#[path = "../../../test-support/msvc.rs"]
mod msvc;

fn worker_executable() -> PathBuf {
    std::env::var_os("ALETHEIA_TEST_WORKER_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_aletheia-app")))
}

#[test]
fn desktop_worker_uses_the_sandbox_for_valid_and_malformed_input() {
    let executable = &worker_executable();
    let mut sample = vec![0u8; 0x400];
    sample[..2].copy_from_slice(b"MZ");
    sample[0x3c] = 0x80;
    sample[0x80..0x84].copy_from_slice(b"PE\0\0");
    sample[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    sample[0x86] = 1;
    sample[0x94] = 112;
    sample[0x98..0x9a].copy_from_slice(&0x20bu16.to_le_bytes());
    sample[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
    sample[0xb0..0xb8].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
    sample[0xd0..0xd8].copy_from_slice(&[0, 0x20, 0, 0, 0, 2, 0, 0]);
    sample[0x108..0x10d].copy_from_slice(b".text");
    sample[0x110..0x120].copy_from_slice(&[0, 2, 0, 0, 0, 0x10, 0, 0, 0, 2, 0, 0, 0, 2, 0, 0]);
    sample[0x12c..0x130].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    sample[0x200] = 0xc3;

    let parsed = parse_pe(executable, &sample, None).unwrap();
    assert!(parsed.ok, "{:?}", parsed.error);
    assert_eq!((parsed.machine, parsed.entry_rva), (0x8664, 0x1000));
    let cancellation = JobCancellation::new().unwrap();
    let metadata = analyze(executable, &sample, Some(&cancellation)).unwrap();
    assert_eq!(metadata.function_catalog.candidates[0].rva, 0x1000);
    assert_eq!(metadata.yara_rules_available, cfg!(feature = "yara-rules"));
    let mut with_overlay = sample.clone();
    with_overlay.extend_from_slice(b"DATA");
    let directory_report = pe_metadata(executable, &with_overlay, Some(&cancellation)).unwrap();
    let overlay = directory_report.overlay.unwrap();
    assert_eq!(
        (
            overlay.span.file_offset,
            overlay.span.size,
            overlay.span.rva
        ),
        (0x400, 4, None)
    );
    assert!(directory_report.warnings.is_empty());
    let triage = pe_triage(executable, &with_overlay, Some(&cancellation)).unwrap();
    let data = triage
        .strings
        .iter()
        .find(|found| found.text == "DATA")
        .unwrap();
    assert_eq!((data.span.file_offset, data.span.rva), (0x400, None));
    assert_eq!(triage.reference_scan.decoded_instructions, 1);
    assert_eq!(
        triage.entropy.windows.last().unwrap().span.file_offset,
        0x400
    );
    let mut string_sample = sample.clone();
    string_sample.extend_from_slice(b"Workbench example\0");
    let section = image_strings(executable, &string_sample, Some(&cancellation)).unwrap();
    assert_eq!(section.schema, aletheia_core::engines::STRINGS_SCHEMA);
    let strings = section.value.unwrap();
    let found = strings
        .items
        .iter()
        .find(|item| item.text == "Workbench example")
        .unwrap();
    assert_eq!(found.bytes[0].file_offset, 0x400);
    assert_eq!(found.bytes[0].rva, None);
    let unsupported = image_strings(executable, b"MZ", None).unwrap();
    assert_eq!(
        unsupported.completeness,
        aletheia_core::engines::EngineCompleteness::Unsupported
    );
    assert!(unsupported.value.is_none());

    let view = disassemble(executable, &sample, 0, 4, true, None).unwrap();
    assert_eq!(view.instructions[0].bytes, [0xc3]);
    assert_eq!(view.instructions[0].address, 0x1_4000_1000);
    assert!(decompile(executable, &sample, 0, 4, None).is_ok());

    let mut preview_sample = sample.clone();
    // mov eax, 42; ret
    preview_sample[0x200..0x206].copy_from_slice(&[0xb8, 42, 0, 0, 0, 0xc3]);
    let preview =
        decompile_c_preview(executable, &preview_sample, 0, 8, Some(&cancellation)).unwrap();
    let section = &preview.engines[&EngineId::Decompiler];
    assert_eq!(section.schema, DECOMPILER_SCHEMA);
    assert_eq!(section.completeness, EngineCompleteness::Complete);
    assert_eq!(section.value.as_ref().unwrap().dialect, Some(Dialect::C));
    assert_eq!(section.budget_used[0].used, 2);
    assert_eq!(section.budget_used[0].limit, Some(8));
    assert_eq!(preview.decompiled.dialect, Some(Dialect::C));
    assert!(preview.decompiled.ast.is_none());
    assert!(preview.decompiled.tokens.is_empty());
    assert!(preview
        .decompiled
        .source_locations
        .iter()
        .any(|line| line.address == 0x1_4000_1005));

    // xor eax, eax; cmp ecx, edx; setp al; ret
    preview_sample[0x200..0x208].copy_from_slice(&[0x31, 0xc0, 0x39, 0xd1, 0x0f, 0x9a, 0xc0, 0xc3]);
    let preview =
        decompile_c_preview(executable, &preview_sample, 0, 8, Some(&cancellation)).unwrap();
    let section = &preview.engines[&EngineId::Decompiler];
    assert_eq!(section.completeness, EngineCompleteness::Partial);
    assert_eq!(preview.decompiled.dialect, Some(Dialect::Evidence));
    assert_eq!(
        section.value.as_ref().unwrap().refusal,
        Some(CRefusal::SetCondition {
            address: 0x1_4000_1004,
            reason: SetConditionRefusal::Parity,
        })
    );
    assert!(preview
        .decompiled
        .source_locations
        .iter()
        .any(|line| line.address == 0x1_4000_1004));

    let mut log = b"DRCOV VERSION: 3\nDRCOV FLAVOR: drcov\n\
        Module Table: version 2, count 1\nColumns: id, base, end, entry, path\n\
        0, 0x180000000, 0x180002000, 0x180001000, Z:\\unopened.exe\nBB Table: 1 bbs\n"
        .to_vec();
    log.extend_from_slice(&[0, 0x10, 0, 0, 1, 0, 0, 0]);
    let coverage = drcov(executable, &sample, 0, 0, &log, Some(&cancellation)).unwrap();
    assert_eq!(coverage.recorded_image_base, "0x180000000");
    assert_eq!(coverage.reported_module_path, "Z:\\unopened.exe");
    assert_eq!(coverage.executed_blocks.len(), 1);
    assert_eq!(
        coverage.executed_blocks[0].start_va,
        view.instructions[0].address
    );
    assert_eq!(
        coverage.executed_blocks[0].end_va,
        view.instructions[0].address + 1
    );
    assert!(
        drcov(executable, &sample, 0, 0, &log[..log.len() - 1], None)
            .unwrap_err()
            .contains("does not match the binary payload length")
    );

    let mut arm_sample = sample.clone();
    arm_sample[0x84..0x86].copy_from_slice(&0xaa64u16.to_le_bytes());
    arm_sample[0x200..0x208].copy_from_slice(&[0x40, 0x05, 0x80, 0x52, 0xc0, 0x03, 0x5f, 0xd6]);
    let arm = arm64(executable, &arm_sample, 0, 12, Some(&cancellation)).unwrap();
    assert_eq!(arm.entry, "0x140001000");
    assert_eq!(arm.rows.len(), 2);
    assert_eq!(arm.rows[0].bytes, "40058052");
    assert_eq!(arm.rows[0].file_offset, "0x200");
    assert!(arm.rows[0].effect.contains("\"bits\": 42"));
    assert!(arm.rows[1].effect.contains("\"kind\": \"return\""));
    assert!(arm64(executable, &sample, 0, 12, None)
        .unwrap_err()
        .contains("requires an ARM64 PE"));

    let code = [
        0x85, 0xc9, // test ecx, ecx
        0x79, 7, // jns else
        0xb8, 1, 0, 0, 0, // mov eax, 1
        0xeb, 5, // jmp return
        0xb8, 2, 0, 0, 0, // else: mov eax, 2
        0xc3,
    ];
    let mut branch_sample = sample.clone();
    branch_sample[0x200..0x200 + code.len()].copy_from_slice(&code);
    check_capa_import(executable, &branch_sample);
    #[cfg(feature = "yara-rules")]
    check_yara_worker(executable, &branch_sample);
    let branch = decompile(executable, &branch_sample, 0, 30, None).unwrap();
    assert!(branch
        .source
        .starts_with("uint32_t func_1000(uint32_t arg1)"));
    assert!(branch.source.contains("} else {"));
    let source_lines: Vec<_> = branch.source.lines().collect();
    let mapped_lines: Vec<_> = branch
        .source_locations
        .iter()
        .map(|location| (location.address, source_lines[location.line - 1].trim()))
        .collect();
    assert_eq!(
        mapped_lines,
        [
            (0x1_4000_1000, "flags = test32(ecx, ecx);"),
            (0x1_4000_1002, "if (i32(ecx) < 0) {"),
            (0x1_4000_1004, "eax = 0x1;"),
            (0x1_4000_100b, "eax = 0x2;"),
            (0x1_4000_1010, "return eax;"),
        ]
    );

    let mut rebased = branch_sample.clone();
    rebased[0xb0..0xb8].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
    rebased[0x240] = 0x90;
    rebased[0x241..0x241 + code.len()].copy_from_slice(&code);
    rebased[0x280..0x280 + code.len()].copy_from_slice(&code);
    rebased[0x285] = 3;
    let first = function_fingerprints(executable, &branch_sample, vec![0x1000], None).unwrap();
    let comparison =
        function_fingerprints(executable, &rebased, vec![0, 0x1040, 0x1080, 0x1080], None).unwrap();
    let [original] = first.fingerprints.as_slice() else {
        panic!("original is not fingerprintable: {first:?}")
    };
    let [moved, edited] = comparison.fingerprints.as_slice() else {
        panic!("expected both fingerprints: {comparison:?}")
    };
    assert_eq!(original.ir_sha256, moved.ir_sha256);
    assert_eq!(original.cfg_sha256, moved.cfg_sha256);
    assert_eq!(original.cfg_sha256, edited.cfg_sha256);
    assert_ne!(original.ir_sha256, edited.ir_sha256);
    assert_eq!(
        comparison.skipped,
        [aletheia_core::fingerprints::Omission {
            rva: 0,
            reason: aletheia_core::fingerprints::OmissionReason::UnmappedEntry,
        }]
    );

    let code = [
        0xb8, 1, 0, 0, 0, // mov eax, 1
        0xeb, 0, // jmp dispatcher
        0x83, 0xf8, 1, 0x74, 6, // cmp eax, 1; je first
        0x83, 0xf8, 2, 0x74, 4,    // cmp eax, 2; je second
        0xc3, // default: ret
        0x31, 0xc0, 0xc3, // first: xor eax, eax; ret
        0x31, 0xc0, 0xc3, // second: xor eax, eax; ret
    ];
    let mut dispatcher_sample = sample.clone();
    dispatcher_sample[0x200..0x200 + code.len()].copy_from_slice(&code);
    let unchanged = decompile(executable, &dispatcher_sample, 0, 30, None).unwrap();
    assert!(unchanged.dispatcher_reduction.is_none());
    let simplified =
        decompile_with_predicates(executable, &dispatcher_sample, 0, 30, true, None).unwrap();
    let report = simplified.dispatcher_reduction.unwrap();
    let [proof] = report.changes.as_slice() else {
        panic!("missing dispatcher proof")
    };
    assert_eq!(proof.jump.va, 0x1_4000_1005);
    assert_eq!(proof.dispatcher.va, 0x1_4000_1007);
    assert_eq!(proof.target.va, 0x1_4000_1012);
    assert_eq!(proof.flags_overwritten_at, Some(proof.target));
    assert_ne!(unchanged.source, simplified.source);

    assert!(disassemble(executable, &sample, 0x2000, 4, false, None)
        .unwrap_err()
        .contains("is not mapped"));
    let malformed = parse_pe(executable, b"MZ", None).unwrap();
    assert!(!malformed.ok);
    assert!(malformed.error.unwrap().contains("too short"));
    assert!(pe_triage(executable, b"MZ", None)
        .unwrap_err()
        .contains("requires a valid PE sample"));
    cancellation.cancel().unwrap();
    assert_eq!(
        pe_metadata(executable, &sample, Some(&cancellation)).unwrap_err(),
        "Static analysis was canceled."
    );
    assert_eq!(
        pe_triage(executable, &sample, Some(&cancellation)).unwrap_err(),
        "Static analysis was canceled."
    );
    assert_eq!(
        analyze(executable, &sample, Some(&cancellation)).unwrap_err(),
        "Static analysis was canceled."
    );
}

fn check_capa_import(executable: &std::path::Path, sample: &[u8]) {
    use aletheia_app_lib::static_worker::import_capa_report;
    use serde_json::json;
    use sha2::{Digest, Sha256};

    let mut report = json!({
        "schema_version": 1,
        "sample": { "file": "fixture.exe", "sha256": format!("{:x}", Sha256::digest(sample)),
            "byte_length": sample.len(), "machine": 0x8664 },
        "coverage": { "engine": "capa/vivisect", "engine_version": "10.0.0", "scope": "discovered_static_functions",
            "rules_supplied": 1, "function_rules": 1, "functions_analyzed": 1, "static_matches": 1 },
        "matches": [{ "rule": "verify fixture", "namespace": "fixture", "attack": ["Execution [T1204]"], "mbc": [],
            "rule_source": {"file": "fixture.yml", "sha256": "a".repeat(64)},
            "function": {"kind": "absolute", "address": "0x140001000", "rva": 0x1000, "file_offset": 0x200},
            "evidence": [{"feature": "number", "value": "0x1", "location": {
                "kind": "absolute", "address": "0x140001004", "rva": 0x1004, "file_offset": 0x204
            }}], "evidence_count": 1 }],
        "warnings": []
    });
    let raw = serde_json::to_vec(&report).unwrap();
    let read = import_capa_report(executable, sample, &raw, None).unwrap();
    assert_eq!(read.matches[0].function.rva, Some(0x1000));
    assert_eq!(
        read.matches[0].evidence[0].location.file_offset,
        Some(0x204)
    );
    let mut modified = sample.to_vec();
    modified[0x20] ^= 1;
    assert!(import_capa_report(executable, &modified, &raw, None)
        .unwrap_err()
        .contains("different sample bytes"));
    report["matches"][0]["evidence"][0]["location"]["file_offset"] = json!(0x210);
    assert!(import_capa_report(
        executable,
        sample,
        &serde_json::to_vec(&report).unwrap(),
        None
    )
    .unwrap_err()
    .contains("pinned PE mapping"));
}

#[cfg(feature = "yara-rules")]
fn check_yara_worker(executable: &std::path::Path, sample: &[u8]) {
    use aletheia_app_lib::static_worker::yara_rules;

    let mut sample = sample.to_vec();
    sample.extend_from_slice(&b"rule-fixture-token|".repeat(70));
    let source = r#"
rule fixture_code : test {
    strings:
        $code = { 85 C9 79 07 B8 01 00 00 00 }
    condition:
        $code and uint16(0) == 0x5A4D
}
rule fixture_overlay {
    strings:
        $marker = "rule-fixture-token"
    condition:
        #marker == 70
}
rule fixture_header {
    condition:
        uint16(0) == 0x5A4D
}
"#;
    let report = yara_rules(executable, &sample, source.into(), None).unwrap();
    assert_eq!(report.matching_rule_count, 3);
    assert_eq!(report.rule_source_sha256.len(), 64);
    let rule = |name| {
        report
            .rules
            .iter()
            .find(|hit| hit.identifier == name)
            .unwrap()
    };
    let hit = rule("fixture_code");
    assert_eq!(hit.tags, ["test"]);
    let [evidence] = hit.matches.as_slice() else {
        panic!("expected one code location: {hit:?}");
    };
    assert_eq!(evidence.span.file_offset, 0x200);
    assert_eq!(evidence.span.rva, Some(0x1000));
    assert_eq!(evidence.span.size, 9);
    assert_eq!(evidence.section.as_deref(), Some(".text"));
    assert_eq!(evidence.function_rva, Some(0x1000));
    let overlay = rule("fixture_overlay");
    assert_eq!(overlay.pattern_match_count, 70);
    assert_eq!(overlay.matches.len(), 64);
    let first = &overlay.matches[0];
    assert_eq!(first.span.file_offset, 0x400);
    assert_eq!(first.span.rva, None);
    assert_eq!(first.section, None);
    assert_eq!(first.function_rva, None);
    assert_eq!(rule("fixture_header").pattern_match_count, 0);
    assert!(rule("fixture_header").matches.is_empty());

    let diagnostic =
        yara_rules(executable, &sample, r#"include "extra.yar""#.into(), None).unwrap_err();
    assert!(diagnostic.contains("YARA-X compilation failed"));
    assert!(diagnostic.to_lowercase().contains("include"));
    let cancellation = JobCancellation::new().unwrap();
    cancellation.cancel().unwrap();
    assert_eq!(
        yara_rules(executable, &sample, source.into(), Some(&cancellation)).unwrap_err(),
        "Static analysis was canceled."
    );
}

#[cfg(target_env = "msvc")]
#[test]
#[ignore = "requires the x64 MSVC compiler, linker, and Windows SDK"]
fn desktop_worker_decompiles_with_an_identity_matched_pdb() {
    use aletheia_app_lib::static_worker::decompile_with_pdb;
    use aletheia_core::cli::report::{analyze_path, Request};
    use std::fs;
    use std::path::Path;

    let compiler = msvc::msvc_x64_cl().expect("x64 MSVC compiler");
    let vc = compiler.ancestors().nth(4).unwrap();
    let sdk =
        PathBuf::from(std::env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Lib");
    let ucrt = fs::read_dir(sdk)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("ucrt/x64/ucrt.lib"))
        .filter(|path| path.is_file())
        .max()
        .expect("Windows SDK x64 ucrt.lib");
    let libraries = [
        vc.join("lib/x64/vcruntime.lib"),
        vc.join("lib/x64/msvcrt.lib"),
        ucrt,
    ];
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../aletheia-core/tests/fixtures");
    let scratch = msvc::new_scratch();
    let build = |source| {
        msvc::build_fixture(
            &compiler,
            &fixtures.join(source),
            scratch.path(),
            "/O2",
            true,
            &libraries,
            &["/GR"],
        )
        .expect("fixture DLL and PDB")
    };
    let classes = build("ir_types_cxx.cpp");
    let lifetimes = build("ir_dtor_probe.cpp");
    let executable = worker_executable();
    let check = |dll: &Path, name: &str, expected: &str, writes: usize, calls: usize| {
        let raw = fs::read(dll).unwrap();
        let pdb_path = dll.with_extension("pdb");
        let pdb = fs::read(&pdb_path).unwrap();
        let metadata = pe_metadata(&executable, &raw, None).unwrap();
        let addr = u64::from(
            metadata
                .exports
                .unwrap()
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|symbol| symbol.text == name))
                .unwrap()
                .target_rva,
        );
        let matched = decompile_with_pdb(&executable, &raw, &pdb, addr, 400, false, None).unwrap();
        let observed = &matched.decompiled;
        assert!(observed.source.contains(expected), "{}", observed.source);
        assert_eq!(observed.vtable_writes.len(), writes);
        assert_eq!(observed.virtual_calls.len(), calls);
        let plain = decompile(&executable, &raw, addr, 400, None).unwrap();
        assert!(!plain.source.contains(expected));
        assert!(plain.vtable_writes.is_empty() && plain.virtual_calls.is_empty());
        let baseline = analyze_path(
            dll,
            &Request {
                address: addr,
                count: 400,
                pdb: Some(pdb_path),
                ..Request::default()
            },
        );
        let direct = baseline.decompiled.unwrap();
        assert_eq!(observed.source, direct.source);
        assert_eq!(observed.source_locations, direct.source_locations);
        assert_eq!(observed.vtable_writes, direct.vtable_writes);
        assert_eq!(observed.virtual_calls, direct.virtual_calls);
        addr
    };
    check(
        &classes,
        "??0counter_base@@QEAA@I@Z",
        "struct counter_base *this",
        1,
        0,
    );
    let call = check(
        &classes,
        "call_mask_ref",
        "mask_base::apply, virtual slot 0",
        0,
        1,
    );
    check(
        &lifetimes,
        "??1derived_counter@@UEAA@XZ",
        "derived_counter::~derived_counter",
        1,
        0,
    );

    let raw = fs::read(&classes).unwrap();
    let pdb = fs::read(classes.with_extension("pdb")).unwrap();
    let other = fs::read(lifetimes.with_extension("pdb")).unwrap();
    assert!(
        decompile_with_pdb(&executable, &raw, &other, call, 400, false, None)
            .unwrap_err()
            .contains("GUID or linker age differs")
    );
    let fallback = decompile_with_pdb(&executable, &raw, &pdb, call + 4, 400, false, None).unwrap();
    assert!(fallback
        .decompiled
        .warnings
        .iter()
        .any(|warning| warning.contains("PDB procedure evidence unavailable")));
    assert!(fallback.decompiled.virtual_calls.is_empty());
    let c_preview = decompile_with_pdb(&executable, &raw, &pdb, call, 400, true, None).unwrap();
    assert_eq!(
        c_preview.engines[&EngineId::Decompiler].schema,
        DECOMPILER_SCHEMA
    );
}

#[test]
fn a_terminated_worker_does_not_prevent_a_new_request() {
    // libtest rejects the worker command-line switch and exits before it can
    // deliver a reply. No crash-specific operation is exposed by the worker.
    let failing_child = std::env::current_exe().unwrap();
    assert!(parse_pe(&failing_child, b"MZ", None)
        .unwrap_err()
        .contains("worker exited with status"));
    let executable = &worker_executable();
    assert!(!parse_pe(executable, b"MZ", None).unwrap().ok);
}

#[test]
fn a_canceled_large_worker_request_allows_a_retry() {
    let executable = &worker_executable();
    let cancellation = JobCancellation::new().unwrap();
    let mut bytes = vec![0u8; 128 * 1024 * 1024];
    bytes[..2].copy_from_slice(b"MZ");
    std::thread::scope(|scope| {
        let worker = scope.spawn(|| analyze(executable, &bytes, Some(&cancellation)));
        // The large request cannot finish its upload and full detector scan in
        // the short interval. Cancellation works during either phase.
        std::thread::sleep(std::time::Duration::from_millis(50));
        cancellation.cancel().unwrap();
        assert_eq!(
            worker.join().unwrap().unwrap_err(),
            "Static analysis was canceled."
        );
    });
    assert!(!parse_pe(executable, b"MZ", None).unwrap().ok);
}

#[test]
fn direct_worker_mode_requires_the_app_container() {
    let exit = Command::new(worker_executable())
        .arg("--static-worker")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert_eq!(exit.code(), Some(2));
}

#[test]
fn desktop_worker_inspects_recovered_bytes_at_the_declared_va() {
    use aletheia_core::recovered::imports::Status;
    use aletheia_core::references::ReferenceDetail;

    let executable = &worker_executable();
    let manifest = br#"{"machine":"x64","entry_va":4294971392,"mappings":[
        {"base_va":4294971392,"memory_size":4096,"readable":true,"writable":false,"executable":true,
         "payload":{"offset":0,"byte_len":12}},
        {"base_va":4294975488,"memory_size":8,"readable":true,"writable":true,"executable":false,
         "payload":{"offset":12,"byte_len":8}}],
        "imports":{"coverage":"unavailable","reconstruction":{
          "slot_ranges":[{"start_va":4294975488,"count":1}],"modules":[]
        }}}"#;
    let payload = [
        0xff, 0x15, 0xfa, 0xf, 0, 0, 0xb8, 42, 0, 0, 0, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let artifact = aletheia_core::recovered::encode(manifest, &payload).unwrap();
    let metadata = analyze(executable, &artifact, None).unwrap();
    let recovered = metadata.recovered.unwrap();
    assert_eq!(recovered.payload_bytes, 20);
    let offset = recovered.payload_file_offset;
    assert_eq!(offset, 12 + manifest.len());
    assert_eq!(&artifact[offset..], &payload);
    assert!(recovered.contains_captured_file_range(&(offset + 12..offset + 20)));
    assert!(!recovered.contains_captured_file_range(&(offset + 11..offset + 13)));
    assert_eq!(recovered.reconstructed_imports[0].status, Status::Null);
    let [slot] = recovered.reconstructed_imports[0].slot_source.as_slice() else {
        panic!("expected one backed slot span in the worker response");
    };
    assert_eq!((slot.file_offset, slot.size), (offset + 12, 8));
    assert!(recovered.partial_mappings);
    assert!(!metadata.pe.ok);
    let view = disassemble(executable, &artifact, 0, 25, true, None).unwrap();
    assert_eq!(view.entry_va, Some(0x1_0000_1000));
    assert_eq!(view.instructions[0].address, 0x1_0000_1000);
    assert!(view.references.iter().any(|reference| {
        reference.source == 0x1_0000_1000
            && reference.target == 0x1_0000_2000
            && matches!(&reference.detail, Some(ReferenceDetail::RecoveredImport { observation })
                if observation == &recovered.reconstructed_imports[0])
    }));
    assert!(decompile(executable, &artifact, 0, 25, None)
        .unwrap()
        .source
        .contains("return eax;"));
    assert!(disassemble(executable, &artifact, 0x1_0000_100c, 25, true, None).is_err());
    assert!(analyze(executable, &artifact[..artifact.len() - 1], None)
        .unwrap_err()
        .contains("captured payload span"));
}

#[test]
fn desktop_worker_analyzes_fixture_vm_offsets_and_pseudocode() {
    let executable = &worker_executable();
    let bytecode = aletheia_core::fixture_vm::reference_fixture();
    let metadata = analyze(executable, &bytecode, None).unwrap();
    assert!(!metadata.pe.ok);
    assert_eq!(metadata.fixture_vm.unwrap().instruction_count, 12);
    let layout = disassemble(executable, &bytecode, 0, 400, false, None).unwrap();
    assert_eq!(layout.entry_va, Some(0));
    assert_eq!(layout.instructions[5].bytes, [0x12, 0, 1, 0]);
    assert!(layout
        .references
        .iter()
        .any(|edge| edge.source == 0x24 && edge.target == 0x14 && edge.code_target));
    assert!(layout
        .blocks
        .iter()
        .any(|block| block.instructions.contains(&0x24) && block.succs.contains(&0x14)));
    let code = decompile(executable, &bytecode, 0, 400, None).unwrap();
    assert!(code.source.contains("return eax;"));
    assert!(code
        .source_locations
        .iter()
        .any(|line| line.address == 0x14));
    assert!(disassemble(executable, &bytecode, 4, 400, true, None)
        .unwrap_err()
        .contains("offset zero"));
    assert!(analyze(executable, &bytecode[..bytecode.len() - 1], None).is_err());
}
