//! Process tests for the supported `aletheia` binary and the `analyze_static`
//! compatibility example. Every case runs a built executable against benign
//! synthetic inputs in a temporary directory whose name has a space and
//! non-ASCII characters.

use aletheia_core::{analysis, cancellation, pe};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "../../test-support/pe_builder.rs"]
mod pe_builder;

const IMAGE_BASE: u64 = 0x1_4000_0000;
/// mov eax, 1; add eax, 2; add eax, 3; ret
const FUNCTION: [u8; 12] = [0xB8, 1, 0, 0, 0, 0x83, 0xC0, 2, 0x83, 0xC0, 3, 0xC3];

/// A minimal x64 PE: standard headers and one file-backed executable section
/// at RVA 0x1000 that holds `code` and the entry point.
fn pe(code: &[u8]) -> Vec<u8> {
    assert!(code.len() <= 0x200);
    let mut raw = vec![0xCC; 0x600];
    raw[..0x400].fill(0);
    raw[..2].copy_from_slice(b"MZ");
    raw[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    raw[0x80..0x84].copy_from_slice(b"PE\0\0");
    raw[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    raw[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
    raw[0x94..0x96].copy_from_slice(&240u16.to_le_bytes());
    raw[0x96..0x98].copy_from_slice(&0x0002u16.to_le_bytes());
    let opt = 0x98;
    raw[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
    raw[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 24..opt + 32].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    raw[opt + 32..opt + 36].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[opt + 36..opt + 40].copy_from_slice(&0x200u32.to_le_bytes());
    raw[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    raw[opt + 60..opt + 64].copy_from_slice(&0x400u32.to_le_bytes());
    raw[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let header = opt + 240;
    raw[header..header + 5].copy_from_slice(b".text");
    raw[header + 8..header + 12].copy_from_slice(&0x200u32.to_le_bytes());
    raw[header + 12..header + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    raw[header + 16..header + 20].copy_from_slice(&0x200u32.to_le_bytes());
    raw[header + 20..header + 24].copy_from_slice(&0x400u32.to_le_bytes());
    raw[header + 36..header + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    raw[0x400..0x400 + code.len()].copy_from_slice(code);
    raw
}

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_aletheia"))
}

/// The real `analyze_static` executable. Cargo offers no path to an example,
/// and under a target filter such as `--all-targets` it compiles examples as
/// test harnesses instead of programs. Building it here, offline and from the
/// lockfile, runs the example exactly as `cargo run --example` would.
fn example() -> PathBuf {
    static EXAMPLE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    EXAMPLE
        .get_or_init(|| {
            let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
            let build = Command::new(cargo)
                .args(["build", "--package", "aletheia-core"])
                .args(["--example", "analyze_static", "--locked", "--offline"])
                .arg("--message-format=json")
                .current_dir(env!("CARGO_MANIFEST_DIR"))
                .output()
                .expect("cargo is available to build the example");
            assert!(
                build.status.success(),
                "building the analyze_static example failed:\n{}",
                String::from_utf8_lossy(&build.stderr)
            );
            String::from_utf8_lossy(&build.stdout)
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|message| {
                    message["reason"] == "compiler-artifact"
                        && message["target"]["name"] == "analyze_static"
                        && message["target"]["kind"][0] == "example"
                })
                .and_then(|message| message["executable"].as_str().map(PathBuf::from))
                .expect("cargo reported the example executable")
        })
        .clone()
}

struct Workspace(PathBuf);

impl Workspace {
    fn new(label: &str) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "aletheia cli é样本 {label} {}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<I, S>(program: &Path, args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(program).args(args).output().unwrap()
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("the process exited normally")
}

fn json(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap_or_else(|error| {
        panic!(
            "output is not one JSON document: {error}\n{}",
            String::from_utf8_lossy(bytes)
        )
    })
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn names(batch: &Value) -> Vec<&str> {
    batch["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file["name"].as_str().unwrap())
        .collect()
}

fn reasons(batch: &Value) -> Vec<&str> {
    batch["truncations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|truncation| truncation["reason"].as_str().unwrap())
        .collect()
}

const PROJECT_BASE: &[u8] = include_bytes!("fixtures/journal/base.aletheia");
const PROJECT_A: &[u8] = include_bytes!("fixtures/journal/a.aletheia");
const PROJECT_B: &[u8] = include_bytes!("fixtures/journal/b.aletheia");
const PROJECT_V1: &[u8] = include_bytes!("fixtures/journal/v1.aletheia");

fn journal_sample() -> Vec<u8> {
    // Extend the standard test PE to the exact two-section journal fixture.
    let mut bytes = pe(&[]);
    bytes.resize(0x3600, 0xcc);
    bytes[0x3400..].fill(0);
    bytes[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
    let opt = 0x98;
    bytes[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
    let text = opt + 240;
    bytes[text + 8..text + 12].copy_from_slice(&0x3000u32.to_le_bytes());
    bytes[text + 16..text + 20].copy_from_slice(&0x3000u32.to_le_bytes());
    let data = text + 40;
    bytes[data..data + 5].copy_from_slice(b".data");
    for (offset, value) in [
        (8, 0x1000u32),
        (12, 0x4000),
        (16, 0x200),
        (20, 0x3400),
        (36, 0xc000_0040),
    ] {
        bytes[data + offset..data + offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    bytes
}

fn project_command(verb: &str, paths: &[&Path], options: &[&OsStr]) -> Output {
    run(
        &binary(),
        [OsStr::new("project"), OsStr::new(verb)]
            .into_iter()
            .chain(paths.iter().map(|path| path.as_os_str()))
            .chain(options.iter().copied()),
    )
}

#[test]
fn project_cli_merge_is_canonical_and_reports_conflicts_and_legacy_history() {
    use aletheia_core::project::ProjectDocument;

    let workspace = Workspace::new("project merge");
    let a = workspace.write("a.aletheia", PROJECT_A);
    let b = workspace.write("b.aletheia", PROJECT_B);
    let sample = workspace.write("sample.exe", &journal_sample());
    let options = [OsStr::new("--sample"), sample.as_os_str()];
    let forward = project_command("merge", &[&a, &b], &options);
    let backward = project_command("merge", &[&b, &a], &options);
    assert_eq!(code(&forward), 0, "{}", stderr(&forward));
    assert_eq!(code(&backward), 0, "{}", stderr(&backward));
    assert_eq!(forward.stdout, backward.stdout);
    let project = ProjectDocument::from_bytes(&forward.stdout).unwrap();
    let journal = project
        .load_journal(cancellation::Cancellation::NEVER)
        .unwrap();
    assert_eq!(
        journal.to_bytes().unwrap(),
        include_bytes!("fixtures/journal/merged.expected.json")
    );
    let repeated = project_command("merge", &[&a, &a], &options);
    let original = ProjectDocument::from_bytes(PROJECT_A).unwrap();
    let canonical = original
        .load_journal(cancellation::Cancellation::NEVER)
        .unwrap();
    assert_eq!(code(&repeated), 0, "{}", stderr(&repeated));
    assert_eq!(repeated.stdout, original.to_schema_2(&canonical).unwrap());

    let merged = workspace.path("merged.aletheia");
    let publish = [OsStr::new("--out"), merged.as_os_str()];
    let written = project_command("merge", &[&a, &b], &publish);
    assert_eq!(code(&written), 0, "{}", stderr(&written));
    assert_eq!(fs::read(&merged).unwrap(), forward.stdout);
    assert_eq!(code(&project_command("merge", &[&a, &b], &publish)), 2);
    assert_eq!(fs::read(&merged).unwrap(), forward.stdout);

    let conflicts = project_command("conflicts", &[&merged], &options);
    assert_eq!(code(&conflicts), 0, "{}", stderr(&conflicts));
    let report = json(&conflicts.stdout);
    let [conflict] = report["conflicts"].as_array().unwrap().as_slice() else {
        panic!("expected one conflicting rename: {report}");
    };
    assert_eq!(conflict["key"]["rva"], 0x1008);
    assert_eq!(conflict["heads"][0]["value"]["name"], "ReviewedAlpha");
    assert_eq!(conflict["heads"][1]["value"]["name"], "check_count");
    assert_eq!(report["actors"][0]["display_name"], "analyst-a");
    assert_eq!(report["actors"][1]["display_name"], "analyst-b");

    let v1 = workspace.write("v1.aletheia", PROJECT_V1);
    let log = project_command("log", &[&v1], &options);
    assert_eq!(code(&log), 0, "{}", stderr(&log));
    let report = json(&log.stdout);
    assert_eq!(report["schema_version"], 1);
    let ops = report["ops"].as_array().unwrap();
    assert!(ops.len() > 1);
    assert!(ops.iter().all(|op| op["origin"]["kind"] == "legacy"));
}

#[test]
fn project_merge_driver_preserves_ours_observations_and_refuses_different_samples() {
    let workspace = Workspace::new("project driver");
    let mut base_fixture = json(PROJECT_BASE);
    base_fixture["journal"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!({
            "id": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:99",
            "lamport": 99,
            "parents": [],
            "key": {"kind":"function_comment","rva":12288},
            "value": {"text":"present only in the merge base"},
            "origin": {"kind":"manual"},
        }));
    let base_bytes = serde_json::to_vec(&base_fixture).unwrap();
    let base = workspace.write("base.aletheia", &base_bytes);
    let mut ours_fixture = json(PROJECT_A);
    ours_fixture["local"]["function_visits"] = serde_json::json!([{"rva":4104,"partial":false}]);
    let ours = workspace.write("ours.aletheia", &serde_json::to_vec(&ours_fixture).unwrap());
    let theirs = workspace.write("theirs.aletheia", PROJECT_B);
    let output = project_command("merge-driver", &[&base, &ours, &theirs], &[]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read(&base).unwrap(), base_bytes);
    assert_eq!(fs::read(&theirs).unwrap(), PROJECT_B);
    let merged = fs::read(&ours).unwrap();
    let project = json(&merged);
    assert_eq!(project["local"], ours_fixture["local"]);
    assert!(
        project["journal"]
            .as_array()
            .unwrap()
            .iter()
            .any(|op| op["value"]["text"] == "present only in the merge base")
    );

    let mut wrong_fixture = json(PROJECT_B);
    wrong_fixture["sample_sha256"] = Value::String("f".repeat(64));
    let wrong = workspace.write(
        "wrong.aletheia",
        &serde_json::to_vec(&wrong_fixture).unwrap(),
    );
    let refusal = project_command("merge-driver", &[&base, &ours, &wrong], &[]);
    assert_eq!(code(&refusal), 1, "{}", stderr(&refusal));
    assert!(stderr(&refusal).contains("sample_mismatch"));
    assert_eq!(fs::read(&ours).unwrap(), merged);
}

#[test]
fn project_cli_reports_invalid_bound_targets_and_requires_a_lossy_export_flag() {
    let workspace = Workspace::new("project export");
    let mut fixture = json(PROJECT_A);
    let entries = fixture["journal"].as_array_mut().unwrap();
    entries.extend([
        serde_json::json!({
            "id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:90", "lamport":90, "parents":[],
            "key":{"kind":"function_comment","rva":16384},
            "value":{"text":"data section comment"}, "origin":{"kind":"manual"},
        }),
        serde_json::json!({
            "id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:91", "lamport":91, "parents":[],
            "key":{"kind":"ext","ext":"future.note","target":{"kind":"rva","rva":4104}},
            "value":{"text":"retained by schema 2"}, "origin":{"kind":"manual"},
        }),
    ]);
    let path = workspace.write("extended.aletheia", &serde_json::to_vec(&fixture).unwrap());
    let sample = workspace.write("sample.exe", &journal_sample());
    let bound = [OsStr::new("--sample"), sample.as_os_str()];
    let log = project_command("log", &[&path], &bound);
    assert_eq!(code(&log), 0, "{}", stderr(&log));
    let report = json(&log.stdout);
    let [rejected] = report["rejected"].as_array().unwrap().as_slice() else {
        panic!("expected only the data address to be rejected: {report}");
    };
    assert_eq!(rejected["reason"], "not_code");

    let output_path = workspace.path("export.aletheia");
    let options = [
        bound[0],
        bound[1],
        OsStr::new("--schema"),
        OsStr::new("1"),
        OsStr::new("--out"),
        output_path.as_os_str(),
    ];
    let refusal = project_command("merge", &[&path, &path], &options);
    assert_eq!(code(&refusal), 1, "{}", stderr(&refusal));
    assert!(stderr(&refusal).contains("downgrade_refused"));
    assert!(stderr(&refusal).contains("future.note"));
    assert!(!output_path.exists());

    let options: Vec<_> = options
        .into_iter()
        .chain([OsStr::new("--drop-unsupported")])
        .collect();
    let saved = project_command("merge", &[&path, &path], &options);
    assert_eq!(code(&saved), 0, "{}", stderr(&saved));
    assert!(stderr(&saved).contains("future.note"));
    let exported = json(&fs::read(output_path).unwrap());
    assert_eq!(exported["schema_version"], 1);
    assert!(exported.get("journal").is_none());
}

#[test]
fn engine_discovery_lists_capabilities_and_preserves_default_reports() {
    let executable = binary();
    let output = run(&executable, ["engines"]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));

    let capabilities = json(&output.stdout);
    let decompiler = capabilities
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["id"] == "decompiler")
        .expect("decompiler capability");
    assert_eq!(decompiler["flag"], "--c");
    assert_eq!(decompiler["value_schema"], 1);
    assert_eq!(decompiler["executes_sample"], false);
    let strings = capabilities
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["id"] == "strings")
        .expect("strings capability");
    assert_eq!(strings["flag"], "--strings");
    assert_eq!(strings["stage"], 1);
    assert_eq!(strings["value_schema"], 1);
    assert_eq!(strings["inputs"], serde_json::json!(["pe"]));
    assert_eq!(strings["executes_sample"], false);
    let host_unpack = capabilities
        .as_array()
        .unwrap()
        .iter()
        .find(|engine| engine["id"] == "host_unpack")
        .expect("host unpacking capability");
    assert_eq!(host_unpack["executes_sample"], true);
    assert!(host_unpack.get("flag").is_none());

    let help = run(&executable, ["analyze", "--help"]);
    assert_eq!(code(&help), 0, "{}", stderr(&help));
    assert!(String::from_utf8_lossy(&help.stdout).contains("--strings"));

    let temp = Workspace::new("engine discovery");
    let path = temp.write("default.exe", &pe(&FUNCTION));
    let output = run(&executable, [&path]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert!(json(&output.stdout).get("engines").is_none());
}

#[test]
fn c_preview_preserves_mixed_return_writes_and_refuses_partial_returns() {
    let executable = binary();
    let temp = Workspace::new("C return widths");
    let cases: [(&str, &[u8], &str, &str); 3] = [
        (
            "mixed",
            &[
                0x48, 0x85, 0xc9, // test rcx,rcx
                0x74, 4, // je zero
                0x48, 0x89, 0xc8, 0xc3, // mov rax,rcx; ret
                0x31, 0xc0, 0xc3, // xor eax,eax; ret
            ],
            "c",
            "uint64_t",
        ),
        ("partial", &[0xb0, 7, 0xc3], "evidence", "unknown"), // mov al,7; ret
        ("no-result", &[0x89, 0x11, 0xc3], "c", "void"),      // mov [rcx],edx; ret
    ];
    for (name, bytes, dialect, return_type) in cases {
        let file = temp.write(&format!("{name}.exe"), &pe(bytes));
        let output = run(&executable, [file.as_os_str(), OsStr::new("--c")]);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let report = json(&output.stdout);
        let engine = &report["engines"]["decompiler"]["value"];
        assert_eq!(engine["dialect"], dialect, "{name}");
        assert!(
            report["decompiled"]["source"]
                .as_str()
                .unwrap()
                .starts_with(return_type)
        );
        let signature = &report["decompiled"]["ast"]["signature"];
        if name == "partial" {
            assert!(signature["result"].is_null());
            assert_eq!(signature["unresolved_result"], true);
            assert_eq!(engine["refusal"]["code"], "unresolved_return");
        } else {
            assert!(signature.get("unresolved_result").is_none());
            assert!(engine.get("refusal").is_none());
        }
    }
}

#[test]
fn c_preview_reports_the_actual_dialect_and_typed_refusal() {
    let executable = binary();
    let temp = Workspace::new("C preview");
    let supported = temp.write("c.exe", &pe(&FUNCTION));
    // mov eax, ecx; shl eax, 1; jc done; mov eax, 3; done: ret
    let unsupported_operation = temp.write(
        "fallback.exe",
        &pe(&[0x89, 0xc8, 0xd1, 0xe0, 0x72, 5, 0xb8, 3, 0, 0, 0, 0xc3]),
    );
    let output = run(&executable, [supported.as_os_str(), OsStr::new("--c")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    let section = &report["engines"]["decompiler"];
    assert_eq!(section["value_schema"], 1);
    assert_eq!(section["completeness"], "complete");
    assert_eq!(section["value"], serde_json::json!({"dialect": "c"}));
    assert_eq!(section["budget_used"][0]["used"], 4);
    assert_eq!(section["budget_used"][0]["limit"], 1000);
    assert_eq!(report["decompiled"]["dialect"], "c");
    assert!(report["decompiled"]["ast"].is_object());

    let output = run(
        &executable,
        [unsupported_operation.as_os_str(), OsStr::new("--c")],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    let section = &report["engines"]["decompiler"];
    assert_eq!(section["completeness"], "partial");
    assert_eq!(section["value"]["dialect"], "evidence");
    assert_eq!(
        section["value"]["refusal"],
        serde_json::json!({"code": "unsupported_instruction", "address": IMAGE_BASE + 0x1002})
    );
    assert_eq!(report["decompiled"]["dialect"], "evidence");

    let output = run(
        &executable,
        [
            supported.as_os_str(),
            OsStr::new("--c"),
            OsStr::new("--count"),
            OsStr::new("1"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    let section = &report["engines"]["decompiler"];
    assert_eq!(section["value"]["refusal"]["code"], "incomplete_traversal");
    assert_eq!(section["value"]["dialect"], "evidence");
    assert_eq!(section["completeness"], "partial");
    assert_eq!(section["budget_used"][0]["limit"], 1);

    let batch = run(
        &executable,
        [OsStr::new("--batch"), temp.0.as_os_str(), OsStr::new("--c")],
    );
    assert_eq!(code(&batch), 0, "{}", stderr(&batch));
    let batch = json(&batch.stdout);
    assert_eq!(batch["options"]["c_preview"], true);
    assert_eq!(batch["files"][0]["outcome"], "completed");
    assert_eq!(batch["files"][1]["outcome"], "limited");
    assert_eq!(
        batch["files"][1]["limited_stages"],
        serde_json::json!(["decompiler"])
    );

    // xor eax, eax; cmp ecx, edx; setp al; ret
    let parity = temp.write(
        "parity.exe",
        &pe(&[0x31, 0xc0, 0x39, 0xd1, 0x0f, 0x9a, 0xc0, 0xc3]),
    );
    let output = run(&executable, [parity.as_os_str(), OsStr::new("--c")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    let section = &report["engines"]["decompiler"];
    assert_eq!(section["completeness"], "partial");
    assert_eq!(section["value"]["dialect"], "evidence");
    assert_eq!(
        section["value"]["refusal"],
        serde_json::json!({"code": "set_condition", "address": IMAGE_BASE + 0x1004, "reason": "parity"})
    );

    let fixture = temp.write(
        "fixture.alvm",
        &aletheia_core::fixture_vm::reference_fixture(),
    );
    let output = run(&executable, [fixture.as_os_str(), OsStr::new("--c")]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert!(report["fixture_vm"].is_object());
    assert_eq!(
        report["engines"]["decompiler"]["completeness"],
        "unsupported"
    );

    let malformed = temp.write("malformed.exe", b"MZ");
    let output = run(&executable, [malformed.as_os_str(), OsStr::new("--c")]);
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert_eq!(report["engines"]["decompiler"]["completeness"], "failed");

    let output = run(&executable, [supported.as_os_str(), OsStr::new("--ast")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert!(report.get("engines").is_none());
    assert_eq!(report["decompiled"]["dialect"], "evidence");
}

#[test]
fn strings_engine_reports_literals_and_classifies_limits() {
    let executable = binary();
    let temp = Workspace::new("image strings");
    let mut raw = pe(&FUNCTION);
    raw.extend_from_slice(b"\0First fixture literal\0Second fixture literal\0");
    let input = temp.write("strings.exe", &raw);
    let input_arg = input.as_os_str();
    let triage = run(&executable, [input_arg, OsStr::new("--pe-triage")]);
    assert_eq!(code(&triage), 0, "{}", stderr(&triage));
    let baseline = json(&triage.stdout);
    let composed = run(
        &executable,
        [
            input_arg,
            OsStr::new("--strings"),
            OsStr::new("--pe-triage"),
        ],
    );
    assert_eq!(code(&composed), 0, "{}", stderr(&composed));
    let report = json(&composed.stdout);
    assert_eq!(report["pe_triage"], baseline["pe_triage"]);
    let section = &report["engines"]["strings"];
    assert_eq!(section["stage"], 1);
    assert_eq!(section["value_schema"], 1);
    assert_eq!(section["completeness"], "complete", "{section}");
    assert_eq!(section["value"]["schema"], "aletheia.strings/1");
    let items = section["value"]["items"].as_array().unwrap();
    let first = items
        .iter()
        .find(|item| item["text"] == "First fixture literal")
        .expect("first overlay literal");
    assert_eq!(first["bytes"][0]["file_offset"], 0x601);
    assert!(first["bytes"][0]["rva"].is_null());

    let limited = run(
        &executable,
        [
            OsStr::new("--batch"),
            temp.0.as_os_str(),
            OsStr::new("--strings"),
            OsStr::new("--strings-max-items"),
            OsStr::new("1"),
            OsStr::new("--pe-triage"),
        ],
    );
    assert_eq!(code(&limited), 0, "{}", stderr(&limited));
    let batch = json(&limited.stdout);
    assert_eq!(batch["options"]["strings_max_items"], 1);
    assert_eq!(batch["files"][0]["outcome"], "limited");
    assert_eq!(
        batch["files"][0]["limited_stages"],
        serde_json::json!(["strings"])
    );
    let file = &batch["files"][0]["report"];
    assert_eq!(file["pe_triage"], baseline["pe_triage"]);
    let section = &file["engines"]["strings"];
    assert_eq!(section["completeness"], "partial");
    assert_eq!(section["value"]["items"].as_array().unwrap().len(), 1);
    assert!(
        section["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "strings.limit.items")
    );
    assert!(
        section["budget_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| { b["metric"] == "items" && b["used"] == 1 && b["limit"] == 1 })
    );

    let fixture = temp.write(
        "fixture.alvm",
        &aletheia_core::fixture_vm::reference_fixture(),
    );
    let unsupported = run(&executable, [fixture.as_os_str(), OsStr::new("--strings")]);
    assert_eq!(code(&unsupported), 1, "{}", stderr(&unsupported));
    let report = json(&unsupported.stdout);
    assert!(report["fixture_vm"].is_object());
    let section = &report["engines"]["strings"];
    assert_eq!(section["completeness"], "unsupported");
    assert_eq!(section["diagnostics"][0]["code"], "strings.input.not_pe");
    assert!(section["value"].is_null());
    assert!(
        report["errors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|error| error["stage"] == "strings")
    );

    let bad_options = run(
        &executable,
        [
            input_arg,
            OsStr::new("--strings-max-items"),
            OsStr::new("1"),
        ],
    );
    assert_eq!(code(&bad_options), 2);
    assert!(stderr(&bad_options).contains("requires --strings"));
}

#[test]
fn drcov_overlay_uses_exact_static_ranges_and_records_partial_evidence() {
    let work = Workspace::new("drcov");
    // xor eax,eax; je target; nop; ret; target: ret
    let sample_bytes = pe(&[0x31, 0xc0, 0x74, 0x02, 0x90, 0xc3, 0xc3]);
    let sample = work.write("fixture.exe", &sample_bytes);
    let header = "DRCOV VERSION: 3\nDRCOV FLAVOR: drcov\n\
        Module Table: version 5, count 2\n\
        Columns: id, containing_id, start, end, entry, offset, preferred_base, checksum, timestamp, path\n\
        0, 0, 0x7ff800000000, 0x7ff800002000, 0x7ff800001000, 0, 0x140000000, 0, 0, X:\\moved, fixture.exe\n\
        1, 1, 0x7ffa00000000, 0x7ffa00002000, 0x7ffa00001000, 0, 0x180000000, 0, 0, X:\\other.dll\n\
        BB Table: 8 bbs\n";
    let mut trace = header.as_bytes().to_vec();
    for (rva, bytes, id) in [
        (0x1000u32, 4u16, 0u16),
        (0x1006, 1, 0),
        (0x1000, 4, 0),
        (0x1001, 3, 0),
        (0x1004, 1, 0),
        (0x1100, 1, 0),
        (0x1000, 4, 1),
        (0x1000, 4, u16::MAX),
    ] {
        trace.extend_from_slice(&rva.to_le_bytes());
        trace.extend_from_slice(&bytes.to_le_bytes());
        trace.extend_from_slice(&id.to_le_bytes());
    }
    let trace_path = work.write("coverage binary.log", &trace);
    let invoke = |id: &str, path: &Path| {
        run(
            &binary(),
            [
                sample.as_os_str(),
                OsStr::new("--drcov"),
                path.as_os_str(),
                OsStr::new("--drcov-module"),
                OsStr::new(id),
            ],
        )
    };
    let output = invoke("0", &trace_path);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert_eq!(report["disassembly"]["blocks"].as_array().unwrap().len(), 3);
    let overlay = &report["drcov"];
    assert_eq!(overlay["reported_module_path"], "X:\\moved, fixture.exe");
    assert_eq!(
        overlay["sample_sha256"],
        format!("{:x}", Sha256::digest(&sample_bytes))
    );
    assert_eq!(
        overlay["coverage_sha256"],
        format!("{:x}", Sha256::digest(&trace))
    );
    assert_eq!(overlay["total_records"], 8);
    assert_eq!(overlay["unknown_module_records"], 1);
    assert_eq!(overlay["other_module_records"], 1);
    assert_eq!(overlay["outside_view_records"], 1);
    assert_eq!(overlay["unmatched_record_count"], 2);
    assert_eq!(overlay["unmatched_records"][0]["reason"], "interior_start");
    assert_eq!(
        overlay["unmatched_records"][1]["reason"],
        "different_length"
    );
    assert_eq!(overlay["executed_blocks"].as_array().unwrap().len(), 2);
    assert_eq!(
        overlay["executed_blocks"][0]["start_va"],
        IMAGE_BASE + 0x1000
    );
    assert_eq!(overlay["executed_blocks"][0]["records"], 2);
    assert_eq!(overlay["executed_blocks"][1]["file_offset"], 0x406);
    assert_eq!(overlay["executed_blocks"][1]["rva"], 0x1006);

    let relocated_header = header.replace("0x140000000", "0x7ff800000000");
    let mut relocated_trace = relocated_header.into_bytes();
    relocated_trace.extend_from_slice(&trace[header.len()..]);
    let relocated_path = work.write("relocated.log", &relocated_trace);
    let relocated = invoke("0", &relocated_path);
    assert_eq!(code(&relocated), 0);
    let relocated = json(&relocated.stdout);
    assert_eq!(
        relocated["drcov"]["executed_blocks"],
        overlay["executed_blocks"]
    );
    assert_eq!(
        relocated["drcov"]["reported_preferred_base"],
        relocated["drcov"]["recorded_image_base"]
    );
    assert!(
        !relocated["drcov"]["matched_pe_fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|value| value == "preferred_image_base")
    );

    let wrong_module = invoke("1", &trace_path);
    assert_eq!(code(&wrong_module), 1);
    let report = json(&wrong_module.stdout);
    assert!(report.get("drcov").is_none());
    assert_eq!(report["errors"][0]["stage"], "drcov");
    assert!(
        report["errors"][0]["message"]
            .as_str()
            .unwrap()
            .contains("preferred image base")
    );
    let truncated_path = work.write("truncated.log", &trace[..trace.len() - 1]);
    let truncated = invoke("0", &truncated_path);
    assert_eq!(code(&truncated), 1);
    assert!(json(&truncated.stdout).get("drcov").is_none());
    let missing_id = run(
        &binary(),
        [
            sample.as_os_str(),
            OsStr::new("--drcov"),
            trace_path.as_os_str(),
        ],
    );
    assert_eq!(code(&missing_id), 2);
    assert!(stderr(&missing_id).contains("must be supplied together"));
}

/// Create a link the batch must not follow. Returns false, with a note, when
/// the host refuses (file symbolic links need a privilege or Developer Mode
/// on Windows).
fn file_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let result = std::os::windows::fs::symlink_file(target, link);
    #[cfg(unix)]
    let result = std::os::unix::fs::symlink(target, link);
    match result {
        Ok(()) => true,
        Err(error) => {
            eprintln!("NOT RUN: file symbolic link case ({error})");
            false
        }
    }
}

fn directory_link(target: &Path, link: &Path) -> bool {
    #[cfg(windows)]
    let created = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .is_ok_and(|output| output.status.success());
    #[cfg(unix)]
    let created = std::os::unix::fs::symlink(target, link).is_ok();
    if !created {
        eprintln!("NOT RUN: directory link case (the host refused to create one)");
    }
    created
}

#[test]
fn binary_and_example_emit_equivalent_reports() {
    let work = Workspace::new("equivalence");
    let sample = work.write("sample one é.exe", &pe(&FUNCTION));
    let (binary, example) = (binary(), example());

    for arguments in [
        vec!["--count", "400", "--ir"],
        vec!["--count", "400", "--ast", "--ir"],
        vec!["--pe-metadata"],
        vec!["--pe-triage"],
    ] {
        let from_binary = run(
            &binary,
            [sample.as_os_str()]
                .into_iter()
                .chain(arguments.iter().map(OsStr::new)),
        );
        let from_example = run(
            &example,
            [sample.as_os_str()]
                .into_iter()
                .chain(arguments.iter().map(OsStr::new)),
        );
        assert_eq!(
            code(&from_binary),
            0,
            "{arguments:?}: {}",
            stderr(&from_binary)
        );
        assert_eq!(code(&from_example), 0, "{arguments:?}");
        assert!(from_binary.stderr.is_empty() && from_example.stderr.is_empty());
        assert_eq!(from_binary.stdout, from_example.stdout, "{arguments:?}");
    }

    let report = json(&run(&binary, [sample.as_os_str(), OsStr::new("--ir")]).stdout);
    assert_eq!(report["schema_version"], 1);
    assert!(
        report["path"]
            .as_str()
            .unwrap()
            .ends_with("sample one é.exe")
    );
    assert_eq!(report["pe"]["ok"], true);
    assert_eq!(report["errors"], Value::Array(Vec::new()));
    let instructions = report["disassembly"]["instructions"].as_array().unwrap();
    let addresses: Vec<u64> = instructions
        .iter()
        .map(|instruction| instruction["address"].as_u64().unwrap())
        .collect();
    assert_eq!(
        addresses,
        [0x1000, 0x1005, 0x1008, 0x100B].map(|rva| IMAGE_BASE + rva)
    );
    assert_eq!(report["disassembly"]["diagnostics"]["complete"], true);
    assert_eq!(report["disassembly"]["warnings"], Value::Array(Vec::new()));
    assert!(
        report["decompiled"]["source"]
            .as_str()
            .unwrap()
            .contains("return eax;")
    );
    assert_eq!(
        report["decompiled"]["source_locations"][0]["address"],
        IMAGE_BASE + 0x1000
    );
    assert!(report["ir"].is_object() && report["verdict"].is_object());
    assert!(report["decompiled"].get("ast").is_none());
    // Optional stages that were not requested are omitted, not null.
    assert!(report.get("pe_metadata").is_none());
    let metadata = json(&run(&binary, [sample.as_os_str(), OsStr::new("--pe-metadata")]).stdout);
    assert!(metadata["pe_metadata"].is_object());
    assert!(metadata["disassembly"].is_null() && metadata["decompiled"].is_null());

    for (program, name) in [(&binary, "aletheia"), (&example, "analyze_static")] {
        let help = run(program, ["--help"]);
        let text = String::from_utf8(help.stdout.clone()).unwrap();
        assert_eq!(code(&help), 0);
        assert!(help.stderr.is_empty());
        assert!(text.starts_with(&format!("Usage: {name} <path>")), "{text}");
        assert!(text.contains(&format!("{name} --batch DIR")) && text.contains("Exit codes:"));
    }
}

#[test]
fn analyze_ast_emits_evidence_with_typed_flow_and_source_tokens() {
    let work = Workspace::new("ast");
    let input = pe(&[
        0x31, 0xc0, // xor eax,eax
        0x85, 0xc9, // test ecx,ecx
        0x74, 0x03, // je common return
        0x0f, 0x95, 0xc0, // setne al
        0xc3,
    ]);
    let sample = work.write("branch.exe", &input);
    let output = run(
        &binary(),
        [
            OsStr::new("analyze"),
            sample.as_os_str(),
            OsStr::new("--ast"),
            OsStr::new("--ir"),
        ],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    assert_eq!(fs::read(&sample).unwrap(), input);
    let report = json(&output.stdout);
    let decompiled = &report["decompiled"];
    let default_output = run(&binary(), [OsStr::new("analyze"), sample.as_os_str()]);
    assert_eq!(code(&default_output), 0, "{}", stderr(&default_output));
    let default_report = json(&default_output.stdout);
    let default = &default_report["decompiled"];
    for field in ["source", "source_locations", "dialect", "control_flow"] {
        assert_eq!(default[field], decompiled[field], "{field}");
    }
    assert!(default.get("ast").is_none() && default.get("tokens").is_none());
    let ast: aletheia_core::decompile::ast::FunctionAst =
        serde_json::from_value(decompiled["ast"].clone()).unwrap();
    let ir: aletheia_core::ir::Function = serde_json::from_value(report["ir"].clone()).unwrap();
    assert!(aletheia_core::decompile::ast::check::validate(&ast, Some(&ir)).is_empty());
    let flow = ast.register_flow.as_ref().unwrap();
    let rax_at = |offset| {
        flow.accesses
            .iter()
            .find(|binding| {
                binding.va == IMAGE_BASE + 0x1000 + offset
                    && binding.register == aletheia_core::ir::Gpr::Rax
            })
            .unwrap()
    };
    let partial_write = rax_at(6);
    let variable = partial_write.write.unwrap();
    assert_eq!(partial_write.read, Some(variable));
    assert_eq!(rax_at(9).read, Some(variable));
    assert_eq!(decompiled["dialect"], "evidence");
    for kind in ["if", "return", "eval"] {
        assert!(
            decompiled["ast"]["stmts"]
                .as_array()
                .unwrap()
                .iter()
                .any(|stmt| stmt["kind"]["kind"] == kind)
        );
    }
    let source = decompiled["source"].as_str().unwrap();
    let tokens = decompiled["tokens"].as_array().unwrap();
    assert!(tokens.iter().any(|token| {
        let start = token["start"].as_u64().unwrap() as usize;
        let len = token["len"].as_u64().unwrap() as usize;
        &source[start..start + len] == "if" && token.get("stmt").is_some()
    }));
    assert_eq!(decompiled["control_flow"]["gotos"], 0);
}

#[test]
fn analyze_validate_reports_bounded_results_for_single_files_and_batches() {
    let work = Workspace::new("validate");
    let supported = pe(&[
        0x83, 0xf9, 10, 0x74, 12, // cmp ecx, 10; je first case
        0x83, 0xf9, 20, 0x74, 14, // cmp ecx, 20; je second case
        0xb8, 0, 0, 0, 0, 0xeb, 12, // default: eax = 0; jump to return
        0xb8, 1, 0, 0, 0, 0xeb, 5, // first case: eax = 1; jump to return
        0xb8, 2, 0, 0, 0, 0xc3, // second case: eax = 2; ret
    ]);
    let unsupported = pe(&[0x0f, 0xa2, 0xc3]); // cpuid; ret
    let sample = work.write("a supported.exe", &supported);
    let unsupported_sample = work.write("b unsupported.exe", &unsupported);
    let binary = binary();
    let validate = |sample: &Path| {
        run(
            &binary,
            [
                OsStr::new("analyze"),
                sample.as_os_str(),
                OsStr::new("--validate"),
                OsStr::new("64"),
            ],
        )
    };

    let matched = validate(&sample);
    assert_eq!(code(&matched), 0, "{}", stderr(&matched));
    let matched = json(&matched.stdout);
    assert_eq!(matched["validation"]["outcome"]["status"], "matched");
    assert_eq!(matched["validation"]["requested_inputs"], 64);
    assert_eq!(matched["validation"]["matched_inputs"], 64);
    assert!(matched["validation"]["seed"].is_u64());
    assert!(matched["validation"].get("synthetic_imports").is_none());
    assert_eq!(matched["errors"], serde_json::json!([]));
    assert!(matched["decompiled"]["ast"].is_object());
    assert!(
        matched["decompiled"]["source"]
            .as_str()
            .unwrap()
            .contains("switch (ecx)")
    );
    assert!(matched.get("ir").is_none());
    let only_ast = json(&run(&binary, [sample.as_os_str(), OsStr::new("--ast")]).stdout);
    assert!(only_ast.get("validation").is_none());

    let incomplete = validate(&unsupported_sample);
    assert_eq!(code(&incomplete), 1, "{}", stderr(&incomplete));
    let incomplete = json(&incomplete.stdout);
    assert_eq!(
        incomplete["validation"]["outcome"]["status"],
        "inconclusive"
    );
    assert_eq!(incomplete["validation"]["outcome"]["evaluator"], "ir");
    assert_eq!(incomplete["errors"][0]["stage"], "validation");
    assert!(incomplete["decompiled"]["ast"].is_object());

    let batch = run(
        &binary,
        [
            OsStr::new("--batch"),
            work.0.as_os_str(),
            OsStr::new("--validate"),
            OsStr::new("64"),
        ],
    );
    assert_eq!(code(&batch), 1, "{}", stderr(&batch));
    let batch = json(&batch.stdout);
    assert_eq!(batch["options"]["validate"], 64);
    assert_eq!(batch["options"]["ast"], true);
    assert_eq!(batch["files"][0]["outcome"], "completed");
    assert_eq!(batch["files"][0]["report"], matched);
    assert_eq!(batch["files"][1]["outcome"], "stage_error");
    assert_eq!(batch["files"][1]["report"], incomplete);
    assert_eq!(fs::read(sample).unwrap(), supported);
    assert_eq!(fs::read(unsupported_sample).unwrap(), unsupported);
}

#[test]
fn c_preview_rebases_only_proven_rip_relative_data_addresses() {
    use pe_builder::{
        CODE, DATA, PeBuilder, RDATA, SCN_CNT_UNINITIALIZED_DATA, SCN_MEM_READ, SCN_MEM_WRITE,
    };

    let workspace = Workspace::new("image relative data");
    let executable = binary();
    let lea = [0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    let lea_eip = [0x67, 0x48, 0x8d, 0x05, 0, 0, 0, 0, 0xc3];
    let lea_absolute = [0x48, 0x8d, 0x04, 0x25, 0, 0, 0, 0, 0xc3];
    let immediate = [0x48, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0xc3];
    let load = [0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xc3];
    let mut dead = lea[..7].to_vec();
    dead.extend([0xb8, 7, 0, 0, 0, 0xc3]);
    for (name, bytes, expected) in [
        ("read_only", lea.as_slice(), true),
        ("writable_data", &lea, true),
        ("zero_fill", &lea, true),
        ("numeric_immediate", &immediate, false),
        ("absolute_lea", &lea_absolute, false),
        ("eip_lea", &lea_eip, false),
        ("executable_target", &lea, false),
        ("unmapped_padding", &lea, false),
        ("direct_load", &load, false),
        ("dead_lea", &dead, false),
    ] {
        let compact_base = matches!(name, "absolute_lea" | "eip_lea");
        let base = if compact_base {
            0x0040_0000
        } else {
            IMAGE_BASE
        };
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", bytes, CODE);
        if name == "zero_fill" {
            builder.section_with_virtual_size(
                ".bss",
                &[],
                0x1000,
                SCN_CNT_UNINITIALIZED_DATA | SCN_MEM_READ | SCN_MEM_WRITE,
            );
        } else if name == "writable_data" {
            builder.section(".data", &[0; 8], DATA);
        } else {
            builder.section(".rdata", &[0; 8], RDATA);
        }
        builder.image_base(base).entry(text, 0);
        let mut pe = builder.build();
        let entry = pe.layout.entry_rva;
        let data = pe.layout.sections[1].rva;
        let target = match name {
            "executable_target" => entry,
            "unmapped_padding" => data + 16,
            "zero_fill" => data + 0x800,
            _ => data,
        };
        match name {
            "numeric_immediate" => pe.patch(entry + 2, &(base + u64::from(target)).to_le_bytes()),
            "absolute_lea" => pe.patch(entry + 4, &(base as u32 + target).to_le_bytes()),
            _ => {
                let offset = if name == "eip_lea" { 4 } else { 3 };
                let next = entry + offset + 4;
                let displacement = i32::try_from(i64::from(target) - i64::from(next)).unwrap();
                pe.patch(entry + offset, &displacement.to_le_bytes());
            }
        }
        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let result = run(
            &executable,
            [path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&result), 0, "{name}: {}", stderr(&result));
        let report = json(&result.stdout);
        assert_eq!(report["decompiled"]["dialect"], "c", "{name}: {report:#}");
        let source = report["decompiled"]["source"].as_str().unwrap();
        assert_eq!(
            source.contains("aletheia_image_address("),
            expected,
            "{name}: {source}"
        );
        if expected {
            assert!(source.contains("extern uint64_t aletheia_image_address(uint32_t rva);"));
            assert!(source.contains(&format!("aletheia_image_address((uint32_t){target:#x}ULL)")));
        } else if name == "numeric_immediate" {
            assert!(source.contains(&format!("{:#x}ULL", base + u64::from(target))));
        } else if name == "direct_load" {
            assert!(source.contains("load_u64("));
        }
    }
}

#[test]
fn c_preview_resolves_only_proven_direct_import_thunks() {
    use pe_builder::{CODE, Import, PeBuilder};

    let workspace = Workspace::new("direct CRT imports");
    let executable = binary();
    for (name, flags, extra_slot_offset) in [
        ("named", CODE, 0),
        ("writable", CODE | 0x8000_0000, 0),
        ("unbound", CODE, 8),
    ] {
        let mut bytes = [0xcc; 0x26];
        bytes[..17].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, // sub rsp,0x28
            0xe8, 0x17, 0, 0, 0, // call thunk
            0x83, 0xf0, 0x2a, // xor eax,42
            0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp,0x28; ret
        ]);
        bytes[0x20..0x22].copy_from_slice(&[0xff, 0x25]);
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, flags);
        builder.image_base(IMAGE_BASE).entry(text, 0).import(
            "api-ms-win-crt-utility-l1-1-0.dll",
            &[Import::named("_byteswap_ulong")],
        );
        let mut pe = builder.build();
        let entry = pe.layout.entry_rva;
        let slot = pe.layout.imports[0].slots[0].slot_rva;
        let displacement =
            i32::try_from(i64::from(slot + extra_slot_offset) - i64::from(entry + 0x26)).unwrap();
        pe.patch(entry + 0x22, &displacement.to_le_bytes());
        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let mut args = vec![path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")];
        if name == "named" {
            args.extend([OsStr::new("--validate"), OsStr::new("8")]);
        }
        let output = run(&executable, args);
        assert_eq!(code(&output), 0, "{}", stderr(&output));
        let report = json(&output.stdout);
        if name != "named" {
            assert_eq!(report["decompiled"]["dialect"], "evidence", "{name}");
            assert!(report["decompiled"].get("import_calls").is_none(), "{name}");
            continue;
        }
        assert_eq!(report["decompiled"]["dialect"], "c", "{report:#}");
        assert!(report["decompiled"]["source"].as_str().unwrap().contains(
            "aletheia_import_api_2dms_2dwin_2dcrt_2dutility_2dl1_2d1_2d0___byteswap_ulong"
        ));
        let call = &report["decompiled"]["import_calls"][0];
        let thunk_va = IMAGE_BASE + u64::from(entry + 0x20);
        assert_eq!(call["thunk"]["va"], thunk_va);
        assert_eq!(call["thunk"]["byte_len"], 6);
        assert_eq!(call["slot_va"], IMAGE_BASE + u64::from(slot));
        assert_eq!(call["prototype"]["metadata"]["header"], "ucrt/stdlib.h");
        assert_eq!(call["prototype"]["metadata"]["version"], "10.0.26100.0");
        assert!(call["prototype"].get("method_token").is_none());
        assert_eq!(
            report["ir"]["instructions"][1]["operation"]["target"],
            serde_json::json!({"kind": "direct", "va": thunk_va})
        );
        assert_eq!(report["validation"]["outcome"]["status"], "matched");
        assert_eq!(report["validation"]["matched_inputs"], 8);
    }
}

#[test]
fn c_preview_invalidates_a_full_stack_buffer_across_an_opaque_import() {
    use pe_builder::{CODE, Import, PeBuilder};

    let workspace = Workspace::new("opaque import buffer");
    let executable = binary();
    let initialize = [
        0x45, 0x31, 0xd2, // xor r10d,r10d
        0x42, 0xc6, 0x44, 0x14, 0x20, 0x5a, // loop: mov byte ptr [rsp+r10+32],0x5a
        0x41, 0xff, 0xc2, // inc r10d
        0x41, 0x83, 0xfa, 0x20, // cmp r10d,32
        0x72, 0xf1, // jb loop
    ];
    for (name, pass_buffer, rewrite_after_call) in [
        ("buffer_passed_to_import", true, false),
        ("initialized_before_import", false, false),
        ("rewritten_after_import", false, true),
    ] {
        let mut bytes = vec![0x48, 0x83, 0xec, 0x48]; // sub rsp,72
        bytes.extend(initialize);
        if pass_buffer {
            bytes.extend([0x48, 0x8d, 0x4c, 0x24, 0x20]); // lea rcx,[rsp+32]
        }
        bytes.extend([0xba, 0x33, 0, 0, 0]); // mov edx,0x33
        bytes.extend([0x41, 0xb8, 0x20, 0, 0, 0]); // mov r8d,32
        let call = u32::try_from(bytes.len()).unwrap();
        bytes.extend([0xff, 0x15, 0, 0, 0, 0]); // call qword ptr [rip+memset]
        if rewrite_after_call {
            bytes.extend([0xc6, 0x44, 0x24, 0x38, 0x5a]); // mov byte ptr [rsp+32+24],0x5a
        }
        bytes.extend([
            0x0f, 0xb6, 0x44, 0x24, 0x38, // movzx eax,byte ptr [rsp+32+24]
            0x48, 0x83, 0xc4, 0x48, 0xc3, // add rsp,72; ret
        ]);

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder
            .image_base(IMAGE_BASE)
            .entry(text, 0)
            .import("vcruntime140.dll", &[Import::named("memset")]);
        let mut pe = builder.build();
        let entry = pe.layout.entry_rva;
        let slot = pe.layout.imports[0].slots[0].slot_rva;
        let displacement = i32::try_from(i64::from(slot) - i64::from(entry + call + 6)).unwrap();
        pe.patch(entry + call + 2, &displacement.to_le_bytes());

        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(
            &executable,
            [path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let frame = &report["win64_frame"];
        assert_eq!(frame["partial"], false, "{name}: {frame}");
        let indexed = &frame["indexed_stack_accesses"][0];
        assert_eq!(indexed["entry_start"], -40, "{name}: {indexed}");
        assert_eq!(indexed["entry_end"], -8, "{name}: {indexed}");

        let view = &report["decompiled"];
        let source = view["source"].as_str().unwrap();
        assert_eq!(
            view["dialect"],
            if rewrite_after_call { "c" } else { "evidence" },
            "{name}: {source}"
        );
        if rewrite_after_call {
            assert!(source.contains("uint8_t local_28[32];"), "{source}");
            assert!(
                source.contains("aletheia_import_vcruntime140__memset("),
                "{source}"
            );
        }
    }
}

#[test]
fn c_preview_emits_void_imports_and_refuses_live_undefined_results() {
    use pe_builder::{CODE, Import, PeBuilder};

    let work = Workspace::new("void import calls");
    let binary = binary();
    let analyze = |name: &str,
                   bytes: &[u8],
                   displacement_offset: u32,
                   library: &str,
                   symbol: &str,
                   validate: bool| {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", bytes, CODE);
        builder
            .image_base(IMAGE_BASE)
            .entry(text, 0)
            .import(library, &[Import::named(symbol)]);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let slot = built.layout.imports[0].slots[0].slot_rva;
        let displacement =
            i32::try_from(i64::from(slot) - i64::from(entry + displacement_offset + 4)).unwrap();
        built.patch(entry + displacement_offset, &displacement.to_le_bytes());
        let file = work.write(name, &built.bytes);
        let mut args = vec![file.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")];
        if validate {
            args.extend([OsStr::new("--validate"), OsStr::new("32")]);
        }
        let output = run(&binary, args);
        let report = json(&output.stdout);
        assert_eq!(code(&output), 0, "{name}: {report:#}");
        report
    };
    let call = [0x48, 0x83, 0xec, 0x28, 0xff, 0x15, 0, 0, 0, 0]; // sub rsp,40; call [rip + slot]
    let epilogue = [0x48, 0x83, 0xc4, 0x28, 0xc3]; // add rsp,40; ret
    let caller = |between: &[u8]| [call.as_slice(), between, &epilogue].concat();
    let plain = caller(&[]);
    let overwrites_eax = caller(&[0xb8, 7, 0, 0, 0]); // mov eax,7
    let reads_eax = caller(&[0x83, 0xf0, 0x2a]); // xor eax,42
    let tail = [0xff, 0x25, 0, 0, 0, 0]; // jmp [rip + slot]
    let mixed_calls = [
        &[0x85, 0xc9, 0x74, 15][..],
        &plain,
        &[0xb8, 7, 0, 0, 0, 0xc3],
    ]
    .concat(); // test ecx,ecx; je integer return
    let mixed_tail = [&[0x85, 0xc9, 0x74, 6][..], &tail, &[0xb8, 7, 0, 0, 0, 0xc3]].concat();
    let void_tail = [&[0x85, 0xc9, 0x74, 6][..], &tail, &[0xc3]].concat();
    for (name, bytes, offset, returns_integer) in [
        ("sleep.exe", plain.as_slice(), 6, false),
        ("after_override.exe", &overwrites_eax, 6, true),
        ("tail.exe", &tail, 2, false),
        ("mixed_void_tail.exe", &void_tail, 6, false),
    ] {
        let report = analyze(name, bytes, offset, "kernel32.dll", "Sleep", true);
        assert_eq!(report["decompiled"]["dialect"], "c", "{name}: {report:#}");
        let source = report["decompiled"]["source"].as_str().unwrap();
        assert!(
            source.contains(
                "extern void aletheia_import_kernel32__Sleep(uint32_t p_dwMilliseconds);"
            ),
            "{source}"
        );
        assert!(
            source.lines().any(
                |line| line.trim().starts_with("aletheia_import_kernel32__Sleep(")
                    && line.ends_with(");")
            ),
            "{source}"
        );
        let signature = &report["decompiled"]["ast"]["signature"];
        assert_eq!(!signature["result"].is_null(), returns_integer, "{source}");
        assert_eq!(report["validation"]["matched_inputs"], 32);
        if matches!(name, "tail.exe" | "mixed_void_tail.exe") {
            let exprs = report["decompiled"]["ast"]["exprs"].as_array().unwrap();
            let intrinsic = exprs
                .iter()
                .map(|expr| &expr["kind"]["value"]["native"])
                .find(|native| native["kind"] == "import_tail_call")
                .unwrap();
            assert!(intrinsic.get("width").is_none());
            assert!(source.contains("return;"), "{source}");
        }
    }

    for (name, bytes, offset, symbol) in [
        ("reads_eax.exe", reads_eax.as_slice(), 6, "Sleep"),
        ("mixed_results.exe", &mixed_calls, 10, "Sleep"),
        ("mixed_tail.exe", &mixed_tail, 6, "Sleep"),
        ("no_return.exe", &plain, 6, "ExitProcess"),
    ] {
        let report = analyze(name, bytes, offset, "kernel32.dll", symbol, false);
        assert_eq!(
            report["decompiled"]["dialect"], "evidence",
            "{name}: {report:#}"
        );
        if matches!(name, "reads_eax.exe" | "no_return.exe") {
            let refusal = &report["engines"]["decompiler"]["value"]["refusal"];
            assert_eq!(refusal["code"], "unsupported_instruction", "{name}");
            assert_eq!(
                refusal["address"],
                report["ir"]["instructions"][1]["source"]["va"]
            );
        }
    }

    let mut thunk = [0xcc; 0x26];
    thunk[..4].copy_from_slice(&call[..4]);
    thunk[4..9].copy_from_slice(&[0xe8, 0x17, 0, 0, 0]); // call entry + 0x20
    thunk[9..14].copy_from_slice(&epilogue);
    thunk[0x20..0x22].copy_from_slice(&tail[..2]);
    let report = analyze(
        "free_thunk.exe",
        &thunk,
        0x22,
        "api-ms-win-crt-heap-l1-1-0.dll",
        "free",
        true,
    );
    assert_eq!(report["decompiled"]["dialect"], "c", "{report:#}");
    assert_eq!(
        report["decompiled"]["import_calls"][0]["thunk"]["byte_len"],
        6
    );
    assert_eq!(report["validation"]["matched_inputs"], 32);
    let source = report["decompiled"]["source"].as_str().unwrap();
    assert!(source.contains(
        "extern void aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__free(uint64_t p_memory);"
    ), "{source}");

    let save = [
        0x48, 0x89, 0x4c, 0x24, 0x08, // mov [rsp+8], rcx
        0x48, 0x83, 0xec, 0x38, // sub rsp, 56
        0x31, 0xc9, // xor ecx, ecx
    ];
    let reload = [
        0x48, 0x8b, 0x44, 0x24, 0x40, // mov rax, [rsp+64]
        0x48, 0x8b, 0x00, // mov rax, [rax]
        0x8b, 0x40, 0x24, // mov eax, [rax+36]
        0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp, 56; ret
    ];
    let iat_spill = [&save[..], &call[4..], &reload].concat();
    let mut thunk_spill = [
        &save[..],
        &[0xe8, 0x20, 0, 0, 0], // call entry + 0x30
        &reload,
    ]
    .concat();
    thunk_spill.resize(0x30, 0xcc);
    thunk_spill.extend(tail);
    for (name, bytes, offset) in [
        ("spill_across_iat.exe", iat_spill, 13),
        ("spill_across_thunk.exe", thunk_spill, 0x32),
    ] {
        let report = analyze(name, &bytes, offset, "kernel32.dll", "Sleep", false);
        assert_eq!(report["decompiled"]["dialect"], "evidence", "{name}");
        assert!(
            report["decompiled"]["import_calls"][0].is_object(),
            "{name}"
        );
    }
}

#[test]
fn generated_validation_models_named_iat_calls_without_loading_apis() {
    use pe_builder::{BuiltPe, CODE, Import, PeBuilder};

    fn caller(last: Import) -> BuiltPe {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(
            ".text",
            &[
                0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
                0xff, 0x15, 0, 0, 0, 0, // call qword ptr [rip + slot 1]
                0x4c, 0x8b, 0x1d, 0, 0, 0, 0,    // mov r11, qword ptr [rip + slot 2]
                0x90, // nop
                0x4d, 0x89, 0xda, // mov r10, r11
                0x41, 0xff, 0xd2, // call r10
                0xff, 0x15, 0, 0, 0, 0, // call qword ptr [rip + slot 3]
                0x83, 0xf0, 0x2a, // xor eax, 42
                0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 0x28; ret
            ],
            CODE,
        );
        builder
            .image_base(IMAGE_BASE)
            .entry(text, 0)
            .import("kernel32.dll", &[Import::named("GetCurrentProcessId")])
            .import(
                "KERNEL32.DLL",
                &[Import::named("GetCurrentProcessId"), last],
            );
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let slots: Vec<_> = built
            .layout
            .imports
            .iter()
            .flat_map(|module| module.slots.iter().map(|slot| slot.slot_rva))
            .collect();
        for (displacement_offset, slot) in [6, 13, 26].into_iter().zip(slots) {
            let displacement =
                i32::try_from(i64::from(slot) - i64::from(entry + displacement_offset + 4))
                    .unwrap();
            built.patch(entry + displacement_offset, &displacement.to_le_bytes());
        }
        built
    }

    let work = Workspace::new("import replay");
    let known = caller(Import::named("GetCurrentThreadId"));
    let sample = work.write("known imports.exe", &known.bytes);
    let missing = caller(Import::Ordinal(42));
    let incomplete = work.write("ordinal import.exe", &missing.bytes);
    let binary = binary();
    let validate = |file: &Path, mode: &str| {
        run(
            &binary,
            [
                file.as_os_str(),
                OsStr::new(mode),
                OsStr::new("--validate"),
                OsStr::new("8"),
            ],
        )
    };

    let mut known_bindings = None;
    for (mode, dialect) in [("--ast", "evidence"), ("--c", "c")] {
        let output = validate(&sample, mode);
        let report = json(&output.stdout);
        assert_eq!(code(&output), 0, "{mode}: {}", report["validation"]);
        assert_eq!(report["decompiled"]["dialect"], dialect);
        if mode == "--c" {
            let source = report["decompiled"]["source"].as_str().unwrap();
            assert_eq!(
                source
                    .matches("aletheia_import_kernel32__GetCurrentProcessId()")
                    .count(),
                2
            );
            assert!(!source.contains("load_u64"));
            let ast = &report["decompiled"]["ast"];
            let target_load = IMAGE_BASE + u64::from(known.layout.entry_rva) + 10;
            let setup = [target_load, target_load + 8];
            let call = target_load + 11;
            for address in setup {
                assert!(
                    ast["elided"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|entry| { entry["va"] == address && entry["reason"] == "folded" })
                );
            }
            assert!(ast["exprs"].as_array().unwrap().iter().any(|expr| {
                let origins = expr["origins"].as_array().unwrap();
                origins.iter().any(|origin| origin["va"] == call)
                    && setup.iter().all(|&address| {
                        origins
                            .iter()
                            .any(|origin| origin["va"] == address && origin["role"] == "folded")
                    })
            }));
        }
        let validation = &report["validation"];
        assert_eq!(validation["outcome"]["status"], "matched");
        assert_eq!(validation["matched_inputs"], 8);
        let bindings = validation["synthetic_imports"].as_array().unwrap();
        assert_eq!(bindings.len(), 3);
        assert!(
            bindings
                .iter()
                .zip(known.layout.imports.iter().flat_map(|module| &module.slots))
                .all(|(bound, slot)| bound["slot_va"] == IMAGE_BASE + u64::from(slot.slot_rva))
        );
        assert_eq!(bindings[0]["library"], "kernel32");
        assert_eq!(bindings[0]["symbol"], "GetCurrentProcessId");
        assert_eq!(bindings[1]["target"], bindings[0]["target"]);
        assert_eq!(bindings[2]["symbol"], "GetCurrentThreadId");
        assert_ne!(bindings[2]["target"], bindings[0]["target"]);
        if let Some(prior) = &known_bindings {
            assert_eq!(prior, bindings);
        }
        known_bindings = Some(bindings.clone());
    }

    let output = validate(&incomplete, "--ast");
    assert_eq!(code(&output), 1, "{}", stderr(&output));
    let report = json(&output.stdout);
    let validation = &report["validation"];
    assert_eq!(validation["outcome"]["status"], "inconclusive");
    assert_eq!(validation["outcome"]["evaluator"], "ir");
    assert_eq!(validation["synthetic_imports"].as_array().unwrap().len(), 2);
    assert_eq!(fs::read(sample).unwrap(), known.bytes);
    assert_eq!(fs::read(incomplete).unwrap(), missing.bytes);
}

#[test]
fn register_import_call_requires_the_slot_load_on_every_path() {
    use pe_builder::{CODE, Import, PeBuilder};

    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(
        ".text",
        &[
            0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
            0x85, 0xc9, // test ecx, ecx
            0x74, 0x07, // je call (without loading the slot)
            0x4c, 0x8b, 0x1d, 0, 0, 0, 0, // mov r11, qword ptr [rip + slot]
            0x41, 0xff, 0xd3, // call r11
            0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 0x28; ret
        ],
        CODE,
    );
    builder
        .image_base(IMAGE_BASE)
        .entry(text, 0)
        .import("kernel32.dll", &[Import::named("GetCurrentProcessId")]);
    let mut built = builder.build();
    let entry = built.layout.entry_rva;
    let slot = built.layout.imports[0].slots[0].slot_rva;
    let displacement = i32::try_from(i64::from(slot) - i64::from(entry + 15)).unwrap();
    built.patch(entry + 11, &displacement.to_le_bytes());
    let work = Workspace::new("register import join");
    let sample = work.write("skipped load.exe", &built.bytes);
    let output = run(&binary(), [sample.as_os_str(), OsStr::new("--c")]);
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert_eq!(report["decompiled"]["dialect"], "evidence");
    assert!(report["decompiled"].get("import_calls").is_none());
    assert!(
        !report["decompiled"]["source"]
            .as_str()
            .unwrap()
            .contains("aletheia_import_")
    );
}

#[test]
fn named_import_tail_calls_return_through_the_original_frame() {
    use pe_builder::{CODE, Import, PeBuilder};

    let work = Workspace::new("named import tail calls");
    let binary = binary();
    let analyze = |name: &str, code: &[u8], displacement_offset: u32, import: Import| {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", code, CODE);
        builder
            .image_base(IMAGE_BASE)
            .entry(text, 0)
            .import("kernel32.dll", &[import]);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let slot = built.layout.imports[0].slots[0].slot_rva;
        let displacement =
            i32::try_from(i64::from(slot) - i64::from(entry + displacement_offset + 4)).unwrap();
        built.patch(entry + displacement_offset, &displacement.to_le_bytes());
        let file = work.write(name, &built.bytes);
        run(
            &binary,
            [
                file.as_os_str(),
                OsStr::new("--c"),
                OsStr::new("--ir"),
                OsStr::new("--validate"),
                OsStr::new("32"),
            ],
        )
    };
    let jump = [0xff, 0x25, 0, 0, 0, 0]; // jmp qword ptr [rip + import]
    let mut direct_thunk = vec![0xeb, 3, 0xcc, 0xcc, 0xcc]; // jmp to a separate import thunk
    direct_thunk.extend(jump);
    let register_jump = [0x48, 0x8b, 0x05, 0, 0, 0, 0, 0xff, 0xe0]; // mov rax, [rip + import]; jmp rax
    let mut scheduled_jump = register_jump[..7].to_vec();
    scheduled_jump.extend([0x48, 0x89, 0xd1]); // mov rcx, rdx
    scheduled_jump.extend([0x90; 7]); // eight register-only intervening instructions
    scheduled_jump.extend(&register_jump[7..]);
    let mut copied_jump = register_jump[..7].to_vec();
    copied_jump.extend([0x49, 0x89, 0xc2]); // mov r10, rax
    copied_jump.extend([0x48, 0x89, 0xd1]); // mov rcx, rdx
    copied_jump.extend([0x4d, 0x89, 0xd3]); // mov r11, r10
    copied_jump.extend([0x41, 0xff, 0xe3]); // jmp r11
    let mut framed = vec![0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0xc4, 0x28]; // sub rsp, 40; add rsp, 40
    framed.extend(jump);
    let mut mixed = vec![0x85, 0xc9, 0x74, 6]; // test ecx, ecx; je ordinary return
    mixed.extend(jump);
    mixed.extend([0xb8, 7, 0, 0, 0, 0xc3]); // mov eax, 7; ret
    for (name, bytes, offset) in [
        ("thunk.exe", jump.as_slice(), 2),
        ("direct-thunk.exe", direct_thunk.as_slice(), 7),
        ("framed.exe", &framed, 10),
        ("mixed.exe", &mixed, 6),
        ("register.exe", register_jump.as_slice(), 3),
        ("scheduled-register.exe", &scheduled_jump, 3),
        ("copied-target.exe", &copied_jump, 3),
    ] {
        let output = analyze(name, bytes, offset, Import::named("GetThreadId"));
        let report = json(&output.stdout);
        assert_eq!(code(&output), 0, "{name}: {}", report["validation"]);
        assert_eq!(
            report["decompiled"]["dialect"], "c",
            "{name}: {}",
            report["engines"]["decompiler"]["value"]
        );
        let source = report["decompiled"]["source"].as_str().unwrap();
        let argument = if matches!(name, "scheduled-register.exe" | "copied-target.exe") {
            "arg2"
        } else {
            "arg1"
        };
        assert!(
            source.contains(&format!(
                "return aletheia_import_kernel32__GetThreadId((uint64_t){argument});"
            )),
            "{name}: {source}"
        );
        assert_eq!(report["validation"]["matched_inputs"], 32);
        assert_eq!(
            report["validation"]["synthetic_imports"][0]["symbol"],
            "GetThreadId"
        );
        assert!(
            report["ir"]["instructions"]
                .as_array()
                .unwrap()
                .iter()
                .any(|instruction| instruction["operation"]["kind"] == "jump")
        );
        let register = match name {
            "register.exe" | "scheduled-register.exe" => Some("rax"),
            "copied-target.exe" => Some("r11"),
            _ => None,
        };
        if let Some(register) = register {
            let ast = &report["decompiled"]["ast"];
            let tail = ast["exprs"]
                .as_array()
                .unwrap()
                .iter()
                .find(|expr| expr["kind"]["value"]["native"]["kind"] == "import_tail_call")
                .unwrap();
            assert_eq!(
                tail["kind"]["value"]["native"]["register"]["parent"],
                register
            );
            let setup: &[usize] = if register == "r11" { &[0, 1, 3] } else { &[0] };
            for &index in setup {
                let address = &report["ir"]["instructions"][index]["source"]["va"];
                assert!(
                    ast["elided"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|item| { item["va"] == *address && item["reason"] == "folded" })
                );
                assert!(
                    tail["origins"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|origin| { origin["va"] == *address && origin["role"] == "folded" })
                );
            }
        }
    }
    let mut unbalanced = vec![0x48, 0x83, 0xec, 0x28];
    unbalanced.extend(jump);
    let mut bypassed = vec![0x85, 0xc9, 0x74, 7]; // test ecx, ecx; je jmp rax
    bypassed.extend(register_jump);
    let narrow = [0x8b, 0x05, 0, 0, 0, 0, 0xff, 0xe0]; // mov eax, [rip + import]; jmp rax
    let mut shared = register_jump[..7].to_vec();
    shared.extend([0x48, 0x89, 0xc1]); // mov rcx, rax
    shared.extend(&register_jump[7..]);
    let mut overwritten = register_jump[..7].to_vec();
    overwritten.extend([0x31, 0xc0]); // xor eax, eax
    overwritten.extend(&register_jump[7..]);
    let mut over_budget = scheduled_jump.clone();
    over_budget.insert(over_budget.len() - 2, 0x90);
    let mut shared_copy = copied_jump[..copied_jump.len() - 3].to_vec();
    shared_copy.extend([0x48, 0x89, 0xc1]); // mov rcx, rax
    shared_copy.extend(&copied_jump[copied_jump.len() - 3..]);
    let mut narrow_copy = register_jump[..7].to_vec();
    narrow_copy.extend([0x41, 0x89, 0xc2]); // mov r10d, eax
    narrow_copy.extend([0x41, 0xff, 0xe2]); // jmp r10
    let mut pointer_store = register_jump[..7].to_vec();
    pointer_store.extend([0xc7, 0x01, 1, 0, 0, 0]); // mov dword ptr [rcx], 1
    pointer_store.extend(&register_jump[7..]);
    let mut shared_stack_store = register_jump[..7].to_vec();
    shared_stack_store.extend([0x48, 0x89, 0x44, 0x24, 0x28]); // mov [rsp+40], rax
    shared_stack_store.extend(&register_jump[7..]);
    for (name, bytes, offset, import) in [
        (
            "unbalanced.exe",
            unbalanced.as_slice(),
            6,
            Import::named("GetThreadId"),
        ),
        ("ordinal.exe", jump.as_slice(), 2, Import::Ordinal(42)),
        (
            "bypassed-load.exe",
            &bypassed,
            7,
            Import::named("GetThreadId"),
        ),
        ("narrow-load.exe", &narrow, 2, Import::named("GetThreadId")),
        (
            "shared-target.exe",
            &shared,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "overwritten-target.exe",
            &overwritten,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "distant-load.exe",
            &over_budget,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "copied-target-used-as-data.exe",
            &shared_copy,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "narrow-target-copy.exe",
            &narrow_copy,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "pointer-store-after-load.exe",
            &pointer_store,
            3,
            Import::named("GetThreadId"),
        ),
        (
            "store-of-import-target.exe",
            &shared_stack_store,
            3,
            Import::named("GetThreadId"),
        ),
    ] {
        let output = analyze(name, bytes, offset, import);
        let report = json(&output.stdout);
        assert_eq!(code(&output), 1, "{name}: {}", report["validation"]);
        assert_eq!(report["decompiled"]["dialect"], "evidence");
        assert_eq!(report["validation"]["outcome"]["status"], "inconclusive");
        assert!(report["validation"].get("synthetic_imports").is_none());
    }
}

#[test]
fn c_preview_passes_inherited_stack_arguments_to_named_import_tails() {
    use pe_builder::{CODE, Import, PeBuilder};

    let work = Workspace::new("named import tail stack slots");
    let binary = binary();
    let cases: [(&str, &str, &str, &[u8], usize); 6] = [
        ("forward", "user32.dll", "DrawTextW", &[], 5),
        (
            "overwrite",
            "user32.dll",
            "DrawTextW",
            &[
                0x48, 0x83, 0xec, 0x28, // sub rsp, 40
                0xc7, 0x44, 0x24, 0x50, 0x21, 0x04, 0, 0, // mov dword [entry rsp+40], 0x421
                0x48, 0x83, 0xc4, 0x28, // add rsp, 40
            ],
            5,
        ),
        (
            "conditional",
            "user32.dll",
            "DrawTextW",
            &[
                0x85, 0xc9, 0x74, 8, // test ecx,ecx; je tail
                0xc7, 0x44, 0x24, 0x28, 0x21, 0x04, 0, 0, // mov dword [rsp+40], 0x421
            ],
            5,
        ),
        (
            "mixed-widths",
            "kernel32.dll",
            "WideCharToMultiByte",
            &[],
            8,
        ),
        (
            "partial",
            "user32.dll",
            "DrawTextW",
            &[
                0x66, 0xc7, 0x44, 0x24, 0x28, 0x21, 0x04, // mov word [rsp+40], 0x421
            ],
            5,
        ),
        (
            "overlap",
            "user32.dll",
            "DrawTextW",
            &[
                0xc7, 0x44, 0x24, 0x2a, 0x21, 0x04, 0, 0, // mov dword [rsp+42], 0x421
            ],
            5,
        ),
    ];
    let memory = [0xff, 0x25, 0, 0, 0, 0]; // jmp qword ptr [rip + slot]
    let register = [0x4c, 0x8b, 0x1d, 0, 0, 0, 0, 0x41, 0xff, 0xe3]; // mov r11, [rip + slot]; jmp r11
    for (tail, displacement, suffix, load_before_setup) in [
        ("memory", 2, memory.as_slice(), false),
        ("register", 3, register.as_slice(), false),
        ("register-scheduled", 3, register.as_slice(), true),
    ] {
        for (name, library, symbol, prefix, parameters) in cases {
            // The scheduled fixtures need straight-line stack stores after
            // the target load. The other forms still cover the join.
            if load_before_setup && matches!(name, "forward" | "mixed-widths" | "conditional") {
                continue;
            }
            let (code_bytes, offset) = if load_before_setup {
                ([&suffix[..7], prefix, &suffix[7..]].concat(), displacement)
            } else {
                (
                    [prefix, suffix].concat(),
                    prefix.len() as u32 + displacement,
                )
            };
            let mut builder = PeBuilder::pe32_plus();
            let text = builder.section(".text", &code_bytes, CODE);
            builder
                .image_base(IMAGE_BASE)
                .entry(text, 0)
                .import(library, &[Import::named(symbol)]);
            let mut built = builder.build();
            let entry = built.layout.entry_rva;
            let slot = built.layout.imports[0].slots[0].slot_rva;
            let relative = i32::try_from(i64::from(slot) - i64::from(entry + offset + 4)).unwrap();
            built.patch(entry + offset, &relative.to_le_bytes());
            let file = work.write(&format!("{name}-{tail}.exe"), &built.bytes);
            let output = run(
                &binary,
                [
                    file.as_os_str(),
                    OsStr::new("--c"),
                    OsStr::new("--validate"),
                    OsStr::new("32"),
                ],
            );
            let report = json(&output.stdout);
            let validation = &report["validation"];
            assert_eq!(code(&output), 0, "{name}: {validation}");
            assert_eq!(validation["matched_inputs"], 32);
            let c = &report["decompiled"];
            if name == "overlap" {
                assert_eq!(c["dialect"], "evidence");
                continue;
            }
            let source = c["source"].as_str().unwrap();
            assert_eq!(
                c["dialect"], "c",
                "{name}: {source}\n{}",
                report["engines"]["decompiler"]["value"]
            );
            assert!(source.contains(&format!("__{symbol}(")), "{source}");
            let ast = &c["ast"];
            let ids = ast["signature"]["parameters"].as_array().unwrap();
            assert_eq!(ids.len(), parameters);
            let fifth = ids[4].as_u64().unwrap() as usize;
            assert_eq!(ast["variables"][fifth]["name"], "arg5");
            assert_eq!(
                ast["variables"][fifth]["width"],
                if parameters == 8 { "w64" } else { "w32" }
            );
            assert_eq!(
                source.contains("arg5 = "),
                matches!(name, "overwrite" | "conditional" | "partial"),
                "{source}"
            );
            if name == "partial" {
                assert!(source.contains("arg5 & 0xffff0000ULL"), "{source}");
            }
            assert_eq!(
                source.contains("DT_CALCRECT"),
                name == "overwrite",
                "{source}"
            );
            if parameters == 8 {
                assert!(source.contains("arg5, arg6, arg7, arg8)"), "{source}");
            }
        }
    }
}

#[test]
fn c_preview_folds_register_constants_at_outgoing_stack_stores() {
    use pe_builder::{CODE, Import, PeBuilder};

    let work = Workspace::new("outgoing register constants");
    let binary = binary();
    let constant = [0x41, 0xba, 0x21, 0x04, 0, 0]; // mov r10d, 0x421
    let dynamic = [0x41, 0x89, 0xca]; // mov r10d, ecx
    let overwrite = [
        0x45, 0x89, 0xd0, // mov r8d, r10d
        0x41, 0xba, 0x00, 0x04, 0, 0, // mov r10d, 0x400
    ];
    let cases: [(&str, &[u8], &[u8]); 4] = [
        ("overwritten", &constant, &overwrite),
        ("register-scheduled", &constant, &overwrite),
        ("reloaded", &constant, &[0x44, 0x8b, 0x44, 0x24, 0x20]), // mov r8d, [rsp+32]
        ("dynamic", &dynamic, &[]),
    ];
    for (name, setup, after_store) in cases {
        let mut code_bytes = vec![0x48, 0x83, 0xec, 0x38]; // sub rsp, 56
        let scheduled = name == "register-scheduled";
        let fold = scheduled || name == "overwritten";
        if !fold {
            code_bytes.extend([0x49, 0x89, 0xc9]); // mov r9, rcx
        }
        let load_offset = code_bytes.len();
        if scheduled {
            code_bytes.extend([0x4c, 0x8b, 0x1d, 0, 0, 0, 0]); // mov r11, [rip + slot]
        }
        let setup_offset = code_bytes.len();
        code_bytes.extend_from_slice(setup);
        let store_offset = code_bytes.len();
        code_bytes.extend([0x44, 0x89, 0x54, 0x24, 0x20]); // mov [rsp+32], r10d
        code_bytes.extend_from_slice(after_store);
        let call_offset = code_bytes.len();
        let displacement = if scheduled {
            code_bytes.extend([0x41, 0xff, 0xd3]); // call r11
            load_offset + 3
        } else {
            code_bytes.extend([0xff, 0x15, 0, 0, 0, 0]); // call qword ptr [rip + slot]
            call_offset + 2
        };
        code_bytes.extend([0x48, 0x83, 0xc4, 0x38, 0xc3]); // add rsp, 56; ret

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &code_bytes, CODE);
        builder
            .image_base(IMAGE_BASE)
            .entry(text, 0)
            .import("user32.dll", &[Import::named("DrawTextW")]);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let slot = built.layout.imports[0].slots[0].slot_rva;
        let displacement_offset = entry + u32::try_from(displacement).unwrap();
        let relative = i32::try_from(i64::from(slot) - i64::from(displacement_offset + 4)).unwrap();
        built.patch(displacement_offset, &relative.to_le_bytes());
        let file = work.write(&format!("{name}.exe"), &built.bytes);
        let output = run(
            &binary,
            [
                file.as_os_str(),
                OsStr::new("--c"),
                OsStr::new("--validate"),
                OsStr::new("32"),
            ],
        );
        let report = json(&output.stdout);
        assert_eq!(code(&output), 0, "{name}: {}", report["validation"]);
        assert_eq!(report["validation"]["matched_inputs"], 32);
        let view = &report["decompiled"];
        let source = view["source"].as_str().unwrap();
        assert_eq!(view["dialect"], "c", "{name}: {source}");
        assert_eq!(source.contains("local_18"), !fold, "{name}: {source}");

        let ast = &view["ast"];
        let va = |offset| IMAGE_BASE + u64::from(entry) + offset as u64;
        let elided = ast["elided"].as_array().unwrap();
        if scheduled {
            assert!(
                elided
                    .iter()
                    .any(|item| { item["va"] == va(load_offset) && item["reason"] == "folded" })
            );
        }
        assert_eq!(
            elided
                .iter()
                .any(|item| item["va"] == va(store_offset) && item["reason"] == "folded"),
            fold
        );
        if fold {
            let parameters = ast["signature"]["parameters"].as_array().unwrap();
            assert_eq!(parameters.len(), 4);
            let placeholder = parameters[2].as_u64().unwrap() as usize;
            assert_eq!(ast["variables"][placeholder]["width"], "w64");
            assert_eq!(source.matches("arg3").count(), 1, "{source}");
            let call_line = source
                .lines()
                .find(|line| {
                    line.contains("__DrawTextW(") && !line.trim_start().starts_with("extern")
                })
                .unwrap();
            assert_eq!(call_line.matches("0x421ULL").count(), 2, "{call_line}");
            let mut folded = vec![setup_offset, store_offset];
            if scheduled {
                folded.push(load_offset);
            }
            assert!(ast["exprs"].as_array().unwrap().iter().any(|expr| {
                let origins = expr["origins"].as_array().unwrap();
                origins.iter().any(|origin| origin["va"] == va(call_offset))
                    && folded.iter().copied().all(|offset| {
                        origins
                            .iter()
                            .any(|origin| origin["va"] == va(offset) && origin["role"] == "folded")
                    })
            }));
        }
    }
}

#[test]
fn c_preview_reads_only_file_backed_image_bytes_in_a_private_frame() {
    use pe_builder::{CODE, DATA, PeBuilder, RDATA};

    let workspace = Workspace::new("framed read-only image loads");
    let binary = binary();
    for (name, flags, virtual_size, offset) in [
        ("read_only", RDATA, 4, 0),
        ("writable", DATA, 4, 0),
        ("executable", CODE, 4, 0),
        ("section_end", RDATA, 4, 1),
        ("zero_fill", RDATA, 0x400, 0x200),
    ] {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(
            ".text",
            &[
                0x48, 0x83, 0xec, 32, // sub rsp,32
                0xc7, 0x44, 0x24, 8, 0, 0, 0, 0, // mov dword [rsp+8],0
                0x4c, 0x8d, 0x1d, 0, 0, 0, 0, // lea r11,[rip+data]
                0x45, 0x31, 0xd2, // xor r10d,r10d
                0x43, 0x8a, 0x04, 0x13, // loop: mov al,[r11+r10]
                0x42, 0x88, 0x44, 0x14, 8, // mov [rsp+r10+8],al
                0x41, 0xff, 0xc2, // inc r10d
                0x41, 0x83, 0xfa, 4, // cmp r10d,4
                0x72, 0xee, // jb loop
                0x8b, 0x44, 0x24, 8, // mov eax,[rsp+8]
                0x48, 0x83, 0xc4, 32, 0xc3, // add rsp,32; ret
            ],
            CODE,
        );
        let data = builder.section_with_virtual_size(".rdata", b"test", virtual_size, flags);
        let start = builder.section_rva(data) + offset;
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let displacement = i32::try_from(i64::from(start) - i64::from(entry + 19)).unwrap();
        built.patch(entry + 15, &displacement.to_le_bytes());
        let file = workspace.write(&format!("{name}.exe"), &built.bytes);
        let output = run(
            &binary,
            [file.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        assert_eq!(report["win64_frame"]["partial"], false, "{name}");
        let view = &report["decompiled"];
        let source = view["source"].as_str().unwrap();
        if name == "read_only" {
            assert_eq!(view["dialect"], "c", "{name}: {source}");
            assert!(source.contains("uint8_t local_18[4];"), "{source}");
            assert!(source.contains("load_u8("), "{source}");
            assert!(
                source.contains(&format!("aletheia_image_address((uint32_t){start:#x}ULL)")),
                "{source}"
            );
        } else {
            assert_eq!(view["dialect"], "evidence", "{name}: {source}");
        }
    }
}

#[test]
fn c_preview_projects_only_initialized_read_only_home_call_buffers() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("read-only home call buffers");
    let executable = binary();
    for (name, start, initialized, conditional, writes, accepted) in [
        ("complete", 16, true, false, false, true),
        ("unwritten_word", 16, false, false, false, false),
        ("conditional_word", 16, true, true, false, false),
        ("incoming_boundary", 38, true, false, false, false),
        ("write_through", 16, true, false, true, false),
        ("local_write_through", -24, true, false, true, true),
    ] {
        let displacement = u8::try_from(56 + start).unwrap();
        let mut bytes = vec![0x48, 0x83, 0xec, 56]; // sub rsp,56
        if !writes {
            bytes.extend([0xc7, 0x44, 0x24, 40, 0x34, 0x12, 0, 0]); // mov dword [rsp+40],0x1234
        }
        bytes.extend([0x66, 0xc7, 0x44, 0x24, displacement, 0x0e, 0x33]); // first seed word
        if conditional {
            bytes.extend([0x85, 0xc9, 0x74, 7]); // test ecx,ecx; je past the second word
        }
        if initialized {
            bytes.extend([0x66, 0xc7, 0x44, 0x24, displacement + 2, 0x78, 0x56]);
        }
        bytes.extend([
            0x66,
            0xc7,
            0x44,
            0x24,
            displacement + 4,
            0xbc,
            0x9a, // third seed word
            0x48,
            0x8d,
            0x4c,
            0x24,
            displacement, // lea rcx,[rsp+seed]
        ]);
        append_near_call(&mut bytes, 0x60);
        if !writes {
            bytes.extend([0x03, 0x44, 0x24, 40]); // add eax,[rsp+40]
        }
        bytes.extend([0x48, 0x83, 0xc4, 56, 0xc3]); // add rsp,56; ret
        bytes.resize(0x60, 0xcc);
        if writes {
            bytes.extend([
                0xc7, 0x01, 6, 0, 0, 0, // mov dword [rcx],6
                0x66, 0xc7, 0x41, 4, 7, 0, // mov word [rcx+4],7
            ]);
        }
        bytes.extend([
            0x8b, 0x01, // mov eax,[rcx]
            0x0f, 0xb7, 0x51, 4, // movzx edx,word [rcx+4]
            0x01, 0xd0, 0xc3, // add eax,edx; ret
        ]);

        let mut pe = PeBuilder::pe32_plus();
        let text = pe.section(".text", &bytes, CODE);
        pe.entry(text, 0);
        let path = workspace.write(&format!("{name}.exe"), &pe.build().bytes);
        let output = run(
            &executable,
            [path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        if writes {
            let argument = &report["win64_frame"]["call_sites"][0]["arguments"][0];
            assert_eq!(argument["writes_before_read"], true, "{name}: {argument}");
            assert_eq!(argument["relocatable_pointer"], true, "{name}: {argument}");
        }
        let view = &report["decompiled"];
        let source = view["source"].as_str().unwrap();
        assert_eq!(
            view["dialect"],
            if accepted { "c" } else { "evidence" },
            "{name}: {source}"
        );
        if name == "complete" {
            assert!(source.contains("uint8_t local_home_10[6];"), "{source}");
            assert!(source.contains("uint32_t local_10;"), "{source}");
            assert!(source.contains("(void *)&local_home_10[0]"), "{source}");
        }
    }
}

#[test]
fn c_preview_preserves_spills_across_bounded_relocated_copies() {
    use pe_builder::{CODE, DATA, Import, PeBuilder, RDATA};

    let workspace = Workspace::new("bounded image copy spills");
    let executable = binary();
    for (name, flags, offset, accepted) in [
        ("full_span", DATA, 16, true),
        ("crosses_section", DATA, 30, false),
        ("read_only_destination", RDATA, 16, false),
        ("absolute_destination", DATA, 16, false),
        ("variable_size", DATA, 16, false),
        ("unconfined_prior_write", DATA, 16, false),
    ] {
        let mut bytes = vec![
            0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8],rcx
            0x48, 0x83, 0xec, 40, // sub rsp,40
        ];
        if name == "unconfined_prior_write" {
            bytes.extend([0xc6, 0x02, 0]); // mov byte [rdx],0
        }
        if name == "variable_size" {
            bytes.extend([0x41, 0x89, 0xd0]); // mov r8d,edx
        } else {
            bytes.extend([0x41, 0xb8, 6, 0, 0, 0]); // mov r8d,6
        }
        bytes.extend([0x48, 0x8d, 0x15]); // lea rdx,[rip+source]
        let source_operand = bytes.len() as u32;
        bytes.extend([0; 4]);
        let absolute = name == "absolute_destination";
        bytes.extend(if absolute {
            &[0x48, 0xb9][..]
        } else {
            &[0x48, 0x8d, 0x0d]
        });
        let destination_operand = bytes.len() as u32;
        bytes.extend([0; 4]);
        if absolute {
            bytes.extend([0; 4]);
        }
        bytes.extend([0xff, 0x15]); // call qword [rip+IAT]
        let import_operand = bytes.len() as u32;
        bytes.extend([0; 4]);
        bytes.extend([
            0x48, 0x8b, 0x44, 0x24, 48, // mov rax,[rsp+48]
            0x48, 0x83, 0xc4, 40, 0xc3, // add rsp,40; ret
        ]);

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        let data = builder.section(".data", &[0; 32], flags);
        let data_rva = builder.section_rva(data);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        builder.import("VCRUNTIME140.dll", &[Import::named("memcpy")]);
        let mut pe = builder.build();
        let entry = pe.layout.entry_rva;
        let slot = pe.layout.imports[0].slots[0].slot_rva;
        let patch = |pe: &mut pe_builder::BuiltPe, operand: u32, target: u32| {
            let rva = entry + operand;
            let delta = i32::try_from(i64::from(target) - i64::from(rva + 4)).unwrap();
            pe.patch(rva, &delta.to_le_bytes());
        };
        patch(&mut pe, source_operand, data_rva);
        if absolute {
            pe.patch(
                entry + destination_operand,
                &(IMAGE_BASE + u64::from(data_rva + offset)).to_le_bytes(),
            );
        } else {
            patch(&mut pe, destination_operand, data_rva + offset);
        }
        patch(&mut pe, import_operand, slot);

        let file = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(&executable, [file.as_os_str(), OsStr::new("--c")]);
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        let source = view["source"].as_str().unwrap();
        assert_eq!(
            view["dialect"],
            if accepted { "c" } else { "evidence" },
            "{name}: {source}"
        );
        if accepted {
            assert!(
                source.contains("aletheia_import_vcruntime140__memcpy("),
                "{source}"
            );
            assert!(source.contains("local_home_8"), "{source}");
        }
    }
}

#[test]
fn c_preview_links_read_only_strings_without_changing_call_arguments() {
    use pe_builder::{CODE, DATA, Import, PeBuilder, RDATA};

    let work = Workspace::new("address linked import strings");
    let binary = binary();
    let cases = [
        (
            "MessageBoxA",
            b"Narrow */\n\"/*??/\0".to_vec(),
            r#""Narrow * /\n\"/ *\?\?/""#,
            true,
        ),
        (
            "MessageBoxW",
            "Wide */\t\"雪\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect(),
            r#"u"Wide * /\t\"\x96ea""#,
            true,
        ),
        (
            "MessageBoxA",
            b"No terminator".to_vec(),
            "No terminator",
            false,
        ),
    ];
    for (index, (symbol, text, expected, linked)) in cases.into_iter().enumerate() {
        let mut builder = PeBuilder::pe32_plus();
        let code_section = builder.section(
            ".text",
            &[
                0x48, 0x83, 0xec, 0x28, // sub rsp, 40
                0x31, 0xc9, // xor ecx, ecx
                0x48, 0x8d, 0x15, 0, 0, 0, 0, // lea rdx, [rip + text]
                0x4c, 0x8d, 0x05, 0, 0, 0, 0, // lea r8, [rip + caption]
                0x45, 0x31, 0xc9, // xor r9d, r9d
                0xff, 0x15, 0, 0, 0, 0, // call qword ptr [rip + slot]
                0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 40; ret
            ],
            CODE,
        );
        let data = builder.section(".rdata", &text, RDATA);
        let writable = builder.section(".data", b"Writable caption\0", DATA);
        let text = builder.section_rva(data);
        let caption = builder.section_rva(writable);
        builder
            .image_base(IMAGE_BASE)
            .entry(code_section, 0)
            .import("user32.dll", &[Import::named(symbol)]);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let slot = built.layout.imports[0].slots[0].slot_rva;
        for (offset, target) in [(9, text), (16, caption), (25, slot)] {
            let displacement =
                i32::try_from(i64::from(target) - i64::from(entry + offset + 4)).unwrap();
            built.patch(entry + offset, &displacement.to_le_bytes());
        }
        let fixture = work.write(&format!("literal-{index}.exe"), &built.bytes);
        let output = run(
            &binary,
            [
                fixture.as_os_str(),
                OsStr::new("--c"),
                OsStr::new("--validate"),
                OsStr::new("16"),
            ],
        );
        let report = json(&output.stdout);
        assert_eq!(code(&output), 0, "{}", report["validation"]);
        assert_eq!(report["validation"]["matched_inputs"], 16);
        let c = &report["decompiled"];
        assert_eq!(
            c["dialect"], "c",
            "{}",
            report["engines"]["decompiler"]["value"]
        );
        let source = c["source"].as_str().unwrap();
        assert_eq!(source.contains(expected), linked, "{source}");
        assert!(!source.contains("Writable caption"));
        assert!(source.contains(&format!("aletheia_image_address((uint32_t){text:#x}ULL)")));
        assert!(source.contains(&format!(
            "aletheia_image_address((uint32_t){caption:#x}ULL)"
        )));
        let linked_tokens: Vec<_> = c["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|token| token.get("target_va").is_some())
            .collect();
        assert_eq!(linked_tokens.len(), usize::from(linked));
        if let [token] = linked_tokens.as_slice() {
            let va = IMAGE_BASE + u64::from(text);
            assert_eq!(token["target_va"], va);
            assert!(source.contains(&format!(
                "aletheia_image_address((uint32_t){text:#x}ULL) /*"
            )));
            let start = token["start"].as_u64().unwrap() as usize;
            let length = token["len"].as_u64().unwrap() as usize;
            assert_eq!(
                &source[start..start + length],
                format!("/* {expected} @ {va:#x} */")
            );
            let expr = token["expr"].as_u64().unwrap() as usize;
            let lea = IMAGE_BASE + u64::from(entry) + 6;
            assert!(
                c["ast"]["exprs"][expr]["origins"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|origin| origin["va"] == lea && origin["role"] == "folded")
            );
        }
    }
}

#[test]
fn c_preview_binds_indirect_local_calls_with_read_only_pointer_evidence() {
    use pe_builder::{CODE, DATA, PeBuilder, RDATA};

    let work = Workspace::new("indirect local calls");
    let binary = binary();
    for (name, indexed, writable, nonvolatile) in [
        ("register", false, false, false),
        ("indexed", true, false, false),
        ("writable", false, true, false),
        ("unsaved-nonvolatile", false, false, true),
    ] {
        let mut caller = vec![0x48, 0x83, 0xec, 0x28]; // sub rsp, 40
        if indexed {
            caller.extend([0x4c, 0x8d, 0x15, 0, 0, 0, 0]); // lea r10, [rip + root]
            caller.extend([0x4d, 0x8b, 0x12]); // mov r10, [r10]
            caller.extend([0xba, 1, 0, 0, 0]); // mov edx, 1
            caller.extend([0x41, 0xff, 0x14, 0xd2]); // call [r10 + rdx*8]
        } else if nonvolatile {
            caller.extend([0x48, 0x8b, 0x1d, 0, 0, 0, 0]); // mov rbx, [rip + root]
            caller.extend([0x48, 0x89, 0xda]); // mov rdx, rbx
            caller.extend([0xff, 0xd3]); // call rbx, then return without restoring RBX
        } else {
            caller.extend([0x4c, 0x8b, 0x1d, 0, 0, 0, 0]); // mov r11, [rip + root]
            caller.extend([0x4c, 0x89, 0xda]); // mov rdx, r11, also used as an argument
            caller.extend([0x41, 0xff, 0xd3]); // call r11
        }
        caller.extend([0x48, 0x83, 0xc4, 0x28, 0xc3]); // add rsp, 40; ret
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &caller, CODE);
        let callee = builder.section(
            ".callee",
            if indexed {
                &[0x8b, 0xc1, 0xc3] // mov eax, ecx; ret
            } else {
                &[0x48, 0x8b, 0xc2, 0x48, 0x31, 0xc8, 0xc3] // mov rax, rdx; xor rax, rcx; ret
            },
            CODE,
        );
        let root = builder.section(".root", &[0; 8], if writable { DATA } else { RDATA });
        let table = builder.section(".table", &[0; 16], RDATA);
        let callee = builder.section_rva(callee);
        let root = builder.section_rva(root);
        let table = builder.section_rva(table);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let mut built = builder.build();
        let entry = built.layout.entry_rva;
        let displacement = i32::try_from(i64::from(root) - i64::from(entry + 11)).unwrap();
        built.patch(entry + 7, &displacement.to_le_bytes());
        built.patch(
            root,
            &(IMAGE_BASE + u64::from(if indexed { table } else { callee })).to_le_bytes(),
        );
        let callee_va = IMAGE_BASE + u64::from(callee);
        built.patch(table + 8, &callee_va.to_le_bytes());

        let fixture = work.write(&format!("{name}.exe"), &built.bytes);
        let output = run(
            &binary,
            [
                fixture.as_os_str(),
                OsStr::new("--c"),
                OsStr::new("--ir"),
                OsStr::new("--validate"),
                OsStr::new("32"),
            ],
        );
        let report = json(&output.stdout);
        let validation = &report["validation"];
        let c = &report["decompiled"];
        let source = c["source"].as_str().unwrap();
        if writable {
            assert_eq!(code(&output), 1, "{validation}");
            assert_eq!(c["dialect"], "evidence");
            assert_eq!(validation["outcome"]["status"], "inconclusive");
            assert!(!source.contains("aletheia_call_"));
        } else if nonvolatile {
            assert_eq!(code(&output), 0, "{name}: {validation}");
            assert_eq!(report["ir"]["indirect_targets"][0]["target_va"], callee_va);
            assert_eq!(c["dialect"], "evidence", "{name}: {source}");
            assert!(!source.contains("aletheia_call_"));
        } else {
            assert_eq!(code(&output), 0, "{name}: {validation}");
            assert_eq!(c["dialect"], "c", "{name}: {source}");
            assert_eq!(validation["matched_inputs"], 32);
            let hook = format!("aletheia_call_{callee:x}(");
            assert!(source.contains(&hook), "{source}");
            assert!(!source.contains("load_u64"));
            let proof = &report["ir"]["indirect_targets"][0];
            assert_eq!(proof["target_va"], callee_va);
            let pointer_read = IMAGE_BASE + u64::from(entry) + if indexed { 11 } else { 4 };
            assert_eq!(proof["pointer_slots"][0]["reads"][0]["va"], pointer_read);
            if indexed {
                assert!(
                    c["ast"]["elided"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|item| item["va"] == pointer_read && item["reason"] == "folded")
                );
            } else {
                assert!(source.contains(&format!("{callee_va:#x}ULL")), "{source}");
            }
        }
    }
}

fn append_near_call(code: &mut Vec<u8>, target: i32) {
    let after = i32::try_from(code.len()).unwrap() + 5;
    code.push(0xe8);
    code.extend((target - after).to_le_bytes());
}

#[test]
fn c_preview_proves_recursive_integer_call_components() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("recursive integer calls");
    let executable = binary();
    for (name, mutual, has_base, live_volatile) in [
        ("self_call", false, true, false),
        ("mutual_call", true, true, false),
        ("without_base", false, false, false),
        ("unproved_member", true, true, true),
    ] {
        let mut bytes = Vec::new();
        if has_base {
            bytes.extend([0x85, 0xc9]); // test ecx,ecx
            bytes.extend([0x74, 0x11]); // je base
        }
        bytes.extend([0x48, 0x83, 0xec, 40]); // sub rsp,40
        bytes.extend([0x83, 0xe9, 1]); // sub ecx,1
        append_near_call(&mut bytes, if mutual { 0x40 } else { 0 });
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        if has_base {
            bytes.extend([0x48, 0xb8, 7, 0, 0, 0, 1, 0, 0, 0, 0xc3]); // mov rax,0x100000007; ret
        }
        if mutual {
            bytes.resize(0x40, 0xcc);
            bytes.extend([0x48, 0x83, 0xec, 40]); // sub rsp,40
            append_near_call(&mut bytes, 0);
            if live_volatile {
                bytes.extend([0x4c, 0x89, 0xd0]); // mov rax,r10
            }
            bytes.extend([0x83, 0xc0, 1]); // add eax,1, leaving a 32-bit result
            bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        }

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let pe = builder.build();
        let entry = pe.layout.entry_rva;
        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(
            &executable,
            [path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let frame = &report["win64_frame"];
        let view = &report["decompiled"];
        let proved = has_base && !live_volatile;
        assert_eq!(
            view["dialect"],
            if proved { "c" } else { "evidence" },
            "{name}: {view}"
        );
        if !proved {
            assert!(frame.get("call_sites").is_none(), "{name}: {frame}");
            continue;
        }
        let site = &frame["call_sites"][0];
        assert_eq!(site["closed_integer_summary"], true, "{name}: {site}");
        assert_eq!(site["target_rva"], entry + if mutual { 0x40 } else { 0 });
        assert_eq!(
            site["observed_result"]["width"],
            if mutual { "w32" } else { "w64" }
        );
        assert_eq!(site["arguments"][0]["register"]["part"], "low32");
        if mutual {
            let child = &frame["call_functions"][0];
            assert_eq!(child["entry_rva"], entry + 0x40);
            assert_eq!(child["call_sites"][0]["target_rva"], entry);
            assert_eq!(child["call_sites"][0]["closed_integer_summary"], true);
            assert_eq!(child["call_sites"][0]["observed_result"]["width"], "w64");
        }
    }
}

#[test]
fn c_preview_requires_private_spills_across_recursive_calls() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("recursive spills");
    let executable = binary();
    for (name, spill, expected) in [("outgoing_home", 0, "evidence"), ("own_home", 48, "c")] {
        let mut bytes = vec![
            0x89, 0x4c, 0x24,
            8, // mov [rsp+8],ecx, which uses the parent's outgoing home area
            0x85, 0xc9, // test ecx,ecx
            0x74, 0, // je base
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x89, 0x4c, 0x24, spill, // mov [rsp+spill],ecx
            0x83, 0xe9, 1, // sub ecx,1
        ];
        append_near_call(&mut bytes, 0);
        bytes.extend([0x03, 0x44, 0x24, spill]); // add eax,[rsp+spill]
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes[7] = u8::try_from(bytes.len() - 8).unwrap();
        bytes.extend([0xb8, 1, 0, 0, 0, 0xc3]); // base: mov eax,1; ret
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &executable,
            [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let frame = &report["win64_frame"];
        assert_eq!(frame["partial"], false, "{name}: {frame}");
        let view = &report["decompiled"];
        assert_eq!(view["dialect"], expected, "{name}: {view}");
        assert_eq!(
            frame["call_sites"][0]["closed_integer_summary"].as_bool(),
            (spill != 0).then_some(true)
        );
    }
}

#[test]
fn c_preview_checks_recursive_nonvolatile_home_save_paths() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("recursive nonvolatile saves");
    let executable = binary();
    for (name, slot, corruption, restore, expected) in [
        ("conditional_home", 48, false, true, "c"),
        ("outgoing_home", 0, false, true, "evidence"),
        ("partial_overwrite", 48, true, true, "evidence"),
        ("restore_bypassed", 48, false, false, "evidence"),
    ] {
        let mut bytes = vec![
            0x85, 0xc9, 0x74, 0, // test ecx,ecx; je base
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x48, 0x89, 0x5c, 0x24, slot, // mov [rsp+slot],rbx
            0x89, 0xcb, 0xff, 0xc9, // mov ebx,ecx; dec ecx
        ];
        append_near_call(&mut bytes, 0);
        bytes.extend([0x01, 0xd8]); // add eax,ebx
        if corruption {
            bytes.extend([0x89, 0x44, 0x24, slot + 4]); // mov [rsp+slot+4],eax
        }
        if restore {
            bytes.extend([0x48, 0x8b, 0x5c, 0x24, slot]); // mov rbx,[rsp+slot]
        }
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes[3] = u8::try_from(bytes.len() - 4).unwrap();
        bytes.extend([0x33, 0xc0, 0xc3]); // base: xor eax,eax; ret

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &executable,
            [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        assert_eq!(
            report["decompiled"]["dialect"], expected,
            "{name}: {report}"
        );
        assert_eq!(
            report["win64_frame"]["call_sites"][0]["closed_integer_summary"].as_bool(),
            (expected == "c").then_some(true),
            "{name}: {}",
            report["win64_frame"]
        );
    }
}

#[test]
fn c_preview_preserves_both_hardware_division_results_and_faults() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("paired division results");
    for (name, divisor) in [("proved", -7_i32), ("zero", 0), ("overflow", -1)] {
        let mut bytes = vec![0x8b, 0xc1, 0x99, 0x41, 0xb8]; // mov eax,ecx; cdq; mov r8d,imm
        bytes.extend(divisor.to_le_bytes());
        bytes.extend([
            0x41, 0xf7, 0xf8, // idiv r8d
            0x8b, 0xca, // mov ecx,edx
            0x48, 0xc1, 0xe1, 32, // shl rcx,32
            0x48, 0x09, 0xc8, // or rax,rcx
            0xc3, // ret
        ]);
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &binary(),
            [fixture.as_os_str(), OsStr::new("--ir"), OsStr::new("--c")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        assert_eq!(view["dialect"], "c", "{view}");
        let source = view["source"].as_str().unwrap();
        assert!(source.contains("_dividend / div_"), "{source}");
        assert!(source.contains("_dividend % div_"), "{source}");
        assert_eq!(source.contains("aletheia_x64_divide_error"), divisor != -7);
        if divisor != -7 {
            assert!(source.contains("_divisor == 0 || ("), "{source}");
            assert!(source.contains("(-2147483647 - 1)"), "{source}");
            assert!(source.contains("_divisor != 0) : (void)("), "{source}");
        }
    }
}

#[test]
fn c_preview_keeps_a_divide_fault_when_both_outputs_are_dead() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("divide fault with dead outputs");
    for (name, divide, expected) in [
        ("register", &[0x41, 0xf7, 0xf0][..], "c"), // div r8d
        ("uninitialized", &[0xf7, 0x74, 0x24, 0x10], "evidence"), // div [rsp+16]
    ] {
        let mut bytes = vec![
            0x44, 0x8b, 0xc2, // mov r8d,edx
            0x8b, 0xc1, // mov eax,ecx
            0x33, 0xd2, // xor edx,edx
        ];
        bytes.extend(divide);
        bytes.extend([0xb8, 7, 0, 0, 0, 0xc3]); // mov eax,7; ret
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &binary(),
            [fixture.as_os_str(), OsStr::new("--ir"), OsStr::new("--c")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let view = &json(&output.stdout)["decompiled"];
        assert_eq!(view["dialect"], expected, "{view}");
        if expected == "c" {
            let source = view["source"].as_str().unwrap();
            assert!(
                source.contains("_divisor == 0 ? aletheia_x64_divide_error(0u) : (void)0"),
                "{source}"
            );
            assert!(!source.contains("_dividend /") && !source.contains("_dividend %"));
        }
    }
}

#[test]
fn c_preview_joins_only_fully_initialized_private_stack_fields() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("joined stack fields");
    let prefix = [
        0x48, 0x83, 0xec, 24, // sub rsp, 24
        0x89, 0x0c, 0x24, // mov [rsp], ecx
    ];
    let return_pair = [
        0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp]
        0x48, 0x83, 0xc4, 24, // add rsp, 24
        0xc3,
    ];
    for (name, stores, expected, shift) in [
        ("dwords", &[0x89, 0x54, 0x24, 4][..], "c", 32),
        // mov [rsp+4], dx; mov [rsp+6], r8w
        (
            "words",
            &[0x66, 0x89, 0x54, 0x24, 4, 0x66, 0x44, 0x89, 0x44, 0x24, 6],
            "c",
            48,
        ),
        ("hole", &[0x89, 0x54, 0x24, 5], "evidence", 0),
        // test r8d, r8d; je read; mov [rsp+4], edx
        (
            "uninitialized_edge",
            &[0x45, 0x85, 0xc0, 0x74, 4, 0x89, 0x54, 0x24, 4],
            "evidence",
            0,
        ),
        // mov [rsp+4], edx; mov [rsp+3], dl
        (
            "straddled_store",
            &[0x89, 0x54, 0x24, 4, 0x88, 0x54, 0x24, 3],
            "evidence",
            0,
        ),
        // lea r9, [rsp]; mov [rsp+4], edx; mov [r9], edx
        (
            "aliased_write",
            &[
                0x4c, 0x8d, 0x0c, 0x24, 0x89, 0x54, 0x24, 4, 0x41, 0x89, 0x11,
            ],
            "evidence",
            0,
        ),
    ] {
        let bytes = [prefix.as_slice(), stores, &return_pair].concat();
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &binary(),
            [fixture.as_os_str(), OsStr::new("--ir"), OsStr::new("--c")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        assert_eq!(view["dialect"], expected, "{name}: {view}");
        if shift != 0 {
            let source = view["source"].as_str().unwrap();
            assert!(
                source.contains(&format!(" << {shift})")),
                "{name}: {source}"
            );
            assert!(!source.contains("load_u64"), "{name}: {source}");
        }
    }
}

#[test]
fn c_preview_copies_initialized_stack_bytes_in_forward_order() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("repeat byte stack copy");
    let setup = [
        0x56, 0x57, // push rsi; push rdi
        0x48, 0x83, 0xec, 16, // sub rsp,16
        0x48, 0x89, 0x14, 0x24, // mov [rsp],rdx
        0x4c, 0x89, 0x44, 0x24, 8, // mov [rsp+8],r8
        0x48, 0x8d, 0x04, 0x24, // lea rax,[rsp]
        0x48, 0x89, 0xc6, // mov rsi,rax
        0x48, 0x89, 0xcf, // mov rdi,rcx
        0xb9, 16, 0, 0, 0, // mov ecx,16
        0xf3, 0xa4, // rep movsb
        0x48, 0x31, 0xc0, // xor rax,rax
        0x48, 0x83, 0xc4, 16, // add rsp,16
        0x5f, 0x5e, 0xc3, // pop rdi; pop rsi; ret
    ];
    for (name, address, inserted, expected) in [
        ("abi", 30, &[][..], "c"),
        ("cld", 30, &[0xfc], "c"),
        ("home_reload", 30, &[], "c"),
        ("cld_too_late", 32, &[0xfc], "evidence"),
        ("backwards", 30, &[0xfd], "evidence"),
        (
            "skip_cld",
            15,
            &[0x45, 0x85, 0xc9, 0x74, 1, 0xfc],
            "evidence",
        ),
        ("aliased_destination", 25, &[0x48, 0x89, 0xf7], "evidence"), // mov rdi,rsi before count
        ("escaped_source", 25, &[0x48, 0x89, 0x07], "evidence"),      // mov [rdi],rax
        ("unknown_count", 30, &[0x44, 0x89, 0xc9], "evidence"),       // mov ecx,r9d
        ("uninitialized", 30, &[], "evidence"),
        // Overwrite the default return after observing the advanced RDI.
        ("live_destination", 35, &[0x48, 0x89, 0xf8], "evidence"),
    ] {
        let mut bytes = [&setup[..address], inserted, &setup[address..]].concat();
        if name == "uninitialized" {
            bytes[10..15].fill(0x90);
        }
        if name == "home_reload" {
            bytes.splice(22..25, [0x48, 0x8b, 0x7c, 0x24, 40]); // mov rdi,[rsp+40]
            bytes.splice(0..0, [0x48, 0x89, 0x4c, 0x24, 8]); // mov [rsp+8],rcx
        }
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &binary(),
            [fixture.as_os_str(), OsStr::new("--ir"), OsStr::new("--c")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        assert_eq!(view["dialect"], expected, "{name}: {view}");
        if expected == "c" {
            let source = view["source"].as_str().unwrap();
            assert_eq!(source.matches("store_u8(").count(), 17, "{source}");
            let first = source.find("+ 7ULL").unwrap();
            let second = source.find("+ 8ULL").unwrap();
            assert!(first < second, "{source}");
        }
    }
}

#[test]
fn c_preview_checks_fixed_pointer_effects_across_recursive_calls() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("recursive pointer effects");
    let executable = binary();
    for (name, setup, expected) in [
        ("forwarded", &[0x90; 5][..], "c"),
        ("advancing", &[0x48, 0x8d, 0x52, 4, 0x90], "evidence"),
        ("local_frame", &[0x48, 0x8d, 0x54, 0x24, 32], "evidence"),
    ] {
        let mut bytes = vec![
            0x85, 0xc9, 0x74, 0, // test ecx,ecx; je base
            0x83, 0x3a, 0, 0x74, 0, // cmp dword ptr [rdx],0; je base
            0x83, 0x2a, 1, // sub dword ptr [rdx],1
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0xff, 0xc9, // dec ecx
        ];
        bytes.extend_from_slice(setup);
        append_near_call(&mut bytes, 0);
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes[3] = u8::try_from(bytes.len() - 4).unwrap();
        bytes[8] = u8::try_from(bytes.len() - 9).unwrap();
        bytes.extend([0x33, 0xc0, 0xc3]); // base: xor eax,eax; ret

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &executable,
            [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        assert_eq!(
            report["decompiled"]["dialect"], expected,
            "{name}: {report}"
        );
        let call = &report["win64_frame"]["call_sites"][0];
        if expected == "c" {
            assert_eq!(call["closed_integer_summary"], true, "{call}");
            assert_eq!(call["pointer_memory"]["reads"], true, "{call}");
            assert_eq!(call["pointer_memory"]["writes"], true, "{call}");
            let pointer = &call["arguments"][1];
            assert_eq!(pointer["minimum_object_size"], 4, "{call}");
            assert!(pointer.get("relocatable_pointer").is_none(), "{call}");
        } else {
            assert!(call.get("closed_integer_summary").is_none(), "{call}");
            assert!(call.get("pointer_memory").is_none(), "{call}");
        }
    }
}

#[test]
fn c_preview_carries_effects_into_a_recursive_forwarder() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("recursive effect forwarding");
    let mut bytes = vec![
        0x85, 0xc9, 0x74, 0, // test ecx,ecx; je base
        0x48, 0x83, 0xec, 40, // sub rsp,40
    ];
    append_near_call(&mut bytes, 64);
    bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
    bytes[3] = u8::try_from(bytes.len() - 4).unwrap();
    bytes.extend([0x33, 0xc0, 0xc3]); // base: xor eax,eax; ret
    bytes.resize(64, 0xcc);
    bytes.extend([
        0x83, 0x02, 1, // add dword ptr [rdx],1
        0xff, 0xc9, // dec ecx
        0x48, 0x83, 0xec, 40, // sub rsp,40
    ]);
    append_near_call(&mut bytes, 0);
    bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret

    let mut builder = PeBuilder::pe32_plus();
    let text = builder.section(".text", &bytes, CODE);
    builder.image_base(IMAGE_BASE).entry(text, 0);
    let fixture = workspace.write("mutual.exe", &builder.build().bytes);
    let output = run(
        &binary(),
        [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
    );
    assert_eq!(code(&output), 0, "{}", stderr(&output));
    let report = json(&output.stdout);
    assert_eq!(report["decompiled"]["dialect"], "c", "{report}");
    let frame = &report["win64_frame"];
    for site in [
        &frame["call_sites"][0],
        &frame["call_functions"][0]["call_sites"][0],
    ] {
        assert_eq!(site["closed_integer_summary"], true, "{site}");
        assert_eq!(site["pointer_memory"]["reads"], true, "{site}");
        assert_eq!(site["pointer_memory"]["writes"], true, "{site}");
        assert_eq!(site["arguments"][1]["minimum_object_size"], 4, "{site}");
    }
}

#[test]
fn c_preview_refuses_recursive_components_with_unsupported_effects() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("refused recursive calls");
    let executable = binary();
    struct Case<'a> {
        before_call: &'a [u8],
        after_call: &'a [u8],
        base: &'a [u8],
        stack_restore: u8,
    }
    let ordinary = Case {
        before_call: &[],
        after_call: &[],
        base: &[0xb8, 1, 0, 0, 0, 0xc3], // mov eax,1; ret
        stack_restore: 40,
    };
    for (name, case) in [
        (
            "pointer_write",
            Case {
                before_call: &[0x89, 0x01],
                ..ordinary
            },
        ), // mov [rcx],eax
        (
            "unsaved_rbx",
            Case {
                before_call: &[0x89, 0xcb], // mov ebx,ecx
                after_call: &[0x01, 0xd8],  // add eax,ebx
                ..ordinary
            },
        ),
        (
            "unbalanced",
            Case {
                stack_restore: 32,
                ..ordinary
            },
        ),
        (
            "live_flags",
            Case {
                before_call: &[0x85, 0xc9],      // test ecx,ecx
                after_call: &[0x0f, 0x44, 0xc0], // cmovz eax,eax
                ..ordinary
            },
        ),
        (
            "unwritten_base",
            Case {
                base: &[0xc3],
                ..ordinary
            },
        ),
        (
            "partial_base",
            Case {
                base: &[0x66, 0xb8, 1, 0, 0xc3],
                ..ordinary
            }, // mov ax,1; ret
        ),
    ] {
        let mut bytes = vec![
            0x85, 0xc9, // test ecx,ecx
            0x74, 0, // je base
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x83, 0xe9, 1, // sub ecx,1
        ];
        bytes.extend(case.before_call);
        append_near_call(&mut bytes, 0);
        bytes.extend(case.after_call);
        bytes.extend([0x48, 0x83, 0xc4, case.stack_restore, 0xc3]); // add rsp,restore; ret
        bytes[3] = u8::try_from(bytes.len() - 4).unwrap();
        bytes.extend(case.base);
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let fixture = workspace.write(&format!("{name}.exe"), &builder.build().bytes);
        let output = run(
            &executable,
            [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        assert_eq!(view["dialect"], "evidence", "{name}: {view}");
        assert!(
            report["win64_frame"].get("call_sites").is_none(),
            "{name}: {report}"
        );
    }
}

#[test]
fn c_preview_proves_private_nonvolatile_callee_saves() {
    use pe_builder::{CODE, PeBuilder};

    let work = Workspace::new("private nonvolatile callee saves");
    let binary = binary();
    let cases: &[(&str, &[u8], bool, bool)] = &[
        (
            "leaf",
            &[0x53, 0x89, 0xcb, 0x8d, 0x43, 7, 0x5b, 0xc3],
            true,
            false,
        ),
        (
            "two-returns", // Two paths restore the same original RBX.
            &[
                0x53, 0x89, 0xcb, 0x85, 0xc9, 0x74, 5, 0x8d, 0x43, 7, 0x5b, 0xc3, 0xb8, 9, 0, 0, 0,
                0x5b, 0xc3,
            ],
            true,
            false,
        ),
        (
            "nested",
            &[
                0x53, 0x48, 0x83, 0xec, 0x20, 0x89, 0xcb, 0xe8, 0x34, 0, 0, 0, 0x01, 0xd8, 0x48,
                0x83, 0xc4, 0x20, 0x5b, 0xc3,
            ],
            false,
            true,
        ),
        ("entry-input", &[0x53, 0x89, 0xd8, 0x5b, 0xc3], false, false),
        (
            "restored-low-byte",
            &[0x53, 0x89, 0xcb, 0x5b, 0x0f, 0xb6, 0xc3, 0xc3],
            false,
            false,
        ),
        (
            "overwrites-save",
            &[0x53, 0x88, 0x4c, 0x24, 7, 0x89, 0xc8, 0x5b, 0xc3],
            false,
            false,
        ),
        (
            "wrong-register",
            &[0x53, 0x89, 0xc8, 0x5e, 0xc3],
            false,
            false,
        ),
        (
            "drops-save",
            &[0x53, 0x89, 0xcb, 0x89, 0xd8, 0x48, 0x83, 0xc4, 8, 0xc3],
            false,
            false,
        ),
        (
            "argument-memory",
            &[0x53, 0x8b, 0x19, 0x89, 0xd8, 0x5b, 0xc3],
            false,
            false,
        ),
        (
            "nested-home-overlap",
            &[
                0x48, 0x83, 0xec, 0x20, 0x53, 0x89, 0xcb, 0xe8, 0x34, 0, 0, 0, 0x01, 0xd8, 0x5b,
                0x48, 0x83, 0xc4, 0x20, 0xc3,
            ],
            false,
            false,
        ),
    ];
    for &(name, callee, leaf, summary) in cases {
        let mut caller = vec![
            0x48, 0x83, 0xec, 0x28, // sub rsp, 40
            0xe8, 0x17, 0, 0, 0, // call .text + 0x20
            0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 40; ret
        ];
        caller.resize(0x20, 0xcc);
        caller.extend(callee);
        caller.resize(0x60, 0xcc);
        caller.extend([0x8d, 0x41, 3, 0xc3]); // lea eax, [rcx + 3]; ret
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &caller, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let built = builder.build();
        let fixture = work.write(&format!("{name}.exe"), &built.bytes);
        let output = run(
            &binary,
            [fixture.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let call_site = &report["win64_frame"]["call_sites"][0];
        assert_eq!(
            call_site["target_rva"],
            built.layout.entry_rva + 0x20,
            "{name}: {call_site}"
        );
        assert_eq!(
            call_site["closed_integer_leaf"].as_bool().unwrap_or(false),
            leaf,
            "{name}: {call_site}"
        );
        assert_eq!(
            call_site["closed_integer_summary"]
                .as_bool()
                .unwrap_or(false),
            summary,
            "{name}: {call_site}"
        );
        let c = &report["decompiled"];
        assert_eq!(
            c["dialect"],
            if leaf || summary { "c" } else { "evidence" },
            "{name}: {c}"
        );
    }
}

#[test]
fn c_preview_composes_proven_indirect_children_with_stack_arguments() {
    use pe_builder::{CODE, DATA, PeBuilder, RDATA};

    let workspace = Workspace::new("indirect children with stack arguments");
    let executable = binary();
    for (name, memory_target, writable, supplies_stack_argument) in [
        ("read_only_register", false, false, true),
        ("read_only_memory", true, false, true),
        ("writable_slot", false, true, true),
        ("missing_stack_argument", true, false, false),
    ] {
        let mut bytes = vec![0x48, 0x83, 0xec, 40]; // sub rsp,40
        append_near_call(&mut bytes, 0x30);
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes.resize(0x30, 0xcc);
        bytes.extend([0x48, 0x83, 0xec, 56]); // wrapper: sub rsp,56
        if supplies_stack_argument {
            bytes.extend([0xc7, 0x44, 0x24, 32, 7, 0, 0, 0]); // mov dword ptr [rsp+32],7
        }
        if memory_target {
            bytes.extend([0xff, 0x15]); // call qword ptr [rip+slot]
        } else {
            bytes.extend([0x4c, 0x8b, 0x1d]); // mov r11,[rip+slot]
        }
        let displacement_at = u32::try_from(bytes.len()).unwrap();
        bytes.extend([0; 4]);
        if !memory_target {
            bytes.extend([0x41, 0xff, 0xd3]); // call r11
        }
        bytes.extend([0x48, 0x83, 0xc4, 56, 0xc3]); // add rsp,56; ret
        bytes.resize(0x80, 0xcc);
        bytes.extend([
            0x8b, 0x44, 0x24, 40, // leaf: mov eax,[rsp+40]
            0x01, 0xc8, 0xc3, // add eax,ecx; ret
        ]);

        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        let slot = builder.section(".ptr", &[0; 8], if writable { DATA } else { RDATA });
        let slot_rva = builder.section_rva(slot);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let mut pe = builder.build();
        let entry = pe.layout.entry_rva;
        let leaf_rva = entry + 0x80;
        pe.patch(slot_rva, &(IMAGE_BASE + u64::from(leaf_rva)).to_le_bytes());
        let delta =
            i32::try_from(i64::from(slot_rva) - i64::from(entry + displacement_at + 4)).unwrap();
        pe.patch(entry + displacement_at, &delta.to_le_bytes());

        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(
            &executable,
            [path.as_os_str(), OsStr::new("--c"), OsStr::new("--ir")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        let frame = &report["win64_frame"];
        let proved = !writable && supplies_stack_argument;
        assert_eq!(
            view["dialect"],
            if proved { "c" } else { "evidence" },
            "{name}: {view}"
        );
        let site = &frame["call_sites"][0];
        assert_eq!(site["target_rva"], entry + 0x30);
        assert_eq!(
            site["closed_integer_summary"].as_bool(),
            proved.then_some(true),
            "{name}: {site}"
        );
        if proved {
            let nested = &frame["call_functions"][0]["call_sites"][0];
            assert_eq!(nested["target_rva"], leaf_rva);
            assert_eq!(nested["closed_integer_leaf"], true);
            let argument = &nested["stack_arguments"][0];
            assert_eq!(argument["position"], 5);
            assert_eq!(argument["width"], "w32");
            assert_eq!(argument["value"]["bits"], 7);
        }
    }
}

#[test]
fn c_preview_preserves_partial_and_path_dependent_call_inputs() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("path-dependent call inputs");
    let executable = binary();
    let conditional = [
        0x85, 0xd2, // test edx,edx
        0x75, 5, // jne past the overwrite
        0xb9, 0x3c, 0, 0, 0, // mov ecx,0x3c
        0x8b, 0xc1, 0xc3, // mov eax,ecx; ret
    ];
    let partial = [0xb1, 7, 0x8b, 0xc1, 0xc3]; // mov cl,7; mov eax,ecx; ret
    let hidden = [0x44, 0x89, 0xd0, 0x01, 0xc8, 0xc3]; // mov eax,r10d; add eax,ecx; ret
    for (name, leaf, usage) in [
        ("conditional", conditional.as_slice(), Some("possible")),
        ("partial", partial.as_slice(), Some("some")),
        ("hidden input", hidden.as_slice(), None),
    ] {
        let mut bytes = vec![
            0x48, 0x83, 0xec, 40, // sub rsp,40
            0x45, 0x85, 0xc0, // test r8d,r8d
            0x75, 5, // jne to the call with the original RCX
            0xb9, 0x44, 0x22, 0, 0, // mov ecx,0x2244
        ];
        append_near_call(&mut bytes, 0x30);
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes.resize(0x30, 0xcc);
        bytes.extend([0x48, 0x83, 0xec, 40]); // wrapper: sub rsp,40
        append_near_call(&mut bytes, 0x80);
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes.resize(0x80, 0xcc);
        bytes.extend(leaf);

        let mut builder = PeBuilder::pe32_plus();
        let section = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(section, 0);
        let pe = builder.build();
        let path = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(
            &executable,
            [
                path.as_os_str(),
                OsStr::new("--c"),
                OsStr::new("--ir"),
                OsStr::new("--validate"),
                OsStr::new("32"),
            ],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let frame = &report["win64_frame"];
        let view = &report["decompiled"];
        let nested = &frame["call_functions"][0]["call_sites"][0];
        let Some(usage) = usage else {
            assert_eq!(view["dialect"], "evidence");
            assert_eq!(nested["closed_integer_leaf"].as_bool(), None);
            continue;
        };
        assert_eq!(
            view["dialect"], "c",
            "{name}: {}",
            report["engines"]["decompiler"]
        );
        assert_eq!(
            report["validation"]["matched_inputs"], 32,
            "{name}: {}",
            report["validation"]
        );
        let caller = &frame["call_sites"][0];
        assert_eq!(caller["closed_integer_summary"], true, "{name}: {caller}");
        let pass = &caller["arguments"][0];
        assert_eq!(pass["position"], 1);
        assert_eq!(pass["register"]["part"], "low32");
        assert_eq!(pass["value"]["kind"], "merged");
        let input = &frame["arguments"][0];
        assert_eq!(input["position"], 1);
        assert!(
            input["uses"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["incoming"] == "possible")
        );
        assert_eq!(nested["closed_integer_leaf"], true, "{name}: {nested}");
        let argument = &nested["arguments"][0];
        assert_eq!(argument["register"]["part"], "low32");
        assert!(
            argument["callee_uses"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["incoming"] == usage)
        );
    }
}

#[test]
fn c_preview_carries_only_proven_extents_for_local_read_only_loops() {
    use pe_builder::{CODE, PeBuilder};

    let workspace = Workspace::new("bounded call reads");
    let executable = binary();
    // The finite walk proves extents for both smaller masks. The larger
    // mask exercises cursor recovery without a verified finite extent.
    for (name, mask, extent) in [
        ("bounded", 15, 15),
        ("bounded edge", 31, 31),
        ("cursor only", 63, 0),
    ] {
        let mut bytes = vec![0x48, 0x83, 0xec, 40]; // sub rsp,40
        append_near_call(&mut bytes, 0x40);
        bytes.extend([0x48, 0x83, 0xc4, 40, 0xc3]); // add rsp,40; ret
        bytes.resize(0x40, 0xcc);
        bytes.extend([
            0x8b, 0xc1, // mov eax,ecx
            0x83, 0xe0, mask, // and eax,mask
            0x31, 0xc9, // xor ecx,ecx
            0x85, 0xc0, // test eax,eax
            0x74, 0x10, // je done
            0x44, 0x0f, 0xb6, 0x02, // loop: movzx r8d,byte ptr [rdx]
            0x44, 0x01, 0xc1, // add ecx,r8d
            0x48, 0x83, 0xc2, 0x01, // add rdx,1
            0x83, 0xe8, 0x01, // sub eax,1
            0x75, 0xf0, // jne loop
            0x8b, 0xc1, // done: mov eax,ecx
            0xc3, // ret
        ]);
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &bytes, CODE);
        builder.image_base(IMAGE_BASE).entry(text, 0);
        let pe = builder.build();
        let fixture = workspace.write(&format!("{name}.exe"), &pe.bytes);
        let output = run(
            &executable,
            [fixture.as_os_str(), OsStr::new("--ir"), OsStr::new("--c")],
        );
        assert_eq!(code(&output), 0, "{name}: {}", stderr(&output));
        let report = json(&output.stdout);
        let view = &report["decompiled"];
        let site = &report["win64_frame"]["call_sites"][0];
        assert_eq!(
            view["dialect"], "c",
            "{name}: {}, {site}",
            report["engines"]["decompiler"]
        );
        assert_eq!(site["closed_integer_leaf"], true, "{site}");
        assert_eq!(site["pointer_memory"]["reads"], true);
        assert_eq!(site["pointer_memory"]["writes"], false);
        let pointer = &site["arguments"][1];
        assert_eq!(pointer["position"], 2, "{site}");
        assert_eq!(pointer["minimum_object_size"], extent, "{pointer}");
        assert!(pointer.get("relocatable_pointer").is_none(), "{pointer}");
    }
}

#[test]
fn fixture_and_recovered_artifact_routes_match_through_both_entry_points() {
    let work = Workspace::new("artifacts");
    let (binary, example) = (binary(), example());

    let fixture = work.path("fixture é.alvm");
    let written = run(
        &binary,
        [OsStr::new("--write-vm-fixture"), fixture.as_os_str()],
    );
    assert_eq!(code(&written), 0, "{}", stderr(&written));
    let from_binary = run(&binary, [fixture.as_os_str(), OsStr::new("--ir")]);
    let from_example = run(&example, [fixture.as_os_str(), OsStr::new("--ir")]);
    assert_eq!((code(&from_binary), code(&from_example)), (0, 0));
    assert_eq!(from_binary.stdout, from_example.stdout);
    let report = json(&from_binary.stdout);
    assert!(report["fixture_vm"].is_object() && report["ir"].is_object());
    assert!(report["pe"].is_null());

    // xor rax, rax; ret; int3; int3 captured at 0x100001000.
    let manifest = work.write(
        "capture.json",
        br#"{
  "machine": "x64",
  "entry_va": 4294971392,
  "mappings": [
    {
      "base_va": 4294971392, "memory_size": 4096,
      "readable": true, "writable": false, "executable": true,
      "payload": { "offset": 0, "byte_len": 6 }
    }
  ],
  "capture": { "event": "manual snapshot", "observed_entry_va": 4294971392 },
  "imports": { "coverage": "unavailable", "entries": [] }
}"#,
    );
    let payload = work.write("bytes.bin", &[0x48, 0x31, 0xC0, 0xC3, 0xCC, 0xCC]);
    let artifact = work.path("capture one.alrec");
    let packed = run(
        &example,
        [
            OsStr::new("--pack-recovered"),
            manifest.as_os_str(),
            payload.as_os_str(),
            artifact.as_os_str(),
        ],
    );
    assert_eq!(code(&packed), 0, "{}", stderr(&packed));
    let from_binary = run(&binary, [artifact.as_os_str()]);
    let from_example = run(&example, [artifact.as_os_str()]);
    assert_eq!(code(&from_binary), 0, "{}", stderr(&from_binary));
    assert_eq!(from_binary.stdout, from_example.stdout);
    let report = json(&from_binary.stdout);
    assert!(report["recovered"].is_object());
    assert_eq!(
        report["disassembly"]["instructions"][0]["address"],
        0x1_0000_1000u64
    );

    // Artifact creation stays a single-input command.
    let rejected = run(
        &binary,
        [
            OsStr::new("--batch"),
            work.0.as_os_str(),
            OsStr::new("--write-vm-fixture"),
            work.path("other.alvm").as_os_str(),
        ],
    );
    assert_eq!(code(&rejected), 2);
    assert!(!work.path("other.alvm").exists());
}

#[test]
fn mixed_directory_reports_every_item_in_name_order() {
    let work = Workspace::new("mixed");
    let valid_bytes = pe(&FUNCTION);
    let valid = work.write("b valid ü.dll", &valid_bytes);
    work.write("a-corrupt.dll", &valid_bytes[..0x90]);
    work.write("c-notes.txt", b"plain text, not an image");
    fs::create_dir(work.path("nested")).unwrap();
    fs::write(work.path("nested").join("inner.exe"), &valid_bytes).unwrap();
    let mut links = 0;
    links += u64::from(directory_link(
        &work.path("nested"),
        &work.path("linked-dir"),
    ));
    links += u64::from(file_link(&valid, &work.path("z-link.exe")));
    let binary = binary();

    let first = run(&binary, [OsStr::new("--batch"), work.0.as_os_str()]);
    let second = run(&binary, [OsStr::new("--batch"), work.0.as_os_str()]);
    assert_eq!(code(&first), 1, "{}", stderr(&first));
    assert!(first.stderr.is_empty());
    assert_eq!(first.stdout, second.stdout, "item order is deterministic");

    let batch = json(&first.stdout);
    assert_eq!(batch["batch_schema_version"], 1);
    assert_eq!(
        batch["directory"].as_str().unwrap(),
        fs::canonicalize(&work.0).unwrap().to_string_lossy()
    );
    // Neither the subdirectory's file nor a link target is an item.
    assert_eq!(
        names(&batch),
        ["a-corrupt.dll", "b valid ü.dll", "c-notes.txt"]
    );
    let files = batch["files"].as_array().unwrap();
    let outcomes: Vec<&str> = files
        .iter()
        .map(|file| file["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["stage_error", "completed", "stage_error"]);
    for (index, file) in files.iter().enumerate() {
        assert_eq!(file["index"], index);
        assert_eq!(file["report"]["schema_version"], 1);
        assert!(
            file["report"]["path"]
                .as_str()
                .unwrap()
                .ends_with(file["name"].as_str().unwrap())
        );
    }
    assert_eq!(files[0]["report"]["errors"][0]["stage"], "pe");
    assert!(!files[2]["report"]["errors"].as_array().unwrap().is_empty());
    assert_eq!(files[1]["byte_len"], valid_bytes.len());
    assert_eq!(
        files[1]["sha256"].as_str().unwrap(),
        format!("{:x}", Sha256::digest(&valid_bytes))
    );
    // A batch item carries the same report as a direct invocation.
    let direct = run(&binary, [valid.as_os_str()]);
    assert_eq!(code(&direct), 0);
    assert_eq!(files[1]["report"], json(&direct.stdout));

    assert_eq!(batch["discovery"]["complete"], true);
    assert_eq!(batch["discovery"]["candidates"], 3);
    assert_eq!(batch["discovery"]["skipped_directories"], 1);
    assert_eq!(batch["discovery"]["skipped_links"], links);
    assert_eq!(batch["discovery"]["entries_scanned"], 4 + links);
    let summary = &batch["summary"];
    assert_eq!(summary["analyzed"], 3);
    assert_eq!(summary["completed"], 1);
    assert_eq!(summary["limited"], 0);
    assert_eq!(summary["stage_error"], 2);
    assert_eq!(summary["not_analyzed"], 0);
    assert_eq!(summary["exit_code"], 1);
    assert_eq!(batch["truncations"], Value::Array(Vec::new()));

    // A report published into the batch directory is not one of its inputs
    // and matches the stdout form.
    let report = work.path("batch report é.json");
    let published = run(
        &binary,
        [
            OsStr::new("--batch"),
            work.0.as_os_str(),
            OsStr::new("--out"),
            report.as_os_str(),
        ],
    );
    assert_eq!(code(&published), 1, "{}", stderr(&published));
    assert!(published.stdout.is_empty());
    assert_eq!(fs::read(&report).unwrap(), first.stdout);
    let leftovers = fs::read_dir(&work.0)
        .unwrap()
        .filter(|entry| {
            let name = entry.as_ref().unwrap().file_name();
            name.to_string_lossy().starts_with(".aletheia-report-")
        })
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn batch_limits_truncate_explicitly_and_keep_completed_items() {
    let work = Workspace::new("limits");
    let valid = pe(&FUNCTION);
    for index in 0..12 {
        work.write(&format!("item-{index:02}.exe"), &valid);
    }
    let binary = binary();
    let batch = |arguments: &[&str]| {
        let output = run(
            &binary,
            [OsStr::new("--batch"), work.0.as_os_str()]
                .into_iter()
                .chain(arguments.iter().map(OsStr::new)),
        );
        assert!(output.stderr.is_empty(), "{}", stderr(&output));
        (code(&output), output.stdout.len(), json(&output.stdout))
    };

    let (status, _, complete) = batch(&[]);
    assert_eq!(status, 0);
    assert_eq!(complete["summary"]["completed"], 12);
    assert_eq!(complete["summary"]["exit_code"], 0);

    let (status, _, limited) = batch(&["--max-files", "2"]);
    assert_eq!(status, 1);
    assert_eq!(names(&limited), ["item-00.exe", "item-01.exe"]);
    assert_eq!(reasons(&limited), ["file_limit"]);
    assert_eq!(limited["truncations"][0]["limit"], 2);
    assert_eq!(limited["discovery"]["complete"], true);
    assert_eq!(limited["summary"]["candidates"], 12);
    assert_eq!(limited["summary"]["completed"], 2);
    assert_eq!(limited["summary"]["not_analyzed"], 10);
    assert_eq!(
        limited["files"][1]["report"],
        complete["files"][1]["report"]
    );

    let (status, _, scanned) = batch(&["--max-scan-entries", "3"]);
    assert_eq!(status, 1);
    assert_eq!(reasons(&scanned), ["scan_entry_limit"]);
    assert_eq!(scanned["discovery"]["complete"], false);
    assert_eq!(scanned["discovery"]["entries_scanned"], 3);
    assert_eq!(scanned["summary"]["analyzed"], 3);
    assert_eq!(scanned["summary"]["completed"], 3);

    let (status, length, bounded) = batch(&["--max-report-bytes", "16384"]);
    assert_eq!(status, 1);
    assert!(length <= 16384, "{length}");
    assert_eq!(reasons(&bounded), ["report_byte_limit"]);
    let kept = bounded["files"].as_array().unwrap().len();
    assert!((1..12).contains(&kept), "{kept}");
    assert_eq!(bounded["summary"]["completed"], kept);
    assert_eq!(bounded["summary"]["not_analyzed"], 12 - kept);
    assert_eq!(bounded["files"][0], complete["files"][0]);

    // An instruction budget limits each item without failing it.
    let (status, _, partial) = batch(&["--count", "1", "--max-files", "12"]);
    assert_eq!(status, 0);
    assert_eq!(partial["options"]["count"], 1);
    assert_eq!(partial["summary"]["limited"], 12);
    assert_eq!(partial["summary"]["completed"], 0);
    let item = &partial["files"][0];
    assert_eq!(item["outcome"], "limited");
    assert_eq!(item["limited_stages"][0], "disassembly");
    let diagnostics = &item["report"]["disassembly"]["diagnostics"];
    assert_eq!(diagnostics["complete"], false);
    assert_eq!(diagnostics["stop_reason"], "instruction_limit");
    assert_eq!(
        item["report"]["disassembly"]["instructions"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let single = run(
        &binary,
        [
            work.path("item-00.exe").as_os_str(),
            OsStr::new("--count"),
            OsStr::new("1"),
        ],
    );
    assert_eq!(code(&single), 0);
    assert_eq!(json(&single.stdout), item["report"]);
}

#[test]
fn destinations_arguments_and_failures_use_distinct_exit_codes() {
    let work = Workspace::new("exit codes");
    let sample_bytes = pe(&FUNCTION);
    let sample = work.write("sample é.exe", &sample_bytes);
    let existing = work.write("existing report.json", b"existing-report-marker");
    let samples = work.path("samples");
    fs::create_dir(&samples).unwrap();
    fs::write(samples.join("one.exe"), &sample_bytes).unwrap();
    let empty = work.path("empty dir");
    fs::create_dir(&empty).unwrap();
    let binary = binary();
    let run = |arguments: &[&OsStr]| run(&binary, arguments);
    let (out, batch) = (OsStr::new("--out"), OsStr::new("--batch"));

    // 2: a destination that exists or aliases the input is never replaced.
    for arguments in [
        vec![sample.as_os_str(), out, existing.as_os_str()],
        vec![sample.as_os_str(), out, sample.as_os_str()],
        vec![batch, samples.as_os_str(), out, existing.as_os_str()],
        vec![batch, samples.as_os_str(), out, samples.as_os_str()],
    ] {
        let rejected = run(&arguments);
        assert_eq!(code(&rejected), 2, "{arguments:?}");
        assert!(rejected.stdout.is_empty());
        assert!(stderr(&rejected).contains("Usage: aletheia"));
    }
    assert_eq!(fs::read(&existing).unwrap(), b"existing-report-marker");
    assert_eq!(fs::read(&sample).unwrap(), sample_bytes);

    // 2: malformed command lines, with usage on stderr and nothing on stdout.
    for arguments in [
        vec![],
        vec![sample.as_os_str(), OsStr::new("--unknown")],
        vec![
            sample.as_os_str(),
            OsStr::new("--count"),
            OsStr::new("many"),
        ],
        vec![batch, samples.as_os_str(), sample.as_os_str()],
        vec![
            batch,
            samples.as_os_str(),
            OsStr::new("--addr"),
            OsStr::new("0x1000"),
        ],
        vec![
            batch,
            samples.as_os_str(),
            OsStr::new("--pdb"),
            OsStr::new("a.pdb"),
        ],
        vec![
            batch,
            samples.as_os_str(),
            OsStr::new("--max-files"),
            OsStr::new("0"),
        ],
        vec![
            sample.as_os_str(),
            OsStr::new("--max-files"),
            OsStr::new("4"),
        ],
    ] {
        let rejected = run(&arguments);
        assert_eq!(code(&rejected), 2, "{arguments:?}");
        assert!(rejected.stdout.is_empty(), "{arguments:?}");
        assert!(
            stderr(&rejected).contains("Usage: aletheia"),
            "{arguments:?}"
        );
    }

    // 3: the report cannot be created. Nothing is printed in its place.
    let unreachable = work.path("missing parent").join("report.json");
    for arguments in [
        vec![sample.as_os_str(), out, unreachable.as_os_str()],
        vec![batch, samples.as_os_str(), out, unreachable.as_os_str()],
    ] {
        let failed = run(&arguments);
        assert_eq!(code(&failed), 3, "{arguments:?}");
        assert!(failed.stdout.is_empty());
        assert!(!stderr(&failed).contains("Usage:"));
    }

    // 1: a read failure still yields an inspectable report.
    let missing = work.path("missing.exe");
    let unread = run(&[missing.as_os_str()]);
    assert_eq!(code(&unread), 1);
    assert_eq!(json(&unread.stdout)["errors"][0]["stage"], "read");

    // 1: discovery failure is an envelope-level condition, not a failed item.
    for directory in [work.path("missing dir"), sample.clone()] {
        let failed = run(&[batch, directory.as_os_str()]);
        assert_eq!(code(&failed), 1);
        let envelope = json(&failed.stdout);
        assert!(envelope["discovery"]["error"].is_string());
        assert_eq!(envelope["discovery"]["complete"], false);
        assert_eq!(envelope["files"], Value::Array(Vec::new()));
        assert_eq!(envelope["summary"]["exit_code"], 1);
    }

    // 0: an empty directory is a complete batch with no items.
    let nothing = run(&[batch, empty.as_os_str()]);
    assert_eq!(code(&nothing), 0);
    let envelope = json(&nothing.stdout);
    assert_eq!(envelope["discovery"]["complete"], true);
    assert_eq!(envelope["summary"]["candidates"], 0);
    assert_eq!(envelope["summary"]["exit_code"], 0);

    // 0 and a new file: the single-file report is published once.
    let report = work.path("new report é.json");
    let published = run(&[sample.as_os_str(), out, report.as_os_str()]);
    assert_eq!(code(&published), 0, "{}", stderr(&published));
    assert!(published.stdout.is_empty());
    assert_eq!(json(&fs::read(&report).unwrap())["pe"]["ok"], true);
    let again = run(&[sample.as_os_str(), out, report.as_os_str()]);
    assert_eq!(code(&again), 2);
}
