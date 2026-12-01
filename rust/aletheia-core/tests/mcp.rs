use aletheia_core::project::{FunctionComment, FunctionName, Project};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "fixtures/mcp_pe.rs"]
mod fixture;

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("aletheia mcp é {} {time}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        Self(directory)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn launch(sample: &Path, project: Option<&Path>, requests: &[Value]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_aletheia"));
    command.arg("mcp").arg("--sample").arg(sample);
    if let Some(project) = project {
        command.arg("--project").arg(project);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if !requests.is_empty() {
        let mut input = child.stdin.take().unwrap();
        for request in requests {
            writeln!(input, "{request}").unwrap();
        }
    }
    child.wait_with_output().unwrap()
}

fn request(id: &str, method: &str, mut params: Value, version: &str) -> Value {
    params["_meta"] = json!({
        "io.modelcontextprotocol/protocolVersion": version,
        "io.modelcontextprotocol/clientCapabilities": {},
    });
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

#[test]
fn stdio_discovery_and_all_five_tools_inspect_fixed_inputs() {
    let work = Temp::new();
    let sample = work.0.join("benign fixture.exe");
    let project_path = work.0.join("test.aletheia");
    let bytes = fixture::pe(&[0xb8, 42, 0, 0, 0, 0xc3]);
    let sha = format!("{:x}", Sha256::digest(&bytes));
    fs::write(&sample, &bytes).unwrap();
    let mut project = Project::new(sample.display().to_string(), sha.clone());
    project.function_names.push(FunctionName {
        rva: 0x1000,
        name: "ReviewedEntry".into(),
    });
    project.function_comments.push(FunctionComment {
        rva: 0x1000,
        text: "first\nsecond\tline\\end\u{202e}".into(),
    });
    let saved = serde_json::to_vec(&project).unwrap();
    fs::write(&project_path, &saved).unwrap();

    let tool = |name: &str, args| {
        request(
            name,
            "tools/call",
            json!({"name": name, "arguments": args}),
            "2026-07-28",
        )
    };
    let requests = [
        request("discover", "server/discover", json!({}), "2026-07-28"),
        request("tools", "tools/list", json!({}), "2026-07-28"),
        tool("sample_info", json!({})),
        tool("list_functions", json!({"offset": 0, "limit": 1})),
        tool("get_disassembly", json!({"rva": 0x1000, "count": 16})),
        tool("get_pseudocode", json!({"rva": 0x1000, "count": 16})),
        tool("get_annotations", json!({"rva": 0x1000})),
        tool("sample_info", json!({"path": "another.exe"})),
        request("bad-version", "tools/list", json!({}), "2099-01-01"),
    ];
    let output = launch(&sample, Some(&project_path), &requests);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    let transcript = String::from_utf8(output.stdout).unwrap();
    let rows: Vec<Value> = transcript
        .lines()
        .map(|line| {
            assert!(line.len() < 256 * 1024);
            serde_json::from_str(line).unwrap()
        })
        .collect();
    assert_eq!(rows.len(), requests.len());
    for row in &rows[..7] {
        assert_eq!(row["result"]["resultType"], "complete");
        assert_eq!(
            row["result"]["_meta"]["io.modelcontextprotocol/serverInfo"]["name"],
            "aletheia"
        );
    }
    assert_eq!(
        rows[0]["result"]["supportedVersions"],
        json!(["2026-07-28", "2025-11-25"])
    );
    let advertised = rows[1]["result"]["tools"].as_array().unwrap();
    assert_eq!(advertised.len(), 5);
    for tool in advertised {
        assert_eq!(tool["annotations"]["readOnlyHint"], true);
        assert_eq!(tool["inputSchema"]["additionalProperties"], false);
    }
    let data = |row: usize| &rows[row]["result"]["structuredContent"];
    assert_eq!(data(2)["sha256"], sha);
    assert_eq!(data(2)["basename"]["untrusted_text"], "benign fixture.exe");
    assert_eq!(data(3)["functions"][0]["rva"], 0x1000);
    assert_eq!(
        data(4)["instructions"][0]["mnemonic"]["untrusted_text"],
        "mov"
    );
    assert_eq!(
        data(4)["instructions"][0]["mnemonic"]["origin"]["va"],
        0x1_4000_1000u64
    );
    assert_eq!(data(4)["remaining_instructions"], 1_999_984);
    assert!(
        data(5)["source"]["untrusted_text"]
            .as_str()
            .unwrap()
            .contains("func_1000")
    );
    assert_eq!(data(5)["source_locations"][0]["address"], 0x1_4000_1000u64);
    assert_eq!(data(5)["remaining_instructions"], 1_999_968);
    assert_eq!(
        data(6)["annotations"][0]["name"]["untrusted_text"],
        "ReviewedEntry"
    );
    assert_eq!(
        data(6)["annotations"][0]["comment"]["untrusted_text"],
        "first\\nsecond\\tline\\\\end\\u{202e}"
    );
    let compatible_text = rows[6]["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        &serde_json::from_str::<Value>(compatible_text).unwrap(),
        data(6)
    );
    assert_eq!(rows[7]["error"]["code"], -32602);
    assert_eq!(rows[8]["error"]["code"], -32022);
    assert!(!transcript.contains("another.exe"));
    assert!(!transcript.contains("test.aletheia"));
    assert!(!transcript.contains("aletheia mcp é"));
    assert_eq!(fs::read(&sample).unwrap(), bytes);
    assert_eq!(fs::read(&project_path).unwrap(), saved);
}

#[test]
fn wrong_sample_identity_rejects_launch_without_protocol_output() {
    let work = Temp::new();
    let sample = work.0.join("fixture.exe");
    let project = work.0.join("test.aletheia");
    fs::write(&sample, fixture::pe(&[0xc3])).unwrap();
    let data = Project::new(sample.display().to_string(), "0".repeat(64));
    fs::write(&project, serde_json::to_vec(&data).unwrap()).unwrap();
    let result = launch(&sample, Some(&project), &[]);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
    assert!(
        String::from_utf8(result.stderr)
            .unwrap()
            .contains("SHA-256 does not match")
    );
}
