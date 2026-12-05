//! End-to-end replay of the known-source scalar memory fixture.

use super::*;
use std::fmt::Write as _;

#[test]
#[ignore = "requires MSVC x64 and Windows Python"]
fn win64_shared_runtime_recompiles_memory_loops() {
    let cl = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_memory_loops.c");
    let names = [
        "copy_bytes",
        "fill_bytes",
        "compare_bytes",
        "compare_signed",
        "string_length",
        "string_length_twice",
    ];
    for source_level in ["/O1", "/O2"] {
        let native = msvc::build_fixture(
            &cl,
            &fixture,
            &new_scratch(),
            source_level,
            false,
            &[],
            &["/Oi-"],
        )
        .unwrap();
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
        let mut source = String::new();
        for name in names {
            let rva = ast_lifts::export_rva(&snapshot, name);
            let view = render_native(&snapshot, rva, 128, Renderer::C);
            assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
            let symbol = &view.ast.as_ref().unwrap().signature.name;
            writeln!(
                source,
                "#pragma comment(linker, \"/EXPORT:{name}={symbol}\")"
            )
            .unwrap();
            writeln!(source, "{}", view.source).unwrap();
        }
        let rendered = new_scratch().join("rendered_memory_loops.c");
        fs::write(&rendered, c_runtime::direct_memory_unit(&source)).unwrap();
        for replay_level in ["/Od", "/O2"] {
            let replay = msvc::build_fixture(
                &cl,
                &rendered,
                &new_scratch(),
                replay_level,
                false,
                &[],
                &["/std:c17", "/we4013"],
            )
            .unwrap();
            let output = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", include_str!("replay.py")])
                    .arg(&native)
                    .arg(replay),
            );
            let cases: [u32; 2] = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(cases, [715, 261]);
            println!(
                "{source_level} -> {replay_level}: {} paired cases, including {} guard-page cases",
                cases.iter().sum::<u32>(),
                cases[1]
            );
        }
    }
}
