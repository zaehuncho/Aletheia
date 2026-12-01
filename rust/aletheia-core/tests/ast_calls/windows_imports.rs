//! Compile C import projections against recording hooks.

use super::*;

const WRAPPERS: [(&str, &str, &[&str]); 5] = [
    (
        "draw_known",
        "DrawTextW",
        &["DT_CENTER", "DT_SINGLELINE", "DT_CALCRECT"],
    ),
    ("draw_unknown", "DrawTextW", &[]),
    ("draw_choice", "DrawTextW", &[]),
    ("message_known", "MessageBoxW", &["MB_ICONEXCLAMATION"]),
    (
        "message_grouped",
        "MessageBoxW",
        &[
            "MB_YESNO",
            "MB_ICONEXCLAMATION",
            "MB_DEFBUTTON2",
            "MB_TOPMOST",
        ],
    ),
];

const ORACLE: &str = r#"
static uint64_t expected_handle, expected_text, expected_other;
static uint32_t expected_flags, actual_calls, trace_error, expected_api;
uint32_t aletheia_import_user32__DrawTextW(uint64_t dc, uint64_t text,
        uint32_t count, uint64_t rectangle, uint32_t flags) {
    ++actual_calls;
    if (expected_api != 0 || dc != expected_handle || text != expected_text || count != 0xffffffffU ||
        rectangle != expected_other || flags != expected_flags) {
        trace_error = 1;
        return 0;
    }
    uint32_t *right = (uint32_t *)rectangle + 2;
    *right ^= flags;
    return *right + flags;
}
uint32_t aletheia_import_user32__MessageBoxW(uint64_t window, uint64_t text,
        uint64_t caption, uint32_t flags) {
    ++actual_calls;
    if (expected_api != 1 || window != expected_handle || text != expected_text ||
        caption != expected_other || flags != expected_flags) {
        trace_error = 1;
        return 0;
    }
    return flags ^ (uint32_t)window;
}
"#;

const DRIVER: &str = r#"
__declspec(dllexport) uint32_t func_1000(uint32_t selector, uint32_t input) {
    unsigned short text[] = { 't', 0 }, caption[] = { 'c', 0 };
    uint32_t rectangle[] = { 19, 45, input, 210 };
    expected_handle = 0xfedcba9800000000ULL | input;
    expected_text = (uint64_t)text;
    expected_api = selector >= 3;
    expected_other = expected_api ? (uint64_t)caption : (uint64_t)rectangle;
    actual_calls = trace_error = 0;
    uint32_t result;
    switch (selector) {
    case 0:
        expected_flags = 0x421;
        result = draw_known(expected_handle, expected_text, expected_other);
        break;
    case 1:
        expected_flags = input;
        result = draw_unknown(expected_handle, expected_text, expected_other, input);
        break;
    case 2:
        expected_flags = input ? 0x20 : 0x400;
        result = draw_choice(expected_handle, expected_text, expected_other, input);
        break;
    case 3:
        expected_flags = 0x30;
        result = message_known(expected_handle, expected_text, expected_other);
        break;
    default:
        expected_flags = 0x40134;
        result = message_grouped(expected_handle, expected_text, expected_other);
        break;
    }
    if (actual_calls != 1 || trace_error ||
        rectangle[2] != (expected_api ? input : input ^ expected_flags)) {
        return ~result;
    }
    return result;
}
"#;

fn sdk_library(name: &str) -> PathBuf {
    let root = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/Lib");
    fs::read_dir(root)
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path().join("um/x64").join(name))
        .filter(|path| path.is_file())
        .max()
        .unwrap_or_else(|| panic!("missing Windows SDK x64 {name}"))
}

fn checked_imports(snapshot: &AnalysisSnapshot) -> String {
    let mut translation_unit = String::from(ORACLE);
    for (name, symbol, flags) in WRAPPERS {
        let entry = export_entry(snapshot, name);
        let rendered = render_native(snapshot, entry, 128, Renderer::C);
        assert_eq!(
            rendered.dialect,
            Some(Dialect::C),
            "{name}:\n{}",
            rendered.source
        );
        let [import] = rendered.import_calls.as_slice() else {
            panic!("expected one import in {name}");
        };
        let hook = format!("aletheia_import_user32__{symbol}");
        assert_eq!(import.symbol, symbol);
        assert!(rendered.source.contains(&format!("{hook}(")));
        for parameter in &import.prototype.parameters {
            assert!(rendered.source.contains(&format!("p_{}", parameter.name)));
        }
        let lines: Vec<_> = rendered.source.lines().collect();
        let Some(call_line) = rendered
            .source_locations
            .iter()
            .find(|location| {
                location.address == import.source.va && lines[location.line - 1].contains(&hook)
            })
            .map(|location| location.line)
        else {
            panic!("unmapped import call {name}\n{}", rendered.source);
        };
        for flag in flags {
            assert!(lines[call_line - 1].contains(flag), "{name}: {flag}");
        }
        let ast = rendered.ast.as_ref().unwrap();
        if name == "draw_known" {
            assert!(
                lines[call_line - 1].contains("0x421ULL /*"),
                "{}",
                rendered.source
            );
            assert!(ast.elided.iter().any(|elided| {
                elided.va == import.symbolic_arguments[0].definition.va
                    && elided.reason == ast::ElisionReason::Folded
            }));
        }
        for argument in &import.symbolic_arguments {
            assert!(
                rendered.tokens.iter().any(|token| {
                    let text = &rendered.source[token.start..token.start + token.len];
                    token.kind == aletheia_core::decompile::render::TokenKind::Comment
                        && argument.names.iter().all(|name| text.contains(name))
                        && token.expr.is_some_and(|id| {
                            ast.exprs[id.0 as usize].origins.iter().any(|origin| {
                                origin.va == argument.definition.va
                                    && origin.role == ast::Role::Folded
                            })
                        })
                }),
                "{name}: missing import setup address on the argument token"
            );
        }

        let original = &ast.signature.name;
        translation_unit.push_str(&format!(
            "#define {original} {name}\n{}\n#undef {original}\n",
            rendered.source
        ));
    }
    translation_unit.push_str(DRIVER);
    translation_unit
}

#[test]
#[ignore = "requires MSVC x64, the Windows SDK, and Windows Python"]
fn win64_c_preview_recompiles_catalog_imports() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = msvc::new_scratch();
    let user32 = sdk_library("user32.lib");
    let kernel32 = sdk_library("kernel32.lib");
    let cases: Vec<_> = (0..5)
        .flat_map(|selector| {
            [0u32, 1, 0x8000_0000, u32::MAX]
                .into_iter()
                .flat_map(move |start| {
                    (0..8).map(move |offset| {
                        let input = start.wrapping_add(offset);
                        let flags = match selector {
                            0 => 0x421,
                            1 => input,
                            2 if input == 0 => 0x400,
                            2 => 0x20,
                            3 => 0x30,
                            _ => 0x40134,
                        };
                        let api_result = if selector < 3 {
                            (input ^ flags).wrapping_add(flags)
                        } else {
                            input ^ flags
                        };
                        ([selector, input], api_result.wrapping_add(1))
                    })
                })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let output = scratch.join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            msvc::MSVC_X64_LINK,
            msvc::build_fixture(
                &cl,
                &fixtures.join("ir_win32_arguments.c"),
                &output,
                optimization,
                false,
                std::slice::from_ref(&user32),
                &[],
            ),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        assert_win64_c_export_returns(&checked_imports(&snapshot), &cases);

        let Some(dll) = corpus::require_found(
            msvc::MSVC_X64_LINK,
            msvc::build_fixture(
                &cl,
                &fixtures.join("ast_import_result.c"),
                &output,
                optimization,
                false,
                std::slice::from_ref(&kernel32),
                &[],
            ),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let high_entry = export_entry(&snapshot, "import_high_result");
        let high_ir = snapshot.lift_ir(high_entry, 128).unwrap();
        assert!(
            high_ir.instructions.iter().all(|instruction| matches!(
                instruction.operation,
                Operation::Nop
                    | Operation::Move { .. }
                    | Operation::Update { .. }
                    | Operation::Call { .. }
                    | Operation::Return { stack_adjust: 0 }
            )),
            "{:#?}",
            high_ir.instructions
        );
        let high = render_native(&snapshot, high_entry, 128, Renderer::C);
        assert_eq!(high.dialect, Some(Dialect::Evidence), "{}", high.source);
        assert_eq!(high.import_calls[0].symbol, "GetCurrentProcessId");
        if optimization == "/Od" {
            let low = render_native(
                &snapshot,
                export_entry(&snapshot, "import_low_result"),
                128,
                Renderer::C,
            );
            assert_eq!(low.dialect, Some(Dialect::C), "{}", low.source);
            assert!(
                low.source
                    .contains("aletheia_import_kernel32__GetCurrentProcessId(void)")
            );
            assert_eq!(
                low.ast.as_ref().unwrap().signature.integer_result,
                Some(Width::W32)
            );
        }
    }
}
