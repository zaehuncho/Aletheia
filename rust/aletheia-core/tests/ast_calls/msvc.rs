//! Recompile C call hooks and compare against natively compiled callers.

use super::*;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::decompile::ast::{ElisionReason, ExprKind, NativeIntrinsic, Role};
use aletheia_core::ir::Location;
use aletheia_core::ir::calls::{CallSite, PointerMemory};

#[path = "windows_imports.rs"]
mod windows_imports;

fn export_entry(snapshot: &AnalysisSnapshot, name: &str) -> u64 {
    let exports = snapshot
        .pe_metadata(Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    u64::from(
        exports
            .entries
            .iter()
            .find(|entry| entry.names.iter().any(|export| export.text == name))
            .unwrap_or_else(|| panic!("missing export {name}"))
            .target_rva,
    )
}

fn native_returns<const N: usize>(
    python: &Path,
    dll: &Path,
    name: &str,
    inputs: &[[u32; N]],
) -> Vec<u32> {
    let run = r#"
import ctypes, json, sys
function = getattr(ctypes.WinDLL(sys.argv[1]), sys.argv[2])
inputs = json.loads(sys.argv[3])
function.argtypes = [ctypes.c_uint32] * len(inputs[0])
function.restype = ctypes.c_uint32
print(json.dumps([function(*args) for args in inputs]))
"#;
    let inputs: Vec<_> = inputs.iter().map(<[u32; N]>::as_slice).collect();
    let output = checked_output(
        Command::new(python)
            .args(["-I", "-c", run])
            .arg(dll)
            .arg(name)
            .arg(serde_json::to_string(&inputs).unwrap()),
    );
    let values: Vec<_> = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(values.len(), inputs.len());
    values
}

fn checked_projection(
    snapshot: &AnalysisSnapshot,
    export: &str,
    count: usize,
) -> (DecompiledFunction, Vec<CallSite>) {
    let entry = export_entry(snapshot, export);
    let analysis = snapshot.analyze_ir(entry, 128).unwrap();
    let calls = analysis.frame.call_sites;
    assert_eq!(calls.len(), count, "{export}: {calls:#?}");
    let rendered = render_native(snapshot, entry, 128, Renderer::C);
    assert_eq!(
        rendered.dialect,
        Some(Dialect::C),
        "{export}: {calls:#?}\n{}",
        rendered.source
    );
    let lines: Vec<_> = rendered.source.lines().collect();
    for site in &calls {
        assert!(site.closed_integer_leaf);
        assert_eq!(site.stack_arguments[0].position, 5);
        assert!(
            rendered
                .source_locations
                .iter()
                .any(|location| location.address == site.source.va
                    && lines[location.line - 1]
                        .contains(&format!("aletheia_call_{:x}(", site.target_rva))),
            "unmapped call {site:#?}\n{}",
            rendered.source
        );
    }
    (rendered, calls)
}

#[test]
#[ignore = "requires the MSVC x64 C compiler, MASM and Windows Python"]
fn win64_c_preview_projects_jump_tables_with_closed_calls() {
    let names = [
        "table_closed_call",
        "table_reset_then_call",
        "table_projection_leaf",
        "table_call_reads_scratch",
        "table_read_scratch_leaf",
    ];
    let fixture = build_masm_fixture("ir_table_calls", &names, &new_scratch());
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&fixture).unwrap());
    let python = PathBuf::from(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()));
    let inputs: Vec<_> = (0..260)
        .chain([0x7fff_ffff, 0x8000_0000, u32::MAX])
        .map(|value| [value])
        .collect();
    let leaf = export_entry(&snapshot, "table_projection_leaf");
    let leaf_view = render_native(&snapshot, leaf, 128, Renderer::C);
    assert_eq!(leaf_view.dialect, Some(Dialect::C));
    let leaf_symbol = format!("aletheia_call_{leaf:x}");
    let leaf_source = leaf_view
        .source
        .replacen(leaf_view.name.as_str(), &leaf_symbol, 1);

    for name in &names[..2] {
        let entry = export_entry(&snapshot, name);
        let ir = snapshot.lift_ir(entry, 128).unwrap();
        let [table] = ir.jump_tables.as_slice() else {
            panic!("{name} should have a recovered table");
        };
        assert_eq!(table.cases.len(), 2);
        let unit = rendered_fixture_unit(&snapshot, entry, name);
        assert!(unit.contains("switch (") && unit.contains(&leaf_symbol));
        let observe = |image: &Path| native_returns(&python, image, name, &inputs);
        let expected = observe(&fixture);
        assert_eq!(&expected[..3], &[21, 33, 44]);
        check_c_fixture_unit(name, &format!("{leaf_source}\n{unit}"), &expected, observe);
    }

    let name = "table_call_reads_scratch";
    let entry = export_entry(&snapshot, name);
    let ir = snapshot.lift_ir(entry, 128).unwrap();
    let [table] = ir.jump_tables.as_slice() else {
        panic!("scratch-dependent dispatch should have a recovered table");
    };
    let offset = u32::from_le_bytes(table.cases[0].bytes.as_slice().try_into().unwrap());
    let native = native_returns(&python, &fixture, name, &inputs);
    assert_eq!(&native[..3], &[offset, 33, 44]);
    let rendered = render_native(&snapshot, entry, 128, Renderer::C);
    assert_eq!(rendered.dialect, Some(Dialect::Evidence));
}

#[test]
#[ignore = "requires the MSVC x64 C compiler, MASM and Windows Python"]
fn win64_c_preview_recompiles_direct_integer_calls() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scratch = msvc::new_scratch();
    let inputs: Vec<_> = [0u32, 0x7fff_fff0, 0xffff_fff0]
        .into_iter()
        .flat_map(|start| {
            (0..16).map(move |i| {
                let value = start + i;
                [
                    value,
                    value.reverse_bits(),
                    value.rotate_left(13),
                    !value,
                    value ^ 0x6800_0132,
                ]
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
                &fixtures.join("ast_direct_calls.c"),
                &output,
                optimization,
                false,
                &[],
                &[],
            ),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        for (export, framed) in [("scalar_call", false), ("scalar_framed_call", true)] {
            let (rendered, calls) = checked_projection(&snapshot, export, 1);
            if framed {
                let callee = snapshot
                    .analyze_ir(u64::from(calls[0].target_rva), 128)
                    .unwrap();
                assert!(
                    callee
                        .frame
                        .stack_slots
                        .iter()
                        .any(|slot| slot.region == StackRegion::Local)
                );
            }
            let hook = format!("aletheia_call_{:x}", calls[0].target_rva);
            let register_types: Vec<_> = calls[0]
                .arguments
                .iter()
                .map(|argument| format!("uint{}_t", argument.register.part.width().bits()))
                .collect();
            let [a_type, b_type, c_type, d_type] = register_types.as_slice() else {
                panic!("expected four register arguments");
            };
            let name = &rendered.ast.as_ref().unwrap().signature.name;
            let source = format!(
                r#"
static uint32_t call_count;
static uint32_t seen[5];
uint32_t {hook}({a_type} a, {b_type} b, {c_type} c, {d_type} d, uint32_t e) {{
    ++call_count;
    seen[0] = a; seen[1] = b; seen[2] = c; seen[3] = d; seen[4] = e;
    return ((uint32_t)a - (uint32_t)b) ^ ((uint32_t)c + (uint32_t)d) ^ (e + 5);
}}
#define {name} projected
{rendered_source}
#undef {name}
__declspec(dllexport) uint32_t func_1000(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {{
    call_count = 0;
    uint32_t result = projected(a, b, c, d, e);
    if (call_count != 1 || seen[0] != d || seen[1] != a || seen[2] != c ||
        seen[3] != b || seen[4] != (e ^ a)) {{ return ~result; }}
    return result;
}}
"#,
                rendered_source = rendered.source
            );
            let returns = native_returns(&python, &dll, export, &inputs);
            let cases: Vec<_> = inputs.iter().copied().zip(returns).collect();
            assert_win64_c_export_returns(&source, &cases);
        }
    }

    let assembly = scratch.join("masm");
    fs::create_dir(&assembly).unwrap();
    let wrappers = [
        ("call_twice", true),
        ("call_live_flags", true),
        ("call_live_volatile", true),
        ("call_live_home", true),
        ("call_uninitialized_frame", false),
        ("call_frame_flags", false),
        ("call_read_after_private_write", true),
    ];
    let mut names = wrappers.map(|(name, _)| name).to_vec();
    names.push("call_read_only_with_local");
    let outside_writer = "call_read_after_pointer_write";
    names.push(outside_writer);
    let copy_exports = ["call_fold_copies", "call_keep_overwritten_source"];
    names.extend(copy_exports);
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(
            &cl,
            &fixtures.join("ast_direct_calls.asm"),
            &assembly,
            &names,
        ),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let (rendered, calls) = checked_projection(&snapshot, names[0], 2);
    assert_eq!(calls[0].target_rva, calls[1].target_rva);
    let caller = snapshot
        .analyze_ir(export_entry(&snapshot, names[0]), 128)
        .unwrap();
    for call in &calls {
        let argument = &call.stack_arguments[0];
        assert_eq!(argument.width, Width::W32);
        assert!(caller.frame.stack_slots.iter().any(|slot| {
            slot.width == Some(Width::W64)
                && Some(slot.entry_offset) == argument.caller_entry_offset
        }));
    }
    let hook = format!("aletheia_call_{:x}", calls[0].target_rva);
    assert_eq!(
        rendered.source.matches("extern ").count(),
        1,
        "{}",
        rendered.source
    );
    let name = &rendered.ast.as_ref().unwrap().signature.name;
    let source = format!(
        r#"
static uint32_t expected_a, expected_b, calls, wrong;
uint32_t {hook}(uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e) {{
    if ((calls == 0 && (a != expected_a || b != expected_b || c != 9 || d != 7 || e != b)) ||
        (calls == 1 && (a != expected_a || b != 13 || c != 7 || d != 9 || e != 17))) {{ wrong = 1; }}
    ++calls;
    return (((a - b) ^ c) + d) ^ e;
}}
#define {name} projected
{rendered_source}
#undef {name}
__declspec(dllexport) uint32_t func_1000(uint32_t a, uint32_t b) {{
    expected_a = a;
    expected_b = b;
    calls = wrong = 0;
    uint32_t result = projected(a, b);
    return calls == 2 && !wrong ? result : ~result;
}}
"#,
        rendered_source = rendered.source
    );
    let inputs: Vec<_> = inputs.iter().map(|row| [row[0], row[1]]).collect();
    let returns = native_returns(&python, &dll, names[0], &inputs);
    let cases: Vec<_> = inputs.iter().copied().zip(returns).collect();
    assert_win64_c_export_returns(&source, &cases);
    for &(name, qualified) in &wrappers[1..] {
        let entry = export_entry(&snapshot, name);
        let analysis = snapshot.analyze_ir(entry, 128).unwrap();
        assert_eq!(
            analysis.frame.call_sites[0].closed_integer_leaf, qualified,
            "{name}"
        );
        let rendered = render_native(&snapshot, entry, 128, Renderer::C);
        assert_eq!(
            rendered.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            rendered.source
        );
    }
    let entry = export_entry(&snapshot, outside_writer);
    let analysis = snapshot.analyze_ir(entry, 128).unwrap();
    let [site] = analysis.frame.call_sites.as_slice() else {
        panic!("expected one external writer call");
    };
    assert!(site.closed_integer_leaf);
    assert_eq!(site.arguments[0].minimum_object_size, Some(4));
    assert_eq!(
        site.pointer_memory,
        Some(PointerMemory {
            reads: true,
            writes: true
        })
    );
    let rendered = render_native(&snapshot, entry, 128, Renderer::C);
    assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);
    let hook = format!("aletheia_call_{:x}", site.target_rva);
    let name = &rendered.ast.as_ref().unwrap().signature.name;
    let pointer = if rendered.source.lines().next().unwrap().contains("void *") {
        "&output"
    } else {
        "(uint64_t)&output"
    };
    let source = format!(
        r#"
uint32_t {hook}(void *address, uint32_t salt) {{
    uint32_t *word = address;
    *word ^= salt;
    return *word;
}}
{rendered_source}
__declspec(dllexport) uint32_t func_1000(uint32_t initial, uint32_t salt) {{
    uint32_t output = initial;
    uint32_t result = {name}({pointer}, salt);
    return output == (initial ^ salt) ? result : ~initial;
}}
"#,
        rendered_source = rendered.source
    );
    let reference = checked_output(
        Command::new(&python)
            .args([
                "-I",
                "-c",
                r#"
import ctypes, json, sys
function = ctypes.CDLL(sys.argv[1]).call_read_after_pointer_write
function.argtypes = [ctypes.POINTER(ctypes.c_uint32), ctypes.c_uint32]
function.restype = ctypes.c_uint32
rows = []
for initial, salt in json.loads(sys.argv[2]):
    word = ctypes.c_uint32(initial)
    result = function(ctypes.byref(word), salt)
    rows.append([result, word.value])
print(json.dumps(rows))
"#,
            ])
            .arg(&dll)
            .arg(serde_json::to_string(&inputs).unwrap()),
    );
    let native: Vec<(u32, u32)> = serde_json::from_slice(&reference.stdout).unwrap();
    assert_eq!(native.len(), inputs.len());
    let cases: Vec<_> = inputs
        .iter()
        .copied()
        .zip(native)
        .map(|(input, (result, written))| {
            let [initial, salt] = input;
            assert_eq!((result, written), (initial, initial ^ salt));
            (input, result)
        })
        .collect();
    assert_win64_c_export_returns(&source, &cases);

    let entry = export_entry(&snapshot, "call_read_only_with_local");
    let analysis = snapshot.analyze_ir(entry, 128).unwrap();
    assert_eq!(
        analysis.frame.call_sites[0].pointer_memory,
        Some(PointerMemory {
            reads: true,
            writes: false
        })
    );
    let rendered = render_native(&snapshot, entry, 128, Renderer::C);
    assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);

    for (export, fold) in copy_exports.into_iter().zip([true, false]) {
        let entry = export_entry(&snapshot, export);
        let analysis = snapshot.analyze_ir(entry, 128).unwrap();
        let site = &analysis.frame.call_sites[0];
        let rendered = render_native(&snapshot, entry, 128, Renderer::C);
        assert_eq!(rendered.dialect, Some(Dialect::C), "{}", rendered.source);
        let ast = rendered.ast.as_ref().unwrap();
        let call = ast.exprs.iter().find(|expr| {
            matches!(expr.kind, ExprKind::Intrinsic { native: Some(NativeIntrinsic::Call { source, .. }), .. } if source == site.source)
        }).unwrap();
        let copies: Vec<_> = analysis
            .ir
            .instructions
            .iter()
            .filter_map(|instruction| match instruction.operation {
                Operation::Move {
                    destination: Location::Register { register },
                    ..
                } if matches!(register.parent, Gpr::R8 | Gpr::R10 | Gpr::R11) => {
                    Some(instruction.source.va)
                }
                _ => None,
            })
            .collect();
        assert_eq!(copies.len(), if fold { 3 } else { 2 });
        for copy in copies {
            assert_eq!(
                ast.elided
                    .iter()
                    .any(|item| item.va == copy && item.reason == ElisionReason::Folded),
                fold,
                "{export}: {copy:#x}\n{}",
                rendered.source
            );
            assert_eq!(
                call.origins
                    .iter()
                    .any(|origin| origin.va == copy && origin.role == Role::Folded),
                fold,
                "{export}: {copy:#x}"
            );
        }
        let hook = format!("aletheia_call_{:x}", site.target_rva);
        let name = &ast.signature.name;
        let source = format!(
            r#"
uint32_t {hook}(uint64_t unused, uint32_t subtrahend, uint32_t minuend) {{
    return minuend - subtrahend;
}}
#define {name} projected
{rendered_source}
#undef {name}
__declspec(dllexport) uint32_t func_1000(uint32_t a, uint32_t b) {{
    return projected(a, b);
}}
"#,
            rendered_source = rendered.source,
        );
        let returns = native_returns(&python, &dll, export, &inputs);
        for (&[a, b], &result) in inputs.iter().zip(&returns) {
            assert_eq!(
                result,
                if fold {
                    a.wrapping_sub(b)
                } else {
                    0u32.wrapping_sub(b)
                }
            );
        }
        let cases: Vec<_> = inputs.iter().copied().zip(returns).collect();
        assert_win64_c_export_returns(&source, &cases);
    }
}

#[test]
#[ignore = "requires MSVC x64 and Windows Python"]
fn win64_c_preview_recompiles_read_only_calls_into_a_private_frame() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let exports = [
        "call_pointer_into_frame",
        "call_pointer_frame_fields",
        "call_pointer_frame_uninitialized",
        "call_pointer_frame_escape",
        "call_pointer_frame_identity",
        "call_pointer_frame_home",
    ];
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_direct_calls.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &fixture, &scratch, &exports),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    for (name, size) in [(exports[0], 4), (exports[1], 8)] {
        let entry = export_entry(&snapshot, name);
        let analysis = snapshot.analyze_ir(entry, 128).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{:?}", analysis.frame.call_sites)
        };
        assert!(site.closed_integer_leaf && site.arguments[0].relocatable_pointer);
        assert_eq!(site.arguments[0].minimum_object_size, Some(size));
        let view = render_native(&snapshot, entry, 128, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        assert!(
            view.source.contains(&format!("[{size}];")),
            "{}",
            view.source
        );
        let hook = format!("aletheia_call_{:x}", site.target_rva);
        assert!(view.source.contains(&format!("{hook}((void *)&local_")));
        let symbol = &view.ast.as_ref().unwrap().signature.name;
        let invocation = if size == 4 {
            "projected()"
        } else {
            "projected(a, b)"
        };
        let expected = if size == 4 {
            "value == 42"
        } else {
            "value == a_input && read32(p + 4) == b_input"
        };
        let result = if size == 4 {
            "value"
        } else {
            "value ^ read32(p + 4)"
        };
        let source = format!(
            r#"
static uint32_t read32(const uint8_t *p) {{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}}
uint32_t load_u32(uint64_t address) {{ return read32((const uint8_t *)address); }}
void store_u32(uint64_t address, uint32_t value) {{
    uint8_t *p = (uint8_t *)address;
    for (unsigned i = 0; i < 4; ++i) {{ p[i] = (uint8_t)(value >> (8 * i)); }}
}}
static uint32_t a_input, b_input, calls, valid;
uint32_t {hook}(void *address) {{
    const uint8_t *p = address;
    uint32_t value = read32(p);
    calls++;
    valid = ({expected});
    return {result};
}}
#define {symbol} projected
{}
#undef {symbol}
__declspec(dllexport) uint32_t func_1000(uint32_t a, uint32_t b) {{
    a_input = a;
    b_input = b;
    calls = valid = 0;
    uint32_t result = {invocation};
    return calls == 1 && valid ? result : ~result;
}}
"#,
            view.source,
        );
        let inputs: Vec<_> = (0..64_u32)
            .map(|i| [i.wrapping_mul(0x9e37_79b9), !i.wrapping_mul(0x1062_4dd3)])
            .collect();
        let returns = native_returns(&python, &dll, name, &inputs);
        let cases: Vec<_> = inputs.into_iter().zip(returns).collect();
        assert_win64_c_export_returns(&source, &cases);
    }
    for name in &exports[2..] {
        let entry = export_entry(&snapshot, name);
        let analysis = snapshot.analyze_ir(entry, 128).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{:?}", analysis.frame.call_sites)
        };
        assert!(site.closed_integer_leaf, "{name}");
        assert_eq!(
            site.arguments[0].relocatable_pointer,
            *name != exports[4],
            "{name}"
        );
        let view = render_native(&snapshot, entry, 128, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::Evidence),
            "{name}\n{}",
            view.source
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 C compiler and Windows Python"]
fn win64_c_preview_recompiles_pointer_call_with_memory_effects() {
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ir_calls.c");
    let scratch = msvc::new_scratch();
    let inputs: Vec<_> = [0u32, 0x7fff_fff0, 0xffff_fff0]
        .into_iter()
        .flat_map(|start| {
            (0..16).map(move |offset| {
                let initial = start + offset;
                [initial, initial.reverse_bits()]
            })
        })
        .collect();
    for optimization in ["/Od", "/O2"] {
        let output = scratch.join(&optimization[1..]);
        fs::create_dir(&output).unwrap();
        let Some(dll) = corpus::require_found(
            msvc::MSVC_X64_LINK,
            msvc::build_fixture(&cl, &fixture, &output, optimization, false, &[], &[]),
        ) else {
            return;
        };
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
        let entry = export_entry(&snapshot, "call_mix");
        let analysis = snapshot.analyze_ir(entry, 128).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{optimization}: expected one call site");
        };
        assert!(site.closed_integer_leaf);
        assert_eq!(site.arguments[0].minimum_object_size, Some(12));
        assert_eq!(
            site.pointer_memory,
            Some(PointerMemory {
                reads: true,
                writes: true
            })
        );
        let rendered = render_native(&snapshot, entry, 128, Renderer::C);
        assert_eq!(
            rendered.dialect,
            Some(Dialect::C),
            "{optimization}\n{}",
            rendered.source
        );
        let hook = format!("aletheia_call_{:x}", site.target_rva);
        let salt_type = format!("uint{}_t", site.arguments[1].register.part.width().bits());
        let value_type = format!("uint{}_t", site.arguments[2].register.part.width().bits());
        assert!(
            rendered
                .source
                .contains(&format!("{hook}(void *, {salt_type}, {value_type})"))
        );
        let callee = render_native(&snapshot, u64::from(site.target_rva), 128, Renderer::C);
        assert_eq!(
            callee.dialect,
            Some(Dialect::C),
            "{optimization}\n{}",
            callee.source
        );
        assert!(callee.source.contains("load_u32(") && callee.source.contains("store_u32("));
        let callee_name = &callee.ast.as_ref().unwrap().signature.name;
        let callee_pointer = if callee.source.lines().next().unwrap().contains("void *") {
            "address"
        } else {
            "(uint64_t)address"
        };
        let ast = rendered.ast.as_ref().unwrap();
        let name = &ast.signature.name;
        let pointer = if rendered.source.lines().next().unwrap().contains("void *") {
            "(void *)output"
        } else {
            "(uint64_t)output"
        };
        let source = format!(
            r#"
uint32_t load_u32(uint64_t address) {{ return *(volatile uint32_t *)address; }}
void store_u32(uint64_t address, uint32_t value) {{ *(volatile uint32_t *)address = value; }}
#define {callee_name} projected_callee
{callee_source}
#undef {callee_name}
static void *expected_pointer;
static uint32_t expected_value, calls, wrong;
uint32_t {hook}(void *address, {salt_type} salt, {value_type} value) {{
    ++calls;
    if (address != expected_pointer || salt != 42 || value != expected_value) {{
        wrong = 1;
        return 0;
    }}
    return projected_callee({callee_pointer}, salt, value);
}}
#define {name} projected
{rendered_source}
#undef {name}
__declspec(dllexport) uint32_t func_1000(uint32_t initial, uint32_t value) {{
    uint32_t output[3] = {{ initial, initial, initial }};
    uint32_t first = 42 ^ value ^ initial;
    uint32_t last = initial + first + value;
    expected_pointer = output;
    expected_value = value;
    calls = wrong = 0;
    uint32_t result = projected({pointer}, value);
    if (wrong || calls != 1 || output[0] != first ||
        output[1] != initial || output[2] != last) {{ return ~(last ^ 0x101); }}
    return result;
}}
"#,
            callee_source = callee.source,
            rendered_source = rendered.source
        );
        let reference = checked_output(
            Command::new(&python)
                .args(["-I", "-c", CALL_REFERENCE])
                .arg(&dll)
                .arg(serde_json::to_string(&inputs).unwrap()),
        );
        let native: Vec<(u32, [u32; 3])> = serde_json::from_slice(&reference.stdout).unwrap();
        assert_eq!(native.len(), inputs.len());
        let cases: Vec<_> = inputs
            .iter()
            .copied()
            .zip(native)
            .map(|(input, (result, bytes))| {
                let [initial, value] = input;
                let first = 42 ^ value ^ initial;
                let last = initial.wrapping_add(first).wrapping_add(value);
                assert_eq!(bytes, [first, initial, last]);
                assert_eq!(result, last ^ 0x101);
                (input, result)
            })
            .collect();
        assert_win64_c_export_returns(&source, &cases);
    }
}

#[test]
#[ignore = "requires MSVC x64 MASM and Windows Python"]
fn win64_c_preview_recompiles_a_self_initializing_stack_buffer_call() {
    use aletheia_core::ir::{Gpr, Operation};
    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let exports = [
        "call_private_initializer",
        "call_copied_private_initializer",
        "call_private_reader_writer",
    ];
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_direct_calls.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &fixture, &scratch, &exports),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    for export in &exports[..2] {
        let rva = export_entry(&snapshot, export);
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        let [site] = analysis.frame.call_sites.as_slice() else {
            panic!("{:?}", analysis.frame.call_sites);
        };
        assert!(site.closed_integer_leaf);
        assert!(site.arguments[0].relocatable_pointer && site.arguments[0].writes_before_read);
        assert_eq!(site.arguments[0].minimum_object_size, Some(16));
        let c = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
        assert!(c.source.contains("[16];"), "{}", c.source);
        let ast = c.ast.as_ref().unwrap();
        assert!(ast::check::validate(ast, Some(&analysis.ir)).is_empty());
        if *export == "call_copied_private_initializer" {
            let setup: Vec<_> = analysis
                .ir
                .instructions
                .iter()
                .filter_map(|instruction| match instruction.operation {
                    Operation::Address { destination, .. } if destination.parent == Gpr::Rax => {
                        Some(instruction.source.va)
                    }
                    Operation::Move {
                        destination: Location::Register { register },
                        ..
                    } if matches!(register.parent, Gpr::R10 | Gpr::Rcx) => {
                        Some(instruction.source.va)
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(setup.len(), 3);
            let call = ast.exprs.iter().find(|expr| {
            matches!(expr.kind, ExprKind::Intrinsic { native: Some(NativeIntrinsic::Call { source, .. }), .. } if source == site.source)
        }).unwrap();
            for address in setup {
                assert!(ast.elided.iter().any(
                    |elision| elision.va == address && elision.reason == ElisionReason::Folded
                ));
                assert!(
                    call.origins
                        .iter()
                        .any(|origin| origin.va == address && origin.role == Role::Folded)
                );
            }
        }
        let hook = format!("aletheia_call_{:x}", site.target_rva);
        let source = format!(
            r#"
uint32_t {hook}(void *object, uint64_t size, uint8_t value) {{
    uint8_t *buffer = object;
    buffer[0] = value;
    buffer[size - 1] = (uint8_t)(value + 1);
    return buffer[0] + buffer[size - 1];
}}
__declspec(dllexport) {}
"#,
            c.source.replace(&ast.signature.name, "func_1000")
        );
        let mut inputs = vec![[0], [1], [255], [256], [0x8000_0000], [u32::MAX]];
        inputs.extend((1..=58u32).map(|seed| [seed.wrapping_mul(0x9e37_79b9)]));
        let results = native_returns(&python, &dll, export, &inputs);
        let cases: Vec<_> = inputs.into_iter().zip(results).collect();
        assert_win64_c_export_returns(&source, &cases);
    }

    let rva = export_entry(&snapshot, exports[2]);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    let [site] = analysis.frame.call_sites.as_slice() else {
        panic!("{:?}", analysis.frame.call_sites);
    };
    assert!(site.closed_integer_leaf);
    assert!(!site.arguments[0].writes_before_read);
    let c = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(c.dialect, Some(Dialect::Evidence), "{}", c.source);
}

#[test]
#[ignore = "requires MSVC x64 MASM and Windows Python"]
fn win64_c_preview_recompiles_r13_frame() {
    use aletheia_core::ir::frame::UnwindReport;

    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let export = "use_r13_frame";
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_direct_calls.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &fixture, &scratch, &[export]),
    ) else {
        return;
    };
    let mut bytes = fs::read(&dll).unwrap();
    let snapshot = AnalysisSnapshot::from_bytes(bytes.clone());
    let rva = export_entry(&snapshot, export);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    let UnwindReport::Matched { info } = &analysis.frame.unwind else {
        panic!("{:?}", analysis.frame.unwind);
    };
    let frame_register = info.frame.unwrap();
    assert_eq!(frame_register.register, 13);
    assert_eq!(frame_register.offset_from_rsp, 32);
    let c = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(c.source.contains("local_20"), "{}", c.source);
    assert!(c.source.contains("arg5"), "{}", c.source);
    let ast = c.ast.as_ref().unwrap();
    assert!(ast::check::validate(ast, Some(&analysis.ir)).is_empty());
    let (_, body) = c.source.split_once('{').unwrap();
    assert!(!body.contains("r13"), "{}", c.source);

    let mut inputs = vec![
        [0, 1, 2, 3, 0],
        [1, 0, 0, 0, 0],
        [0, 0, 0, 0, 1],
        [0x8000_0000, 0, 0, 0, 0x8000_0000],
        [u32::MAX, 0, 0, 0, 1],
        [u32::MAX, 0, 0, 0, u32::MAX],
    ];
    inputs.extend((1..=58u32).map(|seed| {
        let first = seed.wrapping_mul(0x9e37_79b9);
        [first, seed, seed + 1, seed + 2, first.rotate_left(13)]
    }));
    let returns = native_returns(&python, &dll, export, &inputs);
    assert!(
        inputs
            .iter()
            .zip(&returns)
            .all(|(args, &value)| args[0].wrapping_add(args[4]) == value)
    );
    let cases: Vec<_> = inputs.into_iter().zip(returns).collect();
    let source = format!(
        "__declspec(dllexport) {}",
        c.source.replace(&ast.signature.name, "func_1000")
    );
    assert_win64_c_export_returns(&source, &cases);

    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(info.unwind_rva))
        .unwrap();
    let header = (section.raw_ptr + info.unwind_rva - section.vaddr) as usize;
    assert_eq!(bytes[header + 3], 0x2d);
    bytes[header + 3] = 0x3d;
    let mismatched = AnalysisSnapshot::from_bytes(bytes);
    let analysis = mismatched.analyze_ir(rva, 128).unwrap();
    assert!(
        matches!(analysis.frame.unwind, UnwindReport::Conflict { .. }),
        "{:?}",
        analysis.frame.unwind
    );
    let output = render_native(&mismatched, rva, 128, Renderer::C);
    assert_eq!(output.dialect, Some(Dialect::Evidence), "{}", output.source);
}

#[test]
#[ignore = "requires MSVC x64 MASM and Windows Python"]
fn win64_c_preview_recompiles_fixed_register_saves() {
    use aletheia_core::ir::Gpr;
    use aletheia_core::ir::frame::{AccessKind, StackRegion, UnwindReport};

    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let exports = ["use_saved_rbx", "read_saved_rbx"];
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_direct_calls.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &fixture, &scratch, &exports),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let rva = export_entry(&snapshot, exports[0]);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    assert!(matches!(
        analysis.frame.unwind,
        UnwindReport::Matched { .. }
    ));
    let saved = analysis
        .frame
        .stack_slots
        .iter()
        .find(|slot| slot.region == StackRegion::SavedRegister { register: Gpr::Rbx })
        .unwrap();
    assert_eq!(saved.entry_offset, -8);
    assert_eq!(saved.accesses.len(), 3);
    assert_eq!(
        saved
            .accesses
            .iter()
            .filter(|access| access.kind == AccessKind::Read)
            .count(),
        2
    );
    let c = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    let ast = c.ast.as_ref().unwrap();
    assert!(ast::check::validate(ast, Some(&analysis.ir)).is_empty());
    for access in &saved.accesses {
        assert!(ast.elided.iter().any(|elision| {
            elision.va == access.source.va && elision.reason == ElisionReason::Folded
        }));
    }

    let mut inputs = vec![
        [0, 0],
        [1, 0],
        [u32::MAX, 0],
        [0, u32::MAX],
        [0x8000_0000, 1],
        [u32::MAX, u32::MAX],
    ];
    inputs.extend((1..=29u32).flat_map(|seed| {
        let first = seed.wrapping_mul(0x9e37_79b9);
        [[first, 0], [first, seed]]
    }));
    let returns = native_returns(&python, &dll, exports[0], &inputs);
    let cases: Vec<_> = inputs.into_iter().zip(returns).collect();
    let source = format!(
        "__declspec(dllexport) {}",
        c.source.replace(&ast.signature.name, "func_1000")
    );
    assert_win64_c_export_returns(&source, &cases);

    let rva = export_entry(&snapshot, exports[1]);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    assert!(matches!(
        analysis.frame.unwind,
        UnwindReport::Matched { .. }
    ));
    let output = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(output.dialect, Some(Dialect::Evidence), "{}", output.source);
}

#[test]
#[ignore = "requires MSVC x64 MASM and Windows Python"]
fn win64_c_preview_recompiles_home_space_register_saves() {
    use aletheia_core::ir::Gpr;
    use aletheia_core::ir::frame::{StackRegion, UnwindReport};

    let Some(cl) = corpus::require_found(msvc::MSVC_X64_CL, msvc::msvc_x64_cl()) else {
        return;
    };
    let Some(python) = env::var_os("ALETHEIA_PYTHON")
        .map(PathBuf::from)
        .or_else(|| corpus::require_tool("python"))
    else {
        return;
    };
    let exports = [
        "use_saved_home",
        "read_saved_home_through_pointer",
        "save_over_stack_argument",
    ];
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ast_direct_calls.asm");
    let scratch = msvc::new_scratch();
    let Some(dll) = corpus::require_found(
        msvc::MSVC_X64_MASM,
        msvc::build_masm_fixture(&cl, &fixture, &scratch, &exports),
    ) else {
        return;
    };
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let rva = export_entry(&snapshot, exports[0]);
    let analysis = snapshot.analyze_ir(rva, 128).unwrap();
    assert!(matches!(
        analysis.frame.unwind,
        UnwindReport::Matched { .. }
    ));
    let c = render_native(&snapshot, rva, 128, Renderer::C);
    assert_eq!(c.dialect, Some(Dialect::C), "{}", c.source);
    assert!(c.source.contains("arg5"), "{}", c.source);
    let ast = c.ast.as_ref().unwrap();
    assert!(ast::check::validate(ast, Some(&analysis.ir)).is_empty());
    for (offset, register) in [(8, Gpr::Rbx), (32, Gpr::Rsi)] {
        let saved = analysis
            .frame
            .stack_slots
            .iter()
            .find(|slot| slot.region == StackRegion::SavedRegister { register })
            .unwrap();
        assert_eq!(saved.entry_offset, offset);
        assert_eq!(saved.accesses.len(), 2);
        for access in &saved.accesses {
            assert!(ast.elided.iter().any(|elision| {
                elision.va == access.source.va && elision.reason == ElisionReason::Folded
            }));
        }
    }

    let mut inputs = vec![
        [0, 0, 0, 0, 0],
        [1, 0, 0, 0, 0],
        [0, 1, 0, 0, 0],
        [0, 0, 1, 0, 0],
        [0, 0, 0, 1, 0],
        [u32::MAX, 0, 0, 0, 1],
    ];
    inputs.extend((1..=58u32).map(|seed| {
        let v = seed.wrapping_mul(0x9e37_79b9);
        [v, v.rotate_left(7), !v, seed, v.rotate_right(3)]
    }));
    let returns = native_returns(&python, &dll, exports[0], &inputs);
    assert!(inputs.iter().zip(&returns).all(|(args, &value)| {
        args[2]
            .wrapping_sub(args[1])
            .wrapping_add(args[0] ^ args[1] ^ args[2])
            .wrapping_add(args[4])
            == value
    }));
    let cases: Vec<_> = inputs.into_iter().zip(returns).collect();
    let [site] = analysis.frame.call_sites.as_slice() else {
        panic!("{:?}", analysis.frame.call_sites);
    };
    assert!(site.closed_integer_leaf);
    let hook = format!("aletheia_call_{:x}", site.target_rva);
    let source = format!(
        "uint32_t {hook}(uint64_t ignored, uint32_t second, uint32_t third) {{ return third - second; }}\n__declspec(dllexport) {}",
        c.source.replace(&ast.signature.name, "func_1000")
    );
    assert_win64_c_export_returns(&source, &cases);

    for (export, offset) in [(exports[1], 8), (exports[2], 40)] {
        let rva = export_entry(&snapshot, export);
        let analysis = snapshot.analyze_ir(rva, 128).unwrap();
        assert!(matches!(
            analysis.frame.unwind,
            UnwindReport::Matched { .. }
        ));
        assert!(analysis.frame.stack_slots.iter().any(|slot| {
            slot.entry_offset == offset
                && slot.region == StackRegion::SavedRegister { register: Gpr::Rbx }
        }));
        let output = render_native(&snapshot, rva, 128, Renderer::C);
        assert_eq!(
            output.dialect,
            Some(Dialect::Evidence),
            "{export}: {}",
            output.source
        );
    }
}
