//! Check immediate register shifts against native Win64 execution.

use super::*;
use aletheia_core::decompile::CRefusal;
use aletheia_core::engines::EngineId;
use aletheia_core::ir::{Location, RegisterPart, Shift, ShiftCount};

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_immediate_register_shifts() {
    let cases = [
        ("left_masked_dword", Shift::Left, RegisterPart::Low32, 1),
        ("left_qword", Shift::Left, RegisterPart::Full64, 63),
        ("left_low_byte", Shift::Left, RegisterPart::Low8, 7),
        ("logical_word", Shift::RightLogical, RegisterPart::Low16, 3),
        (
            "arithmetic_dword",
            Shift::RightArithmetic,
            RegisterPart::Low32,
            7,
        ),
        (
            "arithmetic_qword",
            Shift::RightArithmetic,
            RegisterPart::Full64,
            63,
        ),
        (
            "arithmetic_high_byte",
            Shift::RightArithmetic,
            RegisterPart::High8,
            7,
        ),
    ];
    let names: Vec<_> = cases.iter().map(|case| case.0).collect();
    let mut fixture_exports = names.clone();
    fixture_exports.push("live_carry");

    let scratch = new_scratch();
    let dll = build_masm_fixture("ast_immediate_shifts", &fixture_exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let exports = snapshot
        .pe_metadata(cancellation::Cancellation::NEVER)
        .unwrap()
        .exports
        .unwrap();
    let entry = |name| {
        u64::from(
            exports
                .entries
                .iter()
                .find(|entry| entry.names.iter().any(|export| export.text == name))
                .unwrap_or_else(|| panic!("missing export {name}"))
                .target_rva,
        )
    };
    let mut c = String::from(
        "typedef unsigned char uint8_t;\ntypedef unsigned short uint16_t;\n\
         typedef unsigned int uint32_t;\ntypedef unsigned __int64 uint64_t;\n",
    );
    for (name, operator, part, count) in cases {
        let rva = entry(name);
        let ir = snapshot.lift_ir(rva, 32).unwrap();
        let instruction = ir
            .instructions
            .iter()
            .find(|instruction| {
                matches!(
                    instruction.operation,
                    Operation::Shift {
                        destination: Location::Register { register },
                        operator: actual,
                        count: ShiftCount::Immediate(actual_count),
                    } if (actual, register.part, actual_count) == (operator, part, count)
                )
            })
            .unwrap_or_else(|| panic!("{name} has no expected IR shift"));
        let view = render_native(&snapshot, rva, 32, Renderer::C);
        assert_eq!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
        let ast = view.ast.as_ref().unwrap();
        assert!(ast::check::validate(ast, Some(&ir)).is_empty(), "{name}");
        let lines: Vec<_> = view.source.lines().collect();
        assert!(
            view.source_locations.iter().any(|location| {
                if location.address != instruction.source.va {
                    return false;
                }
                let source = lines[location.line - 1];
                match operator {
                    Shift::Left => source.contains(&format!(" << {count}")),
                    Shift::RightLogical => source.contains(" / 8") || source.contains(" >> 3"),
                    Shift::RightArithmetic => source.contains(&format!(" >> {count}")),
                    Shift::RotateLeft | Shift::RotateRight => {
                        unreachable!("the immediate shift fixture has no rotates")
                    }
                }
            }),
            "{name}\n{}",
            view.source
        );
        c.push_str(&view.source);
        c.push_str(&format!(
            "\n__declspec(dllexport) uint64_t {name}(uint64_t value) {{ return {}(value); }}\n",
            ast.signature.name,
        ));
    }
    let live_carry = entry("live_carry");
    let ir = snapshot.lift_ir(live_carry, 32).unwrap();
    let address = ir
        .instructions
        .iter()
        .find(|instruction| matches!(instruction.operation, Operation::Shift { .. }))
        .unwrap()
        .source
        .va;
    let flags = snapshot
        .decompile_c_preview(
            live_carry,
            32,
            Default::default(),
            cancellation::Cancellation::NEVER,
        )
        .unwrap();
    assert_eq!(flags.decompiled.dialect, Some(Dialect::Evidence));
    assert_eq!(
        flags.engines[&EngineId::Decompiler]
            .value
            .as_ref()
            .unwrap()
            .refusal,
        Some(CRefusal::UnsupportedInstruction { address }),
    );

    let mut inputs = vec![
        0,
        1,
        2,
        u64::MAX,
        u64::MAX - 1,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        i64::MAX as u64,
        i64::MIN as u64,
    ];
    inputs.extend((0..=255).map(|byte| 0x5aa5_8844_8f0f_0000 | (byte << 8) | (255 - byte)));
    let returns = |dll: &Path| {
        let run = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
inputs = json.loads(sys.argv[2])
results = []
for name in json.loads(sys.argv[3]):
    call = getattr(dll, name)
    call.argtypes = [ctypes.c_uint64]
    call.restype = ctypes.c_uint64
    results.append([call(value) for value in inputs])
print(json.dumps(results))
"#;
        let result = checked_output(
            Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                .args(["-I", "-c", run])
                .arg(dll)
                .arg(serde_json::to_string(&inputs).unwrap())
                .arg(serde_json::to_string(&names).unwrap()),
        );
        serde_json::from_slice::<Vec<Vec<u64>>>(&result.stdout).unwrap()
    };
    let expected = returns(&dll);
    let source = scratch.join("projected_shifts.c");
    fs::write(&source, c).unwrap();
    for optimization in ["/Od", "/O2"] {
        let rebuilt = build(&msvc_x64_cl(), &source, &new_scratch(), optimization);
        let actual = returns(&rebuilt);
        for ((name, native), projected) in names.iter().zip(&expected).zip(actual) {
            assert_eq!(*native, projected, "{name} at {optimization}");
        }
        println!(
            "{optimization}: {} immediate-shift comparisons",
            names.len() * inputs.len()
        );
    }
}
