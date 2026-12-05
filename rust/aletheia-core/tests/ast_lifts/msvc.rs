//! Recompile C previews of newly lifted integer instructions and compare them
//! with the native MASM fixtures that produced them.

use super::*;
use aletheia_core::decompile::CRefusal;
use aletheia_core::engines::EngineId;

/// One argument of a fixture call. `Buffer` passes the address of a byte
/// offset inside a 128-byte buffer that the runner fills with known words.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Arg {
    Value(u64),
    Buffer(i64),
}

impl Arg {
    fn json(self) -> serde_json::Value {
        match self {
            Self::Value(value) => serde_json::json!(value),
            Self::Buffer(offset) => serde_json::json!({ "buffer": offset }),
        }
    }
}

pub(crate) struct Case<'a> {
    pub(crate) export: &'a str,
    pub(crate) inputs: Vec<Vec<Arg>>,
}

/// Values that exercise sign and zero extension at every operand width.
pub(crate) fn edge_values() -> Vec<u64> {
    let mut values = vec![
        0,
        1,
        2,
        0x7f,
        0x80,
        0xff,
        0x7fff,
        0x8000,
        0x8001,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
        i64::MAX as u64,
        i64::MIN as u64,
        u64::MAX - 1,
        u64::MAX,
    ];
    for garbage in [0xdead_beef_0000_0000_u64, 0xffff_ffff_0000_0000] {
        values.extend([0x7fff_ffff, 0x8000_0000, 0xffff_ffff, 0x8001].map(|low| garbage | low));
    }
    values.extend((0..=255).map(|byte| 0x5aa5_8844_8f0f_0000 | (byte << 8) | (255 - byte)));
    values
}

const RUNNER: &str = r#"
import ctypes, json, sys
dll = ctypes.WinDLL(sys.argv[1])
cases = json.load(open(sys.argv[2]))
buffer = (ctypes.c_uint8 * 128)(*[(index * 37 + 11) & 0xff for index in range(128)])
base = ctypes.addressof(buffer)
results = []
for name, inputs in cases:
    call = getattr(dll, name)
    call.restype = ctypes.c_uint64
    row = []
    for args in inputs:
        call.argtypes = [ctypes.c_uint64] * len(args)
        values = [base + arg["buffer"] if isinstance(arg, dict) else arg for arg in args]
        row.append(call(*values))
    results.append(row)
print(json.dumps(results))
"#;

/// Renders each export of a MASM fixture as C, rebuilds the C at `/Od` and
/// `/O2`, and requires every result to match the native export.
pub(crate) fn assert_recompiled_c_matches_native(fixture: &str, cases: &[Case<'_>]) -> usize {
    let exports: Vec<_> = cases.iter().map(|case| case.export).collect();
    let scratch = new_scratch();
    let dll = build_masm_fixture(fixture, &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let mut c = c_runtime::direct_memory_unit("");
    for case in cases {
        let rva = export_rva(&snapshot, case.export);
        let ir = snapshot.lift_ir(rva, 64).unwrap();
        let view = render_native(&snapshot, rva, 64, Renderer::C);
        assert_eq!(
            view.dialect,
            Some(Dialect::C),
            "{}: {:?}\n{}",
            case.export,
            view.warnings,
            view.source
        );
        let ast = view.ast.as_ref().unwrap();
        assert!(
            ast::check::validate(ast, Some(&ir)).is_empty(),
            "{}",
            case.export
        );
        let parameters = ast.signature.parameters.len();
        assert!(
            case.inputs.iter().all(|args| args.len() == parameters),
            "{}: {parameters} parameters\n{}",
            case.export,
            view.source
        );
        // Pointer parameters need an explicit conversion from the integer argument.
        let header = view
            .source
            .lines()
            .find(|line| line.contains(&format!("{}(", ast.signature.name)))
            .unwrap_or_else(|| panic!("{}: no definition\n{}", case.export, view.source));
        let declared: Vec<_> = header
            .split_once('(')
            .and_then(|(_, rest)| rest.split_once(')'))
            .map(|(list, _)| list.split(',').map(str::to_owned).collect())
            .unwrap_or_default();
        let arguments: Vec<_> = (0..parameters)
            .map(|index| {
                if declared.get(index).is_some_and(|text| text.contains('*')) {
                    format!("(void *)a{index}")
                } else {
                    format!("a{index}")
                }
            })
            .collect();
        let formals: Vec<_> = (0..parameters)
            .map(|index| format!("uint64_t a{index}"))
            .collect();
        c.push_str(&view.source);
        c.push_str(&format!(
            "\n__declspec(dllexport) uint64_t {}({}) {{ return (uint64_t){}({}); }}\n",
            case.export,
            if formals.is_empty() {
                "void".into()
            } else {
                formals.join(", ")
            },
            ast.signature.name,
            arguments.join(", ")
        ));
    }
    let request: Vec<_> = cases
        .iter()
        .map(|case| {
            serde_json::json!([
                case.export,
                case.inputs
                    .iter()
                    .map(|args| args.iter().map(|arg| arg.json()).collect::<Vec<_>>())
                    .collect::<Vec<_>>()
            ])
        })
        .collect();
    // The inputs exceed the Windows command-line limit, so pass a file.
    let request_path = scratch.join(format!("{fixture}_inputs.json"));
    fs::write(&request_path, serde_json::to_string(&request).unwrap()).unwrap();
    let returns = |dll: &Path| {
        let result = checked_output(
            Command::new(env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into()))
                .args(["-I", "-c", RUNNER])
                .arg(dll)
                .arg(&request_path),
        );
        serde_json::from_slice::<Vec<Vec<u64>>>(&result.stdout).unwrap()
    };
    let expected = returns(&dll);
    let source = scratch.join(format!("{fixture}_projected.c"));
    fs::write(&source, &c).unwrap();
    let mut comparisons = 0;
    for optimization in ["/Od", "/O2"] {
        let output = new_scratch();
        let rebuilt = build(&msvc_x64_cl(), &source, &output, optimization);
        let actual = returns(&rebuilt);
        for ((case, native), projected) in cases.iter().zip(&expected).zip(&actual) {
            for ((args, native), projected) in case.inputs.iter().zip(native).zip(projected) {
                assert_eq!(
                    native, projected,
                    "{} {args:x?} at {optimization}\n{c}",
                    case.export
                );
                comparisons += 1;
            }
        }
    }
    println!("{fixture}: {comparisons} recompiled C comparisons");
    comparisons
}

pub(crate) fn export_rva(snapshot: &AnalysisSnapshot, name: &str) -> u64 {
    let exports = snapshot
        .pe_metadata(cancellation::Cancellation::NEVER)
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

/// The C preview of `name` must refuse with `refusal`.
pub(crate) fn assert_c_refuses(snapshot: &AnalysisSnapshot, name: &str, refusal: CRefusal) {
    let rva = export_rva(snapshot, name);
    let preview = snapshot
        .decompile_c_preview(
            rva,
            64,
            Default::default(),
            cancellation::Cancellation::NEVER,
        )
        .unwrap();
    assert_eq!(
        preview.decompiled.dialect,
        Some(Dialect::Evidence),
        "{name}"
    );
    assert_eq!(
        preview.engines[&EngineId::Decompiler]
            .value
            .as_ref()
            .unwrap()
            .refusal,
        Some(refusal),
        "{name}\n{}",
        preview.decompiled.source
    );
}

fn values(count: usize) -> Vec<Vec<Arg>> {
    edge_values()
        .into_iter()
        .take(count)
        .map(|value| vec![Arg::Value(value)])
        .collect()
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_joined_comparisons() {
    let values = edge_values();
    let inputs = [0, 1]
        .into_iter()
        .flat_map(|path| {
            values
                .iter()
                .map(move |&value| vec![Arg::Value(path), Arg::Value(value)])
        })
        .collect();
    assert_eq!(
        assert_recompiled_c_matches_native(
            "ir_joined_comparisons",
            &[Case {
                export: "joined_comparisons",
                inputs
            }]
        ),
        4 * values.len()
    );

    let dll = build_masm_fixture(
        "ir_joined_comparisons",
        &["joined_arithmetic"],
        &new_scratch(),
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    let rva = export_rva(&snapshot, "joined_arithmetic");
    let view = render_native(&snapshot, rva, 64, Renderer::C);
    assert_eq!(view.dialect, Some(Dialect::Evidence), "{}", view.source);
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_bit_complement() {
    let values = edge_values();
    let indices = [0, 1, 15, 16, 23, 63, 255, u64::MAX];
    let cases = [
        Case {
            export: "btc16",
            inputs: values
                .iter()
                .flat_map(|&value| {
                    indices.map(move |index| vec![Arg::Value(value), Arg::Value(index)])
                })
                .collect(),
        },
        Case {
            export: "btc32",
            inputs: values
                .iter()
                .map(|&value| vec![Arg::Value(value)])
                .collect(),
        },
        Case {
            export: "btc64_same",
            inputs: values
                .iter()
                .map(|&value| vec![Arg::Value(value)])
                .collect(),
        },
    ];
    assert_eq!(
        assert_recompiled_c_matches_native("ir_bit_complement", &cases),
        values.len() * (indices.len() + 2) * 2
    );
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_cdqe_and_cwde() {
    let all = edge_values().len();
    let mut index_loads = Vec::new();
    for garbage in [0_u64, 0xdead_beef_0000_0000, 0xffff_ffff_0000_0000] {
        for index in -8_i64..8 {
            index_loads.push(vec![
                Arg::Value(garbage | (index as u32 as u64)),
                Arg::Buffer(32),
            ]);
        }
    }
    let mut selections = Vec::new();
    for garbage in [0_u64, 0xdead_beef_0000_0000] {
        for n in -20_i64..20 {
            selections.push(vec![
                Arg::Value(garbage | (n as u32 as u64)),
                Arg::Buffer(0),
            ]);
        }
    }
    let mut compares = Vec::new();
    for left in [
        0_u64,
        1,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0xdead_beef_8000_0001,
    ] {
        for right in [
            0_u64,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0x1234_5678_0000_0002,
        ] {
            compares.push(vec![Arg::Value(left), Arg::Value(right)]);
        }
    }
    let cases = [
        Case {
            export: "cdqe_widen",
            inputs: values(all),
        },
        Case {
            export: "cdqe_rexw66",
            inputs: values(all),
        },
        Case {
            export: "cwde_widen",
            inputs: values(all),
        },
        Case {
            export: "cdqe_keeps_flags",
            inputs: compares,
        },
        Case {
            export: "cdqe_index_load",
            inputs: index_loads,
        },
        Case {
            export: "cdqe_select_load",
            inputs: selections,
        },
    ];
    let scratch = new_scratch();
    let dll = build_masm_fixture(
        "ast_sign_extension",
        &[
            "cdqe_widen",
            "cdqe_rexw66",
            "cwde_widen",
            "cdqe_keeps_flags",
            "cdqe_index_load",
            "cdqe_select_load",
            "cdqe_stack_address",
        ],
        &scratch,
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    for (name, part) in [
        ("cdqe_widen", aletheia_core::ir::RegisterPart::Full64),
        ("cdqe_rexw66", aletheia_core::ir::RegisterPart::Full64),
        ("cwde_widen", aletheia_core::ir::RegisterPart::Low32),
    ] {
        let ir = snapshot.lift_ir(export_rva(&snapshot, name), 16).unwrap();
        assert!(
            ir.instructions.iter().any(|instruction| matches!(
                instruction.operation,
                Operation::Move {
                    destination: aletheia_core::ir::Location::Register { register },
                    extend: aletheia_core::ir::Extend::Sign,
                    ..
                } if register.parent == Gpr::Rax && register.part == part
            )),
            "{name}"
        );
    }
    // A stack address that passes through CDQE must not become a non-stack
    // pointer, so the frame stays partial and C refuses.
    assert_c_refuses(&snapshot, "cdqe_stack_address", CRefusal::PartialFrame);
    let comparisons = assert_recompiled_c_matches_native("ast_sign_extension", &cases);
    assert!(comparisons >= 2 * 256, "{comparisons}");
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_byte_swaps() {
    let all = edge_values().len();
    let mut pairs = Vec::new();
    for left in edge_values().into_iter().step_by(3) {
        for right in [
            0_u64,
            1,
            0x7fff_ffff,
            0x8000_0000,
            0xffff_ffff,
            0xdead_beef_0102_0304,
        ] {
            pairs.push(vec![Arg::Value(left), Arg::Value(right)]);
        }
    }
    let cases = [
        Case {
            export: "bswap_r32",
            inputs: values(all),
        },
        Case {
            export: "bswap_r64",
            inputs: values(all),
        },
        Case {
            export: "bswap_extended",
            inputs: values(all),
        },
        Case {
            export: "bswap_twice",
            inputs: pairs.clone(),
        },
        Case {
            export: "bswap_keeps_flags",
            inputs: pairs,
        },
    ];
    let scratch = new_scratch();
    let dll = build_masm_fixture(
        "ast_byte_swap",
        &[
            "bswap_r32",
            "bswap_r64",
            "bswap_extended",
            "bswap_twice",
            "bswap_keeps_flags",
            "bswap_r16",
        ],
        &scratch,
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    // The undefined 16-bit form stays unlifted, so C refuses.
    let rva = export_rva(&snapshot, "bswap_r16");
    let ir = snapshot.lift_ir(rva, 16).unwrap();
    assert!(
        ir.instructions
            .iter()
            .any(|instruction| matches!(instruction.operation, Operation::Unknown { .. })),
        "{:?}",
        ir.instructions
    );
    let view = render_native(&snapshot, rva, 64, Renderer::C);
    assert_ne!(view.dialect, Some(Dialect::C), "{}", view.source);
    let comparisons = assert_recompiled_c_matches_native("ast_byte_swap", &cases);
    assert!(comparisons >= 2 * 256, "{comparisons}");
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_cl_shifts_and_rotates() {
    use aletheia_core::ir::ShiftCount;
    let mut shifted = Vec::new();
    for value in [
        0_u64,
        1,
        0x7f,
        0x80,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x8000_0001,
        0x1_0000_0000,
        i64::MAX as u64,
        i64::MIN as u64,
        u64::MAX,
        0xdead_beef_8765_4321,
        0x5aa5_8844_8f0f_00ff,
        0x0123_4567_89ab_cdef,
        0xffff_ffff_0000_0001,
        0x8000_0000_0000_0001,
        0x4000_0000_0000_0000,
        0x0000_0001_8000_0000,
        0xfedc_ba98_7654_3210,
    ] {
        for count in 0..=255_u64 {
            for garbage in [0_u64, 0xffff_ff00] {
                shifted.push(vec![Arg::Value(value), Arg::Value(garbage | count)]);
            }
        }
    }
    let all = edge_values().len();
    let two = |export| Case {
        export,
        inputs: shifted.clone(),
    };
    let one = |export| Case {
        export,
        inputs: values(all),
    };
    let cases = [
        two("shl_v32"),
        two("shr_v64"),
        two("sar_v32"),
        two("sar_v64"),
        one("self_shift"),
        two("zext_c0"),
        two("shl_then_test"),
        two("rotl_v32"),
        two("rotr_v64"),
        two("rotl_od"),
        one("rol_imm32"),
        one("rol_one64"),
        one("ror_imm64"),
        one("rol_w16_9"),
        one("rol_ah_3"),
        one("rol_w16_masked"),
        one("fake_div4"),
        two("shl_w16"),
        two("sar_w8"),
        two("rol_jz"),
        two("rol_joined_zf"),
        one("rol_al_9"),
        two("ror_ah_cl"),
        two("rol_ax_cl"),
        one("rol_cl_cl"),
        one("cbw_value"),
        one("cwd_value"),
        one("cdq_value"),
        one("cqo_value"),
    ];
    let negatives = [
        "shl_jz",
        "cmp_shl_jz",
        "shl_dec_jb",
        "rol_jbe",
        "rol_al_9_jo",
        "shl_adc",
        "shl_rsp",
    ];
    let unlifted = ["sal_v32"];
    let mut exports: Vec<_> = cases.iter().map(|case| case.export).collect();
    exports.extend(negatives);
    exports.extend(unlifted);
    let scratch = new_scratch();
    let dll = build_masm_fixture("ast_variable_shifts", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let count_of = |name| {
        let ir = snapshot.lift_ir(export_rva(&snapshot, name), 32).unwrap();
        ir.instructions
            .into_iter()
            .find_map(|instruction| match instruction.operation {
                Operation::Shift { count, .. } => Some((instruction.source.va, count)),
                _ => None,
            })
    };
    for name in [
        "shl_v32",
        "sar_v64",
        "rotl_v32",
        "rotr_v64",
        "self_shift",
        "ror_ah_cl",
        "rol_ax_cl",
    ] {
        assert_eq!(
            count_of(name).map(|(_, count)| count),
            Some(ShiftCount::Cl),
            "{name}"
        );
    }
    for (name, count) in [
        ("rol_imm32", 13),
        ("rol_w16_9", 9),
        ("rol_ah_3", 3),
        ("rol_w16_masked", 9),
        ("rol_al_9", 9),
        ("rol_al_9_jo", 9),
    ] {
        assert_eq!(
            count_of(name).map(|(_, count)| count),
            Some(ShiftCount::Immediate(count)),
            "{name}"
        );
    }
    // A CL count stays a shift even when the preceding CDQ and bias
    // resemble a power-of-two division.
    let rva = export_rva(&snapshot, "fake_div4");
    let view = render_native(&snapshot, rva, 64, Renderer::C);
    assert_eq!(view.dialect, Some(Dialect::C), "{}", view.source);
    assert!(!view.source.contains(" / "), "{}", view.source);
    assert!(view.source.contains(" >> "), "{}", view.source);
    for name in negatives {
        let view = render_native(&snapshot, export_rva(&snapshot, name), 64, Renderer::C);
        assert_ne!(view.dialect, Some(Dialect::C), "{name}\n{}", view.source);
    }
    for name in [
        "shl_jz",
        "cmp_shl_jz",
        "shl_dec_jb",
        "rol_jbe",
        "rol_al_9_jo",
    ] {
        let (address, _) = count_of(name).unwrap_or_else(|| panic!("{name} has no shift"));
        assert_c_refuses(
            &snapshot,
            name,
            CRefusal::UnsupportedInstruction { address },
        );
    }
    for name in unlifted {
        let ir = snapshot.lift_ir(export_rva(&snapshot, name), 16).unwrap();
        assert!(
            ir.instructions
                .iter()
                .any(|instruction| matches!(instruction.operation, Operation::Unknown { .. })),
            "{name}: {:?}",
            ir.instructions
        );
    }
    let comparisons = assert_recompiled_c_matches_native("ast_variable_shifts", &cases);
    assert_eq!(
        comparisons,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );
    println!(
        "{} register shift, rotate and sign-extension exports matched {comparisons} native comparisons",
        cases.len()
    );
}

#[test]
#[ignore = "requires MSVC, MASM, Windows Python and a BMI2 CPU"]
fn win64_c_preview_recompiles_bmi2_shifts_with_live_flags() {
    if !std::is_x86_feature_detected!("bmi2") {
        println!("NOT RUN: native Win64 BMI2 replay requires BMI2");
        return;
    }
    let mut shifted = Vec::new();
    for value in edge_values().into_iter().take(26) {
        for count in 0..=255 {
            shifted.push(vec![
                Arg::Value(value),
                Arg::Value(0xdead_beef_0042_ff00 | count),
            ]);
        }
    }
    let mut cases: Vec<_> = [
        "shlx_v32",
        "shlx_v64",
        "shrx_v32",
        "shrx_v64",
        "sarx_v32",
        "sarx_v64",
        "sarx_stack32",
    ]
    .into_iter()
    .map(|export| Case {
        export,
        inputs: shifted.clone(),
    })
    .collect();
    for export in ["shlx_mem64", "shrx_mem32"] {
        cases.push(Case {
            export,
            inputs: [0, 1, 7, 13, 32, 55, 120]
                .into_iter()
                .flat_map(|offset| {
                    (0..=255).map(move |count| vec![Arg::Buffer(offset), Arg::Value(count)])
                })
                .collect(),
        });
    }
    cases.push(Case {
        export: "shlx_same_reg",
        inputs: edge_values()
            .into_iter()
            .map(|value| vec![Arg::Value(value)])
            .collect(),
    });
    cases.push(Case {
        export: "sarx_preserves_flags",
        inputs: [0, 6, 7, 8, u64::MAX]
            .into_iter()
            .flat_map(|flag_input| {
                shifted.iter().cloned().map(move |mut inputs| {
                    inputs.push(Arg::Value(flag_input));
                    inputs
                })
            })
            .collect(),
    });
    let comparisons = assert_recompiled_c_matches_native("ast_variable_shifts", &cases);
    assert_eq!(
        comparisons,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );
    println!(
        "{} BMI2 exports matched {comparisons} native comparisons",
        cases.len()
    );
}
