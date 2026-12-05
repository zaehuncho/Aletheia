//! Check immediate register shifts against native Win64 execution.

use super::*;
use aletheia_core::decompile::CRefusal;
use aletheia_core::engines::EngineId;
use aletheia_core::ir::{Location, RegisterPart, Shift, ShiftCount};

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_rorx_register_forms_and_preserves_flags() {
    use ast_lifts::{Arg, Case, edge_values};

    let values = edge_values();
    let mut cases: Vec<_> = ["rorx_reg32", "rorx_reg64", "rorx_zero_reg32"]
        .into_iter()
        .map(|export| Case {
            export,
            inputs: values
                .iter()
                .map(|&value| vec![Arg::Value(value)])
                .collect(),
        })
        .collect();
    cases.push(Case {
        export: "rorx_flags",
        inputs: values
            .iter()
            .flat_map(|&value| {
                [0, 6, 7, 8, 0xffff_ffff].map(|right| vec![Arg::Value(value), Arg::Value(right)])
            })
            .collect(),
    });
    let checked = ast_lifts::assert_recompiled_c_matches_native("ast_rorx", &cases);
    assert_eq!(
        checked,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_rorx_single_reads_and_protected_page_faults() {
    let cases = [
        ("rorx_mem32", 4),
        ("rorx_mem64", 8),
        ("rorx_mem_zero32", 4),
        ("rorx_mem_dead64", 8),
    ];
    let scratch = new_scratch();
    let native = build_masm_fixture("ast_rorx", &cases.map(|(name, _)| name), &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let mut unit = String::new();
    for (name, width) in cases {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let rendered = rendered_fixture_unit(&snapshot, rva, name);
        let load = format!("load_u{}(", width * 8);
        assert_eq!(rendered.matches(&load).count(), 2, "{rendered}");
        unit.push_str(&rendered);
    }
    let source = scratch.join("projected_rorx.c");
    fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
    let compiler = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for level in ["/Od", "/O2"] {
        let rebuilt = build(&compiler, &source, &new_scratch(), level);
        let result = checked_output(
            Command::new(&python)
                .args(["-I", "-c", include_str!("memory_replay.py")])
                .arg(&native)
                .arg(rebuilt)
                .arg(serde_json::to_string(&cases).unwrap())
                .arg("read"),
        );
        println!(
            "{level}: {}",
            String::from_utf8(result.stdout).unwrap().trim()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_carry_rotate_register_forms() {
    use ast_lifts::{Arg, Case, edge_values};

    let values = edge_values();
    let mut inputs = Vec::new();
    for &value in values.iter().take(18) {
        for count in 0..=255 {
            for carry in [0, 1] {
                inputs.push(vec![
                    Arg::Value(value),
                    Arg::Value(0xdead_beef_ff00 | count),
                    Arg::Value(carry),
                ]);
            }
        }
    }
    let mut cases: Vec<_> = [
        "rcl_reg8",
        "rcr_reg8",
        "rcl_reg16",
        "rcr_reg16",
        "rcl_reg32",
        "rcr_reg32",
        "rcl_reg64",
        "rcr_reg64",
        "rcl_compare",
        "rcl_chain",
        "carry_stack32",
    ]
    .into_iter()
    .map(|export| Case {
        export,
        inputs: inputs.clone(),
    })
    .collect();
    for export in ["rcr_compare_alias", "carry_preserves_zero"] {
        cases.push(Case {
            export,
            inputs: values
                .iter()
                .copied()
                .flat_map(|value| {
                    [0, 1, 6, 7, 8, value, value.wrapping_add(1), u64::MAX]
                        .map(|right| vec![Arg::Value(value), Arg::Value(right)])
                })
                .collect(),
        });
    }
    for export in ["carry_zero_preserves_flag", "carry_word_full_turn"] {
        cases.push(Case {
            export,
            inputs: values
                .iter()
                .copied()
                .map(|value| vec![Arg::Value(value)])
                .collect(),
        });
    }
    let checked = ast_lifts::assert_recompiled_c_matches_native("ast_carry_rotates", &cases);
    assert_eq!(
        checked,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );

    let negatives = ["carry_missing", "carry_overflow_live"];
    let scratch = new_scratch();
    let dll = build_masm_fixture("ast_carry_rotates", &negatives, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    for export in negatives {
        let rva = ast_lifts::export_rva(&snapshot, export);
        let ir = snapshot.lift_ir(rva, 16).unwrap();
        let address = ir
            .instructions
            .iter()
            .find(|row| matches!(row.operation, Operation::CarryRotate { .. }))
            .unwrap()
            .source
            .va;
        ast_lifts::assert_c_refuses(
            &snapshot,
            export,
            CRefusal::UnsupportedInstruction { address },
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_carry_rotate_memory_forms_and_write_faults() {
    let cases = [
        ("rcl_mem8", 1),
        ("rcr_mem8", 1),
        ("rcl_mem16", 2),
        ("rcr_mem16", 2),
        ("rcl_mem32", 4),
        ("rcr_mem32", 4),
        ("rcl_mem64", 8),
        ("rcr_mem64", 8),
        ("carry_mem_branch", 8),
        ("carry_mem_zero32", 4),
    ];
    let exports = cases.map(|(name, _)| name);
    let scratch = new_scratch();
    let native = build_masm_fixture("ast_carry_rotates", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let mut unit = c_runtime::MEMORY_SHIFT_HOOKS.to_owned();
    for (name, _) in cases {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let rendered = rendered_fixture_unit(&snapshot, rva, name);
        assert_eq!(rendered.matches("aletheia_mem_").count(), 2, "{rendered}");
        unit.push_str(&rendered);
    }
    let source = scratch.join("projected_carry_rotates.c");
    fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
    let runtime = assemble_runtime_fixture("memory_shift", c_runtime::MEMORY_SHIFT_X64);
    let compiler = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for level in ["/Od", "/O2"] {
        let rebuilt = msvc::build_fixture(
            &compiler,
            &source,
            &new_scratch(),
            level,
            false,
            &[runtime.join("memory_shift.obj")],
            &["/std:c17", "/we4013"],
        )
        .unwrap();
        let result = checked_output(
            Command::new(&python)
                .args(["-I", "-c", include_str!("memory_replay.py")])
                .arg(&native)
                .arg(rebuilt)
                .arg(serde_json::to_string(&cases).unwrap())
                .arg("carry"),
        );
        println!(
            "{level}: {}",
            String::from_utf8(result.stdout).unwrap().trim()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_double_shift_register_forms() {
    use ast_lifts::{Arg, Case, edge_values};

    let values = edge_values();
    let mut inputs = Vec::new();
    for (&value, &source) in values.iter().take(26).zip(values.iter().rev()) {
        for count in 0..=255 {
            inputs.push(vec![
                Arg::Value(value),
                Arg::Value(source),
                Arg::Value(0xff80 | count),
            ]);
        }
    }
    let cases: Vec<_> = [
        "shld_v32_new",
        "shld_v64",
        "shrd_v32",
        "shrd_v64",
        "shld_v16_masked",
        "shrd_v16_full",
        "shld_stack32",
    ]
    .into_iter()
    .map(|export| Case {
        export,
        inputs: inputs.clone(),
    })
    .chain([
        Case {
            export: "shrd_word_imm",
            inputs: values
                .iter()
                .copied()
                .map(|value| vec![Arg::Value(value), Arg::Value(value.rotate_left(23))])
                .collect(),
        },
        Case {
            export: "shrd_zero_predicate",
            inputs: values
                .iter()
                .copied()
                .flat_map(|value| {
                    [0, 1, 0x8000_0000_0000_0001, u64::MAX]
                        .map(|source| vec![Arg::Value(value), Arg::Value(source)])
                })
                .collect(),
        },
        Case {
            export: "shld_zero_with_flags",
            inputs: values
                .iter()
                .copied()
                .flat_map(|value| {
                    [0, 6, 7, 8, u64::MAX].map(|flag| vec![Arg::Value(value), Arg::Value(flag)])
                })
                .collect(),
        },
    ])
    .collect();
    let checked = ast_lifts::assert_recompiled_c_matches_native("ast_double_shifts", &cases);
    assert_eq!(
        checked,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );
    let original = Case {
        export: "shld_v32",
        inputs,
    };
    let expected = original.inputs.len() * 2;
    assert_eq!(
        ast_lifts::assert_recompiled_c_matches_native("ast_variable_shifts", &[original]),
        expected
    );

    let negatives = [
        "unproved_word_count",
        "invalid_word_count",
        "shrd_undefined_overflow",
        "shld_unproved_count_carry",
    ];
    let scratch = new_scratch();
    let dll = build_masm_fixture("ast_double_shifts", &negatives, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
    for export in negatives {
        let rva = ast_lifts::export_rva(&snapshot, export);
        let ir = snapshot.lift_ir(rva, 16).unwrap();
        let address = ir
            .instructions
            .iter()
            .find(|row| matches!(row.operation, Operation::DoubleShift { .. }))
            .unwrap()
            .source
            .va;
        ast_lifts::assert_c_refuses(
            &snapshot,
            export,
            CRefusal::UnsupportedInstruction { address },
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_double_shift_flag_consumers() {
    use ast_lifts::{Arg, Case, edge_values};

    let values = edge_values();
    let inputs: Vec<_> = values
        .iter()
        .copied()
        .flat_map(|value| {
            [
                0,
                1,
                0xffff,
                0x8000_0000_8000_8000,
                value.rotate_left(27),
                u64::MAX,
            ]
            .map(|source| vec![Arg::Value(value), Arg::Value(source)])
        })
        .collect();
    let mut cases: Vec<_> = [
        "shrd_changes_carry",
        "shld_sign16",
        "shld_parity32",
        "shrd_no_parity64",
        "shrd_zero16",
        "shrd_not_zero32",
        "shld_below_equal16",
        "shld_above64",
        "shrd_no_sign64",
        "shld_overflow32",
        "shrd_no_overflow64",
        "shrd_less16",
        "shld_greater_equal32",
        "shrd_less_equal64",
        "shrd_above_equal32",
        "shrd_cmov_greater",
        "shld_rcr_chain",
        "shrd_known_cl",
    ]
    .into_iter()
    .map(|export| Case {
        export,
        inputs: inputs.clone(),
    })
    .collect();
    cases.push(Case {
        export: "double_shift_flag_join",
        inputs: inputs
            .iter()
            .flat_map(|args| [0, 1].map(|choose| vec![args[0], args[1], Arg::Value(choose)]))
            .collect(),
    });
    let checked = ast_lifts::assert_recompiled_c_matches_native("ast_double_shifts", &cases);
    assert_eq!(
        checked,
        2 * cases.iter().map(|case| case.inputs.len()).sum::<usize>()
    );
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_double_shift_memory_flags_and_write_faults() {
    let cases = [
        ("shld_mem_flag16", 2),
        ("shrd_mem_flag16", 2),
        ("shld_mem_flag32", 4),
        ("shrd_mem_flag32", 4),
        ("shld_mem_flag64", 8),
        ("shrd_mem_flag64", 8),
    ];
    let exports = cases.map(|(name, _)| name);
    let scratch = new_scratch();
    let native = build_masm_fixture("ast_double_shifts", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let mut unit = c_runtime::MEMORY_SHIFT_HOOKS.to_owned();
    for (name, _) in cases {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let rendered = rendered_fixture_unit(&snapshot, rva, name);
        assert_eq!(rendered.matches("aletheia_mem_").count(), 2, "{rendered}");
        assert_eq!(rendered.matches("_flags_u").count(), 2, "{rendered}");
        assert!(
            !rendered.contains("load_u") && !rendered.contains("store_u"),
            "{rendered}"
        );
        unit.push_str(&rendered);
    }
    let source = scratch.join("projected_double_shift_flags.c");
    fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
    let runtime = assemble_runtime_fixture("memory_shift", c_runtime::MEMORY_SHIFT_X64);
    let compiler = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for level in ["/Od", "/O2"] {
        let rebuilt = msvc::build_fixture(
            &compiler,
            &source,
            &new_scratch(),
            level,
            false,
            &[runtime.join("memory_shift.obj")],
            &["/std:c17", "/we4013"],
        )
        .unwrap();
        let result = checked_output(
            Command::new(&python)
                .args(["-I", "-c", include_str!("memory_replay.py")])
                .arg(&native)
                .arg(rebuilt)
                .arg(serde_json::to_string(&cases).unwrap())
                .arg("double_flags"),
        );
        println!(
            "{level}: {}",
            String::from_utf8(result.stdout).unwrap().trim()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_double_shift_memory_forms_and_write_faults() {
    let cases = [
        ("shld_mem16", 2),
        ("shrd_mem16", 2),
        ("shld_mem32", 4),
        ("shrd_mem32", 4),
        ("shld_mem64", 8),
        ("shrd_mem64", 8),
        ("shrd_mem_zero32", 4),
    ];
    let exports = cases.map(|(name, _)| name);
    let scratch = new_scratch();
    let native = build_masm_fixture("ast_double_shifts", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
    let mut unit = c_runtime::MEMORY_SHIFT_HOOKS.to_owned();
    for (name, width) in cases {
        let rva = ast_lifts::export_rva(&snapshot, name);
        let rendered = rendered_fixture_unit(&snapshot, rva, name);
        let operator = name.split('_').next().unwrap();
        let hook = format!("aletheia_mem_{operator}_u{}", width * 8);
        assert_eq!(rendered.matches(&hook).count(), 2, "{rendered}");
        unit.push_str(&rendered);
    }
    let source = scratch.join("projected_double_shifts.c");
    fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
    let runtime = assemble_runtime_fixture("memory_shift", c_runtime::MEMORY_SHIFT_X64);
    let compiler = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    for level in ["/Od", "/O2"] {
        let rebuilt = msvc::build_fixture(
            &compiler,
            &source,
            &new_scratch(),
            level,
            false,
            &[runtime.join("memory_shift.obj")],
            &["/std:c17", "/we4013"],
        )
        .unwrap();
        let result = checked_output(
            Command::new(&python)
                .args(["-I", "-c", include_str!("memory_replay.py")])
                .arg(&native)
                .arg(rebuilt)
                .arg(serde_json::to_string(&cases).unwrap())
                .arg("double"),
        );
        println!(
            "{level}: {}",
            String::from_utf8(result.stdout).unwrap().trim()
        );
    }
}

#[test]
#[ignore = "requires the MSVC x64 compiler, MASM, linker, and Windows Python"]
fn win64_c_preview_recompiles_memory_shifts_with_exact_faults() {
    let mut forms = Vec::new();
    for operator in ["shl", "shr", "sar", "rol", "ror"] {
        for width in [8, 16, 32, 64] {
            forms.push((format!("{operator}_mem{width}"), width / 8));
        }
    }
    forms.extend([
        ("shl_zero32".to_owned(), 4),
        ("sar_overshift8".to_owned(), 1),
        ("ror_full16".to_owned(), 2),
    ]);
    let runtime = assemble_runtime_fixture("memory_shift", c_runtime::MEMORY_SHIFT_X64);
    let compiler = msvc_x64_cl();
    let python = env::var_os("ALETHEIA_PYTHON").unwrap_or_else(|| "python".into());
    let runner = include_str!("memory_replay.py");
    let original = [("shl_memory".to_owned(), 4)];
    let fixture_cases = [
        ("ir_memory_shifts", forms.as_slice(), true),
        ("ast_variable_shifts", original.as_slice(), false),
    ];
    for (fixture, memory_cases, check_controls) in fixture_cases {
        let scratch = new_scratch();
        let mut names: Vec<_> = memory_cases.iter().map(|(name, _)| name.as_str()).collect();
        if check_controls {
            names.extend(["shl_live_carry", "stack_sar32"]);
        }
        let native = build_masm_fixture(fixture, &names, &scratch);
        let snapshot = AnalysisSnapshot::from_bytes(fs::read(&native).unwrap());
        let mut unit = c_runtime::MEMORY_SHIFT_HOOKS.to_owned();
        for (name, _) in memory_cases {
            let rva = ast_lifts::export_rva(&snapshot, name);
            let rendered = rendered_fixture_unit(&snapshot, rva, name);
            assert!(
                rendered.matches("aletheia_mem_").count() == 2,
                "{name}\n{rendered}"
            );
            unit.push_str(&rendered);
        }
        if check_controls {
            let rva = ast_lifts::export_rva(&snapshot, "shl_live_carry");
            let ir = snapshot.lift_ir(rva, 32).unwrap();
            let address = ir
                .instructions
                .iter()
                .find(|row| matches!(row.operation, Operation::Shift { .. }))
                .unwrap()
                .source
                .va;
            ast_lifts::assert_c_refuses(
                &snapshot,
                "shl_live_carry",
                CRefusal::UnsupportedInstruction { address },
            );
            let rva = ast_lifts::export_rva(&snapshot, "stack_sar32");
            let rendered = rendered_fixture_unit(&snapshot, rva, "stack_sar32");
            assert!(!rendered.contains("aletheia_mem_"), "{rendered}");
            unit.push_str(&rendered);
        }
        let source = scratch.join("projected_memory_shifts.c");
        fs::write(&source, c_runtime::direct_memory_unit(&unit)).unwrap();
        for level in ["/Od", "/O2"] {
            let rebuilt = msvc::build_fixture(
                &compiler,
                &source,
                &new_scratch(),
                level,
                false,
                &[runtime.join("memory_shift.obj")],
                &["/std:c17", "/we4013"],
            )
            .unwrap();
            let result = checked_output(
                Command::new(&python)
                    .args(["-I", "-c", runner])
                    .arg(&native)
                    .arg(rebuilt)
                    .arg(serde_json::to_string(memory_cases).unwrap())
                    .arg(if check_controls { "stack" } else { "" }),
            );
            println!(
                "{fixture} {level}: {}",
                String::from_utf8(result.stdout).unwrap().trim()
            );
        }
    }
}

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
    let mut c = c_runtime::unit("");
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
