#![cfg(all(target_os = "windows", target_env = "msvc"))]

#[path = "../../test-support/corpus.rs"]
mod corpus;
#[path = "../../test-support/msvc.rs"]
mod msvc;

use aletheia_core::abi::effects::EffectDecoder;
use aletheia_core::abi::sp::{ProbeEvidence, SpValue, trace};
use aletheia_core::analysis::AnalysisSnapshot;
use aletheia_core::arch::ArchId;
use aletheia_core::cancellation::Cancellation;
use aletheia_core::ir::frame::UnwindReport;
use aletheia_core::pe::{function_catalog::FunctionSource, unwind::Operation};
use iced_x86::Register;
use std::{fs, path::Path};

#[test]
#[ignore = "requires the x64 MSVC compiler and linker"]
fn static_msvc_stack_trace_agrees_with_frame_evidence() {
    let Some(compiler) = corpus::require_found("x64 MSVC cl.exe", msvc::msvc_x64_cl()) else {
        return;
    };
    let scratch = msvc::new_scratch();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");

    for optimization in ["/Od", "/O2"] {
        let directory = scratch.path().join(&optimization[1..]);
        fs::create_dir(&directory).unwrap();
        for (name, functions) in [
            ("ir_stack_calls.c", 2),
            ("ir_integer.c", 1),
            ("abi_vector_args.c", 2),
        ] {
            let Some(dll) = corpus::require_found(
                "x64 MSVC link.exe",
                msvc::build_fixture(
                    &compiler,
                    &fixtures.join(name),
                    &directory,
                    optimization,
                    false,
                    &[],
                    &[],
                ),
            ) else {
                return;
            };
            let snapshot = AnalysisSnapshot::from_bytes(fs::read(dll).unwrap());
            let mut exports = 0;
            let mut matched = 0;
            let mut slots = 0;
            let mut vector_reads = [false; 2];
            let mut decoder = EffectDecoder::new(ArchId::X86_64).unwrap();
            for candidate in &snapshot.function_catalog.candidates {
                if !candidate.sources.contains(&FunctionSource::Export) {
                    continue;
                }
                exports += 1;
                let label = format!("{optimization} {name} export {:#x}", candidate.rva);
                let rva = u64::from(candidate.rva);
                let view = snapshot.disassemble_function(rva, 350).unwrap();
                let analysis = snapshot.analyze_ir(rva, 350).unwrap();
                let unwind = match &analysis.frame.unwind {
                    UnwindReport::Matched { info } => {
                        matched += 1;
                        Some(info)
                    }
                    UnwindReport::NoRecord => None,
                    other => panic!("{label}: unexpected unwind evidence {other:?}"),
                };
                let entry = analysis.ir.entry_va;
                assert_eq!(entry, snapshot.pe.image_base + rva, "{label}");
                let result = trace(
                    ArchId::X86_64,
                    entry,
                    &view.instructions,
                    ProbeEvidence {
                        targets: &[],
                        unwind,
                    },
                    Cancellation::NEVER,
                )
                .unwrap();
                assert!(
                    result.diagnostics.is_empty(),
                    "{label}: {:?}",
                    result.diagnostics
                );
                let mut returns = 0;
                for instruction in &view.instructions {
                    let point = &result.points[&instruction.address];
                    assert!(point.before.exact().is_some(), "{label}: {instruction:?}");
                    if instruction.is_ret {
                        returns += 1;
                        assert_eq!(point.before, SpValue::Exact(0), "{label}");
                    }
                    if name == "abi_vector_args.c" {
                        let effect = decoder.effect(instruction).unwrap();
                        vector_reads[0] |= effect.reads.contains(Register::XMM4);
                        vector_reads[1] |= effect.reads.contains(Register::XMM5);
                    }
                }
                assert_ne!(returns, 0, "{label}");
                if let Some(info) = unwind {
                    let depth: i64 = info
                        .actions
                        .iter()
                        .map(|action| match action.operation {
                            Operation::Push { .. } => 8,
                            Operation::Allocate { bytes } => i64::from(bytes),
                            _ => 0,
                        })
                        .sum();
                    let prologue_end = entry + u64::from(info.prologue_size);
                    assert_eq!(
                        result.points[&prologue_end].before,
                        SpValue::Exact(-depth),
                        "{label}"
                    );
                }
                for slot in &analysis.frame.stack_slots {
                    for access in &slot.accesses {
                        let point = &result.points[&access.source.va];
                        assert!(
                            point
                                .accesses
                                .iter()
                                .any(|candidate| candidate.position
                                    == SpValue::Exact(slot.entry_offset)),
                            "{label}: slot {} at {:#x}, observed {:?}",
                            slot.entry_offset,
                            access.source.va,
                            point.accesses
                        );
                        slots += 1;
                    }
                }
            }
            assert_eq!(exports, functions, "{optimization} {name}");
            assert!(slots > 0, "{optimization} {name}: no stack slots compared");
            if name != "ir_integer.c" {
                assert!(
                    matched > 0,
                    "{optimization} {name}: no unwind records compared"
                );
            }
            eprintln!(
                "{optimization} {name}: {exports} exports, {matched} matched unwind records, {slots} stack accesses"
            );
            if name == "abi_vector_args.c" {
                assert_eq!(vector_reads, [true; 2], "{optimization} {name}");
            }
        }
    }
}
