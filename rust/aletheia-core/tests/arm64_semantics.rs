use aletheia_core::analysis::{AnalysisError, AnalysisSnapshot};
use aletheia_core::arm64::{Address, BinaryOp, Condition, Effect, Predicate, RegisterName, Target};
use aletheia_core::cancellation::Cancellation;
use aletheia_core::disasm::DisassemblyStopReason;
use aletheia_core::ir::Width;

const VA: u64 = 0x1_8000_1000;

// Assembled with LLVM from fixtures/arm64/canary.s, in file order.
const CANARY: &[u32] = &[
    0xd10043ff, 0xa9007bf3, 0xaa0103f3, 0x31000400, 0x54000080, 0x72a24680, 0xb9000260, 0x14000003,
    0x12800000, 0xb9000260, 0xb9400260, 0xa9407bf3, 0x910043ff, 0xd65f03c0,
];

fn fixture(machine: u16, instructions: &[u32]) -> AnalysisSnapshot {
    fn put<const N: usize>(bytes: &mut [u8], at: usize, field: [u8; N]) {
        bytes[at..at + N].copy_from_slice(&field);
    }
    let mut bytes = vec![0u8; 0x400];
    put(&mut bytes, 0, *b"MZ");
    put(&mut bytes, 0x3c, 0x80u32.to_le_bytes());
    put(&mut bytes, 0x80, *b"PE\0\0");
    put(&mut bytes, 0x84, machine.to_le_bytes());
    put(&mut bytes, 0x86, 1u16.to_le_bytes());
    put(&mut bytes, 0x94, 112u16.to_le_bytes());
    put(&mut bytes, 0x98, 0x20bu16.to_le_bytes());
    put(&mut bytes, 0xa8, 0x1000u32.to_le_bytes());
    put(&mut bytes, 0xb0, 0x1_8000_0000u64.to_le_bytes());
    put(&mut bytes, 0xd0, 0x2000u32.to_le_bytes());
    put(&mut bytes, 0xd4, 0x200u32.to_le_bytes());
    put(&mut bytes, 0x108, *b".text");
    put(&mut bytes, 0x110, 0x200u32.to_le_bytes());
    put(&mut bytes, 0x114, 0x1000u32.to_le_bytes());
    put(
        &mut bytes,
        0x118,
        ((instructions.len() * 4) as u32).to_le_bytes(),
    );
    put(&mut bytes, 0x11c, 0x200u32.to_le_bytes());
    put(&mut bytes, 0x12c, 0x6000_0020u32.to_le_bytes());
    for (index, word) in instructions.iter().enumerate() {
        put(&mut bytes, 0x200 + index * 4, word.to_le_bytes());
    }
    AnalysisSnapshot::from_bytes(bytes)
}

#[test]
fn lifts_a_compiler_assembled_branch_and_stack_canary_with_exact_sources() {
    let image = fixture(0xaa64, CANARY);
    assert!(image.pe.ok, "{:?}", image.pe.error);
    let report = image
        .analyze_arm64(0, 100, false, Cancellation::NEVER)
        .unwrap();
    assert_eq!(report.entry_va, VA);
    assert_eq!(report.effects.len(), CANARY.len(), "{:?}", report.warnings);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    for (index, ((effect, row), word)) in report
        .effects
        .iter()
        .zip(&report.disassembly.instructions)
        .zip(CANARY)
        .enumerate()
    {
        assert_eq!(effect.source.va, VA + index as u64 * 4);
        assert_eq!(effect.source.rva, Some(0x1000 + index as u32 * 4));
        assert_eq!(effect.file_offset, 0x200 + index as u64 * 4);
        assert_eq!(row.bytes, word.to_le_bytes());
    }
    assert!(
        matches!(&report.effects[0].effect, Effect::Binary { op: BinaryOp::Subtract,
        destination: Some(register), width: Width::W64, .. } if register.name == RegisterName::StackPointer)
    );
    assert!(
        matches!(&report.effects[1].effect, Effect::Store { source, second: Some(second), memory }
        if source.name == RegisterName::General(19) && second.name == RegisterName::General(30)
            && memory.width == Width::W64 && matches!(memory.address, Address::Base { register, .. } if register.name == RegisterName::StackPointer))
    );
    assert!(matches!(
        report.effects[3].effect,
        Effect::Binary {
            op: BinaryOp::Add,
            width: Width::W32,
            set_flags: true,
            ..
        }
    ));
    assert_eq!(
        report.effects[4].effect,
        Effect::Branch {
            target_va: VA + 0x20,
            fallthrough_va: VA + 0x14,
            test: Predicate::Flags {
                condition: Condition::Eq
            }
        }
    );
    assert_eq!(report.disassembly.instructions[4].target, Some(VA + 0x20));
    assert_eq!(report.blocks[0].succs, [VA + 0x14, VA + 0x20]);
    assert!(matches!(
        report.effects[5].effect,
        Effect::Insert {
            bits: 0x1234_0000,
            mask: 0xffff_0000,
            ..
        }
    ));
    assert!(
        matches!(report.effects[11].effect, Effect::Load { second: Some(register), .. }
        if register.name == RegisterName::General(30))
    );
    assert!(
        matches!(report.effects[13].effect, Effect::Return { register }
        if register.name == RegisterName::General(30))
    );
}

#[test]
fn arm64_walk_is_bounded_and_refuses_misaligned_unbacked_and_wrong_machine_inputs() {
    let image = fixture(0xaa64, CANARY);
    let partial = image
        .analyze_arm64(VA, 3, false, Cancellation::NEVER)
        .unwrap();
    assert_eq!(partial.effects.len(), 3);
    assert_eq!(
        partial.disassembly.diagnostics.stop_reason,
        Some(DisassemblyStopReason::InstructionLimit)
    );
    assert!(matches!(
        image.analyze_arm64(0x1002, 100, false, Cancellation::NEVER),
        Err(AnalysisError::UnalignedArm64Address(_))
    ));
    assert!(matches!(
        image.analyze_arm64(VA + 56, 100, false, Cancellation::NEVER),
        Err(AnalysisError::NotFileBacked(0x1038))
    ));
    assert!(matches!(
        fixture(0x8664, CANARY).analyze_arm64(0, 100, false, Cancellation::NEVER),
        Err(AnalysisError::UnsupportedArm64Machine(0x8664))
    ));
    assert!(matches!(
        image.analyze_arm64(VA, 100, false, Cancellation::new(&|| true)),
        Err(AnalysisError::Cancelled(_))
    ));
}

#[test]
fn arm64_calls_and_unknown_effects_are_distinct() {
    let image = fixture(0xaa64, &[0x94000003, 0x1e622820, 0xd65f03c0, 0xd65f00a0]);
    let local = image
        .analyze_arm64(VA, 100, false, Cancellation::NEVER)
        .unwrap();
    assert_eq!(local.effects.len(), 3);
    assert_eq!(local.disassembly.function_entries, [VA, VA + 12]);
    assert_eq!(
        local.effects[0].effect,
        Effect::Call {
            target: Target::Direct { va: VA + 12 },
            return_va: VA + 4
        }
    );
    assert!(matches!(
        local.effects[1].effect,
        Effect::Unsupported { .. }
    ));
    assert!(local.warnings[0].contains("outside the supported integer IR"));
    let nested = image
        .analyze_arm64(VA, 100, true, Cancellation::NEVER)
        .unwrap();
    assert_eq!(nested.effects.len(), 4);
    assert!(
        matches!(nested.effects[3].effect, Effect::Return { register }
        if register.name == RegisterName::General(5))
    );
}
