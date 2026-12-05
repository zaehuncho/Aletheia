//! Lifting checks for individual Win64 encodings.

use super::*;
use crate::ir::evaluate::{Flags, Machine};
use crate::ir::flow::Layout;
use crate::ir::liveness::{Liveness, RegSet};

const BASE: u64 = 0x1_4000_0000;
const ENTRY: u64 = BASE + 0x1000;
const STACK: u64 = 0x8000;

fn lift_bytes(code: &[u8]) -> Function {
    let decoded = disasm::disassemble_recursive(code, ENTRY, &[ENTRY], 64);
    lift_function(Some(BASE), ENTRY, &decoded, Vec::new(), Cancellation::NEVER).unwrap()
}

/// Lift the first instruction of `code` and check that it covers `length` bytes.
fn first(code: &[u8], length: u32) -> Operation {
    let function = lift_bytes(code);
    let instruction = &function.instructions[0];
    assert_eq!(instruction.source.byte_len, length, "{code:02x?}");
    instruction.operation.clone()
}

fn register(parent: Gpr, part: RegisterPart) -> Register {
    Register { parent, part }
}

fn sign_extend(destination: RegisterPart, source: RegisterPart) -> Operation {
    Operation::Move {
        destination: Location::Register {
            register: register(Gpr::Rax, destination),
        },
        source: Value::Read {
            location: Location::Register {
                register: register(Gpr::Rax, source),
            },
        },
        extend: Extend::Sign,
    }
}

fn machine(rax: u64) -> Machine {
    let mut machine = Machine::default();
    machine.map_memory(STACK, vec![0; 16], true).unwrap();
    machine.set_register(Gpr::Rsp, STACK);
    machine.set_register(Gpr::Rax, rax);
    machine
}

#[test]
fn bit_scans_lift_register_and_memory_forms_at_each_integer_width() {
    for opcode in [0xbc, 0xbd] {
        for (prefix, part) in [
            (&[0x66][..], RegisterPart::Low16),
            (&[][..], RegisterPart::Low32),
            (&[0x48][..], RegisterPart::Full64),
        ] {
            let destination = register(Gpr::Rax, part);
            let operation = |source| {
                if opcode == 0xbc {
                    Operation::BitScanForward {
                        destination,
                        source,
                    }
                } else {
                    Operation::BitScanReverse {
                        destination,
                        source,
                    }
                }
            };
            let length = (prefix.len() + 3) as u32;
            let code = [prefix, &[0x0f, opcode, 0xc1, 0xc3]].concat();
            assert_eq!(
                first(&code, length),
                operation(Location::Register {
                    register: register(Gpr::Rcx, part)
                }),
            );
            let code = [prefix, &[0x0f, opcode, 1, 0xc3]].concat();
            assert_eq!(
                first(&code, length),
                operation(Location::Memory {
                    width: part.width(),
                    address: Address {
                        width: AddressWidth::W64,
                        base: Some(Gpr::Rcx),
                        index: None,
                        scale: 1,
                        displacement: 0,
                    },
                }),
            );
        }
        assert!(matches!(
            first(&[0xf3, 0x48, 0x0f, opcode, 0xc1, 0xc3], 5),
            Operation::Unknown { .. }
        ));
    }
}

#[test]
fn legacy_packed_dword_and_byte_shift_encodings_keep_their_operands() {
    let xmm1 = PackedLocation::Register {
        register: Xmm::Xmm1,
    };
    for (bytes, operator) in [
        (
            &[0x66, 0x0f, 0xfe, 0xc1][..],
            PackedDwordOperator::AddWrapping,
        ),
        (
            &[0x66, 0x0f, 0x38, 0x40, 0xc1],
            PackedDwordOperator::MultiplyLow,
        ),
        (
            &[0x66, 0x0f, 0x38, 0x39, 0xc1],
            PackedDwordOperator::SignedMinimum,
        ),
        (
            &[0x66, 0x0f, 0x38, 0x3d, 0xc1],
            PackedDwordOperator::SignedMaximum,
        ),
    ] {
        let code = [bytes, &[0xc3]].concat();
        assert_eq!(
            first(&code, bytes.len() as u32),
            Operation::PackedDword {
                destination: Xmm::Xmm0,
                source: xmm1,
                operator
            }
        );
        let mut memory_form = code;
        memory_form[bytes.len() - 1] = 0x01; // [rcx]
        assert!(matches!(
            first(&memory_form, bytes.len() as u32),
            Operation::PackedDword {
                destination: Xmm::Xmm0,
                source: PackedLocation::Memory { address: Address { base: Some(Gpr::Rcx), .. } },
                operator: found,
            } if operator == found
        ));
    }
    assert_eq!(
        first(&[0x66, 0x41, 0x0f, 0x73, 0xd8, 0xff, 0xc3], 6),
        Operation::ShiftXmmBytesRight {
            destination: Xmm::Xmm8,
            count: 255
        }
    );
    for bytes in [
        &[0x0f, 0xfe, 0xc1][..],         // MMX
        &[0xc5, 0xf9, 0xfe, 0xc1],       // VEX.128
        &[0x64, 0x66, 0x0f, 0xfe, 0x01], // FS memory
    ] {
        let code = [bytes, &[0xc3]].concat();
        assert!(
            matches!(first(&code, bytes.len() as u32), Operation::Unknown { .. }),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn byte_repeats_lift_only_the_supported_win64_address_forms() {
    for (bytes, operation) in [
        (&[0xfc][..], Operation::SetDirection { backwards: false }),
        (&[0xfd], Operation::SetDirection { backwards: true }),
        (
            &[0xf3, 0xa4],
            Operation::RepeatByte {
                operator: RepeatByteOperator::Copy,
            },
        ),
        (
            &[0xf3, 0xaa],
            Operation::RepeatByte {
                operator: RepeatByteOperator::Fill,
            },
        ),
    ] {
        let code = [bytes, &[0xc3]].concat();
        assert_eq!(first(&code, bytes.len() as u32), operation);
    }
    for bytes in [
        &[0xa4][..],
        &[0xf2, 0xa4],
        &[0x67, 0xf3, 0xa4],
        &[0x64, 0xf3, 0xa4],
        &[0xf3, 0xa5],
        &[0x67, 0xf3, 0xaa],
        &[0xf3, 0xab],
    ] {
        let code = [bytes, &[0xc3]].concat();
        assert!(
            matches!(first(&code, bytes.len() as u32), Operation::Unknown { .. }),
            "{bytes:02x?}"
        );
    }
}

#[test]
fn bt_reads_the_selected_bit_without_writing_the_register() {
    for (code, part, bit, index) in [
        (
            &[0x66, 0x0f, 0xa3, 0xc8, 0xc3][..],
            RegisterPart::Low16,
            None,
            31,
        ),
        (
            &[0x0f, 0xba, 0xe0, 0xff, 0xc3],
            RegisterPart::Low32,
            Some(255),
            0,
        ),
        (
            &[0x48, 0x0f, 0xa3, 0xc8, 0xc3],
            RegisterPart::Full64,
            None,
            u64::MAX,
        ),
    ] {
        let base = register(Gpr::Rax, part);
        let bit = bit.map_or_else(
            || Value::Read {
                location: Location::Register {
                    register: register(Gpr::Rcx, part),
                },
            },
            |bits| Value::Immediate {
                width: Width::W8,
                bits,
            },
        );
        let ir = lift_bytes(code);
        assert_eq!(
            ir.instructions[0].operation,
            Operation::BitTest { base, bit }
        );
        let mask = 1u64 << (part.width().bits() - 1);
        for carried in [false, true] {
            let original = 0x4567_89ab_0000_0011 | if carried { mask } else { 0 };
            let mut input = machine(original);
            input.set_register(Gpr::Rcx, index);
            input.flags.zero = Some(true);
            input.flags.carry = Some(!carried);
            let result = input.run(&ir, 4).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax), original);
            assert_eq!(
                result.machine.flags,
                Flags {
                    carry: Some(carried),
                    ..Flags::default()
                }
            );
        }
    }
    assert!(matches!(
        first(&[0x0f, 0xa3, 0x08, 0xc3], 3),
        Operation::Unknown { .. }
    ));
}

#[test]
fn bts_lifts_register_forms_and_keeps_the_old_bit_in_carry() {
    let cases: [(&[u8], RegisterPart, u64, u64); 3] = [
        (
            &[0x66, 0x0f, 0xab, 0xc8, 0xc3],
            RegisterPart::Low16,
            31,
            1 << 15,
        ),
        (
            &[0x0f, 0xba, 0xe8, 0xff, 0xc3],
            RegisterPart::Low32,
            255,
            1 << 31,
        ),
        (
            &[0x48, 0x0f, 0xab, 0xc8, 0xc3],
            RegisterPart::Full64,
            u64::MAX,
            1 << 63,
        ),
    ];
    for (code, part, index, mask) in cases {
        let ir = lift_bytes(code);
        let bit = if part == RegisterPart::Low32 {
            Value::Immediate {
                width: Width::W8,
                bits: index,
            }
        } else {
            Value::Read {
                location: Location::Register {
                    register: register(Gpr::Rcx, part),
                },
            }
        };
        assert_eq!(
            ir.instructions[0].operation,
            Operation::BitSet {
                destination: register(Gpr::Rax, part),
                bit,
            }
        );
        for old_bit in [false, true] {
            let other_bits = 0x4567_89ab_0000_0001;
            let rax = other_bits | if old_bit { mask } else { 0 };
            let mut input = machine(rax);
            input.set_register(Gpr::Rcx, index);
            input.flags = Flags {
                carry: Some(!old_bit),
                zero: Some(true),
                overflow: Some(false),
                parity: Some(false),
                auxiliary: Some(true),
                sign: Some(true),
            };
            let result = input.run(&ir, 4).unwrap();
            let expected = if part == RegisterPart::Low32 {
                1 | mask
            } else {
                other_bits | mask
            };
            assert_eq!(result.machine.register(Gpr::Rax), expected);
            assert_eq!(
                result.machine.flags,
                Flags {
                    carry: Some(old_bit),
                    ..Flags::default()
                }
            );
        }
    }
    // A memory bit string can extend beyond the addressed bytes. LOCK also
    // adds atomicity, so neither memory form is part of the register lift.
    for code in [
        &[0x0f, 0xab, 0x08, 0xc3][..],
        &[0xf0, 0x0f, 0xab, 0x08, 0xc3],
    ] {
        assert!(matches!(
            first(code, code.len() as u32 - 1),
            Operation::Unknown { .. }
        ));
    }
}

#[test]
fn cdqe_and_cwde_lift_as_the_movsxd_sign_extension() {
    let cdqe = sign_extend(RegisterPart::Full64, RegisterPart::Low32);
    // movsxd rax, eax produces the IR that CDQE needs.
    assert_eq!(first(&[0x48, 0x63, 0xc0, 0xc3], 3), cdqe);
    assert_eq!(first(&[0x48, 0x98, 0xc3], 2), cdqe);
    // REX.W takes precedence over the operand-size prefix.
    assert_eq!(first(&[0x66, 0x48, 0x98, 0xc3], 3), cdqe);
    assert_eq!(
        first(&[0x98, 0xc3], 1),
        sign_extend(RegisterPart::Low32, RegisterPart::Low16)
    );
}

#[test]
fn accumulator_dividend_extensions_and_locked_forms_keep_their_lifts() {
    for (code, width) in [
        (&[0x66, 0x98][..], Width::W8),  // cbw
        (&[0x66, 0x99][..], Width::W16), // cwd
        (&[0x99][..], Width::W32),       // cdq
        (&[0x48, 0x99][..], Width::W64), // cqo
    ] {
        let mut bytes = code.to_vec();
        bytes.push(0xc3);
        assert_eq!(
            first(&bytes, code.len() as u32),
            Operation::SignExtendDividend { width },
            "{code:02x?}"
        );
    }
    // LOCK is invalid here. The decoder may reject the bytes outright; any
    // instruction it does report must stay without effects.
    for code in [&[0xf0, 0x48, 0x98, 0xc3][..], &[0xf0, 0x98, 0xc3][..]] {
        let function = lift_bytes(code);
        assert!(
            function
                .instructions
                .first()
                .is_none_or(|instruction| matches!(
                    instruction.operation,
                    Operation::Unknown { .. }
                )),
            "{code:02x?}: {:?}",
            function.instructions
        );
    }
}

#[test]
fn cdqe_and_cwde_widen_the_edge_vectors_and_keep_flags() {
    let cdqe = lift_bytes(&[0x48, 0x98, 0xc3]);
    for (low, widened) in [
        (0x7fff_ffff_u64, 0x0000_0000_7fff_ffff_u64),
        (0x8000_0000, 0xffff_ffff_8000_0000),
        (0xffff_ffff, 0xffff_ffff_ffff_ffff),
        (0, 0),
    ] {
        for garbage in [0, 0xdead_beef_0000_0000, 0xffff_ffff_0000_0000] {
            let mut state = machine(garbage | low);
            let flags = Flags {
                carry: Some(true),
                parity: Some(false),
                auxiliary: Some(true),
                zero: Some(false),
                sign: Some(true),
                overflow: Some(false),
            };
            state.flags = flags;
            let result = state.run(&cdqe, 8).unwrap();
            assert_eq!(result.machine.register(Gpr::Rax), widened, "{low:#x}");
            assert_eq!(result.machine.flags, flags);
        }
    }
    let cwde = lift_bytes(&[0x98, 0xc3]);
    for (rax, widened) in [
        (0xdead_beef_1234_8001_u64, 0x0000_0000_ffff_8001_u64),
        (0xdead_beef_1234_7fff, 0x0000_0000_0000_7fff),
        (0xffff_ffff_ffff_ffff, 0x0000_0000_ffff_ffff),
    ] {
        let result = machine(rax).run(&cwde, 8).unwrap();
        assert_eq!(result.machine.register(Gpr::Rax), widened, "{rax:#x}");
    }
}

#[test]
fn flags_from_a_compare_survive_cdqe() {
    // cmp ecx, edx; cdqe; jl +2; xor eax, eax; ret
    let code = [0x39, 0xd1, 0x48, 0x98, 0x7c, 0x02, 0x31, 0xc0, 0xc3];
    let function = lift_bytes(&code);
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let liveness = Liveness::compute(&layout, Cancellation::NEVER).unwrap();
    let cdqe = layout.index(ENTRY + 2).unwrap();
    assert!(
        liveness
            .live_in(cdqe)
            .contains(RegSet::condition(Condition::Less))
    );
    for (ecx, edx, kept) in [(1_u64, 2_u64, true), (2, 1, false), (0xffff_ffff, 0, true)] {
        let mut state = machine(0x1_8000_0000);
        state.set_register(Gpr::Rcx, ecx);
        state.set_register(Gpr::Rdx, edx);
        let result = state.run(&function, 16).unwrap();
        let expected = if kept { 0xffff_ffff_8000_0000 } else { 0 };
        assert_eq!(result.machine.register(Gpr::Rax), expected, "{ecx} {edx}");
    }
}

#[test]
fn cdqe_reads_only_the_low_half_of_rax() {
    // cdqe; ret reads EAX. mov eax, ecx; cdqe; ret reads no RAX lane.
    let function = lift_bytes(&[0x48, 0x98, 0xc3]);
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let live = Liveness::compute(&layout, Cancellation::NEVER)
        .unwrap()
        .live_in(0);
    let eax = register(Gpr::Rax, RegisterPart::Low32);
    assert!(live.covers(eax));
    assert!(!live.contains(RegSet::gpr(Gpr::Rax)));

    let function = lift_bytes(&[0x8b, 0xc1, 0x48, 0x98, 0xc3]);
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let live = Liveness::compute(&layout, Cancellation::NEVER)
        .unwrap()
        .live_in(0);
    assert!(!live.contains_gpr(Gpr::Rax));
}

#[test]
fn an_index_load_through_cdqe_uses_the_sign_extended_index() {
    // cdqe; mov eax, [rcx+rax*4]; ret
    let function = lift_bytes(&[0x48, 0x98, 0x8b, 0x04, 0x81, 0xc3]);
    let table = 0x9000_u64;
    let mut words = vec![0_u8; 16];
    words[..4].copy_from_slice(&0x1111_1111_u32.to_le_bytes());
    words[12..16].copy_from_slice(&0x4444_4444_u32.to_le_bytes());
    for (index, address, expected) in [
        (0xdead_beef_0000_0003_u64, table, 0x4444_4444_u64),
        // A negative 32-bit index walks backwards from the base.
        (0x1234_5678_ffff_fffd, table + 12, 0x1111_1111),
    ] {
        let mut state = machine(index);
        state.map_memory(table, words.clone(), false).unwrap();
        state.set_register(Gpr::Rcx, address);
        let result = state.run(&function, 8).unwrap();
        assert_eq!(result.machine.register(Gpr::Rax), expected, "{index:#x}");
    }
}

#[test]
fn a_sign_extended_stack_address_remains_a_possible_stack_pointer() {
    use crate::ir::frame;
    let partial = |code: &[u8]| {
        let function = lift_bytes(code);
        frame::recover(&function, Ok(None), Cancellation::NEVER)
            .unwrap()
            .0
            .partial
    };
    // lea eax, [rsp+8]; cdqe; mov [rax], ecx; ret
    assert!(partial(&[
        0x8d, 0x44, 0x24, 0x08, 0x48, 0x98, 0x89, 0x08, 0xc3
    ]));
    // lea eax, [rsp+8]; movsxd rax, eax; mov [rax], ecx; ret
    assert!(partial(&[
        0x8d, 0x44, 0x24, 0x08, 0x48, 0x63, 0xc0, 0x89, 0x08, 0xc3
    ]));
    // lea eax, [rsp+8]; movzx eax, ax; mov [rax], ecx; ret
    assert!(partial(&[
        0x8d, 0x44, 0x24, 0x08, 0x0f, 0xb7, 0xc0, 0x89, 0x08, 0xc3
    ]));
    // mov eax, edx; cdqe; mov [rax], ecx; ret writes outside the frame.
    assert!(!partial(&[0x8b, 0xc2, 0x48, 0x98, 0x89, 0x08, 0xc3]));
}

#[test]
fn a_conditional_move_joins_the_stack_aliases_of_both_inputs() {
    use crate::ir::frame;
    let partial = |code: &[u8]| {
        let function = lift_bytes(code);
        frame::recover(&function, Ok(None), Cancellation::NEVER)
            .unwrap()
            .0
            .partial
    };
    // The zError shape: mov eax, 9; mov r8d, 2; cmp edx, 8; cmovbe eax, r8d;
    // cdqe; mov rax, [rcx+rax*8]; ret. Neither input is a stack address.
    assert!(!partial(&[
        0xb8, 9, 0, 0, 0, 0x41, 0xb8, 2, 0, 0, 0, 0x83, 0xfa, 8, 0x41, 0x0f, 0x46, 0xc0, 0x48,
        0x98, 0x48, 0x8b, 0x04, 0xc1, 0xc3,
    ]));
    // lea r8, [rsp+8]; cmp edx, 8; cmovbe rax, r8; mov [rax], ecx; ret
    assert!(partial(&[
        0x4c, 0x8d, 0x44, 0x24, 0x08, 0x83, 0xfa, 8, 0x49, 0x0f, 0x46, 0xc0, 0x89, 0x08, 0xc3,
    ]));
    // A memory source is a load. Memory outside the frame holds no frame
    // address while none has escaped:
    // cmp edx, 8; cmovbe rax, [rcx]; mov [rax], ecx; ret
    assert!(!partial(&[
        0x83, 0xfa, 8, 0x48, 0x0f, 0x46, 0x01, 0x89, 0x08, 0xc3
    ]));
    // A frame slot that holds a frame address keeps the join possible:
    // lea rdx, [rsp+8]; mov [rsp+16], rdx; cmp ecx, 8; cmovbe rax, [rsp+16];
    // mov [rax], ecx; ret
    assert!(partial(&[
        0x48, 0x8d, 0x54, 0x24, 0x08, 0x48, 0x89, 0x54, 0x24, 0x10, 0x83, 0xf9, 8, 0x48, 0x0f,
        0x46, 0x44, 0x24, 0x10, 0x89, 0x08, 0xc3,
    ]));
}

fn byte_swap(parent: Gpr, part: RegisterPart) -> Operation {
    Operation::BitNot {
        destination: register(parent, part),
        operator: BitwiseUnary::ByteSwap,
    }
}

#[test]
fn bswap_lifts_only_32_and_64_bit_registers() {
    assert_eq!(
        first(&[0x0f, 0xc9, 0xc3], 2),
        byte_swap(Gpr::Rcx, RegisterPart::Low32)
    );
    assert_eq!(
        first(&[0x49, 0x0f, 0xc9, 0xc3], 3),
        byte_swap(Gpr::R9, RegisterPart::Full64)
    );
    assert_eq!(
        first(&[0x41, 0x0f, 0xca, 0xc3], 3),
        byte_swap(Gpr::R10, RegisterPart::Low32)
    );
    // NOT keeps its complement.
    assert_eq!(
        first(&[0xf7, 0xd1, 0xc3], 2),
        Operation::BitNot {
            destination: register(Gpr::Rcx, RegisterPart::Low32),
            operator: BitwiseUnary::Not,
        }
    );
    // BSWAP of a 16-bit register is undefined.
    for code in [
        &[0x66, 0x0f, 0xc8, 0xc3][..],
        &[0x66, 0x41, 0x0f, 0xc8, 0xc3][..],
    ] {
        let function = lift_bytes(code);
        assert!(
            function
                .instructions
                .first()
                .is_none_or(|instruction| matches!(
                    instruction.operation,
                    Operation::Unknown { .. }
                )),
            "{code:02x?}: {:?}",
            function.instructions
        );
    }
}

#[test]
fn bswap_reverses_bytes_clears_the_upper_half_and_keeps_flags() {
    let flags = Flags {
        carry: Some(true),
        parity: Some(false),
        auxiliary: None,
        zero: Some(true),
        sign: Some(false),
        overflow: Some(true),
    };
    for (code, rax, swapped) in [
        (
            &[0x0f, 0xc8, 0xc3][..],
            0xdead_beef_1122_3344_u64,
            0x4433_2211_u64,
        ),
        (&[0x0f, 0xc8, 0xc3][..], 0xffff_ffff_8000_00ff, 0xff00_0080),
        (
            &[0x48, 0x0f, 0xc8, 0xc3][..],
            0x0102_0304_0506_0708,
            0x0807_0605_0403_0201,
        ),
        (&[0x48, 0x0f, 0xc8, 0xc3][..], 0x80, 0x8000_0000_0000_0000),
    ] {
        let mut state = machine(rax);
        state.flags = flags;
        let result = state.run(&lift_bytes(code), 8).unwrap();
        assert_eq!(result.machine.register(Gpr::Rax), swapped, "{rax:#x}");
        assert_eq!(result.machine.flags, flags);
    }
    assert_eq!(BitwiseUnary::ByteSwap.apply(Width::W16, 0x1234), None);
}

#[test]
fn byte_swap_reads_and_writes_only_its_register() {
    // bswap ecx; ret. RCX is read in its low half and replaced whole; no flag moves.
    let function = lift_bytes(&[0x0f, 0xc9, 0xc3]);
    let effects = crate::ir::liveness::effects(&function.instructions[0].operation);
    assert_eq!(
        effects.uses,
        RegSet::register(register(Gpr::Rcx, RegisterPart::Low32))
    );
    assert_eq!(effects.kills, RegSet::gpr(Gpr::Rcx));
    assert!(!effects.defs.has_flags());
}

#[test]
fn byte_swap_json_names_its_operator_and_not_stays_compatible() {
    let swap = byte_swap(Gpr::Rax, RegisterPart::Full64);
    let text = serde_json::to_value(&swap).unwrap();
    assert_eq!(text["kind"], "bit_not");
    assert_eq!(text["operator"], "byte_swap");
    assert_eq!(serde_json::from_value::<Operation>(text).unwrap(), swap);
    let not = Operation::BitNot {
        destination: register(Gpr::Rax, RegisterPart::Low32),
        operator: BitwiseUnary::Not,
    };
    let text = serde_json::to_value(&not).unwrap();
    assert!(text.get("operator").is_none(), "{text}");
    assert_eq!(serde_json::from_value::<Operation>(text).unwrap(), not);
}

fn shift(destination: Location, operator: Shift, count: ShiftCount) -> Operation {
    Operation::Shift {
        destination,
        operator,
        count,
    }
}

fn gpr(parent: Gpr, part: RegisterPart) -> Location {
    Location::Register {
        register: register(parent, part),
    }
}

#[test]
fn cl_shifts_and_rotates_lift_with_a_typed_count() {
    use RegisterPart::*;
    use Shift::*;
    let eax = gpr(Gpr::Rax, Low32);
    let rax = gpr(Gpr::Rax, Full64);
    for (code, expected) in [
        (&[0xd3, 0xe0][..], shift(eax, Left, ShiftCount::Cl)),
        (
            &[0x48, 0xd3, 0xe8][..],
            shift(rax, RightLogical, ShiftCount::Cl),
        ),
        (
            &[0x48, 0xd3, 0xf8][..],
            shift(rax, RightArithmetic, ShiftCount::Cl),
        ),
        (&[0xd3, 0xc0][..], shift(eax, RotateLeft, ShiftCount::Cl)),
        (
            &[0x49, 0xd3, 0xc9][..],
            shift(gpr(Gpr::R9, Full64), RotateRight, ShiftCount::Cl),
        ),
        (
            &[0x66, 0xd3, 0xe0][..],
            shift(gpr(Gpr::Rax, Low16), Left, ShiftCount::Cl),
        ),
        (
            &[0xd2, 0xf8][..],
            shift(gpr(Gpr::Rax, Low8), RightArithmetic, ShiftCount::Cl),
        ),
        (
            &[0xd3, 0xe1][..],
            shift(gpr(Gpr::Rcx, Low32), Left, ShiftCount::Cl),
        ),
        (
            &[0xc1, 0xc0, 13][..],
            shift(eax, RotateLeft, ShiftCount::Immediate(13)),
        ),
        (
            &[0xd1, 0xc0][..],
            shift(eax, RotateLeft, ShiftCount::Immediate(1)),
        ),
        (
            &[0x48, 0xc1, 0xc8, 47][..],
            shift(rax, RotateRight, ShiftCount::Immediate(47)),
        ),
        (
            &[0xc1, 0xe0, 33][..],
            shift(eax, Left, ShiftCount::Immediate(1)),
        ),
        // rol ax, 9; rol ah, 3; rol ax, 29h (masked to 9)
        (
            &[0x66, 0xc1, 0xc0, 9][..],
            shift(gpr(Gpr::Rax, Low16), RotateLeft, ShiftCount::Immediate(9)),
        ),
        (
            &[0xc0, 0xc4, 3][..],
            shift(gpr(Gpr::Rax, High8), RotateLeft, ShiftCount::Immediate(3)),
        ),
        (
            &[0x66, 0xc1, 0xc0, 0x29][..],
            shift(gpr(Gpr::Rax, Low16), RotateLeft, ShiftCount::Immediate(9)),
        ),
        // rol al, 9 keeps the masked count of nine for CF/OF semantics.
        (
            &[0xc0, 0xc0, 9][..],
            shift(gpr(Gpr::Rax, Low8), RotateLeft, ShiftCount::Immediate(9)),
        ),
    ] {
        let mut bytes = code.to_vec();
        bytes.push(0xc3);
        assert_eq!(first(&bytes, code.len() as u32), expected, "{code:02x?}");
    }
    // shl dword ptr [rcx], cl keeps a memory destination.
    assert!(matches!(
        first(&[0xd3, 0x21, 0xc3], 2),
        Operation::Shift {
            destination: Location::Memory {
                width: Width::W32,
                ..
            },
            operator: Left,
            count: ShiftCount::Cl,
        }
    ));
    assert!(matches!(
        first(&[0xc1, 0x21, 32, 0xc3], 3),
        Operation::Shift {
            destination: Location::Memory {
                width: Width::W32,
                ..
            },
            operator: Left,
            count: ShiftCount::Immediate(0),
        }
    ));
    // A plain rotate by a masked count of zero and SAL /6 stay unlifted.
    for code in [&[0xc1, 0xc0, 32, 0xc3][..], &[0xd3, 0xf0, 0xc3]] {
        let function = lift_bytes(code);
        assert!(
            function
                .instructions
                .first()
                .is_none_or(|instruction| matches!(
                    instruction.operation,
                    Operation::Unknown { .. }
                )),
            "{code:02x?}: {:?}",
            function.instructions
        );
    }
}

#[test]
fn carry_rotate_and_controls_lift_with_precise_flag_effects() {
    use crate::ir::liveness::{Flag, RegSet, effects};
    let carry = RegSet::flag(Flag::Carry);
    let overflow = RegSet::flag(Flag::Overflow);
    let rotate = first(&[0xd3, 0xd0, 0xc3], 2);
    assert_eq!(
        rotate,
        Operation::CarryRotate {
            destination: gpr(Gpr::Rax, RegisterPart::Low32),
            direction: CarryRotateDirection::Left,
            count: ShiftCount::Cl,
        }
    );
    let operation_effects = effects(&rotate);
    assert!(operation_effects.uses.intersects(carry));
    assert_eq!(
        operation_effects.defs.intersection(RegSet::FLAGS),
        carry.union(overflow)
    );
    assert!(!operation_effects.kills.has_flags());
    let zero_turn = first(&[0xc0, 0x19, 9, 0xc3], 3);
    assert!(matches!(
        zero_turn,
        Operation::CarryRotate {
            destination: Location::Memory {
                width: Width::W8,
                ..
            },
            direction: CarryRotateDirection::Right,
            count: ShiftCount::Immediate(9),
        }
    ));
    let operation_effects = effects(&zero_turn);
    assert!(operation_effects.reads_memory && operation_effects.writes_memory);
    assert!(!operation_effects.uses.intersects(carry));
    assert_eq!(operation_effects.defs.intersection(RegSet::FLAGS), overflow);
    for (byte, expected) in [
        (0xf8, CarryControl::Clear),
        (0xf9, CarryControl::Set),
        (0xf5, CarryControl::Complement),
    ] {
        let operation = first(&[byte, 0xc3], 1);
        assert_eq!(operation, Operation::CarryControl { control: expected });
        assert_eq!(effects(&operation).defs, carry);
        assert_eq!(
            effects(&operation).uses.intersects(carry),
            expected == CarryControl::Complement
        );
    }
    let json = serde_json::to_string(&rotate).unwrap();
    assert_eq!(serde_json::from_str::<Operation>(&json).unwrap(), rotate);
}

#[test]
fn double_shifts_preserve_operand_width_and_mask_immediates() {
    let eax = gpr(Gpr::Rax, RegisterPart::Low32);
    let edx = Register {
        parent: Gpr::Rdx,
        part: RegisterPart::Low32,
    };
    let variable = first(&[0x0f, 0xa5, 0xd0, 0xc3], 3);
    assert_eq!(
        variable,
        Operation::DoubleShift {
            destination: eax,
            source: edx,
            direction: DoubleShiftDirection::Left,
            count: ShiftCount::Cl,
        }
    );
    let immediate = first(&[0x66, 0x0f, 0xac, 0xd0, 0x30, 0xc3], 5);
    assert_eq!(
        immediate,
        Operation::DoubleShift {
            destination: gpr(Gpr::Rax, RegisterPart::Low16),
            source: Register {
                part: RegisterPart::Low16,
                ..edx
            },
            direction: DoubleShiftDirection::Right,
            count: ShiftCount::Immediate(16),
        }
    );
    let memory = first(&[0x48, 0x0f, 0xad, 0x10, 0xc3], 4);
    assert!(matches!(
        memory,
        Operation::DoubleShift {
            destination: Location::Memory {
                width: Width::W64,
                ..
            },
            source: Register {
                parent: Gpr::Rdx,
                part: RegisterPart::Full64
            },
            direction: DoubleShiftDirection::Right,
            count: ShiftCount::Cl,
        }
    ));
    let effects = crate::ir::liveness::effects(&memory);
    assert!(effects.reads_memory && effects.writes_memory && effects.defs.has_flags());
    assert!(!effects.kills.has_flags());
    let zero = first(&[0x0f, 0xa4, 0xd0, 0x20, 0xc3], 4);
    assert!(matches!(
        zero,
        Operation::DoubleShift {
            count: ShiftCount::Immediate(0),
            ..
        }
    ));
    let effects = crate::ir::liveness::effects(&zero);
    assert!(!effects.uses.contains_gpr(Gpr::Rdx) && !effects.defs.has_flags());
    let json = serde_json::to_string(&immediate).unwrap();
    assert_eq!(serde_json::from_str::<Operation>(&json).unwrap(), immediate);
}

#[test]
fn bmi2_shifts_use_a_separate_source_and_preserve_flags() {
    // shlx eax, ecx, eax; shrx rax, rcx, rax; sarx rax, rcx, rax
    for (prefix, operator, part) in [
        (0x79, Shift::Left, RegisterPart::Low32),
        (0xfb, Shift::RightLogical, RegisterPart::Full64),
        (0xfa, Shift::RightArithmetic, RegisterPart::Full64),
    ] {
        let operation = first(&[0xc4, 0xe2, prefix, 0xf7, 0xc1, 0xc3], 5);
        assert_eq!(
            operation,
            Operation::FlaglessShift {
                destination: Register {
                    parent: Gpr::Rax,
                    part
                },
                source: gpr(Gpr::Rcx, part),
                operator,
                count: Register {
                    parent: Gpr::Rax,
                    part: RegisterPart::Low8
                },
            }
        );
        let effects = crate::ir::liveness::effects(&operation);
        assert!(!effects.defs.has_flags() && !effects.uses.has_flags());
        assert!(!effects.reads_memory && !effects.writes_memory);
        let encoded = serde_json::to_vec(&operation).unwrap();
        assert_eq!(
            serde_json::from_slice::<Operation>(&encoded).unwrap(),
            operation
        );
    }
    // sarx rax, qword ptr [rcx], rax
    let memory = first(&[0xc4, 0xe2, 0xfa, 0xf7, 0x01, 0xc3], 5);
    let effects = crate::ir::liveness::effects(&memory);
    assert!(matches!(
        memory,
        Operation::FlaglessShift {
            source: Location::Memory {
                width: Width::W64,
                ..
            },
            ..
        }
    ));
    assert!(effects.reads_memory && !effects.writes_memory);
}

#[test]
fn rorx_masks_every_encoded_count_and_reads_only_the_source() {
    for (prefix, part) in [(0x7b, RegisterPart::Low32), (0xfb, RegisterPart::Full64)] {
        let width = part.width();
        for (operand, reads_memory) in [(0xc1, false), (0x01, true)] {
            for raw in 0..=255 {
                let operation = first(&[0xc4, 0xe3, prefix, 0xf0, operand, raw, 0xc3], 6);
                let Operation::FlaglessRotateRight {
                    destination,
                    source,
                    count,
                } = operation
                else {
                    panic!("expected RORX, got {operation:?}");
                };
                assert_eq!(
                    destination,
                    Register {
                        parent: Gpr::Rax,
                        part
                    }
                );
                assert_eq!(source.width(), width);
                assert_eq!(count, raw % (width.bits() as u8));
                let effects = crate::ir::liveness::effects(&operation);
                assert!(effects.uses.contains_gpr(Gpr::Rcx));
                assert!(effects.defs.contains_gpr(Gpr::Rax));
                assert!(!effects.uses.has_flags() && !effects.defs.has_flags());
                assert_eq!(effects.reads_memory, reads_memory);
                assert!(!effects.writes_memory);
            }
        }
    }
}

#[test]
fn shift_counts_keep_the_schema_1_immediate_form() {
    let cl = shift(
        gpr(Gpr::Rax, RegisterPart::Low32),
        Shift::Left,
        ShiftCount::Cl,
    );
    let text = serde_json::to_value(&cl).unwrap();
    assert_eq!(text["count"], "cl");
    assert_eq!(serde_json::from_value::<Operation>(text).unwrap(), cl);
    let immediate = shift(
        gpr(Gpr::Rax, RegisterPart::Low32),
        Shift::RotateRight,
        ShiftCount::Immediate(5),
    );
    let text = serde_json::to_value(&immediate).unwrap();
    assert_eq!(text["count"], 5);
    assert_eq!(text["operator"], "rotate_right");
    assert_eq!(
        serde_json::from_value::<Operation>(text).unwrap(),
        immediate
    );
    // The reader is strict about everything else.
    for count in [
        serde_json::json!("CL"),
        serde_json::json!({ "immediate": 5 }),
        serde_json::json!(256),
        serde_json::json!(-1),
        serde_json::json!(1.5),
        serde_json::Value::Null,
    ] {
        let mut text = serde_json::to_value(&immediate).unwrap();
        text["count"] = count.clone();
        assert!(
            serde_json::from_value::<Operation>(text).is_err(),
            "{count}"
        );
    }
    // A schema-1 reader, whose count was a byte, rejects a CL count.
    #[derive(serde::Deserialize)]
    #[allow(dead_code)]
    struct SchemaOneShift {
        count: u8,
    }
    assert!(serde_json::from_value::<SchemaOneShift>(serde_json::to_value(&cl).unwrap()).is_err());
}

#[test]
fn immediate_shift_fingerprints_are_unchanged() {
    // shl eax, 3. The digest was computed from the schema-1 JSON
    // {"count":3,"destination":{...},"kind":"shift","operator":"left"}.
    let operation = first(&[0xc1, 0xe0, 3, 0xc3], 3);
    assert_eq!(
        crate::fingerprints::operation_hash(&operation),
        "85ed7b24270c13094cff7fa13b3c9ea7c2358a6df9b0e05ac0ee83cf0dfab55b"
    );
    // not eax keeps the schema-1 form without an operator field.
    let text = serde_json::to_value(first(&[0xf7, 0xd0, 0xc3], 2)).unwrap();
    assert_eq!(
        text,
        serde_json::json!({
            "kind": "bit_not",
            "destination": { "parent": "rax", "part": "low32" },
        })
    );
}

#[test]
fn schema_1_functions_read_and_evaluate_unchanged() {
    // mov eax, ecx; shl eax, 3; not eax; ret: every operation existed in schema 1.
    let current = lift_bytes(&[0x8b, 0xc1, 0xc1, 0xe0, 3, 0xf7, 0xd0, 0xc3]);
    assert_eq!(current.schema_version, SCHEMA_VERSION);
    let mut text = serde_json::to_value(&current).unwrap();
    text["schema_version"] = serde_json::json!(1);
    let old: Function = serde_json::from_value(text).unwrap();
    assert_eq!(old.instructions, current.instructions);
    let run = |function: &Function| {
        let mut state = machine(0);
        state.set_register(Gpr::Rcx, 0x1234_5678_9abc_def1);
        state
            .run(function, 8)
            .map(|result| result.machine.register(Gpr::Rax))
    };
    assert_eq!(run(&old), Ok(!(0x9abc_def1_u32 << 3) as u64));
    assert_eq!(run(&old), run(&current));
    // Versions outside the supported range are rejected before evaluation.
    for version in [0, SCHEMA_VERSION + 1] {
        let mut future = current.clone();
        future.schema_version = version;
        assert_eq!(
            run(&future),
            Err(crate::ir::evaluate::EvalError::Schema(version))
        );
    }
}

/// Intel's one-bit-at-a-time pseudo-code, kept independent of the evaluator.
/// Returns the result and the CF and OF it defines, or `None` when the
/// masked count is zero and only the destination write happens.
fn reference_shift(
    operator: Shift,
    bits: u32,
    value: u64,
    cl: u64,
) -> Option<(u64, Option<bool>, Option<bool>)> {
    let mask = if bits == 64 { 63 } else { 31 };
    let masked = (cl & mask) as u32;
    if masked == 0 {
        return None;
    }
    let top = 1u128 << (bits - 1);
    let all = (1u128 << bits) - 1;
    let mut dest = u128::from(value) & all;
    let original = dest;
    if operator.rotates() {
        for _ in 0..masked % bits {
            if operator == Shift::RotateLeft {
                let out = dest & top != 0;
                dest = ((dest << 1) & all) | u128::from(out);
            } else {
                let out = dest & 1 != 0;
                dest = (dest >> 1) | if out { top } else { 0 };
            }
        }
        let high = dest & top != 0;
        let (carry, overflow) = if operator == Shift::RotateLeft {
            let carry = dest & 1 != 0;
            (carry, high ^ carry)
        } else {
            (high, high ^ (dest & (top >> 1) != 0))
        };
        return Some((dest as u64, Some(carry), (masked == 1).then_some(overflow)));
    }
    let mut carry = false;
    for _ in 0..masked {
        match operator {
            Shift::Left => {
                carry = dest & top != 0;
                dest = (dest << 1) & all;
            }
            Shift::RightLogical => {
                carry = dest & 1 != 0;
                dest >>= 1;
            }
            _ => {
                carry = dest & 1 != 0;
                dest = (dest >> 1) | (dest & top);
            }
        }
    }
    let overflow = match operator {
        Shift::Left => (dest & top != 0) ^ carry,
        Shift::RightLogical => original & top != 0,
        _ => false,
    };
    // The SDM leaves CF undefined once the count reaches the operand size.
    let carry = (masked < bits).then_some(carry);
    Some((dest as u64, carry, (masked == 1).then_some(overflow)))
}

#[test]
fn cl_shifts_and_rotates_match_the_reference_for_every_edge_count() {
    let preset = Flags {
        carry: Some(false),
        parity: Some(true),
        auxiliary: Some(true),
        zero: Some(true),
        sign: Some(false),
        overflow: Some(true),
    };
    let values = [
        0_u64,
        1,
        0x80,
        0x8000,
        0x8000_0000,
        0x8000_0000_0000_0000,
        0xdead_beef_cafe_f00d,
        u64::MAX,
        0x1234_5678_9abc_def0,
        0x0000_0001_8000_0001,
    ];
    let counts = [
        0_u64, 1, 7, 8, 9, 15, 16, 31, 32, 33, 63, 64, 255, 0xff20, 0x41,
    ];
    let mut checked = 0;
    for (extension, operator) in [
        (4_u8, Shift::Left),
        (5, Shift::RightLogical),
        (7, Shift::RightArithmetic),
        (0, Shift::RotateLeft),
        (1, Shift::RotateRight),
    ] {
        let modrm = 0xc0 | (extension << 3);
        for (prefix, bits) in [
            (&[][..], 32_u32),
            (&[0x48][..], 64),
            (&[0x66][..], 16),
            (&[][..], 8),
        ] {
            let opcode = if bits == 8 { 0xd2 } else { 0xd3 };
            let mut code = prefix.to_vec();
            code.extend([opcode, modrm, 0xc3]);
            let function = lift_bytes(&code);
            for &value in &values {
                for &cl in &counts {
                    let mut state = machine(value);
                    state.set_register(Gpr::Rcx, cl);
                    state.flags = preset;
                    let result = state.run(&function, 8).unwrap();
                    let rax = result.machine.register(Gpr::Rax);
                    let flags = result.machine.flags;
                    let label = format!("{operator:?} w{bits} {value:#x} by {cl:#x}");
                    let Some((expected, carry, overflow)) =
                        reference_shift(operator, bits, value, cl)
                    else {
                        let written = if bits == 32 {
                            value & 0xffff_ffff
                        } else {
                            value
                        };
                        assert_eq!(rax, written, "{label}");
                        assert_eq!(flags, preset, "{label}");
                        checked += 1;
                        continue;
                    };
                    let kept = if bits >= 32 {
                        0
                    } else {
                        value & !((1 << bits) - 1)
                    };
                    assert_eq!(rax, kept | expected, "{label}");
                    assert_eq!(flags.carry, carry, "{label}");
                    assert_eq!(flags.overflow, overflow, "{label}");
                    if operator.rotates() {
                        for (actual, before) in [
                            (flags.parity, preset.parity),
                            (flags.auxiliary, preset.auxiliary),
                            (flags.zero, preset.zero),
                            (flags.sign, preset.sign),
                        ] {
                            assert_eq!(actual, before, "{label}");
                        }
                    } else {
                        assert_eq!(flags.zero, Some(expected == 0), "{label}");
                        assert_eq!(
                            flags.sign,
                            Some((expected >> (bits - 1)) & 1 != 0),
                            "{label}"
                        );
                        assert_eq!(
                            flags.parity,
                            Some((expected as u8).count_ones().is_multiple_of(2)),
                            "{label}"
                        );
                        assert_eq!(flags.auxiliary, None, "{label}");
                    }
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 5 * 4 * values.len() * counts.len());
}

#[test]
fn a_cl_count_is_read_and_its_flags_are_only_possible_writes() {
    use crate::ir::liveness::{Flag, effects};
    let effects_of = |code: &[u8]| {
        let mut bytes = code.to_vec();
        bytes.push(0xc3);
        effects(&lift_bytes(&bytes).instructions[0].operation)
    };
    let cl = RegSet::register(ShiftCount::REGISTER);
    let carry_overflow = RegSet::flag(Flag::Carry).union(RegSet::flag(Flag::Overflow));

    let variable = effects_of(&[0xd3, 0xe0]); // shl eax, cl
    assert!(variable.uses.contains(cl));
    assert!(variable.defs.contains(RegSet::FLAGS));
    assert!(!variable.kills.has_flags());
    assert!(variable.kills.contains(RegSet::gpr(Gpr::Rax)));

    let fixed = effects_of(&[0xc1, 0xe0, 3]); // shl eax, 3
    assert!(!fixed.uses.intersects(RegSet::gpr(Gpr::Rcx)));
    assert!(fixed.kills.contains(RegSet::FLAGS));
    let masked_zero_memory = effects_of(&[0xc1, 0x21, 32]); // shl dword ptr [rcx], 32
    assert!(masked_zero_memory.reads_memory && masked_zero_memory.writes_memory);
    assert!(!masked_zero_memory.defs.has_flags());

    let rotate = effects_of(&[0xc1, 0xc0, 3]); // rol eax, 3
    assert_eq!(rotate.kills.intersection(RegSet::FLAGS), carry_overflow);
    assert_eq!(rotate.defs.intersection(RegSet::FLAGS), carry_overflow);

    let variable_rotate = effects_of(&[0xd3, 0xc8]); // ror eax, cl
    assert!(variable_rotate.uses.contains(cl));
    assert_eq!(
        variable_rotate.defs.intersection(RegSet::FLAGS),
        carry_overflow
    );
    assert!(!variable_rotate.kills.has_flags());

    // cmp ecx, edx; shl eax, cl; jz: the compare's ZF stays live through the shift.
    let function = lift_bytes(&[0x39, 0xd1, 0xd3, 0xe0, 0x74, 0x00, 0xc3]);
    let layout = Layout::new(&function, Cancellation::NEVER).unwrap();
    let liveness = Liveness::compute(&layout, Cancellation::NEVER).unwrap();
    let equal = RegSet::condition(Condition::Equal);
    assert!(liveness.live_out(0).contains(equal));
    assert!(liveness.live_out(1).contains(equal));
}

#[test]
fn a_cl_shift_reads_its_count_register_at_entry() {
    use crate::ir::frame;
    let arguments = |code: &[u8]| {
        let function = lift_bytes(code);
        let (analysis, _) = frame::recover(&function, Ok(None), Cancellation::NEVER).unwrap();
        analysis
            .arguments
            .iter()
            .map(|argument| argument.register)
            .collect::<Vec<_>>()
    };
    // shl rcx, cl; mov rax, rcx; ret
    assert!(arguments(&[0x48, 0xd3, 0xe1, 0x48, 0x8b, 0xc1, 0xc3]).contains(&Gpr::Rcx));
    // mov eax, edx; shl eax, cl; ret
    let read = arguments(&[0x8b, 0xc2, 0xd3, 0xe0, 0xc3]);
    assert!(
        read.contains(&Gpr::Rcx) && read.contains(&Gpr::Rdx),
        "{read:?}"
    );
}
