//! Byte arrays for the setcc C rendering tests (unit and compiler-backed).
//! Each function starts at the test entry and follows the Win64 convention:
//! arguments in ecx, edx and r8, result in eax.

// Each includer uses a different subset.
#![allow(dead_code)]

/// The byte result widened by an explicit zero extension.
pub const MOVZX_LESS: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9c, 0xc1, // setl cl
    0x0f, 0xb6, 0xc1, // movzx eax, cl
    0xc3, // ret
];

/// A byte write into the accumulator, whose entry value has no parameter.
pub const ENTRY_ACCUMULATOR_LESS: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9c, 0xc0, // setl al
    0x0f, 0xb6, 0xc0, // movzx eax, al
    0xc3, // ret
];

pub const ENTRY_ACCUMULATOR_STORE: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9c, 0xc0, // setl al
    0x41, 0x88, 0x00, // mov [r8], al
    0x0f, 0xb6, 0xc0, // movzx eax, al
    0xc3, // ret
];

pub const LIVE_ENTRY_ACCUMULATOR: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9c, 0xc0, // setl al
    0x0f, 0xb6, 0xc4, // movzx eax, ah
    0xc3, // ret
];

pub const ENTRY_ACCUMULATOR_BYPASS: &[u8] = &[
    0x85, 0xc9, // test ecx, ecx
    0x74, 0x02, // je return_byte
    0xb0, 0x01, // mov al, 1
    0x0f, 0xb6, 0xc0, // return_byte: movzx eax, al
    0xc3, // ret
];

/// An operand register is redefined between the compare and the setcc.
pub const CLOBBERED_LESS: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0xd1, // cmp ecx, edx
    0xb9, 5, 0, 0, 0, // mov ecx, 5
    0x0f, 0x9c, 0xc0, // setl al
    0x01, 0xc8, // add eax, ecx
    0xc3, // ret
];

/// A copy of an operand is partly rewritten between the compare and the
/// setcc. If the copy shares the operand's C variable, only a capture at the
/// compare still sees the compared value.
pub const PARTIAL_WRITE_IN_GAP: &[u8] = &[
    0x41, 0x89, 0xc8, // mov r8d, ecx
    0x39, 0xd1, // cmp ecx, edx
    0x41, 0xb0, 0x7f, // mov r8b, 7fh
    0x0f, 0x9c, 0xc1, // setl cl
    0x0f, 0xb6, 0xc1, // movzx eax, cl
    0x44, 0x01, 0xc0, // add eax, r8d
    0xc3, // ret
];

/// A high-byte destination whose untouched lanes stay live.
pub const HIGH_BYTE_GREATER: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9f, 0xc4, // setg ah
    0x01, 0xc8, // add eax, ecx
    0xc3, // ret
];

/// The sign of a test result.
pub const TEST_SIGN: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x85, 0xc9, // test ecx, ecx
    0x0f, 0x98, 0xc0, // sets al
    0xc3, // ret
];

/// A memory operand: the compare captures one boolean and reads memory once.
pub const MEMORY_OPERAND_BELOW: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0x11, // cmp [rcx], edx
    0x0f, 0x92, 0xc0, // setb al
    0xc3, // ret
];

/// A projected byte store as the destination.
pub const MEMORY_DESTINATION_LESS: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x41, 0x0f, 0x9c, 0x00, // setl byte ptr [r8]
    0xc3, // ret
];

/// Parity after an integer compare (a later slice).
pub const PARITY: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x9a, 0xc0, // setp al
    0xc3, // ret
];

/// Overflow of a subtraction has no typed predicate.
pub const OVERFLOW: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x90, 0xc0, // seto al
    0xc3, // ret
];

/// The sign of a subtraction has no typed predicate.
pub const SUBTRACTION_SIGN: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x98, 0xc0, // sets al
    0xc3, // ret
];

/// Flags written by an arithmetic update rather than a compare.
pub const UPDATE_EQUAL: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x29, 0xd1, // sub ecx, edx
    0x0f, 0x94, 0xc0, // sete al
    0xc3, // ret
];

/// The seta/setb three-way compare idiom.
pub const THREE_WAY: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x0f, 0x97, 0xc0, // seta al
    0x0f, 0x92, 0xc1, // setb cl
    0x28, 0xc8, // sub al, cl
    0x0f, 0xbe, 0xc0, // movsx eax, al
    0xc3, // ret
];

/// Floating-point flags (NaN cases are a later slice).
pub const FLOAT_ORDERED: &[u8] = &[
    0x31, 0xc0, // xor eax, eax
    0x0f, 0x2e, 0xc1, // ucomiss xmm0, xmm1
    0x0f, 0x9b, 0xc0, // setnp al
    0xc3, // ret
];

/// The flags reach the setcc through a join.
pub const FLAGS_THROUGH_JOIN: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x75, 6, // jne join
    0x41, 0xb8, 1, 0, 0, 0, // mov r8d, 1
    0x0f, 0x9c, 0xc0, // join: setl al
    0x0f, 0xb6, 0xc0, // movzx eax, al
    0xc3, // ret
];

/// `sbb r,r` materializes a carry mask; IR v1 does not lift it.
pub const SBB_MASK: &[u8] = &[
    0x39, 0xd1, // cmp ecx, edx
    0x19, 0xc0, // sbb eax, eax
    0xc3, // ret
];
