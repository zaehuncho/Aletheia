//! Byte arrays shared by the C display and compiler-backed tests.

pub const BITWISE_CHAIN: &[u8] = &[
    0x41, 0xba, 0x78, 0x56, 0x34, 0x12, // mov r10d, 12345678h
    0x45, 0x89, 0xd3, // mov r11d, r10d
    0x41, 0x81, 0xe3, 0xff, 0, 0, 0, // and r11d, 0ffh
    0x41, 0x81, 0xf3, 0xa5, 0, 0, 0, // xor r11d, 0a5h
    0x89, 0xc8, // mov eax, ecx
    0x44, 0x01, 0xd8, // add eax, r11d
    0xc3, // ret
];

pub const DIFFERENT_JOIN_INPUTS: &[u8] = &[
    0x85, 0xc9, // test ecx, ecx
    0x74, 7, // je other
    0xb8, 7, 0, 0, 0, // mov eax, 7
    0xeb, 5, // jmp return
    0xb8, 9, 0, 0, 0,    // other: mov eax, 9
    0xc3, // return: ret
];
