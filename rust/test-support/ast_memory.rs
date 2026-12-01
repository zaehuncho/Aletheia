//! Byte arrays shared by the C memory display and compiler-backed tests.

pub const SCALED_READ_WRITE: &[u8] = &[
    0x4c, 0x8d, 0x44, 0x91, 1, // lea r8, [rcx + rdx*4 + 1]
    0x41, 0x8b, 0, // mov eax, [r8]
    0x41, 0x01, 0, // add [r8], eax
    0x41, 0x89, 0x40, 4, // mov [r8+4], eax
    0x41, 0x8b, 0,    // mov eax, [r8]
    0xc3, // ret
];

pub const DISCARDED_READ: &[u8] = &[
    0x44, 0x8b, 0x11, // mov r10d, [rcx]
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

pub const COMPARE_THEN_WRITE: &[u8] = &[
    0x39, 0x11, // cmp [rcx], edx
    0xc7, 0x01, 3, 0, 0, 0, // mov dword ptr [rcx], 3
    0xba, 9, 0, 0, 0, // mov edx, 9
    0x74, 6, // je equal
    0xb8, 1, 0, 0, 0, 0xc3, // mov eax,1; ret
    0xb8, 2, 0, 0, 0, 0xc3, // equal: mov eax,2; ret
];

pub const LAZY_MEMORY_PREDICATE: &[u8] = &[
    0x85, 0xc9, 0x74, 11, // test ecx, ecx; je reject
    0x83, 0x3a, 7, 0x75, 6, // cmp [rdx], 7; jne reject
    0xb8, 42, 0, 0, 0, 0xc3, // mov eax,42; ret
    0xb8, 5, 0, 0, 0, 0xc3, // reject: mov eax,5; ret
];
