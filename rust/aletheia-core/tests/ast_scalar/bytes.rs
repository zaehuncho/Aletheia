//! Byte fixtures for scalar XMM moves in the C preview, shared by the unit
//! tests (`render/c/scalar/tests.rs`) and the compiler-backed checks
//! (`ast_scalar/msvc.rs`). Every admitted fixture returns 0 in `eax`, so the
//! function has an integer result and no typed scalar return. `rcx` is the
//! destination pointer, and `rdx` and `r8` are the source pointers.

/// `movss xmm0,[rdx]; movss [rcx],xmm0`
pub const LEGACY_COPY_32: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// `movsd xmm0,[rdx]; movsd [rcx],xmm0`
pub const LEGACY_COPY_64: &[u8] = &[
    0xf2, 0x0f, 0x10, 0x02, // movsd xmm0, qword ptr [rdx]
    0xf2, 0x0f, 0x11, 0x01, // movsd qword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// A legacy register move keeps the destination's upper lanes, which
/// nothing reads: `movss xmm1,[rdx+1]; movss xmm0,xmm1; movss [rcx+3],xmm0`.
pub const LEGACY_REGISTER_32: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x4a, 0x01, // movss xmm1, dword ptr [rdx+1]
    0xf3, 0x0f, 0x10, 0xc1, // movss xmm0, xmm1
    0xf3, 0x0f, 0x11, 0x41, 0x03, // movss dword ptr [rcx+3], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// `movsd xmm2,[rdx+5]; movsd xmm0,xmm2; movsd [rcx+1],xmm0`
pub const LEGACY_REGISTER_64: &[u8] = &[
    0xf2, 0x0f, 0x10, 0x52, 0x05, // movsd xmm2, qword ptr [rdx+5]
    0xf2, 0x0f, 0x10, 0xc2, // movsd xmm0, xmm2
    0xf2, 0x0f, 0x11, 0x41, 0x01, // movsd qword ptr [rcx+1], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Two loads before two stores, so an alias of `rcx` and `rdx` shows the
/// order: `movss xmm0,[rdx]; movss xmm2,[rcx]; movss [rcx],xmm0; movss [rdx],xmm2`.
pub const LEGACY_SWAP_32: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xf3, 0x0f, 0x10, 0x11, // movss xmm2, dword ptr [rcx]
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0xf3, 0x0f, 0x11, 0x12, // movss dword ptr [rdx], xmm2
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// `vmovss xmm1,[rdx]; vmovss [rcx],xmm1`
pub const VEX_COPY_32: &[u8] = &[
    0xc5, 0xfa, 0x10, 0x0a, // vmovss xmm1, dword ptr [rdx]
    0xc5, 0xfa, 0x11, 0x09, // vmovss dword ptr [rcx], xmm1
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// `vmovsd xmm1,[rdx+3]; vmovsd [rcx+7],xmm1`
pub const VEX_COPY_64: &[u8] = &[
    0xc5, 0xfb, 0x10, 0x4a, 0x03, // vmovsd xmm1, qword ptr [rdx+3]
    0xc5, 0xfb, 0x11, 0x49, 0x07, // vmovsd qword ptr [rcx+7], xmm1
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// A VEX merge whose merge operand is an entry register: its upper bits move
/// into the destination unread. `vzeroupper` clears bits nothing reads.
/// `vmovss xmm1,[rdx]; vmovss xmm2,xmm0,xmm1; vmovss [rcx],xmm2; vzeroupper`
pub const VEX_MERGE_32: &[u8] = &[
    0xc5, 0xfa, 0x10, 0x0a, // vmovss xmm1, dword ptr [rdx]
    0xc5, 0xfa, 0x10, 0xd1, // vmovss xmm2, xmm0, xmm1
    0xc5, 0xfa, 0x11, 0x11, // vmovss dword ptr [rcx], xmm2
    0xc5, 0xf8, 0x77, // vzeroupper
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// `vmovsd xmm1,[rdx+2]; vmovsd xmm3,xmm4,xmm1; vmovsd [rcx+6],xmm3`
pub const VEX_MERGE_64: &[u8] = &[
    0xc5, 0xfb, 0x10, 0x4a, 0x02, // vmovsd xmm1, qword ptr [rdx+2]
    0xc5, 0xdb, 0x10, 0xd9, // vmovsd xmm3, xmm4, xmm1
    0xc5, 0xfb, 0x11, 0x59, 0x06, // vmovsd qword ptr [rcx+6], xmm3
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Legacy and VEX forms on one value: `movss xmm0,[rdx]`, `vmovss
/// xmm1,xmm5,xmm0`, `movss xmm3,xmm1`, `vmovss [rcx+2],xmm3`, then a second
/// store of the first load, `movss [rcx+9],xmm0`.
pub const MIXED_FORMS_32: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xc5, 0xd2, 0x10, 0xc8, // vmovss xmm1, xmm5, xmm0
    0xf3, 0x0f, 0x10, 0xd9, // movss xmm3, xmm1
    0xc5, 0xfa, 0x11, 0x59, 0x02, // vmovss dword ptr [rcx+2], xmm3
    0xf3, 0x0f, 0x11, 0x41, 0x09, // movss dword ptr [rcx+9], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Upper lane observed after a scalar write: a 64-bit store reads the zero
/// bits above a 32-bit load. `movss xmm0,[rdx]; movsd [rcx],xmm0`
pub const UPPER_AFTER_LOAD: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xf2, 0x0f, 0x11, 0x01, // movsd qword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// A legacy scalar load clears the rest of XMM but leaves the upper YMM
/// lanes unchanged and unknown to the C projection.
pub const UNKNOWN_YMM_BY_VECTOR_STORE: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xc5, 0xfe, 0x7f, 0x01, // vmovdqu ymmword ptr [rcx], ymm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Mixed widths on one lane: a 64-bit load read at 32 bits.
/// `movsd xmm0,[rdx]; movss [rcx],xmm0`
pub const MIXED_WIDTH_NARROW: &[u8] = &[
    0xf2, 0x0f, 0x10, 0x02, // movsd xmm0, qword ptr [rdx]
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Mixed widths on one lane: a legacy 32-bit register move into a 64-bit
/// value, then a 64-bit store of both parts. The store's high dword is the
/// lane that the register move keeps.
/// `movsd xmm0,[rdx]; movss xmm1,[r8]; movss xmm0,xmm1; movsd [rcx],xmm0`
pub const MIXED_WIDTH_KEPT_UPPER: &[u8] = &[
    0xf2, 0x0f, 0x10, 0x02, // movsd xmm0, qword ptr [rdx]
    0xf3, 0x41, 0x0f, 0x10, 0x08, // movss xmm1, dword ptr [r8]
    0xf3, 0x0f, 0x10, 0xc1, // movss xmm0, xmm1
    0xf2, 0x0f, 0x11, 0x01, // movsd qword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// An undefined source lane: the entry value of xmm1, a typed scalar
/// argument (out of scope). `movss [rcx],xmm1`
pub const UNDEFINED_SOURCE: &[u8] = &[
    0xf3, 0x0f, 0x11, 0x09, // movss dword ptr [rcx], xmm1
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// XMM4 has no reaching definition and is outside the integer ABI signature.
pub const UNBOUND_LANE: &[u8] = &[
    0xf3, 0x0f, 0x11, 0x21, // movss dword ptr [rcx], xmm4
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// A nonvolatile write: `movss xmm6,[rdx]; movss [rcx],xmm6`
pub const NONVOLATILE_WRITE: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x32, // movss xmm6, dword ptr [rdx]
    0xf3, 0x0f, 0x11, 0x31, // movss dword ptr [rcx], xmm6
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// A call between the load and the store.
pub const CALL_BETWEEN: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0x49, 0x89, 0xca, // mov r10, rcx (observe the first ABI argument)
    0xe8, 0x07, 0, 0, 0, // call leaf
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
    0xc3, // leaf: ret
];

/// A branch that skips the store.
pub const BRANCH_AROUND: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0x45, 0x85, 0xc0, // test r8d, r8d
    0x74, 0x04, // je done
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0x31, 0xc0, // done: xor eax, eax
    0xc3, // ret
];

/// A stack escape: a spill to the caller's home area and back.
pub const STACK_SPILL: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xf3, 0x0f, 0x11, 0x44, 0x24, 0x08, // movss dword ptr [rsp+8], xmm0
    0xf3, 0x0f, 0x10, 0x4c, 0x24, 0x08, // movss xmm1, dword ptr [rsp+8]
    0xf3, 0x0f, 0x11, 0x09, // movss dword ptr [rcx], xmm1
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
];

/// Out of scope: a typed scalar return (no integer result), which the
/// existing signature check refuses. `movss xmm0,[rdx]; movss [rcx],xmm0`
pub const SCALAR_RETURN: &[u8] = &[
    0xf3, 0x0f, 0x10, 0x02, // movss xmm0, dword ptr [rdx]
    0xf3, 0x0f, 0x11, 0x01, // movss dword ptr [rcx], xmm0
    0xc3, // ret
];
