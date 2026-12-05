//! C preview declarations and the runtime fragments used for fixture replay.

/// The macro-free Win64 type and hook declarations used before emitted C.
pub const HEADER: &str = include_str!("../../runtime/aletheia_rt.h");

/// Volatile scalar memory hooks. The runtime translation unit supplies
/// `aletheia_rt_address(uint64_t)` before this fragment.
pub const MEMORY_HOOKS: &str = include_str!("../../runtime/memory_hooks.inc");

/// Wrappers that resolve addresses before native read-modify-write instructions.
pub const MEMORY_SHIFT_HOOKS: &str = include_str!("../../runtime/memory_shift.inc");

/// Native Win64 memory shifts, rotates, increments and decrements.
pub const MEMORY_SHIFT_X64: &str = include_str!("../../runtime/memory_shift.asm");

/// The MASM implementation of the Win64 division hooks.
pub const DIVIDE_ERROR_X64: &str = include_str!("../../runtime/divide_error.asm");

/// Wrappers that map addresses before issuing native vector accesses.
pub const VECTOR_MEMORY_HOOKS: &str = include_str!("../../runtime/vector_memory.inc");

/// Exact-width Win64 vector loads and stores used by the wrappers.
pub const VECTOR_MEMORY_X64: &str = include_str!("../../runtime/vector_memory.asm");

/// Wrappers that resolve MXCSR operands and F16C store destinations.
pub const VECTOR_FLOAT_HOOKS: &str = include_str!("../../runtime/vector_float.inc");

/// Win64 floating-point operations and MXCSR memory access instructions.
pub const VECTOR_FLOAT_X64: &str = include_str!("../../runtime/vector_float.asm");

/// Prepend the shared declarations to the emitted source.
pub fn unit(source: &str) -> String {
    format!("{HEADER}\n{source}\n")
}

/// Build an in-process fixture unit whose memory hooks receive real pointer
/// bits. Image resolution, imports and call forwarding belong to the caller.
pub fn direct_memory_unit(source: &str) -> String {
    let resolver =
        "static uint64_t aletheia_rt_address(uint64_t address)\n{\n    return address;\n}\n\n";
    format!("{HEADER}\n{resolver}{MEMORY_HOOKS}{source}\n")
}
