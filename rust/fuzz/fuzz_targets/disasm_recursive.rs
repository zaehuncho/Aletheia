//! Fuzz target `disasm_recursive`:
//! `aletheia_core::disasm::disassemble_recursive_bounded` through the shared
//! entry in `rust/test-support/fuzz_entries.rs`, which the stable replay in
//! `aletheia-core/tests/regressions.rs` also calls.
#![no_main]

#[path = "../../test-support/fuzz_entries.rs"]
mod fuzz_entries;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    // A clean rejection is a normal outcome; only a panic is a finding.
    let _ = fuzz_entries::disasm_recursive(data);
});
