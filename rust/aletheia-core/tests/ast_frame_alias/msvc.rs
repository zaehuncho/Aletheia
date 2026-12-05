//! Frame-address flow through a real local callee (frame track piece 1).

use super::ast_lifts::{assert_c_refuses, export_rva};
use super::*;
use aletheia_core::decompile::CRefusal;

/// Codex #735: `publish_home` stores the address of its home area, which is
/// the caller's outgoing home slot, in a caller-owned word. A pointer the
/// caller then loads from that word may address its own frame.
#[test]
#[ignore = "requires the MSVC x64 assembler and linker"]
fn win64_a_callee_published_home_address_leaves_the_frame_partial() {
    let scratch = new_scratch();
    let dll = build_masm_fixture(
        "frame_publish",
        &["publish_home", "published_reload", "published_scalar"],
        &scratch,
    );
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let frame = |name| {
        snapshot
            .analyze_ir(export_rva(&snapshot, name), 64)
            .unwrap()
            .frame
    };
    assert!(frame("published_reload").partial);
    assert_c_refuses(&snapshot, "published_reload", CRefusal::PartialFrame);
    let scalar = frame("published_scalar");
    assert!(!scalar.partial, "{:?}", scalar.warnings);
}

/// Codex #804: the second frame pass treats a call to a proved read-only
/// direct local callee as publishing nothing; an unproved callee, or the
/// result of a closed identity callee given a frame address, stays strict.
#[test]
#[ignore = "requires the MSVC x64 assembler and linker"]
fn win64_the_second_frame_pass_uses_only_proved_read_only_callees() {
    let scratch = new_scratch();
    let exports = [
        "state_check",
        "rsp_derived",
        "identity",
        "proved_reload",
        "strict_reload",
        "identity_frame",
    ];
    let dll = build_masm_fixture("frame_second_pass", &exports, &scratch);
    let snapshot = AnalysisSnapshot::from_bytes(fs::read(&dll).unwrap());
    let frame = |name| {
        snapshot
            .analyze_ir(export_rva(&snapshot, name), 64)
            .unwrap()
            .frame
    };
    let proved = frame("proved_reload");
    assert!(!proved.partial, "{:?}", proved.warnings);
    let [site] = proved.call_sites.as_slice() else {
        panic!("{:?}", proved.call_sites);
    };
    assert!(site.closed_integer_leaf);
    assert!(
        proved
            .warnings
            .iter()
            .any(|warning| warning.contains("proved read-only local callees")),
        "{:?}",
        proved.warnings
    );
    assert!(frame("strict_reload").partial);
    assert_c_refuses(&snapshot, "strict_reload", CRefusal::PartialFrame);
    assert!(frame("identity_frame").partial);
    assert_c_refuses(&snapshot, "identity_frame", CRefusal::PartialFrame);
}
