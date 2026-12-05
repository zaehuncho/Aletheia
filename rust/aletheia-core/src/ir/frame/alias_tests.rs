//! Frame-address flow through frame slots, push and pop, vector registers,
//! partial-width copies, arithmetic, memory outside the frame and calls.
//!
//! Each negative either records the hidden access at its exact slot or leaves
//! the frame partial. Each positive keeps the evidence precise.

use super::*;
use std::collections::BTreeSet;

const ENTRY: u64 = 0x1400_01000;
/// lea rax, [rsp+8]
const LEA_RAX_8: [u8; 5] = [0x48, 0x8d, 0x44, 0x24, 0x08];
/// mov [rsp+16], rax
const SPILL_RAX_16: [u8; 5] = [0x48, 0x89, 0x44, 0x24, 0x10];
/// mov rcx, [rsp+16]
const RELOAD_RCX_16: [u8; 5] = [0x48, 0x8b, 0x4c, 0x24, 0x10];
/// mov dword ptr [rcx], 1
const STORE_RCX: [u8; 6] = [0xc7, 0x01, 1, 0, 0, 0];
/// mov dword ptr [rax], 1
const STORE_RAX: [u8; 6] = [0xc7, 0x00, 1, 0, 0, 0];
/// mov eax, [rsp+8]
const READ_8: [u8; 4] = [0x8b, 0x44, 0x24, 0x08];
/// call the next instruction
const CALL: [u8; 5] = [0xe8, 0, 0, 0, 0];
/// sub rsp, 0x28
const SUB_28: [u8; 4] = [0x48, 0x83, 0xec, 0x28];
/// add rsp, 0x28
const ADD_28: [u8; 4] = [0x48, 0x83, 0xc4, 0x28];
/// lea rcx, [rsp+0x30] after `sub rsp, 0x28`: entry RSP + 8
const LEA_RCX_30: [u8; 5] = [0x48, 0x8d, 0x4c, 0x24, 0x30];
/// mov ecx, 1
const MOV_ECX_1: [u8; 5] = [0xb9, 1, 0, 0, 0];
/// mov rcx, [rdi]
const LOAD_RCX_RDI: [u8; 3] = [0x48, 0x8b, 0x0f];
/// mov rax, [rdi]
const LOAD_RAX_RDI: [u8; 3] = [0x48, 0x8b, 0x07];
const NOP5: [u8; 5] = [0x90; 5];

fn lift(code: &[u8]) -> Function {
    let decoded = crate::disasm::disassemble_linear(code, ENTRY, 64);
    let function = lift_function(None, ENTRY, &decoded, Vec::new(), Cancellation::NEVER).unwrap();
    assert!(
        function
            .instructions
            .iter()
            .all(|instruction| !matches!(instruction.operation, Operation::Unknown { .. })),
        "{:#?}",
        function.instructions
    );
    function
}

fn frame(code: &[u8]) -> Analysis {
    recover(&lift(code), Ok(None), Cancellation::NEVER)
        .unwrap()
        .0
}

/// The state before the instruction `offset` bytes after the entry.
fn state_at(code: &[u8], offset: u64) -> State {
    state_with(code, offset, None)
}

/// [`state_at`] with the calls at the `proved` entry offsets treated as
/// proved read-only local calls (the second pass).
fn state_with(code: &[u8], offset: u64, proved: Option<&[u64]>) -> State {
    let function = lift(code);
    let proved: Option<BTreeSet<u64>> =
        proved.map(|offsets| offsets.iter().map(|offset| ENTRY + offset).collect());
    let proved = proved.map(|calls| {
        move |instruction: &Instruction| {
            (matches!(
                instruction.operation,
                Operation::Call {
                    target: Target::Direct { .. },
                    ..
                }
            ) && calls.contains(&instruction.source.va))
            .then_some(ProvedCall::ASSUMED)
        }
    });
    let flow = follow(
        &function,
        State::entry(),
        |_| None,
        None,
        None,
        proved
            .as_ref()
            .map(|proved| proved as &dyn Fn(&Instruction) -> Option<ProvedCall>),
        Cancellation::NEVER,
    )
    .unwrap();
    let index = function
        .instructions
        .iter()
        .position(|instruction| instruction.source.va == ENTRY + offset)
        .unwrap_or_else(|| panic!("no instruction at +{offset:#x}"));
    flow.before[index].unwrap_or_else(|| panic!("+{offset:#x} is unreached"))
}

/// The entry offsets and kinds of every access to one scalar slot.
fn slot(frame: &Analysis, offset: i64, width: Width) -> Vec<(u64, AccessKind)> {
    frame
        .stack_slots
        .iter()
        .find(|slot| slot.entry_offset == offset && slot.width == Some(width))
        .map(|slot| {
            slot.accesses
                .iter()
                .map(|access| (access.source.va - ENTRY, access.kind))
                .collect()
        })
        .unwrap_or_default()
}

#[track_caller]
fn assert_partial(code: &[u8]) {
    let frame = frame(code);
    assert!(frame.partial, "{code:02x?}\n{:?}", frame.stack_slots);
}

#[track_caller]
fn assert_complete(code: &[u8]) -> Analysis {
    let frame = frame(code);
    assert!(!frame.partial, "{code:02x?}\n{:?}", frame.warnings);
    frame
}

#[test]
fn a_reloaded_spilled_frame_address_records_its_store_at_the_slot() {
    // P1 / N1 / H1: lea rax, [rsp+8]; mov [rsp+16], rax; mov rcx, [rsp+16];
    // mov dword [rcx], 1; mov eax, [rsp+8]; ret
    let code = [
        &LEA_RAX_8[..],
        &SPILL_RAX_16,
        &RELOAD_RCX_16,
        &STORE_RCX,
        &READ_8,
        &[0xc3],
    ]
    .concat();
    let frame = assert_complete(&code);
    assert_eq!(
        slot(&frame, 8, Width::W32),
        [(15, AccessKind::Write), (21, AccessKind::Read)]
    );
    assert_eq!(
        state_at(&code, 15).stack_alias[Gpr::Rcx as usize],
        StackAlias::Exact(8)
    );
}

#[test]
fn a_popped_frame_address_records_its_store_at_the_slot() {
    // P2 / N3 / H2: lea rax, [rsp+8]; push rax; pop rcx; mov dword [rcx], 1;
    // mov eax, [rsp+8]; ret
    let code = [&LEA_RAX_8[..], &[0x50, 0x59], &STORE_RCX, &READ_8, &[0xc3]].concat();
    let frame = assert_complete(&code);
    assert_eq!(
        slot(&frame, 8, Width::W32),
        [(7, AccessKind::Write), (13, AccessKind::Read)]
    );
    assert_eq!(
        state_at(&code, 7).stack_alias[Gpr::Rcx as usize],
        StackAlias::Exact(8)
    );
}

#[test]
fn joins_without_frame_inputs_stay_unrelated() {
    // P3: cmp edx, 1; cmovb rcx, r8; mov eax, [rcx]; ret
    assert_complete(&[0x83, 0xfa, 1, 0x49, 0x0f, 0x42, 0xc8, 0x8b, 0x01, 0xc3]);
    // P4: movq rax, xmm0 from an incoming XMM value; mov eax, [rax]; ret
    assert_complete(&[0x66, 0x48, 0x0f, 0x7e, 0xc0, 0x8b, 0x00, 0xc3]);
    // P5: mov eax, ecx; xor edx, edx; div r8d; mov eax, [r9+rax*4]; ret
    let quotient = [
        0x8b, 0xc1, 0x33, 0xd2, 0x41, 0xf7, 0xf0, 0x41, 0x8b, 0x04, 0x81, 0xc3,
    ];
    assert_complete(&quotient);
    // The same quotient from a frame-derived divisor may address the frame:
    // lea r8, [rsp+8]; mov eax, ecx; xor edx, edx; div r8d; ...
    assert_partial(&[&[0x4c, 0x8d, 0x44, 0x24, 0x08][..], &quotient].concat());
    // A cmov from a frame slot that holds a frame address joins it (N2):
    // lea rax, [rsp+8]; mov [rsp+16], rax; cmp edx, 1;
    // cmovb rcx, [rsp+16]; mov dword [rcx], 1; ret
    assert_partial(
        &[
            &LEA_RAX_8[..],
            &SPILL_RAX_16,
            &[0x83, 0xfa, 1, 0x48, 0x0f, 0x42, 0x4c, 0x24, 0x10],
            &STORE_RCX,
            &[0xc3],
        ]
        .concat(),
    );
}

#[test]
fn a_frame_address_in_a_nonvolatile_register_survives_a_call_but_escapes() {
    // P6: push rbx; sub rsp, 0x30; lea rbx, [rsp+0x20]; call next;
    // mov dword [rbx], 1; add rsp, 0x30; pop rbx; ret
    let code = [
        &[0x53, 0x48, 0x83, 0xec, 0x30, 0x48, 0x8d, 0x5c, 0x24, 0x20][..],
        &CALL,
        &[0xc7, 0x03, 1, 0, 0, 0, 0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3],
    ]
    .concat();
    let frame = assert_complete(&code);
    assert_eq!(slot(&frame, -24, Width::W32), [(15, AccessKind::Write)]);
    let after = state_at(&code, 15);
    assert_eq!(after.stack_alias[Gpr::Rbx as usize], StackAlias::Exact(-24));
    // The strict call rule: an unproved callee may read rbx.
    assert!(!after.escaped.is_empty());
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Possible);
    // So a pointer loaded from memory after the call may address the frame:
    // ...; call next; mov rax, [rdi]; mov dword [rax], 1; ...
    assert_partial(
        &[
            &code[..15],
            &LOAD_RAX_RDI,
            &STORE_RAX,
            &[0x48, 0x83, 0xc4, 0x30, 0x5b, 0xc3],
        ]
        .concat(),
    );
}

#[test]
fn two_spilled_frame_addresses_reload_exactly_without_a_call() {
    // P7: sub rsp, 0x38; lea rax, [rsp+0x20]; mov [rsp], rax;
    // lea rax, [rsp+0x28]; mov [rsp+8], rax; mov rcx, [rsp]; mov rdx, [rsp+8];
    // mov dword [rcx], 1; mov dword [rdx], 2; add rsp, 0x38; ret
    let code = [
        0x48, 0x83, 0xec, 0x38, 0x48, 0x8d, 0x44, 0x24, 0x20, 0x48, 0x89, 0x04, 0x24, 0x48, 0x8d,
        0x44, 0x24, 0x28, 0x48, 0x89, 0x44, 0x24, 0x08, 0x48, 0x8b, 0x0c, 0x24, 0x48, 0x8b, 0x54,
        0x24, 0x08, 0xc7, 0x01, 1, 0, 0, 0, 0xc7, 0x02, 2, 0, 0, 0, 0x48, 0x83, 0xc4, 0x38, 0xc3,
    ];
    let frame = assert_complete(&code);
    assert_eq!(slot(&frame, -24, Width::W32), [(32, AccessKind::Write)]);
    assert_eq!(slot(&frame, -16, Width::W32), [(38, AccessKind::Write)]);
    let state = state_at(&code, 32);
    assert!(state.escaped.is_empty());
    assert_eq!(state.stack_alias[Gpr::Rcx as usize], StackAlias::Exact(-24));
    assert_eq!(state.stack_alias[Gpr::Rdx as usize], StackAlias::Exact(-16));
}

#[test]
fn vector_round_trips_keep_a_possible_frame_address() {
    let tail = [&STORE_RCX[..], &[0xc3]].concat();
    for transfer in [
        // N4: movq xmm0, rax; movq rcx, xmm0
        &[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc1][..],
        // N5 / H3: movq xmm0, rax; movd ecx, xmm0
        &[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x0f, 0x7e, 0xc1],
        // movq xmm0, rax; movq [rsp+16], xmm0; mov rcx, [rsp+16]
        &[
            0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x0f, 0xd6, 0x44, 0x24, 0x10, 0x48, 0x8b, 0x4c,
            0x24, 0x10,
        ],
        // mov [rsp+16], rax; movq xmm1, [rsp+16]; movq rcx, xmm1
        &[
            0x48, 0x89, 0x44, 0x24, 0x10, 0xf3, 0x0f, 0x7e, 0x4c, 0x24, 0x10, 0x66, 0x48, 0x0f,
            0x7e, 0xc9,
        ],
    ] {
        assert_partial(&[&LEA_RAX_8[..], transfer, &tail].concat());
    }
}

#[test]
fn partial_width_copies_never_launder_a_frame_address() {
    // N6 / H4. Each copy runs after lea rax, [rsp+8] and before
    // mov dword [rcx], 1; ret.
    for copy in [
        // mov ecx, eax
        &[0x8b, 0xc8][..],
        // movsxd rcx, eax
        &[0x48, 0x63, 0xc8],
        // movzx ecx, ax
        &[0x0f, 0xb7, 0xc8],
        // mov [rsp+16], eax; mov rcx, [rsp+16]
        &[0x89, 0x44, 0x24, 0x10, 0x48, 0x8b, 0x4c, 0x24, 0x10],
        // mov [rsp+16], rax; mov ecx, [rsp+16]
        &[0x48, 0x89, 0x44, 0x24, 0x10, 0x8b, 0x4c, 0x24, 0x10],
        // mov [rsp+16], rax; mov word [rsp+16], ax; mov rcx, [rsp+16]
        &[
            0x48, 0x89, 0x44, 0x24, 0x10, 0x66, 0x89, 0x44, 0x24, 0x10, 0x48, 0x8b, 0x4c, 0x24,
            0x10,
        ],
        // mov [rsp+16], rax; mov word [rsp+16], 0; mov rcx, [rsp+16]
        &[
            0x48, 0x89, 0x44, 0x24, 0x10, 0x66, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0x48, 0x8b, 0x4c,
            0x24, 0x10,
        ],
    ] {
        assert_partial(&[&LEA_RAX_8[..], copy, &STORE_RCX, &[0xc3]].concat());
    }
    // A full-width store of a non-frame value clears the slot:
    // mov [rsp+16], rax; mov qword [rsp+16], 0; mov rcx, [rsp+16]
    assert_complete(
        &[
            &LEA_RAX_8[..],
            &SPILL_RAX_16,
            &[0x48, 0xc7, 0x44, 0x24, 0x10, 0, 0, 0, 0],
            &RELOAD_RCX_16,
            &STORE_RCX,
            &[0xc3],
        ]
        .concat(),
    );
}

#[test]
fn arithmetic_with_a_frame_operand_keeps_a_possible_frame_address() {
    // N7 / H5: lea rcx, [rsp+8]; xor eax, eax; add rax, rcx;
    // mov dword [rax], 1; ret
    assert_partial(
        &[
            &[0x48, 0x8d, 0x4c, 0x24, 0x08, 0x33, 0xc0, 0x48, 0x03, 0xc1][..],
            &STORE_RAX,
            &[0xc3],
        ]
        .concat(),
    );
    // lea rcx, [rsp+8]; mov [rsp+16], rcx; xor eax, eax; add rax, [rsp+16];
    // mov dword [rax], 1; ret
    assert_partial(
        &[
            &[
                0x48, 0x8d, 0x4c, 0x24, 0x08, 0x48, 0x89, 0x4c, 0x24, 0x10, 0x33, 0xc0, 0x48, 0x03,
                0x44, 0x24, 0x10,
            ][..],
            &STORE_RAX,
            &[0xc3],
        ]
        .concat(),
    );
    // N16: lea rax, [rsp+8]; mov [rsp+16], rax; add qword [rsp+16], 4;
    // mov rcx, [rsp+16]; mov dword [rcx], 1; ret
    assert_partial(
        &[
            &LEA_RAX_8[..],
            &SPILL_RAX_16,
            &[0x48, 0x83, 0x44, 0x24, 0x10, 0x04],
            &RELOAD_RCX_16,
            &STORE_RCX,
            &[0xc3],
        ]
        .concat(),
    );
}

#[test]
fn a_call_weakens_spilled_frame_addresses() {
    // N8: sub rsp, 0x38; lea rcx, [rsp+0x20]; mov [rsp+0x10], rcx; call next;
    // mov rax, [rsp+0x10]; mov byte [rax], 1; mov eax, [rsp+0x20];
    // add rsp, 0x38; ret
    let code = [
        &[
            0x48, 0x83, 0xec, 0x38, 0x48, 0x8d, 0x4c, 0x24, 0x20, 0x48, 0x89, 0x4c, 0x24, 0x10,
        ][..],
        &CALL,
        &[
            0x48, 0x8b, 0x44, 0x24, 0x10, 0xc6, 0x00, 0x01, 0x8b, 0x44, 0x24, 0x20, 0x48, 0x83,
            0xc4, 0x38, 0xc3,
        ],
    ]
    .concat();
    assert_partial(&code);
    assert_eq!(
        state_at(&code, 24).stack_alias[Gpr::Rax as usize],
        StackAlias::Possible
    );
}

#[test]
fn a_frame_address_passed_to_a_call_escapes() {
    // N9: sub rsp, 0x28; lea rcx, [rsp+0x30]; call [rip+0]; mov rax, [rsp+0x30];
    // add rsp, 0x28; ret
    let import = [
        &SUB_28[..],
        &LEA_RCX_30,
        &[0xff, 0x15, 0, 0, 0, 0],
        &[0x48, 0x8b, 0x44, 0x24, 0x30],
        &ADD_28,
        &[0xc3],
    ]
    .concat();
    assert_complete(&import);
    let after = state_at(&import, 20);
    assert!(!after.escaped.is_empty());
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Possible);
    // N10: a pointer loaded outside the frame after the escape may address it:
    // sub rsp, 0x28; lea rcx, [rsp+0x30]; call next; mov rax, [rdi];
    // mov dword [rax], 1; add rsp, 0x28; ret
    let local = |argument: &[u8]| {
        [
            &SUB_28[..],
            argument,
            &CALL,
            &LOAD_RAX_RDI,
            &STORE_RAX,
            &ADD_28,
            &[0xc3],
        ]
        .concat()
    };
    assert_partial(&local(&LEA_RCX_30));
    // Without an escape the pointer may still be one the unproved callee
    // published (Codex #735), but it is `Callee`, not `Possible`.
    assert_partial(&local(&MOV_ECX_1));
    assert_eq!(
        state_at(&local(&MOV_ECX_1), 17).stack_alias[Gpr::Rax as usize],
        StackAlias::Callee
    );
    // H7: the callee's result may be the escaped address:
    // sub rsp, 0x28; lea rcx, [rsp+0x30]; call next; mov dword [rax], 1; ...
    // Without an escape it may still be an address the unproved callee
    // derived from its own stack pointer (A3 is not admitted).
    let result =
        |argument: &[u8]| [&SUB_28[..], argument, &CALL, &STORE_RAX, &ADD_28, &[0xc3]].concat();
    assert_partial(&result(&LEA_RCX_30));
    assert_partial(&result(&MOV_ECX_1));
    let after = state_at(&result(&MOV_ECX_1), 14);
    assert!(after.escaped.is_empty());
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
}

/// sub rsp, 0x28; call [rip+0]; <use>; add rsp, 0x28; ret
fn import_call(using: &[u8]) -> Vec<u8> {
    [
        &SUB_28[..],
        &[0xff, 0x15, 0, 0, 0, 0],
        using,
        &ADD_28,
        &[0xc3],
    ]
    .concat()
}

#[test]
fn unproved_call_results_and_callee_bytes_may_address_the_frame() {
    // mov dword [rax], 1
    assert_partial(&import_call(&STORE_RAX));
    // mov rcx, rdi; cmp ebx, 1; cmovb rcx, rax; mov dword [rcx], 1
    let selected = [
        &[0x48, 0x8b, 0xcf, 0x83, 0xfb, 1, 0x48, 0x0f, 0x42, 0xc8][..],
        &STORE_RCX,
    ]
    .concat();
    assert_partial(&import_call(&selected));
    // mov rcx, rax; mov eax, ebx; xor edx, edx; div ecx; mov ecx, [rdi+rax*4]
    assert_partial(&import_call(&[
        0x48, 0x8b, 0xc8, 0x8b, 0xc3, 0x33, 0xd2, 0xf7, 0xf1, 0x8b, 0x0c, 0x87,
    ]));
    // The callee may leave such an address in its home area:
    // mov rcx, [rsp]; mov dword [rcx], 1
    let reload = [&[0x48, 0x8b, 0x0c, 0x24][..], &STORE_RCX].concat();
    assert_partial(&import_call(&reload));
    // A home slot rewritten after the call holds what was written:
    // mov [rsp], rdi; mov rcx, [rsp]; mov dword [rcx], 1
    assert_complete(&import_call(
        &[&[0x48, 0x89, 0x3c, 0x24][..], &reload].concat(),
    ));
    // A stack argument stored for the call may be rewritten by the callee:
    // sub rsp, 0x38; mov [rsp+0x20], rdi; call [rip+0]; mov rcx, [rsp+0x20];
    // mov dword [rcx], 1; add rsp, 0x38; ret
    let argument = [
        &[0x48, 0x83, 0xec, 0x38, 0x48, 0x89, 0x7c, 0x24, 0x20][..],
        &[0xff, 0x15, 0, 0, 0, 0],
        &[0x48, 0x8b, 0x4c, 0x24, 0x20],
        &STORE_RCX,
        &[0x48, 0x83, 0xc4, 0x38, 0xc3],
    ]
    .concat();
    assert_partial(&argument);
    assert!(
        state_at(&argument, 15).escaped.is_empty(),
        "callee bytes are not an escape"
    );
    // No callee arity is known, so a slot far above the home area stored
    // before the call may be a stack argument too (re-review L2):
    // sub rsp, 0xc8; mov [rsp+0xb0], rdi; call [rip+0]; mov rcx, [rsp+0xb0];
    // mov dword [rcx], 1; add rsp, 0xc8; ret
    let far = |before: &[u8], after: &[u8]| {
        [
            &[0x48, 0x81, 0xec, 0xc8, 0, 0, 0][..],
            before,
            &[0xff, 0x15, 0, 0, 0, 0],
            after,
            &[0x48, 0x8b, 0x8c, 0x24, 0xb0, 0, 0, 0],
            &STORE_RCX,
            &[0x48, 0x81, 0xc4, 0xc8, 0, 0, 0, 0xc3],
        ]
        .concat()
    };
    let spill = [0x48, 0x89, 0xbc, 0x24, 0xb0, 0, 0, 0];
    assert_partial(&far(&spill, &[]));
    // Stored after the call, it holds what was stored.
    assert_complete(&far(&[], &spill));
}

#[test]
fn values_set_or_selected_from_frame_derived_flags_stay_possible() {
    // M1: a bit of the frame address rebuilt through SETcc:
    // lea rax, [rsp+8]; xor ecx, ecx; mov r9, <source>; shr r9, 3;
    // test r9b, 1; setnz dl; movzx edx, dl; shl rdx, 3; or rcx, rdx;
    // mov dword [rcx], 1; ret
    let rebuild = |source: u8| {
        [
            &LEA_RAX_8[..],
            &[
                0x33, 0xc9, 0x4c, 0x8b, source, 0x49, 0xc1, 0xe9, 3, 0x41, 0xf6, 0xc1, 1,
            ],
            &[
                0x0f, 0x95, 0xc2, 0x0f, 0xb6, 0xd2, 0x48, 0xc1, 0xe2, 3, 0x48, 0x0b, 0xca,
            ],
            &STORE_RCX,
            &[0xc3],
        ]
        .concat()
    };
    // mov r9, rax
    assert_partial(&rebuild(0xc8));
    // mov r9, rdi: the flags carry no frame bits.
    assert_complete(&rebuild(0xcf));
    // A selection between two unrelated values on frame-derived flags:
    // lea rax, [rsp+8]; test <register>, 8; mov ecx, 0; mov edx, 8;
    // cmovnz rcx, rdx; mov dword [rcx], 1; ret
    let select = |test: &[u8]| {
        [
            &LEA_RAX_8[..],
            test,
            &[0xb9, 0, 0, 0, 0, 0xba, 8, 0, 0, 0, 0x48, 0x0f, 0x45, 0xca],
            &STORE_RCX,
            &[0xc3],
        ]
        .concat()
    };
    // test al, 8
    assert_partial(&select(&[0xa8, 8]));
    // test dil, 8
    assert_complete(&select(&[0x40, 0xf6, 0xc7, 8]));
}

/// A7 pin: a frame-address bit rebuilt through a branch on frame-derived
/// flags and a join is not followed by these diagnostic facts, so piece 1
/// reports the frame as complete here, exactly as for unrelated flags.
/// Piece 2 must mark confinement Unknown downstream of such a branch.
#[test]
fn a_frame_address_rebuilt_through_a_branch_is_a_documented_limitation() {
    // lea rax, [rsp+8]; xor ecx, ecx; test <register>, 8; jz join;
    // or ecx, 8; join: mov dword [rcx], 1; ret
    let rebuild = |test: &[u8]| {
        [
            &LEA_RAX_8[..],
            &[0x33, 0xc9],
            test,
            &[0x74, 0x03, 0x83, 0xc9, 8],
            &STORE_RCX,
            &[0xc3],
        ]
        .concat()
    };
    // test al, 8: the branch consumes frame-derived flags.
    let frame_flags = rebuild(&[0xa8, 8]);
    assert_complete(&frame_flags);
    assert_ne!(state_at(&frame_flags, 9).flags, StackAlias::Unrelated);
    // test dil, 8: unrelated flags.
    let control = rebuild(&[0x40, 0xf6, 0xc7, 8]);
    assert_complete(&control);
    assert_eq!(state_at(&control, 11).flags, StackAlias::Unrelated);
}

#[test]
fn a_frame_address_stored_through_an_unknown_address_escapes() {
    // L1: lea rax, [rsp+8]; mov ecx, eax; mov [rcx], rax; ret
    let code = [&LEA_RAX_8[..], &[0x8b, 0xc8, 0x48, 0x89, 0x01, 0xc3]].concat();
    assert_partial(&code);
    assert!(!state_at(&code, 10).escaped.is_empty());
    // The same store of a non-frame value escapes nothing:
    // lea rax, [rsp+8]; mov ecx, eax; mov [rcx], rdi; ret
    let control = [&LEA_RAX_8[..], &[0x8b, 0xc8, 0x48, 0x89, 0x39, 0xc3]].concat();
    assert!(state_at(&control, 10).escaped.is_empty());
}

/// Precision pins: a frame pointer and a /GS cookie mixed with RSP are frame
/// addresses held across every call, so each call escapes them to any frame
/// byte and a later load outside the frame is `Possible`.
#[test]
fn frame_pointers_and_stack_cookies_escape_at_calls() {
    // push rbp; mov rbp, rsp; sub rsp, 0x20; call next; mov rax, [rdi];
    // mov dword [rax], 1; add rsp, 0x20; pop rbp; ret
    let framed = [
        &[0x55, 0x48, 0x8b, 0xec, 0x48, 0x83, 0xec, 0x20][..],
        &CALL,
        &LOAD_RAX_RDI,
        &STORE_RAX,
        &[0x48, 0x83, 0xc4, 0x20, 0x5d, 0xc3],
    ]
    .concat();
    assert_partial(&framed);
    assert!(state_at(&framed, 13).escaped == Regions::ANY);
    // sub rsp, 0x28; mov rax, [rip+0x100]; xor rax, rsp; mov [rsp+0x20], rax;
    // call next; mov rcx, [rdi]; mov dword [rcx], 1; add rsp, 0x28; ret
    let cookie = [
        &SUB_28[..],
        &[
            0x48, 0x8b, 0x05, 0, 1, 0, 0, 0x48, 0x33, 0xc4, 0x48, 0x89, 0x44, 0x24, 0x20,
        ],
        &CALL,
        &LOAD_RCX_RDI,
        &STORE_RCX,
        &ADD_28,
        &[0xc3],
    ]
    .concat();
    assert_partial(&cookie);
    assert!(state_at(&cookie, 24).escaped == Regions::ANY);
}

#[test]
fn a_frame_address_round_trip_through_a_global_stays_possible() {
    // N11 / H6: lea rax, [rsp+8]; mov [rip+0x100], rax; mov rcx, [rip+0x100];
    // mov dword [rcx], 1; ret
    let store = [0x48, 0x89, 0x05, 0, 1, 0, 0];
    let load = [0x48, 0x8b, 0x0d, 0, 1, 0, 0];
    assert_partial(&[&LEA_RAX_8[..], &store, &load, &STORE_RCX, &[0xc3]].concat());
    // Without the store, nothing escaped and the global holds no frame address.
    assert_complete(&[&LEA_RAX_8[..], &load, &STORE_RCX, &[0xc3]].concat());
}

#[test]
fn a_returned_frame_address_changes_no_frame_evidence() {
    // N12: lea rax, [rsp+8]; ret
    let code = [&LEA_RAX_8[..], &[0xc3]].concat();
    assert_complete(&code);
    assert_eq!(
        state_at(&code, 5).stack_alias[Gpr::Rax as usize],
        StackAlias::Exact(8)
    );
}

#[test]
fn a_frame_address_left_in_a_slot_escapes_at_a_call() {
    // N13: sub rsp, 0x28; lea rax, [rsp+0x30]; mov [rsp+0x20], <value>;
    // xor eax, eax; call next; mov rcx, [rdi]; mov dword [rcx], 1;
    // add rsp, 0x28; ret
    let code = |value: u8| {
        [
            &SUB_28[..],
            &[
                0x48, 0x8d, 0x44, 0x24, 0x30, 0x48, 0x89, value, 0x24, 0x20, 0x33, 0xc0,
            ],
            &CALL,
            &LOAD_RCX_RDI,
            &STORE_RCX,
            &ADD_28,
            &[0xc3],
        ]
        .concat()
    };
    // mov [rsp+0x20], rax
    assert_partial(&code(0x44));
    // mov [rsp+0x20], rdi: no escape, but the pointer loaded after the
    // unproved call may be one it published (Codex #735).
    assert_partial(&code(0x7c));
    assert!(state_at(&code(0x7c), 24).escaped.is_empty());
}

#[test]
fn a_slot_joined_from_a_frame_address_and_an_integer_is_possible() {
    // N14: test ecx, ecx; je int; lea rax, [rsp+8]; mov [rsp+16], rax;
    // jmp reload; int: mov qword [rsp+16], 5; reload: mov rcx, [rsp+16];
    // mov dword [rcx], 1; ret
    assert_partial(
        &[
            &[0x85, 0xc9, 0x74, 0x0c][..],
            &LEA_RAX_8,
            &SPILL_RAX_16,
            &[0xeb, 0x09],
            &[0x48, 0xc7, 0x44, 0x24, 0x10, 5, 0, 0, 0],
            &RELOAD_RCX_16,
            &STORE_RCX,
            &[0xc3],
        ]
        .concat(),
    );
}

#[test]
fn an_indexed_frame_address_store_is_placed_by_its_proved_extent() {
    // N15: sub rsp, 0x48; lea rax, [rsp+8]; <index>;
    // mov [rsp+rcx*8+0x20], <value>; mov rdx, [rsp+0x20]; mov dword [rdx], 1;
    // add rsp, 0x48; ret
    let code = |index: &[u8], value: u8| {
        [
            &[0x48, 0x83, 0xec, 0x48, 0x48, 0x8d, 0x44, 0x24, 0x08][..],
            index,
            &[
                0x48, 0x89, value, 0xcc, 0x20, 0x48, 0x8b, 0x54, 0x24, 0x20, 0xc7, 0x02, 1, 0, 0,
                0, 0x48, 0x83, 0xc4, 0x48, 0xc3,
            ],
        ]
        .concat()
    };
    const ZERO: &[u8] = &[0x31, 0xc9]; // xor ecx, ecx
    const BIT: &[u8] = &[0x83, 0xe1, 0x01]; // and ecx, 1
    // The first pass places the store of the frame address only in "the
    // locals", so the reload is `Possible` and the dereference unresolved.
    // The index proof gives one position, [-0x28, -0x20): the second pass
    // reloads the exact address and places the dereference at -0x40.
    let frame = assert_complete(&code(ZERO, 0x44));
    assert_eq!(slot(&frame, -0x40, Width::W32).len(), 1);
    // With two possible positions the reload may see either, so it stays
    // `Possible`.
    assert_partial(&code(BIT, 0x44));
    // mov [rsp+rcx*8+0x20], rdi
    let frame = assert_complete(&code(ZERO, 0x7c));
    assert_eq!(frame.indexed_stack_accesses.len(), 1);
}

#[test]
fn more_spilled_frame_addresses_than_tracked_slots_fail_closed() {
    // N17: sub rsp, 0x200; then for each slot i: lea rax, [rsp+8*i];
    // mov [rsp+0x100+8*i], rax; then mov rcx, [rsp+0x100];
    // mov dword [rcx], 1; add rsp, 0x200; ret
    let code = |slots: u32| {
        let mut code = vec![0x48, 0x81, 0xec, 0, 2, 0, 0];
        for slot in 0..slots {
            code.extend([0x48, 0x8d, 0x84, 0x24]);
            code.extend((8 * slot).to_le_bytes());
            code.extend([0x48, 0x89, 0x84, 0x24]);
            code.extend((0x100 + 8 * slot).to_le_bytes());
        }
        code.extend([0x48, 0x8b, 0x8c, 0x24, 0, 1, 0, 0]);
        code.extend(STORE_RCX);
        code.extend([0x48, 0x81, 0xc4, 0, 2, 0, 0, 0xc3]);
        code
    };
    let tracked = assert_complete(&code(contents::MAX_CONTENTS as u32));
    assert_eq!(slot(&tracked, -512, Width::W32).len(), 1);
    assert_partial(&code(contents::MAX_CONTENTS as u32 + 1));
}

#[test]
fn a_frame_address_in_a_vector_register_escapes_at_a_call() {
    // N18: sub rsp, 0xc8; lea rax, [rsp+0xd0]; movq xmm6, rax; xor eax, eax;
    // mov [rsp+0xb0], rdi; call next; mov rcx, [rsp+0xb0];
    // mov dword [rcx], 1; add rsp, 0xc8; ret. The local lies above the
    // outgoing window, so only the escape makes its reload possible.
    let code = |transfer: &[u8]| {
        [
            &[0x48, 0x81, 0xec, 0xc8, 0, 0, 0][..],
            &[0x48, 0x8d, 0x84, 0x24, 0xd0, 0, 0, 0],
            transfer,
            &[0x33, 0xc0, 0x48, 0x89, 0xbc, 0x24, 0xb0, 0, 0, 0],
            &CALL,
            &[0x48, 0x8b, 0x8c, 0x24, 0xb0, 0, 0, 0],
            &STORE_RCX,
            &[0x48, 0x81, 0xc4, 0xc8, 0, 0, 0, 0xc3],
        ]
        .concat()
    };
    let escaped = code(&[0x66, 0x48, 0x0f, 0x6e, 0xf0]);
    assert_partial(&escaped);
    assert!(!state_at(&escaped, 35).escaped.is_empty());
    // Without the transfer nothing escapes; the reload of a slot stored
    // before the call is still callee-writable (re-review L2), so it may
    // hold anything (Codex #895).
    let kept = code(&NOP5);
    assert!(state_at(&kept, 35).escaped.is_empty());
    assert_eq!(
        state_at(&kept, 43).stack_alias[Gpr::Rcx as usize],
        StackAlias::Possible
    );
}

#[test]
fn bytes_below_the_stack_pointer_hold_no_proved_value() {
    // push rcx; pop rax; mov rdx, [rsp-8]; mov dword [rdx], 1; ret
    assert_partial(&[
        0x51, 0x58, 0x48, 0x8b, 0x54, 0x24, 0xf8, 0xc7, 0x02, 1, 0, 0, 0, 0xc3,
    ]);
    // A never-written home slot holds no frame address (A2):
    // push rcx; pop rax; mov rdx, [rsp+8]; mov dword [rdx], 1; ret
    assert_complete(&[
        0x51, 0x58, 0x48, 0x8b, 0x54, 0x24, 0x08, 0xc7, 0x02, 1, 0, 0, 0, 0xc3,
    ]);
}

/// Today's call evidence used to forward a constant stored before a write it
/// could not see. The store through the reloaded address now clobbers it.
#[test]
fn a_store_through_a_reloaded_frame_address_clobbers_an_outgoing_argument() {
    let cancel = Cancellation::NEVER;
    // sub rsp, 0x38; mov qword [rsp+0x28], 0x1234; lea rax, [rsp+0x28];
    // mov [rsp+0x30], rax; mov rcx, [rsp+0x30]; mov qword [rcx], 5; call next;
    // add rsp, 0x38; ret
    let code = [
        0x48, 0x83, 0xec, 0x38, 0x48, 0xc7, 0x44, 0x24, 0x28, 0x34, 0x12, 0, 0, 0x48, 0x8d, 0x44,
        0x24, 0x28, 0x48, 0x89, 0x44, 0x24, 0x30, 0x48, 0x8b, 0x4c, 0x24, 0x30, 0x48, 0xc7, 0x01,
        5, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0x48, 0x83, 0xc4, 0x38, 0xc3,
    ];
    let function = lift(&code);
    let layout = flow::Layout::new(&function, cancel).unwrap();
    let ssa = flow::Ssa::build(&layout, cancel).unwrap();
    let (frame, states) = recover(&function, Ok(None), cancel).unwrap();
    assert!(!frame.partial, "{:?}", frame.warnings);
    assert_eq!(slot(&frame, -16, Width::W64)[1], (28, AccessKind::Write));
    let accesses =
        calls::stack::Accesses::new(&layout, &ssa, &states, &frame.stack_slots, cancel).unwrap();
    let call = function
        .instructions
        .iter()
        .position(|instruction| matches!(instruction.operation, Operation::Call { .. }))
        .unwrap();
    let (_, value) = accesses
        .outgoing_slice(call, 0x28, Width::W64, cancel)
        .unwrap();
    assert!(
        !matches!(value, calls::ValueOrigin::Constant { bits: 0x1234, .. }),
        "{value:?}"
    );
}

/// The /Od shape: a pointer argument spilled to this function's own home slot
/// is reloaded after a call. That slot is never another call's argument, so
/// the reload keeps its value.
#[test]
fn an_own_home_slot_is_not_a_callee_writable_stack_argument() {
    // mov [rsp+8], rcx; sub rsp, 0x38; mov [rsp+0x40], rdi; call next;
    // mov rax, [rsp+0x40]; movsx eax, byte [rax]; add rsp, 0x38; ret
    let code = [
        &[0x48, 0x89, 0x4c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x38][..],
        &[0x48, 0x89, 0x7c, 0x24, 0x40],
        &CALL,
        &[0x48, 0x8b, 0x44, 0x24, 0x40, 0x0f, 0xbe, 0x00],
        &[0x48, 0x83, 0xc4, 0x38, 0xc3],
    ]
    .concat();
    assert_complete(&code);
    assert_eq!(
        state_at(&code, 24).stack_alias[Gpr::Rax as usize],
        StackAlias::Unrelated
    );
}

/// push rbx; sub rsp, 0x20; mov rbx, rcx; <before>; <call>; <after>;
/// add rsp, 0x20; pop rbx; ret
fn through_rbx(before: &[u8], call: &[u8], after: &[u8]) -> Vec<u8> {
    [
        &[0x53, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9][..],
        before,
        call,
        after,
        &[0x48, 0x83, 0xc4, 0x20, 0x5b, 0xc3],
    ]
    .concat()
}

/// call [rip+0]
const IMPORT: [u8; 6] = [0xff, 0x15, 0, 0, 0, 0];
/// six-byte nop
const NOP6: [u8; 6] = [0x66, 0x0f, 0x1f, 0x44, 0, 0];
/// mov rax, [rbx]; mov dword [rax], 1
const LOAD_AND_STORE: [u8; 9] = [0x48, 0x8b, 0x03, 0xc7, 0x00, 1, 0, 0, 0];

/// Codex #735: an unproved call may publish the address of its home area in
/// caller-reachable memory, so a pointer later loaded through an untainted
/// base is `Callee` and dereferencing it leaves the frame partial. A plain
/// scalar read through the same base stays an ordinary external read.
#[test]
fn a_pointer_loaded_after_an_unproved_call_may_be_a_published_address() {
    let published = through_rbx(&[], &IMPORT, &LOAD_AND_STORE);
    assert_partial(&published);
    let state = state_at(&published, 17);
    assert_eq!(state.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    assert!(state.escaped.is_empty());
    // mov eax, [rbx]: no address use.
    assert_complete(&through_rbx(&[], &IMPORT, &[0x8b, 0x03]));
    // No call.
    assert_complete(&through_rbx(&[], &NOP6, &LOAD_AND_STORE));
    // A call on one path only: test edx, edx; je +6; call [rip+0]; ...
    assert_partial(&through_rbx(
        &[0x85, 0xd2, 0x74, 0x06],
        &IMPORT,
        &LOAD_AND_STORE,
    ));
    // A call after the dereference.
    assert_complete(&through_rbx(&LOAD_AND_STORE, &IMPORT, &[]));
}

/// Re-review H1: arithmetic on a callee-derived address moves it out of the
/// range the callee could write, so it is `Possible` and escapes at the next
/// call; the frame reload after that call is then possible too.
#[test]
fn an_offset_callee_address_escapes_and_forming_one_is_not_an_access() {
    // sub rsp, 0x38; mov [rsp+0x28], rdi; call [rip+0]; add rax, 0x50;
    // mov rcx, rax; call [rip+0]; mov rax, [rsp+0x28]; mov dword [rax], 1;
    // add rsp, 0x38; ret
    let code = [
        &[0x48, 0x83, 0xec, 0x38, 0x48, 0x89, 0x7c, 0x24, 0x28][..],
        &IMPORT,
        &[0x48, 0x83, 0xc0, 0x50, 0x48, 0x8b, 0xc8],
        &IMPORT,
        &[0x48, 0x8b, 0x44, 0x24, 0x28],
        &STORE_RAX,
        &[0x48, 0x83, 0xc4, 0x38, 0xc3],
    ]
    .concat();
    assert_partial(&code);
    let before = state_at(&code, 22);
    assert_eq!(before.stack_alias[Gpr::Rcx as usize], StackAlias::Possible);
    assert!(!state_at(&code, 28).escaped.is_empty());
    // Forming an address from a call result, without using it, leaves the
    // frame complete: sub rsp, 0x28; call [rip+0]; lea rcx, [rax+8];
    // mov eax, ecx; add rsp, 0x28; ret
    let formed = import_call(&[0x48, 0x8d, 0x48, 0x08, 0x8b, 0xc1]);
    assert_complete(&formed);
    assert_eq!(
        state_at(&formed, 14).stack_alias[Gpr::Rcx as usize],
        StackAlias::Possible
    );
}

/// Codex #741, rule (a): a call that can receive a callee-derived value may
/// write through it anywhere, so every tracked frame byte becomes `Callee`.
/// The first call of a function receives none and writes only its area.
#[test]
fn a_call_that_receives_a_callee_value_rewrites_the_whole_frame() {
    // sub rsp, 0xc8; call [rip+0]; mov [rsp+0xd0], rdi (this function's home
    // slot, never a callee argument); mov rcx, rax; call [rip+0];
    // mov rcx, [rsp+0xd0]; mov dword [rcx], 1; add rsp, 0xc8; ret
    let code = [
        &[0x48, 0x81, 0xec, 0xc8, 0, 0, 0][..],
        &IMPORT,
        &[0x48, 0x89, 0xbc, 0x24, 0xd0, 0, 0, 0, 0x48, 0x8b, 0xc8],
        &IMPORT,
        &[0x48, 0x8b, 0x8c, 0x24, 0xd0, 0, 0, 0],
        &STORE_RCX,
        &[0x48, 0x81, 0xc4, 0xc8, 0, 0, 0, 0xc3],
    ]
    .concat();
    assert_partial(&code);
    let state = state_at(&code, 30);
    assert!(state.escaped.is_empty());
    assert_eq!(state.stack_alias[Gpr::Rcx as usize], StackAlias::Callee);
    // The same local written and reloaded around the first call only stays
    // unrelated (`a_frame_address_in_a_vector_register_escapes_at_a_call`
    // has the shape); so does this function's own home slot.
    let home = state_at(&code, 13);
    assert!(home.contents.load(8, 16) == StackAlias::Unrelated);
    // Callee-writable, it may hold anything (Codex #895).
    assert!(state.contents.load(8, 16) == StackAlias::Possible);
}

/// A flag write that keeps CF (INC) does not clear the frame bits CF got from
/// an earlier compare, so a CMOVB on it still selects on frame bits.
#[test]
fn a_partial_flag_write_keeps_the_frame_bits_of_the_flags_it_keeps() {
    // lea rax, [rsp+8]; cmp rax, <register>; inc edx; mov ecx, 0;
    // cmovb rcx, rsi; mov dword [rcx], 1; ret
    let code = |compared: u8| {
        [
            &LEA_RAX_8[..],
            &[0x48, 0x3b, compared, 0xff, 0xc2],
            &[0xb9, 0, 0, 0, 0, 0x48, 0x0f, 0x42, 0xce],
            &STORE_RCX,
            &[0xc3],
        ]
        .concat()
    };
    // cmp rax, rdi
    assert_partial(&code(0xc7));
    // cmp rdx, rdi: the compare carries no frame bits.
    assert_complete(&code(0xd7));
}

/// Re-review H1-V: only a complete, unchanged copy of eight or more bytes
/// keeps a callee-derived value in vector or mask state.
#[test]
fn partial_vector_and_mask_copies_keep_no_callee_claim() {
    let rax_at = |code: &[u8], offset| state_at(code, offset).stack_alias[Gpr::Rax as usize];
    // call [imp]; movss xmm0, dword [rip+0x100]; movq rax, xmm0
    let narrow_load = import_call(&[
        0xf3, 0x0f, 0x10, 0x05, 0, 1, 0, 0, 0x66, 0x48, 0x0f, 0x7e, 0xc0,
    ]);
    assert_eq!(rax_at(&narrow_load, 23), StackAlias::Possible);
    // An outside load keeps the claim only for exactly eight bytes (H1-V a):
    // call [imp]; mov rax, [rip+0x100]
    let whole_load = import_call(&[0x48, 0x8b, 0x05, 0, 1, 0, 0]);
    assert_eq!(rax_at(&whole_load, 17), StackAlias::Callee);
    // call [imp]; vmovups xmm0, [rip+0x100]; vmovq rax, xmm0
    let wide_load = import_call(&[
        0xc5, 0xf8, 0x10, 0x05, 0, 1, 0, 0, 0xc4, 0xe1, 0xf9, 0x7e, 0xc0,
    ]);
    assert_eq!(rax_at(&wide_load, 23), StackAlias::Possible);
    // call [imp]; movq xmm0, rax; movss xmm0, xmm6; movq rcx, xmm0
    let merged = import_call(&[
        0x66, 0x48, 0x0f, 0x6e, 0xc0, 0xf3, 0x0f, 0x10, 0xc6, 0x66, 0x48, 0x0f, 0x7e, 0xc1,
    ]);
    assert_eq!(
        state_at(&merged, 24).stack_alias[Gpr::Rcx as usize],
        StackAlias::Possible
    );
    // call [imp]; kmovq k2, rax; kmovb k1, k2; kmovq rax, k1
    let masks = import_call(&[
        0xc4, 0xe1, 0xfb, 0x92, 0xd0, 0xc5, 0xf9, 0x90, 0xca, 0xc4, 0xe1, 0xfb, 0x93, 0xc1,
    ]);
    assert_eq!(rax_at(&masks, 24), StackAlias::Possible);
    // A full-width round trip keeps the claim:
    // call [imp]; vmovq xmm0, rax; vmovq rcx, xmm0
    let whole = import_call(&[0xc4, 0xe1, 0xf9, 0x6e, 0xc0, 0xc4, 0xe1, 0xf9, 0x7e, 0xc1]);
    assert_eq!(
        state_at(&whole, 20).stack_alias[Gpr::Rcx as usize],
        StackAlias::Callee
    );
}

/// Re-review M1 (Codex #813): Win64 preserves only the low 128 bits of
/// XMM6-15, so the upper half of YMM6 may hold a callee-derived value.
#[test]
fn the_upper_half_of_a_nonvolatile_vector_register_is_volatile() {
    // sub rsp, 0x68; <call>; vmovups [rsp+0x40], ymm6; mov rax, [rsp+0x50];
    // mov dword [rax], 1; add rsp, 0x68; ret
    let code = |call: &[u8]| {
        [
            &[0x48, 0x83, 0xec, 0x68][..],
            call,
            &[
                0xc5, 0xfc, 0x11, 0x74, 0x24, 0x40, 0x48, 0x8b, 0x44, 0x24, 0x50,
            ],
            &STORE_RAX,
            &[0x48, 0x83, 0xc4, 0x68, 0xc3],
        ]
        .concat()
    };
    assert_partial(&code(&IMPORT));
    assert_complete(&code(&NOP6));
}

/// Codex #813: a selection between two unchanged callee-derived values stays
/// `Callee`, and a call that receives it rewrites the whole frame; combining
/// their bits gives `Possible`.
#[test]
fn a_selection_keeps_a_callee_claim_and_a_combination_does_not() {
    // sub rsp, 0x28; call [imp]; mov rbx, rax; call [imp]; cmp edi, 1;
    // <merge>; ...
    let code = |merge: &[u8], after: &[u8]| {
        [
            &SUB_28[..],
            &IMPORT,
            &[0x48, 0x8b, 0xd8],
            &IMPORT,
            &[0x83, 0xff, 1],
            merge,
            after,
            &ADD_28,
            &[0xc3],
        ]
        .concat()
    };
    // cmovb rax, rbx
    let selected = code(&[0x48, 0x0f, 0x42, 0xc3], &[]);
    assert_eq!(
        state_at(&selected, 26).stack_alias[Gpr::Rax as usize],
        StackAlias::Callee
    );
    // or rax, rbx
    let combined = code(&[0x48, 0x0b, 0xc3, 0x90], &[]);
    assert_eq!(
        state_at(&combined, 26).stack_alias[Gpr::Rax as usize],
        StackAlias::Possible
    );
    // A call receiving the selection rewrites this function's home slot:
    // ...; cmovb rax, rbx; mov [rsp+0x30], rdi; mov rcx, rax; call [imp];
    // mov rcx, [rsp+0x30]; mov dword [rcx], 1
    let received = code(
        &[0x48, 0x0f, 0x42, 0xc3],
        &[
            0x48, 0x89, 0x7c, 0x24, 0x30, 0x48, 0x8b, 0xc8, 0xff, 0x15, 0, 0, 0, 0, 0x48, 0x8b,
            0x4c, 0x24, 0x30, 0xc7, 0x01, 1, 0, 0, 0,
        ],
    );
    assert_partial(&received);
    assert!(state_at(&received, 45).contents.load(8, 16) == StackAlias::Possible);
}

/// Re-review L1: when the call can receive a callee-derived value, the whole
/// frame and the callee's own area are rewritten, so the return-address slot
/// above a call made with RSP in (-32, 0) is covered too.
#[test]
fn a_receiving_call_also_rewrites_its_own_area() {
    // push rbx; call [imp]; mov [rsp+8], rdi; mov rcx, rax; call [imp];
    // mov rax, [rsp+8]; mov dword [rax], 1; pop rbx; ret
    let code = [
        &[0x53][..],
        &IMPORT,
        &[0x48, 0x89, 0x7c, 0x24, 0x08, 0x48, 0x8b, 0xc8],
        &IMPORT,
        &[0x48, 0x8b, 0x44, 0x24, 0x08],
        &STORE_RAX,
        &[0x5b, 0xc3],
    ]
    .concat();
    assert_partial(&code);
    assert_eq!(
        state_at(&code, 26).stack_alias[Gpr::Rax as usize],
        StackAlias::Possible
    );
}

/// Codex #804: the second pass treats a call to a proved read-only direct
/// local callee as publishing nothing, so a pointer loaded through an
/// untainted base afterwards is not callee-derived; its result and its
/// home area stay conservative.
#[test]
fn a_proved_read_only_call_publishes_nothing_but_its_result_stays_conservative() {
    // push rbx; sub rsp, 0x20; mov rbx, rcx; call next; mov rax, [rbx];
    // mov dword [rax], 1; add rsp, 0x20; pop rbx; ret
    let code = through_rbx(&[], &CALL, &LOAD_AND_STORE);
    assert_partial(&code);
    let proved = state_with(&code, 16, Some(&[8]));
    assert_eq!(proved.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    assert!(!proved.unproved_call);
    let function = lift(&code);
    let proved_calls = BTreeMap::from([(ENTRY + 8, ProvedCall::ASSUMED)]);
    let frame = recover_with(
        &function,
        Ok(None),
        Some(&proved_calls),
        Cancellation::NEVER,
    )
    .unwrap()
    .0;
    assert!(!frame.partial, "{:?}", frame.warnings);
    // The result of the proved call stays callee-derived: call next;
    // mov dword [rax], 1 is still partial in the second pass.
    let result = through_rbx(&[], &CALL, &STORE_RAX);
    let after = state_with(&result, 13, Some(&[8]));
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    // A closed identity callee may return the frame address it received:
    // push rbx; sub rsp, 0x20; mov rbx, rcx; lea rcx, [rsp+8]; call next; ...
    let identity = through_rbx(&[0x48, 0x8d, 0x4c, 0x24, 0x08], &CALL, &STORE_RAX);
    let after = state_with(&identity, 18, Some(&[13]));
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Possible);
    // The proved call writes only its home area, and keeps an unproved call
    // already made on the path: call [imp]; call next; mov rax, [rbx]; ...
    let both = through_rbx(&IMPORT, &CALL, &LOAD_AND_STORE);
    let after = state_with(&both, 22, Some(&[14]));
    assert!(after.unproved_call);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
}

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    digits
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

/// Re-review 4 (H): the call decides at its own RSP which bytes stored since
/// the last call its callee may rewrite, so a slot set up by a push, or stored
/// before a later RSP decrement, is callee-writable too.
#[test]
fn slots_stored_before_rsp_moves_are_callee_writable_at_the_call() {
    // push rbx; sub rsp, 0x10; push rdi; sub rsp, 0x20; <call>;
    // mov rax, [rsp+0x20]; mov dword [rax], 1; add rsp, 0x38; pop rbx; ret
    let push_arg = |call: &[u8]| {
        [
            &hex("53 4883ec10 57 4883ec20")[..],
            call,
            &hex("488b442420"),
            &STORE_RAX,
            &hex("4883c438 5b c3"),
        ]
        .concat()
    };
    assert_partial(&push_arg(&IMPORT));
    assert_complete(&push_arg(&NOP6));
    // push rbx; sub rsp, 0x18; mov qword [rsp], 0; sub rsp, 0x20; <call>;
    // mov rax, [rsp+0x20]; mov dword [rax], 1; add rsp, 0x38; pop rbx; ret
    let store_then_sub = |call: &[u8]| {
        [
            &hex("53 4883ec18 48c7042400000000 4883ec20")[..],
            call,
            &hex("488b442420"),
            &STORE_RAX,
            &hex("4883c438 5b c3"),
        ]
        .concat()
    };
    assert_partial(&store_then_sub(&IMPORT));
    assert_complete(&store_then_sub(&NOP6));
    // Control: push rbx; sub rsp, 0x38; mov qword [rsp+0x20], 0; <call>; ...
    let msvc_arg = |call: &[u8]| {
        [
            &hex("53 4883ec38 48c744242000000000")[..],
            call,
            &hex("488b442420"),
            &STORE_RAX,
            &hex("4883c438 5b c3"),
        ]
        .concat()
    };
    assert_partial(&msvc_arg(&IMPORT));
    assert_complete(&msvc_arg(&NOP6));
}

/// Re-review 4 (M1): a narrow copy out of a vector register holding a
/// callee-derived value may form a new value, so storing it outside the frame
/// escapes as the GPR analogue does.
#[test]
fn a_narrow_vector_store_outside_the_frame_escapes() {
    // push rbx; sub rsp, 0x20; mov rbx, rcx; call [rip]; <store>;
    // mov rax, [rbx+8]; lea rcx, [rax+8]; add rsp, 0x20; pop rbx; ret
    let outside = |store: &[u8]| {
        [
            &hex("53 4883ec20 488bd9")[..],
            &IMPORT,
            store,
            &hex("488b4308 488d4808 4883c420 5b c3"),
        ]
        .concat()
    };
    // mov [rbx], eax
    assert_partial(&outside(&hex("8903")));
    // movss [rbx], xmm0
    assert_partial(&outside(&hex("f30f1103")));
    let state = state_at(&outside(&hex("f30f1103")), 18);
    assert!(!state.escaped.is_empty());
    // movd [rbx], xmm0 and movd eax, xmm0 read four bytes as well.
    assert_partial(&outside(&hex("660f7e03")));
    let narrow = import_call(&hex("660f7ec0"));
    assert_eq!(
        state_at(&narrow, 14).stack_alias[Gpr::Rax as usize],
        StackAlias::Possible
    );
    // stmxcsr [rbx]
    let state = state_at(&outside(&hex("0fae1b")), 17);
    assert!(state.escaped.is_empty(), "MXCSR holds no callee value here");
    // Control: no store.
    assert_complete(&outside(&[]));
}

/// Re-review 4 (M2): an eight-byte reload that joins the bytes of two stored
/// callee-derived values may be a new value.
#[test]
fn a_reload_straddling_two_stored_values_is_possible() {
    // sub rsp, 0x58; call; mov [rsp+0x40], rax; call; mov [rsp+0x48], rax;
    // <load rcx>; lea rdx, [rcx+8]; add rsp, 0x58; ret
    let straddle = |load: &[u8]| {
        [
            &hex("4883ec58")[..],
            &IMPORT,
            &hex("4889442440"),
            &IMPORT,
            &hex("4889442448"),
            load,
            &hex("488d5108 4883c458 c3"),
        ]
        .concat()
    };
    // mov rcx, [rsp+0x44]
    assert_partial(&straddle(&hex("488b4c2444")));
    let state = state_at(&straddle(&hex("488b4c2444")), 31);
    assert_eq!(state.stack_alias[Gpr::Rcx as usize], StackAlias::Possible);
    // mov rcx, [rsp+0x48] reloads one stored value unchanged.
    assert_complete(&straddle(&hex("488b4c2448")));
    let state = state_at(&straddle(&hex("488b4c2448")), 31);
    assert_eq!(state.stack_alias[Gpr::Rcx as usize], StackAlias::Callee);
}

/// Codex #804: a proved read-only call rewrites only its home area, not a
/// stack-argument slot stored for it.
#[test]
fn a_proved_read_only_call_leaves_its_stack_arguments() {
    // sub rsp, 0x38; mov [rsp+0x20], rcx; call next; mov rax, [rsp+0x20];
    // mov dword [rax], 1; add rsp, 0x38; ret
    let code = [
        &hex("4883ec38 48894c2420")[..],
        &CALL,
        &hex("488b442420"),
        &STORE_RAX,
        &hex("4883c438 c3"),
    ]
    .concat();
    assert_partial(&code);
    let proved = state_with(&code, 19, Some(&[9]));
    assert_eq!(proved.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    let proved_calls = BTreeMap::from([(ENTRY + 9, ProvedCall::ASSUMED)]);
    let frame = recover_with(
        &lift(&code),
        Ok(None),
        Some(&proved_calls),
        Cancellation::NEVER,
    )
    .unwrap()
    .0;
    assert!(!frame.partial, "{:?}", frame.warnings);
}

/// Re-review 5 (H1): the callee owns every eight-byte stack-argument slot a
/// stored byte touches, aligned to the call's RSP, whatever width set it up.
#[test]
fn a_narrow_argument_store_makes_its_whole_slot_callee_writable() {
    // sub rsp, 0x48; mov dword [rsp+0x20], 5; mov dword [rsp+0x28], 6; <call>;
    // mov eax, [rsp+0x24]; mov ecx, [rsp+0x2c]; shl rcx, 32; or rax, rcx;
    // mov dword [rax], 1; add rsp, 0x48; ret
    let halves = |stores: &str, call: &[u8]| {
        [
            &hex("4883ec48")[..],
            &hex(stores),
            call,
            &hex("8b442424 8b4c242c 48c1e120 4809c8"),
            &STORE_RAX,
            &hex("4883c448 c3"),
        ]
        .concat()
    };
    let dwords = "c744242005000000 c744242806000000";
    let qwords = "48c744242005000000 48c744242806000000";
    assert_partial(&halves(dwords, &IMPORT));
    assert_partial(&halves(qwords, &IMPORT));
    assert_complete(&halves(dwords, &NOP6));
    // sub rsp, 0x48; mov word [rsp+0x20], 5; <call>; mov rax, [rsp+0x22];
    // mov dword [rax], 1; add rsp, 0x48; ret
    let word = |call: &[u8]| {
        [
            &hex("4883ec48 66c74424200500")[..],
            call,
            &hex("488b442422"),
            &STORE_RAX,
            &hex("4883c448 c3"),
        ]
        .concat()
    };
    assert_partial(&word(&IMPORT));
    assert_complete(&word(&NOP6));
}

/// Re-review 5 (H2): an indexed store into the locals may set up a stack
/// argument as a fixed store does.
#[test]
fn an_indexed_argument_store_is_callee_writable_at_the_call() {
    // sub rsp, 0x38; xor ecx, ecx; mov [rsp+rcx*8+0x20], rdi; <call>;
    // mov rax, [rsp+0x20]; mov dword [rax], 1; add rsp, 0x38; ret
    let indexed = |call: &[u8]| {
        [
            &hex("4883ec38 31c9 48897ccc20")[..],
            call,
            &hex("488b442420"),
            &STORE_RAX,
            &hex("4883c438 c3"),
        ]
        .concat()
    };
    assert_partial(&indexed(&IMPORT));
    assert_complete(&indexed(&NOP6));
    // Control: the same slot set up by a fixed store.
    let fixed = [
        &hex("4883ec38 48897c2420 90 90")[..],
        &IMPORT,
        &hex("488b442420"),
        &STORE_RAX,
        &hex("4883c438 c3"),
    ]
    .concat();
    assert_partial(&fixed);
}

/// Re-review 5 (M3): bytes below RSP hold anything once RSP leaves them, by a
/// pop, an RSP increase or a call, until they are stored again.
#[test]
fn bytes_below_rsp_hold_anything_until_stored_again() {
    // sub rsp, 0x28; push rcx; push rdx; pop rdx; pop rcx; call [imp];
    // sub rsp, 0x20; mov rax, [rsp+0x10]; mov dword [rax], 1; add rsp, 0x48; ret
    let stored_then_call = [
        &hex("4883ec28 51 52 5a 59")[..],
        &IMPORT,
        &hex("4883ec20 488b442410"),
        &STORE_RAX,
        &hex("4883c448 c3"),
    ]
    .concat();
    assert_partial(&stored_then_call);
    // Never written below RSP, but the callee's frame was there.
    let unwritten_call = [
        &hex("4883ec28")[..],
        &IMPORT,
        &hex("4883ec20 488b442410"),
        &STORE_RAX,
        &hex("4883c448 c3"),
    ]
    .concat();
    assert_partial(&unwritten_call);
    // No call: sub rsp, 0x28; push rcx; pop rcx; sub rsp, 8; <store>;
    // mov rax, [rsp]; mov dword [rax], 1; add rsp, 0x30; ret
    let no_call = |store: &str| {
        [
            &hex("4883ec28 51 59 4883ec08")[..],
            &hex(store),
            &hex("488b0424"),
            &STORE_RAX,
            &hex("4883c430 c3"),
        ]
        .concat()
    };
    assert_partial(&no_call(""));
    // Stored again (mov qword [rsp], 0), the slot holds what was stored.
    assert_complete(&no_call("48c7042400000000"));
    // Never freed: sub rsp, 0x28; sub rsp, 8; mov qword [rsp], 0; ...
    let never_freed = [
        &hex("4883ec28 4883ec08 48c7042400000000 488b0424")[..],
        &STORE_RAX,
        &hex("4883c430 c3"),
    ]
    .concat();
    assert_complete(&never_freed);
}

/// Codex #895: a callee-writable range proves no complete value. A call that
/// may overwrite part of a slot keeps earlier bytes, and two calls may write
/// the two halves of one lane; only a whole stored value stays `Callee`.
#[test]
fn only_a_whole_stored_value_keeps_a_callee_claim() {
    // sub rsp, 0x28; call [imp]; mov rax, [rsp+8]: the callee's home slot,
    // which it may have written only in part.
    let home = import_call(&hex("488b442408"));
    assert_eq!(
        state_at(&home, 15).stack_alias[Gpr::Rax as usize],
        StackAlias::Possible
    );
    // Two calls with RSP four bytes apart: the second callee's home area
    // starts in the middle of the first one's lanes.
    // sub rsp, 0x30; call [imp]; sub rsp, 4; call [imp]; add rsp, 4;
    // mov rax, [rsp+0x18]; mov dword [rax], 1; add rsp, 0x30; ret
    let halves = [
        &hex("4883ec30")[..],
        &IMPORT,
        &hex("4883ec04"),
        &IMPORT,
        &hex("4883c404 488b442418"),
        &STORE_RAX,
        &hex("4883c430 c3"),
    ]
    .concat();
    assert_partial(&halves);
    // Control: a full-width copy of the result stays `Callee`.
    // sub rsp, 0x28; call [imp]; mov [rsp+0x20], rax; mov rcx, [rsp+0x20]
    let copy = import_call(&hex("4889442420 488b4c2420"));
    assert_eq!(
        state_at(&copy, 20).stack_alias[Gpr::Rcx as usize],
        StackAlias::Callee
    );
}

/// Re-review 5 (L5): a proved read-only call keeps the stack arguments stored
/// before it, which a later unproved call may rewrite.
#[test]
fn a_proved_call_keeps_the_stored_arguments_for_a_later_call() {
    // sub rsp, 0x38; mov [rsp+0x20], rcx; call next; call [imp];
    // mov rax, [rsp+0x20]; mov dword [rax], 1; add rsp, 0x38; ret
    let code = [
        &hex("4883ec38 48894c2420")[..],
        &CALL,
        &IMPORT,
        &hex("488b442420"),
        &STORE_RAX,
        &hex("4883c438 c3"),
    ]
    .concat();
    let after = state_with(&code, 25, Some(&[9]));
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Possible);
    let proved_calls = BTreeMap::from([(ENTRY + 9, ProvedCall::ASSUMED)]);
    let frame = recover_with(
        &lift(&code),
        Ok(None),
        Some(&proved_calls),
        Cancellation::NEVER,
    )
    .unwrap()
    .0;
    assert!(frame.partial);
}

// Operations main added after the frame track's base, and the incoming frame
// base (sixth review: these had no alias tests).

/// The incoming RBP is a caller value: a pushed copy comes back as one, and
/// it is no escape.
#[test]
fn the_incoming_rbp_survives_a_push_and_pop_without_an_escape() {
    // push rbp; pop rcx; ret
    let code = hex("55 59 c3");
    assert_eq!(
        state_at(&code, 0).stack_alias[Gpr::Rbp as usize],
        StackAlias::Caller
    );
    let after = state_at(&code, 2);
    assert_eq!(after.stack_alias[Gpr::Rcx as usize], StackAlias::Caller);
    assert!(after.escaped.is_empty());
}

/// A dereference of the incoming RBP may address this frame's home area, so
/// it is unresolved.
#[test]
fn a_dereference_of_the_incoming_rbp_leaves_the_frame_partial() {
    // mov eax, [rbp+8]; ret
    assert_partial(&hex("8b4508 c3"));
}

/// The bytes REP STOSB writes above its start hold its weakened AL.
#[test]
fn rep_stosb_fills_frame_slots_above_its_start() {
    // sub rsp, 0x28; lea rax, [rsp+0x30]; lea rdi, [rsp+8]; mov ecx, 0x10;
    // {rep stosb | nop; nop}; mov rcx, [rsp+0x10]; add rsp, 0x28; ret
    let code = |fill: &str| {
        hex(&format!(
            "4883ec28 488d442430 488d7c2408 b910000000 {fill} 488b4c2410 4883c428 c3"
        ))
    };
    assert_eq!(
        state_at(&code("f3aa"), 26).stack_alias[Gpr::Rcx as usize],
        StackAlias::Possible
    );
    assert_eq!(
        state_at(&code("9090"), 26).stack_alias[Gpr::Rcx as usize],
        StackAlias::Unrelated
    );
}

/// After STD a REP STOSB may run downward, so a frame address stored below
/// its start loses its claim even with a clean fill; CLD restores the upward
/// model.
#[test]
fn rep_stosb_after_std_may_overwrite_frame_slots_below_its_start() {
    // sub rsp, 0x28; lea rax, [rsp+0x20]; mov [rsp+8], rax; xor eax, eax;
    // lea rdi, [rsp+0x18]; mov ecx, 0x10; {std | nop}; rep stosb; {cld | nop};
    // mov rcx, [rsp+8]; add rsp, 0x28; ret
    let code = |set: &str, clear: &str| {
        hex(&format!(
            "4883ec28 488d442420 4889442408 31c0 488d7c2418 b910000000 {set} f3aa {clear} 488b4c2408 4883c428 c3"
        ))
    };
    let downward = code("fd", "fc");
    assert!(state_at(&downward, 27).backwards);
    assert!(!state_at(&downward, 30).backwards);
    assert_eq!(
        state_at(&downward, 35).stack_alias[Gpr::Rcx as usize],
        StackAlias::Possible
    );
    assert_eq!(
        state_at(&code("90", "90"), 35).stack_alias[Gpr::Rcx as usize],
        StackAlias::Exact(-8)
    );
}

/// ADC, SHLD and RCL into a frame slot combine the old bytes with the source
/// register or the carry, so the slot may then hold frame-address bits.
#[test]
fn carry_and_double_shift_stores_into_a_slot_may_hold_frame_bits() {
    // sub rsp, 0x28; lea rax, [rsp+0x30]; {op}; mov rcx, [rsp+0x10];
    // add rsp, 0x28; ret
    let code = |op: &str| hex(&format!("4883ec28 488d442430 {op} 488b4c2410 4883c428 c3"));
    for (op, end) in [
        // adc [rsp+0x10], rax
        ("4811442410", 19),
        // shld [rsp+0x10], rax, 1
        ("480fa444241001", 21),
        // cmp rax, rcx; rcl qword [rsp+0x10], 1
        ("4839c8 48d1542410", 22),
    ] {
        let code = code(op);
        assert_eq!(
            state_at(&code, end).stack_alias[Gpr::Rcx as usize],
            StackAlias::Possible,
            "{op}"
        );
    }
    // xor edx, edx; rcl qword [rsp+0x10], 1: flags with no frame bits.
    assert_eq!(
        state_at(&code("31d2 48d1542410"), 21).stack_alias[Gpr::Rcx as usize],
        StackAlias::Unrelated
    );
}

/// ADC computes its flags from CF, so a frame-dependent carry reaches the
/// flags it writes and a later SBB materializes it.
#[test]
fn adc_keeps_frame_dependent_carry_in_the_flags_it_writes() {
    // lea rax, [rsp+8]; cmp rax, rcx; adc edx, 0; sbb ecx, ecx; ret
    let code = [&LEA_RAX_8[..], &hex("4839c8 83d200 19c9 c3")].concat();
    let after = state_at(&code, 13);
    assert_eq!(after.flags, StackAlias::Possible);
    assert_eq!(after.stack_alias[Gpr::Rcx as usize], StackAlias::Possible);
    // xor edx, edx; adc edx, 0; sbb ecx, ecx; ret: no frame bits.
    let clean = state_at(&hex("31d2 83d200 19c9 c3"), 7);
    assert_eq!(clean.stack_alias[Gpr::Rcx as usize], StackAlias::Unrelated);
}

/// The state before the instruction `offset` bytes after the entry, with
/// the second pass's facts for the calls at the given entry offsets.
fn state_with_facts(code: &[u8], offset: u64, calls: &[(u64, ProvedCall)]) -> State {
    let function = lift(code);
    let calls: BTreeMap<u64, ProvedCall> = calls
        .iter()
        .map(|&(offset, proof)| (ENTRY + offset, proof))
        .collect();
    let proved = |instruction: &Instruction| calls.get(&instruction.source.va).copied();
    let flow = follow(
        &function,
        State::entry(),
        |_| None,
        None,
        None,
        Some(&proved),
        Cancellation::NEVER,
    )
    .unwrap();
    let index = function
        .instructions
        .iter()
        .position(|instruction| instruction.source.va == ENTRY + offset)
        .unwrap_or_else(|| panic!("no instruction at +{offset:#x}"));
    flow.before[index].unwrap_or_else(|| panic!("+{offset:#x} is unreached"))
}

/// The second pass's frame with facts for the calls at the given offsets.
fn frame_with_facts(code: &[u8], calls: &[(u64, ProvedCall)]) -> Analysis {
    let calls: BTreeMap<u64, ProvedCall> = calls
        .iter()
        .map(|&(offset, proof)| (ENTRY + offset, proof))
        .collect();
    recover_with(&lift(code), Ok(None), Some(&calls), Cancellation::NEVER)
        .unwrap()
        .0
}

/// sub rsp, 0x28; <before>; call next; <after>; add rsp, 0x28; ret
fn in_frame(before: &[u8], after: &[u8]) -> Vec<u8> {
    [&SUB_28[..], before, &CALL, after, &ADD_28, &[0xc3]].concat()
}

/// A callee without calls that reads only RCX.
const READS_RCX: ProvedCall = ProvedCall {
    reads: Some(liveness::RegSet::gpr(Gpr::Rcx)),
    stack_reads: None,
    writes: false,
    returns: VOLATILE_GPRS,
    fill: None,
};
/// mov rcx, rbp
const RCX_FROM_RBP: [u8; 3] = [0x48, 0x8b, 0xcd];
/// mov [rsp+0x20], rcx: the first stack argument slot after `sub rsp, 0x28`
const ARGUMENT_FROM_RCX: [u8; 5] = [0x48, 0x89, 0x4c, 0x24, 0x20];
/// mov [rsp+0x20], rbp
const ARGUMENT_FROM_RBP: [u8; 5] = [0x48, 0x89, 0x6c, 0x24, 0x20];
/// mov rax, [rsp+0x20]
const RAX_FROM_ARGUMENT: [u8; 5] = [0x48, 0x8b, 0x44, 0x24, 0x20];

/// A closed callee without calls, with clean returns, that reads only
/// `Unrelated` values returns `Unrelated` values: its result may be
/// dereferenced. The rule needs the callee's facts; a proved call without
/// them keeps the conservative `Callee` result.
#[test]
fn an_isolated_closed_call_returns_unrelated_values() {
    // sub rsp, 0x28; call next; mov dword [rax], 1; add rsp, 0x28; ret
    let code = in_frame(&[], &STORE_RAX);
    assert_partial(&code);
    let isolated = state_with_facts(&code, 9, &[(4, READS_RCX)]);
    for register in VOLATILE_REGS {
        assert_eq!(
            isolated.stack_alias[register as usize],
            StackAlias::Unrelated
        );
    }
    assert!(!isolated.unproved_call);
    let frame = frame_with_facts(&code, &[(4, READS_RCX)]);
    assert!(!frame.partial, "{:?}", frame.warnings);
    let assumed = state_with_facts(&code, 9, &[(4, ProvedCall::ASSUMED)]);
    assert_eq!(assumed.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    assert!(frame_with_facts(&code, &[(4, ProvedCall::ASSUMED)]).partial);
}

/// Every input the callee reads must be `Unrelated` here: an incoming RBP
/// copy, a frame address (an escape), an earlier unproved call, frame-
/// dependent flags or a stack argument holding the incoming RBP keeps the
/// conservative result.
#[test]
fn a_closed_call_with_a_frame_dependent_input_is_not_isolated() {
    // mov rcx, rbp; call next; mov dword [rax], 1
    let caller = in_frame(&RCX_FROM_RBP, &STORE_RAX);
    let after = state_with_facts(&caller, 12, &[(7, READS_RCX)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    // The same copy in a register the callee does not read changes nothing.
    // mov rdx, rbp; call next; mov dword [rax], 1
    let unread = in_frame(&[0x48, 0x8b, 0xd5], &STORE_RAX);
    let after = state_with_facts(&unread, 12, &[(7, READS_RCX)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    // lea rcx, [rsp+0x30]; call next; mov dword [rax], 1
    let escaped = in_frame(&LEA_RCX_30, &STORE_RAX);
    let after = state_with_facts(&escaped, 14, &[(9, READS_RCX)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Possible);
    // After an unproved call even an `Unrelated` argument is not enough:
    // memory outside the frame may hold an address it published.
    // call [imp]; mov ecx, 1; call next; mov dword [rax], 1
    let unproved = in_frame(&[&IMPORT[..], &MOV_ECX_1].concat(), &STORE_RAX);
    let after = state_with_facts(&unproved, 20, &[(15, READS_RCX)]);
    assert!(after.unproved_call);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    // The flags after `sub rsp, 0x28` depend on RSP; `test ecx, ecx`
    // replaces them with flags of an `Unrelated` value.
    let reads_flags = ProvedCall {
        reads: Some(liveness::RegSet::gpr(Gpr::Rcx).union(liveness::RegSet::FLAGS)),
        ..READS_RCX
    };
    let flags = in_frame(&[], &STORE_RAX);
    let after = state_with_facts(&flags, 9, &[(4, reads_flags)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    let tested = in_frame(&[0x85, 0xc9], &STORE_RAX);
    let after = state_with_facts(&tested, 11, &[(6, reads_flags)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    // A stack argument the callee reads: its entry-relative bytes
    // [0x28, 0x30) are the caller's [rsp+0x20, rsp+0x28).
    let reads_argument = ProvedCall {
        stack_reads: Some((0x28, 0x30)),
        ..READS_RCX
    };
    let from_rbp = in_frame(&ARGUMENT_FROM_RBP, &STORE_RAX);
    let after = state_with_facts(&from_rbp, 14, &[(9, reads_argument)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Callee);
    let after = state_with_facts(&from_rbp, 14, &[(9, READS_RCX)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    let from_rcx = in_frame(&ARGUMENT_FROM_RCX, &STORE_RAX);
    let after = state_with_facts(&from_rcx, 14, &[(9, reads_argument)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
}

/// A closed writer is proved only through an isolated call: it then
/// publishes nothing and leaves the stack-argument slots stored for it, so
/// a pointer reloaded from one is `Unrelated`. Without the facts, or with a
/// frame-dependent input, it is an unproved call.
#[test]
fn a_closed_writer_is_proved_only_through_an_isolated_call() {
    // mov [rsp+0x20], rcx; call next; mov rax, [rsp+0x20]; mov dword [rax], 1
    let code = in_frame(
        &ARGUMENT_FROM_RCX,
        &[&RAX_FROM_ARGUMENT[..], &STORE_RAX].concat(),
    );
    let writer = ProvedCall {
        writes: true,
        ..READS_RCX
    };
    let isolated = state_with_facts(&code, 19, &[(9, writer)]);
    assert!(!isolated.unproved_call);
    assert_eq!(
        isolated.stack_alias[Gpr::Rax as usize],
        StackAlias::Unrelated
    );
    let frame = frame_with_facts(&code, &[(9, writer)]);
    assert!(!frame.partial, "{:?}", frame.warnings);
    let without_facts = ProvedCall {
        reads: None,
        ..writer
    };
    let unproved = state_with_facts(&code, 19, &[(9, without_facts)]);
    assert!(unproved.unproved_call);
    assert_ne!(
        unproved.stack_alias[Gpr::Rax as usize],
        StackAlias::Unrelated
    );
    assert!(frame_with_facts(&code, &[(9, without_facts)]).partial);
    // The same writer receiving the incoming RBP:
    // mov [rsp+0x20], rcx; mov rcx, rbp; call next; ...
    let tainted = in_frame(
        &[&ARGUMENT_FROM_RCX[..], &RCX_FROM_RBP].concat(),
        &[&RAX_FROM_ARGUMENT[..], &STORE_RAX].concat(),
    );
    let after = state_with_facts(&tainted, 22, &[(12, writer)]);
    assert!(after.unproved_call);
    // A read-only callee in the same position stays proved.
    let after = state_with_facts(&tainted, 22, &[(12, READS_RCX)]);
    assert!(!after.unproved_call);
}

/// `Analysis::clean_returns`: no volatile GPR at a return holds a stack
/// address of the callee or the incoming RBP, and nothing escaped.
#[test]
fn clean_returns_reject_stack_addresses_and_the_incoming_rbp() {
    // mov rax, rcx; ret
    assert!(frame(&[0x48, 0x8b, 0xc1, 0xc3]).clean_returns);
    // lea rax, [rsp+8]; ret
    assert!(!frame(&[&LEA_RAX_8[..], &[0xc3]].concat()).clean_returns);
    // mov rax, rbp; ret
    assert!(!frame(&[0x48, 0x8b, 0xc5, 0xc3]).clean_returns);
    // mov r11, rsp; xor eax, eax; ret
    assert!(!frame(&[0x49, 0x89, 0xe3, 0x31, 0xc0, 0xc3]).clean_returns);
    // mov [rcx], rsp; xor eax, eax; ret
    assert!(!frame(&[0x48, 0x89, 0x21, 0x31, 0xc0, 0xc3]).clean_returns);
    // An unproved call, then every volatile GPR cleared:
    // call [imp]; xor eax, eax; xor ecx, ecx; xor edx, edx;
    // xor r8d, r8d; xor r9d, r9d; xor r10d, r10d; xor r11d, r11d; ret
    let cleared = [
        &IMPORT[..],
        &[0x31, 0xc0, 0x31, 0xc9, 0x31, 0xd2],
        &[
            0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xdb, 0xc3,
        ],
    ]
    .concat();
    assert!(!frame(&cleared).clean_returns);
    // A partial frame has none: jmp rax
    assert!(!frame(&[0xff, 0xe0]).clean_returns);
}

/// An import contract trusts only the declared result: after an isolated
/// call RAX is `Unrelated`, but the import's other volatile registers may
/// hold values derived from its stack pointer, so a store through RCX stays
/// unresolved. A writing import is proved only through an isolated call.
#[test]
fn an_import_contract_trusts_only_its_declared_result() {
    let import = ProvedCall {
        returns: liveness::RegSet::gpr(Gpr::Rax),
        ..READS_RCX
    };
    // sub rsp, 0x28; call next; mov dword [rax], 1; add rsp, 0x28; ret
    let code = in_frame(&[], &STORE_RAX);
    let after = state_with_facts(&code, 9, &[(4, import)]);
    assert_eq!(after.stack_alias[Gpr::Rax as usize], StackAlias::Unrelated);
    assert_eq!(after.stack_alias[Gpr::Rcx as usize], StackAlias::Callee);
    assert!(!after.unproved_call);
    assert!(!frame_with_facts(&code, &[(4, import)]).partial);
    // ...; call next; mov dword [rcx], 1; ...
    let through_rcx = in_frame(&[], &[0xc7, 0x01, 0x01, 0, 0, 0]);
    assert!(frame_with_facts(&through_rcx, &[(4, import)]).partial);
    assert!(!frame_with_facts(&through_rcx, &[(4, READS_RCX)]).partial);
    // A void import leaves no trusted result.
    let void = ProvedCall {
        returns: liveness::RegSet::EMPTY,
        ..READS_RCX
    };
    assert!(frame_with_facts(&code, &[(4, void)]).partial);
    // A writing import that receives a frame address is unproved:
    // lea rcx, [rsp+0x30]; call next; mov dword [rax], 1
    let writer = ProvedCall {
        writes: true,
        ..import
    };
    let escaped = in_frame(&LEA_RCX_30, &STORE_RAX);
    assert!(state_with_facts(&escaped, 14, &[(9, writer)]).unproved_call);
    assert!(!state_with_facts(&code, 9, &[(4, writer)]).unproved_call);
}

/// A proved byte fill of eight bytes at RCX (`ProvedCall::fill`).
const FILL_8: ProvedCall = ProvedCall {
    reads: Some(
        liveness::RegSet::gpr(Gpr::Rcx)
            .union(liveness::RegSet::gpr(Gpr::Rdx))
            .union(liveness::RegSet::gpr(Gpr::R8)),
    ),
    stack_reads: None,
    writes: true,
    returns: liveness::RegSet::gpr(Gpr::Rax),
    fill: Some(8),
};

/// sub rsp,0x48; an unproved call whose `Callee` result is stored at
/// [rsp+0x20] and [rsp+0x28]; lea rcx,[rsp+destination]; a call at +24;
/// reload [rsp+reload] into RAX and store through it.
fn fill_frame(destination: u8, reload: u8) -> Vec<u8> {
    [
        &[0x48, 0x83, 0xec, 0x48][..],
        &CALL,
        &[0x48, 0x89, 0x44, 0x24, 0x20],
        &[0x48, 0x89, 0x44, 0x24, 0x28],
        &[0x48, 0x8d, 0x4c, 0x24, destination],
        &CALL,
        &[0x48, 0x8b, 0x44, 0x24, reload],
        &STORE_RAX,
        &[0x48, 0x83, 0xc4, 0x48, 0xc3],
    ]
    .concat()
}

#[test]
fn a_proved_fill_into_the_frame_replaces_exactly_its_bytes() {
    // Dereferencing a reloaded unproved-call result is unresolved. A proved
    // fill over the slot makes it `Unrelated`; bytes past the fill keep it.
    // A destination in the call's home area or a fill past entry RSP is not
    // modeled, and a writer without the fill fact escapes its destination.
    let fill_16 = ProvedCall {
        fill: Some(16),
        ..FILL_8
    };
    let fill_40 = ProvedCall {
        fill: Some(40),
        ..FILL_8
    };
    let not_a_fill = ProvedCall {
        fill: None,
        ..FILL_8
    };
    for (label, destination, reload, proof, partial) in [
        ("filled slot", 0x20, 0x20, FILL_8, false),
        ("slot past the fill", 0x20, 0x28, FILL_8, true),
        ("both slots", 0x20, 0x28, fill_16, false),
        ("writer without the fill", 0x20, 0x20, not_a_fill, true),
        ("destination in the home area", 0x18, 0x20, fill_16, true),
        ("past entry RSP", 0x28, 0x28, fill_40, true),
    ] {
        let frame = frame_with_facts(&fill_frame(destination, reload), &[(24, proof)]);
        assert_eq!(frame.partial, partial, "{label}: {:?}", frame.warnings);
    }
}

/// sub rsp,0x48; mov rdi,r8; a call at +7; a loop that spills a byte index
/// read through the third argument and reloads it to read a local array, then
/// stores what it read through a second index computed afresh; add rsp,0x48;
/// ret. `array` is the array's RSP offset in the store.
fn indexed_loop(array: u8) -> Vec<u8> {
    [
        &[0x48, 0x83, 0xec, 0x48][..],
        &[0x4c, 0x89, 0xc7], // mov rdi,r8
        &CALL,
        &[0x0f, 0xb6, 0x07],              // +12: movzx eax,byte [rdi]
        &[0x83, 0xe0, 0x03],              // and eax,3
        &[0x48, 0x89, 0x44, 0x24, 0x40],  // mov [rsp+0x40],rax
        &[0x48, 0x8b, 0x4c, 0x24, 0x40],  // mov rcx,[rsp+0x40]
        &[0x48, 0x8b, 0x54, 0xcc, 0x20],  // mov rdx,[rsp+rcx*8+0x20]
        &[0x48, 0x89, 0x54, 0xc4, array], // mov [rsp+rax*8+array],rdx
        &[0xff, 0xce],                    // dec esi
        &[0x75, 0xe2],                    // jne +12
        &[0x48, 0x83, 0xc4, 0x48, 0xc3],
    ]
    .concat()
}

#[test]
fn an_indexed_store_with_a_proved_extent_leaves_other_locals_alone() {
    // The call leaves its home area callee-written, so the indexed load of
    // the array is `Possible`, and so is the value the loop stores back.
    // Placed only in "the locals", that store would make the spilled index
    // `Possible` on the next iteration and the load unresolved. The second
    // pass places it in [-0x28, -0x08), clear of the spill at -0x08.
    let frame = frame_with_facts(&indexed_loop(0x20), &[(7, ProvedCall::ASSUMED)]);
    assert!(!frame.partial, "{:?}", frame.warnings);
    let extents: Vec<_> = frame
        .indexed_stack_accesses
        .iter()
        .map(|access| {
            (
                access.source.va - ENTRY,
                access.entry_start,
                access.entry_end,
            )
        })
        .collect();
    assert_eq!(extents, [(28, -0x28, -0x08), (33, -0x28, -0x08)]);
    // A store whose extent reaches the spill slot leaves its reload
    // `Possible`.
    let frame = frame_with_facts(&indexed_loop(0x28), &[(7, ProvedCall::ASSUMED)]);
    assert!(frame.partial);
}

#[test]
fn the_argument_flow_places_approved_indexed_accesses_in_their_extents() {
    // The renderer's argument flow starts from the same lattice as the
    // strict frame's first pass, so without the approved extents its reload
    // of the spilled index is `Possible`, the load is unresolved, and no
    // argument access is collected.
    let calls = BTreeMap::from([(ENTRY + 7, ProvedCall::ASSUMED)]);
    let function = lift(&indexed_loop(0x20));
    let frame = recover_with(&function, Ok(None), Some(&calls), Cancellation::NEVER)
        .unwrap()
        .0;
    assert!(!frame.partial, "{:?}", frame.warnings);
    let layout = flow::Layout::new(&function, Cancellation::NEVER).unwrap();
    let reads = |approved: &[IndexedStackAccess]| {
        c_buffer_argument_reads(
            &layout,
            approved,
            &|_| None,
            &|_| None,
            &|_| false,
            Some(&calls),
            Cancellation::NEVER,
        )
        .unwrap()
        .iter()
        .map(|read| (read.source.va - ENTRY, read.width))
        .collect::<Vec<_>>()
    };
    assert_eq!(reads(&frame.indexed_stack_accesses), [(12, Width::W8)]);
    assert_eq!(reads(&[]), []);
}

/// sub rsp,0x48; lea rcx,[rsp+0x20]; a call at +9; <after>; add rsp,0x48; ret
fn fill_then(after: &[u8]) -> Vec<u8> {
    [
        &[0x48, 0x83, 0xec, 0x48][..],
        &[0x48, 0x8d, 0x4c, 0x24, 0x20],
        &CALL,
        after,
        &[0x48, 0x83, 0xc4, 0x48, 0xc3],
    ]
    .concat()
}

#[test]
fn a_proved_fill_returns_its_destination_and_claims_nothing_else() {
    let code = fill_then(&NOP5);
    let state = state_with_facts(&code, 14, &[(9, FILL_8)]);
    assert_eq!(
        state.stack_alias[Gpr::Rax as usize],
        StackAlias::Exact(-0x28)
    );
    for register in [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9, Gpr::R10, Gpr::R11] {
        assert_eq!(
            state.stack_alias[register as usize],
            StackAlias::Possible,
            "{register:?}"
        );
    }
    assert_eq!(state.flags, StackAlias::Possible);
    assert!(!state.unproved_call);
    assert!(state.escaped.is_empty());
    assert_eq!(state.contents.load(-0x28, -0x20), StackAlias::Unrelated);
    // Without the fill fact the writer is unproved and its destination escapes.
    let state = state_with_facts(
        &code,
        14,
        &[(
            9,
            ProvedCall {
                fill: None,
                ..FILL_8
            },
        )],
    );
    assert!(state.unproved_call);
    assert!(!state.escaped.is_empty());
}

#[test]
fn clean_return_registers_are_per_register() {
    // After a fill only a replaced RAX is `Unrelated` at the return.
    let frame = frame_with_facts(&fill_then(&[0xb8, 1, 0, 0, 0]), &[(9, FILL_8)]); // mov eax,1
    assert!(!frame.partial, "{:?}", frame.warnings);
    assert_eq!(
        frame.clean_return_registers,
        liveness::RegSet::gpr(Gpr::Rax)
    );
    assert!(!frame.clean_returns);
    // The fill's own result is the frame address it filled.
    let frame = frame_with_facts(&fill_then(&[]), &[(9, FILL_8)]);
    assert_eq!(frame.clean_return_registers, liveness::RegSet::EMPTY);
    // An unproved call leaves no clean register, even one replaced later.
    let frame = frame_with_facts(&fill_then(&[0xb8, 1, 0, 0, 0]), &[]);
    assert_eq!(frame.clean_return_registers, liveness::RegSet::EMPTY);
}
