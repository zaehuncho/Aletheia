//! Pointer provenance through joins and frame-slot reloads (decompiler
//! completion map P1.1): the walk that admits memory accesses outside the
//! promoted frame.

use super::lifted_integers::{
    assert_refused, assert_refused_at, assert_stack_refused, c_view, walk_admissions,
    with_private_argument_slot,
};
use super::*;

/// `uint32_t sum(const uint8_t *p, uint32_t n)` with `p` spilled to a
/// private slot and reloaded, then advanced by `step` in a loop: the cursor
/// reaches each read through a phi.
fn cursor_sum(step: &[u8]) -> Vec<u8> {
    let mut body = vec![
        0x44, 0x0f, 0xb6, 0x01, // loop: movzx r8d, byte ptr [rcx]
        0x44, 0x01, 0xc0, // add eax, r8d
    ];
    body.extend_from_slice(step);
    body.extend_from_slice(&[0xff, 0xca]); // dec edx
    let back = -i8::try_from(body.len() + 2).unwrap();
    body.extend_from_slice(&[0x75, back as u8]); // jnz loop
    let mut code = vec![
        0x31,
        0xc0, // xor eax, eax
        0x85,
        0xd2, // test edx, edx
        0x74,
        u8::try_from(body.len()).unwrap(), // je done
    ];
    code.extend(body);
    with_private_argument_slot(&code)
}

/// `uint32_t sum(const uint32_t *p, uint32_t n)`, `n >= 1`, as a debug build
/// keeps it: `p` lives in its home slot, advances there with `step`, and is
/// reloaded before each read. `setup` runs once after the prologue.
fn home_slot_sum(setup: &[u8], step: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], rcx
        0x89, 0x54, 0x24, 0x10, // mov [rsp+16], edx
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0xc7, 0x04, 0x24, 0, 0, 0, 0, // mov dword ptr [rsp], 0
    ];
    code.extend_from_slice(setup);
    let mut body = vec![
        0x48, 0x8b, 0x44, 0x24, 0x20, // loop: mov rax, [rsp+32]
        0x8b, 0x00, // mov eax, [rax]
        0x01, 0x04, 0x24, // add [rsp], eax
    ];
    body.extend_from_slice(step);
    body.extend_from_slice(&[
        0x8b, 0x44, 0x24, 0x28, // mov eax, [rsp+40]
        0xff, 0xc8, // dec eax
        0x89, 0x44, 0x24, 0x28, // mov [rsp+40], eax
        0x85, 0xc0, // test eax, eax
    ]);
    let back = -i8::try_from(body.len() + 2).unwrap();
    body.extend_from_slice(&[0x75, back as u8]); // jnz loop
    code.extend(body);
    code.extend_from_slice(&[
        0x8b, 0x04, 0x24, // mov eax, [rsp]
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24; ret
    ]);
    code
}

const ADD_FOUR_IN_PLACE: [u8; 6] = [0x48, 0x83, 0x44, 0x24, 0x20, 4]; // add qword ptr [rsp+32], 4

/// The read in [`cursor_sum`] and [`chained_cursor_sum`].
const CURSOR_READ: [u8; 4] = [0x44, 0x0f, 0xb6, 0x01]; // movzx r8d, byte ptr [rcx]

/// The read in [`home_slot_sum`].
const HOME_READ: [u8; 2] = [0x8b, 0x00]; // mov eax, [rax]

#[track_caller]
fn assert_replays(code: &[u8], needle: &str, count: impl Fn(u32) -> u64) {
    let (view, refusal) = c_view(code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    assert!(view.source.contains(needle), "{}", view.source);
    replay_returning_bytes(code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let input = (0..64_u32)
            .map(|offset| (seed * 7 + offset * 13) as u8)
            .collect();
        machine.map_memory(0x9000, input, false).unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, count(seed));
        // A defined frame register, so a frame-pointer prologue can save it.
        machine.set_register(Gpr::Rbp, 0x5150);
        machine
    });
}

#[test]
fn c_follows_a_loop_carried_cursor_through_its_phi() {
    // inc rcx: the argument-cursor proof admits a constant stride.
    assert_replays(&cursor_sum(&[0x48, 0xff, 0xc1]), "load_u8(", |seed| {
        u64::from(seed % 9)
    });
    // add rcx, rdx: a variable stride reaches the walk, where every input of
    // the loop phi carries the entry pointer.
    let code = cursor_sum(&[0x48, 0x01, 0xd1]);
    assert_replays(&code, "load_u8(", |seed| u64::from(seed % 9));
    assert!(walk_admissions(&code) > 0);
    for step in [
        &[0x31, 0xc9, 0x90][..],             // xor ecx, ecx: a constant input
        &[0x48, 0x29, 0xc9][..],             // sub rcx, rcx: a constant input
        &[0x48, 0x8d, 0x0d, 0, 0, 0, 0][..], // lea rcx, [rip]: an image address
        &[0x48, 0x83, 0xc9, 1][..],          // or rcx, 1: a bitwise step
    ] {
        assert_refused_at(&cursor_sum(step), &CURSOR_READ);
    }
    // mov rcx, rsp: the frame address escapes, which frame recovery
    // already refuses.
    assert_eq!(
        assert_refused(&cursor_sum(&[0x48, 0x89, 0xe1])),
        CRefusal::PartialFrame
    );
}

/// `uint8_t last(const uint8_t *p, uint32_t n)`, `n >= 1`, with the loop at
/// the entry block: each pass spills the cursor to its home slot and reads
/// through the reload, so the slot's write stores the cursor's phi at the
/// entry, which also merges the caller's value.
fn entry_loop(spill: &[u8], step: &[u8]) -> Vec<u8> {
    let mut code = spill.to_vec();
    code.extend_from_slice(&[
        0x48, 0x8b, 0x44, 0x24, 8, // mov rax, [rsp+8]
        0x0f, 0xb6, 0x00, // movzx eax, byte ptr [rax]
    ]);
    code.extend_from_slice(step);
    code.extend_from_slice(&[0xff, 0xca]); // dec edx
    let back = -i8::try_from(code.len() + 2).unwrap();
    code.extend_from_slice(&[0x75, back as u8, 0xc3]); // jnz entry; ret
    code
}

const SPILL_RCX: [u8; 5] = [0x48, 0x89, 0x4c, 0x24, 8]; // mov [rsp+8], rcx

#[test]
fn c_follows_a_cursor_loop_at_the_entry_block() {
    // inc rcx: the argument-cursor proof already admits a constant stride.
    // add rcx, rdx: a variable stride reaches the walk, where the entry
    // value and every back-edge value carry provenance.
    for step in [&[0x48, 0xff, 0xc1][..], &[0x48, 0x01, 0xd1][..]] {
        let code = entry_loop(&SPILL_RCX, step);
        assert_replays(&code, "load_u8(", |seed| 1 + u64::from(seed % 8));
    }
    assert!(walk_admissions(&entry_loop(&SPILL_RCX, &[0x48, 0x01, 0xd1])) > 0);
    let read = [0x0f, 0xb6, 0x00]; // movzx eax, byte ptr [rax]
    // mov ecx, 0x9000: the back edge replaces the cursor with a constant.
    assert_refused_at(&entry_loop(&SPILL_RCX, &[0xb9, 0, 0x90, 0, 0]), &read);
    // A cursor in R10, which the caller does not pass.
    let code = entry_loop(
        &[0x4c, 0x89, 0x54, 0x24, 8], // mov [rsp+8], r10
        &[0x49, 0xff, 0xc2],          // inc r10
    );
    assert_refused_at(&code, &read);
}

#[test]
fn c_follows_a_pointer_reloaded_from_its_home_slot() {
    // Every write reaching the reload stores the entry pointer or adds to
    // it in place, with an immediate or with any register.
    for step in [
        &ADD_FOUR_IN_PLACE[..],
        &[
            0x41, 0xb8, 4, 0, 0, 0, // mov r8d, 4
            0x4c, 0x01, 0x44, 0x24, 0x20, // add [rsp+32], r8
        ][..],
    ] {
        let code = home_slot_sum(&[], step);
        assert_replays(&code, "load_u32(", |seed| 1 + u64::from(seed % 8));
        assert!(walk_admissions(&code) > 0);
    }
}

#[test]
fn c_refuses_reloads_of_slots_without_pointer_provenance() {
    let refused = [
        // A constant stored over the spilled pointer.
        home_slot_sum(
            &[0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0x90, 0, 0], // mov qword ptr [rsp+32], 0x9000
            &ADD_FOUR_IN_PLACE,
        ),
        // A bitwise update in place.
        home_slot_sum(&[], &[0x48, 0x83, 0x4c, 0x24, 0x20, 4]), // or qword ptr [rsp+32], 4
        // A partial overwrite of the slot.
        home_slot_sum(
            &[],
            &[
                0x48, 0x83, 0x44, 0x24, 0x20, 4, // add qword ptr [rsp+32], 4
                0x89, 0x44, 0x24, 0x20, // mov [rsp+32], eax
            ],
        ),
        // An image address stored in the slot.
        home_slot_sum(
            &[],
            &[
                0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
                0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
            ],
        ),
    ];
    for (case, code) in refused.into_iter().enumerate() {
        if case == 2 {
            // The plan refuses a frame whose local is partly overwritten
            // before the walk runs.
            assert_eq!(assert_stack_refused(&code), None);
        } else {
            assert_refused_at(&code, &HOME_READ);
        }
    }
}

#[test]
fn c_refuses_pointers_mixed_with_image_addresses() {
    // A clean value added to the entry pointer keeps its provenance.
    for setup in [
        &[
            0x31, 0xc0, // xor eax, eax
            0x48, 0x01, 0xc8, // add rax, rcx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0, // mov qword ptr [rsp+32], 0
            0x48, 0x01, 0x4c, 0x24, 0x20, // add [rsp+32], rcx
        ][..],
        // A clean offset built in place in another slot.
        &[
            0x48, 0xc7, 0x44, 0x24, 8, 0, 0, 0, 0, // mov qword ptr [rsp+8], 0
            0xb8, 4, 0, 0, 0, // mov eax, 4
            0x48, 0x01, 0x44, 0x24, 8, // add [rsp+8], rax
            0x48, 0x8b, 0x44, 0x24, 8, // mov rax, [rsp+8]
            0x48, 0x01, 0x44, 0x24, 0x20, // add [rsp+32], rax
        ][..],
    ] {
        let code = home_slot_sum(setup, &ADD_FOUR_IN_PLACE);
        assert_replays(&code, "load_u32(", |seed| 1 + u64::from(seed % 8));
        assert!(walk_admissions(&code) > 0);
    }
    let refused = [
        // An image address plus the pointer, in a register and in place.
        &[
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
            0x48, 0x01, 0xc8, // add rax, rcx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
            0x48, 0x01, 0x4c, 0x24, 0x20, // add [rsp+32], rcx
        ][..],
        // A clean value minus the pointer, in a register and in place.
        &[
            0x31, 0xc0, // xor eax, eax
            0x48, 0x29, 0xc8, // sub rax, rcx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x48, 0xc7, 0x44, 0x24, 0x20, 0, 0, 0, 0, // mov qword ptr [rsp+32], 0
            0x48, 0x29, 0x4c, 0x24, 0x20, // sub [rsp+32], rcx
        ][..],
        // The pointer's low byte over an image address.
        &[
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
            0x88, 0xc8, // mov al, cl
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        // An image address with its low byte replaced, as an offset.
        &[
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
            0xb0, 0, // mov al, 0
            0x48, 0x01, 0xc8, // add rax, rcx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        // An image address added in place to another slot, which then
        // offsets the pointer.
        &[
            0x48, 0xc7, 0x44, 0x24, 8, 0, 0, 0, 0, // mov qword ptr [rsp+8], 0
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
            0x48, 0x01, 0x44, 0x24, 8, // add [rsp+8], rax
            0x48, 0x8b, 0x44, 0x24, 8, // mov rax, [rsp+8]
            0x48, 0x01, 0x44, 0x24, 0x20, // add [rsp+32], rax
        ][..],
        // The pointer truncated to 32 bits by a copy, a sign extension of its
        // low half, a 32-bit addition, and a 32-bit load.
        &[
            0x89, 0xc8, // mov eax, ecx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x48, 0x63, 0xc1, // movsxd rax, ecx
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x48, 0x89, 0xc8, // mov rax, rcx
            0x83, 0xc0, 4, // add eax, 4
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
        &[
            0x8b, 0x01, // mov eax, [rcx]
            0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        ][..],
    ];
    for setup in refused {
        assert_refused_at(&home_slot_sum(setup, &ADD_FOUR_IN_PLACE), &HOME_READ);
    }
}

#[test]
fn c_refuses_slots_the_entry_value_or_an_unknown_write_reaches() {
    let mut never_spilled = home_slot_sum(&[], &ADD_FOUR_IN_PLACE);
    never_spilled[..5].copy_from_slice(&[0x90; 5]);
    for code in [
        // The caller's home area: no write of this function reaches.
        never_spilled,
        // A store through the argument between the spill and the reload.
        home_slot_sum(&[0xc7, 0x01, 0, 0, 0, 0], &ADD_FOUR_IN_PLACE), // mov dword ptr [rcx], 0
    ] {
        assert_refused_at(&code, &HOME_READ);
    }
}

/// [`cursor_sum`] with a variable stride and the cursor copied through R10
/// `pairs` times before the loop.
fn chained_cursor_sum(pairs: usize) -> Vec<u8> {
    let mut code = vec![0x31, 0xc0]; // xor eax, eax
    for _ in 0..pairs {
        code.extend_from_slice(&[
            0x49, 0x89, 0xca, // mov r10, rcx
            0x4c, 0x89, 0xd1, // mov rcx, r10
        ]);
    }
    code.extend_from_slice(&[
        0x85, 0xd2, // test edx, edx
        0x74, 14, // je done
        0x44, 0x0f, 0xb6, 0x01, // loop: movzx r8d, byte ptr [rcx]
        0x44, 0x01, 0xc0, // add eax, r8d
        0x48, 0x01, 0xd1, // add rcx, rdx
        0xff, 0xca, // dec edx
        0x75, 0xf2, // jnz loop
    ]);
    with_private_argument_slot(&code)
}

#[test]
fn c_refuses_a_walk_past_its_budget() {
    let code = chained_cursor_sum(4);
    assert_replays(&code, "load_u8(", |seed| 1 + u64::from(seed % 8));
    assert!(walk_admissions(&code) > 0);
    assert_refused_at(&chained_cursor_sum(40), &CURSOR_READ);
}

/// `uint32_t sum(const uint8_t *p, uint32_t n)`, `n >= 1`, reading `p[i]`
/// and `p[i + 1]`. The loop's entry edge comes from a block placed after
/// it, so the walk meets the back edge first. `reset` runs there.
fn late_entry_sum(reset: [u8; 2]) -> Vec<u8> {
    let mut code = vec![
        0x31, 0xc0, // xor eax, eax
        0xeb, 0x17, // jmp setup
        0x44, 0x0f, 0xb6, 0x01, // loop: movzx r8d, byte ptr [rcx]
        0x48, 0xff, 0xc1, // inc rcx
        0x44, 0x0f, 0xb6, 0x09, // movzx r9d, byte ptr [rcx]
        0x44, 0x01, 0xc0, // add eax, r8d
        0x44, 0x01, 0xc8, // add eax, r9d
        0xff, 0xca, // dec edx
        0x75, 0xeb, // jnz loop
        0xeb, 0x04, // jmp done
    ];
    code.extend_from_slice(&reset); // setup
    code.extend_from_slice(&[0xeb, 0xe5]); // jmp loop
    with_private_argument_slot(&code)
}

#[test]
fn c_refuses_a_join_whose_cycle_alone_carries_provenance() {
    assert_replays(&late_entry_sum([0x90, 0x90]), "load_u8(", |seed| {
        1 + u64::from(seed % 8)
    });
    // xor ecx, ecx: with P = phi(Q, 0) and Q = P + 1, the back edge proves Q
    // only under the assumption P, which the constant then refutes. Neither
    // read may keep that assumption.
    assert_refused_at(&late_entry_sum([0x31, 0xc9]), &CURSOR_READ);
}

/// [`cursor_sum`] with the cursor spilled below RBP, as a frame-pointer
/// build keeps it.
fn frame_pointer_sum(step: [u8; 3]) -> Vec<u8> {
    let mut code = vec![
        0x55, // push rbp
        0x48, 0x89, 0xe5, // mov rbp, rsp
        0x48, 0x83, 0xec, 0x10, // sub rsp, 16
        0x48, 0x89, 0x4d, 0xf8, // mov [rbp-8], rcx
        0x31, 0xc0, // xor eax, eax
        0x85, 0xd2, // test edx, edx
        0x74, 22, // je done
        0x4c, 0x8b, 0x45, 0xf8, // loop: mov r8, [rbp-8]
        0x45, 0x0f, 0xb6, 0x08, // movzx r9d, byte ptr [r8]
        0x44, 0x01, 0xc8, // add eax, r9d
    ];
    code.extend_from_slice(&step);
    code.extend_from_slice(&[
        0x4c, 0x89, 0x45, 0xf8, // mov [rbp-8], r8
        0xff, 0xca, // dec edx
        0x75, 0xea, // jnz loop
        0x48, 0x89, 0xec, // done: mov rsp, rbp
        0x5d, 0xc3, // pop rbp; ret
    ]);
    code
}

#[test]
fn c_follows_a_pointer_reloaded_through_the_frame_pointer() {
    // add r8, rdx: a variable stride, so only the walk can admit the read.
    let code = frame_pointer_sum([0x49, 0x01, 0xd0]);
    assert_replays(&code, "load_u8(", |seed| 1 + u64::from(seed % 8));
    assert!(walk_admissions(&code) > 0);
    // xor r8d, r8d: the slot's back-edge write stores a constant.
    assert_refused_at(
        &frame_pointer_sum([0x45, 0x31, 0xc0]),
        &[0x45, 0x0f, 0xb6, 0x08], // movzx r9d, byte ptr [r8]
    );
}

#[test]
fn c_needs_one_unscaled_pointer_register_and_clean_other_parts() {
    // movzx eax, byte ptr [rax+rcx] after xor eax, eax: a clean base and
    // the entry pointer as the index.
    let code = with_private_argument_slot(&[0x31, 0xc0, 0x0f, 0xb6, 0x04, 0x08]);
    assert_replays(&code, "load_u8(", |_| 0);
    assert!(walk_admissions(&code) > 0);
    for (body, read) in [
        // A scaled pointer: movzx eax, byte ptr [rax+rcx*2].
        (
            &[0x31, 0xc0, 0x0f, 0xb6, 0x04, 0x48][..],
            &[0x0f, 0xb6, 0x04, 0x48][..],
        ),
        // A 32-bit address truncates the pointer: movzx eax, byte ptr [eax+ecx].
        (
            &[0x31, 0xc0, 0x67, 0x0f, 0xb6, 0x04, 0x08][..],
            &[0x67, 0x0f, 0xb6, 0x04, 0x08][..],
        ),
        // An image address as the other register: movzx eax, byte ptr [rcx+rax].
        (
            &[
                0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [rip]
                0x0f, 0xb6, 0x04, 0x01, // movzx eax, byte ptr [rcx+rax]
            ][..],
            &[0x0f, 0xb6, 0x04, 0x01][..],
        ),
    ] {
        assert_refused_at(&with_private_argument_slot(body), read);
    }
}

/// `uint8_t pick(const uint8_t *p, uint32_t i)` choosing `p` or `second`
/// from a two-pointer stack array through its captured address.
fn captured_array_read(second: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x83, 0xec, 0x38, // sub rsp, 0x38
        0x48, 0x89, 0x4c, 0x24, 0x10, // mov [rsp+0x10], rcx
    ];
    code.extend_from_slice(second);
    code.extend_from_slice(&[
        0x83, 0xe2, 1, // and edx, 1
        0x48, 0x8d, 0x44, 0x24, 0x10, // lea rax, [rsp+0x10]
        0x4c, 0x8b, 0x04, 0xd0, // mov r8, [rax+rdx*8]
        0x41, 0x0f, 0xb6, 0x00, // movzx eax, byte ptr [r8]
        0x48, 0x83, 0xc4, 0x38, 0xc3, // add rsp, 0x38; ret
    ]);
    code
}

#[test]
fn c_reads_pointers_loaded_through_captured_frame_addresses_as_frame_loads() {
    // The array read goes through a captured frame address, so the loaded
    // value is frame contents, not a root: an image address stored in the
    // array must not pass as a pointer.
    for second in [
        &[0x48, 0x89, 0x4c, 0x24, 0x18][..], // mov [rsp+0x18], rcx
        &[
            0x4c, 0x8d, 0x0d, 0, 0, 0, 0, // lea r9, [rip]
            0x4c, 0x89, 0x4c, 0x24, 0x18, // mov [rsp+0x18], r9
        ][..],
    ] {
        let code = captured_array_read(second);
        let read = ENTRY + code.len() as u64 - 9;
        assert_eq!(assert_stack_refused(&code), Some(read));
    }
}

/// `uint32_t sum(const uint8_t *p, uint32_t n)` as a debug build keeps it:
/// `p` and `n` in their home slots and `i` a 32-bit local, reloaded as the
/// index of every read. `init` sets `i` and the sum.
fn int_index_sum(init: [u8; 10]) -> Vec<u8> {
    let mut code = vec![
        0x89, 0x54, 0x24, 0x10, // mov [rsp+16], edx
        0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], rcx
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
    ];
    code.extend_from_slice(&init);
    code.extend_from_slice(&[
        0xeb, 8, // jmp test
        0x8b, 0x04, 0x24, // next: mov eax, [rsp]
        0xff, 0xc0, // inc eax
        0x89, 0x04, 0x24, // mov [rsp], eax
        0x8b, 0x44, 0x24, 0x28, // test: mov eax, [rsp+40]
        0x39, 0x04, 0x24, // cmp [rsp], eax
        0x73, 0x11, // jae done
        0x8b, 0x04, 0x24, // mov eax, [rsp]
        0x48, 0x8b, 0x4c, 0x24, 0x20, // mov rcx, [rsp+32]
        0x0f, 0xb6, 0x04, 0x01, // movzx eax, byte ptr [rcx+rax]
        0x41, 0x01, 0xc0, // add r8d, eax
        0xeb, 0xde, // jmp next
        0x44, 0x89, 0xc0, // done: mov eax, r8d
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24; ret
    ]);
    code
}

#[test]
fn c_indexes_a_pointer_with_a_32_bit_local() {
    // mov dword ptr [rsp], 0; xor r8d, r8d: the index reloads a clean local
    // of its own width, which the walk follows to its writes.
    let code = int_index_sum([0xc7, 0x04, 0x24, 0, 0, 0, 0, 0x45, 0x31, 0xc0]);
    assert_replays(&code, "load_u8(", |seed| u64::from(seed % 9));
    assert!(walk_admissions(&code) > 0);
    // lea rax, [rip]; mov [rsp], eax: the index starts as the low half of an
    // image address.
    assert_refused_at(
        &int_index_sum([0x48, 0x8d, 0x05, 0, 0, 0, 0, 0x89, 0x04, 0x24]),
        &[0x0f, 0xb6, 0x04, 0x01], // movzx eax, byte ptr [rcx+rax]
    );
}

/// `uint32_t skip_sum(const uint8_t *p, uint64_t n)` as a debug build keeps
/// it, reading `p[i + 1]` while `i < n`, so no argument bound proves the
/// read: the 64-bit index local advances by 1, 2 or 4 on three branches, so
/// three writes besides its initialization reach every reload.
const SEVERAL_WRITERS: [u8; 112] = [
    0x48, 0x89, 0x54, 0x24, 0x10, // mov [rsp+16], rdx
    0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], rcx
    0x48, 0x83, 0xec, 0x18, // sub rsp, 24
    0x48, 0xc7, 4, 0x24, 0, 0, 0, 0, // mov qword ptr [rsp], 0
    0x45, 0x31, 0xc0, // xor r8d, r8d
    0x48, 0x8b, 0x44, 0x24, 0x28, // loop: mov rax, [rsp+40]
    0x48, 0x39, 4, 0x24, // cmp [rsp], rax
    0x73, 0x44, // jae done
    0x48, 0x8b, 4, 0x24, // mov rax, [rsp]
    0x48, 0x8b, 0x4c, 0x24, 0x20, // mov rcx, [rsp+32]
    0x48, 1, 0xc1, // add rcx, rax
    0x0f, 0xb6, 0x41, 1, // movzx eax, byte ptr [rcx+1]
    0x41, 1, 0xc0, // add r8d, eax
    0xa8, 3, // test al, 3
    0x74, 0x1f, // jz by4
    0xa8, 1, // test al, 1
    0x74, 0x0d, // jz by2
    0x48, 0x8b, 4, 0x24, // mov rax, [rsp]
    0x48, 0xff, 0xc0, // inc rax
    0x48, 0x89, 4, 0x24, // mov [rsp], rax
    0xeb, 0xcd, // jmp loop
    0x48, 0x8b, 4, 0x24, // by2: mov rax, [rsp]
    0x48, 0x83, 0xc0, 2, // add rax, 2
    0x48, 0x89, 4, 0x24, // mov [rsp], rax
    0xeb, 0xbf, // jmp loop
    0x48, 0x8b, 4, 0x24, // by4: mov rax, [rsp]
    0x48, 0x83, 0xc0, 4, // add rax, 4
    0x48, 0x89, 4, 0x24, // mov [rsp], rax
    0xeb, 0xb1, // jmp loop
    0x44, 0x89, 0xc0, // done: mov eax, r8d
    0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24; ret
];

#[test]
fn c_proves_an_index_local_with_several_writers_within_the_budget() {
    // Every reload of the index asks the same questions of the same writes.
    // Kept results answer the repeats; without them the proof revisits the
    // three loop writers in every order and runs out of steps.
    assert_replays(&SEVERAL_WRITERS, "load_u8(", |seed| u64::from(seed % 9));
    assert!(walk_admissions(&SEVERAL_WRITERS) > 0);
}

/// A loop over three joins of RCX: `A = phi(B2, setup)` at the head, where
/// the setup block placed after the loop runs `setup`; `B1 = phi(A, A + 1)`;
/// `B2 = phi(B1, r9)`. The read takes `A` as its base and `B2` as its index.
fn provisional_joins(setup: [u8; 2]) -> Vec<u8> {
    let mut code = vec![
        0x31, 0xc0, // xor eax, eax
        0xeb, 0x24, // jmp setup
        0x49, 0x89, 0xcb, // loop: mov r11, rcx
        0xf6, 0xc2, 1, // test dl, 1
        0x74, 3, // jz join1
        0x48, 0xff, 0xc1, // inc rcx
        0xf6, 0xc2, 2, // join1: test dl, 2
        0x74, 3, // jz join2
        0x4c, 0x89, 0xc9, // mov rcx, r9
        0x49, 0x89, 0xca, // join2: mov r10, rcx
        0x47, 0x0f, 0xb6, 0x04, 0x13, // movzx r8d, byte ptr [r11+r10]
        0x44, 0x01, 0xc0, // add eax, r8d
        0xff, 0xca, // dec edx
        0x75, 0xde, // jnz loop
        0xeb, 4, // jmp done
    ];
    code.extend_from_slice(&setup); // setup
    code.extend_from_slice(&[0xeb, 0xd8]); // jmp loop
    with_private_argument_slot(&code)
}

#[test]
fn c_drops_results_proved_under_an_assumption_that_fails() {
    // nop; nop: A enters as the caller's pointer, so the base is a pointer
    // and the index clean.
    let code = provisional_joins([0x90, 0x90]);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert!(walk_admissions(&code) > 0);
    // xor ecx, ecx: A enters as 0. Proving the base proves B2 under the
    // assumption A on the way, then refutes A. The index is then asked
    // whether B2 is a pointer, and must not reuse that proof.
    let code = provisional_joins([0x31, 0xc9]);
    let read = ENTRY + 12 + 26;
    assert_eq!(assert_stack_refused(&code), Some(read));
}

/// Two nested loops over joins of RCX: the outer head `A = phi(Y, Z, setup)`,
/// where the setup block placed after the loops runs `setup`; the inner head
/// `Y = phi(A, X)`; `X = phi(Y, Y + 1)`; and after the inner loop
/// `Z = phi(X, X + 2)`. The read takes `A` as its base and `Z` as its index.
fn nested_provisional_joins(setup: [u8; 2]) -> Vec<u8> {
    let mut code = vec![
        0x31, 0xc0, // xor eax, eax
        0xeb, 0x33, // jmp setup
        0xff, 0xca, // back: dec edx
        0x75, 2, // jnz outer
        0xeb, 0x31, // jmp done
        0x49, 0x89, 0xcb, // outer: mov r11, rcx
        0xf6, 0xc2, 8, // inner: test dl, 8
        0x74, 0xf2, // jz back
        0xf6, 0xc2, 1, // test dl, 1
        0x74, 3, // jz join
        0x48, 0xff, 0xc1, // inc rcx
        0xff, 0xca, // join: dec edx
        0x75, 0xef, // jnz inner
        0xa8, 4, // test al, 4
        0x74, 4, // jz exit
        0x48, 0x83, 0xc1, 2, // add rcx, 2
        0x49, 0x89, 0xca, // exit: mov r10, rcx
        0x47, 0x0f, 0xb6, 0x04, 0x13, // movzx r8d, byte ptr [r11+r10]
        0x44, 0x01, 0xc0, // add eax, r8d
        0x85, 0xc0, // test eax, eax
        0x75, 0xd5, // jnz outer
        0xeb, 4, // jmp done
    ];
    code.extend_from_slice(&setup); // setup
    code.extend_from_slice(&[0xeb, 0xcf]); // jmp outer
    with_private_argument_slot(&code)
}

#[test]
fn c_drops_results_resting_on_a_failed_assumption_through_another_query() {
    let code = nested_provisional_joins([0x90, 0x90]);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert!(walk_admissions(&code) > 0);
    // xor ecx, ecx: proving the base meets Y, then X resting only on Y, then
    // Y resting on A; Z then rests on A only through the kept proof of X.
    // A fails, and the index must not reuse X or Z.
    let code = nested_provisional_joins([0x31, 0xc9]);
    let read = ENTRY + 12 + 41;
    assert_eq!(assert_stack_refused(&code), Some(read));
}

/// `uint8_t pick(const uint8_t *p, ...)` reading `p[c]` for a 0-or-1 `c`
/// that `setup` computes from flags.
fn flag_index_read(setup: &[u8]) -> Vec<u8> {
    let mut code = vec![0x31, 0xc0]; // xor eax, eax
    code.extend_from_slice(setup);
    code.extend_from_slice(&FLAG_READ);
    with_private_argument_slot(&code)
}

const FLAG_READ: [u8; 4] = [0x0f, 0xb6, 0x04, 0x01]; // movzx eax, byte ptr [rcx+rax]
const TEST_DL: [u8; 3] = [0xf6, 0xc2, 1]; // test dl, 1
const TEST_IMAGE: [u8; 11] = [
    0x4c, 0x8d, 0x05, 0, 0, 0, 0, // lea r8, [rip]
    0x41, 0xf6, 0xc0, 1, // test r8b, 1
];
const SETNZ_AL: [u8; 3] = [0x0f, 0x95, 0xc0]; // setnz al
const CMOVNZ_EAX: [u8; 10] = [
    0x41, 0xb9, 1, 0, 0, 0, // mov r9d, 1
    0x41, 0x0f, 0x45, 0xc1, // cmovnz eax, r9d
];

#[test]
fn c_needs_clean_flags_for_conditional_values() {
    // Flags from the caller's count select the index.
    for setup in [
        [&TEST_DL[..], &SETNZ_AL[..]].concat(),
        [&TEST_DL[..], &CMOVNZ_EAX[..]].concat(),
    ] {
        let code = flag_index_read(&setup);
        assert_replays(&code, "load_u8(", u64::from);
        assert!(walk_admissions(&code) > 0);
    }
    // Flags from an image address's low bit carry that bit into the index.
    for setup in [
        [&TEST_IMAGE[..], &SETNZ_AL[..]].concat(),
        [&TEST_IMAGE[..], &CMOVNZ_EAX[..]].concat(),
    ] {
        assert_refused_at(&flag_index_read(&setup), &FLAG_READ);
    }
}

#[test]
fn c_needs_a_64_bit_load_for_a_pointer() {
    // movzx eax, byte ptr [rax+rdx] after mov edx, edx: the truncated count
    // is clean and no pointer, so only RAX can carry the provenance.
    let read = [0x0f, 0xb6, 0x04, 0x10];
    let indexed =
        |load: &[u8]| with_private_argument_slot(&[load, &[0x89, 0xd2][..], &read].concat());
    // mov rax, [rcx]: a pointer the caller's memory holds.
    let code = indexed(&[0x48, 0x8b, 0x01]);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert!(walk_admissions(&code) > 0);
    // Narrow loads, extended, are no pointers.
    for load in [
        &[0x48, 0x63, 0x01][..],       // movsxd rax, dword ptr [rcx]
        &[0x48, 0x0f, 0xb7, 0x01][..], // movzx rax, word ptr [rcx]
        &[0x48, 0x0f, 0xb6, 0x01][..], // movzx rax, byte ptr [rcx]
    ] {
        assert_refused_at(&indexed(load), &read);
    }
}
