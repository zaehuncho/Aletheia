//! C previews of lifted integer effects and constant register indices.

use super::*;

pub(super) fn c_view(code: &[u8]) -> (DecompiledFunction, Option<CRefusal>) {
    let (ir, decoded) = lift_bytes(code, &[ENTRY], Vec::new());
    let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    render_with_imports(
        "func_1000",
        &ir,
        (&frame, &stack),
        &decoded,
        None,
        (&ImportSlots::default(), Some(Renderer::C), None),
        Cancellation::NEVER,
    )
    .unwrap()
}

#[track_caller]
fn assert_c(code: &[u8], needles: &[&str]) -> DecompiledFunction {
    let (view, refusal) = c_view(code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    for needle in needles {
        assert!(view.source.contains(needle), "{needle}\n{}", view.source);
    }
    replay_returning_bytes(code, &view, seeded_machine);
    view
}

#[track_caller]
pub(super) fn assert_refused(code: &[u8]) -> CRefusal {
    let (view, refusal) = c_view(code);
    assert_ne!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    refusal.unwrap_or_else(|| panic!("no refusal\n{}", view.source))
}

#[track_caller]
pub(super) fn assert_stack_refused(code: &[u8]) -> Option<u64> {
    match assert_refused(code) {
        CRefusal::UnsupportedProjection {
            stage: crate::decompile::ProjectionStage::Stack,
            address,
        } => address,
        refusal => panic!("expected a stack refusal, got {refusal:?}"),
    }
}

/// Asserts a stack refusal at the one instruction encoded as `bytes`.
#[track_caller]
pub(super) fn assert_refused_at(code: &[u8], bytes: &[u8]) {
    let mut found = code
        .windows(bytes.len())
        .enumerate()
        .filter(|(_, window)| *window == bytes)
        .map(|(at, _)| at);
    let at = found.next().expect("the instruction occurs in the code");
    assert_eq!(found.next(), None, "the instruction occurs once");
    assert_eq!(assert_stack_refused(code), Some(ENTRY + at as u64));
}

pub(super) fn with_private_argument_slot(body: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x83, 0xec, 8, // sub rsp, 8
        0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
        0x48, 0x8b, 0x0c, 0x24, // mov rcx, [rsp]
    ];
    code.extend_from_slice(body);
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 8, 0xc3]); // add rsp, 8; ret
    code
}

/// The based accesses the provenance walk admits while rendering `code`.
pub(super) fn walk_admissions(code: &[u8]) -> u32 {
    let before = crate::decompile::render::c::provenance_admissions();
    let _ = c_view(code);
    crate::decompile::render::c::provenance_admissions() - before
}

fn guarded_byte_leaf(before_guard: &[u8], condition: u8, inside_guard: &[u8]) -> Vec<u8> {
    let read = [
        0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp]
        0x48, 0x01, 0xc1, // add rcx, rax
        0x0f, 0xb6, 0x01, // movzx eax, byte ptr [rcx]
        0xeb, 5, // jmp epilogue
    ];
    let mut code = vec![
        0x48, 0x83, 0xec, 8, // sub rsp, 8
        0x4c, 0x89, 0x04, 0x24, // mov [rsp], r8
    ];
    code.extend_from_slice(before_guard);
    code.extend_from_slice(&[
        0x48,
        0x39,
        0x14,
        0x24, // cmp [rsp], rdx
        condition,
        (inside_guard.len() + read.len()) as u8, // jump to failed check
    ]);
    code.extend_from_slice(inside_guard);
    code.extend_from_slice(&read);
    code.extend_from_slice(&[
        0xb8, 0xff, 0xff, 0xff, 0xff, // failed check: mov eax, -1
        0x48, 0x83, 0xc4, 8, 0xc3, // epilogue: add rsp, 8; ret
    ]);
    code
}

#[test]
fn c_keeps_argument_cursors_across_private_loop_spills() {
    let code = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
        0x48, 0x89, 0x54, 0x24, 8, // mov [rsp+8], rdx
        0x45, 0x85, 0xc0, // test r8d, r8d
        0x74, 0x23, // je done
        0x4c, 0x8b, 0x4c, 0x24, 8, // loop: mov r9, [rsp+8]
        0x41, 0x8a, 0x01, // mov al, [r9]
        0x4c, 0x8b, 0x14, 0x24, // mov r10, [rsp]
        0x41, 0x88, 0x02, // mov [r10], al
        0x49, 0xff, 0xc1, // inc r9
        0x49, 0xff, 0xc2, // inc r10
        0x4c, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], r9
        0x4c, 0x89, 0x14, 0x24, // mov [rsp], r10
        0x41, 0xff, 0xc8, // dec r8d
        0x75, 0xdd, // jne loop
        0x31, 0xc0, // done: xor eax, eax
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24; ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(
        view.source.contains("load_u8(") && view.source.contains("store_u8("),
        "{}",
        view.source
    );
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let (frame, _) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    assert!(
        frame.argument_layouts.is_empty(),
        "{:?}",
        frame.argument_layouts
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.map_memory(0x9000, vec![0xa5; 8], true).unwrap();
        machine
            .map_memory(0xa000, vec![1, 3, 5, 7, 11, 13, 17, 19], false)
            .unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, 0xa000);
        machine.set_register(Gpr::R8, u64::from(seed % 9));
        machine
    });
    // The argument-cursor proof admits the copy without the walk.
    assert_eq!(walk_admissions(&code), 0);
    let increment = code
        .windows(3)
        .position(|window| window == [0x49, 0xff, 0xc1])
        .unwrap();
    // These break the argument-cursor proof, but the cursor still comes
    // from an argument through the spill slots, so the copy degrades to
    // opaque byte loads and stores (completion map P1.1). Each must replay.
    // The source holds its own address, so a cursor loaded through it
    // stays mapped.
    for replacement in [
        [0x49, 0x89, 0xc9], // mov r9, rcx: a different argument on the back edge
        [0x4c, 0x8b, 0x0a], // mov r9, [rdx]: load through the argument
    ] {
        let mut changed = code;
        changed[increment..increment + 3].copy_from_slice(&replacement);
        let (view, refusal) = c_view(&changed);
        assert_eq!(refusal, None, "{}", view.source);
        assert!(walk_admissions(&changed) > 0, "{}", view.source);
        assert!(
            view.source.contains("load_u8(") && view.source.contains("store_u8("),
            "{}",
            view.source
        );
        replay_returning_bytes(&changed, &view, |seed| {
            let mut machine = seeded_machine(seed);
            machine.map_memory(0x9000, vec![0xa5; 8], true).unwrap();
            machine
                .map_memory(0xa000, 0xa000_u64.to_le_bytes().to_vec(), false)
                .unwrap();
            machine.set_register(Gpr::Rcx, 0x9000);
            machine.set_register(Gpr::Rdx, 0xa000);
            machine.set_register(Gpr::R8, u64::from(seed % 9));
            machine
        });
    }
    // A constant cursor has no pointer provenance, and a truncated pointer
    // is no pointer. Each refusal is at the read through the cursor.
    for replacement in [
        [0x45, 0x31, 0xc9], // xor r9d, r9d
        [0x4d, 0x29, 0xc9], // sub r9, r9
        [0x45, 0x89, 0xc9], // mov r9d, r9d
    ] {
        let mut changed = code;
        changed[increment..increment + 3].copy_from_slice(&replacement);
        assert_refused_at(&changed, &[0x41, 0x8a, 0x01]); // mov al, [r9]
    }
}

#[test]
fn c_keeps_sentinel_proofs_for_loop_carried_argument_cursors() {
    let code = [
        0x48, 0x89, 0x4c, 0x24, 8, // mov [rsp+8], rcx
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0x48, 0x8b, 0x44, 0x24, 0x20, // mov rax, [rsp+32]
        0x48, 0x89, 0x04, 0x24, // mov [rsp], rax
        0xeb, 0x0d, // jmp test
        0x48, 0x8b, 0x44, 0x24, 0x20, // advance: mov rax, [rsp+32]
        0x48, 0xff, 0xc0, // inc rax
        0x48, 0x89, 0x44, 0x24, 0x20, // mov [rsp+32], rax
        0x48, 0x8b, 0x44, 0x24, 0x20, // test: mov rax, [rsp+32]
        0x0f, 0xbe, 0x00, // movsx eax, byte ptr [rax]
        0x85, 0xc0, // test eax, eax
        0x74, 2, // je done
        0xeb, 0xe5, // jmp advance
        0x48, 0x8b, 0x04, 0x24, // done: mov rax, [rsp]
        0x48, 0x8b, 0x4c, 0x24, 0x20, // mov rcx, [rsp+32]
        0x48, 0x2b, 0xc8, // sub rcx, rax
        0x48, 0x8b, 0xc1, // mov rax, rcx
        0x48, 0x83, 0xc4, 0x18, 0xc3, // add rsp, 24; ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(view.source.contains("load_u8("), "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let mut text = vec![b'x'; (seed % 8) as usize];
        text.push(0);
        machine.map_memory(0x9000, text, false).unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine
    });
}

#[test]
fn c_proves_argument_memory_in_a_leaf_with_a_home_save() {
    let code = [
        0x48, 0x89, 0x5c, 0x24, 8, // mov [rsp+8], rbx
        0x8b, 0x19, // mov ebx, [rcx]
        0x01, 0xd3, // add ebx, edx
        0x89, 0x19, // mov [rcx], ebx
        0x89, 0xd8, // mov eax, ebx
        0x48, 0x8b, 0x5c, 0x24, 8,    // mov rbx, [rsp+8]
        0xc3, // ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(view.source.contains("load_u32("), "{}", view.source);
    assert!(view.source.contains("store_u32("), "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine
            .map_memory(0x9000, (u32::MAX - seed).to_le_bytes().to_vec(), true)
            .unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine
    });

    for before_access in [
        &[0x48, 0x8d, 0x4c, 0x24, 8][..], // lea rcx, [rsp+8]: point into the save
        &[0x48, 0x8b, 0x09][..],          // mov rcx, [rcx]: unknown indirect write target
        &[0x8b, 0x54, 0x24, 40][..],      // mov edx, [rsp+40]: live incoming stack argument
    ] {
        let mut changed = code[..5].to_vec();
        changed.extend_from_slice(before_access);
        changed.extend_from_slice(&code[5..]);
        assert_stack_refused(&changed);
    }
}

#[test]
fn c_reads_a_byte_guarded_by_an_unchanged_entry_length() {
    let code = guarded_byte_leaf(&[], 0x73, &[]);
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let (frame, _) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    let [argument] = frame.indexed_arguments.as_slice() else {
        panic!("{:?}", frame.indexed_arguments);
    };
    let [access] = argument.accesses.as_slice() else {
        panic!("{:?}", argument.accesses);
    };
    assert_eq!(
        (
            argument.position,
            argument.stride,
            access.bound.unwrap().argument
        ),
        (1, 1, 2)
    );
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(view.source.contains("load_u8("), "{}", view.source);
    // The guard proof admits the read without the walk.
    assert_eq!(walk_admissions(&code), 0);
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.map_memory(0x9000, vec![11, 17, 23], false).unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, u64::from(seed % 4));
        machine.set_register(Gpr::R8, u64::from((seed / 4) % 4));
        machine
    });
}

#[test]
fn c_guarded_argument_reads_need_the_exact_check_and_a_private_frame() {
    // Guard-tightness failures degrade to honest opaque rendering now that
    // arithmetic provenance reaches the indexed read. So does a branch
    // around the check (completion map P1.1): the read's block is a join,
    // and the entry pointer and the spilled index reach it on both paths.
    // Every degraded shape must replay. The shape that stays evidence is an
    // unbounded store into the input object itself, whose memory effect
    // cannot be ordered against the guarded reads.
    let degraded = [
        guarded_byte_leaf(&[], 0x7d, &[]), // signed comparison
        guarded_byte_leaf(&[], 0x73, &[0x48, 0xff, 0x04, 0x24]), // inc qword ptr [rsp] after checking
        guarded_byte_leaf(&[0x48, 0xff, 0xc2], 0x73, &[]),       // inc rdx before checking
        guarded_byte_leaf(&[0x4c, 0x8d, 0x1c, 0x24], 0x73, &[]), // dead capture of the frame address
        guarded_byte_leaf(&[0x45, 0x85, 0xc9, 0x75, 6], 0x73, &[]), // branch around the check
    ];
    for code in degraded {
        let (view, _) = c_view(&code);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(walk_admissions(&code) > 0, "{}", view.source);
        assert!(view.source.contains("load_u8("), "{}", view.source);
        replay_returning_bytes(&code, &view, |seed| {
            let mut machine = seeded_machine(seed);
            machine
                .map_memory(0x9000, vec![11, 17, 23, 29, 31, 37, 41, 43], false)
                .unwrap();
            machine.set_register(Gpr::Rcx, 0x9000);
            machine.set_register(Gpr::Rdx, u64::from(seed % 4));
            machine.set_register(Gpr::R8, u64::from((seed / 4) % 4));
            machine.set_register(Gpr::R9, u64::from((seed / 16) % 2));
            machine
        });
    }
    // An unbounded store into the input object has no disjointness proof
    // against the guarded reads.
    assert_stack_refused(&guarded_byte_leaf(
        &[0x42, 0xc6, 0x04, 0x09, 0x41],
        0x73,
        &[],
    ));
}

#[test]
fn c_keeps_end_indexed_bytes_within_the_guarded_entry_count() {
    let code = [
        0x48, 0x83, 0xec, 8, // sub rsp, 8
        0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
        0x31, 0xc0, // xor eax, eax
        0x49, 0x83, 0xf8, 3, // cmp r8, 3
        0x76, 0x16, // jbe epilogue
        0x4c, 0x8b, 0x0c, 0x24, // mov r9, [rsp]
        0x4d, 0x01, 0xc1, // add r9, r8
        0x41, 0x88, 0x51, 0xfc, // mov [r9-4], dl
        0x48, 0x8b, 0x0c, 0x24, // mov rcx, [rsp]
        0x42, 0x0f, 0xb6, 0x44, 0x01, 0xfc, // movzx eax, byte ptr [rcx+r8-4]
        0x90, // nop
        0x48, 0x83, 0xc4, 8, 0xc3, // epilogue: add rsp, 8; ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    let body = || {
        view.source
            .lines()
            .filter(|line| !line.trim_start().starts_with("extern "))
    };
    let store = body().position(|line| line.contains("store_u8(")).unwrap();
    let load = body().position(|line| line.contains("load_u8(")).unwrap();
    assert!(store < load, "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.map_memory(0x9000, vec![0x5a; 16], true).unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::R8, u64::from(seed % 17));
        machine
    });

    // The mutations defeat the exact count proof, but the accesses still
    // render honestly as opaque memory intrinsics in machine order. What
    // the proof bought when it succeeded was promotion, not refusal.
    for (offset, replacement) in [
        (10, 0x41), // 32-bit comparison
        (13, 2),    // floor of three permits underflow
        (14, 0x72), // jb admits count == 3
        (14, 0x7e), // signed comparison
        (22, 0xc9), // add r9, r9 instead of the guarded count
        (24, 0x89), // a dword store needs a different proof
        (26, 0xfb), // count-minus-five can underflow
        (35, 0x41), // scale two changes the bounds
    ] {
        let mut changed = code;
        changed[offset] = replacement;
        // The unproven accesses stay evidence. Their base is reloaded from
        // its spill after the opaque byte store, which the walk cannot see
        // past yet (completion map P1.1b), and the count alone proves
        // nothing: a scaled count is no pointer, and an unscaled one needs a
        // clean base.
        let (mutated, _) = c_view(&changed);
        assert_eq!(
            mutated.dialect,
            Some(render::Dialect::Evidence),
            "mutation at {offset}
{}",
            mutated.source
        );
    }
    // inc r8 after the guard, and a 32-bit address that truncates the
    // pointer.
    for (at, prefix) in [(20, &[0x49, 0xff, 0xc0][..]), (31, &[0x67][..])] {
        let mut changed = code.to_vec();
        changed.splice(at..at, prefix.iter().copied());
        changed[15] += prefix.len() as u8;
        let (mutated, _) = c_view(&changed);
        assert_eq!(
            mutated.dialect,
            Some(render::Dialect::Evidence),
            "prefix at {at}
{}",
            mutated.source
        );
    }
}

#[test]
fn c_end_indexed_byte_bounds_reject_an_opaque_write_before_a_count_reload() {
    let code = [
        0x48, 0x83, 0xec, 8, // sub rsp, 8
        0x4c, 0x89, 0x04, 0x24, // mov [rsp], r8
        0x31, 0xc0, // xor eax, eax
        0x48, 0x83, 0x3c, 0x24, 3, // cmp qword ptr [rsp], 3
        0x76, 0x12, // jbe epilogue
        0xc6, 0x04, 0x25, 0, 0x34, 0x12, 0, 0, // mov byte ptr [0x123400], 0
        0x4c, 0x8b, 0x04, 0x24, // mov r8, [rsp]
        0x42, 0x0f, 0xb6, 0x44, 0x01, 0xfc, // movzx eax, byte ptr [rcx+r8-4]
        0x48, 0x83, 0xc4, 8, 0xc3, // epilogue: add rsp, 8; ret
    ];
    assert_stack_refused(&code);
    let mut control = code;
    control[17..25].fill(0x90);
    let (view, refusal) = c_view(&control);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
}

// Win64 aligned interior fill. dst=RCX, byte=DL, n=R8. Returns original dst.
// In entry-RSP coordinates: cursor=-16, bias=-8, dst home=+8, count home=+24.
#[test]
fn c_recovers_an_aligned_spilled_counted_byte_fill() {
    let code = [
        0x48, 0x89, 0x4c, 0x24, 0x08, // 00 mov [rsp+8], rcx
        0x89, 0x54, 0x24, 0x10, // 05 mov [rsp+16], edx
        0x4c, 0x89, 0x44, 0x24, 0x18, // 09 mov [rsp+24], r8
        0x48, 0x83, 0xec, 0x10, // 0e sub rsp, 16
        0x48, 0x8b, 0x44, 0x24, 0x18, // 12 mov rax, [rsp+24]
        0x48, 0x89, 0x04, 0x24, // 17 mov [rsp], rax
        0x48, 0x83, 0x7c, 0x24, 0x28, 0x08, // 1b cmp qword ptr [rsp+40], 8
        0x76, 0x75, // 21 jbe done
        0x48, 0x8b, 0x04, 0x24, // 23 mov rax, [rsp]
        0x48, 0xf7, 0xd8, // 27 neg rax
        0x48, 0x83, 0xe0, 0x03, // 2a and rax, 3
        0x48, 0x89, 0x44, 0x24, 0x08, // 2e mov [rsp+8], rax
        0x48, 0x8b, 0x44, 0x24, 0x08, // 33 mov rax, [rsp+8]
        0x48, 0x8b, 0x0c, 0x24, // 38 mov rcx, [rsp]
        0x48, 0x01, 0xc1, // 3c add rcx, rax
        0x48, 0x89, 0xc8, // 3f mov rax, rcx
        0x48, 0x89, 0x04, 0x24, // 42 mov [rsp], rax
        0x48, 0x8b, 0x44, 0x24, 0x08, // 46 mov rax, [rsp+8]
        0x48, 0x8b, 0x4c, 0x24, 0x28, // 4b mov rcx, [rsp+40]
        0x48, 0x29, 0xc1, // 50 sub rcx, rax
        0x48, 0x89, 0xc8, // 53 mov rax, rcx
        0x48, 0x89, 0x44, 0x24, 0x28, // 56 mov [rsp+40], rax
        0x48, 0x8b, 0x44, 0x24, 0x28, // 5b mov rax, [rsp+40]
        0x48, 0x83, 0xe0, 0xfc, // 60 and rax, -4
        0x48, 0x89, 0x44, 0x24, 0x28, // 64 mov [rsp+40], rax
        0xeb, 0x18, // 69 jmp header
        0x48, 0x8b, 0x44, 0x24, 0x28, // 6b step: mov rax, [rsp+40]
        0x48, 0xff, 0xc8, // 70 dec rax
        0x48, 0x89, 0x44, 0x24, 0x28, // 73 mov [rsp+40], rax
        0x48, 0x8b, 0x04, 0x24, // 78 mov rax, [rsp]
        0x48, 0xff, 0xc0, // 7c inc rax
        0x48, 0x89, 0x04, 0x24, // 7f mov [rsp], rax
        0x48, 0x83, 0x7c, 0x24, 0x28, 0x00, // 83 header: cmp qword ptr [rsp+40], 0
        0x74, 0x0d, // 89 je done
        0x48, 0x8b, 0x04, 0x24, // 8b body: mov rax, [rsp]
        0x0f, 0xb6, 0x4c, 0x24, 0x20, // 8f movzx ecx, byte ptr [rsp+32]
        0x88, 0x08, // 94 mov [rax], cl
        0xeb, 0xd3, // 96 jmp step
        0x48, 0x8b, 0x44, 0x24, 0x18, // 98 done: mov rax, [rsp+24]
        0x48, 0x83, 0xc4, 0x10, // 9d add rsp, 16
        0xc3, // a1 ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(
        view.source.lines().any(|line| {
            !line.trim_start().starts_with("extern ") && line.contains("store_u8(")
        }),
        "{}",
        view.source
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let data = 0x1_0000_9000;
        machine.map_memory(data, vec![0x5a; 32], true).unwrap();
        machine.set_register(Gpr::Rcx, data + u64::from(seed % 4));
        machine.set_register(Gpr::Rdx, u64::from(0xa501_0040 ^ seed.wrapping_mul(89)));
        machine.set_register(Gpr::R8, u64::from(seed / 4));
        machine
    });

    for (label, offset, replacement) in [
        ("narrow initial guard", 0x1b, 0x40),
        ("guard allows N smaller than K", 0x20, 0x01),
        ("wrong signed initial guard", 0x21, 0x7e),
        ("alternate entry skips setup from short path", 0x22, 0x68),
        ("bias can exceed N", 0x2d, 0x0f),
        ("count subtracts a different saved value", 0x4a, 0x18),
        ("rounding sets count bits", 0x62, 0xc8),
        ("narrow recurrence count reload", 0x6b, 0x40),
        ("narrow recurrence count store", 0x73, 0x40),
        ("counter increments", 0x72, 0xc0),
        ("cursor retreats", 0x7e, 0xc8),
        ("narrow loop guard", 0x83, 0x40),
        ("wrong active edge", 0x89, 0x75),
        ("narrow body cursor reload", 0x8b, 0x40),
        ("byte value used as the destination base", 0x95, 0x09),
    ] {
        let mut changed = code;
        changed[offset] = replacement;
        let (view, refusal) = c_view(&changed);
        assert!(
            refusal.is_some() && view.dialect != Some(render::Dialect::C),
            "{label} at {offset:#x}\n{}",
            view.source
        );
    }
    let mut different_bias = code.to_vec();
    different_bias.splice(
        0x46..0x4b,
        [0x31, 0xc0, 0x48, 0x83, 0xe0, 0x03], // xor eax,eax; and rax,3
    );
    different_bias[0x22] += 1; // keep the initial JBE pointing to done
    assert_stack_refused(&different_bias);

    let mut overlapping_spill = code.to_vec();
    overlapping_spill.splice(0x69..0x69, [0x48, 0x89, 0x44, 0x24, 0x04]); // mov [rsp+4],rax
    overlapping_spill[0x22] += 5;
    assert_stack_refused(&overlapping_spill);
}

#[test]
fn c_proves_an_unsigned_loop_bound_through_a_register_copy() {
    let body = [
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x45, 0x89, 0xca, // mov r10d, r9d
        0x31, 0xc0, // xor eax, eax
        0x48, 0x85, 0xd2, // test rdx, rdx
        0x74, 0x12, // je done
        0x42, 0x03, 0x04, 0x91, // loop: add eax, [rcx+r10*4]
        0x49, 0xff, 0xc1, // inc r9
        0x4d, 0x89, 0xca, // mov r10, r9
        0x90, 0x90, 0x90, // space for a partial write in a negative control
        0x49, 0x39, 0xd1, // cmp r9, rdx
        0x72, 0xee, // jb loop
    ];
    let code = with_private_argument_slot(&body);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert!(view.source.contains("load_u32("), "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let values = (0..8_u32)
            .flat_map(|index| (u32::MAX - index * seed).to_le_bytes())
            .collect();
        machine.map_memory(0x9000, values, false).unwrap();
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, u64::from(seed % 9));
        machine
    });

    // The bound proof admits the reads without the walk.
    assert_eq!(walk_admissions(&code), 0);

    // These break the bound proof. The base still comes from the entry
    // pointer through the private spill and the loop phi, so the reads
    // degrade to opaque loads (completion map P1.1) and must replay; the
    // input is mapped past the inclusive bound.
    for (offset, replacement) in [
        (10, &[0xc9][..]),          // test rcx, rcx: guard a different argument
        (23, &[0x41, 0xb2, 2][..]), // mov r10b, 2: break the copy
        (29, &[0x76][..]),          // jbe: inclusive upper bound
        (29, &[0x7c][..]),          // jl: signed comparison
    ] {
        let mut changed = body;
        changed[offset..offset + replacement.len()].copy_from_slice(replacement);
        let changed = with_private_argument_slot(&changed);
        let (view, refusal) = c_view(&changed);
        assert_eq!(refusal, None, "{}", view.source);
        assert!(view.source.contains("load_u32("), "{}", view.source);
        assert!(walk_admissions(&changed) > 0, "{}", view.source);
        replay_returning_bytes(&changed, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let values = (0..16_u32)
                .flat_map(|index| (u32::MAX - index * seed).to_le_bytes())
                .collect();
            machine.map_memory(0x9000, values, false).unwrap();
            machine.set_register(Gpr::Rcx, 0x9000);
            machine.set_register(Gpr::Rdx, u64::from(seed % 9));
            machine
        });
    }
}

#[test]
fn c_proves_indexed_byte_stores_in_forward_and_cleanup_loops() {
    let body = [
        0x45, 0x31, 0xd2, // xor r10d, r10d
        0x48, 0x85, 0xd2, // test rdx, rdx
        0x74, 0x1f, // je done
        0x42, 0xc6, 0x04, 0x11, 0xa5, // fill: mov byte [rcx+r10], 0xa5
        0x49, 0xff, 0xc2, // inc r10
        0x49, 0x39, 0xd2, // cmp r10, rdx
        0x72, 0xf3, // jb fill
        0x4d, 0x85, 0xd2, // test r10, r10
        0x74, 0x0d, // je done
        0x49, 0xff, 0xca, // clear: dec r10
        0x42, 0xc6, 0x04, 0x11, 0, // mov byte [rcx+r10], 0
        0x90, 0x90, 0x90, // space for control mutations
        0x75, 0xf3, // jne clear
        0x31, 0xc0, // done: xor eax, eax
    ];
    let code = with_private_argument_slot(&body);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert_eq!(
        view.source.matches("store_u8(").count(),
        3,
        "{}",
        view.source
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let count = seed % 9;
        if count != 0 {
            machine
                .map_memory(0x9000, vec![0x7c; count as usize], true)
                .unwrap();
        }
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, u64::from(count));
        machine
    });

    for (offset, replacement) in [
        (5, &[0xc9][..]),  // test rcx, rcx: check the pointer instead of the bound
        (19, &[0x76][..]), // jbe: allow the first store past the capacity
        (34, &[0x45, 0x09, 0xdb][..]), // or r11d, r11d: overwrite ZF
        (34, &[0x41, 0xb2, 2][..]), // mov r10b, 2: change the observed result
        (37, &[0x74][..]), // je: go around again with zero, then underflow
    ] {
        let mut changed = body;
        changed[offset..offset + replacement.len()].copy_from_slice(replacement);
        assert_stack_refused(&with_private_argument_slot(&changed));
    }
}

#[test]
fn c_proves_both_bytes_through_a_computed_address_and_even_guard() {
    let body = [
        0x49, 0x89, 0xd0, // mov r8, rdx
        0x48, 0x89, 0xd0, // mov rax, rdx
        0x41, 0xb9, 2, 0, 0, 0, // mov r9d, 2
        0x31, 0xd2, // xor edx, edx
        0x49, 0xf7, 0xf1, // div r9
        0x48, 0x85, 0xd2, // test rdx, rdx
        0x75, 0x25, // jne odd
        0x45, 0x31, 0xd2, // xor r10d, r10d
        0x31, 0xc0, // xor eax, eax
        0x4d, 0x39, 0xc2, // next: cmp r10, r8
        0x73, 0x19, // jae done
        0x49, 0x89, 0xcb, // mov r11, rcx
        0x4d, 0x01, 0xd3, // add r11, r10
        0x41, 0x0f, 0xb6, 0x13, // movzx edx, byte [r11]
        0x01, 0xd0, // add eax, edx
        0x41, 0x0f, 0xb6, 0x53, 1, // movzx edx, byte [r11+1]
        0x01, 0xd0, // add eax, edx
        0x49, 0x83, 0xc2, 2, // add r10, 2
        0xeb, 0xe2, // jmp next
        0xeb, 2, // done: jmp epilogue
        0x31, 0xc0, // odd: xor eax, eax
    ];
    let code = with_private_argument_slot(&body);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C));
    assert_eq!(
        view.source.matches("load_u8(").count(),
        3,
        "{}",
        view.source
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        let count = seed % 10;
        if count != 0 {
            let input = (0..count).map(|offset| (seed + offset) as u8).collect();
            machine.map_memory(0x9000, input, false).unwrap();
        }
        machine.set_register(Gpr::Rcx, 0x9000);
        machine.set_register(Gpr::Rdx, u64::from(count));
        machine
    });

    // The parity proof admits both reads without the walk.
    assert_eq!(walk_admissions(&code), 0);

    // These break the parity proof. The base still comes from the entry
    // pointer through the private spill, so the reads degrade to opaque
    // loads (completion map P1.1) and must replay; the input is mapped past
    // an odd length.
    for (offset, replacement) in [
        (8, 3),     // a zero remainder modulo three does not establish parity
        (20, 0x74), // the loop accepts odd lengths
        (54, 1),    // the back edge no longer keeps an even index
    ] {
        let mut changed = body;
        changed[offset] = replacement;
        let changed = with_private_argument_slot(&changed);
        let (view, refusal) = c_view(&changed);
        assert_eq!(refusal, None, "{}", view.source);
        assert!(walk_admissions(&changed) > 0, "{}", view.source);
        assert!(view.source.contains("load_u8("), "{}", view.source);
        replay_returning_bytes(&changed, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let count = seed % 10;
            let input = (0..16).map(|offset| (seed + offset) as u8).collect();
            machine.map_memory(0x9000, input, false).unwrap();
            machine.set_register(Gpr::Rcx, 0x9000);
            machine.set_register(Gpr::Rdx, u64::from(count));
            machine
        });
    }
}

#[test]
fn c_keeps_saved_argument_origins_across_a_bounded_indexed_store() {
    let before = [
        0x48, 0x89, 0x4c, 0x24, 0x10, // mov [rsp+16], rcx
        0x48, 0x89, 0x54, 0x24, 0x18, // mov [rsp+24], rdx
        0xb8, 4, 0, 0, 0, // mov eax, 4
        0x41, 0xc7, 0x04, 0x01, 0x11, 0x22, 0x33, 0x44, // mov dword ptr [r9+rax], 44332211h
        0x48, 0x8b, 0x4c, 0x24, 0x10, // mov rcx, [rsp+16]
        0x48, 0x8b, 0x54, 0x24, 0x18, // mov rdx, [rsp+24]
    ];
    let code = guarded_byte_leaf(&before, 0x73, &[]);
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    let body = || {
        view.source
            .lines()
            .filter(|line| !line.trim_start().starts_with("extern "))
    };
    let store = body().position(|line| line.contains("store_u32(")).unwrap();
    let load = body().position(|line| line.contains("load_u8(")).unwrap();
    assert!(store < load, "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        const BUFFER: u64 = 0x9000;
        let mut machine = seeded_machine(seed);
        machine.map_memory(BUFFER, vec![0x60; 16], true).unwrap();
        machine.set_register(Gpr::R9, BUFFER);
        machine.set_register(
            Gpr::Rcx,
            BUFFER + if seed.is_multiple_of(2) { 4 } else { 8 },
        );
        machine.set_register(Gpr::Rdx, 4);
        machine.set_register(Gpr::R8, u64::from((seed / 2) % 5));
        machine
    });
    let mut oversized = before;
    oversized[11..15].copy_from_slice(&4096u32.to_le_bytes());
    let code = guarded_byte_leaf(&oversized, 0x73, &[]);
    assert_stack_refused(&code);
}

#[test]
fn c_proves_scaled_accesses_to_a_loop_bounded_output() {
    let code = [
        0x48, 0x83, 0xec, 0x18, // sub rsp, 24
        0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
        0x89, 0x54, 0x24, 8, // mov [rsp+8], edx
        0xc7, 0x44, 0x24, 12, 0, 0, 0, 0, // mov dword ptr [rsp+12], 0
        0x8b, 0x54, 0x24, 8, // head: mov edx, [rsp+8]
        0x39, 0x54, 0x24, 12, // cmp [rsp+12], edx
        0x73, 0x14, // jae finish
        0x8b, 0x44, 0x24, 12, // mov eax, [rsp+12]
        0x4c, 0x8b, 0x14, 0x24, // mov r10, [rsp]
        0x41, 0x89, 0x04, 0x82, // mov [r10+rax*4], eax
        0xff, 0xc0, // inc eax
        0x89, 0x44, 0x24, 12, // mov [rsp+12], eax
        0xeb, 0xe2, // jmp head
        0x83, 0x7c, 0x24, 12, 0, // finish: cmp dword ptr [rsp+12], 0
        0x74, 0x12, // je empty
        0x8b, 0x44, 0x24, 12, // mov eax, [rsp+12]
        0xff, 0xc8, // dec eax
        0x8b, 0xc0, // mov eax, eax
        0x4c, 0x8b, 0x14, 0x24, // mov r10, [rsp]
        0x41, 0x8b, 0x04, 0x82, // mov eax, [r10+rax*4]
        0xeb, 5, // jmp done
        0xb8, 0xff, 0xff, 0xff, 0xff, // empty: mov eax, -1
        0x48, 0x83, 0xc4, 0x18, 0xc3, // done: add rsp, 24; ret
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    assert!(view.source.contains("store_u32("), "{}", view.source);
    assert!(view.source.contains("load_u32("), "{}", view.source);
    replay_returning_bytes(&code, &view, |seed| {
        const BUFFER: u64 = 0x9000;
        let mut machine = seeded_machine(seed);
        machine.map_memory(BUFFER, vec![0x71; 32], true).unwrap();
        machine.set_register(Gpr::Rcx, BUFFER);
        machine.set_register(Gpr::Rdx, (u64::from(seed) << 32) | u64::from(seed % 9));
        machine
    });

    for (offset, replacement) in [
        (0x10, [1, 0]),       // initial depth one need not fit a zero capacity
        (0x1c, [0x77, 0x14]), // ja finish permits writing at capacity
        (0x37, [0x75, 0x12]), // jne empty permits decrementing zero
        (0x3f, [0x48, 0x98]), // cdqe sign-extends the index
    ] {
        let mut changed = code;
        changed[offset..offset + 2].copy_from_slice(&replacement);
        assert_stack_refused(&changed);
    }
}

#[test]
fn c_reads_constant_indexed_argument_fields() {
    let cases: &[&[u8]] = &[
        &[
            0xb8, 1, 0, 0, 0, // mov eax, 1
            0x48, 0x6b, 0xc0, 2, // imul rax, rax, 2
            0x0f, 0xb6, 0x04, 0x01, // movzx eax, byte ptr [rcx+rax]
        ],
        &[
            0xb8, 0, 0, 0, 0x80, // mov eax, 0x80000000
            0x6b, 0xc0, 2, // imul eax, eax, 2 (low dword is zero)
            0x0f, 0xb6, 0x04, 0x01, // movzx eax, byte ptr [rcx+rax]
        ],
        &[
            0xb8, 1, 0, 0, 0, // mov eax, 1
            0x48, 0x8d, 0x14, 0x41, // lea rdx, [rcx+rax*2]
            0xb8, 0, 0x10, 0, 0, // mov eax, 4096 (after the address was evaluated)
            0x0f, 0xb6, 0x02, // movzx eax, byte ptr [rdx]
        ],
        &[
            0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1
            0x0f, 0xb6, 0x44, 0x01, 1, // movzx eax, byte ptr [rcx+rax+1]
        ],
    ];
    for &body in cases {
        let code = with_private_argument_slot(body);
        let (view, refusal) = c_view(&code);
        assert_eq!(refusal, None, "{}", view.source);
        assert_eq!(view.dialect, Some(render::Dialect::C));
        assert!(view.source.contains("load_u8("), "{}", view.source);
        replay_returning_bytes(&code, &view, |seed| {
            let mut machine = seeded_machine(seed);
            let pointer = 0x9000;
            machine
                .map_memory(pointer, vec![seed as u8, 17, 23], false)
                .unwrap();
            machine.set_register(Gpr::Rcx, pointer);
            machine
        });
    }
}

#[test]
fn c_reads_the_low_bits_of_an_initialized_private_local() {
    let setup = [0x48, 0x83, 0xec, 8]; // sub rsp, 8
    let write = [0x48, 0x89, 0x0c, 0x24]; // mov [rsp], rcx
    let read = [0x8b, 0x04, 0x24]; // mov eax, [rsp]
    let end = [0x48, 0x83, 0xc4, 8, 0xc3]; // add rsp, 8; ret
    let body = [&setup[..], &write, &read, &end].concat();
    assert_c(&body, &["uint64_t local_8;", "(uint32_t)local_8"]);

    let setup32 = [0x48, 0x83, 0xec, 0x18]; // sub rsp, 24
    let write32 = [0x89, 0x0c, 0x24]; // mov [rsp], ecx
    let read16 = [0x0f, 0xb7, 0x04, 0x24]; // movzx eax, word ptr [rsp]
    let end32 = [0x48, 0x83, 0xc4, 0x18, 0xc3]; // add rsp, 24; ret
    let word_body = [&setup32[..], &write32, &read16, &end32].concat();
    assert_c(&word_body, &["uint32_t local_18;", "(uint16_t)local_18"]);

    let signed_reads: &[(&[u8], &str)] = &[
        (&[0x48, 0x63, 0x04, 0x24], "(int32_t)((uint32_t)local_8)"), // movsxd rax, dword ptr [rsp]
        (&[0x0f, 0xbe, 0x04, 0x24], "(int8_t)((uint8_t)local_8)"),   // movsx eax, byte ptr [rsp]
    ];
    for (read, cast) in signed_reads {
        assert_c(&[&setup[..], &write, read, &end].concat(), &[cast]);
    }

    let bypass = [0x85, 0xd2, 0x74, 4]; // test edx, edx; je over the write
    let partly_initialized = [&setup[..], &bypass, &write, &read, &end].concat();
    assert_eq!(
        assert_stack_refused(&partly_initialized),
        Some(ENTRY + (setup.len() + bypass.len() + write.len()) as u64)
    );

    let bypass32 = [0x85, 0xd2, 0x74, 3]; // test edx, edx; je over the write
    let partly_initialized_word = [&setup32[..], &bypass32, &write32, &read16, &end32].concat();
    assert_eq!(
        assert_stack_refused(&partly_initialized_word),
        Some(ENTRY + (setup32.len() + bypass32.len() + write32.len()) as u64)
    );

    let high_read = [0x8b, 0x44, 0x24, 4]; // mov eax, [rsp+4]
    let unequal_start = [&setup[..], &write, &high_read, &end].concat();
    assert_eq!(assert_stack_refused(&unequal_start), None);
}

#[test]
fn c_refuses_narrow_writes_into_shared_stack_storage() {
    let setup = [0x48, 0x83, 0xec, 8]; // sub rsp, 8
    let write = [0x48, 0x89, 0x0c, 0x24]; // mov [rsp], rcx
    let read = [0x48, 0x8b, 0x04, 0x24]; // mov rax, [rsp]
    let end = [0x48, 0x83, 0xc4, 8, 0xc3]; // add rsp, 8; ret
    let narrow_writes: &[&[u8]] = &[
        &[0x89, 0x14, 0x24],       // mov dword ptr [rsp], edx
        &[0xc6, 0x44, 0x24, 2, 0], // mov byte ptr [rsp+2], 0
        &[0x83, 0x04, 0x24, 1],    // add dword ptr [rsp], 1
    ];
    for mutation in narrow_writes {
        let body = [&setup[..], &write, mutation, &read, &end].concat();
        assert_stack_refused(&body);
    }

    let branch = [0x85, 0xd2, 0x74, 6]; // test edx, edx; je to the narrow write
    let join = [0xeb, 3, 0x89, 0x14, 0x24]; // jmp over mov dword ptr [rsp], edx
    let mismatched_paths = [&setup[..], &branch, &write, &join, &read, &end].concat();
    assert_stack_refused(&mismatched_paths);
}

#[test]
fn c_degrades_argument_offsets_without_one_bounded_index() {
    // Without a bounded-index proof these reads cannot promote, but they
    // still render honestly as opaque memory intrinsics in machine order.
    let cases: &[&[u8]] = &[
        // mov eax, edx; movzx eax, byte ptr [rcx+rax]
        &[0x89, 0xd0, 0x0f, 0xb6, 0x04, 0x01],
        // mov eax, 4096; movzx eax, byte ptr [rcx+rax]
        &[0xb8, 0, 0x10, 0, 0, 0x0f, 0xb6, 0x04, 0x01],
        // test edx, edx; jz second; mov eax, 1; jmp join;
        // second: mov eax, 2; join: movzx eax, byte ptr [rcx+rax]
        &[
            0x85, 0xd2, 0x74, 7, 0xb8, 1, 0, 0, 0, 0xeb, 5, 0xb8, 2, 0, 0, 0, 0x0f, 0xb6, 0x04,
            0x01,
        ],
    ];
    for &body in cases {
        // Direct use of the argument pointer degrades to honest opaque
        // intrinsics: the base is an entry argument, so no bounded-index
        // proof is needed to render the read faithfully.
        let mut direct = body.to_vec();
        direct.push(0xc3);
        let (view, refusal) = c_view(&direct);
        assert_eq!(refusal, None, "{}", view.source);
        assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        assert!(view.source.contains("load_u8("), "{}", view.source);
    }

    // A frame spill and reload of the argument promotes through the
    // private-slot proof, after which the same opaque rendering applies.
    let (spilled, refusal) = c_view(&with_private_argument_slot(cases[0]));
    assert_eq!(refusal, None, "{}", spilled.source);
    assert_eq!(
        spilled.dialect,
        Some(render::Dialect::C),
        "{}",
        spilled.source
    );
    assert!(spilled.source.contains("load_u8("), "{}", spilled.source);
}

#[test]
fn c_uses_the_arithmetic_result_of_a_saved_register() {
    let code = [
        0x57, // push rdi
        0x48, 0x8b, 0xf9, // mov rdi, rcx
        0x48, 0x83, 0xef, 1, // sub rdi, 1
        0x75, 4, // jne not_one
        0x31, 0xc0, // xor eax, eax
        0xeb, 5, // jmp done
        0xb8, 7, 0, 0, 0, // not_one: mov eax, 7
        0x5f, 0xc3, // done: pop rdi; ret
    ];
    assert_c(&code, &[]);
}

#[test]
fn c_bit_set_masks_the_index_and_refuses_live_flags() {
    // mov rax, rcx; bts ax, dx; mov rax, rax; ret. Expose all 64 result bits.
    assert_c(
        &[
            0x48, 0x8b, 0xc1, 0x66, 0x0f, 0xab, 0xd0, 0x48, 0x89, 0xc0, 0xc3,
        ],
        &["1ULL <<", "& 15ULL)"],
    );
    // mov eax, ecx; bts eax, 255; ret. The immediate wraps to 31.
    assert_c(
        &[0x8b, 0xc1, 0x0f, 0xba, 0xe8, 0xff, 0xc3],
        &["1ULL <<", "& 31ULL)"],
    );
    // mov rax, rcx; bts rax, rdx; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x48, 0x0f, 0xab, 0xd0, 0xc3],
        &["1ULL <<", "& 63ULL)"],
    );
    // mov eax, ecx; bts eax, 8; setb dl; movzx eax, dl; ret
    assert_eq!(
        assert_refused(&[
            0x8b, 0xc1, 0x0f, 0xba, 0xe8, 8, 0x0f, 0x92, 0xc2, 0x0f, 0xb6, 0xc2, 0xc3
        ]),
        CRefusal::UnsupportedInstruction { address: ENTRY + 2 },
    );
    // cmp ecx, ecx; mov eax, ecx; bts eax, 8; sete dl; movzx eax, dl; ret
    assert_eq!(
        assert_refused(&[
            0x39, 0xc9, 0x8b, 0xc1, 0x0f, 0xba, 0xe8, 8, 0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xc2, 0xc3,
        ]),
        CRefusal::UnsupportedInstruction { address: ENTRY + 4 },
    );
}

#[test]
fn c_bit_complement_flips_a_wrapped_index_and_refuses_live_flags() {
    // mov rax, rcx; btc ax, dx; mov rax, rax; ret
    assert_c(
        &[
            0x48, 0x8b, 0xc1, 0x66, 0x0f, 0xbb, 0xd0, 0x48, 0x89, 0xc0, 0xc3,
        ],
        &[" ^ (1ULL <<", "& 15ULL)"],
    );
    // mov rax, rcx; btc eax, 255; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x0f, 0xba, 0xf8, 0xff, 0xc3],
        &[" ^ (1ULL <<", "& 31ULL)"],
    );
    // mov rax, rcx; btc rax, rax; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x48, 0x0f, 0xbb, 0xc0, 0xc3],
        &[" ^ (1ULL <<", "& 63ULL)"],
    );
    // mov eax, ecx; btc eax, 8; setb dl; movzx eax, dl; ret
    assert_eq!(
        assert_refused(&[
            0x8b, 0xc1, 0x0f, 0xba, 0xf8, 8, 0x0f, 0x92, 0xc2, 0x0f, 0xb6, 0xc2, 0xc3,
        ]),
        CRefusal::UnsupportedInstruction { address: ENTRY + 2 },
    );
    // cmp ecx, ecx; mov eax, ecx; btc eax, 8; sete dl; movzx eax, dl; ret
    assert_eq!(
        assert_refused(&[
            0x39, 0xc9, 0x8b, 0xc1, 0x0f, 0xba, 0xf8, 8, 0x0f, 0x94, 0xc2, 0x0f, 0xb6, 0xc2, 0xc3,
        ]),
        CRefusal::UnsupportedInstruction { address: ENTRY + 4 },
    );
    // btc dword ptr [rcx], edx; ret
    assert_refused(&[0x0f, 0xbb, 0x11, 0xc3]);
}

#[test]
fn c_byte_swaps_reverse_32_and_64_bit_registers() {
    // mov rax, rcx; bswap eax; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x0f, 0xc8, 0xc3],
        &["<< 24", ">> 24) & 0xffULL)", "(uint32_t)("],
    );
    // mov rax, rcx; bswap rax; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x48, 0x0f, 0xc8, 0xc3],
        &["<< 56", ">> 56) & 0xffULL)"],
    );
}

#[test]
fn c_refuses_an_undefined_16_bit_byte_swap() {
    // mov eax, ecx; bswap ax; ret
    assert_refused(&[0x8b, 0xc1, 0x66, 0x0f, 0xc8, 0xc3]);
}

#[test]
fn c_complements_registers_with_a_masked_not() {
    // mov eax, ecx; not eax; ret
    assert_c(
        &[0x8b, 0xc1, 0xf7, 0xd0, 0xc3],
        &["~(uint64_t)(", "& 0xffffffffULL)"],
    );
    // mov rax, rcx; not rax; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0x48, 0xf7, 0xd0, 0xc3],
        &["~(uint64_t)("],
    );
}

#[test]
fn c_admits_only_eh_tables_without_cleanup_actions() {
    // xor eax, eax; ret — a leaf body that renders C when EH is absent.
    let code = [0x31, 0xc0, 0xc3];
    let table = |action_rva| crate::pe::cxx_eh::Table {
        format: crate::pe::cxx_eh::Format::FrameHandler4,
        unwind_rva: 0x2000,
        handler_rva: 0x1060,
        import: crate::pe::seh::HandlerImport {
            library: "vcruntime140.dll".into(),
            symbol: "__CxxFrameHandler4".into(),
            slot_rva: 0x3000,
        },
        info_rva: 0x2010,
        unwind_map: vec![crate::pe::cxx_eh::UnwindStep {
            record_rva: 0x2020,
            next_state: -1,
            action_rva,
            object: None,
        }],
        try_blocks: Vec::new(),
        ip_states: Vec::new(),
        regions: Vec::new(),
    };
    for (action_rva, admitted) in [(None, true), (Some(0x1050), false)] {
        let (mut ir, decoded) = lift_bytes(&code, &[ENTRY], Vec::new());
        ir.cxx_eh = Some(table(action_rva));
        let (frame, stack) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        let (view, refusal) = render_with_imports(
            "func_1000",
            &ir,
            (&frame, &stack),
            &decoded,
            None,
            (&ImportSlots::default(), Some(Renderer::C), None),
            Cancellation::NEVER,
        )
        .unwrap();
        if admitted {
            assert_eq!(refusal, None, "{}", view.source);
            assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
        } else {
            assert_eq!(
                refusal,
                Some(CRefusal::ExceptionHandling),
                "{}",
                view.source
            );
        }
    }
}

#[test]
fn c_masks_cl_counts_and_keeps_sar_arithmetic() {
    let cases: [(&[u8], &[&str]); 6] = [
        // mov eax, ecx; mov ecx, edx; shl eax, cl; ret
        (
            &[0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xe0, 0xc3],
            &["& 31ULL)", "<<"],
        ),
        // mov rax, rcx; mov ecx, edx; shr rax, cl; ret
        (
            &[0x48, 0x8b, 0xc1, 0x8b, 0xca, 0x48, 0xd3, 0xe8, 0xc3],
            &["& 63ULL)", ">>"],
        ),
        // mov eax, ecx; mov ecx, edx; sar eax, cl; ret
        (
            &[0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xf8, 0xc3],
            &["& 31ULL)", "^ 0x80000000ULL)", "- (0x80000000ULL >>"],
        ),
        // mov rax, rcx; mov ecx, edx; sar rax, cl; ret
        (
            &[0x48, 0x8b, 0xc1, 0x8b, 0xca, 0x48, 0xd3, 0xf8, 0xc3],
            &["& 63ULL)", "^ 0x8000000000000000ULL)"],
        ),
        // mov rax, rcx; mov ecx, edx; rol eax, cl; ret
        (
            &[0x48, 0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xc0, 0xc3],
            &["(32ULL - ", "& 31ULL)) & 31ULL)"],
        ),
        // mov rax, rcx; mov ecx, edx; ror rax, cl; ret
        (
            &[0x48, 0x8b, 0xc1, 0x8b, 0xca, 0x48, 0xd3, 0xc8, 0xc3],
            &["(64ULL - ", "& 63ULL)) & 63ULL)"],
        ),
    ];
    for (code, needles) in cases {
        assert_c(code, needles);
    }
    // shl rcx, cl; mov rax, rcx; ret reads the count from the shifted register.
    assert_c(&[0x48, 0xd3, 0xe1, 0x48, 0x8b, 0xc1, 0xc3], &["& 63ULL)"]);
    // mov eax, ecx; rol eax, 13; ret
    assert_c(
        &[0x8b, 0xc1, 0xc1, 0xc0, 13, 0xc3],
        &["<< 13", "((32ULL - 13) & 31ULL)"],
    );
    // TEST replaces every flag after the shift.
    // mov eax, ecx; mov ecx, edx; shl eax, cl; test eax, eax; jnz +5; mov eax, 5; ret
    assert_c(
        &[
            0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xe0, 0x85, 0xc0, 0x75, 0x05, 0xb8, 5, 0, 0, 0, 0xc3,
        ],
        &["& 31ULL)"],
    );
}

#[test]
fn c_never_reads_a_divisor_from_a_cl_shift() {
    // mov eax, ecx; cdq; and edx, 3; add eax, edx; sar eax, 2; ret is the
    // rounding sequence of a signed division by four, which C projects.
    let (view, refusal) = c_view(&[
        0x8b, 0xc1, 0x99, 0x83, 0xe2, 0x03, 0x03, 0xc2, 0xc1, 0xf8, 2, 0xc3,
    ]);
    assert_eq!(refusal, None, "{}", view.source);
    // A CL count keeps the CDQ, bias and shift as separate effects.
    let (view, refusal) = c_view(&[
        0x8b, 0xc1, 0x99, 0x83, 0xe2, 0x03, 0x03, 0xc2, 0xb9, 2, 0, 0, 0, 0xd3, 0xf8, 0xc3,
    ]);
    assert_eq!(refusal, None, "{}", view.source);
    assert!(view.source.contains(" >> "), "{}", view.source);
    assert!(!view.source.contains(" / "), "{}", view.source);
}

#[test]
fn c_refuses_flags_and_destinations_a_cl_shift_cannot_project() {
    let shift_at = |offset: u64| CRefusal::UnsupportedInstruction {
        address: ENTRY + offset,
    };
    for (code, offset) in [
        // mov eax, ecx; mov ecx, edx; shl eax, cl; jz +1; ret; ret
        (
            &[0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xe0, 0x74, 0x01, 0xc3, 0xc3][..],
            4,
        ),
        // cmp ecx, 5; mov eax, ecx; mov ecx, edx; shl eax, cl; jz +1; ret; ret
        (
            &[
                0x83, 0xf9, 5, 0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xe0, 0x74, 0x01, 0xc3, 0xc3,
            ],
            7,
        ),
        // mov eax, ecx; mov ecx, edx; shl eax, cl; dec edx; jb +1; ret; ret
        (
            &[
                0x8b, 0xc1, 0x8b, 0xca, 0xd3, 0xe0, 0xff, 0xca, 0x72, 0x01, 0xc3, 0xc3,
            ],
            4,
        ),
        // JBE needs the changed CF as well as the preserved ZF.
        // mov eax, ecx; test edx, edx; rol eax, 3; jbe +1; ret; ret
        (
            &[
                0x8b, 0xc1, 0x85, 0xd2, 0xc1, 0xc0, 3, 0x76, 0x01, 0xc3, 0xc3,
            ],
            4,
        ),
        // mov r8, rcx; mov ecx, edx; shl dword ptr [r8], cl; jb +4
        // mov eax, [r8]; ret; mov eax, edx; ret
        (
            &[
                0x4c, 0x8b, 0xc1, 0x8b, 0xca, 0x41, 0xd3, 0x20, 0x72, 0x04, 0x41, 0x8b, 0x00, 0xc3,
                0x8b, 0xc2, 0xc3,
            ],
            5,
        ),
    ] {
        assert_eq!(assert_refused(code), shift_at(offset), "{code:02x?}");
    }
    // mov ecx, edx; shl rsp, cl; ret
    assert_refused(&[0x8b, 0xca, 0x48, 0xd3, 0xe4, 0xc3]);
    // mov r8, rcx; mov ecx, edx; shl dword ptr [r8], cl; mov eax, [r8]; ret
    let code = [
        0x4c, 0x8b, 0xc1, 0x8b, 0xca, 0x41, 0xd3, 0x20, 0x41, 0x8b, 0x00, 0xc3,
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    assert!(
        view.source.contains("aletheia_mem_shl_u32("),
        "{}",
        view.source
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::Rcx, 0x4000);
        machine.set_register(Gpr::Rdx, u64::from(seed));
        machine
            .map_memory(0x4000, (0xa512_fc01 ^ seed).to_le_bytes().to_vec(), true)
            .unwrap();
        machine
    });
}

#[test]
fn c_recovers_carry_at_each_reaching_definition() {
    let code = [
        0x4d, 0x85, 0xc9, // test r9,r9
        0x74, 0x06, // je negate
        0x49, 0x83, 0xf8, 0x01, // cmp r8,1
        0xeb, 0x03, // jmp join
        0x49, 0xf7, 0xd8, // negate: neg r8
        0x48, 0x8b, 0xc1, // join: mov rax,rcx
        0x48, 0x13, 0xc2, // adc rax,rdx
        0xc3,
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(
        view.source.matches("integer_carry =").count(),
        2,
        "{}",
        view.source
    );
    replay_returning_bytes(&code, &view, |seed| {
        let mut machine = seeded_machine(seed);
        machine.set_register(Gpr::R8, u64::from(seed % 3));
        machine.set_register(Gpr::R9, u64::from(seed % 2));
        machine
    });
    // mov rax,rcx; adc rax,rdx; ret. CF at Win64 entry has no proof.
    assert_eq!(
        assert_refused(&[0x48, 0x8b, 0xc1, 0x48, 0x13, 0xc2, 0xc3]),
        CRefusal::UnsupportedInstruction { address: ENTRY + 3 },
    );
}

#[test]
fn c_keeps_wide_returns_after_narrow_cl_shifts() {
    // mov eax, ecx; mov ecx, edx; shl ax, cl; ret
    assert_c(
        &[0x8b, 0xc1, 0x8b, 0xca, 0x66, 0xd3, 0xe0, 0xc3],
        &["& 31ULL", "0xffffffffffff0000ULL", "uint32_t func_"],
    );
    // mov eax, ecx; mov ecx, edx; sar al, cl; ret
    assert_c(
        &[0x8b, 0xc1, 0x8b, 0xca, 0xd2, 0xf8, 0xc3],
        &["& 31ULL", "< 8ULL ?", ": 7ULL", "uint32_t func_"],
    );
}

#[test]
fn c_rotates_narrow_and_high_byte_lanes_by_an_immediate() {
    // mov rax, rcx; rol al, 9; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0xc0, 0xc0, 9, 0xc3],
        &["<< 1", "((8ULL - 1) & 7ULL)", "uint64_t func_"],
    );
    // mov rax, rcx; rol ax, 9; lea rax, [rax+1]; ret
    assert_c(
        &[
            0x48, 0x8b, 0xc1, 0x66, 0xc1, 0xc0, 9, 0x48, 0x8d, 0x40, 1, 0xc3,
        ],
        &["<< 9", "((16ULL - 9) & 15ULL)"],
    );
    // mov rax, rcx; rol ah, 3; lea rax, [rax+1]; ret
    assert_c(
        &[0x48, 0x8b, 0xc1, 0xc0, 0xc4, 3, 0x48, 0x8d, 0x40, 1, 0xc3],
        &["<< 3", "((8ULL - 3) & 7ULL)"],
    );
}

/// Each function spills a stack address, reloads or copies it, stores
/// through the copy and then reads the slot. A C local for [rsp+8] would miss
/// that store, so C must refuse all of them.
#[test]
fn c_degrades_vector_copies_through_opaque_memory() {
    // movups xmm0,[rdx]; movups [rcx],xmm0 — a 16-byte struct copy through
    // argument memory renders as honest vector memory intrinsics: the lane
    // array is a transient, and the machine-order pair is exactly the copy.
    let code = [
        0x0f, 0x10, 0x02, // movups xmm0,[rdx]
        0x0f, 0x11, 0x01, // movups [rcx],xmm0
        0xc3,
    ];
    let (view, refusal) = c_view(&code);
    assert_eq!(refusal, None, "{}", view.source);
    assert_eq!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    assert!(view.source.contains("load_v128("), "{}", view.source);
    assert!(view.source.contains("store_v128("), "{}", view.source);
}

#[test]
fn c_refuses_stores_through_copied_stack_addresses() {
    let lea_spill = [
        0x48, 0x8d, 0x44, 0x24, 0x08, // lea rax, [rsp+8]
        0x48, 0x89, 0x44, 0x24, 0x10, // mov [rsp+16], rax
        0x48, 0x8b, 0x4c, 0x24, 0x10, // mov rcx, [rsp+16]
    ];
    let store_and_read = [
        0xc7, 0x01, 1, 0, 0, 0, // mov dword ptr [rcx], 1
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0xc3,
    ];
    let lea = [0x48, 0x8d, 0x44, 0x24, 0x08]; // lea rax, [rsp+8]
    let cases: [Vec<u8>; 5] = [
        // cmp edx, 1; cmovb rcx, r8 between the reload and the store
        [
            &lea_spill[..],
            &[0x83, 0xfa, 1, 0x49, 0x0f, 0x42, 0xc8],
            &store_and_read,
        ]
        .concat(),
        [&lea_spill[..], &store_and_read].concat(),
        // push rax; pop rcx
        [&lea[..], &[0x50, 0x59], &store_and_read].concat(),
        // movq xmm0, rax; movd ecx, xmm0
        [
            &lea[..],
            &[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x0f, 0x7e, 0xc1],
            &store_and_read,
        ]
        .concat(),
        // movq xmm0, rax; movq rcx, xmm0
        [
            &lea[..],
            &[0x66, 0x48, 0x0f, 0x6e, 0xc0, 0x66, 0x48, 0x0f, 0x7e, 0xc1],
            &store_and_read,
        ]
        .concat(),
    ];
    for code in cases {
        assert_refused(&code);
    }
}

/// The reload and push/pop cases above: the frame evidence now records the
/// store through the copied address at the slot it writes, so the refusal no
/// longer depends on the copy being invisible.
#[test]
fn stores_through_copied_stack_addresses_reach_the_frame_evidence() {
    let lea = [0x48, 0x8d, 0x44, 0x24, 0x08]; // lea rax, [rsp+8]
    let store_and_read = [
        0xc7, 0x01, 1, 0, 0, 0, // mov dword ptr [rcx], 1
        0x8b, 0x44, 0x24, 0x08, // mov eax, [rsp+8]
        0xc3,
    ];
    let reload = [
        0x48, 0x89, 0x44, 0x24, 0x10, // mov [rsp+16], rax
        0x48, 0x8b, 0x4c, 0x24, 0x10, // mov rcx, [rsp+16]
    ];
    for (copy, store) in [(&reload[..], 15), (&[0x50, 0x59][..], 7)] {
        let code = [&lea[..], copy, &store_and_read].concat();
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        let (frame, _) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        assert!(!frame.partial, "{:?}", frame.warnings);
        let slot = frame
            .stack_slots
            .iter()
            .find(|slot| slot.entry_offset == 8 && slot.width == Some(Width::W32))
            .unwrap_or_else(|| panic!("{:?}", frame.stack_slots));
        let accesses: Vec<_> = slot
            .accesses
            .iter()
            .map(|access| (access.source.va - ENTRY, access.kind))
            .collect();
        assert_eq!(
            accesses,
            [
                (store, frame::AccessKind::Write),
                (store + 6, frame::AccessKind::Read)
            ],
            "{code:02x?}"
        );
        assert_refused(&code);
    }
}

/// An unproved call may return, or leave in its home area, an address it
/// derived from its own stack pointer: a store through either may write this
/// frame, so C must refuse each use.
#[test]
fn c_refuses_stores_through_unproved_call_results() {
    let call = |using: &[u8]| {
        [
            &[0x48, 0x83, 0xec, 0x28][..], // sub rsp, 0x28
            &[0xff, 0x15, 0, 0, 0, 0],     // call [rip+0]
            using,
            &[0x48, 0x83, 0xc4, 0x28, 0xc3], // add rsp, 0x28; ret
        ]
        .concat()
    };
    let store_rcx = [0xc7, 0x01, 1, 0, 0, 0]; // mov dword ptr [rcx], 1
    for using in [
        // mov dword ptr [rax], 1
        vec![0xc7, 0x00, 1, 0, 0, 0],
        // mov rcx, rdi; cmp ebx, 1; cmovb rcx, rax; mov dword ptr [rcx], 1
        [
            &[0x48, 0x8b, 0xcf, 0x83, 0xfb, 1, 0x48, 0x0f, 0x42, 0xc8][..],
            &store_rcx,
        ]
        .concat(),
        // mov rcx, rax; mov eax, ebx; xor edx, edx; div ecx;
        // mov dword ptr [rdi+rax*4], 1
        vec![
            0x48, 0x8b, 0xc8, 0x8b, 0xc3, 0x33, 0xd2, 0xf7, 0xf1, 0xc7, 0x04, 0x87, 1, 0, 0, 0,
        ],
        // mov rcx, [rsp]; mov dword ptr [rcx], 1
        [&[0x48, 0x8b, 0x0c, 0x24][..], &store_rcx].concat(),
    ] {
        let code = call(&using);
        let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
        let (frame, _) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
        assert!(frame.partial, "{code:02x?}");
        assert_refused(&code);
    }
}

/// An indexed buffer's address copied through push and pop and stored
/// through: the store lands in the buffer, so C must refuse.
#[test]
fn c_refuses_indexed_stores_through_a_popped_buffer_address() {
    let code = [
        0x48, 0x83, 0xec, 0x28, // sub rsp, 0x28
        0x83, 0xe1, 0x07, // and ecx, 7
        0x48, 0x8d, 0x44, 0x24, 0x10, // lea rax, [rsp+0x10]
        0x50, 0x5a, // push rax; pop rdx
        0xc6, 0x04, 0x0a, 0x01, // mov byte ptr [rdx+rcx], 1
        0x0f, 0xb6, 0x44, 0x24, 0x10, // movzx eax, byte ptr [rsp+0x10]
        0x48, 0x83, 0xc4, 0x28, 0xc3, // add rsp, 0x28; ret
    ];
    let (ir, _) = lift_bytes(&code, &[ENTRY], Vec::new());
    let (frame, _) = crate::ir::frame::recover(&ir, Ok(None), Cancellation::NEVER).unwrap();
    assert!(
        frame.partial
            || frame
                .indexed_stack_accesses
                .iter()
                .any(|access| access.kind == frame::AccessKind::Write),
        "{:?}",
        frame.indexed_stack_accesses
    );
    assert_refused(&code);
}

/// A callee-saved register read at entry for its value (not for a proved
/// save) is a caller input the C signature cannot express. Rendering it as
/// an uninitialized local would return garbage where the machine returns the
/// caller's register, so each of these stays Evidence.
#[test]
fn c_refuses_entry_values_of_callee_saved_registers() {
    let cases: [&[u8]; 4] = [
        &[0x8b, 0xc3, 0xc3],                   // mov eax,ebx; ret
        &[0x53, 0x8b, 0xc3, 0x5b, 0xc3],       // push rbx; mov eax,ebx; pop rbx; ret
        &[0x53, 0x8d, 0x04, 0x19, 0x5b, 0xc3], // push rbx; lea eax,[rcx+rbx]; pop rbx; ret
        &[0x8b, 0xc6, 0x03, 0xc1, 0xc3],       // mov eax,esi; add eax,ecx; ret
    ];
    for code in cases {
        assert_refused(code);
    }
    // Control: the same push/pop pair around arithmetic that never reads the
    // saved value stays C.
    assert_c(&[0x53, 0x8d, 0x04, 0x11, 0x5b, 0xc3], &["return"]); // lea eax,[rcx+rdx]
}
