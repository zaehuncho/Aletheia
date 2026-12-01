//! C previews of lifted integer effects and constant register indices.

use super::*;

fn c_view(code: &[u8]) -> (DecompiledFunction, Option<CRefusal>) {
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
fn assert_refused(code: &[u8]) -> CRefusal {
    let (view, refusal) = c_view(code);
    assert_ne!(view.dialect, Some(render::Dialect::C), "{}", view.source);
    refusal.unwrap_or_else(|| panic!("no refusal\n{}", view.source))
}

fn with_private_argument_slot(body: &[u8]) -> Vec<u8> {
    let mut code = vec![
        0x48, 0x83, 0xec, 8, // sub rsp, 8
        0x48, 0x89, 0x0c, 0x24, // mov [rsp], rcx
        0x48, 0x8b, 0x0c, 0x24, // mov rcx, [rsp]
    ];
    code.extend_from_slice(body);
    code.extend_from_slice(&[0x48, 0x83, 0xc4, 8, 0xc3]); // add rsp, 8; ret
    code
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
    let cases = [
        guarded_byte_leaf(&[], 0x7d, &[]), // signed comparison
        guarded_byte_leaf(&[], 0x73, &[0x48, 0xff, 0x04, 0x24]), // inc qword ptr [rsp] after checking
        guarded_byte_leaf(&[0x48, 0xff, 0xc2], 0x73, &[]),       // inc rdx before checking
        guarded_byte_leaf(&[0x42, 0xc6, 0x04, 0x09, 0x41], 0x73, &[]), // unbounded store into the input
        guarded_byte_leaf(&[0x4c, 0x8d, 0x1c, 0x24], 0x73, &[]),       // take the frame's address
        guarded_byte_leaf(&[0x45, 0x85, 0xc9, 0x75, 6], 0x73, &[]),    // branch around the check
    ];
    for code in cases {
        assert_eq!(assert_refused(&code), CRefusal::UnsupportedProjection);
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
    assert_eq!(assert_refused(&code), CRefusal::UnsupportedProjection);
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
        assert_eq!(assert_refused(&changed), CRefusal::UnsupportedProjection);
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
        assert_refused(&partly_initialized),
        CRefusal::UnsupportedProjection
    );

    let bypass32 = [0x85, 0xd2, 0x74, 3]; // test edx, edx; je over the write
    let partly_initialized_word = [&setup32[..], &bypass32, &write32, &read16, &end32].concat();
    assert_eq!(
        assert_refused(&partly_initialized_word),
        CRefusal::UnsupportedProjection
    );

    let high_read = [0x8b, 0x44, 0x24, 4]; // mov eax, [rsp+4]
    let unequal_start = [&setup[..], &write, &high_read, &end].concat();
    assert_eq!(
        assert_refused(&unequal_start),
        CRefusal::UnsupportedProjection
    );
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
        assert_eq!(assert_refused(&body), CRefusal::UnsupportedProjection);
    }

    let branch = [0x85, 0xd2, 0x74, 6]; // test edx, edx; je to the narrow write
    let join = [0xeb, 3, 0x89, 0x14, 0x24]; // jmp over mov dword ptr [rsp], edx
    let mismatched_paths = [&setup[..], &branch, &write, &join, &read, &end].concat();
    assert_eq!(
        assert_refused(&mismatched_paths),
        CRefusal::UnsupportedProjection
    );
}

#[test]
fn c_refuses_argument_offsets_without_one_bounded_index() {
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
        assert_eq!(
            assert_refused(&with_private_argument_slot(body)),
            CRefusal::UnsupportedProjection
        );
    }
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
    // The same sequence with `mov ecx, 2; sar eax, cl` is not a division, so
    // the dividend extension it would have absorbed stays unsupported.
    let refusal = assert_refused(&[
        0x8b, 0xc1, 0x99, 0x83, 0xe2, 0x03, 0x03, 0xc2, 0xb9, 2, 0, 0, 0, 0xd3, 0xf8, 0xc3,
    ]);
    assert_eq!(
        refusal,
        CRefusal::UnsupportedInstruction { address: ENTRY + 2 }
    );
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
        // mov eax, ecx; test edx, edx; rol eax, 3; jz +1; ret; ret
        (
            &[
                0x8b, 0xc1, 0x85, 0xd2, 0xc1, 0xc0, 3, 0x74, 0x01, 0xc3, 0xc3,
            ],
            4,
        ),
        // mov eax, ecx; mov ecx, edx; shl ax, cl; ret
        (&[0x8b, 0xc1, 0x8b, 0xca, 0x66, 0xd3, 0xe0, 0xc3], 4),
        // mov eax, ecx; mov ecx, edx; sar al, cl; ret
        (&[0x8b, 0xc1, 0x8b, 0xca, 0xd2, 0xf8, 0xc3], 4),
        // mov r8, rcx; mov ecx, edx; shl dword ptr [r8], cl; mov eax, [r8]; ret
        (
            &[
                0x4c, 0x8b, 0xc1, 0x8b, 0xca, 0x41, 0xd3, 0x20, 0x41, 0x8b, 0x00, 0xc3,
            ],
            5,
        ),
    ] {
        assert_eq!(assert_refused(code), shift_at(offset), "{code:02x?}");
    }
    // mov ecx, edx; shl rsp, cl; ret
    assert_refused(&[0x8b, 0xca, 0x48, 0xd3, 0xe4, 0xc3]);
}

#[test]
fn c_rotates_narrow_and_high_byte_lanes_by_an_immediate() {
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
