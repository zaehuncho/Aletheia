PUBLIC read_saved_input, read_at_home_end, read_on_join
PUBLIC read_clobbered_home, read_overlapping_home
PUBLIC read_without_full_store
PUBLIC read_with_rbx, read_with_two_saves, read_with_rbx_after_writer
PUBLIC read_fifth_in_spill, write_fifth_in_spill, read_after_stack_shift
PUBLIC clobber_after_stack_shift, read_after_push_pointer_call, read_after_stack_purge
PUBLIC read_after_partial_spill, read_after_partial_rewrite, read_after_full_rewrite
PUBLIC read_after_indirect
PUBLIC read_home_save, read_home_after_writer, read_home_after_opaque

.code

read_payload PROC
    mov [rsp+8], rcx
    mov rax, [rcx]
    mov eax, [rax+20h]
    ret
read_payload ENDP

write_payload PROC
    mov [rcx+10h], edx
    mov eax, 1
    ret
write_payload ENDP

unproved_payload PROC
    mov eax, r10d
    ret
unproved_payload ENDP

scalar_reader PROC
    mov eax, 1
    ret
scalar_reader ENDP

opaque_reader PROC
    mov eax, [rcx+rdx*4]
    ret
opaque_reader ENDP

scalar_summary PROC
    sub rsp, 28h
    call scalar_reader
    add rsp, 28h
    ret
scalar_summary ENDP

fifth_reader PROC
    mov rax, [rsp+28h]
    ret
fifth_reader ENDP

fifth_writer PROC
    mov [rsp+28h], rdx
    mov eax, 1
    ret
fifth_writer ENDP

wrong_return PROC
    mov eax, 1
    ret 8
wrong_return ENDP

read_saved_input PROC
    mov [rsp+8], rcx
    sub rsp, 38h
    call read_payload
    mov rax, [rsp+40h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_saved_input ENDP

read_at_home_end PROC
    sub rsp, 38h
    mov [rsp+20h], rcx
    call read_payload
    mov rax, [rsp+20h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_at_home_end ENDP

read_on_join PROC FRAME
    mov [rsp+8], rcx
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    test edx, edx
    jz read_join
    call read_payload
read_join:
    mov rax, [rsp+40h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_on_join ENDP

load_saved_input MACRO name, worker
    PUBLIC name
name PROC
    mov [rsp+8], rcx
    sub rsp, 38h
    call worker
    mov rax, [rsp+40h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
name ENDP
ENDM

load_saved_input read_after_writer, write_payload
load_saved_input read_after_unproved_call, unproved_payload
load_saved_input read_after_summary, scalar_summary

read_saved_home MACRO name, worker
name PROC
    mov [rsp+8], rbx
    mov [rsp+10h], rcx
    sub rsp, 28h
    xor ebx, ebx
    call worker
    mov rax, [rsp+38h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add eax, ebx
    mov rbx, [rsp+30h]
    add rsp, 28h
    ret
name ENDP
ENDM

read_saved_home read_home_save, read_payload
read_saved_home read_home_after_writer, write_payload
read_saved_home read_home_after_opaque, opaque_reader

read_clobbered_home PROC
    sub rsp, 38h
    mov [rsp], rcx
    mov rcx, rdx
    call read_payload
    mov rax, [rsp]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_clobbered_home ENDP

read_overlapping_home PROC
    sub rsp, 38h
    mov [rsp+1ch], rcx
    call read_payload
    mov rax, [rsp+1ch]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_overlapping_home ENDP

read_without_full_store PROC
    sub rsp, 38h
    test edx, edx
    jz read_uninitialized
    mov [rsp+20h], rcx
read_uninitialized:
    call read_payload
    mov rax, [rsp+20h]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, 38h
    ret
read_without_full_store ENDP

read_preserved_register MACRO name, worker, reserve, second_save
name PROC FRAME
    push rbx
    .pushreg rbx
    IF second_save
        push rsi
        .pushreg rsi
    ENDIF
    sub rsp, reserve
    .allocstack reserve
    .endprolog
    mov rbx, rcx
    call worker
    mov rax, [rbx]
    mov eax, [rax+24h]
    add rsp, reserve
    IF second_save
        pop rsi
    ENDIF
    pop rbx
    ret
name ENDP
ENDM

read_preserved_register read_with_rbx, scalar_reader, 30h, 0
read_preserved_register read_with_two_saves, scalar_reader, 28h, 1
read_preserved_register read_with_rbx_after_writer, write_payload, 30h, 0
read_preserved_register read_after_push_pointer_call, read_payload, 30h, 0

load_spill MACRO slot, reserve
    mov rax, [rsp+slot]
    mov rax, [rax]
    mov eax, [rax+24h]
    add rsp, reserve
    ret
ENDM

read_spill_at_home_end MACRO name, worker
name PROC
    sub rsp, 38h
    mov [rsp+20h], rcx
    call worker
    load_spill 20h, 38h
name ENDP
ENDM

read_spill_at_home_end read_fifth_in_spill, fifth_reader
read_spill_at_home_end write_fifth_in_spill, fifth_writer
read_spill_at_home_end read_after_stack_purge, wrong_return

read_after_stack_shift PROC
    sub rsp, 30h
    mov [rsp+20h], rcx
    sub rsp, 8
    call read_payload
    load_spill 28h, 38h
read_after_stack_shift ENDP

clobber_after_stack_shift PROC
    sub rsp, 48h
    mov [rsp+20h], rcx
    add rsp, 10h
    call read_payload
    load_spill 10h, 38h
clobber_after_stack_shift ENDP

read_after_partial_spill PROC
    sub rsp, 38h
    mov [rsp+20h], ecx
    call read_payload
    load_spill 20h, 38h
read_after_partial_spill ENDP

read_after_partial_rewrite PROC
    sub rsp, 38h
    mov [rsp+20h], rcx
    mov [rsp+24h], edx
    call read_payload
    load_spill 20h, 38h
read_after_partial_rewrite ENDP

read_after_full_rewrite PROC
    sub rsp, 38h
    mov [rsp+20h], rcx
    mov [rsp+20h], rdx
    call read_payload
    load_spill 20h, 38h
read_after_full_rewrite ENDP

read_after_indirect PROC
    mov [rsp+8], rcx
    sub rsp, 38h
    lea r11, read_payload
    call r11
    load_spill 40h, 38h
read_after_indirect ENDP

END
