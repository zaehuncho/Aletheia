PUBLIC observe_strings, missing_terminator, unknown_branch, unknown_write, loop_budget
PUBLIC sentinel_filled, sentinel_no_nul, sentinel_skipped_nul, sentinel_clobbered_nul
PUBLIC sentinel_hole, sentinel_wrong_stride, sentinel_pointer_result

.const
encoded BYTE 17h,35h,3Eh,3Fh,36h,7Ah,38h,23h,2Eh,3Fh,29h

.code
observe_strings PROC
    push rbp
    sub rsp, 70h
    lea rbp, [rsp+70h]
    mov [rsp+68h], ecx
    mov rax, 6169656874656C41h
    mov [rsp+20h], rax
    mov BYTE PTR [rsp+28h], 0

    mov DWORD PTR [rsp+40h], 00690057h
    mov DWORD PTR [rsp+44h], 00650064h
    mov DWORD PTR [rsp+48h], 00320020h
    mov WORD PTR [rsp+4Ch], 0

    lea r11, encoded
    xor r10d, r10d
decode_byte:
    mov al, [r11+r10]
    xor al, 5Ah
    mov [rsp+r10+50h], al
    inc r10d
    cmp r10d, 11
    jb decode_byte
    mov BYTE PTR [rsp+5Bh], 0

    lea rcx, [rsp+20h]
    lea rdx, [rsp+40h]
    lea r8, [rsp+50h]
    call sum_strings
    add rsp, 70h
    pop rbp
    ret
observe_strings ENDP

missing_terminator PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 54584554h
    lea rcx, [rsp+20h]
    call ignore_argument
    add rsp, 38h
    ret
missing_terminator ENDP

unknown_branch PROC
    test ecx, ecx
    je no_call
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 54584554h
    mov BYTE PTR [rsp+24h], 0
    lea rcx, [rsp+20h]
    call ignore_argument
    add rsp, 38h
no_call:
    xor eax, eax
    ret
unknown_branch ENDP

unknown_write PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 54584554h
    mov BYTE PTR [rsp+24h], 0
    mov BYTE PTR [rsp+22h], cl
    lea rcx, [rsp+20h]
    call ignore_argument
    add rsp, 38h
    ret
unknown_write ENDP

loop_budget PROC
spin:
    jmp spin
loop_budget ENDP

sum_strings PROC
    xor eax, eax
sum_ascii:
    movzx r9d, BYTE PTR [rcx]
    add eax, r9d
    inc rcx
    test r9d, r9d
    jne sum_ascii
sum_wide:
    movzx r9d, WORD PTR [rdx]
    add eax, r9d
    add rdx, 2
    test r9d, r9d
    jne sum_wide
sum_decoded:
    movzx r9d, BYTE PTR [r8]
    add eax, r9d
    inc r8
    test r9d, r9d
    jne sum_decoded
    ret
sum_strings ENDP

ignore_argument PROC
    xor eax, eax
    ret
ignore_argument ENDP

read_bytes PROC
    xor eax, eax
read_next_byte:
    movzx r9d, BYTE PTR [rcx]
    add eax, r9d
    inc rcx
    test r9d, r9d
    jnz read_next_byte
    ret
read_bytes ENDP

read_stride_two PROC
    xor eax, eax
read_second_byte:
    movzx r9d, BYTE PTR [rcx]
    add eax, r9d
    add rcx, 2
    test r9d, r9d
    jnz read_second_byte
    ret
read_stride_two ENDP

read_pointer_result PROC
    xor eax, eax
read_then_return_pointer:
    movzx r9d, BYTE PTR [rcx]
    add eax, r9d
    inc rcx
    test r9d, r9d
    jnz read_then_return_pointer
    xor eax, ecx
    ret
read_pointer_result ENDP

sentinel_filled PROC
    sub rsp, 38h
    xor r10d, r10d
fill_every_byte:
    mov BYTE PTR [rsp+r10+20h], cl
    inc ecx
    inc r10d
    cmp r10d, 4
    jb fill_every_byte
    mov BYTE PTR [rsp+24h], 0
    lea rcx, [rsp+20h]
    call read_bytes
    add rsp, 38h
    ret
sentinel_filled ENDP

sentinel_no_nul PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 21434241h
    lea rcx, [rsp+20h]
    call read_bytes
    add rsp, 38h
    ret
sentinel_no_nul ENDP

sentinel_skipped_nul PROC
    sub rsp, 38h
    mov BYTE PTR [rsp+20h], 41h
    test ecx, ecx
    jz no_nul_written
    mov BYTE PTR [rsp+21h], 0
no_nul_written:
    lea rcx, [rsp+20h]
    call read_bytes
    add rsp, 38h
    ret
sentinel_skipped_nul ENDP

sentinel_clobbered_nul PROC
    sub rsp, 38h
    mov WORD PTR [rsp+20h], 0041h
    mov BYTE PTR [rsp+21h], cl
    lea rcx, [rsp+20h]
    call read_bytes
    add rsp, 38h
    ret
sentinel_clobbered_nul ENDP

sentinel_hole PROC
    sub rsp, 38h
    xor r10d, r10d
fill_every_other_byte:
    mov BYTE PTR [rsp+r10+20h], 41h
    add r10d, 2
    cmp r10d, 4
    jb fill_every_other_byte
    mov BYTE PTR [rsp+24h], 0
    lea rcx, [rsp+20h]
    call read_bytes
    add rsp, 38h
    ret
sentinel_hole ENDP

sentinel_wrong_stride PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 00000041h
    lea rcx, [rsp+20h]
    call read_stride_two
    add rsp, 38h
    ret
sentinel_wrong_stride ENDP

sentinel_pointer_result PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], 00000041h
    lea rcx, [rsp+20h]
    call read_pointer_result
    add rsp, 38h
    ret
sentinel_pointer_result ENDP

; The return must be the difference between the final cursor and its base.
length_registers MACRO name, arithmetic
    LOCAL next_byte, done
name PROC
    cmp BYTE PTR [rcx], 0
    mov rax, rcx
    je done
next_byte:
    inc rcx
    cmp BYTE PTR [rcx], 0
    jne next_byte
done:
    arithmetic rcx, rax
    mov rax, rcx
    ret
name ENDP
ENDM

length_registers scan_length_registers, sub
length_registers scan_retains_address, add

length_slots MACRO name, arithmetic
    LOCAL next_slot_byte, test_slot_byte, slot_length
name PROC
    mov [rsp+8], rcx
    sub rsp, 18h
    mov rax, [rsp+20h]
    mov [rsp], rax
    jmp test_slot_byte
next_slot_byte:
    mov rax, [rsp+20h]
    inc rax
    mov [rsp+20h], rax
test_slot_byte:
    mov rax, [rsp+20h]
    movsx eax, BYTE PTR [rax]
    test eax, eax
    je slot_length
    jmp next_slot_byte
slot_length:
    mov rax, [rsp]
    mov rcx, [rsp+20h]
    arithmetic rcx, rax
    mov rax, rcx
    add rsp, 18h
    ret
name ENDP
ENDM

length_slots scan_length_slots, sub
length_slots scan_retains_slot_address, add

scan_address_flags PROC
    xor edx, edx
next_parity_byte:
    movzx eax, BYTE PTR [rcx]
    inc rcx
    setp dl
    test eax, eax
    jne next_parity_byte
    mov eax, edx
    ret
scan_address_flags ENDP

length_caller MACRO name, worker, terminate
    PUBLIC name
name PROC
    sub rsp, 38h
    mov DWORD PTR [rsp+20h], ecx
    IF terminate
        mov BYTE PTR [rsp+24h], 0
    ENDIF
    lea rcx, [rsp+20h]
    call worker
    add rsp, 38h
    ret
name ENDP
ENDM

length_caller sentinel_length_registers, scan_length_registers, 1
length_caller sentinel_length_slots, scan_length_slots, 1
length_caller sentinel_length_no_nul, scan_length_slots, 0
length_caller sentinel_length_returns_address, scan_retains_address, 1
length_caller sentinel_length_returns_slot_address, scan_retains_slot_address, 1
length_caller sentinel_length_address_flags, scan_address_flags, 1

PUBLIC sentinel_length_reads_home, sentinel_length_reads_register, sentinel_length_reads_flags

sentinel_length_reads_home PROC
    sub rsp, 38h
    mov BYTE PTR [rsp+20h], 0
    lea rcx, [rsp+20h]
    call scan_length_slots
    mov rax, [rsp]
    add rsp, 38h
    ret
sentinel_length_reads_home ENDP

sentinel_length_reads_register PROC
    sub rsp, 38h
    mov BYTE PTR [rsp+20h], 0
    lea rcx, [rsp+20h]
    call scan_length_registers
    mov rax, rcx
    add rsp, 38h
    ret
sentinel_length_reads_register ENDP

sentinel_length_reads_flags PROC
    sub rsp, 38h
    mov WORD PTR [rsp+20h], 0041h
    lea rcx, [rsp+20h]
    call scan_length_registers
    jz length_cmp_done
    mov eax, 1
length_cmp_done:
    add rsp, 38h
    ret
sentinel_length_reads_flags ENDP

PUBLIC pointee_read, pointee_read_forwarded, pointee_read_private
PUBLIC pointee_write, pointee_write_forwarded
PUBLIC pointee_read_after_write, pointee_read_after_write_forwarded

pointee_read PROC
    mov [rsp+8], rcx
    sub rsp, 18h
    xor eax, eax
    cmp QWORD PTR [rsp+20h], 0
    je pointee_read_done
    mov rax, [rsp+20h]
    mov rax, [rax]
    mov [rsp], rax
    xor eax, eax
    cmp QWORD PTR [rsp], 0
    je pointee_read_done
    mov rax, [rsp]
    mov eax, [rax+20h]
pointee_read_done:
    add rsp, 18h
    ret
pointee_read ENDP

pointee_read_forwarded PROC
    sub rsp, 28h
    call pointee_read
    add rsp, 28h
    ret
pointee_read_forwarded ENDP

pointee_read_private PROC
    sub rsp, 38h
    mov [rsp+20h], rcx
    lea rcx, [rsp+20h]
    call pointee_read
    add rsp, 38h
    ret
pointee_read_private ENDP

pointee_write PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov rax, [rax]
    mov [rax+20h], edx
    mov eax, 1
    ret
pointee_write ENDP

pointee_write_forwarded PROC
    sub rsp, 28h
    call pointee_write
    add rsp, 28h
    ret
pointee_write_forwarded ENDP

pointee_read_after_write PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov [rax+8], edx
    mov rax, [rax]
    mov eax, [rax+20h]
    ret
pointee_read_after_write ENDP

pointee_read_after_write_forwarded PROC
    sub rsp, 28h
    call pointee_read_after_write
    add rsp, 28h
    ret
pointee_read_after_write_forwarded ENDP

END
