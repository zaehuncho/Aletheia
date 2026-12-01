PUBLIC read_before_limit, read_at_limit, read_large_after_call, read_wide_forwarded
PUBLIC write_large_after_call, read_past_offset_end, read_beyond_offset_width
PUBLIC read_high_positive_offset, read_negative_disp32, read_min_disp32
.code

scalar_reader PROC
    mov eax, 1
    ret
scalar_reader ENDP

read_pointee MACRO name, displacement
name PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov rax, [rax]
    mov eax, [rax+displacement]
    ret
name ENDP
ENDM

read_pointee read_before_limit, 0ffch
read_pointee read_at_limit, 1000h

read_large_after_call PROC
    mov [rsp+8], rcx
    sub rsp, 38h
    call scalar_reader
    mov rax, [rsp+40h]
    mov rax, [rax]
    mov eax, [rax+1be8h]
    add rsp, 38h
    ret
read_large_after_call ENDP

read_wide_forwarded PROC
    sub rsp, 28h
    call read_at_limit
    add rsp, 28h
    ret
read_wide_forwarded ENDP

read_high_positive_offset PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov rax, [rax]
    lea rax, [rax+7fffffffh]
    mov eax, [rax+8]
    ret
read_high_positive_offset ENDP

read_negative_disp32 PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov rax, [rax]
    ; Select the disp32 encoding of MOV EAX,[RAX-8] instead of disp8.
    BYTE 08bh, 080h, 0f8h, 0ffh, 0ffh, 0ffh
    ret
read_negative_disp32 ENDP

read_pointee read_min_disp32, -80000000h

write_large_after_call PROC
    mov [rsp+8], rcx
    sub rsp, 38h
    call scalar_reader
    mov rax, [rsp+40h]
    mov rax, [rax]
    mov DWORD PTR [rax+1be8h], 1
    add rsp, 38h
    ret
write_large_after_call ENDP

read_far_pointee MACRO name, displacement
name PROC
    mov [rsp+8], rcx
    mov rax, [rsp+8]
    mov rax, [rax]
    lea rax, [rax+7fffffffh]
    lea rax, [rax+7fffffffh]
    mov eax, [rax+displacement]
    ret
name ENDP
ENDM

; Starts at 0xfffffffe, but the four-byte read ends past a u32 offset.
read_far_pointee read_past_offset_end, 0
read_far_pointee read_beyond_offset_width, 8

END
