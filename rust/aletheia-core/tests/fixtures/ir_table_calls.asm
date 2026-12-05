PUBLIC table_closed_call
PUBLIC table_reset_then_call
PUBLIC table_projection_leaf
PUBLIC table_call_reads_scratch
PUBLIC table_read_scratch_leaf
.code

table_closed_call PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov r8d, ecx
    cmp r8, 1
    ja table_closed_call_default
    lea r11, table_closed_call_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
table_closed_call_first:
    call table_projection_leaf
    add rsp, 40
    ret
table_closed_call_second:
    mov eax, 33
    add rsp, 40
    ret
table_closed_call_default:
    mov eax, 44
    add rsp, 40
    ret
    ALIGN 4
table_closed_call_entries DWORD table_closed_call_first - table_closed_call_entries, table_closed_call_second - table_closed_call_entries
table_closed_call ENDP


table_reset_then_call PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov r8d, ecx
    cmp r8, 1
    ja table_reset_then_call_default
    lea r11, table_reset_then_call_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
table_reset_then_call_first:
    xor r10d, r10d
    xor r11d, r11d
    call table_projection_leaf
    add rsp, 40
    ret
table_reset_then_call_second:
    mov eax, 33
    add rsp, 40
    ret
table_reset_then_call_default:
    mov eax, 44
    add rsp, 40
    ret
    ALIGN 4
table_reset_then_call_entries DWORD table_reset_then_call_first - table_reset_then_call_entries, table_reset_then_call_second - table_reset_then_call_entries
table_reset_then_call ENDP

table_projection_leaf PROC
    lea eax, [rcx+21]
    ret
table_projection_leaf ENDP
table_call_reads_scratch PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov r8d, ecx
    cmp r8, 1
    ja scratch_default
    lea r11, scratch_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
scratch_first:
    call table_read_scratch_leaf
    add rsp, 40
    ret
scratch_second:
    mov eax, 33
    add rsp, 40
    ret
scratch_default:
    mov eax, 44
    add rsp, 40
    ret
    ALIGN 4
scratch_entries DWORD scratch_first - scratch_entries, scratch_second - scratch_entries
table_call_reads_scratch ENDP

table_read_scratch_leaf PROC
    mov rax, r10
    sub rax, r11
    ret
table_read_scratch_leaf ENDP
END
