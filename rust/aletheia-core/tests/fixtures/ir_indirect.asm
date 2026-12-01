.const
target_slot QWORD target_leaf
target_table QWORD alternate_leaf, target_leaf, alternate_leaf
table_root QWORD target_table

.code
target_leaf PROC
    mov eax, ecx
    xor eax, 0A17h
    ret
target_leaf ENDP

alternate_leaf PROC
    mov eax, 0BADh
    ret
alternate_leaf ENDP

register_jump PROC
    lea rax, target_leaf
    mov r10, rax
    jmp r10
register_jump ENDP

pointer_jump PROC
    jmp QWORD PTR [target_slot]
pointer_jump ENDP

pointer_call PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call QWORD PTR [target_slot]
    add rsp, 28h
    ret
pointer_call ENDP

indexed_jump PROC
    lea r10, table_root
    mov r10, QWORD PTR [r10]
    mov edx, 1
    lea r11, [r10 + rdx * 8]
    jmp QWORD PTR [r11]
indexed_jump ENDP

indexed_call PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea r10, table_root + 8
    mov r10, QWORD PTR [r10 - 8]
    lea r11, [r10 + 8]
    mov edx, 1
    mov r9d, edx
    call QWORD PTR [r11 + r9 * 8 - 8]
    add rsp, 28h
    ret
indexed_call ENDP

END
