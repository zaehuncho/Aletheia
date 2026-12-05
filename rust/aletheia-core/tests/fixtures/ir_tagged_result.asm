PUBLIC tagged_cursor_read, tagged_private_call, tagged_saved_call
PUBLIC tagged_wrong_arm, tagged_tag_overwrite, tagged_alias
PUBLIC tagged_address_escape

.code

; Tag 1 initializes the error byte. Tag 0 initializes the value qword.
tagged_cursor_read PROC FRAME
    push rsi
    .pushreg rsi
    .endprolog
    xor eax, eax
    xor r11d, r11d
    mov r8, QWORD PTR [rdx]
    mov r9, QWORD PTR [rdx+8]
    mov r10, QWORD PTR [rdx+16]
    cmp r10, r9
    jae short_read
    movzx eax, BYTE PTR [r8+r10]
    inc r10
    mov QWORD PTR [rdx+16], r10
    mov QWORD PTR [rcx+8], rax
    jmp write_tag
short_read:
    mov r11b, 1
    mov BYTE PTR [rcx+1], 77
write_tag:
    mov BYTE PTR [rcx], r11b
    pop rsi
    ret
tagged_cursor_read ENDP

result_call MACRO symbol, variant
    LOCAL error_value, done
symbol PROC FRAME
    push rbp
    .pushreg rbp
    IF variant GE 4
        push rbx
        .pushreg rbx
        sub rsp, 56
        .allocstack 56
        lea rbp, [rsp+48]
    ELSE
        sub rsp, 48
        .allocstack 48
        lea rbp, [rsp+48]
    ENDIF
    .setframe rbp, 48
    .endprolog
    IF variant GE 4
        lea rbx, [rbp-16]
        mov rcx, rbx
    ELSE
        lea rcx, [rbp-16]
    ENDIF
    IF variant EQ 3
        lea rdx, [rbp-16]
    ENDIF
    call tagged_cursor_read
    IF variant EQ 2
        mov BYTE PTR [rbp-16], 1
    ENDIF
    IF variant GE 4
        cmp BYTE PTR [rbx], 1
    ELSE
        cmp BYTE PTR [rbp-16], 1
    ENDIF
    IF variant EQ 1
        jne error_value
    ELSE
        je error_value
    ENDIF
    mov rax, QWORD PTR [rbp-8]
    jmp done
error_value:
    movzx eax, BYTE PTR [rbp-15]
done:
    IF variant EQ 5
        xor rax, rbx
    ENDIF
    IF variant GE 4
        add rsp, 56
        pop rbx
    ELSE
        add rsp, 48
    ENDIF
    pop rbp
    ret
symbol ENDP
ENDM

result_call tagged_private_call, 0
result_call tagged_wrong_arm, 1
result_call tagged_tag_overwrite, 2
result_call tagged_alias, 3
result_call tagged_saved_call, 4
result_call tagged_address_escape, 5

END
