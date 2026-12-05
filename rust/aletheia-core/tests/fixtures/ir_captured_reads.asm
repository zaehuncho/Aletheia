PUBLIC captured_byte, captured_scan, captured_borrow_scan, captured_fixed
PUBLIC captured_narrow, captured_wrong_root, captured_changed_index
PUBLIC captured_unchecked_path, captured_late, captured_partial_pointer
PUBLIC captured_call, captured_nested, captured_call_narrow, captured_call_late
PUBLIC captured_call_private
PUBLIC captured_product, captured_product_call
.code

cursor_prefix MACRO
    push rsi
    .pushreg rsi
    .endprolog
    xor eax, eax
ENDM

cursor_read MACRO symbol, variant
    LOCAL done, read_byte
symbol PROC FRAME
    cursor_prefix
    IF variant EQ 5
        ; Any prior unproved store can replace an entry-field capture.
        mov QWORD PTR [rdx], rcx
    ENDIF
    IF variant EQ 6
        mov r8d, DWORD PTR [rdx]
    ELSE
        mov r8, QWORD PTR [rdx]
    ENDIF
    IF variant EQ 2
        mov r9, QWORD PTR [rcx+8]
    ELSE
        mov r9, QWORD PTR [rdx+8]
    ENDIF
    mov r10, QWORD PTR [rdx+16]
    IF variant EQ 4
        test rcx, rcx
        jnz read_byte
    ENDIF
    IF variant EQ 1
        cmp r10d, r9d
    ELSE
        cmp r10, r9
    ENDIF
    jae done
    IF variant EQ 3
        inc r10
    ENDIF
read_byte:
    movzx eax, BYTE PTR [r8+r10]
    inc r10
    mov QWORD PTR [rdx+16], r10
done:
    pop rsi
    ret
symbol ENDP
ENDM

cursor_read captured_byte, 0
cursor_read captured_narrow, 1
cursor_read captured_wrong_root, 2
cursor_read captured_changed_index, 3
cursor_read captured_unchecked_path, 4
cursor_read captured_late, 5
cursor_read captured_partial_pointer, 6

guarded_scan MACRO symbol, accumulate
    LOCAL scan, done
symbol PROC FRAME
    cursor_prefix
    mov rax, rcx
    mov r8, QWORD PTR [rdx]
    mov r9, QWORD PTR [rdx+8]
    mov r10, QWORD PTR [rdx+16]
scan:
    cmp r10, r9
    jae done
    movzx r11d, BYTE PTR [r8+r10]
    accumulate rax, r11
    inc r10
    mov QWORD PTR [rdx+16], r10
    jnc scan
done:
    pop rsi
    ret
symbol ENDP
ENDM

guarded_scan captured_scan, add
guarded_scan captured_borrow_scan, sub

captured_fixed PROC FRAME
    cursor_prefix
    mov r8, QWORD PTR [rdx]
    cmp QWORD PTR [rdx+8], 0
    je fixed_end
    movzx eax, BYTE PTR [r8]
    mov QWORD PTR [rdx+16], 1
fixed_end:
    pop rsi
    ret
captured_fixed ENDP

captured_call PROC FRAME
    push rsi
    .pushreg rsi
    sub rsp, 32
    .allocstack 32
    .endprolog
    mov rsi, rdx
    call captured_byte
    xor eax, DWORD PTR [rsi+16]
    add rsp, 32
    pop rsi
    ret
captured_call ENDP

call_reader MACRO symbol, target
symbol PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    call target
    add rsp, 40
    ret
symbol ENDP
ENDM

call_reader captured_nested, captured_call
call_reader captured_call_narrow, captured_narrow
call_reader captured_call_late, captured_late

captured_product PROC FRAME
    cursor_prefix
    mov r8, QWORD PTR [rdx]
    mov r9, QWORD PTR [rdx+8]
    mov r10, QWORD PTR [rdx+16]
    cmp r10, r9
    jae product_end
    movzx eax, BYTE PTR [r8+r10]
    inc r10
    mov QWORD PTR [rdx+16], r10
    mul rcx
    jnc product_end
    xor rax, rdx
product_end:
    pop rsi
    ret
captured_product ENDP

call_reader captured_product_call, captured_product

captured_call_private PROC FRAME
    sub rsp, 56
    .allocstack 56
    .endprolog
    lea rdx, [rsp+32]
    mov QWORD PTR [rdx], 0
    mov QWORD PTR [rdx+8], 0
    mov QWORD PTR [rdx+16], 0
    call captured_byte
    add rsp, 56
    ret
captured_call_private ENDP

END
