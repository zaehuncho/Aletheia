PUBLIC observe_helper_strings, stop_at_indirect, stop_at_bad_return

.const
encoded BYTE 18h, 2Fh, 33h, 36h, 3Eh, 3Fh, 28h

.code
observe_helper_strings PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog
    lea rcx, [rsp+20h]
    call assemble_string
    lea rcx, [rsp+20h]
    call sum_ascii
    mov [rsp+48h], eax
    lea rcx, [rsp+20h]
    call rewrite_string
    lea rcx, [rsp+20h]
    call sum_ascii
    add eax, [rsp+48h]
    add rsp, 58h
    ret
observe_helper_strings ENDP

stop_at_indirect PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog
    lea rcx, [rsp+20h]
    call assemble_string
    lea rcx, [rsp+20h]
    call rax
    lea rcx, [rsp+20h]
    call rewrite_string
    add rsp, 58h
    ret
stop_at_indirect ENDP

stop_at_bad_return PROC FRAME
    sub rsp, 58h
    .allocstack 58h
    .endprolog
    lea rcx, [rsp+20h]
    call assemble_string
    lea rcx, [rsp+20h]
    call unsupported_return
    lea rcx, [rsp+20h]
    call rewrite_string
    add rsp, 58h
    ret
stop_at_bad_return ENDP

assemble_string PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call decode_string
    add rsp, 28h
    ret
assemble_string ENDP

decode_string PROC
    lea r11, encoded
    xor r10d, r10d
decode_byte:
    mov al, [r11+r10]
    xor al, 5Ah
    mov [rcx+r10], al
    inc r10d
    cmp r10d, 7
    jb decode_byte
    mov BYTE PTR [rcx+7], 0
    ret
decode_string ENDP

rewrite_string PROC
    mov DWORD PTR [rcx], 7478654Eh
    mov BYTE PTR [rcx+4], 0
    ret
rewrite_string ENDP

sum_ascii PROC
    xor eax, eax
sum_byte:
    movzx r9d, BYTE PTR [rcx]
    add eax, r9d
    inc rcx
    test r9d, r9d
    jne sum_byte
    ret
sum_ascii ENDP

unsupported_return PROC
    ret 8
unsupported_return ENDP

END
