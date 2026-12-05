PUBLIC packed_after_word, packed_after_nested, packed_branch_reload
PUBLIC packed_stale_lane, packed_stale_branch, packed_unproved_call, packed_call_mxcsr
PUBLIC packed_word, packed_nested_word

.code

packed_word PROC
    mov eax, edx
    inc eax
    mov DWORD PTR [rcx+4], eax
    ret
packed_word ENDP

packed_nested_word PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    call packed_word
    add rsp, 40
    ret
packed_nested_word ENDP

observes_xmm PROC
    movd eax, xmm0
    ret
observes_xmm ENDP

packed_call MACRO symbol, callee, mode
    LOCAL ready
symbol PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    IF mode EQ 1 OR mode EQ 2 OR mode EQ 3
        movdqu xmm0, XMMWORD PTR [rsi]
    ENDIF
    IF mode EQ 2 OR mode EQ 3
        xor eax, eax
        test r8d, r8d
        jz ready
    ENDIF
    mov rcx, rsi
    mov edx, r8d
    call callee
    IF mode EQ 0 OR mode EQ 2 OR mode EQ 4
        movdqu xmm0, XMMWORD PTR [rsi]
    ENDIF
ready:
    movdqu XMMWORD PTR [rbx], xmm0
    IF mode EQ 4
        stmxcsr DWORD PTR [rbx+16]
    ENDIF
    add rsp, 40
    pop rsi
    pop rbx
    ret
symbol ENDP
ENDM

packed_call packed_after_word, packed_word, 0
packed_call packed_after_nested, packed_nested_word, 0
packed_call packed_branch_reload, packed_word, 2
packed_call packed_stale_lane, packed_word, 1
packed_call packed_stale_branch, packed_word, 3
packed_call packed_unproved_call, observes_xmm, 0
packed_call packed_call_mxcsr, packed_word, 4

END
