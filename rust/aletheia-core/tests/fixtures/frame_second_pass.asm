; Calls whose callee proof decides the frame's second pass (Codex #804).

.code

; Proved closed and read-only: it reads no memory and writes none.
state_check PROC
    xor eax, eax
    test rcx, rcx
    sete al
    ret
state_check ENDP

; Never proved closed: the result is derived from the stack pointer.
rsp_derived PROC
    lea rax, [rsp+8]
    ret
rsp_derived ENDP

; Proved closed: it returns the pointer it received.
identity PROC
    mov rax, rcx
    ret
identity ENDP

; After the proved call, a pointer loaded through an untainted base is not
; callee-derived, so the frame is complete in the second pass.
proved_reload PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    call state_check
    mov rax, [rbx]
    mov dword ptr [rax], 1
    mov eax, 7
    add rsp, 20h
    pop rbx
    ret
proved_reload ENDP

; The same shape after an unproved callee stays strict.
strict_reload PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    call rsp_derived
    mov rax, [rbx]
    mov dword ptr [rax], 1
    mov eax, 7
    add rsp, 20h
    pop rbx
    ret
strict_reload ENDP

; A closed identity callee given a frame address may return it.
identity_frame PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rcx, [rsp+30h]
    call identity
    mov dword ptr [rax], 1
    mov eax, 7
    add rsp, 28h
    ret
identity_frame ENDP

END
