; A local callee that publishes the address of its own home area (this
; caller's outgoing home slot) through a caller-owned word. The caller reads
; the word back through an untainted base after the call.

.code

publish_home PROC
    lea rax, [rsp+8]
    mov [rcx], rax
    ret
publish_home ENDP

; Dereferences the published address: the frame must be partial.
published_reload PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    call publish_home
    mov rax, [rbx]
    mov dword ptr [rax], 1
    mov eax, 7
    add rsp, 20h
    pop rbx
    ret
published_reload ENDP

; Reads the word as a scalar only: an ordinary external read.
published_scalar PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog
    mov rbx, rcx
    call publish_home
    mov eax, [rbx]
    add rsp, 20h
    pop rbx
    ret
published_scalar ENDP

END
