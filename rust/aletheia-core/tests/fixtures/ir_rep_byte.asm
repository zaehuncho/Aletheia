.code

CopyBytes MACRO routine, set_direction
routine PROC FRAME
    push rdi
    .pushreg rdi
    push rsi
    .pushreg rsi
    .endprolog
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    mov r10, rdi
    set_direction
    rep movsb
    cld
    mov rax, rdi
    sub rax, r10
    pop rsi
    pop rdi
    ret
routine ENDP
ENDM

FillBytes MACRO routine, set_direction
routine PROC FRAME
    push rdi
    .pushreg rdi
    .endprolog
    mov rdi, rcx
    mov eax, edx
    mov rcx, r8
    mov r10, rdi
    set_direction
    rep stosb
    cld
    mov rax, rdi
    sub rax, r10
    pop rdi
    ret
routine ENDP
ENDM

CopyBytes rep_copy_forward, cld
CopyBytes rep_copy_backward, std
FillBytes rep_fill_forward, cld
FillBytes rep_fill_backward, std

END
