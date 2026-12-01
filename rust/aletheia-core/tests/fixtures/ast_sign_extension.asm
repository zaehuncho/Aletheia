.code

cdqe_widen PROC
    mov rax, rcx
    cdqe
    ret
cdqe_widen ENDP

; REX.W overrides the operand-size prefix, so this is still CDQE.
cdqe_rexw66 PROC
    mov rax, rcx
    db 66h, 48h, 98h
    ret
cdqe_rexw66 ENDP

cwde_widen PROC
    mov rax, rcx
    cwde
    ret
cwde_widen ENDP

; CDQE leaves the comparison flags for JL.
cdqe_keeps_flags PROC
    mov eax, ecx
    cmp ecx, edx
    cdqe
    jl keep
    mov eax, 7
keep:
    ret
cdqe_keeps_flags ENDP

cdqe_index_load PROC
    mov eax, ecx
    cdqe
    mov eax, DWORD PTR [rdx+rax*4]
    ret
cdqe_index_load ENDP

; The zlib zError shape: a conditional move selects the table index.
cdqe_select_load PROC
    lea r9d, [rcx+6]
    mov eax, 7
    mov r8d, 2
    sub r8d, ecx
    cmp r9d, 8
    cmovbe eax, r8d
    cdqe
    mov rax, QWORD PTR [rdx+rax*8]
    ret
cdqe_select_load ENDP

; Static evidence only: the truncated stack address is never executed.
cdqe_stack_address PROC
    sub rsp, 24
    lea eax, [rsp+8]
    cdqe
    mov DWORD PTR [rax], ecx
    mov eax, DWORD PTR [rsp+8]
    add rsp, 24
    ret
cdqe_stack_address ENDP

END
