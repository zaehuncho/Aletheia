.code

rorx_reg32 PROC
    mov rax, -1
    rorx eax, ecx, 255
    ret
rorx_reg32 ENDP

rorx_reg64 PROC
    mov rax, rcx
    rorx rax, rax, 63
    ret
rorx_reg64 ENDP

rorx_zero_reg32 PROC
    mov rax, rcx
    rorx eax, eax, 32
    ret
rorx_zero_reg32 ENDP

rorx_flags PROC
    cmp edx, 7
    rorx eax, ecx, 33
    jb done
    je equal_input
    not rax
    jmp done
equal_input:
    mov eax, 7
done:
    ret
rorx_flags ENDP

rorx_mem32 PROC
    rorx eax, dword ptr [rcx], 255
    ret
rorx_mem32 ENDP

rorx_mem64 PROC
    rorx rax, qword ptr [rcx], 1
    ret
rorx_mem64 ENDP

rorx_mem_zero32 PROC
    mov rax, -1
    rorx eax, dword ptr [rcx], 32
    ret
rorx_mem_zero32 ENDP

rorx_mem_dead64 PROC
    rorx rax, qword ptr [rcx], 64
    mov eax, 7
    ret
rorx_mem_dead64 ENDP

END
