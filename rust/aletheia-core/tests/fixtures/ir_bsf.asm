.code

Scan MACRO routine, destination, source
    LOCAL zero
routine PROC
    mov r10, 0aa551020cafe1234h
    bsf destination, source
    jz zero
    mov rax, r10
    ret
zero:
    mov rax, 0feedfacecafebeefh
    ret
routine ENDP
ENDM

Scan bsf_reg16, r10w, cx
Scan bsf_reg32, r10d, ecx
Scan bsf_reg64, r10, rcx
Scan bsf_mem16, r10w, word ptr [rcx]
Scan bsf_mem32, r10d, dword ptr [rcx]
Scan bsf_mem64, r10, qword ptr [rcx]

bsf_alias PROC
    mov rax, rcx
    bsf rax, rax
    jz alias_zero
    ret
alias_zero:
    mov rax, 0feedfacecafebeefh
    ret
bsf_alias ENDP

END
