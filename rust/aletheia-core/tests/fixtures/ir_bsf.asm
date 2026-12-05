.code

Scan MACRO opcode, routine, destination, source
    LOCAL zero
routine PROC
    mov r10, 0aa551020cafe1234h
    opcode destination, source
    jz zero
    mov rax, r10
    ret
zero:
    mov rax, 0feedfacecafebeefh
    ret
routine ENDP
ENDM

Scan bsf, bsf_reg16, r10w, cx
Scan bsr, bsr_reg16, r10w, cx
Scan bsf, bsf_reg32, r10d, ecx
Scan bsr, bsr_reg32, r10d, ecx
Scan bsf, bsf_reg64, r10, rcx
Scan bsr, bsr_reg64, r10, rcx
Scan bsf, bsf_mem16, r10w, word ptr [rcx]
Scan bsr, bsr_mem16, r10w, word ptr [rcx]
Scan bsf, bsf_mem32, r10d, dword ptr [rcx]
Scan bsr, bsr_mem32, r10d, dword ptr [rcx]
Scan bsf, bsf_mem64, r10, qword ptr [rcx]
Scan bsr, bsr_mem64, r10, qword ptr [rcx]

bsf_alias PROC
    mov rax, rcx
    bsf rax, rax
    jz alias_zero
    ret
alias_zero:
    mov rax, 0feedfacecafebeefh
    ret
bsf_alias ENDP

bsr_alias PROC
    mov rax, rcx
    bsr rax, rax
    jz reverse_zero
    ret
reverse_zero:
    mov rax, 0feedfacecafebeefh
    ret
bsr_alias ENDP

bsr_nonzero PROC
    mov eax, ecx
    or eax, 1
    bsr eax, eax
    mov rax, rax
    ret
bsr_nonzero ENDP

END
