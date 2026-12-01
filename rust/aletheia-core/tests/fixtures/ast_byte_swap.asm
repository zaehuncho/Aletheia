.code

; BSWAP r32 writes a 32-bit register, so bits 63:32 of RAX become zero.
bswap_r32 PROC
    mov rax, rcx
    bswap eax
    ret
bswap_r32 ENDP

bswap_r64 PROC
    mov rax, rcx
    bswap rax
    ret
bswap_r64 ENDP

bswap_extended PROC
    mov r9, rcx
    bswap r9d
    mov rax, r9
    ret
bswap_extended ENDP

; Swap twice around an addition, the canonical-hash pattern.
bswap_twice PROC
    bswap ecx
    add ecx, edx
    bswap ecx
    mov eax, ecx
    ret
bswap_twice ENDP

; BSWAP leaves the flags of the comparison for JB.
bswap_keeps_flags PROC
    mov rax, rcx
    cmp ecx, edx
    bswap rax
    jb below
    xor eax, eax
below:
    ret
bswap_keeps_flags ENDP

; Static evidence only: BSWAP with a 16-bit operand is undefined.
bswap_r16 PROC
    mov eax, ecx
    db 66h, 0Fh, 0C8h
    ret
bswap_r16 ENDP

END
