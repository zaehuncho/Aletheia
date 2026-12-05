; Win64 C runtime hook. Windows reports different exception codes for the
; two causes of x86 #DE. Reproduce the hardware cause with scratch registers.
.code
PUBLIC aletheia_x64_divide_error
aletheia_x64_divide_error PROC
    test ecx, ecx
    jnz divide_overflow
    xor eax, eax
    xor edx, edx
    div ecx
    int 3
divide_overflow:
    mov eax, 80000000h
    cdq
    mov ecx, -1
    idiv ecx
    int 3
aletheia_x64_divide_error ENDP

; C has no MSVC scalar type wide enough for the full RDX:RAX dividend.
; The checked caller requests one of the two native results.
PUBLIC aletheia_x64_udiv128
aletheia_x64_udiv128 PROC
    mov rax, rcx
    div r8
    test r9d, r9d
    cmovnz rax, rdx
    ret
aletheia_x64_udiv128 ENDP
END
