PUBLIC mul_u8, mul_u16, mul_u32, mul_u64
PUBLIC mul_s8, mul_s16, mul_s32, mul_s64

; RCX and RDX carry the input bits. R8 points to a 24-byte output buffer.
; The low product is returned. The buffer holds the high half, CF, and OF.
wide_multiply MACRO name, opcode, low, input, factor, high
    LOCAL carry_saved, overflow_saved
    name PROC
        mov low, input
        mov [r8 + 16], rdx
        opcode factor
        mov rcx, r8
        mov [rcx], high
        mov BYTE PTR [rcx + 8], 0
        jnc carry_saved
        mov BYTE PTR [rcx + 8], 1
    carry_saved:
        mov BYTE PTR [rcx + 9], 0
        jno overflow_saved
        mov BYTE PTR [rcx + 9], 1
    overflow_saved:
        ret
    name ENDP
ENDM

.code
wide_multiply mul_u8, mul, al, cl, dl, ah
wide_multiply mul_u16, mul, ax, cx, dx, dx
wide_multiply mul_u32, mul, eax, ecx, <DWORD PTR [r8 + 16]>, edx
wide_multiply mul_u64, mul, rax, rcx, rdx, rdx
wide_multiply mul_s8, imul, al, cl, dl, ah
wide_multiply mul_s16, imul, ax, cx, dx, dx
wide_multiply mul_s32, imul, eax, ecx, <DWORD PTR [r8 + 16]>, edx
wide_multiply mul_s64, imul, rax, rcx, rdx, rdx

END
