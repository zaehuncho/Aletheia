PUBLIC mul_u8, mul_u16, mul_u32, mul_u64
PUBLIC mul_s8, mul_s16, mul_s32, mul_s64
PUBLIC preview_u8, preview_u16, preview_u32, preview_u64
PUBLIC preview_s8, preview_s16, preview_s32, preview_s64, preview_mem32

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
        ; Return the low product in EAX for narrow cases in stripped builds.
        IFIDNI <low>, <al>
            movzx eax, al
        ENDIF
        IFIDNI <low>, <ax>
            movzx eax, ax
        ENDIF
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

; Save both full parent registers to test partial writes and zero extension.
preview_product MACRO name, opcode, factor
    name PROC
        mov rax, rcx
        opcode factor
        mov [r8], rax
        mov [r8 + 8], rdx
        xor eax, eax
        ret
    name ENDP
ENDM

preview_product preview_u8, mul, dl
preview_product preview_u16, mul, dx
preview_product preview_u32, mul, edx
preview_product preview_u64, mul, rdx
preview_product preview_s8, imul, dl
preview_product preview_s16, imul, dx
preview_product preview_s32, imul, edx
preview_product preview_s64, imul, rdx
preview_product preview_mem32, imul, <DWORD PTR [r9]>

END
