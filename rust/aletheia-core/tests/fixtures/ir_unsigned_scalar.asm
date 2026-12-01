.code

; Packet: old YMM0 at 0, XMM1 merge at 32, scalar at 65, RAX at 96,
; and MXCSR at 112. Result: YMM0 at 0, RAX at 32, MXCSR at 40,
; ZF/CF/PF at 44, and saved/restored MXCSR at 48/52.
begin_unsigned_conversion MACRO
    vstmxcsr DWORD PTR [rcx+48]
    vldmxcsr DWORD PTR [rdx+112]
    vmovdqu ymm0, YMMWORD PTR [rdx]
    mov rax, QWORD PTR [rdx+96]
    cmp ecx, ecx
ENDM

end_unsigned_conversion MACRO
    vmovdqu YMMWORD PTR [rcx], ymm0
    mov QWORD PTR [rcx+32], rax
    vstmxcsr DWORD PTR [rcx+40]
    sete BYTE PTR [rcx+44]
    setb BYTE PTR [rcx+45]
    setp BYTE PTR [rcx+46]
    vldmxcsr DWORD PTR [rcx+48]
    vstmxcsr DWORD PTR [rcx+52]
    vzeroupper
    ret
ENDM

uint_to_fp MACRO symbol, conversion, integer, operand_size, memory, control
PUBLIC symbol
symbol PROC
    begin_unsigned_conversion
    vmovdqu xmm1, XMMWORD PTR [rdx+32]
    IF memory
        conversion xmm0, xmm1, operand_size PTR [rdx+65]
    ELSE
        mov integer, operand_size PTR [rdx+65]
        IFB <control>
            conversion xmm0, xmm1, integer
        ELSE
            conversion xmm0, xmm1, integer{control}
        ENDIF
    ENDIF
    end_unsigned_conversion
symbol ENDP
ENDM

fp_to_uint MACRO symbol, conversion, integer, operand_size, memory, control
PUBLIC symbol
symbol PROC
    begin_unsigned_conversion
    IF memory
        conversion integer, operand_size PTR [rdx+65]
    ELSE
        vmovdqu xmm2, XMMWORD PTR [rdx+65]
        IFB <control>
            conversion integer, xmm2
        ELSE
            conversion integer, xmm2{control}
        ENDIF
    ENDIF
    end_unsigned_conversion
symbol ENDP
ENDM

unsigned_to_fp_family MACRO prefix, conversion, integer, operand_size, embedded
    uint_to_fp prefix&_reg, conversion, integer, operand_size, 0
    uint_to_fp prefix&_mem, conversion, integer, operand_size, 1
    IF embedded
        uint_to_fp prefix&_rn, conversion, integer, operand_size, 0, rn-sae
        uint_to_fp prefix&_rd, conversion, integer, operand_size, 0, rd-sae
        uint_to_fp prefix&_ru, conversion, integer, operand_size, 0, ru-sae
        uint_to_fp prefix&_rz, conversion, integer, operand_size, 0, rz-sae
    ENDIF
ENDM

fp_to_unsigned_family MACRO prefix, conversion, integer, operand_size, truncate
    fp_to_uint prefix&_reg, conversion, integer, operand_size, 0
    fp_to_uint prefix&_mem, conversion, integer, operand_size, 1
    IF truncate
        fp_to_uint prefix&_sae, conversion, integer, operand_size, 0, sae
    ELSE
        fp_to_uint prefix&_rn, conversion, integer, operand_size, 0, rn-sae
        fp_to_uint prefix&_rd, conversion, integer, operand_size, 0, rd-sae
        fp_to_uint prefix&_ru, conversion, integer, operand_size, 0, ru-sae
        fp_to_uint prefix&_rz, conversion, integer, operand_size, 0, rz-sae
    ENDIF
ENDM

unsigned_to_fp_family vcvtusi2ss_u32, vcvtusi2ss, r8d, DWORD, 1
unsigned_to_fp_family vcvtusi2ss_u64, vcvtusi2ss, r8, QWORD, 1
unsigned_to_fp_family vcvtusi2sd_u32, vcvtusi2sd, r8d, DWORD, 0
unsigned_to_fp_family vcvtusi2sd_u64, vcvtusi2sd, r8, QWORD, 1

fp_to_unsigned_family vcvtss2usi_u32, vcvtss2usi, eax, DWORD, 0
fp_to_unsigned_family vcvtss2usi_u64, vcvtss2usi, rax, DWORD, 0
fp_to_unsigned_family vcvtsd2usi_u32, vcvtsd2usi, eax, QWORD, 0
fp_to_unsigned_family vcvtsd2usi_u64, vcvtsd2usi, rax, QWORD, 0
fp_to_unsigned_family vcvttss2usi_u32, vcvttss2usi, eax, DWORD, 1
fp_to_unsigned_family vcvttss2usi_u64, vcvttss2usi, rax, DWORD, 1
fp_to_unsigned_family vcvttsd2usi_u32, vcvttsd2usi, eax, QWORD, 1
fp_to_unsigned_family vcvttsd2usi_u64, vcvttsd2usi, rax, QWORD, 1

END
