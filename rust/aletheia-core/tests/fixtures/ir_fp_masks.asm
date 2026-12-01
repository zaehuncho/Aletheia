.code

; The input contains destination, VEX left source, right source, and MXCSR.
; Legacy packed memory uses the aligned right source at 64. The other forms
; use offset 65 to exercise unaligned memory and register setup.
compare_mask MACRO symbol, instruction, pred, dest, left, right, mem_type, offset, vex, from_memory
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
    IF vex
        vmovdqu ymm1, YMMWORD PTR [rdx+32]
    ENDIF
    IF from_memory
        IF vex
            instruction dest, left, mem_type PTR [rdx+offset], pred
        ELSE
            instruction dest, mem_type PTR [rdx+offset], pred
        ENDIF
    ELSE
        vmovdqu ymm2, YMMWORD PTR [rdx+offset]
        IF vex
            instruction dest, left, right, pred
        ELSE
            instruction dest, right, pred
        ENDIF
    ENDIF
    vmovdqu YMMWORD PTR [rcx], ymm0
    vstmxcsr DWORD PTR [rcx+32]
    sete BYTE PTR [rcx+36]
    setb BYTE PTR [rcx+37]
    setp BYTE PTR [rcx+38]
    vldmxcsr DWORD PTR [rcx+40]
    vstmxcsr DWORD PTR [rcx+44]
    vzeroupper
    ret
symbol ENDP
ENDM

legacy_masks MACRO prefix, instruction, mem_type, offset
    FOR pred, <0,1,2,3,4,5,6,7>
        compare_mask prefix&_p&pred&_reg, instruction, pred, xmm0, xmm0, xmm2, mem_type, offset, 0, 0
        compare_mask prefix&_p&pred&_mem, instruction, pred, xmm0, xmm0, xmm2, mem_type, offset, 0, 1
    ENDM
ENDM

vex_masks MACRO prefix, instruction, dest, left, right, mem_type
    FOR pred, <0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31>
        compare_mask prefix&_p&pred&_reg, instruction, pred, dest, left, right, mem_type, 65, 1, 0
        compare_mask prefix&_p&pred&_mem, instruction, pred, dest, left, right, mem_type, 65, 1, 1
    ENDM
ENDM

legacy_masks cmpss, cmpss, DWORD, 65
legacy_masks cmpsd, cmpsd, QWORD, 65
legacy_masks cmpps128, cmpps, XMMWORD, 64
legacy_masks cmppd128, cmppd, XMMWORD, 64
vex_masks vcmpss, vcmpss, xmm0, xmm1, xmm2, DWORD
vex_masks vcmpsd, vcmpsd, xmm0, xmm1, xmm2, QWORD
vex_masks vcmpps128, vcmpps, xmm0, xmm1, xmm2, XMMWORD
vex_masks vcmppd128, vcmppd, xmm0, xmm1, xmm2, XMMWORD
vex_masks vcmpps256, vcmpps, ymm0, ymm1, ymm2, YMMWORD
vex_masks vcmppd256, vcmppd, ymm0, ymm1, ymm2, YMMWORD

END
