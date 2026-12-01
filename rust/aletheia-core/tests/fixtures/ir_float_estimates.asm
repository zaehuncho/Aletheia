.code

; Packet: old YMM0 at 0, merge XMM1 at 32, source at 64 or 65, MXCSR at 112.
; Result: YMM0 at 0, MXCSR at 32, ZF/CF/PF at 36, saved/restored MXCSR at 40/44.
estimate_fp MACRO symbol, instruction, dest, source, mem_type, offset, from_memory, merge
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
    IF merge
        vmovdqu xmm1, XMMWORD PTR [rdx+32]
    ENDIF
    IF from_memory
        IF merge
            instruction dest, xmm1, mem_type PTR [rdx+offset]
        ELSE
            instruction dest, mem_type PTR [rdx+offset]
        ENDIF
    ELSE
        vmovdqu ymm2, YMMWORD PTR [rdx+offset]
        IF merge
            instruction dest, xmm1, source
        ELSE
            instruction dest, source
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

estimate_pair MACRO prefix, instruction, dest, source, mem_type, offset, merge
    estimate_fp prefix&_reg, instruction, dest, source, mem_type, offset, 0, merge
    estimate_fp prefix&_mem, instruction, dest, source, mem_type, offset, 1, merge
ENDM

estimate_pair rcpss, rcpss, xmm0, xmm2, DWORD, 65, 0
estimate_pair rsqrtss, rsqrtss, xmm0, xmm2, DWORD, 65, 0
estimate_pair rcpps128, rcpps, xmm0, xmm2, XMMWORD, 64, 0
estimate_pair rsqrtps128, rsqrtps, xmm0, xmm2, XMMWORD, 64, 0
estimate_pair vrcpss, vrcpss, xmm0, xmm2, DWORD, 65, 1
estimate_pair vrsqrtss, vrsqrtss, xmm0, xmm2, DWORD, 65, 1
estimate_pair vrcpps128, vrcpps, xmm0, xmm2, XMMWORD, 65, 0
estimate_pair vrsqrtps128, vrsqrtps, xmm0, xmm2, XMMWORD, 65, 0
estimate_pair vrcpps256, vrcpps, ymm0, ymm2, YMMWORD, 65, 0
estimate_pair vrsqrtps256, vrsqrtps, ymm0, ymm2, YMMWORD, 65, 0

END
