.code

; The input contains a YMM0 canary at 0, the conversion source at 64 or 65,
; and MXCSR at 112. Legacy m128 sources use a 16-byte-aligned address.
packed_convert MACRO symbol, instruction, dest, source, mem_type, offset, from_memory
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
    IF from_memory
        instruction dest, mem_type PTR [rdx+offset]
    ELSE
        vmovdqu ymm2, YMMWORD PTR [rdx+offset]
        instruction dest, source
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

forms MACRO prefix, instruction, dest, source, mem_type, offset
    packed_convert prefix&_reg, instruction, dest, source, mem_type, offset, 0
    packed_convert prefix&_mem, instruction, dest, source, mem_type, offset, 1
ENDM

forms cvtdq2ps, cvtdq2ps, xmm0, xmm2, XMMWORD, 64
forms cvtdq2pd, cvtdq2pd, xmm0, xmm2, QWORD, 65
forms cvtps2pd, cvtps2pd, xmm0, xmm2, QWORD, 65
forms cvtpd2ps, cvtpd2ps, xmm0, xmm2, XMMWORD, 64
forms cvtps2dq, cvtps2dq, xmm0, xmm2, XMMWORD, 64
forms cvttps2dq, cvttps2dq, xmm0, xmm2, XMMWORD, 64
forms cvtpd2dq, cvtpd2dq, xmm0, xmm2, XMMWORD, 64
forms cvttpd2dq, cvttpd2dq, xmm0, xmm2, XMMWORD, 64

forms vcvtdq2ps128, vcvtdq2ps, xmm0, xmm2, XMMWORD, 65
forms vcvtdq2pd128, vcvtdq2pd, xmm0, xmm2, QWORD, 65
forms vcvtps2pd128, vcvtps2pd, xmm0, xmm2, QWORD, 65
forms vcvtpd2ps128, vcvtpd2ps, xmm0, xmm2, XMMWORD, 65
forms vcvtps2dq128, vcvtps2dq, xmm0, xmm2, XMMWORD, 65
forms vcvttps2dq128, vcvttps2dq, xmm0, xmm2, XMMWORD, 65
forms vcvtpd2dq128, vcvtpd2dq, xmm0, xmm2, XMMWORD, 65
forms vcvttpd2dq128, vcvttpd2dq, xmm0, xmm2, XMMWORD, 65

forms vcvtdq2ps256, vcvtdq2ps, ymm0, ymm2, YMMWORD, 65
forms vcvtdq2pd256, vcvtdq2pd, ymm0, xmm2, XMMWORD, 65
forms vcvtps2pd256, vcvtps2pd, ymm0, xmm2, XMMWORD, 65
forms vcvtpd2ps256, vcvtpd2ps, xmm0, ymm2, YMMWORD, 65
forms vcvtps2dq256, vcvtps2dq, ymm0, ymm2, YMMWORD, 65
forms vcvttps2dq256, vcvttps2dq, ymm0, ymm2, YMMWORD, 65
forms vcvtpd2dq256, vcvtpd2dq, xmm0, ymm2, YMMWORD, 65
forms vcvttpd2dq256, vcvttpd2dq, xmm0, ymm2, YMMWORD, 65

END
