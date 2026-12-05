.code

; RDX points to 64 input bytes: left and right bit patterns at 0 and 8,
; followed by MXCSR at 16. RCX points to a 48-byte output record: all bits
; of the result YMM, MXCSR, integer flag bytes, and saved/restored MXCSR.
avx_compute MACRO symbol, instruction, mem_type, from_memory
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+16]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
    IF from_memory
        instruction xmm0, xmm0, mem_type PTR [rdx+8]
        vmovdqu YMMWORD PTR [rcx], ymm0
    ELSE
        vmovdqu ymm1, YMMWORD PTR [rdx+8]
        vmovdqu ymm2, YMMWORD PTR [rdx+32]
        instruction xmm2, xmm0, xmm1
        vmovdqu YMMWORD PTR [rcx], ymm2
    ENDIF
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

forms MACRO instruction, mem_type
    avx_compute instruction&_reg, instruction, mem_type, 0
    avx_compute instruction&_mem, instruction, mem_type, 1
ENDM

forms vaddss, DWORD
forms vaddsd, QWORD
forms vsubss, DWORD
forms vsubsd, QWORD
forms vmulss, DWORD
forms vmulsd, QWORD
forms vdivss, DWORD
forms vdivsd, QWORD
forms vminss, DWORD
forms vminsd, QWORD
forms vmaxss, DWORD
forms vmaxsd, QWORD
forms vsqrtss, DWORD
forms vsqrtsd, QWORD

; Call a two-argument fixture and capture XMM0 as raw bits. Going through
; ctypes' floating-point return conversion could change a NaN payload.
PUBLIC probe_avx_scalar_return
probe_avx_scalar_return PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov rax, rcx
    mov rcx, rdx
    mov rdx, r8
    call rax
    movq rax, xmm0
    add rsp, 40
    ret
probe_avx_scalar_return ENDP

END
