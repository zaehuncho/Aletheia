.code

BinaryReg MACRO routine, packed_op
routine PROC
    vmovdqu ymm0, ymmword ptr [rcx]
    movdqu xmm1, xmmword ptr [rdx]
    packed_op xmm0, xmm1
    vmovdqu ymmword ptr [r8], ymm0
    vzeroupper
    ret
routine ENDP
ENDM

BinaryMem MACRO routine, packed_op
routine PROC
    vmovdqu ymm0, ymmword ptr [rcx]
    packed_op xmm0, xmmword ptr [rdx]
    vmovdqu ymmword ptr [r8], ymm0
    vzeroupper
    ret
routine ENDP
ENDM

ShiftBytes MACRO routine, byte_count
routine PROC
    vmovdqu ymm0, ymmword ptr [rcx]
    psrldq xmm0, byte_count
    vmovdqu ymmword ptr [r8], ymm0
    vzeroupper
    ret
routine ENDP
ENDM

BinaryReg dword_add_register, paddd
BinaryMem dword_add_memory, paddd
BinaryReg dword_mul_register, pmulld
BinaryMem dword_mul_memory, pmulld
BinaryReg dword_min_register, pminsd
BinaryMem dword_min_memory, pminsd
BinaryReg dword_max_register, pmaxsd
BinaryMem dword_max_memory, pmaxsd

dword_square PROC
    vmovdqu ymm0, ymmword ptr [rcx]
    pmulld xmm0, xmm0
    vmovdqu ymmword ptr [r8], ymm0
    vzeroupper
    ret
dword_square ENDP

ShiftBytes xmm_shift_0, 0
ShiftBytes xmm_shift_1, 1
ShiftBytes xmm_shift_4, 4
ShiftBytes xmm_shift_8, 8
ShiftBytes xmm_shift_15, 15
ShiftBytes xmm_shift_16, 16
ShiftBytes xmm_shift_255, 255

END
