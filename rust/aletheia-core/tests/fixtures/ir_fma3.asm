.code

; Inputs: old destination at 0, second operand at 32, third operand at 65,
; and MXCSR at 112. The output records the full YMM result, MXCSR and the
; integer flags before restoring the caller's MXCSR.
fma_case MACRO symbol, instruction, destination, second, third, mem_type, from_memory
PUBLIC symbol
symbol PROC
    vstmxcsr DWORD PTR [rcx+40]
    vldmxcsr DWORD PTR [rdx+112]
    cmp ecx, ecx
    vmovdqu ymm0, YMMWORD PTR [rdx]
    vmovdqu ymm1, YMMWORD PTR [rdx+32]
    IF from_memory
        instruction destination, second, mem_type PTR [rdx+65]
    ELSE
        vmovdqu ymm2, YMMWORD PTR [rdx+65]
        instruction destination, second, third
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

scalar_cases MACRO instruction, mem_type
    fma_case instruction&_reg, instruction, xmm0, xmm1, xmm2, mem_type, 0
    fma_case instruction&_mem, instruction, xmm0, xmm1, xmm2, mem_type, 1
ENDM

packed_cases MACRO instruction
    fma_case instruction&128_reg, instruction, xmm0, xmm1, xmm2, XMMWORD, 0
    fma_case instruction&128_mem, instruction, xmm0, xmm1, xmm2, XMMWORD, 1
    fma_case instruction&256_reg, instruction, ymm0, ymm1, ymm2, YMMWORD, 0
    fma_case instruction&256_mem, instruction, ymm0, ymm1, ymm2, YMMWORD, 1
ENDM

family_cases MACRO instruction, scalar_allowed
    IF scalar_allowed
        scalar_cases instruction&ss, DWORD
        scalar_cases instruction&sd, QWORD
    ENDIF
    packed_cases instruction&ps
    packed_cases instruction&pd
ENDM

family_cases vfmadd132, 1
family_cases vfmadd213, 1
family_cases vfmadd231, 1
family_cases vfmsub132, 1
family_cases vfmsub213, 1
family_cases vfmsub231, 1
family_cases vfnmadd132, 1
family_cases vfnmadd213, 1
family_cases vfnmadd231, 1
family_cases vfnmsub132, 1
family_cases vfnmsub213, 1
family_cases vfnmsub231, 1
family_cases vfmaddsub132, 0
family_cases vfmaddsub213, 0
family_cases vfmaddsub231, 0
family_cases vfmsubadd132, 0
family_cases vfmsubadd213, 0
family_cases vfmsubadd231, 0

END
