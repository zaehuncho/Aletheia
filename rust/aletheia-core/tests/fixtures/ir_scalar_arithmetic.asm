PUBLIC add_f32, sub_f32, mul_f32, div_f32, add_f64, sub_f64, mul_f64, div_f64

.code

; RDX points to two eight-byte operand slots and a four-byte MXCSR value.
; RCX points to a twenty-byte record for the result, post-operation MXCSR,
; and MXCSR before and after the controlled operation.
scalar_arithmetic MACRO symbol, move, arithmetic, operand_type, from_memory
symbol PROC
    stmxcsr DWORD PTR [rcx+12]
    ldmxcsr DWORD PTR [rdx+16]
    move xmm0, operand_type PTR [rdx]
    IF from_memory
        arithmetic xmm0, operand_type PTR [rdx+8]
    ELSE
        move xmm1, operand_type PTR [rdx+8]
        arithmetic xmm0, xmm1
    ENDIF
    move operand_type PTR [rcx], xmm0
    stmxcsr DWORD PTR [rcx+8]
    ldmxcsr DWORD PTR [rcx+12]
    stmxcsr DWORD PTR [rcx+16]
    ret
symbol ENDP
ENDM

scalar_arithmetic add_f32, movss, addss, DWORD, 0
scalar_arithmetic sub_f32, movss, subss, DWORD, 1
scalar_arithmetic mul_f32, movss, mulss, DWORD, 0
scalar_arithmetic div_f32, movss, divss, DWORD, 1
scalar_arithmetic add_f64, movsd, addsd, QWORD, 1
scalar_arithmetic sub_f64, movsd, subsd, QWORD, 0
scalar_arithmetic mul_f64, movsd, mulsd, QWORD, 1
scalar_arithmetic div_f64, movsd, divsd, QWORD, 0

END
