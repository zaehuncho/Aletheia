PUBLIC sqrt_f32, sqrt_f64, min_f32, min_f64, max_f32, max_f64

.code

; RDX points to left and right eight-byte operand slots and a masked MXCSR
; dword. Square root uses the left slot. RCX points to a twenty-byte record
; with the result, operation MXCSR, saved host MXCSR, and restored MXCSR.
begin_scalar MACRO symbol
symbol PROC
    stmxcsr DWORD PTR [rcx+12]
    ldmxcsr DWORD PTR [rdx+16]
ENDM

end_scalar MACRO symbol, move, operand_type
    move operand_type PTR [rcx], xmm0
    stmxcsr DWORD PTR [rcx+8]
    ldmxcsr DWORD PTR [rcx+12]
    stmxcsr DWORD PTR [rcx+16]
    ret
symbol ENDP
ENDM

scalar_sqrt MACRO symbol, move, op, operand_type, from_memory
    begin_scalar symbol
    IF from_memory
        op xmm0, operand_type PTR [rdx]
    ELSE
        move xmm1, operand_type PTR [rdx]
        op xmm0, xmm1
    ENDIF
    end_scalar symbol, move, operand_type
ENDM

scalar_select MACRO symbol, move, op, operand_type, from_memory
    begin_scalar symbol
    move xmm0, operand_type PTR [rdx]
    IF from_memory
        op xmm0, operand_type PTR [rdx+8]
    ELSE
        move xmm1, operand_type PTR [rdx+8]
        op xmm0, xmm1
    ENDIF
    end_scalar symbol, move, operand_type
ENDM

scalar_sqrt sqrt_f32, movss, sqrtss, DWORD, 0
scalar_sqrt sqrt_f64, movsd, sqrtsd, QWORD, 1
scalar_select min_f32, movss, minss, DWORD, 0
scalar_select min_f64, movsd, minsd, QWORD, 1
scalar_select max_f32, movss, maxss, DWORD, 1
scalar_select max_f64, movsd, maxsd, QWORD, 0

END
