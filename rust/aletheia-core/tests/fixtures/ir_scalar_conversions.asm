PUBLIC i32_f32, i64_f32, i32_f64, i64_f64
PUBLIC f32_i32, f32_i64, f32_i32_trunc, f32_i64_trunc
PUBLIC f64_i32, f64_i64, f64_i32_trunc, f64_i64_trunc
PUBLIC f32_f64, f64_f32

.code

; RDX points to an eight-byte raw source slot and an MXCSR dword.
; RCX points to a twenty-byte record for the result, conversion MXCSR, saved
; host MXCSR, and restored MXCSR. Every controlled exception is masked.
begin_conversion MACRO symbol
symbol PROC
    stmxcsr DWORD PTR [rcx+12]
    ldmxcsr DWORD PTR [rdx+8]
ENDM

end_conversion MACRO symbol
    stmxcsr DWORD PTR [rcx+8]
    ldmxcsr DWORD PTR [rcx+12]
    stmxcsr DWORD PTR [rcx+16]
    ret
symbol ENDP
ENDM

integer_to_scalar MACRO symbol, op, output_move, output_type, input_type, input_register, from_memory
    begin_conversion symbol
    IF from_memory
        op xmm0, input_type PTR [rdx]
    ELSE
        mov input_register, input_type PTR [rdx]
        op xmm0, input_register
    ENDIF
    output_move output_type PTR [rcx], xmm0
    end_conversion symbol
ENDM

scalar_to_integer MACRO symbol, op, input_move, output_type, output_register, input_type, from_memory
    begin_conversion symbol
    IF from_memory
        op output_register, input_type PTR [rdx]
    ELSE
        input_move xmm1, input_type PTR [rdx]
        op output_register, xmm1
    ENDIF
    mov output_type PTR [rcx], output_register
    end_conversion symbol
ENDM

scalar_to_scalar MACRO symbol, op, input_move, output_move, input_type, output_type, from_memory
    begin_conversion symbol
    IF from_memory
        op xmm0, input_type PTR [rdx]
    ELSE
        input_move xmm1, input_type PTR [rdx]
        op xmm0, xmm1
    ENDIF
    output_move output_type PTR [rcx], xmm0
    end_conversion symbol
ENDM

integer_to_scalar i32_f32, cvtsi2ss, movss, DWORD, DWORD, r8d, 0
integer_to_scalar i64_f32, cvtsi2ss, movss, DWORD, QWORD, r8, 1
integer_to_scalar i32_f64, cvtsi2sd, movsd, QWORD, DWORD, r8d, 1
integer_to_scalar i64_f64, cvtsi2sd, movsd, QWORD, QWORD, r8, 0

scalar_to_integer f32_i32, cvtss2si, movss, DWORD, eax, DWORD, 0
scalar_to_integer f32_i64, cvtss2si, movss, QWORD, rax, DWORD, 1
scalar_to_integer f32_i32_trunc, cvttss2si, movss, DWORD, eax, DWORD, 1
scalar_to_integer f32_i64_trunc, cvttss2si, movss, QWORD, rax, DWORD, 0
scalar_to_integer f64_i32, cvtsd2si, movsd, DWORD, eax, QWORD, 1
scalar_to_integer f64_i64, cvtsd2si, movsd, QWORD, rax, QWORD, 0
scalar_to_integer f64_i32_trunc, cvttsd2si, movsd, DWORD, eax, QWORD, 0
scalar_to_integer f64_i64_trunc, cvttsd2si, movsd, QWORD, rax, QWORD, 1

scalar_to_scalar f32_f64, cvtss2sd, movss, movsd, DWORD, QWORD, 0
scalar_to_scalar f64_f32, cvtsd2ss, movsd, movss, QWORD, DWORD, 1

END
