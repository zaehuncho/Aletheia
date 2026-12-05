; RCX is the mapped address and EDX is the count. The memory instruction
; performs one read-modify-write even when the masked count is zero.
.code

memory_shift MACRO symbol, instruction, size
PUBLIC symbol
symbol PROC
    mov rax, rcx
    mov ecx, edx
    instruction size PTR [rax], cl
    ret
symbol ENDP
ENDM

shift_widths MACRO instruction
    memory_shift aletheia_rt_&instruction&_u8, instruction, BYTE
    memory_shift aletheia_rt_&instruction&_u16, instruction, WORD
    memory_shift aletheia_rt_&instruction&_u32, instruction, DWORD
    memory_shift aletheia_rt_&instruction&_u64, instruction, QWORD
ENDM

shift_widths shl
shift_widths shr
shift_widths sar
shift_widths rol
shift_widths ror

; RCX is the mapped address, RDX is the source, and R8D is the count.
memory_double_shift MACRO symbol, instruction, size, operand
PUBLIC symbol
symbol PROC
    mov rax, rcx
    mov ecx, r8d
    instruction size PTR [rax], operand, cl
    ret
symbol ENDP
ENDM

double_shift_widths MACRO instruction
    memory_double_shift aletheia_rt_&instruction&_u16, instruction, WORD, dx
    memory_double_shift aletheia_rt_&instruction&_u32, instruction, DWORD, edx
    memory_double_shift aletheia_rt_&instruction&_u64, instruction, QWORD, rdx
ENDM

double_shift_widths shld
double_shift_widths shrd

; Same arguments as the void helper. Return the hardware condition bits.
memory_double_shift_flags MACRO symbol, instruction, size, operand
PUBLIC symbol
symbol PROC
    mov rax, rcx
    mov ecx, r8d
    instruction size PTR [rax], operand, cl
    pushfq
    pop rax
    and eax, 08c5h
    ret
symbol ENDP
ENDM

double_shift_flags_widths MACRO instruction
    memory_double_shift_flags aletheia_rt_&instruction&_flags_u16, instruction, WORD, dx
    memory_double_shift_flags aletheia_rt_&instruction&_flags_u32, instruction, DWORD, edx
    memory_double_shift_flags aletheia_rt_&instruction&_flags_u64, instruction, QWORD, rdx
ENDM

double_shift_flags_widths shld
double_shift_flags_widths shrd

; RCX is the mapped address, EDX is the count and R8D supplies CF.
; Return the resulting carry as an integer in EAX.
memory_carry_rotate MACRO symbol, instruction, size
PUBLIC symbol
symbol PROC
    mov rax, rcx
    mov ecx, edx
    bt r8d, 0
    instruction size PTR [rax], cl
    setc al
    movzx eax, al
    ret
symbol ENDP
ENDM

carry_rotate_widths MACRO instruction
    memory_carry_rotate aletheia_rt_&instruction&_u8, instruction, BYTE
    memory_carry_rotate aletheia_rt_&instruction&_u16, instruction, WORD
    memory_carry_rotate aletheia_rt_&instruction&_u32, instruction, DWORD
    memory_carry_rotate aletheia_rt_&instruction&_u64, instruction, QWORD
ENDM

carry_rotate_widths rcl
carry_rotate_widths rcr

; Keep the single memory operand and its native write fault.
memory_step MACRO symbol, instruction, size
PUBLIC symbol
symbol PROC
    instruction size PTR [rcx]
    ret
symbol ENDP
ENDM

step_widths MACRO instruction
    memory_step aletheia_rt_&instruction&_u8, instruction, BYTE
    memory_step aletheia_rt_&instruction&_u16, instruction, WORD
    memory_step aletheia_rt_&instruction&_u32, instruction, DWORD
    memory_step aletheia_rt_&instruction&_u64, instruction, QWORD
ENDM

step_widths inc
step_widths dec

; RCX is the mapped address, RDX is the source and R8D supplies CF.
memory_carry_arithmetic MACRO symbol, instruction, size, operand
PUBLIC symbol
symbol PROC
    bt r8d, 0
    instruction size PTR [rcx], operand
    pushfq
    pop rax
    and eax, 08d5h
    ret
symbol ENDP
ENDM

arithmetic_widths MACRO instruction
    memory_carry_arithmetic aletheia_rt_&instruction&_u8, instruction, BYTE, dl
    memory_carry_arithmetic aletheia_rt_&instruction&_u16, instruction, WORD, dx
    memory_carry_arithmetic aletheia_rt_&instruction&_u32, instruction, DWORD, edx
    memory_carry_arithmetic aletheia_rt_&instruction&_u64, instruction, QWORD, rdx
ENDM

arithmetic_widths adc
arithmetic_widths sbb
END
