.code

shift_operand MACRO routine, instruction, size
routine PROC
    mov rax, rcx
    mov ecx, edx
    instruction size PTR [rax], cl
    mov eax, 5
    ret
routine ENDP
ENDM

shift_widths MACRO instruction
    shift_operand instruction&_mem8, instruction, BYTE
    shift_operand instruction&_mem16, instruction, WORD
    shift_operand instruction&_mem32, instruction, DWORD
    shift_operand instruction&_mem64, instruction, QWORD
ENDM

shift_widths shl
shift_widths shr
shift_widths sar
shift_widths rol
shift_widths ror

shl_zero32 PROC
    test edx, edx
    shl DWORD PTR [rcx], 32
    jz zero_input
    mov eax, 9
    ret
zero_input:
    mov eax, 5
    ret
shl_zero32 ENDP

sar_overshift8 PROC
    sar BYTE PTR [rcx], 17
    mov eax, 5
    ret
sar_overshift8 ENDP

ror_full16 PROC
    ror WORD PTR [rcx], 16
    mov eax, 5
    ret
ror_full16 ENDP

stack_sar32 PROC
    mov DWORD PTR [rsp+8], ecx
    mov ecx, edx
    sar DWORD PTR [rsp+8], cl
    mov eax, DWORD PTR [rsp+8]
    ret
stack_sar32 ENDP

shl_live_carry PROC
    mov rax, rcx
    mov ecx, edx
    shl DWORD PTR [rax], cl
    jb carry
    mov eax, 5
    ret
carry:
    mov eax, 9
    ret
shl_live_carry ENDP

END
