.code

double_register MACRO symbol, instruction, destination, operand
symbol PROC
    mov rax, rcx
    mov ecx, r8d
    instruction destination, operand, cl
    ret
symbol ENDP
ENDM

double_register shld_v32_new, shld, eax, edx
double_register shld_v64, shld, rax, rdx
double_register shrd_v32, shrd, eax, edx
double_register shrd_v64, shrd, rax, rdx

shld_v16_masked PROC
    mov rax, rcx
    mov ecx, r8d
    and cl, 15
    shld ax, dx, cl
    ret
shld_v16_masked ENDP

shrd_v16_full PROC
    mov rax, rcx
    mov ecx, r8d
    and ecx, 30h
    shrd ax, dx, cl
    ret
shrd_v16_full ENDP

shrd_word_imm PROC
    mov rax, rcx
    shrd ax, dx, 48
    ret
shrd_word_imm ENDP

shld_stack32 PROC
    mov dword ptr [rsp+8], ecx
    mov ecx, r8d
    shld dword ptr [rsp+8], edx, cl
    mov eax, dword ptr [rsp+8]
    ret
shld_stack32 ENDP

shld_zero_with_flags PROC
    mov rax, rcx
    cmp edx, 7
    shld eax, edx, 32
    jb shld_zero_done
    je shld_zero_equal
    not rax
    jmp shld_zero_done
shld_zero_equal:
    mov eax, 7
shld_zero_done:
    ret
shld_zero_with_flags ENDP

shrd_zero_predicate PROC
    mov rax, rcx
    shrd ax, dx, 1
    jz double_zero_done
    not rax
double_zero_done:
    ret
shrd_zero_predicate ENDP

double_register unproved_word_count, shld, ax, dx

invalid_word_count PROC
    mov rax, rcx
    shrd ax, dx, 31
    ret
invalid_word_count ENDP

shrd_changes_carry PROC
    mov rax, rcx
    shrd rax, rdx, 1
    jb double_carry_done
    not rax
double_carry_done:
    ret
shrd_changes_carry ENDP

double_flag MACRO symbol, instruction, destination, operand, count, select
symbol PROC
    mov rax, 0
    instruction destination, operand, count
    mov rcx, -1
    select al
    ret
symbol ENDP
ENDM

double_flag shld_sign16, shld, cx, dx, 15, sets
double_flag shld_parity32, shld, ecx, edx, 31, setp
double_flag shrd_no_parity64, shrd, rcx, rdx, 63, setnp
double_flag shrd_zero16, shrd, cx, dx, 16, setz
double_flag shrd_not_zero32, shrd, ecx, edx, 17, setnz
double_flag shld_below_equal16, shld, cx, dx, 16, setbe
double_flag shld_above64, shld, rcx, rdx, 37, seta
double_flag shrd_no_sign64, shrd, rcx, rdx, 1, setns
double_flag shld_overflow32, shld, ecx, edx, 1, seto
double_flag shrd_no_overflow64, shrd, rcx, rdx, 1, setno
double_flag shrd_less16, shrd, cx, dx, 1, setl
double_flag shld_greater_equal32, shld, ecx, edx, 1, setge
double_flag shrd_less_equal64, shrd, rcx, rdx, 1, setle
double_flag shrd_above_equal32, shrd, ecx, edx, 25, setae

shrd_cmov_greater PROC
    shrd rcx, rdx, 1
    mov eax, 9
    cmovg rax, rdx
    ret
shrd_cmov_greater ENDP

shld_rcr_chain PROC
    mov rax, rcx
    shld rax, rdx, 1
    rcr rax, 1
    ret
shld_rcr_chain ENDP

shrd_known_cl PROC
    mov rax, rcx
    mov ecx, 65
    shrd rax, rdx, cl
    seto al
    ret
shrd_known_cl ENDP

double_shift_flag_join PROC
    mov eax, 0
    test r8d, r8d
    jz flag_join_right
    shld rcx, rdx, 2
    jmp flag_join_done
flag_join_right:
    shrd rcx, rdx, 1
flag_join_done:
    setp al
    ret
double_shift_flag_join ENDP

shrd_undefined_overflow PROC
    mov rax, rcx
    shrd rax, rdx, 2
    seto al
    ret
shrd_undefined_overflow ENDP

shld_unproved_count_carry PROC
    mov rax, rcx
    mov ecx, r8d
    shld rax, rdx, cl
    setc al
    ret
shld_unproved_count_carry ENDP

double_memory_word MACRO symbol, instruction
symbol PROC
    mov r10, rcx
    mov ecx, r8d
    and ecx, 30h
    instruction word ptr [r10], dx, cl
    movzx eax, word ptr [r10]
    ret
symbol ENDP
ENDM

double_memory MACRO symbol, instruction, size, destination, operand
symbol PROC
    mov r10, rcx
    mov ecx, r8d
    instruction size ptr [r10], operand, cl
    mov destination, size ptr [r10]
    ret
symbol ENDP
ENDM

double_memory_word shld_mem16, shld
double_memory_word shrd_mem16, shrd
double_memory shld_mem32, shld, dword, eax, edx
double_memory shrd_mem32, shrd, dword, eax, edx
double_memory shld_mem64, shld, qword, rax, rdx
double_memory shrd_mem64, shrd, qword, rax, rdx

shrd_mem_zero32 PROC
    shrd dword ptr [rcx], edx, 32
    mov eax, dword ptr [rcx]
    ret
shrd_mem_zero32 ENDP

double_memory_flag MACRO symbol, instruction, size, operand, count, select
symbol PROC
    mov eax, 0
    instruction size ptr [rcx], operand, count
    select al
    ret
symbol ENDP
ENDM

double_memory_flag shld_mem_flag16, shld, word, dx, 16, setc
double_memory_flag shrd_mem_flag16, shrd, word, dx, 1, seto
double_memory_flag shld_mem_flag32, shld, dword, edx, 1, setle
double_memory_flag shrd_mem_flag32, shrd, dword, edx, 31, setp
double_memory_flag shld_mem_flag64, shld, qword, rdx, 63, setbe
double_memory_flag shrd_mem_flag64, shrd, qword, rdx, 1, setg
END
