.code

register_rotate MACRO symbol, instruction, destination
symbol PROC
    mov rax, rcx
    mov ecx, edx
    bt r8d, 0
    instruction destination, cl
    ret
symbol ENDP
ENDM

register_rotate rcl_reg8, rcl, al
register_rotate rcr_reg8, rcr, al
register_rotate rcl_reg16, rcl, ax
register_rotate rcr_reg16, rcr, ax
register_rotate rcl_reg32, rcl, eax
register_rotate rcr_reg32, rcr, eax
register_rotate rcl_reg64, rcl, rax
register_rotate rcr_reg64, rcr, rax

rcl_compare PROC
    mov rax, rcx
    mov ecx, edx
    cmp r8d, 1
    rcl rax, cl
    ret
rcl_compare ENDP

rcr_compare_alias PROC
    mov rax, rcx
    cmp rax, rdx
    rcr rax, 1
    ret
rcr_compare_alias ENDP

rcl_chain PROC
    mov rax, rcx
    mov ecx, edx
    bt r8d, 0
    rcl rax, cl
    cmc
    rcr eax, cl
    jb chain_done
    not rax
chain_done:
    ret
rcl_chain ENDP

carry_preserves_zero PROC
    mov rax, rcx
    cmp edx, 7
    clc
    rcl eax, 1
    jz zero_done
    not rax
zero_done:
    ret
carry_preserves_zero ENDP

carry_zero_preserves_flag PROC
    mov rax, rcx
    stc
    rcr eax, 32
    jnb zero_flag_done
    not eax
zero_flag_done:
    ret
carry_zero_preserves_flag ENDP

carry_word_full_turn PROC
    mov rax, rcx
    rcl ax, 17
    ret
carry_word_full_turn ENDP

carry_stack32 PROC
    mov dword ptr [rsp+8], ecx
    mov ecx, edx
    bt r8d, 0
    rcr dword ptr [rsp+8], cl
    mov eax, dword ptr [rsp+8]
    ret
carry_stack32 ENDP

carry_missing PROC
    mov rax, rcx
    rcl rax, 1
    ret
carry_missing ENDP

carry_overflow_live PROC
    mov rax, rcx
    stc
    rcr rax, 1
    jo overflow_done
    not rax
overflow_done:
    ret
carry_overflow_live ENDP

memory_rotate_small MACRO symbol, instruction, operand_size
symbol PROC
    mov r10, rcx
    mov ecx, edx
    bt r8d, 0
    instruction operand_size ptr [r10], cl
    movzx eax, operand_size ptr [r10]
    ret
symbol ENDP
ENDM

memory_rotate MACRO symbol, instruction, operand_size, destination
symbol PROC
    mov r10, rcx
    mov ecx, edx
    bt r8d, 0
    instruction operand_size ptr [r10], cl
    mov destination, operand_size ptr [r10]
    ret
symbol ENDP
ENDM

memory_rotate_small rcl_mem8, rcl, byte
memory_rotate_small rcr_mem8, rcr, byte
memory_rotate_small rcl_mem16, rcl, word
memory_rotate_small rcr_mem16, rcr, word
memory_rotate rcl_mem32, rcl, dword, eax
memory_rotate rcr_mem32, rcr, dword, eax
memory_rotate rcl_mem64, rcl, qword, rax
memory_rotate rcr_mem64, rcr, qword, rax

carry_mem_branch PROC
    mov r10, rcx
    mov ecx, edx
    bt r8d, 0
    rcr qword ptr [r10], cl
    mov rax, qword ptr [r10]
    jb mem_branch_done
    not rax
mem_branch_done:
    ret
carry_mem_branch ENDP

carry_mem_zero32 PROC
    rcl dword ptr [rcx], 32
    mov eax, dword ptr [rcx]
    ret
carry_mem_zero32 ENDP
END
