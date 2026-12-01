PUBLIC pair_xmm_to_gpr, pair_gpr_to_xmm, pair_xmm_to_gpr32, pair_gpr_to_xmm32
PUBLIC pair_vex_to_gpr, pair_vex_to_xmm, pair_other_register
PUBLIC pair_gpr_clobber, pair_xmm_clobber, pair_branch_same, pair_branch_split
PUBLIC pair_branch_preserved, pair_xmm_copy, pair_gpr_copy

.code

; The sinks return zero when both copies have identical bits.
compare_slot_two PROC
    movq rax, xmm1
    xor rax, rdx
    ret
compare_slot_two ENDP

compare_slot_two32 PROC
    movd eax, xmm1
    xor eax, edx
    ret
compare_slot_two32 ENDP

call_prolog MACRO
    sub rsp, 28h
    .allocstack 28h
    .endprolog
ENDM

call_epilog MACRO destination
    call destination
    add rsp, 28h
    ret
ENDM

pair_xmm_to_gpr PROC FRAME
    call_prolog
    movq rdx, xmm1
    call_epilog compare_slot_two
pair_xmm_to_gpr ENDP

pair_gpr_to_xmm PROC FRAME
    call_prolog
    movq xmm1, rdx
    call_epilog compare_slot_two
pair_gpr_to_xmm ENDP

pair_xmm_to_gpr32 PROC FRAME
    call_prolog
    movd edx, xmm1
    call_epilog compare_slot_two32
pair_xmm_to_gpr32 ENDP

pair_gpr_to_xmm32 PROC FRAME
    call_prolog
    movd xmm1, edx
    call_epilog compare_slot_two32
pair_gpr_to_xmm32 ENDP

pair_vex_to_gpr PROC FRAME
    call_prolog
    vmovq rdx, xmm1
    call_epilog compare_slot_two
pair_vex_to_gpr ENDP

pair_vex_to_xmm PROC FRAME
    call_prolog
    vmovq xmm1, rdx
    call_epilog compare_slot_two
pair_vex_to_xmm ENDP

pair_other_register PROC FRAME
    call_prolog
    movq rdx, xmm2
    call_epilog compare_slot_two
pair_other_register ENDP

pair_gpr_clobber PROC FRAME
    call_prolog
    movq rdx, xmm1
    mov dl, 2Ah
    call_epilog compare_slot_two
pair_gpr_clobber ENDP

pair_xmm_clobber PROC FRAME
    call_prolog
    movq rdx, xmm1
    movsd xmm1, xmm2
    call_epilog compare_slot_two
pair_xmm_clobber ENDP

; Each predecessor independently establishes the same slot-two identity.
pair_branch_same PROC FRAME
    call_prolog
    test ecx, ecx
    jz branch_same_taken
    movq rdx, xmm1
    jmp branch_same_call
branch_same_taken:
    movq rdx, xmm1
branch_same_call:
    call_epilog compare_slot_two
pair_branch_same ENDP

; The taken path instead copies a different XMM register.
pair_branch_split PROC FRAME
    call_prolog
    test ecx, ecx
    jz branch_split_taken
    movq rdx, xmm1
    jmp branch_split_call
branch_split_taken:
    movq rdx, xmm2
branch_split_call:
    call_epilog compare_slot_two
pair_branch_split ENDP

pair_branch_preserved PROC FRAME
    call_prolog
    movq rdx, xmm1
    test ecx, ecx
    jz branch_preserved_call
    nop
branch_preserved_call:
    call_epilog compare_slot_two
pair_branch_preserved ENDP

pair_xmm_copy PROC FRAME
    call_prolog
    movsd xmm1, xmm2
    movq rdx, xmm2
    call_epilog compare_slot_two
pair_xmm_copy ENDP

pair_gpr_copy PROC FRAME
    call_prolog
    mov rax, rdx
    movq xmm1, rax
    call_epilog compare_slot_two
pair_gpr_copy ENDP

END
