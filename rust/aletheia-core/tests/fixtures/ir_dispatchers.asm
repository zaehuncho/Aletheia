PUBLIC flattened_leaf
PUBLIC mixed_dispatcher
PUBLIC live_dispatch_flags

.code
flattened_leaf PROC
    xor eax, eax
    mov r8d, 1
    jmp dispatch_leaf
dispatch_leaf:
    cmp r8d, 1
    je leaf_first
    cmp r8d, 2
    jne leaf_done
leaf_second:
    add eax, 7
    mov r8d, 3
    jmp dispatch_leaf
leaf_first:
    add eax, ecx
    mov r8d, 2
    jmp dispatch_leaf
leaf_done:
    xor eax, 12345678h
    ret
flattened_leaf ENDP

mixed_dispatcher PROC
    mov eax, ecx
    mov r8d, ecx
    jmp dispatch_mixed
mixed_first:
    add eax, 9
    mov r8d, 2
    jmp dispatch_mixed
dispatch_mixed:
    cmp r8d, 1
    je mixed_first
    cmp r8d, 2
    je mixed_second
    add eax, 5
    ret
mixed_second:
    add eax, 3
    ret
mixed_dispatcher ENDP

live_dispatch_flags PROC
    xor eax, eax
    cmp eax, 1
    mov r8d, 1
    jmp dispatch_live
dispatch_live:
    cmp r8d, 1
    je live_first
    cmp r8d, 2
    je live_second
    xor eax, eax
    ret
live_first:
    inc eax
    jc live_second
    ret
live_second:
    mov eax, 2
    ret
live_dispatch_flags ENDP

END
