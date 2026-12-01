PUBLIC flattened_table
PUBLIC mixed_remapped_table
PUBLIC live_dispatch_register
PUBLIC fixed_register_hop
PUBLIC fixed_pointer_hop

.const
fixed_pointer_slot QWORD fixed_pointer_leaf

.code
flattened_table PROC
    xor eax, eax
    mov r8d, 0
    jmp flat_compare
flat_compare:
    cmp r8, 1
    ja flat_default
    lea r11, flat_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
flat_case_0:
    xor r10d, r10d
    xor r11d, r11d
    add eax, ecx
    mov r8d, 1
    jmp flat_compare
flat_case_1:
    xor r10d, r10d
    xor r11d, r11d
    add eax, 7
    mov r8d, 2
    jmp flat_compare
flat_default:
    xor eax, 12345678h
    ret
    ALIGN 4
flat_entries DWORD flat_case_0 - flat_entries, flat_case_1 - flat_entries
flattened_table ENDP

mixed_remapped_table PROC
    mov eax, ecx
    mov r8d, ecx
    jmp mixed_compare
mixed_compare:
    cmp r8, 2
    ja mixed_default
    lea r11, mixed_remap
    movzx r9d, BYTE PTR [r11+r8]
    lea r11, mixed_entries
    movsxd r10, DWORD PTR [r11+r9*4]
    add r10, r11
    jmp r10
mixed_next:
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    add eax, 9
    mov r8d, 1
    jmp mixed_compare
mixed_done:
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    add eax, 3
    ret
mixed_default:
    add eax, 5
    ret
    ALIGN 4
mixed_entries DWORD mixed_done - mixed_entries, mixed_next - mixed_entries
mixed_remap BYTE 1, 0, 1
mixed_remapped_table ENDP

live_dispatch_register PROC
    mov r8d, 0
    jmp live_compare
live_compare:
    cmp r8, 1
    ja live_default
    lea r11, live_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
live_case_0:
    sub r10, r11
    mov eax, r10d
    ret
live_case_1:
    xor eax, eax
    ret
live_default:
    xor eax, eax
    ret
    ALIGN 4
live_entries DWORD live_case_0 - live_entries, live_case_1 - live_entries
live_dispatch_register ENDP

fixed_register_hop PROC
    lea r10, fixed_register_leaf
    jmp fixed_register_dispatch
fixed_register_dispatch:
    jmp r10
fixed_register_leaf:
    mov eax, ecx
    xor eax, 2517h
    ret
fixed_register_hop ENDP

fixed_pointer_hop PROC
    jmp fixed_pointer_dispatch
fixed_pointer_dispatch:
    jmp QWORD PTR [fixed_pointer_slot]
fixed_pointer_leaf::
    mov eax, ecx
    xor eax, 2517h
    ret
fixed_pointer_hop ENDP

END
