PUBLIC loop_switch

.code

loop_switch PROC
    xor eax, eax
loop_head:
    test ecx, ecx
    jz loop_done
    mov r8d, edx
    add r8d, ecx
    cmp r8, 2
    ja switch_default
    lea r11, switch_entries
    movsxd r10, DWORD PTR [r11+r8*4]
    add r10, r11
    jmp r10
switch_case_0:
    add eax, 3
    jmp switch_join
switch_case_1:
    xor eax, 17h
    jmp switch_join
switch_case_2:
    lea eax, [rax+rax+5]
    jmp switch_join
switch_default:
    sub eax, 7
switch_join:
    add eax, ecx
    dec ecx
    jmp loop_head
loop_done:
    ret

    ALIGN 4
switch_entries DWORD switch_case_0 - switch_entries, switch_case_1 - switch_entries, switch_case_2 - switch_entries
loop_switch ENDP

END
