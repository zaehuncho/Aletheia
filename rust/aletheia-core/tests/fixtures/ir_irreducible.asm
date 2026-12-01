PUBLIC two_entry_cycle, nested_two_entry_cycle

.code

; ECX bounds the total visits. EDX selects the first block.
two_entry_cycle PROC
    xor eax, eax
    test ecx, ecx
    jz simple_done
    test edx, 1
    jnz simple_b
simple_a:
    add eax, 7fffffffh
    dec ecx
    jz simple_done
simple_b:
    xor eax, 13579bdfh
    add eax, 40000005h
    dec ecx
    jnz simple_a
simple_done:
    ret
two_entry_cycle ENDP

; The outer loop has one header. Each pass two distinct edges enter the inner
; cycle, whose visit count is bounded by the low two bits of EDX plus one.
nested_two_entry_cycle PROC
    xor eax, eax
outer_head:
    test ecx, ecx
    jz nested_done
    mov r8d, edx
    and r8d, 3
    inc r8d
    test ecx, 1
    jnz inner_b
inner_a:
    add eax, 7fffffffh
    dec r8d
    jz inner_done
inner_b:
    xor eax, 13579bdfh
    add eax, 40000005h
    dec r8d
    jnz inner_a
inner_done:
    add eax, ecx
    dec ecx
    jmp outer_head
nested_done:
    ret
nested_two_entry_cycle ENDP

END
