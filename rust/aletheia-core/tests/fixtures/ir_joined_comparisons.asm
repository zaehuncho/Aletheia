.code

joined_comparisons PROC
    test ecx, ecx
    jz low_compare
    cmp rdx, 5
    mov edx, 0
    jmp decide
low_compare:
    cmp edx, 7
decide:
    jbe small_value
    lea eax, [rdx+17]
    ret
small_value:
    lea eax, [rdx+31]
    ret
joined_comparisons ENDP

joined_arithmetic PROC
    test ecx, ecx
    jz arithmetic_flags
    cmp edx, 5
    jmp arithmetic_join
arithmetic_flags:
    add edx, 7
arithmetic_join:
    jbe arithmetic_small
    lea eax, [rdx+17]
    ret
arithmetic_small:
    lea eax, [rdx+31]
    ret
joined_arithmetic ENDP

END
