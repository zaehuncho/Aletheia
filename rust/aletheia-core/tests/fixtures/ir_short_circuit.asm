PUBLIC short_and, short_or, short_memory

.code

short_and PROC
    test ecx, ecx
    jz and_failed
    cmp edx, 7
    jne and_failed
    cmp ecx, 3
    jb and_failed
    mov eax, 42
    ret
and_failed:
    mov eax, 5
    ret
short_and ENDP

short_or PROC
    cmp ecx, 3
    je or_passed
    cmp edx, 7
    jne or_failed
or_passed:
    mov eax, 42
    ret
or_failed:
    mov eax, 5
    ret
short_or ENDP

short_memory PROC
    test ecx, ecx
    jz memory_failed
    cmp DWORD PTR [rdx], 7
    jne memory_failed
    mov eax, 42
    ret
memory_failed:
    mov eax, 5
    ret
short_memory ENDP

END
