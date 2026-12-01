.code

left_masked_dword PROC
    mov eax, ecx
    shl eax, 33
    ret
left_masked_dword ENDP

left_qword PROC
    mov rax, rcx
    shl rax, 63
    ret
left_qword ENDP

left_low_byte PROC
    mov rax, rcx
    shl al, 7
    lea rax, [rax+1]
    ret
left_low_byte ENDP

logical_word PROC
    mov rax, rcx
    shr ax, 3
    lea rax, [rax+1]
    ret
logical_word ENDP

arithmetic_dword PROC
    mov eax, ecx
    sar eax, 7
    ret
arithmetic_dword ENDP

arithmetic_qword PROC
    mov rax, rcx
    sar rax, 63
    ret
arithmetic_qword ENDP

arithmetic_high_byte PROC
    mov rax, rcx
    sar ah, 7
    lea rax, [rax+1]
    ret
arithmetic_high_byte ENDP

live_carry PROC
    mov rax, rcx
    shr rax, 1
    jc keep_shifted
    mov eax, 1
keep_shifted:
    ret
live_carry ENDP

END
