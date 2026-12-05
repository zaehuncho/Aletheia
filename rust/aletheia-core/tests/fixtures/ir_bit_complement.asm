.code

btc16 PROC
    mov rax, rcx
    btc ax, dx
    mov rax, rax
    ret
btc16 ENDP

btc32 PROC
    mov rax, rcx
    btc eax, 255
    ret
btc32 ENDP

btc64_same PROC
    mov rax, rcx
    btc rax, rax
    ret
btc64_same ENDP

END
