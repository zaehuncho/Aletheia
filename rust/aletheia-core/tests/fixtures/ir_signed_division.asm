PUBLIC signed_div8, signed_div16, signed_div32, signed_div64

.code
signed_div8 PROC
    mov al, cl
    cbw
    idiv dl
    mov rcx, r8
    mov [rcx], ah
    ; Declare the promoted C ABI result in EAX even without a PDB.
    movsx eax, al
    ret
signed_div8 ENDP

signed_div16 PROC
    mov ax, cx
    mov r10w, dx
    cwd
    idiv r10w
    mov [r8], dx
    movsx eax, ax
    ret
signed_div16 ENDP

signed_div32 PROC
    mov eax, ecx
    mov [r8], edx
    cdq
    idiv DWORD PTR [r8]
    mov [r8], edx
    ret
signed_div32 ENDP

signed_div64 PROC
    mov rax, rcx
    mov r10, rdx
    cqo
    idiv r10
    mov [r8], rdx
    ret
signed_div64 ENDP

END
