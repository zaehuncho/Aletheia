PUBLIC unsigned_div8, unsigned_div16, unsigned_div32, unsigned_div64

.code
unsigned_div8 PROC
    mov al, cl
    mov ah, dl
    div r8b
    mov rcx, r9
    mov [rcx], ah
    ; Declare the promoted C ABI result in EAX even without a PDB.
    movzx eax, al
    ret
unsigned_div8 ENDP

unsigned_div16 PROC
    mov ax, cx
    div r8w
    mov [r9], dx
    movzx eax, ax
    ret
unsigned_div16 ENDP

unsigned_div32 PROC
    mov eax, ecx
    mov [r9], r8d
    div DWORD PTR [r9]
    mov [r9], edx
    ret
unsigned_div32 ENDP

unsigned_div64 PROC
    mov rax, rcx
    div r8
    mov [r9], rdx
    ret
unsigned_div64 ENDP

END
