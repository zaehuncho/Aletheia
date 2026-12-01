PUBLIC opaque_copy_zero
PUBLIC input_square_sign

.code
opaque_copy_zero PROC
    mov eax, 0FFFFFFFFh
    add eax, 1
    mov edx, eax
    cmp rdx, 0
    jne impossible
    mov eax, ecx
    ret
impossible:
    mov eax, 0DEADh
    ret
opaque_copy_zero ENDP

input_square_sign PROC
    mov eax, ecx
    imul eax, eax
    cmp eax, 0
    jl negative
    mov eax, 1
    ret
negative:
    xor eax, eax
    ret
input_square_sign ENDP

END
