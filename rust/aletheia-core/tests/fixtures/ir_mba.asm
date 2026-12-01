PUBLIC neg8, sum_lea64, or_plus_and32, double_or_minus_xor16
PUBLIC xor_plus_and32, or_minus_and64, or_minus_xor32, opposite_masks64
PUBLIC or_and_not_and32, xor_minus_double_not_and32, live_carry32
PUBLIC mixed_width32, different_origin32

.code
neg8 PROC
    mov al, cl
    not al
    inc al
    ret
neg8 ENDP

sum_lea64 PROC
    mov rax, rcx
    xor rax, rdx
    and rcx, rdx
    lea rax, [rax+rcx*2]
    ret
sum_lea64 ENDP

or_plus_and32 PROC
    mov eax, ecx
    or eax, edx
    and ecx, edx
    add eax, ecx
    ret
or_plus_and32 ENDP

double_or_minus_xor16 PROC
    mov ax, cx
    or ax, dx
    add ax, ax
    xor cx, dx
    sub ax, cx
    ret
double_or_minus_xor16 ENDP

xor_plus_and32 PROC
    mov eax, ecx
    and eax, edx
    xor ecx, edx
    add eax, ecx
    ret
xor_plus_and32 ENDP

or_minus_and64 PROC
    mov rax, rcx
    or rax, rdx
    and rcx, rdx
    sub rax, rcx
    ret
or_minus_and64 ENDP

or_minus_xor32 PROC
    mov eax, ecx
    or eax, edx
    xor ecx, edx
    sub eax, ecx
    ret
or_minus_xor32 ENDP

opposite_masks64 PROC
    mov rax, rdx
    not rax
    and rax, rcx
    not rcx
    and rcx, rdx
    or rax, rcx
    ret
opposite_masks64 ENDP

or_and_not_and32 PROC
    mov eax, ecx
    or eax, edx
    and ecx, edx
    not ecx
    and eax, ecx
    ret
or_and_not_and32 ENDP

xor_minus_double_not_and32 PROC
    mov eax, edx
    xor eax, ecx
    not ecx
    and ecx, edx
    imul ecx, ecx, 2
    sub eax, ecx
    ret
xor_minus_double_not_and32 ENDP

live_carry32 PROC
    mov eax, ecx
    xor eax, edx
    and ecx, edx
    shl ecx, 1
    add eax, ecx
    jc carry_path
    ret
carry_path:
    xor eax, 0A5A50A5Ah
    ret
live_carry32 ENDP

mixed_width32 PROC
    mov eax, ecx
    or eax, edx
    mov r8d, ecx
    and r8w, dx
    add eax, r8d
    ret
mixed_width32 ENDP

different_origin32 PROC
    mov eax, ecx
    or eax, edx
    add ecx, 1
    and ecx, edx
    add eax, ecx
    ret
different_origin32 ENDP

END
