.code

; Positives: the C preview must match these for every count byte.

shl_v32 PROC
    mov eax, ecx
    mov ecx, edx
    shl eax, cl
    ret
shl_v32 ENDP

shr_v64 PROC
    mov rax, rcx
    mov ecx, edx
    shr rax, cl
    ret
shr_v64 ENDP

sar_v32 PROC
    mov eax, ecx
    mov ecx, edx
    sar eax, cl
    ret
sar_v32 ENDP

sar_v64 PROC
    mov rax, rcx
    mov ecx, edx
    sar rax, cl
    ret
sar_v64 ENDP

; The count register is also the shifted value.
self_shift PROC
    shl rcx, cl
    mov rax, rcx
    ret
self_shift ENDP

; A 32-bit shift by a masked count of zero still clears bits 63:32.
zext_c0 PROC
    mov rax, rcx
    mov ecx, edx
    shr eax, cl
    ret
zext_c0 ENDP

; TEST replaces every flag the shift may have left.
shl_then_test PROC
    mov eax, ecx
    mov ecx, edx
    shl eax, cl
    test eax, eax
    jnz done
    mov eax, 5
done:
    ret
shl_then_test ENDP

; A rounding sequence for division, but by a CL count. It stays a shift.
fake_div4 PROC
    mov eax, ecx
    cdq
    and edx, 3
    add eax, edx
    mov ecx, 2
    sar eax, cl
    ret
fake_div4 ENDP

rotl_v32 PROC
    mov rax, rcx
    mov ecx, edx
    rol eax, cl
    ret
rotl_v32 ENDP

rotr_v64 PROC
    mov rax, rcx
    mov ecx, edx
    ror rax, cl
    ret
rotr_v64 ENDP

rotl_od PROC
    mov DWORD PTR [rsp+16], edx
    mov DWORD PTR [rsp+8], ecx
    mov eax, DWORD PTR [rsp+16]
    and eax, 31
    mov ecx, eax
    mov eax, DWORD PTR [rsp+8]
    rol eax, cl
    ret
rotl_od ENDP

rol_imm32 PROC
    mov eax, ecx
    rol eax, 13
    ret
rol_imm32 ENDP

rol_one64 PROC
    mov rax, rcx
    rol rax, 1
    ret
rol_one64 ENDP

ror_imm64 PROC
    mov rax, rcx
    ror rax, 47
    ret
ror_imm64 ENDP

; Narrow and high-byte rotates by an immediate keep the other lanes. As in
; the immediate-shift fixture, LEA makes the result a full RAX write.
rol_w16_9 PROC
    mov rax, rcx
    rol ax, 9
    lea rax, [rax+1]
    ret
rol_w16_9 ENDP

rol_ah_3 PROC
    mov rax, rcx
    rol ah, 3
    lea rax, [rax+1]
    ret
rol_ah_3 ENDP

; The encoded 29h masks to 9 for a 16-bit operand.
rol_w16_masked PROC
    mov rax, rcx
    rol ax, 29h
    lea rax, [rax+1]
    ret
rol_w16_masked ENDP

shl_jz PROC
    mov eax, ecx
    mov ecx, edx
    shl eax, cl
    jz zero
    ret
zero:
    mov eax, 1
    ret
shl_jz ENDP

cmp_shl_jz PROC
    mov eax, ecx
    cmp ecx, 5
    mov ecx, edx
    shl eax, cl
    jz equal
    ret
equal:
    mov eax, 1
    ret
cmp_shl_jz ENDP

shl_dec_jb PROC
    mov eax, ecx
    mov ecx, edx
    shl eax, cl
    dec edx
    jb carry
    ret
carry:
    mov eax, 1
    ret
shl_dec_jb ENDP

; ZF reaches the branch from TEST through the rotate.
rol_jz PROC
    mov eax, ecx
    test edx, edx
    rol eax, 3
    jz zero
    ret
zero:
    mov eax, 1
    ret
rol_jz ENDP

rol_joined_zf PROC
    mov eax, ecx
    test edx, edx
    jnz right_path
    cmp ecx, 80h
    rol eax, 3
    jmp joined
right_path:
    cmp ecx, 7fh
    ror eax, 5
joined:
    jz matched
    ret
matched:
    mov eax, 5
    ret
rol_joined_zf ENDP

; JBE observes CF as well as ZF. A preceding TEST cannot supply both
; after ROL. A masked count of nine also leaves OF undefined.
rol_jbe PROC
    mov eax, ecx
    test edx, edx
    rol eax, 3
    jbe matched
    ret
matched:
    mov eax, 5
    ret
rol_jbe ENDP

rol_al_9_jo PROC
    mov rax, rcx
    rol al, 9
    jo overflow
    ret
overflow:
    mov eax, 5
    ret
rol_al_9_jo ENDP

shl_adc PROC
    mov eax, ecx
    mov ecx, edx
    shl eax, cl
    adc eax, 0
    ret
shl_adc ENDP

shl_w16 PROC
    mov eax, ecx
    mov ecx, edx
    shl ax, cl
    ret
shl_w16 ENDP

sar_w8 PROC
    mov eax, ecx
    mov ecx, edx
    sar al, cl
    ret
sar_w8 ENDP

ror_ah_cl PROC
    mov rax, rcx
    mov ecx, edx
    ror ah, cl
    ret
ror_ah_cl ENDP

rol_ax_cl PROC
    mov rax, rcx
    mov ecx, edx
    rol ax, cl
    ret
rol_ax_cl ENDP

rol_cl_cl PROC
    rol cl, cl
    mov rax, rcx
    ret
rol_cl_cl ENDP

shl_memory PROC
    mov r8, rcx
    mov ecx, edx
    shl DWORD PTR [r8], cl
    mov eax, DWORD PTR [r8]
    ret
shl_memory ENDP

shl_rsp PROC
    mov ecx, edx
    shl rsp, cl
    ret
shl_rsp ENDP

; The count is nine for flag semantics and one for the byte result.
rol_al_9 PROC
    mov rax, rcx
    rol al, 9
    ret
rol_al_9 ENDP

cbw_value PROC
    mov rax, rcx
    cbw
    ret
cbw_value ENDP

cwd_value PROC
    mov rax, rcx
    mov rdx, -1
    cwd
    mov rax, rdx
    ret
cwd_value ENDP

cdq_value PROC
    mov rax, rcx
    mov rdx, -1
    cdq
    mov rax, rdx
    ret
cdq_value ENDP

cqo_value PROC
    mov rax, rcx
    cqo
    mov rax, rdx
    ret
cqo_value ENDP

shlx_v32 PROC
    shlx eax, ecx, edx
    ret
shlx_v32 ENDP

shlx_v64 PROC
    shlx rax, rcx, rdx
    ret
shlx_v64 ENDP

shrx_v32 PROC
    mov rax, -1
    shrx eax, ecx, edx
    ret
shrx_v32 ENDP

shrx_v64 PROC
    shrx rax, rcx, rdx
    ret
shrx_v64 ENDP

sarx_v32 PROC
    sarx eax, ecx, edx
    ret
sarx_v32 ENDP

sarx_v64 PROC
    sarx rax, rcx, rdx
    ret
sarx_v64 ENDP

shlx_mem64 PROC
    shlx rax, qword ptr [rcx], rdx
    ret
shlx_mem64 ENDP

shrx_mem32 PROC
    shrx eax, dword ptr [rcx], edx
    ret
shrx_mem32 ENDP

sarx_stack32 PROC
    mov dword ptr [rsp+8], ecx
    sarx eax, dword ptr [rsp+8], edx
    ret
sarx_stack32 ENDP

shlx_same_reg PROC
    shlx ecx, ecx, ecx
    mov rax, rcx
    ret
shlx_same_reg ENDP

sarx_preserves_flags PROC
    cmp r8d, 7
    sarx rax, rcx, rdx
    jb bmi2_done
    je bmi2_equal
    not rax
    jmp bmi2_done
bmi2_equal:
    mov eax, 7
bmi2_done:
    ret
sarx_preserves_flags ENDP

; SAL is the /6 alias of SHL and stays unlifted.
sal_v32 PROC
    mov eax, ecx
    mov ecx, edx
    db 0D3h, 0F0h
    ret
sal_v32 ENDP

shld_v32 PROC
    mov eax, ecx
    mov ecx, r8d
    shld eax, edx, cl
    ret
shld_v32 ENDP

END
