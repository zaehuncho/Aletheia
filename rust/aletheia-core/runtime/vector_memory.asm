; RCX is the mapped operand address, RDX is a local C scratch buffer,
; and R8D selects the aligned native encoding. Each operand is touched once.
.code

PUBLIC aletheia_rt_load_v128
aletheia_rt_load_v128 PROC
    test r8d, r8d
    jz load_v128_unaligned
    movdqa xmm0, xmmword ptr [rcx]
    jmp load_v128_copy
load_v128_unaligned:
    movdqu xmm0, xmmword ptr [rcx]
load_v128_copy:
    movdqu xmmword ptr [rdx], xmm0
    ret
aletheia_rt_load_v128 ENDP

PUBLIC aletheia_rt_load_v256
aletheia_rt_load_v256 PROC
    test r8d, r8d
    jz load_v256_unaligned
    vmovdqa ymm0, ymmword ptr [rcx]
    jmp load_v256_copy
load_v256_unaligned:
    vmovdqu ymm0, ymmword ptr [rcx]
load_v256_copy:
    vmovdqu ymmword ptr [rdx], ymm0
    vzeroupper
    ret
aletheia_rt_load_v256 ENDP

PUBLIC aletheia_rt_store_v128
aletheia_rt_store_v128 PROC
    movdqu xmm0, xmmword ptr [rdx]
    test r8d, r8d
    jz store_v128_unaligned
    movdqa xmmword ptr [rcx], xmm0
    ret
store_v128_unaligned:
    movdqu xmmword ptr [rcx], xmm0
    ret
aletheia_rt_store_v128 ENDP

PUBLIC aletheia_rt_store_v256
aletheia_rt_store_v256 PROC
    vmovdqu ymm0, ymmword ptr [rdx]
    test r8d, r8d
    jz store_v256_unaligned
    vmovdqa ymmword ptr [rcx], ymm0
    jmp store_v256_done
store_v256_unaligned:
    vmovdqu ymmword ptr [rcx], ymm0
store_v256_done:
    vzeroupper
    ret
aletheia_rt_store_v256 ENDP
END
