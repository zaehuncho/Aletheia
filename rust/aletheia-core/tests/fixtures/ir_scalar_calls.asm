PUBLIC forward_scalar, copy_scalar, chain_scalar, load_scalar, merge_scalar

.code

; RCX is a destination pointer. The float in ABI slot two arrives in XMM1.
write_float PROC
    movss xmm0, xmm1
    movss DWORD PTR [rcx], xmm1
    ret
write_float ENDP

; Read the float in ABI slot one and return the same scalar value.
consume_float PROC
    movss xmm2, xmm0
    movss xmm0, xmm2
    ret
consume_float ENDP

forward_scalar PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call write_float
    add rsp, 28h
    ret
forward_scalar ENDP

copy_scalar PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    movss xmm1, xmm2
    call write_float
    add rsp, 28h
    ret
copy_scalar ENDP

chain_scalar PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call write_float
    call consume_float
    add rsp, 28h
    ret
chain_scalar ENDP

load_scalar PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    movss xmm1, DWORD PTR [rdx]
    call write_float
    add rsp, 28h
    ret
load_scalar ENDP

merge_scalar PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    movss xmm1, xmm2
    test edx, edx
    jz merge_call
    movss xmm1, xmm3
merge_call:
    call write_float
    add rsp, 28h
    ret
merge_scalar ENDP

END
