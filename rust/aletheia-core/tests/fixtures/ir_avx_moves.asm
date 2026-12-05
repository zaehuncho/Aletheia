PUBLIC vmovaps128, vmovapd128, vmovdqa128, vmovups128, vmovupd128, vmovdqu128
PUBLIC vmovaps256, vmovapd256, vmovdqa256, vmovups256, vmovupd256, vmovdqu256
PUBLIC avx_zero_upper, avx_zero_all
PUBLIC probe_avx_nonvolatiles

.code

; RDX points to 64 input bytes. RCX points to a 160-byte result buffer.
; The first two output blocks expose the destination registers after the
; tested load and copy. The third tests a store, and the fourth records the
; store's source register to check that its upper half stayed intact.
packed_move MACRO symbol, instruction, destination, source, mem_type, misalignment
symbol PROC
    vmovdqu ymm0, YMMWORD PTR [rdx+32]
    vmovdqu ymm1, YMMWORD PTR [rdx+32]
    instruction source, mem_type PTR [rdx+misalignment]
    vmovdqu YMMWORD PTR [rcx], ymm0
    instruction destination, source
    vmovdqu YMMWORD PTR [rcx+32], ymm1
    vmovdqu ymm0, YMMWORD PTR [rdx+32]
    instruction mem_type PTR [rcx+64+misalignment], source
    vmovdqu YMMWORD PTR [rcx+128], ymm0
    vzeroupper
    ret
symbol ENDP
ENDM

packed_move vmovaps128, vmovaps, xmm1, xmm0, XMMWORD, 0
packed_move vmovapd128, vmovapd, xmm1, xmm0, XMMWORD, 0
packed_move vmovdqa128, vmovdqa, xmm1, xmm0, XMMWORD, 0
packed_move vmovups128, vmovups, xmm1, xmm0, XMMWORD, 1
packed_move vmovupd128, vmovupd, xmm1, xmm0, XMMWORD, 1
packed_move vmovdqu128, vmovdqu, xmm1, xmm0, XMMWORD, 1
packed_move vmovaps256, vmovaps, ymm1, ymm0, YMMWORD, 0
packed_move vmovapd256, vmovapd, ymm1, ymm0, YMMWORD, 0
packed_move vmovdqa256, vmovdqa, ymm1, ymm0, YMMWORD, 0
packed_move vmovups256, vmovups, ymm1, ymm0, YMMWORD, 1
packed_move vmovupd256, vmovupd, ymm1, ymm0, YMMWORD, 1
packed_move vmovdqu256, vmovdqu, ymm1, ymm0, YMMWORD, 1

; Exercise the upper half of the highest Win64 YMM register. Preserve the
; caller's XMM15, and show the upper half surviving a legacy MOVDQU first.
avx_zero_upper PROC
    sub rsp, 24
    movdqu [rsp], xmm15
    vmovdqu ymm15, YMMWORD PTR [rdx+32]
    movdqu xmm15, [rdx]
    vmovdqu YMMWORD PTR [rcx], ymm15
    vzeroupper
    vmovdqu YMMWORD PTR [rcx+32], ymm15
    movdqu xmm15, [rsp]
    add rsp, 24
    ret
avx_zero_upper ENDP

nonvolatile_xmm MACRO save
    LOCAL slot
    slot = 0
    FOR vector, <xmm6,xmm7,xmm8,xmm9,xmm10,xmm11,xmm12,xmm13,xmm14,xmm15>
        IF save
            movdqu [rsp+slot], vector
        ELSE
            movdqu vector, [rsp+slot]
        ENDIF
        slot = slot + 16
    ENDM
ENDM

avx_zero_all PROC
    sub rsp, 168
    nonvolatile_xmm 1
    vmovdqu ymm0, YMMWORD PTR [rdx]
    vmovdqu ymm15, YMMWORD PTR [rdx+32]
    vzeroall
    vmovdqu YMMWORD PTR [rcx], ymm0
    vmovdqu YMMWORD PTR [rcx+32], ymm15
    nonvolatile_xmm 0
    add rsp, 168
    ret
avx_zero_all ENDP

; RCX is the function, RDX and R8 its arguments, R9 ten distinct XMM values.
; Return FFFFh when every byte of every seeded nonvolatile register survives.
probe_avx_nonvolatiles PROC FRAME
    sub rsp, 216
    .allocstack 216
    slot = 32
    FOR vector, <xmm6,xmm7,xmm8,xmm9,xmm10,xmm11,xmm12,xmm13,xmm14,xmm15>
        movdqa [rsp+slot], vector
        .savexmm128 vector, slot
        slot = slot + 16
    ENDM
    .endprolog
    mov [rsp+192], r9
    mov rax, rcx
    mov rcx, rdx
    mov rdx, r8
    slot = 0
    FOR vector, <xmm6,xmm7,xmm8,xmm9,xmm10,xmm11,xmm12,xmm13,xmm14,xmm15>
        movdqu vector, [r9+slot]
        slot = slot + 16
    ENDM
    call rax
    mov r9, [rsp+192]
    mov eax, 0ffffh
    slot = 0
    FOR vector, <xmm6,xmm7,xmm8,xmm9,xmm10,xmm11,xmm12,xmm13,xmm14,xmm15>
        movdqu xmm0, [r9+slot]
        pcmpeqb xmm0, vector
        pmovmskb r10d, xmm0
        and eax, r10d
        movdqa vector, [rsp+32+slot]
        slot = slot + 16
    ENDM
    add rsp, 216
    ret
probe_avx_nonvolatiles ENDP

END
