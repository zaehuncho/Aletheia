PUBLIC vmovss_lanes, vmovsd_lanes

.code

; RDX points to two distinct 32-byte vectors. RCX points to a 232-byte record.
; Each vector store observes all destination lanes after the operation being
; tested. The scalar store leaves the adjacent sentinel bytes in place.
scalar_moves MACRO symbol, instruction, mem_type, vex_prefix
symbol PROC
    stmxcsr DWORD PTR [rcx+224]
    vmovdqu ymm0, YMMWORD PTR [rdx]
    vmovdqu ymm1, YMMWORD PTR [rdx+32]
    vmovdqu ymm2, YMMWORD PTR [rdx]
    instruction xmm2, xmm0, xmm1
    vmovdqu YMMWORD PTR [rcx], ymm2
    vmovdqu ymm2, YMMWORD PTR [rdx+32]
    ; Opcode 0F 11 encodes the register destination in ModRM.r/m.
    db 0c5h, vex_prefix, 11h, 0cah
    vmovdqu YMMWORD PTR [rcx+32], ymm2
    instruction xmm0, xmm0, xmm1
    vmovdqu YMMWORD PTR [rcx+64], ymm0
    instruction xmm1, xmm0, xmm1
    vmovdqu YMMWORD PTR [rcx+96], ymm1
    vmovdqu ymm2, YMMWORD PTR [rdx]
    instruction xmm2, mem_type PTR [rdx+7]
    vmovdqu YMMWORD PTR [rcx+128], ymm2
    vmovdqu ymm0, YMMWORD PTR [rdx+32]
    instruction mem_type PTR [rcx+165], xmm0
    vmovdqu YMMWORD PTR [rcx+192], ymm0
    stmxcsr DWORD PTR [rcx+228]
    vzeroupper
    ret
symbol ENDP
ENDM

scalar_moves vmovss_lanes, vmovss, DWORD, 0fah
scalar_moves vmovsd_lanes, vmovsd, QWORD, 0fbh

; The legacy load defines the entire low XMM half. The store leaves all
; bytes beyond it untouched, even though the upper YMM bits are unknown.
PUBLIC legacy_load_zero_xmm
legacy_load_zero_xmm PROC
    movss xmm0, DWORD PTR [rdx]
    movups XMMWORD PTR [rcx], xmm0
    xor eax, eax
    ret
legacy_load_zero_xmm ENDP

END
