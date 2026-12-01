PUBLIC copy_movaps, copy_movapd, copy_movdqa, copy_movups, copy_movupd, copy_movdqu

.code

; RCX points to a 16-byte-aligned output buffer, RDX to a 16-byte-aligned
; input buffer. Each export copies one 16-byte slot with two legacy moves.
packed_copy MACRO symbol, move, xmm_register, input_offset, output_offset
symbol PROC
    move xmm_register, XMMWORD PTR [rdx+input_offset]
    move XMMWORD PTR [rcx+output_offset], xmm_register
    ret
symbol ENDP
ENDM

packed_copy copy_movaps, movaps, xmm0, 16, 32
packed_copy copy_movapd, movapd, xmm1, 32, 16
packed_copy copy_movdqa, movdqa, xmm2, 16, 16
packed_copy copy_movups, movups, xmm3, 3, 9
packed_copy copy_movupd, movupd, xmm4, 7, 23
packed_copy copy_movdqu, movdqu, xmm5, 11, 5

END
