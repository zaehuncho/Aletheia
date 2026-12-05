PUBLIC framed_vector_copy, framed_narrow_base, framed_stack_base
PUBLIC framed_readonly_store, framed_split_store, vector_fixture_memory
PUBLIC incoming_alias_copy, incoming_image_copy

.data
ALIGN 16
vector_image BYTE 104 DUP (0)

.const
readonly_slot BYTE 16 DUP (0)

.code

vector_fixture_memory PROC
    lea rax, [vector_image]
    ret
vector_fixture_memory ENDP

; The input can overlap vector_image. Both loads precede either store.
copy_to_image MACRO symbol, base_register, input_register, high_slot
symbol PROC FRAME
    mov QWORD PTR [rsp+16], rdx
    push rbp
    .pushreg rbp
    sub rsp, 32
    .allocstack 32
    .endprolog
    lea base_register, [input_register+80]
    movdqu xmm0, XMMWORD PTR [rbp-48]
    movdqu xmm1, XMMWORD PTR [rbp-32]
    movdqu XMMWORD PTR [high_slot], xmm1
    movdqu XMMWORD PTR [vector_image+16], xmm0
    inc QWORD PTR [vector_image+8]
    add rsp, 32
    pop rbp
    ret
symbol ENDP
ENDM

copy_to_image framed_vector_copy, rbp, rdx, vector_image+32
copy_to_image framed_narrow_base, ebp, rdx, vector_image+32
copy_to_image framed_stack_base, rbp, rsp, vector_image+32
copy_to_image framed_readonly_store, rbp, rdx, readonly_slot
copy_to_image framed_split_store, rbp, rdx, vector_image+100

; Observing argument five before the store proves its initial value. A
; second load is only equivalent when the store cannot change that slot.
incoming_copy MACRO symbol, target
symbol PROC FRAME
    push rbp
    .pushreg rbp
    sub rsp, 32
    .allocstack 32
    .endprolog
    mov r8, QWORD PTR [rsp+80]
    movdqu xmm0, XMMWORD PTR [rdx]
    movdqu XMMWORD PTR [target], xmm0
    mov rax, QWORD PTR [rsp+80]
    xor rax, r8
    add rsp, 32
    pop rbp
    ret
symbol ENDP
ENDM

incoming_copy incoming_alias_copy, rcx
incoming_copy incoming_image_copy, vector_image+16

END
