PUBLIC spilled_sum, carried_sum, offset_read, image_offset_read

.data
image_offset_data BYTE 0

.code

; uint32_t spilled_sum(const uint32_t *p, uint32_t n), n >= 1. A debug-build
; loop: p stays in its home slot, advances there in place, and is reloaded
; before each read. Every write reaching the reload stores the entry pointer
; or adds to the slot in place, so the read keeps the pointer's provenance.
spilled_sum PROC
    mov [rsp+8], rcx
    mov [rsp+16], edx
    sub rsp, 18h
    mov dword ptr [rsp], 0
spilled_sum_loop:
    mov rax, [rsp+20h]
    mov eax, [rax]
    add [rsp], eax
    add qword ptr [rsp+20h], 4
    mov eax, [rsp+28h]
    dec eax
    mov [rsp+28h], eax
    test eax, eax
    jnz spilled_sum_loop
    mov eax, [rsp]
    add rsp, 18h
    ret
spilled_sum ENDP

; uint32_t carried_sum(const uint8_t *a, const uint8_t *b, uint32_t n),
; n >= 1. The shape of zlib's zmemcmp at /O2: a loop-carried cursor over b
; (a phi of an argument and its increments), indexed by the distance to a,
; with RBX saved in its home slot.
carried_sum PROC
    mov [rsp+8], rbx
    xor eax, eax
    mov rbx, rdx
    sub rcx, rdx
carried_sum_loop:
    movzx edx, byte ptr [rbx]
    add dl, [rbx+rcx]
    add eax, edx
    inc rbx
    dec r8d
    jnz carried_sum_loop
    mov rbx, [rsp+8]
    ret
carried_sum ENDP

; uint8_t offset_read(const uint8_t *p): p[0], with p reloaded from its
; home slot and added to a constant outside the image.
offset_read PROC
    mov [rsp+8], rcx
    sub rsp, 18h
    mov rax, 0
    add rax, [rsp+20h]
    movzx eax, byte ptr [rax]
    add rsp, 18h
    ret
offset_read ENDP

; uint8_t image_offset_read(const uint8_t *p): the same read with the
; constant replaced by an image address (a relocated 64-bit immediate). The
; sum is no pointer C may read as opaque memory.
image_offset_read PROC
    mov [rsp+8], rcx
    sub rsp, 18h
    mov rax, OFFSET image_offset_data
    add rax, [rsp+20h]
    movzx eax, byte ptr [rax]
    add rsp, 18h
    ret
image_offset_read ENDP

END
