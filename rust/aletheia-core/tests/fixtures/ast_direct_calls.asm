PUBLIC call_twice
PUBLIC call_live_flags
PUBLIC call_live_volatile
PUBLIC call_live_home
PUBLIC call_uninitialized_frame
PUBLIC call_frame_flags
PUBLIC call_pointer_into_frame
PUBLIC call_pointer_frame_fields
PUBLIC call_pointer_frame_uninitialized
PUBLIC call_pointer_frame_escape
PUBLIC call_pointer_frame_identity
PUBLIC call_pointer_frame_home
PUBLIC call_private_initializer
PUBLIC call_copied_private_initializer
PUBLIC call_private_reader_writer
PUBLIC call_read_after_pointer_write
PUBLIC call_read_after_private_write
PUBLIC call_read_only_with_local
PUBLIC call_fold_copies
PUBLIC call_keep_overwritten_source
PUBLIC use_r13_frame
PUBLIC use_saved_rbx
PUBLIC read_saved_rbx
PUBLIC use_saved_home
PUBLIC read_saved_home_through_pointer
PUBLIC save_over_stack_argument

.code
blend5 PROC
    mov eax, ecx
    sub eax, edx
    xor eax, r8d
    add eax, r9d
    xor eax, DWORD PTR [rsp+28h]
    ret
blend5 ENDP

call_twice PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], ecx
    mov QWORD PTR [rsp+20h], rdx
    mov r8d, 9
    mov r9d, 7
    call blend5
    mov ecx, DWORD PTR [rsp+30h]
    mov edx, 13
    mov r8d, 7
    mov r9d, 9
    mov r10, 1122334400000011h
    mov QWORD PTR [rsp+20h], r10
    call blend5
    add rsp, 38h
    ret
call_twice ENDP

result_and_home PROC
    mov DWORD PTR [rsp+8], ecx
    mov eax, ecx
    test ecx, ecx
    ret
result_and_home ENDP

call_live_flags PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call result_and_home
    jne flags_set
    add eax, 1
flags_set:
    add rsp, 28h
    ret
call_live_flags ENDP

call_live_volatile PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call result_and_home
    add eax, ecx
    add rsp, 28h
    ret
call_live_volatile ENDP

call_live_home PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov DWORD PTR [rsp], 42
    call result_and_home
    add eax, DWORD PTR [rsp]
    add rsp, 28h
    ret
call_live_home ENDP

uninitialized_frame PROC FRAME
    sub rsp, 18h
    .allocstack 18h
    .endprolog
    test ecx, ecx
    jz read_local
    mov DWORD PTR [rsp+8], ecx
read_local:
    mov eax, DWORD PTR [rsp+8]
    add rsp, 18h
    ret
uninitialized_frame ENDP

call_uninitialized_frame PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call uninitialized_frame
    add rsp, 28h
    ret
call_uninitialized_frame ENDP

frame_flags PROC FRAME
    sub rsp, 18h
    .allocstack 18h
    .endprolog
    mov eax, 1
    jnc flags_result
    mov eax, 2
flags_result:
    add rsp, 18h
    ret
frame_flags ENDP

call_frame_flags PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    call frame_flags
    add rsp, 28h
    ret
call_frame_flags ENDP

pointer_read PROC
    mov eax, DWORD PTR [rcx]
    ret
pointer_read ENDP

pointer_fields PROC
    mov eax, DWORD PTR [rcx]
    mov r10d, DWORD PTR [rcx+4]
    xor eax, r10d
    ret
pointer_fields ENDP

pointer_identity PROC
    mov eax, DWORD PTR [rcx]
    xor eax, ecx
    ret
pointer_identity ENDP

pointer_write PROC
    mov eax, DWORD PTR [rcx]
    xor eax, edx
    mov DWORD PTR [rcx], eax
    ret
pointer_write ENDP

call_pointer_into_frame PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], 42
    lea rcx, [rsp+30h]
    call pointer_read
    add rsp, 38h
    ret
call_pointer_into_frame ENDP

call_pointer_frame_fields PROC FRAME
    push rbp
    .pushreg rbp
    sub rsp, 30h
    .allocstack 30h
    lea rbp, [rsp+30h]
    .setframe rbp, 30h
    .endprolog
    mov DWORD PTR [rsp+20h], ecx
    mov DWORD PTR [rsp+24h], edx
    lea rcx, [rbp-10h]
    call pointer_fields
    xor eax, DWORD PTR [rsp+20h]
    add rsp, 30h
    pop rbp
    ret
call_pointer_frame_fields ENDP

call_pointer_frame_uninitialized PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+28h], ecx
    test edx, edx
    jz skip_field
    mov DWORD PTR [rsp+2Ch], edx
skip_field:
    lea rcx, [rsp+28h]
    call pointer_fields
    add rsp, 38h
    ret
call_pointer_frame_uninitialized ENDP

call_pointer_frame_escape PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], ecx
    lea rcx, [rsp+30h]
    mov QWORD PTR [rdx], rcx
    call pointer_read
    add rsp, 38h
    ret
call_pointer_frame_escape ENDP

call_pointer_frame_identity PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], ecx
    lea rcx, [rsp+30h]
    call pointer_identity
    add rsp, 38h
    ret
call_pointer_frame_identity ENDP

call_pointer_frame_home PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+8], ecx
    lea rcx, [rsp+8]
    call pointer_read
    add rsp, 38h
    ret
call_pointer_frame_home ENDP

call_read_after_pointer_write PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], edx
    call pointer_write
    xor eax, DWORD PTR [rsp+30h]
    add rsp, 38h
    ret
call_read_after_pointer_write ENDP

call_read_after_private_write PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], edx
    lea rcx, [rsp+30h]
    call pointer_write
    xor eax, DWORD PTR [rsp+30h]
    add rsp, 38h
    ret
call_read_after_private_write ENDP

call_read_only_with_local PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    mov DWORD PTR [rsp+30h], edx
    call pointer_read
    xor eax, DWORD PTR [rsp+30h]
    add rsp, 38h
    ret
call_read_only_with_local ENDP

subtract_third PROC
    mov eax, r8d
    sub eax, edx
    ret
subtract_third ENDP

call_fold_copies PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r11d, ecx
    mov r10d, r11d
    mov r8d, r10d
    call subtract_third
    add rsp, 28h
    ret
call_fold_copies ENDP

call_keep_overwritten_source PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r11d, ecx
    mov r8d, r11d
    add r11d, edx
    mov edx, r11d
    call subtract_third
    add rsp, 28h
    ret
call_keep_overwritten_source ENDP

private_initializer PROC
    mov byte ptr [rcx], r8b
    lea eax, [rdx-1]
    inc r8b
    mov byte ptr [rax+rcx], r8b
    movzx edx, byte ptr [rax+rcx]
    movzx eax, byte ptr [rcx]
    add eax, edx
    ret
private_initializer ENDP

call_private_initializer PROC FRAME
    sub rsp, 56
    .allocstack 56
    .endprolog
    mov r8d, ecx
    mov edx, 16
    lea rcx, [rsp+32]
    call private_initializer
    add rsp, 56
    ret
call_private_initializer ENDP

call_copied_private_initializer PROC FRAME
    sub rsp, 56
    .allocstack 56
    .endprolog
    mov r8d, ecx
    mov edx, 16
    lea rax, [rsp+32]
    mov r10, rax
    mov rcx, r10
    call private_initializer
    add rsp, 56
    ret
call_copied_private_initializer ENDP

private_reader_writer PROC
    movzx eax, byte ptr [rcx]
    mov byte ptr [rcx], dl
    ret
private_reader_writer ENDP

call_private_reader_writer PROC FRAME
    sub rsp, 40
    .allocstack 40
    .endprolog
    mov edx, ecx
    lea rcx, [rsp+32]
    call private_reader_writer
    add rsp, 40
    ret
call_private_reader_writer ENDP

use_r13_frame PROC FRAME
    push r13
    .pushreg r13
    sub rsp, 48
    .allocstack 48
    lea r13, [rsp+32]
    .setframe r13, 32
    .endprolog
    mov DWORD PTR [r13-8], ecx
    mov eax, DWORD PTR [r13-8]
    add eax, DWORD PTR [r13+64]
    lea rsp, [r13+16]
    pop r13
    ret
use_r13_frame ENDP

use_saved_rbx PROC FRAME
    sub rsp, 24
    .allocstack 24
    mov QWORD PTR [rsp+16], rbx
    .savereg rbx, 16
    .endprolog
    mov ebx, ecx
    test edx, edx
    jz saved_rbx_zero
    xor ebx, edx
    mov eax, ebx
    mov rbx, QWORD PTR [rsp+16]
    add rsp, 24
    ret
saved_rbx_zero:
    mov eax, ebx
    add eax, 9
    mov rbx, QWORD PTR [rsp+16]
    add rsp, 24
    ret
use_saved_rbx ENDP

read_saved_rbx PROC FRAME
    sub rsp, 24
    .allocstack 24
    mov QWORD PTR [rsp+16], rbx
    .savereg rbx, 16
    .endprolog
    mov rax, QWORD PTR [rsp+16]
    mov rbx, QWORD PTR [rsp+16]
    add rsp, 24
    ret
read_saved_rbx ENDP

use_saved_home PROC FRAME
    mov QWORD PTR [rsp+8], rbx
    .savereg rbx, 48
    mov QWORD PTR [rsp+32], rsi
    .savereg rsi, 72
    push rdi
    .pushreg rdi
    sub rsp, 32
    .allocstack 32
    .endprolog
    mov ebx, ecx
    mov esi, edx
    mov edi, r8d
    xor ebx, esi
    xor ebx, edi
    call subtract_third
    add eax, ebx
    add eax, DWORD PTR [rsp+80]
    mov rsi, QWORD PTR [rsp+72]
    mov rbx, QWORD PTR [rsp+48]
    add rsp, 32
    pop rdi
    ret
use_saved_home ENDP

read_saved_home_through_pointer PROC FRAME
    mov QWORD PTR [rsp+8], rbx
    .savereg rbx, 8
    .endprolog
    xor ebx, ebx
    mov rbx, QWORD PTR [rsp+8]
    lea rcx, [rsp+8]
    mov eax, DWORD PTR [rcx]
    ret
read_saved_home_through_pointer ENDP

save_over_stack_argument PROC FRAME
    mov QWORD PTR [rsp+40], rbx
    .savereg rbx, 40
    .endprolog
    mov ebx, ecx
    mov eax, ebx
    mov rbx, QWORD PTR [rsp+40]
    ret
save_over_stack_argument ENDP

END
