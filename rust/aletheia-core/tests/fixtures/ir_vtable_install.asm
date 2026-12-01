; Exercise MSVC's Win64 vtable layout without compiler devirtualization.
extern ??_7counter_base@@6B@:qword
extern ??_7combined_counter@@6Bcounter_base@@@:qword
extern ??_7combined_counter@@6Bmask_base@@@:qword

.code
public installed_update
installed_update proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, [??_7counter_base@@6B@]
    mov [rcx], rax
    mov rax, [rcx]
    call qword ptr [rax]
    add rsp, 28h
    ret
installed_update endp

public installed_register_read
installed_register_read proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, [??_7counter_base@@6B@]
    mov [rcx], rax
    mov rax, [rcx]
    mov rax, [rax+8]
    call rax
    add rsp, 28h
    ret
installed_register_read endp

public installed_secondary_apply
installed_secondary_apply proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    add rcx, 10h
    lea rax, [??_7combined_counter@@6Bmask_base@@@]
    mov [rcx], rax
    mov rax, [rcx]
    call qword ptr [rax]
    add rsp, 28h
    ret
installed_secondary_apply endp

public maybe_installed_update
maybe_installed_update proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    test edx, edx
    jz use_current_vptr
    lea rax, [??_7counter_base@@6B@]
    mov [rcx], rax
use_current_vptr:
    mov rax, [rcx]
    call qword ptr [rax]
    add rsp, 28h
    ret
maybe_installed_update endp

public clobbered_vptr_update
clobbered_vptr_update proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    lea rax, [??_7counter_base@@6B@]
    mov [rcx], rax
    lea r10, [??_7combined_counter@@6Bcounter_base@@@]
    mov [r8], r10
    mov rax, [rcx]
    call qword ptr [rax]
    add rsp, 28h
    ret
clobbered_vptr_update endp

public old_vptr_update
old_vptr_update proc frame
    sub rsp, 28h
    .allocstack 28h
    .endprolog
    mov r10, [rcx]
    lea rax, [??_7counter_base@@6B@]
    mov [rcx], rax
    call qword ptr [r10]
    add rsp, 28h
    ret
old_vptr_update endp

end
