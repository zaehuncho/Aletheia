;  ============================================================================================
;  asm_common.asm -- vendor-neutral half of the pre-P1a src/asm_x64.asm.
;
;  HV-P1a (restructuring only, no behaviour change). asm_x64.asm was split by owner into
;  src/x86/asm_common.asm (this file, core), src/intel/asm_vmx.asm (Intel) and
;  src/amd/asm_svm.asm (AMD). Every routine below is copied verbatim, in its original order:
;    asm_read_cs/ss/ds/es/fs/gs/tr/ldtr/gdtr/idtr, asm_read_seg_access_rights,
;    asm_read_seg_limit, asm_read_rflags      the readers vmcs.c (Intel) and vmcb.c (AMD) call
;    asm_capture_context, asm_restore_context the launch-context snapshot; driver.c calls the
;                                             first, the second has no caller
;    asm_vmmcall, asm_vmcall                  guest-side hypercall stubs; driver.c calls
;                                             asm_vmcall on its unload path, asm_vmmcall has
;                                             no caller
;  The last four are replaced by asm_hv_launch / asm_hv_call in the rebuild
;  (design/03-architecture.md 3.3). The GR_*/LC_* EQUates moved to asm_offsets.inc.
;  The Windows x64 ABI notes of the original banner are kept in src/intel/asm_vmx.asm.
;  ============================================================================================

OPTION CASEMAP:NONE                     ; preserve case of C symbol names (case-sensitive linkage).

INCLUDE asm_offsets.inc                 ; GR_* / LC_* structure offsets.

.code

; =============================================================================================
;  Segment / descriptor-table reads. No MSVC intrinsic exposes these as data, so they must be
;  asm. Selectors are zero-extended into EAX (return type u16). LAR/LSL return 0 on an invalid
;  selector (ZF=0); vmcs.c then sets the "unusable" access-rights bit for that segment.
; =============================================================================================
asm_read_cs PROC
    mov     ax, cs
    movzx   eax, ax
    ret
asm_read_cs ENDP

asm_read_ss PROC
    mov     ax, ss
    movzx   eax, ax
    ret
asm_read_ss ENDP

asm_read_ds PROC
    mov     ax, ds
    movzx   eax, ax
    ret
asm_read_ds ENDP

asm_read_es PROC
    mov     ax, es
    movzx   eax, ax
    ret
asm_read_es ENDP

asm_read_fs PROC
    mov     ax, fs
    movzx   eax, ax
    ret
asm_read_fs ENDP

asm_read_gs PROC
    mov     ax, gs
    movzx   eax, ax
    ret
asm_read_gs ENDP

; u16 asm_read_tr(void)  -- Task Register selector.
asm_read_tr PROC
    str     ax
    movzx   eax, ax
    ret
asm_read_tr ENDP

; u16 asm_read_ldtr(void)  -- LDT selector.
asm_read_ldtr PROC
    sldt    ax
    movzx   eax, ax
    ret
asm_read_ldtr ENDP

; void asm_read_gdtr(PSEUDO_DESCRIPTOR_64 *out)  -- RCX = out. SGDT stores 10 bytes (limit:base).
asm_read_gdtr PROC
    sgdt    [rcx]                        ; 64-bit SGDT implies a 10-byte m16&64 store.
    ret
asm_read_gdtr ENDP

; void asm_read_idtr(PSEUDO_DESCRIPTOR_64 *out)  -- RCX = out. SIDT stores 10 bytes.
asm_read_idtr PROC
    sidt    [rcx]
    ret
asm_read_idtr ENDP

; u32 asm_read_seg_access_rights(u16 selector)  -- RCX(low16) = selector; returns LAR bits or 0.
asm_read_seg_access_rights PROC
    movzx   ecx, cx                     ; LAR uses the low 16 bits as the selector.
    lar     eax, ecx                    ; ZF=1 on success.
    jz      sar_ok
    xor     eax, eax                    ; invalid/inaccessible selector -> 0.
sar_ok:
    ret
asm_read_seg_access_rights ENDP

; u32 asm_read_seg_limit(u16 selector)  -- RCX(low16) = selector; returns the LSL limit or 0.
asm_read_seg_limit PROC
    movzx   ecx, cx
    lsl     eax, ecx                    ; ZF=1 on success.
    jz      lsl_ok
    xor     eax, eax
lsl_ok:
    ret
asm_read_seg_limit ENDP

; u64 asm_read_rflags(void)
asm_read_rflags PROC
    pushfq
    pop     rax
    ret
asm_read_rflags ENDP

; =============================================================================================
;  asm_capture_context / asm_restore_context -- the SimpleVisor-style bring-up snapshot.
;
;  asm_capture_context(HV_LAUNCH_CONTEXT *ctx)  [RCX = ctx]
;    Records the CALLER's register file, RFLAGS, RSP (as it was before the call, i.e. rsp+8), and
;    RIP (the return address). Returns 0 on this direct/"setup" pass. When the guest is later
;    launched with VMCS_GUEST_RIP=ctx.rip / RSP=ctx.rsp / RFLAGS=ctx.rflags, it re-enters exactly
;    at that return site; the launch glue (driver.c) arranges guest RAX=1 for that pass, so the
;    caller sees a second "return" of 1. VMCS carries no RAX, hence the glue -- not this routine
;    -- sets the discriminator. TODO(hv): confirm we keep this model vs. a dedicated guest stub.
;    TODO(hv): XMM/segment/CR state are NOT captured; guest inherits the live host values at
;    VMLAUNCH, which is correct only because we launch the same context we captured on this CPU.
;    TODO(hv): no .pdata/.xdata unwind info is emitted; add function tables before a build.
; =============================================================================================
asm_capture_context PROC
    mov     qword ptr [rcx + LC_RAX], rax
    mov     qword ptr [rcx + LC_RCX], rcx        ; stores the ctx pointer value; harmless (volatile).
    mov     qword ptr [rcx + LC_RDX], rdx
    mov     qword ptr [rcx + LC_RBX], rbx
    mov     qword ptr [rcx + LC_RBP], rbp
    mov     qword ptr [rcx + LC_RSI], rsi
    mov     qword ptr [rcx + LC_RDI], rdi
    mov     qword ptr [rcx + LC_R8],  r8
    mov     qword ptr [rcx + LC_R9],  r9
    mov     qword ptr [rcx + LC_R10], r10
    mov     qword ptr [rcx + LC_R11], r11
    mov     qword ptr [rcx + LC_R12], r12
    mov     qword ptr [rcx + LC_R13], r13
    mov     qword ptr [rcx + LC_R14], r14
    mov     qword ptr [rcx + LC_R15], r15

    lea     rax, [rsp + 8]                        ; caller RSP = current RSP after popping ret addr.
    mov     qword ptr [rcx + LC_RSP], rax
    mov     rax, qword ptr [rsp]                  ; return address == where the guest resumes.
    mov     qword ptr [rcx + LC_RIP], rax

    pushfq
    pop     rax
    mov     qword ptr [rcx + LC_RFLAGS], rax

    xor     eax, eax                             ; return 0 on the setup pass.
    ret
asm_capture_context ENDP

; =============================================================================================
;  asm_restore_context(HV_LAUNCH_CONTEXT *ctx)  [RCX = ctx]
;    Reloads every GPR + RFLAGS and transfers control to ctx.rip with RSP = ctx.rsp. Does NOT
;    return. This is a non-VMX resume of a captured point (e.g. a bring-up abort path). The
;    landing return address is planted at (ctx.rsp - 8) so a final RET both jumps to ctx.rip and
;    leaves RSP == ctx.rsp. That 8-byte slot is the dead return-address slot of the original
;    capture-call frame, so overwriting it is safe.
; =============================================================================================
asm_restore_context PROC
    mov     rax, rcx                             ; RAX = ctx base (kept live until the very end).

    push    qword ptr [rax + LC_RFLAGS]          ; restore RFLAGS on the current stack first.
    popfq

    mov     rdx, qword ptr [rax + LC_RSP]        ; plant ctx.rip at ctx.rsp-8 for the final RET.
    lea     r10, [rdx - 8]
    mov     r11, qword ptr [rax + LC_RIP]
    mov     qword ptr [r10], r11

    mov     rbx, qword ptr [rax + LC_RBX]
    mov     rbp, qword ptr [rax + LC_RBP]
    mov     rsi, qword ptr [rax + LC_RSI]
    mov     rdi, qword ptr [rax + LC_RDI]
    mov     r8,  qword ptr [rax + LC_R8]
    mov     r9,  qword ptr [rax + LC_R9]
    mov     r12, qword ptr [rax + LC_R12]
    mov     r13, qword ptr [rax + LC_R13]
    mov     r14, qword ptr [rax + LC_R14]
    mov     r15, qword ptr [rax + LC_R15]
    mov     rcx, qword ptr [rax + LC_RCX]
    mov     rdx, qword ptr [rax + LC_RDX]
    mov     r10, qword ptr [rax + LC_R10]        ; overwrite the scratch use with the guest r10.
    mov     r11, qword ptr [rax + LC_R11]

    mov     rsp, qword ptr [rax + LC_RSP]        ; switch to ctx.rsp, ...
    sub     rsp, 8                               ; ... then to the planted-RIP slot.
    mov     rax, qword ptr [rax + LC_RAX]        ; last use of the ctx base: restore RAX.
    ret                                          ; pops ctx.rip; RSP becomes ctx.rsp.
asm_restore_context ENDP

; ---------------------------------------------------------------------------------------
;  asm_vmmcall(u64 rax, u64 rcx, u64 rdx, u64 r8) -> u64
;    Reach the hypervisor from guest context. There is no MSVC intrinsic for VMMCALL.
;    Windows ABI already places these args in RCX/RDX/R8/R9; we shuffle to (RAX, RCX,
;    RDX, R8) as our HV_VMCALL_* ABI expects, execute VMMCALL, return RAX in RAX.
; ---------------------------------------------------------------------------------------
asm_vmmcall PROC
    ; incoming: RCX=arg_rax, RDX=arg_rcx, R8=arg_rdx, R9=arg_r8
    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8,  r9
    DB      0Fh, 01h, 0D9h                       ; vmmcall (SVM); ml64 mnemonic varies
    ret                                          ; RAX carries the service's return value
asm_vmmcall ENDP

; ---------------------------------------------------------------------------------------
;  asm_vmcall(u64 rax, u64 rcx, u64 rdx, u64 r8) -> u64
;    Intel VMX peer of asm_vmmcall. driver.c uses this from the vendor-neutral
;    unload path so we don't need to test at the call site which vendor we're on;
;    the switch happens inside the HV against g_hv.vendor.
;    VMCALL = 0F 01 C1 (SDM Vol 2C).
; ---------------------------------------------------------------------------------------
asm_vmcall PROC
    mov     rax, rcx
    mov     rcx, rdx
    mov     rdx, r8
    mov     r8,  r9
    DB      0Fh, 01h, 0C1h                       ; vmcall (VMX)
    ret
asm_vmcall ENDP

END
