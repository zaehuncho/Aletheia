;  ============================================================================================
;  asm_svm.asm -- AMD SVM half of the pre-P1a src/asm_x64.asm.
;
;  HV-P1a (restructuring only, no behaviour change). asm_x64.asm was split by owner into
;  src/x86/asm_common.asm (core), src/intel/asm_vmx.asm (Intel) and src/amd/asm_svm.asm (this
;  file, AMD). Every routine below is copied verbatim, in its original order: asm_svm_run,
;  asm_vmsave, asm_vmload, asm_clgi, asm_stgi, asm_invlpga, asm_svm_vmexit_entry. The banner
;  that follows .code is the original "AMD SVM MASM block" banner. asm_vmmcall and asm_vmcall,
;  which sat between asm_invlpga and asm_svm_vmexit_entry, are in src/x86/asm_common.asm.
;  The GR_* EQUates moved to src/x86/asm_offsets.inc.
;  ============================================================================================

OPTION CASEMAP:NONE                     ; preserve case of C symbol names (case-sensitive linkage).

INCLUDE asm_offsets.inc                 ; GR_* structure offsets (src/x86).

.code

; ========================================================================================
;  AMD SVM MASM block. Peer of the VMX block above. Written from AMD APM Vol 2:
;    VMRUN / VM-exit sequence      §15.6
;    VMSAVE / VMLOAD               §15.30.3
;    CLGI / STGI (GIF gate)        §15.17
;    INVLPGA                       §15.16
;    VMMCALL (hypercall)           §15.30.2
;
;  Windows x64 calling convention (RCX/RDX/R8/R9 for the first four args, RAX for return).
;  All wrappers preserve the nonvolatile GPRs Windows requires (RBX/RBP/RSI/RDI/R12-R15).
;
;  KEY BEHAVIOUR OF VMRUN. Unlike VMX (where a VM-exit jumps to VMCS_HOST_RIP), VMRUN is a
;  subroutine: hardware saves host state to the region programmed in MSR_VM_HSAVE_PA, loads
;  guest state from the VMCB, executes the guest, and on VM-exit auto-restores the host
;  state and returns to the instruction after VMRUN. Guest GPRs OTHER THAN RAX (which is
;  auto-saved into VMCB.state_save.rax) are LEFT IN THE CPU registers on exit -- the host
;  must save them itself. That is what asm_svm_run does.
; ========================================================================================

; ---------------------------------------------------------------------------------------
;  asm_svm_run(u64 vmcb_pa, GUEST_REGISTERS *regs) -> SVM_RESULT
;    RCX = vmcb_pa, RDX = regs
;    Load guest GPRs from *regs, run one VMRUN, save guest GPRs back to *regs, return
;    SVM_SUCCEED (0) in EAX. Loop is on the C side (svm_launch).
; ---------------------------------------------------------------------------------------
asm_svm_run PROC
    ; Save nonvolatile host GPRs.
    push    rbx
    push    rbp
    push    rsi
    push    rdi
    push    r12
    push    r13
    push    r14
    push    r15

    ; Save the regs pointer on the host stack; we will need it after VMRUN. The push order
    ; matters -- see the pop-order comments after VMRUN.
    push    rdx                                  ; [rsp] = regs

    mov     rax, rcx                             ; RAX = vmcb_pa (VMRUN input)
    ; RDX still holds the regs pointer for one more load.
    mov     rbx, qword ptr [rdx + GR_RBX]
    mov     rcx, qword ptr [rdx + GR_RCX]
    mov     rbp, qword ptr [rdx + GR_RBP]
    mov     rsi, qword ptr [rdx + GR_RSI]
    mov     rdi, qword ptr [rdx + GR_RDI]
    mov     r8,  qword ptr [rdx + GR_R8]
    mov     r9,  qword ptr [rdx + GR_R9]
    mov     r10, qword ptr [rdx + GR_R10]
    mov     r11, qword ptr [rdx + GR_R11]
    mov     r12, qword ptr [rdx + GR_R12]
    mov     r13, qword ptr [rdx + GR_R13]
    mov     r14, qword ptr [rdx + GR_R14]
    mov     r15, qword ptr [rdx + GR_R15]
    mov     rdx, qword ptr [rdx + GR_RDX]        ; last use of the regs ptr in RDX

    clgi                                         ; APM: block virtual & physical interrupts
    DB 0Fh, 01h, 0D8h                            ; vmrun rax (SVM, APM §15.6)
    stgi                                         ; re-enable interrupts

    ; RSP has been restored to the host RSP (from HSAVE), so [rsp] is once again the
    ; pushed regs pointer. Recover it into a register that can be reused. We stash the
    ; guest RAX (currently in CPU RAX -- which VMRUN also auto-saved into VMCB.rax) via
    ; a push, then load RAX = regs pointer.
    push    rax                                  ; guest RAX at [rsp]; regs ptr at [rsp+8]
    mov     rax, qword ptr [rsp + 8]             ; RAX = regs ptr

    mov     qword ptr [rax + GR_RBX], rbx
    mov     qword ptr [rax + GR_RCX], rcx
    mov     qword ptr [rax + GR_RDX], rdx
    mov     qword ptr [rax + GR_RBP], rbp
    mov     qword ptr [rax + GR_RSI], rsi
    mov     qword ptr [rax + GR_RDI], rdi
    mov     qword ptr [rax + GR_R8],  r8
    mov     qword ptr [rax + GR_R9],  r9
    mov     qword ptr [rax + GR_R10], r10
    mov     qword ptr [rax + GR_R11], r11
    mov     qword ptr [rax + GR_R12], r12
    mov     qword ptr [rax + GR_R13], r13
    mov     qword ptr [rax + GR_R14], r14
    mov     qword ptr [rax + GR_R15], r15
    pop     rcx                                  ; RCX = guest RAX
    mov     qword ptr [rax + GR_RAX], rcx
    pop     rcx                                  ; discard the pushed regs pointer

    ; Restore nonvolatile host GPRs.
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbp
    pop     rbx

    xor     eax, eax                             ; SVM_SUCCEED == 0
    ret
asm_svm_run ENDP

; ---------------------------------------------------------------------------------------
;  asm_vmsave(u64 vmcb_pa)  -- copy specific host MSRs / segment bases into a VMCB region.
;  asm_vmload(u64 vmcb_pa)  -- reverse.
;  Both take a physical address in RAX. Windows ABI: arg in RCX. See APM §15.30.3.
; ---------------------------------------------------------------------------------------
asm_vmsave PROC
    mov     rax, rcx
    DB 0Fh, 01h, 0DBh                            ; vmsave rax (SVM)
    ret
asm_vmsave ENDP

asm_vmload PROC
    mov     rax, rcx
    DB 0Fh, 01h, 0DAh                            ; vmload rax (SVM)
    ret
asm_vmload ENDP

; ---------------------------------------------------------------------------------------
;  asm_clgi()  /  asm_stgi()  -- Global-Interrupt-Flag gate (APM §15.17).
;  CLGI closes the GIF (blocks virtual and physical interrupts); STGI reopens it.
;  Only meaningful when SVM is enabled. No arguments, no return value.
; ---------------------------------------------------------------------------------------
asm_clgi PROC
    clgi
    ret
asm_clgi ENDP

asm_stgi PROC
    stgi
    ret
asm_stgi ENDP

; ---------------------------------------------------------------------------------------
;  asm_invlpga(u64 va, u32 asid)  -- invalidate one TLB entry for a given ASID.
;    APM §15.16: INVLPGA takes the virtual address in RAX and the ASID in ECX.
;    Windows ABI: args in RCX (va) and RDX (asid).
; ---------------------------------------------------------------------------------------
asm_invlpga PROC
    mov     rax, rcx
    mov     ecx, edx
    DB 0Fh, 01h, 0DFh                            ; invlpga rax, ecx (SVM)
    ret
asm_invlpga ENDP

; ---------------------------------------------------------------------------------------
;  asm_svm_vmexit_entry
;    Declared in hv.h for symmetry with asm_vmexit_entry (the VMX trampoline pointed at
;    by VMCS_HOST_RIP). AMD's VM-exit is a subroutine return, not a jump to a host RIP,
;    so this symbol is NEVER used at runtime. Emit an INT 3 stub so a stray call/jump to
;    it bugchecks immediately rather than silently corrupting.
; ---------------------------------------------------------------------------------------
asm_svm_vmexit_entry PROC
    int     3
    ret
asm_svm_vmexit_entry ENDP

END
