;  ============================================================================================
;  asm_vmx.asm -- Intel VMX half of the pre-P1a src/asm_x64.asm.
;
;  HV-P1a (restructuring only, no behaviour change). asm_x64.asm was split by owner into
;    src/x86/asm_common.asm   (core)   segment/descriptor readers, RFLAGS, context capture and
;                                      restore, the guest-side VMCALL/VMMCALL stubs
;    src/intel/asm_vmx.asm    (Intel)  this file: VMX instruction wrappers, asm_vmlaunch,
;                                      asm_vmresume, asm_vmexit_entry, asm_devirtualize_and_resume
;    src/amd/asm_svm.asm      (AMD)    asm_svm_run, VMSAVE/VMLOAD/CLGI/STGI/INVLPGA,
;                                      asm_svm_vmexit_entry
;  Every routine is copied verbatim. The GR_*/LC_* EQUates moved to src/x86/asm_offsets.inc.
;  The banner below is the original asm_x64.asm banner; where it or a comment further down says
;  asm_x64.asm, read the three files above.
;  ============================================================================================

;  ============================================================================================
;  asm_x64.asm -- MASM x64 privileged-instruction wrappers, the VM-exit trampoline, and the
;  bring-up context capture/restore for the Aletheia clean-room VT-x/EPT VMI hypervisor.
;
;  CLEAN-ROOM PROVENANCE: written from the public Intel(R) SDM Vol 3C (VMX instruction
;  reference: VMXON/VMXOFF/VMCLEAR/VMPTRLD/VMREAD/VMWRITE/VMLAUNCH/VMRESUME/INVEPT/INVVPID;
;  VMfail semantics in 31.2) and Vol 3A (SGDT/SIDT/STR/SLDT/LAR/LSL). No proprietary source
;  consulted. Only what genuinely cannot be emitted by an MSVC intrinsic lives here: the VM-exit
;  entry stub (VMCS_HOST_RIP target), the launch-context capture/restore, the segment/table
;  descriptor reads, and thin VMX-instruction wrappers that surface the three-way VMfail result
;  the C code's VMX_RESULT enum expects.
;
;  Windows x64 ABI: integer args in RCX, RDX, R8, R9; result in RAX/EAX; caller reserves 32 bytes
;  of shadow space; RSP is 16-byte aligned at the point of a CALL (so RSP%16==8 at callee entry);
;  RBX, RBP, RDI, RSI, RSP, R12-R15 are non-volatile. The __stdcall on the C prototypes is
;  ignored in x64 -- every symbol below is undecorated and uses the single x64 convention.
;
;  CANNOT BE ASSEMBLED/LINKED/RUN IN THIS ENVIRONMENT. Every assumption/unfinished spot is
;  marked "; TODO(hv):". A wrong field or a mis-decoded flag hangs the machine; correctness
;  against the SDM is the whole game.
;
;  NOTE on constants: MASM cannot see the C headers, so the struct byte-offsets below are
;  EQUated to mirror GUEST_REGISTERS (hv.h) and HV_LAUNCH_CONTEXT (hv.h). If either C struct
;  changes, these EQUs MUST change in lockstep. The VMX_RESULT return codes mirror the
;  VMX_RESULT enum in hv.h (VMX_SUCCEED=0, VMX_FAIL_VALID=1, VMX_FAIL_INVALID=2).
;  ============================================================================================

OPTION CASEMAP:NONE                     ; preserve case of C symbol names (case-sensitive linkage).

INCLUDE asm_offsets.inc                 ; GR_* / LC_* structure offsets (src/x86).

SHADOW_SPACE    EQU 020h                ; 32-byte register-parameter home area (x64 ABI).

; -------- C functions this module transfers control to (all undecorated on x64). --------------
EXTERN hv_vmexit_dispatch:PROC          ; int  hv_vmexit_dispatch(GUEST_REGISTERS *regs)
EXTERN hv_vmexit_finish_unload:PROC     ; DECLSPEC_NORETURN void hv_vmexit_finish_unload(regs)
EXTERN hv_vmx_failure:PROC              ; DECLSPEC_NORETURN void hv_vmx_failure(u64 rflags)

; =============================================================================================
;  VMX_RESULT_DECODE -- turn the CPU's post-VMX-instruction flags into the VMX_RESULT enum.
;  SDM Vol 3C 31.2: VMsucceed (CF=0,ZF=0) => 0; VMfailInvalid (CF=1) => 2 (no current VMCS);
;  VMfailValid (ZF=1) => 1 (error number in VMCS_RO_VM_INSTRUCTION_ERROR). Emits the RET.
;  IMPORTANT: only flag-preserving instructions (MOV/POP/PUSH) may sit between the VMX
;  instruction and this macro. ADD/SUB/LEA-to-flags must not.
; =============================================================================================
VMX_RESULT_DECODE MACRO
    LOCAL vfail_valid, vfail_invalid, vdone
    jc      vfail_invalid               ; CF=1 -> VMfailInvalid.
    jz      vfail_valid                 ; ZF=1 -> VMfailValid.
    xor     eax, eax                    ; VMX_SUCCEED (0).
    jmp     vdone
vfail_valid:
    mov     eax, 1                      ; VMX_FAIL_VALID.
    jmp     vdone
vfail_invalid:
    mov     eax, 2                      ; VMX_FAIL_INVALID.
vdone:
    ret
ENDM

.code

; =============================================================================================
;  Thin VMX-instruction wrappers. Each returns VMX_RESULT in EAX.
;
;  RATIONALE: MSVC exposes __vmx_on/__vmx_vmclear/__vmx_vmptrld/__vmx_vmread/__vmx_vmwrite/
;  __vmx_vmlaunch/__vmx_vmresume/__vmx_off/__invept/__invvpid. They are, however, shaped for a
;  0/1/2 return and (for vmread) a size_t* out-param; the hv.h prototypes fix an exact __stdcall
;  signature returning VMX_RESULT. Implementing them here makes the ABI match byte-for-byte and
;  keeps the three-way VMfail decode in one audited place, at the cost of a tiny call.
;  TODO(hv): if the C side would rather use the intrinsics directly, delete these and drop the
;  matching prototypes from hv.h -- they are pure convenience, not load-bearing.
; =============================================================================================

; VMX_RESULT asm_vmxon(u64 vmxon_region_pa)  -- RCX = physical address of the 4KB VMXON region.
asm_vmxon PROC
    push    rcx                         ; VMXON takes an m64 operand holding the region PA.
    vmxon   qword ptr [rsp]
    pop     rcx                         ; POP does not disturb the VMX result flags.
    VMX_RESULT_DECODE
asm_vmxon ENDP

; VMX_RESULT asm_vmxoff(void)
asm_vmxoff PROC
    vmxoff
    VMX_RESULT_DECODE
asm_vmxoff ENDP

; VMX_RESULT asm_vmclear(u64 vmcs_pa)  -- RCX = physical address of the VMCS region.
asm_vmclear PROC
    push    rcx
    vmclear qword ptr [rsp]
    pop     rcx
    VMX_RESULT_DECODE
asm_vmclear ENDP

; VMX_RESULT asm_vmptrld(u64 vmcs_pa)  -- RCX = physical address of the VMCS region.
asm_vmptrld PROC
    push    rcx
    vmptrld qword ptr [rsp]
    pop     rcx
    VMX_RESULT_DECODE
asm_vmptrld ENDP

; VMX_RESULT asm_vmread(u64 field, u64 *out_value)  -- RCX = field encoding, RDX = out pointer.
;  SDM: VMREAD r/m64, r64  (destination first = where the value lands; source = the field in a
;  register). We read into RAX, store through RDX (MOV preserves flags), then decode.
asm_vmread PROC
    vmread  rax, rcx                    ; RAX <- VMCS[field=RCX]; sets VMfail flags.
    mov     qword ptr [rdx], rax        ; MOV does not affect flags.
    VMX_RESULT_DECODE
asm_vmread ENDP

; VMX_RESULT asm_vmwrite(u64 field, u64 value)  -- RCX = field encoding, RDX = value.
;  SDM: VMWRITE r64, r/m64  (destination first = the field register; source = the value).
asm_vmwrite PROC
    vmwrite rcx, rdx                    ; VMCS[field=RCX] <- RDX.
    VMX_RESULT_DECODE
asm_vmwrite ENDP

; VMX_RESULT asm_vmlaunch(void)  -- on VMsucceed control enters the guest and never returns here;
;  a return means VMfail, which the decode reports.
asm_vmlaunch PROC
    vmlaunch
    VMX_RESULT_DECODE
asm_vmlaunch ENDP

; VMX_RESULT asm_vmresume(void)  -- same non-returning-on-success contract as VMLAUNCH.
asm_vmresume PROC
    vmresume
    VMX_RESULT_DECODE
asm_vmresume ENDP

; VMX_RESULT asm_invept(u64 type, INVEPT_DESCRIPTOR *desc)  -- RCX = type, RDX = 16-byte desc.
;  SDM: INVEPT r64, m128.  TODO(hv): if the target ml64 predates INVEPT/INVVPID mnemonics,
;  replace with the encoded bytes (66 0F 38 80 /r for INVEPT, ...81 /r for INVVPID).
asm_invept PROC
    invept  rcx, xmmword ptr [rdx]
    VMX_RESULT_DECODE
asm_invept ENDP

; VMX_RESULT asm_invvpid(u64 type, INVVPID_DESCRIPTOR *desc)  -- RCX = type, RDX = 16-byte desc.
;  SDM: INVVPID r64, m128.
asm_invvpid PROC
    invvpid rcx, xmmword ptr [rdx]
    VMX_RESULT_DECODE
asm_invvpid ENDP

; =============================================================================================
;  asm_vmexit_entry -- the VMCS_HOST_RIP target. Never called from C.
;
;  On VM-exit the CPU has loaded RSP = VMCS_HOST_RSP (top of this VCPU's host stack, which the
;  driver MUST program 16-byte aligned) and RIP = here, with RFLAGS reset (IF=0) so we run with
;  interrupts masked in VMX root. Every GPR except RSP still holds the guest value; guest RSP/RIP/
;  RFLAGS live in the VMCS and are read by the dispatcher via VMREAD.
;
;  Sequence: build GUEST_REGISTERS on the host stack (matching hv.h field order), pass &regs to
;  hv_vmexit_dispatch(), then on a nonzero return restore the (possibly edited) GPRs and VMRESUME.
;  A zero return means "guest asked to unload" -> hand &regs to hv_vmexit_finish_unload(), which
;  devirtualizes this CPU and never comes back. A VMRESUME that falls through has failed -> report.
; =============================================================================================
asm_vmexit_entry PROC
    ; ---- Save guest GPRs, highest struct offset first, so RAX lands at the lowest address and
    ; ---- RSP ends up pointing at &regs (== &regs.rax). Field order mirrors GUEST_REGISTERS. ----
    push    r15                                  ; GR_R15  (0x78)
    push    r14                                  ; GR_R14  (0x70)
    push    r13                                  ; GR_R13  (0x68)
    push    r12                                  ; GR_R12  (0x60)
    push    r11                                  ; GR_R11  (0x58)
    push    r10                                  ; GR_R10  (0x50)
    push    r9                                   ; GR_R9   (0x48)
    push    r8                                   ; GR_R8   (0x40)
    push    rdi                                  ; GR_RDI  (0x38)
    push    rsi                                  ; GR_RSI  (0x30)
    push    rbp                                  ; GR_RBP  (0x28)
    push    rax                                  ; GR_RSP_DUMMY (0x20) -- filler; VMCS holds RSP.
    push    rbx                                  ; GR_RBX  (0x18)
    push    rdx                                  ; GR_RDX  (0x10)
    push    rcx                                  ; GR_RCX  (0x08)
    push    rax                                  ; GR_RAX  (0x00)  -> RSP now == &regs.

    mov     rcx, rsp                             ; arg0 = GUEST_REGISTERS *regs.
    sub     rsp, SHADOW_SPACE                    ; ABI home area; RSP stays 16-aligned pre-CALL
                                                 ; (host_rsp 16-aligned + 0x80 pushes + 0x20).
    call    hv_vmexit_dispatch                   ; int result in EAX.
    add     rsp, SHADOW_SPACE                    ; RSP back to &regs.

    test    eax, eax
    jz      vmexit_unload                        ; 0 -> orderly teardown of this VCPU.

    ; ---- Resume path: restore GPRs from the (possibly edited) struct, then VMRESUME. ----
    pop     rax                                  ; GR_RAX
    pop     rcx                                  ; GR_RCX
    pop     rdx                                  ; GR_RDX
    pop     rbx                                  ; GR_RBX
    add     rsp, 8                               ; skip GR_RSP_DUMMY (guest RSP is in the VMCS).
    pop     rbp                                  ; GR_RBP
    pop     rsi                                  ; GR_RSI
    pop     rdi                                  ; GR_RDI
    pop     r8                                   ; GR_R8
    pop     r9                                   ; GR_R9
    pop     r10                                  ; GR_R10
    pop     r11                                  ; GR_R11
    pop     r12                                  ; GR_R12
    pop     r13                                  ; GR_R13
    pop     r14                                  ; GR_R14
    pop     r15                                  ; GR_R15  -> RSP back to VMCS_HOST_RSP.

    vmresume                                     ; on success, control re-enters the guest.
    ; ---- Fall-through only on VMfail: capture RFLAGS and report; hv_vmx_failure never returns. --
    pushfq
    pop     rcx                                  ; arg0 = post-VMRESUME RFLAGS.
    sub     rsp, SHADOW_SPACE
    call    hv_vmx_failure
    int     3                                    ; unreachable guard if the handler ever returns.

vmexit_unload:
    ; RSP == &regs. Pass it to the unload continuation, which reads this CPU's cached guest
    ; RIP/RSP/RFLAGS and tail-calls asm_devirtualize_and_resume(); it does not return.
    mov     rcx, rsp                             ; arg0 = GUEST_REGISTERS *regs (above the shadow).
    sub     rsp, SHADOW_SPACE
    call    hv_vmexit_finish_unload
    int     3                                    ; unreachable guard.
asm_vmexit_entry ENDP

; =============================================================================================
;  asm_devirtualize_and_resume(u64 guest_rip, u64 guest_rsp, u64 guest_rflags,
;                              GUEST_REGISTERS *regs)   [RCX, RDX, R8, R9]
;    Leaves VMX root (VMXOFF) and resumes the guest natively at guest_rip on guest_rsp with the
;    saved GPRs and RFLAGS -- the orderly per-VCPU unload. Never returns.
;
;    guest_rip is planted at guest_rsp-8 so a final RET jumps there and leaves RSP == guest_rsp.
;    guest_rsp-8 is the dead return-address slot of the frame that faulted, so it is safe to use.
;    The landing RSP survives the GPR reload by being stashed into regs->rsp_dummy (offset 0x20),
;    a slot the resume path never consumes.
; =============================================================================================
asm_devirtualize_and_resume PROC
    vmxoff                                       ; exit VMX root operation.
    ; TODO(hv): on VMfail (CF/ZF set) VMXOFF did not leave root; bugcheck instead of proceeding.
    ; CR4.VMXE is cleared separately by vmx_disable_on_cpu().

    push    r8                                   ; restore guest RFLAGS on the current stack...
    popfq                                        ; ...while we still own it (before the switch).

    lea     r10, [rdx - 8]                       ; landing RSP = guest_rsp - 8.
    mov     qword ptr [r10], rcx                 ; plant guest_rip at the landing slot.
    mov     qword ptr [r9 + GR_RSP_DUMMY], r10   ; stash landing RSP where the reload won't touch.

    mov     rax, qword ptr [r9 + GR_RAX]
    mov     rcx, qword ptr [r9 + GR_RCX]
    mov     rdx, qword ptr [r9 + GR_RDX]
    mov     rbx, qword ptr [r9 + GR_RBX]
    mov     rbp, qword ptr [r9 + GR_RBP]
    mov     rsi, qword ptr [r9 + GR_RSI]
    mov     rdi, qword ptr [r9 + GR_RDI]
    mov     r8,  qword ptr [r9 + GR_R8]
    mov     r11, qword ptr [r9 + GR_R11]
    mov     r12, qword ptr [r9 + GR_R12]
    mov     r13, qword ptr [r9 + GR_R13]
    mov     r14, qword ptr [r9 + GR_R14]
    mov     r15, qword ptr [r9 + GR_R15]
    mov     r10, qword ptr [r9 + GR_R10]         ; overwrite the scratch use with the guest r10.
    mov     rsp, qword ptr [r9 + GR_RSP_DUMMY]   ; switch to the landing RSP (planted RIP at top).
    mov     r9,  qword ptr [r9 + GR_R9]          ; last use of R9 as the struct base.
    ret                                          ; pops guest_rip; RSP becomes guest_rsp.
asm_devirtualize_and_resume ENDP

END
