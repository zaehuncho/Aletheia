/*
 * vmexit.c (AMD half) -- SVM #VMEXIT dispatcher and per-reason handlers.
 *
 * HV-P1a (restructuring only, no behaviour change). This is the AMD half of the pre-P1a
 * src/vmexit.c: everything from the "AMD SVM VM-exit dispatcher" banner below to the end of
 * that file, copied verbatim. The Intel half is src/intel/vmexit.c. The two halves no longer
 * share an editable file.
 *
 * Two couplings of the old single file are kept exactly as they were, because P1a must not
 * change behaviour. Both are defects the rebuild removes (design/03-architecture.md 3.3):
 *   - g_vmexit_unload_requested: one process-global teardown latch used by both dispatchers.
 *     It was file-static; it is now defined in src/core/vmexit_shared.c and declared below.
 *   - vmexit_inject_exception(): svm_handle_vmmcall, svm_handle_exception and the nested-SVM
 *     cases still call the Intel VMWRITE-based injector in src/intel/vmexit.c (compile report
 *     item A3). The AMD backend therefore still links against an Intel-owned symbol.
 */

#include "legacy/hv_legacy.h"

/* Teardown latch: see src/core/vmexit_shared.c. hv.h is not edited in P1a, so the declaration
 * is local to the two files that use it. */
extern volatile long g_vmexit_unload_requested;

/* ======================================================================================== */
/*                                                                                          */
/*  AMD SVM VM-exit dispatcher + per-reason handlers                                        */
/*                                                                                          */
/*  Peer of the Intel dispatcher above. Vendor-neutral policy (VMI, unpacker) lives one     */
/*  layer higher: both EPT violations and NPT faults call vmi_on_page_fault(gpa, kind).     */
/*                                                                                          */
/*  Provenance: written from AMD APM Vol 2 -- VMEXIT codes §15.9 Table 15-9; NPF/MSR/IOIO   */
/*  EXITINFO decoders §15.10; NRIP save §15.14.6. No proprietary source consulted.          */
/*                                                                                          */
/* ======================================================================================== */

void svm_decode_exit(VCPU *vcpu, SVM_EXIT_INFO *out)
{
    VMCB_CONTROL_AREA *c;
    if (vcpu == NULL || vcpu->vmcb == NULL || out == NULL) return;
    c = &vcpu->vmcb->control;
    out->exit_code = c->exit_code;
    out->info1     = c->exit_info_1;
    out->info2     = c->exit_info_2;
    out->intinfo   = c->exit_intinfo;
    out->nrip      = c->nrip;
    out->insn_len  = c->guest_insn_len;
    RtlCopyMemory(out->insn_bytes, c->guest_insn_bytes, sizeof(out->insn_bytes));
}

/* NPF exit-info decoders per APM §15.25.5: EXITINFO2 = faulting GPA, EXITINFO1 = flags. */
void svm_decode_npf(const SVM_EXIT_INFO *in, NPF_INFO *out)
{
    if (in == NULL || out == NULL) return;
    RtlZeroMemory(out, sizeof(*out));
    out->gpa      = in->info2;
    out->flags    = (u32)in->info1;
    out->is_write = (u8)((in->info1 & SVM_EXITINFO1_NPF_RW) != 0);
    out->is_exec  = (u8)((in->info1 & SVM_EXITINFO1_NPF_ID) != 0);
}

/*
 * APM §15.14.6: on parts with the NRIPS feature, VMCB.control.nrip is the next sequential
 * guest RIP -- authoritative. Fall back to guest_insn_len (Decode Assist). Last resort left
 * as a TODO(hv); every AMD part built this decade carries NRIPS.
 */
void svm_advance_rip(VCPU *vcpu)
{
    VMCB_STATE_SAVE_AREA *g;
    VMCB_CONTROL_AREA    *c;
    if (vcpu == NULL || vcpu->vmcb == NULL) return;
    g = &vcpu->vmcb->state_save;
    c = &vcpu->vmcb->control;

    if (g_hv.svm_caps.nrips && c->nrip != 0)
        g->rip = c->nrip;
    else if (c->guest_insn_len != 0)
        g->rip += c->guest_insn_len;
    /* else TODO(hv): last-resort length disassembler. */
}

/*
 * CPUID -- forward the guest's request, then mask off CPUID.80000001h:ECX[2] so a guest's
 * capability probe does not report our AMD-V presence back to it.
 */
void svm_handle_cpuid(VCPU *vcpu, GUEST_REGISTERS *regs)
{
    int r[4];
    u32 leaf, sub;
    if (vcpu == NULL || regs == NULL) return;

    leaf = (u32)vcpu->vmcb->state_save.rax;
    sub  = (u32)regs->rcx;
    __cpuidex(r, (int)leaf, (int)sub);

    if (leaf == CPUID_FN_EXT_FEATURES)
        r[2] &= ~CPUID_EXT_FEATURES_ECX_SVM;

    vcpu->vmcb->state_save.rax = (u32)r[0];
    regs->rbx                  = (u32)r[1];
    regs->rcx                  = (u32)r[2];
    regs->rdx                  = (u32)r[3];

    svm_advance_rip(vcpu);
    vmi_log_event(vcpu, HV_EVENT_CPUID, 0, 0, leaf, sub);
}

/*
 * Nested-page fault -- the whole reason the AMD backend exists. Hand the faulting GPA and
 * access kind (0=read, 1=write, 2=exec) to the vendor-neutral vmi_on_page_fault seam. Do NOT
 * advance RIP: retrying re-executes the faulting instruction under the new permission triple.
 */
void svm_handle_npf(VCPU *vcpu, GUEST_REGISTERS *regs)
{
    SVM_EXIT_INFO ei;
    NPF_INFO npf;
    u32 kind;
    int allow_retry;

    UNREFERENCED_PARAMETER(regs);

    svm_decode_exit(vcpu, &ei);
    svm_decode_npf(&ei, &npf);

    kind = npf.is_exec ? 2u : (npf.is_write ? 1u : 0u);
    allow_retry = vmi_on_page_fault(vcpu, npf.gpa, kind);

    if (!allow_retry) {
        /* TODO(hv): pass through as a real guest #PF (populate CR2 + error code from the
         * NPF flags before injecting). For now, log the diagnostic and resume. */
        vmi_log_event(vcpu, HV_EVENT_EPT_READ, npf.gpa, 0, ei.info1, 0);
    }
}

/* MSR read/write. Direction is EXITINFO1 bit 0; MSR index in ECX; value in EDX:EAX. */
static void svm_msr_common(VCPU *vcpu, GUEST_REGISTERS *regs, int write)
{
    u32 msr = (u32)regs->rcx;
    if (write) {
        u64 v = ((u64)(u32)regs->rdx << 32) | (u32)vcpu->vmcb->state_save.rax;
        if (msr == MSR_EFER) {
            v |= EFER_SVME;                   /* Refuse a guest attempt to clear SVME. */
            __writemsr(msr, v);
            vcpu->vmcb->state_save.efer = v;
        } else {
            __writemsr(msr, v);
        }
        vmi_log_event(vcpu, HV_EVENT_MSR_WRITE, 0, 0, msr, v);
    } else {
        u64 v = __readmsr(msr);
        vcpu->vmcb->state_save.rax = (u32)v;
        regs->rdx                  = (u32)(v >> 32);
        vmi_log_event(vcpu, HV_EVENT_MSR_WRITE, 0, 0, msr, v);   /* dir in aux */
    }
    svm_advance_rip(vcpu);
}

void svm_handle_msr_read (VCPU *vcpu, GUEST_REGISTERS *regs) { svm_msr_common(vcpu, regs, 0); }
void svm_handle_msr_write(VCPU *vcpu, GUEST_REGISTERS *regs) { svm_msr_common(vcpu, regs, 1); }

/*
 * VMMCALL -- Aletheia's guest-side hypercall (peer of Intel's VMCALL). ABI: RAX high 32b =
 * HV_VMCALL_MAGIC, low 32b = service; RCX/RDX/R8 = args; RAX = result. Anything else -> #UD.
 */
void svm_handle_vmmcall(VCPU *vcpu, GUEST_REGISTERS *regs)
{
    u64 rax = vcpu->vmcb->state_save.rax;
    u32 service;

    if ((rax >> 32) != (HV_VMCALL_MAGIC >> 32)) {
        vmexit_inject_exception(vcpu, 6 /* #UD */, 0, 0);
        return;
    }
    service = (u32)rax;

    switch (service) {
    case HV_VMCALL_PING:
        vcpu->vmcb->state_save.rax = HV_OK; break;
    case HV_VMCALL_UNLOAD:
        _InterlockedExchange(&g_vmexit_unload_requested, 1);
        vcpu->vmcb->state_save.rax = HV_OK; break;
    case HV_VMCALL_WATCH_GPA:
        vcpu->vmcb->state_save.rax = (u64)npt_watch_page(vcpu, regs->rcx); break;
    case HV_VMCALL_UNWATCH_GPA:
        vcpu->vmcb->state_save.rax = (u64)npt_unwatch_page(vcpu, regs->rcx); break;
    case HV_VMCALL_DRAIN_EVENTS:
        vcpu->vmcb->state_save.rax =
            (u64)vmi_drain_events((HV_EVENT *)regs->rcx, (u32)regs->rdx);
        break;
    default:
        vcpu->vmcb->state_save.rax = (u64)HV_ERR_INVALID_ARG; break;
    }
    vmi_log_event(vcpu, HV_EVENT_VMCALL, 0, 0, service, 0);
    svm_advance_rip(vcpu);
}

/* Intercepted exceptions (only fire when a bit in intercept_exceptions is set). */
void svm_handle_exception(VCPU *vcpu, GUEST_REGISTERS *regs)
{
    SVM_EXIT_INFO ei;
    UNREFERENCED_PARAMETER(regs);
    svm_decode_exit(vcpu, &ei);
    vmi_log_event(vcpu, HV_EVENT_EXCEPTION, 0, 0,
                  (u32)(ei.exit_code - SVM_EXIT_EXCP_BASE), ei.info1);
    vmexit_inject_exception(vcpu, (u8)(ei.exit_code - SVM_EXIT_EXCP_BASE), 0, 0);
}

/*
 * The AMD dispatcher. Called by asm_svm_vmexit_entry after saving GUEST_REGISTERS. Same
 * return contract as hv_vmexit_dispatch: nonzero = VMRUN again, zero = orderly unload.
 */
int hv_svm_vmexit_dispatch(GUEST_REGISTERS *regs)
{
    VCPU *vcpu = hv_current_vcpu();
    u64 code;

    if (vcpu == NULL || vcpu->vmcb == NULL)
        return 0;

    code = vcpu->vmcb->control.exit_code;

    if (code >= SVM_EXIT_EXCP_BASE && code <= (SVM_EXIT_EXCP_BASE + 31)) {
        svm_handle_exception(vcpu, regs);
        goto epilogue;
    }

    switch (code) {
    case SVM_EXIT_CPUID:      svm_handle_cpuid(vcpu, regs);   break;
    case SVM_EXIT_NPF:        svm_handle_npf(vcpu, regs);     break;
    case SVM_EXIT_MSR:
        if (vcpu->vmcb->control.exit_info_1 & SVM_EXITINFO1_MSR_WRITE)
            svm_handle_msr_write(vcpu, regs);
        else
            svm_handle_msr_read (vcpu, regs);
        break;
    case SVM_EXIT_VMMCALL:    svm_handle_vmmcall(vcpu, regs); break;

    /* Nested-SVM lockout -- refuse to let a guest run its own HV under us. */
    case SVM_EXIT_VMRUN:
    case SVM_EXIT_VMLOAD:
    case SVM_EXIT_VMSAVE:
    case SVM_EXIT_STGI:
    case SVM_EXIT_CLGI:
    case SVM_EXIT_SKINIT:
        vmexit_inject_exception(vcpu, 6 /* #UD */, 0, 0);
        break;

    /* EFER write trap -- keep SVME set even if the guest tries to clear it. */
    case SVM_EXIT_EFER_WRITE_TRAP: {
        u64 desired = vcpu->vmcb->state_save.efer | EFER_SVME;
        vcpu->vmcb->state_save.efer = desired;
        __writemsr(MSR_EFER, desired);
        vcpu->vmcb->control.vmcb_clean &= ~VMCB_CLEAN_CRX;
        break;
    }

    default:
        /* Intercepted without a handler, or an unconditional exit we have not wired.
         * Diagnostic-only path -- a fault-class exit here can loop. TODO(hv): expand. */
        vmi_log_event(vcpu, HV_EVENT_NONE, 0, 0, code, 0);
        break;
    }

epilogue:
    if (_InterlockedCompareExchange(&g_vmexit_unload_requested, 0, 0) != 0)
        return 0;
    return 1;
}
