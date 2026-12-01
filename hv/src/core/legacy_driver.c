/*
 * legacy_driver.c -- the pre-rebuild per-processor bring-up and teardown, kept for reference
 * and so that the legacy backend sources still link.
 *
 * Owner: C (core). Class: PASSIVE. legacy=1.
 *
 * HV-P1b split the old src/driver.c in two. The device, the security descriptor, the IRP
 * dispatch and DriverEntry stayed in src/driver.c and src/ioctl.c (rewritten as the shell of
 * the new control plane). Everything else is here, byte for byte, in the old order:
 *     the legacy state object (g_hv, renamed g_hv_legacy by legacy/hv_legacy.h),
 *     HvFreeVcpu / HvAllocVcpu,
 *     hv_virtualize_current_processor (Intel) and its AMD peer,
 *     hv_devirtualize_current_processor, hv_for_each_cpu,
 *     hv_virtualize_all_processors, hv_devirtualize_all_processors,
 *     hv_current_vcpu, hv_alloc_state, hv_free_state.
 * hv_detect_vendor moved to src/core/probe.c. The capability check at the end of the old
 * DriverEntry is hv_legacy_probe at the bottom of this file.
 *
 * NOTHING HERE IS REACHABLE except hv_legacy_probe: no IOCTL calls
 * hv_virtualize_all_processors any more, so this driver cannot virtualize a processor
 * (design/08-build-plan.md HV-P1 step 5). The code stays compiled so that HV-P11 and HV-P12
 * move what the audits found correct out of it instead of writing from nothing; the routing
 * is design/03-architecture.md 3.3. The original header comment follows.
 */

/*
 * driver.c -- WDM kernel-mode entry points and per-logical-processor virtualize/devirtualize
 * orchestration for the Aletheia clean-room VT-x/EPT VMI hypervisor.
 *
 * CLEAN-ROOM PROVENANCE: Written against the public Intel SDM Vol 3C (VMX operation, VMXON/
 * VMXOFF sequencing, VMCS lifecycle) and the public WDK documentation for kernel-mode drivers.
 * The per-CPU bring-up "hyperjack an already-running host" pattern is the same one described by
 * the public open-source VMMs (SimpleVisor, hvpp, Bareflank). No proprietary or anti-cheat
 * source was consulted.
 *
 * RESPONSIBILITY (this translation unit only):
 *   - DriverEntry: control device + symbolic link + IRP dispatch table.
 *   - IOCTLs: START / STOP virtualization, QUERY status, READ guest memory, DRAIN event log.
 *   - Per-logical-processor bring-up: run vmxon + VMCS setup + vmlaunch on EVERY CPU, with
 *     page-aligned, contiguous, non-paged allocations, at a correct IRQL.
 *   - Clean teardown: VMXOFF on all CPUs on unload.
 *
 * It CALLS -- never reimplements -- the vmx.c / vmcs.c / ept.c / vmi.c contracts declared in
 * hv.h. Everything VMX-architectural (control-bit adjustment, VMCS field population, EPT table
 * construction, the exit dispatcher) lives in those units.
 *
 * BUILD, SIGN, LOAD, AND TEST ONLY INSIDE A SNAPSHOTTED VM. It targets Windows x64 kernel mode
 * on virtualization-capable hardware. Every unverified decision is marked "// TODO(hv):".
 */


#include "legacy/hv_legacy.h"

/* ====================================================================================== */
/*  Global hypervisor state (declared extern in hv.h; defined here -- driver.c owns it).    */
/* ====================================================================================== */
HV_STATE g_hv;

/* ====================================================================================== */
/*  Per-VCPU resource lifecycle.                                                            */
/*                                                                                          */
/*  Ownership split (documented so the vmcs.c/ept.c agents don't double-allocate):          */
/*    - driver.c allocates: the VCPU struct and the launch-context blob (pool).              */
/*    - vmcs_alloc() (vmcs.c) allocates: the VMXON region and the VMCS (revision-stamped),   */
/*      the MSR bitmap, and the host stack (it also programs vcpu->host_rsp). vmcs_free()    */
/*      releases all four.                                                                   */
/*    - ept_build_identity() (ept.c) allocates: the EPT paging structures.                   */
/*  driver.c used to allocate a second MSR bitmap and host stack here; vmcs_alloc() then     */
/*  overwrote both pointers (leaking them) and vmcs_free() released the host stack with the  */
/*  pool allocator although this file had obtained it from the contiguous allocator. The     */
/*  duplicates were removed; the pointers that are actually used were always vmcs_alloc()'s. */
/* ====================================================================================== */
_IRQL_requires_max_(APC_LEVEL)
static void HvFreeVcpu(_In_opt_ _Frees_ptr_opt_ VCPU *vcpu)
{
    if (vcpu == NULL)
        return;

    /* VMXON/VMCS pages, the MSR bitmap and the host stack are owned by vmcs.c. */
    vmcs_free(vcpu);
    /* EPT tables are owned by ept.c. */
    ept_destroy(vcpu);

    if (vcpu->launch_context != NULL) {
        ExFreePoolWithTag(vcpu->launch_context, HV_POOL_TAG);
        vcpu->launch_context = NULL;
    }
    ExFreePoolWithTag(vcpu, HV_POOL_TAG);
}

/* Allocate the driver-owned per-VCPU memory and the VMX-architectural regions (via vmcs_alloc)
 * and the identity EPT (via ept_build_identity). All allocation happens here at PASSIVE_LEVEL,
 * BEFORE the IRQL is raised for the VMX-critical launch window (which must not allocate).
 * On success the VCPU and everything hanging off it is handed to the caller through *out_vcpu
 * and is released later with HvFreeVcpu(); on failure nothing is left allocated. */
_IRQL_requires_max_(APC_LEVEL)
_Must_inspect_result_
_Success_(return == HV_OK)
static HV_STATUS HvAllocVcpu(u32 index, _Outptr_result_nullonfailure_ VCPU **out_vcpu)
{
    VCPU *vcpu;
    HV_STATUS status;

    *out_vcpu = NULL;

    /* TODO(hv): use MmAllocateContiguousNodeMemory / KeGetCurrentNodeNumber to place the VCPU
     * on the executing processor's NUMA node (hv.h documents vcpus[] as node-local). We are
     * already affinitized to the target CPU, so the default pool policy is node-local enough
     * for a first bring-up. */
    vcpu = (VCPU *)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(VCPU), HV_POOL_TAG);
    if (vcpu == NULL)
        return HV_ERR_ALLOC;
    RtlZeroMemory(vcpu, sizeof(*vcpu));

    vcpu->index = index;
    vcpu->hv = &g_hv;

    /* Launch-context blob for the capture-context bring-up (one page, non-paged, asm-written).
     * PREfast C28197 ("possibly leaking vcpu->launch_context") is a false positive scoped to
     * this one allocation: the blob is owned by the VCPU and released by HvFreeVcpu() on both
     * the failure path below and at teardown; the analyzer does not follow that helper into
     * the sub-allocation. */
#pragma warning(suppress: 28197)
    vcpu->launch_context = ExAllocatePool2(POOL_FLAG_NON_PAGED, PAGE_SIZE_4K, HV_POOL_TAG);
    if (vcpu->launch_context == NULL) {
        status = HV_ERR_ALLOC;
        goto fail;
    }
    RtlZeroMemory(vcpu->launch_context, PAGE_SIZE_4K);

    /* VMXON region + VMCS (revision-stamped), MSR bitmap, host stack + host_rsp -- owned by
     * vmcs.c. */
    status = vmcs_alloc(vcpu);
    if (status != HV_OK)
        goto fail;

    /* Identity EPT (1:1 GPA==HPA, MTRR-correct memory types) -- owned by ept.c. */
    status = ept_build_identity(vcpu);
    if (status != HV_OK)
        goto fail;

    *out_vcpu = vcpu;
    return HV_OK;

fail:
    HvFreeVcpu(vcpu);
    return status;
}

/* ====================================================================================== */
/*  Per-logical-processor bring-up (runs on the target CPU under thread affinity).          */
/*                                                                                          */
/*  Sequence (SDM Vol 3C 25.5 / 31.6 VMX bring-up):                                          */
/*    PASSIVE_LEVEL:  allocate VCPU + MSR bitmap + host stack + launch ctx + VMXON/VMCS + EPT */
/*    DISPATCH_LEVEL: VMXON, VMCLEAR+VMPTRLD, host/control VMCS state, capture, VMLAUNCH      */
/*  The IRQL is raised only across the VMX-critical window so the logical processor cannot be */
/*  preempted (and thread-migrated) between VMXON and a live VMCS. Allocation must precede    */
/*  the raise because contiguous/pool allocation is illegal above APC_LEVEL.                  */
/* ====================================================================================== */
_IRQL_requires_max_(APC_LEVEL)
static HV_STATUS hv_virtualize_current_processor_amd(void *context);

_IRQL_requires_max_(APC_LEVEL)
HV_STATUS hv_virtualize_current_processor(void *context)
{
    VCPU *vcpu;
    HV_STATUS status;
    ULONG index;
    KIRQL old_irql;
    VMX_RESULT vmx_res;
    int captured;

    /* Vendor dispatch: AMD path is delegated to the SVM peer of this function. Intel path
     * falls through to the existing VMX bring-up below. HV_VENDOR_UNKNOWN can only happen if
     * DriverEntry never populated g_hv.vendor; treat as unsupported. */
    if (g_hv.vendor == HV_VENDOR_AMD)
        return hv_virtualize_current_processor_amd(context);
    if (g_hv.vendor != HV_VENDOR_INTEL)
        return HV_ERR_UNSUPPORTED_VENDOR;

    UNREFERENCED_PARAMETER(context);
    /* TODO(hv): 'context' is reserved for a KeIpiGenericCall broadcast variant that would carry
     * a shared result/barrier structure. The current design uses serial thread-affinity
     * iteration (hv_for_each_cpu), so each call reports its own HV_STATUS by return value. */

    index = KeGetCurrentProcessorNumberEx(NULL);   /* System-wide logical processor index. */
    if (index >= HV_MAX_VCPU)
        return HV_ERR_INVALID_ARG;

    if (g_hv.vcpus[index] != NULL)
        return HV_OK;                              /* Already virtualized this CPU. */

    /* ---- PASSIVE_LEVEL: allocate everything the launch window will touch. ---- */
    status = HvAllocVcpu(index, &vcpu);
    if (status != HV_OK)
        return status;
    vcpu->launched = 0;
    vcpu->in_vmx_root = 0;
    g_hv.vcpus[index] = vcpu;

    /* ---- DISPATCH_LEVEL: the VMX-critical window (no allocation past this point). ---- */
    KeRaiseIrql(DISPATCH_LEVEL, &old_irql);

    /* Enter VMX operation: set CR4.VMXE, satisfy CR0/CR4 FIXED0/FIXED1, VMXON. */
    status = vmx_enable_on_cpu(vcpu);
    if (status != HV_OK)
        goto fail_locked;
    vcpu->in_vmx_root = 1;

    /* Make this VCPU's VMCS current: VMCLEAR (launch state = clear) then VMPTRLD. */
    status = vmcs_clear_and_load(vcpu);
    if (status != HV_OK)
        goto fail_vmxon;

    /* Host-state area (where every VM-exit lands) and the execution controls (pin/proc/proc2/
     * entry/exit + EPTP + MSR bitmap). These are pure VMWRITEs -- legal at DISPATCH_LEVEL. */
    status = vmcs_setup_host(vcpu);
    if (status != HV_OK)
        goto fail_vmxon;
    status = vmcs_setup_controls(vcpu);
    if (status != HV_OK)
        goto fail_vmxon;

    /* Capture the host continuation. On the setup pass this returns 0 and we proceed to launch;
     * once the guest is live it "returns" a second time with a nonzero value, at the same RSP,
     * and we take the resumed-guest branch below. (SimpleVisor-style hyperjack.) */
    captured = asm_capture_context(vcpu->launch_context);
    if (captured != 0) {
        /* We are now executing as the guest, immediately after VMLAUNCH. Virtualization live. */
        vcpu->launched = 1;
        InterlockedIncrement(&g_hv.vcpus_virtualized);
        KeLowerIrql(old_irql);
        return HV_OK;
    }

    /* Guest-state area: segments/CRs/descriptors from the current host context, and GUEST_RIP/
     * RSP/RFLAGS from vcpu->launch_context so the guest resumes right after asm_capture_context. */
    status = vmcs_setup_guest(vcpu);
    if (status != HV_OK)
        goto fail_vmxon;

    /* Launch. On success control never returns here -- it re-emerges from asm_capture_context
     * (the branch above). Reaching the next line means VM-entry failed. */
    vmx_res = asm_vmlaunch();
    (void)vmx_res;
    {
        u64 vm_error = vmcs_read(VMCS_RO_VM_INSTRUCTION_ERROR);
        /* TODO(hv): surface vm_error (SDM Table 31-1) to the event log / debugger. Common
         * culprits: 7 = invalid control field, 8 = invalid host-state field. */
        (void)vm_error;
    }
    status = HV_ERR_VMLAUNCH;

fail_vmxon:
    /* We are still in VMX root (VMLAUNCH failed or a setup VMWRITE failed). Leave VMX and drop
     * CR4.VMXE so the CPU is returned to its pre-driver state. */
    (void)asm_vmxoff();
    __writecr4(__readcr4() & ~CR4_VMXE);
    vcpu->in_vmx_root = 0;

fail_locked:
    KeLowerIrql(old_irql);
    /* Roll this CPU's allocation back; it never reached VM non-root. */
    g_hv.vcpus[index] = NULL;
    HvFreeVcpu(vcpu);
    return status;
}

/* Devirtualize the executing CPU. A CPU that reached VM non-root can only VMXOFF from VMX root,
 * which it reaches via a VM-exit -- so we ask the exit handler to unload us with a VMCALL. A CPU
 * that is only in VMX root (a failed launch we did not already unwind) VMXOFFs directly. */
_IRQL_requires_max_(APC_LEVEL)
HV_STATUS hv_devirtualize_current_processor(void *context)
{
    VCPU *vcpu;
    ULONG index;

    UNREFERENCED_PARAMETER(context);

    index = KeGetCurrentProcessorNumberEx(NULL);
    if (index >= HV_MAX_VCPU)
        return HV_ERR_INVALID_ARG;

    vcpu = g_hv.vcpus[index];
    if (vcpu == NULL)
        return HV_OK;                              /* Nothing virtualized on this CPU. */

    if (vcpu->launched) {
        /* Ask the hypervisor to tear this CPU down. vmexit_handle_vmcall() must, for
         * HV_VMCALL_UNLOAD: read GUEST_RIP/RSP/RFLAGS, execute VMXOFF, clear CR4.VMXE, and
         * resume the interrupted thread un-virtualized. asm_vmcall returns here afterward with
         * the CPU no longer in VMX operation. */
        (void)asm_vmcall(HV_VMCALL_MAGIC, HV_VMCALL_UNLOAD, 0, 0);
        /* TODO(hv): define a return protocol from the unload handler (e.g. RAX = HV_OK) and
         * check it here; a wedged guest that never exits would hang this call. */
        vcpu->launched = 0;
        vcpu->in_vmx_root = 0;
        InterlockedDecrement(&g_hv.vcpus_virtualized);
    } else if (vcpu->in_vmx_root) {
        (void)asm_vmxoff();
        vcpu->in_vmx_root = 0;
    }

    /* Defensive: ensure VMX is disabled in CR4 regardless of which path ran. */
    __writecr4(__readcr4() & ~CR4_VMXE);
    return HV_OK;
}

/* ====================================================================================== */
/*  Broadcast helper: run a per-CPU worker on every active logical processor, serialized by  */
/*  thread affinity so allocation and VMX bring-up happen on (and pin to) the target CPU.     */
/*  Uses group affinity so it is correct on >64-logical-processor (multi-group) systems.      */
/*  MUST be called at PASSIVE_LEVEL.                                                          */
/* ====================================================================================== */
_IRQL_requires_(PASSIVE_LEVEL)
static HV_STATUS hv_for_each_cpu(HV_STATUS (*worker)(void *), void *ctx)
{
    ULONG count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
    HV_STATUS overall = HV_OK;
    ULONG i;

    for (i = 0; i < count; i++) {
        PROCESSOR_NUMBER proc_num;
        GROUP_AFFINITY target, previous;
        NTSTATUS nt;
        HV_STATUS s;

        nt = KeGetProcessorNumberFromIndex(i, &proc_num);
        if (!NT_SUCCESS(nt))
            continue;

        RtlZeroMemory(&target, sizeof(target));
        target.Group = proc_num.Group;
        target.Mask = (KAFFINITY)1 << proc_num.Number;

        /* Pin this thread to logical processor i. On return we are guaranteed to be running on
         * it, and cannot migrate until we revert. */
        KeSetSystemGroupAffinityThread(&target, &previous);
        s = worker(ctx);
        KeRevertToUserGroupAffinityThread(&previous);

        if (s != HV_OK && overall == HV_OK)
            overall = s;   /* Remember the first failure; keep going to unwind cleanly. */
    }
    return overall;
}

/* ====================================================================================== */
/*  Whole-machine virtualize / devirtualize.                                                */
/* ====================================================================================== */
_IRQL_requires_(PASSIVE_LEVEL)
HV_STATUS hv_virtualize_all_processors(void)
{
    HV_STATUS status;

    if (!g_hv.vt_supported)
        return HV_ERR_NO_VT;
    if (!g_hv.ept_supported)
        return HV_ERR_NO_EPT;

    status = hv_alloc_state();
    if (status != HV_OK)
        return status;

    g_hv.vcpu_count = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);

    status = hv_for_each_cpu(hv_virtualize_current_processor, NULL);
    if (status != HV_OK) {
        /* Partial failure: unwind every CPU that did come up, so we never leave the machine
         * half-virtualized. */
        (void)hv_for_each_cpu(hv_devirtualize_current_processor, NULL);
        return status;
    }
    return HV_OK;
}

_IRQL_requires_(PASSIVE_LEVEL)
HV_STATUS hv_devirtualize_all_processors(void)
{
    ULONG i;
    HV_STATUS status;

    status = hv_for_each_cpu(hv_devirtualize_current_processor, NULL);

    /* Free per-CPU resources after every CPU has left VMX operation. Freeing is CPU-agnostic,
     * so it need not run under affinity. */
    for (i = 0; i < HV_MAX_VCPU; i++) {
        if (g_hv.vcpus[i] != NULL) {
            HvFreeVcpu(g_hv.vcpus[i]);
            g_hv.vcpus[i] = NULL;
        }
    }
    g_hv.vcpu_count = 0;
    return status;
}

/* ====================================================================================== */
/*  Current-CPU VCPU accessor.                                                              */
/* ====================================================================================== */
VCPU *hv_current_vcpu(void)
{
    ULONG index = KeGetCurrentProcessorNumberEx(NULL);
    if (index >= HV_MAX_VCPU)
        return NULL;
    return g_hv.vcpus[index];
}

/* ====================================================================================== */
/*  AMD per-CPU bring-up (SVM peer of the Intel body above).                                */
/*                                                                                          */
/*  Same shape as the VMX path: allocate at PASSIVE, raise to DISPATCH, enable SVM, build   */
/*  the VMCB + NPT, populate guest state from the current host context, and issue VMRUN in  */
/*  a loop via svm_launch.  On success the guest is "us" running natively under nested      */
/*  paging; the function returns HV_OK from the resumed-guest branch.                        */
/*                                                                                          */
/*  NOTE: this is the driver-side dispatch entry.  The heavy lifting lives in svm.c /        */
/*  vmcb.c / npt.c; every prototype is declared in hv.h and every constant is APM-cited      */
/*  in svm_defs.h / npt_defs.h.                                                              */
/* ====================================================================================== */
_IRQL_requires_max_(APC_LEVEL)
static HV_STATUS hv_virtualize_current_processor_amd(void *context)
{
    VCPU *vcpu;
    HV_STATUS status;
    ULONG index;
    KIRQL old_irql;
    int captured;

    UNREFERENCED_PARAMETER(context);

    index = KeGetCurrentProcessorNumberEx(NULL);
    if (index >= HV_MAX_VCPU)
        return HV_ERR_INVALID_ARG;

    if (g_hv.vcpus[index] != NULL)
        return HV_OK;

    /* ---- PASSIVE_LEVEL: allocate everything the launch window will touch. ---- */
    status = HvAllocVcpu(index, &vcpu);
    if (status != HV_OK)
        return status;
    vcpu->launched = 0;
    vcpu->svm_launched = 0;
    g_hv.vcpus[index] = vcpu;

    /* VMCB + HSAVE + IOPM + MSRPM (contiguous nonpaged, 4KB-aligned). */
    status = vmcb_alloc(vcpu);
    if (status != HV_OK)
        goto fail_alloc;

    /* Identity NPT: one PDPT of 512 1-GiB pages covering [0, 512 GiB). */
    status = npt_build_identity(vcpu);
    if (status != HV_OK)
        goto fail_alloc;

    /* ---- DISPATCH_LEVEL: SVM-critical window; no allocations from here down. ---- */
    KeRaiseIrql(DISPATCH_LEVEL, &old_irql);

    /* Set EFER.SVME and program MSR_VM_HSAVE_PA on this CPU. */
    status = svm_enable_on_cpu(vcpu);
    if (status != HV_OK)
        goto fail_locked;

    /* Full VMCB state population: guest state save area, intercepts, permission bitmaps. */
    status = vmcb_setup_intercepts(vcpu);
    if (status != HV_OK)
        goto fail_svm;
    status = vmcb_setup_msrpm(vcpu);
    if (status != HV_OK)
        goto fail_svm;
    status = vmcb_setup_iopm(vcpu);
    if (status != HV_OK)
        goto fail_svm;

    /* Capture the host continuation. SimpleVisor-style: on the setup pass returns 0; when the
     * guest goes live it "returns" a second time with nonzero, at the same RSP, and we take
     * the resumed-guest branch below. */
    captured = asm_capture_context(vcpu->launch_context);
    if (captured != 0) {
        /* Now executing as the guest, immediately after the launch. */
        vcpu->launched = 1;
        InterlockedIncrement(&g_hv.vcpus_virtualized);
        KeLowerIrql(old_irql);
        return HV_OK;
    }

    /* Guest-state area comes from the current host context + the launch snapshot. */
    status = vmcb_setup_guest(vcpu);
    if (status != HV_OK)
        goto fail_svm;

    /* Enter the VMRUN loop. On success control never returns here -- it re-emerges from
     * asm_capture_context (above). Reaching the next line means VMRUN entry was rejected. */
    status = svm_launch(vcpu);
    if (status == HV_OK)
        status = HV_ERR_VMRUN;   /* svm_launch returning here without a resumed-guest branch. */

fail_svm:
    (void)svm_disable_on_cpu(vcpu);

fail_locked:
    KeLowerIrql(old_irql);

fail_alloc:
    npt_destroy(vcpu);
    vmcb_free(vcpu);
    g_hv.vcpus[index] = NULL;
    HvFreeVcpu(vcpu);
    return status;
}

/* ====================================================================================== */
/*  Global-state allocation (event ring). g_hv itself is a static global; only the shared    */
/*  observation ring needs a heap allocation. Idempotent so START can be issued repeatedly.   */
/* ====================================================================================== */
_IRQL_requires_max_(APC_LEVEL)
HV_STATUS hv_alloc_state(void)
{
    if (g_hv.event_log != NULL)
        return HV_OK;

    g_hv.event_log = (HV_EVENT_LOG *)ExAllocatePool2(POOL_FLAG_NON_PAGED,
                                                     sizeof(HV_EVENT_LOG), HV_POOL_TAG);
    if (g_hv.event_log == NULL)
        return HV_ERR_ALLOC;

    RtlZeroMemory(g_hv.event_log, sizeof(HV_EVENT_LOG));
    return HV_OK;
}

_IRQL_requires_max_(APC_LEVEL)
void hv_free_state(void)
{
    if (g_hv.event_log != NULL) {
        ExFreePoolWithTag(g_hv.event_log, HV_POOL_TAG);
        g_hv.event_log = NULL;
    }
}

/* ====================================================================================== */
/*  The capability check of the old DriverEntry (HV-P1b bridge; legacy/legacy_bridge.h).    */
/*  The body is the old code: same calls, same order, same fields of the legacy state.      */
/* ====================================================================================== */
void hv_legacy_probe(unsigned int vendor, unsigned int *virt_supported, unsigned int *np_supported)
{
    HV_STATUS hs;

    *virt_supported = 0;
    *np_supported = 0;
    g_hv.vendor = (HV_VENDOR)vendor;

    /* Probe support for whichever vendor we're on. Homogeneous package assumed (every logical
     * CPU reports the same capabilities). Non-fatal in either case: we load so QUERY can report
     * "unsupported"; START refuses. */
    if (g_hv.vendor == HV_VENDOR_INTEL) {
        hs = vmx_check_support(&g_hv.caps);
        if (hs == HV_OK) {
            g_hv.vt_supported = 1;
            g_hv.ept_supported =
                (g_hv.caps.ept_vpid_cap & VMX_EPT_CAP_PAGE_WALK_4) ? 1 : 0;
        } else {
            g_hv.vt_supported  = 0;
            g_hv.ept_supported = 0;
            /* TODO(hv): distinguish HV_ERR_NO_VT from HV_ERR_VMX_LOCKED_OFF for the operator. */
        }
    } else if (g_hv.vendor == HV_VENDOR_AMD) {
        hs = svm_check_support(&g_hv.svm_caps);
        if (hs == HV_OK) {
            g_hv.svm_supported = 1;
            g_hv.npt_supported = (u8)g_hv.svm_caps.nested_paging;
        } else {
            g_hv.svm_supported = 0;
            g_hv.npt_supported = 0;
            /* TODO(hv): distinguish HV_ERR_NO_SVM from HV_ERR_SVM_LOCKED_OFF for the operator. */
        }
    }
    /* HV_VENDOR_UNKNOWN: neither probe runs; every support flag stays 0 and any START call
     * will bounce HV_ERR_UNSUPPORTED_VENDOR from hv_virtualize_current_processor. */

    if (g_hv.vendor == HV_VENDOR_INTEL) {
        *virt_supported = g_hv.vt_supported;
        *np_supported = g_hv.ept_supported;
    } else if (g_hv.vendor == HV_VENDOR_AMD) {
        *virt_supported = g_hv.svm_supported;
        *np_supported = g_hv.npt_supported;
    }
}
