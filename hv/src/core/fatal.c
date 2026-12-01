/*
 * core/fatal.c -- the fatal path (design/03-architecture.md 11.3) and the assertion sink.
 *
 * Owner: C (core). Class: ROOT+PASSIVE (hv_root_fatal runs in root; hv_guest_fatal_thunk is
 * the ordinary kernel code the fatal path resumes the guest in).
 *
 * hv_guest_fatal_thunk is final: one call to KeBugCheckEx with the project code.
 *
 * HV-P1b SKELETON for hv_root_fatal and hv_assert_fail. The real path (record, devirtualize
 * into the prepared context, bugcheck there) needs the host environment and the vendor
 * tails of HV-P11, P13 and P14. In this build no processor can be virtualized, so a caller
 * of hv_root_fatal is always ordinary kernel code on a kernel stack, and bugchecking
 * directly is correct and diagnosable: the record header is filled and the bugcheck carries
 * the final code and parameter layout (03 11.2). HV-P11 replaces both bodies; from then on
 * root code must not reach KeBugCheckEx except through the thunk.
 */
#define HV_FILE_ID 17
#include <ntddk.h>
#include "hv/core.h"

HV_NORETURN void hv_guest_fatal_thunk(u64 code, u64 p1, u64 p2, u64 p3, u64 p4)
{
    /* PREfast C28159 ("consider another function instead of KeBugCheckEx") does not apply:
     * this is the designed end of every unrecoverable hypervisor error. */
#pragma warning(suppress: 28159)
    KeBugCheckEx((ULONG)code, (ULONG_PTR)p1, (ULONG_PTR)p2, (ULONG_PTR)p3, (ULONG_PTR)p4);
}

HV_NORETURN void hv_root_fatal(HV_VCPU *v, u32 reason, u64 p1, u64 p2, u64 p3)
{
    u64 bc1;
    u64 bc4 = 0;
    u32 cpu = 0xFFFFu;
    u32 cpu_state = 0;

    if (v != HV_NULL && v->magic == HV_VCPU_MAGIC) {
        cpu = v->index;
        cpu_state = HV_LOAD32(&v->state);
        v->fatal = 1;
        if (v->crash.magic != HV_CRASH_MAGIC) {     /* never overwrite a record already written */
            v->crash.magic = HV_CRASH_MAGIC;
            v->crash.version = HV_CRASH_VERSION;
            v->crash.reason = reason;
            v->crash.cpu = cpu;
            v->crash.p1 = p1;
            v->crash.p2 = p2;
            v->crash.p3 = p3;
            v->crash.cpu_state = cpu_state;
            v->crash.session = HV_LOAD32(&g_hv.session);
            v->crash.vendor_id = g_hv.vendor;
            v->crash.abi_version = HV_ABI_VERSION;
            v->crash.backend_abi = HV_BACKEND_ABI;
        }
        v->crash.recursion++;
        bc4 = (u64)&v->crash;
    }
    bc1 = HV_FATAL_P1(reason, cpu, cpu_state, g_hv.vendor, HV_LOAD32(&g_hv.session));
    /* Skeleton: P2 and P3 carry the caller's first two parameters (the final path puts the
     * guest RIP and the backend code there, 03 11.2). */
    hv_guest_fatal_thunk(HV_BUGCHECK_CODE, bc1, p1, p2, bc4);
}

HV_NORETURN void hv_assert_fail(u32 file_id, u32 line)
{
    /* No VCPU is known here. HV-P11 finds it from the stack the processor is on (the slot-L
     * geometry of hv/host.h makes that a subtraction) and takes the full fatal path. */
    hv_root_fatal(HV_NULL, HV_FATAL_ASSERT, ((u64)file_id << 32) | line, 0, 0);
}
