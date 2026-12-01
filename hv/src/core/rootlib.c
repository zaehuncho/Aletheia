/*
 * core/rootlib.c -- the memory helpers every object of the driver uses instead of the C
 * library, and the root-safe MSR accessors (design/03-architecture.md 6.5 rule 1, 6.3).
 *
 * Owner: C (core). Class: ROOT. Kernel build only: the user-mode tests supply their own
 * hv_memcpy / hv_memset / hv_memcmp (07 2.2 item 4).
 *
 * The memory helpers are final: REP MOVSB / REP STOSB through compiler intrinsics, so they
 * call nothing and cannot be turned back into a library call by the optimiser.
 *
 * HV-P1b SKELETON for the MSR accessors: the real ones are assembly with a fixup table that
 * the private IDT consults (HV-P11). Until then these C versions do NOT touch the MSR: they
 * report failure, which every caller must already handle as "the access faulted". They are
 * deleted when src/x86/asm_common.asm provides the symbols.
 */
#define HV_FILE_ID 22
#include "hv/core.h"

void __movsb(unsigned char *destination, const unsigned char *source, unsigned __int64 count);
void __stosb(unsigned char *destination, unsigned char value, unsigned __int64 count);
#pragma intrinsic(__movsb, __stosb)

void *hv_memcpy(void *dst, const void *src, u64 n)
{
    __movsb((unsigned char *)dst, (const unsigned char *)src, n);
    return dst;
}

void *hv_memset(void *dst, int value, u64 n)
{
    __stosb((unsigned char *)dst, (unsigned char)value, n);
    return dst;
}

int hv_memcmp(const void *a, const void *b, u64 n)
{
    const u8 *p = (const u8 *)a;
    const u8 *q = (const u8 *)b;
    u64 i;

    /* bound: n, supplied by the caller; every caller in root passes a size bounded by a
     * constant (structure sizes, HV_READ_PHYS_MAX_LEN) */
    for (i = 0; i < n; i++) {
        if (p[i] != q[i]) {
            return (p[i] < q[i]) ? -1 : 1;
        }
    }
    return 0;
}

int hv_rdmsr_safe(u32 index, u64 *value)
{
    HV_UNUSED(index);
    *value = 0;
    return 1;       /* skeleton: reported as a faulting access; the MSR is not read */
}

int hv_wrmsr_safe(u32 index, u64 value)
{
    HV_UNUSED(index);
    HV_UNUSED(value);
    return 1;       /* skeleton: reported as a faulting access; the MSR is not written */
}
