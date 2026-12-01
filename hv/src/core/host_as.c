/*
 * core/host_as.c -- the private host address space and the root reader of guest-physical
 * memory (design/03-architecture.md 6.1; design/06-interface-and-safety.md 3.6).
 *
 * Owner: C (core). Class: PASSIVE (the reader is ROOT).
 *
 * HV-P1b SKELETON: only the root reader is declared in the frozen interface, so only it is
 * here. It honours the one rule a caller may already rely on (any failure zero-fills the
 * destination) and returns HV_ERR_NOT_IMPLEMENTED. HV-P11 writes this file.
 */
#define HV_FILE_ID 20
#include "hv/core.h"

HV_STATUS hv_host_read_phys(HV_VCPU *v, u64 pa, void *dst, u32 len)
{
    HV_UNUSED(v);
    HV_UNUSED(pa);
    if (dst != HV_NULL && len != 0 && len <= HV_READ_PHYS_MAX_LEN) {
        hv_memset(dst, 0, len);
    }
    return HV_ERR_NOT_IMPLEMENTED;
}
