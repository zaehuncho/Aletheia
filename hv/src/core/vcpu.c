/*
 * core/vcpu.c -- allocation and release of HV_VCPU and what hangs off it (host stack and
 * descriptors through host_cpu.c, flight recorder, event ring), design/03-architecture.md 5.3.
 *
 * Owner: C (core). Class: PASSIVE. Includes no WDK header (see session.c).
 *
 * HV-P1b SKELETON: final signatures; hv_vcpu_create returns HV_ERR_NOT_IMPLEMENTED and
 * allocates nothing; hv_vcpu_destroy does nothing. HV-P12 writes the bodies.
 */
#define HV_FILE_ID 13
#include "hv/core.h"

HV_STATUS hv_vcpu_create(HV_GLOBAL *g, u32 index, HV_VCPU **out)
{
    HV_UNUSED(g);
    HV_UNUSED(index);
    *out = HV_NULL;
    return HV_ERR_NOT_IMPLEMENTED;
}

void hv_vcpu_destroy(HV_GLOBAL *g, HV_VCPU *v)
{
    HV_UNUSED(g);
    HV_UNUSED(v);
}
