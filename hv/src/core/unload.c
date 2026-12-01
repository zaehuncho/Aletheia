/*
 * core/unload.c -- per-processor unload through the channel, the liveness probe, and the
 * checked channel call (design/03-architecture.md 9.2, 9.5; design/06-interface-and-safety.md 3.2).
 *
 * Owner: C (core). Class: PASSIVE. Includes no WDK header (see session.c).
 *
 * HV-P1b SKELETON: final signatures; every function returns HV_ERR_NOT_IMPLEMENTED and
 * issues no CPUID (asm_hv_call is declared only until HV-P11). HV-P12 writes the bodies.
 */
#define HV_FILE_ID 15
#include "hv/core.h"

HV_STATUS hv_cpu_unload(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_cpu_ping(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_call(u32 service, u32 cpu, u64 arg, u32 *aux)
{
    HV_UNUSED(service);
    HV_UNUSED(cpu);
    HV_UNUSED(arg);
    *aux = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}
