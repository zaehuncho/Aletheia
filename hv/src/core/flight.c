/*
 * core/flight.c -- flight recorder (design/03-architecture.md 11.4).
 *
 * Owner: C (core). Class: ROOT+PURE.
 *
 * HV-P1b SKELETON: hv_flight has its final signature and records nothing. HV-P4 writes it.
 */
#define HV_FILE_ID 18
#include "hv/core.h"

void hv_flight(HV_VCPU *v, u32 cls, u32 act, u64 rip, u64 qual)
{
    HV_UNUSED(v);
    HV_UNUSED(cls);
    HV_UNUSED(act);
    HV_UNUSED(rip);
    HV_UNUSED(qual);
}
