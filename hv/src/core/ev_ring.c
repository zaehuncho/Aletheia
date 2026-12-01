/*
 * core/ev_ring.c -- per-processor event rings: producer in root, drain in the control plane
 * (design/06-interface-and-safety.md 4.2, 4.6).
 *
 * Owner: C (core). Class: ROOT+PURE.
 *
 * HV-P1b SKELETON: final signatures. The producers drop every record without counting; the
 * drain and the ring constructor return HV_ERR_NOT_IMPLEMENTED. HV-P4 writes the bodies.
 */
#define HV_FILE_ID 19
#include "hv/core.h"

void hv_ev_emit(HV_VCPU *v, u32 type, u32 flags, u64 a0, u64 a1, u64 a2)
{
    HV_UNUSED(v);
    HV_UNUSED(type);
    HV_UNUSED(flags);
    HV_UNUSED(a0);
    HV_UNUSED(a1);
    HV_UNUSED(a2);
}

void hv_ev_emit_cont(HV_VCPU *v, u32 type, u32 flags, u64 a0, u64 a1, u64 a2,
                     const u64 *cont, u32 n_cont)
{
    HV_UNUSED(v);
    HV_UNUSED(type);
    HV_UNUSED(flags);
    HV_UNUSED(a0);
    HV_UNUSED(a1);
    HV_UNUSED(a2);
    HV_UNUSED(cont);
    HV_UNUSED(n_cont);
}

HV_STATUS hv_ev_drain(HV_GLOBAL *g, const HV_DRAIN_IN *in, void *out, u32 out_len, u32 *written)
{
    HV_UNUSED(g);
    HV_UNUSED(in);
    HV_UNUSED(out);
    HV_UNUSED(out_len);
    *written = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_ev_ring_create(const HV_PLAT *plat, u32 cpu, u32 ring_records, HV_EV_RING **ring)
{
    HV_UNUSED(plat);
    HV_UNUSED(cpu);
    HV_UNUSED(ring_records);
    *ring = HV_NULL;
    return HV_ERR_NOT_IMPLEMENTED;
}

void hv_ev_ring_destroy(const HV_PLAT *plat, HV_EV_RING *ring)
{
    HV_UNUSED(plat);
    HV_UNUSED(ring);
}
