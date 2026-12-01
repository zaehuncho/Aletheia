/*
 * core/session.c -- session state machine: START, STOP, rollback, QUERY and DIAG snapshots
 * (design/03-architecture.md 5.1, 7.1, 7.5, 9.2; design/06-interface-and-safety.md 2.5).
 *
 * Owner: C (core). Class: PASSIVE. Includes no WDK header: it is also compiled into the
 * user-mode orchestration suite against a fake backend (07 2.3), so every kernel service
 * goes through HV_PLAT.
 *
 * HV-P1b SKELETON. Final signatures, no orchestration:
 *   hv_session_start   checks the session state, then returns HV_ERR_NOT_IMPLEMENTED.
 *   hv_session_stop    the same.
 *   hv_session_diag    HV_ERR_NOT_IMPLEMENTED.
 *   hv_session_query   implemented: it only reads the state hv_core_init left.
 * Nothing in this file touches a processor. HV-P12 writes the bodies.
 */
#define HV_FILE_ID 11
#include "hv/core.h"

/* The one instance (03 5.2). Zero-initialised: session HV_SESSION_UNLOADED, no backend. */
HV_GLOBAL g_hv;

static void report_set(HV_REPORT *r, HV_STATUS s, u32 phase)
{
    hv_memset(r, 0, sizeof(*r));
    r->hv_status = (u32)s;
    r->nt_status = hv_status_to_nt(s);
    r->cpu = HV_REPORT_NO_CPU;
    r->phase = phase;
}

HV_STATUS hv_session_start(const HV_START_CONFIG *cfg, HV_REPORT *report)
{
    HV_STATUS s;

    HV_UNUSED(cfg);
    /* 03 7.1 step 1: START is legal only from PROBED. */
    s = (HV_LOAD32(&g_hv.session) == HV_SESSION_PROBED) ? HV_ERR_NOT_IMPLEMENTED : HV_ERR_WRONG_STATE;
    report_set(report, s, HV_PHASE_STATE_CHECK);
    g_hv.last_report = *report;
    return s;
}

HV_STATUS hv_session_stop(u32 stop_flags, HV_REPORT *report)
{
    HV_STATUS s;
    u32 state = HV_LOAD32(&g_hv.session);

    HV_UNUSED(stop_flags);
    /* 06 2.4: STOP is legal in RUNNING, SUSPENDED, FAULTED (and TEST_HELD). None of them can
     * be reached while START is a stub, so this always answers HV_ERR_WRONG_STATE today. */
    if (state == HV_SESSION_RUNNING || state == HV_SESSION_SUSPENDED ||
        state == HV_SESSION_FAULTED || state == HV_SESSION_TEST_HELD) {
        s = HV_ERR_NOT_IMPLEMENTED;
    } else {
        s = HV_ERR_WRONG_STATE;
    }
    report_set(report, s, HV_PHASE_UNLOAD);
    g_hv.last_report = *report;
    return s;
}

void hv_session_query(HV_QUERY_OUT *out)
{
    hv_memset(out, 0, sizeof(*out));
    out->rsp.abi = HV_ABI_VERSION;
    out->rsp.hv_status = (u32)HV_OK;
    out->abi = HV_ABI_VERSION;
    out->event_abi = HV_EVENT_ABI_VERSION;
    out->session_state = HV_LOAD32(&g_hv.session);
    out->notice_id = HV_NOTICE_ID;
    out->env_class = g_hv.env_class;
    out->flags = 0;
#ifdef HV_TEST_HOOKS
    out->flags |= HVQ_TEST_HOOKS;
#endif
    if (g_hv.flags & HVG_QUIESCED)       { out->flags |= HVQ_QUIESCED; }
    if (g_hv.flags & HVG_ORPHAN)         { out->flags |= HVQ_ORPHAN; }
    if (g_hv.flags & HVG_PROTECT_ACTIVE) { out->flags |= HVQ_PROTECT_ACTIVE; }

    /* Owner part. src/ioctl.c zeroes it again for a reader (06 2.5). */
    out->vendor = g_hv.vendor;
    out->cpu_count = (g_hv.cpu_count != 0) ? g_hv.cpu_count : g_hv.load_cpu_count;
    out->features_available = g_hv.common.features;
    out->features_enabled = g_hv.plan.enabled_features;
    out->parent_kind = g_hv.common.parent_kind;
    out->cpus_running = 0;              /* no processor can be virtualized by this build */
    out->session_id = g_hv.session_id;
    out->tsc_hz = g_hv.tsc_hz;
    out->np_coverage_bytes = g_hv.np.coverage_bytes;
    out->hide_level_effective = 0;
}

HV_STATUS hv_session_diag(u32 kind, u32 cpu_first, u32 count, void *out, u32 out_cap, u32 *written, u32 *stride)
{
    HV_UNUSED(kind);
    HV_UNUSED(cpu_first);
    HV_UNUSED(count);
    HV_UNUSED(out);
    HV_UNUSED(out_cap);
    *written = 0;
    *stride = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}
