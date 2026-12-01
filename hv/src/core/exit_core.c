/*
 * core/exit_core.c -- hv_core_exit, the single entry from a backend into core for an exit,
 * and the small root services both backends use (design/03-architecture.md 4.5, 5.6).
 *
 * Owner: C (core). Class: HOSTABLE (ROOT code that also compiles in user mode against the
 * fake backend, 07 section 10 Q3). No kernel API, no allocation.
 *
 * HV-P1b SKELETON.
 *   hv_core_exit       no dispatch yet: reaching it is HV_FATAL_NOT_IMPLEMENTED. It cannot be
 *                      reached: no backend can launch a processor.
 *   the epoch readers, hv_cfg_current, hv_plat   implemented (they read g_hv).
 *   hv_stat_keyed      implemented (bounded table update).
 *   hv_pa_register     HV_ERR_NOT_IMPLEMENTED.
 *   g_hv_an_none       the analysis table core runs with until role L provides one.
 * HV-P11 and HV-P16 write the dispatch of hv/backend.h section 5.
 */
#define HV_FILE_ID 16
#include "hv/core.h"

HV_ACTION hv_core_exit(HV_VCPU *v, const HV_EXIT *x)
{
    hv_root_fatal(v, HV_FATAL_NOT_IMPLEMENTED, HV_ASSERT_ID(), x->cls, x->rip);
}

u64 hv_epoch_read(void)
{
    return HV_LOAD64(&g_hv.np_epoch);
}

u64 hv_cfg_epoch_read(void)
{
    return HV_LOAD64(&g_hv.cfg_epoch);
}

u64 hv_guest_tlb_epoch_read(void)
{
    return HV_LOAD64(&g_hv.guest_tlb_epoch);
}

const HV_CFG_EPOCH *hv_cfg_current(void)
{
    /* 03 5.4: root reads cfg[cfg_epoch & 1]; the index is masked, never trusted (06 6.3). */
    return &g_hv.cfg[HV_LOAD64(&g_hv.cfg_epoch) & 1u];
}

const HV_PLAT *hv_plat(void)
{
    return g_hv.plat;
}

HV_STATUS hv_pa_register(u64 pa, u32 pages, u32 cls, u32 object)
{
    HV_UNUSED(pa);
    HV_UNUSED(pages);
    HV_UNUSED(cls);
    HV_UNUSED(object);
    return HV_ERR_NOT_IMPLEMENTED;
}

void hv_stat_keyed(HV_DIAG_KEYED *table, u32 key)
{
    u32 i;
    u32 used = table->used;

    table->total++;
    if (used > HV_DIAG_KEYED_SLOTS) {
        used = HV_DIAG_KEYED_SLOTS;     /* never index past the table, whatever the field holds */
    }
    /* bound: HV_DIAG_KEYED_SLOTS (28) */
    for (i = 0; i < used; i++) {
        if (table->slot[i].key == key) {
            if (table->slot[i].count != 0xFFFFFFFFu) {
                table->slot[i].count++;
            }
            return;
        }
    }
    if (used < HV_DIAG_KEYED_SLOTS) {
        table->slot[used].key = key;
        table->slot[used].count = 1;
        table->used = used + 1;
        return;
    }
    table->other++;
}

/* ---- the analysis table used while role L has none (hv/analysis.h) ---- */
static HV_STATUS an_none_start(HV_GLOBAL *g, const HV_START_CONFIG *cfg)
{
    HV_UNUSED(g);
    HV_UNUSED(cfg);
    return HV_OK;
}

static void an_none_quiesce(HV_GLOBAL *g)
{
    HV_UNUSED(g);
}

static void an_none_stop(HV_GLOBAL *g)
{
    HV_UNUSED(g);
}

static HV_STATUS an_none_ioctl(HV_GLOBAL *g, u32 function, const void *in, u32 in_len,
                               void *out, u32 out_cap, u32 *out_len)
{
    HV_UNUSED(g);
    HV_UNUSED(function);
    HV_UNUSED(in);
    HV_UNUSED(in_len);
    HV_UNUSED(out);
    HV_UNUSED(out_cap);
    *out_len = 0;
    return HV_ERR_CAP_UNAVAILABLE;
}

static HV_AN_RESULT an_none_np_fault(HV_VCPU *v, const HV_EXIT *x)
{
    HV_UNUSED(v);
    HV_UNUSED(x);
    return HV_AN_UNHANDLED;
}

static void an_none_cr3(HV_VCPU *v, const HV_EXIT *x)
{
    HV_UNUSED(v);
    HV_UNUSED(x);
}

static HV_AN_RESULT an_none_exception(HV_VCPU *v, const HV_EXIT *x)
{
    HV_UNUSED(v);
    HV_UNUSED(x);
    return HV_AN_UNHANDLED;
}

static void an_none_step_done(HV_VCPU *v, const HV_EXIT *x)
{
    HV_UNUSED(v);
    HV_UNUSED(x);
}

const HV_ANALYSIS_OPS g_hv_an_none = {
    HV_ANALYSIS_ABI,
    0,
    an_none_start,
    an_none_quiesce,
    an_none_stop,
    an_none_ioctl,
    an_none_np_fault,
    an_none_cr3,
    an_none_exception,
    an_none_step_done
};
