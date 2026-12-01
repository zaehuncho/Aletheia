/*
 * hv/analysis.h -- the seam between core and the analysis logic (03 4.5; 08 1.1, 1.4).
 *
 * Owner: L (analysis). Class: PURE. Shape frozen with C at M0.
 * HV-P1b writes the first version (the one exception to ownership, 08 HV-P1); from then on
 * only role L edits it, by the request procedure of 08 1.2.
 *
 * Analysis (write-then-execute, syscall trace, hooks, memory and driver trace; 02) plugs
 * into core through one const table. Core calls the root entries from hv_core_exit and the
 * control-plane entries from session START/STOP and from src/ioctl.c for every IOCTL of
 * stage 2 and later, so core is not edited when an analysis stage lands.
 */
#ifndef ALETHEIA_HV_ANALYSIS_H
#define ALETHEIA_HV_ANALYSIS_H

#include "hv/types.h"
#include "hv/status.h"
#include "hv/backend.h"
#include "abi/aletheia_hv_abi.h"

struct _HV_GLOBAL;
struct _HV_VCPU;

#define HV_ANALYSIS_ABI         1u

/* What a root hook tells core. Core turns it into an HV_ACTION (hv/backend.h section 5). */
typedef enum _HV_AN_RESULT {
    HV_AN_UNHANDLED = 0,    /* not ours. NP fault: core raises HV_FATAL_NP_UNRESOLVED. Exception: core re-injects it */
    HV_AN_RETRY     = 1,    /* handled; resume at the current guest RIP */
    HV_AN_STEP      = 2,    /* handled for one instruction; the hook called ops->step_arm */
    HV_AN_ADVANCE   = 3,    /* exception hooks only, and only when x->ins_len_valid: skip the instruction */
    HV_AN_INJECTED  = 4     /* the hook queued an event with ops->inject */
} HV_AN_RESULT;

typedef struct _HV_ANALYSIS_OPS {
    u32 abi;                /* HV_ANALYSIS_ABI */
    u32 reserved;

    /* ---- control plane (P, control lock held) ---- */
    /* START step 4 (03 7.1): allocate watch table, snapshot arena, hook pool, scope table
     * through hv_plat(). On failure nothing stays allocated. */
    HV_STATUS (*start)(struct _HV_GLOBAL *g, const HV_START_CONFIG *cfg);
    /* STOP phase 1 (06 4.7): disarm everything; after the strict sync that follows, no
     * analysis record can be produced. Idempotent. */
    void      (*quiesce)(struct _HV_GLOBAL *g);
    /* After every processor is DISABLED: free what `start` allocated. */
    void      (*stop)(struct _HV_GLOBAL *g);
    /* Every IOCTL whose function number is 0x810 or above and below 0x8F0 (06 2.3). `in` is
     * a kernel copy that passed V1-V7 of 06 2.2 (length, header, version, flags mask is the
     * hook's job, role, cookie, state); the hook validates the fields. *out_len is the byte
     * count for IoStatus.Information and must not exceed out_cap. Before its stage an IOCTL
     * returns HV_ERR_CAP_UNAVAILABLE. */
    HV_STATUS (*ioctl)(struct _HV_GLOBAL *g, u32 function, const void *in, u32 in_len,
                       void *out, u32 out_cap, u32 *out_len);

    /* ---- root (R; 03 6.5 applies; called only on v's own processor) ---- */
    HV_AN_RESULT (*np_fault)(struct _HV_VCPU *v, const HV_EXIT *x);
    void         (*cr3)(struct _HV_VCPU *v, const HV_EXIT *x);         /* scope tracking; cannot refuse the load */
    HV_AN_RESULT (*exception)(struct _HV_VCPU *v, const HV_EXIT *x);   /* #UD syscall emulation, #BP hook, #DB */
    void         (*step_done)(struct _HV_VCPU *v, const HV_EXIT *x);   /* core has already revoked the step grants */
} HV_ANALYSIS_OPS;

/* The analysis table. Defined once by role L (src/analysis/, HV-P8 onward). Until it exists
 * core runs with g_hv_an_none (src/core/exit_core.c): every root hook answers
 * HV_AN_UNHANDLED and every IOCTL answers HV_ERR_CAP_UNAVAILABLE. */
extern const HV_ANALYSIS_OPS g_hv_an_ops;
extern const HV_ANALYSIS_OPS g_hv_an_none;

#endif /* ALETHEIA_HV_ANALYSIS_H */
