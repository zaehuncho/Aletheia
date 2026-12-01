/*
 * hv/events.h -- per-processor event rings (06 4.2) and their producer and consumer.
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 * The record format (HV_EVENT, HV_EVENT_CONT, event types and flags) is ABI and lives in
 * abi/aletheia_hv_abi.h. This header holds what only the driver sees.
 *
 * One ring per logical processor: a single producer (that processor in root) and a single
 * consumer (the DRAIN path). Root never blocks on a ring and never trusts the consumer word.
 */
#ifndef ALETHEIA_HV_EVENTS_H
#define ALETHEIA_HV_EVENTS_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/plat.h"
#include "abi/aletheia_hv_abi.h"

struct _HV_VCPU;
struct _HV_GLOBAL;

#define HV_RING_MAGIC           HV_TAG4('H', 'V', 'R', 'G')
#define HV_RING_DEAD            1u      /* HV_RING_HDR.flags: the consumer word looked corrupt */
#define HV_EV_CLASS_NORMAL      0u
#define HV_EV_CLASS_CRITICAL    1u
#define HV_EV_CLASSES           2u
#define HV_EV_MAX_CONT          3u      /* continuation records per head record */

typedef struct _HV_EV_BUCKET {          /* token bucket of one priority class; no division in root */
    u64 tokens;
    u64 last_tsc;
    u64 tsc_per_token;                  /* precomputed at START */
    u64 burst;
} HV_EV_BUCKET;

/* Page class R (06 6.2): root writes, the guest only reads. One page. */
typedef struct _HV_RING_HDR {
    u32 magic;                          /* HV_RING_MAGIC */
    u32 capacity;                       /* records; power of two; ring_records of START */
    u32 critical_reserve;               /* last 1/16 of capacity, at least 64; usable only by CRITICAL records */
    u32 flags;                          /* HV_RING_* */
    volatile u64 head;                  /* next write index; root only; published with a release store */
    volatile u64 dropped;               /* exact count of records not written; root only */
    volatile u64 dropped_reported;      /* part of `dropped` already covered by an EV_LOST */
    volatile u64 last_seq;
    volatile u64 rate_limited;          /* part of `dropped` caused by the token buckets */
    u32 drop_reasons;                   /* OR of HV_LOST_* since the last EV_LOST */
    u32 bad_tail;                       /* times the consumer word was out of range */
    HV_EV_BUCKET bucket[HV_EV_CLASSES];
} HV_RING_HDR;
HV_STATIC_ASSERT(sizeof(HV_RING_HDR) <= HV_PAGE_SIZE);

/* Page class G: the control plane writes. One page. */
typedef struct _HV_RING_CTL {
    volatile u64 tail;                  /* acknowledged position; consumer only */
    u64 rd;                             /* read cursor (>= tail); drain only */
} HV_RING_CTL;

/* HV_VCPU.ring points at one of these (allocated with the ring, class R). */
typedef struct _HV_EV_RING {
    HV_RING_HDR *hdr;
    HV_RING_CTL *ctl;
    HV_EVENT    *rec;                   /* capacity records, page aligned */
    u32 rec_pages;
    u32 cpu;
} HV_EV_RING;

/* ROOT (03 4.5). Emit one record on v's processor. rip, cr3, tsc and cpu come from v. `flags`
 * are HVEF_* without the continuation count. Drops (counted) when the ring or the bucket is
 * full; never blocks, never fatal (06 5.3 corollary F2). */
void hv_ev_emit(struct _HV_VCPU *v, u32 type, u32 flags, u64 a0, u64 a1, u64 a2);
/* The same with n_cont (1..HV_EV_MAX_CONT) continuation records; cont holds n_cont x 5
 * payload words. The group is published with one head move or not at all. */
void hv_ev_emit_cont(struct _HV_VCPU *v, u32 type, u32 flags, u64 a0, u64 a1, u64 a2,
                     const u64 *cont, u32 n_cont);

/* P. DRAIN (06 4.6). `out` receives an HV_DRAIN_HDR and the records; *written is the byte
 * count for IoStatus.Information. Takes the drain lock, never the control lock. */
HV_STATUS hv_ev_drain(struct _HV_GLOBAL *g, const HV_DRAIN_IN *in, void *out, u32 out_len, u32 *written);

/* P. Allocate and free the ring of one processor (03 5.3). */
HV_STATUS hv_ev_ring_create(const HV_PLAT *plat, u32 cpu, u32 ring_records, HV_EV_RING **ring);
void      hv_ev_ring_destroy(const HV_PLAT *plat, HV_EV_RING *ring);

#endif /* ALETHEIA_HV_EVENTS_H */
