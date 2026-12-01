/*
 * hv/flight.h -- the flight recorder: one 32-byte record per exit, on every processor, in
 * every build (03 11.4, decision A10).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 */
#ifndef ALETHEIA_HV_FLIGHT_H
#define ALETHEIA_HV_FLIGHT_H

#include "hv/types.h"
#include "hv/assert.h"

struct _HV_VCPU;

typedef struct _HV_FLIGHT_REC {
    u64 tsc;                        /* 0x00 */
    u64 rip;                        /* 0x08 guest RIP */
    u64 qual;                       /* 0x10 raw qualification, or a value the writer chose */
    u16 reason;                     /* 0x18 low 16 bits of the raw exit reason or code */
    u8  cls;                        /* 0x1A HV_EXIT_CLASS, or HV_FLIGHT_CLS_* */
    u8  action;                     /* 0x1B HV_ACTION, or HV_FLIGHT_ACT_* */
    u32 seq;                        /* 0x1C per-CPU count of records written, low 32 bits */
} HV_FLIGHT_REC;
HV_STATIC_ASSERT(sizeof(HV_FLIGHT_REC) == 32);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_FLIGHT_REC, reason) == 0x18);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_FLIGHT_REC, seq)    == 0x1C);

#define HV_FLIGHT_RECORDS       1024u   /* power of two */
/* One allocation of exactly 8 pages per processor. The write index is HV_VCPU.flight_head
 * (records written so far; slot = head & (HV_FLIGHT_RECORDS - 1)), so the allocation holds
 * nothing but records and a dump reader needs only the head to order them. */
typedef struct _HV_FLIGHT {
    HV_FLIGHT_REC rec[HV_FLIGHT_RECORDS];
} HV_FLIGHT;
HV_STATIC_ASSERT(sizeof(HV_FLIGHT) == 8 * HV_PAGE_SIZE);
#define HV_FLIGHT_PAGES         8u

/* cls values above the exit classes, for records that are not an exit. */
#define HV_FLIGHT_CLS_LAUNCH        0x80u   /* qual = launch phase */
#define HV_FLIGHT_CLS_FOREIGN_HC    0x81u   /* qual = guest RCX of a forwarded hypercall (first 64 per CPU, 03 15.4) */
#define HV_FLIGHT_CLS_SYNC          0x82u
#define HV_FLIGHT_CLS_FATAL         0x83u   /* qual = HV_FATAL_* reason */
#define HV_FLIGHT_CLS_BACKEND       0x90u   /* 0x90..0x9F: backend-private exits that never reach core */
/* action values above HV_ACTION. */
#define HV_FLIGHT_ACT_BEGIN         0x80u   /* record opened before hv_core_exit; rewritten with the action afterwards */
#define HV_FLIGHT_ACT_FHC_VMFAIL    0x81u   /* a forwarded VMCALL failed in root (04 7.4) */

/* ROOT (03 4.5). Append one record on v's processor. Never faults, never blocks. `cls` and
 * `act` are stored in the low 8 bits. */
void hv_flight(struct _HV_VCPU *v, u32 cls, u32 act, u64 rip, u64 qual);

#endif /* ALETHEIA_HV_FLIGHT_H */
