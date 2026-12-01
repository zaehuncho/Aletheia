/*
 * hv/fatal.h -- the error policy of root: bugcheck code, fatal reasons, the crash record
 * (03 section 11; M0-6, M0-16, M0-19, M0-23).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 *
 * Every unexpected condition in root ends in hv_root_fatal: it fills the crash record of
 * that processor, devirtualizes the processor into a prepared kernel context and calls
 * KeBugCheckEx(HV_BUGCHECK_CODE, P1, P2, P3, P4) there. Root itself calls no kernel API.
 */
#ifndef ALETHEIA_HV_FATAL_H
#define ALETHEIA_HV_FATAL_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/backend.h"
#include "abi/aletheia_hv_abi.h"

/* M0-19: the one bugcheck code of the project. Every tool and document reads this constant.
 * Placeholder: it has NOT been verified to be unused by Windows or by another driver, and
 * no "range reserved for third-party drivers" could be confirmed from memory (owner
 * decision 4 in design/00-README.md; unverified). Change it here and nowhere else. */
#define HV_BUGCHECK_CODE        0xA1E7A000u

/* ====================================================================================== */
/*  Reasons (03 11.2). Values are stable: they appear in bugcheck parameter 1 and in       */
/*  hvdump. Append only.                                                                   */
/* ====================================================================================== */
#define HV_FATAL_UNKNOWN_EXIT               1u
#define HV_FATAL_ENTRY_FAILURE              2u
#define HV_FATAL_RESUME_FAILED              3u
#define HV_FATAL_TRIPLE_FAULT               4u
#define HV_FATAL_SHUTDOWN                   5u
#define HV_FATAL_NP_UNRESOLVED              6u
#define HV_FATAL_NP_MISCONFIG               7u
#define HV_FATAL_LIVELOCK                   8u   /* M0-16: only the internal-bug form, see below */
#define HV_FATAL_ROOT_FAULT                 9u
#define HV_FATAL_ROOT_STACK                 10u
#define HV_FATAL_EVENT_STATE                11u
#define HV_FATAL_EVENT_COLLISION            12u
#define HV_FATAL_STEP_OVERFLOW              13u  /* M0-16: reserved, never raised, see below */
#define HV_FATAL_VMXOFF_FAILED              14u
#define HV_FATAL_VMREAD_FAILED              15u
#define HV_FATAL_VMWRITE_FAILED             16u
#define HV_FATAL_INVEPT_FAILED              17u
#define HV_FATAL_FORCED_CONTROL_UNHANDLED   18u
#define HV_FATAL_TABLE_CORRUPT              19u
#define HV_FATAL_HOSTAS_BAD                 20u
#define HV_FATAL_SCE_STATE                  21u
#define HV_FATAL_HV_PAGE_TOUCHED            22u
#define HV_FATAL_UNLOAD_FAILED              23u
#define HV_FATAL_UNLOAD_WHILE_VIRTUALIZED   24u
#define HV_FATAL_ASSERT                     25u  /* p1 = (file id << 32) | line */
#define HV_FATAL_NO_NRIP                    26u
#define HV_FATAL_UNKNOWN_MSR_POLICY         27u
#define HV_FATAL_NOT_IMPLEMENTED            28u  /* HV-P1b skeleton only: a stub was reached. No such call site may remain at M1a */
#define HV_FATAL_REASON_LIMIT               29u  /* one past the highest reason */

/* M0-16, rule F1 (06 5.3): nothing a user-mode sample can do may reach hv_root_fatal.
 * Three conditions that 03 made fatal are therefore degrade actions:
 *
 *   condition                                   action                               counted in
 *   same NP fault repeating while the handler   release the page (EV_PAGE_RELEASED,  HV_CPU_STATS.degrade[HV_DEGRADE_PINGPONG]
 *   still makes state transitions (ping-pong)   HV_REL_PINGPONG), resume
 *   more than HV_STEP_MAX_GRANTS grants for     release the pages beyond the limit   HV_CPU_STATS.degrade[HV_DEGRADE_STEP_OVERFLOW]
 *   one stepped instruction                     (HV_REL_STEP_OVERFLOW), retry
 *   a watch entry found BUSY                    resume and re-fault; no time limit   HV_CPU_STATS.degrade[HV_DEGRADE_BUSY_RETRY]
 *                                               in root (the BUSY window is held at
 *                                               DISPATCH_LEVEL by the control plane)
 *
 * HV_FATAL_LIVELOCK remains for the one case no sample can produce: more than
 * HV_LIVELOCK_LIMIT identical faults on one processor with no state transition possible
 * and no other processor involved. HV_FATAL_STEP_OVERFLOW keeps its number and is never
 * raised. A rate or a budget is never fatal (corollary F2). */
#define HV_DEGRADE_PINGPONG         0u
#define HV_DEGRADE_STEP_OVERFLOW    1u
#define HV_DEGRADE_BUSY_RETRY       2u
#define HV_DEGRADE_KINDS            4u
#define HV_LIVELOCK_LIMIT           16u     /* 03 8.9 */

/* ====================================================================================== */
/*  Bugcheck parameters (03 11.2)                                                          */
/* ====================================================================================== */
/* P1 = reason | cpu << 16 | HV_CPU state << 32 | vendor << 40 | session << 48 | version << 56
 * P2 = guest RIP at the failure (0 if unknown)
 * P3 = backend code: Intel exit reason word (low 32) | VM-instruction error (high 32);
 *      AMD exit code (low 32) | EXITINTINFO valid flag (bit 32)
 * P4 = kernel address of the HV_CRASH_RECORD of that processor */
#define HV_FATAL_P1_VERSION         1u
#define HV_FATAL_P1(reason, cpu, cpu_state, vendor, session) \
    ( (u64)((reason)    & 0xFFFFu)        | ((u64)((cpu)     & 0xFFFFu) << 16) | \
     ((u64)((cpu_state) & 0xFFu)   << 32) | ((u64)((vendor)  & 0xFFu)   << 40) | \
     ((u64)((session)   & 0xFFu)   << 48) | ((u64)HV_FATAL_P1_VERSION   << 56) )
#define HV_FATAL_P1_REASON(p1)      ((u32)((p1) & 0xFFFFu))
#define HV_FATAL_P1_CPU(p1)         ((u32)(((p1) >> 16) & 0xFFFFu))
#define HV_FATAL_P1_CPU_STATE(p1)   ((u32)(((p1) >> 32) & 0xFFu))
#define HV_FATAL_P1_VENDOR(p1)      ((u32)(((p1) >> 40) & 0xFFu))
#define HV_FATAL_P1_SESSION(p1)     ((u32)(((p1) >> 48) & 0xFFu))
#define HV_FATAL_P1_VERSION_OF(p1)  ((u32)(((p1) >> 56) & 0xFFu))

/* ====================================================================================== */
/*  Crash record (03 11.4; M0-6, M0-23; content list in 07 6.1)                            */
/* ====================================================================================== */
#define HV_CRASH_MAGIC          HV_TAG4('H', 'V', 'C', 'R')
#define HV_CRASH_VERSION        1u
/* HV_CRASH_RECORD.ist_magic: what the fault stub found at the top of its IST stack. */
#define HV_IST_CHECK_NOT_RUN    0u      /* the fatal did not come through a private IDT stub */
#define HV_IST_CHECK_OK         1u
#define HV_IST_CHECK_BAD        2u      /* foreign TSS: the last-resort path was taken */

/* One per processor, inside HV_VCPU (so it is in non-paged memory and in the dump). Filled
 * before the devirtualization attempt. A recursion guard keeps a fault inside the fatal
 * path from overwriting a record that is already written. */
typedef struct _HV_CRASH_RECORD {
    u32 magic;                      /* 0x000 HV_CRASH_MAGIC once written, 0 before */
    u32 version;                    /* 0x004 HV_CRASH_VERSION */
    u32 reason;                     /* 0x008 HV_FATAL_* */
    u32 cpu;                        /* 0x00C dense processor index */
    u64 tsc;                        /* 0x010 */
    u64 p1, p2, p3;                 /* 0x018 parameters of hv_root_fatal */
    u64 bugcheck[4];                /* 0x030 P1..P4 as passed to KeBugCheckEx */
    GUEST_REGISTERS gpr;            /* 0x050 guest general registers (the exit frame) */
    u64 rip, rsp, rflags;           /* 0x0D0 guest */
    u64 cr0, cr2, cr3, cr4, efer;   /* 0x0E8 guest */
    u64 exit_raw[4];                /* 0x110 raw_reason, raw_qual, raw_aux, cls | (u64)flags << 32 */
    /* interrupt frame of a root fault (03 6.3); zero unless reason is ROOT_FAULT or ROOT_STACK */
    u64 fault_vector;               /* 0x130 */
    u64 fault_error;                /* 0x138 */
    u64 fault_rip;                  /* 0x140 */
    u64 fault_cs;                   /* 0x148 */
    u64 fault_rflags;               /* 0x150 */
    u64 fault_rsp;                  /* 0x158 */
    u64 fault_ss;                   /* 0x160 */
    u64 fault_cr2;                  /* 0x168 */
    u32 cpu_state;                  /* 0x170 HV_CPU_* */
    u32 session;                    /* 0x174 HV_SESSION_* */
    u32 vendor_id;                  /* 0x178 HV_VENDOR */
    u32 launch_phase;               /* 0x17C M0-23: last completed step of the vendor launch sequence */
    u32 ist_magic;                  /* 0x180 M0-23: HV_IST_CHECK_* */
    u32 flight_head;                /* 0x184 HV_VCPU.flight_head at the failure */
    u32 abi_version;                /* 0x188 HV_ABI_VERSION */
    u32 backend_abi;                /* 0x18C HV_BACKEND_ABI */
    u32 start_flags;                /* 0x190 HVS_* of the session (test context, 07 6.1 item 8) */
    u32 recursion;                  /* 0x194 times hv_root_fatal was entered on this processor */
    HV_START_TEST test;             /* 0x198 the active test block (07 4.4) */
    u64 host_cr3;                   /* 0x1D8 */
    u64 system_cr3;                 /* 0x1E0 */
    u64 np_epoch;                   /* 0x1E8 */
    u64 cfg_epoch;                  /* 0x1F0 */
    u64 reserved;                   /* 0x1F8 */
    HV_DIAG_CPU stats;              /* 0x200 statistics snapshot in the DIAG layout */
    u64 vendor[HV_CRASH_VENDOR_QWORDS]; /* 0x280 ops->crash_capture: Intel VMCS field set; AMD control 0x000-0x0FF + state save (M0-6) */
} HV_CRASH_RECORD;
HV_STATIC_ASSERT(sizeof(HV_CRASH_RECORD) == 0x640);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, magic)        == 0x000);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, reason)       == 0x008);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, tsc)          == 0x010);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, p1)           == 0x018);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, bugcheck)     == 0x030);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, gpr)          == 0x050);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, rip)          == 0x0D0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, cr0)          == 0x0E8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, exit_raw)     == 0x110);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_vector) == 0x130);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_error)  == 0x138);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_rip)    == 0x140);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_cs)     == 0x148);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_rflags) == 0x150);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_rsp)    == 0x158);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_ss)     == 0x160);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, fault_cr2)    == 0x168);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, cpu_state)    == 0x170);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, launch_phase) == 0x17C);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, ist_magic)    == 0x180);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, test)         == 0x198);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, host_cr3)     == 0x1D8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, stats)        == 0x200);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CRASH_RECORD, vendor)       == 0x280);
HV_STATIC_ASSERT(sizeof(((HV_CRASH_RECORD *)0)->vendor) >= 920);    /* M0-6: what the AMD backend copies */

/* ====================================================================================== */
/*  Functions                                                                              */
/* ====================================================================================== */
/* ROOT (03 4.5, 11.3). Record, devirtualize this processor, bugcheck. Does not return.
 * `v` is the VCPU of the executing processor. p1..p3 are reason-specific and are stored in
 * the crash record; they are not the bugcheck parameters. */
HV_NORETURN void hv_root_fatal(struct _HV_VCPU *v, u32 reason, u64 p1, u64 p2, u64 p3);

/* Name of a reason ("UNKNOWN_EXIT"), for hvdump and logs; "?" for an unknown value.
 * src/core/status.c (PURE). */
const char *hv_fatal_name(u32 reason);

/* The function the fatal path resumes the guest in. Runs as ordinary kernel code with
 * interrupts off on the fatal guest stack and calls KeBugCheckEx. src/core/fatal.c. */
HV_NORETURN void hv_guest_fatal_thunk(u64 code, u64 p1, u64 p2, u64 p3, u64 p4);

#endif /* ALETHEIA_HV_FATAL_H */
