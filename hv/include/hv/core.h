/*
 * hv/core.h -- session and per-processor state, the launch and devirtualize images, and the
 * core functions other owners call (03 section 5, 7, 9, 10).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 *
 * This header has no WDK type in it (08 1.4 makes it PURE, and 07 2.3 runs session, vcpu,
 * launch and unload against a fake backend in user mode). Where 03 5.2 names a kernel type
 * the equivalent here is: KMUTEX / FAST_MUTEX -> an opaque lock handle from HV_PLAT;
 * PROCESSOR_NUMBER -> HV_PROC_NUMBER (same layout, asserted in src/core/plat_km.c).
 *
 * Layout rules.
 *   - No __declspec(align) member anywhere: sections and alignment are made with explicit
 *     padding arrays and pinned by assertions, so the layout does not depend on a compiler
 *     extension and no padding is implicit.
 *   - HV_VCPU is split into three page-granular sections (M0-17, 06 6.3) so that stage-7
 *     protection can give each section its own nested-page permission without moving a
 *     field. The field names are those 03, 04 and 05 use (v->ops, v->host, v->exit, ...).
 *   - Every offset the assembly relies on is asserted here with its number and listed in
 *     tests/data/layout.golden under the symbol the assembly uses (V_*, LF_*, IMG_*, ...).
 *     The numbers in the two places come from the same structures; a change to either
 *     fails the build or the layout check.
 */
#ifndef ALETHEIA_HV_CORE_H
#define ALETHEIA_HV_CORE_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/plat.h"
#include "hv/backend.h"
#include "hv/np.h"
#include "hv/host.h"
#include "hv/events.h"
#include "hv/flight.h"
#include "hv/fatal.h"
#include "hv/analysis.h"
#include "x86/x86_desc.h"
#include "abi/aletheia_hv_abi.h"

struct _HV_GLOBAL;

/* ====================================================================================== */
/*  Launch frame (03 7.2)                                                                  */
/* ====================================================================================== */
/* Written by asm_hv_launch on the launching processor; read by ops->cpu_launch and by the
 * abort-launch rule. One struct for both vendors (A-F3). */
typedef struct _HV_LAUNCH_FRAME {
    GUEST_REGISTERS gpr;            /* 0x00 guest register image: non-volatile registers as at entry,
                                            volatile ones zero, rax = 0 (HV_OK), rsp_unused = resume_rsp */
    u64 resume_rsp;                 /* 0x80 RSP the guest starts with */
    u64 resume_rip;                 /* 0x88 asm_hv_launch_resume */
    u64 rflags;                     /* 0x90 the caller's RFLAGS (IF as the caller had it) */
    u64 reserved;                   /* 0x98 */
} HV_LAUNCH_FRAME;
HV_STATIC_ASSERT(sizeof(HV_LAUNCH_FRAME) == 0xA0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_LAUNCH_FRAME, gpr)        == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_LAUNCH_FRAME, resume_rsp) == 0x80);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_LAUNCH_FRAME, resume_rip) == 0x88);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_LAUNCH_FRAME, rflags)     == 0x90);

/* The native state of the launching processor, captured by core in the launch context
 * before ops->cpu_launch (03 11.3 step 3: "as captured at launch"). The fatal path builds
 * its safe guest context from it. The GS base is kept separately as HV_VCPU.kpcr_base. */
typedef struct _HV_LAUNCH_DESC {
    PSEUDO_DESCRIPTOR_64 gdtr;      /* 0x00 */
    u8  pad0[6];
    PSEUDO_DESCRIPTOR_64 idtr;      /* 0x10 */
    u8  pad1[6];
    u16 cs, ss, ds, es, fs, gs, tr, ldtr;           /* 0x20 */
    u64 cr0, cr3, cr4, efer, pat, debugctl, dr7;    /* 0x30 */
    u64 sysenter_cs, sysenter_esp, sysenter_eip;    /* 0x68 */
    u64 fs_base, kernel_gs_base;                    /* 0x80 */
    u64 star, lstar, cstar, sfmask;                 /* 0x90 */
} HV_LAUNCH_DESC;
HV_STATIC_ASSERT(sizeof(HV_LAUNCH_DESC) == 0xB0);

/* ====================================================================================== */
/*  Devirtualize image (03 9.3; M0-11, M0-25)                                              */
/* ====================================================================================== */
/* Lives in HV_VCPU (a kernel address valid under the private and every guest kernel CR3).
 * The backend fills it (or core does, for the fatal path), then the vendor tail switches
 * RSP to &r15, restores control state from the fields above the frame, pops the fifteen
 * registers and executes IRETQ. Nothing is pushed while RSP points into the image; `slack`
 * is a guard for a stray push (05 10.2). */
#define HV_TEMP_GDT_BYTES       1024u   /* 04 11.2: copy of the guest GDT for the Intel TR reload */
#define HV_DEVIRT_SLACK         0x100u  /* M0-11 */
#define HV_DEVIRT_UNLOAD        1u      /* kind */
#define HV_DEVIRT_ABORT_LAUNCH  2u
#define HV_DEVIRT_FATAL         3u
typedef struct _HV_DEVIRT_IMAGE {
    u8   temp_gdt[HV_TEMP_GDT_BYTES];   /* 0x000 Intel only */
    u8   slack[HV_DEVIRT_SLACK];        /* 0x400 writable, below the pop area */
    u64  r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rbx, rdx, rcx, rax;  /* 0x500 pop order */
    u64  rip, cs, rflags, rsp, ss;      /* 0x578 IRETQ frame */
    u64  cr0, cr3, cr4, cr2;            /* 0x5A0 */
    u64  dr6, dr7;                      /* 0x5C0 */
    u64  efer;                          /* 0x5D0 guest value with SVME clear / as the guest set it */
    u64  pat;                           /* 0x5D8 M0-11. AMD: written only with nested paging on (M0-24) */
    u64  debugctl;                      /* 0x5E0 M0-11. Intel only; the AMD tail never writes it (M0-24) */
    u64  sysenter_cs, sysenter_esp, sysenter_eip;   /* 0x5E8 Intel only (AMD: VMLOAD) */
    u64  fs_base, gs_base, kernel_gs_base;          /* 0x600 Intel only (AMD: VMLOAD) */
    u64  star, lstar, cstar, sfmask;                /* 0x618 informational on both (Intel root never changes them; AMD: VMLOAD) */
    u16  ds, es, fs, gs, tr, ldtr;      /* 0x638 */
    u16  pad0[2];
    PSEUDO_DESCRIPTOR_64 gdtr;          /* 0x648 */
    u8   pad1[6];
    PSEUDO_DESCRIPTOR_64 idtr;          /* 0x658 */
    u8   pad2[6];
    u8   vmxe_clear;                    /* 0x668 Intel: 1 = the tail clears CR4.VMXE (image.cr4 already has it clear) */
    u8   rdmsr_fixups;                  /* 0x669 count of MSR reads that faulted while gathering the image */
    u8   kind;                          /* 0x66A HV_DEVIRT_* */
    u8   pad3[5];
    u64  reserved[2];                   /* 0x670 */
} HV_DEVIRT_IMAGE;
HV_STATIC_ASSERT(sizeof(HV_DEVIRT_IMAGE) == 0x680);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, temp_gdt)        == 0x000);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, slack)           == 0x400);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r15)             == 0x500);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r14)             == 0x508);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r13)             == 0x510);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r12)             == 0x518);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r11)             == 0x520);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r10)             == 0x528);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r9)              == 0x530);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r8)              == 0x538);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rdi)             == 0x540);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rsi)             == 0x548);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rbp)             == 0x550);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rbx)             == 0x558);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rdx)             == 0x560);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rcx)             == 0x568);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rax)             == 0x570);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rip)             == 0x578);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cs)              == 0x580);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rflags)          == 0x588);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rsp)             == 0x590);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, ss)              == 0x598);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cr0)             == 0x5A0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cr3)             == 0x5A8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cr4)             == 0x5B0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cr2)             == 0x5B8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, dr6)             == 0x5C0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, dr7)             == 0x5C8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, efer)            == 0x5D0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, pat)             == 0x5D8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, debugctl)        == 0x5E0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, sysenter_cs)     == 0x5E8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, sysenter_esp)    == 0x5F0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, sysenter_eip)    == 0x5F8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, fs_base)         == 0x600);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, gs_base)         == 0x608);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, kernel_gs_base)  == 0x610);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, star)            == 0x618);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, lstar)           == 0x620);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, cstar)           == 0x628);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, sfmask)          == 0x630);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, ds)              == 0x638);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, es)              == 0x63A);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, fs)              == 0x63C);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, gs)              == 0x63E);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, tr)              == 0x640);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, ldtr)            == 0x642);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, gdtr)            == 0x648);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, idtr)            == 0x658);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, vmxe_clear)      == 0x668);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, rdmsr_fixups)    == 0x669);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, kind)            == 0x66A);
/* The pop area starts HV_DEVIRT_SLACK bytes above the end of the temporary GDT (M0-11). */
HV_STATIC_ASSERT(HV_OFFSETOF(HV_DEVIRT_IMAGE, r15) - HV_OFFSETOF(HV_DEVIRT_IMAGE, slack) >= 0x100);

/* ====================================================================================== */
/*  Single step (03 8.7)                                                                   */
/* ====================================================================================== */
#define HV_STEP_MAX_GRANTS      8u
typedef struct _HV_STEP_RESTORE {
    u64 gpa;                        /* page whose permission was widened for the step */
    u32 slot;                       /* analysis watch-table slot; opaque to core */
    u8  perm;                       /* HV_PERM_* to put back */
    u8  pad[3];
} HV_STEP_RESTORE;
typedef struct _HV_STEP_STATE {
    u8  active;
    u8  nrestore;                   /* entries of restore[] in use, <= HV_STEP_MAX_GRANTS */
    u8  orig_tf;
    u8  pad[5];
    u64 start_rip;
    HV_STEP_RESTORE restore[HV_STEP_MAX_GRANTS];    /* revoked in reverse order at HVX_STEP_DONE */
} HV_STEP_STATE;
HV_STATIC_ASSERT(sizeof(HV_STEP_RESTORE) == 16);
HV_STATIC_ASSERT(sizeof(HV_STEP_STATE) == 0x90);

/* ====================================================================================== */
/*  Configuration epoch (03 5.4, 5.6; M0-7)                                                */
/* ====================================================================================== */
/* The intercepts and filters that can change while a session runs. Double buffered in
 * HV_GLOBAL: the control plane fills cfg[(e + 1) & 1], then increments cfg_epoch; root reads
 * cfg[cfg_epoch & 1] through hv_cfg_current(). No pointers (06 6.3). The first epoch is
 * derived from HV_BACKEND_PLAN.intercept_set: HV_ICPT_UD / _BP / _DB become bits 6 / 3 / 1
 * of exception_mask, HV_ICPT_CR3_LOAD becomes cr3_load, and HV_ICPT_MSR_EFER becomes one
 * msr[] entry for 0xC0000080. */
#define HV_CFG_MSR_MAX          32u
#define HV_CFG_EXC_ALLOWED      ((1u << 1) | (1u << 3) | (1u << 6))     /* #DB, #BP, #UD */
typedef struct _HV_CFG_MSR {
    u32 index;
    u8  on_read;                    /* 1 = intercept reads */
    u8  on_write;                   /* 1 = intercept writes */
    u16 reserved;
} HV_CFG_MSR;
typedef struct _HV_CFG_EPOCH {
    u32 exception_mask;             /* bit n = intercept vector n; subset of HV_CFG_EXC_ALLOWED */
    u8  cr3_load;                   /* 1 = intercept guest CR3 loads */
    u8  sce_forced_off;             /* 1 = the real EFER.SCE is kept clear while the guest believes it set (syscall tracing) */
    u8  reserved[2];
    u32 n_msr;                      /* entries of msr[] in use */
    u32 reserved2;
    HV_CFG_MSR msr[HV_CFG_MSR_MAX]; /* MSR intercepts added to the static set of the backend */
} HV_CFG_EPOCH;
HV_STATIC_ASSERT(sizeof(HV_CFG_MSR) == 8);
HV_STATIC_ASSERT(sizeof(HV_CFG_EPOCH) == 16 + 8 * HV_CFG_MSR_MAX);

/* ====================================================================================== */
/*  Per-processor statistics (03 5.2 section F; M0-16, M0-23)                              */
/* ====================================================================================== */
typedef struct _HV_CPU_STATS {
    u64 exits_total;
    u64 root_cycles;
    u64 max_exit_cycles;
    u32 exits_by_class[HV_DIAG_EXIT_CLASSES];
    u32 min_free_host_stack;        /* bytes */
    u32 root_nmis;
    u32 spurious_faults;
    u32 chan_probe_fail;            /* 06 3.4 */
    u32 np_flushes;
    u32 cfg_applies;
    u32 guest_tlb_flushes;
    u32 foreign_hc_logged;          /* forwarded hypercalls written to the flight recorder (first 64) */
    u32 degrade[HV_DEGRADE_KINDS];  /* M0-16 */
    u64 foreign_hc;                 /* forwarded foreign hypercalls */
    u64 synth_msr;                  /* synthetic-MSR exits */
    HV_DIAG_KEYED fhc;              /* by call code (M0-23) */
    HV_DIAG_KEYED smsr;             /* by MSR index (M0-23) */
} HV_CPU_STATS;
HV_STATIC_ASSERT(sizeof(HV_CPU_STATS) == 0x288);

/* ====================================================================================== */
/*  HV_VCPU (03 5.2; M0-4, M0-17, M0-23)                                                   */
/* ====================================================================================== */
#define HV_VCPU_MAGIC           HV_TAG4('H', 'V', 'C', 'P')
#define HV_VCPU_RCB_OFFSET      0x0000u
#define HV_VCPU_ROOT_OFFSET     0x1000u
#define HV_VCPU_CTL_OFFSET      0x3000u
#define HV_VCPU_BYTES           0x4000u
#define HV_VCPU_PAGES           4u

typedef struct _HV_PROC_NUMBER {    /* layout of the Windows PROCESSOR_NUMBER */
    u16 group;
    u8  number;
    u8  reserved;
} HV_PROC_NUMBER;
HV_STATIC_ASSERT(sizeof(HV_PROC_NUMBER) == 4);

/* One per logical processor: four pages, page aligned, non-paged, allocated by
 * src/core/vcpu.c on the processor's node. The address is valid in the private host address
 * space and in every guest kernel address space.
 *
 *   section  pages  written by                                          class (06 6.2)
 *   RCB      0      core and the backend at create (P), never after     R
 *   ROOT     1..2   the owning processor only: in the launch context     R
 *                   before its first entry, afterwards only in root
 *   CTL      3      the control plane, at any time                       G
 *
 * Root takes no pointer and no control-flow decision from CTL. HV_HOST_TOP.v and
 * HV_IST_TOP.v point at offset 0 of this structure. */
typedef struct _HV_VCPU {
    /* ================= RCB: identity and environment, read-only after create ========== */
    u32  magic;                             /* 0x0000 HV_VCPU_MAGIC */
    u32  index;                             /* 0x0004 dense processor index */
    HV_PROC_NUMBER pn;                      /* 0x0008 */
    u32  rcb_reserved;                      /* 0x000C */
    struct _HV_GLOBAL *g;                   /* 0x0010 */
    const HV_BACKEND_OPS *ops;              /* 0x0018 */
    void *be;                               /* 0x0020 HV_VMX_CPU * or HV_SVM_CPU *, set by ops->cpu_create */
    const HV_NP_FORMAT *np_fmt;             /* 0x0028 */
    const HV_ANALYSIS_OPS *an;              /* 0x0030 the const table core dispatches root hooks through */
    HV_FLIGHT  *flight;                     /* 0x0038 */
    HV_EV_RING *ring;                       /* 0x0040 */
    u64  hypercall_token;                   /* 0x0048 per-CPU copy root checks against (06 3.3); never logged */
    u64  session_id;                        /* 0x0050 second half of the signature key */
    u32  hypercall_leaf;                    /* 0x0058 */
    u32  rcb_reserved2;                     /* 0x005C */
    HV_HOST_CPU host;                       /* 0x0060 stack, descriptor tables, IST stacks, host CR3 */
    u8   rcb_pad[HV_VCPU_ROOT_OFFSET - 0x0100u];    /* 0x0100 to the end of the page */

    /* ================= ROOT: owned by this processor ================================== */
    HV_EXIT_FRAME *frame;                   /* 0x1000 current frame on the host stack */
    s64  seen_np_epoch;                     /* 0x1008 */
    s64  seen_cfg_epoch;                    /* 0x1010 */
    s64  seen_guest_tlb_epoch;              /* 0x1018 M0-23 */
    volatile u32 pending_root_nmi;          /* 0x1020 NMIs taken in root by the private IDT stub (Intel), to inject at the next entry */
    u32  flight_head;                       /* 0x1024 flight records written so far */
    u8   first_entry_done;                  /* 0x1028 set by the exit wrapper at the first exit with a valid code (03 7.5) */
    u8   fatal;                             /* 0x1029 M0-4: 1 from hv_root_fatal on; read by ops->devirt */
    u8   in_fatal;                          /* 0x102A recursion guard of hv_root_fatal */
    u8   root_reserved;                     /* 0x102B */
    u32  launch_phase;                      /* 0x102C M0-23: last completed step of the vendor launch sequence */
    u32  exit_read_calls;                   /* 0x1030 hv_host_read_phys budget of this exit (06 3.6) */
    u32  exit_read_bytes;                   /* 0x1034 */
    u64  exit_tsc;                          /* 0x1038 TSC at exit entry */
    u64  kpcr_base;                         /* 0x1040 guest GS base captured at launch (03 11.3) */
    HV_EXIT exit;                           /* 0x1048 */
    HV_STEP_STATE step;                     /* 0x1090 */
    HV_LAUNCH_FRAME launch;                 /* 0x1120 written by asm_hv_launch */
    HV_LAUNCH_DESC  launch_desc;            /* 0x11C0 */
    HV_CPU_STATS stats;                     /* 0x1270 */
    u64  root_pad0;                         /* 0x14F8 keeps devirt 16-byte aligned */
    HV_DEVIRT_IMAGE devirt;                 /* 0x1500 */
    HV_CRASH_RECORD crash;                  /* 0x1B80 */
    u8   root_pad[HV_VCPU_CTL_OFFSET - 0x21C0u];    /* 0x21C0 to the end of the page */

    /* ================= CTL: written by the control plane ============================== */
    volatile u32 state;                     /* 0x3000 HV_CPU_* */
    u32  launch_status;                     /* 0x3004 HV_STATUS of the last launch attempt */
    u32  launch_vendor_code;                /* 0x3008 detail for HV_REPORT.vendor_code (failed field, VM-instruction error, checker rule) */
    u32  launch_vendor_code2;               /* 0x300C */
    u8   vmxe_was_set_by_us;                /* 0x3010 Intel: cpu_disable clears CR4.VMXE only if cpu_enable set it */
    u8   ctl_reserved[7];                   /* 0x3011 */
    u8   ctl_pad[HV_VCPU_BYTES - 0x3018u];  /* 0x3018 to the end of the page */
} HV_VCPU;
HV_STATIC_ASSERT(sizeof(HV_VCPU) == HV_VCPU_BYTES);
HV_STATIC_ASSERT(HV_VCPU_BYTES == HV_VCPU_PAGES * HV_PAGE_SIZE);
/* RCB */
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, magic)            == 0x0000);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, index)            == 0x0004);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, g)                == 0x0010);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, ops)              == 0x0018);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, be)               == 0x0020);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host)             == 0x0060);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.cr3)         == 0x0060);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.rsp_top)     == 0x0068);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.gdtr)        == 0x0070);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.idtr)        == 0x0080);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.cs)          == 0x0090);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.ss)          == 0x0092);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host.tr)          == 0x0094);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, rcb_pad)          == 0x0100);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, host) + sizeof(HV_HOST_CPU) == HV_OFFSETOF(HV_VCPU, rcb_pad));
/* ROOT */
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, frame)            == HV_VCPU_ROOT_OFFSET);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, pending_root_nmi) == 0x1020);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, flight_head)      == 0x1024);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, first_entry_done) == 0x1028);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, fatal)            == 0x1029);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch_phase)     == 0x102C);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, kpcr_base)        == 0x1040);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, exit)             == 0x1048);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, step)             == 0x1090);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch)           == 0x1120);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch.gpr)       == 0x1120);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch.resume_rsp) == 0x11A0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch.resume_rip) == 0x11A8);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch.rflags)    == 0x11B0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch_desc)      == 0x11C0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, stats)            == 0x1270);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, devirt)           == 0x1500);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, devirt.r15)       == 0x1A00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, crash)            == 0x1B80);
HV_STATIC_ASSERT((HV_OFFSETOF(HV_VCPU, devirt) & 15u)   == 0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, root_pad)         == 0x21C0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, crash) + sizeof(HV_CRASH_RECORD) == HV_OFFSETOF(HV_VCPU, root_pad));
/* CTL */
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, state)            == HV_VCPU_CTL_OFFSET);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, launch_status)    == 0x3004);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, ctl_pad)          == 0x3018);

/* ====================================================================================== */
/*  HV_GLOBAL (03 5.2; M0-3, M0-23)                                                        */
/* ====================================================================================== */
/* HV_GLOBAL.flags */
#define HVG_QUIESCED            0x1u    /* 06 4.7 */
#define HVG_ORPHAN              0x2u    /* owner closed with HVS_KEEP_ON_CLOSE */
#define HVG_PROTECT_ACTIVE      0x4u    /* 06 6.4 level L2 on */

/* One instance, g_hv (src/core/session.c), in non-paged data. Fields marked [R] are read by
 * root; root writes only the epochs, fatal_cpus and event_seq (interlocked). */
typedef struct _HV_GLOBAL {
    volatile u32 session;                   /* [R] HV_SESSION_*. Changed with control_lock held, except FAULTED (interlocked exchange) */
    u32  vendor;                            /* [R] HV_VENDOR */
    const HV_PLAT *plat;                    /* set at DriverEntry, never changed */
    const HV_BACKEND_OPS *ops;              /* [R] chosen at DriverEntry, never changed; NULL on an unsupported vendor */
    void *control_lock;                     /* HV_LOCK_CONTROL: START/STOP/arm/disarm/scope/power (03 5.4) */
    void *drain_lock;                       /* HV_LOCK_DRAIN: one event consumer at a time */
    u32  cpu_count;                         /* [R] snapshot at START; the length of vcpus[] */
    u32  load_cpu_count;                    /* processors active at driver load (hot-add veto, 03 7.1 step 1) */
    HV_VCPU **vcpus;                        /* [R] cpu_count pointers; written before launch, cleared after destroy */
    u32  vcpus_pages;                       /* pages of the vcpus allocation */
    u32  env_class;                         /* HV_ENV_* (06 7.2) */
    u32  load_probe_status;                 /* HV_STATUS of the probe made at driver load */
    u32  flags;                             /* HVG_* */
    HV_CPU_PROBE    common;                 /* [R] merged probe */
    HV_BACKEND_PLAN plan;                   /* [R] immutable while RUNNING; plan.vendor_plan points at vendor_plan_buf */
    void *be_global;                        /* backend session data */
    HV_HOST_AS host_as;                     /* [R] */
    HV_NP      np;                          /* [R] */
    HV_ANALYSIS_OPS an;                     /* [R] copy of the analysis table in use */
    u64  system_cr3;                        /* captured in DriverEntry from the System process (03 6.1) */
    u64  hypercall_token;                   /* [R] per-session secret; never logged, never returned */
    u64  session_id;                        /* random, not secret */
    u64  cookie;                            /* session control cookie (06 2.1); never given to root */
    u32  hypercall_leaf;                    /* [R] per-session random CPUID leaf */
    volatile u32 fatal_cpus;                /* processors that entered hv_root_fatal */
    volatile s64 np_epoch;                  /* [R] bumped by every permission tightening (03 5.6) */
    volatile s64 cfg_epoch;                 /* [R] bumped by every intercept or filter change */
    volatile s64 guest_tlb_epoch;           /* [R] M0-23: bumped when a foreign TLB-flush hypercall is forwarded */
    volatile s64 event_seq;                 /* global HV_EVENT.seq source */
    u64  tsc_hz;                            /* 0 if unknown */
    HV_CFG_EPOCH cfg[2];                    /* root reads cfg[cfg_epoch & 1] */
    HV_START_CONFIG start_cfg;              /* the configuration of the running session */
    HV_REPORT last_report;                  /* last START or STOP outcome */
    u64  vendor_plan_buf[HV_VENDOR_PLAN_BYTES / 8]; /* M0-3: storage of plan.vendor_plan */
} HV_GLOBAL;

extern HV_GLOBAL g_hv;

/* ====================================================================================== */
/*  The CPUID channel, driver side (03 10.1, 06 3.2; M0-14)                                */
/* ====================================================================================== */
/* The assembly routine is the only instruction sequence in the driver that talks to root.
 * It loads EAX/ECX/RDX/R8/R9 from *in, executes CPUID with RBX preserved, stores
 * EAX/EBX/ECX/EDX to *out and clears RDX, R8 and R9 before returning so the token does not
 * stay in a register. On a processor that is not virtualized it returns ordinary CPUID data. */
typedef struct _HV_CALL_ARGS {
    u32 leaf;                       /* 0x00 -> EAX */
    u32 service;                    /* 0x04 -> ECX (HV_CALL_*) */
    u64 token;                      /* 0x08 -> RDX */
    u64 cpu;                        /* 0x10 -> R8: the caller's own dense processor index */
    u64 arg;                        /* 0x18 -> R9 */
} HV_CALL_ARGS;
typedef struct _HV_CALL_RESULT {
    u32 eax;                        /* 0x00 HV_STATUS */
    u32 ebx;                        /* 0x04 signature, low 32 bits */
    u32 ecx;                        /* 0x08 auxiliary value */
    u32 edx;                        /* 0x0C signature, high 32 bits */
} HV_CALL_RESULT;
HV_STATIC_ASSERT(sizeof(HV_CALL_ARGS) == 0x20);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_ARGS, leaf)    == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_ARGS, service) == 0x04);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_ARGS, token)   == 0x08);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_ARGS, cpu)     == 0x10);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_ARGS, arg)     == 0x18);
HV_STATIC_ASSERT(sizeof(HV_CALL_RESULT) == 0x10);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_RESULT, eax) == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_RESULT, ebx) == 0x04);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_RESULT, ecx) == 0x08);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CALL_RESULT, edx) == 0x0C);

/* ---- src/x86/asm_common.asm. HV-P1b: declared only; bodies in HV-P11. The user-mode tests
 *      link their own versions (07 2.4). ---- */
/* Capture the caller's state into v->launch, call hv_launch_dispatch, and return exactly
 * once with an HV_STATUS: HV_OK as the guest (resumed at asm_hv_launch_resume), or the
 * failure status still as host (03 7.2). DISPATCH_LEVEL on v's processor. */
u32  asm_hv_launch(HV_VCPU *v);
/* The guest entry label inside asm_hv_launch; referenced only for its address. */
void asm_hv_launch_resume(void);
void asm_hv_call(const HV_CALL_ARGS *in, HV_CALL_RESULT *out);

/* ====================================================================================== */
/*  Core functions                                                                         */
/* ====================================================================================== */
/* ---- src/core/probe.c (control plane) ---- */
/* Vendor of the executing processor from CPUID.0 through the platform table. */
u32       hv_detect_vendor(const HV_PLAT *plat);
/* DriverEntry: remember the platform, pick the backend, record the processor count, run the
 * load-time probe, move the session from UNLOADED to PROBED. Returns HV_OK when the driver
 * may stay loaded (also on an unsupported processor: QUERY then reports it). */
HV_STATUS hv_core_init(const HV_PLAT *plat);
/* Driver unload, session PROBED: release what hv_core_init took; session becomes UNLOADED. */
void      hv_core_fini(void);
/* START step 2 (03 7.1): probe every processor under affinity and build g->common. */
HV_STATUS hv_probe_all(HV_GLOBAL *g, HV_REPORT *report);

/* ---- src/core/session.c (control plane; takes control_lock itself) ---- */
/* START (03 7.1). `cfg` passed every check of 06 2.2. Always fills *report. */
HV_STATUS hv_session_start(const HV_START_CONFIG *cfg, HV_REPORT *report);
/* STOP (03 9.2, 06 2.5). `stop_flags` are HVSTOP_*. Always fills *report. */
HV_STATUS hv_session_stop(u32 stop_flags, HV_REPORT *report);
/* Snapshot for QUERY: interlocked reads only, takes no lock (06 2.1 item 6). Fills every
 * field of *out except rsp.size and role, which src/ioctl.c sets. */
void      hv_session_query(HV_QUERY_OUT *out);
/* Fill up to `count` records of the selected kind (06 2.6 DIAG; M0-23). */
HV_STATUS hv_session_diag(u32 kind, u32 cpu_first, u32 count, void *out, u32 out_cap, u32 *written, u32 *stride);

/* ---- src/core/vcpu.c (control plane) ---- */
HV_STATUS hv_vcpu_create(HV_GLOBAL *g, u32 index, HV_VCPU **out);
void      hv_vcpu_destroy(HV_GLOBAL *g, HV_VCPU *v);

/* ---- src/core/launch.c ---- */
/* DISPATCH_LEVEL on v's processor, interrupts enabled, v->state == ENABLED (03 7.2). Returns
 * HV_OK when the processor now runs as a guest. */
HV_STATUS hv_cpu_launch(HV_VCPU *v);
/* Called by asm_hv_launch in the launch context: capture v->launch_desc and v->kpcr_base,
 * then ops->cpu_launch(v, &v->launch). Returns only on failure. */
HV_STATUS hv_launch_dispatch(HV_VCPU *v);
/* Read the native state of the executing processor. src/core/host_cpu.c in the driver; the
 * test platform supplies its own. */
void      hv_launch_capture(HV_LAUNCH_DESC *desc, u64 *kpcr_base);

/* ---- src/core/unload.c ---- */
/* DISPATCH_LEVEL on v's processor (03 9.2 step 2): issue UNLOAD through the channel and
 * check the signature. HV_OK: the processor is native again. HV_ERR_NOT_VIRTUALIZED: it
 * already was. Anything else: the caller marks the processor FAULTED. */
HV_STATUS hv_cpu_unload(HV_VCPU *v);
/* Liveness probe (03 9.5): PING on v's processor. */
HV_STATUS hv_cpu_ping(HV_VCPU *v);
/* One channel call on the executing processor, with the leaf and token of the session.
 * Verifies the signature; *aux receives ECX. HV_ERR_NOT_VIRTUALIZED when the answer is not
 * ours (ordinary CPUID data). */
HV_STATUS hv_call(u32 service, u32 cpu, u64 arg, u32 *aux);
/* Keyed signature of 06 3.2: low 64 bits of a keyed hash over (service << 32) | cpu with
 * key (token, session_id). PURE (src/core/hypercall_check.c, HV-P4). */
u64       hv_signature(u64 token, u64 session_id, u32 service, u32 cpu);

/* ---- src/core/fatal_image.c (PURE; HV-P4) ---- */
/* Fill *img for the safe guest context of 03 11.3 step 3 from the launch-time state:
 * rip = thunk, cr3 = system_cr3, rsp = fatal_stack_top, rflags = 2, rcx/rdx/r8/r9 = code and
 * P1..P3 (P4 is stored by the caller on the fatal stack), kind = HV_DEVIRT_FATAL. */
void      hv_fatal_build_image(const HV_LAUNCH_DESC *desc, u64 kpcr_base, u64 system_cr3,
                               u64 thunk, u64 fatal_stack_top,
                               u64 code, u64 p1, u64 p2, u64 p3,
                               HV_DEVIRT_IMAGE *img);

/* ---- statistics both backends and core share (src/core/exit_core.c; ROOT) ---- */
/* Count one occurrence under `key` in a keyed table of v->stats (M0-23). */
void      hv_stat_keyed(HV_DIAG_KEYED *table, u32 key);

#endif /* ALETHEIA_HV_CORE_H */
