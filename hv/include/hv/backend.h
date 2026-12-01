/*
 * hv/backend.h -- the interface between the vendor-neutral core and a vendor backend.
 *
 * Owner: C (core). Class: PURE. Frozen at M0. Never edited by roles I or A.
 *
 * Source of every definition: design/03-architecture.md section 4, changed and extended by
 * decisions M0-1 to M0-25 of design/08-build-plan.md section 2 (where the two differ, 08
 * wins). Each departure from the text of 03 section 4 carries the decision id; the list is
 * in hv/requests/P1-decisions.md.
 *
 * The contract in three sentences. A backend exports exactly one symbol, a const
 * HV_BACKEND_OPS (g_hv_ops_intel or g_hv_ops_amd), and core reaches the backend only
 * through it. A backend reaches core only through the direct calls of section 6 below. The
 * two never share state except the structures named in this header and in hv/core.h.
 *
 * Context letters used below (03 4.4):
 *   P  PASSIVE_LEVEL control plane, any processor, may use kernel services.
 *   D  DISPATCH_LEVEL on the VCPU's own processor (core pinned the thread and raised).
 *   L  launch context: D with interrupts disabled by asm_hv_launch.
 *   R  root on the VCPU's own processor: after a VM exit, on the host stack, interrupts
 *      masked (Intel IF = 0; AMD GIF = 0 and IF = 0). The rules of 03 6.5 apply: no kernel
 *      API, no allocation, no blocking, no guest pointer dereferenced, bounded loops.
 *
 * HV-P1b status: every op of both backends is a stub that returns HV_ERR_NOT_IMPLEMENTED
 * (or does nothing where the op returns void). Nothing here has run on a processor.
 */
#ifndef ALETHEIA_HV_BACKEND_H
#define ALETHEIA_HV_BACKEND_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/plat.h"
#include "hv/np.h"
#include "abi/aletheia_hv_abi.h"

#define HV_BACKEND_ABI          1u      /* HV_BACKEND_OPS.abi; raised by any change to this header */

struct _HV_VCPU;            /* hv/core.h */
struct _HV_LAUNCH_FRAME;    /* hv/core.h */
struct _HV_CRASH_RECORD;    /* hv/fatal.h */
struct _HV_CFG_EPOCH;       /* hv/core.h */

/* ====================================================================================== */
/*  1. Basic types (03 4.1)                                                                */
/* ====================================================================================== */

/* HV_VENDOR is defined in the ABI header (it is reported by QUERY). */

/* What core tells the backend to do after hv_core_exit. Which values are legal for which
 * exit class, and what each obliges the backend to do, is the table in section 5.
 * There is no "fatal" action: hv_root_fatal does not return. */
typedef enum _HV_ACTION {
    HV_ACT_ADVANCE  = 0,    /* the exiting instruction is complete: call ops->advance_rip */
    HV_ACT_RETRY    = 1,    /* resume at the current guest RIP (core may have changed it with reg_set) */
    HV_ACT_INJECTED = 2,    /* core queued an event with ops->inject; do not advance */
    HV_ACT_STEP     = 3,    /* core armed a single step with ops->step_arm; resume without advancing */
    HV_ACT_DEVIRT   = 4     /* devirtualize this CPU (UNLOAD service); does not resume */
} HV_ACTION;

/* Guest permission on a nested-page mapping, abstract; the format maps it to entry bits. */
#define HV_PERM_R               1u
#define HV_PERM_W               2u
#define HV_PERM_X               4u
#define HV_PERM_RWX             7u
/* M0-10: valid only in HV_EXIT.u.np.perm_present, when the backend cannot tell what the
 * entry allowed (AMD). Core never depends on perm_present. */
#define HV_PERM_UNKNOWN         0x80u

/* Operands of ops->reg_get / ops->reg_set. All values are 64 bits wide. The general
 * registers are not here: they are in HV_EXIT_FRAME. */
typedef enum _HV_REG {
    HVR_RIP = 0,
    HVR_RSP,
    HVR_RFLAGS,
    HVR_CR0,
    HVR_CR2,
    HVR_CR3,
    HVR_CR4,                /* M0-13: the guest-visible value (Intel: VMXE as the guest set it) */
    HVR_DR6,
    HVR_DR7,
    HVR_EFER_REAL,          /* the value the hardware runs the guest with */
    HVR_EFER_SHADOW,        /* the value the guest believes; setting it recomputes HVR_EFER_REAL */
    HVR_FS_BASE,
    HVR_GS_BASE,
    HVR_KERNEL_GS_BASE,
    HVR_STAR,
    HVR_LSTAR,
    HVR_CSTAR,
    HVR_SFMASK,
    HVR_CS_SEL,
    HVR_SS_SEL,
    HVR_CPL,                /* read only: reg_set of it is a backend assertion failure */
    HVR_INTR_SHADOW,        /* nonzero while an STI / MOV-SS shadow is active; reg_set(0) clears it */
    /* Added in HV-P1b (not in 03 4.1): the remaining MSRs that the hardware switches with
     * the guest. Core may not touch the real MSR for these in root (04 8.5), so a trapped
     * access needs a register operand. */
    HVR_PAT,
    HVR_DEBUGCTL,
    HVR_SYSENTER_CS,
    HVR_SYSENTER_ESP,
    HVR_SYSENTER_EIP,
    HVR_COUNT
} HV_REG;

/* An event for ops->inject: delivered at the next entry. */
#define HV_EVT_EXCEPTION        1u      /* hardware exception (fault or trap) */
#define HV_EVT_NMI              2u
#define HV_EVT_EXT_INTR         3u
#define HV_EVT_SOFT_INT         4u      /* INT n; needs ins_len */
#define HV_EVT_SOFT_EXCEPTION   5u      /* INT3 / INTO; needs ins_len */
typedef struct _HV_INJECT {
    u8  vector;
    u8  type;               /* HV_EVT_* */
    u8  has_error_code;
    u8  ins_len;            /* HV_EVT_SOFT_INT and HV_EVT_SOFT_EXCEPTION only, else 0 */
    u32 error_code;
    u64 cr2;                /* written to guest CR2 when vector == 14 */
} HV_INJECT;
HV_STATIC_ASSERT(sizeof(HV_INJECT) == 16);

/* ====================================================================================== */
/*  2. The register frame (03 4.3, 8.1)                                                    */
/* ====================================================================================== */

/* Guest general registers as the exit stubs store them. Guest RSP is not here: it is
 * reachable only through ops->reg_get(HVR_RSP). Field order is what the assembly uses. */
typedef struct _GUEST_REGISTERS {
    u64 rax;                /* 0x00 */
    u64 rcx;                /* 0x08 */
    u64 rdx;                /* 0x10 */
    u64 rbx;                /* 0x18 */
    u64 rsp_unused;         /* 0x20  keeps the architectural register numbering; never guest RSP */
    u64 rbp;                /* 0x28 */
    u64 rsi;                /* 0x30 */
    u64 rdi;                /* 0x38 */
    u64 r8;                 /* 0x40 */
    u64 r9;                 /* 0x48 */
    u64 r10;                /* 0x50 */
    u64 r11;                /* 0x58 */
    u64 r12;                /* 0x60 */
    u64 r13;                /* 0x68 */
    u64 r14;                /* 0x70 */
    u64 r15;                /* 0x78 */
} GUEST_REGISTERS;
HV_STATIC_ASSERT(sizeof(GUEST_REGISTERS) == 0x80);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rax)        == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rcx)        == 0x08);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rdx)        == 0x10);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rbx)        == 0x18);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rsp_unused) == 0x20);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rbp)        == 0x28);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rsi)        == 0x30);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, rdi)        == 0x38);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r8)         == 0x40);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r9)         == 0x48);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r10)        == 0x50);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r11)        == 0x58);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r12)        == 0x60);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r13)        == 0x68);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r14)        == 0x70);
HV_STATIC_ASSERT(HV_OFFSETOF(GUEST_REGISTERS, r15)        == 0x78);

/* Index of a general register in the architectural encoding (RAX = 0 .. R15 = 15); also the
 * index of its slot in GUEST_REGISTERS when the struct is read as u64[16]. */
enum HV_GPR_INDEX {
    HV_GPR_RAX = 0, HV_GPR_RCX, HV_GPR_RDX, HV_GPR_RBX, HV_GPR_RSP, HV_GPR_RBP, HV_GPR_RSI, HV_GPR_RDI,
    HV_GPR_R8, HV_GPR_R9, HV_GPR_R10, HV_GPR_R11, HV_GPR_R12, HV_GPR_R13, HV_GPR_R14, HV_GPR_R15
};

/* Built by the vendor exit stub on the host stack, directly above the 32-byte shadow area.
 * RSP at the call into the dispatcher is HOST_RSP - HV_FRAME_TOTAL. RAX is always valid in
 * the frame: on AMD the dispatcher copies it in from the VMCB before core sees the frame and
 * back to the VMCB afterwards. */
typedef struct _HV_EXIT_FRAME {
    GUEST_REGISTERS gpr;    /* 0x00 */
    u8   xmm[6][16];        /* 0x80  XMM0..XMM5 as of the exit */
    u32  mxcsr;             /* 0xE0  guest MXCSR as of the exit */
    u32  pad[3];            /* 0xE4  pad[0] is scratch for the stub (default MXCSR load) */
} HV_EXIT_FRAME;
#define HV_FRAME_SIZE           0xF0u
#define HV_FRAME_SHADOW         0x20u
#define HV_FRAME_TOTAL          0x110u  /* shadow + frame; a multiple of 16 */
#define HV_MXCSR_DEFAULT        0x1F80u
HV_STATIC_ASSERT(sizeof(HV_EXIT_FRAME) == HV_FRAME_SIZE);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT_FRAME, gpr)   == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT_FRAME, xmm)   == 0x80);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT_FRAME, mxcsr) == 0xE0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT_FRAME, pad)   == 0xE4);
HV_STATIC_ASSERT(HV_FRAME_SHADOW + HV_FRAME_SIZE == HV_FRAME_TOTAL);
HV_STATIC_ASSERT((HV_FRAME_TOTAL & 15u) == 0);

/* ====================================================================================== */
/*  3. Probe, start configuration, plan (03 4.2)                                           */
/* ====================================================================================== */

/* HV_CPU_PROBE.refusal: conditions under which START refuses by name (03 7.1 step 2,
 * 12.1; M0-8 adds the last two). Each has a status of the same name in the ABI header. */
#define HV_REFUSE_ALREADY_IN_USE    0x00000001u /* CR4.VMXE / EFER.SVME already set */
#define HV_REFUSE_LOCKED_OFF        0x00000002u /* feature control / VM_CR says disabled */
#define HV_REFUSE_CET_ACTIVE        0x00000004u
#define HV_REFUSE_LA57_ACTIVE       0x00000008u
#define HV_REFUSE_FORCED_CONTROL    0x00000010u /* Intel: a forced-on control has no handler */
#define HV_REFUSE_SME_ACTIVE        0x00000020u /* M0-8 (AMD) */
#define HV_REFUSE_NXE_OFF           0x00000040u /* M0-8 (AMD) */
#define HV_REFUSE_KNOWN_MASK        0x0000007Fu

#define HV_VENDOR_CAPS_WORDS        16u

/* Produced on each processor by ops->probe_cpu. */
typedef struct _HV_CPU_PROBE {
    u32  vendor;                    /* 0x00 HV_VENDOR */
    u32  family_model_stepping;     /* 0x04 CPUID.1 EAX; diagnostics only, no logic depends on it */
    u8   maxphyaddr;                /* 0x08 CPUID 80000008h EAX[7:0]; 36 if the leaf is absent */
    u8   parent_present;            /* 0x09 CPUID.1 ECX[31] */
    u8   parent_kind;               /* 0x0A HV_PARENT_*; policy default only */
    u8   already_in_use;            /* 0x0B 1 if `refusal` has ALREADY_IN_USE or LOCKED_OFF */
    u32  refusal;                   /* 0x0C HV_REFUSE_* mask */
    u64  features;                  /* 0x10 HV_F_* this processor offers */
    u32  asid_or_vpid_count;        /* 0x18 AMD NASID; Intel 65536 if VPID is offered, else 0 */
    u32  reserved;                  /* 0x1C */
    u64  xcr0_supported;            /* 0x20 CPUID.(0Dh,0) EDX:EAX (HV-P1b addition: core validates XSETBV) */
    u64  forced_on;                 /* 0x28 backend-defined. Intel: bit i = row i of the backend forced-control
                                            table is forced on and handled (04 4.5). AMD: 0. Core only logs it */
    u64  vendor_caps[HV_VENDOR_CAPS_WORDS]; /* 0x30 raw capability words, backend-defined; core does not interpret them */
} HV_CPU_PROBE;
HV_STATIC_ASSERT(sizeof(HV_CPU_PROBE) == 0xB0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CPU_PROBE, features) == 0x10);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_CPU_PROBE, vendor_caps) == 0x30);

/* The validated START request as core and the backends see it. src/ioctl.c builds it from
 * HV_START_IN (and HV_START_TEST) after every check of 06 2.2; defaults are already applied,
 * so no field is "0 = default" here. */
typedef struct _HV_START_CONFIG {
    u32 abi_version;                /* the client's HV_REQ_HDR.abi */
    u32 flags;                      /* HVS_* (ABI header). The test bits are 0 unless HV_TEST_HOOKS */
    u32 max_watch_pages;
    u32 split_pool_pages;
    u32 ring_records;               /* per CPU, power of two */
    u32 snapshot_slots;
    u32 hook_pool_pages;
    u32 hide_level;                 /* 0..3 */
    u64 session_budget_events;
    u32 ack_flags;                  /* HV_ACK_* as accepted */
    u32 env_class;                  /* HV_ENV_* at START */
    HV_START_TEST test;             /* all zero unless HVS_TEST_BLOCK and HV_TEST_HOOKS (M0-8) */
} HV_START_CONFIG;
HV_STATIC_ASSERT(sizeof(HV_START_CONFIG) == 48 + sizeof(HV_START_TEST));

/* One row of the CPUID rule table. Core (src/core/cpuid_policy.c) applies, to the native
 * result of a leaf that matches, out = (native & and_mask[i]) | or_mask[i] for i = EAX, EBX,
 * ECX, EDX. The first matching row wins; a leaf no row matches passes through unchanged.
 * The session channel leaf never appears in a table. */
#define HV_CPUIDR_SUBLEAF       1u      /* match `subleaf` as well; otherwise any subleaf */
typedef struct _HV_CPUID_RULE {
    u32 leaf_first;                 /* inclusive */
    u32 leaf_last;                  /* inclusive */
    u32 subleaf;
    u32 flags;                      /* HV_CPUIDR_* */
    u32 and_mask[4];                /* EAX, EBX, ECX, EDX */
    u32 or_mask[4];
} HV_CPUID_RULE;
HV_STATIC_ASSERT(sizeof(HV_CPUID_RULE) == 48);

/* One row of the vendor MSR rule table (M0-25). Core (src/core/msr_policy.c) consults the
 * backend rows before its own vendor-neutral table, so core contains no vendor MSR number.
 * The first row whose range contains the index decides. Only MSRs that reach core are
 * governed: the AMD backend handles EFER, VM_CR and VM_HSAVE_PA itself (05 8.2). */
#define HV_MSRA_GP              0u      /* inject #GP(0) */
#define HV_MSRA_PASS            1u      /* perform the access on the real MSR with hv_rdmsr_safe / hv_wrmsr_safe; a fault becomes #GP(0) */
#define HV_MSRA_MASKED          2u      /* read only: value = (real & and_mask) | or_mask, real read with hv_rdmsr_safe */
#define HV_MSRA_IGNORE          3u      /* write only: drop the write and complete the instruction */
typedef struct _HV_MSR_RULE {
    u32 first;                      /* inclusive MSR index range */
    u32 last;
    u8  on_read;                    /* HV_MSRA_GP, _PASS or _MASKED */
    u8  on_write;                   /* HV_MSRA_GP, _PASS or _IGNORE */
    u8  reserved[6];
    u64 and_mask;                   /* HV_MSRA_MASKED */
    u64 or_mask;
} HV_MSR_RULE;
HV_STATIC_ASSERT(sizeof(HV_MSR_RULE) == 32);

/* HV_BACKEND_PLAN.intercept_set: what the backend must intercept from the first entry. */
#define HV_ICPT_CPUID               0x0001ull   /* always (the channel and the CPUID policy) */
#define HV_ICPT_MSR                 0x0002ull   /* MSR bitmap / MSRPM in use; absent only with HVS_BRINGUP_MIN */
#define HV_ICPT_SHUTDOWN            0x0004ull
#define HV_ICPT_NESTED_VIRT_INSN    0x0008ull   /* VMX / SVM instructions */
#define HV_ICPT_FOREIGN_HYPERCALL   0x0010ull   /* AMD VMMCALL intercept; Intel VMCALL always exits */
#define HV_ICPT_CR3_LOAD            0x0020ull
#define HV_ICPT_UD                  0x0040ull
#define HV_ICPT_BP                  0x0080ull
#define HV_ICPT_DB                  0x0100ull
#define HV_ICPT_MSR_EFER            0x0200ull

/* HV_BACKEND_PLAN.foreign_hypercall_policy (03 12.3; M0-15). VMCALL / VMMCALL are never
 * ours. */
#define HV_FHC_UD               1u      /* intercept, inject #UD. Default without a parent */
#define HV_FHC_FORWARD          2u      /* intercept; re-execute in root for a CPL 0 caller, #UD for CPL 3. Default with a parent, both vendors */
#define HV_FHC_PASS             3u      /* AMD only, diagnostic (HVS_FHC_PASS): intercept off */

#define HV_VENDOR_PLAN_BYTES    1024u

/* Produced by ops->plan from the merged probe; immutable while the session exists. */
typedef struct _HV_BACKEND_PLAN {
    u64  enabled_features;          /* subset of HV_F_* actually turned on */
    u32  np_levels;                 /* 4; 0 when nested paging is off (HVS_NP_OFF) */
    u32  np_leaf_max_level;         /* 3 if 1 GiB leaves are usable, else 2 */
    u64  np_coverage_bytes;         /* 03 5.5; 0 when nested paging is off */
    u32  asid_or_vpid;              /* the value every CPU uses (1), or 0 = off */
    u32  foreign_hypercall_policy;  /* HV_FHC_* */
    u64  intercept_set;             /* HV_ICPT_* */
    const HV_CPUID_RULE *cpuid_rules;   /* vendor part of the CPUID table; static const data of the backend */
    const HV_MSR_RULE   *msr_rules;     /* M0-25; static const data of the backend; may be NULL when n_msr_rules == 0 */
    u32  n_cpuid_rules;
    u32  n_msr_rules;
    /* M0-3. Backend-private part of the plan (adjusted control words, merged capability
     * words, ...). Storage belongs to the caller of ops->plan: on entry `vendor_plan` points
     * to a zeroed, 16-byte aligned buffer of `vendor_plan_cap` bytes and `vendor_plan_size`
     * is 0. The backend writes its blob through HV_PLAN_VENDOR_BUF, sets vendor_plan_size
     * (<= vendor_plan_cap) and changes neither the pointer nor the capacity. The blob holds
     * no pointer. Core stores it beside the plan (HV_GLOBAL.vendor_plan_buf) and never
     * interprets it. */
    const void *vendor_plan;
    u32  vendor_plan_size;
    u32  vendor_plan_cap;
} HV_BACKEND_PLAN;
#define HV_PLAN_VENDOR_BUF(plan)    ((void *)(u64)(plan)->vendor_plan)

/* ====================================================================================== */
/*  4. Exit description (03 4.3)                                                           */
/* ====================================================================================== */
typedef enum _HV_EXIT_CLASS {
    HVX_CPUID               = 1,
    HVX_NP_FAULT            = 2,
    HVX_MSR                 = 3,
    HVX_CR3_LOAD            = 4,    /* M0-13: may arrive at any time (a parent can force CR3-load exiting) */
    HVX_EXCEPTION           = 5,
    HVX_STEP_DONE           = 6,
    HVX_XSETBV              = 7,
    HVX_NESTED_VIRT_INSN    = 8,    /* a VMX or SVM instruction in the guest */
    HVX_FOREIGN_HYPERCALL   = 9,    /* M0-10: Intel VMCALL; AMD VMMCALL (intercept on) */
    HVX_INTR_WINDOW         = 10,   /* internal to a backend; never passed to hv_core_exit */
    HVX_CLASS_COUNT         = 11
} HV_EXIT_CLASS;
HV_STATIC_ASSERT(HVX_CLASS_COUNT <= HV_DIAG_EXIT_CLASSES);

/* HV_EXIT.flags */
#define HVXF_VECTORING_VALID        0x01u   /* an event was being delivered when the exit happened (03 8.5) */
#define HVXF_NMI_UNBLOCKED          0x02u   /* Intel: NMI unblocking by IRET reported by the exit */
#define HVXF_FIRST_ENTRY_FAILED     0x04u   /* the first entry of this CPU failed (abort-launch, 03 7.5) */
#define HVXF_CR3_VALID              0x08u   /* HV_EXIT.cr3 is filled */
#define HVXF_CPL_VALID              0x10u   /* HV_EXIT.cpl is filled */

/* What the backend fills, by class (M0-13). `cls`, `flags`, `rip`, `raw_reason`, `raw_qual`
 * and `raw_aux` are always filled. Fields not listed for a class are zero.
 *
 *   class                  ins_len   cr3   cpl   union member
 *   HVX_CPUID              valid     -     -     cpuid   (core reads CPL with reg_get only when the leaf matches)
 *   HVX_NP_FAULT           -         valid valid np
 *   HVX_MSR                valid     -     valid msr
 *   HVX_CR3_LOAD           valid     valid -     cr3     (HV_EXIT.cr3 is the value before the load)
 *   HVX_EXCEPTION          if known  valid valid exc     (ins_len_valid only for INT3 / INTO)
 *   HVX_STEP_DONE          -         valid -     (none)
 *   HVX_XSETBV             valid     -     valid xsetbv
 *   HVX_NESTED_VIRT_INSN   valid     -     -     (none)
 *   HVX_FOREIGN_HYPERCALL  valid     -     valid (none)  (arguments are in the frame)
 *
 * "valid" for ins_len means ins_len_valid == 1 and 1 <= ins_len <= 15 (AMD: derived from
 * nRIP - RIP). HVXF_CR3_VALID and HVXF_CPL_VALID are set exactly when the table says valid.
 * A backend does not pre-filter by privilege: it reports the exit and core decides. */
typedef struct _HV_EXIT {
    u32 cls;                        /* 0x00 HV_EXIT_CLASS */
    u32 flags;                      /* 0x04 HVXF_* */
    u64 rip;                        /* 0x08 guest RIP of the exiting instruction or event */
    u64 cr3;                        /* 0x10 guest CR3 masked to bits 51:12 (PCID and bit 63 stripped) */
    u8  cpl;                        /* 0x18 */
    u8  ins_len;                    /* 0x19 */
    u8  ins_len_valid;              /* 0x1A */
    u8  pad;                        /* 0x1B */
    u32 raw_reason;                 /* 0x1C Intel: exit reason word (basic | flags); AMD: exit code, low 32 bits */
    u64 raw_qual;                   /* 0x20 Intel: exit qualification; AMD: EXITINFO1 */
    u64 raw_aux;                    /* 0x28 Intel: VM-exit instruction information; AMD: EXITINFO2 */
    union {                         /* 0x30 */
        struct { u32 leaf; u32 subleaf; }                               cpuid;
        struct { u64 gpa; u64 gla;
                 u8 access;             /* exactly one of HV_PERM_R / _W / _X */
                 u8 perm_present;       /* HV_PERM_* the entry had, or HV_PERM_UNKNOWN (M0-10) */
                 u8 gla_valid;
                 u8 paging_struct;      /* the fault was on a guest page-table access, not on the final translation */
                 u8 nmi_unblocked;
                 u8 pad[3]; }                                           np;
        struct { u32 index; u8 is_write; u8 pad[3]; u64 value; }        msr;     /* value: EDX:EAX of a write; 0 for a read */
        struct { u64 new_cr3; }                                         cr3;     /* raw value written, bit 63 included */
        struct { u8 vector; u8 has_ec; u8 pad[2]; u32 ec; u64 aux; }    exc;     /* aux: CR2 for #PF, DR6 for #DB */
        struct { u32 ecx; u32 pad; u64 value; }                         xsetbv;
        u64 raw[3];
    } u;
} HV_EXIT;
HV_STATIC_ASSERT(sizeof(HV_EXIT) == 0x48);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT, rip) == 0x08);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT, cpl) == 0x18);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT, raw_reason) == 0x1C);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_EXIT, u) == 0x30);

/* ====================================================================================== */
/*  5. What an action obliges the backend to do                                            */
/* ====================================================================================== */
/*
 * hv_core_exit(v, x) returns one HV_ACTION. Legal values per class, and what the backend
 * does next:
 *
 *   HVX_CPUID
 *     ADVANCE   core stored EAX..EDX, zero-extended, in frame->gpr (policy result or channel
 *               result). Backend: advance_rip.
 *     DEVIRT    the UNLOAD service. Core stored the complete result in the frame: rax =
 *               HV_OK, rbx = low and rdx = high 32 bits of the signature, rcx = 0 (M0-11,
 *               M0-14). Backend: build HV_DEVIRT_IMAGE from the frame and the vendor state
 *               with rip = the instruction after the CPUID, and leave through its tail.
 *   HVX_NP_FAULT
 *     RETRY     resolved (or stale); resume at the same RIP.
 *     STEP      resolved for exactly one instruction; step_arm was called.
 *   HVX_MSR
 *     ADVANCE   read: core stored the value in frame->gpr.rax / rdx (zero-extended halves).
 *               write: core applied it (real MSR through hv_wrmsr_safe, or reg_set).
 *               Backend: advance_rip. The backend never executes a guest-chosen RDMSR/WRMSR.
 *     INJECTED  #GP(0) queued.
 *   HVX_CR3_LOAD
 *     ADVANCE   always. Backend: perform the load of u.cr3.new_cr3 by its own rule (PCID,
 *               bit 63, guest TLB invalidation), then advance_rip.
 *   HVX_EXCEPTION
 *     RETRY     consumed or emulated (core changed guest state with reg_set), or nothing to
 *               do; resume at the current guest RIP.
 *     ADVANCE   legal only when x->ins_len_valid: the instruction that raised the exception
 *               is to be skipped.
 *     INJECTED  the exception (or another event) was queued for the guest.
 *     STEP      as for HVX_NP_FAULT.
 *   HVX_STEP_DONE
 *     RETRY     always (core revoked the grants of the step).
 *   HVX_XSETBV
 *     ADVANCE   core validated privilege, CR4.OSXSAVE and the value. Backend: execute XSETBV
 *               with u.xsetbv.ecx / value, then advance_rip.
 *     INJECTED  #GP(0) or #UD queued.
 *   HVX_NESTED_VIRT_INSN
 *     INJECTED  #UD queued.
 *   HVX_FOREIGN_HYPERCALL
 *     ADVANCE   forward: re-execute the instruction in root with the guest registers of the
 *               frame (XMM0-5 included), store the results back, then advance_rip. If the
 *               re-execution itself fails (VMfail on Intel), inject #UD and do not advance.
 *     INJECTED  #UD queued (CPL != 0, or policy HV_FHC_UD).
 *
 * Any other combination is a core bug; the backend treats it as HV_FATAL_EVENT_STATE.
 * After applying the action the backend applies the vectoring rule of 03 8.5.
 */

/* ====================================================================================== */
/*  6. Core services a backend may call (03 4.5)                                           */
/* ====================================================================================== */
/* ROOT unless stated. Also callable from root, declared elsewhere:
 *   hv_root_fatal                      hv/fatal.h
 *   hv_flight                          hv/flight.h
 *   hv_host_read_phys                  hv/host.h
 *   hv_ev_emit                         hv/events.h
 *   hv_np_walk_entries                 hv/np.h (M0-12)
 */

/* The single callback from a backend into core for an exit; `x` is &v->exit.
 *
 * What the vendor exit wrapper (vmx_exit_dispatch, svm_exit_dispatch) does around it, in
 * this order (03 8.3, 8.4). Fields are those of HV_VCPU, section ROOT:
 *   1. v->frame = frame; v->exit_tsc = TSC; v->exit_read_calls = v->exit_read_bytes = 0;
 *      v->stats.exits_total++. Assert v->magic and v->index.
 *   2. The three epoch checks below.
 *   3. Read the exit reason or code. A failed entry: the abort-launch rule when
 *      !v->first_entry_done, otherwise HV_FATAL_ENTRY_FAILURE. Then set v->first_entry_done.
 *   4. Exits that are private to the backend (interrupt window, forced-on controls, ...) are
 *      handled here and never reach core.
 *   5. Fill every field of v->exit that the table in section 4 lists for the class, and
 *      zero the rest. Open a flight record with hv_flight.
 *   6. a = hv_core_exit(v, &v->exit). Core counts v->stats.exits_by_class[cls].
 *   7. Apply `a` as section 5 says, then the vectoring rule of 03 8.5.
 *   8. Return 0 to resume, or 1 when HV_DEVIRT_IMAGE is filled.
 * A backend never writes v->state (control plane) and never reads a field of section CTL to
 * decide control flow. */
HV_ACTION hv_core_exit(struct _HV_VCPU *v, const HV_EXIT *x);

/* Epochs (03 5.6; M0-23). At the top of every exit wrapper the backend does, for each:
 *   e = hv_*_epoch_read(); if (v->seen_* != e) { <apply>; v->seen_* = e; }
 * loading e BEFORE applying, so a change that races with the application is seen again.
 *   np_epoch         apply = ops->np_flush(v, HV_FLUSH_THIS)
 *   cfg_epoch        apply = ops->cfg_apply(v, hv_cfg_current())
 *   guest_tlb_epoch  apply = ops->np_flush(v, HV_FLUSH_THIS)   (bumped by core when it lets
 *                    a foreign TLB-flush hypercall be forwarded) */
u64 hv_epoch_read(void);                /* np_epoch */
u64 hv_cfg_epoch_read(void);
u64 hv_guest_tlb_epoch_read(void);
const struct _HV_CFG_EPOCH *hv_cfg_current(void);

/* MSR access that cannot fault root: a #GP is caught by the fixup table of the private IDT
 * (03 6.3) and reported as a nonzero return, with *value set to 0 for a read. */
int hv_rdmsr_safe(u32 index, u64 *value);
int hv_wrmsr_safe(u32 index, u64 value);

/* P. The platform table of the session (the driver's g_hv_plat_km, or the test platform).
 * Valid from DriverEntry on. A backend allocates and frees only through it. */
const HV_PLAT *hv_plat(void);

/* P. Register physical pages the backend allocated (VMXON region, VMCS, VMCB, HSAVE, MSR
 * and I/O bitmaps) in the session set of 06 6.2, so the root reader and READ_GPA refuse
 * them. Called from global_create and cpu_create; core empties the set when the session is
 * freed. `cls` is HV_PCLASS_*, `object` is HV_POBJ_BACKEND_*. */
HV_STATUS hv_pa_register(u64 pa, u32 pages, u32 cls, u32 object);

/* ====================================================================================== */
/*  7. Nested-page entry format (03 4.4; M0-2)                                             */
/* ====================================================================================== */
#define HV_NP_BADENTRY          0xFFFFFFFFFFFFFFFFull   /* never a legal entry in either format */
/* HV_NP_FORMAT.caps: what the format can express at all. Static. */
#define HV_NPF_EXEC_ONLY        0x1u    /* an entry can grant X without R (EPT). Whether it may is decided per call, below */
#define HV_NPF_AD_BITS          0x2u    /* the format has accessed/dirty bits */

/* Pure functions over 64-bit entries; compiled and tested in user mode. `level`: 1 = 4 KiB,
 * 2 = 2 MiB, 3 = 1 GiB, 4 = PML4. `perm` is an HV_PERM_* mask.
 *
 * Legal permissions. 0 (no access) is legal everywhere (M0-2; NPT encodes it with a
 * software bit so the entry is still recognised as ours). W without R is never legal.
 * X without R is legal only in entry_with_perm, only when the format has HV_NPF_EXEC_ONLY
 * and the caller passes HV_F_NP_EXEC_ONLY in enabled_features. leaf_entry never produces
 * X without R. An illegal request returns HV_NP_BADENTRY, which is never stored. */
typedef struct _HV_NP_FORMAT {
    u32  caps;                                                  /* HV_NPF_* */
    u32  reserved;
    u64 (*table_entry)(u64 child_pa);                           /* non-leaf entry granting everything */
    u64 (*leaf_entry)(u32 level, u64 pa, u32 perm, u32 memtype);/* level 1..3; memtype HV_MT_* (NPT ignores it) */
    u32 (*entry_perm)(u64 e);                                   /* HV_PERM_* mask of a present-or-ours entry */
    u64 (*entry_with_perm)(u64 e, u32 perm, u64 enabled_features); /* M0-2: same entry, new permission */
    int (*present)(u64 e);                                      /* nonzero if the entry maps or points to something, including a perm-0 leaf of ours */
    int (*is_leaf)(u64 e, u32 level);
    u64 (*pa)(u64 e);                                           /* bits 51:12 of the address field; the caller masks by level */
    u64 (*root_value)(u64 pml4_pa);                             /* EPTP (write-back, 4-level walk, A/D off) or nested CR3 */
} HV_NP_FORMAT;

/* ====================================================================================== */
/*  8. The ops table (03 4.4; M0-1, M0-3, M0-4, M0-7, M0-11, M0-13, M0-25)                 */
/* ====================================================================================== */
#define HV_FLUSH_THIS           1u      /* every cached translation of this CPU's guest context, nested and guest-linear */
#define HV_FLUSH_ALL            2u      /* every context (INVEPT + INVVPID all-context; flush all ASIDs) */

/* set_syscall_segments modes (M0-7): which flat descriptors to load into guest CS and SS. */
#define HV_SYSSEG_SYSCALL       1u      /* CS: 64-bit code, DPL 0; SS: data, DPL 0; CPL becomes 0 */
#define HV_SYSSEG_SYSRET64      2u      /* CS: 64-bit code, DPL 3; SS: data, DPL 3; CPL becomes 3 */
#define HV_SYSSEG_SYSRET32      3u      /* CS: 32-bit code, DPL 3; SS: data, DPL 3; CPL becomes 3 */

typedef struct _HV_BACKEND_OPS {
    u32         abi;                /* HV_BACKEND_ABI; core refuses any other value at DriverEntry */
    u32         vendor;             /* HV_VENDOR_INTEL or HV_VENDOR_AMD */
    const char *name;               /* "intel-vtx", "amd-svm" */

    /* ---- A. Probe and plan. No machine effect. ---- */

    /* P, on the target processor (core pinned the thread). Read-only CPUID and MSR reads,
     * with SEH around RDMSR; lives in a PASSIVE object, never a ROOT one (03 15.2).
     * Fills every field of *out. A processor that lacks a required feature is not an error:
     * the op returns HV_OK with HV_F_REQUIRED_OK clear. It returns an error only when the
     * processor cannot be described at all (HV_ERR_UNSUPPORTED_VENDOR). */
    HV_STATUS (*probe_cpu)(HV_CPU_PROBE *out);

    /* P, pure (M0-3). Core builds the merged probe: it copies processor 0's probe to *acc,
     * then for each further processor in index order merges the generic fields itself
     * (features AND; refusal OR; already_in_use OR; maxphyaddr, asid_or_vpid_count min;
     * xcr0_supported AND; forced_on OR; vendor, parent_present, parent_kind must be equal)
     * and then calls probe_merge(acc, cpu) so the backend merges vendor_caps[] by its own
     * rule. The op may also clear feature bits or set refusal bits in *acc. It returns
     * HV_ERR_CPU_MISMATCH when the two processors cannot run one configuration (core adds
     * the processor index to the report). It keeps no state of its own. */
    HV_STATUS (*probe_merge)(HV_CPU_PROBE *acc, const HV_CPU_PROBE *cpu);

    /* P, pure, user-mode testable: same inputs give the same output, no side effect, no
     * static state. `common` is the merged probe. Storage rule for the vendor part: see
     * HV_BACKEND_PLAN. Fails with HV_ERR_NO_VT / NO_SVM / NO_EPT / NO_NPT /
     * HV_ERR_CAP_UNAVAILABLE / the status of a refusal bit; the detail goes in
     * common->vendor_caps as the backend documents. */
    HV_STATUS (*plan)(const HV_CPU_PROBE *common, const HV_START_CONFIG *cfg, HV_BACKEND_PLAN *out);

    /* ---- B. Allocation. Everything is allocated here, before any processor is enabled,
     *         through hv_plat() (never by a kernel call of its own, so the tests and the
     *         fail_alloc_n hook can count and fail allocations). ---- */

    /* P. Session-wide backend data: MSR bitmap, or MSRPM and IOPM; Intel also builds its
     * HV_MEMTYPE_MAP here. *be_global is NULL on failure. */
    HV_STATUS (*global_create)(const HV_BACKEND_PLAN *plan, void **be_global);
    /* P. After every processor is DISABLED. NULL is ignored. */
    void      (*global_destroy)(void *be_global);
    /* P, pure (M0-1). The memory-type map core passes to hv_np_build, owned by be_global and
     * valid until global_destroy. AMD returns NULL. */
    const HV_MEMTYPE_MAP *(*memtype_map)(void *be_global);
    /* P. Per-processor backend data (VMXON region and VMCS; or VMCB, host VMCB, safe VMCB
     * and HSAVE, M0-9). Sets v->be; fills HV_HOST_TOP.aux of v's host stack. On failure
     * v->be is NULL and nothing stays allocated. */
    HV_STATUS (*cpu_create)(struct _HV_VCPU *v);
    /* P. Frees what cpu_create allocated and clears v->be. Precondition: v->state is
     * HV_CPU_CREATED or HV_CPU_DISABLED. Free only: it executes no VMX or SVM instruction
     * and writes no MSR or control register (M0-13). */
    void      (*cpu_destroy)(struct _HV_VCPU *v);

    /* ---- C. Per-processor transitions. ---- */

    /* D, interrupts enabled. CR4.VMXE and VMXON, or EFER.SVME and VM_HSAVE_PA. Refuses with
     * HV_ERR_ALREADY_IN_USE / HV_ERR_VMX_LOCKED_OFF / HV_ERR_SVM_LOCKED_OFF / HV_ERR_VMXON
     * and leaves the processor exactly as it found it. Machine effect on success: VMX or
     * SVM is on, the processor is not virtualized. */
    HV_STATUS (*cpu_enable)(struct _HV_VCPU *v);
    /* D. The exact inverse of cpu_enable, for a processor that is enabled and not
     * virtualized. Idempotent: if the backend has already left VMX or SVM on this processor
     * (the devirtualize tail ran, or an abort-launch left through it) it does nothing.
     * Core never calls it on a processor it knows to be off (M0-13). */
    void      (*cpu_disable)(struct _HV_VCPU *v);
    /* L. Program the guest, host and control state from *lf and the live registers and
     * enter the guest. On success it does not return: the guest resumes at lf->resume_rip.
     * It returns only when the entry could not be attempted or the entry instruction failed
     * inline; the processor is then still enabled and not virtualized. A failure of the
     * first entry that is reported as an exit comes back through the abort-launch rule
     * (03 7.5) and also reaches asm_hv_launch_resume. No allocation, no table building, no
     * MTRR scan here (03 15.1 item 3). */
    HV_STATUS (*cpu_launch)(struct _HV_VCPU *v, const struct _HV_LAUNCH_FRAME *lf);

    /* ---- D. Root operations. ---- */

    /* R. Any HV_REG. */
    u64       (*reg_get)(struct _HV_VCPU *v, HV_REG r);
    /* R. Core validated the value (canonical addresses, reserved bits); the backend asserts
     * what would fail a VM entry. HVR_CPL is read only. */
    void      (*reg_set)(struct _HV_VCPU *v, HV_REG r, u64 value);
    /* R. Queue one event for the next entry. HV_ERR_BUSY if one is already queued for this
     * entry; HV_ERR_INVALID_ARG for a malformed *ev. Never advances RIP. */
    HV_STATUS (*inject)(struct _HV_VCPU *v, const HV_INJECT *ev);
    /* R. RIP += instruction length (Intel: exit length; AMD: nRIP); clear the STI / MOV-SS
     * shadow; apply the TF rule of 03 8.6. Called only for HV_ACT_ADVANCE. */
    void      (*advance_rip)(struct _HV_VCPU *v);
    /* R. Arm one single step. HV_ERR_CAP_UNAVAILABLE without HV_F_SINGLE_STEP (AMD in v1). */
    HV_STATUS (*step_arm)(struct _HV_VCPU *v);
    /* R, and D from the SYNC IPI path. HV_FLUSH_*. May defer the flush to the next entry. */
    void      (*np_flush)(struct _HV_VCPU *v, u32 kind);
    /* R. Make this processor match *cfg (exception intercepts, CR3-load intercept, SCE
     * forcing, added MSR intercepts). Idempotent; writes only what changed. */
    void      (*cfg_apply)(struct _HV_VCPU *v, const struct _HV_CFG_EPOCH *cfg);
    /* R. Add delta_cycles to the guest TSC offset. No effect without HV_F_TSC_OFFSET. */
    void      (*tsc_adjust)(struct _HV_VCPU *v, s64 delta_cycles);
    /* R (M0-7). Load flat SYSCALL / SYSRET descriptors into guest CS and SS: the given
     * selectors, base 0, limit 0xFFFFFFFF, attributes and CPL per `mode` (HV_SYSSEG_*). */
    void      (*set_syscall_segments)(struct _HV_VCPU *v, u32 mode, u16 cs_sel, u16 ss_sel);
    /* R, does not return (M0-4, M0-11, M0-25).
     *   v->fatal == 0: gather HV_DEVIRT_IMAGE from the current exit (frame and vendor
     *     state), set image.rax = rax_status and nothing else of the result registers,
     *     leave virtualization, resume the guest after the exiting instruction. Callable
     *     only from the exit path, on the host stack.
     *   v->fatal == 1: v->devirt was filled by core for the safe guest context (03 11.3);
     *     the backend adds only its own parts (Intel: temporary GDT and its flags; AMD:
     *     the safe VMCB as the VMLOAD source), ignores rax_status, and runs the tail.
     *     Callable from any stack, including an IST stack.
     * Both forms end in the same assembly tail, which takes v in RCX and reads nothing
     * from the stack it arrives on. */
    void      (*devirt)(struct _HV_VCPU *v, u64 rax_status);
    /* R. Copy the vendor state into out->vendor[] (Intel: the VMCS field set of 04 8.16;
     * AMD: control bytes 0x000-0x0FF and the state-save area). Must not fault: a failed
     * read stores 0. */
    void      (*crash_capture)(struct _HV_VCPU *v, struct _HV_CRASH_RECORD *out);

    /* ---- E. Data. ---- */
    const HV_NP_FORMAT *np_format;  /* never NULL; every member function non-NULL */
} HV_BACKEND_OPS;

/* The two backends (03 3.1 rule 5). Each is defined once, in src/intel/vmx_ops.c and
 * src/amd/svm_ops.c. */
extern const HV_BACKEND_OPS g_hv_ops_intel;
extern const HV_BACKEND_OPS g_hv_ops_amd;

/* Entry points the vendor assembly calls in its own backend (not part of the ops table,
 * listed so the names are reserved): Intel vmx_exit_dispatch(v, frame),
 * vmx_resume_failed(v, kind), vmx_devirt_failed(v, kind); AMD svm_exit_dispatch(v, frame).
 * A dispatcher returns 0 to resume and 1 when HV_DEVIRT_IMAGE is filled. */

#endif /* ALETHEIA_HV_BACKEND_H */
