/*
 * abi/aletheia_hv_abi.h -- everything that crosses a boundary of the Aletheia HV driver.
 *
 * Owner: C (core). Class: PURE. Frozen at milestone M0 (design/08-build-plan.md 1.2 rule 2).
 *
 * This is the one definition of
 *   - the IOCTL codes and every IOCTL input and output structure (06 section 2),
 *   - the event record and the drain header (06 section 4),
 *   - the numeric values that appear inside those structures: HV_STATUS, session and CPU
 *     states, vendor, parent kind, feature bits, report phases,
 *   - the driver-to-root CPUID channel constants (03 10.1 as corrected by 06 3.2, M0-14).
 * It is compiled by the driver, by the user-mode tests and by the workbench client. It
 * includes nothing: no WDK header, no CRT header, no other project header.
 *
 * RULES (06 2.2)
 *   - No structure contains a pointer, a handle or a size_t. Arrays are inline.
 *   - Every structure is laid out by hand with natural alignment and no implicit padding;
 *     the HV_ABI_ASSERT lines below pin every size and every offset.
 *   - A structure changes only by appending fields at its end and raising
 *     HV_ABI_VERSION_MINOR. A request longer than the driver knows is accepted only if every
 *     extra byte is zero; a shorter one is read as the older layout with the missing fields
 *     zero. Changing an existing field needs a new HV_ABI_VERSION_MAJOR.
 *   - Reserved fields and unknown flag bits must be zero in requests and are zero in replies.
 *
 * Nothing in this file has been exercised against a loaded driver. HV-P1b delivers the
 * definitions; the handlers behind them are skeletons (see hv/requests/P1-decisions.md).
 */
#ifndef ALETHEIA_HV_ABI_H
#define ALETHEIA_HV_ABI_H

/* Fixed-width types. hv/types.h defines the same names under the same guard, so the two
 * headers can be included in either order. */
#ifndef ALETHEIA_HV_FIXED_TYPES
#define ALETHEIA_HV_FIXED_TYPES
typedef unsigned char       u8;
typedef unsigned short      u16;
typedef unsigned int        u32;
typedef unsigned long long  u64;
typedef signed char         s8;
typedef short               s16;
typedef int                 s32;
typedef long long           s64;
#endif

#define HV_ABI_CAT2_(a, b)      a##b
#define HV_ABI_CAT_(a, b)       HV_ABI_CAT2_(a, b)
/* Compile-time check with a line-unique name; usable any number of times in one file. */
#define HV_ABI_ASSERT(e)        typedef char HV_ABI_CAT_(hv_abi_assert_line_, __LINE__)[(e) ? 1 : -1]
#define HV_ABI_OFFSETOF(t, f)   ((u64)&(((t *)0)->f))

/* ====================================================================================== */
/*  Versions                                                                               */
/* ====================================================================================== */
#define HV_ABI_VERSION_MAJOR    1u
#define HV_ABI_VERSION_MINOR    0u
#define HV_ABI_VERSION          ((HV_ABI_VERSION_MAJOR << 16) | HV_ABI_VERSION_MINOR)
#define HV_ABI_MAJOR_OF(v)      ((u32)(v) >> 16)
#define HV_ABI_MINOR_OF(v)      ((u32)(v) & 0xFFFFu)
#define HV_EVENT_ABI_VERSION    1u          /* event record format (06 4.1); major only */
#define HV_NOTICE_ID            1u          /* id of the operator notice text below (06 7.5) */

/* ====================================================================================== */
/*  HV_STATUS (03 11.1, 06 2.7). Values are part of the ABI: they appear in                */
/*  HV_RSP_HDR.hv_status, HV_REPORT.hv_status and in EAX of the CPUID channel. Append      */
/*  only; never renumber. The NTSTATUS each one maps to is in src/core/status.c.           */
/* ====================================================================================== */
typedef enum _HV_STATUS {
    HV_OK                       = 0,
    /* arguments, versions, state */
    HV_ERR_INVALID_ARG          = 1,
    HV_ERR_ABI_VERSION          = 2,
    HV_ERR_NO_RESOURCES         = 3,    /* replaces the old HV_ERR_ALLOC */
    HV_ERR_WRONG_STATE          = 4,
    HV_ERR_BUSY                 = 5,
    HV_ERR_TIMEOUT              = 6,
    HV_ERR_NOT_VIRTUALIZED      = 7,
    HV_ERR_NOT_IMPLEMENTED      = 8,    /* HV-P1b skeleton: the function exists, its body does not */
    /* platform capability */
    HV_ERR_UNSUPPORTED_VENDOR   = 16,
    HV_ERR_NO_VT                = 17,
    HV_ERR_NO_SVM               = 18,
    HV_ERR_NO_EPT               = 19,
    HV_ERR_NO_NPT               = 20,
    HV_ERR_VMX_LOCKED_OFF       = 21,
    HV_ERR_SVM_LOCKED_OFF       = 22,
    HV_ERR_CAP_UNAVAILABLE      = 23,   /* a named optional or required capability is missing; detail in the report */
    /* START refusals (one per HV_REFUSE_* bit of hv/backend.h) */
    HV_ERR_ALREADY_IN_USE       = 32,
    HV_ERR_CET_ACTIVE           = 33,
    HV_ERR_LA57_ACTIVE          = 34,
    HV_ERR_FORCED_CONTROL       = 35,
    HV_ERR_SME_ACTIVE           = 36,   /* M0-8 */
    HV_ERR_NXE_OFF              = 37,   /* M0-8 */
    /* processor set */
    HV_ERR_CPU_MISMATCH         = 48,
    HV_ERR_CPU_COUNT_CHANGED    = 49,
    HV_ERR_TOO_MANY_CPUS        = 50,
    HV_ERR_WRONG_CPU            = 51,   /* channel: R8 does not name the executing CPU (06 3.2 check 5) */
    /* vendor instruction failures; detail in HV_REPORT.vendor_code/vendor_code2 */
    HV_ERR_VMXON                = 64,
    HV_ERR_VMCLEAR              = 65,
    HV_ERR_VMPTRLD              = 66,
    HV_ERR_VMWRITE              = 67,
    HV_ERR_VMLAUNCH             = 68,
    HV_ERR_VMRUN                = 69,
    /* orchestration outcomes */
    HV_ERR_LAUNCH_FAILED        = 80,
    HV_ERR_ROLLBACK_FAILED      = 81,   /* session becomes FAULTED */
    HV_ERR_UNLOAD_FAILED        = 82,
    /* control-plane access (06 2.7) */
    HV_ERR_ACK_REQUIRED         = 96,   /* reason in HV_REPORT.vendor_code (HV_ACKREF_*) */
    HV_ERR_NOT_OWNER            = 97,
    HV_ERR_BAD_COOKIE           = 98,
    HV_ERR_DENIED_RANGE         = 99,

    HV_STATUS_LIMIT             = 100   /* one past the highest value in use; not a status */
} HV_STATUS;
HV_ABI_ASSERT(sizeof(HV_STATUS) == 4);

/* ====================================================================================== */
/*  States and small enumerations                                                          */
/* ====================================================================================== */
/* HV_SESSION (03 5.1). Numeric values fixed by M0-20. */
#define HV_SESSION_UNLOADED     0u
#define HV_SESSION_PROBED       1u
#define HV_SESSION_STARTING     2u
#define HV_SESSION_RUNNING      3u
#define HV_SESSION_STOPPING     4u
#define HV_SESSION_SUSPENDED    5u
#define HV_SESSION_FAULTED      6u
#define HV_SESSION_TEST_HELD    7u      /* HV_TEST_HOOKS builds only: START stopped on purpose (07 4.4) */
#define HV_SESSION_COUNT        8u

/* HV_CPU (03 5.1): state of one logical processor. Reported by DIAG and by PING in ECX. */
#define HV_CPU_ABSENT           0u
#define HV_CPU_CREATED          1u
#define HV_CPU_ENABLED          2u
#define HV_CPU_LAUNCHING        3u
#define HV_CPU_RUNNING          4u
#define HV_CPU_UNLOADING        5u
#define HV_CPU_DISABLED         6u
#define HV_CPU_FAULTED          7u
#define HV_CPU_STATE_COUNT      8u

typedef enum _HV_VENDOR {
    HV_VENDOR_UNKNOWN = 0,
    HV_VENDOR_INTEL   = 1,
    HV_VENDOR_AMD     = 2
} HV_VENDOR;

/* Parent hypervisor, from the CPUID 40000000h signature. Policy default only (03 12.1). */
#define HV_PARENT_NONE          0u
#define HV_PARENT_HYPERV        1u
#define HV_PARENT_VMWARE        2u
#define HV_PARENT_KVM           3u
#define HV_PARENT_OTHER         4u

/* Environment class, advisory (06 7.2). */
#define HV_ENV_UNKNOWN          0u
#define HV_ENV_VM_GUEST         1u
#define HV_ENV_BARE_METAL       2u
#define HV_ENV_HV_ROOT          3u

#define HV_ROLE_READER          1u
#define HV_ROLE_OWNER           2u

/* Feature bits (03 4.2.1). HV_CPU_PROBE.features, HV_BACKEND_PLAN.enabled_features,
 * HV_START_OUT.features_enabled, HV_QUERY_OUT.features_available/enabled. */
#define HV_F_NESTED_PAGING      (1ull << 0)     /* EPT / NPT, 4-level walk */
#define HV_F_NP_1GB             (1ull << 1)
#define HV_F_NP_EXEC_ONLY       (1ull << 2)     /* Intel EPT capability; never on AMD */
#define HV_F_SINGLE_STEP        (1ull << 3)     /* Intel MTF only in v1 (03 8.7) */
#define HV_F_TSC_OFFSET         (1ull << 4)
#define HV_F_PREEMPT_TIMER      (1ull << 5)     /* Intel only; reported, unused */
#define HV_F_NP_ACCESSED_DIRTY  (1ull << 6)
#define HV_F_DECODE_ASSIST      (1ull << 7)     /* AMD */
#define HV_F_VPID_OR_ASID       (1ull << 8)     /* INVVPID single+all, or ASID with flush-by-ASID */
#define HV_F_FIELD_SHADOW       (1ull << 9)     /* Intel VMCS shadowing present; unused in v1 */
#define HV_F_REQUIRED_OK        (1ull << 63)    /* every backend-required feature is present on this CPU */
#define HV_F_KNOWN_MASK         (0x3FFull | HV_F_REQUIRED_OK)

/* ====================================================================================== */
/*  IOCTL codes (06 2.3)                                                                   */
/* ====================================================================================== */
/* CTL_CODE without the WDK: (device << 16) | (access << 14) | (function << 2) | method.
 * src/ioctl.c asserts that this equals the WDK macro. All codes are METHOD_BUFFERED and none
 * uses FILE_ANY_ACCESS. */
#define HV_ABI_DEVICE_TYPE          0x8000u
#define HV_ABI_METHOD_BUFFERED      0u
#define HV_ABI_FILE_READ_ACCESS     1u
#define HV_ABI_FILE_WRITE_ACCESS    2u
#define HV_ABI_CTL_CODE(func, access) \
    ((HV_ABI_DEVICE_TYPE << 16) | ((access) << 14) | ((func) << 2) | HV_ABI_METHOD_BUFFERED)
#define HV_ABI_IOCTL_FUNCTION(code) (((u32)(code) >> 2) & 0xFFFu)

/* The three names START, STOP and READ_GPA are counted by tools/release_check.py; no other
 * IOCTL name may begin with one of them (M0-20). src/driver.c repeats these three lines
 * token for token so that the checker, which reads driver.c, keeps finding them; the
 * compiler rejects the repetition (C4005 under /WX) if the two ever differ. */
#define IOCTL_ALETHEIA_START     HV_ABI_CTL_CODE(0x800u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)
#define IOCTL_ALETHEIA_STOP      HV_ABI_CTL_CODE(0x801u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)
#define IOCTL_ALETHEIA_READ_GPA  HV_ABI_CTL_CODE(0x803u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)

#define HV_ABI_ACCESS_C         (HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)
#define HV_ABI_ACCESS_R         (HV_ABI_FILE_READ_ACCESS)

/* Stage 1 */
#define IOCTL_ALETHEIA_QUERY            HV_ABI_CTL_CODE(0x802u, HV_ABI_ACCESS_R)
#define IOCTL_ALETHEIA_DRAIN            HV_ABI_CTL_CODE(0x804u, HV_ABI_ACCESS_R)
#define IOCTL_ALETHEIA_ATTACH           HV_ABI_CTL_CODE(0x805u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_DIAG             HV_ABI_CTL_CODE(0x807u, HV_ABI_ACCESS_R)
/* Stage 2 and later. Reserved now; before its stage each returns HV_ERR_CAP_UNAVAILABLE. */
#define IOCTL_ALETHEIA_TARGET           HV_ABI_CTL_CODE(0x810u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_ARM              HV_ABI_CTL_CODE(0x820u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_DISARM           HV_ABI_CTL_CODE(0x821u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_REVALIDATE       HV_ABI_CTL_CODE(0x822u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_READ_VA          HV_ABI_CTL_CODE(0x830u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_SNAPSHOT_GET     HV_ABI_CTL_CODE(0x831u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_SNAPSHOT_RELEASE HV_ABI_CTL_CODE(0x832u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_SCAN_PROCESS     HV_ABI_CTL_CODE(0x833u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_HOOK_ADD         HV_ABI_CTL_CODE(0x840u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_HOOK_REMOVE      HV_ABI_CTL_CODE(0x841u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_HOOK_REVALIDATE  HV_ABI_CTL_CODE(0x842u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_SYSCALL_TRACE    HV_ABI_CTL_CODE(0x850u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_MEMTRACE         HV_ABI_CTL_CODE(0x851u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_DRIVER_TRACE     HV_ABI_CTL_CODE(0x860u, HV_ABI_ACCESS_C)
#define IOCTL_ALETHEIA_SET_HIDE         HV_ABI_CTL_CODE(0x870u, HV_ABI_ACCESS_C)
/* Test affordances (07 4.4, M0-8). Handled only by a build with HV_TEST_HOOKS; every other
 * build answers HV_ERR_CAP_UNAVAILABLE (STATUS_NOT_SUPPORTED). Function numbers 0x8F0-0x8FF
 * are reserved for them. */
#define IOCTL_HV_T_FINGERPRINT          HV_ABI_CTL_CODE(0x8F0u, HV_ABI_ACCESS_C)
#define IOCTL_HV_T_DUMP_CPU             HV_ABI_CTL_CODE(0x8F1u, HV_ABI_ACCESS_C)
#define IOCTL_HV_T_FORCE_NATIVE         HV_ABI_CTL_CODE(0x8F2u, HV_ABI_ACCESS_C)
#define IOCTL_HV_T_POWER                HV_ABI_CTL_CODE(0x8F3u, HV_ABI_ACCESS_C)
#define IOCTL_HV_T_INJECT_FATAL         HV_ABI_CTL_CODE(0x8F4u, HV_ABI_ACCESS_C)

HV_ABI_ASSERT(IOCTL_ALETHEIA_START    == 0x8000E000u);
HV_ABI_ASSERT(IOCTL_ALETHEIA_STOP     == 0x8000E004u);
HV_ABI_ASSERT(IOCTL_ALETHEIA_QUERY    == 0x80006008u);
HV_ABI_ASSERT(IOCTL_ALETHEIA_READ_GPA == 0x8000E00Cu);
HV_ABI_ASSERT(IOCTL_ALETHEIA_DRAIN    == 0x80006010u);

#define HV_IOCTL_IN_MAX         0x10000u            /* 64 KiB: largest accepted input (06 2.2 V2) */
#define HV_IOCTL_OUT_MAX        (0x100000u + 64u)   /* 1 MiB of payload plus the largest header (V9) */
#define HV_READ_MAX             0x100000u           /* READ_GPA / READ_VA byte cap */
#define HV_DRAIN_MAX_RECORDS    16383u
#define HV_DIAG_MAX_CPUS        64u

/* ====================================================================================== */
/*  Common headers (06 2.2)                                                                */
/* ====================================================================================== */
typedef struct _HV_REQ_HDR {            /* 32 bytes; first member of every input */
    u32 size;                           /* 0   total input bytes; must equal the IRP input length */
    u32 abi;                            /* 4   (major << 16) | minor the client was built against */
    u32 flags;                          /* 8   per-IOCTL flag bits; unknown bits are rejected */
    u32 reserved;                       /* 12  must be 0 */
    u64 cookie;                         /* 16  session cookie; 0 for START and QUERY */
    u64 reserved2;                      /* 24  must be 0 */
} HV_REQ_HDR;
HV_ABI_ASSERT(sizeof(HV_REQ_HDR) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_REQ_HDR, flags) == 8);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_REQ_HDR, cookie) == 16);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_REQ_HDR, reserved2) == 24);

typedef struct _HV_RSP_HDR {            /* 32 bytes; first member of every output except READ_GPA and DRAIN */
    u32 size;                           /* 0   bytes the driver wrote, this header included */
    u32 abi;                            /* 4   driver HV_ABI_VERSION */
    u32 hv_status;                      /* 8   HV_STATUS */
    u32 flags;                          /* 12  HVRSP_* */
    u64 reserved[2];                    /* 16  zero */
} HV_RSP_HDR;
HV_ABI_ASSERT(sizeof(HV_RSP_HDR) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_RSP_HDR, hv_status) == 8);
#define HVRSP_TRUNCATED         1u
#define HVRSP_MORE              2u

typedef struct _HV_REPORT {             /* 32 bytes (03 11.1; 06 R8 adds the pad) */
    u32 hv_status;                      /* 0   HV_STATUS */
    u32 nt_status;                      /* 4   the NTSTATUS the IOCTL completed with */
    u32 cpu;                            /* 8   HV_REPORT_NO_CPU if not CPU-specific */
    u32 phase;                          /* 12  HV_PHASE_* */
    u32 vendor_code;                    /* 16  Intel: exit reason / VM-instruction error; AMD: exit code;
                                               HV_ERR_ACK_REQUIRED: HV_ACKREF_*; refusals: HV_REFUSE_* mask */
    u32 vendor_code2;                   /* 20  second vendor word; STOP: count of undrained events */
    u32 flags;                          /* 24  HVREP_* */
    u32 reserved;                       /* 28  zero */
} HV_REPORT;
HV_ABI_ASSERT(sizeof(HV_REPORT) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_REPORT, vendor_code) == 16);
#define HV_REPORT_NO_CPU        0xFFFFFFFFu
#define HVREP_LOG_DISCARDED     1u
#define HVREP_CPU_FAULTED       2u
/* HV_REPORT.phase: the START step of 03 7.1 that produced the report. */
#define HV_PHASE_NONE           0u
#define HV_PHASE_STATE_CHECK    1u
#define HV_PHASE_PROBE          2u
#define HV_PHASE_PLAN           3u
#define HV_PHASE_ALLOC_GLOBAL   4u
#define HV_PHASE_ALLOC_CPU      5u
#define HV_PHASE_ENABLE         6u
#define HV_PHASE_LAUNCH         7u
#define HV_PHASE_COMMIT         8u
#define HV_PHASE_ROLLBACK       9u
#define HV_PHASE_UNLOAD         10u
/* HV_REPORT.vendor_code when hv_status == HV_ERR_ACK_REQUIRED (06 7.3). */
#define HV_ACKREF_NO_ACK_FLAG   1u
#define HV_ACKREF_NOTICE_ID     2u
#define HV_ACKREF_PHRASE        3u
#define HV_ACKREF_NO_OPT_IN     4u
#define HV_ACKREF_HV_ROOT       5u

/* ====================================================================================== */
/*  START (06 2.5)                                                                         */
/* ====================================================================================== */
/* HV_REQ_HDR.flags for START. Bits 0-2 are the production flags of 06 2.5. Bits 8-15 are
 * bring-up and diagnostic switches (M0-8, M0-15): they are honoured only by a build with
 * HV_TEST_HOOKS, and every other build refuses a START that carries any of them with
 * HV_ERR_CAP_UNAVAILABLE (STATUS_NOT_SUPPORTED). */
#define HVS_KEEP_ON_CLOSE           0x00000001u
#define HVS_ALLOW_SLOW_KERNEL_HOOK  0x00000002u
#define HVS_PROTECT_HV_PAGES        0x00000004u
#define HVS_NP_OFF                  0x00000100u /* launch without nested paging (milestone M1a); the only spelling of "no_np" */
#define HVS_BRINGUP_MIN             0x00000200u /* minimal intercept set: CPUID and shutdown only, no MSR intercepts (05 11.5 rung 3) */
#define HVS_DIAG_UD                 0x00000400u /* intercept #UD, record RIP and three bytes, re-inject (05 11.3) */
#define HVS_FHC_FORWARD             0x00000800u /* force HV_FHC_FORWARD even without a parent */
#define HVS_FHC_PASS                0x00001000u /* force HV_FHC_PASS: AMD VMMCALL intercept off (M0-15); invalid on Intel */
#define HVS_STOP_AFTER_ENABLE       0x00002000u /* same as HV_START_TEST.stop_after = HVT_STOP_ENABLE */
#define HVS_TEST_BLOCK              0x00008000u /* an HV_START_TEST follows HV_START_IN */
#define HVS_PRODUCTION_MASK         0x00000007u
#define HVS_TEST_MASK               0x0000BF00u
#define HVS_KNOWN_MASK              (HVS_PRODUCTION_MASK | HVS_TEST_MASK)

#define HV_ACK_THROWAWAY_VM         1u
#define HV_ACK_REAL_MACHINE         2u
#define HV_ACK_PHRASE_BYTES         48u

typedef struct _HV_START_IN {           /* 128 bytes */
    HV_REQ_HDR hdr;                     /* 0   flags: HVS_* */
    u32 ack_notice_id;                  /* 32  must equal HV_NOTICE_ID */
    u32 ack_flags;                      /* 36  HV_ACK_* */
    u8  ack_phrase[HV_ACK_PHRASE_BYTES];/* 40  ASCII, NUL-terminated; required with HV_ACK_REAL_MACHINE */
    u32 max_watch_pages;                /* 88  0 = default 4096; <= 65536 */
    u32 split_pool_pages;               /* 92  0 = default 2048; <= 65536 */
    u32 ring_records;                   /* 96  0 = default 4096; power of two, 1024..262144 (per CPU) */
    u32 snapshot_slots;                 /* 100 0 = default 1024; <= 16384 */
    u32 hook_pool_pages;                /* 104 0 = default 256; <= 4096 */
    u32 hide_level;                     /* 108 0..3 */
    u64 session_budget_events;          /* 112 0 = default 10,000,000 */
    u64 reserved;                       /* 120 must be 0 */
} HV_START_IN;
HV_ABI_ASSERT(sizeof(HV_START_IN) == 128);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, ack_notice_id) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, ack_phrase) == 40);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, max_watch_pages) == 88);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, hide_level) == 108);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, session_budget_events) == 112);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_IN, reserved) == 120);

#define HV_DEFAULT_MAX_WATCH_PAGES      4096u
#define HV_DEFAULT_SPLIT_POOL_PAGES     2048u
#define HV_DEFAULT_RING_RECORDS         4096u
#define HV_DEFAULT_SNAPSHOT_SLOTS       1024u
#define HV_DEFAULT_HOOK_POOL_PAGES      256u
#define HV_DEFAULT_SESSION_BUDGET       10000000ull
#define HV_LIMIT_MAX_WATCH_PAGES        65536u
#define HV_LIMIT_SPLIT_POOL_PAGES       65536u
#define HV_LIMIT_RING_RECORDS_MIN       1024u
#define HV_LIMIT_RING_RECORDS_MAX       262144u
#define HV_LIMIT_SNAPSHOT_SLOTS         16384u
#define HV_LIMIT_HOOK_POOL_PAGES        4096u
#define HV_LIMIT_HIDE_LEVEL             3u
#define HV_MAX_SESSION_BYTES            0x10000000ull   /* 256 MiB; placeholder (06 10.2 Q15) */

/* Test block (07 4.4, M0-8). Present only when HVS_TEST_BLOCK is set; the input is then
 * sizeof(HV_START_IN) + sizeof(HV_START_TEST) bytes. "No nested paging" has no field here:
 * it is the flag HVS_NP_OFF. */
typedef struct _HV_START_TEST {         /* 64 bytes */
    u32 stop_after;                     /* 0   HVT_STOP_*; the session then ends in HV_SESSION_TEST_HELD */
    u32 test_flags;                     /* 4   HVT_F_* */
    u64 cpu_mask;                       /* 8   bit i = launch dense CPU index i; 0 = all. Non-zero is refused when the machine has more than 64 CPUs */
    u64 features_off;                   /* 16  HV_F_* bits the plan must not enable (fallback-path testing, 04 4.8). HV_F_NESTED_PAGING is not allowed here: use HVS_NP_OFF */
    u32 fail_alloc_n;                   /* 24  fail the n-th allocation of this START; 0 = none */
    u32 fail_step;                      /* 28  HVT_STEP_*; 0 = none */
    u32 fail_cpu;                       /* 32  dense CPU index for fail_step */
    u32 root_stall_ms;                  /* 36  root spins this long (bounded) on the chosen exit class; 0 = off */
    u32 root_stall_class;               /* 40  HV_EXIT_CLASS for root_stall_ms */
    u32 reserved[5];                    /* 44  zero */
} HV_START_TEST;
HV_ABI_ASSERT(sizeof(HV_START_TEST) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_TEST, cpu_mask) == 8);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_TEST, fail_alloc_n) == 24);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_TEST, reserved) == 44);
#define HVT_STOP_NONE           0u
#define HVT_STOP_PROBE          1u      /* after 03 7.1 step 2 */
#define HVT_STOP_PLAN           2u      /* after step 3 */
#define HVT_STOP_ALLOC          3u      /* after step 5 */
#define HVT_STOP_ENABLE         4u      /* after step 6 */
#define HVT_STOP_LAUNCH_CPU_SET 5u      /* after launching the CPUs of cpu_mask */
#define HVT_F_UNLOAD_IMMEDIATELY 1u     /* PING then UNLOAD each CPU right after its launch */
#define HVT_F_FINGERPRINT       2u      /* capture a fingerprint before START and after STOP */
#define HVT_F_NO_RESOLVE        4u      /* disable watch resolution (livelock injection, 07 7.3) */
#define HVT_F_KNOWN_MASK        7u
#define HVT_STEP_ENABLE         1u
#define HVT_STEP_LAUNCH         2u
#define HVT_STEP_UNLOAD         3u

typedef struct _HV_START_IN_TEST {      /* 192 bytes: the input when HVS_TEST_BLOCK is set */
    HV_START_IN   base;
    HV_START_TEST test;
} HV_START_IN_TEST;
HV_ABI_ASSERT(sizeof(HV_START_IN_TEST) == 192);

typedef struct _HV_START_OUT {          /* 96 bytes */
    HV_RSP_HDR rsp;                     /* 0 */
    HV_REPORT  report;                  /* 32  always filled, also on failure */
    u64 cookie;                         /* 64  session cookie; the only place it is ever returned */
    u64 session_id;                     /* 72  random, not secret; repeated in every drain header */
    u64 features_enabled;               /* 80  HV_F_* actually turned on */
    u32 cpu_count;                      /* 88 */
    u32 hide_level_effective;           /* 92 */
} HV_START_OUT;
HV_ABI_ASSERT(sizeof(HV_START_OUT) == 96);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_OUT, report) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_OUT, cookie) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_START_OUT, cpu_count) == 88);

/* ====================================================================================== */
/*  STOP, ATTACH                                                                           */
/* ====================================================================================== */
#define HVSTOP_QUIESCE          1u      /* phase 1 only (06 4.7) */
#define HVSTOP_ORPHAN_FORCE     2u
typedef struct _HV_STOP_IN  { HV_REQ_HDR hdr; } HV_STOP_IN;                         /* 32 bytes */
typedef struct _HV_STOP_OUT { HV_RSP_HDR rsp; HV_REPORT report; } HV_STOP_OUT;      /* 64 bytes */
typedef struct _HV_ATTACH_IN  { HV_REQ_HDR hdr; } HV_ATTACH_IN;                     /* 32 bytes; hdr.cookie carries the cookie */
typedef struct _HV_ATTACH_OUT { HV_RSP_HDR rsp; } HV_ATTACH_OUT;                    /* 32 bytes */
HV_ABI_ASSERT(sizeof(HV_STOP_IN) == 32);
HV_ABI_ASSERT(sizeof(HV_STOP_OUT) == 64);
HV_ABI_ASSERT(sizeof(HV_ATTACH_IN) == 32);
HV_ABI_ASSERT(sizeof(HV_ATTACH_OUT) == 32);

/* ====================================================================================== */
/*  QUERY (06 2.5). Any role, any state. Input: HV_REQ_HDR alone (32 bytes).               */
/* ====================================================================================== */
#define HVQ_REAL_MACHINE_OPTIN  1u
#define HVQ_QUIESCED            2u
#define HVQ_ORPHAN              4u
#define HVQ_PROTECT_ACTIVE      8u
#define HVQ_TEST_HOOKS          16u     /* this build handles the test affordances (07 4.4) */
#define HV_CONFIRM_PHRASE_BYTES 32u

typedef struct _HV_QUERY_IN { HV_REQ_HDR hdr; } HV_QUERY_IN;                        /* 32 bytes */
typedef struct _HV_QUERY_OUT {          /* 192 bytes */
    HV_RSP_HDR rsp;                     /* 0 */
    u32 abi;                            /* 32  driver HV_ABI_VERSION */
    u32 event_abi;                      /* 36  HV_EVENT_ABI_VERSION */
    u32 session_state;                  /* 40  HV_SESSION_* */
    u32 role;                           /* 44  HV_ROLE_* */
    u32 notice_id;                      /* 48  HV_NOTICE_ID */
    u32 env_class;                      /* 52  HV_ENV_* (advisory) */
    u32 flags;                          /* 56  HVQ_* */
    u32 reserved;                       /* 60 */
    /* --- everything below is zero unless role == HV_ROLE_OWNER --- */
    u32 vendor;                         /* 64  HV_VENDOR */
    u32 cpu_count;                      /* 68 */
    u64 features_available;             /* 72  HV_F_* intersection over all CPUs */
    u64 features_enabled;               /* 80 */
    u32 parent_kind;                    /* 88  HV_PARENT_* */
    u32 cpus_running;                   /* 92 */
    u64 session_id;                     /* 96 */
    u64 events_emitted;                 /* 104 */
    u64 events_lost;                    /* 112 exact, all causes */
    u64 events_pending;                 /* 120 across all rings */
    u64 tsc_hz;                         /* 128 0 if unknown */
    u64 np_coverage_bytes;              /* 136 */
    u32 hide_level_effective;           /* 144 */
    u32 reserved2;                      /* 148 */
    u8  confirm_phrase[HV_CONFIRM_PHRASE_BYTES]; /* 152 non-empty only for the owner with HVQ_REAL_MACHINE_OPTIN */
    u64 reserved3;                      /* 184 */
} HV_QUERY_OUT;
HV_ABI_ASSERT(sizeof(HV_QUERY_IN) == 32);
HV_ABI_ASSERT(sizeof(HV_QUERY_OUT) == 192);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, session_state) == 40);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, vendor) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, features_available) == 72);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, parent_kind) == 88);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, session_id) == 96);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, np_coverage_bytes) == 136);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, confirm_phrase) == 152);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_QUERY_OUT, reserved3) == 184);

/* ====================================================================================== */
/*  READ_GPA (06 2.5). Output is the raw bytes, no header; Information = length.           */
/* ====================================================================================== */
typedef struct _HV_READ_GPA_IN {        /* 48 bytes */
    HV_REQ_HDR hdr;                     /* 0 */
    u64 gpa;                            /* 32 */
    u32 length;                         /* 40  1..min(HV_READ_MAX, output length) */
    u32 reserved;                       /* 44 */
} HV_READ_GPA_IN;
HV_ABI_ASSERT(sizeof(HV_READ_GPA_IN) == 48);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_READ_GPA_IN, gpa) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_READ_GPA_IN, length) == 40);

/* ====================================================================================== */
/*  Events and DRAIN (06 section 4)                                                        */
/* ====================================================================================== */
typedef struct _HV_EVENT {              /* 64 bytes */
    u64 seq;                            /* 0   global; gaps appear only at EV_LOST */
    u64 tsc;                            /* 8   guest-visible TSC at exit entry */
    u16 type;                           /* 16  HV_EVENT_TYPE; bit 15 set = continuation record */
    u16 cpu;                            /* 18  logical processor index */
    u32 flags;                          /* 20  HVEF_* */
    u64 rip;                            /* 24  guest RIP at the exit */
    u64 cr3;                            /* 32  masked to bits 51:12 */
    u64 a0;                             /* 40  per-type payload */
    u64 a1;                             /* 48 */
    u64 a2;                             /* 56 */
} HV_EVENT;
HV_ABI_ASSERT(sizeof(HV_EVENT) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, seq) == 0);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, tsc) == 8);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, type) == 16);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, cpu) == 18);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, flags) == 20);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, rip) == 24);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, cr3) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, a0) == 40);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, a1) == 48);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT, a2) == 56);

typedef struct _HV_EVENT_CONT {         /* 64 bytes; follows its head record in the same ring */
    u64 seq;                            /* 0   same as the head */
    u64 tsc;                            /* 8   same as the head */
    u16 type;                           /* 16  head type | HV_EVENT_TYPE_CONT */
    u16 cpu;                            /* 18 */
    u32 flags;                          /* 20 */
    u8  payload[40];                    /* 24  type-specific; five little-endian u64 */
} HV_EVENT_CONT;
HV_ABI_ASSERT(sizeof(HV_EVENT_CONT) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_EVENT_CONT, payload) == 24);

#define HV_EVENT_TYPE_CONT      0x8000u
/* Event types (06 4.1). */
#define EV_SESSION                  0x01u
#define EV_LOST                     0x02u
#define EV_DIAG                     0x03u
#define EV_SCOPE                    0x04u
#define EV_THREAD                   0x05u
#define EV_PAGE_WRITE               0x10u
#define EV_PAGE_EXEC_AFTER_WRITE    0x11u
#define EV_PAGE_RELEASED            0x12u
#define EV_SYSCALL_ENTER            0x20u
#define EV_SYSCALL_EXIT             0x21u
#define EV_MEM_ACCESS               0x30u
#define EV_HOOK_HIT                 0x40u
#define EV_DRV_IOCTL                0x50u
#define EV_DRV_LOAD                 0x51u
#define EV_DRV_UNLOAD               0x52u
#define EV_DRV_PRIV                 0x53u
/* HV_EVENT.flags (06 4.1). */
#define HVEF_CONT_COUNT_MASK        0x00000003u /* continuation records that follow (head only) */
#define HVEF_CRITICAL               0x00000004u
#define HVEF_SNAPSHOT_DROPPED       0x00000008u
#define HVEF_WRITE_UNSEEN           0x00000010u
#define HVEF_LOST_WRITE             0x00000020u
#define HVEF_ARGS_PARTIAL           0x00000040u
#define HVEF_GLA_VALID              0x00000080u
#define HVEF_NON_TARGET             0x00000100u
#define HVEF_SCOPE_KIND_SHIFT       12
#define HVEF_SCOPE_KIND_MASK        0x0000F000u /* 0 none, 1 CR3 scope, 2 image range */
#define HVEF_SCOPE_ID_SHIFT         16
#define HVEF_SCOPE_ID_MASK          0xFFFF0000u
/* EV_LOST a2: reason mask. */
#define HV_LOST_RING_FULL           1u
#define HV_LOST_RATE_LIMIT          2u
#define HV_LOST_SESSION_BUDGET      4u
#define HV_LOST_SNAPSHOT_ARENA      8u
/* EV_DIAG a0: code. */
#define HV_DIAGC_OVERLOAD               1u
#define HV_DIAGC_OVERHEAD               2u
#define HV_DIAGC_SPURIOUS               3u
#define HV_DIAGC_CHANNEL_PROBE          4u
#define HV_DIAGC_HOSTAS_DRIFT           5u
#define HV_DIAGC_STEP_OVERFLOW_RELEASE  6u
#define HV_DIAGC_TABLE_AUDIT            7u
#define HV_DIAGC_FOREIGN_HYPERCALL      8u

/* EV_PAGE_RELEASED a1: reason. 1..3 are the degrade actions of M0-16 (hv/fatal.h); values
 * from 16 on are assigned by the analysis owner. */
#define HV_REL_PINGPONG                 1u
#define HV_REL_STEP_OVERFLOW            2u
#define HV_REL_BUSY                     3u

#define HVD_WAIT                1u
#define HVD_REPLAY              2u
typedef struct _HV_DRAIN_IN {           /* 48 bytes */
    HV_REQ_HDR hdr;                     /* 0   flags: HVD_* */
    u64 ack_seq;                        /* 32  highest seq durably stored from earlier calls; 0 = none */
    u32 max_records;                    /* 40  1..HV_DRAIN_MAX_RECORDS and 64 + 64 * max_records <= output length */
    u32 wait_ms;                        /* 44  0..1000, only with HVD_WAIT */
} HV_DRAIN_IN;
HV_ABI_ASSERT(sizeof(HV_DRAIN_IN) == 48);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DRAIN_IN, ack_seq) == 32);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DRAIN_IN, max_records) == 40);

#define HV_DRAIN_MAGIC          0x52445648u /* 'HVDR' as stored in memory */
#define HVDF_MORE               1u
#define HVDF_QUIESCED_EMPTY     2u
#define HVDF_REPLAYED           4u
typedef struct _HV_DRAIN_HDR {          /* 64 bytes, then count x 64-byte records. No HV_RSP_HDR. */
    u32 magic;                          /* 0   HV_DRAIN_MAGIC */
    u32 event_abi;                      /* 4 */
    u32 header_size;                    /* 8   64 */
    u32 record_size;                    /* 12  64 */
    u32 count;                          /* 16  records following, continuation records included */
    u32 flags;                          /* 20  HVDF_* */
    u64 session_id;                     /* 24 */
    u64 first_seq;                      /* 32  0 if count == 0 */
    u64 last_seq;                       /* 40 */
    u64 lost_total;                     /* 48  cumulative, exact, since session start */
    u64 pending;                        /* 56  records still queued after this reply */
} HV_DRAIN_HDR;
HV_ABI_ASSERT(sizeof(HV_DRAIN_HDR) == 64);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DRAIN_HDR, count) == 16);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DRAIN_HDR, session_id) == 24);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DRAIN_HDR, pending) == 56);

/* ====================================================================================== */
/*  DIAG (06 2.6, M0-23)                                                                   */
/* ====================================================================================== */
/* HV_REQ_HDR.flags selects the record kind. The reply states the stride, so a client reads
 * records by stride and never by a compiled-in size. */
#define HVDIAG_KIND_CPU         0u      /* HV_DIAG_CPU, stride 128 */
#define HVDIAG_KIND_FHC         1u      /* HV_DIAG_KEYED: forwarded foreign hypercalls by call code (M0-23) */
#define HVDIAG_KIND_SYNTH_MSR   2u      /* HV_DIAG_KEYED: synthetic-MSR exits by index (M0-23) */
#define HVDIAG_KIND_MASK        3u

typedef struct _HV_DIAG_IN {            /* 40 bytes */
    HV_REQ_HDR hdr;                     /* 0   flags: HVDIAG_KIND_* */
    u32 cpu_first;                      /* 32 */
    u32 cpu_count;                      /* 36  1..HV_DIAG_MAX_CPUS */
} HV_DIAG_IN;
HV_ABI_ASSERT(sizeof(HV_DIAG_IN) == 40);

typedef struct _HV_DIAG_OUT {           /* 40 bytes, then count x stride bytes */
    HV_RSP_HDR rsp;                     /* 0 */
    u32 count;                          /* 32 */
    u32 stride;                         /* 36  128 for HVDIAG_KIND_CPU, 256 for the keyed kinds */
} HV_DIAG_OUT;
HV_ABI_ASSERT(sizeof(HV_DIAG_OUT) == 40);

#define HV_DIAG_EXIT_CLASSES    12u     /* index = HV_EXIT_CLASS (hv/backend.h); slot 0 unused */
typedef struct _HV_DIAG_CPU {           /* 128 bytes */
    u32 cpu;                            /* 0 */
    u32 state;                          /* 4   HV_CPU_* */
    u32 launch_status;                  /* 8   HV_STATUS of the last launch attempt */
    u32 launch_phase;                   /* 12  last completed step of the vendor launch sequence (M0-23) */
    u64 exits_total;                    /* 16 */
    u64 root_cycles;                    /* 24  TSC cycles spent in root */
    u64 max_exit_cycles;                /* 32 */
    u32 min_free_host_stack;            /* 40  bytes */
    u32 root_nmis;                      /* 44 */
    u32 spurious_faults;                /* 48 */
    u32 chan_probe_fail;                /* 52  channel leaf seen without CPL 0 or token (06 3.4) */
    u64 ring_drops;                     /* 56 */
    u64 rate_limited;                   /* 64 */
    u32 exits_by_class[HV_DIAG_EXIT_CLASSES]; /* 72 saturating */
    u32 foreign_hc;                     /* 120 forwarded foreign hypercalls, total */
    u32 synth_msr;                      /* 124 synthetic-MSR exits, total */
} HV_DIAG_CPU;
HV_ABI_ASSERT(sizeof(HV_DIAG_CPU) == 128);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DIAG_CPU, exits_total) == 16);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DIAG_CPU, ring_drops) == 56);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DIAG_CPU, exits_by_class) == 72);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DIAG_CPU, foreign_hc) == 120);

#define HV_DIAG_KEYED_SLOTS     28u
typedef struct _HV_DIAG_KEYED {         /* 256 bytes */
    u32 cpu;                            /* 0 */
    u32 used;                           /* 4   slots in use */
    u64 total;                          /* 8   all occurrences, including those counted in `other` */
    u64 other;                          /* 16  occurrences whose key found no free slot */
    u64 reserved;                       /* 24 */
    struct {
        u32 key;                        /* FHC: low 16 bits of guest RCX (the Hyper-V call code).
                                           SYNTH_MSR: (index & 0xFF) | (write ? 0x80000000 : 0) */
        u32 count;                      /* saturating */
    } slot[HV_DIAG_KEYED_SLOTS];        /* 32 */
} HV_DIAG_KEYED;
HV_ABI_ASSERT(sizeof(HV_DIAG_KEYED) == 256);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_DIAG_KEYED, slot) == 32);

/* ====================================================================================== */
/*  Later-stage IOCTLs (06 2.6). Layouts are fixed now; handlers arrive with their stage.  */
/*  Where the size table of 06 2.3 and the field list of 06 2.6 disagree, the field list   */
/*  is implemented and the difference is recorded in hv/requests/P1-decisions.md.          */
/* ====================================================================================== */
#define HVTGT_ADD               1u
#define HVTGT_REMOVE            2u
#define HVTGT_SET_FOLLOW        3u
#define HVTGT_LIST              4u
#define HVTGT_F_FOLLOW_CHILDREN 1u
typedef struct _HV_TARGET_IN  { HV_REQ_HDR hdr; u32 op; u32 pid; u32 flags; u32 scope_id; } HV_TARGET_IN;        /* 48 */
typedef struct _HV_TARGET_OUT { HV_RSP_HDR rsp; u32 scope_id; u32 state; } HV_TARGET_OUT;                       /* 40 */
typedef struct _HV_TARGET_LIST_OUT { HV_RSP_HDR rsp; u32 count; u32 stride; } HV_TARGET_LIST_OUT;               /* 40, then count x 32 */
typedef struct _HV_TARGET_ENTRY { u32 scope_id; u32 pid; u32 state; u32 flags; u64 create_time; u64 events; } HV_TARGET_ENTRY; /* 32 */
HV_ABI_ASSERT(sizeof(HV_TARGET_IN) == 48);
HV_ABI_ASSERT(sizeof(HV_TARGET_OUT) == 40);
HV_ABI_ASSERT(sizeof(HV_TARGET_LIST_OUT) == 40);
HV_ABI_ASSERT(sizeof(HV_TARGET_ENTRY) == 32);

#define HVARM_EAGER             0u
#define HVARM_LAZY              1u
#define HV_ARM_MAX_RANGES       64u
typedef struct _HV_ARM_RANGE { u64 va; u64 length; u32 kind; u32 reserved; } HV_ARM_RANGE;                      /* 24 */
typedef struct _HV_ARM_IN {             /* 56 bytes, then range_count x HV_ARM_RANGE */
    HV_REQ_HDR hdr;
    u32 scope_id; u32 mode; u32 group; u32 range_count; u32 flags; u32 reserved;
} HV_ARM_IN;
typedef struct _HV_ARM_RANGE_RESULT { u32 status; u32 pages; } HV_ARM_RANGE_RESULT;                             /* 8 */
typedef struct _HV_ARM_OUT {            /* 48 bytes, then range_count x HV_ARM_RANGE_RESULT */
    HV_RSP_HDR rsp;
    u32 group; u32 pages_armed; u32 pages_failed; u32 range_count;
} HV_ARM_OUT;
HV_ABI_ASSERT(sizeof(HV_ARM_RANGE) == 24);
HV_ABI_ASSERT(sizeof(HV_ARM_IN) == 56);
HV_ABI_ASSERT(sizeof(HV_ARM_RANGE_RESULT) == 8);
HV_ABI_ASSERT(sizeof(HV_ARM_OUT) == 48);

#define HVDISARM_GROUP          1u
#define HVDISARM_SCOPE          2u
#define HVDISARM_ALL            3u
typedef struct _HV_DISARM_IN  { HV_REQ_HDR hdr; u32 what; u32 id; } HV_DISARM_IN;                               /* 40 */
typedef struct _HV_DISARM_OUT { HV_RSP_HDR rsp; u32 pages_disarmed; u32 reserved; } HV_DISARM_OUT;              /* 40 */
typedef struct _HV_REVALIDATE_IN  { HV_REQ_HDR hdr; u32 scope_id; u32 group; } HV_REVALIDATE_IN;                /* 40 */
typedef struct _HV_REVALIDATE_OUT { HV_RSP_HDR rsp; u32 moved; u32 failed; } HV_REVALIDATE_OUT;                 /* 40 */
HV_ABI_ASSERT(sizeof(HV_DISARM_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_DISARM_OUT) == 40);
HV_ABI_ASSERT(sizeof(HV_REVALIDATE_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_REVALIDATE_OUT) == 40);

#define HVRVA_NO_FAULT          1u      /* mandatory in v1 */
typedef struct _HV_READ_VA_IN { HV_REQ_HDR hdr; u32 scope_id; u32 flags; u64 va; u32 length; u32 reserved; } HV_READ_VA_IN; /* 56 */
typedef struct _HV_READ_VA_OUT { HV_RSP_HDR rsp; u32 page_count; u32 data_offset; } HV_READ_VA_OUT;            /* 40, then one status byte per page, pad to 8, data */
HV_ABI_ASSERT(sizeof(HV_READ_VA_IN) == 56);
HV_ABI_ASSERT(sizeof(HV_READ_VA_OUT) == 40);
#define HV_RVA_PAGE_OK          0u
#define HV_RVA_PAGE_NOT_PRESENT 1u
#define HV_RVA_PAGE_NOT_RAM     2u
#define HV_RVA_PAGE_DENIED      3u

#define HVSNAP_RELEASE          1u
typedef struct _HV_SNAP_META { u64 gpa; u64 keyed_hash; u32 length; u32 flags; u64 reserved; } HV_SNAP_META;    /* 32 */
typedef struct _HV_SNAPSHOT_GET_IN { HV_REQ_HDR hdr; u32 snapshot_ref; u32 flags; } HV_SNAPSHOT_GET_IN;         /* 40 */
typedef struct _HV_SNAPSHOT_GET_OUT { HV_RSP_HDR rsp; HV_SNAP_META meta; u8 data[4096]; } HV_SNAPSHOT_GET_OUT;  /* 4160 */
typedef struct _HV_SNAPSHOT_RELEASE_IN { HV_REQ_HDR hdr; u32 snapshot_ref; u32 reserved; } HV_SNAPSHOT_RELEASE_IN; /* 40 */
typedef struct _HV_SNAPSHOT_RELEASE_OUT { HV_RSP_HDR rsp; } HV_SNAPSHOT_RELEASE_OUT;                            /* 32 */
HV_ABI_ASSERT(sizeof(HV_SNAP_META) == 32);
HV_ABI_ASSERT(sizeof(HV_SNAPSHOT_GET_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_SNAPSHOT_GET_OUT) == 32 + 32 + 4096);
HV_ABI_ASSERT(sizeof(HV_SNAPSHOT_RELEASE_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_SNAPSHOT_RELEASE_OUT) == 32);

typedef struct _HV_SCAN_PROCESS_IN { HV_REQ_HDR hdr; u32 scope_id; u32 max_entries; u64 start_va; } HV_SCAN_PROCESS_IN; /* 48 */
typedef struct _HV_SCAN_PROCESS_OUT { HV_RSP_HDR rsp; u32 count; u32 stride; u64 next_va; } HV_SCAN_PROCESS_OUT; /* 48, then count x 24 */
typedef struct _HV_SCAN_ENTRY { u64 va; u64 gpa; u32 flags; u32 reserved; } HV_SCAN_ENTRY;                      /* 24 */
HV_ABI_ASSERT(sizeof(HV_SCAN_PROCESS_IN) == 48);
HV_ABI_ASSERT(sizeof(HV_SCAN_PROCESS_OUT) == 48);
HV_ABI_ASSERT(sizeof(HV_SCAN_ENTRY) == 24);

typedef struct _HV_HOOK_ADD_IN { HV_REQ_HDR hdr; u32 scope_id; u32 kind; u32 flags; u32 max_hits; u64 address; u64 arg; } HV_HOOK_ADD_IN; /* 64 */
typedef struct _HV_HOOK_ADD_OUT { HV_RSP_HDR rsp; u32 hook_id; u32 tier; } HV_HOOK_ADD_OUT;                     /* 40 */
typedef struct _HV_HOOK_REMOVE_IN { HV_REQ_HDR hdr; u32 hook_id; u32 reserved; } HV_HOOK_REMOVE_IN;             /* 40 */
typedef struct _HV_HOOK_REMOVE_OUT { HV_RSP_HDR rsp; } HV_HOOK_REMOVE_OUT;                                      /* 32 */
typedef struct _HV_HOOK_REVALIDATE_IN { HV_REQ_HDR hdr; u32 scope_id; u32 reserved; } HV_HOOK_REVALIDATE_IN;    /* 40 */
typedef struct _HV_HOOK_REVALIDATE_OUT { HV_RSP_HDR rsp; u32 moved; u32 failed; } HV_HOOK_REVALIDATE_OUT;       /* 40 */
HV_ABI_ASSERT(sizeof(HV_HOOK_ADD_IN) == 64);
HV_ABI_ASSERT(sizeof(HV_HOOK_ADD_OUT) == 40);
HV_ABI_ASSERT(sizeof(HV_HOOK_REMOVE_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_HOOK_REMOVE_OUT) == 32);
HV_ABI_ASSERT(sizeof(HV_HOOK_REVALIDATE_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_HOOK_REVALIDATE_OUT) == 40);

#define HVSYS_ENABLE            1u
#define HVSYS_DISABLE           2u
#define HVSYS_SET_FILTER        3u
#define HV_SYSCALL_FILTER_BYTES 1024u   /* 8192 bits, one per service number */
typedef struct _HV_SYSCALL_TRACE_IN {   /* 1080 bytes */
    HV_REQ_HDR hdr;
    u32 op; u32 scope_id; u32 rate_per_s_per_cpu; u32 burst; u32 stack_args; u32 reserved;
    u8  filter[HV_SYSCALL_FILTER_BYTES];
} HV_SYSCALL_TRACE_IN;
typedef struct _HV_SYSCALL_TRACE_OUT { HV_RSP_HDR rsp; } HV_SYSCALL_TRACE_OUT;                                  /* 32 */
HV_ABI_ASSERT(sizeof(HV_SYSCALL_TRACE_IN) == 1080);
HV_ABI_ASSERT(sizeof(HV_SYSCALL_TRACE_OUT) == 32);

#define HVMEM_ADD               1u
#define HVMEM_REMOVE            2u
#define HVMEM_SCAN_BEGIN        3u
#define HVMEM_SCAN_READ         4u
typedef struct _HV_MEMTRACE_IN { HV_REQ_HDR hdr; u32 op; u32 scope_id; u32 kinds; u32 budget; u64 va; u64 length; } HV_MEMTRACE_IN; /* 64 */
typedef struct _HV_MEMTRACE_OUT { HV_RSP_HDR rsp; u32 id; u32 reserved; } HV_MEMTRACE_OUT;                      /* 40 */
HV_ABI_ASSERT(sizeof(HV_MEMTRACE_IN) == 64);
HV_ABI_ASSERT(sizeof(HV_MEMTRACE_OUT) == 40);

#define HV_DRIVER_NAME_CHARS    64u
typedef struct _HV_DRIVER_TRACE_IN {    /* 184 bytes */
    HV_REQ_HDR hdr;
    u32 op; u32 flags; u32 input_bytes; u32 trace_id;
    u16 name[HV_DRIVER_NAME_CHARS];     /* NUL-terminated UTF-16; exactly one of name or image_base */
    u64 image_base;
} HV_DRIVER_TRACE_IN;
typedef struct _HV_DRIVER_TRACE_OUT { HV_RSP_HDR rsp; u32 trace_id; u32 hooks_installed; } HV_DRIVER_TRACE_OUT; /* 40 */
HV_ABI_ASSERT(sizeof(HV_DRIVER_TRACE_IN) == 184);
HV_ABI_ASSERT(sizeof(HV_DRIVER_TRACE_OUT) == 40);

typedef struct _HV_SET_HIDE_IN  { HV_REQ_HDR hdr; u32 level; u32 measure_mask; } HV_SET_HIDE_IN;                /* 40 */
typedef struct _HV_SET_HIDE_OUT { HV_RSP_HDR rsp; u32 effective_level; u32 degraded_mask; } HV_SET_HIDE_OUT;    /* 40 */
HV_ABI_ASSERT(sizeof(HV_SET_HIDE_IN) == 40);
HV_ABI_ASSERT(sizeof(HV_SET_HIDE_OUT) == 40);

/* ====================================================================================== */
/*  Test affordances (07 4.4). HV_TEST_HOOKS builds only.                                  */
/* ====================================================================================== */
typedef struct _HV_TEST_IN {            /* 40 bytes: input of every IOCTL_HV_T_* */
    HV_REQ_HDR hdr;
    u32 arg;                            /* FINGERPRINT, DUMP_CPU, FORCE_NATIVE: dense CPU index.
                                           POWER: HVT_POWER_*. INJECT_FATAL: HV_FATAL_* reason */
    u32 arg2;                           /* INJECT_FATAL: dense CPU index. Otherwise zero */
} HV_TEST_IN;
HV_ABI_ASSERT(sizeof(HV_TEST_IN) == 40);
#define HVT_POWER_SLEEP         1u
#define HVT_POWER_RESUME        2u

typedef struct _HV_FINGERPRINT {        /* 192 bytes: machine state of one CPU (07 5.2) */
    u64 cr0, cr4, efer, pat;                            /* 0 */
    u64 star, lstar, cstar, sfmask;                     /* 32 */
    u64 sysenter_cs, sysenter_esp, sysenter_eip;        /* 64 */
    u64 debugctl, dr7, xcr0;                            /* 88 */
    u64 gdtr_base, idtr_base;                           /* 112 */
    u64 fs_base, gs_base, kernel_gs_base;               /* 128 */
    u64 feature_control;                                /* 152 Intel IA32_FEATURE_CONTROL; 0 on AMD */
    u64 hsave_pa;                                       /* 160 AMD VM_HSAVE_PA; 0 on Intel */
    u16 gdtr_limit, idtr_limit;                         /* 168 */
    u16 cs, ss, ds, es, fs, gs, tr, ldtr;               /* 172 */
    u8  vmxe;                                           /* 188 CR4.VMXE as the hardware has it */
    u8  svme;                                           /* 189 EFER.SVME as the hardware has it */
    u8  virtualized;                                    /* 190 1 if read through the root path */
    u8  reserved;                                       /* 191 */
} HV_FINGERPRINT;
HV_ABI_ASSERT(sizeof(HV_FINGERPRINT) == 192);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_FINGERPRINT, gdtr_limit) == 168);
HV_ABI_ASSERT(HV_ABI_OFFSETOF(HV_FINGERPRINT, vmxe) == 188);
typedef struct _HV_T_FINGERPRINT_OUT { HV_RSP_HDR rsp; HV_FINGERPRINT fp; } HV_T_FINGERPRINT_OUT;               /* 224 */
HV_ABI_ASSERT(sizeof(HV_T_FINGERPRINT_OUT) == 224);

#define HV_CRASH_VENDOR_QWORDS  120u    /* M0-6: AMD needs 920 bytes */
typedef struct _HV_T_DUMP_CPU_OUT {     /* 1000 bytes */
    HV_RSP_HDR rsp;                     /* 0 */
    u32 cpu;                            /* 32 */
    u32 flight_head;                    /* 36  index of the next flight record to be written */
    u64 vendor[HV_CRASH_VENDOR_QWORDS]; /* 40  ops->crash_capture output: VMCS field set or VMCB copy */
} HV_T_DUMP_CPU_OUT;
HV_ABI_ASSERT(sizeof(HV_T_DUMP_CPU_OUT) == 1000);
typedef struct _HV_TEST_OUT { HV_RSP_HDR rsp; } HV_TEST_OUT;    /* 32: FORCE_NATIVE, POWER, INJECT_FATAL */
HV_ABI_ASSERT(sizeof(HV_TEST_OUT) == 32);

/* ====================================================================================== */
/*  The driver-to-root channel (03 10.1, 06 3.2; one result convention, M0-14)             */
/* ====================================================================================== */
/* The channel is a CPUID executed by driver code at CPL 0. It is defined here because it is
 * a boundary, not because user mode may use it: user mode cannot (CPL check, token).
 *
 *   in   EAX  session leaf, random per session in [HV_CALL_LEAF_MIN, HV_CALL_LEAF_MAX];
 *             upper 32 bits of RAX zero
 *        ECX  service, HV_CALL_*
 *        RDX  session token, 64 bits
 *        R8   the caller's own dense CPU index (06 3.2 check 5)
 *        R9   service argument, scalar only; 0 for the three v1 services
 *   out  EAX  HV_STATUS
 *        EBX  low 32 bits of the keyed signature
 *        EDX  high 32 bits of the keyed signature
 *        ECX  auxiliary value: PING: HV_CPU_* state; SYNC: low 32 bits of seen_np_epoch;
 *             UNLOAD: 0
 *   R8 and R9 are unchanged. No register carries a pointer in either direction.
 *
 * Check order in root, before any CPUID rule: (1) EAX == leaf, (2) guest CPL == 0,
 * (3) RDX == token, constant time, (4) service in range, (5) R8 == executing CPU index,
 * (6) session and CPU state allow the service. A failure at (1) is an ordinary CPUID. A
 * failure at (2) or (3) returns the native CPUID result for that leaf, so a caller without
 * the token cannot tell a failed call from an unimplemented leaf. After a matching token a
 * failure at (4), (5) or (6) returns HV_ERR_INVALID_ARG, HV_ERR_WRONG_CPU or
 * HV_ERR_WRONG_STATE in EAX and does nothing else. */
#define HV_CALL_LEAF_MIN        0x20000000u
#define HV_CALL_LEAF_MAX        0x3FFFFFFFu
#define HV_CALL_PING            1u
#define HV_CALL_SYNC            2u
#define HV_CALL_UNLOAD          3u
#define HV_CALL_SERVICE_MIN     1u
#define HV_CALL_SERVICE_MAX     3u

/* ====================================================================================== */
/*  Operator notice (06 7.5). Any edit of either text raises HV_NOTICE_ID.                 */
/* ====================================================================================== */
#define HV_NOTICE_TEXT_VM \
    "Aletheia HV: read before you start\n" \
    "\n" \
    "This driver puts a hypervisor underneath Windows on every processor of this\n" \
    "computer. It has not been validated on real hardware. A bug in it stops the\n" \
    "whole machine at once (a blue screen, or a reset with no screen), and anything\n" \
    "unsaved is lost.\n" \
    "\n" \
    "It is meant for a throwaway virtual machine: one you have a snapshot of, that\n" \
    "holds nothing you need, and whose network access you have decided on.\n" \
    "\n" \
    "Loading it required test signing or another way to run an unsigned driver. That\n" \
    "setting lowers the security of this Windows installation.\n" \
    "\n" \
    "It does not contain the sample. A sample that runs as administrator, or that gets\n" \
    "into kernel mode, can find the hypervisor, disable it or crash it. Your\n" \
    "containment is the outer virtual machine and its snapshot, not this driver.\n" \
    "\n" \
    "When you are done, stop the session and revert the snapshot.\n" \
    "\n" \
    "[ ] This machine is a disposable virtual machine and I accept the above.\n"

#define HV_NOTICE_TEXT_REAL \
    "THIS MACHINE DOES NOT LOOK LIKE A VIRTUAL MACHINE, OR IT CANNOT BE VERIFIED.\n" \
    "Starting the hypervisor here is not recommended. If it fails you can lose work\n" \
    "and corrupt open files. A kernel-mode sample can take over the whole computer\n" \
    "through it. Type the confirmation phrase shown by the driver to continue: ________\n"

#define HV_CONFIRM_PHRASE_PREFIX "REAL-MACHINE-"    /* followed by eight hex digits (06 7.3) */

#endif /* ALETHEIA_HV_ABI_H */
