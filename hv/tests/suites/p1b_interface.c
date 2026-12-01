/*
 * tests/suites/p1b_interface.c -- user-mode checks of the HV-P1b interface drop.
 *
 * Owner: T. Written by the HV-P1 agent; HV-P3 folds these cases into hvtests.exe (suites
 * "status", "contract", "layout") when the harness exists.
 *
 * What it proves, and what it does not. It links the skeleton sources themselves
 *     src/core/status.c session.c probe.c vcpu.c launch.c unload.c exit_core.c flight.c
 *     ev_ring.c host_as.c np.c, src/intel/vmx_ops.c, src/amd/svm_ops.c
 * with a tiny test platform and checks that
 *   - every HV_STATUS has a name and the NTSTATUS the design tables give it;
 *   - every fatal reason has a name;
 *   - both backend tables are complete (no NULL member) and every op is the documented
 *     stub: HV_ERR_NOT_IMPLEMENTED, no effect, or the fatal path for devirt;
 *   - the core skeleton behaves as its headers say (state machine of init/fini, START and
 *     STOP refusals, QUERY content, the legacy-probe mapping, the root service stubs);
 *   - layout numbers that the design text states literally hold in the compiled headers.
 * It says nothing about virtualization: no code here or in the files it links executes a
 * privileged instruction.
 *
 * Build and run: tests/run_p1b_checks.ps1. Exit status 0 when every check passes.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

#include "hv/core.h"
#include "hv/offsets.h"
#include "legacy/legacy_bridge.h"

/* ====================================================================================== */
/*  Tiny harness                                                                           */
/* ====================================================================================== */
static int g_checks;
static int g_failures;

#define CHECK(cond) \
    do { g_checks++; if (!(cond)) { g_failures++; printf("not ok - %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
#define CHECK_EQ(a, b) \
    do { unsigned long long va_ = (unsigned long long)(a), vb_ = (unsigned long long)(b); g_checks++; \
         if (va_ != vb_) { g_failures++; printf("not ok - %s:%d: %s == %s (0x%llX vs 0x%llX)\n", __FILE__, __LINE__, #a, #b, va_, vb_); } } while (0)

/* ====================================================================================== */
/*  The environment the linked sources expect                                              */
/* ====================================================================================== */
void *hv_memcpy(void *dst, const void *src, u64 n) { return memcpy(dst, src, (size_t)n); }
void *hv_memset(void *dst, int value, u64 n)       { return memset(dst, value, (size_t)n); }
int   hv_memcmp(const void *a, const void *b, u64 n) { return memcmp(a, b, (size_t)n); }

static jmp_buf g_fatal_jmp;
static int     g_fatal_armed;
static volatile int g_fatal_kind;   /* 0 none, 1 hv_root_fatal, 2 hv_assert_fail */
static u32     g_fatal_reason;
static u64     g_fatal_p1, g_fatal_p2, g_fatal_p3;
static HV_VCPU *g_fatal_v;

HV_NORETURN void hv_root_fatal(HV_VCPU *v, u32 reason, u64 p1, u64 p2, u64 p3)
{
    g_fatal_v = v;
    g_fatal_reason = reason;
    g_fatal_p1 = p1;
    g_fatal_p2 = p2;
    g_fatal_p3 = p3;
    if (!g_fatal_armed) {
        printf("not ok - unexpected hv_root_fatal(reason=%u)\n", reason);
        exit(3);
    }
    g_fatal_kind = 1;
    longjmp(g_fatal_jmp, 1);
}

static u32 g_assert_file, g_assert_line;
HV_NORETURN void hv_assert_fail(u32 file_id, u32 line)
{
    g_assert_file = file_id;
    g_assert_line = line;
    if (!g_fatal_armed) {
        printf("not ok - unexpected hv_assert_fail(%u, %u)\n", file_id, line);
        exit(3);
    }
    g_fatal_kind = 2;
    longjmp(g_fatal_jmp, 1);
}

/* Run `stmt`; `result` becomes 0 if it returned, 1 if it reached hv_root_fatal, 2 for
 * hv_assert_fail. */
#define CATCH_FATAL(result, stmt) \
    do { g_fatal_kind = 0; g_fatal_armed = 1; \
         if (setjmp(g_fatal_jmp) == 0) { stmt; } \
         g_fatal_armed = 0; (result) = g_fatal_kind; } while (0)

/* ---- a fake platform: only what hv_core_init uses does anything ---- */
static u32 g_fake_vendor;           /* HV_VENDOR_* the fake CPUID reports */
static u32 g_fake_hypervisor;       /* CPUID.1 ECX[31] */
static u32 g_fake_parent;           /* 0 Hyper-V, 1 VMware, 2 KVM, 3 unknown signature */
static u32 g_fake_maxphy;           /* 0 = leaf 80000008h absent */
static u32 g_fake_cpus = 4;

static void fake_cpuid(u32 leaf, u32 subleaf, u32 regs[4])
{
    (void)subleaf;
    regs[0] = regs[1] = regs[2] = regs[3] = 0;
    if (leaf == 0) {
        regs[0] = 0x16;
        if (g_fake_vendor == HV_VENDOR_INTEL) { regs[1] = 0x756E6547u; regs[3] = 0x49656E69u; regs[2] = 0x6C65746Eu; }
        else if (g_fake_vendor == HV_VENDOR_AMD) { regs[1] = 0x68747541u; regs[3] = 0x69746E65u; regs[2] = 0x444D4163u; }
        else { regs[1] = 0x12345678u; regs[3] = 0x9ABCDEF0u; regs[2] = 0x0BADF00Du; }
    } else if (leaf == 1) {
        regs[0] = 0x00A20F12u;
        regs[2] = g_fake_hypervisor ? 0x80000000u : 0;
    } else if (leaf == 0x40000000u) {
        /* The signature bytes, written here from the strings and not from probe.c. */
        static const char *sig[3] = { "Microsoft Hv", "VMwareVMware", "KVMKVMKVM\0\0\0" };
        if (g_fake_parent < 3) {
            memcpy(&regs[1], sig[g_fake_parent] + 0, 4);
            memcpy(&regs[2], sig[g_fake_parent] + 4, 4);
            memcpy(&regs[3], sig[g_fake_parent] + 8, 4);
        } else {
            regs[1] = regs[2] = regs[3] = 0x41414141u;
        }
    } else if (leaf == 0x80000000u) {
        regs[0] = g_fake_maxphy ? 0x80000008u : 0x80000001u;
    } else if (leaf == 0x80000008u) {
        regs[0] = g_fake_maxphy;
    }
}

static void *fake_alloc_pages(u32 pages, u32 flags, u32 cpu) { (void)pages; (void)flags; (void)cpu; return NULL; }
static void  fake_free_pages(void *va, u32 pages, u32 flags) { (void)va; (void)pages; (void)flags; }
static u64   fake_va_to_pa(const void *va) { (void)va; return 0; }
static u32   fake_cpu_count(void) { return g_fake_cpus; }
static u32   fake_current_cpu(void) { return 0; }
static HV_STATUS fake_run_on_cpu(u32 cpu, u32 mode, HV_PLAT_CPU_FN *fn, void *ctx) { (void)cpu; (void)mode; (void)fn; (void)ctx; return HV_ERR_NOT_IMPLEMENTED; }
static void  fake_ipi_all(HV_PLAT_IPI_FN *fn, void *ctx) { (void)fn; (void)ctx; }
static u64   fake_rdtsc(void) { return 0; }
static HV_STATUS fake_lock_create(u32 kind, void **lock) { (void)kind; *lock = NULL; return HV_ERR_NOT_IMPLEMENTED; }
static void  fake_lock_op(void *lock) { (void)lock; }
static HV_STATUS fake_random(void *dst, u32 len) { (void)dst; (void)len; return HV_ERR_NOT_IMPLEMENTED; }
static HV_STATUS fake_phys_ranges(HV_PHYS_RANGE *out, u32 cap, u32 *count) { (void)out; (void)cap; *count = 0; return HV_ERR_NOT_IMPLEMENTED; }
static HV_STATUS fake_read_phys(u64 pa, void *dst, u32 len) { (void)pa; (void)dst; (void)len; return HV_ERR_NOT_IMPLEMENTED; }
static void  fake_set_unload_allowed(int allowed) { (void)allowed; }
static void  fake_sleep_ms(u32 ms) { (void)ms; }
static void  fake_log(u32 level, const char *text, u64 a, u64 b, u64 c) { (void)level; (void)text; (void)a; (void)b; (void)c; }

static HV_PLAT g_fake_plat = {
    HV_PLAT_ABI, sizeof(HV_PLAT),
    fake_alloc_pages, fake_free_pages, fake_va_to_pa,
    fake_cpu_count, fake_current_cpu, fake_run_on_cpu, fake_ipi_all, fake_cpuid, fake_rdtsc,
    fake_lock_create, fake_lock_op, fake_lock_op, fake_lock_op,
    fake_random, fake_phys_ranges, fake_read_phys,
    fake_set_unload_allowed, fake_sleep_ms, fake_log
};

static void reset_core(u32 vendor)
{
    memset(&g_hv, 0, sizeof(g_hv));
    g_fake_vendor = vendor;
    g_fake_hypervisor = 0;
    g_fake_parent = 0;
    g_fake_maxphy = 48;
    g_fake_cpus = 4;
}

/* ====================================================================================== */
/*  status                                                                                 */
/* ====================================================================================== */
/* Expected NTSTATUS per status, transcribed from design/03-architecture.md 11.1 and
 * design/06-interface-and-safety.md 2.7 with the NTSTATUS numbers from the Windows SDK
 * documentation, not from include/hv/status.h. */
typedef struct { int status; unsigned nt; const char *name; } EXPECT_STATUS;
static const EXPECT_STATUS g_expect_status[] = {
    { 0,  0x00000000u, "HV_OK" },
    { 1,  0xC000000Du, "HV_ERR_INVALID_ARG" },          /* STATUS_INVALID_PARAMETER */
    { 2,  0xC0000059u, "HV_ERR_ABI_VERSION" },          /* STATUS_REVISION_MISMATCH */
    { 3,  0xC000009Au, "HV_ERR_NO_RESOURCES" },         /* STATUS_INSUFFICIENT_RESOURCES */
    { 4,  0xC0000184u, "HV_ERR_WRONG_STATE" },          /* STATUS_INVALID_DEVICE_STATE */
    { 5,  0x80000011u, "HV_ERR_BUSY" },                 /* STATUS_DEVICE_BUSY */
    { 6,  0xC00000B5u, "HV_ERR_TIMEOUT" },              /* STATUS_IO_TIMEOUT */
    { 7,  0xC0000184u, "HV_ERR_NOT_VIRTUALIZED" },
    { 8,  0xC0000002u, "HV_ERR_NOT_IMPLEMENTED" },      /* STATUS_NOT_IMPLEMENTED */
    { 16, 0xC00000BBu, "HV_ERR_UNSUPPORTED_VENDOR" },   /* STATUS_NOT_SUPPORTED */
    { 17, 0xC00000BBu, "HV_ERR_NO_VT" },
    { 18, 0xC00000BBu, "HV_ERR_NO_SVM" },
    { 19, 0xC00000BBu, "HV_ERR_NO_EPT" },
    { 20, 0xC00000BBu, "HV_ERR_NO_NPT" },
    { 21, 0xC0000182u, "HV_ERR_VMX_LOCKED_OFF" },       /* STATUS_DEVICE_CONFIGURATION_ERROR */
    { 22, 0xC0000182u, "HV_ERR_SVM_LOCKED_OFF" },
    { 23, 0xC00000BBu, "HV_ERR_CAP_UNAVAILABLE" },
    { 32, 0xC00000BBu, "HV_ERR_ALREADY_IN_USE" },
    { 33, 0xC00000BBu, "HV_ERR_CET_ACTIVE" },
    { 34, 0xC00000BBu, "HV_ERR_LA57_ACTIVE" },
    { 35, 0xC00000BBu, "HV_ERR_FORCED_CONTROL" },
    { 36, 0xC00000BBu, "HV_ERR_SME_ACTIVE" },
    { 37, 0xC00000BBu, "HV_ERR_NXE_OFF" },
    { 48, 0xC00000BBu, "HV_ERR_CPU_MISMATCH" },
    { 49, 0xC00000BBu, "HV_ERR_CPU_COUNT_CHANGED" },
    { 50, 0xC00000BBu, "HV_ERR_TOO_MANY_CPUS" },
    { 51, 0xC0000184u, "HV_ERR_WRONG_CPU" },
    { 64, 0xC0000001u, "HV_ERR_VMXON" },                /* STATUS_UNSUCCESSFUL */
    { 65, 0xC0000001u, "HV_ERR_VMCLEAR" },
    { 66, 0xC0000001u, "HV_ERR_VMPTRLD" },
    { 67, 0xC0000001u, "HV_ERR_VMWRITE" },
    { 68, 0xC0000001u, "HV_ERR_VMLAUNCH" },
    { 69, 0xC0000001u, "HV_ERR_VMRUN" },
    { 80, 0xC0000001u, "HV_ERR_LAUNCH_FAILED" },
    { 81, 0xC0000001u, "HV_ERR_ROLLBACK_FAILED" },
    { 82, 0xC0000001u, "HV_ERR_UNLOAD_FAILED" },
    { 96, 0xC00000D0u, "HV_ERR_ACK_REQUIRED" },         /* STATUS_REQUEST_NOT_ACCEPTED */
    { 97, 0xC0000022u, "HV_ERR_NOT_OWNER" },            /* STATUS_ACCESS_DENIED */
    { 98, 0xC0000022u, "HV_ERR_BAD_COOKIE" },
    { 99, 0xC0000022u, "HV_ERR_DENIED_RANGE" },
};

static void test_status(void)
{
    int s;
    size_t i;
    int known = 0;

    for (i = 0; i < sizeof(g_expect_status) / sizeof(g_expect_status[0]); i++) {
        const EXPECT_STATUS *e = &g_expect_status[i];
        CHECK(hv_status_is_known((HV_STATUS)e->status));
        CHECK(strcmp(hv_status_name((HV_STATUS)e->status), e->name) == 0);
        CHECK_EQ(hv_status_to_nt((HV_STATUS)e->status), e->nt);
    }
    /* Every value below the limit is either in the expectation table or unknown to the
     * driver: a status added to the header without a row here fails. */
    for (s = 0; s < (int)HV_STATUS_LIMIT; s++) {
        int expected = 0;
        for (i = 0; i < sizeof(g_expect_status) / sizeof(g_expect_status[0]); i++) {
            if (g_expect_status[i].status == s) { expected = 1; }
        }
        CHECK_EQ(hv_status_is_known((HV_STATUS)s), expected);
        if (hv_status_is_known((HV_STATUS)s)) { known++; }
        else {
            CHECK(strcmp(hv_status_name((HV_STATUS)s), "HV_STATUS_UNKNOWN") == 0);
            CHECK_EQ(hv_status_to_nt((HV_STATUS)s), 0xC0000001u);
        }
    }
    CHECK_EQ(known, sizeof(g_expect_status) / sizeof(g_expect_status[0]));
    CHECK(!hv_status_is_known((HV_STATUS)HV_STATUS_LIMIT));
    CHECK(!hv_status_is_known((HV_STATUS)-1));
    /* The enumerators carry the numbers of the table above. */
    CHECK_EQ(HV_ERR_NOT_IMPLEMENTED, 8);
    CHECK_EQ(HV_ERR_CAP_UNAVAILABLE, 23);
    CHECK_EQ(HV_ERR_WRONG_CPU, 51);
    CHECK_EQ(HV_ERR_DENIED_RANGE, 99);
}

static void test_fatal_names(void)
{
    u32 r, q;

    CHECK(strcmp(hv_fatal_name(0), "?") == 0);
    CHECK(strcmp(hv_fatal_name(HV_FATAL_REASON_LIMIT), "?") == 0);
    CHECK(strcmp(hv_fatal_name(0xFFFFFFFFu), "?") == 0);
    for (r = 1; r < HV_FATAL_REASON_LIMIT; r++) {
        CHECK(strcmp(hv_fatal_name(r), "?") != 0);
        CHECK(strlen(hv_fatal_name(r)) > 2);
        for (q = r + 1; q < HV_FATAL_REASON_LIMIT; q++) {
            CHECK(strcmp(hv_fatal_name(r), hv_fatal_name(q)) != 0);
        }
    }
    /* Names and numbers as 03 11.2 lists them, in order. */
    CHECK(strcmp(hv_fatal_name(1), "UNKNOWN_EXIT") == 0);
    CHECK(strcmp(hv_fatal_name(6), "NP_UNRESOLVED") == 0);
    CHECK(strcmp(hv_fatal_name(9), "ROOT_FAULT") == 0);
    CHECK(strcmp(hv_fatal_name(25), "ASSERT") == 0);
    CHECK(strcmp(hv_fatal_name(27), "UNKNOWN_MSR_POLICY") == 0);
    CHECK_EQ(HV_FATAL_ASSERT, 25);
    CHECK_EQ(HV_FATAL_NOT_IMPLEMENTED, 28);
}

/* ====================================================================================== */
/*  backend tables                                                                         */
/* ====================================================================================== */
static void test_ops(const HV_BACKEND_OPS *ops, u32 vendor, const char *name, u32 fmt_caps)
{
    HV_CPU_PROBE probe, probe2;
    HV_START_CONFIG cfg;
    HV_BACKEND_PLAN plan, plan_before;
    HV_VCPU *v;
    HV_INJECT ev;
    HV_CFG_EPOCH epoch;
    HV_CRASH_RECORD *crash;
    void *be_global = (void *)(size_t)0x1234;
    int caught;

    /* identity */
    CHECK_EQ(ops->abi, HV_BACKEND_ABI);
    CHECK_EQ(ops->vendor, vendor);
    CHECK(ops->name != NULL && strcmp(ops->name, name) == 0);

    /* completeness: no member is NULL (the contract suite's first rule, 07 2.4) */
    CHECK(ops->probe_cpu != NULL);
    CHECK(ops->probe_merge != NULL);
    CHECK(ops->plan != NULL);
    CHECK(ops->global_create != NULL);
    CHECK(ops->global_destroy != NULL);
    CHECK(ops->memtype_map != NULL);
    CHECK(ops->cpu_create != NULL);
    CHECK(ops->cpu_destroy != NULL);
    CHECK(ops->cpu_enable != NULL);
    CHECK(ops->cpu_disable != NULL);
    CHECK(ops->cpu_launch != NULL);
    CHECK(ops->reg_get != NULL);
    CHECK(ops->reg_set != NULL);
    CHECK(ops->inject != NULL);
    CHECK(ops->advance_rip != NULL);
    CHECK(ops->step_arm != NULL);
    CHECK(ops->np_flush != NULL);
    CHECK(ops->cfg_apply != NULL);
    CHECK(ops->tsc_adjust != NULL);
    CHECK(ops->set_syscall_segments != NULL);
    CHECK(ops->devirt != NULL);
    CHECK(ops->crash_capture != NULL);
    CHECK(ops->np_format != NULL);
    /* the table is exactly the 3 identity fields, 22 functions and the format pointer */
    CHECK_EQ(sizeof(HV_BACKEND_OPS), 8 + 8 + 22 * sizeof(void *) + sizeof(void *));
    if (ops->np_format == NULL) { return; }
    CHECK(ops->np_format->table_entry != NULL);
    CHECK(ops->np_format->leaf_entry != NULL);
    CHECK(ops->np_format->entry_perm != NULL);
    CHECK(ops->np_format->entry_with_perm != NULL);
    CHECK(ops->np_format->present != NULL);
    CHECK(ops->np_format->is_leaf != NULL);
    CHECK(ops->np_format->pa != NULL);
    CHECK(ops->np_format->root_value != NULL);
    CHECK_EQ(ops->np_format->caps, fmt_caps);

    v = (HV_VCPU *)calloc(1, sizeof(HV_VCPU));
    crash = (HV_CRASH_RECORD *)calloc(1, sizeof(HV_CRASH_RECORD));
    if (v == NULL || crash == NULL) { CHECK(0); return; }
    v->magic = HV_VCPU_MAGIC;
    v->ops = ops;

    /* A. probe and plan */
    memset(&probe, 0xA5, sizeof(probe));
    CHECK_EQ(ops->probe_cpu(&probe), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(probe.vendor, vendor);
    CHECK_EQ(probe.features, 0);
    CHECK_EQ(probe.refusal, 0);
    memset(&probe2, 0, sizeof(probe2));
    CHECK_EQ(ops->probe_merge(&probe, &probe2), HV_ERR_NOT_IMPLEMENTED);
    memset(&cfg, 0, sizeof(cfg));
    memset(&plan, 0x5A, sizeof(plan));
    plan_before = plan;
    CHECK_EQ(ops->plan(&probe, &cfg, &plan), HV_ERR_NOT_IMPLEMENTED);
    CHECK(memcmp(&plan, &plan_before, sizeof(plan)) == 0);      /* a failing plan writes nothing */

    /* B. allocation */
    CHECK_EQ(ops->global_create(&plan, &be_global), HV_ERR_NOT_IMPLEMENTED);
    CHECK(be_global == NULL);
    ops->global_destroy(NULL);
    CHECK(ops->memtype_map(NULL) == NULL);
    CHECK_EQ(ops->cpu_create(v), HV_ERR_NOT_IMPLEMENTED);
    CHECK(v->be == NULL);
    ops->cpu_destroy(v);

    /* C. transitions: nothing is enabled, nothing is launched */
    CHECK_EQ(ops->cpu_enable(v), HV_ERR_NOT_IMPLEMENTED);
    ops->cpu_disable(v);
    CHECK_EQ(ops->cpu_launch(v, &v->launch), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(v->first_entry_done, 0);

    /* D. root operations */
    CHECK_EQ(ops->reg_get(v, HVR_RIP), 0);
    CHECK_EQ(ops->reg_get(v, HVR_CPL), 0);
    ops->reg_set(v, HVR_RIP, 0x1000);
    memset(&ev, 0, sizeof(ev));
    ev.vector = 6;
    ev.type = HV_EVT_EXCEPTION;
    CHECK_EQ(ops->inject(v, &ev), HV_ERR_NOT_IMPLEMENTED);
    ops->advance_rip(v);
    CHECK_EQ(ops->step_arm(v), HV_ERR_NOT_IMPLEMENTED);
    ops->np_flush(v, HV_FLUSH_THIS);
    ops->np_flush(v, HV_FLUSH_ALL);
    memset(&epoch, 0, sizeof(epoch));
    ops->cfg_apply(v, &epoch);
    ops->tsc_adjust(v, -5);
    ops->set_syscall_segments(v, HV_SYSSEG_SYSCALL, 0x10, 0x18);
    ops->crash_capture(v, crash);
    {
        static const HV_CRASH_RECORD zero = { 0 };
        CHECK(memcmp(crash, &zero, sizeof(zero)) == 0);
    }

    /* devirt may not return: the stub takes the fatal path with NOT_IMPLEMENTED */
    g_fatal_reason = 0;
    g_fatal_v = NULL;
    CATCH_FATAL(caught, ops->devirt(v, 0x77));
    CHECK_EQ(caught, 1);
    CHECK_EQ(g_fatal_reason, HV_FATAL_NOT_IMPLEMENTED);
    CHECK(g_fatal_v == v);
    CHECK_EQ(g_fatal_p2, 0x77);
    CHECK_EQ(g_fatal_p1 >> 32, (vendor == HV_VENDOR_INTEL) ? 64u : 96u);   /* the file id of the stub (manifest id=) */

    /* E. the stub format encodes nothing */
    CHECK_EQ(ops->np_format->table_entry(0x1000), HV_NP_BADENTRY);
    CHECK_EQ(ops->np_format->leaf_entry(1, 0x1000, HV_PERM_RWX, HV_MT_WB), HV_NP_BADENTRY);
    CHECK_EQ(ops->np_format->entry_perm(0x1007), 0);
    CHECK_EQ(ops->np_format->entry_with_perm(0x1007, HV_PERM_R, 0), HV_NP_BADENTRY);
    CHECK_EQ(ops->np_format->present(0x1007), 0);
    CHECK_EQ(ops->np_format->is_leaf(0x1007, 1), 0);
    CHECK_EQ(ops->np_format->pa(0x1007), 0);
    CHECK_EQ(ops->np_format->root_value(0x1000), 0);

    free(crash);
    free(v);
}

/* ====================================================================================== */
/*  core skeleton                                                                          */
/* ====================================================================================== */
static void test_core_init(void)
{
    HV_PLAT bad;
    HV_REPORT rep;
    HV_START_CONFIG cfg;
    HV_QUERY_OUT q;

    /* Intel, bare metal */
    reset_core(HV_VENDOR_INTEL);
    CHECK_EQ(hv_detect_vendor(&g_fake_plat), HV_VENDOR_INTEL);
    CHECK_EQ(g_hv.session, HV_SESSION_UNLOADED);
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK_EQ(g_hv.session, HV_SESSION_PROBED);
    CHECK(g_hv.ops == &g_hv_ops_intel);
    CHECK(g_hv.plat == &g_fake_plat);
    CHECK(hv_plat() == &g_fake_plat);
    CHECK_EQ(g_hv.vendor, HV_VENDOR_INTEL);
    CHECK_EQ(g_hv.load_cpu_count, 4);
    CHECK_EQ(g_hv.common.parent_present, 0);
    CHECK_EQ(g_hv.common.parent_kind, HV_PARENT_NONE);
    CHECK_EQ(g_hv.env_class, HV_ENV_BARE_METAL);
    CHECK_EQ(g_hv.common.maxphyaddr, 48);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(g_hv.common.features, 0);
    /* a second init is refused and changes nothing */
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_ERR_WRONG_STATE);
    CHECK_EQ(g_hv.session, HV_SESSION_PROBED);

    /* START: legal state, not implemented; the report says so */
    memset(&cfg, 0, sizeof(cfg));
    memset(&rep, 0xEE, sizeof(rep));
    CHECK_EQ(hv_session_start(&cfg, &rep), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(rep.hv_status, HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(rep.nt_status, 0xC0000002u);
    CHECK_EQ(rep.cpu, HV_REPORT_NO_CPU);
    CHECK_EQ(rep.phase, HV_PHASE_STATE_CHECK);
    CHECK_EQ(rep.reserved, 0);
    CHECK_EQ(g_hv.session, HV_SESSION_PROBED);                 /* nothing started */
    CHECK_EQ(g_hv.last_report.hv_status, HV_ERR_NOT_IMPLEMENTED);
    /* STOP: nothing runs, so the state is wrong */
    CHECK_EQ(hv_session_stop(0, &rep), HV_ERR_WRONG_STATE);
    CHECK_EQ(rep.phase, HV_PHASE_UNLOAD);
    CHECK_EQ(rep.nt_status, 0xC0000184u);

    /* the old capability check feeds QUERY (legacy bridge) */
    hv_core_note_legacy_probe(1, 1);
    CHECK_EQ(g_hv.common.features, HV_F_NESTED_PAGING);
    CHECK_EQ(g_hv.load_probe_status, HV_OK);
    hv_core_note_legacy_probe(1, 0);
    CHECK_EQ(g_hv.common.features, 0);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_NO_EPT);
    hv_core_note_legacy_probe(0, 0);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_NO_VT);
    hv_core_note_legacy_probe(1, 1);

    /* QUERY */
    memset(&q, 0xEE, sizeof(q));
    hv_session_query(&q);
    CHECK_EQ(q.rsp.abi, HV_ABI_VERSION);
    CHECK_EQ(q.rsp.hv_status, HV_OK);
    CHECK_EQ(q.abi, HV_ABI_VERSION);
    CHECK_EQ(q.event_abi, HV_EVENT_ABI_VERSION);
    CHECK_EQ(q.session_state, HV_SESSION_PROBED);
    CHECK_EQ(q.notice_id, HV_NOTICE_ID);
    CHECK_EQ(q.env_class, HV_ENV_BARE_METAL);
    CHECK_EQ(q.vendor, HV_VENDOR_INTEL);
    CHECK_EQ(q.cpu_count, 4);
    CHECK_EQ(q.features_available, HV_F_NESTED_PAGING);
    CHECK_EQ(q.features_enabled, 0);
    CHECK_EQ(q.cpus_running, 0);
    CHECK_EQ(q.parent_kind, HV_PARENT_NONE);
    CHECK_EQ(q.reserved, 0);
    CHECK_EQ(q.reserved2, 0);
    CHECK_EQ(q.reserved3, 0);
    CHECK_EQ(q.confirm_phrase[0], 0);
#ifdef HV_TEST_HOOKS
    CHECK_EQ(q.flags, HVQ_TEST_HOOKS);
#else
    CHECK_EQ(q.flags, 0);
#endif

    /* fini: PROBED -> UNLOADED; START is then refused for the state */
    hv_core_fini();
    CHECK_EQ(g_hv.session, HV_SESSION_UNLOADED);
    CHECK_EQ(hv_session_start(&cfg, &rep), HV_ERR_WRONG_STATE);
    CHECK_EQ(rep.nt_status, 0xC0000184u);
    /* a note that arrives after fini is ignored */
    g_hv.common.features = 0;
    hv_core_note_legacy_probe(1, 1);
    CHECK_EQ(g_hv.common.features, 0);

    /* AMD under each known parent */
    reset_core(HV_VENDOR_AMD);
    g_fake_hypervisor = 1;
    g_fake_parent = 0;
    g_fake_maxphy = 0;
    g_fake_cpus = 16;
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK(g_hv.ops == &g_hv_ops_amd);
    CHECK_EQ(g_hv.common.parent_present, 1);
    CHECK_EQ(g_hv.common.parent_kind, HV_PARENT_HYPERV);
    CHECK_EQ(g_hv.env_class, HV_ENV_VM_GUEST);
    CHECK_EQ(g_hv.common.maxphyaddr, 36);                      /* leaf 80000008h absent (03 4.2) */
    CHECK_EQ(g_hv.load_cpu_count, 16);
    hv_core_note_legacy_probe(1, 0);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_NO_NPT);
    hv_core_note_legacy_probe(0, 1);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_NO_SVM);
    hv_core_fini();
    reset_core(HV_VENDOR_AMD); g_fake_hypervisor = 1; g_fake_parent = 1;
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK_EQ(g_hv.common.parent_kind, HV_PARENT_VMWARE);
    hv_core_fini();
    reset_core(HV_VENDOR_AMD); g_fake_hypervisor = 1; g_fake_parent = 2;
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK_EQ(g_hv.common.parent_kind, HV_PARENT_KVM);
    hv_core_fini();
    reset_core(HV_VENDOR_AMD); g_fake_hypervisor = 1; g_fake_parent = 3;
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK_EQ(g_hv.common.parent_kind, HV_PARENT_OTHER);
    hv_core_fini();

    /* unknown vendor: the driver still loads, with no backend */
    reset_core(HV_VENDOR_UNKNOWN);
    CHECK_EQ(hv_detect_vendor(&g_fake_plat), HV_VENDOR_UNKNOWN);
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    CHECK(g_hv.ops == NULL);
    CHECK_EQ(g_hv.load_probe_status, HV_ERR_UNSUPPORTED_VENDOR);
    hv_core_note_legacy_probe(1, 1);                           /* ignored without a backend */
    CHECK_EQ(g_hv.common.features, 0);
    hv_session_query(&q);
    CHECK_EQ(q.vendor, HV_VENDOR_UNKNOWN);
    CHECK_EQ(q.features_available, 0);
    hv_core_fini();

    /* a platform table of another revision or size is refused */
    reset_core(HV_VENDOR_INTEL);
    bad = g_fake_plat;
    bad.abi = HV_PLAT_ABI + 1;
    CHECK_EQ(hv_core_init(&bad), HV_ERR_ABI_VERSION);
    bad = g_fake_plat;
    bad.size = sizeof(HV_PLAT) - 8;
    CHECK_EQ(hv_core_init(&bad), HV_ERR_ABI_VERSION);
    CHECK_EQ(hv_core_init(NULL), HV_ERR_ABI_VERSION);
    CHECK_EQ(g_hv.session, HV_SESSION_UNLOADED);
}

static void test_core_stubs(void)
{
    HV_VCPU *v = (HV_VCPU *)calloc(1, sizeof(HV_VCPU));
    HV_VCPU *out = (HV_VCPU *)(size_t)1;
    HV_REPORT rep;
    HV_NP np;
    HV_BACKEND_PLAN plan;
    HV_EV_RING *ring = (HV_EV_RING *)(size_t)1;
    HV_DRAIN_IN din;
    u8 buf[64];
    u64 e[4] = { 1, 2, 3, 4 };
    u32 aux = 9, written = 9, stride = 9, perm = 9, level = 9, tight = 9;
    u64 value = 9;
    int caught;
    int i;

    if (v == NULL) { CHECK(0); return; }
    reset_core(HV_VENDOR_INTEL);
    CHECK_EQ(hv_core_init(&g_fake_plat), HV_OK);
    v->magic = HV_VCPU_MAGIC;

    CHECK_EQ(hv_probe_all(&g_hv, &rep), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(rep.phase, HV_PHASE_PROBE);
    CHECK_EQ(hv_vcpu_create(&g_hv, 0, &out), HV_ERR_NOT_IMPLEMENTED);
    CHECK(out == NULL);
    hv_vcpu_destroy(&g_hv, NULL);
    CHECK_EQ(hv_cpu_launch(v), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(v->state, HV_CPU_ABSENT);                         /* the stub does not touch the state */
    CHECK_EQ(hv_launch_dispatch(v), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(hv_cpu_unload(v), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(hv_cpu_ping(v), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(hv_call(HV_CALL_PING, 0, 0, &aux), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(aux, 0);
    CHECK_EQ(hv_session_diag(HVDIAG_KIND_CPU, 0, 1, buf, sizeof(buf), &written, &stride), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(written, 0);
    CHECK_EQ(stride, 0);

    /* root services */
    v->exit.cls = HVX_CPUID;
    v->exit.rip = 0xFFFFF80000001234ull;
    CATCH_FATAL(caught, (void)hv_core_exit(v, &v->exit));
    CHECK_EQ(caught, 1);
    CHECK_EQ(g_fatal_reason, HV_FATAL_NOT_IMPLEMENTED);
    CHECK_EQ(g_fatal_p1 >> 32, 16);                            /* file id of exit_core.c */
    CHECK_EQ(g_fatal_p2, HVX_CPUID);
    CHECK_EQ(g_fatal_p3, 0xFFFFF80000001234ull);

    g_hv.np_epoch = 5; g_hv.cfg_epoch = 7; g_hv.guest_tlb_epoch = 11;
    CHECK_EQ(hv_epoch_read(), 5);
    CHECK_EQ(hv_cfg_epoch_read(), 7);
    CHECK_EQ(hv_guest_tlb_epoch_read(), 11);
    CHECK(hv_cfg_current() == &g_hv.cfg[1]);
    g_hv.cfg_epoch = 8;
    CHECK(hv_cfg_current() == &g_hv.cfg[0]);
    CHECK_EQ(hv_pa_register(0x1000, 1, HV_PCLASS_H, HV_POBJ_BACKEND_CPU), HV_ERR_NOT_IMPLEMENTED);

    hv_flight(v, HVX_CPUID, HV_ACT_ADVANCE, 0, 0);
    CHECK_EQ(v->flight_head, 0);
    hv_ev_emit(v, EV_DIAG, HVEF_CRITICAL, 1, 2, 3);
    hv_ev_emit_cont(v, EV_HOOK_HIT, 0, 1, 2, 3, e, 1);
    memset(&din, 0, sizeof(din));
    CHECK_EQ(hv_ev_drain(&g_hv, &din, buf, sizeof(buf), &written), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(written, 0);
    CHECK_EQ(hv_ev_ring_create(&g_fake_plat, 0, 1024, &ring), HV_ERR_NOT_IMPLEMENTED);
    CHECK(ring == NULL);
    hv_ev_ring_destroy(&g_fake_plat, NULL);

    memset(buf, 0xCC, sizeof(buf));
    CHECK_EQ(hv_host_read_phys(v, 0x1000, buf, 32), HV_ERR_NOT_IMPLEMENTED);
    for (i = 0; i < 32; i++) { CHECK_EQ(buf[i], 0); }         /* failure zero-fills (06 3.6 rule 5) */
    CHECK_EQ(buf[32], 0xCC);

    memset(&np, 0xCC, sizeof(np));
    memset(&plan, 0, sizeof(plan));
    CHECK_EQ(hv_np_build(&g_fake_plat, g_hv_ops_intel.np_format, &plan, NULL, NULL, 0, 0, &np), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(np.root_pa, 0);
    CHECK(np.fmt == NULL);
    hv_np_free(&g_fake_plat, &np);
    CHECK_EQ(hv_np_walk(&np, 0x1000, e), 0);
    CHECK_EQ(e[0] | e[1] | e[2] | e[3], 0);
    e[0] = 5;
    CHECK_EQ(hv_np_walk_entries(0x1000, e), 0);
    CHECK_EQ(e[0], 0);
    CHECK_EQ(hv_np_split(&np, 0x1000, HV_NP_LEVEL_4K), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(hv_np_set_perm(&np, 0x1000, HV_PERM_R, &tight), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(tight, 0);
    CHECK_EQ(hv_np_get_perm(&np, 0x1000, &perm, &level), HV_ERR_NOT_IMPLEMENTED);
    CHECK_EQ(perm, 0);
    CHECK_EQ(level, 0);

    /* the analysis table core runs with until role L has one */
    CHECK_EQ(g_hv.an.abi, HV_ANALYSIS_ABI);
    CHECK(g_hv.an.ioctl != NULL && g_hv.an.np_fault != NULL && g_hv.an.exception != NULL);
    CHECK(g_hv.an.start != NULL && g_hv.an.stop != NULL && g_hv.an.quiesce != NULL);
    CHECK(g_hv.an.cr3 != NULL && g_hv.an.step_done != NULL);
    written = 9;
    CHECK_EQ(g_hv.an.ioctl(&g_hv, 0x820, buf, 32, buf, sizeof(buf), &written), HV_ERR_CAP_UNAVAILABLE);
    CHECK_EQ(written, 0);
    CHECK_EQ(g_hv.an.np_fault(v, &v->exit), HV_AN_UNHANDLED);
    CHECK_EQ(g_hv.an.exception(v, &v->exit), HV_AN_UNHANDLED);
    CHECK_EQ(g_hv.an.start(&g_hv, NULL), HV_OK);
    (void)value;

    hv_core_fini();
    free(v);
}

static void test_stat_keyed(void)
{
    HV_DIAG_KEYED t;
    u32 i;

    memset(&t, 0, sizeof(t));
    hv_stat_keyed(&t, 2);
    hv_stat_keyed(&t, 3);
    hv_stat_keyed(&t, 2);
    CHECK_EQ(t.used, 2);
    CHECK_EQ(t.total, 3);
    CHECK_EQ(t.other, 0);
    CHECK_EQ(t.slot[0].key, 2);
    CHECK_EQ(t.slot[0].count, 2);
    CHECK_EQ(t.slot[1].key, 3);
    CHECK_EQ(t.slot[1].count, 1);
    /* fill the table, then one more key goes to `other` */
    for (i = 100; i < 100 + HV_DIAG_KEYED_SLOTS - 2; i++) { hv_stat_keyed(&t, i); }
    CHECK_EQ(t.used, HV_DIAG_KEYED_SLOTS);
    hv_stat_keyed(&t, 9999);
    hv_stat_keyed(&t, 9998);
    CHECK_EQ(t.used, HV_DIAG_KEYED_SLOTS);
    CHECK_EQ(t.other, 2);
    CHECK_EQ(t.total, 3 + HV_DIAG_KEYED_SLOTS - 2 + 2);
    /* a known key still counts when the table is full */
    hv_stat_keyed(&t, 3);
    CHECK_EQ(t.slot[1].count, 2);
    /* saturation, not wrap */
    t.slot[0].count = 0xFFFFFFFFu;
    hv_stat_keyed(&t, 2);
    CHECK_EQ(t.slot[0].count, 0xFFFFFFFFu);
    /* a corrupt `used` never indexes past the table */
    t.used = 1000;
    hv_stat_keyed(&t, 424242);
    CHECK_EQ(t.other, 3);
}

/* ====================================================================================== */
/*  ABI constants and layout facts stated literally in the design                          */
/* ====================================================================================== */
static void test_abi_and_layout(void)
{
    u64 p1;

    /* 06 2.3: CTL_CODE(0x8000, function, METHOD_BUFFERED, access), computed here by hand. */
    CHECK_EQ(IOCTL_ALETHEIA_START,    (0x8000u << 16) | (3u << 14) | (0x800u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_STOP,     (0x8000u << 16) | (3u << 14) | (0x801u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_QUERY,    (0x8000u << 16) | (1u << 14) | (0x802u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_READ_GPA, (0x8000u << 16) | (3u << 14) | (0x803u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_DRAIN,    (0x8000u << 16) | (1u << 14) | (0x804u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_ATTACH,   (0x8000u << 16) | (3u << 14) | (0x805u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_DIAG,     (0x8000u << 16) | (1u << 14) | (0x807u << 2));
    CHECK_EQ(IOCTL_ALETHEIA_SET_HIDE, (0x8000u << 16) | (3u << 14) | (0x870u << 2));
    CHECK_EQ(HV_ABI_IOCTL_FUNCTION(IOCTL_ALETHEIA_ARM), 0x820);
    /* M0-20: session state numbers */
    CHECK_EQ(HV_SESSION_UNLOADED, 0); CHECK_EQ(HV_SESSION_PROBED, 1); CHECK_EQ(HV_SESSION_STARTING, 2);
    CHECK_EQ(HV_SESSION_RUNNING, 3);  CHECK_EQ(HV_SESSION_STOPPING, 4); CHECK_EQ(HV_SESSION_SUSPENDED, 5);
    CHECK_EQ(HV_SESSION_FAULTED, 6);
    /* 06 2.2, 2.5, 4.1: sizes in the IOCTL table */
    CHECK_EQ(sizeof(HV_REQ_HDR), 32);  CHECK_EQ(sizeof(HV_RSP_HDR), 32); CHECK_EQ(sizeof(HV_REPORT), 32);
    CHECK_EQ(sizeof(HV_START_IN), 128); CHECK_EQ(sizeof(HV_START_OUT), 96); CHECK_EQ(sizeof(HV_STOP_OUT), 64);
    CHECK_EQ(sizeof(HV_QUERY_OUT), 192); CHECK_EQ(sizeof(HV_READ_GPA_IN), 48);
    CHECK_EQ(sizeof(HV_DRAIN_IN), 48); CHECK_EQ(sizeof(HV_DRAIN_HDR), 64);
    CHECK_EQ(sizeof(HV_EVENT), 64); CHECK_EQ(sizeof(HV_EVENT_CONT), 64);
    CHECK_EQ(sizeof(HV_DIAG_IN), 40); CHECK_EQ(sizeof(HV_DIAG_OUT), 40); CHECK_EQ(sizeof(HV_DIAG_CPU), 128);
    CHECK_EQ(sizeof(HV_ARM_IN), 56); CHECK_EQ(sizeof(HV_ARM_RANGE), 24); CHECK_EQ(sizeof(HV_ARM_OUT), 48);
    CHECK_EQ(sizeof(HV_SYSCALL_TRACE_IN), 1080); CHECK_EQ(sizeof(HV_DRIVER_TRACE_IN), 184);
    CHECK_EQ(HV_DRAIN_MAX_RECORDS, 16383);
    /* 06 3.2: the channel */
    CHECK_EQ(HV_CALL_PING, 1); CHECK_EQ(HV_CALL_SYNC, 2); CHECK_EQ(HV_CALL_UNLOAD, 3);
    CHECK_EQ(HV_CALL_LEAF_MIN, 0x20000000u); CHECK_EQ(HV_CALL_LEAF_MAX, 0x3FFFFFFFu);
    /* 03 4.2.1: feature bits */
    CHECK_EQ(HV_F_NESTED_PAGING, 1ull << 0); CHECK_EQ(HV_F_SINGLE_STEP, 1ull << 3);
    CHECK_EQ(HV_F_VPID_OR_ASID, 1ull << 8);  CHECK_EQ(HV_F_REQUIRED_OK, 1ull << 63);
    /* 03 4.1, 4.3: enumerations */
    CHECK_EQ(HV_ACT_ADVANCE, 0); CHECK_EQ(HV_ACT_DEVIRT, 4);
    CHECK_EQ(HV_PERM_R, 1); CHECK_EQ(HV_PERM_W, 2); CHECK_EQ(HV_PERM_X, 4); CHECK_EQ(HV_PERM_UNKNOWN, 0x80);
    CHECK_EQ(HVX_CPUID, 1); CHECK_EQ(HVX_FOREIGN_HYPERCALL, 9); CHECK_EQ(HVX_INTR_WINDOW, 10);
    CHECK_EQ(HVR_RIP, 0); CHECK_EQ(HVR_INTR_SHADOW, 21);
    /* 03 4.3, 8.1: the frame */
    CHECK_EQ(sizeof(GUEST_REGISTERS), 0x80); CHECK_EQ(sizeof(HV_EXIT_FRAME), 0xF0);
    CHECK_EQ(HV_FRAME_TOTAL, 0x110);
    CHECK_EQ(HV_OFFSETOF(HV_EXIT_FRAME, xmm), 0x80); CHECK_EQ(HV_OFFSETOF(HV_EXIT_FRAME, mxcsr), 0xE0);
    CHECK_EQ(HV_OFFSETOF(GUEST_REGISTERS, rcx), 8); CHECK_EQ(HV_OFFSETOF(GUEST_REGISTERS, r15), 0x78);
    /* 03 6.2, 6.3 (M0-21, M0-22, M0-23) */
    CHECK_EQ(sizeof(HV_HOST_TOP), 16);
    CHECK_EQ(HV_HOST_STACK_PAGES, 9);
    CHECK_EQ(HV_IST_SIZE, 0x2000); CHECK_EQ(HV_IST_COUNT, 3);
    CHECK_EQ(HV_K_BASE, 0x0000400000000000ull); CHECK_EQ(HV_L_BASE, 0x0000008000000000ull);
    CHECK_EQ(HV_HOST_PA_LIMIT, 1ull << 46);
    CHECK_EQ(HV_FATAL_STACK_PAGES * 4096u, 32768);
    CHECK_EQ(sizeof(HV_HOST_IMAGE), 8192);                     /* M0-5 */
    /* the IST arithmetic of 03 6.3 lands on the block we put there */
    {
        u64 base = 0xFFFFA80012340000ull;                      /* an 8 KiB aligned block */
        u64 rsp = base + 0x1F30;                               /* anywhere inside it */
        u64 top = (rsp | (HV_IST_SIZE - 1)) - 15;
        CHECK_EQ(top, base + HV_IST_SIZE - sizeof(HV_IST_TOP));
        CHECK_EQ(HV_IST_RSP(base), top);
        CHECK_EQ(top & 15, 0);
    }
    /* host stack geometry: a stack address identifies its processor */
    CHECK_EQ(HV_HOST_STACK_ALIAS(0), HV_L_BASE);
    CHECK_EQ((HV_HOST_RSP(7) - HV_L_BASE) / HV_HOST_STACK_STRIDE, 7);
    CHECK_EQ((HV_HOST_STACK_ALIAS(7) + 4096 - HV_L_BASE) / HV_HOST_STACK_STRIDE, 7);
    CHECK_EQ(HV_HOST_RSP(0) & 15, 0);
    CHECK_EQ(HV_HOST_STACK_TOP(0) - HV_HOST_STACK_ALIAS(0), 9 * 4096);
    CHECK_EQ(HV_HOST_STACK_ALIAS(1) - HV_HOST_STACK_TOP(0), 4096);   /* the unmapped page between two stacks */
    /* M0-6, M0-11, M0-17 */
    CHECK_EQ(sizeof(((HV_CRASH_RECORD *)0)->vendor), 120 * 8);
    CHECK_EQ(HV_OFFSETOF(HV_DEVIRT_IMAGE, r15) - HV_OFFSETOF(HV_DEVIRT_IMAGE, slack) >= 0x100, 1);
    CHECK_EQ(HV_OFFSETOF(HV_DEVIRT_IMAGE, rip) - HV_OFFSETOF(HV_DEVIRT_IMAGE, r15), 15 * 8);
    CHECK_EQ(HV_OFFSETOF(HV_DEVIRT_IMAGE, ss) - HV_OFFSETOF(HV_DEVIRT_IMAGE, rip), 4 * 8);
    CHECK_EQ(sizeof(HV_VCPU) % 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, frame) % 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, state) % 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, ops) / 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, be) / 4096, 0);
    CHECK_EQ((HV_OFFSETOF(HV_VCPU, host) + sizeof(HV_HOST_CPU) - 1) / 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, hypercall_token) / 4096, 0);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, exit) / 4096, 1);
    CHECK_EQ((HV_OFFSETOF(HV_VCPU, crash) + sizeof(HV_CRASH_RECORD) - 1) / 4096, 2);
    CHECK_EQ(HV_OFFSETOF(HV_VCPU, state) / 4096, 3);
    /* 03 11.2: P1 packing, both directions, every field at its bit position */
    p1 = HV_FATAL_P1(HV_FATAL_ROOT_FAULT, 0x0123, HV_CPU_RUNNING, HV_VENDOR_AMD, HV_SESSION_RUNNING);
    CHECK_EQ(p1 & 0xFFFF, HV_FATAL_ROOT_FAULT);
    CHECK_EQ((p1 >> 16) & 0xFFFF, 0x0123);
    CHECK_EQ((p1 >> 32) & 0xFF, HV_CPU_RUNNING);
    CHECK_EQ((p1 >> 40) & 0xFF, HV_VENDOR_AMD);
    CHECK_EQ((p1 >> 48) & 0xFF, HV_SESSION_RUNNING);
    CHECK_EQ((p1 >> 56) & 0xFF, HV_FATAL_P1_VERSION);
    CHECK_EQ(HV_FATAL_P1_REASON(p1), HV_FATAL_ROOT_FAULT);
    CHECK_EQ(HV_FATAL_P1_CPU(p1), 0x0123);
    CHECK_EQ(HV_FATAL_P1_CPU_STATE(p1), HV_CPU_RUNNING);
    CHECK_EQ(HV_FATAL_P1_VENDOR(p1), HV_VENDOR_AMD);
    CHECK_EQ(HV_FATAL_P1_SESSION(p1), HV_SESSION_RUNNING);
    CHECK_EQ(HV_FATAL_P1_VERSION_OF(p1), HV_FATAL_P1_VERSION);
    CHECK_EQ(HV_BUGCHECK_CODE, 0xA1E7A000u);                   /* M0-19 */
}

/* HV_PASSERT reaches the sink with the file id and the line; a true condition does not. */
#define HV_TEST_PASSERT_LINE 600
static void test_passert(void)
{
    int caught;
    int ok = 1;

    CATCH_FATAL(caught, HV_PASSERT(ok == 1));
    CHECK_EQ(caught, 0);
    g_assert_file = 0xFFFF;
    g_assert_line = 0;
#line HV_TEST_PASSERT_LINE
    CATCH_FATAL(caught, HV_PASSERT(ok == 2));
    CHECK_EQ(caught, 2);
    CHECK_EQ(g_assert_file, 0);                                /* this file defines no HV_FILE_ID */
    CHECK_EQ(g_assert_line, HV_TEST_PASSERT_LINE);
}

int main(void)
{
    test_status();
    test_fatal_names();
    test_ops(&g_hv_ops_intel, HV_VENDOR_INTEL, "intel-vtx", HV_NPF_EXEC_ONLY);
    test_ops(&g_hv_ops_amd, HV_VENDOR_AMD, "amd-svm", 0);
    test_core_init();
    test_core_stubs();
    test_stat_keyed();
    test_abi_and_layout();
    test_passert();

    printf("%s - p1b_interface: %d checks, %d failed\n", g_failures ? "not ok" : "ok", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
