/*
 * amd/svm_ops.c -- g_hv_ops_amd, the one symbol the AMD backend exports
 * (design/03-architecture.md 3.1 rule 5, 4.4; design/05-amd-backend.md).
 *
 * Owner: A (AMD backend). Class: ROOT. Includes only hv/ headers: it also compiles in
 * user mode for the backend contract suite (07 2.4).
 *
 * HV-P1b SKELETON, written by the HV-P1 agent (the one exception to ownership, 08 HV-P1).
 * Every op is present with its final signature and does nothing:
 *   - ops that return HV_STATUS return HV_ERR_NOT_IMPLEMENTED;
 *   - ops that return void do nothing; reg_get returns 0; memtype_map returns NULL (on AMD
 *     that is also its final behaviour, M0-1);
 *   - devirt, which may not return, takes the fatal path with HV_FATAL_NOT_IMPLEMENTED;
 *   - the nested-page format encodes nothing: every encoder returns HV_NP_BADENTRY.
 * No op executes an SVM instruction, writes a control register or an MSR, or allocates.
 * In particular cpu_enable does not set EFER.SVME and cpu_launch does not execute VMRUN.
 *
 * The pre-rebuild AMD code is still compiled from src/amd/svm.c, vmcb.c, npt.c, vmexit.c
 * and asm_svm.asm (legacy=1) and is not referenced from this table. HV-P7, P14 and P18 move
 * it into the files of 08 1.4 and replace these stubs one by one.
 */
#define HV_FILE_ID 96
#include "hv/core.h"

/* ---- A. probe and plan ---- */
static HV_STATUS svm_stub_probe_cpu(HV_CPU_PROBE *out)
{
    hv_memset(out, 0, sizeof(*out));
    out->vendor = HV_VENDOR_AMD;
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS svm_stub_probe_merge(HV_CPU_PROBE *acc, const HV_CPU_PROBE *cpu)
{
    HV_UNUSED(acc);
    HV_UNUSED(cpu);
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS svm_stub_plan(const HV_CPU_PROBE *common, const HV_START_CONFIG *cfg, HV_BACKEND_PLAN *out)
{
    HV_UNUSED(common);
    HV_UNUSED(cfg);
    HV_UNUSED(out);
    return HV_ERR_NOT_IMPLEMENTED;
}

/* ---- B. allocation ---- */
static HV_STATUS svm_stub_global_create(const HV_BACKEND_PLAN *plan, void **be_global)
{
    HV_UNUSED(plan);
    *be_global = HV_NULL;
    return HV_ERR_NOT_IMPLEMENTED;
}

static void svm_stub_global_destroy(void *be_global)
{
    HV_UNUSED(be_global);
}

static const HV_MEMTYPE_MAP *svm_stub_memtype_map(void *be_global)
{
    HV_UNUSED(be_global);
    return HV_NULL;
}

static HV_STATUS svm_stub_cpu_create(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void svm_stub_cpu_destroy(HV_VCPU *v)
{
    HV_UNUSED(v);
}

/* ---- C. per-processor transitions ---- */
static HV_STATUS svm_stub_cpu_enable(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void svm_stub_cpu_disable(HV_VCPU *v)
{
    HV_UNUSED(v);
}

static HV_STATUS svm_stub_cpu_launch(HV_VCPU *v, const HV_LAUNCH_FRAME *lf)
{
    HV_UNUSED(v);
    HV_UNUSED(lf);
    return HV_ERR_NOT_IMPLEMENTED;
}

/* ---- D. root operations ---- */
static u64 svm_stub_reg_get(HV_VCPU *v, HV_REG r)
{
    HV_UNUSED(v);
    HV_UNUSED(r);
    return 0;
}

static void svm_stub_reg_set(HV_VCPU *v, HV_REG r, u64 value)
{
    HV_UNUSED(v);
    HV_UNUSED(r);
    HV_UNUSED(value);
}

static HV_STATUS svm_stub_inject(HV_VCPU *v, const HV_INJECT *ev)
{
    HV_UNUSED(v);
    HV_UNUSED(ev);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void svm_stub_advance_rip(HV_VCPU *v)
{
    HV_UNUSED(v);
}

static HV_STATUS svm_stub_step_arm(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void svm_stub_np_flush(HV_VCPU *v, u32 kind)
{
    HV_UNUSED(v);
    HV_UNUSED(kind);
}

static void svm_stub_cfg_apply(HV_VCPU *v, const HV_CFG_EPOCH *cfg)
{
    HV_UNUSED(v);
    HV_UNUSED(cfg);
}

static void svm_stub_tsc_adjust(HV_VCPU *v, s64 delta_cycles)
{
    HV_UNUSED(v);
    HV_UNUSED(delta_cycles);
}

static void svm_stub_set_syscall_segments(HV_VCPU *v, u32 mode, u16 cs_sel, u16 ss_sel)
{
    HV_UNUSED(v);
    HV_UNUSED(mode);
    HV_UNUSED(cs_sel);
    HV_UNUSED(ss_sel);
}

static HV_NORETURN void svm_stub_devirt(HV_VCPU *v, u64 rax_status)
{
    hv_root_fatal(v, HV_FATAL_NOT_IMPLEMENTED, HV_ASSERT_ID(), rax_status, 0);
}

static void svm_stub_crash_capture(HV_VCPU *v, HV_CRASH_RECORD *out)
{
    HV_UNUSED(v);
    HV_UNUSED(out);
}

/* ---- E. nested-page format (the real one is src/amd/npt_format.c, HV-P7) ---- */
static u64 npt_stub_table_entry(u64 child_pa)
{
    HV_UNUSED(child_pa);
    return HV_NP_BADENTRY;
}

static u64 npt_stub_leaf_entry(u32 level, u64 pa, u32 perm, u32 memtype)
{
    HV_UNUSED(level);
    HV_UNUSED(pa);
    HV_UNUSED(perm);
    HV_UNUSED(memtype);
    return HV_NP_BADENTRY;
}

static u32 npt_stub_entry_perm(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static u64 npt_stub_entry_with_perm(u64 e, u32 perm, u64 enabled_features)
{
    HV_UNUSED(e);
    HV_UNUSED(perm);
    HV_UNUSED(enabled_features);
    return HV_NP_BADENTRY;
}

static int npt_stub_present(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static int npt_stub_is_leaf(u64 e, u32 level)
{
    HV_UNUSED(e);
    HV_UNUSED(level);
    return 0;
}

static u64 npt_stub_pa(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static u64 npt_stub_root_value(u64 pml4_pa)
{
    HV_UNUSED(pml4_pa);
    return 0;
}

static const HV_NP_FORMAT g_npt_format_stub = {
    0,                          /* NPT cannot express execute-only (03 4.1) */
    0,
    npt_stub_table_entry,
    npt_stub_leaf_entry,
    npt_stub_entry_perm,
    npt_stub_entry_with_perm,
    npt_stub_present,
    npt_stub_is_leaf,
    npt_stub_pa,
    npt_stub_root_value
};

const HV_BACKEND_OPS g_hv_ops_amd = {
    HV_BACKEND_ABI,
    HV_VENDOR_AMD,
    "amd-svm",
    svm_stub_probe_cpu,
    svm_stub_probe_merge,
    svm_stub_plan,
    svm_stub_global_create,
    svm_stub_global_destroy,
    svm_stub_memtype_map,
    svm_stub_cpu_create,
    svm_stub_cpu_destroy,
    svm_stub_cpu_enable,
    svm_stub_cpu_disable,
    svm_stub_cpu_launch,
    svm_stub_reg_get,
    svm_stub_reg_set,
    svm_stub_inject,
    svm_stub_advance_rip,
    svm_stub_step_arm,
    svm_stub_np_flush,
    svm_stub_cfg_apply,
    svm_stub_tsc_adjust,
    svm_stub_set_syscall_segments,
    svm_stub_devirt,
    svm_stub_crash_capture,
    &g_npt_format_stub
};
