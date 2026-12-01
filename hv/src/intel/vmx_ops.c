/*
 * intel/vmx_ops.c -- g_hv_ops_intel, the one symbol the Intel backend exports
 * (design/03-architecture.md 3.1 rule 5, 4.4; design/04-intel-backend.md section 2).
 *
 * Owner: I (Intel backend). Class: ROOT. Includes only hv/ headers: it also compiles in
 * user mode for the backend contract suite (07 2.4).
 *
 * HV-P1b SKELETON, written by the HV-P1 agent (the one exception to ownership, 08 HV-P1).
 * Every op is present with its final signature and does nothing:
 *   - ops that return HV_STATUS return HV_ERR_NOT_IMPLEMENTED;
 *   - ops that return void do nothing; reg_get returns 0; memtype_map returns NULL;
 *   - devirt, which may not return, takes the fatal path with HV_FATAL_NOT_IMPLEMENTED;
 *   - the nested-page format encodes nothing: every encoder returns HV_NP_BADENTRY.
 * No op executes a VMX instruction, writes a control register or an MSR, or allocates.
 * In particular cpu_enable does not set CR4.VMXE and cpu_launch does not enter a guest.
 *
 * The pre-rebuild Intel code is still compiled from src/intel/vmx.c, vmcs.c, ept.c,
 * vmexit.c and asm_vmx.asm (legacy=1) and is not referenced from this table. HV-P6, P13 and
 * P17 move it into the files of 08 1.4 and replace these stubs one by one. The mapping of
 * each member to its final function and file is the table in 04 section 2.
 */
#define HV_FILE_ID 64
#include "hv/core.h"

/* ---- A. probe and plan ---- */
static HV_STATUS vmx_stub_probe_cpu(HV_CPU_PROBE *out)
{
    hv_memset(out, 0, sizeof(*out));
    out->vendor = HV_VENDOR_INTEL;
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS vmx_stub_probe_merge(HV_CPU_PROBE *acc, const HV_CPU_PROBE *cpu)
{
    HV_UNUSED(acc);
    HV_UNUSED(cpu);
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS vmx_stub_plan(const HV_CPU_PROBE *common, const HV_START_CONFIG *cfg, HV_BACKEND_PLAN *out)
{
    HV_UNUSED(common);
    HV_UNUSED(cfg);
    HV_UNUSED(out);
    return HV_ERR_NOT_IMPLEMENTED;
}

/* ---- B. allocation ---- */
static HV_STATUS vmx_stub_global_create(const HV_BACKEND_PLAN *plan, void **be_global)
{
    HV_UNUSED(plan);
    *be_global = HV_NULL;
    return HV_ERR_NOT_IMPLEMENTED;
}

static void vmx_stub_global_destroy(void *be_global)
{
    HV_UNUSED(be_global);
}

static const HV_MEMTYPE_MAP *vmx_stub_memtype_map(void *be_global)
{
    HV_UNUSED(be_global);
    return HV_NULL;
}

static HV_STATUS vmx_stub_cpu_create(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void vmx_stub_cpu_destroy(HV_VCPU *v)
{
    HV_UNUSED(v);
}

/* ---- C. per-processor transitions ---- */
static HV_STATUS vmx_stub_cpu_enable(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void vmx_stub_cpu_disable(HV_VCPU *v)
{
    HV_UNUSED(v);
}

static HV_STATUS vmx_stub_cpu_launch(HV_VCPU *v, const HV_LAUNCH_FRAME *lf)
{
    HV_UNUSED(v);
    HV_UNUSED(lf);
    return HV_ERR_NOT_IMPLEMENTED;
}

/* ---- D. root operations ---- */
static u64 vmx_stub_reg_get(HV_VCPU *v, HV_REG r)
{
    HV_UNUSED(v);
    HV_UNUSED(r);
    return 0;
}

static void vmx_stub_reg_set(HV_VCPU *v, HV_REG r, u64 value)
{
    HV_UNUSED(v);
    HV_UNUSED(r);
    HV_UNUSED(value);
}

static HV_STATUS vmx_stub_inject(HV_VCPU *v, const HV_INJECT *ev)
{
    HV_UNUSED(v);
    HV_UNUSED(ev);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void vmx_stub_advance_rip(HV_VCPU *v)
{
    HV_UNUSED(v);
}

static HV_STATUS vmx_stub_step_arm(HV_VCPU *v)
{
    HV_UNUSED(v);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void vmx_stub_np_flush(HV_VCPU *v, u32 kind)
{
    HV_UNUSED(v);
    HV_UNUSED(kind);
}

static void vmx_stub_cfg_apply(HV_VCPU *v, const HV_CFG_EPOCH *cfg)
{
    HV_UNUSED(v);
    HV_UNUSED(cfg);
}

static void vmx_stub_tsc_adjust(HV_VCPU *v, s64 delta_cycles)
{
    HV_UNUSED(v);
    HV_UNUSED(delta_cycles);
}

static void vmx_stub_set_syscall_segments(HV_VCPU *v, u32 mode, u16 cs_sel, u16 ss_sel)
{
    HV_UNUSED(v);
    HV_UNUSED(mode);
    HV_UNUSED(cs_sel);
    HV_UNUSED(ss_sel);
}

static HV_NORETURN void vmx_stub_devirt(HV_VCPU *v, u64 rax_status)
{
    hv_root_fatal(v, HV_FATAL_NOT_IMPLEMENTED, HV_ASSERT_ID(), rax_status, 0);
}

static void vmx_stub_crash_capture(HV_VCPU *v, HV_CRASH_RECORD *out)
{
    HV_UNUSED(v);
    HV_UNUSED(out);
}

/* ---- E. nested-page format (the real one is src/intel/ept_format.c, HV-P6) ---- */
static u64 ept_stub_table_entry(u64 child_pa)
{
    HV_UNUSED(child_pa);
    return HV_NP_BADENTRY;
}

static u64 ept_stub_leaf_entry(u32 level, u64 pa, u32 perm, u32 memtype)
{
    HV_UNUSED(level);
    HV_UNUSED(pa);
    HV_UNUSED(perm);
    HV_UNUSED(memtype);
    return HV_NP_BADENTRY;
}

static u32 ept_stub_entry_perm(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static u64 ept_stub_entry_with_perm(u64 e, u32 perm, u64 enabled_features)
{
    HV_UNUSED(e);
    HV_UNUSED(perm);
    HV_UNUSED(enabled_features);
    return HV_NP_BADENTRY;
}

static int ept_stub_present(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static int ept_stub_is_leaf(u64 e, u32 level)
{
    HV_UNUSED(e);
    HV_UNUSED(level);
    return 0;
}

static u64 ept_stub_pa(u64 e)
{
    HV_UNUSED(e);
    return 0;
}

static u64 ept_stub_root_value(u64 pml4_pa)
{
    HV_UNUSED(pml4_pa);
    return 0;
}

static const HV_NP_FORMAT g_ept_format_stub = {
    HV_NPF_EXEC_ONLY,           /* EPT can express execute-only; whether it may is per call (M0-2) */
    0,
    ept_stub_table_entry,
    ept_stub_leaf_entry,
    ept_stub_entry_perm,
    ept_stub_entry_with_perm,
    ept_stub_present,
    ept_stub_is_leaf,
    ept_stub_pa,
    ept_stub_root_value
};

const HV_BACKEND_OPS g_hv_ops_intel = {
    HV_BACKEND_ABI,
    HV_VENDOR_INTEL,
    "intel-vtx",
    vmx_stub_probe_cpu,
    vmx_stub_probe_merge,
    vmx_stub_plan,
    vmx_stub_global_create,
    vmx_stub_global_destroy,
    vmx_stub_memtype_map,
    vmx_stub_cpu_create,
    vmx_stub_cpu_destroy,
    vmx_stub_cpu_enable,
    vmx_stub_cpu_disable,
    vmx_stub_cpu_launch,
    vmx_stub_reg_get,
    vmx_stub_reg_set,
    vmx_stub_inject,
    vmx_stub_advance_rip,
    vmx_stub_step_arm,
    vmx_stub_np_flush,
    vmx_stub_cfg_apply,
    vmx_stub_tsc_adjust,
    vmx_stub_set_syscall_segments,
    vmx_stub_devirt,
    vmx_stub_crash_capture,
    &g_ept_format_stub
};
