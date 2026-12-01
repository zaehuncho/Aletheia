/*
 * core/probe.c -- vendor detection, backend selection, the load-time probe and the per-CPU
 * probe loop of START (design/03-architecture.md 7.1 steps 1-2, 12.1).
 *
 * Owner: C (core). Class: PASSIVE. Includes no WDK header (see session.c).
 *
 * HV-P1b SKELETON.
 *   hv_detect_vendor   implemented (kept from the old driver.c, now through HV_PLAT.cpuid).
 *   hv_core_init       implemented: platform, backend choice, processor count, the generic
 *                      CPUID fields of the probe (parent hypervisor, MAXPHYADDR), session
 *                      UNLOADED -> PROBED. It calls no backend op.
 *   hv_core_fini       implemented: PROBED -> UNLOADED.
 *   hv_probe_all       HV_ERR_NOT_IMPLEMENTED (START step 2; HV-P12).
 *   hv_core_note_legacy_probe   HV-P1b bridge, see legacy/legacy_bridge.h.
 */
#define HV_FILE_ID 12
#include "hv/core.h"
#include "x86/arch.h"
#include "legacy/legacy_bridge.h"

/* CPUID.0 vendor strings as EBX, EDX, ECX. "GenuineIntel" and "AuthenticAMD". */
#define VENDOR_INTEL_EBX    0x756E6547u
#define VENDOR_INTEL_EDX    0x49656E69u
#define VENDOR_INTEL_ECX    0x6C65746Eu
#define VENDOR_AMD_EBX      0x68747541u
#define VENDOR_AMD_EDX      0x69746E65u
#define VENDOR_AMD_ECX      0x444D4163u

u32 hv_detect_vendor(const HV_PLAT *plat)
{
    u32 r[4];

    plat->cpuid(0, 0, r);
    if (r[1] == VENDOR_INTEL_EBX && r[3] == VENDOR_INTEL_EDX && r[2] == VENDOR_INTEL_ECX) {
        return HV_VENDOR_INTEL;
    }
    if (r[1] == VENDOR_AMD_EBX && r[3] == VENDOR_AMD_EDX && r[2] == VENDOR_AMD_ECX) {
        return HV_VENDOR_AMD;
    }
    return HV_VENDOR_UNKNOWN;
}

/* Parent kind from the CPUID 40000000h signature (03 12.1). Policy default only. */
static u8 parent_kind_from_signature(u32 ebx, u32 ecx, u32 edx)
{
    /* "Microsoft Hv", "VMwareVMware", "KVMKVMKVM\0\0\0" as EBX, ECX, EDX (from memory of the
     * vendors' public documentation; unverified). */
    if (ebx == 0x7263694Du && ecx == 0x666F736Fu && edx == 0x76482074u) { return (u8)HV_PARENT_HYPERV; }
    if (ebx == 0x61774D56u && ecx == 0x4D566572u && edx == 0x65726177u) { return (u8)HV_PARENT_VMWARE; }
    if (ebx == 0x4B4D564Bu && ecx == 0x564B4D56u && edx == 0x0000004Du) { return (u8)HV_PARENT_KVM; }
    return (u8)HV_PARENT_OTHER;
}

HV_STATUS hv_core_init(const HV_PLAT *plat)
{
    u32 r[4];
    u32 max_ext;

    if (plat == HV_NULL || plat->abi != HV_PLAT_ABI || plat->size != sizeof(HV_PLAT)) {
        return HV_ERR_ABI_VERSION;
    }
    if (HV_LOAD32(&g_hv.session) != HV_SESSION_UNLOADED) {
        return HV_ERR_WRONG_STATE;
    }
    hv_memset(&g_hv, 0, sizeof(g_hv));
    g_hv.plat = plat;
    g_hv.vendor = hv_detect_vendor(plat);
    g_hv.load_cpu_count = plat->cpu_count();
    g_hv.an = g_hv_an_none;

    /* 03 3.1 rule 5: exactly two backends, chosen once. A table built against another
     * interface revision is not used. */
    if (g_hv.vendor == HV_VENDOR_INTEL) {
        g_hv.ops = &g_hv_ops_intel;
    } else if (g_hv.vendor == HV_VENDOR_AMD) {
        g_hv.ops = &g_hv_ops_amd;
    }
    if (g_hv.ops != HV_NULL && (g_hv.ops->abi != HV_BACKEND_ABI || g_hv.ops->vendor != g_hv.vendor)) {
        g_hv.ops = HV_NULL;
        g_hv.load_probe_status = (u32)HV_ERR_ABI_VERSION;
    } else if (g_hv.ops == HV_NULL) {
        g_hv.load_probe_status = (u32)HV_ERR_UNSUPPORTED_VENDOR;
    } else {
        /* No backend probe exists yet; hv_core_note_legacy_probe refines this. */
        g_hv.load_probe_status = (u32)HV_ERR_NOT_IMPLEMENTED;
    }

    /* Generic part of the probe: what CPUID alone says on the loading processor. */
    g_hv.common.vendor = g_hv.vendor;
    plat->cpuid(1, 0, r);
    g_hv.common.family_model_stepping = r[0];
    g_hv.common.parent_present = (u8)((r[2] & (u32)CPUID_1_ECX_HYPERVISOR) ? 1 : 0);
    g_hv.common.parent_kind = (u8)HV_PARENT_NONE;
    if (g_hv.common.parent_present) {
        plat->cpuid(0x40000000u, 0, r);
        g_hv.common.parent_kind = parent_kind_from_signature(r[1], r[2], r[3]);
    }
    plat->cpuid(CPUID_LEAF_EXT_MAX, 0, r);
    max_ext = r[0];
    g_hv.common.maxphyaddr = 36;
    if (max_ext >= CPUID_LEAF_ADDR_WIDTH) {
        plat->cpuid(CPUID_LEAF_ADDR_WIDTH, 0, r);
        g_hv.common.maxphyaddr = (u8)(r[0] & 0xFFu);
    }
    /* 06 7.2: advisory. The root-partition case (HV_ENV_HV_ROOT) needs a Hyper-V privilege
     * bit whose position is unverified; it is left to HV-P12. */
    g_hv.env_class = g_hv.common.parent_present ? HV_ENV_VM_GUEST : HV_ENV_BARE_METAL;

    HV_STORE32(&g_hv.session, HV_SESSION_PROBED);
    return HV_OK;
}

void hv_core_fini(void)
{
    if (HV_LOAD32(&g_hv.session) != HV_SESSION_PROBED) {
        return;     /* 03 9.4: never tear down from any other state */
    }
    HV_STORE32(&g_hv.session, HV_SESSION_UNLOADED);
}

HV_STATUS hv_probe_all(HV_GLOBAL *g, HV_REPORT *report)
{
    HV_UNUSED(g);
    hv_memset(report, 0, sizeof(*report));
    report->hv_status = (u32)HV_ERR_NOT_IMPLEMENTED;
    report->nt_status = hv_status_to_nt(HV_ERR_NOT_IMPLEMENTED);
    report->cpu = HV_REPORT_NO_CPU;
    report->phase = HV_PHASE_PROBE;
    return HV_ERR_NOT_IMPLEMENTED;
}

/* HV-P1b bridge. Record what the old single-processor capability check found, so that QUERY
 * keeps reporting what it reported before the rebuild (vendor, virtualization usable, nested
 * paging offered). The legacy check does not test every requirement of the new backends
 * (NRIPS, ASID count, virtual NMIs, ...), so HV_F_REQUIRED_OK is never set from it. */
void hv_core_note_legacy_probe(unsigned int virt_supported, unsigned int np_supported)
{
    if (g_hv.ops == HV_NULL || HV_LOAD32(&g_hv.session) != HV_SESSION_PROBED) {
        return;
    }
    g_hv.common.features = 0;
    if (!virt_supported) {
        g_hv.load_probe_status = (u32)((g_hv.vendor == HV_VENDOR_INTEL) ? HV_ERR_NO_VT : HV_ERR_NO_SVM);
    } else if (!np_supported) {
        g_hv.load_probe_status = (u32)((g_hv.vendor == HV_VENDOR_INTEL) ? HV_ERR_NO_EPT : HV_ERR_NO_NPT);
    } else {
        g_hv.common.features = HV_F_NESTED_PAGING;
        g_hv.load_probe_status = (u32)HV_OK;
    }
}
