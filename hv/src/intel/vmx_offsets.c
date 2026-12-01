/*
 * intel/vmx_offsets.c -- layout table of the structures role I owns (hv/offsets.h).
 *
 * Owner: I (Intel backend). Class: PURE. First version by the HV-P1 agent (08 HV-P1).
 * It lists the fixed layouts that exist today in include/intel/. HV-P6 adds
 * include/intel/vmx_priv.h and appends the HV_VMX_CPU and HV_VMX_GLOBAL offsets that
 * src/intel/asm_vmx.asm reads (the VX_ symbols of design/04-intel-backend.md 7.3).
 */
#define HV_FILE_ID 65
#include "hv/types.h"
#include "hv/assert.h"
#include "hv/offsets.h"
#include "x86/arch.h"
#include "intel/vmx_defs.h"
#include "intel/ept_defs.h"

/* The table exists only in the tool and test builds (HV_OFFSETS_BUILD, defined by
 * tests/run_p1b_checks.ps1 and later by build.ps1 for the generator). In the driver build
 * this file compiles to nothing: the table would be dead data, and its strings would put
 * the names of internal structures into the image. */
#ifdef HV_OFFSETS_BUILD
const HV_OFFSET_ROW g_hv_offsets_intel[] = {
    HV_ROW_SIZE(INVEPT_DESC_SIZE,           INVEPT_DESCRIPTOR),
    HV_ROW_OFF(INVEPT_DESC_EPTP,            INVEPT_DESCRIPTOR, eptp),
    HV_ROW_SIZE(INVVPID_DESC_SIZE,          INVVPID_DESCRIPTOR),
    HV_ROW_OFF(INVVPID_DESC_VPID,           INVVPID_DESCRIPTOR, vpid),
    HV_ROW_OFF(INVVPID_DESC_LINEAR,         INVVPID_DESCRIPTOR, linear_address),
    HV_ROW_SIZE_G(SIZEOF_EPT_PML4E,         EPT_PML4E),
    HV_ROW_SIZE_G(SIZEOF_EPT_PDPTE,         EPT_PDPTE),
    HV_ROW_SIZE_G(SIZEOF_EPT_PDPTE_1GB,     EPT_PDPTE_1GB),
    HV_ROW_SIZE_G(SIZEOF_EPT_PDE,           EPT_PDE),
    HV_ROW_SIZE_G(SIZEOF_EPT_PDE_2MB,       EPT_PDE_2MB),
    HV_ROW_SIZE_G(SIZEOF_EPT_PTE,           EPT_PTE),
    HV_ROW_SIZE_G(SIZEOF_EPT_ENTRY,         EPT_ENTRY),
    HV_ROW_SIZE_G(SIZEOF_EPTP,              EPTP),
    HV_ROW_SIZE_G(SIZEOF_VMX_SEGMENT_ACCESS_RIGHTS, VMX_SEGMENT_ACCESS_RIGHTS),
};
const u32 g_hv_offsets_intel_count = (u32)HV_ARRAY_COUNT(g_hv_offsets_intel);
#endif /* HV_OFFSETS_BUILD */
