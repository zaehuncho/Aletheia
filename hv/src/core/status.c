/*
 * core/status.c -- names and the NTSTATUS mapping of HV_STATUS, names of the fatal reasons.
 *
 * Owner: C (core). Class: PURE. Test suite: status (tests/suites/p1b_interface.c).
 * Mapping source: design/03-architecture.md 11.1 and design/06-interface-and-safety.md 2.7.
 * One table, so a status without a name or without a mapping cannot exist; the test
 * enumerates every value below HV_STATUS_LIMIT against it.
 */
#define HV_FILE_ID 10
#include "hv/types.h"
#include "hv/status.h"
#include "hv/assert.h"
#include "hv/fatal.h"

typedef struct _HV_STATUS_ROW {
    HV_STATUS   status;
    u32         nt;
    const char *name;
} HV_STATUS_ROW;

#define ROW(s, nt) { s, nt, #s }
static const HV_STATUS_ROW g_status_rows[] = {
    ROW(HV_OK,                      HV_NT_SUCCESS),
    ROW(HV_ERR_INVALID_ARG,         HV_NT_INVALID_PARAMETER),
    ROW(HV_ERR_ABI_VERSION,         HV_NT_REVISION_MISMATCH),
    ROW(HV_ERR_NO_RESOURCES,        HV_NT_INSUFFICIENT_RESOURCES),
    ROW(HV_ERR_WRONG_STATE,         HV_NT_INVALID_DEVICE_STATE),
    ROW(HV_ERR_BUSY,                HV_NT_DEVICE_BUSY),
    ROW(HV_ERR_TIMEOUT,             HV_NT_IO_TIMEOUT),
    ROW(HV_ERR_NOT_VIRTUALIZED,     HV_NT_INVALID_DEVICE_STATE),
    ROW(HV_ERR_NOT_IMPLEMENTED,     HV_NT_NOT_IMPLEMENTED),
    ROW(HV_ERR_UNSUPPORTED_VENDOR,  HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_NO_VT,               HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_NO_SVM,              HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_NO_EPT,              HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_NO_NPT,              HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_VMX_LOCKED_OFF,      HV_NT_DEVICE_CONFIGURATION_ERROR),
    ROW(HV_ERR_SVM_LOCKED_OFF,      HV_NT_DEVICE_CONFIGURATION_ERROR),
    ROW(HV_ERR_CAP_UNAVAILABLE,     HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_ALREADY_IN_USE,      HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_CET_ACTIVE,          HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_LA57_ACTIVE,         HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_FORCED_CONTROL,      HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_SME_ACTIVE,          HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_NXE_OFF,             HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_CPU_MISMATCH,        HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_CPU_COUNT_CHANGED,   HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_TOO_MANY_CPUS,       HV_NT_NOT_SUPPORTED),
    ROW(HV_ERR_WRONG_CPU,           HV_NT_INVALID_DEVICE_STATE),
    ROW(HV_ERR_VMXON,               HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_VMCLEAR,             HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_VMPTRLD,             HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_VMWRITE,             HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_VMLAUNCH,            HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_VMRUN,               HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_LAUNCH_FAILED,       HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_ROLLBACK_FAILED,     HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_UNLOAD_FAILED,       HV_NT_UNSUCCESSFUL),
    ROW(HV_ERR_ACK_REQUIRED,        HV_NT_REQUEST_NOT_ACCEPTED),
    ROW(HV_ERR_NOT_OWNER,           HV_NT_ACCESS_DENIED),
    ROW(HV_ERR_BAD_COOKIE,          HV_NT_ACCESS_DENIED),
    ROW(HV_ERR_DENIED_RANGE,        HV_NT_ACCESS_DENIED),
};
#undef ROW

static const HV_STATUS_ROW *status_row(HV_STATUS s)
{
    u32 i;
    /* bound: HV_ARRAY_COUNT(g_status_rows), a compile-time constant */
    for (i = 0; i < HV_ARRAY_COUNT(g_status_rows); i++) {
        if (g_status_rows[i].status == s) {
            return &g_status_rows[i];
        }
    }
    return HV_NULL;
}

const char *hv_status_name(HV_STATUS s)
{
    const HV_STATUS_ROW *r = status_row(s);
    return r ? r->name : "HV_STATUS_UNKNOWN";
}

u32 hv_status_to_nt(HV_STATUS s)
{
    const HV_STATUS_ROW *r = status_row(s);
    return r ? r->nt : HV_NT_UNSUCCESSFUL;
}

int hv_status_is_known(HV_STATUS s)
{
    return status_row(s) != HV_NULL;
}

/* Index = HV_FATAL_* value (07 6.1 item 1: every reason has a name a debugger script can
 * print). The assertion below keeps the table as long as the reason list. */
static const char *const g_fatal_names[] = {
    "?",                            /* 0 is not a reason */
    "UNKNOWN_EXIT",
    "ENTRY_FAILURE",
    "RESUME_FAILED",
    "TRIPLE_FAULT",
    "SHUTDOWN",
    "NP_UNRESOLVED",
    "NP_MISCONFIG",
    "LIVELOCK",
    "ROOT_FAULT",
    "ROOT_STACK",
    "EVENT_STATE",
    "EVENT_COLLISION",
    "STEP_OVERFLOW",
    "VMXOFF_FAILED",
    "VMREAD_FAILED",
    "VMWRITE_FAILED",
    "INVEPT_FAILED",
    "FORCED_CONTROL_UNHANDLED",
    "TABLE_CORRUPT",
    "HOSTAS_BAD",
    "SCE_STATE",
    "HV_PAGE_TOUCHED",
    "UNLOAD_FAILED",
    "UNLOAD_WHILE_VIRTUALIZED",
    "ASSERT",
    "NO_NRIP",
    "UNKNOWN_MSR_POLICY",
    "NOT_IMPLEMENTED",
};
HV_STATIC_ASSERT(HV_ARRAY_COUNT(g_fatal_names) == HV_FATAL_REASON_LIMIT);

const char *hv_fatal_name(u32 reason)
{
    if (reason == 0 || reason >= HV_FATAL_REASON_LIMIT) {
        return "?";
    }
    return g_fatal_names[reason];
}
