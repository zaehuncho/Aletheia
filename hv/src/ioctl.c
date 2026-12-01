/*
 * ioctl.c -- IRP_MJ_DEVICE_CONTROL: request validation and dispatch into core
 * (design/06-interface-and-safety.md section 2; design/03-architecture.md 10.4).
 *
 * Owner: C (core). Class: PASSIVE.
 *
 * HV-P1b SKELETON. Implemented, with the ABI of include/abi/aletheia_hv_abi.h:
 *   - the checks every request gets first: IRQL (V1), known code and input length (V2),
 *     header size and reserved fields (V3), ABI version (V4), flag mask (V5), minimum
 *     output length (V9), copy the request before writing a reply (V10), zeroed output and
 *     exact Information (V11);
 *   - the privilege gate (part of V6) for everything except QUERY;
 *   - QUERY, which reports what the load-time probe found.
 * Everything else is routed to its final core function, and those are stubs:
 *   START, STOP        HV_ERR_NOT_IMPLEMENTED (or HV_ERR_WRONG_STATE), in the reply body
 *   READ_GPA, DRAIN, ATTACH, DIAG                STATUS_NOT_IMPLEMENTED
 *   stage 2+ codes (analysis extension table)    STATUS_NOT_SUPPORTED
 *   test affordances                             STATUS_NOT_SUPPORTED
 * Not here yet (HV-P12): the owner role and session cookie (rest of V6), the state matrix
 * (V7, 06 2.4), per-field ranges (V8), the acknowledgement gates of 06 7.3.
 *
 * COMPLETION RULE. With METHOD_BUFFERED the I/O manager copies the output buffer back to
 * the caller only when the IRP does not complete with an error status. 06 2.5 requires
 * START and STOP to return their HV_REPORT "also on failure", and 06 2.2 V11 requires
 * Information = 0 on failure; both cannot hold for an IRP completed with an error. So:
 *   - a request that fails a check in this file completes with the NTSTATUS of that check
 *     and Information = 0;
 *   - a START or STOP that reached hv_session_start / hv_session_stop completes with
 *     STATUS_SUCCESS and the full reply; the outcome is HV_RSP_HDR.hv_status, and
 *     HV_REPORT.nt_status is the NTSTATUS that outcome maps to. A client must test
 *     hv_status, not only the Win32 result;
 *   - every other IOCTL completes with the NTSTATUS its HV_STATUS maps to
 *     (src/core/status.c) and returns a body only on success.
 */
#define HV_FILE_ID 2
#include <ntddk.h>
#include "hv/core.h"
#include "drv_internal.h"

/* The NTSTATUS literals of hv/status.h against the WDK. */
HV_STATIC_ASSERT((u32)STATUS_SUCCESS                    == HV_NT_SUCCESS);
HV_STATIC_ASSERT((u32)STATUS_UNSUCCESSFUL               == HV_NT_UNSUCCESSFUL);
HV_STATIC_ASSERT((u32)STATUS_NOT_IMPLEMENTED            == HV_NT_NOT_IMPLEMENTED);
HV_STATIC_ASSERT((u32)STATUS_INVALID_PARAMETER          == HV_NT_INVALID_PARAMETER);
HV_STATIC_ASSERT((u32)STATUS_ACCESS_DENIED              == HV_NT_ACCESS_DENIED);
HV_STATIC_ASSERT((u32)STATUS_REVISION_MISMATCH          == HV_NT_REVISION_MISMATCH);
HV_STATIC_ASSERT((u32)STATUS_INSUFFICIENT_RESOURCES     == HV_NT_INSUFFICIENT_RESOURCES);
HV_STATIC_ASSERT((u32)STATUS_IO_TIMEOUT                 == HV_NT_IO_TIMEOUT);
HV_STATIC_ASSERT((u32)STATUS_NOT_SUPPORTED              == HV_NT_NOT_SUPPORTED);
HV_STATIC_ASSERT((u32)STATUS_REQUEST_NOT_ACCEPTED       == HV_NT_REQUEST_NOT_ACCEPTED);
HV_STATIC_ASSERT((u32)STATUS_DEVICE_CONFIGURATION_ERROR == HV_NT_DEVICE_CONFIGURATION_ERROR);
HV_STATIC_ASSERT((u32)STATUS_INVALID_DEVICE_STATE       == HV_NT_INVALID_DEVICE_STATE);
HV_STATIC_ASSERT((u32)STATUS_DEVICE_BUSY                == HV_NT_DEVICE_BUSY);

/* Every code of the ABI header against the WDK's CTL_CODE. */
#define HV_CHECK_CODE(name, func, access) \
    HV_STATIC_ASSERT((name) == CTL_CODE(HV_ABI_DEVICE_TYPE, (func), METHOD_BUFFERED, (access)))
#define ACC_C (FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define ACC_R (FILE_READ_ACCESS)
HV_CHECK_CODE(IOCTL_ALETHEIA_START,            0x800, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_STOP,             0x801, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_QUERY,            0x802, ACC_R);
HV_CHECK_CODE(IOCTL_ALETHEIA_READ_GPA,         0x803, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_DRAIN,            0x804, ACC_R);
HV_CHECK_CODE(IOCTL_ALETHEIA_ATTACH,           0x805, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_DIAG,             0x807, ACC_R);
HV_CHECK_CODE(IOCTL_ALETHEIA_TARGET,           0x810, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_ARM,              0x820, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_DISARM,           0x821, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_REVALIDATE,       0x822, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_READ_VA,          0x830, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_SNAPSHOT_GET,     0x831, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_SNAPSHOT_RELEASE, 0x832, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_SCAN_PROCESS,     0x833, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_HOOK_ADD,         0x840, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_HOOK_REMOVE,      0x841, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_HOOK_REVALIDATE,  0x842, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_SYSCALL_TRACE,    0x850, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_MEMTRACE,         0x851, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_DRIVER_TRACE,     0x860, ACC_C);
HV_CHECK_CODE(IOCTL_ALETHEIA_SET_HIDE,         0x870, ACC_C);
HV_CHECK_CODE(IOCTL_HV_T_FINGERPRINT,          0x8F0, ACC_C);
HV_CHECK_CODE(IOCTL_HV_T_DUMP_CPU,             0x8F1, ACC_C);
HV_CHECK_CODE(IOCTL_HV_T_FORCE_NATIVE,         0x8F2, ACC_C);
HV_CHECK_CODE(IOCTL_HV_T_POWER,                0x8F3, ACC_C);
HV_CHECK_CODE(IOCTL_HV_T_INJECT_FATAL,         0x8F4, ACC_C);

#define HV_FUNC_ANALYSIS_FIRST  0x810u  /* IOCTL_ALETHEIA_TARGET */
#define HV_FUNC_TEST_FIRST      0x8F0u
#define HV_FUNC_TEST_LAST       0x8FFu

/* V2 to V5 of 06 2.2 on the common header. `known` is the size of the request structure this
 * driver knows for the code. On success *hdr is a private copy of the header. */
static NTSTATUS HvCheckHeader(_In_reads_bytes_(in_len) const void *buffer, ULONG in_len,
                              ULONG known, u32 allowed_flags, _Out_ HV_REQ_HDR *hdr)
{
    const UCHAR *bytes = (const UCHAR *)buffer;
    ULONG i;

    RtlZeroMemory(hdr, sizeof(*hdr));
    if (in_len < sizeof(HV_REQ_HDR)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (in_len > HV_IOCTL_IN_MAX) {
        return STATUS_INVALID_PARAMETER;
    }
    RtlCopyMemory(hdr, buffer, sizeof(*hdr));
    if (hdr->size != in_len || hdr->reserved != 0 || hdr->reserved2 != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    if (in_len < known) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (HV_ABI_MAJOR_OF(hdr->abi) != HV_ABI_VERSION_MAJOR || HV_ABI_MINOR_OF(hdr->abi) > HV_ABI_VERSION_MINOR) {
        return STATUS_REVISION_MISMATCH;
    }
    if ((hdr->flags & ~allowed_flags) != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    /* A request longer than this driver knows is accepted only if the extra bytes are zero. */
    for (i = known; i < in_len; i++) {
        if (bytes[i] != 0) {
            return STATUS_INVALID_PARAMETER;
        }
    }
    return STATUS_SUCCESS;
}

/* V2, first half: is this one of our codes at all? Stage-2 function numbers are all "known"
 * here; the analysis table decides which of them exist. */
static BOOLEAN HvIsOurCode(ULONG code)
{
    ULONG function = HV_ABI_IOCTL_FUNCTION(code);

    if ((code >> 16) != HV_ABI_DEVICE_TYPE || (code & 3u) != METHOD_BUFFERED) {
        return FALSE;
    }
    switch (code) {
    case IOCTL_ALETHEIA_START:
    case IOCTL_ALETHEIA_STOP:
    case IOCTL_ALETHEIA_QUERY:
    case IOCTL_ALETHEIA_READ_GPA:
    case IOCTL_ALETHEIA_DRAIN:
    case IOCTL_ALETHEIA_ATTACH:
    case IOCTL_ALETHEIA_DIAG:
        return TRUE;
    default:
        return (BOOLEAN)(function >= HV_FUNC_ANALYSIS_FIRST && function <= HV_FUNC_TEST_LAST);
    }
}

static void HvRspInit(_Out_ HV_RSP_HDR *rsp, u32 size, HV_STATUS s)
{
    RtlZeroMemory(rsp, sizeof(*rsp));
    rsp->size = size;
    rsp->abi = HV_ABI_VERSION;
    rsp->hv_status = (u32)s;
}

/* HV_START_IN (already checked by HvCheckHeader) to the configuration core receives, with
 * the defaults of 06 2.5 applied. Field ranges and the acknowledgement gates are HV-P12. */
static void HvBuildStartConfig(_In_ const HV_START_IN_TEST *in, _Out_ HV_START_CONFIG *cfg)
{
    RtlZeroMemory(cfg, sizeof(*cfg));
    cfg->abi_version = in->base.hdr.abi;
    cfg->flags = in->base.hdr.flags;
    cfg->max_watch_pages = in->base.max_watch_pages ? in->base.max_watch_pages : HV_DEFAULT_MAX_WATCH_PAGES;
    cfg->split_pool_pages = in->base.split_pool_pages ? in->base.split_pool_pages : HV_DEFAULT_SPLIT_POOL_PAGES;
    cfg->ring_records = in->base.ring_records ? in->base.ring_records : HV_DEFAULT_RING_RECORDS;
    cfg->snapshot_slots = in->base.snapshot_slots ? in->base.snapshot_slots : HV_DEFAULT_SNAPSHOT_SLOTS;
    cfg->hook_pool_pages = in->base.hook_pool_pages ? in->base.hook_pool_pages : HV_DEFAULT_HOOK_POOL_PAGES;
    cfg->hide_level = in->base.hide_level;
    cfg->session_budget_events = in->base.session_budget_events ? in->base.session_budget_events
                                                                 : HV_DEFAULT_SESSION_BUDGET;
    cfg->ack_flags = in->base.ack_flags;
    cfg->env_class = g_hv.env_class;
    if (in->base.hdr.flags & HVS_TEST_BLOCK) {
        cfg->test = in->test;
    }
    if (cfg->flags & HVS_STOP_AFTER_ENABLE) {
        cfg->test.stop_after = HVT_STOP_ENABLE;
    }
}

NTSTATUS HvDispatchDeviceControl(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS nt = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = stack->Parameters.DeviceIoControl.OutputBufferLength;
    void *buffer = Irp->AssociatedIrp.SystemBuffer;   /* METHOD_BUFFERED: shared in/out. */
    ULONG function = HV_ABI_IOCTL_FUNCTION(code);
    HV_REQ_HDR hdr;
    HV_STATUS hs;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* V1. Every control operation is PASSIVE_LEVEL-only. A kernel-mode sender may call a
     * dispatch routine at up to DISPATCH_LEVEL; refuse that. */
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        nt = STATUS_INVALID_DEVICE_STATE;
        goto complete;
    }

    /* With METHOD_BUFFERED there is no system buffer only when both lengths are zero. Every
     * request of this driver starts with a 32-byte header, so that is always too short. */
    if (buffer == NULL) {
        nt = HvIsOurCode(code) ? STATUS_BUFFER_TOO_SMALL : STATUS_INVALID_DEVICE_REQUEST;
        goto complete;
    }

    switch (code) {

    case IOCTL_ALETHEIA_QUERY: {
        HV_QUERY_OUT q;
        BOOLEAN owner_view;

        nt = HvCheckHeader(buffer, in_len, sizeof(HV_QUERY_IN), 0, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (out_len < sizeof(HV_QUERY_OUT)) {
            nt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        hv_session_query(&q);
        q.rsp.size = sizeof(q);
        /* Interim role rule until the owner handle exists (HV-P12): the owner part is shown
         * to a caller whose handle has write access and who passes the privilege gate. Any
         * other caller gets the reader view: ABI versions, session state, notice id. */
        owner_view = (BOOLEAN)(stack->FileObject != NULL && stack->FileObject->WriteAccess &&
                               HvCallerMayControl(Irp));
        q.role = owner_view ? HV_ROLE_OWNER : HV_ROLE_READER;
        if (!owner_view) {
            RtlZeroMemory((UCHAR *)&q + FIELD_OFFSET(HV_QUERY_OUT, vendor),
                          sizeof(q) - FIELD_OFFSET(HV_QUERY_OUT, vendor));
        }
        RtlCopyMemory(buffer, &q, sizeof(q));
        info = sizeof(q);
        nt = STATUS_SUCCESS;
        break;
    }

    case IOCTL_ALETHEIA_START: {
        HV_START_IN_TEST in;
        HV_START_CONFIG cfg;
        HV_START_OUT out;
        ULONG known = sizeof(HV_START_IN);

        if (in_len >= sizeof(HV_REQ_HDR) && (((const HV_REQ_HDR *)buffer)->flags & HVS_TEST_BLOCK)) {
            known = sizeof(HV_START_IN_TEST);
        }
        nt = HvCheckHeader(buffer, in_len, known, HVS_KNOWN_MASK, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
#ifndef HV_TEST_HOOKS
        /* M0-8: the bring-up switches and the test block exist only in a test-hook build. */
        if (hdr.flags & HVS_TEST_MASK) {
            nt = STATUS_NOT_SUPPORTED;
            break;
        }
#endif
        if (out_len < sizeof(HV_START_OUT)) {
            nt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlZeroMemory(&in, sizeof(in));
        RtlCopyMemory(&in, buffer, known);                     /* V10: private copy first */
        in.base.hdr = hdr;
        HvBuildStartConfig(&in, &cfg);

        RtlZeroMemory(&out, sizeof(out));
        hs = hv_session_start(&cfg, &out.report);
        HvRspInit(&out.rsp, sizeof(out), hs);
        out.cpu_count = g_hv.load_cpu_count;
        RtlCopyMemory(buffer, &out, sizeof(out));
        info = sizeof(out);
        nt = STATUS_SUCCESS;                                    /* completion rule, above */
        break;
    }

    case IOCTL_ALETHEIA_STOP: {
        HV_STOP_OUT out;

        nt = HvCheckHeader(buffer, in_len, sizeof(HV_STOP_IN), HVSTOP_QUIESCE | HVSTOP_ORPHAN_FORCE, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (out_len < sizeof(HV_STOP_OUT)) {
            nt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlZeroMemory(&out, sizeof(out));
        hs = hv_session_stop(hdr.flags, &out.report);
        HvRspInit(&out.rsp, sizeof(out), hs);
        RtlCopyMemory(buffer, &out, sizeof(out));
        info = sizeof(out);
        nt = STATUS_SUCCESS;                                    /* completion rule, above */
        break;
    }

    case IOCTL_ALETHEIA_READ_GPA:
        nt = HvCheckHeader(buffer, in_len, sizeof(HV_READ_GPA_IN), 0, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        /* The validated MmCopyMemory physical read of 06 2.5 arrives with HV-P21. */
        nt = (NTSTATUS)hv_status_to_nt(HV_ERR_NOT_IMPLEMENTED);
        break;

    case IOCTL_ALETHEIA_DRAIN: {
        HV_DRAIN_IN in;
        u32 written = 0;

        nt = HvCheckHeader(buffer, in_len, sizeof(HV_DRAIN_IN), HVD_WAIT | HVD_REPLAY, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (out_len < sizeof(HV_DRAIN_HDR)) {
            nt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        in.hdr = hdr;
        RtlZeroMemory(buffer, sizeof(HV_DRAIN_HDR));
        hs = hv_ev_drain(&g_hv, &in, buffer, out_len, &written);
        nt = (NTSTATUS)hv_status_to_nt(hs);
        info = (hs == HV_OK) ? written : 0;
        break;
    }

    case IOCTL_ALETHEIA_ATTACH:
        nt = HvCheckHeader(buffer, in_len, sizeof(HV_ATTACH_IN), 0, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        nt = (NTSTATUS)hv_status_to_nt(HV_ERR_NOT_IMPLEMENTED);
        break;

    case IOCTL_ALETHEIA_DIAG: {
        HV_DIAG_IN in;
        HV_DIAG_OUT out;
        u32 written = 0;
        u32 stride = 0;

        nt = HvCheckHeader(buffer, in_len, sizeof(HV_DIAG_IN), HVDIAG_KIND_MASK, &hdr);
        if (!NT_SUCCESS(nt)) {
            break;
        }
        if (!HvCallerMayControl(Irp)) {
            nt = STATUS_PRIVILEGE_NOT_HELD;
            break;
        }
        if (out_len < sizeof(HV_DIAG_OUT)) {
            nt = STATUS_BUFFER_TOO_SMALL;
            break;
        }
        RtlCopyMemory(&in, buffer, sizeof(in));
        if (in.cpu_count == 0 || in.cpu_count > HV_DIAG_MAX_CPUS) {
            nt = STATUS_INVALID_PARAMETER;
            break;
        }
        RtlZeroMemory(buffer, out_len);
        hs = hv_session_diag(hdr.flags & HVDIAG_KIND_MASK, in.cpu_first, in.cpu_count,
                             (UCHAR *)buffer + sizeof(HV_DIAG_OUT), out_len - (ULONG)sizeof(HV_DIAG_OUT),
                             &written, &stride);
        nt = (NTSTATUS)hv_status_to_nt(hs);
        if (hs == HV_OK && stride != 0) {
            HvRspInit(&out.rsp, (u32)sizeof(out) + written, hs);
            out.count = written / stride;
            out.stride = stride;
            RtlCopyMemory(buffer, &out, sizeof(out));
            info = sizeof(out) + (ULONG_PTR)written;
        }
        break;
    }

    default:
        if (!HvIsOurCode(code)) {
            nt = STATUS_INVALID_DEVICE_REQUEST;
            break;
        }
        if (function >= HV_FUNC_TEST_FIRST && function <= HV_FUNC_TEST_LAST) {
            /* 07 4.4: test affordances. None is implemented in this build, with or without
             * HV_TEST_HOOKS. */
            nt = HvCheckHeader(buffer, in_len, sizeof(HV_TEST_IN), 0, &hdr);
            if (NT_SUCCESS(nt)) {
                nt = (NTSTATUS)hv_status_to_nt(HV_ERR_CAP_UNAVAILABLE);
            }
            break;
        }
        if (function >= HV_FUNC_ANALYSIS_FIRST && function < HV_FUNC_TEST_FIRST) {
            /* Stage 2 and later: the analysis extension table (hv/analysis.h). The table
             * validates the flags and fields of its own requests. */
            u32 written = 0;

            /* `known` is the whole request: the length rule for unknown trailing bytes is
             * applied by the table, which knows each structure. */
            nt = HvCheckHeader(buffer, in_len,
                               (in_len > sizeof(HV_REQ_HDR)) ? in_len : (ULONG)sizeof(HV_REQ_HDR),
                               0xFFFFFFFFu, &hdr);
            if (!NT_SUCCESS(nt)) {
                break;
            }
            if (!HvCallerMayControl(Irp)) {
                nt = STATUS_PRIVILEGE_NOT_HELD;
                break;
            }
            /* V10 for these requests (copy in before any output is written) is added with
             * the first implemented analysis IOCTL (HV-P21); g_hv_an_none writes nothing. */
            hs = g_hv.an.ioctl(&g_hv, function, buffer, in_len, buffer, out_len, &written);
            nt = (NTSTATUS)hv_status_to_nt(hs);
            info = (hs == HV_OK && written <= out_len) ? written : 0;
            break;
        }
        nt = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }

complete:
    if (!NT_SUCCESS(nt)) {
        info = 0;
    }
    Irp->IoStatus.Status = nt;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return nt;
}
