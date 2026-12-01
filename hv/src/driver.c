/*
 * driver.c -- the WDM shell of the Aletheia HV driver: DriverEntry, unload, create/close,
 * the control device and its access policy.
 *
 * Owner: C (core). Class: PASSIVE.
 *
 * BUILD, SIGN, LOAD, AND TEST ONLY INSIDE A SNAPSHOTTED VM.
 *
 * HV-P1b. The old driver.c was split (design/03-architecture.md 3.3):
 *   - device, security descriptor, create/close, DriverEntry, unload: here;
 *   - IOCTL dispatch: src/ioctl.c;
 *   - IOCTL codes and structures: include/abi/aletheia_hv_abi.h;
 *   - the per-processor bring-up and teardown: src/core/legacy_driver.c, compiled and no
 *     longer reachable.
 * The device block (IoCreateDeviceSecure with the SDDL_DEVOBJ_SYS_ALL_ADM_ALL descriptor,
 * FILE_DEVICE_SECURE_OPEN, the symbolic link) and the privilege gate are kept as the audits
 * found them correct.
 *
 * WHAT THIS BUILD DOES: it loads, creates the control device, probes (vendor from CPUID,
 * the old capability check through the legacy bridge) and answers QUERY. START, STOP,
 * READ_GPA, DRAIN and every later IOCTL end in "not implemented"; no path enables VMX or
 * SVM, so no processor is ever virtualized.
 *
 * Still to come (HV-P12): the owner handle and session cookie, IRP_MJ_CLEANUP, refusing to
 * unload while virtualized (03 9.4), the System CR3 capture (03 6.1), the power and
 * processor-change callbacks (03 9.5), the bugcheck callback (03 11.3).
 */
#define HV_FILE_ID 1
#include <ntddk.h>
#include <wdmsec.h>
#include "hv/core.h"
#include "legacy/legacy_bridge.h"
#include "drv_internal.h"

/* ====================================================================================== */
/*  The three sensitive IOCTL codes, repeated from include/abi/aletheia_hv_abi.h.          */
/*                                                                                         */
/*  tools/release_check.py (repository root, outside hv/) reads THIS file: it requires     */
/*  exactly three definitions of the START, STOP and READ_GPA codes here, none with        */
/*  FILE_ANY_ACCESS. The lines below are token-for-token the ones in the ABI header, which */
/*  is the single source: if the two ever differ the compiler reports C4005 and the build  */
/*  fails under /WX. When the checker is taught to read the ABI header these three lines   */
/*  are deleted. Do not add another line that defines one of these names to this file.     */
/* ====================================================================================== */
#define IOCTL_ALETHEIA_START     HV_ABI_CTL_CODE(0x800u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)
#define IOCTL_ALETHEIA_STOP      HV_ABI_CTL_CODE(0x801u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)
#define IOCTL_ALETHEIA_READ_GPA  HV_ABI_CTL_CODE(0x803u, HV_ABI_FILE_READ_ACCESS | HV_ABI_FILE_WRITE_ACCESS)

/* The ABI header spells CTL_CODE and the access bits without the WDK; they must be the
 * WDK's. Read and write access are both required: never FILE_ANY_ACCESS (06 2.2). */
HV_STATIC_ASSERT(HV_ABI_METHOD_BUFFERED == METHOD_BUFFERED);
HV_STATIC_ASSERT(HV_ABI_FILE_READ_ACCESS == FILE_READ_ACCESS);
HV_STATIC_ASSERT(HV_ABI_FILE_WRITE_ACCESS == FILE_WRITE_ACCESS);
HV_STATIC_ASSERT(IOCTL_ALETHEIA_START ==
                 CTL_CODE(HV_ABI_DEVICE_TYPE, 0x800, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS));
HV_STATIC_ASSERT(IOCTL_ALETHEIA_STOP ==
                 CTL_CODE(HV_ABI_DEVICE_TYPE, 0x801, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS));
HV_STATIC_ASSERT(IOCTL_ALETHEIA_READ_GPA ==
                 CTL_CODE(HV_ABI_DEVICE_TYPE, 0x803, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS));

/* ====================================================================================== */
/*  Control device                                                                         */
/* ====================================================================================== */
#define ALETHEIA_DEVICE_NAME    L"\\Device\\AletheiaHv"
#define ALETHEIA_SYMLINK_NAME   L"\\DosDevices\\AletheiaHv"

/* Stable class GUID used only to attach the control-device security policy. */
static const GUID ALETHEIA_DEVICE_CLASS_GUID =
    { 0x797e1c2a, 0xd487, 0x4cf7, { 0xa5, 0x8c, 0x39, 0x7b, 0x53, 0x7d, 0x14, 0xe1 } };

static PDEVICE_OBJECT g_hv_device;

DRIVER_INITIALIZE       DriverEntry;
DRIVER_UNLOAD           HvDriverUnload;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
DRIVER_DISPATCH         HvDispatchCreateClose;

/* Sensitive operations require an enabled SeDebugPrivilege even after the device ACL has
 * restricted the caller to SYSTEM and elevated administrators. */
BOOLEAN HvCallerMayControl(_In_ PIRP Irp)
{
    LUID privilege;

    if (Irp->RequestorMode == KernelMode) {
        return TRUE;
    }
    privilege = RtlConvertLongToLuid(SE_DEBUG_PRIVILEGE);
    return SeSinglePrivilegeCheck(privilege, Irp->RequestorMode);
}

NTSTATUS HvDispatchCreateClose(_In_ PDEVICE_OBJECT DeviceObject, _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

/* Unload: nothing can be virtualized in this build, so the session is PROBED and there is
 * nothing to stop. HV-P12 adds the refusal of 03 9.4. */
VOID HvDriverUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING symlink = RTL_CONSTANT_STRING(ALETHEIA_SYMLINK_NAME);

    UNREFERENCED_PARAMETER(DriverObject);

    IoDeleteSymbolicLink(&symlink);
    if (g_hv_device != NULL) {
        IoDeleteDevice(g_hv_device);
        g_hv_device = NULL;
    }
    hv_core_fini();
}

/* DriverEntry: build the control device, wire dispatch, probe. Virtualization is never
 * started here; it is driven by IOCTL_ALETHEIA_START so the operator controls when. */
NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING dev_name = RTL_CONSTANT_STRING(ALETHEIA_DEVICE_NAME);
    UNICODE_STRING symlink  = RTL_CONSTANT_STRING(ALETHEIA_SYMLINK_NAME);
    PDEVICE_OBJECT device   = NULL;
    NTSTATUS nt;
    HV_STATUS hs;
    unsigned int virt_supported = 0;
    unsigned int np_supported = 0;

    UNREFERENCED_PARAMETER(RegistryPath);

    /* Session UNLOADED -> PROBED: platform table, backend by vendor, processor count. */
    hs = hv_core_init(&g_hv_plat_km);
    if (hs != HV_OK) {
        return (NTSTATUS)hv_status_to_nt(hs);
    }

    DriverObject->DriverUnload = HvDriverUnload;
    DriverObject->MajorFunction[IRP_MJ_CREATE]         = HvDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE]          = HvDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = HvDispatchDeviceControl;

    nt = IoCreateDeviceSecure(DriverObject, 0, &dev_name, FILE_DEVICE_UNKNOWN,
                              FILE_DEVICE_SECURE_OPEN, FALSE, &SDDL_DEVOBJ_SYS_ALL_ADM_ALL,
                              &ALETHEIA_DEVICE_CLASS_GUID, &device);
    if (!NT_SUCCESS(nt)) {
        hv_core_fini();
        return nt;
    }

    nt = IoCreateSymbolicLink(&symlink, &dev_name);
    if (!NT_SUCCESS(nt)) {
        IoDeleteDevice(device);
        hv_core_fini();
        return nt;
    }

    device->Flags |= DO_BUFFERED_IO;                 /* METHOD_BUFFERED IOCTL path. */
    device->Flags &= ~DO_DEVICE_INITIALIZING;        /* Legacy driver: clear explicitly. */
    g_hv_device = device;

    /* The capability check of the old DriverEntry, unchanged, through the legacy bridge.
     * Non-fatal in every case: the driver stays loaded so QUERY can report "unsupported". */
    hv_legacy_probe(g_hv.vendor, &virt_supported, &np_supported);
    hv_core_note_legacy_probe(virt_supported, np_supported);

    return STATUS_SUCCESS;
}
