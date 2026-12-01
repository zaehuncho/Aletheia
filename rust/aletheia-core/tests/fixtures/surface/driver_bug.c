// Planted-bug WDM driver fixture (suite plan T20-P6, accepted against by
// T20-M28), a variant of T20-P5's driver.c. It shares P5's kernel_min.h and
// ntoskrnl_subset.def, and tests/surface_research_msvc.rs builds it with the
// same T20-M5 command lines and no WDK:
//   cl /kernel /GS- /Zl /Z7 /O2   (and /Od)
//   link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /DEBUG
// against `lib /DEF:ntoskrnl_subset.def /MACHINE:X64`. That test parses the
// .sys and never loads, installs, or starts it. M28's live check alone may
// load it, and only inside a guest VM with test signing behind
// ALETHEIA_DYNAMIC_GUEST=1; it is never loaded on the host.
// expected/crash.json ("kernel") is the manifest.
//
// What it declares:
// - DriverEntry stores CREATE, CLOSE, and DEVICE_CONTROL handlers and an
//   unload routine, creates \Device\AletheiaFixtureBug of type
//   FILE_DEVICE_UNKNOWN with FILE_DEVICE_SECURE_OPEN, and links
//   \DosDevices\AletheiaFixtureBug to it.
// - Three IOCTL codes: a METHOD_BUFFERED version query, a METHOD_NEITHER
//   query that probes Type3InputBuffer with ProbeForRead inside __try, and a
//   METHOD_NEITHER query that reads Type3InputBuffer with no probe and no
//   __try.
//
// The planted bug is that one unprobed dereference, in
// bug_ioctl_query_unprobed: a 4-byte read through the caller's
// Type3InputBuffer. A NULL pointer, an unmapped user-range pointer, or an
// unmapped kernel-range pointer faults in kernel mode there. A mapped
// kernel-range pointer is read without a fault, and its 4 bytes go back to
// the caller in IoStatus.Information (lpBytesReturned for METHOD_NEITHER):
// a disclosure through the same defect, not a second one. It is the only
// defect: the device is created with FILE_DEVICE_SECURE_OPEN, every length
// is checked, and the value read is returned in IoStatus.Information, never
// written through a user pointer.
// Every name is fictitious and nothing here talks to hardware.

#include "kernel_min.h"

#define BUG_DEVICE_NAME L"\\Device\\AletheiaFixtureBug"
#define BUG_LINK_NAME L"\\DosDevices\\AletheiaFixtureBug"

#define IOCTL_BUG_GET_VERSION CTL_CODE(FILE_DEVICE_UNKNOWN, 0x900, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_BUG_QUERY_PROBED CTL_CODE(FILE_DEVICE_UNKNOWN, 0x901, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_BUG_QUERY_UNPROBED CTL_CODE(FILE_DEVICE_UNKNOWN, 0x902, METHOD_NEITHER, FILE_ANY_ACCESS)

#define BUG_VERSION 0x00010000u

// EXCEPTION_EXECUTE_HANDLER (excpt.h).
#define BUG_EXCEPTION_EXECUTE_HANDLER 1

UNICODE_STRING bug_link_name;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD BugUnload;
DRIVER_DISPATCH BugDispatchCreate;
DRIVER_DISPATCH BugDispatchClose;
DRIVER_DISPATCH BugDispatchDeviceControl;

static NTSTATUS bug_complete(PIRP irp, NTSTATUS status, ULONG_PTR information) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

DECLSPEC_NOINLINE NTSTATUS bug_ioctl_get_version(PVOID buffer, ULONG output_length,
                                                 ULONG_PTR *information) {
    if (output_length < sizeof(ULONG)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    *(ULONG *)buffer = BUG_VERSION;
    *information = sizeof(ULONG);
    return STATUS_SUCCESS;
}

// The correct METHOD_NEITHER pattern: probe, then read, inside __try.
DECLSPEC_NOINLINE NTSTATUS bug_ioctl_query_probed(PIO_STACK_LOCATION stack,
                                                  ULONG_PTR *information) {
    PVOID input = stack->Parameters.DeviceIoControl.Type3InputBuffer;
    ULONG value;
    if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }
    __try {
        ProbeForRead(input, sizeof(ULONG), sizeof(UCHAR));
        value = *(volatile ULONG *)input;
    } __except (BUG_EXCEPTION_EXECUTE_HANDLER) {
        return STATUS_INVALID_PARAMETER;
    }
    *information = value;
    return STATUS_SUCCESS;
}

// The planted bug: Type3InputBuffer is dereferenced with no ProbeForRead and
// no __try.
DECLSPEC_NOINLINE NTSTATUS bug_ioctl_query_unprobed(PIO_STACK_LOCATION stack,
                                                    ULONG_PTR *information) {
    if (stack->Parameters.DeviceIoControl.InputBufferLength < sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }
    *information = *(ULONG *)stack->Parameters.DeviceIoControl.Type3InputBuffer;
    return STATUS_SUCCESS;
}

NTSTATUS BugDispatchCreate(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;
    return bug_complete(irp, STATUS_SUCCESS, 0);
}

NTSTATUS BugDispatchClose(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;
    return bug_complete(irp, STATUS_SUCCESS, 1);
}

NTSTATUS BugDispatchDeviceControl(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    ULONG_PTR information = 0;
    NTSTATUS status;
    (void)device;

    switch (code) {
    case IOCTL_BUG_GET_VERSION:
        status = bug_ioctl_get_version(irp->AssociatedIrp.SystemBuffer, output_length,
                                       &information);
        break;
    case IOCTL_BUG_QUERY_PROBED:
        status = bug_ioctl_query_probed(stack, &information);
        break;
    case IOCTL_BUG_QUERY_UNPROBED:
        status = bug_ioctl_query_unprobed(stack, &information);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    return bug_complete(irp, status, information);
}

VOID BugUnload(PDRIVER_OBJECT driver) {
    IoDeleteSymbolicLink(&bug_link_name);
    if (driver->DeviceObject != NULL) {
        IoDeleteDevice(driver->DeviceObject);
    }
}

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    UNICODE_STRING device_name;
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status;
    (void)registry_path;

    driver->MajorFunction[IRP_MJ_CREATE] = BugDispatchCreate;
    driver->MajorFunction[IRP_MJ_CLOSE] = BugDispatchClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = BugDispatchDeviceControl;
    driver->DriverUnload = BugUnload;

    RtlInitUnicodeString(&device_name, BUG_DEVICE_NAME);
    status = IoCreateDevice(driver, 0, &device_name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                            FALSE, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&bug_link_name, BUG_LINK_NAME);
    status = IoCreateSymbolicLink(&bug_link_name, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }
    return STATUS_SUCCESS;
}
