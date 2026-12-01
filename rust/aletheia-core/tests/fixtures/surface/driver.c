// WDM driver fixture (suite plan T20-P5, accepted against by T20-M5 and
// T20-M6). tests/surface_targets_msvc.rs builds it, without the WDK, with
//   cl /kernel /GS- /Zl /O2 /Z7   (and /Od)
//   link /DRIVER /SUBSYSTEM:NATIVE /ENTRY:DriverEntry /NODEFAULTLIB /DEBUG
// against an import library made by `lib /DEF:ntoskrnl_subset.def
// /MACHINE:X64`. The .sys is parsed, never loaded, installed, or started.
// expected/driver.json is the manifest.
//
// What it declares:
// - DriverEntry stores CREATE, CLOSE, and DEVICE_CONTROL handlers and an
//   unload routine into the DRIVER_OBJECT, creates \Device\AletheiaFixture
//   of type FILE_DEVICE_UNKNOWN (0x22) with no characteristics (so
//   FILE_DEVICE_SECURE_OPEN is missing), and links \DosDevices\AletheiaFixture
//   to it.
// - The DEVICE_CONTROL handler selects on IoControlCode: three dense codes in
//   a switch, two sparse codes in a compare chain, one METHOD_NEITHER code
//   with FILE_ANY_ACCESS, and one code reached only through a hash of the
//   code (fixture_code_hash below), which a static decoder cannot invert.
// - Each code has its own handler function, so handler addresses can be
//   checked against PDB publics.
//
// Variants, chosen with one /D switch each (the manifest lists them):
// - FIXTURE_VARIANT_HELPER: DriverEntry installs the routines through a
//   helper that calls a second helper (forwarding depth 2).
// - FIXTURE_VARIANT_LOOP_FILL: DriverEntry first fills every MajorFunction
//   slot with a default routine in a loop, before its first import call,
//   then overrides three of them. The loop index is volatile, so the loop
//   and its indexed store `[driver + index*8 + 0x70]` survive /O2.
// - FIXTURE_VARIANT_DEVICE_TYPE_MISMATCH: the device is created with a
//   vendor device type (0x8001) while the IOCTL codes still carry 0x22.
//
// The handlers only check lengths and copy within the bounds they checked;
// the METHOD_NEITHER handler never dereferences the caller's pointers. Every
// name is fictitious and nothing here talks to hardware.

#include "kernel_min.h"

#define FIXTURE_DEVICE_NAME L"\\Device\\AletheiaFixture"
#define FIXTURE_LINK_NAME L"\\DosDevices\\AletheiaFixture"

#if defined(FIXTURE_VARIANT_DEVICE_TYPE_MISMATCH)
#define FIXTURE_DEVICE_TYPE 0x00008001u
#else
#define FIXTURE_DEVICE_TYPE FILE_DEVICE_UNKNOWN
#endif

// The IOCTL device type is FILE_DEVICE_UNKNOWN in every variant.
#define IOCTL_FIXTURE_GET_VERSION CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_FIXTURE_GET_STATS CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_FIXTURE_RESET CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_ANY_ACCESS)
#define IOCTL_FIXTURE_READ_CONFIG CTL_CODE(FILE_DEVICE_UNKNOWN, 0x810, METHOD_BUFFERED, FILE_READ_ACCESS)
#define IOCTL_FIXTURE_WRITE_BLOCK \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x820, METHOD_IN_DIRECT, FILE_WRITE_ACCESS)
#define IOCTL_FIXTURE_QUERY_NEITHER CTL_CODE(FILE_DEVICE_UNKNOWN, 0x830, METHOD_NEITHER, FILE_ANY_ACCESS)
#define IOCTL_FIXTURE_LEGACY CTL_CODE(FILE_DEVICE_UNKNOWN, 0x840, METHOD_BUFFERED, FILE_ANY_ACCESS)

// fixture_code_hash(IOCTL_FIXTURE_LEGACY): bits 27..31 of the code times
// 0x9E3779B1, modulo 2^32. No other code above hashes to this bucket.
#define FIXTURE_LEGACY_BUCKET 0x0au

#define FIXTURE_VERSION 0x00010002u
#define FIXTURE_CONFIG_BYTES 16u

typedef struct {
    ULONG requests;
    ULONG resets;
    ULONG last_code;
    ULONG reserved;
} FixtureStats;

FixtureStats fixture_stats;
UCHAR fixture_config[FIXTURE_CONFIG_BYTES] = {'A', 'L', 'E', 'T', 'H', 'E', 'I', 'A',
                                              0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00};
UNICODE_STRING fixture_link_name;

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD FixtureUnload;
DRIVER_DISPATCH FixtureDispatchCreate;
DRIVER_DISPATCH FixtureDispatchClose;
DRIVER_DISPATCH FixtureDispatchDeviceControl;
DRIVER_DISPATCH FixtureDispatchUnsupported;

DECLSPEC_NOINLINE ULONG fixture_code_hash(ULONG code) {
    return (code * 0x9E3779B1u) >> 27;
}

static NTSTATUS fixture_complete(PIRP irp, NTSTATUS status, ULONG_PTR information) {
    irp->IoStatus.Status = status;
    irp->IoStatus.Information = information;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return status;
}

DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_get_version(PVOID buffer, ULONG output_length,
                                                     ULONG_PTR *information) {
    if (output_length < sizeof(ULONG)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    *(ULONG *)buffer = FIXTURE_VERSION;
    *information = sizeof(ULONG);
    return STATUS_SUCCESS;
}

DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_get_stats(PVOID buffer, ULONG output_length,
                                                   ULONG_PTR *information) {
    if (output_length < sizeof(FixtureStats)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    RtlCopyMemory(buffer, &fixture_stats, sizeof(FixtureStats));
    *information = sizeof(FixtureStats);
    return STATUS_SUCCESS;
}

DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_reset(ULONG_PTR *information) {
    fixture_stats.requests = 0;
    fixture_stats.resets += 1;
    *information = 0;
    return STATUS_SUCCESS;
}

// Copies at most the configuration's size, and never more than the caller's
// output buffer holds.
DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_read_config(PVOID buffer, ULONG input_length,
                                                     ULONG output_length,
                                                     ULONG_PTR *information) {
    ULONG offset;
    ULONG count;
    if (input_length < sizeof(ULONG)) {
        return STATUS_INVALID_PARAMETER;
    }
    offset = *(ULONG *)buffer;
    if (offset >= FIXTURE_CONFIG_BYTES) {
        return STATUS_INVALID_PARAMETER;
    }
    count = FIXTURE_CONFIG_BYTES - offset;
    if (count > output_length) {
        count = output_length;
    }
    RtlCopyMemory(buffer, fixture_config + offset, count);
    *information = count;
    return STATUS_SUCCESS;
}

// METHOD_IN_DIRECT: the input arrives in SystemBuffer and the output is
// described by the IRP's MDL, which this fixture only checks for.
DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_write_block(PIRP irp, ULONG input_length,
                                                     ULONG output_length,
                                                     ULONG_PTR *information) {
    if (input_length < sizeof(ULONG) || output_length == 0 || irp->MdlAddress == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    fixture_stats.last_code = *(ULONG *)irp->AssociatedIrp.SystemBuffer;
    *information = 0;
    return STATUS_SUCCESS;
}

// METHOD_NEITHER: reports the lengths it was given and touches neither
// Type3InputBuffer nor UserBuffer.
DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_query_neither(PIO_STACK_LOCATION stack,
                                                       ULONG_PTR *information) {
    if (stack->Parameters.DeviceIoControl.Type3InputBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }
    *information = (ULONG_PTR)stack->Parameters.DeviceIoControl.InputBufferLength +
                   stack->Parameters.DeviceIoControl.OutputBufferLength;
    return STATUS_SUCCESS;
}

DECLSPEC_NOINLINE NTSTATUS fixture_ioctl_legacy(PVOID buffer, ULONG output_length,
                                                ULONG_PTR *information) {
    if (output_length < sizeof(ULONG)) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    *(ULONG *)buffer = fixture_stats.resets;
    *information = sizeof(ULONG);
    return STATUS_SUCCESS;
}

NTSTATUS FixtureDispatchCreate(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;
    fixture_stats.requests += 1;
    return fixture_complete(irp, STATUS_SUCCESS, 0);
}

NTSTATUS FixtureDispatchClose(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;
    fixture_stats.requests += 2;
    return fixture_complete(irp, STATUS_SUCCESS, 0);
}

NTSTATUS FixtureDispatchUnsupported(PDEVICE_OBJECT device, PIRP irp) {
    (void)device;
    return fixture_complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0);
}

NTSTATUS FixtureDispatchDeviceControl(PDEVICE_OBJECT device, PIRP irp) {
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(irp);
    ULONG code = stack->Parameters.DeviceIoControl.IoControlCode;
    ULONG input_length = stack->Parameters.DeviceIoControl.InputBufferLength;
    ULONG output_length = stack->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buffer = irp->AssociatedIrp.SystemBuffer;
    ULONG_PTR information = 0;
    NTSTATUS status;
    (void)device;

    switch (code) {
    case IOCTL_FIXTURE_GET_VERSION:
        status = fixture_ioctl_get_version(buffer, output_length, &information);
        break;
    case IOCTL_FIXTURE_GET_STATS:
        status = fixture_ioctl_get_stats(buffer, output_length, &information);
        break;
    case IOCTL_FIXTURE_RESET:
        status = fixture_ioctl_reset(&information);
        break;
    default:
        if (code == IOCTL_FIXTURE_READ_CONFIG) {
            status = fixture_ioctl_read_config(buffer, input_length, output_length, &information);
        } else if (code == IOCTL_FIXTURE_WRITE_BLOCK) {
            status = fixture_ioctl_write_block(irp, input_length, output_length, &information);
        } else if (code == IOCTL_FIXTURE_QUERY_NEITHER) {
            status = fixture_ioctl_query_neither(stack, &information);
        } else if (fixture_code_hash(code) == FIXTURE_LEGACY_BUCKET) {
            status = fixture_ioctl_legacy(buffer, output_length, &information);
        } else {
            status = STATUS_INVALID_DEVICE_REQUEST;
        }
        break;
    }
    return fixture_complete(irp, status, information);
}

VOID FixtureUnload(PDRIVER_OBJECT driver) {
    IoDeleteSymbolicLink(&fixture_link_name);
    if (driver->DeviceObject != NULL) {
        IoDeleteDevice(driver->DeviceObject);
    }
}

#if defined(FIXTURE_VARIANT_HELPER)
DECLSPEC_NOINLINE VOID fixture_install_major(PDRIVER_OBJECT driver) {
    driver->MajorFunction[IRP_MJ_CREATE] = FixtureDispatchCreate;
    driver->MajorFunction[IRP_MJ_CLOSE] = FixtureDispatchClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = FixtureDispatchDeviceControl;
}

DECLSPEC_NOINLINE VOID fixture_install(PDRIVER_OBJECT driver) {
    fixture_install_major(driver);
    driver->DriverUnload = FixtureUnload;
}
#endif

NTSTATUS DriverEntry(PDRIVER_OBJECT driver, PUNICODE_STRING registry_path) {
    UNICODE_STRING device_name;
    PDEVICE_OBJECT device = NULL;
    NTSTATUS status;
    (void)registry_path;

#if defined(FIXTURE_VARIANT_LOOP_FILL)
    {
        // volatile keeps the loop at /O2: with a plain index MSVC unrolls it
        // into one constant-offset store per slot, which resolves statically.
        volatile ULONG major;
        for (major = 0; major <= IRP_MJ_MAXIMUM_FUNCTION; major++) {
            driver->MajorFunction[major] = FixtureDispatchUnsupported;
        }
    }
#endif
#if defined(FIXTURE_VARIANT_HELPER)
    fixture_install(driver);
#else
    driver->MajorFunction[IRP_MJ_CREATE] = FixtureDispatchCreate;
    driver->MajorFunction[IRP_MJ_CLOSE] = FixtureDispatchClose;
    driver->MajorFunction[IRP_MJ_DEVICE_CONTROL] = FixtureDispatchDeviceControl;
    driver->DriverUnload = FixtureUnload;
#endif

    RtlInitUnicodeString(&device_name, FIXTURE_DEVICE_NAME);
    status = IoCreateDevice(driver, 0, &device_name, FIXTURE_DEVICE_TYPE, 0, FALSE, &device);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&fixture_link_name, FIXTURE_LINK_NAME);
    status = IoCreateSymbolicLink(&fixture_link_name, &device_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(device);
        return status;
    }
    return STATUS_SUCCESS;
}
