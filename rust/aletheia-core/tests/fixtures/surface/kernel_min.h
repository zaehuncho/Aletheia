// Minimal x64 kernel declarations for the attack-surface driver fixtures
// (suite plan T20-P5; also included by T20-P6's driver_bug.c). This is not
// the WDK. Each type and prototype below is declared from Microsoft's public
// driver documentation (the wdm.h reference pages for DRIVER_OBJECT,
// DRIVER_EXTENSION, IRP, IO_STACK_LOCATION, IO_STATUS_BLOCK, UNICODE_STRING,
// CTL_CODE, and each routine named here), with only the members the fixtures
// touch spelled out and the rest kept as padding of the documented size.
//
// The layout checks at the end are compile-time: an array of negative size
// fails the build when an offset is wrong. tests/surface_targets_msvc.rs
// also compiles a generated file that checks every row of
// aletheia_core::surface::kernel::layout against these declarations, and
// that table was itself checked against the WDK's km/wdm.h.
//
// Every routine declared here is exported by ntoskrnl.exe and listed in
// ntoskrnl_subset.def, from which the test makes an import library with
// `lib /DEF:ntoskrnl_subset.def /MACHINE:X64`. Nothing built from this
// header is ever loaded, installed, or started.

#ifndef ALETHEIA_KERNEL_MIN_H
#define ALETHEIA_KERNEL_MIN_H

#if !defined(_M_X64)
#error kernel_min.h declares the x64 layout only
#endif

// ---- Base types (ntdef.h, basetsd.h) ---------------------------------------

typedef unsigned char UCHAR;
typedef unsigned char BOOLEAN;
typedef char CCHAR;
typedef short CSHORT;
typedef unsigned short USHORT;
typedef unsigned short WCHAR;
typedef long LONG;
typedef long NTSTATUS;
typedef unsigned long ULONG;
typedef unsigned __int64 ULONG64;
typedef unsigned __int64 ULONG_PTR;
typedef unsigned __int64 SIZE_T;
typedef void VOID;
typedef void *PVOID;
typedef char *PCHAR;
typedef WCHAR *PWSTR;
typedef const WCHAR *PCWSTR;
typedef ULONG DEVICE_TYPE;
typedef CCHAR KPROCESSOR_MODE;
typedef UCHAR KIRQL;

#define NULL ((void *)0)
#define FALSE 0
#define TRUE 1

#define NTAPI
#define NTKERNELAPI __declspec(dllimport)
#define FASTCALL
#define POINTER_ALIGNMENT __declspec(align(8))
#define DECLSPEC_NOINLINE __declspec(noinline)

#define NT_SUCCESS(status) (((NTSTATUS)(status)) >= 0)
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#define STATUS_INVALID_DEVICE_REQUEST ((NTSTATUS)0xC0000010L)
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#define STATUS_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)

typedef union _LARGE_INTEGER {
    struct {
        ULONG LowPart;
        LONG HighPart;
    };
    __int64 QuadPart;
} LARGE_INTEGER;

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY;

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef struct _IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

// ---- Opaque objects ----------------------------------------------------------

typedef struct _DEVICE_OBJECT DEVICE_OBJECT, *PDEVICE_OBJECT;
typedef struct _FILE_OBJECT FILE_OBJECT, *PFILE_OBJECT;
typedef struct _MDL MDL, *PMDL;
typedef struct _ETHREAD *PETHREAD;
typedef struct _KEVENT *PKEVENT;
typedef struct _FAST_IO_DISPATCH *PFAST_IO_DISPATCH;
typedef struct _IRP IRP, *PIRP;
typedef struct _DRIVER_OBJECT DRIVER_OBJECT, *PDRIVER_OBJECT;

// ---- I/O request packets ------------------------------------------------------

typedef NTSTATUS DRIVER_INITIALIZE(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath);
typedef NTSTATUS DRIVER_ADD_DEVICE(PDRIVER_OBJECT DriverObject, PDEVICE_OBJECT PhysicalDevice);
typedef VOID DRIVER_STARTIO(PDEVICE_OBJECT DeviceObject, PIRP Irp);
typedef VOID DRIVER_UNLOAD(PDRIVER_OBJECT DriverObject);
typedef NTSTATUS DRIVER_DISPATCH(PDEVICE_OBJECT DeviceObject, PIRP Irp);
typedef DRIVER_INITIALIZE *PDRIVER_INITIALIZE;
typedef DRIVER_ADD_DEVICE *PDRIVER_ADD_DEVICE;
typedef DRIVER_STARTIO *PDRIVER_STARTIO;
typedef DRIVER_UNLOAD *PDRIVER_UNLOAD;
typedef DRIVER_DISPATCH *PDRIVER_DISPATCH;
typedef VOID IO_APC_ROUTINE(PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock, ULONG Reserved);
typedef VOID DRIVER_CANCEL(PDEVICE_OBJECT DeviceObject, PIRP Irp);

#define IRP_MJ_CREATE 0x00
#define IRP_MJ_CLOSE 0x02
#define IRP_MJ_READ 0x03
#define IRP_MJ_WRITE 0x04
#define IRP_MJ_DEVICE_CONTROL 0x0e
#define IRP_MJ_INTERNAL_DEVICE_CONTROL 0x0f
#define IRP_MJ_CLEANUP 0x12
#define IRP_MJ_MAXIMUM_FUNCTION 0x1b

#define IO_NO_INCREMENT 0

typedef struct _DRIVER_EXTENSION {
    PDRIVER_OBJECT DriverObject;
    PDRIVER_ADD_DEVICE AddDevice;
    ULONG Count;
    UNICODE_STRING ServiceKeyName;
} DRIVER_EXTENSION, *PDRIVER_EXTENSION;

struct _DRIVER_OBJECT {
    CSHORT Type;
    CSHORT Size;
    PDEVICE_OBJECT DeviceObject;
    ULONG Flags;
    PVOID DriverStart;
    ULONG DriverSize;
    PVOID DriverSection;
    PDRIVER_EXTENSION DriverExtension;
    UNICODE_STRING DriverName;
    PUNICODE_STRING HardwareDatabase;
    PFAST_IO_DISPATCH FastIoDispatch;
    PDRIVER_INITIALIZE DriverInit;
    PDRIVER_STARTIO DriverStartIo;
    PDRIVER_UNLOAD DriverUnload;
    PDRIVER_DISPATCH MajorFunction[IRP_MJ_MAXIMUM_FUNCTION + 1];
};

struct _IRP {
    CSHORT Type;
    USHORT Size;
    USHORT AllocationProcessorNumber;
    USHORT Reserved;
    PMDL MdlAddress;
    ULONG Flags;
    union {
        struct _IRP *MasterIrp;
        LONG IrpCount;
        PVOID SystemBuffer;
    } AssociatedIrp;
    LIST_ENTRY ThreadListEntry;
    IO_STATUS_BLOCK IoStatus;
    KPROCESSOR_MODE RequestorMode;
    BOOLEAN PendingReturned;
    CCHAR StackCount;
    CCHAR CurrentLocation;
    BOOLEAN Cancel;
    KIRQL CancelIrql;
    CCHAR ApcEnvironment;
    UCHAR AllocationFlags;
    PIO_STATUS_BLOCK UserIosb;
    PKEVENT UserEvent;
    union {
        struct {
            IO_APC_ROUTINE *UserApcRoutine;
            PVOID UserApcContext;
        } AsynchronousParameters;
        LARGE_INTEGER AllocationSize;
    } Overlay;
    DRIVER_CANCEL *volatile CancelRoutine;
    PVOID UserBuffer;
    union {
        struct {
            union {
                // KDEVICE_QUEUE_ENTRY: a LIST_ENTRY, a ULONG sort key, and a
                // BOOLEAN, 24 bytes on x64.
                ULONG_PTR DeviceQueueEntry[3];
                struct {
                    PVOID DriverContext[4];
                };
            };
            PETHREAD Thread;
            PCHAR AuxiliaryBuffer;
            struct {
                LIST_ENTRY ListEntry;
                union {
                    struct _IO_STACK_LOCATION *CurrentStackLocation;
                    ULONG PacketType;
                };
            };
            PFILE_OBJECT OriginalFileObject;
        } Overlay;
        // KAPC is 0x58 bytes on x64.
        ULONG_PTR Apc[11];
        PVOID CompletionKey;
    } Tail;
};

typedef struct _IO_STACK_LOCATION {
    UCHAR MajorFunction;
    UCHAR MinorFunction;
    UCHAR Flags;
    UCHAR Control;
    union {
        struct {
            ULONG Length;
            ULONG POINTER_ALIGNMENT Key;
            LARGE_INTEGER ByteOffset;
        } Read;
        struct {
            ULONG Length;
            ULONG POINTER_ALIGNMENT Key;
            LARGE_INTEGER ByteOffset;
        } Write;
        struct {
            ULONG OutputBufferLength;
            ULONG POINTER_ALIGNMENT InputBufferLength;
            ULONG POINTER_ALIGNMENT IoControlCode;
            PVOID Type3InputBuffer;
        } DeviceIoControl;
        struct {
            PVOID Argument1;
            PVOID Argument2;
            PVOID Argument3;
            PVOID Argument4;
        } Others;
    } Parameters;
    PDEVICE_OBJECT DeviceObject;
    PFILE_OBJECT FileObject;
    PVOID CompletionRoutine;
    PVOID Context;
} IO_STACK_LOCATION, *PIO_STACK_LOCATION;

// IoGetCurrentIrpStackLocation is a macro over the IRP in wdm.h.
#define IoGetCurrentIrpStackLocation(irp) ((irp)->Tail.Overlay.CurrentStackLocation)
#define IoCompleteRequest(irp, boost) IofCompleteRequest((irp), (boost))

// ---- Device types and I/O control codes (devioctl.h) --------------------------

#define FILE_DEVICE_UNKNOWN 0x00000022u
#define FILE_DEVICE_SECURE_OPEN 0x00000100u

#define METHOD_BUFFERED 0u
#define METHOD_IN_DIRECT 1u
#define METHOD_OUT_DIRECT 2u
#define METHOD_NEITHER 3u
#define FILE_ANY_ACCESS 0u
#define FILE_READ_ACCESS 1u
#define FILE_WRITE_ACCESS 2u

#define CTL_CODE(device_type, function, method, access) \
    (((ULONG)(device_type) << 16) | ((ULONG)(access) << 14) | ((ULONG)(function) << 2) | (ULONG)(method))

// ---- Pool (wdm.h) ---------------------------------------------------------------

typedef ULONG64 POOL_FLAGS;
#define POOL_FLAG_NON_PAGED 0x0000000000000040ui64
#define POOL_FLAG_PAGED 0x0000000000000100ui64

// ---- ntoskrnl.exe routines (one per ntoskrnl_subset.def line) -------------------

NTKERNELAPI NTSTATUS NTAPI IoCreateDevice(PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize,
                                          PUNICODE_STRING DeviceName, DEVICE_TYPE DeviceType,
                                          ULONG DeviceCharacteristics, BOOLEAN Exclusive,
                                          PDEVICE_OBJECT *DeviceObject);
NTKERNELAPI VOID NTAPI IoDeleteDevice(PDEVICE_OBJECT DeviceObject);
NTKERNELAPI NTSTATUS NTAPI IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName,
                                                PUNICODE_STRING DeviceName);
NTKERNELAPI NTSTATUS NTAPI IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
NTKERNELAPI VOID FASTCALL IofCompleteRequest(PIRP Irp, CCHAR PriorityBoost);
NTKERNELAPI VOID NTAPI RtlInitUnicodeString(PUNICODE_STRING DestinationString,
                                            PCWSTR SourceString);
NTKERNELAPI VOID NTAPI ProbeForRead(volatile VOID *Address, SIZE_T Length, ULONG Alignment);
NTKERNELAPI VOID NTAPI ProbeForWrite(volatile VOID *Address, SIZE_T Length, ULONG Alignment);
NTKERNELAPI PVOID NTAPI ExAllocatePool2(POOL_FLAGS Flags, SIZE_T NumberOfBytes, ULONG Tag);
NTKERNELAPI VOID NTAPI ExFreePoolWithTag(PVOID P, ULONG Tag);

// The C memory routines are exported by ntoskrnl.exe too. They are declared
// without dllimport, as the WDK's CRT headers do, so a call goes through the
// import library's thunk.
void *__cdecl memcpy(void *destination, const void *source, SIZE_T count);
void *__cdecl memmove(void *destination, const void *source, SIZE_T count);
void *__cdecl memset(void *destination, int value, SIZE_T count);

#define RtlCopyMemory(destination, source, length) memcpy((destination), (source), (length))
#define RtlZeroMemory(destination, length) memset((destination), 0, (length))

// ---- Layout checks ----------------------------------------------------------------

#define KERNEL_MIN_OFFSET(type, member) ((ULONG_PTR) & (((type *)0)->member))
#define KERNEL_MIN_ASSERT(name, condition) typedef char kernel_min_##name[(condition) ? 1 : -1]

KERNEL_MIN_ASSERT(unicode_string_size, sizeof(UNICODE_STRING) == 0x10);
KERNEL_MIN_ASSERT(io_status_block_size, sizeof(IO_STATUS_BLOCK) == 0x10);
KERNEL_MIN_ASSERT(driver_object_size, sizeof(DRIVER_OBJECT) == 0x150);
KERNEL_MIN_ASSERT(driver_object_major_function,
                  KERNEL_MIN_OFFSET(DRIVER_OBJECT, MajorFunction) == 0x70);
KERNEL_MIN_ASSERT(driver_object_unload, KERNEL_MIN_OFFSET(DRIVER_OBJECT, DriverUnload) == 0x68);
KERNEL_MIN_ASSERT(irp_size, sizeof(IRP) == 0xd0);
KERNEL_MIN_ASSERT(irp_system_buffer, KERNEL_MIN_OFFSET(IRP, AssociatedIrp.SystemBuffer) == 0x18);
KERNEL_MIN_ASSERT(irp_user_buffer, KERNEL_MIN_OFFSET(IRP, UserBuffer) == 0x70);
KERNEL_MIN_ASSERT(irp_stack_location,
                  KERNEL_MIN_OFFSET(IRP, Tail.Overlay.CurrentStackLocation) == 0xb8);
KERNEL_MIN_ASSERT(io_stack_location_size, sizeof(IO_STACK_LOCATION) == 0x48);
KERNEL_MIN_ASSERT(ioctl_code,
                  KERNEL_MIN_OFFSET(IO_STACK_LOCATION, Parameters.DeviceIoControl.IoControlCode) ==
                      0x18);

#endif
