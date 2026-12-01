// Minimal x64 UEFI declarations for the attack-surface UEFI fixture (suite
// plan T20-P5). This is not EDK2. The tables are declared from the UEFI
// Specification 2.10: EFI_TABLE_HEADER (section 4.2), EFI_SYSTEM_TABLE
// (4.3), EFI_BOOT_SERVICES (4.4), EFI_RUNTIME_SERVICES (4.5), and the
// service prototypes in chapters 7 and 8. Every service slot is listed in
// specification order; slots the fixture never calls keep their names with a
// placeholder pointer type, which has the same size.
//
// The layout checks at the end fail the build when an offset is wrong. On
// x64 a service slot's offset is 24 (the table header) plus 8 times its
// index; tests/surface_targets_msvc.rs reads the slot order from this file
// and checks it against expected/uefi_module.json. Nothing built from this
// header is ever loaded or run.

#ifndef ALETHEIA_UEFI_SPEC_H
#define ALETHEIA_UEFI_SPEC_H

#if !defined(_M_X64)
#error uefi_spec.h declares the x64 layout only
#endif

// ---- Data types (section 2.3.1) ----------------------------------------------

typedef unsigned char UINT8;
typedef unsigned short UINT16;
typedef unsigned int UINT32;
typedef unsigned __int64 UINT64;
typedef unsigned __int64 UINTN;
typedef unsigned char BOOLEAN;
typedef unsigned short CHAR16;
typedef void VOID;
typedef UINTN EFI_STATUS;
typedef VOID *EFI_HANDLE;
typedef VOID *EFI_EVENT;
typedef UINTN EFI_TPL;
typedef UINT64 EFI_PHYSICAL_ADDRESS;

typedef struct {
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8 Data4[8];
} EFI_GUID;

#define EFIAPI
#define IN
#define OUT
#define OPTIONAL
#define NULL ((VOID *)0)

// Appendix D: the high bit marks an error.
#define EFI_SUCCESS ((EFI_STATUS)0)
#define EFI_ERROR_BIT 0x8000000000000000ui64
#define EFI_ERROR(status) (((EFI_STATUS)(status) & EFI_ERROR_BIT) != 0)
#define EFI_INVALID_PARAMETER (EFI_ERROR_BIT | 2)
#define EFI_BUFFER_TOO_SMALL (EFI_ERROR_BIT | 5)
#define EFI_NOT_FOUND (EFI_ERROR_BIT | 14)

// Section 7.2, EFI_MEMORY_TYPE.
typedef enum {
    EfiReservedMemoryType,
    EfiLoaderCode,
    EfiLoaderData,
    EfiBootServicesCode,
    EfiBootServicesData,
    EfiRuntimeServicesCode,
    EfiRuntimeServicesData,
    EfiMaxMemoryType = 0x7fffffff
} EFI_MEMORY_TYPE;

// Section 8.2, variable attributes.
#define EFI_VARIABLE_NON_VOLATILE 0x00000001u
#define EFI_VARIABLE_BOOTSERVICE_ACCESS 0x00000002u
#define EFI_VARIABLE_RUNTIME_ACCESS 0x00000004u

// ---- Tables ----------------------------------------------------------------------

typedef struct {
    UINT64 Signature;
    UINT32 Revision;
    UINT32 HeaderSize;
    UINT32 CRC32;
    UINT32 Reserved;
} EFI_TABLE_HEADER;

// A service slot this fixture never calls.
typedef EFI_STATUS(EFIAPI *EFI_UNUSED_SERVICE)(VOID);

typedef EFI_STATUS(EFIAPI *EFI_ALLOCATE_POOL)(IN EFI_MEMORY_TYPE PoolType, IN UINTN Size,
                                              OUT VOID **Buffer);
typedef EFI_STATUS(EFIAPI *EFI_FREE_POOL)(IN VOID *Buffer);
typedef EFI_STATUS(EFIAPI *EFI_HANDLE_PROTOCOL)(IN EFI_HANDLE Handle, IN EFI_GUID *Protocol,
                                                OUT VOID **Interface);
typedef EFI_STATUS(EFIAPI *EFI_LOCATE_PROTOCOL)(IN EFI_GUID *Protocol,
                                                IN VOID *Registration OPTIONAL,
                                                OUT VOID **Interface);
typedef EFI_STATUS(EFIAPI *EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES)(IN OUT EFI_HANDLE *Handle,
                                                                     ...);
typedef EFI_STATUS(EFIAPI *EFI_GET_VARIABLE)(IN CHAR16 *VariableName, IN EFI_GUID *VendorGuid,
                                             OUT UINT32 *Attributes OPTIONAL,
                                             IN OUT UINTN *DataSize, OUT VOID *Data OPTIONAL);
typedef EFI_STATUS(EFIAPI *EFI_SET_VARIABLE)(IN CHAR16 *VariableName, IN EFI_GUID *VendorGuid,
                                             IN UINT32 Attributes, IN UINTN DataSize,
                                             IN VOID *Data);

// Section 4.4. Slot index n is at offset 24 + 8 * n.
typedef struct {
    EFI_TABLE_HEADER Hdr;
    EFI_UNUSED_SERVICE RaiseTPL;
    EFI_UNUSED_SERVICE RestoreTPL;
    EFI_UNUSED_SERVICE AllocatePages;
    EFI_UNUSED_SERVICE FreePages;
    EFI_UNUSED_SERVICE GetMemoryMap;
    EFI_ALLOCATE_POOL AllocatePool;
    EFI_FREE_POOL FreePool;
    EFI_UNUSED_SERVICE CreateEvent;
    EFI_UNUSED_SERVICE SetTimer;
    EFI_UNUSED_SERVICE WaitForEvent;
    EFI_UNUSED_SERVICE SignalEvent;
    EFI_UNUSED_SERVICE CloseEvent;
    EFI_UNUSED_SERVICE CheckEvent;
    EFI_UNUSED_SERVICE InstallProtocolInterface;
    EFI_UNUSED_SERVICE ReinstallProtocolInterface;
    EFI_UNUSED_SERVICE UninstallProtocolInterface;
    EFI_HANDLE_PROTOCOL HandleProtocol;
    VOID *Reserved;
    EFI_UNUSED_SERVICE RegisterProtocolNotify;
    EFI_UNUSED_SERVICE LocateHandle;
    EFI_UNUSED_SERVICE LocateDevicePath;
    EFI_UNUSED_SERVICE InstallConfigurationTable;
    EFI_UNUSED_SERVICE LoadImage;
    EFI_UNUSED_SERVICE StartImage;
    EFI_UNUSED_SERVICE Exit;
    EFI_UNUSED_SERVICE UnloadImage;
    EFI_UNUSED_SERVICE ExitBootServices;
    EFI_UNUSED_SERVICE GetNextMonotonicCount;
    EFI_UNUSED_SERVICE Stall;
    EFI_UNUSED_SERVICE SetWatchdogTimer;
    EFI_UNUSED_SERVICE ConnectController;
    EFI_UNUSED_SERVICE DisconnectController;
    EFI_UNUSED_SERVICE OpenProtocol;
    EFI_UNUSED_SERVICE CloseProtocol;
    EFI_UNUSED_SERVICE OpenProtocolInformation;
    EFI_UNUSED_SERVICE ProtocolsPerHandle;
    EFI_UNUSED_SERVICE LocateHandleBuffer;
    EFI_LOCATE_PROTOCOL LocateProtocol;
    EFI_INSTALL_MULTIPLE_PROTOCOL_INTERFACES InstallMultipleProtocolInterfaces;
    EFI_UNUSED_SERVICE UninstallMultipleProtocolInterfaces;
    EFI_UNUSED_SERVICE CalculateCrc32;
    EFI_UNUSED_SERVICE CopyMem;
    EFI_UNUSED_SERVICE SetMem;
    EFI_UNUSED_SERVICE CreateEventEx;
} EFI_BOOT_SERVICES;

// Section 4.5.
typedef struct {
    EFI_TABLE_HEADER Hdr;
    EFI_UNUSED_SERVICE GetTime;
    EFI_UNUSED_SERVICE SetTime;
    EFI_UNUSED_SERVICE GetWakeupTime;
    EFI_UNUSED_SERVICE SetWakeupTime;
    EFI_UNUSED_SERVICE SetVirtualAddressMap;
    EFI_UNUSED_SERVICE ConvertPointer;
    EFI_GET_VARIABLE GetVariable;
    EFI_UNUSED_SERVICE GetNextVariableName;
    EFI_SET_VARIABLE SetVariable;
    EFI_UNUSED_SERVICE GetNextHighMonotonicCount;
    EFI_UNUSED_SERVICE ResetSystem;
    EFI_UNUSED_SERVICE UpdateCapsule;
    EFI_UNUSED_SERVICE QueryCapsuleCapabilities;
    EFI_UNUSED_SERVICE QueryVariableInfo;
} EFI_RUNTIME_SERVICES;

typedef struct {
    EFI_GUID VendorGuid;
    VOID *VendorTable;
} EFI_CONFIGURATION_TABLE;

// Section 4.3.
typedef struct {
    EFI_TABLE_HEADER Hdr;
    CHAR16 *FirmwareVendor;
    UINT32 FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    VOID *ConIn;
    EFI_HANDLE ConsoleOutHandle;
    VOID *ConOut;
    EFI_HANDLE StandardErrorHandle;
    VOID *StdErr;
    EFI_RUNTIME_SERVICES *RuntimeServices;
    EFI_BOOT_SERVICES *BootServices;
    UINTN NumberOfTableEntries;
    EFI_CONFIGURATION_TABLE *ConfigurationTable;
} EFI_SYSTEM_TABLE;

// ---- Specification GUIDs ------------------------------------------------------------

// EFI_RNG_PROTOCOL ("Secure Technologies" chapter, Random Number Generator Protocol).
#define EFI_RNG_PROTOCOL_GUID \
    {0x3152bca5, 0xeade, 0x433d, {0x86, 0x2e, 0xc0, 0x1c, 0xdc, 0x29, 0x1f, 0x44}}
// Section 9.1, EFI_LOADED_IMAGE_PROTOCOL.
#define EFI_LOADED_IMAGE_PROTOCOL_GUID \
    {0x5b1b31a1, 0x9562, 0x11d2, {0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b}}

// ---- Layout checks ------------------------------------------------------------------

#define UEFI_SPEC_OFFSET(type, member) ((UINTN) & (((type *)0)->member))
#define UEFI_SPEC_ASSERT(name, condition) typedef char uefi_spec_##name[(condition) ? 1 : -1]
#define UEFI_SPEC_SLOT(index) (24 + 8 * (index))

UEFI_SPEC_ASSERT(table_header_size, sizeof(EFI_TABLE_HEADER) == 24);
UEFI_SPEC_ASSERT(guid_size, sizeof(EFI_GUID) == 16);
UEFI_SPEC_ASSERT(system_runtime_services, UEFI_SPEC_OFFSET(EFI_SYSTEM_TABLE, RuntimeServices) == 0x58);
UEFI_SPEC_ASSERT(system_boot_services, UEFI_SPEC_OFFSET(EFI_SYSTEM_TABLE, BootServices) == 0x60);
UEFI_SPEC_ASSERT(system_table_size, sizeof(EFI_SYSTEM_TABLE) == 0x78);
UEFI_SPEC_ASSERT(boot_allocate_pool, UEFI_SPEC_OFFSET(EFI_BOOT_SERVICES, AllocatePool) == UEFI_SPEC_SLOT(5));
UEFI_SPEC_ASSERT(boot_handle_protocol,
                 UEFI_SPEC_OFFSET(EFI_BOOT_SERVICES, HandleProtocol) == UEFI_SPEC_SLOT(16));
UEFI_SPEC_ASSERT(boot_locate_protocol,
                 UEFI_SPEC_OFFSET(EFI_BOOT_SERVICES, LocateProtocol) == UEFI_SPEC_SLOT(37));
UEFI_SPEC_ASSERT(boot_services_size, sizeof(EFI_BOOT_SERVICES) == UEFI_SPEC_SLOT(44));
UEFI_SPEC_ASSERT(runtime_get_variable,
                 UEFI_SPEC_OFFSET(EFI_RUNTIME_SERVICES, GetVariable) == UEFI_SPEC_SLOT(6));
UEFI_SPEC_ASSERT(runtime_set_variable,
                 UEFI_SPEC_OFFSET(EFI_RUNTIME_SERVICES, SetVariable) == UEFI_SPEC_SLOT(8));
UEFI_SPEC_ASSERT(runtime_services_size, sizeof(EFI_RUNTIME_SERVICES) == UEFI_SPEC_SLOT(14));

#endif
