// UEFI boot-service driver fixture (suite plan T20-P5, accepted against by
// T20-M7). tests/surface_targets_msvc.rs builds it, without EDK2, with
//   cl /GS- /Zl /O2 /Z7   (and /Od)
//   link /SUBSYSTEM:EFI_BOOT_SERVICE_DRIVER /ENTRY:EfiMain /NODEFAULTLIB /DEBUG
// into an x64 .efi image. The image is parsed, never loaded or run.
// expected/uefi_module.json is the manifest.
//
// The shape follows an EDK2 driver: EfiMain runs the library constructors,
// which save SystemTable, BootServices, and RuntimeServices in the globals
// gST, gBS, and gRT, then calls the driver's entry function. That function
//   - finds the RNG protocol with gBS->LocateProtocol (a specification GUID);
//   - reads its own loaded-image protocol with gBS->HandleProtocol;
//   - allocates its state with gBS->AllocatePool (and frees it with
//     gBS->FreePool on failure);
//   - reads and writes the variable AletheiaFixtureConfig under the fixture's
//     own vendor GUID with gRT->GetVariable and gRT->SetVariable;
//   - installs the fixture's own protocol, a structure of a revision and two
//     member functions, with gBS->InstallMultipleProtocolInterfaces.
// The fixture's GUIDs are fictitious and appear in no specification.
//
// FIXTURE_VARIANT_REGISTER_ONLY (one /D switch) drops the globals and the
// constructors: EfiMain keeps BootServices and RuntimeServices in locals
// derived from its SystemTable argument and makes the same calls itself.

#include "uefi_spec.h"

#define FIXTURE_PROTOCOL_REVISION 0x00010000u
#define FIXTURE_CONFIG_NAME L"AletheiaFixtureConfig"

typedef struct _FIXTURE_PROTOCOL FIXTURE_PROTOCOL;
typedef EFI_STATUS(EFIAPI *FIXTURE_GET_INFO)(IN FIXTURE_PROTOCOL *This, OUT UINT32 *Info);
typedef EFI_STATUS(EFIAPI *FIXTURE_TRANSFORM)(IN FIXTURE_PROTOCOL *This, IN UINT32 Value,
                                              OUT UINT32 *Result);

struct _FIXTURE_PROTOCOL {
    UINT64 Revision;
    FIXTURE_GET_INFO GetInfo;
    FIXTURE_TRANSFORM Transform;
};

typedef struct {
    UINT32 Enabled;
    UINT32 Level;
} FIXTURE_CONFIG;

typedef struct {
    VOID *Rng;
    VOID *LoadedImage;
    FIXTURE_CONFIG Config;
} FIXTURE_STATE;

EFI_GUID gEfiRngProtocolGuid = EFI_RNG_PROTOCOL_GUID;
EFI_GUID gEfiLoadedImageProtocolGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;
EFI_GUID gAletheiaFixtureProtocolGuid = {
    0x6c1e0d3a, 0x7b42, 0x4f0e, {0x9a, 0x51, 0x3e, 0x2d, 0x00, 0xa1, 0x06, 0x01}};
EFI_GUID gAletheiaFixtureVariableGuid = {
    0x6c1e0d3a, 0x7b42, 0x4f0e, {0x9a, 0x51, 0x3e, 0x2d, 0x00, 0xa1, 0x06, 0x02}};

__declspec(noinline) EFI_STATUS EFIAPI FixtureProtocolGetInfo(IN FIXTURE_PROTOCOL *This,
                                                              OUT UINT32 *Info) {
    if (This == NULL || Info == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Info = (UINT32)This->Revision;
    return EFI_SUCCESS;
}

__declspec(noinline) EFI_STATUS EFIAPI FixtureProtocolTransform(IN FIXTURE_PROTOCOL *This,
                                                                IN UINT32 Value,
                                                                OUT UINT32 *Result) {
    if (This == NULL || Result == NULL) {
        return EFI_INVALID_PARAMETER;
    }
    *Result = (Value << 3) ^ 0x5a5a5a5au;
    return EFI_SUCCESS;
}

FIXTURE_PROTOCOL mAletheiaFixtureProtocol = {
    FIXTURE_PROTOCOL_REVISION,
    FixtureProtocolGetInfo,
    FixtureProtocolTransform,
};

#if !defined(FIXTURE_VARIANT_REGISTER_ONLY)

EFI_HANDLE gImageHandle;
EFI_SYSTEM_TABLE *gST;
EFI_BOOT_SERVICES *gBS;
EFI_RUNTIME_SERVICES *gRT;

// The UefiBootServicesTableLib constructor shape.
__declspec(noinline) EFI_STATUS EFIAPI FixtureBootServicesTableLibConstructor(
    IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
    gImageHandle = ImageHandle;
    gST = SystemTable;
    gBS = SystemTable->BootServices;
    return EFI_SUCCESS;
}

// The UefiRuntimeServicesTableLib constructor shape.
__declspec(noinline) EFI_STATUS EFIAPI FixtureRuntimeServicesTableLibConstructor(
    IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
    (VOID) ImageHandle;
    gRT = SystemTable->RuntimeServices;
    return EFI_SUCCESS;
}

__declspec(noinline) VOID EFIAPI FixtureProcessLibraryConstructorList(
    IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
    FixtureBootServicesTableLibConstructor(ImageHandle, SystemTable);
    FixtureRuntimeServicesTableLibConstructor(ImageHandle, SystemTable);
}

__declspec(noinline) EFI_STATUS FixtureLoadConfig(IN OUT FIXTURE_STATE *State) {
    UINT32 attributes = 0;
    UINTN size = sizeof(State->Config);
    EFI_STATUS status = gRT->GetVariable(FIXTURE_CONFIG_NAME, &gAletheiaFixtureVariableGuid,
                                         &attributes, &size, &State->Config);
    if (status == EFI_NOT_FOUND || (!EFI_ERROR(status) && size != sizeof(State->Config))) {
        State->Config.Enabled = 1;
        State->Config.Level = 2;
        status = gRT->SetVariable(FIXTURE_CONFIG_NAME, &gAletheiaFixtureVariableGuid,
                                  EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
                                  sizeof(State->Config), &State->Config);
    }
    return status;
}

__declspec(noinline) EFI_STATUS EFIAPI FixtureDriverEntry(IN EFI_HANDLE ImageHandle,
                                                          IN EFI_SYSTEM_TABLE *SystemTable) {
    FIXTURE_STATE *state = NULL;
    EFI_HANDLE handle = NULL;
    EFI_STATUS status;
    (VOID) SystemTable;

    status = gBS->AllocatePool(EfiBootServicesData, sizeof(*state), (VOID **)&state);
    if (EFI_ERROR(status)) {
        return status;
    }
    status = gBS->LocateProtocol(&gEfiRngProtocolGuid, NULL, &state->Rng);
    if (EFI_ERROR(status)) {
        state->Rng = NULL;
    }
    status = gBS->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, &state->LoadedImage);
    if (EFI_ERROR(status)) {
        gBS->FreePool(state);
        return status;
    }
    status = FixtureLoadConfig(state);
    if (EFI_ERROR(status)) {
        gBS->FreePool(state);
        return status;
    }
    return gBS->InstallMultipleProtocolInterfaces(&handle, &gAletheiaFixtureProtocolGuid,
                                                  &mAletheiaFixtureProtocol, NULL);
}

EFI_STATUS EFIAPI EfiMain(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
    FixtureProcessLibraryConstructorList(ImageHandle, SystemTable);
    return FixtureDriverEntry(ImageHandle, SystemTable);
}

#else

// Register-only variant: every service pointer comes from SystemTable in
// this one function, and no global holds a table.
EFI_STATUS EFIAPI EfiMain(IN EFI_HANDLE ImageHandle, IN EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *boot = SystemTable->BootServices;
    EFI_RUNTIME_SERVICES *runtime = SystemTable->RuntimeServices;
    FIXTURE_STATE *state = NULL;
    EFI_HANDLE handle = NULL;
    UINT32 attributes = 0;
    UINTN size;
    EFI_STATUS status;

    status = boot->AllocatePool(EfiBootServicesData, sizeof(*state), (VOID **)&state);
    if (EFI_ERROR(status)) {
        return status;
    }
    status = boot->LocateProtocol(&gEfiRngProtocolGuid, NULL, &state->Rng);
    if (EFI_ERROR(status)) {
        state->Rng = NULL;
    }
    status = boot->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, &state->LoadedImage);
    if (EFI_ERROR(status)) {
        boot->FreePool(state);
        return status;
    }
    size = sizeof(state->Config);
    status = runtime->GetVariable(FIXTURE_CONFIG_NAME, &gAletheiaFixtureVariableGuid, &attributes,
                                  &size, &state->Config);
    if (status == EFI_NOT_FOUND || (!EFI_ERROR(status) && size != sizeof(state->Config))) {
        state->Config.Enabled = 1;
        state->Config.Level = 2;
        status = runtime->SetVariable(FIXTURE_CONFIG_NAME, &gAletheiaFixtureVariableGuid,
                                      EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS,
                                      sizeof(state->Config), &state->Config);
    }
    if (EFI_ERROR(status)) {
        boot->FreePool(state);
        return status;
    }
    return boot->InstallMultipleProtocolInterfaces(&handle, &gAletheiaFixtureProtocolGuid,
                                                   &mAletheiaFixtureProtocol, NULL);
}

#endif
