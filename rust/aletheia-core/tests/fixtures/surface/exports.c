// Image-declared entry fixture (suite plan T20-P3, accepted against by
// T20-M1). Built by tests/surface_msvc.rs as an x64 DLL with no CRT; it is
// parsed, never loaded or run. expected/exports.json is its manifest.
//
// The DLL declares every image-level entry kind M1 lists:
// - code exports, one of them under two names (two ordinals, one RVA);
// - one export by ordinal only (NONAME), which M1 keys by ordinal;
// - a data export, which is an endpoint without code;
// - a forwarder to kernel32.GetTickCount, also without code;
// - the PE entry (`fixture_dll_entry`, named by the /ENTRY directive below);
// - one TLS callback, through a hand-declared `_tls_used` directory, because
//   /NODEFAULTLIB leaves out the CRT's tlssup.obj.
//
// Every ordinal is pinned so the manifest does not depend on the linker's
// alphabetical assignment. No `__declspec(dllexport)` is used: a second,
// unpinned /EXPORT for the same name would conflict with the pinned one.

typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned __int64 u64;

#pragma comment(linker, "/ENTRY:fixture_dll_entry")
#pragma comment(linker, "/EXPORT:fixture_add,@1")
#pragma comment(linker, "/EXPORT:fixture_add_alias=fixture_add,@2")
#pragma comment(linker, "/EXPORT:fixture_checksum,@3")
#pragma comment(linker, "/EXPORT:fixture_table,@5,DATA")
#pragma comment(linker, "/EXPORT:fixture_forward_tick=kernel32.GetTickCount,@6")
#pragma comment(linker, "/EXPORT:fixture_by_ordinal,@7,NONAME")

// Exported data: a small read-only table that no exported code references.
const u32 fixture_table[4] = {0x41524554u, 1u, 2u, 3u};

// Written by the TLS callback and the entry, so neither body is empty.
volatile u32 fixture_events;

u32 fixture_add(u32 left, u32 right) {
    return left + right;
}

u32 fixture_checksum(const u8 *data, u32 size) {
    u32 sum = 0x811c9dc5u;
    u32 index;
    for (index = 0; index < size; ++index) {
        sum = (sum ^ data[index]) * 0x01000193u;
    }
    return sum;
}

u32 fixture_by_ordinal(u32 value) {
    return (value << 3) ^ 0x5au;
}

// PIMAGE_TLS_CALLBACK: (PVOID DllHandle, DWORD Reason, PVOID Reserved).
void __stdcall fixture_tls_callback(void *module, u32 reason, void *reserved) {
    (void)module;
    (void)reserved;
    fixture_events += reason + 0x100u;
}

// DllMain shape: (HINSTANCE, DWORD reason, LPVOID reserved) -> BOOL.
int __stdcall fixture_dll_entry(void *module, u32 reason, void *reserved) {
    (void)module;
    (void)reserved;
    fixture_events += reason;
    return 1;
}

// IMAGE_TLS_DIRECTORY64, declared by hand from the PE format documentation.
typedef struct {
    u64 StartAddressOfRawData;
    u64 EndAddressOfRawData;
    u64 AddressOfIndex;
    u64 AddressOfCallBacks;
    u32 SizeOfZeroFill;
    u32 Characteristics;
} FixtureTlsDirectory;

typedef void(__stdcall *FixtureTlsCallback)(void *, u32, void *);

u32 _tls_index;

// The loader walks this null-terminated array. Without the CRT there are no
// `.CRT$XLA` and `.CRT$XLZ` bounds to sort between, so the array lives in a
// read-only data group of its own.
#pragma section(".rdata$tlscb", read)
__declspec(allocate(".rdata$tlscb")) const FixtureTlsCallback fixture_tls_callbacks[2] = {
    fixture_tls_callback,
    0,
};

// The linker sets the TLS data directory from the symbol `_tls_used`. No TLS
// template is needed, so the raw-data range is empty.
const FixtureTlsDirectory _tls_used = {
    0,
    0,
    (u64)&_tls_index,
    (u64)fixture_tls_callbacks,
    0,
    0,
};
