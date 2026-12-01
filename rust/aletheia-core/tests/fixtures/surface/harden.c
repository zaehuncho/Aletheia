// Hardening fixture (suite plan T20-P6, accepted against by T20-M23).
// tests/surface_research_msvc.rs builds it as DLLs with the dynamic CRT
// (`cl /c /MD /Z7`, then `link /DLL /DEBUG:FULL` with the MSVC and Windows
// SDK libraries), once per variant in expected/harden.json, at /Od and /O2.
// The CRT gives each image the load-configuration directory and security
// cookie a real MSVC DLL has. The variants differ only in compiler and
// linker switches: /DYNAMICBASE:NO, /NXCOMPAT:NO, without /guard:cf,
// /CETCOMPAT:NO, and /GS-, each against an image that has all of them on.
// On x86 a second pair differs in /SAFESEH. The DLLs are parsed and are
// never loaded or run.
//
// What the source gives the switches to act on:
// - harden_apply calls through a table of function pointers, which
//   /guard:cf instruments, and whose targets enter the CFG function table.
// - harden_copy_name copies into a 64-byte local character array, which /GS
//   protects with the security cookie.
// Every name is fictitious.

typedef unsigned int uint32_t;

typedef int (*harden_operation)(int value);

__declspec(noinline) int harden_double(int value) {
    return value * 2;
}

__declspec(noinline) int harden_negate(int value) {
    return -value;
}

harden_operation harden_operations[2] = {harden_double, harden_negate};

__declspec(dllexport) int harden_apply(uint32_t which, int value) {
    return harden_operations[which & 1u](value);
}

__declspec(noinline) uint32_t harden_checksum(const char *text, uint32_t length) {
    uint32_t sum = 0;
    uint32_t index;
    for (index = 0; index < length; index++) {
        sum = sum * 31u + (unsigned char)text[index];
    }
    return sum;
}

__declspec(dllexport) uint32_t harden_copy_name(const char *name) {
    char local[64];
    uint32_t length = 0;
    while (length < sizeof(local) - 1 && name[length] != 0) {
        local[length] = name[length];
        length++;
    }
    local[length] = 0;
    return harden_checksum(local, length);
}
