// YARA generation fixture (suite plan T11-P4 and T11-M4). Built by
// tests/yara_gen_msvc.rs as a DLL with no entry point and no CRT; it is
// parsed and scanned, never loaded or run.
//
// Build A is this file as is. Build B adds /DSHIFT, which places
// `yara_gen_shift` first, so `yara_gen_target`, its helper, and the table
// move to other addresses. A rule generated from A's `yara_gen_target` must
// still match B: its call, RIP-relative, and branch displacements are
// wildcards, and its opcodes and constants are literal.

static const unsigned int yara_gen_table[16] = {
    0x243f6a88u, 0x85a308d3u, 0x13198a2eu, 0x03707344u,
    0xa4093822u, 0x299f31d0u, 0x082efa98u, 0xec4e6c89u,
    0x452821e6u, 0x38d01377u, 0xbe5466cfu, 0x34e90c6cu,
    0xc0ac29b7u, 0xc97c50ddu, 0x3f84d5b5u, 0xb5470917u,
};

static unsigned int yara_gen_state;

#ifdef SHIFT
// Only present in build B. Its code and data come before the target's.
static volatile unsigned int yara_gen_shift_data[64];

__declspec(dllexport) unsigned int yara_gen_shift(unsigned int seed) {
    unsigned int value = seed;
    for (unsigned int i = 0; i < 64; i++) {
        value = value * 1103515245u + 12345u;
        yara_gen_shift_data[i] = value;
    }
    return value ^ yara_gen_shift_data[seed & 63];
}
#endif

__declspec(noinline) static unsigned int yara_gen_mix(unsigned int value, unsigned int key) {
    value ^= key;
    value *= 0x5bd1e995u;
    value ^= value >> 15;
    return value + 0x27d4eb2fu;
}

__declspec(dllexport) unsigned int yara_gen_target(const unsigned char *data, unsigned int length) {
    unsigned int hash = 0x811c9dc5u ^ length;
    for (unsigned int i = 0; i < length; i++) {
        hash = (hash ^ data[i]) * 0x01000193u;
        hash += yara_gen_table[i & 15];
        if (hash & 0x80000000u) {
            hash = yara_gen_mix(hash, 0x9e3779b9u);
        }
    }
    yara_gen_state = hash;
    return yara_gen_mix(hash, yara_gen_state >> 3);
}
