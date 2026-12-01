// Fuzzing fixture (suite plan T20-P6, accepted against by T20-M22): a record
// parser with one planted off-by-one. tests/surface_research_msvc.rs builds
// it as an x64 DLL with no entry point and no CRT, at /Od and /O2, and only
// reads it: nothing built from this file is loaded or run by that test. M22's
// live check alone may run a harness over it, and only inside a guest behind
// ALETHEIA_DYNAMIC_GUEST=1, never on the host; it is never loaded anywhere
// else. expected/fuzz.json is the manifest.
//
// `fuzz_parse_record(data, size, out, out_capacity)` reads one record:
//
//   offset 0  u16  magic 0x5A46 ("FZ" in little-endian byte order)
//   offset 2  u8   version, 1
//   offset 3  u8   flags, bits 0 to 3 only
//   offset 4  u8   name length N
//   offset 5       N name bytes; bytes after the name are ignored
//
// It copies the name into `out`, replacing each byte outside 0x20..0x7E with
// '?', writes a NUL after it, and returns N, or a negative error code.
//
// The planted bug: the capacity check rejects N > out_capacity, but the NUL
// needs N < out_capacity. When N == out_capacity the terminator is written
// to out[out_capacity], one byte past the caller's buffer. A marker comment
// on that check names it; it is the only defect, and every other
// read and write is checked before it happens. A harness finds it only when
// the byte after `out` faults, for example when `out` ends at a guard page.

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned __int64 size_t;

#define FUZZ_MAGIC 0x5A46u
#define FUZZ_VERSION 1u
#define FUZZ_FLAGS_MASK 0x0Fu
#define FUZZ_HEADER_SIZE 5u

#define FUZZ_ERROR_NULL (-1)
#define FUZZ_ERROR_SHORT (-2)
#define FUZZ_ERROR_MAGIC (-3)
#define FUZZ_ERROR_VERSION (-4)
#define FUZZ_ERROR_FLAGS (-5)
#define FUZZ_ERROR_CAPACITY (-6)
#define FUZZ_ERROR_NAME (-7)

// Flags of the last record that parsed, so the flags byte has an effect.
uint8_t fuzz_last_flags;

uint16_t fuzz_read_u16(const uint8_t *data) {
    return (uint16_t)(data[0] | (data[1] << 8));
}

// A byte copied into the name, or '?' when it is not printable ASCII. The
// substitution also keeps /O2 from turning the copy loop into a memcpy call,
// which a DLL linked without a CRT could not resolve.
uint8_t fuzz_printable(uint8_t byte) {
    return (byte >= 0x20u && byte <= 0x7Eu) ? byte : (uint8_t)'?';
}

__declspec(dllexport) int fuzz_parse_record(const uint8_t *data, size_t size, uint8_t *out,
                                            size_t out_capacity) {
    size_t length;
    size_t index;

    if (data == 0 || out == 0) {
        return FUZZ_ERROR_NULL;
    }
    if (size < FUZZ_HEADER_SIZE) {
        return FUZZ_ERROR_SHORT;
    }
    if (fuzz_read_u16(data) != FUZZ_MAGIC) {
        return FUZZ_ERROR_MAGIC;
    }
    if (data[2] != FUZZ_VERSION) {
        return FUZZ_ERROR_VERSION;
    }
    if ((data[3] & ~FUZZ_FLAGS_MASK) != 0) {
        return FUZZ_ERROR_FLAGS;
    }
    length = data[4];
    if (length > out_capacity) { // PLANTED OFF-BY-ONE: needs length >= out_capacity
        return FUZZ_ERROR_CAPACITY;
    }
    if (length > size - FUZZ_HEADER_SIZE) {
        return FUZZ_ERROR_NAME;
    }
    for (index = 0; index < length; index++) {
        out[index] = fuzz_printable(data[FUZZ_HEADER_SIZE + index]);
    }
    out[length] = 0;
    fuzz_last_flags = data[3];
    return (int)length;
}
