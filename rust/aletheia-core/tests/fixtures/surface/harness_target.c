// Harness target fixture (suite plan T20-P3, accepted against by T20-M10).
// Built by tests/surface_msvc.rs as an x64 DLL with no entry point and no
// CRT, at /Od and /O2; it is parsed, never loaded or run. M10 generates
// harnesses for `parse_record` and, under its own gate, replays a witness
// through one. expected/harness_target.json is its manifest.
//
// `parse_record(const uint8_t *data, size_t size)` reads one record:
//
//   offset 0  u16  magic 0x5241 ("AR" in little-endian byte order)
//   offset 2  u8   version, 1 or 2
//   offset 3  u8   field count, at most 8
//   offset 4       fields, each: u8 tag, u8 length, then `length` bytes
//   version 2 only: a trailing u32 checksum, the sum of every field byte
//
// It returns the number of fields read, or a negative error code. Every read
// is checked against `size` before it happens: this target is benign and has
// no planted bug (T20-P6's fuzz_target.c carries the planted one).

typedef unsigned char uint8_t;
typedef unsigned short uint16_t;
typedef unsigned int uint32_t;
typedef unsigned __int64 size_t;

#define RECORD_MAGIC 0x5241u
#define RECORD_MAX_FIELDS 8u
#define RECORD_HEADER_SIZE 4u

#define RECORD_ERROR_NULL (-1)
#define RECORD_ERROR_SHORT (-2)
#define RECORD_ERROR_MAGIC (-3)
#define RECORD_ERROR_VERSION (-4)
#define RECORD_ERROR_COUNT (-5)
#define RECORD_ERROR_FIELD (-6)
#define RECORD_ERROR_CHECKSUM (-7)
#define RECORD_ERROR_TRAILING (-8)

// One bit per tag (modulo 32) seen by the last successful parse, so the field
// loop has an effect. A bit mask rather than a copied tag array, because /O2
// turns a copy loop into a memcpy call and the DLL links without a CRT.
uint32_t record_last_tag_mask;

uint16_t record_read_u16(const uint8_t *data) {
    return (uint16_t)(data[0] | (data[1] << 8));
}

uint32_t record_read_u32(const uint8_t *data) {
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) |
           ((uint32_t)data[3] << 24);
}

__declspec(dllexport) int parse_record(const uint8_t *data, size_t size) {
    uint8_t version;
    uint32_t count;
    uint32_t index;
    uint32_t sum = 0;
    uint32_t tag_mask = 0;
    size_t offset = RECORD_HEADER_SIZE;

    if (data == 0) {
        return RECORD_ERROR_NULL;
    }
    if (size < RECORD_HEADER_SIZE) {
        return RECORD_ERROR_SHORT;
    }
    if (record_read_u16(data) != RECORD_MAGIC) {
        return RECORD_ERROR_MAGIC;
    }
    version = data[2];
    if (version != 1 && version != 2) {
        return RECORD_ERROR_VERSION;
    }
    count = data[3];
    if (count > RECORD_MAX_FIELDS) {
        return RECORD_ERROR_COUNT;
    }
    for (index = 0; index < count; ++index) {
        uint32_t length;
        uint32_t byte;
        if (size - offset < 2) {
            return RECORD_ERROR_FIELD;
        }
        tag_mask |= 1u << (data[offset] & 31u);
        length = data[offset + 1];
        offset += 2;
        if (size - offset < length) {
            return RECORD_ERROR_FIELD;
        }
        for (byte = 0; byte < length; ++byte) {
            sum += data[offset + byte];
        }
        offset += length;
    }
    if (version == 2) {
        if (size - offset < 4) {
            return RECORD_ERROR_CHECKSUM;
        }
        if (record_read_u32(data + offset) != sum) {
            return RECORD_ERROR_CHECKSUM;
        }
        offset += 4;
    }
    if (offset != size) {
        return RECORD_ERROR_TRAILING;
    }
    record_last_tag_mask = tag_mask;
    return (int)count;
}
