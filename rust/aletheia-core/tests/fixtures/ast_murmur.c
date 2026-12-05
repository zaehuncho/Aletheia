#define EXPORT __declspec(dllexport) __declspec(noinline)
typedef unsigned __int64 u64;

static __forceinline unsigned rotate_left(unsigned value, unsigned bits) {
    return (value << bits) | (value >> (32u - bits));
}

static __forceinline unsigned scramble(unsigned word, unsigned rotation, unsigned factor) {
    return rotate_left(word * 0xcc9e2d51u, rotation) * factor;
}

static __forceinline unsigned murmur32(const unsigned char *data, u64 length,
                                      unsigned rotation, unsigned factor) {
    unsigned hash = 0;
    u64 block_bytes = length & ~3ull;
    for (u64 i = 0; i < block_bytes; i += 4) {
        unsigned word = (unsigned)data[i] | ((unsigned)data[i + 1] << 8)
            | ((unsigned)data[i + 2] << 16) | ((unsigned)data[i + 3] << 24);
        hash ^= scramble(word, rotation, factor);
        hash = rotate_left(hash, 13u) * 5u + 0xe6546b64u;
    }
    unsigned tail = 0;
    switch (length & 3u) {
    case 3: tail |= (unsigned)data[block_bytes + 2] << 16;
    case 2: tail |= (unsigned)data[block_bytes + 1] << 8;
    case 1: tail |= data[block_bytes]; hash ^= scramble(tail, rotation, factor);
    }
    hash ^= (unsigned)length;
    hash ^= hash >> 16;
    hash *= 0x85ebca6bu;
    hash ^= hash >> 13;
    hash *= 0xc2b2ae35u;
    return hash ^ (hash >> 16);
}

EXPORT unsigned murmur3_32(const unsigned char *data, u64 length) {
    return murmur32(data, length, 15u, 0x1b873593u);
}

EXPORT unsigned changed_factor(const unsigned char *data, u64 length) {
    return murmur32(data, length, 15u, 0x1b873591u);
}

EXPORT unsigned changed_rotation(const unsigned char *data, u64 length) {
    return murmur32(data, length, 14u, 0x1b873593u);
}
