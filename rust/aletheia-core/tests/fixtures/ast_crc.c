#define EXPORT __declspec(dllexport) __declspec(noinline)
typedef unsigned __int64 u64;

static __forceinline unsigned reflect_bytes(const unsigned char *data, u64 length,
                                           unsigned polynomial) {
    unsigned crc = ~0u;
    for (u64 i = 0; i < length; ++i) {
        crc ^= data[i];
        for (unsigned bit = 0; bit < 8; ++bit) {
            unsigned mask = 0u - (crc & 1u);
            crc = (crc >> 1) ^ (polynomial & mask);
        }
    }
    return ~crc;
}

EXPORT unsigned reflected_ieee(const unsigned char *data, u64 length) {
    return reflect_bytes(data, length, 0xedb88320u);
}

EXPORT unsigned reflected_castagnoli(const unsigned char *data, u64 length) {
    return reflect_bytes(data, length, 0x82f63b78u);
}

EXPORT unsigned altered_polynomial(const unsigned char *data, u64 length) {
    return reflect_bytes(data, length, 0xedb88322u);
}
