#define EXPORT __declspec(dllexport) __declspec(noinline)
typedef unsigned __int64 u64;

EXPORT unsigned fnv1a32(const unsigned char *data, u64 length) {
    unsigned hash = 2166136261u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash ^ data[i]) * 16777619u;
    }
    return hash;
}

EXPORT u64 fnv1a64(const unsigned char *data, u64 length) {
    u64 hash = 14695981039346656037ull;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash ^ data[i]) * 1099511628211ull;
    }
    return hash;
}

EXPORT unsigned fnv1_32(const unsigned char *data, u64 length) {
    unsigned hash = 2166136261u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash * 16777619u) ^ data[i];
    }
    return hash;
}

EXPORT unsigned djb2(const unsigned char *data, u64 length) {
    unsigned hash = 5381u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash << 5) + hash + data[i];
    }
    return hash;
}

EXPORT unsigned wrong_prime(const unsigned char *data, u64 length) {
    unsigned hash = 2166136261u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash ^ data[i]) * 16777621u;
    }
    return hash;
}

EXPORT unsigned wrong_seed(const unsigned char *data, u64 length) {
    unsigned hash = 2166136263u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash ^ data[i]) * 16777619u;
    }
    return hash;
}

EXPORT unsigned signed_input(const signed char *data, u64 length) {
    unsigned hash = 2166136261u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash ^ (unsigned)data[i]) * 16777619u;
    }
    return hash;
}

EXPORT unsigned wrong_djb2_factor(const unsigned char *data, u64 length) {
    unsigned hash = 5381u;
    for (u64 i = 0; i < length; ++i) {
        hash = (hash << 4) + hash + data[i];
    }
    return hash;
}
