#define EXPORT __declspec(dllexport) __declspec(noinline)
typedef unsigned __int64 u64;

EXPORT unsigned char *copy_bytes(unsigned char *dest, const unsigned char *src, u64 count) {
#pragma loop(no_vector)
    for (u64 index = 0; index < count; ++index)
        dest[index] = src[index];
    return dest;
}

EXPORT unsigned char *fill_bytes(unsigned char *dest, unsigned value, u64 count) {
#pragma loop(no_vector)
    for (u64 index = 0; index < count; ++index)
        ((volatile unsigned char *)dest)[index] = (unsigned char)value;
    return dest;
}

EXPORT u64 string_length(const unsigned char *data) {
    const unsigned char *cursor = data;
    while (*cursor != 0)
        ++cursor;
    return (u64)(cursor - data);
}

EXPORT int compare_bytes(const unsigned char *left, const unsigned char *right, u64 count) {
    for (u64 index = 0; index < count; ++index) {
        unsigned a = left[index];
        unsigned b = right[index];
        if (a != b)
            return (int)a - (int)b;
    }
    return 0;
}

EXPORT int compare_signed(const signed char *left, const signed char *right, u64 count) {
    for (u64 index = 0; index < count; ++index) {
        int a = left[index];
        int b = right[index];
        if (a != b)
            return a - b;
    }
    return 0;
}

EXPORT u64 string_length_twice(const unsigned char *data) {
    const unsigned char *cursor = data;
    while (*cursor != 0)
        cursor += 2;
    return (u64)(cursor - data);
}
