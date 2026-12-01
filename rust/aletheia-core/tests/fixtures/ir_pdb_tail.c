static __declspec(noinline) unsigned tail_helper(unsigned value) {
    return (value ^ 0x8e31u) * 33u;
}

__declspec(dllexport) unsigned tail_wrapper(unsigned value) {
    return tail_helper(value + 5u);
}

__declspec(dllexport) unsigned tail_remainder(unsigned dividend, unsigned divisor) {
    if (divisor == 0u) return dividend;
    return tail_helper(dividend % divisor);
}

typedef unsigned __int64 u64;

static __declspec(noinline) u64 fifth_helper(u64 a, u64 b, u64 c, u64 d, u64 e) {
    return ((a + b) ^ c) + d + e;
}

__declspec(dllexport) u64 tail_fifth(u64 a, u64 b, u64 c, u64 d, u64 e) {
    return fifth_helper(a + 5u, b, c, d, e);
}

__declspec(dllexport) u64 tail_replace_fifth(u64 a, u64 b, u64 c, u64 d, u64 e) {
    return fifth_helper(a, b, c, d, e + 9u);
}

static __declspec(noinline) unsigned store_helper(unsigned *out, unsigned value) {
    *out = value;
    return value;
}

__declspec(dllexport) unsigned tail_store(unsigned *out, unsigned value) {
    return store_helper(out, value);
}
