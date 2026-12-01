typedef unsigned int uint32_t;

__declspec(noinline) uint32_t blend5(
    uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e
) {
    return (a - b) ^ (c + d) ^ (e + 5);
}

__declspec(dllexport) uint32_t scalar_call(
    uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e
) {
    return blend5(d, a, c, b, e ^ a) + 9;
}

__declspec(noinline) uint32_t framed_blend5(
    uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e
) {
    volatile struct {
        uint32_t left, padding[14], right;
    } local;
    local.left = (a - b) ^ (c + d);
    local.right = e + 5;
    return local.left ^ local.right;
}

__declspec(dllexport) uint32_t scalar_framed_call(
    uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t e
) {
    return framed_blend5(d, a, c, b, e ^ a) + 9;
}
