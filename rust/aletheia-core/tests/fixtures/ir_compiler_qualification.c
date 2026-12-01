typedef unsigned int u32;

__declspec(dllexport) u32 fixture_add(u32 left, u32 right) {
    return left + right;
}

__declspec(dllexport) u32 fixture_subtract(u32 left, u32 right) {
    return left - right;
}

__declspec(dllexport) u32 fixture_xor(u32 left, u32 right) {
    return left ^ right;
}

__declspec(dllexport) u32 fixture_branch(u32 left, u32 right) {
    volatile u32 result;
    if (left < right) {
        result = left + 7;
    } else if (left == right) {
        result = left ^ 0x5a;
    } else {
        result = left - 3;
    }
    return result + right;
}
