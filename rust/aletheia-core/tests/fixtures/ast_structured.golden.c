uint32_t func_1000(uint32_t arg1, uint32_t arg2) {
    uint64_t v0 = (uint64_t)arg2;
    uint32_t v10;
    uint64_t v11;
    v10 = (uint32_t)((uint32_t)arg1);
    if (!((int32_t)((uint32_t)arg1) >= 0)) {
        v11 = (uint32_t)((uint32_t)v10 + (uint32_t)0x7ULL);
    } else {
        v11 = (uint32_t)((uint32_t)v10 ^ (uint32_t)0x9ULL);
    }
    while (1) {
        if ((uint32_t)v0 == 0) {
            break;
        }
        v11 = (uint32_t)((uint32_t)v11 + (uint32_t)v0);
        v0 = (uint32_t)((uint32_t)v0 - (uint32_t)0x1ULL);
    }
    return (uint32_t)v11;
}
