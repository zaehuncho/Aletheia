uint32_t func_1000(uint32_t arg1, uint32_t arg2) {
    /* Win64 register inputs: 1 in rcx, 2 in rdx */
    eax = ecx;
    flags = test32(ecx, ecx);
    if (i32(ecx) < 0) {
        eax = add32(eax, 0x7, &flags);
        /* join after else */
    } else {
        eax = xor32(eax, 0x9, &flags);
    }
L_14000100e:
    while (true) {
        flags = test32(edx, edx);
        if (edx == 0) break;
        eax = add32(eax, edx, &flags);
        edx = sub32_keep_cf(edx, 0x1, &flags);
        /* loop back */
    }
L_140001018:
    return eax;
}
