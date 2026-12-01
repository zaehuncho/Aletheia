/* Repeated destinations and gaps encourage MSVC to emit a selector byte table. */
__declspec(dllexport) __declspec(noinline)
unsigned int mapped_switch(unsigned int selector, volatile unsigned int *value)
{
    switch (selector) {
    case 0: case 5: case 10: case 17: case 26: *value += 7; break;
    case 2: case 8: case 15: case 21: *value ^= 61; break;
    case 3: case 9: case 16: case 20: *value -= 13; break;
    case 4: case 11: case 14: case 19: case 25: *value |= 384; break;
    case 6: case 13: case 22: case 24: *value &= 23; break;
    default: *value = 1234; break;
    }
    return *value;
}
