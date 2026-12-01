/* Distinct volatile updates preserve both code tables in the optimized build. */
__declspec(dllexport) __declspec(noinline)
unsigned int nested_switch(unsigned int outer, unsigned int inner,
                           volatile unsigned int *value)
{
    switch (outer) {
    case 0: *value += 7; break;
    case 1: *value ^= 61; break;
    case 2: *value -= 13; break;
    case 3:
        switch (inner) {
        case 0: *value += 18; break;
        case 1: *value -= 3; break;
        case 2: *value ^= 91; break;
        case 3: *value |= 384; break;
        case 4: *value &= 55; break;
        case 5: *value += 16; break;
        case 6: *value -= 29; break;
        case 7: *value ^= 39; break;
        default: *value = 4321; break;
        }
        break;
    case 4: *value &= 23; break;
    case 5: *value += 2; break;
    case 6: *value -= 7; break;
    case 7: *value ^= 11; break;
    default: *value = 1234; break;
    }
    return *value;
}
