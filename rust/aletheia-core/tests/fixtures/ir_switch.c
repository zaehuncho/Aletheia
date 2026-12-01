/* Distinct volatile operations keep a code jump table in the optimized build. */
__declspec(dllexport) __declspec(noinline)
unsigned int integer_switch(unsigned int selector, volatile unsigned int *value)
{
    switch (selector) {
    case 0: *value += 7; break;
    case 1: *value ^= 61; break;
    case 2: *value -= 13; break;
    case 3: *value |= 32; break;
    case 4: *value &= 23; break;
    case 5: *value += 2; break;
    case 6: *value -= 7; break;
    case 7: *value ^= 11; break;
    default: *value = 1234; break;
    }
    return *value;
}
