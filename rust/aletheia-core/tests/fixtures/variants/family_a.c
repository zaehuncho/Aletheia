/* T10-P8 family A. Build with /O2 /Z7 and VARIANT set to 1, 2, or 3. */
#if !defined(VARIANT) || VARIANT < 1 || VARIANT > 3
#error Family A requires VARIANT in 1 through 3
#endif

#define NOINLINE __declspec(noinline)

__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);

NOINLINE unsigned int fixture_common(unsigned int value)
{
    return ((value ^ 0x9e3779b9u) * 16777619u) ^ GetCurrentProcessId();
}

NOINLINE unsigned int a_accumulate(unsigned int state, unsigned int value)
{
    state ^= value + 0x45d9f3bu;
    state *= 0x27d4eb2du;
    return state ^ (state >> 15);
}

NOINLINE unsigned int a_mix(unsigned int value)
{
    value = (value << 7) ^ (value >> 11);
    return (value + 0x13579bdfu) ^ 0x2468ace0u;
}

NOINLINE unsigned int a_limit(unsigned int value)
{
    return (value & 0x3ffu) * 13u + 29u;
}

NOINLINE unsigned int a_variant(unsigned int value)
{
    return (value ^ (0x5bu + 17u * VARIANT)) * (11u + 2u * VARIANT);
}

NOINLINE unsigned int a_summary(unsigned int state, unsigned int value)
{
    unsigned int result = a_accumulate(state, value);
    result ^= a_mix(value);
    result += a_limit(state);
    result ^= fixture_common(value);
    return result + a_variant(state);
}
