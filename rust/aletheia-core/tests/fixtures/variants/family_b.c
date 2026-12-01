/* T10-P8 family B. Build with /O2 /Z7 and VARIANT set to 1 or 2. */
#if !defined(VARIANT) || VARIANT < 1 || VARIANT > 2
#error Family B requires VARIANT in 1 through 2
#endif

#define NOINLINE __declspec(noinline)

__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);

NOINLINE unsigned int fixture_common(unsigned int value)
{
    return ((value ^ 0x9e3779b9u) * 16777619u) ^ GetCurrentProcessId();
}

NOINLINE unsigned int b_scale(unsigned int value)
{
    return ((value & 0x7ffu) * 21u) ^ 0x30219u;
}

NOINLINE unsigned int b_checksum(unsigned int state, unsigned int value)
{
    state += value * 0x165667b1u;
    return (state >> 9) ^ (state << 5) ^ 0x1020304u;
}

NOINLINE unsigned int b_bucket(unsigned int value)
{
    return (value >> 6) + ((value & 0x2du) ^ 0x73u);
}

NOINLINE unsigned int b_variant(unsigned int value)
{
    return (value + 0x991u + 19u * VARIANT) ^ (value >> (3 + VARIANT));
}

NOINLINE unsigned int b_summary(unsigned int state, unsigned int value)
{
    unsigned int result = b_scale(value);
    result -= b_checksum(state, value);
    result ^= b_bucket(state);
    result += fixture_common(state);
    return result ^ b_variant(value);
}
