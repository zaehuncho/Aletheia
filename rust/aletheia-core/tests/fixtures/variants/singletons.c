/* T10-P8 singletons. Build with /O2 /Z7 and VARIANT set to 1 or 2. */
#if !defined(VARIANT) || VARIANT < 1 || VARIANT > 2
#error Singleton fixtures require VARIANT in 1 through 2
#endif

#define NOINLINE __declspec(noinline)

__declspec(dllimport) unsigned long __stdcall GetCurrentProcessId(void);

NOINLINE unsigned int fixture_common(unsigned int value)
{
    return ((value ^ 0x9e3779b9u) * 16777619u) ^ GetCurrentProcessId();
}

#if VARIANT == 1
NOINLINE unsigned int c_fold(unsigned int value)
{
    return ((value + 0x11223344u) >> 3) ^ (value * 37u);
}

NOINLINE unsigned int c_index(unsigned int value)
{
    return ((value ^ 0xa5a5a5a5u) & 0x3fffu) + (value >> 19);
}

NOINLINE unsigned int c_summary(unsigned int state, unsigned int value)
{
    unsigned int result = c_fold(state) + c_index(value);
    return result - fixture_common(state ^ value);
}
#else
NOINLINE unsigned int d_reduce(unsigned int value)
{
    return ((value & 0x15555u) << 2) + ((value >> 10) ^ 0x83u);
}

NOINLINE unsigned int d_step(unsigned int left, unsigned int right)
{
    return (left * 43u) ^ (right * 47u) ^ 0x533155c1u;
}

NOINLINE unsigned int d_summary(unsigned int state, unsigned int value)
{
    unsigned int result = d_reduce(state - value) ^ d_step(value, state);
    return result * 3u + fixture_common(state + value);
}
#endif
