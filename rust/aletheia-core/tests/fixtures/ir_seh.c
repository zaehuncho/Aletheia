__declspec(dllimport) void __stdcall RaiseException(
    unsigned long code, unsigned long flags, unsigned long count,
    const unsigned __int64 *arguments);

__declspec(dllexport) __declspec(noinline)
unsigned seh_filter(unsigned raise, volatile unsigned *counter)
{
    __try {
        *counter += 2;
        if (raise)
            RaiseException(0xE0424242, 0, 0, 0);
        *counter += 4;
    }
    __except((*counter & 2) ? 1 : 0) {
        *counter += 8;
    }
    return *counter;
}

__declspec(dllexport) __declspec(noinline)
unsigned seh_cleanup(unsigned raise, volatile unsigned *counter)
{
    __try {
        __try {
            *counter += 2;
            if (raise)
                RaiseException(0xE0424242, 0, 0, 0);
            *counter += 4;
        }
        __finally {
            *counter += 16;
        }
    }
    __except(1) {
        *counter += 8;
    }
    return *counter;
}
