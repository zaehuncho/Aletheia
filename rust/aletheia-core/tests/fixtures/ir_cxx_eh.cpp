struct ScopeCounter {
    volatile unsigned *counter;

    ~ScopeCounter()
    {
        *counter += 16;
    }
};

__declspec(noinline) static void throw_value(unsigned mode)
{
    if (mode == 1)
        throw 7;
    if (mode == 2)
        throw 'a';
}

extern "C" __declspec(dllexport) __declspec(noinline)
unsigned cxx_exception(unsigned mode, volatile unsigned *counter)
{
    try {
        ScopeCounter scope{counter};
        *counter += 2;
        throw_value(mode);
        *counter += 4;
    } catch (int value) {
        *counter += 8 + static_cast<unsigned>(value);
    } catch (...) {
        *counter += 32;
    }
    return *counter;
}
