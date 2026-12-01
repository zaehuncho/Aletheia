/* Known source for the Win64 type-fact gate. */
#define API __declspec(dllexport) __declspec(noinline)

int _fltused = 0;

API double type_mix(int signed_value, unsigned unsigned_value, double wide, float narrow)
{
    return (double)(signed_value >> 3) + (double)(unsigned_value >> 2) + wide + (double)narrow;
}

API __int64 type_signed_widen(signed char value)
{
    return (__int64)value + 0x135;
}

API unsigned __int64 type_unsigned_widen(unsigned short value)
{
    return (unsigned __int64)value + 0x182;
}
