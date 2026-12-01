// Known-source calls for the Microsoft x64 ABI. Compile with MSVC at /Od and /O2.
// The provider and consumer defines also exercise the same call through an IAT slot.

int _fltused = 0;

#if defined(ALETHEIA_VARIADIC_IMPORT_CONSUMER)
__declspec(dllimport) double variadic_read(unsigned count, ...);
__declspec(dllimport) double variadic_named_read(float first, ...);
#else
// MSVC's x64 va_start intrinsic and the eight-byte double ABI slots keep this
// fixture buildable without SDK include paths or default runtime libraries.
void __cdecl __va_start(char **arguments, ...);

__declspec(dllexport) __declspec(noinline)
double variadic_read(unsigned count, ...)
{
    char *arguments;
    if (count != 3)
        return 0.0;

    __va_start(&arguments, &count, 8, &count);
    return *(const double *)(arguments)
           + 4.0 * *(const double *)(arguments + 8)
           + 16.0 * *(const double *)(arguments + 16);
}

__declspec(dllexport) __declspec(noinline)
double variadic_named_read(float first, ...)
{
    char *arguments;
    __va_start(&arguments, &first, 8, &first);
    return (double)first + 4.0 * *(const double *)arguments;
}
#endif

#if !defined(ALETHEIA_VARIADIC_IMPORT_PROVIDER)
__declspec(dllexport) __declspec(noinline)
double variadic_forward(double first, float second, double third)
{
    return variadic_read(3, first, second, third) + 1.0;
}

__declspec(dllexport) __declspec(noinline)
double variadic_constants(void)
{
    return variadic_read(3, 1.5, -2.0, 4.25) + 1.0;
}

__declspec(dllexport) __declspec(noinline)
double variadic_named_float(float first, double second)
{
    return variadic_named_read(first, second) + 1.0;
}

__declspec(dllexport) __declspec(noinline)
double fixed_read(unsigned count, double first, double second, double third)
{
    if (count != 3)
        return 0.0;
    return first + 4.0 * second + 16.0 * third;
}

__declspec(dllexport) __declspec(noinline)
double fixed_forward(double first, float second, double third)
{
    return fixed_read(3, first, second, third) + 1.0;
}
#endif
