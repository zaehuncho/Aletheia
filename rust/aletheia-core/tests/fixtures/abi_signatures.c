/* Known Win64 signatures for the PDB baseline. Linked without a CRT. */
#define API __declspec(dllexport) __declspec(noinline)

int _fltused = 0;
void __cdecl __va_start(char **arguments, ...);

typedef union __declspec(intrin_type) __declspec(align(16)) __m128 {
    float m128_f32[4];
} __m128;

typedef struct AbiWide {
    unsigned __int64 first;
    unsigned __int64 second;
} AbiWide;

API int abi_zero(void) { return 101; }
API int abi_one(int a) { return a + 1; }
API int abi_two(int a, int b) { return a + b + 2; }
API int abi_three(int a, int b, int c) { return a + b + c + 3; }
API int abi_four(int a, int b, int c, int d) { return a + b + c + d + 4; }
API int abi_five(int a, int b, int c, int d, int e) { return a + b + c + d + e + 5; }
API int abi_six(int a, int b, int c, int d, int e, int f) { return a + b + c + d + e + f + 6; }
API int abi_seven(int a, int b, int c, int d, int e, int f, int g) { return a + b + c + d + e + f + g + 7; }
API int abi_eight(int a, int b, int c, int d, int e, int f, int g, int h) { return a + b + c + d + e + f + g + h + 8; }

API double abi_scalars(float a, double b, int c)
{
    return a + b + c;
}

API float abi_packed(__m128 value)
{
    return value.m128_f32[0] + value.m128_f32[3];
}

API unsigned __int64 abi_wide(AbiWide value, unsigned __int64 offset)
{
    return value.first + value.second + offset;
}

API AbiWide abi_return(unsigned __int64 a, unsigned __int64 b)
{
    AbiWide result;
    result.first = a + 7;
    result.second = b + a;
    return result;
}

API double abi_variadic(unsigned count, ...)
{
    char *arguments;
    __va_start(&arguments, &count, 8, &count);
    return count ? *(const double *)arguments : 0.0;
}

API int abi_unused(int a, int unused, int c)
{
    (void)unused;
    return a + c;
}

API float __vectorcall abi_vector(float a, float b, float c, float d, float e, float f)
{
    return a + b + c + d + e + f;
}

API int abi_call_integers(int a)
{
    return abi_zero() + abi_one(a) + abi_two(a, 2) + abi_three(a, 2, 3)
           + abi_four(a, 2, 3, 4) + abi_five(a, 2, 3, 4, 5)
           + abi_six(a, 2, 3, 4, 5, 6) + abi_seven(a, 2, 3, 4, 5, 6, 7)
           + abi_eight(a, 2, 3, 4, 5, 6, 7, 8) + abi_unused(a, 12, 13);
}

API double abi_call_values(float a, double b, unsigned __int64 index)
{
    __m128 vector;
    AbiWide value = abi_return(index, index + 1);
    vector.m128_f32[0] = a;
    vector.m128_f32[1] = 1.0f;
    vector.m128_f32[2] = 2.0f;
    vector.m128_f32[3] = 3.0f;
    return abi_scalars(a, b, 4) + abi_packed(vector)
           + (double)abi_wide(value, index) + abi_variadic(1u, b)
           + abi_vector(a, 1.0f, 2.0f, 3.0f, 4.0f, 5.0f);
}
