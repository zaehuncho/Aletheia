/* Satisfy MSVC's floating-point marker when linking without the CRT. */
int _fltused = 0;

/* Six scalar vector-register parameters and a local that survives /O2. */
__declspec(dllexport) __declspec(noinline)
float __vectorcall vector_stack(float a, float b, float c, float d, float e, float f)
{
    volatile float local = a + c + e;
    return local * (b + d + f);
}

__declspec(dllexport) __declspec(noinline)
float call_vector_stack(float argument)
{
    return vector_stack(argument, argument, argument, argument, argument, argument) + 1.0f;
}
