/* Scalar XMM copies between memory given by pointer arguments, for the C
 * preview's scalar-move slice (tests/ast_scalar/msvc.rs). MSVC copies a plain
 * `*d = *s` of a float through an integer register, so these use the SSE
 * scalar load and store intrinsics, or a float value used twice. Built with
 * and without /arch:AVX2 for the legacy and VEX forms. Every function returns
 * an integer, so none has a typed scalar return. Header-free: the build has
 * no INCLUDE path, so the intrinsic types are declared here. */

int _fltused = 0;

typedef union __declspec(intrin_type) __declspec(align(16)) __m128 {
    float m128_f32[4];
} __m128;
typedef struct __declspec(intrin_type) __declspec(align(16)) __m128d {
    double m128d_f64[2];
} __m128d;

extern __m128 _mm_load_ss(float const *);
extern void _mm_store_ss(float *, __m128);
extern __m128 _mm_move_ss(__m128, __m128);
extern __m128d _mm_load_sd(double const *);
extern void _mm_store_sd(double *, __m128d);

#define API __declspec(dllexport)

API int copy_f32(float *d, const float *s)
{
    _mm_store_ss(d, _mm_load_ss(s));
    return 0;
}

API int copy_f64(double *d, const double *s)
{
    _mm_store_sd(d, _mm_load_sd(s));
    return 0;
}

API int copy_offset_f32(float *d, const float *s)
{
    _mm_store_ss(d + 2, _mm_load_ss(s + 1));
    return 1;
}

API int copy_offset_f64(double *d, const double *s)
{
    _mm_store_sd(d + 1, _mm_load_sd(s + 2));
    return 2;
}

/* Both loads happen before both stores, so aliasing shows their order. */
API int swap_f32(float *a, float *b)
{
    __m128 x = _mm_load_ss(a);
    __m128 y = _mm_load_ss(b);
    _mm_store_ss(a, y);
    _mm_store_ss(b, x);
    return 3;
}

API int swap_f64(double *a, double *b)
{
    __m128d x = _mm_load_sd(a);
    __m128d y = _mm_load_sd(b);
    _mm_store_sd(a, y);
    _mm_store_sd(b, x);
    return 4;
}

API int rotate_f32(float *a, float *b, float *c)
{
    __m128 x = _mm_load_ss(a);
    __m128 y = _mm_load_ss(b);
    __m128 z = _mm_load_ss(c);
    _mm_store_ss(a, y);
    _mm_store_ss(b, z);
    _mm_store_ss(c, x);
    return 5;
}

API int fan_f32(float *d, const float *s)
{
    float t = *s;
    d[0] = t;
    d[1] = t;
    return 6;
}

/* MSVC folds the merge to a load of b's low lane. */
API int move_f32(float *d, const float *a, const float *b)
{
    _mm_store_ss(d, _mm_move_ss(_mm_load_ss(a), _mm_load_ss(b)));
    return 7;
}
