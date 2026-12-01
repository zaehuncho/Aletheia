/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: calls between corpus functions.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments.
 *
 * Input domain (for the WP7 input plans). These parameters size a caller
 * buffer, so their extreme values are out of domain; a plan keeps each
 * within the memory it supplies:
 *   mix_with_calls  count (words of values)
 *   fold_i32        count (words of values); step is a valid callback
 *   sum_of_squares  count (words of values)
 * Every other integer parameter, including clamp_add's low and high, is in
 * domain over its whole range.
 */

#include <stddef.h>
#include <stdint.h>

/* Shape: leaf at the end of the wrapper chain, a widened add clamped to bounds. */
#pragma comment(linker, "/EXPORT:clamp_add")
int32_t clamp_add(int32_t a, int32_t b, int32_t low, int32_t high)
{
    int64_t sum = (int64_t)a + b;

    if (sum < low)
        return low;
    if (sum > high)
        return high;
    return (int32_t)sum;
}

/* Shape: first wrapper level, scales and then calls clamp_add with constants. */
#pragma comment(linker, "/EXPORT:scale_then_clamp")
int32_t scale_then_clamp(int32_t value, int32_t numerator, int32_t denominator)
{
    int64_t scaled;

    if (denominator == 0)
        return 0;
    scaled = (int64_t)value * numerator / denominator;
    if (scaled > INT32_MAX)
        scaled = INT32_MAX;
    else if (scaled < INT32_MIN)
        scaled = INT32_MIN;
    return clamp_add((int32_t)scaled, 0, -32768, 32767);
}

/* Shape: second wrapper level, biases its input before the next call. */
#pragma comment(linker, "/EXPORT:normalize_sample")
int32_t normalize_sample(int32_t raw)
{
    if (raw < 0 || raw > 4095)
        return 0;
    return scale_then_clamp(raw - 2048, 32767, 2047);
}

/* Shape: six arguments, so the fifth and sixth arrive on the stack. */
#pragma comment(linker, "/EXPORT:weighted_sum6")
int64_t weighted_sum6(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f)
{
    return (int64_t)a * 1 + (int64_t)b * 2 + (int64_t)c * 3 + (int64_t)d * 5 +
           (int64_t)e * 7 + (int64_t)f * 11;
}

/* Shape: eight arguments, forwarding a permuted subset through stack slots. */
#pragma comment(linker, "/EXPORT:blend8")
int64_t blend8(int32_t a, int32_t b, int32_t c, int32_t d, int32_t e, int32_t f,
               int32_t g, int32_t h)
{
    int64_t first = weighted_sum6(a, c, e, g, b, d);
    int64_t second = weighted_sum6(h, f, d, b, g, e);

    return first - second + (int64_t)c * h;
}

/* Shape: many values live across calls, so callee-saved registers fill up. */
#pragma comment(linker, "/EXPORT:mix_with_calls")
uint32_t mix_with_calls(const int32_t *values, size_t count)
{
    int32_t s0 = 0, s1 = 1, s2 = 2, s3 = 3, s4 = 4, s5 = 5, s6 = 6, s7 = 7;
    size_t i;

    for (i = 0; i < count; i++) {
        int32_t v = values[i];
        s0 = clamp_add(s0, v, -100000, 100000);
        s1 = clamp_add(s1, s0 ^ v, -100000, 100000);
        s2 = clamp_add(s2, s1 - s0, -50000, 50000);
        s3 = clamp_add(s3, s2 + 3, -50000, 50000);
        s4 = clamp_add(s4, s3 & 0xff, 0, 70000);
        s5 = clamp_add(s5, s4 >> 1, 0, 90000);
        s6 = clamp_add(s6, s5 - s7, -90000, 90000);
        s7 = clamp_add(s7, s6 | 1, -90000, 90000);
    }
    return (uint32_t)(s0 + s1 + s2 + s3) ^ (uint32_t)(s4 + s5 + s6 + s7);
}

static int32_t op_add(int32_t a, int32_t b)
{
    return (int32_t)((uint32_t)a + (uint32_t)b);
}

static int32_t op_sub(int32_t a, int32_t b)
{
    return (int32_t)((uint32_t)a - (uint32_t)b);
}

static int32_t op_mul(int32_t a, int32_t b)
{
    return (int32_t)((uint32_t)a * (uint32_t)b);
}

static int32_t op_min(int32_t a, int32_t b)
{
    return a < b ? a : b;
}

/* Shape: indirect call through a table of function pointers indexed by op. */
#pragma comment(linker, "/EXPORT:apply_binary_op")
int32_t apply_binary_op(uint32_t op, int32_t a, int32_t b)
{
    int32_t (*const table[4])(int32_t, int32_t) = { op_add, op_sub, op_mul, op_min };

    if (op >= 4)
        return 0;
    return table[op](a, b);
}

/* Shape: callback parameter, a fold that calls the supplied function. */
#pragma comment(linker, "/EXPORT:fold_i32")
int32_t fold_i32(const int32_t *values, size_t count, int32_t initial,
                 int32_t (*step)(int32_t, int32_t))
{
    int32_t acc = initial;
    size_t i;

    for (i = 0; i < count; i++)
        acc = step(acc, values[i]);
    return acc;
}

static int32_t add_square(int32_t acc, int32_t value)
{
    return (int32_t)((uint32_t)acc + (uint32_t)value * (uint32_t)value);
}

/* Shape: passes an internal callback to fold_i32. */
#pragma comment(linker, "/EXPORT:sum_of_squares")
int32_t sum_of_squares(const int32_t *values, size_t count)
{
    return fold_i32(values, count, 0, add_square);
}

/* Shape: tail calls into different corpus functions chosen by a kind code. */
#pragma comment(linker, "/EXPORT:dispatch_sample")
int32_t dispatch_sample(uint32_t kind, int32_t value)
{
    if (kind == 0)
        return normalize_sample(value);
    if (kind == 1)
        return scale_then_clamp(value, 3, 2);
    if (kind == 2)
        return clamp_add(value, value, -1000, 1000);
    return value;
}

