/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: integer idioms.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments. No compiler intrinsic is used; rotates, byte swaps, and the
 * high multiply are written in plain C, as portable code usually is.
 *
 * Input domain (for the WP7 input plans). No parameter sizes or indexes a
 * buffer: split_seconds writes four words to parts and checked_mul_u32 one
 * word to product, and every integer parameter is in domain over its whole
 * range.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Shape: high 64 bits of a 64x64 product, built from 32-bit partial products. */
#pragma comment(linker, "/EXPORT:mul_high_u64")
uint64_t mul_high_u64(uint64_t a, uint64_t b)
{
    uint64_t a_lo = a & 0xffffffffu;
    uint64_t a_hi = a >> 32;
    uint64_t b_lo = b & 0xffffffffu;
    uint64_t b_hi = b >> 32;
    uint64_t lo_lo = a_lo * b_lo;
    uint64_t hi_lo = a_hi * b_lo;
    uint64_t lo_hi = a_lo * b_hi;
    uint64_t hi_hi = a_hi * b_hi;
    uint64_t cross = (lo_lo >> 32) + (hi_lo & 0xffffffffu) + lo_hi;

    return hi_hi + (hi_lo >> 32) + (cross >> 32);
}

/* Shape: unsigned division and modulo by constants (multiply and shift when optimized). */
#pragma comment(linker, "/EXPORT:split_seconds")
uint32_t split_seconds(uint32_t seconds, uint32_t parts[4])
{
    parts[0] = seconds / 86400;
    parts[1] = seconds % 86400 / 3600;
    parts[2] = seconds % 3600 / 60;
    parts[3] = seconds % 60;
    return seconds / 7 + seconds / 1000;
}

/* Shape: signed division by constants, including powers of two and a negative divisor. */
#pragma comment(linker, "/EXPORT:signed_div_mix")
int32_t signed_div_mix(int32_t x)
{
    int32_t a = x / 3;
    int32_t b = x / 16;
    int32_t c = x / -5;
    int32_t d = x % 7;
    int32_t e = x % 8;

    return a + b + c + d + e;
}

/* Shape: 64-bit modulo by a large prime and by ten, digit sum of the remainder. */
#pragma comment(linker, "/EXPORT:mod_prime_digits")
uint32_t mod_prime_digits(uint64_t x)
{
    uint64_t r = x % 1000000007u;
    uint32_t digits = 0;

    while (r != 0) {
        digits += (uint32_t)(r % 10);
        r /= 10;
    }
    return digits;
}

/* Shape: variable rotate written with shifts, guarded against a zero count. */
#pragma comment(linker, "/EXPORT:rotate_left_u32")
uint32_t rotate_left_u32(uint32_t x, uint32_t count)
{
    count &= 31;
    if (count == 0)
        return x;
    return (x << count) | (x >> (32 - count));
}

/* Shape: constant 64-bit rotates and xor-shift mixing (a finalizer). */
#pragma comment(linker, "/EXPORT:mix64")
uint64_t mix64(uint64_t x)
{
    x ^= (x << 13) | (x >> 51);
    x *= 0x9e3779b97f4a7c15ull;
    x ^= (x >> 29) | (x << 35);
    x *= 0xbf58476d1ce4e5b9ull;
    return x ^ (x >> 31);
}

/* Shape: 32-bit byte swap from shifts and masks. */
#pragma comment(linker, "/EXPORT:byte_swap_u32")
uint32_t byte_swap_u32(uint32_t x)
{
    return (x >> 24) | ((x >> 8) & 0x0000ff00u) | ((x << 8) & 0x00ff0000u) | (x << 24);
}

/* Shape: population count with the clear-lowest-set-bit loop. */
#pragma comment(linker, "/EXPORT:popcount_u64")
uint32_t popcount_u64(uint64_t x)
{
    uint32_t count = 0;

    while (x != 0) {
        x &= x - 1;
        count++;
    }
    return count;
}

/* Shape: clamp to bounds given in either order, selects that suit cmov. */
#pragma comment(linker, "/EXPORT:clamp3_i32")
int32_t clamp3_i32(int32_t value, int32_t low, int32_t high)
{
    int32_t lo = low < high ? low : high;
    int32_t hi = low < high ? high : low;

    if (value < lo)
        value = lo;
    if (value > hi)
        value = hi;
    return value;
}

/* Shape: signed saturating add detected without overflow. */
#pragma comment(linker, "/EXPORT:saturating_add_i32")
int32_t saturating_add_i32(int32_t a, int32_t b)
{
    if (b > 0 && a > INT32_MAX - b)
        return INT32_MAX;
    if (b < 0 && a < INT32_MIN - b)
        return INT32_MIN;
    return a + b;
}

/* Shape: bool return, unsigned multiply overflow check by division. */
#pragma comment(linker, "/EXPORT:checked_mul_u32")
bool checked_mul_u32(uint32_t a, uint32_t b, uint32_t *product)
{
    if (a != 0 && b > UINT32_MAX / a)
        return false;
    *product = a * b;
    return true;
}

