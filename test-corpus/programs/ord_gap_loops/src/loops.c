/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: loops with several exits.
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments. Some loops here are ones MSVC rewrites into memset or
 * memcpy calls at /O2, so the program links the C runtime.
 *
 * Input domain (for the WP7 input plans). These parameters size a caller
 * buffer, so their extreme values are out of domain; a plan keeps each
 * within the memory it supplies:
 *   parse_decimal_u32    length (bytes of text)
 *   checksum_until_zero  length (bytes of data)
 *   find_pair_with_sum   count (words of values)
 *   matrix_find          rows, cols (cells holds rows * cols words)
 *   scan_frame           length (bytes of buffer)
 *   decode_hex           length (bytes of text), capacity (bytes of out)
 *   clear_words          count (words of words)
 *   copy_block           count (bytes of dst and of src)
 * Every other integer parameter is in domain over its whole range.
 */

#include <stddef.h>
#include <stdint.h>

/* Shape: while loop with a break on a non-digit and a return on overflow. */
#pragma comment(linker, "/EXPORT:parse_decimal_u32")
int32_t parse_decimal_u32(const char *text, size_t length, uint32_t *out)
{
    uint32_t value = 0;
    size_t i = 0;

    while (i < length) {
        uint32_t digit;
        char c = text[i];
        if (c < '0' || c > '9')
            break;
        digit = (uint32_t)(c - '0');
        if (value > (UINT32_MAX - digit) / 10)
            return -2;
        value = value * 10 + digit;
        i++;
    }
    if (i == 0)
        return -1;
    *out = value;
    return (int32_t)i;
}

/* Shape: do/while running checksum that stops early at a zero byte. */
#pragma comment(linker, "/EXPORT:checksum_until_zero")
uint32_t checksum_until_zero(const uint8_t *data, size_t length)
{
    uint32_t sum = 0x1234;

    if (length == 0)
        return 0;
    do {
        uint8_t b = *data++;
        if (b == 0)
            break;
        sum = (sum << 5) + sum + b;
    } while (--length != 0);
    return sum;
}

/* Shape: nested loops left through a found flag. */
#pragma comment(linker, "/EXPORT:find_pair_with_sum")
int32_t find_pair_with_sum(const int32_t *values, size_t count, int32_t target,
                           uint32_t pair[2])
{
    size_t i;
    size_t j = 0;
    int found = 0;

    for (i = 0; i < count && !found; i++) {
        for (j = i + 1; j < count; j++) {
            if ((int64_t)values[i] + values[j] == target) {
                found = 1;
                break;
            }
        }
    }
    if (!found)
        return 0;
    pair[0] = (uint32_t)(i - 1);
    pair[1] = (uint32_t)j;
    return 1;
}

/* Shape: nested loops left with goto when a matrix cell matches. */
#pragma comment(linker, "/EXPORT:matrix_find")
int32_t matrix_find(const int32_t *cells, uint32_t rows, uint32_t cols,
                    int32_t wanted, uint32_t *row_out, uint32_t *col_out)
{
    uint32_t r;
    uint32_t c;

    for (r = 0; r < rows; r++) {
        for (c = 0; c < cols; c++) {
            if (cells[(size_t)r * cols + c] == wanted)
                goto found;
        }
    }
    return 0;

found:
    *row_out = r;
    *col_out = c;
    return 1;
}

/* Shape: while (1) frame scanner with several return points. */
#pragma comment(linker, "/EXPORT:scan_frame")
int64_t scan_frame(const uint8_t *buffer, size_t length, uint32_t *payload_length)
{
    size_t pos = 0;

    while (1) {
        size_t size;
        if (pos >= length)
            return -1;
        if (buffer[pos] != 0x7e) {
            pos++;
            continue;
        }
        if (length - pos < 4)
            return -2;
        if (buffer[pos + 1] == 0x7e) {
            pos += 2;
            continue;
        }
        size = (size_t)buffer[pos + 2] | ((size_t)buffer[pos + 3] << 8);
        if (size > length - pos - 4)
            return -3;
        if (size == 0) {
            pos += 4;
            continue;
        }
        *payload_length = (uint32_t)size;
        return (int64_t)(pos + 4);
    }
}

/* Shape: goto cleanup that wipes partial output when decoding fails. */
#pragma comment(linker, "/EXPORT:decode_hex")
int64_t decode_hex(const char *text, size_t length, uint8_t *out, size_t capacity)
{
    size_t written = 0;
    size_t i;

    if (length % 2 != 0)
        goto fail;
    for (i = 0; i < length; i += 2) {
        int hi;
        int lo;
        char a = text[i];
        char b = text[i + 1];

        if (written >= capacity)
            goto fail;
        if (a >= '0' && a <= '9')
            hi = a - '0';
        else if (a >= 'a' && a <= 'f')
            hi = a - 'a' + 10;
        else if (a >= 'A' && a <= 'F')
            hi = a - 'A' + 10;
        else
            goto fail;
        if (b >= '0' && b <= '9')
            lo = b - '0';
        else if (b >= 'a' && b <= 'f')
            lo = b - 'a' + 10;
        else if (b >= 'A' && b <= 'F')
            lo = b - 'A' + 10;
        else
            goto fail;
        out[written++] = (uint8_t)((hi << 4) | lo);
    }
    return (int64_t)written;

fail:
    while (written != 0)
        out[--written] = 0;
    return -1;
}

/* Shape: countdown store loop, which MSVC turns into a memset call. */
#pragma comment(linker, "/EXPORT:clear_words")
void clear_words(uint32_t *words, size_t count)
{
    while (count-- != 0)
        *words++ = 0;
}

/* Shape: countdown byte copy between restrict pointers, which MSVC turns into memcpy. */
#pragma comment(linker, "/EXPORT:copy_block")
void copy_block(uint8_t *restrict dst, const uint8_t *restrict src, size_t count)
{
    size_t i;

    for (i = count; i != 0; i--)
        *dst++ = *src++;
}

