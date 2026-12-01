/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus, gap routines: calls to a small set of C runtime
 * imports (memcpy, memmove, memset, memcmp, strlen, strcmp, strchr, qsort,
 * bsearch, malloc, calloc, realloc, free, abs, toupper).
 *
 * Written for this repository's known-source corpus. Every function is
 * deterministic, makes no OS call, and reads or writes memory only through
 * its arguments and heap blocks it frees before returning.
 *
 * Input domain (for the WP7 input plans). These parameters size or index a
 * caller buffer, so their extreme values are out of domain; a plan keeps
 * each within the memory it supplies:
 *   rotate_buffer_left  length (bytes of buffer)
 *   sort_unique_u32     count (words of values)
 *   find_sorted_u32     count (words of values)
 *   count_name_matches  stride, count (table holds count records of stride
 *                       bytes)
 *   upper_pad_copy      capacity (bytes of dst)
 *   abs_histogram       count (words of values), bin_count (words of bins)
 *   join_fields         capacity (bytes of out), stride, count (fields holds
 *                       count records of stride bytes)
 *   count_equal_blocks  length (bytes of left and of right)
 * Strings (line, name, src, and each table or fields record) are
 * NUL-terminated within the memory supplied. Every other integer parameter
 * is in domain over its whole range.
 */

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* Shape: malloc scratch, memcpy and an overlapping memmove, then free. */
#pragma comment(linker, "/EXPORT:rotate_buffer_left")
int32_t rotate_buffer_left(uint8_t *buffer, size_t length, size_t shift)
{
    uint8_t *saved;

    if (length == 0)
        return 0;
    shift %= length;
    if (shift == 0)
        return 0;
    saved = (uint8_t *)malloc(shift);
    if (saved == NULL)
        return -1;
    memcpy(saved, buffer, shift);
    memmove(buffer, buffer + shift, length - shift);
    memcpy(buffer + length - shift, saved, shift);
    free(saved);
    return 1;
}

/* Shape: strchr walk to the n-th separated field, strlen for the last one. */
#pragma comment(linker, "/EXPORT:field_span")
int64_t field_span(const char *line, char separator, uint32_t index, size_t *field_length)
{
    const char *start = line;
    const char *end;

    while (index != 0) {
        const char *next = strchr(start, separator);
        /* With separator '\0', strchr finds the terminator: no next field. */
        if (next == NULL || *next == '\0')
            return -1;
        start = next + 1;
        index--;
    }
    end = strchr(start, separator);
    if (end == NULL)
        *field_length = strlen(start);
    else
        *field_length = (size_t)(end - start);
    return (int64_t)(start - line);
}

static int compare_u32(const void *left, const void *right)
{
    uint32_t a = *(const uint32_t *)left;
    uint32_t b = *(const uint32_t *)right;

    return (a > b) - (a < b);
}

/* Shape: qsort with an internal comparator, then in-place deduplication. */
#pragma comment(linker, "/EXPORT:sort_unique_u32")
size_t sort_unique_u32(uint32_t *values, size_t count)
{
    size_t read;
    size_t write = 1;

    if (count < 2)
        return count;
    qsort(values, count, sizeof(values[0]), compare_u32);
    for (read = 1; read < count; read++) {
        if (values[read] != values[write - 1])
            values[write++] = values[read];
    }
    return write;
}

/* Shape: bsearch with the same comparator, returning an index or -1. */
#pragma comment(linker, "/EXPORT:find_sorted_u32")
int64_t find_sorted_u32(const uint32_t *values, size_t count, uint32_t key)
{
    const uint32_t *hit;

    hit = (const uint32_t *)bsearch(&key, values, count, sizeof(values[0]), compare_u32);
    if (hit == NULL)
        return -1;
    return (int64_t)(hit - values);
}

/* Shape: strcmp over a table of fixed-width, NUL-terminated name records. */
#pragma comment(linker, "/EXPORT:count_name_matches")
uint32_t count_name_matches(const char *table, size_t stride, size_t count, const char *name)
{
    uint32_t matches = 0;
    size_t i;

    for (i = 0; i < count; i++) {
        if (strcmp(table + i * stride, name) == 0)
            matches++;
    }
    return matches;
}

/* Shape: strlen and toupper per character, memset padding of the rest. */
#pragma comment(linker, "/EXPORT:upper_pad_copy")
size_t upper_pad_copy(char *dst, size_t capacity, const char *src)
{
    size_t length;
    size_t i;

    if (capacity == 0)
        return 0;
    length = strlen(src);
    if (length >= capacity)
        length = capacity - 1;
    for (i = 0; i < length; i++)
        dst[i] = (char)toupper((unsigned char)src[i]);
    memset(dst + length, 0, capacity - length);
    return length;
}

/* Shape: calloc counters, abs of each value, memcpy out, free. */
#pragma comment(linker, "/EXPORT:abs_histogram")
int32_t abs_histogram(const int32_t *values, size_t count, uint32_t *bins,
                      uint32_t bin_count, uint32_t bin_width)
{
    uint32_t *counts;
    size_t i;
    int32_t overflow = 0;

    if (bin_count == 0 || bin_width == 0)
        return -1;
    counts = (uint32_t *)calloc(bin_count, sizeof(uint32_t));
    if (counts == NULL)
        return -2;
    for (i = 0; i < count; i++) {
        uint32_t magnitude;
        uint32_t slot;
        if (values[i] == INT32_MIN) {
            overflow++;
            continue;
        }
        magnitude = (uint32_t)abs(values[i]);
        slot = magnitude / bin_width;
        if (slot >= bin_count) {
            overflow++;
            continue;
        }
        counts[slot]++;
    }
    memcpy(bins, counts, bin_count * sizeof(uint32_t));
    free(counts);
    return overflow;
}

/* Shape: realloc growth of a scratch buffer, memcpy of each piece, free. */
#pragma comment(linker, "/EXPORT:join_fields")
int64_t join_fields(char *out, size_t capacity, const char *fields, size_t stride,
                    size_t count, char separator)
{
    char *buffer = NULL;
    size_t used = 0;
    size_t allocated = 0;
    size_t i;
    int64_t result;

    for (i = 0; i < count; i++) {
        const char *field = fields + i * stride;
        size_t length = strlen(field);
        size_t needed = used + length + 1;

        if (needed > allocated) {
            size_t grown = allocated ? allocated * 2 : 16;
            char *bigger;
            while (grown < needed)
                grown *= 2;
            bigger = (char *)realloc(buffer, grown);
            if (bigger == NULL) {
                free(buffer);
                return -1;
            }
            buffer = bigger;
            allocated = grown;
        }
        if (i != 0)
            buffer[used - 1] = separator;
        memcpy(buffer + used, field, length);
        used += length;
        buffer[used++] = '\0';
    }
    if (used == 0) {
        result = 0;
        if (capacity != 0)
            out[0] = '\0';
    } else if (used > capacity) {
        result = -2;
    } else {
        memcpy(out, buffer, used);
        result = (int64_t)(used - 1);
    }
    free(buffer);
    return result;
}

/* Shape: memcmp per fixed-size block, counting equal blocks. */
#pragma comment(linker, "/EXPORT:count_equal_blocks")
uint32_t count_equal_blocks(const uint8_t *left, const uint8_t *right, size_t length,
                            size_t block)
{
    uint32_t equal = 0;
    size_t offset;

    if (block == 0)
        return 0;
    for (offset = 0; offset + block <= length; offset += block) {
        if (memcmp(left + offset, right + offset, block) == 0)
            equal++;
    }
    return equal;
}
