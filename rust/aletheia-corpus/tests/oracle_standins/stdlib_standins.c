/* SPDX-License-Identifier: MIT */
/*
 * Hand-written stand-ins for ord_musl_stdlib's bsearch (corpus WP6 negative
 * oracle tests, frozen README section 4). The probe order is the C
 * standard's binary search as musl's bsearch.c performs it: probe the middle
 * element of the remaining range, keep the lower half on a negative sign,
 * the upper half past the probe on a positive sign. Written for this
 * repository, never from Aletheia output.
 *
 *   STANDIN_BSEARCH_OK       that probe order (positive control)
 *   STANDIN_BSEARCH_LINEAR   the same result by a linear scan (another
 *                            comparator call order)
 *   STANDIN_BSEARCH_EXTRA    that probe order, then one extra comparator
 *                            call before returning
 *   STANDIN_BSEARCH_ARG      that probe order, but each comparator call gets
 *                            the element one past the probe when one
 *                            exists
 */
#include <stddef.h>

typedef int (*compare_fn)(const void *, const void *);

static const char *probe_at(const char *base, size_t width, size_t count)
{
    return base + width * (count / 2);
}

__declspec(dllexport) void *musl_bsearch(const void *key, const void *base, size_t count,
                                         size_t width, compare_fn compare)
{
    const char *low = (const char *)base;
    size_t left = count;
#if defined(STANDIN_BSEARCH_LINEAR)
    size_t index;
    void *found = NULL;

    /* Same answer for a sorted array without duplicates, other calls. */
    for (index = 0; index < count; index++) {
        const char *item = low + width * index;
        int sign = compare(key, item);
        if (sign == 0) {
            found = (void *)item;
            break;
        }
        if (sign < 0)
            break;
    }
    return found;
#else
    while (left > 0) {
        const char *probe = probe_at(low, width, left);
        int sign;
#if defined(STANDIN_BSEARCH_ARG)
        const char *shown = (left / 2 + 1 < left) ? probe + width : probe;
        sign = compare(key, shown);
#else
        sign = compare(key, probe);
#endif
        if (sign < 0) {
            left /= 2;
        } else if (sign > 0) {
            low = probe + width;
            left -= left / 2 + 1;
        } else {
#if defined(STANDIN_BSEARCH_EXTRA)
            (void)compare(key, probe);
#endif
            return (void *)probe;
        }
    }
#if defined(STANDIN_BSEARCH_EXTRA)
    if (count > 0)
        (void)compare(key, base);
#endif
    return NULL;
#endif
}
