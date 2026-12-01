/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's internal atomic.h, of which qsort.c uses only
 * a_ctz_l: the index of the lowest set bit of a nonzero size_t (x64).
 */
#ifndef ORD_MUSL_STDLIB_ATOMIC_H
#define ORD_MUSL_STDLIB_ATOMIC_H

#include <intrin.h>

static __inline int a_ctz_l(unsigned long long x)
{
    unsigned long index;

    _BitScanForward64(&index, x);
    return (int)index;
}

#endif
