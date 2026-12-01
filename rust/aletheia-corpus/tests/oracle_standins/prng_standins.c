/* SPDX-License-Identifier: MIT */
/*
 * Hand-written stand-ins for ord_musl_prng's srand and rand (corpus WP6
 * negative oracle tests, frozen README section 4). Like recompiled C, they
 * keep no state of their own: they read and write the original module's
 * `seed` object through the address the oracle child stores in
 * aletheia_rt_image_base (the module copy's load address) plus its RVA,
 * which tests/oracle_native.rs takes from the frozen truth and defines as
 * SEED_RVA. The generator is the C standard library's 64-bit linear
 * congruential step with the constants musl's rand.c uses. Written for this
 * repository, never from Aletheia output.
 *
 *   STANDIN_RAND_OK          the same update (positive control)
 *   STANDIN_RAND_OFF_BY_ONE  an increment of 2 instead of 1
 *   STANDIN_RAND_UNDECLARED  the same update, and one write of 0x5a to the
 *                            undeclared .data byte at GAP_RVA
 */
#include <stdint.h>

__declspec(dllexport) uint64_t aletheia_rt_image_base;

static volatile uint64_t *seed_slot(void)
{
    return (volatile uint64_t *)(uintptr_t)(aletheia_rt_image_base + SEED_RVA);
}

__declspec(dllexport) void musl_srand(unsigned value)
{
    /* As in C: value - 1 is computed in unsigned int, then widened. */
    *seed_slot() = value - 1;
}

__declspec(dllexport) int musl_rand(void)
{
    uint64_t next = 6364136223846793005ULL * *seed_slot();
#if defined(STANDIN_RAND_OFF_BY_ONE)
    next += 2;
#else
    next += 1;
#endif
    *seed_slot() = next;
#if defined(STANDIN_RAND_UNDECLARED)
    *(volatile unsigned char *)(uintptr_t)(aletheia_rt_image_base + GAP_RVA) = 0x5a;
#endif
    return (int)(next >> 33);
}
