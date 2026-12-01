/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's internal fork_impl.h (random.c), which declares
 * the lock pointers fork() takes; nothing in the corpus forks.
 */
#ifndef ORD_MUSL_PRNG_FORK_IMPL_H
#define ORD_MUSL_PRNG_FORK_IMPL_H

extern volatile int *const __random_lockptr;

#endif
