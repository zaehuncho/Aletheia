/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's internal lock.h (random.c): the oracle child is
 * single-threaded (design section 1.3), so LOCK and UNLOCK do nothing
 * beyond evaluating the lock's name.
 */
#ifndef ORD_MUSL_PRNG_LOCK_H
#define ORD_MUSL_PRNG_LOCK_H

#define LOCK(x) ((void)(x))
#define UNLOCK(x) ((void)(x))

#endif
