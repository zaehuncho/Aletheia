/* SPDX-License-Identifier: MIT */
/*
 * musl 1.2.5 src/prng under MSVC (ordinary-code corpus, design
 * section 1.4). Every wrapper in src/ includes this prelude before its
 * upstream file.
 * It renames each selected function to musl_<name>, so no definition
 * collides with an MSVC intrinsic or C runtime declaration, and declares
 * each with musl's prototype, so calls between them never fall back to
 * implicit int declarations. It stands in for musl's internal macros
 * (hidden, weak_alias: aliases are not separate functions, design
 * section 2) and locale_t.
 * The oracle child is single-threaded (design section 1.3), so lock.h
 * makes random.c's LOCK and UNLOCK no-ops.
 */
#ifndef ORD_MUSL_PRNG_PRELUDE_H
#define ORD_MUSL_PRNG_PRELUDE_H

/* MSVC headers: declare no POSIX-named functions, define no ctype
   macros, and give no deprecation warnings, so the prototypes below are
   the only ones and every ctype call is a call. */
#define _CRT_DECLARE_NONSTDC_NAMES 0
#define _CTYPE_DISABLE_MACROS
#define _CRT_SECURE_NO_WARNINGS

#define __rand48_step musl___rand48_step
#define lcong48 musl_lcong48
#define nrand48 musl_nrand48
#define lrand48 musl_lrand48
#define jrand48 musl_jrand48
#define mrand48 musl_mrand48
#define srand musl_srand
#define rand musl_rand
#define rand_r musl_rand_r
#define srandom musl_srandom
#define initstate musl_initstate
#define setstate musl_setstate
#define random musl_random
#define seed48 musl_seed48
#define srand48 musl_srand48

#define hidden
#define weak_alias(old, new) extern int musl_weak_alias_dropped

#include <stddef.h>
#include <stdint.h>

typedef struct __locale_struct *locale_t;

uint64_t __rand48_step(unsigned short *, unsigned short *);
void lcong48(unsigned short *);
long nrand48(unsigned short *);
long lrand48(void);
long jrand48(unsigned short *);
long mrand48(void);
void srand(unsigned);
int rand(void);
int rand_r(unsigned *);
void srandom(unsigned);
char *initstate(unsigned, char *, size_t);
char *setstate(char *);
long random(void);
unsigned short *seed48(unsigned short *);
void srand48(long);

#endif
