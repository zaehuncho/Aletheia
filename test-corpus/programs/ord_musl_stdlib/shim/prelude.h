/* SPDX-License-Identifier: MIT */
/*
 * musl 1.2.5 src/stdlib (abs to qsort_nr) under MSVC (ordinary-code corpus, design
 * section 1.4). Every wrapper in src/ includes this prelude before its
 * upstream file.
 * It renames each selected function to musl_<name>, so no definition
 * collides with an MSVC intrinsic or C runtime declaration, and declares
 * each with musl's prototype, so calls between them never fall back to
 * implicit int declarations. It stands in for musl's internal macros
 * (hidden, weak_alias: aliases are not separate functions, design
 * section 2) and locale_t.
 */
#ifndef ORD_MUSL_STDLIB_PRELUDE_H
#define ORD_MUSL_STDLIB_PRELUDE_H

/* MSVC headers: declare no POSIX-named functions, define no ctype
   macros, and give no deprecation warnings, so the prototypes below are
   the only ones and every ctype call is a call. */
#define _CRT_DECLARE_NONSTDC_NAMES 0
#define _CTYPE_DISABLE_MACROS
#define _CRT_SECURE_NO_WARNINGS

#define abs musl_abs
#define labs musl_labs
#define llabs musl_llabs
#define imaxabs musl_imaxabs
#define div musl_div
#define ldiv musl_ldiv
#define lldiv musl_lldiv
#define imaxdiv musl_imaxdiv
#define atoi musl_atoi
#define atol musl_atol
#define atoll musl_atoll
#define bsearch musl_bsearch
#define __qsort_r musl___qsort_r
#define qsort musl_qsort

#define hidden
#define weak_alias(old, new) extern int musl_weak_alias_dropped

#include <stddef.h>
#include <stdint.h>

typedef struct __locale_struct *locale_t;

#include <stdlib.h>
#include <inttypes.h>

int abs(int);
long labs(long);
long long llabs(long long);
intmax_t imaxabs(intmax_t);
div_t div(int, int);
ldiv_t ldiv(long, long);
lldiv_t lldiv(long long, long long);
imaxdiv_t imaxdiv(intmax_t, intmax_t);
int atoi(const char *);
long atol(const char *);
long long atoll(const char *);
void *bsearch(const void *, const void *, size_t, size_t, int (*)(const void *, const void *));
void __qsort_r(void *, size_t, size_t, int (*)(const void *, const void *, void *), void *);
void qsort(void *, size_t, size_t, int (*)(const void *, const void *));

#endif
