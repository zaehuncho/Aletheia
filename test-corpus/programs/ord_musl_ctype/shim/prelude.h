/* SPDX-License-Identifier: MIT */
/*
 * musl 1.2.5 src/ctype under MSVC (ordinary-code corpus, design
 * section 1.4). Every wrapper in src/ includes this prelude before its
 * upstream file.
 * The selected functions keep their upstream names, because each upstream
 * file #undefs its own name before defining it; MSVC's <ctype.h> declares
 * them with the same prototypes. It stands in for musl's internal macros
 * (hidden, weak_alias: aliases are not separate functions, design
 * section 2) and locale_t.
 */
#ifndef ORD_MUSL_CTYPE_PRELUDE_H
#define ORD_MUSL_CTYPE_PRELUDE_H

/* MSVC headers: declare no POSIX-named functions, define no ctype
   macros, and give no deprecation warnings, so the prototypes below are
   the only ones and every ctype call is a call. */
#define _CRT_DECLARE_NONSTDC_NAMES 0
#define _CTYPE_DISABLE_MACROS
#define _CRT_SECURE_NO_WARNINGS

#define hidden
#define weak_alias(old, new) extern int musl_weak_alias_dropped

#include <stddef.h>
#include <stdint.h>

typedef struct __locale_struct *locale_t;

#endif
