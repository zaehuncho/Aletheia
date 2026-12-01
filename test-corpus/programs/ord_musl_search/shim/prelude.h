/* SPDX-License-Identifier: MIT */
/*
 * musl 1.2.5 src/search under MSVC (ordinary-code corpus, design
 * section 1.4). Every wrapper in src/ includes this prelude before its
 * upstream file.
 * It renames each selected function to musl_<name>, so no definition
 * collides with an MSVC intrinsic or C runtime declaration, and declares
 * each with musl's prototype, so calls between them never fall back to
 * implicit int declarations. It stands in for musl's internal macros
 * (hidden, weak_alias: aliases are not separate functions, design
 * section 2) and locale_t.
 * Its search.h stands in for musl's public <search.h>, which MSVC's own
 * <search.h> does not match.
 */
#ifndef ORD_MUSL_SEARCH_PRELUDE_H
#define ORD_MUSL_SEARCH_PRELUDE_H

/* MSVC headers: declare no POSIX-named functions, define no ctype
   macros, and give no deprecation warnings, so the prototypes below are
   the only ones and every ctype call is a call. */
#define _CRT_DECLARE_NONSTDC_NAMES 0
#define _CTYPE_DISABLE_MACROS
#define _CRT_SECURE_NO_WARNINGS

#define hcreate musl_hcreate
#define hdestroy musl_hdestroy
#define hsearch musl_hsearch
#define insque musl_insque
#define remque musl_remque
#define tdelete musl_tdelete
#define tdestroy musl_tdestroy
#define tfind musl_tfind
#define __tsearch_balance musl___tsearch_balance
#define tsearch musl_tsearch
#define twalk musl_twalk

#define hidden
#define weak_alias(old, new) extern int musl_weak_alias_dropped

#include <stddef.h>
#include <stdint.h>

typedef struct __locale_struct *locale_t;

#include "search.h"

#endif
