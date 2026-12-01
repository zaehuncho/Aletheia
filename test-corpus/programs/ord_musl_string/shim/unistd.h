/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's <unistd.h> (swab.c only), which MSVC does not have:
 * ssize_t and the swab prototype are in prelude.h.
 */
#ifndef ORD_MUSL_STRING_UNISTD_H
#define ORD_MUSL_STRING_UNISTD_H
#include "prelude.h"
#endif
