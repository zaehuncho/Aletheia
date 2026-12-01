/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus wrapper (design section 1.4): builds the vendored
 * upstream file below byte for byte. Z_SOLO removes zlib's default
 * allocator and its C runtime dependence (the caller supplies zalloc and
 * zfree).
 */
#define Z_SOLO
#include "../../../vendor/ord_zlib_inflate/upstream/inftrees.c"
