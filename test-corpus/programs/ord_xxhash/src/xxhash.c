/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus wrapper (design section 1.4): builds the vendored
 * upstream file below byte for byte. xxHash is header-only;
 * XXH_IMPLEMENTATION emits the XXH32 and XXH64 definitions with external
 * linkage, XXH_STATIC_LINKING_ONLY exposes the state structures, and
 * XXH_NO_XXH3 leaves out XXH3 (vector code, outside this corpus).
 */
#define XXH_NO_XXH3
#define XXH_IMPLEMENTATION
#define XXH_STATIC_LINKING_ONLY
#include "../../../vendor/ord_xxhash/upstream/xxhash.h"
