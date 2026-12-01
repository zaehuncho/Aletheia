/* SPDX-License-Identifier: MIT */
/*
 * Ordinary-code corpus wrapper (design section 1.4): builds the vendored
 * upstream file below byte for byte. jsmn is header-only; without
 * JSMN_HEADER or JSMN_STATIC the header defines jsmn_init and jsmn_parse
 * with external linkage.
 */
#include "../../../vendor/ord_jsmn/upstream/jsmn.h"
