/* SPDX-License-Identifier: MIT */
/*
 * Stands in for musl's <endian.h> (memcpy.c), which MSVC does not have.
 * x64 is little-endian. memcpy.c reads these only on its __GNUC__ path,
 * which MSVC does not take.
 */
#ifndef ORD_MUSL_STRING_ENDIAN_H
#define ORD_MUSL_STRING_ENDIAN_H
#define LITTLE_ENDIAN 1234
#define BIG_ENDIAN 4321
#define BYTE_ORDER LITTLE_ENDIAN
#define __BYTE_ORDER BYTE_ORDER
#define __LITTLE_ENDIAN LITTLE_ENDIAN
#define __BIG_ENDIAN BIG_ENDIAN
#endif
