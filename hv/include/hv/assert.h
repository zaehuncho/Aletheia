/*
 * hv/assert.h -- compile-time and run-time assertions.
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 *
 * HV_STATIC_ASSERT is the one compile-time check of the tree (03 3.3: the per-header
 * C_ASSERT replacements and the old HV_STATIC_ASSERT alias are consolidated here).
 *
 * Run-time assertions are on in every build (03 6.5 rule 6). There are two, because root
 * code has a VCPU in hand and pure code does not:
 *
 *   HV_ASSERT(c)    for code that has `HV_VCPU *v` in scope (every ROOT function does).
 *                   Failure: hv_root_fatal(v, HV_FATAL_ASSERT, HV_ASSERT_ID(), 0, 0).
 *   HV_PASSERT(c)   for PURE code with no VCPU. Failure: hv_assert_fail(file id, line).
 *                   The environment supplies hv_assert_fail: src/core/fatal.c in the driver
 *                   (it finds the VCPU itself and takes the fatal path), the test platform
 *                   in user mode (it reports to the harness and does not return, 07 O5).
 *
 * Both carry a file id (M0-18, 07 section 10 Q8). A source file defines HV_FILE_ID to the
 * id= value of its manifest entry before its first #include; the id and the line number
 * together name the assertion in a crash record. Files without an id report 0.
 */
#ifndef ALETHEIA_HV_ASSERT_H
#define ALETHEIA_HV_ASSERT_H

#include "hv/types.h"

#define HV_CAT2_(a, b)          a##b
#define HV_CAT_(a, b)           HV_CAT2_(a, b)
/* Line-unique typedef: any number of assertions per translation unit, in headers too. */
#define HV_STATIC_ASSERT(e)     typedef char HV_CAT_(hv_static_assert_line_, __LINE__)[(e) ? 1 : -1]
/* Byte offset of a member; an integer constant expression for the compilers in use. */
#define HV_OFFSETOF(t, f)       ((u64)&(((t *)0)->f))
#define HV_SIZEOF_FIELD(t, f)   (sizeof(((t *)0)->f))

#ifndef HV_FILE_ID
#define HV_FILE_ID              0
#endif
/* First parameter of an assertion failure: (file id << 32) | line. */
#define HV_ASSERT_ID()          (((u64)(u32)(HV_FILE_ID) << 32) | (u64)(u32)(__LINE__))

/* Supplied by the environment (see above). Never returns. */
HV_NORETURN void hv_assert_fail(u32 file_id, u32 line);

#define HV_PASSERT(c) \
    do { if (!(c)) { hv_assert_fail((u32)(HV_FILE_ID), (u32)(__LINE__)); } } while (0)

/* HV_ASSERT needs hv_root_fatal and HV_FATAL_ASSERT from hv/fatal.h and a variable `v`. */
#define HV_ASSERT(c) \
    do { if (!(c)) { hv_root_fatal(v, HV_FATAL_ASSERT, HV_ASSERT_ID(), 0, 0); } } while (0)

#endif /* ALETHEIA_HV_ASSERT_H */
