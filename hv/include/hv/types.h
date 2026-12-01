/*
 * hv/types.h -- fixed-width types and compiler spellings shared by every file.
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 * One of the four headers a PURE file may include (03 3.1 rule 4): hv/types.h, hv/status.h,
 * hv/assert.h, hv/plat.h. It includes nothing and needs neither the WDK nor the CRT, so the
 * same source compiles for the kernel and for the user-mode tests (07 2.2 item 3).
 *
 * Include convention for the whole tree: the include root is hv/include and every #include
 * names its directory ("hv/types.h", "x86/arch.h", "abi/aletheia_hv_abi.h",
 * "intel/vmx_defs.h", "amd/svm_defs.h"). A backend includes only hv/, x86/, abi/ and its own
 * directory.
 */
#ifndef ALETHEIA_HV_TYPES_H
#define ALETHEIA_HV_TYPES_H

/* The ABI header defines the same names under the same guard. */
#ifndef ALETHEIA_HV_FIXED_TYPES
#define ALETHEIA_HV_FIXED_TYPES
typedef unsigned char       u8;
typedef unsigned short      u16;
typedef unsigned int        u32;
typedef unsigned long long  u64;
typedef signed char         s8;
typedef short               s16;
typedef int                 s32;
typedef long long           s64;
#endif

#ifndef BIT
#define BIT(n)                  (1ull << (n))
#endif
#ifndef BITMASK
/* Inclusive mask for bits [hi:lo]. hi < 64. */
#define BITMASK(hi, lo)         (((0xFFFFFFFFFFFFFFFFull) >> (63 - (hi))) & ~((1ull << (lo)) - 1))
#endif

#define HV_NULL                 ((void *)0)
#define HV_ARRAY_COUNT(a)       (sizeof(a) / sizeof((a)[0]))
#define HV_UNUSED(x)            ((void)(x))

/* MSVC is the only compiler this tree is built with (kernel: WDK cl; tests: plain cl). */
#define HV_ALIGN(n)             __declspec(align(n))
#define HV_NORETURN             __declspec(noreturn)
#define HV_FORCEINLINE          __forceinline

/* Logical processors a session accepts (03 7.1 step 1). Per-CPU geometry depends on it. */
#define HV_CPU_HARD_LIMIT       1024u

#define HV_PAGE_SIZE            0x1000u
#define HV_PAGE_SHIFT           12
#define HV_PAGE_MASK            0xFFFull

/* 'abcd' with a at the lowest address, as a u32. Avoids multi-character constants. */
#define HV_TAG4(a, b, c, d)     ((u32)(u8)(a) | ((u32)(u8)(b) << 8) | ((u32)(u8)(c) << 16) | ((u32)(u8)(d) << 24))

#endif /* ALETHEIA_HV_TYPES_H */
