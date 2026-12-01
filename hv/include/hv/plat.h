/*
 * hv/plat.h -- the platform seam: everything core needs from the operating system, behind
 * one function table, plus the memory helpers and atomics PURE code may use.
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 *
 * Why a table. The pure units (table builders, MTRR arithmetic, policies) and the
 * orchestration code (session, probe, vcpu, launch, unload) are compiled twice: into the
 * driver, and into the user-mode test binary against a fake backend (07 2.2, 2.4). They
 * therefore call no kernel API by name. The driver supplies g_hv_plat_km
 * (src/core/plat_km.c); the tests supply their own table (tests/fake/plat_user.c, HV-P3).
 *
 * Who may call what.
 *   - Section M (memory helpers) and section A (atomics): any code, ROOT included.
 *   - Every HV_PLAT function: control plane only (PASSIVE_LEVEL unless the function says
 *     otherwise). ROOT code never calls through HV_PLAT (03 6.5).
 */
#ifndef ALETHEIA_HV_PLAT_H
#define ALETHEIA_HV_PLAT_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"

/* ====================================================================================== */
/*  M. Memory helpers (07 section 10 Q2). Kernel: src/core/rootlib.c (rep movsb / stosb).  */
/*     User mode: the test platform. They replace the C library for every object of this   */
/*     driver and are root-safe: no call, no allocation, no fault on valid memory.         */
/* ====================================================================================== */
void *hv_memcpy(void *dst, const void *src, u64 n);     /* ranges must not overlap */
void *hv_memset(void *dst, int value, u64 n);
int   hv_memcmp(const void *a, const void *b, u64 n);   /* <0, 0, >0 like memcmp */

/* ====================================================================================== */
/*  A. Atomics (07 2.2 item 5). The test build may define any of these before including    */
/*     this header to insert a scheduling point (07 2.4).                                  */
/* ====================================================================================== */
/* The compiler intrinsics behind the macros. A file that includes the WDK or the Windows SDK
 * includes it BEFORE any hv/ header and gets the declarations (with their annotations) from
 * there; a PURE file gets them here, with no header at all. */
#if !defined(_WDMDDK_) && !defined(_NTDDK_) && !defined(_WINNT_)
__int64 _InterlockedCompareExchange64(__int64 volatile *destination, __int64 exchange, __int64 comparand);
__int64 _InterlockedIncrement64(__int64 volatile *addend);
__int64 _InterlockedExchange64(__int64 volatile *target, __int64 value);
long    _InterlockedCompareExchange(long volatile *destination, long exchange, long comparand);
long    _InterlockedExchange(long volatile *target, long value);
long    _InterlockedIncrement(long volatile *addend);
void    __faststorefence(void);
#pragma intrinsic(_InterlockedCompareExchange64, _InterlockedIncrement64, _InterlockedExchange64)
#pragma intrinsic(_InterlockedCompareExchange, _InterlockedExchange, _InterlockedIncrement)
#pragma intrinsic(__faststorefence)
#endif

/* HV_CAS64(p, expect, set): if *p == expect then *p = set. Evaluates to the value *p held
 * before the operation, so the exchange happened exactly when the result equals `expect`. */
#ifndef HV_CAS64
#define HV_CAS64(p, expect, set) \
    ((u64)_InterlockedCompareExchange64((__int64 volatile *)(p), (__int64)(set), (__int64)(expect)))
#endif
/* HV_INC64(p): atomic increment; evaluates to the new value. A full barrier on x86. */
#ifndef HV_INC64
#define HV_INC64(p)             ((u64)_InterlockedIncrement64((__int64 volatile *)(p)))
#endif
#ifndef HV_XCHG64
#define HV_XCHG64(p, set)       ((u64)_InterlockedExchange64((__int64 volatile *)(p), (__int64)(set)))
#endif
#ifndef HV_CAS32
#define HV_CAS32(p, expect, set) \
    ((u32)_InterlockedCompareExchange((long volatile *)(p), (long)(set), (long)(expect)))
#endif
#ifndef HV_XCHG32
#define HV_XCHG32(p, set)       ((u32)_InterlockedExchange((long volatile *)(p), (long)(set)))
#endif
#ifndef HV_INC32
#define HV_INC32(p)             ((u32)_InterlockedIncrement((long volatile *)(p)))
#endif
/* Acquire load and release store of an aligned 64-bit or 32-bit word. On x86 these are
 * plain moves; the volatile access keeps the compiler from caching or reordering them. */
#define HV_LOAD64(p)            (*(volatile u64 *)(p))
#define HV_STORE64(p, x)        (*(volatile u64 *)(p) = (u64)(x))
#define HV_LOAD32(p)            (*(volatile u32 *)(p))
#define HV_STORE32(p, x)        (*(volatile u32 *)(p) = (u32)(x))
/* Full memory barrier. */
#ifndef HV_BARRIER
#define HV_BARRIER()            __faststorefence()
#endif
/* Scheduling point for the test build's interleaving explorer; nothing in the driver. */
#ifndef HV_YIELD
#define HV_YIELD()              ((void)0)
#endif

/* ====================================================================================== */
/*  P. The platform table                                                                  */
/* ====================================================================================== */
#define HV_PLAT_ABI             1u

typedef struct _HV_PHYS_RANGE {         /* one run of RAM, as the OS reports it */
    u64 base;                           /* physical address, page aligned */
    u64 bytes;                          /* length, page multiple */
} HV_PHYS_RANGE;
HV_STATIC_ASSERT(sizeof(HV_PHYS_RANGE) == 16);

/* alloc_pages flags */
#define HV_PA_CONTIGUOUS        0x1u    /* physically contiguous */
#define HV_PA_NODE              0x2u    /* prefer the NUMA node of dense CPU index `cpu` */
/* run_on_cpu modes */
#define HV_RUN_PASSIVE          0u      /* thread pinned to the CPU, PASSIVE_LEVEL */
#define HV_RUN_DISPATCH         1u      /* pinned, then raised to DISPATCH_LEVEL; interrupts enabled */
/* lock kinds */
#define HV_LOCK_CONTROL         1u      /* 03 5.4 control_mutex: may be held across run_on_cpu and ipi_all */
#define HV_LOCK_DRAIN           2u      /* 03 5.4 drain_mutex: never held while taking HV_LOCK_CONTROL */
/* log levels */
#define HV_LOG_ERROR            0u
#define HV_LOG_INFO             1u
#define HV_LOG_TRACE            2u      /* checked builds only */

typedef HV_STATUS HV_PLAT_CPU_FN(void *ctx, u32 cpu);   /* runs on dense CPU index `cpu` */
typedef void      HV_PLAT_IPI_FN(void *ctx);            /* runs on every CPU at once; must call nothing but asm_hv_call */

typedef struct _HV_PLAT {
    u32 abi;                            /* HV_PLAT_ABI */
    u32 size;                           /* sizeof(HV_PLAT) */

    /* ---- memory. All memory is non-paged, not executable, zero-filled, page aligned and a
     *      whole number of pages (06 6.4 "granularity"). ---- */
    /* Returns NULL on failure. `cpu` is read only with HV_PA_NODE. */
    void *(*alloc_pages)(u32 pages, u32 flags, u32 cpu);
    /* `pages` and `flags` must be those of the allocation. NULL is ignored. */
    void  (*free_pages)(void *va, u32 pages, u32 flags);
    /* Physical address of a byte inside memory returned by alloc_pages. */
    u64   (*va_to_pa)(const void *va);

    /* ---- processors ---- */
    /* Active logical processors, all groups; the dense indices are 0..count-1. */
    u32       (*cpu_count)(void);
    /* Dense index of the executing processor. Stable only inside run_on_cpu or an IPI. */
    u32       (*current_cpu)(void);
    /* Run fn(ctx, cpu) on processor `cpu` and return its status. HV_ERR_INVALID_ARG if the
     * index is not active. With HV_RUN_DISPATCH the platform raises to DISPATCH_LEVEL after
     * pinning and re-reads the processor number before calling (03 15.1 item 1). */
    HV_STATUS (*run_on_cpu)(u32 cpu, u32 mode, HV_PLAT_CPU_FN *fn, void *ctx);
    /* Run fn(ctx) on every processor simultaneously at IPI level and return when all have
     * finished (KeIpiGenericCall; 03 5.6 strict path). Caller holds HV_LOCK_CONTROL. */
    void      (*ipi_all)(HV_PLAT_IPI_FN *fn, void *ctx);
    /* CPUID on the executing processor: regs = {EAX, EBX, ECX, EDX}. */
    void      (*cpuid)(u32 leaf, u32 subleaf, u32 regs[4]);
    u64       (*rdtsc)(void);

    /* ---- locks. Opaque handles; the kind decides the kernel object. ---- */
    HV_STATUS (*lock_create)(u32 kind, void **lock);
    void      (*lock_destroy)(void *lock);
    void      (*lock_acquire)(void *lock);
    void      (*lock_release)(void *lock);

    /* ---- secrets ---- */
    /* Cryptographic random bytes (token, leaf, cookie, session id; 06 3.3). */
    HV_STATUS (*random)(void *dst, u32 len);

    /* ---- physical memory ---- */
    /* RAM ranges sorted by base. Writes at most `cap` entries and always sets *count to the
     * number that exist; HV_ERR_NO_RESOURCES if cap was too small. */
    HV_STATUS (*phys_ranges)(HV_PHYS_RANGE *out, u32 cap, u32 *count);
    /* Copy physical memory through the OS (MmCopyMemory). All or nothing; zero-fills dst on
     * failure. Used for the System PML4 copy and READ_GPA, never from root. */
    HV_STATUS (*read_phys)(u64 pa, void *dst, u32 len);

    /* ---- driver ---- */
    /* 0: remove the driver's unload routine (03 9.4, START commit). 1: restore it. */
    void      (*set_unload_allowed)(int allowed);
    void      (*sleep_ms)(u32 ms);
    /* Control-plane diagnostics. `text` is a literal; a, b, c are printed in hex. Never
     * receives the token, the leaf or the cookie. */
    void      (*log)(u32 level, const char *text, u64 a, u64 b, u64 c);
} HV_PLAT;

/* The driver's table (src/core/plat_km.c). */
extern const HV_PLAT g_hv_plat_km;

#endif /* ALETHEIA_HV_PLAT_H */
