/*
 * core/plat_km.c -- the kernel implementation of HV_PLAT (hv/plat.h).
 *
 * Owner: C (core). Class: PASSIVE. The only file besides src/driver.c, src/ioctl.c and
 * src/core/fatal.c that the new core lets call the kernel.
 *
 * HV-P1b SKELETON. Implemented, because DriverEntry and QUERY need them and they are
 * single calls: cpu_count, current_cpu, cpuid, rdtsc, log. Every other entry has its final
 * signature and reports HV_ERR_NOT_IMPLEMENTED (or NULL, or does nothing): allocation,
 * locks, run_on_cpu, ipi_all, random, phys_ranges, read_phys, set_unload_allowed, sleep_ms.
 * No entry is NULL, so core never needs a NULL check. HV-P4 writes the rest.
 */
#define HV_FILE_ID 23
#include <ntddk.h>
#include <intrin.h>
#include "hv/core.h"

/* HV_PROC_NUMBER is stored where 03 5.2 has a PROCESSOR_NUMBER. */
HV_STATIC_ASSERT(sizeof(HV_PROC_NUMBER) == sizeof(PROCESSOR_NUMBER));
HV_STATIC_ASSERT(HV_OFFSETOF(HV_PROC_NUMBER, group)  == FIELD_OFFSET(PROCESSOR_NUMBER, Group));
HV_STATIC_ASSERT(HV_OFFSETOF(HV_PROC_NUMBER, number) == FIELD_OFFSET(PROCESSOR_NUMBER, Number));
HV_STATIC_ASSERT(HV_PAGE_SIZE == PAGE_SIZE);

static void *km_alloc_pages(u32 pages, u32 flags, u32 cpu)
{
    HV_UNUSED(pages);
    HV_UNUSED(flags);
    HV_UNUSED(cpu);
    return HV_NULL;
}

static void km_free_pages(void *va, u32 pages, u32 flags)
{
    HV_UNUSED(va);
    HV_UNUSED(pages);
    HV_UNUSED(flags);
}

static u64 km_va_to_pa(const void *va)
{
    HV_UNUSED(va);
    return 0;
}

static u32 km_cpu_count(void)
{
    return (u32)KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS);
}

static u32 km_current_cpu(void)
{
    return (u32)KeGetCurrentProcessorNumberEx(NULL);
}

static HV_STATUS km_run_on_cpu(u32 cpu, u32 mode, HV_PLAT_CPU_FN *fn, void *ctx)
{
    HV_UNUSED(cpu);
    HV_UNUSED(mode);
    HV_UNUSED(fn);
    HV_UNUSED(ctx);
    return HV_ERR_NOT_IMPLEMENTED;
}

static void km_ipi_all(HV_PLAT_IPI_FN *fn, void *ctx)
{
    HV_UNUSED(fn);
    HV_UNUSED(ctx);
}

static void km_cpuid(u32 leaf, u32 subleaf, u32 regs[4])
{
    int r[4];

    __cpuidex(r, (int)leaf, (int)subleaf);
    regs[0] = (u32)r[0];
    regs[1] = (u32)r[1];
    regs[2] = (u32)r[2];
    regs[3] = (u32)r[3];
}

static u64 km_rdtsc(void)
{
    return __rdtsc();
}

static HV_STATUS km_lock_create(u32 kind, void **lock)
{
    HV_UNUSED(kind);
    *lock = HV_NULL;
    return HV_ERR_NOT_IMPLEMENTED;
}

static void km_lock_destroy(void *lock)
{
    HV_UNUSED(lock);
}

static void km_lock_acquire(void *lock)
{
    HV_UNUSED(lock);
}

static void km_lock_release(void *lock)
{
    HV_UNUSED(lock);
}

static HV_STATUS km_random(void *dst, u32 len)
{
    HV_UNUSED(dst);
    HV_UNUSED(len);
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS km_phys_ranges(HV_PHYS_RANGE *out, u32 cap, u32 *count)
{
    HV_UNUSED(out);
    HV_UNUSED(cap);
    *count = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}

static HV_STATUS km_read_phys(u64 pa, void *dst, u32 len)
{
    HV_UNUSED(pa);
    if (dst != HV_NULL && len != 0) {
        RtlZeroMemory(dst, len);
    }
    return HV_ERR_NOT_IMPLEMENTED;
}

static void km_set_unload_allowed(int allowed)
{
    HV_UNUSED(allowed);
}

static void km_sleep_ms(u32 ms)
{
    HV_UNUSED(ms);
}

static void km_log(u32 level, const char *text, u64 a, u64 b, u64 c)
{
    ULONG kd_level = (level == HV_LOG_ERROR) ? DPFLTR_ERROR_LEVEL : DPFLTR_INFO_LEVEL;

#if !DBG
    if (level == HV_LOG_TRACE) {
        return;
    }
#endif
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, kd_level, "[aletheia-hv] %s %llx %llx %llx\n", text, a, b, c);
}

const HV_PLAT g_hv_plat_km = {
    HV_PLAT_ABI,
    sizeof(HV_PLAT),
    km_alloc_pages,
    km_free_pages,
    km_va_to_pa,
    km_cpu_count,
    km_current_cpu,
    km_run_on_cpu,
    km_ipi_all,
    km_cpuid,
    km_rdtsc,
    km_lock_create,
    km_lock_destroy,
    km_lock_acquire,
    km_lock_release,
    km_random,
    km_phys_ranges,
    km_read_phys,
    km_set_unload_allowed,
    km_sleep_ms,
    km_log
};
