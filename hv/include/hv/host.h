/*
 * hv/host.h -- the host environment root runs in: private address space, host stacks,
 * private descriptor tables (03 section 6 as corrected by the reviewer).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 * Decisions that shape this file: M0-5 (the descriptor image is two pages), M0-21 (three IST
 * stacks, each with {v, magic} at the top; no stub reads GS), M0-22 (direct map and stack
 * aliases in fixed lower-half slots), M0-23 (32 KiB fatal guest stack).
 *
 * Naming. 03 5.2 uses HV_HOST_CPU for the member `host` of HV_VCPU (pointers and values the
 * launch and exit paths read), and M0-5 uses the same name for the two-page table image.
 * Here HV_HOST_CPU is the member of HV_VCPU and the two-page image is HV_HOST_IMAGE.
 */
#ifndef ALETHEIA_HV_HOST_H
#define ALETHEIA_HV_HOST_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/plat.h"
#include "x86/x86_desc.h"

struct _HV_VCPU;

/* ====================================================================================== */
/*  Private host address space (03 6.1; M0-22)                                             */
/* ====================================================================================== */
/* PML4 of the private address space:
 *   0x000          empty (a NULL or small-offset dereference in root faults)
 *   0x001          slot L: host stack aliases
 *   0x002..0x07F   empty
 *   0x080..0x0FF   slot K: physical direct map, K_BASE + pa -> pa, 2 MiB leaves
 *   0x100..0x1FF   copied from the System process PML4 (kernel half, shared lower levels)
 * Every K and L entry is supervisor, no-execute, not global. */
#define HV_PML4_SLOT_L          0x001u
#define HV_PML4_SLOT_K_FIRST    0x080u
#define HV_PML4_SLOT_K_LAST     0x0FFu
#define HV_PML4_KERNEL_FIRST    0x100u
#define HV_L_BASE               0x0000008000000000ull   /* slot 1 */
#define HV_K_BASE               0x0000400000000000ull   /* slot 0x80 */
#define HV_HOST_PA_LIMIT        (1ull << 46)            /* START refuses RAM at or above this (M0-22) */
HV_STATIC_ASSERT(HV_L_BASE == ((u64)HV_PML4_SLOT_L << 39));
HV_STATIC_ASSERT(HV_K_BASE == ((u64)HV_PML4_SLOT_K_FIRST << 39));
HV_STATIC_ASSERT(((u64)(HV_PML4_SLOT_K_LAST - HV_PML4_SLOT_K_FIRST + 1) << 39) == HV_HOST_PA_LIMIT);

/* ====================================================================================== */
/*  Host stack (03 6.2)                                                                    */
/* ====================================================================================== */
/* One contiguous allocation of HV_HOST_STACK_PAGES per processor. Page 0 is the guard: it is
 * allocated but not mapped in the alias. Pages 1..8 are the stack (32 KiB). In slot L the
 * allocation of processor i starts at HV_HOST_STACK_ALIAS(i); the page after each
 * allocation is left unmapped as well, so consecutive stacks are separated by two
 * not-present pages. Because the geometry is fixed, a stack address identifies its
 * processor: index = (rsp - HV_L_BASE) / HV_HOST_STACK_STRIDE. */
#define HV_HOST_STACK_PAGES     9u
#define HV_HOST_STACK_BYTES     (8u * HV_PAGE_SIZE)                     /* usable */
#define HV_HOST_STACK_STRIDE    ((u64)(HV_HOST_STACK_PAGES + 1u) * HV_PAGE_SIZE)
#define HV_HOST_STACK_ALIAS(i)  (HV_L_BASE + (u64)(i) * HV_HOST_STACK_STRIDE)
#define HV_HOST_STACK_TOP(i)    (HV_HOST_STACK_ALIAS(i) + (u64)HV_HOST_STACK_PAGES * HV_PAGE_SIZE)
HV_STATIC_ASSERT((u64)HV_CPU_HARD_LIMIT * HV_HOST_STACK_STRIDE <= (1ull << 39));   /* all aliases fit in slot L */

/* The 16 bytes at the top of the host stack. HOST_RSP (Intel VMCS field; AMD: RSP at VMRUN)
 * is the address of this block, so at the first instruction of root [rsp] is the VCPU and
 * [rsp + 8] is `aux`. Nothing else is needed to find the processor (03 8.2). */
typedef struct _HV_HOST_TOP {
    struct _HV_VCPU *v;             /* 0x00 written by core at create */
    u64 aux;                        /* 0x08 written by the backend in cpu_create: guest VMCB PA on AMD, 0 on Intel */
} HV_HOST_TOP;
HV_STATIC_ASSERT(sizeof(HV_HOST_TOP) == 16);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_TOP, v)   == 0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_TOP, aux) == 8);
#define HV_HOST_RSP(i)          (HV_HOST_STACK_TOP(i) - sizeof(HV_HOST_TOP))

/* ====================================================================================== */
/*  IST stacks (03 6.3; M0-21)                                                             */
/* ====================================================================================== */
/* Three per processor, each its own HV_IST_SIZE block aligned to HV_IST_SIZE, at a plain
 * kernel address (valid under any CR3). The top 16 bytes of each hold HV_IST_TOP. A stub
 * computes top = (rsp | (HV_IST_SIZE - 1)) - 15, checks the magic, and only then uses v.
 * A wrong magic means the processor was on a foreign TSS: last-resort path (03 11.3 step 6). */
#define HV_IST_SIZE             0x2000u
#define HV_IST_COUNT            3u
#define HV_IST_FAULT            1u      /* IST1: every vector not listed below */
#define HV_IST_NMI              2u      /* IST2: vector 2 */
#define HV_IST_ABORT            3u      /* IST3: #DF (8) and #MC (18) */
#define HV_IST_MAGIC            0x5453494C41564821ull   /* "!HVALIST" as stored in memory */
typedef struct _HV_IST_TOP {
    struct _HV_VCPU *v;             /* 0x00 */
    u64 magic;                      /* 0x08 HV_IST_MAGIC */
} HV_IST_TOP;
HV_STATIC_ASSERT(sizeof(HV_IST_TOP) == 16);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_IST_TOP, v)     == 0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_IST_TOP, magic) == 8);
HV_STATIC_ASSERT((HV_IST_SIZE & (HV_IST_SIZE - 1u)) == 0);
/* Value loaded into the TSS IST slot for a stack whose block starts at `base`: the address
 * of its HV_IST_TOP, which is 16-byte aligned. */
#define HV_IST_RSP(base)        ((u64)(base) + HV_IST_SIZE - sizeof(HV_IST_TOP))

/* Stack the fatal path gives to KeBugCheckEx in the prepared guest context (03 11.3). */
#define HV_FATAL_STACK_PAGES    8u      /* 32 KiB (M0-23) */

/* ====================================================================================== */
/*  Private descriptor tables (03 6.3; M0-5)                                               */
/* ====================================================================================== */
/* Two pages at a plain kernel address. Page 0 is the IDT. Page 1 holds the GDT and the TSS.
 * The GDT is HV_HOST_GDT_BYTES long so that the private code, data and task descriptors can
 * sit at the same selector values the guest kernel uses (03 6.3: an interrupt frame built
 * in the devirtualize tail must stay valid across the GDT switch; AMD #VMEXIT reloads
 * CS/SS/DS/ES from the host GDT by selector). START refuses a guest selector that does not
 * fit (HV_ERR_CAP_UNAVAILABLE). */
#define HV_HOST_GDT_BYTES       0xE00u
typedef struct _HV_HOST_IMAGE {
    X86_IDT_GATE64 idt[256];                    /* 0x0000 */
    u8             gdt[HV_HOST_GDT_BYTES];      /* 0x1000 */
    X86_TSS64      tss;                         /* 0x1E00 */
    u8             reserved[0x200 - sizeof(X86_TSS64)]; /* 0x1E68 */
} HV_HOST_IMAGE;
HV_STATIC_ASSERT(sizeof(HV_HOST_IMAGE) == 2 * HV_PAGE_SIZE);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_IMAGE, idt) == 0x0000);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_IMAGE, gdt) == 0x1000);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_IMAGE, tss) == 0x1E00);
/* Largest selector whose 16-byte descriptor still fits in the private GDT. */
#define HV_HOST_SELECTOR_MAX    (HV_HOST_GDT_BYTES - 16u)

/* ====================================================================================== */
/*  HV_VCPU.host                                                                           */
/* ====================================================================================== */
/* Written by src/core/host_cpu.c before the processor is enabled; read-only afterwards.
 * The three selector values are read on the processor itself, under affinity, when its
 * tables are built (03 6.3: read them live, do not assume 0x10 / 0x18 / 0x40);
 * ops->cpu_launch asserts that the live selectors still equal them.
 * The first block is what the vendor assembly reads; its offsets are in the layout golden
 * file under V_HOST_*. */
typedef struct _HV_HOST_CPU {
    u64 cr3;                        /* 0x00 private PML4 PA, PCID field 0, bit 63 clear (copy of HV_HOST_AS.cr3) */
    u64 rsp_top;                    /* 0x08 address of HV_HOST_TOP in the slot-L alias: the HOST_RSP value */
    PSEUDO_DESCRIPTOR_64 gdtr;      /* 0x10 limit and plain kernel address of the private GDT */
    u8  pad0[6];
    PSEUDO_DESCRIPTOR_64 idtr;      /* 0x20 private IDT */
    u8  pad1[6];
    u16 cs;                         /* 0x30 private code selector: the value of the kernel CS of the guest, RPL 0 */
    u16 ss;                         /* 0x32 private data selector: the value of the kernel SS of the guest; also loaded into DS and ES */
    u16 tr;                         /* 0x34 private task selector: the value of the TR of the guest */
    u16 pad2;
    /* ---- not read by assembly ---- */
    u64 stack_top;                  /* 0x38 slot-L address one past the stack; rsp_top + 16 */
    u64 stack_alias;                /* 0x40 slot-L address of the guard page: HV_HOST_STACK_ALIAS(index) */
    void *stack_va;                 /* 0x48 plain kernel address of the 9-page allocation (never executed on) */
    u64 stack_pa;                   /* 0x50 */
    HV_HOST_IMAGE *image;           /* 0x58 */
    u64 image_pa;                   /* 0x60 */
    u64 tss_base;                   /* 0x68 &image->tss */
    void *ist_va[HV_IST_COUNT];     /* 0x70 base of each IST block, index 0 = IST1 */
    void *fatal_stack_va;           /* 0x88 base of the fatal guest stack */
    u64 fatal_guest_stack_top;      /* 0x90 RSP the fatal thunk starts with: 16-byte aligned minus 8 */
    u64 reserved;                   /* 0x98 */
} HV_HOST_CPU;
HV_STATIC_ASSERT(sizeof(HV_HOST_CPU) == 0xA0);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, cr3)     == 0x00);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, rsp_top) == 0x08);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, gdtr)    == 0x10);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, idtr)    == 0x20);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, cs)      == 0x30);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, ss)      == 0x32);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, tr)      == 0x34);
HV_STATIC_ASSERT(HV_OFFSETOF(HV_HOST_CPU, stack_top) == 0x38);

/* ====================================================================================== */
/*  HV_GLOBAL.host_as                                                                      */
/* ====================================================================================== */
typedef struct _HV_HOST_AS {
    u64   cr3;                      /* PML4 PA with PCID 0 and bit 63 clear */
    void *pml4_va;
    HV_PHYS_RANGE *ram;             /* exact RAM ranges, sorted; the bounds table of hv_host_read_phys */
    u32   n_ram;
    u32   ram_pages;                /* pages of the `ram` allocation */
    void **table;                   /* every page-table page this address space owns (PML4 included) */
    u32   n_table;
    u32   table_list_pages;         /* pages of the `table` allocation */
    u64   system_pml4_pa;           /* the System PML4 the kernel half was copied from (drift audit) */
} HV_HOST_AS;

/* One host stack to alias into slot L. */
typedef struct _HV_PT_STACK {
    u64 pa;                         /* physical address of the 9-page allocation */
    u32 cpu;                        /* dense processor index */
    u32 reserved;
} HV_PT_STACK;

/* src/core/pt_build.c (PURE; HV-P4). Build the private address space from a copy of the
 * System PML4 page, the RAM ranges and the host stacks. Fails with HV_ERR_CAP_UNAVAILABLE if
 * a RAM range ends at or above HV_HOST_PA_LIMIT, HV_ERR_NO_RESOURCES on allocation failure;
 * on failure nothing stays allocated. */
HV_STATUS hv_pt_build(const HV_PLAT *plat,
                      const u64 system_pml4[512], u64 system_pml4_pa,
                      const HV_PHYS_RANGE *ram, u32 n_ram,
                      const HV_PT_STACK *stacks, u32 n_stacks,
                      HV_HOST_AS *out);
void      hv_pt_free(const HV_PLAT *plat, HV_HOST_AS *as);

/* ROOT (03 4.5; contract in 06 3.6). The only way root reads guest-physical memory: a copy
 * from the direct map after checking that [pa, pa + len) lies in one RAM range and touches
 * no page of the session physical set. len <= 4096; at most 8 calls and 16 KiB per exit
 * (counted in v). Any failure zero-fills dst and returns a status; it is never fatal.
 * 03 4.5 gives this function three parameters; the per-exit budget of 06 3.6 needs the
 * VCPU, so it is the first one. */
HV_STATUS hv_host_read_phys(struct _HV_VCPU *v, u64 pa, void *dst, u32 len);
#define HV_READ_PHYS_MAX_LEN        4096u
#define HV_READ_PHYS_MAX_CALLS      8u
#define HV_READ_PHYS_MAX_BYTES      16384u

#endif /* ALETHEIA_HV_HOST_H */
