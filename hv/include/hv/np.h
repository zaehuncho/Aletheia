/*
 * hv/np.h -- the shared nested-page tree (03 5.5) and the types its builders consume.
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 * One tree for the whole machine, identity mapped (GPA == host PA). Core owns the structure
 * and the algorithms (src/core/np.c); each backend owns only the bit layout of an entry
 * (HV_NP_FORMAT, hv/backend.h). This header does not include hv/backend.h: backend.h
 * includes this one.
 */
#ifndef ALETHEIA_HV_NP_H
#define ALETHEIA_HV_NP_H

#include "hv/types.h"
#include "hv/assert.h"
#include "hv/status.h"
#include "hv/plat.h"

struct _HV_NP_FORMAT;       /* hv/backend.h */
struct _HV_BACKEND_PLAN;    /* hv/backend.h */

/* ====================================================================================== */
/*  Memory types (03 4.4). The values are the architectural encodings shared by MTRR, PAT  */
/*  and the EPT memory-type field (0, 1, 4, 5, 6), so no translation table exists.         */
/* ====================================================================================== */
#define HV_MT_UC            0u
#define HV_MT_WC            1u
#define HV_MT_WT            4u
#define HV_MT_WP            5u
#define HV_MT_WB            6u
#define HV_MT_IS_LEGAL(t)   ((t) == HV_MT_UC || (t) == HV_MT_WC || (t) == HV_MT_WT || (t) == HV_MT_WP || (t) == HV_MT_WB)

/* Memory-type map (M0-1; 04 9.3). Produced by the Intel backend from the MTRRs and handed
 * to hv_np_build through ops->memtype_map. AMD has none (the op returns NULL and every leaf
 * is built with HV_MT_WB, which the NPT format ignores). */
#define HV_MEMTYPE_MAP_CAP  1024u
typedef struct _HV_MEMTYPE_IV {
    u64 start;                          /* first byte, inclusive */
    u64 end;                            /* one past the last byte; start < end */
    u8  type;                           /* HV_MT_* */
    u8  reserved[7];
} HV_MEMTYPE_IV;
typedef struct _HV_MEMTYPE_MAP {
    u32 n;                              /* intervals in use, <= cap */
    u32 cap;                            /* HV_MEMTYPE_MAP_CAP */
    u8  default_type;                   /* HV_MT_* of an address that lies in no interval */
    u8  reserved[7];
    HV_MEMTYPE_IV iv[HV_MEMTYPE_MAP_CAP];   /* sorted by start, non-overlapping, adjacent intervals have different types */
} HV_MEMTYPE_MAP;
HV_STATIC_ASSERT(sizeof(HV_MEMTYPE_IV) == 24);
HV_STATIC_ASSERT(sizeof(HV_MEMTYPE_MAP) == 16 + 24 * HV_MEMTYPE_MAP_CAP);

/* ====================================================================================== */
/*  The physical pages the hypervisor itself owns (06 6.2). Built at START as each object  */
/*  is allocated; read by the root reader, by READ_GPA and (stage 7) by the tree builder.  */
/* ====================================================================================== */
#define HV_PCLASS_H         1u          /* hardware and root only */
#define HV_PCLASS_R         2u          /* root writes, the guest only reads */
#define HV_PCLASS_G         3u          /* control plane and root both write */
#define HV_PCLASS_IMAGE     4u          /* the driver image */
#define HV_PCLASS_ZERO      5u          /* the one all-zero page that class H aliases to */

/* What the page holds; diagnostic only (P1 of HV_FATAL_HV_PAGE_TOUCHED). */
#define HV_POBJ_VCPU_RCB        1u
#define HV_POBJ_VCPU_ROOT       2u
#define HV_POBJ_VCPU_CTL        3u
#define HV_POBJ_HOST_STACK      4u
#define HV_POBJ_IST_STACK       5u
#define HV_POBJ_HOST_IMAGE      6u
#define HV_POBJ_HOST_AS         7u
#define HV_POBJ_FATAL_STACK     8u
#define HV_POBJ_FLIGHT          9u
#define HV_POBJ_RING            10u
#define HV_POBJ_RING_CTL        11u
#define HV_POBJ_NP_TABLE        12u
#define HV_POBJ_NP_POOL         13u
#define HV_POBJ_PAGE_MAP        14u
#define HV_POBJ_RAM_TABLE       15u
#define HV_POBJ_GLOBAL          16u
#define HV_POBJ_ZERO            17u
#define HV_POBJ_BACKEND_CPU     32u     /* VMXON region, VMCS; VMCB, host VMCB, safe VMCB, HSAVE */
#define HV_POBJ_BACKEND_GLOBAL  33u     /* MSR bitmap, I/O bitmaps; MSRPM, IOPM */
#define HV_POBJ_BACKEND_PRIVATE 34u     /* HV_VMX_CPU / HV_SVM_CPU and other backend bookkeeping */
#define HV_POBJ_ANALYSIS        48u     /* 48..63: analysis objects, numbered by owner L */

typedef struct _HV_PA_ENT {
    u64 pa;                             /* page aligned */
    u32 pages;
    u8  cls;                            /* HV_PCLASS_* */
    u8  object;                         /* HV_POBJ_* */
    u16 reserved;
} HV_PA_ENT;
HV_STATIC_ASSERT(sizeof(HV_PA_ENT) == 16);

typedef struct _HV_PA_SET {
    HV_PA_ENT *ent;                     /* sorted by pa, non-overlapping */
    u32 count;
    u32 capacity;
    u32 ent_pages;                      /* pages of the `ent` allocation */
    u32 reserved;
} HV_PA_SET;

/* ====================================================================================== */
/*  The tree                                                                               */
/* ====================================================================================== */
typedef struct _HV_NP_PAGE_ENT { u64 pa; void *va; } HV_NP_PAGE_ENT;
typedef struct _HV_NP_PAGE_MAP {        /* PA -> VA of every table page we own (03 5.5) */
    HV_NP_PAGE_ENT *slot;               /* open addressing; pa == 0 marks an empty slot */
    u32 capacity;                       /* power of two */
    u32 count;
    u32 slot_pages;                     /* pages of the `slot` allocation */
    u32 reserved;
} HV_NP_PAGE_MAP;

typedef struct _HV_NP_POOL {            /* table pages reserved for splits; control plane only */
    void **page;                        /* `capacity` zeroed table pages, each also in HV_NP_PAGE_MAP */
    u32 capacity;                       /* split_pool_pages */
    u32 next;                           /* index of the next unused page */
    u32 list_pages;                     /* pages of the `page` allocation */
    u32 reserved;
} HV_NP_POOL;

#define HV_NP_LEVELS            4u
#define HV_NP_LEVEL_4K          1u
#define HV_NP_LEVEL_2M          2u
#define HV_NP_LEVEL_1G          3u
#define HV_NP_COVERAGE_MAX      (1ull << 48)
#define HV_NP_COVERAGE_2M_ONLY  (512ull << 30)      /* 03 5.5: 2 MiB leaves cover [0, 512 GiB) */

typedef struct _HV_NP {
    u64   root_pa;                      /* PML4; the same EPTP / nested CR3 on every CPU */
    u64   root_value;                   /* fmt->root_value(root_pa) */
    u64   coverage_bytes;               /* mapped extent; an access above it is HV_FATAL_NP_UNRESOLVED */
    void *root_va;
    const struct _HV_NP_FORMAT *fmt;
    const HV_MEMTYPE_MAP *memtype;      /* NULL on AMD */
    u64   enabled_features;             /* plan.enabled_features, passed to fmt->entry_with_perm (M0-2) */
    u32   leaf_max_level;               /* HV_NP_LEVEL_1G or HV_NP_LEVEL_2M */
    u32   reserved;
    HV_NP_PAGE_MAP pages;
    HV_NP_POOL     pool;
    HV_PA_SET      holes;               /* the set of 06 6.2, carried from the start (03 5.5) */
} HV_NP;

/* ---- src/core/np.c (PURE unless stated). HV-P1b: declared; bodies in HV-P4. ---- */

/* Build the identity tree: RWX leaves at the largest level the plan allows, memory types
 * from `memtype`, `pool_pages` spare table pages. Coverage is plan->np_coverage_bytes.
 * Fails with HV_ERR_CAP_UNAVAILABLE if a RAM range ends above the coverage and with
 * HV_ERR_NO_RESOURCES if an allocation fails; on failure nothing stays allocated and *np is
 * zeroed. */
HV_STATUS hv_np_build(const HV_PLAT *plat,
                      const struct _HV_NP_FORMAT *fmt,
                      const struct _HV_BACKEND_PLAN *plan,
                      const HV_MEMTYPE_MAP *memtype,
                      const HV_PHYS_RANGE *ram, u32 n_ram,
                      u32 pool_pages,
                      HV_NP *np);
void      hv_np_free(const HV_PLAT *plat, HV_NP *np);

/* Read-only walk. Fills e[0] with the PML4 entry and up to e[3] with the level-1 entry and
 * returns how many entries were read (1..4); the last one read is not present or is a leaf.
 * 0 if the tree does not exist or gpa is above the coverage. Root-safe: no allocation, no
 * call out, every child address resolved through the page map. */
u32       hv_np_walk(const HV_NP *np, u64 gpa, u64 e[4]);
/* The same walk on the session tree, for misconfiguration records (M0-12). ROOT. */
u32       hv_np_walk_entries(u64 gpa, u64 e[4]);

/* Split the leaf that maps gpa until gpa is mapped at `to_level` (HV_NP_LEVEL_2M or _4K).
 * Children inherit permission and per-4 KiB memory type; the parent entry is replaced by one
 * 64-bit store after the child table is complete. Control plane only (03 5.5). No-op if
 * already split. HV_ERR_NO_RESOURCES when the pool is empty, with nothing changed. */
HV_STATUS hv_np_split(HV_NP *np, u64 gpa, u32 to_level);
/* Set the permission (HV_PERM_* mask, 0 allowed) of the 4 KiB page at gpa, which must
 * already be mapped by a level-1 leaf (HV_ERR_WRONG_STATE otherwise). One aligned 64-bit
 * store. *tightened is set to 1 when a permission was removed, so the caller runs the epoch
 * protocol of 03 5.6. Root-safe: the lazy path calls it. */
HV_STATUS hv_np_set_perm(HV_NP *np, u64 gpa, u32 perm, u32 *tightened);
/* Permission of the mapping of gpa and the level it is mapped at; HV_ERR_INVALID_ARG above
 * the coverage. Root-safe. */
HV_STATUS hv_np_get_perm(const HV_NP *np, u64 gpa, u32 *perm, u32 *level);

/* ---- the physical set (src/core/pa_set.c, PURE; HV-P4) ---- */
HV_STATUS hv_pa_set_init(const HV_PLAT *plat, HV_PA_SET *set, u32 capacity);
void      hv_pa_set_free(const HV_PLAT *plat, HV_PA_SET *set);
/* Insert [pa, pa + pages * 4096). HV_ERR_INVALID_ARG on overlap or misalignment,
 * HV_ERR_NO_RESOURCES when the set is full. */
HV_STATUS hv_pa_set_insert(HV_PA_SET *set, u64 pa, u32 pages, u32 cls, u32 object);
/* Entry containing pa, or NULL. Root-safe (binary search). */
const HV_PA_ENT *hv_pa_set_find(const HV_PA_SET *set, u64 pa);
/* 1 if [pa, pa + len) touches any entry. Root-safe. */
int       hv_pa_set_intersects(const HV_PA_SET *set, u64 pa, u64 len);

#endif /* ALETHEIA_HV_NP_H */
