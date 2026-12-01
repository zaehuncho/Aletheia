/*
 * core/np.c -- the shared nested-page tree: build, walk, split, permission change
 * (design/03-architecture.md 5.5).
 *
 * Owner: C (core). Class: PURE.
 *
 * HV-P1b SKELETON: final signatures. Builders and mutators return HV_ERR_NOT_IMPLEMENTED
 * and leave their outputs zeroed; the walks report that there is no tree. HV-P4 writes the
 * bodies (and src/core/pa_set.c and src/core/pt_build.c, which are declared only).
 */
#define HV_FILE_ID 21
#include "hv/core.h"

HV_STATUS hv_np_build(const HV_PLAT *plat,
                      const HV_NP_FORMAT *fmt,
                      const HV_BACKEND_PLAN *plan,
                      const HV_MEMTYPE_MAP *memtype,
                      const HV_PHYS_RANGE *ram, u32 n_ram,
                      u32 pool_pages,
                      HV_NP *np)
{
    HV_UNUSED(plat);
    HV_UNUSED(fmt);
    HV_UNUSED(plan);
    HV_UNUSED(memtype);
    HV_UNUSED(ram);
    HV_UNUSED(n_ram);
    HV_UNUSED(pool_pages);
    hv_memset(np, 0, sizeof(*np));
    return HV_ERR_NOT_IMPLEMENTED;
}

void hv_np_free(const HV_PLAT *plat, HV_NP *np)
{
    HV_UNUSED(plat);
    HV_UNUSED(np);
}

u32 hv_np_walk(const HV_NP *np, u64 gpa, u64 e[4])
{
    HV_UNUSED(np);
    HV_UNUSED(gpa);
    e[0] = 0;
    e[1] = 0;
    e[2] = 0;
    e[3] = 0;
    return 0;
}

u32 hv_np_walk_entries(u64 gpa, u64 e[4])
{
    return hv_np_walk(&g_hv.np, gpa, e);
}

HV_STATUS hv_np_split(HV_NP *np, u64 gpa, u32 to_level)
{
    HV_UNUSED(np);
    HV_UNUSED(gpa);
    HV_UNUSED(to_level);
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_np_set_perm(HV_NP *np, u64 gpa, u32 perm, u32 *tightened)
{
    HV_UNUSED(np);
    HV_UNUSED(gpa);
    HV_UNUSED(perm);
    *tightened = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}

HV_STATUS hv_np_get_perm(const HV_NP *np, u64 gpa, u32 *perm, u32 *level)
{
    HV_UNUSED(np);
    HV_UNUSED(gpa);
    *perm = 0;
    *level = 0;
    return HV_ERR_NOT_IMPLEMENTED;
}
