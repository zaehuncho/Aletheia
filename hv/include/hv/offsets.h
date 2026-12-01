/*
 * hv/offsets.h -- the row type of the layout tables (design/03-architecture.md 3.4;
 * design/08-build-plan.md 1.1 item 2).
 *
 * Owner: C (core). Class: PURE. Frozen at M0.
 *
 * Each role keeps one offset source that lists, by the name the assembly uses, every
 * structure offset, size and constant of the structures that role owns:
 *     src/core/offsets_core.c   (C)   g_hv_offsets_core
 *     src/intel/vmx_offsets.c   (I)   g_hv_offsets_intel
 *     src/amd/svm_offsets.c     (A)   g_hv_offsets_amd
 * Each source defines its table only when HV_OFFSETS_BUILD is defined, so the tables are
 * not part of the driver image.
 * tools/gen_asm_offsets.c (T) links the three and prints either the assembly include
 * (NAME EQU value, rows with HV_OFFF_ASM) or the golden layout (every row). The golden
 * output is compared with tests/data/layout.golden, so a layout change is a visible diff
 * that a reviewer approves by updating that file (07 2.2 item 10).
 * No assembly file may define a structure offset by hand once it includes the generated
 * file; the legacy GR_ and LC_ equates in src/x86/asm_offsets.inc go away with the legacy
 * assembly.
 */
#ifndef ALETHEIA_HV_OFFSETS_H
#define ALETHEIA_HV_OFFSETS_H

#include "hv/types.h"
#include "hv/assert.h"

#define HV_OFFF_ASM         1u      /* emitted into the assembly include */

typedef struct _HV_OFFSET_ROW {
    const char *name;               /* symbol, unique across all three tables */
    u64         value;
    const char *what;               /* the C expression the value comes from */
    u32         flags;              /* HV_OFFF_* */
    u32         reserved;
} HV_OFFSET_ROW;

/* Offset of a member, for the assembly. */
#define HV_ROW_OFF(sym, type, member)   { #sym, HV_OFFSETOF(type, member), "offsetof(" #type ", " #member ")", HV_OFFF_ASM, 0 }
/* Size of a type, for the assembly. */
#define HV_ROW_SIZE(sym, type)          { #sym, sizeof(type), "sizeof(" #type ")", HV_OFFF_ASM, 0 }
/* A constant the assembly needs. */
#define HV_ROW_CONST(sym, value)        { #sym, (u64)(value), #value, HV_OFFF_ASM, 0 }
/* The same three, recorded in the golden layout only. */
#define HV_ROW_OFF_G(sym, type, member) { #sym, HV_OFFSETOF(type, member), "offsetof(" #type ", " #member ")", 0, 0 }
#define HV_ROW_SIZE_G(sym, type)        { #sym, sizeof(type), "sizeof(" #type ")", 0, 0 }
#define HV_ROW_CONST_G(sym, value)      { #sym, (u64)(value), #value, 0, 0 }

extern const HV_OFFSET_ROW g_hv_offsets_core[];
extern const u32           g_hv_offsets_core_count;
extern const HV_OFFSET_ROW g_hv_offsets_intel[];
extern const u32           g_hv_offsets_intel_count;
extern const HV_OFFSET_ROW g_hv_offsets_amd[];
extern const u32           g_hv_offsets_amd_count;

#endif /* ALETHEIA_HV_OFFSETS_H */
