/*
 * x86/x86_desc.h -- descriptor-table layouts and the assembly helpers that read them.
 *
 * Owner: C (core). Class: PURE. Frozen at M0. Shared by both backends and by core
 * (design/03-architecture.md 3.2, 3.3).
 *
 * PSEUDO_DESCRIPTOR_64 comes from the old arch.h and GDT_DESCRIPTOR_64 from the old vmcs.c,
 * both unchanged. The IDT gate and the TSS are new (the private host tables of 03 6.3).
 * Layouts are the architectural ones, written from memory of the Intel SDM Vol 3A
 * (chapters 3, 6 and 8) and the AMD APM Vol 2: unverified against the manuals.
 */
#ifndef ALETHEIA_HV_X86_DESC_H
#define ALETHEIA_HV_X86_DESC_H

#include "hv/types.h"
#include "hv/assert.h"

#pragma pack(push, 1)

/* A raw GDT/IDT descriptor as loaded by SGDT/SIDT (10-byte pseudo-descriptor). */
typedef struct _PSEUDO_DESCRIPTOR_64 {
    u16 limit;
    u64 base;
} PSEUDO_DESCRIPTOR_64;

/* 16-byte IA-32e system-descriptor image; the low 8 bytes are an ordinary descriptor. */
typedef struct _GDT_DESCRIPTOR_64 {
    u16 limit_low;      /* Limit 15:0. */
    u16 base_low;       /* Base 15:0. */
    u8  base_mid;       /* Base 23:16. */
    u8  access;         /* Type, S, DPL, P. */
    u8  gran;           /* Limit 19:16, AVL, L, D/B, G. */
    u8  base_high;      /* Base 31:24. */
    u32 base_upper;     /* Base 63:32 (system descriptors only). */
    u32 reserved;       /* Zero (system descriptors only). */
} GDT_DESCRIPTOR_64;

/* 64-bit interrupt or trap gate. */
typedef struct _X86_IDT_GATE64 {
    u16 offset_low;     /* Handler 15:0. */
    u16 selector;       /* Code segment selector. */
    u8  ist;            /* Bits 2:0 = IST index (0 = none); bits 7:3 zero. */
    u8  type_attr;      /* Type (0xE interrupt gate), DPL, P. */
    u16 offset_mid;     /* Handler 31:16. */
    u32 offset_high;    /* Handler 63:32. */
    u32 reserved;
} X86_IDT_GATE64;

/* 64-bit task-state segment. */
typedef struct _X86_TSS64 {
    u32 reserved0;
    u64 rsp[3];         /* RSP0..RSP2 */
    u64 reserved1;
    u64 ist[7];         /* IST1..IST7 */
    u64 reserved2;
    u16 reserved3;
    u16 iomap_base;
} X86_TSS64;

#pragma pack(pop)

HV_STATIC_ASSERT(sizeof(PSEUDO_DESCRIPTOR_64) == 10);
/* SGDT/SIDT in 64-bit mode store a 2-byte limit followed by an 8-byte base (SDM Vol 2B). */
HV_STATIC_ASSERT(HV_OFFSETOF(PSEUDO_DESCRIPTOR_64, limit) == 0);
HV_STATIC_ASSERT(HV_OFFSETOF(PSEUDO_DESCRIPTOR_64, base)  == 2);
HV_STATIC_ASSERT(sizeof(GDT_DESCRIPTOR_64) == 16);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, base_low)   == 2);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, base_mid)   == 4);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, access)     == 5);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, gran)       == 6);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, base_high)  == 7);
HV_STATIC_ASSERT(HV_OFFSETOF(GDT_DESCRIPTOR_64, base_upper) == 8);
HV_STATIC_ASSERT(sizeof(X86_IDT_GATE64) == 16);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_IDT_GATE64, ist)         == 4);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_IDT_GATE64, type_attr)   == 5);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_IDT_GATE64, offset_mid)  == 6);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_IDT_GATE64, offset_high) == 8);
HV_STATIC_ASSERT(sizeof(X86_TSS64) == 0x68);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_TSS64, rsp)        == 0x04);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_TSS64, ist)        == 0x24);
HV_STATIC_ASSERT(HV_OFFSETOF(X86_TSS64, iomap_base) == 0x66);

/* Descriptor `access` byte and `gran` byte bits (unverified, from memory of SDM Vol 3A 3.4.5). */
#define X86_DESC_TYPE_MASK          0x0Fu
#define X86_DESC_ACCESSED           0x01u   /* code/data: accessed bit (set in every private descriptor, 03 15.3 item 4) */
#define X86_DESC_S                  0x10u   /* 1 = code or data, 0 = system */
#define X86_DESC_DPL_SHIFT          5
#define X86_DESC_P                  0x80u
#define X86_DESC_TYPE_CODE_XR       0x0Au   /* execute/read code */
#define X86_DESC_TYPE_DATA_RW       0x02u   /* read/write data */
#define X86_DESC_TYPE_TSS_AVAIL     0x09u   /* available 64-bit TSS */
#define X86_DESC_TYPE_TSS_BUSY      0x0Bu   /* busy 64-bit TSS */
#define X86_DESC_GRAN_L             0x20u   /* 64-bit code segment */
#define X86_DESC_GRAN_DB            0x40u
#define X86_DESC_GRAN_G             0x80u
#define X86_GATE_TYPE_INTERRUPT     0x8Eu   /* present, DPL 0, 64-bit interrupt gate */

/* Exception vectors the private IDT and the exit paths name. */
#define X86_VEC_DB      1u
#define X86_VEC_NMI     2u
#define X86_VEC_BP      3u
#define X86_VEC_UD      6u
#define X86_VEC_DF      8u
#define X86_VEC_GP      13u
#define X86_VEC_PF      14u
#define X86_VEC_MC      18u

/* ---- src/x86/asm_common.asm: readers kept from the old asm_x64.asm. Leaf functions,
 *      Windows x64 calling convention, no machine effect. ---- */
u16  asm_read_cs(void);
u16  asm_read_ss(void);
u16  asm_read_ds(void);
u16  asm_read_es(void);
u16  asm_read_fs(void);
u16  asm_read_gs(void);
u16  asm_read_tr(void);
u16  asm_read_ldtr(void);
void asm_read_gdtr(PSEUDO_DESCRIPTOR_64 *out);
void asm_read_idtr(PSEUDO_DESCRIPTOR_64 *out);
u64  asm_read_rflags(void);
/* LAR and LSL that report success separately (03 3.3). Return 1 and store the result when
 * the instruction set ZF (the selector is valid and visible), else return 0 and store 0.
 * *ar is the raw LAR result (access-rights bytes in bits 23:8). HV-P1b: declared only;
 * HV-P11 adds the bodies. The legacy code keeps using asm_read_seg_access_rights and
 * asm_read_seg_limit, which cannot report failure. */
int  asm_lar(u16 selector, u32 *ar);
int  asm_lsl(u16 selector, u32 *limit);

#endif /* ALETHEIA_HV_X86_DESC_H */
