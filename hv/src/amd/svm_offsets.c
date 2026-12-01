/*
 * amd/svm_offsets.c -- layout table of the structures role A owns (hv/offsets.h).
 *
 * Owner: A (AMD backend). Class: PURE. First version by the HV-P1 agent (08 HV-P1).
 * It lists the VMCB layout that exists today in include/amd/svm_defs.h, with the names
 * src/amd/asm_svm.asm will use for the fields it touches. HV-P7 adds
 * include/amd/svm_priv.h and appends the HV_SVM_CPU offsets (the SC_ symbols of
 * design/05-amd-backend.md 6.4).
 *
 * The numbers recorded in tests/data/layout.golden for these rows are what the header
 * produces today. They have not been compared with the AMD APM here: that is the job of the
 * independent layout suite (07 2.3, tests/data/vmcb_state_save_offsets.txt, HV-P9) and of
 * condition C5.
 */
#define HV_FILE_ID 97
#include "hv/types.h"
#include "hv/assert.h"
#include "hv/offsets.h"
#include "x86/arch.h"
#include "amd/svm_defs.h"
#include "amd/npt_defs.h"

/* The table exists only in the tool and test builds (HV_OFFSETS_BUILD, defined by
 * tests/run_p1b_checks.ps1 and later by build.ps1 for the generator). In the driver build
 * this file compiles to nothing: the table would be dead data, and its strings would put
 * the names of internal structures into the image. */
#ifdef HV_OFFSETS_BUILD
const HV_OFFSET_ROW g_hv_offsets_amd[] = {
    HV_ROW_SIZE(VMCB_SIZE,                  VMCB),
    HV_ROW_SIZE(VMCB_CONTROL_SIZE,          VMCB_CONTROL_AREA),
    HV_ROW_SIZE(VMCB_SAVE_SIZE,             VMCB_STATE_SAVE_AREA),
    HV_ROW_OFF(VMCB_SAVE,                   VMCB, state_save),
    /* control area */
    HV_ROW_OFF(VMCB_C_INTERCEPT_CR,         VMCB, control.intercept_cr),
    HV_ROW_OFF(VMCB_C_INTERCEPT_DR,         VMCB, control.intercept_dr),
    HV_ROW_OFF(VMCB_C_INTERCEPT_EXC,        VMCB, control.intercept_exceptions),
    HV_ROW_OFF(VMCB_C_INTERCEPT_W3,         VMCB, control.intercept_word3),
    HV_ROW_OFF(VMCB_C_INTERCEPT_W4,         VMCB, control.intercept_word4),
    HV_ROW_OFF(VMCB_C_INTERCEPT_W5,         VMCB, control.intercept_word5),
    HV_ROW_OFF(VMCB_C_IOPM_BASE_PA,         VMCB, control.iopm_base_pa),
    HV_ROW_OFF(VMCB_C_MSRPM_BASE_PA,        VMCB, control.msrpm_base_pa),
    HV_ROW_OFF(VMCB_C_TSC_OFFSET,           VMCB, control.tsc_offset),
    HV_ROW_OFF(VMCB_C_ASID,                 VMCB, control.asid),
    HV_ROW_OFF(VMCB_C_TLB_CONTROL,          VMCB, control.tlb_control),
    HV_ROW_OFF(VMCB_C_VINTR,                VMCB, control.vintr),
    HV_ROW_OFF(VMCB_C_INT_SHADOW,           VMCB, control.int_shadow),
    HV_ROW_OFF(VMCB_C_EXIT_CODE,            VMCB, control.exit_code),
    HV_ROW_OFF(VMCB_C_EXIT_INFO_1,          VMCB, control.exit_info_1),
    HV_ROW_OFF(VMCB_C_EXIT_INFO_2,          VMCB, control.exit_info_2),
    HV_ROW_OFF(VMCB_C_EXIT_INTINFO,         VMCB, control.exit_intinfo),
    HV_ROW_OFF(VMCB_C_NP_ENABLE,            VMCB, control.np_enable),
    HV_ROW_OFF(VMCB_C_EVENTINJ,             VMCB, control.eventinj),
    HV_ROW_OFF(VMCB_C_N_CR3,                VMCB, control.n_cr3),
    HV_ROW_OFF(VMCB_C_LBR_VIRT,             VMCB, control.lbr_virt_control),
    HV_ROW_OFF(VMCB_C_CLEAN,                VMCB, control.vmcb_clean),
    HV_ROW_OFF(VMCB_C_NRIP,                 VMCB, control.nrip),
    HV_ROW_OFF(VMCB_C_INSN_LEN,             VMCB, control.guest_insn_len),
    HV_ROW_OFF(VMCB_C_INSN_BYTES,           VMCB, control.guest_insn_bytes),
    /* state-save area, as offsets inside the area (the numbers the APM table gives) */
    HV_ROW_OFF(VMCB_S_ES,                   VMCB_STATE_SAVE_AREA, es),
    HV_ROW_OFF(VMCB_S_CS,                   VMCB_STATE_SAVE_AREA, cs),
    HV_ROW_OFF(VMCB_S_SS,                   VMCB_STATE_SAVE_AREA, ss),
    HV_ROW_OFF(VMCB_S_DS,                   VMCB_STATE_SAVE_AREA, ds),
    HV_ROW_OFF(VMCB_S_FS,                   VMCB_STATE_SAVE_AREA, fs),
    HV_ROW_OFF(VMCB_S_GS,                   VMCB_STATE_SAVE_AREA, gs),
    HV_ROW_OFF(VMCB_S_GDTR,                 VMCB_STATE_SAVE_AREA, gdtr),
    HV_ROW_OFF(VMCB_S_LDTR,                 VMCB_STATE_SAVE_AREA, ldtr),
    HV_ROW_OFF(VMCB_S_IDTR,                 VMCB_STATE_SAVE_AREA, idtr),
    HV_ROW_OFF(VMCB_S_TR,                   VMCB_STATE_SAVE_AREA, tr),
    HV_ROW_OFF(VMCB_S_CPL,                  VMCB_STATE_SAVE_AREA, cpl),
    HV_ROW_OFF(VMCB_S_EFER,                 VMCB_STATE_SAVE_AREA, efer),
    HV_ROW_OFF(VMCB_S_CR4,                  VMCB_STATE_SAVE_AREA, cr4),
    HV_ROW_OFF(VMCB_S_CR3,                  VMCB_STATE_SAVE_AREA, cr3),
    HV_ROW_OFF(VMCB_S_CR0,                  VMCB_STATE_SAVE_AREA, cr0),
    HV_ROW_OFF(VMCB_S_DR7,                  VMCB_STATE_SAVE_AREA, dr7),
    HV_ROW_OFF(VMCB_S_DR6,                  VMCB_STATE_SAVE_AREA, dr6),
    HV_ROW_OFF(VMCB_S_RFLAGS,               VMCB_STATE_SAVE_AREA, rflags),
    HV_ROW_OFF(VMCB_S_RIP,                  VMCB_STATE_SAVE_AREA, rip),
    HV_ROW_OFF(VMCB_S_RSP,                  VMCB_STATE_SAVE_AREA, rsp),
    HV_ROW_OFF(VMCB_S_RAX,                  VMCB_STATE_SAVE_AREA, rax),
    HV_ROW_OFF(VMCB_S_STAR,                 VMCB_STATE_SAVE_AREA, star),
    HV_ROW_OFF(VMCB_S_LSTAR,                VMCB_STATE_SAVE_AREA, lstar),
    HV_ROW_OFF(VMCB_S_CSTAR,                VMCB_STATE_SAVE_AREA, cstar),
    HV_ROW_OFF(VMCB_S_SFMASK,               VMCB_STATE_SAVE_AREA, sfmask),
    HV_ROW_OFF(VMCB_S_KERNEL_GS_BASE,       VMCB_STATE_SAVE_AREA, kernel_gs_base),
    HV_ROW_OFF(VMCB_S_SYSENTER_CS,          VMCB_STATE_SAVE_AREA, sysenter_cs),
    HV_ROW_OFF(VMCB_S_SYSENTER_ESP,         VMCB_STATE_SAVE_AREA, sysenter_esp),
    HV_ROW_OFF(VMCB_S_SYSENTER_EIP,         VMCB_STATE_SAVE_AREA, sysenter_eip),
    HV_ROW_OFF(VMCB_S_CR2,                  VMCB_STATE_SAVE_AREA, cr2),
    HV_ROW_OFF(VMCB_S_G_PAT,                VMCB_STATE_SAVE_AREA, g_pat),
    HV_ROW_OFF(VMCB_S_DBGCTL,               VMCB_STATE_SAVE_AREA, dbgctl),
    /* segment register slot */
    HV_ROW_SIZE(VMCB_SEG_SIZE,              VMCB_SEG),
    HV_ROW_OFF(VMCB_SEG_SELECTOR,           VMCB_SEG, selector),
    HV_ROW_OFF(VMCB_SEG_ATTRIB,             VMCB_SEG, attrib),
    HV_ROW_OFF(VMCB_SEG_LIMIT,              VMCB_SEG, limit),
    HV_ROW_OFF(VMCB_SEG_BASE,               VMCB_SEG, base),
    HV_ROW_SIZE_G(SIZEOF_NPT_ENTRY,         NPT_ENTRY),
};
const u32 g_hv_offsets_amd_count = (u32)HV_ARRAY_COUNT(g_hv_offsets_amd);
#endif /* HV_OFFSETS_BUILD */
