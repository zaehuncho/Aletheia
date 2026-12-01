;  ============================================================================================
;  asm_offsets.inc -- structure byte offsets shared by the three assembly files.
;
;  HV-P1a (restructuring only, no behaviour change). These are the GR_* and LC_* EQUates of the
;  pre-P1a src/asm_x64.asm, copied verbatim. asm_x64.asm was split into src/x86/asm_common.asm,
;  src/intel/asm_vmx.asm and src/amd/asm_svm.asm; the Intel and the AMD file both address
;  GUEST_REGISTERS, so the offsets live here once instead of being copied into each. EQUates
;  emit no code or data.
;
;  This file is hand-kept and pinned only by the C_ASSERTs in hv.h. It is the stand-in for the
;  generated build\asm_offsets.inc (tools/gen_asm_offsets.c, HV-P2; design/03-architecture.md
;  3.4), which replaces it. The build passes /I<hv>\src\x86 to ml64 so the INCLUDE line in the
;  .asm files does not change when the generated file takes over.
;  ============================================================================================

; -------- GUEST_REGISTERS byte offsets (must mirror hv.h; C_ASSERT pins its size at 16*8). -----
GR_RAX          EQU 000h
GR_RCX          EQU 008h
GR_RDX          EQU 010h
GR_RBX          EQU 018h
GR_RSP_DUMMY    EQU 020h                ; placeholder slot; guest RSP truly comes from the VMCS.
GR_RBP          EQU 028h
GR_RSI          EQU 030h
GR_RDI          EQU 038h
GR_R8           EQU 040h
GR_R9           EQU 048h
GR_R10          EQU 050h
GR_R11          EQU 058h
GR_R12          EQU 060h
GR_R13          EQU 068h
GR_R14          EQU 070h
GR_R15          EQU 078h
GR_SIZE         EQU 080h                ; sizeof(GUEST_REGISTERS) == 128.

; -------- HV_LAUNCH_CONTEXT byte offsets (must mirror hv.h; C_ASSERT pins its size at 18*8). ----
LC_RAX          EQU 000h
LC_RCX          EQU 008h
LC_RDX          EQU 010h
LC_RBX          EQU 018h
LC_RSP          EQU 020h
LC_RBP          EQU 028h
LC_RSI          EQU 030h
LC_RDI          EQU 038h
LC_R8           EQU 040h
LC_R9           EQU 048h
LC_R10          EQU 050h
LC_R11          EQU 058h
LC_R12          EQU 060h
LC_R13          EQU 068h
LC_R14          EQU 070h
LC_R15          EQU 078h
LC_RFLAGS       EQU 080h
LC_RIP          EQU 088h
LC_SIZE         EQU 090h                ; sizeof(HV_LAUNCH_CONTEXT) == 144.
