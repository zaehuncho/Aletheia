# Aletheia HV: AMD backend (SVM / NPT)

Status: design. Nothing here has been built, run, loaded or signed. Owner tag in `03-architecture.md`: **A**. This file is written so that the engineer who owns `include/amd/*` and `src/amd/*` can write the backend without further design. Where this file and `03-architecture.md` disagree, 03 wins and the disagreement is in section 14.

## 0. Inputs, sourcing, conventions

**What I read.** `D:/Aletheia-build/hv-audit/amd-svm-npt-audit.md` and `intel-vtx-ept-audit.md` (the first 80 lines of the Intel audit only; it is not needed for AMD detail). `design/03-architecture.md` and `design/01c-current-map-amd.md` in full. `design/02-capabilities.md`: sections 0, 1, 3, 4, 5, 6, 7, 8, 10, 11, 12, 13, 15 (not 2, 9, 14). `design/01a` and `01b` I did not open; what I need from them reaches me through 03. From the source tree I opened: `include/svm_defs.h` (control area, exit codes, EXITINFO and EVENTINJ encodings, intercept words, all VMCB `C_ASSERT`s), `include/hv.h` (`GUEST_REGISTERS` only), `include/npt_defs.h` (entry bit macros only), `src/vmcb.c` (`vmcb_pack_seg_attr`, `vmcb_fill_seg`). Statements about current code cite symbol names, not line numbers, because another agent is editing the tree. Nothing was built or run.

**APM.** Everything I say about the AMD64 APM (Vol. 2, chapter 15 and appendix B) is from memory. Each such statement that matters carries a tag `[Un]`, collected in section 15. A tag means "confirm against the manual before relying on it"; items without a tag are either read in the source files above or are plain x86. Every number (sizes, counts, budgets) is a proposal, not a measurement.

**Terms.** *Root*: code after `#VMEXIT` on the host stack with GIF=0 and IF=0. *Guest*: Windows after launch. *Host VMCB*: a per-CPU page used only as the `VMSAVE`/`VMLOAD` target for root's own FS/GS/TR/LDTR/KernelGsBase/syscall-MSR state. *Safe VMCB*: a per-CPU page holding the launch-time `VMSAVE` snapshot (section 10.4). `v` is `HV_VCPU*`; `be` is `HV_SVM_CPU*` (`v->be`). Section references of the form "03 §7.4" point into the architecture file.

### 0.1 What the AMD backend delivers in v1, and what it cannot

Follows 03 D6 and 03 §12.2. Stated plainly so nobody assumes more:

| Owner requirement | AMD v1 |
|---|---|
| 1. Write-then-execute capture | Yes. Needs only NPT permission faults and retry; no single-step (02 §3.3). Uses states IDLE/ARMED/DIRTY with NPT bits P, RW, NX only. |
| 2. Invisible hooks | **No** on AMD in v1. NPT has no execute-only encoding (section 9.5), so the two-view shadow page of 02 §5.2 tier 1 cannot be built. Tier 2 needs a single-step primitive that 03 D6 withholds. `HOOK_ADD` returns `HV_ERR_CAP_UNAVAILABLE`. |
| 3. Syscall trace | Yes (EFER.SCE toggle, `#UD` intercept, CR3-write intercept, EFER shadow; section 7.8). Needs DecodeAssists for the CR3 intercept (section 7.7). Exact memory trace: **no** (needs stepping). Coarse A/D scan: unverified on NPT [U17]. |
| 4. Driver trace | IOCTL dispatch tracing uses hooks, so **no** on AMD in v1. Driver memory tracing needs exact trace, so **no**. Privileged-op trace (MSRPM bits) yes. |
| 5. Hiding | CPUID SVM bit and leaf `8000_000A`, EFER/VM_CR/VM_HSAVE_PA shadows. Best effort as in 02 §10. |
| 6. Event delivery | Core/analysis; no AMD content. |
| 7. Load/unload, fail safe | Sections 5, 6, 10. |
| 8. Nested virtualization | Section 11. Every feature is probed; nothing is assumed. |

The honest consequence: on the available test host (AMD only) requirements 2 and 4 cannot be demonstrated until a bounded single-step primitive exists on AMD (open question Q5).

## 1. Files, ownership, verdicts

### 1.1 New tree (owner A only; compile class per 03 §3.2)

```
include/amd/svm_defs.h      KEEP+FIX   VMCB, exit codes, encodings, asserts (section 4)
include/amd/npt_defs.h      KEEP+FIX   NPT entry bits (section 9)
include/amd/svm_priv.h      NEW        HV_SVM_CPU, HV_SVM_GLOBAL, SVM_RAW_PROBE, private prototypes, asm offsets source
src/amd/svm_probe.c         FIX        probe_cpu: raw reads (CPUID, MSR under SEH)            PASSIVE
src/amd/svm_decode.c        NEW        PURE: raw -> HV_CPU_PROBE; exit -> HV_EXIT decode; NPF decode; EVENTINJ encode; CR3 check   ROOT PURE
src/amd/svm_plan.c          NEW        PURE: ops->plan                                                                   PURE
src/amd/svm_cpu.c           FIX        cpu_create/destroy/enable/disable, global_create/destroy                         PASSIVE
src/amd/svm_launch.c        REWRITE    cpu_launch (C part of 6.1..6.4)                                                 PASSIVE (IF=0)
src/amd/vmcb_setup.c        REWRITE    control-area and guest-state fill from plan and live registers                   PASSIVE
src/amd/vmcb_check.c        NEW        PURE: VMRUN consistency checker (section 4.5)                                    PURE
src/amd/vmcb_attr.c         FIX        PURE: segment attribute pack/unpack                                              PURE
src/amd/msrpm.c             KEEP       PURE: MSRPM bit arithmetic                                                       PURE
src/amd/npt_format.c        KEEP       PURE: HV_NP_FORMAT for NPT                                                       PURE
src/amd/svm_exit.c          REWRITE    svm_exit_dispatch and handlers                                                   ROOT
src/amd/svm_devirt.c        NEW        devirt image gather, safe-context image                                          ROOT
src/amd/svm_ops.c           NEW        g_hv_ops_amd and the root ops (reg_get/set, inject, advance, flush, cfg, tsc)     ROOT
src/amd/asm_svm.asm         REWRITE    asm_vmsave/vmload/clgi/stgi/invlpga (keep), asm_svm_host_entry, asm_svm_devirt_tail
tests (owner T)             NEW        vectors from section 13 for every PURE file above
```

`svm_decode.c` and `svm_plan.c` are additions to 03's tree. They contain no kernel dependency and are the AMD half of the user-mode test harness. A exports exactly one symbol, `g_hv_ops_amd` (03 §3.1 rule 5). `svm_exit_dispatch` is called from assembly and is an exported ROOT symbol on the allow-list of `tools/check_root_imports.py`.

### 1.2 Per current function (AMD scope; core and Intel are in 01a/01b)

| Current symbol | New home | Verdict | Note |
|---|---|---|---|
| `svm.c: HV_LOG` | none | remove | root never logs (03 §11.5) |
| `svm_result_str`, `svm_last_exit_code`, `SVM_RESULT` | none | remove | dead |
| `svm_check_support` | `svm_probe.c` + `svm_decode.c` | fix | per CPU; SVMDIS regardless of LOCK; NRIPS, Page1GB, MAXPHYADDR, LA57, CET, SVME-in-use; decode split from reads (section 2) |
| `svm_enable_on_cpu` | `svm_cpu.c: cpu_enable` | fix | refuse if SVME or `VM_HSAVE_PA` in use; save old HSAVE; no counter |
| `svm_disable_on_cpu` | `svm_cpu.c: cpu_disable` | fix | only for a CPU that never ran VMRUN; restores saved HSAVE |
| `svm_launch` | `svm_launch.c` + `asm_svm_host_entry` | rewrite | loop runs on host stack and never returns |
| `vmcb_alloc` | `svm_cpu.c: cpu_create` | fix | 4 pages (VMCB, host VMCB, safe VMCB, HSAVE) in one node-local contiguous allocation; MSRPM/IOPM move to `global_create` |
| `vmcb_free` | `svm_cpu.c: cpu_destroy` | keep | now reached from the normal STOP path (A-F18) |
| `hv_alloc_contig_pages` / `hv_free_contig_pages` | core `HV_PLAT` | keep (moved) | |
| `vmcb_pack_seg_attr`, `vmcb_fill_seg` | `vmcb_attr.c`, `vmcb_setup.c` | fix / keep | body already unpacks LAR correctly; only the four `VMCB_SEG_ATTR_*` constants are wrong (section 4.3) |
| `vmcb_setup_guest` | `vmcb_setup.c` | rewrite | `HV_LAUNCH_FRAME`, VMSAVE for FS/GS/TR/LDTR/KGS/syscall MSRs, CR2/PAT/DBGCTL |
| `vmcb_setup_intercepts` | `vmcb_setup.c` | rewrite | section 6.2 |
| `msrpm_bit_index`, `msrpm_intercept` | `msrpm.c` | keep | verified by audit |
| `vmcb_setup_msrpm` | `svm_cpu.c: global_create` + `cfg_apply` | rewrite | section 8 |
| `vmcb_setup_iopm` | none | remove | IOPM stays zero and unused; address must still be valid [U16] |
| `npt_alloc_page`, `npt_free_page`, `npt_child_va` | core `np.c` pool and PA-to-VA table | rewrite | |
| `npt_make_leaf_4k/large_2mb/large_1gb/make_table/entry_child_pa` | `npt_format.c` | keep | comments about U/S fixed |
| `npt_build_identity`, `npt_free_subtree`, `npt_destroy`, `npt_split_*`, `npt_get_pte` | core `np.c` | rewrite / fix | shared tree, pool, MAXPHYADDR coverage (section 9) |
| `npt_set_page_perms`, `npt_watch_page`, `npt_unwatch_page`, `npt_find_watch`, `npt_alloc_watch_slot`, `NPT_WATCH`, `NPT_STATE` | `analysis/watch*.c`, `npt_format.c: entry_with_perm` | rewrite | |
| `npt_invalidate` | `svm_ops.c: np_flush` | rewrite | section 9.4 |
| `g_vmexit_unload_requested` | none | remove | |
| `svm_decode_exit` | `svm_decode.c` | keep | snapshot once per exit |
| `svm_decode_npf` | `svm_decode.c` | fix | `u64` flags, translation vs walk bits |
| `svm_advance_rip` | `svm_ops.c: advance_rip` | rewrite | NRIP only, `int_shadow` clear, RF clear, TF rule |
| `svm_handle_cpuid` | core `cpuid_policy.c` + wrapper in `svm_exit.c` | rewrite | |
| `svm_msr_common`, `svm_handle_msr_read/write` | `svm_exit.c` (EFER, VM_CR, VM_HSAVE_PA) + core `msr_policy.c` | rewrite | section 8 |
| `svm_handle_vmmcall` | none | remove | VMMCALL is not intercepted (03 D1, 12.3; risk in section 11.3) |
| `svm_handle_exception` | `svm_exit.c` | rewrite | |
| `hv_svm_vmexit_dispatch` | `svm_exit.c: svm_exit_dispatch` | rewrite | |
| `asm_svm_run` | `asm_svm.asm: asm_svm_host_entry` | rewrite | keep the verified GPR load/store pattern |
| `asm_vmsave/vmload/clgi/stgi/invlpga` | `asm_svm.asm` | keep | |
| `asm_vmmcall`, `asm_svm_vmexit_entry` | none | remove | `asm_hv_call` (CPUID) replaces the call path |
| `asm_capture_context`/`asm_restore_context` | core `asm_hv_launch` | remove | |
| `svm_defs.h` | `include/amd/` | keep+fix | section 4 |
| `npt_defs.h` | `include/amd/` | keep+fix | remove `NPT_PERMS_*`, `NPT_MASK_PERMS_CLEAR`, unused `NPT_PAT_*`/`NPT_ADDR_MASK_2MB/_1GB` |

## 2. Capability detection and refusal

### 2.1 `ops->probe_cpu` (PASSIVE, pinned to the target CPU, no machine effect)

Split in two so the decision logic runs in user mode:

```c
typedef struct _SVM_RAW_PROBE {              /* filled by svm_probe.c from hardware; consumed by svm_decode_probe (pure) */
    u32 vendor_ebx, vendor_edx, vendor_ecx;          /* CPUID 0 */
    u32 max_basic, max_ext;                          /* CPUID 0 EAX, 8000_0000 EAX */
    u32 fms;                                         /* CPUID 1 EAX */
    u32 cpuid1_ecx;                                  /* bit 31 = parent hypervisor present */
    u32 hv_sig[3];                                   /* CPUID 4000_0000 EBX/ECX/EDX, valid only if cpuid1_ecx bit 31 */
    u32 e1_ecx, e1_edx;                              /* 8000_0001; ECX[2] SVM, EDX[20] NX, EDX[26] Page1GB */
    u32 e8_eax;                                      /* 8000_0008: [7:0] MAXPHYADDR, [15:8] guest PA size [U23] */
    u32 ea_eax, ea_ebx, ea_ecx, ea_edx;              /* 8000_000A: EAX[7:0] revision, EBX NASID, EDX feature bits */
    u64 efer, vm_cr, hsave_pa, cr4, syscfg;          /* MSRs and CR4 */
    u8  vm_cr_valid, hsave_valid, syscfg_valid;      /* 0 if the RDMSR faulted (SEH) */
} SVM_RAW_PROBE;

HV_STATUS svm_decode_probe(const SVM_RAW_PROBE *r, HV_CPU_PROBE *out);   /* pure */
```

`svm_probe.c` reads each leaf only if `max_ext` covers it, and wraps every `__readmsr` in `__try/__except` (PASSIVE, allowed). A faulting `VM_CR`, `VM_HSAVE_PA` or `SYSCFG` read is recorded as invalid, not as an error (Hyper-V may not expose them [U30]). It never writes anything.

### 2.2 What `svm_decode_probe` computes

| `HV_CPU_PROBE` field | Source |
|---|---|
| `vendor` | `AuthenticAMD` only. `HygonGenuine` and everything else: `HV_VENDOR_UNKNOWN`, and `probe_cpu` returns `HV_ERR_UNSUPPORTED_VENDOR` |
| `family_model_stepping` | CPUID 1 EAX; display family = base + extended base when base is 0xF. Diagnostics only |
| `maxphyaddr` | `e8_eax[7:0]`; 36 if `max_ext < 8000_0008` |
| `parent_present`, `parent_kind` | CPUID 1 ECX[31]; `parent_kind` from the 4000_0000 signature (`Microsoft Hv`, `KVMKVMKVM`, `VMwareVMware`); policy default only |
| `asid_or_vpid_count` | `ea_ebx` (NASID) |
| `features` | see below |
| `vendor_caps[0..15]` | `[0]=ea_eax [1]=ea_ebx [2]=ea_ecx [3]=ea_edx [4]=e1_ecx [5]=e1_edx [6]=e8_eax [7]=efer [8]=vm_cr (all ones if invalid) [9]=hsave_pa (all ones if invalid) [10]=cr4 [11]=syscfg (all ones if invalid) [12]=fms [13]=cpuid1_ecx [14]=max_ext [15]=0`. QUERY reports them verbatim, so every nested-host question in section 11 is answered by one dump |
| `forced_on` | 0. SVM has no forced-on controls |

`features` bits (03 §4.2): `HV_F_NESTED_PAGING` = `ea_edx` bit 0 (NP). `HV_F_NP_1GB` = `e1_edx` bit 26. `HV_F_DECODE_ASSIST` = `ea_edx` bit 7. `HV_F_VPID_OR_ASID` = NASID >= 2 and FlushByAsid (`ea_edx` bit 6). `HV_F_TSC_OFFSET` = always (architectural VMCB field). Never set on AMD: `HV_F_NP_EXEC_ONLY`, `HV_F_SINGLE_STEP`, `HV_F_PREEMPT_TIMER`, `HV_F_FIELD_SHADOW`; `HV_F_NP_ACCESSED_DIRTY` is not set in v1 [U17]. `HV_F_REQUIRED_OK` = all of: CPUID `e1_ecx` bit 2 (SVM), NP, NRIPS (`ea_edx` bit 3), NASID >= 2, `e1_edx` bit 20 (NX). The bit positions for NP, NRIPS, VMCB clean, FlushByAsid, DecodeAssists, SVML and VGIF are on the audit's "verified" list; I use no other `8000_000A` bit.

### 2.3 Refusal conditions (`HV_CPU_PROBE.refusal`, named in the START report)

| Refusal | Condition | Audit |
|---|---|---|
| `HV_REFUSE_LOCKED_OFF` | `VM_CR.SVMDIS` (bit 4) set, whatever `LOCK` (bit 3) says | A-F15 |
| `HV_REFUSE_ALREADY_IN_USE` | `EFER.SVME` (bit 12) already 1, or `VM_HSAVE_PA` non-zero while `EFER.SVME` is 1 | A-F15 |
| `HV_REFUSE_LA57_ACTIVE` | `CR4.LA57` (bit 12) set. The nested walk depth follows host paging [U17] | A-F11d |
| `HV_REFUSE_CET_ACTIVE` | `CR4.CET` (bit 23) set | 03 §6.4 |
| `HV_REFUSE_SME_ACTIVE` (new) | `SYSCFG.MemEncryptionModEn` (MSR `C001_0010`, bit 23) set. The C-bit steals physical-address bits in nested entries and `MAXPHYADDR` shrinks [U19] | new |
| `HV_REFUSE_NXE_OFF` (new) | `EFER.NXE` clear. NPT NX is honoured only if host `EFER.NXE` is set [U17]; write-then-execute depends on it | new |

The two new refusal bits are additions to 03 §4.2's open list (request R4, section 14). Missing required features are not refusals but `HV_ERR_NO_SVM`, `HV_ERR_NO_NPT` or `HV_ERR_CAP_UNAVAILABLE` naming NRIPS, NASID or NX. `HV_ERR_SVM_LOCKED_OFF` is returned for `LOCKED_OFF`.

Reading `CR4` and `EFER` does not fault. If `VM_CR` is unreadable the probe cannot see SVMDIS; `cpu_enable` finds it out (the `wrmsr` of EFER faults, section 5.1) and returns `HV_ERR_SVM_LOCKED_OFF` after the probe said yes. That is the only case where a refusal appears after step 2 of START, and it happens before any CPU is virtualized (03 §7.1 step 6).

### 2.4 `ops->plan` (pure, `svm_plan.c`)

Input: intersected `HV_CPU_PROBE`, `HV_START_CONFIG`. Output `HV_BACKEND_PLAN`:

| Field | Value |
|---|---|
| `enabled_features` | NP (unless the debug flag `HVS_NP_OFF` is set, M1a), `NP_1GB` if every CPU has Page1GB, `TSC_OFFSET`, `DECODE_ASSIST` and `VPID_OR_ASID` if every CPU has them |
| `np_levels` | 4; 0 when `HVS_NP_OFF` (the VMCB then has `np_enable = 0`, `n_cr3 = 0`, no `HV_NP`; 02 §11.2 milestone 1a) |
| `np_leaf_max_level` | 3 if `NP_1GB`, else 2 |
| `np_coverage_bytes` | `min(2^MAXPHYADDR_min, 2^48)` (03 §5.5) |
| `asid_or_vpid` | 1 on every CPU (the TLB is per logical processor). Requires NASID >= 2 |
| `cpuid_rules` | static table, section 7.2 |
| `intercept_set` | `HV_ICPT_CPUID | MSR | SHUTDOWN | SVM_INSNS` always; plus `CR3_LOAD`, `UD`, `BP` when the config asks (each can fail the plan: `CR3_LOAD` without `DECODE_ASSIST` returns `HV_ERR_CAP_UNAVAILABLE(DECODE_ASSIST)`) |
| `foreign_hypercall_policy` | **Reviewer: changed.** `HV_FHC_FORWARD` when `parent_present` (VMMCALL intercepted and re-executed in root for CPL 0 callers, section 11.3), `HV_FHC_UD` when there is no parent (intercepted, `#UD` injected, counted). `HV_FHC_PASS` (intercept off) only through the diagnostic flag `HVS_FHC_PASS`. Was: PASS by default |

The plan also fails with `HV_ERR_CAP_UNAVAILABLE` if the config requests a capability the table in 0.1 marks as unavailable (hooks, exact memory trace).

## 3. Per-CPU and global state

### 3.1 Structures (`svm_priv.h`)

```c
typedef struct DECLSPEC_ALIGN(64) _HV_SVM_CPU {      /* v->be. Non-paged NX pool, node-local, tag HV_POOL_TAG. */
    u32   magic;                    /* 'SVMC' */
    u32   flags;                    /* SVMF_ENABLED | SVMF_LAUNCHED | SVMF_NP_OFF | SVMF_FHC_FORWARD */
    VMCB *vmcb;       u64 vmcb_pa;        /* guest VMCB */
    VMCB *host_vmcb;  u64 host_vmcb_pa;   /* VMSAVE/VMLOAD target for root's FS/GS/TR/LDTR/KGS/syscall MSRs */
    VMCB *safe_vmcb;  u64 safe_vmcb_pa;   /* launch-time VMSAVE snapshot, loaded only by the fatal-path tail */
    void *hsave;      u64 hsave_pa;       /* VM_HSAVE_PA target; never read or written by software after enable */
    u64   saved_hsave_pa;                 /* VM_HSAVE_PA before cpu_enable; restored by cpu_disable and the tail */
    u64   efer_shadow;                    /* what the guest believes EFER is: SVME clear, SCE as the guest set it */
    u64   efer_wr_mask;                   /* bits a guest WRMSR(EFER) may set; from probe */
    u64   vm_cr_shadow;                   /* software copy of guest-written VM_CR bits (DPD, R_INIT, DIS_A20M) */
    u32   asid;
    u8    tlb_request;                    /* SVM_TLB_CONTROL_* to apply at the next VMRUN; 0 = none */
    u8    sce_forced_off;                 /* 1 while syscall tracing keeps real EFER.SCE clear */
    u8    first_exit_seen;                /* mirrors v->first_entry_done for the asm-visible path */
    u8    pad;
    u32   launch_mxcsr;
    GUEST_REGISTERS launch_gpr;           /* copy of launch.gpr; the host entry builds the first frame from it */
    u64   last_exit_code, last_exit_info1, last_exit_info2;   /* for the crash record */
    u64   devirt_vmload_pa;               /* set by svm_devirt_prepare: guest VMCB (UNLOAD, abort-launch) or safe VMCB (fatal) */
    u64   launch_efer;                    /* EFER at launch with SVME clear; used by the fatal tail (10.4) */
    u8    devirt_kind;                    /* SVM_DEVIRT_UNLOAD | ABORT_LAUNCH | FATAL */
    u8    pad2[7];
} HV_SVM_CPU;

typedef struct _HV_SVM_GLOBAL {           /* g_hv.be_global; read-mostly; control plane writes under control_mutex */
    u8  *msrpm; u64 msrpm_pa;             /* 2 pages, contiguous, 4 KiB aligned */
    u8  *iopm;  u64 iopm_pa;              /* 3 pages, contiguous, 4 KiB aligned, all zero, IOIO_PROT off */
    u64  efer_wr_mask;
    u32  tlb_flush_this;                  /* SVM_TLB_CONTROL_FLUSH_THIS_GUEST (3) if FlushByAsid, else FLUSH_ALL_ASIDS (1) */
    u32  tlb_flush_nonglobal;             /* 7 if FlushByAsid, else 1 */
    u8   has_decode_assist, has_flush_by_asid, np_off, pad;
} HV_SVM_GLOBAL;
```

### 3.2 Allocation (fits the table in 03 §5.3)

| Object | Size | Allocated by | When | Notes |
|---|---|---|---|---|
| `HV_SVM_GLOBAL` | 64 B | `global_create` | START step 4 | pool |
| MSRPM | 8 KiB | `global_create` | START step 4 | contiguous, zeroed, then fixed intercepts set (section 8.1). Audit: size and contiguity verified |
| IOPM | 12 KiB | `global_create` | START step 4 | contiguous, zeroed |
| `HV_SVM_CPU` | ~512 B | `cpu_create` | START step 5 | pool |
| VMCB, host VMCB, safe VMCB, HSAVE | 4 x 4 KiB | `cpu_create` | START step 5 | **one** 16 KiB contiguous allocation, node-local, zeroed; physical address below 2^MAXPHYADDR. 03 §5.3 lists three pages for AMD; this is four (request R5, section 14) |

All allocations are `PAGE_READWRITE`, non-executable. No VMCB page is ever mapped to user mode. Free order: `cpu_destroy` frees the 16 KiB block then `HV_SVM_CPU`; `global_destroy` frees MSRPM and IOPM after every CPU is DISABLED. The VMCB and HSAVE pages are mapped guest-accessible in the identity NPT in v1 (03 §5.5); Windows will not touch them because they are allocated from Windows.

## 4. VMCB layout, packing and consistency

### 4.1 Layout (keep `svm_defs.h`; add asserts)

The state-save area in the file now matches the corrected APM Table B-2 (01c §8.3). The control area matches the audit's verified list. The `#pragma pack(push,1)` and `VMCB_SEG` (selector u16 at 0, attrib u16 at 2, limit u32 at 4, base u64 at 8) stay. Every field the backend reads or writes has a `C_ASSERT` in `svm_defs.h`; the file already carries all of the following. A re-checks the numbers against the manual (a person with the APM) and adds the entries marked NEW:

| Control area (offset from VMCB start) | Used for |
|---|---|
| `intercept_cr` 0x000, `intercept_dr` 0x004, `intercept_exceptions` 0x008, `intercept_word3` 0x00C, `intercept_word4` 0x010, `intercept_word5` 0x014 | section 6.2 |
| `iopm_base_pa` 0x040, `msrpm_base_pa` 0x048, `tsc_offset` 0x050, `asid` 0x058, `tlb_control` 0x05C | |
| `vintr` 0x060, `int_shadow` 0x068, `exit_code` 0x070, `exit_info_1` 0x078, `exit_info_2` 0x080, `exit_intinfo` 0x088 | |
| `np_enable` 0x090, `eventinj` 0x0A8, `n_cr3` 0x0B0, `lbr_virt_control` 0x0B8, `vmcb_clean` 0x0C0, `nrip` 0x0C8, `guest_insn_len` 0x0D0, `guest_insn_bytes` 0x0D1 | |
| NEW: `FIELD_OFFSET(VMCB, control) == 0`, `sizeof(VMCB_CONTROL_AREA) == 0x400` (present), `sizeof(VMCB) == 0x1000` (present), `FIELD_OFFSET(VMCB, state_save) == 0x400` (present) | |

| State-save (offset from state-save start; VMCB-absolute is +0x400) | Source/sink |
|---|---|
| `es` 0x000, `cs` 0x010, `ss` 0x020, `ds` 0x030 | LAR/LSL at launch |
| `fs` 0x040, `gs` 0x050, `gdtr` 0x060, `ldtr` 0x070, `idtr` 0x080, `tr` 0x090 | `fs`, `gs`, `ldtr`, `tr` from VMSAVE; `gdtr`, `idtr` from `sgdt`/`sidt` |
| `cpl` 0x0CB, `efer` 0x0D0 | |
| `cr4` 0x148, `cr3` 0x150, `cr0` 0x158, `dr7` 0x160, `dr6` 0x168, `rflags` 0x170, `rip` 0x178 | |
| `rsp` 0x1D8, `s_cet` 0x1E0, `ssp` 0x1E8, `isst_addr` 0x1F0, `rax` 0x1F8 | CET fields stay 0 (CET refused) |
| `star` 0x200, `lstar` 0x208, `cstar` 0x210, `sfmask` 0x218, `kernel_gs_base` 0x220, `sysenter_cs` 0x228, `sysenter_esp` 0x230, `sysenter_eip` 0x238 | VMSAVE/VMLOAD |
| `cr2` 0x240, `g_pat` 0x268, `dbgctl` 0x270, `br_from` 0x278, `br_to` 0x280, `last_excp_from` 0x288, `last_excp_to` 0x290 | |

The gaps are asserted by the fields around them (`reserved_0A0[0x2B]` puts `cpl` at 0x0CB; `reserved_0D8[112]` puts `cr4` at 0x148; `reserved_180[88]`; `reserved_248[32]`; tail pad to 0xC00). NEW asserts for the structures in this file: `sizeof(VMCB_SEG) == 16` (present), `sizeof(GUEST_REGISTERS) == 0x80`, `sizeof(HV_EXIT_FRAME) == 0xF0`, every `HV_SVM_CPU`/`HV_VCPU`/`HV_HOST_TOP` offset used by `asm_svm.asm` (generated into `asm_offsets.inc` by `tools/gen_asm_offsets.c`, 03 §3.4).

The `VMCB_VINTR_VGIF` / `VMCB_VINTR_VGIF_ENABLE` name conflict between the audit (A-F19) and 01c is unresolved; neither constant is used in v1 (V_GIF stays off). A checks APM Table B-1 and fixes the names, or removes both. **Reviewer:** the header as it stands (`VMCB_VINTR_VGIF = BIT(9)` value, `VMCB_VINTR_VGIF_ENABLE = BIT(25)` enable) matches my memory of the APM and of KVM's `V_GIF_SHIFT 9` / `V_GIF_ENABLE_SHIFT 25`; I believe audit finding A-F19 is wrong on this point and the header is right. Unverified; unused in v1.

### 4.2 Control-area fields the backend never sets

`pause_filter_*`, `avic_*`, `ghcb_gpa`, `vmsa_pa`, `lbr_virt_control` (LBR and VMSAVE/VMLOAD virtualization off), `vmcb_clean` (always 0, so the CPU reloads everything at every VMRUN and no software cache can go stale; the comment "hardware fills clean bits" in the old code was false, A-F19). The reserved area 0x110 to 0x3FF is zero; it includes the area a Hyper-V "enlightened VMCB" would use, which I do not use [U28].

### 4.3 Segment attribute (A-F2)

The VMCB attribute is 12 bits: type 3:0, S 4, DPL 6:5, P 7, AVL 8, L 9, D/B 10, G 11 (descriptor bits 55:52 concatenated with 47:40) [U6]. `LAR` returns the access-rights dword with type..P in bits 8..15 and AVL, L, D/B, G in bits 20..23. Conversion:

```c
u16 vmcb_attr_from_lar(u32 lar) { return (u16)(((lar >> 8) & 0x00FF) | ((lar >> 12) & 0x0F00)); }   /* pure, vmcb_attr.c */
u32 vmcb_attr_to_lar(u16 a)     { return ((u32)(a & 0x00FF) << 8) | ((u32)(a & 0x0F00) << 12); }
```

The existing `vmcb_pack_seg_attr` already unpacks `lar` correctly bit by bit; the only defect is the four constants `VMCB_SEG_ATTR_AVL/L/DB/G` at bits 12..15. Fix: 8, 9, 10, 11, and correct the block comment that says bits 8..11 are reserved. Replace the body with the two-line form above (identical result, no constants involved) and test against these vectors, which I derived from the descriptor encodings and not from hardware:

| Descriptor (hex, 64 bit) | LAR (bits 8..23) | Expected attrib |
|---|---|---|
| Windows kernel CS `00AF9B000000FFFF` | `0x00A09B00` | `0x0A9B` |
| kernel SS/DS `00CF93000000FFFF` | `0x00C09300` | `0x0C93` |
| user CS (64-bit) `00AFFB000000FFFF` | `0x00A0FB00` | `0x0AFB` |
| user SS/DS `00CFF3000000FFFF` | `0x00C0F300` | `0x0CF3` |
| TSS available/busy `0000 8B00 ...` (G=0) | `0x00008B00` | `0x008B` |
| null / unusable (`lar_valid = 0`) | 0 | `0x0000` (P=0) |

Limit: `LSL` returns the scaled (byte) limit; the VMCB limit field holds the effective limit as 32 bits [U6]. Base of ES/CS/SS/DS is 0 (ignored in 64-bit mode). `CPL` is 0, the launching thread being at DISPATCH_LEVEL in kernel mode; the launch asserts `SS.DPL == 0`.

### 4.4 Event encodings (pure, `svm_decode.c`)

`EVENTINJ` and `EXITINTINFO` share one encoding, already in `svm_defs.h` (`SVM_INTINFO_*`): vector 7:0, type 10:8 (0 external interrupt, 2 NMI, 3 exception, 4 software interrupt), EV bit 11, V bit 31, error code 63:32 [U11]. `svm_eventinj_encode(const HV_INJECT*)` maps `HV_EVT_EXCEPTION` to type 3, `HV_EVT_NMI` to type 2 (vector 2), `HV_EVT_EXT_INTR` to type 0, `HV_EVT_SOFT_INT` to type 4. EV is set only for vectors that carry an error code (8, 10, 11, 12, 13, 14, 17, 21, 29, 30) and only when `has_error_code` is set; an inconsistent request is `HV_ERR_INVALID_ARG` (root asserts).

### 4.5 VMRUN consistency checker (`vmcb_check.c`, PURE)

A first `VMRUN` that fails consistency checks returns `SVM_EXIT_INVALID` with no detail, and a nested parent may fail it for reasons of its own. So the launch runs a pure checker over the finished VMCB before `VMRUN`, and the INVALID path in root runs it again and records the rule number in the crash record. The rule list, from memory of APM 15.5.1 [U5] (each entry is its own test case; any rule I am wrong about makes the checker too strict, so a rejection in checked builds is a warning and in free builds is fatal only if the hardware also rejects):

1. `EFER.SVME == 0` in the VMCB. 2. `CR0.CD == 0 && CR0.NW == 1`. 3. `CR0[63:32] != 0`. 4. Any must-be-zero bit set in CR3 (above MAXPHYADDR), CR4 or DR6/DR7[63:32]. 5. Reserved EFER bits set. 6. `EFER.LME && CR0.PG && !CR4.PAE`. 7. `EFER.LME && CR0.PG && !CR0.PE`. 8. `EFER.LME && CR0.PG && CR4.PAE && CS.L && CS.D`. 9. VMRUN intercept clear. 10. `MSRPM_BASE_PA` or `IOPM_BASE_PA` not page aligned or not below the maximum physical address. 11. `ASID == 0` or `ASID >= NASID`. 12. `EVENTINJ` with a reserved type or inconsistent vector. 13. `n_cr3` not page aligned or too large when `np_enable`. The checker returns the first failing rule id. It is the backend's answer to "why did my first VMRUN fail" and the cheapest early test the AMD engineer has.

## 5. Enabling and disabling SVM on one CPU

### 5.1 `cpu_enable` (DISPATCH_LEVEL, pinned, IF may be 1; `ops` row C in 03 §4.4)

1. `HV_ASSERT_LAUNCH(be->flags == 0 && KeGetCurrentIrql() == DISPATCH_LEVEL)`.
2. Re-run the refusal tests of section 2.3 on this CPU with live values (EFER.SVME, `VM_HSAVE_PA`, `VM_CR` under SEH). Failure returns the refusal as `HV_ERR_ALREADY_IN_USE` or `HV_ERR_SVM_LOCKED_OFF` and writes nothing.
3. `be->saved_hsave_pa = rdmsr(MSR_VM_HSAVE_PA)` (SEH). `be->efer_shadow = rdmsr(MSR_EFER)` (SVME is clear, checked in step 2).
4. `wrmsr(MSR_EFER, efer | EFER_SVME)` under SEH. A `#GP` here means SVMDIS or no SVM on a CPU that said otherwise: return `HV_ERR_SVM_LOCKED_OFF`, no state changed. Read EFER back and require SVME set (a nested parent can ignore the write [U30]); else undo and return `HV_ERR_NO_SVM`.
5. `wrmsr(MSR_VM_HSAVE_PA, be->hsave_pa)` under SEH (`hsave_pa` is 4 KiB aligned, below 2^MAXPHYADDR, from a zeroed page). On fault, clear SVME again and fail.
6. `be->flags |= SVMF_ENABLED`; `v->state = ENABLED` is the caller's job.

Between `cpu_enable` and the end of launch, Windows runs natively with SVME=1. Nothing in Windows is known to read EFER.SVME; PatchGuard behaviour is unverified [U33]. The window is bounded by one START.

### 5.2 `cpu_disable` (DISPATCH, valid only while the CPU is not virtualized)

Exact inverse: `wrmsr(MSR_VM_HSAVE_PA, be->saved_hsave_pa)`, then `wrmsr(MSR_EFER, rdmsr(MSR_EFER) & ~EFER_SVME)` (GIF is 1 outside a guest, so no STGI is needed here), then clear `SVMF_ENABLED`. It restores the old `VM_HSAVE_PA` instead of zero (03 §9 table and A-F8 say "zero"; zero and the saved value are the same in every case I expect, and the saved value is correct in the others). Called for rollback of ENABLED CPUs and by the devirtualize tail's last steps (10.2).

## 6. Launch

### 6.1 Sequence (`svm_cpu_launch`, called by `hv_launch_dispatch` from `asm_hv_launch`; DISPATCH, IF=0)

1. Asserts, all always on: `IF == 0`; `EFER.SVME == 1`; `VM_HSAVE_PA == be->hsave_pa`; `lf->resume_rip != 0 && lf->resume_rsp != 0`; `lf->resume_rsp` 16-byte aligned; `v->host.stack_top` 16-byte aligned; `((HV_HOST_TOP*)v->host.rsp_top)->v == v` and `->aux == be->vmcb_pa` (core fills them at create; the backend fills `aux`).
2. `vmcb_setup_control(v)` (6.2). 3. `vmcb_setup_guest(v, lf)` (6.3).
4. `asm_vmsave(be->vmcb_pa)` (6.3 step), then copy the state-save area (0x400 bytes at +0x400 is enough; copy 0x300) into `safe_vmcb` unchanged.
5. `vmcb_check(be->vmcb, plan, &rule)`; rule != 0 returns `HV_ERR_VMRUN` with the rule id in the report, and the CPU is still Windows with SVME on (`cpu_disable` is then the caller's job).
6. `be->launch_gpr = lf->gpr; be->launch_mxcsr = _mm_getcsr();` then `asm_svm_host_entry(v)`. It never returns to C. Success shows up as the guest running `asm_hv_launch_resume`; failure of the first `VMRUN` shows up as an exit with `SVM_EXIT_INVALID` before `first_entry_done`, which takes the abort-launch path (10.3) and also ends in `asm_hv_launch_resume`, with a failure status in EAX.

### 6.2 Control area (`vmcb_setup_control`)

Every field is written; nothing is left to chance. `plan` is the input.

| Field | Value | Why |
|---|---|---|
| `intercept_cr` | 0; `SVM_ICPT_CR_WRITE(3)` only if `plan.intercept_set` has `CR3_LOAD` | CR3 scope (7.7). No CR reads intercepted |
| `intercept_dr` | 0 | DR0-3 are not in the VMCB; shared with the host [U25]. Root uses no debug registers |
| `intercept_exceptions` | 0; `#UD` (bit 6) and `#BP` (bit 3) per `plan` | Syscall emulation, and re-injection of non-hook `#BP`. `#DB` is not intercepted (no stepping on AMD v1). `#PF`, `#GP`, `#MC` never |
| `intercept_word3` | `CPUID | MSR_PROT | SHUTDOWN` | See below for what is deliberately absent |
| `intercept_word4` | `VMRUN | VMMCALL | VMLOAD | VMSAVE | STGI | CLGI | SKINIT` (**Reviewer:** `VMMCALL` is now always intercepted unless the diagnostic `HVS_FHC_PASS` is set; see 7.6 and 11.3) | A guest `VMRUN`/`VMLOAD`/`VMSAVE`/`STGI`/`CLGI`/`SKINIT` with real SVME=1 would execute for real. `VMRUN` is mandatory for a valid VMCB |
| `intercept_word5` | 0 | |
| `iopm_base_pa` / `msrpm_base_pa` | `g->iopm_pa` / `g->msrpm_pa` | Must be valid and aligned even though `IOIO_PROT` is off [U16] |
| `tsc_offset` | 0 | `tsc_adjust` changes it (7.10) |
| `asid` | `plan.asid_or_vpid` (1) | Non-zero, below NASID |
| `tlb_control` | `SVM_TLB_CONTROL_FLUSH_ALL_ASIDS` (1) | First entry. Later: section 9.4 |
| `vintr` | `V_TPR = CR8 (live)`; `V_INTR_MASKING = 0`; all other bits 0 | A-F6. With masking off, guest `RFLAGS.IF` gates physical interrupts and the guest IRQL behaves as natively [U15]. V_TPR is hygiene |
| `int_shadow` | 0 | |
| `np_enable` | 1; 0 under `HVS_NP_OFF` | |
| `n_cr3` | `g_hv.np.root_value`; 0 under `HVS_NP_OFF` | |
| `eventinj` | 0 | |
| `vmcb_clean` | 0 | 4.2 |
| `lbr_virt_control`, `pause_*`, `avic_*`, `ghcb_gpa`, `vmsa_pa` | 0 | |

Deliberately **not** intercepted: `INTR`, `NMI`, `SMI`, `INIT`, `VINTR`, `IOIO_PROT`, `HLT`, `PAUSE`, `INVLPG`, `INVLPGA`, `RDTSC`, `RDTSCP`, `RDPMC`, `XSETBV`, `INVD`, `WBINVD`, `MONITOR`/`MWAIT`, `VMMCALL`, descriptor-table access, task switch. Notes: (a) `XSETBV` runs natively; XCR0 is not switched by VMRUN and root uses no XSAVE state, so sharing is harmless [U34]; this is why `HVX_XSETBV` never comes from AMD. (b) `INVLPGA` runs natively and can only invalidate ASID-tagged TLB entries (accepted in 03 §13.2 A-F19). (c) `INIT` and `SMI` behaviour with GIF and without an intercept is unverified [U13]; on a nested guest neither is expected after boot.

### 6.3 Guest state (`vmcb_setup_guest`, one function, reads only `lf` and live registers)

| Field | Value |
|---|---|
| `rip`, `rsp` | `lf->resume_rip`, `lf->resume_rsp` (A-F3: the one launch frame, 03 §7.2) |
| `rflags` | `(lf->rflags & ~(RF | VM | TF)) | 2`. IF is the caller's (1) |
| `rax` | `lf->gpr.rax` (0 = `HV_OK`). The other GPRs go through `be->launch_gpr`, not the VMCB (A-F4) |
| `es`, `cs`, `ss`, `ds` | selector from `asm_read_*`; attrib `vmcb_attr_from_lar(LAR)`; limit `LSL`; base 0. `LAR` or `LSL` failure on a non-null selector is `HV_ERR_VMLAUNCH` (diagnostic, not silent) |
| `gdtr`, `idtr` | `sgdt`/`sidt` base and limit; selector 0, attrib 0 |
| `cr0`, `cr3`, `cr4`, `cr2` | live (`__readcr0`...). A-F19: CR2 now captured. CR3 is the launching process's, which is correct for the guest |
| `efer` | live EFER with `EFER_SVME` (already set by `cpu_enable`); VMRUN requires SVME=1 in the guest EFER. `be->efer_shadow` keeps the value without SVME |
| `dr6`, `dr7` | live |
| `g_pat` | `rdmsr(0x277)` (the NPT guest PAT) |
| `dbgctl` | `rdmsr(0x1D9)` under SEH; 0 on fault |
| `cpl` | 0 |
| `s_cet`, `ssp`, `isst_addr`, `br_*`, `last_excp_*` | 0 (CET refused) |
| `fs`, `gs`, `ldtr`, `tr`, `kernel_gs_base`, `star`, `lstar`, `cstar`, `sfmask`, `sysenter_*` | **not filled by hand**. `asm_vmsave(vmcb_pa)` stores the live values with full hidden state (A-F7c). It is executed after every other field is written (it touches only these fields). Hand-filled `tr.base == 0` would be fatal once `VMLOAD(guest)` runs |

### 6.4 Host entry and the VMRUN loop (`asm_svm_host_entry`, no return)

`RCX = v`. Entered from C at DISPATCH with IF=0, SVME=1, on the Windows thread stack. `HV_HOST_TOP` is at `v->host.rsp_top` (slot-L alias, 16-byte aligned): `[top] = v`, `[top+8] = vmcb_pa`. The frame is `HV_EXIT_FRAME` (0xF0) plus 0x20 shadow space = 0x110 below `top`. Offsets are generated symbols (`V_HOST_CR3`, `V_HOST_RSP`, `V_HOST_GDTR`, `V_HOST_IDTR`, `V_HOST_CS`, `V_HOST_DS`, `V_HOST_TR`, `V_BE`, `SC_HOST_VMCB_PA`, `SC_LAUNCH_GPR`, `SC_LAUNCH_MXCSR`, `FR_*`).

```
asm_svm_host_entry:                          ; PROC FRAME; .endprolog immediately; unwind data exists for tooling only
  ; --- A. leave Windows. IF=0 (launch stub). GIF still 1: close it first so no NMI sees a half-switched CPU
  clgi
  cld
  mov  rdx, [rcx+V_HOST_RSP]                 ; top
  mov  rax, [rcx+V_HOST_CR3]                 ; private PML4, PCID field 0, bit 63 clear
  mov  cr3, rax                              ; the Windows stack and this code are kernel VAs present in the private map (03 6.1)
  mov  rsp, rdx                              ; host stack, slot-L alias
  lgdt fword ptr [rcx+V_HOST_GDTR]
  lidt fword ptr [rcx+V_HOST_IDTR]
  ; reload CS with the private code selector (retfq), then SS/DS/ES = private data selector
  ; FS/GS: load null selectors, then wrmsr FS_BASE=0, GS_BASE=v, KERNEL_GS_BASE=0 (do not rely on what a null-selector load does to the base)
  mov  ax, [rcx+V_HOST_TR]
  ltr  ax                                     ; private TSS (available -> busy in the private GDT)
  ; --- B. capture root's own FS/GS/TR/LDTR/KGS/syscall state into the host VMCB
  mov  rax, [rcx+V_BE]
  mov  rax, [rax+SC_HOST_VMCB_PA]
  vmsave
  ; --- C. build the first frame from the launch image
  sub  rsp, 110h
  copy SC_LAUNCH_GPR (0x80 bytes) -> [rsp+20h+FR_GPR]; zero XMM0..5 slots; [rsp+20h+FR_MXCSR] = SC_LAUNCH_MXCSR
  jmp  .enter
.loop:                                       ; arrives here with RSP = top - 110h, frame holds the post-handler guest state
.enter:
  ldmxcsr [rsp+20h+FR_MXCSR]; movaps xmm0..xmm5, [rsp+20h+FR_XMM+i*16]
  mov  rax, [rsp+110h+8]                     ; guest vmcb pa (HV_HOST_TOP.aux)
  vmload                                     ; guest FS/GS/TR/LDTR/KGS/STAR/LSTAR/CSTAR/SFMASK/SYSENTER (the CPU now holds guest values)
  mov  rcx,[rsp+20h+FR_RCX]; rdx; rbx; rbp; rsi; rdi; r8..r15   ; every GPR except RAX and RSP; RAX stays = vmcb pa
  add  rsp, 110h                             ; RSP == top exactly. This is the value VMRUN saves in HSAVE
  vmrun                                      ; RAX = vmcb pa; VMRUN loads guest RAX/RSP/RIP from the VMCB
  ; ===== #VMEXIT. GIF=0, IF=0 (restored from HSAVE), RSP == top. CS/SS/DS/ES, GDTR/IDTR, CR0/CR3/CR4, EFER, RFLAGS are the host's.
  ; FS/GS/TR/LDTR/KGS/syscall MSRs are still the guest's. GPRs are the guest's. RAX is not trusted. [U2]
  sub  rsp, 110h                             ; flags only; no register is disturbed
  mov  [rsp+20h+FR_RCX], rcx ; rdx ; rbx ; rbp ; rsi ; rdi ; r8..r15           ; frame.gpr.rax is filled later from the VMCB
  mov  rax, [rsp+110h+8]
  vmsave                                     ; write the guest's FS/GS/... back into the VMCB (it may have changed: swapgs, wrmsr)
  movaps [rsp+20h+FR_XMM+i*16], xmm0..xmm5 ; stmxcsr [rsp+20h+FR_MXCSR]
  mov  dword ptr [rsp+20h+FR_PAD], 1F80h ; ldmxcsr [rsp+20h+FR_PAD]   ; default MXCSR for root C code; FR_PAD is the unused u32 pad[3] of HV_EXIT_FRAME (offset 0xE4)
  mov  rcx, [rsp+110h]                       ; v
  mov  rax, [rcx+V_BE]
  mov  rax, [rax+SC_HOST_VMCB_PA]
  vmload                                     ; root's FS/GS/TR/LDTR/KGS: host GS base = v, host TR = private TSS
  lea  rdx, [rsp+20h]                        ; frame
  call svm_exit_dispatch                     ; RCX=v, RDX=frame. EAX: 0 resume, 1 devirt (v->devirt filled)
  test eax, eax
  jnz  asm_svm_devirt_tail                   ; (10.2) never returns
  jmp  .enter                                ; the frame already holds what the dispatcher wanted loaded
```

Ordering rationale. (1) `CLGI` first: from then on hardware holds NMI, INIT and SMI until the first VMRUN, so the CPU cannot take an event between "private CR3" and "private IDT" (A-F7a). (2) No `STGI` after `VMRUN` (A-F7a): root runs with GIF=0 and IF=0 until it executes `VMRUN` again or the devirtualize tail [U1]. (3) `VMSAVE guest` happens before anything else that could touch GS or TR; `VMLOAD host` is the last thing before C runs, so no C code ever sees a guest GS/TR (A-F7b). (4) `v` comes from `[top]` (03 §8.2); `KeGetCurrentProcessorNumberEx` and GS are never used (A-F7b). (5) XMM0..5 and MXCSR are saved in the frame and restored before `VMRUN` (A-F7e); XMM6..15 are not touched by root code (compiled SSE2, callee-saved by ABI) and are therefore still the guest's at `VMRUN`; `rootlib.c` memory functions use `rep movs/stos`.

**Reviewer additions to the host entry.** (1) Directly after `cld`, clear `CR0.TS` and `CR0.EM` in the live CR0 (`mov rax, cr0 / and / mov cr0, rax`). The host CR0 is saved by `VMRUN` and restored at every `#VMEXIT`; the loop executes `movaps` and `stmxcsr` before any C code, and a host CR0 with TS set would turn the first exit into `#NM` in root. The guest's CR0 was already captured into the VMCB by `vmcb_setup_guest` and is not affected. `svm_cpu_launch` asserts `CR4.OSFXSR` and `CR4.OSXMMEXCPT`. (2) Use `lldt` with a null selector before the host `vmsave` so the host VMCB holds a null LDTR whatever Windows had. (3) The private fault stubs do not use GS (03 section 6.3 as corrected), so the `wrmsr GS_BASE = v` here is a debugger aid, not a dependency. (4) Per 03 section 15.3 item 4: the private GDT must hold valid, accessed descriptors at exactly the CS/SS/DS/ES selector values that are live at `VMRUN`, because `#VMEXIT` reloads those four registers from the host GDT by selector (APM, memory; a bad descriptor there is a shutdown, not a fault).

Windows in the two-instruction window. Between `vmload` (guest) and `vmrun` the CPU holds the guest TR while the private IDT is active. A fault in those instructions would use the guest TSS for stack switching. The only instructions there are register loads and `add rsp`; the `VMRUN` operand is asserted valid at launch, so I accept the window [U31]. An exception from `VMRUN` itself (bad RAX) lands on the guest TSS stack and ends in whatever Windows does; it cannot occur if the launch asserts hold.

DR7. If the APM does not restore host DR7 on `#VMEXIT` [U3], root would run with the guest's breakpoints enabled. `svm_exit_dispatch` step 1 reads `vmcb->state_save.dr7` (memory, not a debug-register access) and, only if any of its enable bits (7:0) is set, writes `DR7 = 0` once in root. The guest's value is loaded again from the VMCB at the next `VMRUN`. If the CPU does restore host DR7, the write is redundant and harmless.

Stack depth. The root path is C: `svm_exit_dispatch` -> `hv_core_exit` -> analysis. 32 KiB (03 §6.2) with a guard page below; the dispatcher records the stack pointer minimum in `HV_CPU_STATS`.

### 6.5 Launch outcomes

| Event | Result |
|---|---|
| Asserts or checker fail before `asm_svm_host_entry` | C returns an `HV_ERR_*`; `asm_hv_launch` epilogue returns it; CPU is still plain Windows; session rolls back (03 §7.5) |
| First `VMRUN` returns exit code -1 | `svm_exit_dispatch` abort-launch (10.3); the checker rule id is in the report |
| `VMRUN` succeeds | the guest executes `asm_hv_launch_resume` with `RAX = 0`; `hv_cpu_launch` sets `RUNNING` |
| Fault in host entry before `VMRUN` | private IDT, `hv_root_fatal(ROOT_FAULT)`; since the CPU has never run a guest, the fatal path uses the `launch_desc` image (03 §11.3 step 3) and the safe VMCB |

## 7. Exit path

### 7.1 `svm_exit_dispatch(v, frame)` (C, ROOT; called from the loop with GIF=0, IF=0, host GS = `v`)

Returns 0 to resume, 1 to devirtualize. Steps in this order (03 §8.4 refined):

1. `v->frame = frame; v->stats.exits++`. `HV_ASSERT(v->magic == 'HVCP' && v->index < g_hv.cpu_count && be->magic == 'SVMC')`. Write `vmcb->control.eventinj = 0` (the field is software input; clearing it each exit means a stale injection can never repeat [U11]). Apply the DR7 rule of 6.4. `frame->gpr.rax = vmcb->state_save.rax` (guest RAX lives in the VMCB; the CPU RAX after exit is not used). Copy `exit_code`, `exit_info_1/2` to `be->last_*`.
2. Epoch check: `np_epoch` and `cfg_epoch` (03 §5.6). A stale NP epoch sets `be->tlb_request` (section 9.4) and records `seen_np_epoch`; a stale config epoch calls `cfg_apply`.
3. `code = vmcb->control.exit_code` as **u64**. If `code == SVM_EXIT_INVALID` (-1): abort-launch if `!v->first_entry_done` (10.3), else `hv_root_fatal(ENTRY_FAILURE, ...)` with the checker rule (4.5) in P3 and the VMCB copied into the crash record. Then `v->first_entry_done = 1`.
4. Decode into `v->exit` (`svm_decode.c`): `rip = state_save.rip`, `cr3 = state_save.cr3 & 0x000FFFFFFFFFF000`, `cpl = state_save.cpl`, `raw_reason = (u32)code`, `raw_qual = exit_info_1`, `raw_aux = exit_info_2`. For the instruction-class exits (CPUID, MSR, MOV-CR, and the SVM instructions) `ins_len = nrip - rip`, `ins_len_valid = 1`, asserted 1..15; `nrip == 0` or `nrip <= rip` is `hv_root_fatal(NO_NRIP, ...)` (A-F14, 03 §8.4). `HVXF_VECTORING_VALID` if `exit_intinfo` bit 31 is set. `nmi_unblocked` is always 0.
5. Switch (7.3). Unknown code: `hv_root_fatal(UNKNOWN_EXIT, code, exit_info_1, rip)` (A-F19).
6. `hv_flight(...)`; `a = hv_core_exit(v, &v->exit)` for core-class exits.
7. Apply `a`: `ADVANCE` -> `advance_rip` (7.9); `RETRY` -> nothing; `INJECTED` -> already written to `eventinj`; `STEP` -> impossible on AMD (`step_arm` returns `HV_ERR_CAP_UNAVAILABLE`; assert); `DEVIRT` -> `svm_devirt_prepare`, return 1.
8. Re-injection of the interrupted event (7.4).
9. `frame->gpr.rax` back to `vmcb->state_save.rax`. `vmcb->control.tlb_control = be->tlb_request; be->tlb_request = 0` (section 9.4). Return 0.

### 7.2 CPUID rule table (AMD half of `plan.cpuid_rules`)

The CPUID handler is core's (`hv_cpuid_policy`, 03 §4.5): channel check first (leaf == session leaf, CPL 0 from `state_save.cpl`, token), then the rule table, then native `cpuid` in root. The backend supplies:

| Leaf (subleaf any) | Rule | Reason |
|---|---|---|
| `8000_0001` | `ECX &= ~(1<<2)` (SVM); also clear `ECX[12]` (SKINIT/DEV) [U20] | We emulate no nested SVM; `SKINIT` is intercepted and answers `#UD` |
| `8000_000A` | `EAX = EBX = ECX = EDX = 0` | consistent with SVM absent |
| `4000_0000..4000_00FF` | pass through unchanged | Windows enlightenments, 03 §12.3 |
| `0000_0001` ECX[31] | pass through | we never add a hypervisor bit (02 §10.2) |
| everything else | pass through | |

Results are 32-bit and zero-extended into the 64-bit GPR slots (audit "verified": the existing handler already does this). The leaf is `(u32)frame->gpr.rax`, the subleaf `(u32)frame->gpr.rcx`. The existing per-CPUID `vmi_log_event` is gone.

### 7.3 Exit-code table (every code that can reach the dispatcher)

| Code | Name | Enabled by | Handler |
|---|---|---|---|
| `0x072` | CPUID | always | `HVX_CPUID`; ADVANCE, or DEVIRT for the UNLOAD service |
| `0x07C` | MSR | always (`MSR_PROT`) | 8.2: EFER, VM_CR, VM_HSAVE_PA private; the rest `HVX_MSR` |
| `0x07F` | SHUTDOWN | always | `hv_root_fatal(SHUTDOWN)` with the whole VMCB in the crash record (A-F19). The guest triple-faulted |
| `0x080` `0x082` `0x083` `0x084` `0x085` `0x086` | VMRUN, VMLOAD, VMSAVE, STGI, CLGI, SKINIT | always | `HVX_NESTED_VIRT_INSN`; core injects `#UD` (7.6) |
| `0x081` | VMMCALL | always, unless `HVS_FHC_PASS` (**Reviewer:** changed) | `HVX_FOREIGN_HYPERCALL`, 7.6: forward at CPL 0 under a parent, else `#UD` |
| `0x040 + n` | exception n | `plan` (`#UD` = n 6, `#BP` = n 3) | `HVX_EXCEPTION` (7.8). Any `n` not in the current mask is `UNKNOWN_EXIT` |
| `0x013` | write CR3 | `plan` has `CR3_LOAD` | `HVX_CR3_LOAD` (7.7) |
| `0x400` | NPF | `np_enable` | `HVX_NP_FAULT` (7.5) |
| `0xFFFF...` | INVALID | n/a | step 3 |
| anything else | | never enabled | `UNKNOWN_EXIT` |

The never-enabled codes include `INTR 0x60`, `NMI 0x61`, `SMI 0x62`, `INIT 0x63`, `VINTR 0x64`, `HLT 0x78`, `IOIO 0x7B`, `XSETBV 0x8D`. A `VMEXIT_INTR` that appears means the control area was corrupted; fatal is correct.

### 7.4 Re-injection of an event that was being delivered (A-F12)

`exit_intinfo` has the same layout as `EVENTINJ` (4.4). After the core handler returns:

- Instruction-class exits (CPUID, MSR, MOV-CR, SVM instructions, `#UD` intercept of an instruction): `exit_intinfo.V` must be 0 (instruction intercepts happen at instruction boundaries). If it is set, `hv_root_fatal(EVENT_STATE, ...)` (03 §8.5).
- NPF and exception-intercept exits with `exit_intinfo.V` set and no injection by the handler: copy `exit_intinfo` to `eventinj` including the error code, then resume without advancing RIP, **except** when its type is 4 (software interrupt: `INT n`) or it is a software exception (`#BP` vector 3, `#OF` vector 4, which hardware reports as type 4 or type 3 with those vectors): do not inject; resume at the same RIP, which re-executes the instruction and regenerates the event. Re-injecting an `INT n` needs the instruction length; re-execution avoids it. This is the rule I remember from KVM (`svm_complete_interrupts`) [U11].
- `exit_intinfo.V` set and the handler also injected: `hv_root_fatal(EVENT_COLLISION, ...)`. The only injection a NPF handler makes is this copy.
- NMIs: not intercepted, so no NMI-window logic exists. A hardware NMI during root is held by GIF=0 and delivered by the guest after the next `VMRUN`.
- An external-interrupt (type 0) event in `exit_intinfo` is injected as a virtual interrupt of that vector into the guest IDT. The APIC has already accepted it, so nothing is lost.

### 7.5 Nested page fault (code 0x400)

`svm_decode_npf` (pure, tested): `gpa = exit_info_2`; `info = exit_info_1` as u64; `present` = bit 0, `write` = bit 1, `user` = bit 2, `rsv` = bit 3, `fetch` = bit 4, `shadow_stack` = bit 6, `final_translation` = bit 32, `page_walk` = bit 33 (`svm_defs.h` already has the corrected constants; A-F19). `access = fetch ? HV_PERM_X : write ? HV_PERM_W : HV_PERM_R` (exactly one bit).

`HV_EXIT.u.np`: `gpa`, `gla = 0`, `gla_valid = 0` (AMD reports no guest linear address for NPF), `access`, `perm_present = HV_PERM_UNKNOWN (0x80)` (the fault bits do not tell which of R/W/X the entry grants; core re-reads the entry from `HV_NP`; request R7), `paging_struct = page_walk`, `nmi_unblocked = 0`.

Backend-private checks before core: `rsv == 1` is `hv_root_fatal(NP_MISCONFIG, gpa, info, rip)` with the walked entries (core provides `hv_np_walk_dump`); `gpa >= np.coverage_bytes` is `hv_root_fatal(NP_UNRESOLVED, ...)` (A-F11b; this converts today's livelock into a diagnosable crash). Everything else goes to `hv_core_exit`. `RETRY` resumes without advancing RIP and with `be->tlb_request` set by `np_flush` if the core changed an entry (9.4). DecodeAssists bytes (`guest_insn_len`, `guest_insn_bytes`) are ignored in v1.

A write to a write-protected page by the hardware walker setting guest accessed/dirty bits arrives as `write=1, page_walk=1`. The state machine treats it as the "paging structure" case of 02 §3.3 and releases the page [U18].

### 7.6 SVM instructions and `VMMCALL`

`VMRUN`, `VMLOAD`, `VMSAVE`, `STGI`, `CLGI`, `SKINIT` exits are `HVX_NESTED_VIRT_INSN`. Core calls `ops->inject(v, {vector 6, HV_EVT_EXCEPTION, no error code})` and returns `HV_ACT_INJECTED`; RIP is not advanced, so the guest takes `#UD` at the instruction, as a CPU without SVM does (A-F9). The inject path writes `control.eventinj = V | (3<<8) | 6`; it never executes `VMWRITE` or any Intel helper.

**Reviewer: `VMMCALL` is intercepted (03 §12.3 as corrected).** Exit code `0x081` is `HVX_FOREIGN_HYPERCALL`. Handler `svm_x_vmmcall`: if `state_save.cpl != 0`, inject `#UD` (no advance). Else by policy: `HV_FHC_UD` injects `#UD`; `HV_FHC_FORWARD` calls `asm_svm_vmmcall_forward(frame, &vmcb->state_save.rax)`, which loads XMM0..5 and MXCSR from the frame, RCX, RDX, R8..R11 from the frame and RAX from the VMCB, executes `VMMCALL` (`0F 01 D9`) in root (GIF = 0, IF = 0), stores RAX back to `state_save.rax` and XMM0..5 back to the frame, restores the default MXCSR and its own callee-saved registers, and returns; the handler then advances RIP by NRIP. Every call increments `stats.foreign_hc`; the first 64 per CPU are written to the flight recorder with RCX (the Hyper-V call code is in its low 16 bits). For the flush call codes (2, 3, 0x13, 0x14; memory, unverified) the handler also sets `be->tlb_request = g->tlb_flush_this` and increments the core `guest_tlb_epoch`, because whether the parent's flush reaches L2 translations is unknown (03 §12.3). A `#UD` or `#GP` raised by the forwarded `VMMCALL` itself arrives on the private IDT and is fatal `ROOT_FAULT` with the call code in the record; that is the diagnosable form of "the parent does not accept hypercalls from L1 host mode". The rest of the original paragraph (not intercepted, guest gets `#UD`) describes `HV_FHC_PASS`, which is now a diagnostic mode only.

### 7.7 MOV to CR3 (code 0x013, only when `plan` has `CR3_LOAD`; requires DecodeAssists)

With DecodeAssists, `exit_info_1` bit 63 is set and bits 3:0 are the source GPR number for a `MOV CRn, reg` exit [U10]. If bit 63 is clear on a `MOV` exit: `hv_root_fatal(UNKNOWN_EXIT, ...)` (we have no fallback decoder). Handler, in `svm_exit.c`:

1. `reg = info1 & 0xF`; value = the frame GPR, except `reg == 4` (RSP), whose value is `state_save.rsp` (the frame has no guest RSP).
2. Validity: `new = value & ~(1<<63)` if `CR4.PCIDE` (read from `state_save.cr4`), else `value`. If any bit above `MAXPHYADDR` is set in `new`, inject `#GP(0)` and return `INJECTED` [U27].
3. `x->u.cr3.new_cr3 = new & 0x000FFFFFFFFFF000`, `raw_aux = value`. Core updates scope (`hv_an_cr3`) and returns `ADVANCE`.
4. On `ADVANCE` the AMD wrapper performs the write itself, which is why `advance_rip` alone is not enough for this class: `state_save.cr3 = new`; TLB: if `PCIDE && (value >> 63)` no flush, else `be->tlb_request = g->tlb_flush_nonglobal` (7 with FlushByAsid, else 1); then `advance_rip`.

The intercept is a fault-like exit (before the write), so `exit.cr3` is the old CR3 and `new_cr3` the new one. The exit rate equals the context-switch rate (plus every user/kernel transition under KVA shadow, which 02 §2.4 refuses for CR3-scoped capabilities).

### 7.8 Exception intercepts and `#UD` for syscall emulation

`HVX_EXCEPTION` carries `vector = code - 0x40`; `has_ec` from the table of vectors that push an error code (8, 10, 11, 12, 13, 14, 17, 21, 29, 30); `ec = (u32)exit_info_1`; `aux = exit_info_2` for `#PF` (CR2). Neither `NRIP` nor `guest_insn_len` is valid for an exception exit [U8], so the `#UD` handler (02 §6.2 step 3) reads the instruction bytes at the guest RIP through `gva_walk`/`hv_host_read_phys` as 02 specifies.

Re-injecting an exception the analysis does not consume: `ops->inject` with the original vector, `has_error_code`, `error_code`; for `#PF` the backend first writes `state_save.cr2 = aux` (an intercepted `#PF` does not update the guest CR2 [U9]). A hardware-generated `#BP` (INT3) is re-injected as `HV_EVT_SOFT_INT` vector 3 with `ins_len = 1`; the backend encodes type 4 and sets `control.nrip = rip + ins_len` so the pushed return address is correct (valid with NRIPS) [U11].

SYSCALL/SYSRET emulation (02 §6.2) needs these backend facilities:
- `reg_get/reg_set` for RCX, R11, RIP, RSP, RFLAGS, STAR, LSTAR, SFMASK, KernelGsBase (section 7.10). The syscall MSRs live in the VMCB state-save area and are current after every exit because the loop runs `VMSAVE guest`.
- Setting CS/SS to the flat SYSCALL/SYSRET descriptors. `HV_REG` has `HVR_CS_SEL`/`HVR_SS_SEL`/`HVR_CPL` only; the descriptor cache fields (attribute, limit, base) have no setter in 03 §4.1. The AMD helper `svm_set_flat_segments(v, SVM_SEG_SYSCALL64_KERNEL | SVM_SEG_SYSRET64_USER | SVM_SEG_SYSRET32_USER)` writes `cs`/`ss` with: selector from STAR, base 0, limit 0xFFFFFFFF, attribute `0x0A9B` (kernel code, L=1, G=1) / `0x0C93` (kernel data) / `0x0AFB` and `0x0CF3` (64-bit user code and data) / `0x0CFB` and `0x0CF3` (compatibility-mode user code has L=0, D=1), and `cpl`. Request R3: core must call it through an ops entry, or `HV_REG` gains the segment-state registers.
- `EFER.SCE` toggling uses `be->efer_shadow` and `be->sce_forced_off` (8.3). `state_save.efer = compose(be)`.

### 7.9 `advance_rip`, `inject`, TF rule

`advance_rip(v)` (backend, root): `rip = vmcb->control.nrip` (never `rip + guest_insn_len`; A-F14); `control.int_shadow &= ~1` (clear the interrupt-shadow bit, the instruction retired); clear `RFLAGS.RF` in `state_save.rflags`; then, if `RFLAGS.TF` is set, queue a `#DB` with `state_save.dr6 |= 0x4000` (BS) as an exception-type event at the new RIP (03 §8.6 step 3, KVM behaviour from memory, **unverified** on AMD [U26]). The TF-queued `#DB` and a handler-injected event cannot coexist: advance is only called for `HV_ACT_ADVANCE`, which means the handler did not inject.

`inject(v, ev)` (backend, root): if `control.eventinj` bit 31 is already set, return `HV_ERR_BUSY`. Else encode per 4.4; for type 4 set `control.nrip = rip + ins_len`; for `#PF` write `state_save.cr2`; store `eventinj` last. It never advances RIP.

### 7.10 The remaining ops

| Op | AMD implementation |
|---|---|
| `reg_get/reg_set` | `HVR_RIP/RSP/RFLAGS/CR0/CR2/CR3/CR4/DR6/DR7` -> `state_save` fields. `HVR_EFER_REAL` -> `state_save.efer`. `HVR_EFER_SHADOW` -> `be->efer_shadow`; setting it recomputes `state_save.efer` (8.3). `HVR_FS_BASE/GS_BASE/KERNEL_GS_BASE/STAR/LSTAR/CSTAR/SFMASK` -> `state_save.fs.base`, `gs.base`, `kernel_gs_base`, `star`... (current because of `VMSAVE guest` after each exit; changes take effect at the next `VMLOAD guest`). `HVR_CS_SEL/SS_SEL` -> selector fields. `HVR_CPL` -> `state_save.cpl`. `HVR_INTR_SHADOW` -> `control.int_shadow & 1`. `reg_set` asserts reserved bits (core validated them) |
| `step_arm` | returns `HV_ERR_CAP_UNAVAILABLE`; never called |
| `np_flush(v, kind)` | `HV_FLUSH_THIS`: `be->tlb_request = g->tlb_flush_this`; `HV_FLUSH_ALL`: `SVM_TLB_CONTROL_FLUSH_ALL_ASIDS`. Applied at the next `VMRUN` (9.4). Never `INVLPGA` |
| `cfg_apply(v, cfg)` | writes `intercept_exceptions` and the CR3-write bit from `cfg`. MSRPM edits for added MSR intercepts are done by the control plane under `control_mutex` before the SYNC; `cfg_apply` only re-reads the epoch. Needs the `HV_CFG_EPOCH` fields of request R1 |
| `tsc_adjust(v, delta)` | `vmcb->control.tsc_offset += delta`. Off by default on AMD in v1 (11.4); at devirtualize a non-zero offset needs the TSC fix of 10.1 |
| `crash_capture(v, out)` | copies `control` bytes 0x000..0x0FF and `state_save` bytes 0x000..0x297 (0x100 + 0x298 = 920 bytes) plus `be->last_*` into the record. 03 §11.4 gives `vendor[64]` qwords (512 bytes), which is too small; request R2 for `vendor[120]` |
| `devirt(v, rax_status)` | `svm_devirt_prepare` then the tail (section 10) |

## 8. MSRs: MSRPM, EFER, VM_CR, VM_HSAVE_PA

### 8.1 MSRPM (`msrpm.c` pure, `global_create`)

Layout (audit "verified"): 2 pages (8 KiB), 2 bits per MSR (even bit read, odd bit write), three ranges: `0000_0000..0000_1FFF` at byte 0x000, `C000_0000..C000_1FFF` at 0x800, `C001_0000..C001_1FFF` at 0x1000, 2 KiB each; the last 2 KiB are reserved. An MSR outside the three ranges always exits when `MSR_PROT` is set [U14]. Vectors for the pure test:

| MSR | Byte | Bit (read / write) |
|---|---|---|
| EFER `C000_0080` | `0x820` | 0 / 1 |
| VM_CR `C001_0114` | `0x1045` | 0 / 1 |
| VM_HSAVE_PA `C001_0117` | `0x1045` | 6 / 7 |

Derivation: range base + (msr - range start) * 2 bits. EFER: `0x800 + 0x80*2/8 = 0x820`. VM_CR: `0x1000 + 0x114*2/8 = 0x1045` bit 0. VM_HSAVE_PA: `0x1000 + 0x117*2/8`, which is bit offset `0x22E`, byte `0x45`, bit 6.

`global_create` sets exactly those six bits (the fixed set). Further bits (syscall MSRs for tracing, LSTAR for driver trace) are added by the control plane through `cfg` before a strict SYNC; the VMCB clean bit `IOPM_MSRPM` is never set, so the CPU rereads the MSRPM at every `VMRUN` and the next resume after the SYNC sees the change [U14].

Synthetic Hyper-V MSRs `4000_0000..4000_00FF` and every other MSR outside the three ranges exit on every access (A-F10e). Windows under Hyper-V uses the synthetic ones for end-of-interrupt, timers and IPIs if the enlightenment bits in CPUID `4000_0004` say so, so the exit rate can be high and each one is also an L0 exit (11.4).

### 8.2 `svm_handle_msr` (root, `svm_exit.c`)

`idx = (u32)frame->gpr.rcx`; `wr = exit_info_1 & 1`; the value of a write is `(rdx << 32) | (u32)rax` using `frame->gpr.rax` (already the VMCB RAX). Order:

1. `idx` is EFER, VM_CR or VM_HSAVE_PA: AMD-private handling, below. These never reach core, so core's table needs no AMD MSR numbers (03 §14.4 Q4: the shadow mechanism for SCE and SVME is one mechanism, owned here).
2. Otherwise `HVX_MSR` to core; core's `hv_msr_policy` returns pass, emulated value or `#GP`. For "pass" core performs the access in root with `hv_rdmsr_safe`/`hv_wrmsr_safe` (fixup on a fault, 03 §6.3); a fault means the MSR does not exist and core injects `#GP(0)` through `ops->inject`. This turns A-F10e (`__readmsr` of a missing MSR faulting in root) into a guest `#GP`, as on hardware.
3. On `ADVANCE` for a read: `frame->gpr.rax = (u32)value; frame->gpr.rdx = value >> 32`. For a write: nothing to store. `advance_rip`.

Private handling:

| MSR | Read | Write |
|---|---|---|
| EFER | `(be->efer_shadow & ~EFER_LMA) | (state_save.efer & EFER_LMA)`; SVME is always 0 in the shadow | validate (8.3); on failure `#GP(0)`; else update the shadow and recompute the real value |
| VM_CR | `(be->vm_cr_shadow & (DPD | R_INIT | DIS_A20M)) | LOCK | SVMDIS` (SVM looks disabled, consistent with the CPUID rule) | bits 63:5 non-zero -> `#GP(0)`; else store bits 2:0 in the shadow; never written to hardware |
| VM_HSAVE_PA | 0 | `#GP(0)` (the MSR does not exist from the guest's point of view). A guest write can never move the host-save area (A-F10a, A-F10d) |

No guest write ever reaches the real `EFER`, `VM_CR` or `VM_HSAVE_PA` (A-F10c: the old code executed `__writemsr(MSR_EFER, ...)` in root and changed the host EFER).

### 8.3 EFER shadow

`be->efer_shadow` is what the guest believes. The real value is `real = (shadow & ~SCE_IF_FORCED) | EFER_SVME | real_LMA`, where `SCE_IF_FORCED` is `EFER_SCE` when `be->sce_forced_off`. `svm_efer_compose(be)` is a pure function. Guest write validation (`efer_wr_mask` = `SCE | LME | NXE` plus every bit already set in the launch EFER, so no bit position outside the verified set is needed [U24]):

- any bit outside `efer_wr_mask` and `LMA`: `#GP(0)`;
- `SVME` set: `#GP(0)`;
- a change to `LME` while `CR0.PG` is 1: `#GP(0)`;
- `LMA` is read-only: the new shadow keeps the hardware `LMA`.

The SCE toggle for syscall tracing (02 §6.2 piece 1; `SYSCALL` with SCE clear is `#UD` [U37]): on a CR3 load that enters or leaves scope, core calls `reg_set(HVR_EFER_SHADOW, shadow)` with `sce_forced_off` set by `cfg`; the invariant "real SCE is 1 whenever the CPU is not running a scoped target" (02 §6.5) is asserted in the flight-recorder step and by the tail, which writes `efer_shadow`, not the real value (10.2).

## 9. Nested paging (NPT)

### 9.1 Entry format (`npt_format.c`, PURE; `HV_NP_FORMAT g_npt_format`)

NPT entries use the IA-32e layout, with the nested walk acting as a user-mode access, so `U/S` must be 1 at every level (the audit lists this as correct; the old comments saying it is ignored are wrong). The bits used: P 0, RW 1, US 2, PWT 3, PCD 4, A 5, D 6, PS 7, software AVL 9..11, address bits 51:12, NX 63.

| Function | Result |
|---|---|
| `table_entry(child_pa)` | `child_pa | P | RW | US | A` (NX 0) |
| `leaf_entry(level, pa, perm, mt)` | level 1: `pa | P | US | A | D | (RW if W) | (NX if !X)`; level 2 or 3 adds `PS`. `pa` must be aligned to the level size and below 2^MAXPHYADDR. `mt` is validated and ignored: PWT, PCD and the large-page PAT bit stay 0 (audit: correct for an identity map, medium confidence [U17]). Level 3 asserts `plan.np_leaf_max_level == 3` |
| `entry_perm(e)` | 0 if not present and not NOACCESS; else `R | (RW ? W : 0) | (NX ? 0 : X)` |
| `entry_with_perm(e, perm)` | `perm == 0`: the NOACCESS form: clear P, set software bit 9 (`NPT_SW_NOACCESS`), keep the PFN and every other bit (hardware ignores the other bits of a not-present entry [U17]); `W` without `R`, or `X` without `R`: `HV_NP_BADENTRY` (NPT has no execute-only and no write-only); else rebuild P/RW/NX and clear the NOACCESS marker |
| `present(e)` | `P || NOACCESS marker` (the table walkers use it; hardware sees only `P`) |
| `is_leaf(e, level)` | level 1: true; level 2/3: `PS`; level 4: false |
| `pa(e)` | `e & 0x000FFFFFFFFFF000` (a large leaf's low bits are zero by alignment; PAT bit 12 is never set) |
| `root_value(pml4_pa)` | `pml4_pa` (the `n_cr3` value; bits 11:0 zero [U36]) |
| `caps` | 0 (`HV_NPF_EXEC_ONLY` and `HV_NPF_AD_BITS` absent) |

Accessed and dirty bits are pre-set in every entry. Otherwise the hardware nested walker may write A/D into tables that every CPU shares and that the control plane stores into with plain 64-bit writes, a race I cannot rule out [U17]. Pre-setting makes the walker's update a no-op. The cost: AMD cannot use the A/D scan for coarse memory tracing (02 §7.2), which is unavailable on AMD in v1 anyway.

Removed from `npt_defs.h`: `NPT_PERMS_NORMAL/W_TRAP/X_TRAP` (A-F19: they lacked U/S and would fault every access), `NPT_MASK_PERMS_CLEAR`, `NPT_PAT_4K`, `NPT_PAT_LARGE`, `NPT_ADDR_MASK_2MB/_1GB`. The bitfield `NPT_ENTRY` union stays for debugging only.

### 9.2 Shared tree, coverage, large pages, split pool

The tree is core's (`HV_NP`, 03 §5.5): one PML4 and one `n_cr3` value for all CPUs; built by `hv_np_build(plat, &g_npt_format, plan, ranges, &np)` at START at PASSIVE; identity, all RWX, no watches. The AMD-specific inputs:

- `coverage = min(2^MAXPHYADDR_min, 2^48)` (03 §5.5, A-F11b). With Page1GB, 1 GiB leaves cover it in at most 2^18 PDPT entries (2 MiB of PDPT pages at the maximum); a nested host often reports MAXPHYADDR 40 to 48 (unverified), so 2^10 to 2^18. Without Page1GB the tree uses 2 MiB leaves and covers 512 GiB at most; START refuses if `MmGetPhysicalMemoryRanges` has a range above that.
- `HV_NP_PAGE_MAP` tracks the VA of every table page by PA (no `MmGetVirtualForPhysical`; 01c `npt_child_va`).
- **Split pool.** The control plane splits a 1 GiB leaf into 512 2 MiB leaves and a 2 MiB leaf into 512 4 KiB entries from the pre-allocated pool (`split_pool_pages`, default 2048), never in root (A-F13). The split builds the entire child table with `leaf_entry` first (identity `pa`, `perm = RWX`), then replaces the parent with one aligned 64-bit store, then runs the strict SYNC (03 §5.6) because a CPU may hold a cached large translation. Entries are always written as whole 64-bit values with `pa` and permissions together, so a concurrent walker never sees a half-built entry.
- Memory above RAM (PCI BARs, the APIC, the AMD HyperTransport hole near 1 TiB) is mapped identity with the cache bits zero, like RAM. The final memory type still combines the guest's PAT and MTRR with the nested type [U17]. The old code did the same, and SimpleSvm-style hypervisors work on this basis; accepted at medium confidence.
- Hypervisor pages stay guest-accessible in v1 (03 §5.5 hole list).

### 9.3 Permission states (what the write-then-execute machine installs on AMD)

| State (02 §3.3) | Entry bits | `perm` | Fault the state is waiting for |
|---|---|---|---|
| IDLE / RELEASED | `P RW=1 NX=0` | R W X | none |
| ARMED | `P RW=0 NX=0` | R X | write -> NPF with `write=1` |
| DIRTY | `P RW=1 NX=1` | R W | fetch -> NPF with `fetch=1` |
| TRACE_NOACCESS | `P=0`, software bit 9 | none | any access (exact memory trace needs stepping, so unavailable in v1) |

An unwatched page never faults. A watched-page transition is: handler stores the entry (`entry_with_perm`), calls `np_flush(THIS)`, increments `np_epoch`, returns `RETRY`. No step is needed, because ARMED -> DIRTY grants the write that faulted and DIRTY -> ARMED grants the fetch that faulted. Only "grant for one instruction, then revoke" (03 §8.7) needs MTF, and write-then-execute does not.

### 9.4 TLB control

`tlb_control` is written only by `svm_exit_dispatch` step 9 and by `vmcb_setup_control` (first entry), from `be->tlb_request`, and is reset to `DO_NOTHING` after each entry because the hardware does not clear it [U7]. Encodings (`svm_defs.h`, audit "verified"): 0 nothing, 1 flush all ASIDs, 3 flush this ASID (needs FlushByAsid), 7 flush this ASID's non-global entries (needs FlushByAsid).

| Event | Request |
|---|---|
| first entry after launch | 1 |
| START commit, `HV_FLUSH_ALL` (03 §7.1 step 8) | 1 on every CPU, through SYNC |
| permission change or split (strict SYNC) | `g->tlb_flush_this` (3, or 1 without FlushByAsid) |
| lazy epoch behind (7.1 step 2) | same |
| MOV to CR3 emulation without PCID no-flush | `g->tlb_flush_nonglobal` (7, or 1) |
| nothing changed | 0 |

The VMCB clean bit for NP is moot (clean bits stay 0). `INVLPGA` is not used (A-F19: the old `npt_invalidate` comment claimed it).

### 9.5 No execute-only: what that means

NPT cannot express "execute but not read": `R` is implied by `P`. Consequences, none optional:

- `HV_F_NP_EXEC_ONLY` is never set; `entry_with_perm` rejects X-only (`HV_NP_BADENTRY`).
- The Tier-1 hook of 02 §5.2 (execute from a shadow page with patched bytes, data reads see the original) cannot exist: a page the CPU may fetch from is a page it may also read, so the sample would read the patched bytes. No two-view arrangement fixes that.
- Tier 2 (zero-modification: page non-executable, fault on every fetch, run the hook if RIP is a hook address, execute exactly one instruction, re-protect) needs a one-instruction primitive. 03 D6 has none on AMD in v1, so hooks, exact memory trace and IOCTL-dispatch tracing return `HV_ERR_CAP_UNAVAILABLE` on AMD. Write-then-execute capture, the headline capability, does not need it.

### 9.6 Nested paging off (milestone M1a)

With `HVS_NP_OFF`: `np_enable = 0`, `n_cr3 = 0`, no `HV_NP`, no NPF intercept. The guest runs on its own page tables directly, which is valid because the guest is already in 64-bit paged mode and there is no GPA translation to perform. This isolates launch, exit and unload from NPT. Watches, `np_flush` and anything touching `HV_NP` return `HV_ERR_CAP_UNAVAILABLE` in this mode.

## 10. Devirtualize, abort-launch, fatal path, power

### 10.1 What differs from 03 §9.1 on AMD

The AMD column of 03's table stands. Specifics: `VMLOAD` restores FS and GS bases, `KernelGsBase`, TR, LDTR, STAR, LSTAR, CSTAR, SFMASK and SYSENTER state in one instruction from the chosen VMCB (no TR busy-bit trick, no temporary GDT) [U4]. Restored by the tail instead: CR0, CR2, CR3, CR4, DR6, DR7, GDTR, IDTR, DS, ES, PAT, DEBUGCTL, EFER, `VM_HSAVE_PA` and the TLB. CS, SS, RSP, RIP and RFLAGS come from the `iretq` frame. XCR0 and DR0-3 are shared with the guest throughout and need nothing [U25, U34]. A non-zero `tsc_offset` leaves a TSC discontinuity at devirtualize (guest TSC = host TSC + offset): the tail may write `TSC = rdtsc + offset` when the offset was ever non-zero [U22]; v1 keeps the offset 0, so this is not exercised.

### 10.2 `svm_devirt_prepare` and `asm_svm_devirt_tail` (UNLOAD service)

`svm_devirt_prepare(v, frame, rax_status, kind)` (ROOT C) fills `v->devirt` (03 §9.3) and `be->devirt_vmload_pa`:

- `r15..rax` from the frame, with `rax = rax_status`; `rdx` is whatever core stored in `frame->gpr.rdx` (core fills the signature before it returns `DEVIRT`, 03 §10.1; request R8).
- `rip = vmcb->control.nrip` (UNLOAD: the instruction after the CPUID); `cs`, `ss` selectors from `state_save.cs/ss`; `rflags = state_save.rflags` (RF cleared); `rsp = state_save.rsp`.
- `cr0, cr3, cr4, cr2, dr6, dr7, dbgctl` and `g_pat` (as `image.pat`) from `state_save`; `efer` = the shadow with LMA/LME as real, SVME clear, SCE as the guest set it; `gdtr`, `idtr`, `ds`, `es` from `state_save`.
- `be->devirt_vmload_pa = be->vmcb_pa`; `be->devirt_kind = UNLOAD`.

The tail runs after `svm_exit_dispatch` returns 1: on the host stack, GIF=0, IF=0, private CR3 and tables.

```
asm_svm_devirt_tail:
  mov  rcx, [rsp+110h]                    ; v (read before leaving the host stack)
  lea  rsp, [rcx+V_DEVIRT_POP]            ; leave the host stack: the image is in HV_VCPU, a kernel VA mapped under both CR3 values
  mov  rax, [rcx+V_BE]
  mov  rax, [rax+SC_DEVIRT_VMLOAD_PA]
  vmload                                  ; FS/GS/TR/LDTR/KGS/STAR/LSTAR/CSTAR/SFMASK/SYSENTER from the guest (or safe) VMCB
  mov  rax,[rcx+DV_CR4]; mov cr4,rax      ; private CR3 has PCID 0, so CR4.PCIDE can be restored first
  mov  rax,[rcx+DV_CR0]; mov cr0,rax
  mov  rax,[rcx+DV_CR2]; mov cr2,rax
  mov  rax,[rcx+DV_CR3]; mov cr3,rax      ; guest CR3 (the kernel CR3 in the UNLOAD case: the caller was our driver, 03 §9.3 step 4)
  ; TLB: toggle CR4.PGE off and on; invpcid type 2 (all contexts) if CPUID.7.EBX[10] says it exists
  mov  rax,[rcx+DV_DR7]; mov dr7,rax ; mov rax,[rcx+DV_DR6]; mov dr6,rax
  lgdt fword ptr [rcx+DV_GDTR]
  lidt fword ptr [rcx+DV_IDTR]            ; from here an NMI uses Windows' own IDT, TSS (via VMLOAD) and GS
  mov  ax,[rcx+DV_DS]; mov ds,ax; mov ax,[rcx+DV_ES]; mov es,ax
  wrmsr PAT (277h) = image.pat ; wrmsr DEBUGCTL (1D9h) = image.dbgctl ; (optional TSC fix, 10.1)
  stgi                                    ; GIF=1; IF is still 0, so nothing is delivered before iretq [U21]
  wrmsr VM_HSAVE_PA = be->saved_hsave_pa  ; UNLOAD and FATAL only (not ABORT_LAUNCH)
  wrmsr EFER = image.efer                 ; SVME clear (UNLOAD and FATAL only)
  pop  r15 .. rax                         ; image GPRs
  iretq                                   ; RIP, CS, RFLAGS, RSP, SS atomically; IF restored here and nowhere earlier (I-F7)
```

**Reviewer: three corrections to the listing above; the corrected order is binding.**
1. *`vmload` moves down.* As listed, `vmload` is the first operation, so every later instruction that can fault (`mov cr4`, `mov cr0`, `mov cr3`, the `wrmsr`s) would fault with the guest TR and GS under the private IDT, where the fatal path cannot find its stack or `v`. Order: `mov rcx,[rsp+110h]`; `lea rsp,[image]`; CR4, CR0, CR2, CR3; PGE toggle (and `invpcid` if present); DR7, DR6; `wrmsr PAT` (see 2); then `vmload`; `lgdt`; `lidt`; DS, ES; `stgi`; `wrmsr VM_HSAVE_PA`; `wrmsr EFER`; pops; `iretq`. RCX is reloaded after each `wrmsr` (the listing uses RCX both as `v` and as the MSR index; keep `v` in a callee-saved register that the image pops later, for example R15, and never in RCX).
2. *No `wrmsr DEBUGCTL`; `wrmsr PAT` only with nested paging on.* Without LBR virtualization (never enabled here) `VMRUN`/`#VMEXIT` do not switch DEBUGCTL, so the live MSR already is the guest's and `state_save.dbgctl` is only the launch-time copy; writing it back would undo any change the guest made since launch. With `np_enable = 0` (`HVS_NP_OFF`) the PAT MSR is likewise shared and `g_pat` is stale, so the write is skipped in that mode. (APM from memory; unverified.)
3. *RCX clobber in the listing.* `wrmsr` needs ECX = MSR index, and the listing still dereferences `[rcx+DV_*]` after the first `wrmsr`. See 1.

`wrmsr` clobbers ECX/EAX/EDX only before the pops, so the GPR image is intact. `stgi` comes before the EFER write because the audit recommends it; what the CPU does if SVME is cleared with GIF=0 is unverified [U21]. If the tail faults before `lidt`, the private IDT sends it to `hv_root_fatal`; after `lidt`, Windows' IDT takes it. The image needs at least 0x100 bytes of writable slack below the pop area so that a stray push cannot overwrite live image fields (Windows' NMI and `#MC` use IST stacks, so this is only a guard; request R9).

### 10.3 Abort-launch (A-F8, 03 §7.5)

`svm_exit_dispatch` step 3: INVALID with `!first_entry_done`. `svm_devirt_prepare(kind = ABORT_LAUNCH, rax_status = HV_ERR_VMRUN)`: rip, rsp, rflags from `v->launch`, GPRs from `be->launch_gpr` with `rax = status`; **Reviewer: changed:** `devirt_vmload_pa = safe_vmcb_pa`, and CR0/CR2/CR3/CR4, DR6/DR7, GDTR/IDTR, the selectors, `g_pat` and EFER all come from `safe_vmcb->state_save` (the copy taken in 6.1 step 4), not from the guest VMCB. What silicon or a parent leaves in the guest VMCB after a `VMRUN` that fails its consistency checks is unverified, and the snapshot is known good. (Was: `devirt_vmload_pa = vmcb_pa`.) For this kind the tail **skips** the final two `wrmsr` (HSAVE, EFER) and leaves the CPU `ENABLED` (SVME=1, HSAVE programmed), which is the state 03 §7.2 `hv_cpu_launch` expects after a failed launch ("`cpu_disable` is the caller's job"). It still runs `stgi` (GIF must be 1 for Windows to continue) and the `iretq`. The status arrives in `EAX` at `asm_hv_launch_resume`. The checker rule id is in the report. (03 §7.5 describes abort-launch as a plain `devirt`; this refinement keeps the ENABLED state exact. Section 14.)

### 10.4 Fatal path and the safe VMCB (D2, 03 §11.3)

`hv_root_fatal` builds a safe guest context (03 §11.3 step 3). On AMD the tail's `vmload` must not load the failing guest's FS/GS/TR, which may be user-mode state. So for `FATAL`:

- `be->devirt_vmload_pa = be->safe_vmcb_pa`: the page that holds the launch-time `VMSAVE` snapshot (6.1 step 4). `VMLOAD` gives the original kernel GS base, `KernelGsBase`, TR, LDTR and syscall MSRs exactly as Windows had them at launch.
- `cr0, cr4, g_pat, dbgctl, gdtr, idtr` and the `cs/ss/ds/es` selectors come from `safe_vmcb->state_save` (the copy of the launch state), `efer = be->launch_efer`.
- `cr3 = g_hv.system_cr3`, `rip = hv_guest_fatal_thunk`, `rsp = v->host.fatal_guest_stack_top`, `rflags = 2`, argument GPRs per core.
- EFER and HSAVE are restored as for UNLOAD (this CPU leaves SVM), then the thunk calls `KeBugCheckEx` as ordinary Windows code. The other CPUs stay virtualized and transparent until the bugcheck freezes them by IPI.

The guest may write the safe VMCB page in v1 because it is mapped guest-accessible. A corrupted page makes the tail's `vmload` load garbage; that is the same risk class as the other root-visible pages and is the reason for the stage-7 hole list. The crash record is written before the tail, so the dump keeps it.

### 10.5 Power and CPU change (AMD content of 03 §9.5)

- Before S3/S4 the power callback runs STOP. The tail clears EFER.SVME and restores `VM_HSAVE_PA` on every CPU, so the OS saves a processor state without SVM bits. After resume, START repeats the whole sequence including `cpu_enable`. EFER, `VM_CR` and `VM_HSAVE_PA` are reset by a real S3 and need nothing from the driver beyond that.
- A missed callback is caught by PING (03 §9.5): a CPU that came back outside SVM answers CPUID natively. `cpu_enable` is never called on a CPU in state `RUNNING`.
- `KeRegisterProcessorChangeCallback` vetoes hot-add; the per-CPU allocation count is fixed at START (`HV_CPU_HARD_LIMIT` 1024).
- SMI in guest mode, INIT and `#MC` stay as they are: not intercepted, held by GIF=0 in root. Behaviour of SMM entry and `RSM` with an active guest is unverified [U13].

## 11. Running nested: SVM under Hyper-V on a Zen 3 host

The test environment is a Hyper-V guest on a Ryzen 7 5800X with nested virtualization enabled, so the backend runs as L1 under Hyper-V (L0) and Windows becomes L2. I have no run data. Everything in this section is a prediction to be checked by the probe dump and the bring-up ladder in 11.5; none of it is assumed by the code, which probes and refuses by name.

### 11.1 Test-VM preconditions (for `BRINGUP.md`, owner T)

Generation 2 VM; `Set-VMProcessor -ExposeVirtualizationExtensions $true` for AMD (supported since which Windows build I do not remember [U28]); inside the guest: VBS, memory integrity (HVCI), Credential Guard, the Hyper-V role, Virtual Machine Platform and WSL2 all off, otherwise Windows itself runs a hypervisor, `EFER.SVME` is already set and START refuses (section 2.3). Dynamic Memory off (ballooning and hot-add change the physical ranges the identity map is built from). No checkpoints while a session runs. Start with 1 vCPU, then 2, then 4.

### 11.2 What L0 is likely to expose or withhold (all unverified [U28, U32])

The Zen 3 silicon supports NPT, NRIPS, VMCB clean bits, FlushByAsid, DecodeAssists, Page1GB, a large ASID count, and (I believe) VGIF, AVIC and virtual VMSAVE/VMLOAD. What Hyper-V passes to an L1 guest is a separate question, and the probe's `vendor_caps` dump answers it.

| Item | Prediction | If wrong |
|---|---|---|
| CPUID `8000_0001` ECX[2] SVM | present when extensions are exposed | START refuses `HV_ERR_NO_SVM` |
| NP | present (nested virtualization without it is useless) | refuse `HV_ERR_NO_NPT` |
| NRIPS | likely present | **refuse**; there is no fallback (A-F14). If this is the blocker see Q3 |
| NASID >= 2 | likely a large value | refuse |
| FlushByAsid | likely | flush-all (3 becomes 1; slower, still correct) |
| DecodeAssists | likely | CR3 scope capability returns `HV_ERR_CAP_UNAVAILABLE`; the rest unaffected |
| VMCB clean bits | possibly present | unused; the VMCB clean field stays 0 |
| Page1GB | likely | 2 MiB leaves, coverage 512 GiB |
| MAXPHYADDR | 40..48 | coverage shrinks accordingly |
| VGIF, AVIC, vVMLOAD/VMSAVE, SEV, LbrVirt, GMET | probably withheld | unused anyway |
| `VM_CR`, `SYSCFG` readable | may fault under L0 | recorded invalid; SME check skipped |
| CPUID `4000_0000` Hyper-V leaves | present; `CPUID.1 ECX[31]` set | pass through |

Other behaviours that L0 decides and that I cannot predict: whether it enforces the same consistency checks as silicon (4.5 is my list) or more [U32]; whether it supports `V_INTR_MASKING = 0` with `INTR` not intercepted for an L2 [U32, 11.4]; whether it honours `tlb_control` values 3 and 7 or flushes everything [U35]; whether it reports NRIP for every intercepted instruction [U8].

### 11.3 The VMMCALL and hypercall risk (03 D1 is followed; this is my concern with it)

**Reviewer decision.** The author's concern is correct and the order of work below is inverted. Waiting for rung 6 with a `#UD` diagnostic means rungs 3 to 5 run with a guest that takes `#UD` on its first hypercall; with more than one vCPU Windows issues IPI and TLB-flush hypercalls within milliseconds. The forward path of 7.6 is therefore part of the first launch (package P14), on by default under a parent, and `HVS_DIAG_UD` plus `HVS_FHC_PASS` become the diagnostic that measures what the parent does *without* the intercept, run once at rung 5 for information. If the forward itself fails (a `#UD`/`#GP` in root on the `VMMCALL`, or wrong results), the last option before giving up nested AMD is to emulate nothing and answer hypercalls with `HV_STATUS_INVALID_HYPERCALL_CODE` (RAX = 2; memory) for the call codes that have an architectural fallback in Windows; that is not designed and would need its own review. The text below is kept for the reasoning.

Windows running under Hyper-V uses `VMMCALL` for Hyper-V hypercalls (the hypercall page it programs through synthetic MSR `4000_0001` contains `VMMCALL` on AMD) for TLB flush and IPI enlightenments, and for several others, when CPUID `4000_0004` recommends them. After we launch, that Windows is L2. This design does not intercept `VMMCALL`. If L0 forwards an L2 `VMMCALL` to L1 only when L1 asked for it and otherwise injects `#UD`, then every enlightened hypercall in Windows becomes a `#UD` and Windows will bugcheck or hang within seconds. If L0 services the hypercall regardless of the L1 intercept, nothing breaks. I cannot tell which [U29]. This is the first thing the nested bring-up must find out, and it must be found with evidence, not by waiting for a crash:

- A diagnostic configuration `HVS_DIAG_UD` (checked builds, request R4) intercepts `#UD` (exception bit 6), records to the flight recorder `rip` and the three bytes at `rip`, and re-injects. A flight record with bytes `0F 01 D9` is a guest `VMMCALL` that became `#UD`.
- Fallback if it does: `SVMF_FHC_FORWARD` (plan `HV_FHC_FORWARD`). Intercept `VMMCALL` (word 4 bit 1); the exit is `HVX_FOREIGN_HYPERCALL` (03 §4.3 says Intel only; request R6). Root loads XMM0..5 from the frame, loads RAX/RCX/RDX/R8/R9 from the frame and VMCB, executes `VMMCALL` in root, stores RAX and XMM0..5 back, and advances RIP. Identity mapping keeps the input and output GPAs valid. This executes a hypercall as L1 on behalf of L2 and is itself unverified under L0, including the case of a hypercall that wants to block or reschedule while GIF=0 [U29]. It is built only if the diagnostic proves it is needed.

If neither works, nested AMD is not usable for this design and only bare-metal AMD (without a parent) remains; 03 §12.6 already lists that environment.

### 11.4 Cost

Each guest exit is an L2 to L0 exit, L0 reflecting it into L1, our dispatcher, then four more L0-visible operations (`VMSAVE`, `VMLOAD`, `VMLOAD`, `VMRUN`) before the guest runs again. I expect tens of microseconds per exit; there is no measurement behind that. Mitigations already in the design: no logging in root, no per-exit allocation, no unnecessary intercepts (no `INTR`, `HLT`, `IOIO`, `XSETBV`, `RDTSC`), clean bits left 0 (no software cache to get wrong), large NPT leaves, flushes only on change. Two costs I cannot remove:

- **MSR exits for synthetic MSRs** (`MSR_PROT` forces every MSR outside the three ranges to exit): Windows with APIC enlightenments writes the synthetic EOI MSR on each interrupt. If measurement shows this dominating, the design offers one lever: `HVS_NO_MSR_PROT` (not implemented; request to 03 §12.2, because `MSR_PROT` is listed required there) which gives up EFER/VM_CR/VM_HSAVE_PA shadowing and SCE toggling.
- **NPT shadowing in L0.** L0 must compose our NPT with its own, probably lazily, so first access to every guest page causes an L0 exit and each `FLUSH_THIS_GUEST` may discard shadow state. Few watched pages and rare permission changes keep this down. Not measured.

`tsc_adjust` stays off by default on AMD in v1: Hyper-V's reference-time page assumes the vCPU's TSC, and an offset makes guest time drift against real time [10.1, U22].

### 11.5 Bring-up ladder (nested AMD; each rung has a pass condition before the next)

| Rung | What runs | Pass condition |
|---|---|---|
| 0 | all PURE tests (section 13) | green; vectors of 4.3, 8.1, 9.1 match |
| 1 | DriverEntry probe only | QUERY returns `vendor_caps`; compare with 11.2; record NRIP/NASID/DecodeAssists/Page1GB/MAXPHYADDR |
| 2 | `cpu_enable` then `cpu_disable`, no launch, x1000 (checked-build flag `HVS_STOP_AFTER_ENABLE`) | EFER/HSAVE read back; no fault; Driver Verifier clean |
| 3 | launch with `HVS_NP_OFF` and `HVS_BRINGUP_MIN` (word 3 = CPUID, SHUTDOWN only; no `MSR_PROT`), 1 vCPU, then UNLOAD | guest keeps running; PING returns the signature; UNLOAD returns to a normal system; on failure the checker rule id is in the report |
| 4 | same with `MSR_PROT` and the three MSRs | EFER read shows SVME clear; `wrmsr` of an SVME value gets `#GP`; synthetic MSR reads pass through |
| 5 | 1,000 START/STOP, then 2 and 4 vCPUs | no leaks (allocation counter), no stuck CPU |
| 6 | NP on, identity, no watches, `HVS_DIAG_UD` on | system boots a full session; zero foreign `VMMCALL`-as-`#UD` records, or the decision in 11.3 |
| 7 | one watch on a test page; write, then execute | the NPF sequence of 9.3; hash of the snapshot equals the buffer |
| 8 | CR3 intercept and `#UD` syscall emulation (stage 3) | per 02 §13 stage 3 |

**Reviewer additions to the ladder.** Rungs 3 to 8 run with `VMMCALL` intercepted and forwarded (7.6). New observables at rung 3 and every later rung: forwarded-hypercall count by call code and synthetic-MSR exit count by index (DIAG). New rung 5a (after rung 5, before NP): 2 then 4 vCPUs for 30 minutes under a workload that maps, protects and frees memory from many threads and migrates them across processors (heavy `VirtualAlloc/VirtualProtect/VirtualFree`, file mapping churn, a kernel-pool stress under Driver Verifier special pool). Pass: no bugcheck of class memory corruption (0x50, 0x1A, 0x139, 0xC4 special-pool hits), and the flight recorder shows flush hypercalls being forwarded. This is the only evidence available for "a forwarded TLB-flush hypercall also flushes L2 translations"; a failure here points at 03 §12.3 and not at NPT, which is still off. New rung 5b: `Debug-VM -InjectNonMaskableInterrupt` from the host (cmdlet name from memory) at random times during 200 START/STOP cycles; pass: no bugcheck, `root_nmi` accounted. Rung 4 additionally reads real `CR0` in root once (test hook) and asserts TS = EM = 0.

## 12. Resolution of every AMD audit finding

| Id | Resolved by (exactly) |
|---|---|
| A-F1 VMCB layout | Already corrected in `svm_defs.h` as I read it (01c §8.3). Section 4.1 lists every field with its offset and asserts; I add the remaining asserts and require a manual check of the numbers. `sizeof(VMCB_STATE_SAVE_AREA) == 0xC00` stays |
| A-F2 segment attribute | 4.3: constants 8..11, pure `vmcb_attr_from_lar` with the vectors of the table, `LAR`/`LSL` failure is an error, TR/LDTR/FS/GS come from `VMSAVE` |
| A-F3 wrong launch struct | 6.3: `rip`, `rsp`, `rflags` from `lf` (one `HV_LAUNCH_FRAME` for both vendors; 03 §7.2); the local `LAUNCH_CTX` type is deleted |
| A-F4 GPRs and RAX unseeded | 6.3 and 6.4: `lf->gpr` copied to `be->launch_gpr`; the host entry builds the first frame from it; VMCB `rax = lf->gpr.rax = 0`. There is no second return (03 A3), so `RAX == 1` is not needed |
| A-F5 shared stack | 6.4: the loop runs on the per-CPU host stack (slot-L alias, guard page), entered by a no-return routine; the launch frame is abandoned and resumed only at `asm_hv_launch_resume` |
| A-F6 `V_INTR_MASKING` | 6.2: `vintr` has `V_INTR_MASKING = 0`, no `INTR` intercept; first-run check in rung 6; fallback not designed (Q2) |
| A-F7 host side | a) 6.4: no `STGI` after `VMRUN`; GIF stays 0 in root. b) `VMSAVE guest` / `VMLOAD host` after every exit, `VMLOAD guest` before every entry; `v` from `[top]`, never GS or `KeGetCurrentProcessorNumberEx`. c) 6.3: FS/GS/TR/LDTR from one `VMSAVE`. d) host CR3 = private PML4 (03 §6.1), loaded at the start of the host entry. e) 6.4: XMM0..5 and MXCSR in the frame, default MXCSR for root |
| A-F8 no devirtualize | 10.2 tail (UNLOAD service through CPUID, per-CPU state, `VMLOAD`, CR/DR/GDT/IDT/PAT/DEBUGCTL restore, `STGI`, HSAVE and EFER, `iretq`); 10.3 abort-launch; 10.4 fatal; the driver calls `asm_hv_call` (CPUID), never `VMCALL`; free memory only at PASSIVE after every CPU confirms |
| A-F9 injection via `VMWRITE` | 7.6, 7.9: `ops->inject` writes `eventinj`; error code and `CR2` for `#PF`; the AMD code never includes the Intel helpers (layering check) |
| A-F10 MSR | a) `MSR_PROT` set (6.2); b) the EFER write-trap intercept is not used; c) EFER shadow only (8.3), the real EFER is never written by a handler; d) VM_CR and VM_HSAVE_PA shadowed (8.2); e) unknown MSRs get `#GP` through `hv_rdmsr_safe` fixup (8.2); f) EFER reads return the shadow (SVME clear) |
| A-F11 NPF never resolved | 9.1 to 9.3 and 7.5: shared tree, MAXPHYADDR coverage, Page1GB gate, LA57 refused (2.3), the state machine installs the permissions the fault needs (9.3), unresolvable GPA and RSV faults are fatal with state (7.5) |
| A-F12 EXITINTINFO | 7.4: copy to `eventinj`, with the software-event exception; collision and instruction-exit cases are fatal |
| A-F13 allocation in handler | 9.2: split pool at PASSIVE, splits only in the control plane; root imports checked (03 §3.4) |
| A-F14 RIP without NRIPS | 2.2 (NRIPS required), 7.1 step 4 and 7.9: `nrip` only, `int_shadow` cleared, `nrip == 0` fatal |
| A-F15 SVMDIS and SVME in use | 2.3 and 5.1: SVMDIS refuses regardless of LOCK; SVME already set or a non-zero `VM_HSAVE_PA` with SVME set refuses; `cpu_enable` re-checks on its CPU and saves the old HSAVE value |
| A-F16 VMMCALL ABI and CPL | Channel is CPUID (03 §10.1): CPL 0 from `state_save.cpl` and token; no guest pointer is dereferenced; `VMMCALL` is not ours (7.6, 11.3). The handler `svm_handle_vmmcall` is deleted |
| A-F17 per-VCPU watches | One `HV_NP` and one watch table; strict SYNC for tightening; epoch for the lazy path; AMD flush = `tlb_request` (9.4) |
| A-F18 plumbing | Gate is the capability mask (core). `cpu_create` allocates all VMCB-side objects in one place and `cpu_destroy` frees them from the normal STOP path; MSRPM/IOPM are per session and not allocated twice; one interlocked counter in core; rollback clears `g_hv.vcpus[]` (03 §7.5); QUERY reports `vendor_caps` |
| A-F19 hardening and definitions | Unknown exit and SHUTDOWN fatal (7.3, 7.1); `INVLPGA` accepted unintercepted (6.2); NPF bits 32/33 as corrected and `NPF_INFO.flags` widened to `u64` (7.5); VGIF name conflict left to the manual check, constants unused (4.1); `NPT_PERMS_*` removed (9.1); CR2 captured, CET refused (6.3, 2.3); hypervisor pages in NPT: hole list at stage 7 (9.2); sleep and hot-add (10.5); per-CPUID log removed (7.2); "hardware fills clean bits" comment deleted, clean = 0 (4.2); committed `build/` objects: T removes them |

## 13. Tests (what A hands to T, and what only hardware can show)

### 13.1 PURE modules and the vectors they must pass

| Module | Test content |
|---|---|
| `vmcb_attr.c` | the six rows of 4.3 both ways (`from_lar`, `to_lar` round trip) |
| `msrpm.c` | the three rows of 8.1; an MSR in each range edge (0, 0x1FFF, C000_0000, C000_1FFF, C001_0000, C001_1FFF) lands in the right 2 KiB; an MSR outside returns "always exits" |
| `npt_format.c` | with perm RWX at level 1, pa `0x1000`: `0x1067`; ARMED (R+X): `0x1065`; DIRTY (R+W): `0x8000000000001067`; NOACCESS of the RWX entry: `0x1266` (and `entry_perm` is 0, `present` is true, `entry_with_perm(.., RWX)` returns `0x1067`); `table_entry(0x2000) = 0x2027`; level-2 leaf at `0x200000` RWX: `0x2000E7`; level-3 leaf at `0x40000000` RWX: `0x400000E7`; X-only and W-only return `HV_NP_BADENTRY`; `pa()` of every result returns the input address. These values follow from the bit positions in 9.1 and pin the encodings, not the hardware |
| `svm_decode.c` | `svm_decode_probe` on canned `SVM_RAW_PROBE`s: every refusal of 2.3 alone and combined; missing NRIPS, NP, NASID = 1, NX clear; `max_ext` below `8000_000A`; MAXPHYADDR default 36; Hygon vendor string. `svm_decode_npf` on every bit combination of EXITINFO1 including bits 32 and 33. `svm_eventinj_encode`: `#UD` = `0x80000306`, `#GP(0)` with EV = `0x80000B0D`, NMI = `0x80000202`, `#PF` error code 2 = `0x00000002_80000B0E`. CR3 check: reserved bits with and without `PCIDE`. `svm_efer_compose` and the EFER write validation of 8.3 over a truth table |
| `vmcb_check.c` | one VMCB per rule of 4.5 that violates only that rule returns that rule id; a VMCB built from sample live values (kernel CS/SS/TR from 4.3) passes |
| `svm_plan.c` | plan from probes with and without Page1GB, FlushByAsid, DecodeAssists; `CR3_LOAD` without DecodeAssists fails by name; hook requests fail with `HV_ERR_CAP_UNAVAILABLE` |
| Layout (`svm_defs.h`, `svm_priv.h`) | every assert of 4.1 plus the asm-offset generator output equals `offsetof` for each field used by `asm_svm.asm` |

### 13.2 Backend contract

T's fake backend runs the same orchestration tests against `g_hv_ops_amd` built with a fake `HV_PLAT` for the parts that are plain C (`plan`, decode, format); `cpu_*` and the root ops need hardware. A provides a "VMCB simulator" for `svm_exit_dispatch` in user mode: a table-driven test that feeds a synthetic VMCB with an exit code, exit info, `nrip`, `exit_intinfo` and checks the resulting VMCB (rip, eventinj, tlb_control, rax) and returned action, with a stubbed `hv_core_exit`. It cannot test the assembly.

### 13.3 What only hardware shows

The assembly loop and tail, `VMRUN` consistency, GIF and IF behaviour, TLB behaviour, MSRPM, nested L0 behaviour. The ladder in 11.5 is the plan. Intel does not help here; AMD is the only environment available.

## 14. Departures from, and problems in, `03-architecture.md` (followed anyway)

Problems I found, in order of how likely they cost time:

1. **VMMCALL not intercepted** (03 D1, §12.3). Possibly fatal for Windows under Hyper-V (11.3). 03 itself marks it unverified. I follow it; the AMD backend adds a diagnostic and a fallback switch.
2. **AMD v1 cannot do requirements 2 and 4.** 03 D6 plus no execute-only on NPT (9.5). Q5.
3. **03 §7.4 AMD loop** says the first entry loads GPRs from `v->be->guest_gpr` and later entries restore them from the frame. Two different sources for one loop head. Resolved here: the first entry builds a frame from the image and then both use the frame (6.4).
4. **03 §11.4** gives the AMD crash record 512 bytes of vendor data; 920 are needed (R2).
5. **03 §9.3 AMD tail and the fatal path.** The tail `VMLOAD`s from the guest VMCB, which for a fatal error holds the failing guest's FS/GS/TR. A launch-time snapshot page is needed (10.4), so 03 §5.3's three AMD pages become four (R5).
6. **03 §7.5 abort-launch** is a plain devirtualize, which would clear SVME and leave the CPU in a state that `hv_cpu_launch` (state `ENABLED`) does not expect. Resolved with an abort kind that keeps SVME and HSAVE (10.3). `cpu_disable` is idempotent, so either reading is safe; this one keeps the state machine exact.
7. **03 §4.3 `HVX_FOREIGN_HYPERCALL` is "Intel VMCALL only".** The AMD fallback needs it (R6).
8. **03 §4.3 `perm_present`** cannot be filled on AMD; I return `HV_PERM_UNKNOWN` (R7).
9. **03 §8.7 S7** says an interrupt delivered after a TF-stepped instruction clears TF in the gate so `#DB` never arrives. As I remember the architectural priority list, the single-step trap is taken before NMI and external interrupts, so the dangerous cases are different (faulting instruction, `POPF`/`IRET`/`SYSCALL` changing TF, `PUSHF` exposing it, STI/MOV-SS shadow) [U26]. The decision (no AMD step in v1) is unchanged; Q5 is about the real obstacles.
10. **03 §7.4** writes `mov cr3, [rcx+V_HOST_CR3]`; there is no such x86 form. Load into a register first (cosmetic).
11. **03 §9.3 AMD tail** says "`stgi` ... **unverified**". Followed; the ordering is in 10.2.
12. **Perm 0 on AMD.** `HV_NP_FORMAT.entry_with_perm` as 03 §4.4 defines it lists only illegal combinations; "no access" (`TRACE_NOACCESS`, 02 §7.2) is not stated. I define perm 0 as legal and encode it with a software bit (9.1).

Requests to the core and shared-header owner (each is a note for M0):

| Id | Request |
|---|---|
| R1 | `HV_CFG_EPOCH` fields: exception-intercept mask (`#UD`, `#BP`), CR3-write intercept flag, `sce_forced_off`, list of added MSR intercepts (index, read, write) |
| R2 | `HV_CRASH_RECORD.vendor[]` large enough for 920 bytes (`u64 vendor[120]`) |
| R3 | A setter for the flat SYSCALL/SYSRET descriptors (an ops entry or more `HV_REG` values: segment attribute, limit, base for CS and SS) |
| R4 | New refusal bits `HV_REFUSE_SME_ACTIVE`, `HV_REFUSE_NXE_OFF`; new `HV_START_CONFIG.flags`: `HVS_NP_OFF`, `HVS_BRINGUP_MIN`, `HVS_DIAG_UD`, `HVS_FHC_FORWARD`, `HVS_STOP_AFTER_ENABLE` (checked builds only for the last four) |
| R5 | 03 §5.3: AMD per-CPU allocation is four 4 KiB pages (VMCB, host VMCB, safe VMCB, HSAVE) |
| R6 | `HVX_FOREIGN_HYPERCALL` valid from the AMD backend under `HV_FHC_FORWARD` |
| R7 | `HV_PERM_UNKNOWN = 0x80` as a valid value for `HV_EXIT.u.np.perm_present`; core must not depend on it |
| R8 | For `HV_ACT_DEVIRT`, core fills `frame->gpr.rdx` (signature) before returning; `devirt(v, rax_status)` sets `rax` only |
| R9 | `HV_DEVIRT_IMAGE` keeps at least 0x100 bytes of writable slack below the pop area on both vendors, and carries `pat` and `dbgctl` fields |
| R10 | Core exports `hv_np_walk_dump(gpa, out)` (root-safe) for `NP_MISCONFIG` records |

## 15. Unverified items (AMD APM and hardware behaviour, from memory)

Collected from the tags above. None has been checked against the manual or silicon.

- **U1** `VMRUN` sets GIF=1; `#VMEXIT` clears GIF; host RFLAGS (so IF=0) is restored from the host-save area on exit. (03 §14.3 item 6 has the same.)
- **U2** The CPU RAX after `#VMEXIT` is not usable; the host RAX is not the VMCB address. The loop reloads it from the stack.
- **U3** Host DR6/DR7 are not restored on `#VMEXIT`; root may run with the guest's DR7 enabled (6.4).
- **U4** `VMSAVE`/`VMLOAD` transfer exactly FS, GS, TR, LDTR (with hidden state), KernelGsBase, STAR, LSTAR, CSTAR, SFMASK, SYSENTER_CS/ESP/EIP; `VMRUN` loads ES/CS/SS/DS, GDTR/IDTR, CR0/2/3/4, EFER, DR6/DR7, RFLAGS, RIP, RSP, RAX, CPL, G_PAT, DBGCTL from the VMCB and saves the host's segments (not FS/GS/TR/LDTR), GDTR, IDTR, CR0, CR3, CR4, EFER, RFLAGS, RIP, RSP, RAX in the host-save area.
- **U5** The list of `VMRUN` consistency checks in 4.5.
- **U6** The 12-bit VMCB segment attribute format (high confidence; matches the audit, SimpleSvm and KVM as I remember); the VMCB limit is the scaled byte limit.
- **U7** `tlb_control` semantics and encodings 0, 1, 3, 7; the hardware does not clear the field after use.
- **U8** `nrip` is valid after instruction intercepts (and is the length source), not for exception or NPF exits; `guest_insn_len` is the decode-assist fetch count.
- **U9** For an exception intercept `exit_info_1` is the error code and for `#PF` `exit_info_2` is the faulting address; an intercepted `#PF` does not update the guest CR2.
- **U10** With DecodeAssists a `MOV CRn` intercept has `exit_info_1` bit 63 valid and bits 3:0 the register number.
- **U11** `EXITINTINFO` and `EVENTINJ` share one layout; `EVENTINJ` is not cleared by the hardware; software interrupts and `#BP`/`#OF` should be re-executed, not re-injected; injecting type 4 with NRIPS uses `control.nrip` as the return address base.
- **U12** A non-intercepted `VMMCALL` raises `#UD` in the guest.
- **U13** Behaviour of `INIT`, `SMI` (and `RSM`) with GIF=0 and no intercept; `R_INIT`.
- **U14** MSRPM: 2 bits per MSR, the three ranges and their byte bases, every other MSR always exits, 2 KiB reserved at the end; the MSRPM is reread at each `VMRUN` when its clean bit is 0.
- **U15** With `V_INTR_MASKING = 0` the guest `RFLAGS.IF` gates physical interrupts, and CR8/TPR are not virtualized (`V_TPR` ignored).
- **U16** `IOPM_BASE_PA` and `MSRPM_BASE_PA` must be valid, aligned and below the physical limit even when `IOIO_PROT` is off.
- **U17** NPT: U/S must be 1 at every level; the nested walk follows host `CR4`/`EFER` (NXE, PAE, LA57); the other bits of a not-present entry are ignored (software bit 9 is free); the cache bits zero give the right types for an identity map and the final type combines with guest PAT/MTRR; the walker sets A/D in nested entries (pre-set to avoid it); an A/D scan on NPT is unverified.
- **U18** The meaning of NPF `exit_info_1` bits 32/33; a hardware A/D update on a page with `RW=0` appears as a write with the walk bit set.
- **U19** `SYSCFG` (`C001_0010`) bit 23 is `MemEncryptionModEn`; the C-bit steals physical address bits in nested entries.
- **U20** CPUID `8000_0001` ECX[12] (SKINIT/DEV), the effect of `SVMDIS` and `LOCK` on `VM_CR` and on the SVM CPUID bit.
- **U21** Order and legality of clearing `EFER.SVME` after `STGI` and the effect of `VM_HSAVE_PA` writes with SVME clear.
- **U22** After devirtualize, a non-zero `tsc_offset` makes the guest TSC jump by that offset; correcting it with a TSC write is unverified under L0.
- **U23** CPUID `8000_0008` EAX[7:0] MAXPHYADDR and EAX[15:8] guest physical address size.
- **U24** Which EFER bits are writable, and that `LMA` is read-only for a guest `WRMSR`.
- **U25** DR0-DR3 are not in the VMCB and are shared with the host.
- **U26** Single-step trap priority against interrupts; the TF/`#DB` rule after skipping an instruction (7.9).
- **U27** `MOV CR3` reserved-bit rules with and without `CR4.PCIDE`, and no-flush bit 63.
- **U28** Whether and since which Windows build Hyper-V exposes SVM to a guest on AMD, the guest feature set, and the "enlightened VMCB" area at control offset `0x3E0`, which I leave 0.
- **U29** How L0 treats `VMMCALL` from L2 when L1 does not intercept it, and a `VMMCALL` executed in L1 root for an L2 (11.3).
- **U30** Which of `VM_CR`, `SYSCFG`, `VM_HSAVE_PA`, `EFER.SVME`, synthetic MSRs L0 lets L1 read or write.
- **U31** A fault in the two instructions between `VMLOAD guest` and `VMRUN` is not expected; the TR it would use is the guest's.
- **U32** Whether L0 supports `V_INTR_MASKING = 0` with no `INTR` intercept, which consistency checks it enforces, and its handling of `NASID`.
- **U33** Whether PatchGuard or Windows notices `EFER.SVME` set outside a guest (the window between `cpu_enable` and the end of launch).
- **U34** `VMRUN` does not switch XCR0.
- **U35** Whether L0 honours `tlb_control` 3 and 7 or flushes more, and the cost of a flush.
- **U36** `n_cr3` bits 11:0 are ignored or must be zero.
- **U37** `SYSCALL` and `SYSRET` raise `#UD` with `EFER.SCE = 0` on AMD hardware (02 §6.2, inherited).

## 16. Open questions

1. **Q1. Who confirms the numbers against the manual?** Sections 4.1, 4.3, 4.5, 8.1 and 9.1 are written to be checked by a person holding the APM. Until then all of U1 to U37 stand.
2. **Q2. Fallback for `V_INTR_MASKING`.** If L0 does not support `V_INTR_MASKING = 0` for an L2, the alternative (mask = 1 plus an `INTR` intercept and virtual interrupt injection through `V_IRQ`) is a different interrupt design. Not designed. The failure signature to expect: lost IPIs, hangs under load at rung 6.
3. **Q3. NRIPS absent under L0.** The fallback is a decoder for the exact opcodes of CPUID, RDMSR, WRMSR (`0F A2`, `0F 32`, `0F 30`) at RIP with prefix handling and a safe fetch. It costs a guest-memory read in the hot path and is not designed. Do not build it unless rung 1 shows NRIPS missing.
4. **Q4. Hyper-V enlightenments** (11.3) decide whether nested AMD is usable at all. Rung 6 gives the answer.
5. **Q5. A bounded single-step for AMD.** TF with `#DB` and exception intercepts during the step, interrupt-shadow handling and an exposure bound might make Tier-2 hooks possible. Until it exists, owner requirements 2 and 4 cannot be demonstrated on the only machine available. If they are required on AMD, this design comes first (03 §14.4 Q5).
6. **Q6. `HVS_NO_MSR_PROT` lever** for synthetic-MSR cost (11.4): is giving up the EFER/VM_CR/VM_HSAVE_PA shadow acceptable in a perf-only configuration? 03 §12.2 lists `MSR_PROT` as required.
7. **Q7. TSC offset and Hyper-V's reference time page.** If hiding via `tsc_adjust` is wanted on AMD, what keeps QPC consistent, and what is done at UNLOAD (10.1)?
8. **Q8. Guest-writable VMCB pages.** The safe VMCB, host VMCB and HSAVE are guest-accessible until stage 7. Is v1 acceptable with that on a test VM? I think yes; the sample is user mode (02 §10.1).
9. **Q9. SMM and INIT on bare metal.** Out of reach on this host; unverified for the bare-metal AMD environment 03 §12.6 lists as "possible".
10. **Q10. Hygon, Zen 4/5 and CET.** Zen 4+ may carry features (GMET, CET shadow stacks) that change 6.3; CET is refused today. Any non-Zen-3 target needs a second pass over U17 and the state-save CET fields.
