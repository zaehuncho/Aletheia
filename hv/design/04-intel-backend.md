# Aletheia HV: Intel VT-x / EPT backend

Status: design. Nothing here has been built, run, loaded or signed. The Intel path has never executed on silicon, and no Intel machine is available to the project yet.

Owner of every file named here: tag I in `03-architecture.md` (`include/intel/*`, `src/intel/*`). Files owned by C (core, `x86/*`) are named only to say what the Intel backend needs from them.

## 0. Inputs, sourcing, conventions

**What I read.** Both audits in full (`D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, cited `I-Fn`; `amd-svm-npt-audit.md`, cited `A-Fn` where the finding touches shared code), `hv-audit/compile-report.md`, and all of `design/01a`, `01b`, `01c`-by-reference, `02-capabilities.md`, `03-architecture.md` (cited `03 §n`). From the source tree I opened `include/vmx_defs.h`, `include/ept_defs.h`, `include/arch.h`, `src/vmx.c`, `src/vmcs.c`, `src/vmexit.c` (the Intel half), `src/ept.c` (through `ept_build_identity`, which is the part that matters here), `src/asm_x64.asm`, and the `GUEST_REGISTERS`, `HV_LAUNCH_CONTEXT`, `VMX_CAPABILITIES` and `HV_STATUS` definitions in `include/hv.h`. I did not open `driver.c` or `vmi.c`; statements about them come from 01a and 01b. Another agent is editing the tree, so I cite function and symbol names, not line numbers.

**SDM.** Every Intel SDM statement below is from memory. I say "(SDM, memory)" where it matters and tag the ones I am not sure of with `[Un]`. Section 16 collects all of them. Bit positions and encodings that the audit verified against the SDM are called "audit-verified" and are reused unchanged. Section numbers are not cited because the tree already mixes two numbering schemes.

**Terms.** *Root* is the host side of VMX after a VM exit (SDM calls it VMX root operation). The code in root must follow `03 §6.5`. *Launch context* is DISPATCH_LEVEL with IF=0 between `cpu_enable` and the first guest instruction. A *field* is a VMCS field. `v` is `HV_VCPU *`, `be` is the `HV_VMX_CPU` it points to (`v->be`), `gl` is the `HV_VMX_GLOBAL` (`g_hv.be_global`).

**Class tags.** Each file below carries one of ROOT, PASSIVE, PURE as in `03 §3.2`. PURE files include no `ntddk.h` and are compiled by `tests/`.

### 0.1 Where this document follows 03 against my own judgment

The instructions are to follow 03 and list problems. These are the places where I would have chosen differently or where 03 is silent on something the Intel backend needs. Each is expanded in section 17.

| Id | 03 says | Problem for the Intel backend | What this document does |
|---|---|---|---|
| P1 | `hv_np_build` takes `fmt`, `plan`, `ranges` and picks a memory type per leaf | No accessor reaches the MTRR memory-type map owned by `intel/mtrr.c` | I produce an `HV_MEMTYPE_MAP` in `vmx_global_create`; core needs `ops->memtype_map` (Q1) |
| P2 | `entry_with_perm` is pure and static | X-only legality depends on a runtime capability | Intel keeps one file-static flag written by `vmx_plan` (Q2) |
| P3 | `plan` is pure and outputs only `HV_BACKEND_PLAN` | Intel needs adjusted control words and per-CPU capability words to reach `global_create` and `cpu_create` | Intel keeps a file-static `g_vmx_plan` and a per-CPU probe table in `vmx_probe.c` (Q3) |
| P4 | `HV_VCPU.host` has a one-page GDT/IDT/TSS image | The IDT alone is 256 x 16 = 4096 bytes | I assume at least two pages (Q5) |
| P5 | Fatal path builds a devirt image and runs the vendor tail | `ops->devirt` both gathers the image from the VMCS and runs the tail; the fatal path cannot trust the VMCS | I add a "prefilled image" mode to `vmx_devirt` (Q4) |
| P6 | Phase 1 enables VMX on all CPUs, phase 2 launches them | Between phases Windows runs in VMX root with `CR4.VMXE` visible | Accepted; window analysis in 5.3 (Q6) |
| P7 | `forced_on` is a `u64` of "control bits" | There are five 32-bit control groups | Redefined as a bit mask over rows of the forced-control table (4.5) (Q7) |
| P8 | Failed launch then `cpu_disable` | After an abort-launch the tail already executed VMXOFF | `vmx_cpu_disable` is idempotent on a flag (5.2) (Q9) |

---

## 1. Scope, files, and what happens to every current Intel function

### 1.1 Files

All paths relative to `hv/`. Class in brackets. "New" means no code exists today.

| File | Class | Content | Verdict |
|---|---|---|---|
| `include/intel/vmx_defs.h` | PURE | VMCS encodings, control bit masks, exit reasons, qualification layouts, `VMX_ERROR_*` | keep; fixes in 1.3 |
| `include/intel/ept_defs.h` | PURE | EPT entry unions, EPTP, qualification bits | keep; fixes in 1.3 |
| `include/intel/vmx_priv.h` | PURE | `HV_VMX_CAPS`, `HV_VMX_CPU`, `HV_VMX_GLOBAL`, `HV_VMX_CONTROLS`, field ids, flag bits, generated-offset consumer list | new |
| `src/intel/vmx_probe.c` | PASSIVE | `vmx_probe_cpu` (reads MSRs and CPUID under SEH), `vmx_plan` | rewrite around the audited decode |
| `src/intel/vmx_controls.c` | PURE | `vmx_adjust_controls`, `vmx_adjust_report`, `vmx_compose_controls`, `vmx_forced_check`, `vmx_cr_check`, `vmx_probe_decode`, `vmx_probe_merge` | new file; `vmx_adjust_controls` kept from `vmx.c` |
| `src/intel/vmx_msrbm.c` | PURE | MSR bitmap builder and the static trap list | new |
| `src/intel/vmx_cpu.c` | PASSIVE | `vmx_global_create/destroy`, `vmx_cpu_create/destroy/enable/disable` | rewrite |
| `src/intel/vmx_launch.c` | PASSIVE | `vmx_cpu_launch` (full VMCS program), checked `VMCS_WR`, segment helpers | fix and rewrite |
| `src/intel/vmx_fields.c` | ROOT | checked VMREAD/VMWRITE, field cache | rewrite |
| `src/intel/vmx_exit.c` | ROOT | `vmx_exit_dispatch` and all handlers | rewrite |
| `src/intel/vmx_exit_decode.c` | ROOT PURE | exit-reason split, qualification decoders, interruption-info pack and unpack, vectoring rules | new file |
| `src/intel/vmx_devirt.c` | ROOT | `vmx_devirt_prepare` (image gather), `vmx_devirt_failed` | new |
| `src/intel/vmx_ops.c` | ROOT | `g_hv_ops_intel` and the root ops (`reg_get/set`, `inject`, `advance_rip`, `step_arm`, `np_flush`, `cfg_apply`, `tsc_adjust`, `devirt`, `crash_capture`) | new |
| `src/intel/ept_format.c` | PURE | `HV_NP_FORMAT g_ept_format` | new (entry composition kept from `ept.c`) |
| `src/intel/mtrr.c` | PURE | `HV_MTRR_SNAPSHOT`, `mtrr_snapshot_read`, `mtrr_type_for_gpa`, `mtrr_build_map` | arithmetic kept from `ept.c`, rewritten as an interval map |
| `src/intel/asm_vmx.asm` | ROOT | VMX wrappers, `asm_vmx_vmlaunch`, `asm_vmx_exit_entry`, `asm_vmx_devirt`, `asm_vmx_vmcall_forward` | partly kept, partly rewritten |

`vmx_controls.c`, `vmx_msrbm.c` and `vmx_exit_decode.c` are not in the tree of `03 §3.2`. They stay inside `src/intel/` and are added to `hv.manifest` by T. They exist so that control composition, the MSR bitmap and the qualification decoders are testable in user mode (14 and 15).

### 1.2 Per-function disposition of the current Intel code

Verdicts: **keep**, **fix**, **rewrite**, **remove**, **new**. "Audit" says whether the audit's checked-correct list covers it.

**`src/vmx.c`**

| Symbol | Verdict | Goes to | Note |
|---|---|---|---|
| `HV_LOG` | remove | none | Compiles to nothing under `NDEBUG`; no `DbgPrintEx` in root (`03 §11.5`) |
| `VMX_MSR_ALLOWED0/ALLOWED1` | keep | `vmx_controls.c` | Audit-verified split |
| `vmx_result_str` | keep | `vmx_fields.c` | Diagnostics only |
| `vmx_last_instruction_error` | keep | `vmx_fields.c` | Gains callers: launch failure, resume failure, entry failure, crash capture |
| `vmx_read_capabilities` | fix | `vmx_probe.c` as `vmx_read_caps_cpu` | Same gating and TRUE-MSR choice (audit-verified); now per CPU, under SEH, plus MISC and CPUID decode (4.1) |
| `vmx_is_intel` | remove | none | Duplicates `hv_detect_vendor` |
| `vmx_check_support` | rewrite | `vmx_probe_cpu` | Returns a feature mask and refusal bits, not pass/fail |
| `vmx_adjust_controls` | keep | `vmx_controls.c` | Audit-verified. `vmx_adjust_report` is added beside it |
| `vmx_adjust_cr0`, `vmx_adjust_cr4` | fix | `vmx_controls.c` as `vmx_cr_check` | Today they modify CR0/CR4. This design refuses instead of modifying Windows' control registers (5.1) |
| `vmx_enable_on_cpu` | rewrite | `vmx_cpu_enable` | Keeps the lock-and-enable of `IA32_FEATURE_CONTROL` and the VMXON stamp; adds refusal when VMXE is already set, INVEPT/INVVPID after VMXON, VMCLEAR/VMPTRLD |
| `vmx_disable_on_cpu` | rewrite | `vmx_cpu_disable` | Dead today (I-F23). Becomes the idempotent inverse of enable |

**`src/vmcs.c`**

| Symbol | Verdict | Goes to | Note |
|---|---|---|---|
| `VMCS_WR` | keep | `vmx_launch.c` | Extended to record field and VM-instruction error |
| `vmcs_cap_msr` | remove | none | Replaced by the effective-value words in `HV_VMX_CAPS` |
| `GDT_DESCRIPTOR_64`, asserts, `vmcs_segment_base_from_gdt` | keep | `x86/x86_desc.h` (C) | Audit-verified; add GDT-limit bounds check (C) |
| `vmcs_segment_access_rights` | fix | `vmx_launch.c` | Use the success-reporting LAR (C provides); failed LAR sets the unusable bit |
| `vmcs_segment_limit` | keep | `vmx_launch.c` | |
| `vmcs_alloc_contiguous_page`, `vmcs_free_contiguous_page` | keep | `vmx_cpu.c` | Already RW and non-executable |
| `vmcs_write` | rewrite | `vmx_fields.c` as `vmx_vmwrite_checked` | Fatal in root, error code in launch context |
| `vmcs_read` | rewrite | `vmx_fields.c` as `vmx_vmread_checked` | Returned 0 on failure; fatal in root now |
| `vmcs_alloc` | fix | `vmx_cpu.c` as `vmx_cpu_create` | VMXON and VMCS pages only. MSR bitmap moves to `vmx_global_create`; host stack is core's (`03 §6.2`) |
| `vmcs_free` | fix | `vmx_cpu_destroy` | Executes no VMX instruction and ignores `be->flags`; it only frees memory, and core calls it only for `CREATED` or `DISABLED` CPUs (12) |
| `vmcs_clear_and_load` | keep | `vmx_cpu_enable` | Audit-verified order |
| `vmcs_setup_guest` | fix | `vmx_launch.c` | Takes `HV_LAUNCH_FRAME`; RIP 0 or RSP 0 fails in every build (I-F1) |
| `vmcs_setup_host` | fix | `vmx_launch.c` | Private CR3, GDT, IDT, TSS, GS base (I-F3, N-1) |
| `vmcs_setup_controls` | rewrite | `vmx_launch.c` plus `vmx_compose_controls` | Table-driven (4.4) |

**`src/ept.c`**

| Symbol | Verdict | Goes to | Note |
|---|---|---|---|
| `EPT_SPLIT_POOL_PAGES`, `EPT_WATCH_INITIAL_ACCESS` | remove | none | Pool size is `plan`/core; initial permission is the state machine's (02 §3.3) |
| `MTRR_FIXED_TOP`, `MTRR_VAR_RANGE`, `g_mtrr` | keep (data and rules) | `mtrr.c` | Static global becomes a snapshot struct passed in |
| `ept_alloc_pages`, `ept_free_pages` | remove | core `np.c` / `plat` | Core owns allocation |
| `ept_entry_set_access` | fix | `ept_format.c` as `ept_entry_with_perm` | Rejects W-without-R; X-only only with the capability (I-F25) |
| `ept_maxphyaddr` | keep | `vmx_probe.c` | Used to size coverage (I-F12) |
| `ept_mtrr_init` | fix | `mtrr_snapshot_read` | Fixed MSRs only when `MTRRCAP.FIX` (I-F25); no static state |
| `ept_mtrr_fixed_type` | keep | `mtrr.c` | Audit-verified |
| `ept_memtype_for_gpa` | keep | `mtrr_type_for_gpa` | Audit-verified; `vcpu` parameter dropped |
| `ept_2mb_uniform` | rewrite | `mtrr_build_map` plus `mtrr_uniform` | Interval map instead of a 512-step scan |
| `ept_locate_pde`, `ept_pt_va_from_pde`, `ept_split_pool_take`, `ept_split_2mb`, `ept_get_pte` | rewrite | core `np.c` | The split logic is audit-verified and carried over by core; Intel supplies only entry bits |
| `ept_set_access`, `ept_find_watch`, `ept_watch_page`, `ept_unwatch_page` | remove | core `np.c`, `analysis/watch.c` | |
| `ept_invalidate` | rewrite | `vmx_np_flush` | Checked result; no VCPU-owned EPTP |
| `ept_build_identity`, `ept_destroy` | rewrite | core `hv_np_build` / `np.c` | Capability gate moves to `vmx_probe_cpu`; entry composition and EPTP rules to `ept_format.c` |

**`src/vmexit.c`, Intel half**

| Symbol | Verdict | Goes to | Note |
|---|---|---|---|
| `g_vmexit_unload_requested` | remove | none | Per-CPU state (I-F5) |
| `vmexit_read_gpr`, `vmexit_write_gpr` | keep | `vmx_exit.c` | Audit-verified GPR decode including RSP; RSP now through the field cache |
| `vmexit_advance_rip` | fix | `vmx_advance_rip` | TF rule and cached fields (8.12) |
| `vmexit_inject_interruption` | fix | `vmx_inject` | Busy check, CR2, error-code legality (8.10) |
| `vmexit_inject_exception` | keep | `vmx_inject` wrapper | Audit-verified |
| `vmexit_handle_cpuid` | rewrite | core `cpuid_policy.c` plus `vmx_x_cpuid` | Table-driven; knock leaf removed |
| `vmexit_handle_ept_violation` | rewrite | `vmx_x_ept_violation` | Decode only; the state machine is core/analysis |
| `vmexit_handle_ept_misconfig` | rewrite | `vmx_x_ept_misconfig` | Fatal |
| `vmexit_handle_cr_access` | rewrite | `vmx_x_cr` | 8.7 |
| `vmexit_is_vmx_capability_msr` | keep | `core/msr_policy.c` (C) | Range extended to 0x480..0x4FF (8.5) |
| `vmexit_handle_msr_read/write` | rewrite | `vmx_x_msr` plus core policy | |
| `vmexit_handle_xsetbv` | rewrite | `vmx_x_xsetbv` plus core `xsetbv_check` | |
| `vmexit_handle_exception_nmi` | rewrite | `vmx_x_exception_nmi` | |
| `vmexit_handle_vmcall` | remove | core `hypercall.c`; `vmx_x_vmcall` for foreign calls | |
| `vmexit_handle_vmx_instruction` | keep | `vmx_x_nested_insn` | Audit-verified |
| `hv_vmexit_dispatch` | rewrite | `vmx_exit_dispatch` | 8.1 |

**`src/asm_x64.asm`, Intel routines** (details in section 7)

| Routine | Verdict | Goes to |
|---|---|---|
| `GR_*`, `LC_*`, `SHADOW_SPACE` EQUs | remove (hand-written) | generated `build/asm_offsets.inc` |
| `VMX_RESULT_DECODE`, `asm_vmxon`, `asm_vmclear`, `asm_vmptrld`, `asm_vmxoff`, `asm_vmread`, `asm_vmwrite`, `asm_invept`, `asm_invvpid` | keep | `asm_vmx.asm` |
| `asm_vmlaunch` | rewrite | `asm_vmx_vmlaunch(regs)` |
| `asm_vmresume`, `asm_restore_context`, `asm_capture_context` | remove | `asm_hv_launch` is core's |
| `asm_vmexit_entry` | rewrite | `asm_vmx_exit_entry` |
| `vmexit_unload` tail, `asm_devirtualize_and_resume` | remove | `asm_vmx_devirt` |
| `asm_vmcall` | remove | `asm_hv_call` (CPUID) is core's; `asm_vmx_vmcall_forward` is new and Intel-only |
| segment and descriptor readers | keep | `x86/asm_common.asm` (C) |

**`src/vmi.c` items that touch Intel**: `vmi_decode_ept_violation` is rewritten as `vmx_x_ept_violation`; `hv_vmx_failure` is removed (replaced by `vmx_resume_failed`, `vmx_devirt_failed`); `hv_vmexit_finish_unload` is removed.

### 1.3 Header fixes (Intel-owned)

- `vmx_defs.h`: `EXIT_REASON_FLAG_MODUL` and `EXIT_REASON_FLAG_PENDING_MTF` are both `BIT(28)`. From memory the exit-reason word has: bit 26 enclave mode, bit 27 pending MTF VM exit, bit 28 exit from VMX root operation, bit 31 entry failure `[U1]`. **Reviewer:** my memory of the SDM differs by one position and agrees with the header as it stands: bit 27 enclave mode, bit 28 pending MTF VM exit, bit 29 VM exit from VMX root operation, bit 31 VM-entry failure. In `vmx_defs.h` only `EXIT_REASON_FLAG_MODUL = BIT(28)` is wrong (delete it or rename to `ENCLAVE_MODE = BIT(27)`); keep `PENDING_MTF = BIT(28)` and `VMX_ROOT = BIT(29)`. Still to be confirmed against the SDM table "Format of Exit Reason"; nothing in the design depends on these bits. The design uses only the basic reason (bits 15:0) and bit 31; it never asserts that reserved flag bits are zero. Correct the definitions after checking the SDM.
- `vmx_defs.h`: every field encoding used in sections 6 and 8 is already defined, so no encoding is added. Controls outside the defined set (CET, PKRS, RTIT, LBR, tertiary) stay undefined and are refused if the platform forces them on (4.5).
- `ept_defs.h`: `EPT_VIOLATION_INFO.qualification` becomes `u64`. Remove `EPT_IDENTITY_PDPT_COUNT`, `EPT_IDENTITY_PD_COUNT`, `EPT_IDENTITY_PDE_PER_PD`. Add field-offset asserts for each union (today only `sizeof` is asserted).
- Both headers: delete the local `C_ASSERT` redefinition (`03 §3.3`, "duplicate `C_ASSERT`").
- Requests to C for `x86/arch.h`: `CR4_PKS` (bit 24, `[U11]`), `IA32_RTIT_CTL` (0x570), `IA32_PERF_GLOBAL_CTRL` (0x38F), `IA32_XSS` (0xDA0), CPUID leaf and bit names for 7.0, 0Dh and 80000001h used in 4.1.

---

## 2. How the backend plugs into 03

`g_hv_ops_intel` (`vmx_ops.c`) is the only exported symbol (`03 §3.1` rule 5). Mapping of `HV_BACKEND_OPS` members:

| `HV_BACKEND_OPS` member | Intel function | File | Context | Section |
|---|---|---|---|---|
| `abi`, `vendor`, `name` | `HV_BACKEND_ABI`, `HV_VENDOR_INTEL`, `"intel-vtx"` | `vmx_ops.c` | | |
| `probe_cpu` | `vmx_probe_cpu` | `vmx_probe.c` | P, on target CPU | 4.1 |
| `plan` | `vmx_plan` | `vmx_probe.c` | P, pure | 4.8 |
| `global_create/destroy` | `vmx_global_create/destroy` | `vmx_cpu.c` | P | 3.3, 8.5, 9.3 |
| `cpu_create/destroy` | `vmx_cpu_create/destroy` | `vmx_cpu.c` | P | 3.2 |
| `cpu_enable/disable` | `vmx_cpu_enable/disable` | `vmx_cpu.c` | D | 5 |
| `cpu_launch` | `vmx_cpu_launch` | `vmx_launch.c` | D, IF=0 | 6, 7.1 |
| `reg_get/reg_set` | `vmx_reg_get/set` | `vmx_ops.c` | R | 8.16 |
| `inject` | `vmx_inject` | `vmx_ops.c` | R | 8.10 |
| `advance_rip` | `vmx_advance_rip` | `vmx_ops.c` | R | 8.12 |
| `step_arm` | `vmx_step_arm` | `vmx_ops.c` | R | 8.11 |
| `np_flush` | `vmx_np_flush` | `vmx_ops.c` | R and D | 9.6 |
| `cfg_apply` | `vmx_cfg_apply` | `vmx_ops.c` | R | 8.14 |
| `tsc_adjust` | `vmx_tsc_adjust` | `vmx_ops.c` | R | 8.15 |
| `devirt` | `vmx_devirt` | `vmx_ops.c` | R, noreturn | 11 |
| `crash_capture` | `vmx_crash_capture` | `vmx_ops.c` | R | 8.16 |
| `np_format` | `&g_ept_format` | `ept_format.c` | | 9.1 |

Entry points called by assembly: `vmx_exit_dispatch(v, frame)` returns 0 (resume) or 1 (devirt image filled); `vmx_resume_failed(v, kind)` and `vmx_devirt_failed(v, kind)` never return. Core calls into root only through `hv_core_exit`, `hv_root_fatal`, `hv_flight`, `hv_host_read_phys`, `hv_ev_emit`, `hv_epoch_read` (`03 §4.5`). The Intel backend calls nothing else outside `src/intel/` in root.

---

## 3. State and structures

### 3.1 `HV_VMX_CAPS` (one per CPU, filled by `vmx_probe_cpu`, PURE decode)

Values are the *effective* ones: if `IA32_VMX_BASIC` bit 55 is set the TRUE MSRs are used for pin, primary, exit and entry; otherwise the legacy MSRs. This replaces the pair `caps->true_*` / `caps->*` that `vmcs_cap_msr` selected between.

```c
typedef struct _HV_VMX_CAPS {
    u64 basic;                  /* IA32_VMX_BASIC */
    u64 pin, proc, proc2, exit, entry;   /* effective capability words: allowed-0 in low dword, allowed-1 in high */
    u64 misc;                   /* IA32_VMX_MISC */
    u64 cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1;
    u64 ept_vpid_cap;           /* 0 unless EPT or VPID is allowed */
    u64 xcr0_supported;         /* CPUID.(0Dh,0) EDX:EAX */
    u64 mtrr_hash;              /* FNV-1a over the MTRR MSR values (4.3) */
    u32 vmcs_revision;          /* basic[30:0] */
    u32 vmcs_size;              /* basic[44:32], must be <= 4096 */
    u32 cpuid_feat;             /* VXC_RDTSCP, VXC_INVPCID, VXC_XSAVES, VXC_WAITPKG, VXC_PT, VXC_XSAVE bits (4.7) */
    u8  maxphyaddr;
    u8  has_true_ctls;          /* basic[55] */
    u8  fc_state;               /* VXFC_ENABLED_LOCKED, VXFC_UNLOCKED, VXFC_LOCKED_OFF */
    u8  pad;
} HV_VMX_CAPS;
```

`HV_CPU_PROBE.vendor_caps[16]` carries a copy for diagnostics and `QUERY`: `[0]`=basic, `[1..5]`=pin, proc, proc2, exit, entry, `[6]`=misc, `[7..10]`=CR fixed MSRs, `[11]`=ept_vpid_cap, `[12]`=xcr0_supported, `[13]`=`cpuid_feat | maxphyaddr << 32`, `[14]`=first refusal offender (`(kind << 16) | (group << 8) | bit`; kind 1 = required control missing, 2 = forced control without a handler; 0 if none), `[15]`=`mtrr_hash`. Core does not interpret these words (`03 §4.2`).

### 3.2 `HV_VMX_CPU` (`v->be`, non-paged NX, node-local, 64-byte aligned)

```c
typedef struct DECLSPEC_ALIGN(64) _HV_VMX_CPU {
    u32  magic;                   /* 'VMXC' */
    volatile u32 flags;           /* VXF_VMXON_DONE, VXF_VMCS_LOADED, VXF_FC_LOCKED_BY_US, VXF_PGE, VXF_PCIDE,
                                     VXF_INVPCID, VXF_VPID, VXF_PREPARED (image gathered) */
    void *vmxon_va;  u64 vmxon_pa;
    void *vmcs_va;   u64 vmcs_pa;
    const HV_VMX_GLOBAL *gl;
    HV_VMX_CAPS caps;                                  /* this CPU's snapshot */
    /* software shadows of VMCS control state; this CPU is the only writer */
    u32  pin, proc, proc2, exitc, entryc, exc_bitmap;
    u64  tsc_offset;
    u64  efer_shadow;                                  /* guest-intended EFER (HVR_EFER_SHADOW) */
    /* event state */
    u32  nmi_pending;                                  /* 0 or 1 */
    u32  entry_info;                                   /* shadow of VMCS_CTRL_VMENTRY_INTR_INFO for this entry */
    u32  last_injected_info, last_injected_ec;         /* diagnostics */
    u64  fail_field;                                   /* VMCS_WR failure: field encoding; abort-launch: exit-reason word */
    u32  fail_vminstr;                                 /* VM-instruction error, or 0xFFFF/0xFFFE/0x1000+n (6.1, 6.5), or entry-failure qualification */
    /* field cache (8.2) */
    u64  fc_val[VXF_COUNT];
    u64  fc_valid, fc_dirty;                           /* one bit per cached field */
    /* timing */
    u64  root_tsc_in;
    /* descriptors; 16-byte aligned for INVEPT/INVVPID/INVPCID */
    DECLSPEC_ALIGN(16) INVEPT_DESCRIPTOR  invept_desc;
    DECLSPEC_ALIGN(16) INVVPID_DESCRIPTOR invvpid_desc;
    DECLSPEC_ALIGN(16) u8 zero16[16];
    PSEUDO_DESCRIPTOR_64 temp_gdtr;                    /* limit, base = &v->devirt.temp_gdt */
    u16  tr_sel_launch;                                /* TR selector at launch, checked against HV_TEMP_GDT_BYTES */
} HV_VMX_CPU;
```

`fc_val` indices (`VXF_*`, 8.2) are Intel-private and asserted against the field table in 8.2.

### 3.3 `HV_VMX_GLOBAL` (`g_hv.be_global`, read-mostly, allocated in `vmx_global_create`)

```c
typedef struct _HV_VMX_GLOBAL {
    HV_VMX_CONTROLS ctl;        /* adjusted pin, proc, proc2, exit, entry: identical on every CPU (4.6) */
    u64   eptp;                 /* from g_hv.np.root_value; filled at launch, not at create */
    u16   vpid;                 /* 1, or 0 when VPID is off */
    u64   features;             /* plan.enabled_features */
    u64   cr0_fixed0, cr0_fixed1, cr4_fixed0, cr4_fixed1;   /* OR of fixed0, AND of fixed1 over all CPUs */
    u64   xcr0_supported;       /* AND over CPUs */
    u8    maxphyaddr;           /* min over CPUs */
    u32   foreign_hc_policy;
    u64   exit_entry_overhead;  /* calibrated TSC cycles of hardware exit plus entry latency (8.15); 0 until calibrated */
    void *msr_bitmap;  u64 msr_bitmap_pa;        /* 4 KiB, zeroed then populated (8.5) */
    void *io_bitmap;   u64 io_bitmap_a_pa, io_bitmap_b_pa;   /* two zero pages (only used when a control forces them) */
    HV_MEMTYPE_MAP memtype;     /* built from the CPU-0 MTRR snapshot (9.3) */
} HV_VMX_GLOBAL;

typedef struct _HV_VMX_CONTROLS {
    u32 pin, proc, proc2, exitc, entryc;   /* values written to the VMCS at launch (before dynamic bits, 8.14) */
    u64 forced_rows;                       /* bit i set = row i of vmx_forced_table[] is forced on and handled (4.5) */
    u32 dropped_opt[5];                    /* optional bits that did not survive adjustment, per group (reported) */
} HV_VMX_CONTROLS;
```

Allocation owners and free order are those of `03 §5.3`. The Intel-owned rows: VMXON page, VMCS page (`vmx_cpu_create`, freed in `vmx_cpu_destroy` after VMXOFF), MSR bitmap and two I/O bitmap pages (`vmx_global_create`, freed in `vmx_global_destroy` last).

### 3.4 File-static state (workaround for P3)

`vmx_probe.c` holds `static HV_VMX_CAPS g_vmx_probe[HV_CPU_HARD_LIMIT]` (1024 x about 200 bytes = about 200 KiB of non-paged `.data`) and `static HV_VMX_PLAN_PRIV g_vmx_plan` (adjusted controls, merged fixed bits, merged capability words, refusal detail). `vmx_probe_cpu` writes its slot and `vmx_plan` reads all slots. Both are written only on the control plane under `control_mutex` and are read-only afterwards. They are overwritten at every START. If core adds `ops->probe_merge` and a plan blob (Q3), this state moves into them and the statics are deleted.

A second file-static, `g_ept_exec_only_ok` (u8), is set by `vmx_plan` and read by `ept_entry_with_perm` (P2). It is written once before any CPU is enabled.

---

## 4. Capability detection and adjusted control values

### 4.1 `vmx_probe_cpu` (PASSIVE, on the target CPU, no machine effect)

Core pins the thread to the CPU (`03 §4.4`). Every MSR read is inside `__try/__except`; a faulting MSR means "feature absent" (`03 §12.1`: a parent may fault capability MSRs). Order:

1. `CPUID.0` vendor must be `GenuineIntel` (`CPUID_VENDOR_INTEL_*`). Else `HV_ERR_UNSUPPORTED_VENDOR`.
2. `CPUID.1:ECX[5]` (`CPUID_1_ECX_VMX`) clear: `HV_ERR_NO_VT`. `CPUID.1:ECX[31]` (`CPUID_1_ECX_HYPERVISOR`) sets `parent_present`; if set, `CPUID 0x40000000` EBX:ECX:EDX picks `parent_kind` ("Microsoft Hv", "VMwareVMware", "KVMKVMKVM"). The kind affects policy defaults only (`03 §12.1`).
3. Control registers. `CR4.VMXE` set: refusal `ALREADY_IN_USE` (Windows with VBS or the Hyper-V root partition; a nested guest sees VMXE set only when it is itself running VMX). `CR4.LA57` set: `LA57_ACTIVE`. `CR4.CET` (bit 23, `CR4_CET`) set: `CET_ACTIVE`. `CR4.PKS` (bit 24) set: `UNMANAGED_STATE` `[U11]`.
4. `IA32_FEATURE_CONTROL` (audit-verified logic, read-only probe): locked and `IA32_FEATURE_CONTROL_VMXON_OUTSIDE_SMX` set: `VXFC_ENABLED_LOCKED`; unlocked: `VXFC_UNLOCKED` (`vmx_cpu_enable` will write lock plus enable; this is the only persistent change to the machine, 5.1); locked without the outside-SMX enable: refusal `HV_ERR_VMX_LOCKED_OFF`.
5. Capability MSRs, same gating the audit verified: `IA32_VMX_BASIC`; TRUE or legacy pin, primary, exit, entry MSRs by `basic[55]`; `IA32_VMX_PROCBASED_CTLS2` only if primary allowed-1 has `PROC_CTL_ACTIVATE_SECONDARY`; `IA32_VMX_EPT_VPID_CAP` only if secondary allowed-1 has `PROC2_CTL_ENABLE_EPT` or `PROC2_CTL_ENABLE_VPID`; `IA32_VMX_MISC`; `IA32_VMX_CR0_FIXED0/1`, `IA32_VMX_CR4_FIXED0/1`. `IA32_VMX_VMFUNC` and `IA32_VMX_PROCBASED_CTLS3` are not read (VMFUNC and tertiary controls are not used; a forced-on bit for either is refused, 4.5).
6. CPUID: MAXPHYADDR (`CPUID_LEAF_ADDR_WIDTH`, 36 if the leaf is absent, as `ept_maxphyaddr` does today); the four dependent features of 4.7; `CPUID.1:ECX[26]` XSAVE and, when set, `CPUID.(0Dh,0)` EDX:EAX into `xcr0_supported` (0x1 when XSAVE is absent).
7. MTRRs: `mtrr_snapshot_read` into a local, hash into `mtrr_hash`. The CPU-0 snapshot is kept for `vmx_global_create` (others keep only the hash, 4.3).
8. Intel PT: if `CPUID.(7,0):EBX[25]` is set and `IA32_VMX_MISC[14]` is 0, read `IA32_RTIT_CTL`; `TraceEn` (bit 0) set gives refusal `PT_ACTIVE` because VMXON may clear it (audit "unverified", `[U10]`).
9. `vmx_probe_decode` (PURE) turns the raw words into `HV_VMX_CAPS`, applies the required-capability checks of 4.2, computes forced-control rows (4.5) and the `HV_F_*` feature mask (4.8), and returns a refusal mask plus a first-offender code.

`HV_CPU_PROBE` outputs: `vendor=HV_VENDOR_INTEL`, `maxphyaddr`, `parent_*`, `already_in_use`, `refusal` bits (`HV_REFUSE_ALREADY_IN_USE`, `_LOCKED_OFF`, `_CET_ACTIVE`, `_LA57_ACTIVE`, `_FORCED_CONTROL`, `_UNMANAGED_STATE`, `_PT_ACTIVE`, `_CAP_MISSING`), `features` (4.8), `asid_or_vpid_count` (1 if VPID is usable, else 0), `vendor_caps` (3.1), `forced_on` (4.5).

### 4.2 Required per-CPU capabilities

START refuses if any is absent on any CPU. "Allowed-1" means the bit is set in the high dword of the effective capability word. Names are those of `vmx_defs.h` and `arch.h`.

| Group | Required | Refusal if absent |
|---|---|---|
| `IA32_VMX_BASIC` | `vmcs_size <= 4096`; memory type (bits 53:50) is 6 (WB); revision bit 31 is 0 | `HV_ERR_CAP_UNAVAILABLE`, detail `VMCS_REGION`. If `basic[48]` is set the VMX regions are allocated below 4 GiB (not a refusal) |
| Pin | allowed-1: `PIN_CTL_NMI_EXITING`, `PIN_CTL_VIRTUAL_NMIS` | `HV_ERR_CAP_UNAVAILABLE`, detail names the control (`03 §6.3`: START refuses rather than drop NMIs) |
| Primary | allowed-1: `PROC_CTL_USE_MSR_BITMAPS`, `PROC_CTL_ACTIVATE_SECONDARY` | `HV_ERR_NO_EPT` for secondary; capability error for the bitmap |
| Secondary | allowed-1: `PROC2_CTL_ENABLE_EPT` (not required in the `HVS_NO_NESTED_PAGING` bring-up mode, 4.8) | `HV_ERR_NO_EPT` |
| EPT/VPID cap | `VMX_EPT_CAP_PAGE_WALK_4`; (`VMX_EPT_CAP_MEMTYPE_WB` or `VMX_EPT_CAP_MEMTYPE_UC`); `VMX_EPT_CAP_2MB_PAGE`; `VMX_EPT_CAP_INVEPT`; (`VMX_EPT_CAP_INVEPT_SINGLE` or `VMX_EPT_CAP_INVEPT_ALL`) | `HV_ERR_NO_EPT`. WB is preferred; a UC EPTP works but makes every walk uncached (flagged in the report) |
| Exit | allowed-1: `EXIT_CTL_SAVE_DEBUG_CONTROLS`, `EXIT_CTL_HOST_ADDR_SPACE_SIZE`, `EXIT_CTL_SAVE_PAT`, `EXIT_CTL_LOAD_PAT`, `EXIT_CTL_SAVE_EFER`, `EXIT_CTL_LOAD_EFER` | capability error naming the control |
| Entry | allowed-1: `ENTRY_CTL_LOAD_DEBUG_CONTROLS`, `ENTRY_CTL_IA32E_MODE_GUEST`, `ENTRY_CTL_LOAD_PAT`, `ENTRY_CTL_LOAD_EFER` | capability error naming the control |
| CR fixed | `CR4_FIXED1` allows `CR4_VMXE`; live CR0 and (live CR4 with VMXE) satisfy fixed0/fixed1 (`vmx_cr_check`) | `HV_ERR_CAP_UNAVAILABLE`, detail `CR_FIXED`; nothing is modified |
| CPUID-dependent | 4.7 | `HV_ERR_FORCED_CONTROL` naming the control |
| MTRR | `IA32_MTRRCAP.VCNT <= 64` | `HV_ERR_CAP_UNAVAILABLE`, detail `MTRR_VCNT` (today `ept_mtrr_init` clamps silently, which would produce wrong memory types) |
| Forced controls | 4.5 | `HV_ERR_FORCED_CONTROL`, `vendor_caps[14]` |

Capabilities not required and never requested: unrestricted guest, VMFUNC, VMCS shadowing, preemption timer, APIC virtualization, PML, `#VE`, MBEC, sub-page write, TSC scaling, tertiary controls, EPT A/D, advanced EPT-violation information. If the platform forces one of them on, 4.5 decides.

### 4.3 Merging per-CPU capabilities (`vmx_probe_merge`, PURE; `vmx_plan` calls it over `g_vmx_probe[0..N)`)

| Item | Rule |
|---|---|
| `basic` revision id, `vmcs_size` | must be equal on every CPU; else `HV_ERR_CPU_MISMATCH(cpu)` |
| pin, proc, proc2, exit, entry | allowed-0 = OR over CPUs, allowed-1 = AND over CPUs. A control word valid for the merged pair is valid on every CPU (a set bit must be allowed-1 everywhere; a clear bit must not be allowed-0 anywhere) |
| `ept_vpid_cap` | AND |
| CR0/CR4 fixed | fixed0 = OR, fixed1 = AND |
| `misc` | CR3-target count: min; activity-state bits: AND; PT bit: AND |
| `xcr0_supported` | AND (an asymmetry is a platform bug; the merged mask is the safe one) |
| `maxphyaddr` | min |
| `mtrr_hash` | equal on every CPU; else `HV_ERR_CPU_MISMATCH(cpu)` with detail `MTRR` |
| `refusal`, `forced_on` | OR |

One set of control words is used on every CPU (`HV_VMX_CONTROLS`). Per-CPU words are rejected: they make the flush rules and the bitmap sharing per-CPU for no gain.

### 4.4 Control composition tables

Notation. **SET**: always requested and required (START refuses if not allowed-1). **REQ-IF**: required when the named CPUID feature is advertised (4.7). **OPT**: requested when allowed-1 and the plan wants the feature. **DYN**: clear at launch, set and cleared at run time by the backend (the live value is the shadow in `be->proc` etc., 8.14). **NEVER**: never requested; if forced on, 4.5 decides. Names are from `vmx_defs.h`.

**Pin-based** (`VMCS_CTRL_PIN_BASED_CONTROLS`)

| Bit | Name | Class | Why |
|---|---|---|---|
| 3 | `PIN_CTL_NMI_EXITING` | SET | NMIs while non-root become exits and are re-injected as virtual NMIs (8.10); `03 §6.3` |
| 5 | `PIN_CTL_VIRTUAL_NMIS` | SET | Required for NMI-window exiting and NMI-blocking tracking |
| 0 | `PIN_CTL_EXT_INTR_EXITING` | NEVER | External interrupts are delivered through the guest IDT; `03 §8.8` |
| 6, 7 | preemption timer, posted interrupts | NEVER | Not used in v1 |

**Primary** (`VMCS_CTRL_PROC_BASED_CONTROLS`)

| Bit | Name | Class |
|---|---|---|
| 28 | `PROC_CTL_USE_MSR_BITMAPS` | SET |
| 31 | `PROC_CTL_ACTIVATE_SECONDARY` | SET |
| 3 | `PROC_CTL_USE_TSC_OFFSETTING` | OPT (plan has `HV_F_TSC_OFFSET` and `hide_level >= 1`) |
| 27 | `PROC_CTL_MONITOR_TRAP_FLAG` | DYN (`step_arm`) |
| 22 | `PROC_CTL_NMI_WINDOW_EXITING` | DYN (8.10) |
| 15 | `PROC_CTL_CR3_LOAD_EXITING` | DYN (`cfg` `HV_ICPT_CR3_LOAD`); set at launch when forced |
| 2, 7, 9, 10, 11, 12, 16, 17, 19, 20, 21, 23, 24, 25, 29, 30 | interrupt window, HLT, INVLPG, MWAIT, RDPMC, RDTSC, CR3 store, tertiary, CR8 load/store, TPR shadow, MOV-DR, unconditional I/O, I/O bitmaps, MONITOR, PAUSE | NEVER |

**Secondary** (`VMCS_CTRL_PROC_BASED_CONTROLS2`)

| Bit | Name | Class |
|---|---|---|
| 1 | `PROC2_CTL_ENABLE_EPT` | SET |
| 3 | `PROC2_CTL_ENABLE_RDTSCP` | REQ-IF RDTSCP |
| 12 | `PROC2_CTL_ENABLE_INVPCID` | REQ-IF INVPCID |
| 20 | `PROC2_CTL_ENABLE_XSAVES` | REQ-IF XSAVES |
| 26 | `PROC2_CTL_ENABLE_USER_WAIT` | REQ-IF WAITPKG |
| 5 | `PROC2_CTL_ENABLE_VPID` | OPT (plan `HV_F_VPID_OR_ASID`) |
| 19 | `PROC2_CTL_CONCEAL_VMX_FROM_PT` | OPT, only together with the matching exit and entry bits; all three or none |
| 7 | `PROC2_CTL_UNRESTRICTED_GUEST` | NEVER (the guest is always paged 64-bit; `03 §12.2`). Today `vmcs_setup_controls` requests it and calls it "mandatory"; that is removed |
| all others | | NEVER |

**VM-exit controls** (`VMCS_CTRL_VMEXIT_CONTROLS`)

| Bit | Name | Class |
|---|---|---|
| 2 | `EXIT_CTL_SAVE_DEBUG_CONTROLS` | SET |
| 9 | `EXIT_CTL_HOST_ADDR_SPACE_SIZE` | SET |
| 18 / 19 | `EXIT_CTL_SAVE_PAT` / `EXIT_CTL_LOAD_PAT` | SET |
| 20 / 21 | `EXIT_CTL_SAVE_EFER` / `EXIT_CTL_LOAD_EFER` | SET |
| 24 | `EXIT_CTL_CONCEAL_VMX_FROM_PT` | OPT (with the secondary bit) |
| 12, 15, 22, 23 | load perf-global-ctrl, ack-interrupt-on-exit, save preemption timer, clear BNDCFGS | NEVER |

**VM-entry controls** (`VMCS_CTRL_VMENTRY_CONTROLS`)

| Bit | Name | Class |
|---|---|---|
| 2 | `ENTRY_CTL_LOAD_DEBUG_CONTROLS` | SET |
| 9 | `ENTRY_CTL_IA32E_MODE_GUEST` | SET |
| 14 / 15 | `ENTRY_CTL_LOAD_PAT` / `ENTRY_CTL_LOAD_EFER` | SET |
| 17 | `ENTRY_CTL_CONCEAL_VMX_FROM_PT` | OPT (with the secondary bit) |
| 10, 11, 13, 16 | entry to SMM, deactivate dual monitor, load perf-global-ctrl, load BNDCFGS | NEVER |

### 4.5 Forced-on controls

`vmx_adjust_controls` ORs the allowed-0 bits into the result (audit-verified). A parent or an older CPU can therefore force on a bit this design did not request. `vmx_forced_check` (PURE) computes, per group, `forced = allowed0_merged & ~reserved_default1[group]` and looks every set bit up in `vmx_forced_table[]`. A bit that is neither in the table nor in `reserved_default1` is an unknown control and refuses START.

`reserved_default1` are the SDM "default1" bits that are not features. From memory of the SDM and of widely used constants (KVM's "always on without TRUE MSR" masks) `[U8]`: pin `0x00000016`; primary `0x0401E172` minus bits 15 and 16 (CR3-load and CR3-store exiting are features, so they stay in the table); exit `0x00036DFF` minus bit 2; entry `0x000011FF` minus bit 2. Bit 2 of exit and entry is `SAVE/LOAD_DEBUG_CONTROLS`, which this design requests anyway. These masks are data in `vmx_controls.c`; check them against the SDM before first hardware use.

`vmx_forced_table[]`: rows are indexed; `HV_CPU_PROBE.forced_on` bit i means row i is forced on and handled. The offender of a refusal goes to `vendor_caps[14]` as `(2<<16) | group<<8 | bit` (missing required control: kind 1).

| Group | Bit | Name | If forced on | Section |
|---|---|---|---|---|
| pin | 0 | external-interrupt exiting | REFUSE | |
| pin | 3, 5 | NMI exiting, virtual NMIs | requested anyway | |
| pin | 6, 7 | preemption timer, posted interrupts | REFUSE | |
| primary | 2 | interrupt-window exiting | REFUSE | |
| primary | 3 | TSC offsetting | HANDLED: offset field stays 0 | 8.15 |
| primary | 7 | HLT exiting | HANDLED if `MISC[6]` (HLT activity state) else REFUSE | 8.13 |
| primary | 9 | INVLPG exiting | HANDLED | 8.13 |
| primary | 10, 29 | MWAIT, MONITOR exiting | HANDLED as no-ops, advance RIP only | 8.13 |
| primary | 11 | RDPMC exiting | REFUSE | |
| primary | 12 | RDTSC exiting | HANDLED | 8.13 |
| primary | 15, 16 | CR3 load, CR3 store exiting | HANDLED | 8.7 |
| primary | 17 | activate tertiary controls | REFUSE | |
| primary | 19, 20 | CR8 load, CR8 store exiting | HANDLED | 8.7 |
| primary | 21 | use TPR shadow | REFUSE | |
| primary | 22 | NMI-window exiting | HANDLED (the NMI-window handler clears it) | 8.10 |
| primary | 23 | MOV-DR exiting | HANDLED | 8.13 |
| primary | 24 | unconditional I/O exiting | REFUSE (`03 §8.8`) | |
| primary | 25 | use I/O bitmaps | HANDLED: bitmaps A and B point at zero pages | 3.3 |
| primary | 27 | monitor trap flag | HANDLED (an MTF exit with no step armed just clears it) | 8.11 |
| primary | 30 | PAUSE exiting | HANDLED: advance RIP | 8.13 |
| secondary | 0, 2, 4, 8, 9 | APIC accesses, descriptor-table exiting, x2APIC mode, APIC register virtualization, virtual-interrupt delivery | REFUSE | |
| secondary | 6 | WBINVD exiting | HANDLED | 8.13 |
| secondary | 7 | unrestricted guest | HANDLED (relaxation only; requires EPT, which is set) | |
| secondary | 10, 11, 13, 14, 15, 16, 17, 18, 22, 23, 24, 25, 28 | PLE, RDRAND, VMFUNC, VMCS shadowing, ENCLS, RDSEED, PML, `#VE`, MBEC, sub-page write, PT-uses-GPA, TSC scaling, ENCLV | REFUSE | |
| exit | 12 | load perf-global-ctrl | HANDLED: `VMCS_HOST_PERF_GLOBAL_CTRL` = live `IA32_PERF_GLOBAL_CTRL` | 6.2 |
| exit | 15, 22 | ack interrupt on exit, save preemption timer | REFUSE | |
| exit | 23 | clear BNDCFGS | HANDLED (no state to supply) | |
| exit | beyond 24 | RTIT, CET, PKRS, LBR and later | REFUSE (not in `vmx_defs.h`) | |
| entry | 10, 11 | entry to SMM, deactivate dual monitor | REFUSE | |
| entry | 13 | load perf-global-ctrl | HANDLED: `VMCS_GUEST_PERF_GLOBAL_CTRL` = live value | 6.3 |
| entry | 16 | load BNDCFGS | REFUSE (no field defined) | |
| entry | beyond 17 | RTIT, CET, LBR, PKRS and later | REFUSE | |

This table is also the oracle for the user-mode test of control composition (15). HANDLED means the handler exists in section 8 and is exercised by an injected-exit unit test; it does not mean the path has run on hardware.

### 4.6 `vmx_compose_controls` (PURE)

```
vmx_compose_controls(merged, cfg, features, out, why):
  for group G in {PIN, PROC, PROC2, EXIT, ENTRY}:
      a0 = merged.allowed0[G];  a1 = merged.allowed1[G]
      want_must = SET[G] | REQIF_active[G]             // 4.4, 4.7
      want_opt  = OPT_active[G]                        // the plan decides which optional features are on
      if (want_must & ~a1)  -> why = (G, first missing bit); fail (HV_ERR_CAP_UNAVAILABLE, or HV_ERR_FORCED_CONTROL for REQ-IF)
      v = vmx_adjust_controls(want_must | (want_opt & a1), pack(a0, a1))   // (x | a0) & a1, audit-verified
      out.dropped_opt[G] = want_opt & ~a1
  CONCEAL: if not all of secondary 19, exit 24, entry 17 survived, clear all three
  out.pin/proc/proc2/exitc/entryc = v                  // dynamic bits (MTF, NMI-window, CR3 load) excluded unless forced
  out.forced_rows = rows from vmx_forced_check
```

The result is verified, not trusted: `(v & want_must) == want_must`, `(v & ~a1) == 0`, `(v & a0) == a0`, and any NEVER bit present in `v` must be present in `a0`. Today only `PROC_CTL_ACTIVATE_SECONDARY` and `PROC2_CTL_ENABLE_EPT` are checked after adjustment (I-F19, second bullet); this covers every group.

### 4.7 CPUID-dependent required controls (D5)

Masking CPUID after boot cannot stop a kernel that already uses an instruction, so each row is required when the feature is advertised:

| Feature | Detection | Control | If the control is not allowed-1 |
|---|---|---|---|
| RDTSCP | `CPUID.80000001h:EDX[27]` | `PROC2_CTL_ENABLE_RDTSCP` | `HV_ERR_FORCED_CONTROL`, "RDTSCP" |
| INVPCID | `CPUID.(7,0):EBX[10]` | `PROC2_CTL_ENABLE_INVPCID` | same, "INVPCID" |
| XSAVES/XRSTORS | `CPUID.(0Dh,1):EAX[3]` | `PROC2_CTL_ENABLE_XSAVES` | same, "XSAVES" |
| WAITPKG (UMONITOR, UMWAIT, TPAUSE) | `CPUID.(7,0):ECX[5]` | `PROC2_CTL_ENABLE_USER_WAIT` | same, "WAITPKG" (I-F19, first bullet) |

All four bit positions are from memory `[U11]`. Detection runs per CPU; the merged rule is OR (any CPU advertising a feature makes the control required everywhere).

### 4.8 `vmx_plan` (PASSIVE, no machine effect)

Inputs: `g_vmx_probe[0..N)`, `HV_CPU_PROBE common`, `HV_START_CONFIG`. Steps: merge (4.3); `vmx_forced_check` and `vmx_compose_controls` (4.5, 4.6); choose features; set `g_ept_exec_only_ok`; fill `HV_BACKEND_PLAN`.

| `HV_F_*` | Condition |
|---|---|
| `HV_F_NESTED_PAGING` | always (required) |
| `HV_F_NP_1GB` | `VMX_EPT_CAP_1GB_PAGE` |
| `HV_F_NP_EXEC_ONLY` | `VMX_EPT_CAP_EXEC_ONLY` |
| `HV_F_SINGLE_STEP` | primary allowed-1 has `PROC_CTL_MONITOR_TRAP_FLAG` |
| `HV_F_TSC_OFFSET` | primary allowed-1 has `PROC_CTL_USE_TSC_OFFSETTING` |
| `HV_F_PREEMPT_TIMER` | pin allowed-1 has bit 6 (reported only) |
| `HV_F_NP_ACCESSED_DIRTY` | `VMX_EPT_CAP_AD_BITS` (reported only; EPTP bit 6 stays 0) |
| `HV_F_VPID_OR_ASID` | secondary allowed-1 has `PROC2_CTL_ENABLE_VPID`, `VMX_EPT_CAP_INVVPID`, and at least one of `VMX_EPT_CAP_INVVPID_SINGLE` or `VMX_EPT_CAP_INVVPID_ALL` |
| `HV_F_FIELD_SHADOW` | secondary allowed-1 has `PROC2_CTL_VMCS_SHADOWING` (reported only; unused) |
| `HV_F_DECODE_ASSIST` | never on Intel |
| `HV_F_REQUIRED_OK` | every check of 4.2 passed |

`HV_BACKEND_PLAN` fields: `enabled_features` is the table above minus anything the config disables; `np_levels` = 4; `np_leaf_max_level` = 3 if `HV_F_NP_1GB` else 2; `np_coverage_bytes` = `min(2^maxphyaddr, 2^48)` with 1 GiB leaves, else 512 GiB (`03 §5.5`; EPT's 4-level walk covers 48 bits, so a MAXPHYADDR above 48 is capped, not refused); `asid_or_vpid` = 1 if `HV_F_VPID_OR_ASID` is enabled, else 0; `cpuid_rules` = the Intel rules of 8.4; `intercept_set` = the initial `HV_ICPT_*` bits from the config (v1: none); `foreign_hypercall_policy` = `HV_FHC_FORWARD` if `parent_present`, else `HV_FHC_UD` (`03 §12.3`).

Bring-up and test configuration flags, if C defines them (request, Q18): `HVS_NO_NESTED_PAGING`, `HVS_NO_VPID`, `HVS_NO_1GB`, `HVS_NO_EXEC_ONLY`, `HVS_NO_TSC_OFFSET`, `HVS_NO_MTF`. Each clears the matching feature in `enabled_features`. `HVS_NO_NESTED_PAGING` is the stage-1a plan of `03 §14.2` M1a and `02 §11.2` ("first run with nested paging disabled"): `PROC2_CTL_ENABLE_EPT` moves from SET to NEVER, the EPT row of 4.2 is not checked, `VMCS_CTRL_EPT_POINTER` is not written, no `INVEPT` is executed, `np_coverage_bytes` is 0 and core builds no tree. Guest paging then runs natively (the guest is already paged 64-bit, so this is legal), VPID stays usable, and every EPT-related path of sections 8.9 and 9 is dead code in that mode. They let the fallback paths run on hardware that has the feature, which is the only way to test them before a parent that lacks it is available.

---

## 5. VMXON, VMXOFF and the lifetime of VMX operation on one CPU

### 5.1 Allocation and `vmx_cpu_create` (PASSIVE)

- `HV_VMX_CPU` from non-paged NX pool (`ExAllocatePool2`, `POOL_FLAG_NON_PAGED`, `HV_POOL_TAG`) on the CPU's node.
- VMXON page and VMCS page: one 4 KiB page each from `MmAllocateContiguousNodeMemory(..., PAGE_READWRITE, MM_ANY_NODE_OK)` (the helper `vmcs_alloc_contiguous_page` is kept; it already avoids the executable mapping of `MmAllocateContiguousMemory`), highest address `2^maxphyaddr - 1`, or `0xFFFFFFFF` when `IA32_VMX_BASIC[48]` is set `[U9]`. Zeroed. First dword = `basic[30:0]` (bit 31 clear: ordinary VMCS, SDM memory); the abort indicator at offset 4 stays 0. Memory type WB matches `basic[53:50] == 6`, which 4.2 requires.
- The host stack is not allocated here (`03 §6.2`); this removes the double allocation of I-F8 for good.

### 5.2 `vmx_cpu_enable(v)` (DISPATCH_LEVEL, on the CPU, IF=1)

Order. Every failure undoes exactly what this function did and returns a distinct status; none leaves `CR4.VMXE` set.

1. Verify `KeGetCurrentProcessorNumberEx` equals `v->pn`; `be->flags == 0`.
2. Re-read `CR4`. `VMXE` set: `HV_ERR_ALREADY_IN_USE`. This makes the later "clear VMXE on failure" safe (I-F23: today `vmx_enable_on_cpu` clears VMXE after a failed VMXON without knowing whether it was already set, which is a `#GP` if some other software had set it).
3. `IA32_FEATURE_CONTROL`: unlocked, write `LOCK | VMXON_OUTSIDE_SMX` (audit-verified; `[U39]`), read back, set `VXF_FC_LOCKED_BY_US`; locked without outside-SMX: `HV_ERR_VMX_LOCKED_OFF`. The lock stays until the next reset. It is the only persistent machine change START may make, and the report says so.
4. `cr0 = __readcr0()`; `cr4 = __readcr4() | CR4_VMXE`. `vmx_cr_check(cr0, cr4, &be->caps)` must pass: `(x & fixed0) == fixed0` and `(x & ~fixed1) == 0`. This replaces `vmx_adjust_cr0/cr4`, which rewrote Windows' CR0 and CR4 to the fixed constraints. A live register that needs adjusting is a platform that this design does not run on; it is refused with `CR_FIXED`, not silently changed.
5. `__writecr4(cr4)`. Only `VMXE` changes.
6. `asm_vmxon(be->vmxon_pa)`. Failure (CF): `__writecr4(__readcr4() & ~CR4_VMXE)`, `HV_ERR_VMXON`. Success: `flags |= VXF_VMXON_DONE`.
7. TLB (I-F15). `INVEPT` all-context if `VMX_EPT_CAP_INVEPT_ALL`, else single-context with `g_hv.np.root_value` (the tree already exists, `03 §7.1` step 4). If `HV_F_VPID_OR_ASID`: `INVVPID` all-context if `VMX_EPT_CAP_INVVPID_ALL`, else single-context for VPID 1. Results are checked (CF/ZF). A failure undoes steps 6 and 5 and returns `HV_ERR_VMXON` with detail `INVEPT` or `INVVPID`. The reason for doing it here: a previous START may have left VPID 1 and EP4TA-tagged translations from a freed tree whose pages the allocator can hand out again at the same physical address (I-F15, `03 §7.1` step 8).
8. `asm_vmclear(vmcs_pa)`, `asm_vmptrld(vmcs_pa)` (audit-verified order). `flags |= VXF_VMCS_LOADED`. Failure: `HV_ERR_VMCLEAR` or `HV_ERR_VMPTRLD`, undo as above (VMXOFF, clear VMXE).

### 5.3 What Windows sees between phase 1 and phase 2 (problem P6)

`03 §7.1` enables every CPU (step 6) and only then launches (step 7). Between a CPU's enable and its launch, Windows executes on it in VMX root operation with no guest: `CR4.VMXE` reads 1; a write that clears it raises `#GP(0)`. Windows' ordinary `CR4` updates are read-modify-write (for example `CR4.PGE` toggling to flush the TLB) and keep the bit. Code that rebuilds `CR4` from a saved copy (sleep and processor-restart paths) would not. The window is the time to enable and launch all CPUs in sequence (milliseconds); the session holds `control_mutex` and runs both loops back to back. I accept this and list it as Q6. The mitigation if it ever bites is to merge `cpu_enable` and `cpu_launch` per CPU, which loses the "find VMX-busy on every CPU before virtualizing any" property.

Between enable and launch a CPU also ignores INIT and SIPI (SDM, memory `[U12]`), which does not matter after boot.

### 5.4 `vmx_cpu_disable(v)` (DISPATCH_LEVEL, on the CPU, only when the CPU is *not* virtualized)

Idempotent on `be->flags`:

1. `flags` has no `VXF_VMXON_DONE`: return. This is the case after never enabling, after `vmx_devirt` (the tail already did VMCLEAR and VMXOFF and cleared VMXE, 11), and after an abort-launch (P8).
2. `VXF_VMCS_LOADED`: `asm_vmclear(vmcs_pa)`; check.
3. `asm_vmxoff()`; check CF and ZF. Failure: return `HV_ERR_NOT_VIRTUALIZED`-class error; core marks the CPU `FAULTED`.
4. `__writecr4(__readcr4() & ~CR4_VMXE)` (we set it; step 2 of 5.2 guaranteed it was clear before).
5. Clear flags. Nothing to flush: no guest ran with this tree on this CPU since the last 5.2 step 7. `IA32_FEATURE_CONTROL` is left locked.

Core must not call it for a `RUNNING` CPU: VMXOFF in non-root is a VM exit that becomes `#UD` in the guest (`vmx_x_nested_insn`). `HV_ASSERT(v->state != RUNNING)` in PASSIVE-side code.

### 5.5 `vmx_global_create` / `vmx_global_destroy` (PASSIVE)

`create`: allocate `HV_VMX_GLOBAL`; copy merged values from `g_vmx_plan`; allocate the MSR bitmap page (zeroed) and an 8 KiB contiguous zero block (I/O bitmap A at `pa`, B at `pa + 4096`); build the bitmap (8.5); build `gl->memtype` from the CPU-0 MTRR snapshot (9.3) into a pool array. `destroy` frees in reverse. Nothing here executes a VMX instruction.

---

## 6. The VMCS program (`vmx_cpu_launch`)

### 6.1 Sequence (DISPATCH_LEVEL, IF=0, VMXON done, called through `asm_hv_launch` -> `hv_launch_dispatch`)

1. Pre-checks, in every build: `lf->resume_rip != 0`, `lf->resume_rsp != 0`, both canonical (I-F1: today `NT_ASSERTMSG` guarding this compiles out); `be->flags` has `VXF_VMXON_DONE | VXF_VMCS_LOADED`; the TR range check of 11.2; root-SSE check (host `CR4.OSFXSR` and `OSXMMEXCPT` set, 6.2).
2. `asm_vmclear`, `asm_vmptrld` again (`03 §7.3` step 1; removes ordering assumptions). `be->tsc_offset = 0`; clear the field cache.
3. Program host state (6.2), guest state (6.3), control fields (6.4). Every write goes through `VMCS_WR`, which on failure stores `field` and `vmx_last_instruction_error()` in `be->fail_field`, `be->fail_vminstr` and returns `HV_ERR_VMWRITE`. A launch that fails here leaves the CPU in VMX root with the VMCS loaded; core then calls `cpu_disable`.
4. `INVEPT` all-context (single-context fallback) and, when VPID is on, `INVVPID` all-context (single-context fallback), results checked (`03 §7.3` step 5).
5. Checked builds only: read every written field back and compare (fields with reserved or ignored bits are masked), to catch a wrong encoding before the CPU does.
6. Software pre-validation of the guest-state checks that are cheap and whose failure is otherwise a bare `VM-entry failure` (6.5), always on.
7. `asm_vmx_vmlaunch(&lf->gpr)` (7.1). Returns only on failure.
8. On return: result 1 (VMfailValid): `vmx_last_instruction_error()` into `be->fail_vminstr`, `HV_ERR_VMLAUNCH`. Result 2 (VMfailInvalid): `HV_ERR_VMLAUNCH` with `fail_vminstr = 0xFFFF` ("no current VMCS"). Result 3 (neither flag): `HV_ERR_VMLAUNCH` with `fail_vminstr = 0xFFFE`.

On success there is no return here: the guest resumes at `asm_hv_launch_resume` (`03 §7.2`).

### 6.2 Host-state area

Every row is a `VMCS_WR`. Names are from `vmx_defs.h`. "private" means the per-CPU objects of `03 §6.3` (GDT, IDT, TSS, selectors) that `host_cpu.c` built in `v->host`.

| Field | Value | Note |
|---|---|---|
| `VMCS_HOST_CR0` | live CR0 with `CR0_TS` and `CR0_EM` cleared | Root executes SSE (frame saves); a live `TS` or `EM` would make that `#NM` or `#UD` in root. `vmx_cr_check` re-run on the result. Today the field is the raw live value (N-5) |
| `VMCS_HOST_CR3` | `g_hv.host_as.cr3` (low 12 bits and bit 63 clear) | I-F3; `03 §6.1` |
| `VMCS_HOST_CR4` | live CR4 (already has `VMXE`) | `OSFXSR` and `OSXMMEXCPT` must be set (checked, 6.1 step 1). `PCIDE` is whatever Windows has; the private CR3 has PCID 0 |
| `VMCS_HOST_CS_SELECTOR` | `v->host.sel_cs` | Private GDT entry at the same selector number as the guest's kernel CS (`03 §6.3`); RPL 0, TI 0 |
| `VMCS_HOST_SS_SELECTOR`, `DS`, `ES` | `v->host.sel_ss` | Same number as the guest's kernel SS; RPL 0, TI 0 |
| `VMCS_HOST_FS_SELECTOR`, `GS` | 0 | Null is allowed for FS and GS; their bases come from the base fields |
| `VMCS_HOST_TR_SELECTOR` | `v->host.sel_tr` | Non-zero, TI 0. The private TSS descriptor is "available"; the exit loads TR as busy without writing the descriptor `[U13]` |
| `VMCS_HOST_FS_BASE` | 0 | |
| `VMCS_HOST_GS_BASE` | `(u64)v` | Used only by the private fault stubs (`03 §6.3`); no root C code reads GS |
| `VMCS_HOST_TR_BASE` | `&v->host.tss` | canonical, kernel VA |
| `VMCS_HOST_GDTR_BASE`, `IDTR_BASE` | `&v->host.gdt`, `&v->host.idt` | The CPU sets both limits to 0xFFFF on exit `[U13]`; the IDT is 4096 bytes so every vector hits a real gate (P4) |
| `VMCS_HOST_SYSENTER_CS/ESP/EIP` | live MSRs | Loaded on exit; root never executes SYSENTER |
| `VMCS_HOST_PAT`, `VMCS_HOST_EFER` | live `IA32_PAT`, `IA32_EFER` | With `EXIT_CTL_LOAD_PAT/EFER`. `EFER.LME` and `LMA` set (matches `EXIT_CTL_HOST_ADDR_SPACE_SIZE`) |
| `VMCS_HOST_PERF_GLOBAL_CTRL` | live `IA32_PERF_GLOBAL_CTRL` | Only when exit control 12 is forced on (4.5) |
| `VMCS_HOST_RSP` | `v->host.rsp_top` | Address of `HV_HOST_TOP` in the guard-paged slot-L alias (`03 §6.2`); 16-byte aligned; canonical |
| `VMCS_HOST_RIP` | `&asm_vmx_exit_entry` | |

### 6.3 Guest-state area

Source column: "live" means read on this CPU in the launch context after `cpu_enable`; "lf" means `HV_LAUNCH_FRAME` written by `asm_hv_launch`.

| Field | Value | Note |
|---|---|---|
| `VMCS_GUEST_CR0` | live CR0 | Mask 0 (8.7); fixed bits satisfied because Windows runs |
| `VMCS_GUEST_CR3` | live CR3 | The launching thread's own CR3 (low bits are PCID when `PCIDE`) |
| `VMCS_GUEST_CR4` | live CR4 | Includes `VMXE`; the guest sees it as 0 through the shadow (10) |
| `VMCS_GUEST_DR7` | live DR7 | |
| `VMCS_GUEST_ES/CS/SS/DS/FS/GS/LDTR/TR_SELECTOR` | `asm_read_*` | |
| `VMCS_GUEST_ES/CS/SS/DS_BASE` | 0 | |
| `VMCS_GUEST_FS_BASE`, `GS_BASE` | `IA32_FS_BASE`, `IA32_GS_BASE` | Kernel `GS` is the KPCR; `IA32_KERNEL_GS_BASE` is not in the VMCS and not switched |
| `VMCS_GUEST_TR_BASE`, `LDTR_BASE` | `vmcs_segment_base_from_gdt` (16-byte descriptor for TR; audit-verified) | |
| `VMCS_GUEST_*_LIMIT` | `vmcs_segment_limit` (LSL; audit-verified) | |
| `VMCS_GUEST_*_ACCESS_RIGHTS` | `(lar >> 8) & 0xF0FF` (audit-verified); unusable bit (16) when the selector index is 0 or LAR failed | The success-reporting LAR replaces "LAR returned 0" (01b). **Reviewer: added.** For every usable CS/SS/DS/ES/FS/GS, OR bit 0 (accessed) into the type before the VMWRITE. LAR reads the descriptor in the GDT, but the VM-entry check is on the register's cached type, which always has accessed set once loaded; a GDT entry whose accessed bit was never written back (read-only GDT mapping, or a descriptor loaded on another CPU's copy) would otherwise fail VM entry with "invalid guest state" on the first launch. TR must be type 11 and LDTR, if usable, type 2; the pre-validator (6.5) checks all of these |
| `VMCS_GUEST_GDTR_BASE/LIMIT`, `IDTR_BASE/LIMIT` | `asm_read_gdtr/idtr` | Restored on devirt (11) |
| `VMCS_GUEST_DEBUGCTL`, `PAT`, `EFER` | live MSRs | Loaded on entry by `ENTRY_CTL_LOAD_*` |
| `VMCS_GUEST_SYSENTER_CS/ESP/EIP` | live MSRs | |
| `VMCS_GUEST_PERF_GLOBAL_CTRL` | live | Only when entry control 13 is forced on |
| `VMCS_GUEST_RIP` | `lf->resume_rip` (`asm_hv_launch_resume`) | I-F1 |
| `VMCS_GUEST_RSP` | `lf->resume_rsp` | I-F1 |
| `VMCS_GUEST_RFLAGS` | `(lf->rflags & ~(RFLAGS_TF \| RF \| VM)) \| RFLAGS_RESERVED_1` | `IF` stays as the caller had it; TF cleared so no debug trap is pending on entry |
| `VMCS_GUEST_ACTIVITY_STATE` | `GUEST_ACTIVITY_ACTIVE` | |
| `VMCS_GUEST_INTERRUPTIBILITY_STATE` | 0 | |
| `VMCS_GUEST_PENDING_DBG_EXCEPTIONS` | 0 | |
| `VMCS_GUEST_VMCS_LINK_POINTER` | `~0ull` | |
| `VMCS_GUEST_PDPTE0..3`, `SMBASE`, `INTR_STATUS`, `PML_INDEX`, `PREEMPT_TIMER_VALUE` | not written | Not used with 4-level guest paging and these controls |

### 6.4 Control fields

| Field | Value |
|---|---|
| `VMCS_CTRL_PIN_BASED_CONTROLS` | `gl->ctl.pin` |
| `VMCS_CTRL_PROC_BASED_CONTROLS` | `gl->ctl.proc` (+ `PROC_CTL_CR3_LOAD_EXITING` if the initial `cfg` or a forced row requires it) |
| `VMCS_CTRL_PROC_BASED_CONTROLS2` | `gl->ctl.proc2` |
| `VMCS_CTRL_VMEXIT_CONTROLS`, `VMCS_CTRL_VMENTRY_CONTROLS` | `gl->ctl.exitc`, `gl->ctl.entryc` |
| `VMCS_CTRL_EXCEPTION_BITMAP` | `cfg` initial (v1: 0); `be->exc_bitmap` mirrors it |
| `VMCS_CTRL_PF_ERRCODE_MASK`, `_MATCH` | 0, 0 |
| `VMCS_CTRL_CR3_TARGET_COUNT` | 0 (the CR3-target value fields are not written) |
| `VMCS_CTRL_CR0_GUEST_HOST_MASK` | 0 |
| `VMCS_CTRL_CR0_READ_SHADOW` | live CR0 (inert while the mask is 0) |
| `VMCS_CTRL_CR4_GUEST_HOST_MASK` | `CR4_VMXE` (I-F19 fourth bullet) |
| `VMCS_CTRL_CR4_READ_SHADOW` | live CR4 with `CR4_VMXE` cleared |
| `VMCS_CTRL_MSR_BITMAP` | `gl->msr_bitmap_pa` |
| `VMCS_CTRL_IO_BITMAP_A`, `_B` | `gl->io_bitmap_a_pa`, `_b_pa` (written regardless; used only if a forced control needs them) |
| `VMCS_CTRL_EPT_POINTER` | `g_hv.np.root_value` (WB, walk 3, A/D off; 9.1) |
| `VMCS_CTRL_VPID` | 1 (non-zero is a VM-entry requirement `[U27]`), only when `PROC2_CTL_ENABLE_VPID` survived |
| `VMCS_CTRL_XSS_EXITING_BITMAP` | 0, only when `PROC2_CTL_ENABLE_XSAVES` survived (N-4; I-F19 third bullet) |
| `VMCS_CTRL_TSC_OFFSET` | 0, only when `PROC_CTL_USE_TSC_OFFSETTING` survived |
| `VMCS_CTRL_VMEXIT_MSR_STORE_COUNT`, `_LOAD_COUNT`, `VMCS_CTRL_VMENTRY_MSR_LOAD_COUNT` | 0 |
| `VMCS_CTRL_VMENTRY_INTR_INFO`, `_EXCEPTION_ERRCODE`, `_INSTR_LEN` | 0, 0, 0 |
| not written | TPR threshold, virtual-APIC and APIC-access addresses, posted-interrupt fields, EOI bitmaps, EPTP-list, VMREAD/VMWRITE bitmaps, `#VE` address, ENCLS bitmap, PLE fields, TSC multiplier, PML address, VMFUNC controls: none of their controls is on |

### 6.5 Guest-state pre-validation (cheap, always on)

Run before `asm_vmx_vmlaunch`; each failure returns `HV_ERR_VMLAUNCH` with `fail_vminstr = 0x1000 + check`, so a bad launch names the check instead of producing a generic entry failure. Checks (from the SDM guest-state rules, memory `[U14]`): `CR0.PG` and `CR4.PAE` set and `EFER.LMA == EFER.LME == 1` match `ENTRY_CTL_IA32E_MODE_GUEST`; `CS.L = 1` and `CS.D = 0`; RIP canonical; CS type 11 (code, accessed), SS and TR usable with TR type 11; `TR` and `LDTR` selectors have TI = 0; `RFLAGS` bit 1 set and bits 3, 5, 15, 17 clear; `RSP` and `RIP` non-zero; TR and LDTR limit and granularity consistent (if any of limit bits 11:0 is 0 then G must be 0; if any of bits 31:20 is 1 then G must be 1); DR7 bits 63:32 zero; `EFER` reserved bits zero; PAT entries valid types; host RSP 16-byte aligned and canonical; host RIP canonical. The EPTP check is in 9.1.

---

## 7. Assembly (`src/intel/asm_vmx.asm`)

All routines are `PROC FRAME` with explicit unwind directives where they own a frame (I-F26: `asm_vmexit_entry` today is non-leaf with no unwind data). Structure offsets (`GR_*`, `FX_*`, `FRAME_*`, `V_*`, `VX_*`, `IMG_*`) come from `build/asm_offsets.inc`, generated by `tools/gen_asm_offsets.c` (`03 §3.4`); there are no hand-written EQUs. ml64 syntax for `lgdt`, `lidt`, `invpcid` and `vmcall` operands follows the existing `sgdt [rcx]`, `invept rcx, xmmword ptr [rdx]` and `DB 0Fh, 01h, 0C1h` forms in `asm_x64.asm`; the audit lists mnemonic acceptance as unverified, so use `DB` encodings where ml64 rejects a mnemonic.

Constants used below: `FRAME_X` = 0x20 (offset of `HV_EXIT_FRAME` above the shadow area), `FRAME_TOTAL` = 0x110. `HV_EXIT_FRAME` (`03 §4.3`): `gpr` at 0x00 (GUEST_REGISTERS, 0x80 bytes), `xmm[6][16]` at 0x80, `mxcsr` at 0xE0, size 0xF0.

### 7.1 `asm_vmx_vmlaunch(GUEST_REGISTERS *regs)`

Called from `vmx_cpu_launch` as a normal function; RCX = `&lf->gpr`. Returns only when VMLAUNCH failed (1 = VMfailValid, 2 = VMfailInvalid, 3 = neither flag).

```
asm_vmx_vmlaunch PROC FRAME
    push  rbx          ; .PUSHREG rbx  (and rbp, rsi, rdi, r12, r13, r14, r15, in that order)
    ...
    .ENDPROLOG
    mov   rax, rcx                       ; rax = &lf->gpr; stays the base until the last load
    mov   rcx, [rax+GR_RCX]
    mov   rdx, [rax+GR_RDX]
    mov   rbx, [rax+GR_RBX]
    mov   rbp, [rax+GR_RBP]
    mov   rsi, [rax+GR_RSI]
    mov   rdi, [rax+GR_RDI]
    mov   r8,  [rax+GR_R8]   ...  mov r15, [rax+GR_R15]
    mov   rax, [rax+GR_RAX]              ; guest RAX = 0 = HV_OK (I-F2: the value is explicit now)
    vmlaunch                             ; fails with error 26 if executed under MOV-SS blocking [U32]; it is not, this stub is a normal call target
    ; ---- fall-through = failure. RSP has not moved. CF/ZF hold the kind; MOV does not touch flags.
    mov   eax, 2
    jc    @F                             ; VMfailInvalid
    mov   eax, 1
    jz    @F                             ; VMfailValid
    mov   eax, 3                         ; neither flag set: architecturally impossible; caller treats as fatal-to-launch
@@: pop   r15 ... pop rbx                ; the callee-saved values pushed above (the loads overwrote them)
    ret
asm_vmx_vmlaunch ENDP
```

Why loading the whole image is harmless: on success the guest is at `asm_hv_launch_resume`, whose epilogue pops RBX, RBP, RSI, RDI, R12 to R15 from the stack that `asm_hv_launch` filled (`03 §7.2`), so the register values at the first guest instruction are overwritten before use except RAX. RAX is the status the caller sees, and it is 0. The GPR image exists so that the Intel and AMD launch interfaces are the same (`03 §7.4`, step 4), not because Intel needs it. RFLAGS, RIP and RSP at the first guest instruction come from the VMCS (6.3).

### 7.2 `asm_vmx_exit_entry` (target of `VMCS_HOST_RIP`)

State on entry, set by the CPU from the host-state area: `RSP = HOST_RSP` (address of `HV_HOST_TOP`: `[rsp] = v`, `[rsp+8] = 0`), `RIP` here, `RFLAGS = 2` (IF=0, DF=0) `[U13]`, CR0/CR3/CR4, GDTR/IDTR, segments, TR, FS/GS bases, EFER, PAT, SYSENTER from the host fields. All GPRs hold the guest's values. No `push` is executed, so `[rsp]` and `[rsp+8]` stay intact.

```
asm_vmx_exit_entry PROC FRAME
    sub   rsp, FRAME_TOTAL               ; 110h; HOST_RSP is 16-aligned, so RSP is 16-aligned at the CALL below
    .ALLOCSTACK FRAME_TOTAL
    .ENDPROLOG
    mov   [rsp+FRAME_X+GR_RAX], rax      ; rsp-relative stores need no scratch register
    mov   [rsp+FRAME_X+GR_RCX], rcx
    mov   [rsp+FRAME_X+GR_RDX], rdx
    mov   [rsp+FRAME_X+GR_RBX], rbx
    mov   [rsp+FRAME_X+GR_RBP], rbp      ; GR_RSP slot is not written; guest RSP is a VMCS field
    mov   [rsp+FRAME_X+GR_RSI], rsi
    mov   [rsp+FRAME_X+GR_RDI], rdi
    mov   [rsp+FRAME_X+GR_R8],  r8   ...  mov [rsp+FRAME_X+GR_R15], r15
    movaps xmmword ptr [rsp+FRAME_X+FX_XMM0], xmm0   ; ... xmm1..xmm5; FRAME_X+80h is 16-aligned
    stmxcsr dword ptr [rsp+FRAME_X+FX_MXCSR]
    mov   dword ptr [rsp], 1F80h         ; scratch in the shadow area, not yet used by the callee
    ldmxcsr dword ptr [rsp]              ; default MXCSR: a guest-unmasked SSE exception must not become #XM in root
    cld                                  ; defensive; RFLAGS.DF is already 0 after an exit
    mov   rcx, [rsp+FRAME_TOTAL]         ; v
    lea   rdx, [rsp+FRAME_X]             ; HV_EXIT_FRAME *
    call  vmx_exit_dispatch              ; EAX: 0 = resume, 1 = devirt (v->devirt filled)
    test  eax, eax
    jnz   asm_vmx_devirt                 ; jump, not call; RSP unchanged
    ldmxcsr dword ptr [rsp+FRAME_X+FX_MXCSR]
    movaps xmm0, xmmword ptr [rsp+FRAME_X+FX_XMM0]   ; ... xmm5
    mov   rax, [rsp+FRAME_X+GR_RAX]
    mov   rcx, [rsp+FRAME_X+GR_RCX]      ; ... rdx, rbx, rbp, rsi, rdi, r8..r15 (not RSP)
    add   rsp, FRAME_TOTAL               ; RSP = HOST_RSP again (not required by hardware, but keeps [rsp] = v for the failure path)
    vmresume
    ; ---- only on failure: VMfailInvalid (CF) or VMfailValid (ZF). GPRs are guest values; MOV keeps the flags.
    mov   rcx, [rsp]                     ; v
    mov   edx, 2
    jc    @F
    mov   edx, 1
@@: sub   rsp, 20h                       ; shadow space; RSP stays 16-aligned
    call  vmx_resume_failed              ; hv_root_fatal(RESUME_FAILED, kind, VM-instruction error (if kind 1)); does not return
    int   3
asm_vmx_exit_entry ENDP
```

Unwind data lets the exception dispatcher and the debugger unwind one frame; the return-address slot above the frame holds `v`, not code, so a stack walk stops there. That is intended and recorded as a diagnostic limit, not an error.

The host stack depth below the frame is 32 KiB minus 0x110 (`03 §6.2`); the deepest root call chain (exit dispatch, core exit, state machine, event emit, fatal path) is budgeted at 8 KiB and measured by the stack watermark of `03 §6.2`.

### 7.3 `asm_vmx_devirt` (devirtualize tail)

Reached by `jnz` from `asm_vmx_exit_entry`. `vmx_exit_dispatch` has returned 1 after `vmx_devirt_prepare` filled `v->devirt` (11.1). RSP = `HOST_RSP - FRAME_TOTAL`; private CR3, GDT, IDT and TSS are active; IF=0. The full ordering and the reasons are in `03 §9.3`; this is the register-level text.

```
asm_vmx_devirt PROC
    mov   rsi, [rsp+FRAME_TOTAL]         ; v
    mov   rdi, [rsi+V_BE]                ; HV_VMX_CPU *
    lea   rsi, [rsi+V_DEVIRT]            ; rsi = &HV_DEVIRT_IMAGE (kernel VA, valid under every CR3 involved)

    ; 1. leave VMX operation (I-F7: VMCLEAR first, VMXOFF checked)
    vmclear qword ptr [rdi+VX_VMCS_PA]
    jc    fail_clear
    jz    fail_clear
    vmxoff
    jc    fail_off
    jz    fail_off

    ; 2. leave the host stack; from here nothing is pushed and nothing is called
    lea   rsp, [rsi+IMG_R15]             ; pop area

    ; 3. control registers. CR4 first: with the private CR3 (PCID 0) a CR4.PCIDE 0->1 write is legal.
    mov   rax, [rsi+IMG_CR4]             ; guest CR4 with VMXE already cleared by vmx_devirt_prepare
    mov   cr4, rax
    mov   rax, [rsi+IMG_CR0]
    mov   cr0, rax
    mov   rax, [rsi+IMG_CR3]             ; guest CR3 (not the caller's: the one the guest has now); bit 63 clear
    mov   cr3, rax                       ; code, image and stack are kernel VAs present under this CR3

    ; 4. TLB: VPID-0 entries from before launch may be stale (I-F15)
    mov   rax, cr4
    test  eax, CR4_PGE_MASK
    jz    no_pge
    mov   rdx, rax
    and   rax, NOT CR4_PGE_MASK
    mov   cr4, rax                       ; PGE 1->0 flushes everything including globals and all PCIDs [U23]
    mov   cr4, rdx                       ; restore PGE
no_pge:
    test  dword ptr [rdi+VX_FLAGS], VXF_INVPCID_ALL
    jz    no_invpcid
    mov   eax, 2                         ; type 2: all contexts including globals [U23]
    invpcid rax, xmmword ptr [rdi+VX_ZERO16]
no_invpcid:

    ; 5. descriptor tables. TR: the guest TR descriptor is busy; LTR needs an available one. Use the copy. [U13]
    movzx eax, word ptr [rsi+IMG_TR]
    test  eax, eax
    jz    no_tr
    lgdt  [rdi+VX_TEMP_GDTR]             ; {limit, &image.temp_gdt}; the TR descriptor in the copy has its busy bit cleared
    ltr   ax
no_tr:
    lgdt  [rsi+IMG_GDTR]                 ; the real guest GDT, original limit
    lldt  word ptr [rsi+IMG_LDTR]

    ; 6. selectors, then bases (loading FS or GS with a selector resets the hidden base) [U38]
    mov   ax, [rsi+IMG_DS]  ; mov ds, ax
    mov   ax, [rsi+IMG_ES]  ; mov es, ax
    mov   ax, [rsi+IMG_FS]  ; mov fs, ax
    mov   ax, [rsi+IMG_GS]  ; mov gs, ax
    ; wrmsr sequence, each: ecx = index, rax = value, rdx = value >> 32
    ;   IA32_FS_BASE, IA32_GS_BASE (guest KPCR), IA32_KERNEL_GS_BASE (read live by prepare; write may be skipped when equal),
    ;   IA32_EFER, IA32_PAT, IA32_SYSENTER_CS/ESP/EIP, IA32_DEBUGCTL
    ; A #GP here goes through the private IDT to hv_root_fatal: a diagnosable outcome.

    ; 7. guest IDT, then debug registers (a #DB after this point lands in Windows' own handler on a consistent state)
    lidt  [rsi+IMG_IDTR]
    mov   rax, [rsi+IMG_DR6]  ; mov dr6, rax
    mov   rax, [rsi+IMG_DR7]  ; mov dr7, rax

    ; 8. restore GPRs and leave atomically. The iretq pops RIP, CS, RFLAGS, RSP, SS. IF is restored here and nowhere earlier (I-F7).
    pop r15 ; pop r14 ; pop r13 ; pop r12 ; pop r11 ; pop r10 ; pop r9 ; pop r8
    pop rdi ; pop rsi ; pop rbp ; pop rbx ; pop rdx ; pop rcx ; pop rax
    iretq

fail_clear: mov kind, 1 ; jmp fail     ; both run on the private stack and tables
fail_off:   mov kind, 2
fail:       mov rcx, [rsp+FRAME_TOTAL] ; mov edx, kind ; sub rsp, 20h ; call vmx_devirt_failed   ; hv_root_fatal(VMXOFF_FAILED, ...)
asm_vmx_devirt ENDP
```

Notes:
- The sequence mirrors `03 §9.3` step for step. It differs in one place: `IA32_KERNEL_GS_BASE` is not changed by root, so its write is a no-op by value.
- Failure labels run before step 2, so the stack and tables are still the private ones; the fatal path of `03 §11.3` then runs with the VMCS cleared and VMX state recorded.
- After step 3 the guest CR3 maps the driver text, so the instruction stream continues. The UNLOAD caller is driver code at CPL 0 (CPUID channel, `03 §10.1`), so its CR3 is a kernel root. The fatal tail uses an image whose CR3 is `g_hv.system_cr3` and never relies on the failing guest CR3 (11.3).
- `rsi` is the last register popped before use ends; nothing reads the image after `pop rsi`.
- **Reviewer: NMI in the tail.** After `vmxoff` NMIs are no longer exits; until step 7 (`lidt`) they vector through the private IDT. From `mov gs, ax` in step 6 onward the GS base is 0 and then the guest's KPCR, so the private NMI stub must not touch GS (corrected in `03 §6.3`: `v` comes from the top of the dedicated NMI IST stack). The stub's `iretq` returns into this tail with the private CS/SS selector values, which are valid in both GDTs by construction. An NMI counted here is replayed or dropped per `03 §13.3`. Under a parent the nine `wrmsr`s of step 6 may each be an L0 exit, so this window is wide enough to be hit in an NMI-injection test; 07 has a rung for it.
- **Reviewer: order inside step 6.** Write `IA32_GS_BASE` and `IA32_KERNEL_GS_BASE` last among the MSRs, immediately before `lidt`, so that the time during which Windows' GS is live under the private IDT is two instructions.
- **Reviewer: SG8 checklist item.** In this tail and in `asm_vmx_exit_entry` the reviewer writes down, per instruction group, which of CR3, GDT, IDT, TR, GS base and RSP is live. The original text got GS wrong; the table would have shown it.

### 7.4 `asm_vmx_vmcall_forward(HV_EXIT_FRAME *f)` (foreign `VMCALL`, only with `HV_FHC_FORWARD`)

Called from root C. Contract, not a full listing:
- Save RBX, RBP, RSI, RDI, R12 to R15 and the frame pointer on the host stack.
- Load XMM0 to XMM5 and MXCSR from the frame, then all GPRs including RAX last.
- Execute `VMCALL` (`DB 0Fh, 01h, 0C1h`).
- Immediately store flags, then store every GPR, XMM0 to XMM5 and MXCSR back into the frame, restore the saved callee-saved registers and the default MXCSR (0x1F80), and return 0 if neither CF nor ZF was set, else 1.
- The C caller injects `#UD` and records a flight entry `FHC_VMFAIL` on a non-zero return.

Behaviour of `VMCALL` in VMX root is the open question of `03 §12.3` and U19.

### 7.5 Wrappers kept from `asm_x64.asm`

`asm_vmxon`, `asm_vmclear`, `asm_vmptrld`, `asm_vmxoff`, `asm_vmread`, `asm_vmwrite`, `asm_invept`, `asm_invvpid`, and `VMX_RESULT_DECODE` are kept as they are (audit-verified: operand order, CF/ZF decode, POP preserving flags). `asm_vmread` stores a stale RAX through its out pointer on failure; every caller uses the result. No other root code calls these directly: `vmx_fields.c` is the only caller of `asm_vmread` and `asm_vmwrite` in root, and `vmx_ops.c` the only caller of `asm_invept` and `asm_invvpid`.

---

## 8. Exit handling

### 8.1 `vmx_exit_dispatch(v, frame)` (ROOT)

This refines `03 §8.3`. Steps, in order. "Fatal" means `hv_root_fatal(v, reason, p1, p2, p3)` (never returns).

1. `v->frame = frame`; `v->stats.exits++`; `HV_ASSERT(v->magic == 'HVCP' && v->index < g_hv.cpu_count && v->be->magic == 'VMXC')`; `be->root_tsc_in = __rdtsc()` (8.15); clear `fc_valid` and `fc_dirty` (8.2).
2. Epoch check (`03 §5.6`): if `v->seen_np_epoch != hv_epoch_read()`, `vmx_np_flush(v, HV_FLUSH_THIS)` and store the epoch value read *before* the flush; same for `cfg_epoch` with `vmx_cfg_apply`.
3. `reason_word = vmx_get(VXF_EXIT_REASON)`; `basic = reason_word & EXIT_REASON_BASIC_MASK`. If `reason_word & EXIT_REASON_FLAG_VMENTRY_FAIL` (bit 31): if `!v->first_entry_done`, abort-launch (11.4); else fatal `ENTRY_FAILURE` with the reason word, `VMCS_RO_EXIT_QUALIFICATION` and guest RIP (I-F9). Then `v->first_entry_done = 1`. Reserved flag bits other than 31 are logged, never asserted `[U1]`.
4. Expected-exit check: the enabling control for `basic` must be set in the live shadows (`be->proc`, `be->proc2`, `be->exc_bitmap`, pin) or the reason must be unconditional (8.3). An exit whose enabling control is off is fatal `UNKNOWN_EXIT` (a platform or VMCS bug), not a silent resume.
5. Decode into `v->exit` by reason class (8.3): `raw_reason = reason_word`, `raw_qual`, `rip`, `ins_len` and `ins_len_valid` (valid only for instruction exits and exception exits of types 4 to 6, `[U17]`), class-specific union members, `cpl` and `cr3` where the class needs them (8.2 note).
6. `vect = vmx_get(VXF_VECT_INFO)`; if bit 31 set: `HVXF_VECTORING_VALID`. Rule in 8.10.3. Instruction exits with a valid vectoring field are fatal `EVENT_STATE`.
7. `hv_flight(v, cls, ACT_PENDING, rip, qual)`; `a = hv_core_exit(v, &v->exit)`; update the flight entry's action.
8. Apply `a`: `ADVANCE` -> `vmx_advance_rip` (8.12); `RETRY` -> nothing; `INJECTED` -> the event is already in the entry fields; `STEP` -> MTF already armed; `DEVIRT` -> `vmx_devirt_prepare(v)` then return 1 (steps 9 to 12 are skipped).
9. Vectoring re-injection (8.10.3).
10. NMI-unblocking fix and NMI delivery (8.10.4).
11. TSC compensation (8.15), if enabled.
12. Flush dirty cached fields with checked `VMWRITE`s (8.2); return 0.

Unknown exit reasons end in the `default:` branch of the switch with fatal `UNKNOWN_EXIT(reason_word, qual, rip)` (I-F9). There is no path that returns 0 without either having advanced, injected or changed state (`03 §8.9`); the livelock guard lives in `hv_core_exit`.

### 8.2 Field cache and checked access (`vmx_fields.c`)

`vmx_get(v, F)` reads on first use per exit and caches; `vmx_set(v, F, x)` updates the cache and marks the field dirty; step 12 writes dirty fields only. Control fields that change rarely are not cached; their shadows live in `HV_VMX_CPU` (`pin`, `proc`, `proc2`, `exc_bitmap`, `tsc_offset`) and `vmx_set_proc(v, new)` writes only when the value changes.

A failing `VMREAD` or `VMWRITE` in root is fatal `VMREAD_FAILED` or `VMWRITE_FAILED` with the field encoding and `VMCS_RO_VM_INSTRUCTION_ERROR`; the old `vmcs_read` returned 0 on failure, which turned a bad field into an exit reason of 0 (I-F9, 01b).

| Id | Field | Encoding (`vmx_defs.h`) | Dirty-written |
|---|---|---|---|
| `VXF_EXIT_REASON` | `VMCS_RO_EXIT_REASON` | 0x4402 | no |
| `VXF_QUAL` | `VMCS_RO_EXIT_QUALIFICATION` | 0x6400 | no |
| `VXF_INS_LEN` | `VMCS_RO_EXIT_INSTR_LEN` | 0x440C | no |
| `VXF_INS_INFO` | `VMCS_RO_EXIT_INSTR_INFO` | 0x440E | no |
| `VXF_INTR_INFO`, `VXF_INTR_ERR` | `VMCS_RO_EXIT_INTR_INFO`, `_ERRCODE` | 0x4404, 0x4406 | no |
| `VXF_VECT_INFO`, `VXF_VECT_ERR` | `VMCS_RO_IDT_VECTORING_INFO`, `_ERRCODE` | 0x4408, 0x440A | no |
| `VXF_GPA`, `VXF_GLA` | `VMCS_RO_GUEST_PHYSICAL_ADDR`, `_LINEAR_ADDR` | 0x2400, 0x640A | no |
| `VXF_G_RIP`, `VXF_G_RSP`, `VXF_G_RFLAGS` | `VMCS_GUEST_RIP`, `_RSP`, `_RFLAGS` | 0x681E, 0x681C, 0x6820 | yes |
| `VXF_G_INTRST` | `VMCS_GUEST_INTERRUPTIBILITY_STATE` | 0x4824 | yes |
| `VXF_G_PENDDBG` | `VMCS_GUEST_PENDING_DBG_EXCEPTIONS` | 0x6822 | yes |
| `VXF_G_ACT` | `VMCS_GUEST_ACTIVITY_STATE` | 0x4826 | yes |
| `VXF_G_CR0`, `_CR3`, `_CR4` | `VMCS_GUEST_CR0/CR3/CR4` | 0x6800, 0x6802, 0x6804 | yes |
| `VXF_G_SS_AR` | `VMCS_GUEST_SS_ACCESS_RIGHTS` (CPL = bits 6:5) | 0x4818 | no |
| `VXF_G_EFER` | `VMCS_GUEST_EFER` | 0x2806 | yes |
| `VXF_ENTRY_INFO`, `VXF_ENTRY_ERR`, `VXF_ENTRY_LEN` | `VMCS_CTRL_VMENTRY_INTR_INFO`, `_EXCEPTION_ERRCODE`, `_INSTR_LEN` | 0x4016, 0x4018, 0x401A | yes |

`HV_EXIT` population cost (matters under a parent without VMCS shadowing, `03 §12.4`): every exit reads the reason, RIP and the vectoring field; instruction exits read the length; `cpl` is read only when the class needs it (for CPUID only if `EAX == g_hv.hypercall_leaf`; for MSR, XSETBV, CR and MOV-DR always); `cr3` is filled only for `HVX_NP_FAULT`, `HVX_EXCEPTION`, `HVX_CR3_LOAD` and `HVX_STEP_DONE` (core must not read `x->cr3` for other classes; it can call `reg_get(HVR_CR3)`). A typical CPUID exit costs 4 to 5 `VMREAD` and 2 `VMWRITE` (RIP, interruptibility). Counting these at stage 1 is a stated acceptance item (`03 §12.4`).

### 8.3 Exit-reason table

"Expected when" is what the dispatcher checks in step 4. Handler names are in `vmx_exit.c`.

| Reason (`EXIT_REASON_*`) | Class to core | Handler or action | Expected when |
|---|---|---|---|
| 0 `EXCEPTION_NMI` | `HVX_EXCEPTION` or internal NMI | `vmx_x_exception_nmi` (8.10) | NMI exiting is always on; exceptions only for bits in `be->exc_bitmap` |
| 1 `EXTERNAL_INTERRUPT` | none | fatal | never (pin control 0 is off) |
| 2 `TRIPLE_FAULT` | none | fatal `TRIPLE_FAULT` | unconditional |
| 3 `INIT_SIGNAL`, 4 `SIPI` | none | fatal | unconditional (after boot they do not occur) |
| 5 `IO_SMI`, 6 `OTHER_SMI` | none | fatal | dual-monitor only |
| 7 `INTERRUPT_WINDOW` | none | fatal | never |
| 8 `NMI_WINDOW` | internal | `vmx_x_nmi_window` | only while `be->proc` has `PROC_CTL_NMI_WINDOW_EXITING` |
| 9 `TASK_SWITCH` | none | fatal | unconditional; impossible in IA-32e mode |
| 10 `CPUID` | `HVX_CPUID` | 8.4 | unconditional |
| 11 `GETSEC` | `HVX_NESTED_VIRT_INSN` | inject `#UD` | unconditional when `CR4.SMXE` is set |
| 12 `HLT` | internal | 8.13 | only if forced |
| 13 `INVD` | internal | `__wbinvd()` then advance (kept from `hv_vmexit_dispatch`) | unconditional |
| 14 `INVLPG` | internal | 8.13 | only if forced |
| 15 `RDPMC` | none | fatal | never (forced row refuses) |
| 16 `RDTSC`, 51 `RDTSCP` | internal | 8.13 | only if forced |
| 17 `RSM` | none | fatal | |
| 18 `VMCALL` | `HVX_FOREIGN_HYPERCALL` | 8.8 | unconditional |
| 19 to 27 `VMCLEAR`..`VMXON`, 50 `INVEPT`, 53 `INVVPID`, 59 `VMFUNC` | `HVX_NESTED_VIRT_INSN` | inject `#UD`, no advance (`vmexit_handle_vmx_instruction` kept) | unconditional |
| 28 `CR_ACCESS` | `HVX_CR3_LOAD` (CR3 write) or internal | 8.7 | VMXE mask bit, CR3-load exiting, forced rows |
| 29 `MOV_DR` | internal | 8.13 | only if forced |
| 30 `IO_INSTRUCTION` | none | fatal | never |
| 31 `RDMSR`, 32 `WRMSR` | `HVX_MSR` | 8.5 | MSR bitmap bits, plus out-of-range indices always |
| 33 `VMENTRY_FAIL_GUEST`, 34 `VMENTRY_FAIL_MSR`, 41 `VMENTRY_FAIL_MCE` | none | abort-launch (11.4) or fatal | only with bit 31 |
| 36 `MWAIT`, 39 `MONITOR`, 40 `PAUSE` | internal | 8.13 | only if forced |
| 37 `MONITOR_TRAP_FLAG` | `HVX_STEP_DONE` | 8.11 | `be->proc` has MTF |
| 43, 44, 45, 56 | none | fatal | never (APIC virtualization off) |
| 46, 47 `GDTR_IDTR_ACCESS`, `LDTR_TR_ACCESS` | none | fatal | never (descriptor-table exiting off) |
| 48 `EPT_VIOLATION` | `HVX_NP_FAULT` | 8.9 | unconditional with EPT |
| 49 `EPT_MISCONFIG` | none | fatal `NP_MISCONFIG` (8.9) | unconditional |
| 52 `PREEMPT_TIMER_EXPIRED` | none | fatal | never |
| 54 `WBINVD` | internal | `__wbinvd()` then advance | only if forced |
| 55 `XSETBV` | `HVX_XSETBV` | 8.6 | unconditional |
| 57, 58, 60, 61, 62, 63, 64, 67, 68 | none | fatal | `RDRAND`, `INVPCID` (exits only if the control is off, which D5 forbids), `ENCLS`, `RDSEED`, `PML_FULL`, `XSAVES`/`XRSTORS` (only with a non-zero XSS bitmap), `UMWAIT`, `TPAUSE` |
| anything else | none | fatal `UNKNOWN_EXIT` | |

### 8.4 CPUID (`vmx_x_cpuid`, `HVX_CPUID`)

CPUID executes natively in root `[U36]`, so `hv_core_exit` can run `__cpuidex` directly. Core's `hv_cpuid_policy` does the channel check first (`03 §10.1`), then the rule table, then writes EAX, EBX, ECX, EDX zero-extended into the frame (audit-verified zero-extension). The Intel rule contribution (`plan.cpuid_rules`):

| Leaf, subleaf | Register and bits | Effect | Reason |
|---|---|---|---|
| 1, any | ECX bit 5 (`CPUID_1_ECX_VMX`) | clear | VMX is hidden; the guest cannot run it (I-F20) |
| 0x40000000..0x400000FF | all | unchanged | `03 §12.3`: a parent's enlightenment leaves must reach Windows |
| 1, any | ECX bit 31 (`CPUID_1_ECX_HYPERVISOR`) | unchanged | The current `vmexit_handle_cpuid` clears it; the policy (`02 §10.2`, `03 §12.3`) is to never invent or hide the parent's bit |

Removed: the `CPUID_LEAF_ALETHEIA_PRESENT` knock leaf and its three vendor constants, and the per-CPUID `vmi_log_event` call. `CPUID.1:ECX[6]` (SMX) is left alone; hiding it would not stop `CR4.SMXE`, and `GETSEC` is handled (8.3). Outcomes: `ADVANCE` (the normal case), `DEVIRT` for UNLOAD.

CPL for the channel: `x.cpl` is the SS access-rights DPL (`VXF_G_SS_AR` bits 6:5), the architectural CPL.

### 8.5 RDMSR and WRMSR (`vmx_x_msr`, `HVX_MSR`)

**Bitmap layout** (SDM, memory `[U34]`): 4 KiB. Read bitmap for MSRs `0x00000000..0x00001FFF` at offset 0x000; read bitmap for `0xC0000000..0xC0001FFF` at 0x400; write bitmaps at 0x800 and 0xC00. MSR `m` in the low range uses bit `m % 8` of byte `m / 8`; in the high range, index `m - 0xC0000000`. A set bit causes an exit. Any index outside both ranges exits regardless of the bitmap, and both RDMSR and WRMSR with an out-of-range index exit unconditionally. `vmx_msrbm_set(bitmap, msr, read, write)` and `vmx_msrbm_test` are PURE and tested against these offsets.

**Static trap list** (set in `vmx_global_create`):

| MSR | Read | Write | Core policy outcome |
|---|---|---|---|
| `IA32_FEATURE_CONTROL` (0x3A) | exit | exit | read: real value with `LOCK` set and both `VMXON_*` enables cleared (reads like a CPU with VMX locked off); write: `#GP(0)` (locked) |
| 0x480 to 0x49F (VMX capability MSRs, `IA32_VMX_BASIC`..`IA32_VMX_PROCBASED_CTLS3` and neighbours) | exit | exit | `#GP(0)` on both (VMX is hidden; `vmexit_is_vmx_capability_msr` is kept and its range widened) |
| 0x40000000..0x400000FF (synthetic hypervisor MSRs) | always exits | always exits | PASS |
| every other out-of-range index | always exits | always exits | `#GP(0)` unless the core allow-list says PASS |

Dynamic additions by `vmx_cfg_apply` (8.14): `IA32_EFER` (0xC0000080) for syscall tracing, and later the privileged-op traces of `02 §12`. They are written with `_InterlockedOr8`/`_InterlockedAnd8` so two CPUs applying the same epoch cannot lose each other's byte (the page is shared; the stores are idempotent).

**Handler.** Root never executes a guest-chosen `RDMSR` or `WRMSR` unprotected (I-F10):

```
vmx_x_msr(v):
    x.u.msr.index = (u32)frame->gpr.rcx; x.u.msr.is_write = (basic == EXIT_REASON_WRMSR)
    if write: x.u.msr.value = (rdx << 32) | (u32)rax
    cpl = SS.DPL; if cpl != 0: inject #GP(0), return INJECTED          // defensive; hardware normally faults first [U15]
    a = hv_core_exit(v, &x)                                            // policy: PASS, VALUE(v), or GP
    // core executes PASS reads/writes through hv_rdmsr_safe / hv_wrmsr_safe (fixup table, 03 §6.3); a fault becomes GP
    // core writes frame->gpr.rax / rdx (zero-extended) for a read
    ADVANCE or INJECTED(#GP(0))
```

Context-switched MSRs are never PASS in root: `IA32_EFER`, `IA32_PAT`, `IA32_SYSENTER_*`, `IA32_FS_BASE`, `IA32_GS_BASE`, `IA32_DEBUGCTL`, `IA32_PERF_GLOBAL_CTRL`. Core reads and writes them through `reg_get/reg_set` (`HVR_EFER_REAL`, `HVR_EFER_SHADOW`, `HVR_FS_BASE`, `HVR_GS_BASE`, ...), which map to the VMCS guest fields (8.16). A guest `WRMSR EFER` therefore updates `VMCS_GUEST_EFER` and the shadow, never the real MSR (the existing `vmexit_handle_msr_write` comment says the same; its `__writemsr` default arm is removed), and recomputes `ENTRY_CTL_IA32E_MODE_GUEST` consistency: the guest changing `LME` or `LMA` after boot is refused with `#GP(0)`.

### 8.6 XSETBV (`vmx_x_xsetbv`, `HVX_XSETBV`)

`XSETBV` always exits. Order: `CPL != 0`: inject `#GP(0)`. Guest-visible `CR4.OSXSAVE` clear: inject `#UD`. Then `hv_xsetbv_check(ecx, value, gl->xcr0_supported)` (core, PURE) with the I-F11 list: `ECX == 0`; bit 0 set; `value & ~xcr0_supported == 0`; AVX (bit 2) requires SSE (bit 1); bits 5, 6, 7 (opmask, ZMM_Hi256, Hi16_ZMM) all set or all clear and requiring bit 2; bits 3 and 4 (MPX) both or neither; bits 17 and 18 (AMX tile config and data) both or neither `[U33]`. Failure: inject `#GP(0)`. Success: root needs `CR4.OSXSAVE` itself; `VMCS_HOST_CR4` was frozen at launch (N-5), so the handler does `if (!(__readcr4() & CR4_OSXSAVE)) __writecr4(__readcr4() | CR4_OSXSAVE);` before `_xsetbv(ecx, value)`. The CR4 change is private to this exit because the next exit reloads `VMCS_HOST_CR4` and VM entry loads the guest CR4. Then `ADVANCE`.

### 8.7 Control-register access (`vmx_x_cr`)

Decoded with the audit-verified `CR_ACCESS_*` layout (`CR_ACCESS_CR_NUMBER_MASK`, `_TYPE`, `_GPR`, `_LMSW_SOURCE`). GPR index decode (`vmexit_read_gpr`/`_write_gpr`, including RSP through `VXF_G_RSP`) is kept.

Which accesses exit in v1: `MOV to CR4` that sets `VMXE` (mask bit, 6.4); `MOV to CR3` when `PROC_CTL_CR3_LOAD_EXITING` is on (dynamic, or forced); CR8, CR3-store and CLTS/LMSW only if forced or if a later mask includes `CR0` bits. All code paths exist and are tested with synthetic exits.

| Access | Behaviour |
|---|---|
| `MOV to CR4` | Value v. The guest-visible view is `shadow`. If `v & CR4_VMXE`: inject `#GP(0)` (a CPU without VMX reserved bit; matches CPUID, 10). Otherwise (only reachable if a later config widens the mask): reject with `#GP(0)` if `v & ~cr4_fixed1` or `(~v & cr4_fixed0 & ~CR4_VMXE)` is non-zero, or `PCIDE` goes 0 to 1 with `CR3[11:0] != 0` or `EFER.LMA == 0`, or `PAE == 0` in long mode; else `GUEST_CR4 = v \| CR4_VMXE`, read shadow = `v & ~CR4_VMXE`; if any of `PGE`, `PCIDE`, `SMEP`, `SMAP` changed, `INVVPID` single-context for VPID 1 (or all-context). Advance. |
| `MOV to CR3` | Value v. `noflush = v bit 63`, valid only when guest `CR4.PCIDE`; else bit 63 set is `#GP(0)`. Any bit at or above `maxphyaddr` (other than bit 63 with PCIDE) set is `#GP(0)`. `VMCS_GUEST_CR3 = v & ~BIT(63)`. If `!noflush` and VPID on: `INVVPID` single-context retaining globals (type 3 if `VMX_EPT_CAP_INVVPID_SINGLE_RETAIN`, else type 1, else all-context; `[U35]`) for VPID 1 (I-F15: a CR3 write that is emulated in root does not flush the guest's TLB by itself). VPID off: nothing, entry flushes. Core hook: `HVX_CR3_LOAD` with `x.u.cr3.new_cr3 = v & PA_MASK`, called before the VMWRITE so the scope update sees old and new; outcome `ADVANCE`. |
| `MOV from CR3` (forced only) | GPR = `VXF_G_CR3` (PCID bits as they are; bit 63 reads 0). Advance. |
| `MOV to/from CR0`, `CLTS`, `LMSW` (mask widened or forced) | `MOV to CR0`: `#GP(0)` if bits 63:32 are set, or `NW` is set with `CD` clear, or `PG` is set with `PE` clear, or `PG` goes from 1 to 0 while `EFER.LME` is set, or `~v & cr0_fixed0` or `v & ~cr0_fixed1` is non-zero; else `GUEST_CR0 = v`, shadow = `v`, `INVVPID` single-context when `PG`, `WP` or `PE` changed. `CLTS`: clear `CR0.TS`. `LMSW`: low four bits, never clearing `PE` (kept from the current code). |
| `MOV to CR8` (forced only) | `v > 15`: `#GP(0)`; else `__writecr8(v)`; the TPR is not switched by VMX, so root's `CR8` is the guest's `[U24]`. |
| `MOV from CR8` (forced only) | GPR = `__readcr8()`. |

The CR0 mask stays 0 in v1, so Windows' `MOV to CR0` executes without exits. Windows is not known to write `CR0` or `CR4` values that violate the VMX fixed bits (it runs on this CPU), but a write that does so now raises `#GP` natively in non-root `[U12]`; Q10 covers the test.

### 8.8 VMX instructions and `VMCALL`

- **VMX family and `INVEPT`/`INVVPID`/`VMFUNC`** (`HVX_NESTED_VIRT_INSN`): inject `#UD` as a hardware exception without error code, no RIP advance (kept: `vmexit_handle_vmx_instruction`). `CR4.VMXE` reads 0 in the guest, so a CPU not in VMX operation raises `#UD` for these in any case; ring 3 gets `#UD` as well.
- **`VMCALL`** (`HVX_FOREIGN_HYPERCALL`, reason 18). The channel is CPUID (`03 §10.1`), so every `VMCALL` is foreign. Policy `plan.foreign_hypercall_policy`:
  - `HV_FHC_UD`: inject `#UD`, no advance. A CPU not in VMX operation raises `#UD` on `VMCALL` at any CPL; this is that behaviour.
  - `HV_FHC_PASS`: not used on Intel.
  - `HV_FHC_FORWARD` (parent present): call `asm_vmx_vmcall_forward(frame)` (7.4), then `ADVANCE`. On VMfail from that stub: inject `#UD`, flight entry `FHC_VMFAIL`. Whether `VMCALL` from the L1 root reaches the parent as a hypercall for the same vCPU, or fails with VM-instruction error 1, is the open item of `03 §12.3`; this is the first thing to observe on an Intel nested run.
  - Counters: every foreign `VMCALL` increments `stats.foreign_hc` and the first 64 per CPU are recorded in the flight recorder with RCX (the Hyper-V hypercall control word), so the first nested run shows which hypercalls Windows issues.

### 8.9 EPT violation and misconfiguration

**`vmx_x_ept_violation`** (reason 48), `HVX_NP_FAULT`:

1. `q = VXF_QUAL`. Access: `W` if `q & EPT_VIOLATION_WRITE` (bit 1), else `X` if `q & EPT_VIOLATION_INSTR_FETCH` (bit 2), else `R` if `q & EPT_VIOLATION_READ` (bit 0), else fatal `UNKNOWN_EXIT` (qualification names no access). The precedence is deliberate: a read-modify-write may set both read and write; the write is what the state machine cares about. Exactly one of `HV_PERM_R/W/X` goes to `x.u.np.access`.
2. `perm_present = (q >> 3) & 7` (bits 5:3, "entry allowed R, W, X"). Bit 6 (user-mode execute, MBEC) is ignored: MBEC is never enabled.
3. `x.u.np.gpa = VXF_GPA`. `gla_valid = q & EPT_VIOLATION_GLA_VALID` (bit 7); if set, `gla = VXF_GLA`. `paging_struct = gla_valid && !(q & EPT_VIOLATION_GLA_TO_PAGE)` (bit 8 clear: access to a guest paging structure, not the final translation) `[U16]`. Bits 8 to 13 other than as stated are not used; bits 9 to 11 are only meaningful with `VMX_EPT_CAP_ADVANCED_VMEXIT_INFO` and are not decoded.
4. `nmi_unblocked = q & EPT_VIOLATION_NMI_UNBLOCK_IRET` (bit 12): sets `HVXF_NMI_UNBLOCKED` (applied in 8.10.4).
5. `cr3 = VXF_G_CR3 & 0x000FFFFFFFFFF000`.
6. Core resolves it (`03 §4.5`): `RETRY` (no advance), `STEP` (after `vmx_step_arm`), or fatal `NP_UNRESOLVED` for an address above coverage or an unwatched fault. No flush here: the state machine already called `np_flush` for its own change (`03 §5.6`, lazy path), and for a stale fault ("stale, invalidate, retry") core calls `np_flush(THIS)` itself.

Because EPT A/D is off, guest page-table accesses by the hardware walker to a write-protected EPT page appear as write violations with bit 8 clear `[U29]`. `x.u.np.paging_struct` carries that to the state machine (`02 §3.3`, last paragraph), which releases the page instead of treating it as a program write.

**`vmx_x_ept_misconfig`** (reason 49): always fatal `NP_MISCONFIG`. Before the fatal call the handler records `VXF_GPA`, the four entries from core's read-only walk (`hv_np_walk_entries(gpa, e[4])`, request to C) into `v->crash.vendor[...]`, and the EPTP. A misconfiguration is a tree bug (this backend or core) or, under a parent, a parent bug; neither is recoverable.

### 8.10 Exceptions, NMIs, event injection and re-injection

#### 8.10.1 `vmx_x_exception_nmi` (reason 0)

`info = VXF_INTR_INFO`; `vector = info & 0xFF`; `type = (info >> 8) & 7`; `has_ec = info bit 11`; `ec = VXF_INTR_ERR`; `nmi_unblock = info bit 12` (`VMEXIT_INTR_INFO_NMI_UNBLOCK`, not for `#DF`, `[U16]`). If `info bit 31` is clear the exit is a platform error: fatal `UNKNOWN_EXIT`.

- **NMI** (`type == 2`, vector 2): never goes to core. `if (be->nmi_pending) stats.nmi_merged++; else be->nmi_pending = 1;` the NMI is delivered by 8.10.4 (a second NMI arriving while one is pending is merged, as the hardware latch merges them).
- **Other types**: fill `x.u.exc`: `vector`, `has_ec`, `ec`, `aux` = for `#PF` the faulting address (`VXF_QUAL` holds it for `#PF` exits), for `#DB` the pending-debug bits of `VXF_QUAL` merged into a DR6 image (bits 3:0 `Bn`, bit 13 `BD`, bit 14 `BS`, ORed with the reserved-one bits 0xFFFF0FF0) `[U22]`. `ins_len_valid` is set for types 4, 5, 6 only. Core returns `ADVANCE` (hook consumed the instruction, for example `INT3`), `RETRY` (`SYSCALL` emulation set RIP and registers), `INJECTED` (core called `ops->inject`), or "unhandled", which the backend turns into re-injection of the same event:
  - set `x.u.exc` event into `vmx_inject` with the *original* type (3 hardware, 5 privileged software, 6 software), error code if `has_ec`, instruction length from `VXF_INS_LEN` for types 4 to 6;
  - `#PF`: `__writecr2(aux)` first (I-F24: there is no `VMCS_GUEST_CR2`; the old TODO is wrong, `CR2` is not switched so writing it in root sets the guest's);
  - `#DB`: `__writedr(6, dr6_image)` first (I-F24), then inject as a hardware exception. When `#DB` is intercepted the hardware does not update `DR6` `[U22]`.

#### 8.10.2 `vmx_inject(v, ev)` (the `inject` op)

Returns `HV_ERR_BUSY` if `be->entry_info` already has bit 31 (one event per entry). Builds `info = vector | (type << 8) | (has_ec << 11) | VMENTRY_INTR_INFO_VALID` using the audit-verified layout (`VMENTRY_INTR_TYPE_*`); types: `HV_EVT_EXCEPTION` = 3, `HV_EVT_NMI` = 2, `HV_EVT_EXT_INTR` = 0, `HV_EVT_SOFT_INT` = 4. Rules:

- `has_error_code` must be set exactly for hardware exceptions whose vector pushes one (8, 10 to 14, 17, 21 in protected and long mode); `HV_ASSERT` in every build. `#UD` has none; `#GP(0)` is `has_ec = 1, ec = 0`.
- Types 4, 5, 6 write `VXF_ENTRY_LEN = ev->ins_len` (or `VXF_INS_LEN` when 0). Types 0, 2, 3 write 0.
- `#PF`: `__writecr2(ev->cr2)`.
- Records `be->last_injected_info`/`_ec` for the crash record (a VM-entry-parameter error shows up as `VMRESUME` failure with VM-instruction error 7, and this is what names the culprit).
- `be->entry_info = info`; `VXF_ENTRY_INFO`, `VXF_ENTRY_ERR` dirty.

No injection when the guest is not interruptible is the caller's concern for `#GP`/`#UD` (exceptions are always injectable); NMIs go through 8.10.4.

#### 8.10.3 Re-injection of the interrupted event (I-F17)

Applied in step 9 of 8.1 when `HVXF_VECTORING_VALID`:

- **Instruction exits** (CPUID, MSR, CR, XSETBV, VMX family, `INVD`, HLT, ...): fatal `EVENT_STATE` (`03 §8.5`).
- **EPT violation, intercepted exception, MTF**: if no event was injected by the handler (`!(be->entry_info & bit31)`), copy the vectoring event: `info = vect_info` (it is already in VM-entry format: vector 7:0, type 10:8, error-code-valid bit 11, valid bit 31; bit 12 is reserved in the entry field and cleared), error code from `VXF_VECT_ERR` if bit 11, instruction length from `VXF_INS_LEN` if type 4, 5 or 6 `[U17]`. If the type is NMI (2): additionally clear `GUEST_INTR_STATE_NMI` (bit 3) in `VXF_G_INTRST`, because virtual-NMI mode requires NMI blocking to be 0 when an NMI is injected `[U5]`. The faulting access is retried without advancing RIP (action `RETRY` or `STEP`).
- If the handler injected as well: fatal `EVENT_COLLISION`. An exception exit that the handler re-injects as-is while the vectoring field is valid is the same case: two events cannot be queued, and the correct merge is the double-fault rule (not implemented; `#UD`, `#BP` and `#DB` do not occur during delivery in practice). Recorded in Q13.
- `ADVANCE` with a valid vectoring field is impossible by construction (only instruction exits advance, and they are fatal first).

#### 8.10.4 NMI unblocking and NMI delivery

After re-injection, in this order:

1. **NMI unblocking by IRET** (`HVXF_NMI_UNBLOCKED`, from the EPT violation qualification bit 12 or the exception info bit 12): `VXF_G_INTRST |= GUEST_INTR_STATE_NMI`. The faulting `IRET` did not complete, so NMIs must still look blocked (I-F17 second bullet). Not applied when a vectoring NMI was just re-injected (that clears the bit). **Reviewer:** bit 12 is undefined whenever the IDT-vectoring information field is valid (and for `#DF`), so ignore it in every exit with `HVXF_VECTORING_VALID`, not only for a vectoring NMI (SDM, memory).
2. **Root-received NMIs.** `n = _InterlockedExchange(&v->pending_root_nmi, 0)` (the private IDT stub increments it, `03 §6.3`); if `n` and `be->nmi_pending` is already 1: merge; else `be->nmi_pending = 1`.
3. **Delivery.** If `be->nmi_pending`:
   - if an event is already queued for this entry, or `VXF_G_INTRST` has `GUEST_INTR_STATE_NMI`, `_STI` or `_MOV_SS`: set `PROC_CTL_NMI_WINDOW_EXITING` (it requires virtual NMIs, which START requires, 4.2; `[U40]`) via `vmx_set_proc`;
   - else `vmx_inject({vector 2, type NMI})`, `nmi_pending = 0`, and clear `PROC_CTL_NMI_WINDOW_EXITING` if it was on.
4. `vmx_x_nmi_window` (reason 8): clear `PROC_CTL_NMI_WINDOW_EXITING`, then run step 3. The exit means NMIs are not blocked and there is no STI or MOV-SS blocking, so injection succeeds.

Unverified: the real (not virtual) NMI blocking state after an NMI exit and across VM entry, and which interruptibility bits gate NMI injection `[U5]`. Test (15): inject NMIs at a high rate (Hyper-V and VMware can inject NMIs; performance counters generate them on bare metal) while an `IRET`-heavy workload runs; the pass criterion is that no NMI is lost without being counted, none is duplicated, and the guest's NMI handler is never re-entered.

### 8.11 Single step (`vmx_step_arm`, `vmx_x_mtf`)

`HV_ERR_CAP_UNAVAILABLE` unless `HV_F_SINGLE_STEP`. Arm: `vmx_set_proc(v, be->proc | PROC_CTL_MONITOR_TRAP_FLAG)`. The guest's `RFLAGS.TF` is never touched (rule S6). Exit reason 37: `x.cls = HVX_STEP_DONE`; core revokes the grants (`03 §8.7` S2) and returns `RETRY`; the backend then clears the MTF bit (`vmx_set_proc(v, be->proc & ~MTF)`) unless core re-armed in the same exit (it calls `step_arm` again, and the backend keeps the bit set). Rules the backend enforces:

- S4: any other exit while stepping is processed normally; the MTF bit stays set, so the step still completes on resume. A pending MTF is reported in the exit-reason word `[U1]` and is never asserted on.
- An MTF exit with no step armed (a forced-on bit, 4.5) clears the bit and resumes (`RETRY`).
- If an event is injected at the same entry as an armed MTF, the MTF exit may occur after delivery and before the first handler instruction, so the stepped instruction would not have run `[U6]`. For the case that matters (a retried EPT violation whose vectoring event is re-injected) the "step" then covers the delivery itself, which is the faulting access, and the grant is revoked at that exit. Core's rule S3 (re-fault during a step grants more and retries) covers the case where it does not.
- MTF availability under a nested parent is unverified; `HV_F_SINGLE_STEP` comes from the capability MSR and the dependent capabilities fail with `HV_ERR_CAP_UNAVAILABLE` if absent (`03 §12.2`).

### 8.12 `vmx_advance_rip` (I-F18)

In order, using the cache:

1. `ins_len = VXF_INS_LEN`; `HV_ASSERT(ins_len` in 1..15 `&& x.ins_len_valid)` in every build. `VXF_G_RIP += ins_len`.
2. Clear `GUEST_INTR_STATE_STI | GUEST_INTR_STATE_MOV_SS` in `VXF_G_INTRST` (the retired instruction ended the shadow). Write only if a bit was set.
3. If `VXF_G_RFLAGS & RFLAGS_TF`: `VXF_G_PENDDBG |= BIT(14)` (`BS`), so a debugger single-stepping over `CPUID`, `RDMSR` or `XSETBV` sees the step. The entry check that ties pending-debug `BS` to `TF` applies only when blocking by STI or MOV-SS or the HLT state is in effect `[U7]`; clearing the shadow in step 2 and setting `BS` here keeps the VMCS consistent in both cases.

### 8.13 Handlers that exist only for forced-on controls

They exist because adjustment can force a control on (4.5). Each is small, runs only when its control is on, and has a synthetic-exit unit test.

| Exit | Behaviour |
|---|---|
| HLT (12) | `VXF_G_ACT = GUEST_ACTIVITY_HLT`, advance. An interrupt wakes it natively. Needs `MISC[6]`, checked in 4.5 |
| INVLPG (14) | `INVVPID` individual-address (type 0, needs `VMX_EPT_CAP_INVVPID_INDIV_ADDR` and a canonical address, qualification = linear address) with VPID 1; else single-context retaining globals; else all-context. VPID off: nothing. Advance |
| RDTSC (16), RDTSCP (51) | `CR4.TSD` set and CPL > 0: inject `#GP(0)`. Else `t = __rdtsc() + be->tsc_offset` (RDTSCP also loads `IA32_TSC_AUX` into RCX via `hv_rdmsr_safe`); EDX:EAX = t; advance |
| MOV-DR (29) | Qualification gives DR number, direction, GPR. CPL > 0: `#GP(0)`. `DR4`/`DR5`: `#UD` if `CR4.DE` else alias to `DR6`/`DR7`. DR0 to 3 and DR6 are live registers (not switched); DR7 is `VMCS_GUEST_DR7` (writes: bits 63:32 set gives `#GP(0)`; value ORed with the always-one bit 10). Writing `DR7` with `GD` (bit 13) is accepted. Advance |
| MWAIT (36), MONITOR (39) | no-op, advance (MWAIT may return spuriously; Windows' idle loop re-checks) |
| PAUSE (40) | advance |
| WBINVD (54), INVD (13) | `__wbinvd()`, advance. `INVD` always exits and is emulated as `WBINVD` (kept; `INVD` can drop dirty lines) |
| CR8 | 8.7 |
| NMI-window (8), MTF (37) | 8.10.4, 8.11 |

### 8.14 `vmx_cfg_apply` and dynamic controls

Called from the `SYNC` service and from the epoch check (`03 §5.6`). Reads `g_hv.cfg[cfg_epoch & 1]` and makes this CPU match it:

| `HV_ICPT_*` | VMCS effect (this CPU) | Shared effect |
|---|---|---|
| `CR3_LOAD` | `PROC_CTL_CR3_LOAD_EXITING` via `vmx_set_proc` (stays on if a forced row requires it) | none |
| `UD`, `BP`, `DB` | bits 6, 3, 1 of `VMCS_CTRL_EXCEPTION_BITMAP` (and `be->exc_bitmap`) | none |
| `MSR_EFER` and later MSR traces | none | atomic byte updates in the shared MSR bitmap (8.5) |

Only changed fields are written. `#PF` interception is not planned; if added, `VMCS_CTRL_PF_ERRCODE_MASK/MATCH` select which faults exit, and the re-injection rules of 8.10.1 apply.

### 8.15 TSC compensation (`vmx_tsc_adjust`)

Only when `HV_F_TSC_OFFSET` is enabled and `hide_level >= 1`. `be->root_tsc_in` is read at the top of `vmx_exit_dispatch`. At the end (8.1 step 11): `delta = __rdtsc() - root_tsc_in + gl->exit_entry_overhead`; `be->tsc_offset -= delta`; one `VMWRITE` of `VMCS_CTRL_TSC_OFFSET`. `exit_entry_overhead` is a calibrated constant: the cycles the hardware spends between the guest instruction and the first host instruction, plus the VM-entry latency. It is measured once at stage 1 by timing a back-to-back `CPUID` pair with the offset off and is stored in `HV_VMX_GLOBAL`. Only the TSC is corrected (`02 §10.2`); HPET, APIC timer and `KUSER_SHARED_DATA` are not. `ops->tsc_adjust(v, delta)` is the same operation with a caller-chosen delta.

### 8.16 `reg_get` / `reg_set` and crash capture

| `HV_REG` | Source |
|---|---|
| `HVR_RIP`, `HVR_RSP`, `HVR_RFLAGS` | `VXF_G_RIP`, `VXF_G_RSP`, `VXF_G_RFLAGS` |
| `HVR_CR0`, `HVR_CR3` | `VXF_G_CR0`, `VXF_G_CR3` |
| `HVR_CR4` | guest-visible: `(VXF_G_CR4 & ~CR4_VMXE) \| (read shadow & CR4_VMXE)` (a set, `reg_set` stores into both `GUEST_CR4` (with `VMXE` forced on) and the shadow) |
| `HVR_CR2` | `__readcr2()` (not in the VMCS) |
| `HVR_DR6` | `__readdr(6)`; `HVR_DR7`: `VMCS_GUEST_DR7` |
| `HVR_EFER_REAL` | `VXF_G_EFER`; `HVR_EFER_SHADOW`: `be->efer_shadow` (initialized to the live EFER at launch) |
| `HVR_FS_BASE`, `HVR_GS_BASE` | `VMCS_GUEST_FS_BASE`, `VMCS_GUEST_GS_BASE` |
| `HVR_KERNEL_GS_BASE`, `HVR_STAR`, `HVR_LSTAR`, `HVR_CSTAR`, `HVR_SFMASK` | real MSRs, read and written in root with the safe wrappers (VMX does not switch them) |
| `HVR_CS_SEL`, `HVR_SS_SEL` | `VMCS_GUEST_CS_SELECTOR`, `_SS_SELECTOR` |
| `HVR_CPL` | `(VXF_G_SS_AR >> 5) & 3` |
| `HVR_INTR_SHADOW` | `VXF_G_INTRST & (STI \| MOV_SS)` |

`reg_set` of values that would fail a VM-entry check is the caller's responsibility; the backend asserts canonical RIP and RFLAGS bit 1 in every build.

`vmx_crash_capture(v, out)` copies, with a `VMREAD` that tolerates failure (a failed read stores 0, never faults), into `out->vendor[64]`: exit reason word, qualification, interruption info and error code, vectoring info and error code, instruction length and info, GPA, GLA, VM-instruction error, guest RIP, RSP, RFLAGS, CR0, CR3, CR4, DR7, EFER, PAT, DEBUGCTL, interruptibility, activity state, pending debug, the eight guest selectors, FS, GS, TR, GDTR, IDTR bases, guest CS and SS access rights, the five control words and the exception bitmap, entry interruption info, error code and length, EPTP, VPID, TSC offset, host RSP, RIP, CR3, plus the software shadows (`be->pin`, `proc`, `proc2`, `nmi_pending`, `last_injected_*`, `efer_shadow`, `fail_field`, `fail_vminstr`). The index of every slot is a named constant shared with the decoder tool.

---

## 9. EPT

Core owns the shared tree (allocation, build, walk, split from the pool, permission changes, watch table; `03 §5.5`). The Intel backend owns three things: the entry format (`ept_format.c`), the memory-type map (`mtrr.c`), and the invalidation instructions (`vmx_np_flush`). The verified entry composition and the verified split logic of `ept.c` are carried over by those owners; nothing in `ept.c` survives as a file.

### 9.1 `g_ept_format` (`HV_NP_FORMAT`, PURE)

Bit layout is that of `ept_defs.h` (audit-verified: R bit 0, W bit 1, X bit 2, memory type bits 5:3, ignore-PAT bit 6, large-page bit 7, A/D bits 8 and 9, address bits 51:12).

| Member | Behaviour |
|---|---|
| `table_entry(child_pa)` | `(child_pa & 0x000FFFFFFFFFF000) \| 7` (R, W, X; reserved bits 7:3 clear; effective permission is the AND down the walk, so the table level grants everything) |
| `leaf_entry(level, pa, perm, memtype)` | `perm & 7`; `memtype << 3` (legal values 0, 1, 4, 5, 6 only: 2, 3, 7 are misconfigurations `[U26]`); `IPAT` (bit 6) = 0; bit 7 = 1 for level 2 and 3; A/D, user-exec and `suppress #VE` bits 0; PFN masked per level (level 3: bits 51:30, level 2: bits 51:21, level 1: bits 51:12). Returns `HV_NP_BADENTRY` for an illegal permission combination (below) |
| `entry_perm(e)` | `e & 7` (`HV_PERM_R/W/X` are 1, 2, 4, the same bit positions) |
| `entry_with_perm(e, perm)` | `HV_NP_BADENTRY` if `perm` has W without R; if `perm` has X without R and `!g_ept_exec_only_ok`; else `(e & ~7) \| perm`. `perm == 0` is legal (the entry becomes "not present" and every access is an EPT violation; used for `TRACE_NOACCESS`) |
| `present(e)`, `is_leaf(e, level)`, `pa(e)` | `(e & 7) != 0`; `level == 1 \|\| (e & BIT(7))`; `e & 0x000FFFFFFFFFF000` (core masks leaf addresses further by level) |
| `root_value(pml4_pa)` | EPTP: `(pml4_pa & ~0xFFF) \| memtype \| (3 << 3)` with `memtype` = 6 (WB) if `VMX_EPT_CAP_MEMTYPE_WB` else 0 (UC); A/D bit 6 = 0; bit 7 (supervisor shadow stack) = 0. Audit-verified: WB, walk length 3, A/D off |
| `caps` | `0`. The hook tier is chosen from `plan.enabled_features & HV_F_NP_EXEC_ONLY`, not from the format table (the table is static) |

`ept_entry_set_access`, which today accepts W-without-R and X-only unconditionally (I-F25), is replaced by `ept_entry_with_perm`.

Leaf memory type and `IPAT = 0`: the effective memory type is the combination of the EPT type (from the MTRRs) and the guest's PAT. With `IPAT = 0` this is meant to reproduce the native MTRR-plus-PAT result; if the EPT combination table matches the native one, an identity map preserves Windows' WC and UC mappings. Not verified `[U25]`; a framebuffer-style WC mapping is the first thing to compare on hardware.

### 9.2 Geometry and sizing

`np_coverage_bytes` comes from `vmx_plan` (4.8). Tree shape, using `EPT_PML4_INDEX`, `EPT_PDPT_INDEX`, `EPT_PD_INDEX`, `EPT_PT_INDEX` (kept):

| Case | Leaves | Table pages |
|---|---|---|
| 1 GiB leaves (`HV_F_NP_1GB`), coverage `2^maxphyaddr` capped at `2^48` | level-3 entries; 2^18 of them at the cap | 1 PML4 page and up to 512 PDPT pages (2 MiB) |
| No 1 GiB leaves | 2 MiB level-2 entries over 512 GiB | 1 PML4, 1 PDPT, 512 PD pages (2 MiB plus 8 KiB); START refuses if any RAM range ends above 512 GiB (`03 §5.5`) |
| Splits | 4 KiB entries from the split pool (`split_pool_pages`, default 2048) | one pool page per split 2 MiB span; 1 GiB leaves split into 2 MiB first |

A GPA at or above coverage is an unresolvable EPT violation and fatal `NP_UNRESOLVED`, not the livelock of I-F12. Every address the guest can reach on a machine whose RAM and MMIO lie below `2^maxphyaddr` is mapped.

### 9.3 MTRRs and memory types (`mtrr.c`, PURE)

```c
typedef struct _HV_MTRR_SNAPSHOT {
    u8  enabled, fixed_enabled, default_type, var_count;   /* DEF_TYPE.E; DEF_TYPE.FE && MTRRCAP.FIX; DEF_TYPE[7:0]; MTRRCAP.VCNT (<= 64) */
    u64 phys_mask;                                         /* (1 << maxphyaddr) - 1 */
    u64 fixed[11];                                         /* FIX64K_00000, FIX16K_80000, FIX16K_A0000, FIX4K_C0000..F8000 */
    struct { u64 base, mask; u8 type, valid; } var[64];
} HV_MTRR_SNAPSHOT;

typedef struct _HV_MEMTYPE_MAP { u32 n; u32 cap; u8 default_type; struct { u64 start, end; u8 type; } iv[]; } HV_MEMTYPE_MAP;
```

- `mtrr_snapshot_read(read_msr, out)`: fixed MSRs only when `IA32_MTRRCAP.FIX` (I-F25; the current `ept_mtrr_init` reads them unconditionally and faults where they are absent); `VCNT > 64` fails. `read_msr` is a function pointer so the test substitutes constructed values.
- `mtrr_type_for_gpa(snap, gpa)`: the existing arithmetic, audit-verified: MTRRs disabled gives UC; fixed ranges below 1 MiB when enabled; variable ranges by `(gpa & mask) == (base & mask)`; overlap: UC wins, WT with WB gives WT, a single other type stands, any other mix gives UC; unmatched gives the default type. `ept_mtrr_fixed_type` indexing is kept. A type outside {0, 1, 4, 5, 6} maps to UC.
- `mtrr_build_map(snap, maxphys, map)`: replaces `ept_2mb_uniform`, whose per-4 KiB scan costs over 10^9 `ept_memtype_for_gpa` calls per VCPU when an MTRR reaches the top of the map (I-F25). Collect every boundary (the 88 fixed-range edges below 1 MiB; for each valid variable range `[base, base + size)` when the mask is contiguous; a non-contiguous mask is decomposed into at most 1024 contiguous pieces, more is `HV_ERR_CAP_UNAVAILABLE(MTRR_MASK)`); sort; evaluate `mtrr_type_for_gpa` once per elementary interval (every address in one has the same set of matching ranges); merge adjacent intervals of equal type. Capacity 1024 intervals.
- `mtrr_map_type(map, gpa)` is a binary search; `mtrr_map_uniform(map, start, len, &type)` is true when one interval covers the span. Core calls them while building (for each 1 GiB span, then each 2 MiB span, then each 4 KiB entry of a split span).
- MTRRs disabled (`enabled == 0`) produces an all-UC map, which is what a native CPU would do; the report flags it because under a parent it is almost certainly a configuration error.
- The snapshot comes from CPU 0's probe; the merge in 4.3 guarantees every CPU has the same hash.

### 9.4 Split and permission changes

`ept_split_2mb` logic is audit-verified (identity PFNs, per-4 KiB memory types, single 64-bit publish) and is carried by core's `np.c` using `leaf_entry` and the memtype map. Rules the Intel format imposes on any permission change by core or analysis:

- Only `entry_with_perm` produces a new permission word; `HV_NP_BADENTRY` is never stored.
- A split of a leaf that carries watch permissions copies those permissions to all children (the old `ept_split_2mb` always granted RWX).
- 64-bit aligned stores, then epoch and flush per `03 §5.6`. EPT entries may be walked by the hardware while being written; the aligned store is atomic.
- No entry is ever left with W set and R clear, or X set and R clear without `g_ept_exec_only_ok`, even transiently: the state machine's flips are single stores from one legal word to another.

### 9.5 Execute-only detection and use

`VMX_EPT_CAP_EXEC_ONLY` is per CPU; the merged capability is the AND (4.3). If set, `HV_F_NP_EXEC_ONLY` is enabled and `g_ept_exec_only_ok = 1`. Its only consumer in v1 is hook tier 1 (`02 §5.2`). If absent, `entry_with_perm` rejects X-without-R, so a bug elsewhere becomes `HV_NP_BADENTRY` at store time and not an EPT misconfiguration exit on the guest later.

### 9.6 `vmx_np_flush(v, kind)` and the invalidation rules

`INVEPT` descriptors live in `be->invept_desc` (16-byte aligned, `[U4]`). `HV_FLUSH_THIS`: single-context with `be->invept_desc.eptp = g_hv.np.root_value` if `VMX_EPT_CAP_INVEPT_SINGLE`, else all-context. `HV_FLUSH_ALL`: all-context if `VMX_EPT_CAP_INVEPT_ALL`, else single-context. Every result is checked: CF or ZF set is fatal `INVEPT_FAILED` with the type and the VM-instruction error (I-F15, last bullet: `ept_invalidate` ignores the result).

| Event | Where | Operation |
|---|---|---|
| After `VMXON`, before `VMLAUNCH` | `vmx_cpu_enable` step 7, `vmx_cpu_launch` step 4 | `INVEPT` all-context; `INVVPID` all-context (VPID on) |
| Strict sync after any tightening, split or watch change | `SYNC` service on every CPU (`03 §5.6`) | `vmx_np_flush(THIS)` |
| Lazy flip inside root | the exiting CPU, then other CPUs at their next exit by epoch | `vmx_np_flush(THIS)` |
| Stale violation resolved as "invalidate and retry" | core, same CPU | `vmx_np_flush(THIS)` |
| START commit | `03 §7.1` step 8 | `vmx_np_flush(ALL)` on every CPU |
| Emulated `MOV to CR3` without the no-flush bit | `vmx_x_cr` | `INVVPID` type 3 (else 1, else 2) for VPID 1 |
| `INVLPG` exit | forced only | `INVVPID` type 0 (else 3, 1, 2) |
| Leaving VMX | `asm_vmx_devirt` | no `INVEPT`; CR4.PGE toggle and `INVPCID` for the VPID-0 translations (7.3, 11) |

An EPT permission change is followed by `INVEPT` only, not `INVVPID`: single-context `INVEPT` removes the guest-physical and combined mappings tagged with that EPTP regardless of VPID `[U3]`. An `INVEPT` is not a cheap operation under a parent, which is why 03 bounds the number of strict syncs.

---

## 10. `CR4.VMXE` and `IA32_FEATURE_CONTROL` shadowing, VMX hiding

The goal is that Windows, and a sample, see a CPU on which VMX is absent. All of it is correctness for the capability that needs it, not best-effort hiding (`02 §10.3`).

| Guest operation | Visible result | Mechanism |
|---|---|---|
| `CPUID.1:ECX[5]` | 0 | rule in 8.4 |
| Read `CR4` | `VMXE` = 0 | guest/host mask `CR4_VMXE`, read shadow with the bit clear (6.4). The real `GUEST_CR4` has `VMXE` = 1 because the VM-entry check requires fixed0 bits `[U12]` |
| `MOV to CR4` with `VMXE` = 1 | `#GP(0)` | the mask bit differs from the shadow, so it exits (8.7) |
| `MOV to CR4` with `VMXE` = 0 | normal | no exit; the CPU keeps the real `VMXE` |
| `RDMSR IA32_FEATURE_CONTROL` | locked, VMX off | trapped (8.5) |
| `WRMSR IA32_FEATURE_CONTROL` | `#GP(0)` | trapped |
| `RDMSR`, `WRMSR` 0x480..0x49F | `#GP(0)` | trapped |
| `VMXON` and the VMX family, `INVEPT`, `INVVPID`, `VMFUNC`, `VMCALL` | `#UD` | exits (8.8) |

Consequences worth stating:

- Windows' own copy of `CR4` (saved for sleep, for processor restart, for a crash dump header) never contains `VMXE` while virtualized. After a sleep or resume that bypassed the power callback, Windows restores a `CR4` without `VMXE`, which is exactly what a CPU that is no longer in VMX operation needs (12).
- Before launch (5.3) the bit is visible. After launch it is hidden. The transition is one-way; STOP and abort-launch remove the real bit in the tail (11), after which the shadow no longer applies.
- `CR4` and `CR0` real values at launch must already satisfy the VMX fixed bits (4.2); nothing changes them.

---

## 11. Devirtualize

### 11.1 `vmx_devirt(v, rax_status)` and `vmx_devirt_prepare`

`vmx_devirt` is the `devirt` op: it calls `vmx_devirt_prepare(v, rax_status, mode)` and then jumps into the tail through the dispatcher's return value (the op itself is reached from `hv_core_exit`'s `HV_ACT_DEVIRT` and from `hv_root_fatal`, `03 §11.3`). Modes: `VX_DEVIRT_NORMAL` (UNLOAD, abort-launch) gathers from the VMCS; `VX_DEVIRT_FATAL` uses an image already filled by core (P5). `vmx_devirt_prepare` fills `v->devirt` (`03 §9.3`):

| Image field | Source in `NORMAL` mode |
|---|---|
| `r15`..`rax` | frame GPRs; `rax = rax_status` (UNLOAD: `EAX` of the signature; core has already placed the high half in the frame's `rdx`) |
| `rip` | `VXF_G_RIP + VXF_INS_LEN` (UNLOAD, the exiting instruction is CPUID); `lf->resume_rip` (abort-launch) |
| `cs`, `ss` | `VMCS_GUEST_CS_SELECTOR`, `VMCS_GUEST_SS_SELECTOR` |
| `rflags` | `(VXF_G_RFLAGS & ~RF) \| 2`; abort-launch: `lf->rflags \| 2` |
| `rsp` | `VXF_G_RSP`; abort-launch: `lf->resume_rsp` |
| `cr0`, `cr3` | `VXF_G_CR0`, `VXF_G_CR3` |
| `cr4` | `VXF_G_CR4 & ~CR4_VMXE`; `vmxe_clear = 1` |
| `cr2` | not restored (root never faults; `CR2` is not switched) |
| `dr6`, `dr7` | `__readdr(6)`, `VMCS_GUEST_DR7` |
| `efer`, `pat`, `debugctl` | `VMCS_GUEST_EFER`, `_PAT`, `_DEBUGCTL` (saved by the exit controls) |
| `sysenter_*` | `VMCS_GUEST_SYSENTER_CS/ESP/EIP` |
| `fs_base`, `gs_base` | `VMCS_GUEST_FS_BASE`, `VMCS_GUEST_GS_BASE` |
| `kernel_gs_base`, `star`, `lstar`, `cstar`, `sfmask` | live MSRs read with the safe wrapper (VMX does not switch them; the tail does not write them) |
| `ds`, `es`, `fs`, `gs`, `ldtr`, `tr` | the guest selector fields |
| `gdtr`, `idtr` | `VMCS_GUEST_GDTR_BASE/LIMIT`, `_IDTR_BASE/LIMIT` (restores the true limits after the exit set 0xFFFF, I-F7) |
| `temp_gdt`, `temp_gdtr` | copy of `min(gdtr.limit + 1, HV_TEMP_GDT_BYTES)` bytes from the guest GDT base (a kernel VA, readable under the private CR3); clear the busy bit of the TR descriptor (byte `(tr & ~7) + 5`, type 0xB to 0x9 `[U37]`); `temp_gdtr = {copied - 1, &temp_gdt}`; zero `tr` skips the trick |
| `be->flags` | `VXF_PGE` if `CR4.PGE`; `VXF_INVPCID_ALL` if `CR4.PCIDE` and INVPCID is advertised; then clear `VXF_VMXON_DONE` and `VXF_VMCS_LOADED` (the tail is committed to leaving VMX; a failure in the tail is fatal anyway) |

In `FATAL` mode core has filled everything from `v->launch_desc` and `g_hv.system_cr3` (`03 §11.3` step 3); the backend only performs the `temp_gdt` and flags rows from the image's own `gdtr` and `tr`. It does not read the VMCS, which may be the thing that is broken.

### 11.2 Launch-time check that devirt can work

`vmx_cpu_launch` refuses (6.1 step 1) when `tr_index * 8 + 16 > min(gdtr.limit + 1, HV_TEMP_GDT_BYTES)`, with `HV_TEMP_GDT_BYTES = 1024` (128 descriptors; Windows' kernel GDT is a small fraction of that), `HV_ERR_CAP_UNAVAILABLE(TR_RANGE)`. A CPU must never launch if it could not be returned to native.

### 11.3 The tail

`asm_vmx_devirt` (7.3). Result: the CPU is native, interrupts are enabled by the `iretq` (which also unblocks NMIs; if the guest was inside an NMI handler, a nested NMI is then possible, `[U18]`), the thread continues after the exiting instruction with `EAX` set. VMXON is off; `CR4.VMXE` is off; the VMCS is cleared.

### 11.4 Abort-launch

First exit with `!v->first_entry_done` and bit 31 of the reason word set (reasons 33, 34, 41): `vmx_devirt_prepare(NORMAL, rax = HV_ERR_VMLAUNCH)`, `be->fail_field = reason_word`, `be->fail_vminstr = VXF_QUAL` (entry-failure qualification), return 1. The tail resumes at `asm_hv_launch_resume`, whose epilogue returns the status to `hv_cpu_launch`. This is the only way a VM-entry failure (as opposed to a VMfail on the instruction, which returns inline) comes back to the launcher. The VMCS guest area on such a failure still holds exactly what `vmx_cpu_launch` wrote (the exit does not save guest state on an entry failure `[U30]`), which is the Windows state at launch, so the gather in 11.1 is right.

After either abort path `vmx_cpu_disable` finds the flags clear and does nothing (P8).

---

## 12. Power transitions and processor changes

Core owns the callback and the orchestration (`03 §9.5`). The Intel-specific parts:

- **Before sleep or hibernate**: STOP runs the normal UNLOAD on every CPU; `vmx_cpu_disable` is a no-op for each (the tails already left VMX); memory is freed or retained per session state.
- **After resume**: START re-runs `vmx_probe_cpu` on every CPU, re-reads the MTRRs (they are reprogrammed by firmware and by Windows at resume; the snapshot and `mtrr_hash` are recomputed, so the EPT memory types are rebuilt from the post-resume MTRRs), and rebuilds the tree. Nothing from the previous VMCS or tree is reused.
- **Callback missed**: after S3 or S4 the CPU is not in VMX operation. `be->flags` still says `VXF_VMXON_DONE`. Core's liveness probe (`03 §9.5`) detects this (CPUID returns ordinary data, not the signature), marks the CPU `DISABLED` ("already off"), and must not call `vmx_cpu_disable`, which would execute `VMXOFF` outside VMX operation (`#UD`). `vmx_cpu_destroy` therefore does not look at the flags and executes no VMX instruction: it only frees memory.
- Windows' saved `CR4` lacks `VMXE` (10), so its own resume path does not need it.
- **MTRR drift**: the sync agent re-reads the MTRR MSRs on CPU 0 once a second and compares the hash; a mismatch emits `EV_DIAG(MTRR_DRIFT)` and marks the session degraded (the identity map's memory types are stale until the next START). It is not corrected online.
- IA32_FEATURE_CONTROL is relocked by firmware at resume; the lock this driver may have written does not matter after a reset.
- Hot-added processors are vetoed by core; no Intel-specific code.

---

## 13. Running nested on Intel

The same code runs on bare metal and under a parent; only the probe contents differ (`03 §12`). What a parent changes, and what this backend does:

| Parent behaviour | Effect | Handling |
|---|---|---|
| `CPUID.1:ECX[5]` clear for the guest | no VMX | `HV_ERR_NO_VT` |
| Capability MSRs report a reduced control set | required controls may be missing | named refusal (4.2, 4.7) |
| No TRUE MSRs | forced-on bits include CR3-load and CR3-store exiting (and the default1 set) | forced rows handled (4.5) |
| No virtual NMIs | cannot deliver NMIs correctly | refuse (4.2) |
| No MTF | `HV_F_SINGLE_STEP` off | dependent capabilities return `HV_ERR_CAP_UNAVAILABLE` |
| No execute-only EPT | `HV_F_NP_EXEC_ONLY` off | hook tier 1 unavailable |
| No VPID or no `INVVPID` types | VPID off | every VM entry and exit flushes VPID-0 mappings `[U2]`; slower, correct |
| No 1 GiB EPT leaves | coverage limit of 512 GiB | START refuses larger RAM (`03 §5.5`) |
| No VMCS shadowing | every `VMREAD`/`VMWRITE` may be a parent exit | the field cache (8.2); counts are an acceptance item |
| Parent forces extra controls | extra exit reasons | 4.5 table; a forced control without a handler refuses START by name |
| `VMCALL` from L1 root | may be a hypercall to the parent, or a VMfail | policy `HV_FHC_FORWARD` with VMfail fallback (8.8) |
| Parent's VMX is "enlightened" (Hyper-V eVMCS) | whether an L1 hypervisor may use the architectural VMCS on a Hyper-V parent that offers both is not something I can state `[U19]` | observe on the first Intel nested run; the probe records the parent kind |
| Nested EPT cost | each EPT violation is two parent exits or more | not estimated here; measure at stage 1 |

The development host is AMD, so none of this can run before an Intel nested environment exists (`03 §12.6`). Until then the Intel backend is covered by the user-mode tests of section 15, which include a table of capability sets that stand in for the parents above.

---

## 14. Resolution of audit findings I-F1 to I-F26

"Core" means the C-owned part named in `03 §13.1`; the Intel part is what this document adds. Section numbers are this document's.

| Id | Finding | Resolution |
|---|---|---|
| I-F1 | Guest RIP and RSP never programmed | `asm_hv_launch` records `resume_rip`/`resume_rsp` (`03 §7.2`); `vmx_cpu_launch` writes them from `HV_LAUNCH_FRAME` (6.3) and refuses launch when either is 0 or non-canonical, in every build (6.1 step 1). The `vcpu->guest_rip/rsp` fields are gone |
| I-F2 | "Second return" never non-zero | No second return exists. The guest enters at `asm_hv_launch_resume` with RAX = 0 loaded explicitly by `asm_vmx_vmlaunch` (7.1); failure returns through the same epilogue (`03 §7.2`) |
| I-F3 | Host CR3 is the IOCTL caller's | `VMCS_HOST_CR3 = g_hv.host_as.cr3`, the private PML4 (6.2; `03 §6.1`) |
| I-F4 | STOP, unload and rollback hang in `hv_vmexit_finish_unload` | The halt loop is deleted. UNLOAD is a CPUID-channel service whose handler returns `DEVIRT`; `asm_vmx_devirt` is the continuation (7.3, 11). Rollback uses the same path |
| I-F5 | Global sticky unload latch | `g_vmexit_unload_requested` is deleted; state is `v->state` per CPU; UNLOAD is sequential under affinity (`03 §9.2`) |
| I-F6 | `VMCALL` has no CPL check | `VMCALL` is never our channel. It is a foreign hypercall (8.8): `#UD`, or forwarded when a parent exists. The channel is CPUID with CPL 0 and a token (`03 §10.1`); the CPL is read from the guest SS access rights (8.4) |
| I-F7 | Devirtualize stub restores too little | `asm_vmx_devirt` (7.3): `VMCLEAR`; checked `VMXOFF`; guest CR4 (VMXE cleared), CR0, CR3; PGE toggle and `INVPCID`; real GDT and IDT with their true limits; TR via a temporary GDT with the busy bit cleared; LDTR; DS, ES, FS, GS selectors then bases; EFER, PAT, SYSENTER, DEBUGCTL, DR6, DR7; GPRs then `iretq` so RFLAGS, RSP and RIP load atomically with IF restored last. No `popfq` on the host stack |
| I-F8 | MSR bitmap and host stack allocated twice | One owner each: MSR bitmap in `vmx_global_create`, VMXON and VMCS pages in `vmx_cpu_create`, host stack in core `host_cpu.c`. No Intel code allocates a host stack (5.1) |
| I-F9 | Dispatcher resumes on exits it cannot handle | Every exit reason is classified (8.3); `default` is fatal; entry failure is abort-launch or fatal; EPT misconfiguration is fatal with the walked entries (8.9); a VMREAD or VMWRITE failure in root is fatal (8.2); the VCPU comes from `[HOST_RSP]`, so there is no NULL (`03 §8.2`) |
| I-F10 | RDMSR/WRMSR pass-through faults the host | Allow-list in core policy; PASS executes through `hv_rdmsr_safe`/`hv_wrmsr_safe` with a fixup on the private IDT; faults and non-allow-listed indices inject `#GP(0)` (8.5) |
| I-F11 | XSETBV unvalidated | CPL, OSXSAVE, ECX, bit 0, supported mask, AVX-needs-SSE, AVX-512 group, MPX group, AMX group; `#GP(0)` on failure; root sets `CR4.OSXSAVE` for itself before executing it (8.6) |
| I-F12 | Identity map stops at 512 GiB | Coverage from MAXPHYADDR, capped at 2^48, with 1 GiB leaves when available; START refuses a 2 MiB-only map when RAM exceeds 512 GiB; an access above coverage is fatal (9.2, 4.8) |
| I-F13 | Write-then-execute logic missing | Intel provides the qualification decode (8.9), the legal permission set (R+X, R+W, none, and X-only when supported; never W-without-R) and `INVEPT` (9.6). The state machine is `analysis/watch_sm.c` (`03 §13.1`); the initial permission is not forever R+X because the first write flips to R+W |
| I-F14 | EPT and watches per VCPU | One shared tree and watch table (`03 §5.5`); one EPTP on every CPU (6.4); cross-CPU visibility by epoch and `INVEPT` on each CPU (9.6) |
| I-F15 | TLB invalidation gaps | After `VMXON` (5.2 step 7), before `VMLAUNCH` (6.1 step 4), at START commit and on every permission change (9.6); emulated CR3 loads use `INVVPID` (8.7); devirt flushes VPID-0 entries (7.3); `INVEPT` results are checked (9.6) |
| I-F16 | XMM0-5 and MXCSR not preserved | `HV_EXIT_FRAME` saves and restores XMM0 to XMM5 and MXCSR; MXCSR is set to 0x1F80 for root (7.2) |
| I-F17 | Event-delivery state ignored | Vectoring information re-injected with error code and instruction length (8.10.3); NMI unblocking by IRET sets blocking by NMI (8.10.4); NMI re-injection with blocking cleared |
| I-F18 | `vmexit_advance_rip` ignores TF | 8.12 step 3: pending-debug `BS` when `RFLAGS.TF` |
| I-F19 | Control composition | Table-driven composition with required, optional, dynamic and never classes; post-adjustment verification of every group (4.4, 4.6); `USER_WAIT` required when advertised (4.7); XSS exiting bitmap written only when XSAVES survived (6.4); `VMXE` masked and shadowed (6.4, 10) |
| I-F20 | VMX still advertised | CPUID rule clears `CPUID.1:ECX[5]`; `IA32_FEATURE_CONTROL` reports locked and off; VMX capability MSRs `#GP`; `CR4.VMXE` shadowed; VMX instructions `#UD` (8.4, 8.5, 8.8, 10) |
| I-F21 | No power-transition handling | Core callback and liveness probe (`03 §9.5`); Intel details in 12 (re-probe and MTRR re-read at resume, `vmx_cpu_destroy` without VMX instructions, `CR4` shadow makes Windows' saved `CR4` safe) |
| I-F22 | START/STOP orchestration | Core (`03 §7.1`, `§7.5`). Intel parts: `cpu_enable` fails without leaving VMXE set (5.2); `cpu_disable` is idempotent (5.4); abort-launch leaves nothing virtualized (11.4) |
| I-F23 | `vmx.c` hardening | Per-CPU capability read with SEH (4.1); merge across CPUs with mismatch refusal (4.3); VMXE already set refuses and VMXE is cleared on failure only because it was verified clear (5.2); `vmx_disable_on_cpu` is replaced by `vmx_cpu_disable` and the tail (5.4, 7.3) |
| I-F24 | Latent exception, NMI and CR handling | `CR2` through `__writecr2`, `DR6` through `__writedr` before re-injection (8.10.1); NMIs are queued and injected, never dropped (8.10.4); CR0, CR3, CR4 emulation checks fixed bits and reserved bits and flushes (8.7); CR8 implemented (8.7) |
| I-F25 | EPT hardening | `entry_with_perm` rejects W-without-R and X-only without the capability (9.1); `IA32_MTRRCAP.FIX` check and `VCNT` check (9.3, 4.2); capacity checked before a split is consumed (core, `03 §13.1`); interval map replaces the 512-step scan (9.3); hypervisor pages in the tree stay guest-visible in v1 with the hole list (core, stage 7) |
| I-F26 | Miscellaneous | Own bugcheck code and parameters with VM-instruction error recorded (`vmx_resume_failed`, `vmx_devirt_failed`, `vmx_crash_capture`); unwind data on every owned routine (7); VMXON, VMCS and bitmap pages are RW and non-executable (5.1); no `DbgPrintEx` in root; `READ_GPA` validation is core's (`03 §10.4`); `IA32_RTIT_CTL` and VMXON: refusal when `TraceEn` is set and the platform may clear it (4.1 step 8) |

---

## 15. Tests

### 15.1 User-mode (no driver, no WDK; owner T runs, owner I writes the Intel cases)

All Intel PURE files compile in `tests/` against the fake platform. `vmx_fields.c` is linked against a test double that provides `asm_vmread` and `asm_vmwrite` over an in-memory array (a fake VMCS), which lets the exit handlers run unmodified.

| Area | Cases |
|---|---|
| Layouts | `sizeof` and `FIELD_OFFSET` of every `EPT_*` union, `EPTP`, `INVEPT_DESCRIPTOR`, `INVVPID_DESCRIPTOR`, `HV_VMX_CAPS`, `HV_EXIT_FRAME` (0xF0), `HV_DEVIRT_IMAGE` offsets used by `asm_vmx_devirt`; generated `asm_offsets.inc` matches |
| Probe decode | Constructed MSR sets: a typical bare-metal Skylake-class set; a set without TRUE MSRs; a set without virtual NMIs; without MTF; without VPID; without 1 GiB leaves; without exec-only; with extra forced controls; with `VMXE` already set; `FEATURE_CONTROL` locked off and unlocked; each required row of 4.2 absent in turn. Expected: refusal reason, first offender, `HV_F_*` mask |
| Merge | Equal sets; one CPU with a smaller allowed-1; MTRR hash mismatch; revision mismatch |
| Control composition | Every group, every class: SET missing, REQ-IF missing, OPT dropped, forced rows (each of 4.5), CONCEAL all-or-none, post-adjust verification, `forced_rows` equals the expected mask |
| `vmx_cr_check` | Live values at, above and below fixed0/fixed1 |
| MSR bitmap | Every static trap bit and no others; boundary indices 0, 0x1FFF, 0xC0000000, 0xC0001FFF; out-of-range; dynamic bit set and clear with the atomic byte operations |
| MTRR | Constructed snapshots: typical (default UC, WB ranges for RAM); fixed ranges with `FIX` absent; overlapping WT and WB; UC overlap; WC range; non-contiguous mask within and over the piece limit; MTRRs disabled; a range ending at the top of the map. Map lookups against `mtrr_type_for_gpa` for every 4 KiB page of a sampled space; `mtrr_map_uniform` against brute force |
| EPT format | Every `entry_with_perm` combination with and without exec-only; EPTP bits with WB and UC; `leaf_entry` field placement per level; memory type values |
| Exit decode | EPT qualification: every bit combination for access precedence, `paging_struct`, `nmi_unblocked`, `perm_present`; exception-info and vectoring-info pack and unpack; interruption-type tables |
| Injection | Error-code legality per vector, instruction-length rules per type, `HV_ERR_BUSY` on a second event, `#PF` CR2 handoff |
| Vectoring rules | A table over (exit class, vectoring type, handler injected or not) with the expected outcome: re-inject, fatal `EVENT_STATE`, fatal `EVENT_COLLISION`, NMI blocking cleared |
| NMI engine | Sequences: NMI while unblocked; NMI during guest NMI blocking (window requested, then delivered); two NMIs merged; root NMI plus exit NMI; NMI with a queued injection; NMI window with STI shadow |
| `advance_rip` | With and without TF; with and without interrupt shadow; instruction length bounds assertion |
| CR emulation | CR3 reserved bits, PCID no-flush, `INVVPID` type choice by capability; CR4 `VMXE` write `#GP`; CR0 rules; CR8 range |
| XSETBV | Valid and invalid vectors per I-F11 plus CPL and OSXSAVE |
| Devirt prepare | From a fake VMCS: every image field; temp GDT with the busy bit cleared; TR range refusal; abort-launch variant; `FATAL` mode leaves VMCS untouched |
| Field cache | Dirty-only writes; one read per field per exit; read failure is fatal |
| Forced-control handlers | A synthetic exit for each HANDLED row of 4.5 |
| Orchestration | Backend contract suite shared with AMD (`03 §14.2`) |

### 15.2 On hardware (needs an Intel machine or an Intel nested environment; none exists yet)

Bring-up order, each step a gate. The first Intel run should use a 1-vCPU VM to remove cross-CPU variables.

| Phase | What runs | Pass condition |
|---|---|---|
| I-0 | `QUERY` and the probe only | Reported capability words equal `rdmsr` output by hand; refusals are as expected |
| I-1 | `cpu_enable` and `cpu_disable` on all CPUs, 1000 times, no launch (`HVS_NO_NESTED_PAGING` and an internal "stop after enable") | No leak, no `#GP`, `CR4.VMXE` clear afterwards |
| I-2 | Launch and UNLOAD with nested paging off (`03 M1a`), CPUID exits only | `START`/`STOP` 1000 times; Driver Verifier clean; guest runs a CPU and disk workload |
| I-3 | Hidden VMX: `CPUID`, `CR4`, `FEATURE_CONTROL`, VMX MSRs, `VMXON` from a test driver, `VMCALL` from ring 3 | All behave as a CPU without VMX |
| I-4 | EPT on with the identity tree (`03 M1b`) | Boot-time workloads, large memory above 4 GiB, a GPU or other MMIO device, a WC mapping test; no EPT violation unaccounted |
| I-5 | NMI storm, `IRET` storm, CPUID storm, invalid MSR reads from a test driver, bad `XSETBV`, `INVLPG`/`MOV CR3` heavy workloads | No lost or duplicated NMI; no host `#GP`; every unexpected exit is a diagnosed bugcheck |
| I-6 | Sleep and resume; processor-count change refusal; analyzer exit after START | Clean |
| I-7 | Stage 2 write-then-execute (`02 §13`) | Per stage-2 acceptance |

Each gate also records the number of `VMREAD`/`VMWRITE` per exit type under the parent (8.2) and the foreign `VMCALL` counts (8.8).

---

## 16. Unverified: everything taken from memory of the SDM

I read none of the SDM for this document. The audit verified the encodings and bit positions listed as "audit-verified" in the "checked and found correct" part of `intel-vtx-ept-audit.md`; everything else below is from memory and has to be checked against the current SDM before the first hardware run. Items are tagged `[Un]` in the text.

| Tag | Statement relied on | Where |
|---|---|---|
| U1 | Exit-reason word flags: bit 26 enclave, 27 pending MTF, 28 exit from VMX root, 31 entry failure; reserved bits are not guaranteed zero | 1.3, 8.1, 8.11 |
| U2 | With VPID off, VM entry and exit invalidate VPID-0 (and all PCID) linear and combined mappings; with VPID on they do not | 13 |
| U3 | Single-context `INVEPT` removes guest-physical and combined mappings for the EPTP regardless of VPID, so no `INVVPID` is needed after an EPT change | 9.6 |
| U4 | `INVEPT`/`INVVPID`/`INVPCID` memory descriptors have no alignment requirement (16-byte alignment is used anyway) | 3.2, 9.6 |
| U5 | NMI handling with NMI exiting and virtual NMIs: real NMI blocking after an NMI exit; that VM entry with virtual NMIs unblocks real NMI blocking; blocking-by-NMI must be 0 when an NMI is injected; NMI injection is blocked by STI, MOV-SS or NMI blocking; NMI-window exiting fires when none of them holds | 8.10 |
| U6 | MTF exit position relative to an injected event; pending-MTF reporting on other exits | 8.11 |
| U7 | The pending-debug `BS` consistency check applies only when blocking by STI or MOV-SS or the HLT state is in effect | 8.12 |
| U8 | Default1 ("reserved, must be 1") control bits per group: pin `0x16`, primary `0x0401E172`, exit `0x00036DFF`, entry `0x000011FF` | 4.5 |
| U9 | `IA32_VMX_BASIC` fields: size 44:32, bit 48 (32-bit physical-address limit), memory type 53:50, bit 55 (TRUE MSRs) | 4.2, 5.1 |
| U10 | `IA32_VMX_MISC[14]` (PT in VMX operation) and that `VMXON` can clear `IA32_RTIT_CTL.TraceEn` when it is 0; `MISC[6]` HLT activity state; CR3-target count field | 4.1, 4.5 |
| U11 | CPUID bit positions: RDTSCP `80000001h:EDX[27]`, INVPCID `(7,0):EBX[10]`, XSAVES `(0Dh,1):EAX[3]`, WAITPKG `(7,0):ECX[5]`, PT `(7,0):EBX[25]`, XSAVE `1:ECX[26]`; `CR4.PKS` is bit 24 | 4.1, 4.7 |
| U12 | In VMX operation CR0 and CR4 must satisfy the fixed-bit MSRs; guest CR4 must have `VMXE` set at entry; in non-root a `MOV to CR0/CR4` violating the fixed bits raises `#GP`; INIT and SIPI are ignored in VMX root operation without a guest | 5.3, 8.7, 10 |
| U13 | VM-exit host-state loading: GDTR/IDTR limits become 0xFFFF; TR loaded busy (type 11) from the selector and base without writing the descriptor; DR7 = 0x400; RFLAGS = 2; SS may be null in a 64-bit host; host selectors must have RPL = TI = 0 | 6.2, 7.2 |
| U14 | The guest-state checks of 6.5 (list and exact conditions, including the TR limit and granularity rule) | 6.5 |
| U15 | CPL-based `#GP` for `RDMSR`, `WRMSR`, `MOV CR`, `XSETBV` is delivered without a VM exit (the exit does not take priority); the handler's CPL check is defensive | 8.5 |
| U16 | EPT violation qualification: bit meanings 0 to 7 (audit-verified for 0 to 7 in `ept_defs.h`), bit 8 only defined with bit 7, bit 12 NMI unblocking, bits 9 to 11 need the advanced-information capability; bit 12 of the exception info not defined for `#DF`; GPA field low bits; RMW instructions may report both read and write | 8.9, 8.10 |
| U17 | VM-exit instruction length is valid for exits during delivery of software events (types 4 to 6) and for software exceptions; not for hardware exceptions | 8.1, 8.10.3 |
| U18 | `IRETQ` re-enables NMIs; a nested NMI window exists at devirt if the guest was inside an NMI handler | 7.3 |
| U19 | `VMCALL` in VMX root operation (VMfail on bare metal; behaviour when the root is an L1 guest of Hyper-V); whether a Hyper-V parent requires or offers enlightened VMCS to an L1 hypervisor | 7.4, 8.8, 13 |
| U20 | Section numbering of the SDM (not cited) | 0 |
| U22 | When `#DB` is intercepted, `DR6` is not updated and the exit qualification carries the pending-debug bits; `#PF` exit qualification is the faulting address | 8.10.1 |
| U23 | A `CR4.PGE` change invalidates all TLB entries including globals for all PCIDs; `INVPCID` type 2 is all contexts including globals | 7.3, 9.6 |
| U24 | `CR8` is not switched by VM entry or exit and equals the guest's value in root when `use TPR shadow` is 0 | 8.7 |
| U25 | With `IPAT = 0`, the combination of EPT memory type and guest PAT type equals the native MTRR-plus-PAT combination | 9.1 |
| U26 | EPT entry rules: memory types 2, 3, 7 are misconfigurations; W without R is a misconfiguration; X without R needs the capability; R=W=X=0 is "not present"; reserved bits | 9.1 |
| U27 | VM entry requires a non-zero VPID when VPID is on; EPTP reserved bits and memory-type rules | 6.4, 9.1 |
| U29 | With EPT A/D disabled, guest page-table accesses by the walker to a write-protected EPT page are reported as write violations with qualification bit 8 clear | 8.9 |
| U30 | After a VM-entry failure exit, guest-state fields are unchanged and host state is loaded as on an exit; the qualification identifies the failed check | 11.4 |
| U32 | `VMLAUNCH`/`VMRESUME` fail (error 26) when executed with blocking by MOV SS in effect | 7.1 |
| U33 | `XSETBV` legality rules for MPX and AMX bit groups and for AVX-512 | 8.6 |
| U34 | MSR bitmap layout and the always-exit rule for out-of-range indices | 8.5 |
| U35 | `INVVPID` types: 0 individual address (canonical address, VPID non-zero), 1 single context (VPID non-zero), 2 all contexts, 3 single context retaining globals | 8.7, 9.6 |
| U36 | `CPUID` executes natively in VMX root operation | 8.4 |
| U37 | A busy TSS descriptor has type 0xB and `LTR` faults on it; clearing bit 1 of the type makes it available (0x9) | 11.1 |
| U38 | Loading FS or GS with a selector in 64-bit mode overwrites the hidden base with the descriptor's base, so the base MSR writes follow the selector loads | 7.3 |
| U39 | `IA32_FEATURE_CONTROL` bit layout (lock bit 0, enable inside SMX bit 1, outside SMX bit 2; audit-verified in `arch.h`) and that writing it while unlocked is allowed | 5.2 |
| U40 | `NMI-window exiting` requires `virtual NMIs` to be 1; `virtual NMIs` requires `NMI exiting` | 4.2, 8.10.4 |

The numbers U21, U28 and U31 are unused.

---

## 17. Open questions and problems with 03

Follow-03 problems first (P1 to P8 of section 0.1), then questions.

| Id | Item | Proposal |
|---|---|---|
| Q1 (P1) | `hv_np_build` has no way to learn memory types. `HV_NP_FORMAT.leaf_entry` takes a `memtype` but core cannot compute it | Add `const HV_MEMTYPE_MAP *(*memtype_map)(void *be_global)` to `HV_BACKEND_OPS` (NULL on AMD, which ignores types). Core passes the map to `hv_np_build`; the type of `HV_MEMTYPE_MAP` is in `include/hv/np.h` (C), the builder in `intel/mtrr.c` (I) |
| Q2 (P2) | `entry_with_perm` needs to know whether exec-only is allowed | Change the signature to `entry_with_perm(e, perm, enabled_features)`. Until then the file-static in 3.4 |
| Q3 (P3) | `plan` cannot hand controls to `global_create`; `probe_cpu` cannot be merged by core | Add `const void *vendor_plan` and `u32 vendor_plan_size` to `HV_BACKEND_PLAN`, and `ops->probe_merge(HV_CPU_PROBE *acc, const HV_CPU_PROBE *cpu)`. Until then 3.4 |
| Q4 (P5) | `ops->devirt` both gathers and runs; the fatal path needs only the second part | Either a `fatal` flag in `HV_VCPU` that `vmx_devirt` reads (this document's choice, 11.1) or a separate `ops->devirt_with_image`. The flag is simpler and costs nothing |
| Q5 (P4) | `HV_HOST_CPU` is "one page" | The IDT is 4096 bytes on its own. GDT (at most 128 descriptors for the temp copy, but the private GDT needs only CS, SS, TR) and TSS (0x68 bytes) need a second page. Both pages kernel VA, same lifetime |
| Q6 (P6) | Phase 1 leaves CPUs in VMX root with `CR4.VMXE` visible to Windows until phase 2 | Accepted (5.3). If it bites, enable and launch per CPU in one DISPATCH window and give up early detection of VMX-busy CPUs |
| Q7 (P7) | `forced_on` is a `u64` | Redefined as table-row indices (4.5). Core only logs it |
| Q8 | Misconfiguration diagnosis needs a root-safe read-only walk of the shared tree returning the four entries | `hv_np_walk_entries(gpa, u64 e[4])` in `core/np.c`, ROOT |
| Q9 (P8) | `cpu_disable` after a launch failure | Contract: `cpu_disable` and `cpu_destroy` are no-ops or free-only when the backend has already left VMX operation; core never calls `cpu_disable` on a CPU it knows is already off (power-missed case) |
| Q10 | A write by Windows to CR0 or CR4 that violates the VMX fixed bits would now `#GP` in non-root `[U12]`. Windows is not known to do this on a running system | Gate I-5 includes a `CR4` write storm; if it fires, add the offending bit to the CR4 mask and emulate |
| Q11 | Virtual NMIs are required (`03 §6.3`). A parent that lacks them blocks the Intel backend entirely | Observe at I-0. If a target parent lacks them, the alternative is NMI exiting off and tolerating NMI arrival in root through the private stub, which `03` rejects |
| Q12 | Foreign `VMCALL` forward is unverified (`03 §12.3`, U19) | First nested Intel run records them; the VMfail fallback is `#UD` |
| Q13 | An intercepted exception that occurs while another event is being delivered should follow the double-fault rules; the design makes it fatal (`EVENT_COLLISION`) | Only `#UD`, `#BP`, `#DB` are intercepted in v1 and none occurs during delivery in practice; revisit if `#PF` is intercepted |
| Q14 | `HVX_CR3_LOAD` can arrive when no analysis wants it (forced CR3-load exiting on a parent without TRUE MSRs) | Core must accept `HVX_CR3_LOAD` at any time and return `ADVANCE` |
| Q15 | `HV_EXIT.cr3` and `cpl` are filled lazily (8.2) | Document in `hv/backend.h`: `cr3` valid for NP fault, exception, CR3 load, step done; `cpl` valid for classes that need it |
| Q16 | `HV_REG` `HVR_CR4` returns the guest-visible value (8.16) | Add this to `backend.h` |
| Q17 | MSR policy needs the real `IA32_FEATURE_CONTROL` value to build the shadow | Core calls `hv_rdmsr_safe(0x3A)` inside the policy, not the backend |
| Q18 | `HVS_NO_NESTED_PAGING` and the test flags of 4.8 | C defines them in `HV_START_CONFIG`; Intel honours them |
| Q19 | The 02 requirement "first run with nested paging disabled" is a plan that drops `PROC2_CTL_ENABLE_EPT`; the EPTP, INVEPT and the NP tree are then unused, and every EPT-related path is dead | Specified in 4.8; nothing else changes |
| Q20 | Intel hardware | None is available; every statement in this document about silicon is untested. A cloud VM with nested virtualization on Intel is the first acceptable target (1 vCPU) |

Things deliberately not decided here: the sizes and periods of 03 (ring size, sync period, split pool, flight recorder), the names visible to a sample, the exact set of intercepts the analysis stages will request (the dynamic bits of 4.4 and 8.14 are the only interface), and the hook tier policy for kernel pages.
