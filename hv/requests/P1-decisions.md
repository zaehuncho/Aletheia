# HV-P1b decisions

Written by the HV-P1b agent, 2026-11-26. This file is the index a reviewer needs to compare the headers with `design/03-architecture.md` section 4 and with `design/08-build-plan.md` section 2 (condition C2 of `design/00-README.md`).

Nothing described here has run on a processor. The headers compile, the layouts are asserted, and the skeletons link; that is all.

Part 1 has one entry for each decision M0-1 to M0-25. Part 2 lists every further decision this package had to take because the design left the point open or contradicted itself. Those are also filed as `R001-C-to-owner.md`. Part 3 says what works and what does not.

## 1. The M0 decisions

| Id | Where it landed | Notes |
|---|---|---|
| M0-1 | `hv/backend.h`: op `memtype_map(be_global)`. `hv/np.h`: `HV_MEMTYPE_MAP`, and `hv_np_build` takes the map. | The map has a fixed capacity of 1024 intervals (04 9.3), not a flexible array, so it can be a member of a backend structure. AMD returns NULL. |
| M0-2 | `hv/backend.h`: `HV_NP_FORMAT.entry_with_perm(e, perm, enabled_features)`. | Permission 0 is legal everywhere. X without R is legal only in `entry_with_perm`, only when the format has `HV_NPF_EXEC_ONLY` and the caller passes `HV_F_NP_EXEC_ONLY`. See 2.14 for why two names are involved. |
| M0-3 | `hv/backend.h`: `HV_BACKEND_PLAN.vendor_plan`, `vendor_plan_size`; op `probe_merge(acc, cpu)`. | Storage and the split of work between core and backend are in 2.5 and 2.6. |
| M0-4 | `hv/core.h`: `HV_VCPU.fatal`. `hv/backend.h`: the two forms of `devirt`. | Core sets the flag in `hv_root_fatal`; no second op. |
| M0-5 | `hv/host.h`: `HV_HOST_IMAGE`, two pages: IDT on page 0; GDT and TSS on page 1. | Named `HV_HOST_IMAGE`, not `HV_HOST_CPU`: see 2.9. |
| M0-6 | `hv/fatal.h`: `HV_CRASH_RECORD.vendor[120]`. | The count is `HV_CRASH_VENDOR_QWORDS` in the ABI header, because the test IOCTL `DUMP_CPU` returns the same block. |
| M0-7 | `hv/core.h`: `HV_CFG_EPOCH` (exception mask, CR3-load flag, `sce_forced_off`, up to 32 MSR entries). `hv/backend.h`: op `set_syscall_segments`. | The op has three more parameters than the decision wrote: see 2.8. |
| M0-8 | ABI header: `HV_ERR_SME_ACTIVE`, `HV_ERR_NXE_OFF`; flags `HVS_NP_OFF`, `HVS_BRINGUP_MIN`, `HVS_DIAG_UD`, `HVS_FHC_FORWARD`, `HVS_STOP_AFTER_ENABLE`; `HV_START_TEST`; the `IOCTL_HV_T_*` codes. `hv/backend.h`: `HV_REFUSE_SME_ACTIVE`, `HV_REFUSE_NXE_OFF`. `src/ioctl.c`: a build without `HV_TEST_HOOKS` answers `STATUS_NOT_SUPPORTED`. | How the test fields travel is in 2.10. |
| M0-9 | `hv/backend.h`, comment of `cpu_create`: four pages on AMD. | The allocation table is in `design/03` 5.3, which this package may not edit. |
| M0-10 | `hv/backend.h`: `HVX_FOREIGN_HYPERCALL` from both vendors; `HV_PERM_UNKNOWN = 0x80`. | |
| M0-11 | `hv/backend.h` section 5 (what `HV_ACT_DEVIRT` obliges). `hv/core.h`: `HV_DEVIRT_IMAGE` has 0x100 bytes of slack below the pop area, `pat` and `debugctl`. | Core stores the whole result of UNLOAD in the frame (rax, rbx, rdx, rcx), not only rdx: the result registers are those of M0-14. |
| M0-12 | `hv/np.h`: `hv_np_walk_entries(gpa, e[4])`, and the pure `hv_np_walk(np, gpa, e)` it wraps. | Stub in `src/core/np.c`. |
| M0-13 | `hv/backend.h`: contracts of `cpu_disable` and `cpu_destroy`; `HVX_CR3_LOAD` at any time; the table of what is valid per exit class; `HVR_CR4` is guest-visible. | The validity table is also carried in the exit itself: `HVXF_CR3_VALID`, `HVXF_CPL_VALID`. |
| M0-14 | ABI header, section "The driver-to-root channel". `hv/core.h`: `HV_CALL_ARGS`, `HV_CALL_RESULT`. | EAX status, EBX:EDX signature, ECX auxiliary. Bad service after a matching token: `HV_ERR_INVALID_ARG`. R8 not the executing CPU: `HV_ERR_WRONG_CPU`. |
| M0-15 | `hv/backend.h`: `HV_FHC_UD`, `HV_FHC_FORWARD`, `HV_FHC_PASS`. ABI header: `HVS_FHC_PASS`. | Forward only at CPL 0 on both vendors; the decision is core's (section 5 of `backend.h`). |
| M0-16 | `hv/fatal.h`: the degrade table, `HV_DEGRADE_*`. ABI header: `HV_REL_PINGPONG`, `HV_REL_STEP_OVERFLOW`, `HV_REL_BUSY`. `hv/core.h`: `HV_CPU_STATS.degrade[]`. | `HV_FATAL_LIVELOCK` remains for the internal-bug form only. `HV_FATAL_STEP_OVERFLOW` keeps its number and is never raised. |
| M0-17 | `hv/core.h`: `HV_VCPU` in three page-granular sections, RCB, ROOT, CTL. | Detail in 2.3. |
| M0-18 | Manifest class HOSTABLE (`src/core/exit_core.c`). `hv/assert.h`: `HV_ASSERT` and `HV_PASSERT` carry a file id; `id=` in the manifest. | The PURE splits of 08 1.4 exist as declarations (`hv_pt_build`, `hv_signature`, `hv_fatal_build_image`, the `hv_pa_set_*` family); their files arrive with HV-P4. |
| M0-19 | `hv/fatal.h`: `HV_BUGCHECK_CODE = 0xA1E7A000`. | Not verified to be unused. Owner decision 4 speaks of "the range reserved for third-party drivers"; no such range could be confirmed from memory, so the placeholder of M0-19 stands. |
| M0-20 | ABI header: 32-byte request header, no pointers, append-only, zero tail; session states 0 to 6; function numbers 0x800 to 0x804 unchanged. | State 7, `HV_SESSION_TEST_HELD`, is added for test-hook builds (07 4.4). |
| M0-21 | `hv/host.h`: `HV_IST_SIZE`, `HV_IST_COUNT`, `HV_IST_TOP {v, magic}`, `HV_IST_MAGIC`, `HV_IST_RSP`. | The stubs are HV-P11. |
| M0-22 | `hv/host.h`: `HV_K_BASE`, `HV_L_BASE`, the slot numbers, `HV_HOST_PA_LIMIT`; `hv_pt_build`. | |
| M0-23 | `hv/host.h`: `HV_FATAL_STACK_PAGES = 8`. `hv/fatal.h`: `launch_phase`, `ist_magic`. ABI header: `HVDIAG_KIND_FHC`, `HVDIAG_KIND_SYNTH_MSR`, `HV_DIAG_KEYED`. `hv/core.h`: `guest_tlb_epoch`, `seen_guest_tlb_epoch`; `hv/backend.h`: `hv_guest_tlb_epoch_read`. | Record layout in 2.11. |
| M0-24 | Comments on `HV_DEVIRT_IMAGE.pat` and `.debugctl`. | The rest of M0-24 is inside each backend and has no interface element. |
| M0-25 | `hv/backend.h`: the tail contract in the comment of `devirt`; `HV_MSR_RULE` and `HV_BACKEND_PLAN.msr_rules`. | Core has no vendor MSR number. |

## 2. Decisions beyond the M0 table

### 2.1 Include convention

The include root is `hv/include`. Every `#include` names its directory: `"hv/core.h"`, `"x86/arch.h"`, `"abi/aletheia_hv_abi.h"`, `"intel/vmx_defs.h"`. 07 2.2 item 2 describes a path with `include/hv`, `include/x86`, `include/abi` and one backend directory on it; 03 spells the names with their directory everywhere. The 03 form was taken. That a backend does not include the other backend is then a check of the include lines, not of the path.

### 2.2 No WDK type in a shared header

08 1.4 classes `hv/core.h` PURE and 07 2.3 runs `session.c`, `vcpu.c`, `launch.c` and `unload.c` in user mode. 03 5.2 puts `KMUTEX`, `FAST_MUTEX` and `PROCESSOR_NUMBER` in `HV_GLOBAL` and `HV_VCPU`. Resolution: the locks are opaque handles from `HV_PLAT`; `HV_PROC_NUMBER` has the layout of `PROCESSOR_NUMBER`, asserted in `src/core/plat_km.c`.

`HV_PLAT` (`hv/plat.h`) therefore carries everything the control plane needs from the system: page allocation, processor count and pinned execution, IPI broadcast, CPUID, locks, random bytes, RAM ranges, physical read, the unload gate, sleep and logging. Backends allocate through `hv_plat()` only, so the tests and the `fail_alloc_n` hook can count and fail allocations.

### 2.3 Shape of `HV_VCPU` (M0-17)

One allocation of four pages. Field names are those of 03, 04 and 05.

| Section | Offset | Written by | Holds |
|---|---|---|---|
| RCB | 0x0000 | core and the backend at create, never after | `magic`, `index`, `g`, `ops`, `be`, `np_fmt`, `an`, `flight`, `ring`, token and leaf copy, `host` |
| ROOT | 0x1000 | the owning processor: in the launch context before its first entry, then only in root | `frame`, epochs seen, `pending_root_nmi`, `first_entry_done`, `fatal`, `launch_phase`, `exit`, `step`, `launch`, `launch_desc`, `kpcr_base`, `stats`, `devirt`, `crash` |
| CTL | 0x3000 | the control plane | `state`, `launch_status`, launch detail codes, `vmxe_was_set_by_us` |

`HV_HOST_TOP.v` and `HV_IST_TOP.v` point at offset 0. No `__declspec(align)` is used; the sections are made with explicit padding arrays and asserted.

### 2.4 Who decides, and what an action obliges

`hv/backend.h` section 5 is new text. The design gives the list of actions and a table of classes, and leaves open who checks privilege and who performs the access. Decided:

- A backend reports the exit and does not pre-filter by privilege. Core decides.
- For `HVX_MSR` core performs the access itself (`hv_rdmsr_safe`, `hv_wrmsr_safe`, or `reg_set` for an MSR the hardware switches). 04 8.5 and 05 8.2 say this; 03 12.3 says the backend executes it. Two documents against one.
- For `HVX_XSETBV` core validates and the backend executes the instruction.
- For `HVX_FOREIGN_HYPERCALL` core applies the policy and the CPL rule; `HV_ACT_ADVANCE` means "forward, then advance".
- `HV_ACT_ADVANCE` for `HVX_EXCEPTION` is legal only when `ins_len_valid`. An emulated SYSCALL returns `HV_ACT_RETRY` after `reg_set(HVR_RIP)`. 03 4.5 lists ADVANCE for exceptions without this condition; a `#UD` exit has no instruction length to advance by.

### 2.5 `probe_merge`

Core copies processor 0's probe, then for each further processor merges the generic fields itself (AND, OR, min as listed in the header) and calls `probe_merge(acc, cpu)` for `vendor_caps[]` and for a compatibility verdict. M0-3 says only "core calls it per CPU".

### 2.6 Storage of `vendor_plan`

`plan` is pure and cannot allocate. The caller supplies the buffer: on entry `vendor_plan` points at a zeroed buffer of `vendor_plan_cap` bytes; the backend fills it and sets `vendor_plan_size`. Core keeps it in `HV_GLOBAL.vendor_plan_buf` (1024 bytes). `vendor_plan_cap` is a third field the decision did not name.

### 2.7 Additions to the types of 03 section 4

- `HV_REG`: `HVR_PAT`, `HVR_DEBUGCTL`, `HVR_SYSENTER_CS`, `HVR_SYSENTER_ESP`, `HVR_SYSENTER_EIP`. 04 8.5 forbids root to touch these real MSRs and says core uses `reg_get` and `reg_set` for them; 03 4.1 has no operand for them.
- `HV_CPU_PROBE.xcr0_supported`: core validates XSETBV and needs the mask.
- `HV_EVT_SOFT_EXCEPTION`: 03 4.1 names four event types and then mentions software exceptions in the comment of `ins_len`.
- `HVXF_CR3_VALID`, `HVXF_CPL_VALID`.
- `HV_FATAL_NOT_IMPLEMENTED`, `HV_ERR_NOT_IMPLEMENTED`: for the skeletons. No call site may remain at M1a.
- `hv_pa_register(pa, pages, cls, object)`: a backend registers its pages (VMCS, VMCB, bitmaps) in the set of 06 6.2. Without it the root reader and READ_GPA could not refuse them, which 06 3.6 requires from v1. No design file says how the backend pages get into the set.
- `hv_plat()`, `hv_cfg_epoch_read()`, `hv_cfg_current()`.
- `hv_host_read_phys` takes the VCPU as its first parameter. 03 4.5 gives it three parameters; the per-exit budget of 06 3.6 needs the VCPU.

### 2.8 `set_syscall_segments`

`set_syscall_segments(v, mode, cs_sel, ss_sel)` with `mode` one of `HV_SYSSEG_SYSCALL`, `HV_SYSSEG_SYSRET64`, `HV_SYSSEG_SYSRET32`. M0-7 writes `set_syscall_segments(v)`, which cannot say which descriptors to load.

### 2.9 `HV_HOST_CPU` is two things in the design

03 5.2 uses the name for the member `host` of `HV_VCPU`; M0-5 uses it for the two-page table image. Here `HV_HOST_CPU` is the member and `HV_HOST_IMAGE` the image.

The private GDT is 0xE00 bytes so that the private descriptors sit at the guest's selector values (03 6.3). START refuses a guest selector above `HV_HOST_SELECTOR_MAX`. The design gives no size.

Host stack aliases have a fixed stride in slot L (ten pages per processor), so a stack address identifies its processor. 03 6.1 step 6 gives the guard pages and no addresses.

### 2.10 How the test fields travel (M0-8)

- The bring-up switches are bits 8 to 13 of the START flags. A build without `HV_TEST_HOOKS` refuses a START that carries any of them.
- `HVS_TEST_BLOCK` says that a 64-byte `HV_START_TEST` follows `HV_START_IN`.
- "No nested paging" exists once: it is `HVS_NP_OFF`. The test block has no `no_np` field.
- `HVS_STOP_AFTER_ENABLE` is the same as `stop_after = HVT_STOP_ENABLE`.
- `features_off` (a mask of `HV_F_*`) replaces the five `HVS_NO_*` flags 04 4.8 asks for.
- `cpu_mask` is one 64-bit mask over dense processor indices; a non-zero mask is refused on a machine with more than 64 processors. 07 4.4 says "64 bits per group" and gives no layout.

### 2.11 DIAG (M0-23)

The request flags select the record kind. `HVDIAG_KIND_CPU` is the 128-byte record of 06 2.6. The two keyed kinds return a 256-byte `HV_DIAG_KEYED`: 28 slots of key and count, a total, and a count of occurrences that found no free slot. The reply states its stride.

### 2.12 Completion rule of START and STOP

06 2.5 wants the report "also on failure". 06 2.2 V11 wants `Information = 0` on failure. With buffered I/O the output buffer is copied back only when the IRP does not complete with an error status (from memory of the I/O manager's behaviour; unverified). Decided, and written at the top of `src/ioctl.c`:

- A request that fails a check in `ioctl.c` completes with that NTSTATUS and no output.
- A START or STOP that reached the session code completes with `STATUS_SUCCESS` and the full reply. The outcome is `HV_RSP_HDR.hv_status`; `HV_REPORT.nt_status` is the NTSTATUS it maps to.
- Every other IOCTL completes with the mapped NTSTATUS.

A client must therefore test `hv_status`, not only the Win32 result.

### 2.13 Later-stage IOCTL structures

All are defined now with size assertions. Two sizes in the table of 06 2.3 do not match the field lists of 06 2.6; the field lists were implemented.

| IOCTL | 06 2.3 says | Fields of 06 2.6 give |
|---|---|---|
| TARGET, output | 48 | 40 |
| SCAN_PROCESS, input | 56 | 48 |

### 2.14 Format capability and per-session permission

M0-2 says X-only is legal "only when `HV_NPF_EXEC_ONLY`" and gives the function a parameter called `enabled_features`. `HV_NPF_*` are bits of the static format table; `enabled_features` holds `HV_F_*` bits. Both are used: `HV_NPF_EXEC_ONLY` says the format can express it (EPT yes, NPT no), `HV_F_NP_EXEC_ONLY` in the argument says this session may use it. `leaf_entry` never produces X without R.

03 4.1 mentions `HV_PERM_BAD`; 03 4.4 returns `HV_NP_BADENTRY`. Only `HV_NP_BADENTRY` exists.

### 2.15 The channel routine

`asm_hv_call(const HV_CALL_ARGS *in, HV_CALL_RESULT *out)`. The design gives three different argument lists (03 5.6, 03 10.1, 06 3.2), none of which can return four registers. The routine touches no global. `hv_call` in `src/core/unload.c` builds the arguments and checks the signature.

### 2.16 Names of assembly symbols

One name per offset. 04 writes the image offsets as `IMG_*`, 05 as `DV_*`: `IMG_*` is used. The image field is `debugctl` (03 9.3), which 05 writes as `dbgctl`. The list is `src/core/offsets_core.c`. `hv/offsets.h` is a header 08 1.4 does not list. The offset tables are compiled only with `HV_OFFSETS_BUILD` (the generator and the tests), so their strings are not in the driver image.

### 2.17 Where types live

`GUEST_REGISTERS` and `HV_EXIT_FRAME` are in `hv/backend.h` (03 section 4 says "all types live in backend.h"; the tree in 03 3.2 lists `HV_EXIT_FRAME` under `core.h`). `HV_STATUS`, the feature bits, the states and `HV_VENDOR` are in the ABI header because their numbers cross the user boundary. The flight recorder allocation holds only records; its write index is `HV_VCPU.flight_head`.

### 2.18 Analysis table

`hv/analysis.h` (owner L) has four root hooks, three control-plane hooks and one IOCTL hook for function numbers 0x810 to 0x8EF. A root hook answers with `HV_AN_RESULT`; `HV_AN_UNHANDLED` on a nested-page fault becomes `HV_FATAL_NP_UNRESOLVED` in core. Until role L defines `g_hv_an_ops`, core runs with `g_hv_an_none`.

### 2.19 The old code

- `include/hv.h` is now `include/legacy/hv_legacy.h`, included only by the legacy sources. The plan says both "remove the old hv.h" and "keep the old Intel and AMD code compiled"; the old code needs its declarations.
- The legacy state object is renamed `g_hv_legacy` at link level. `g_hv` is the new `HV_GLOBAL`.
- The old capability check still runs at driver load, through `hv_legacy_probe` (`include/legacy/legacy_bridge.h`). The plan says "old code unreferenced" and "DriverEntry still probes"; the probe is the one reference kept.
- The orchestration of the old `driver.c` is `src/core/legacy_driver.c`, compiled and unreachable.
- `GDT_DESCRIPTOR_64` moved from `src/intel/vmcs.c` to `x86/x86_desc.h`, unchanged.
- The four vendor headers include `"x86/arch.h"`, and their `C_ASSERT` and `FIELD_OFFSET` became `HV_STATIC_ASSERT` and `HV_OFFSETOF`. No constant or structure in them changed.

## 3. What works after HV-P1b and what does not

Works (by code; never loaded):

- The driver creates its device with the same security descriptor and privilege gate.
- `DriverEntry` detects the vendor and runs the old capability check.
- QUERY answers in the new format: ABI versions, session state, and for a privileged caller the vendor, processor count, parent kind and whether nested paging is offered.

Does not work any more:

- START. It returns `HV_ERR_NOT_IMPLEMENTED` in the reply body. The old START virtualized every processor. No path in this driver enables VMX or SVM.
- STOP. It returns `HV_ERR_WRONG_STATE`: nothing can be running.
- READ_GPA and DRAIN. They complete with `STATUS_NOT_IMPLEMENTED`. The old ones were scaffolds that read nothing and drained nothing.
- The old QUERY layout (eight 32-bit words) and the old 16-byte READ_GPA request. A client built for them gets `STATUS_BUFFER_TOO_SMALL` or `STATUS_INVALID_PARAMETER`.
- The `VMCALL` and `VMMCALL` services of the old exit handlers. The code is compiled and cannot be reached.
