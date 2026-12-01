# Aletheia HV: target architecture

Status: design. Nothing here has been built, run, loaded or signed.

## 0. Inputs, sourcing, conventions

**What I read.** Both audits in full (`D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, cited `I-Fn`; `amd-svm-npt-audit.md`, cited `A-Fn`), and `design/01a-current-map-shared.md`, `01b-current-map-intel.md`, `01c-current-map-amd.md`, `02-capabilities.md` in full. From the source tree I opened only the `GUEST_REGISTERS` and `VCPU` definitions and the `HV_STATUS` enum in `include/hv.h`, and listed the directory. Every statement about current code below comes from those documents (which cite symbols) and was not re-checked against the `.c` files. Another agent is editing the tree, so I cite symbols, not line numbers.

**SDM/APM.** Where I rely on the Intel SDM or AMD APM from memory I say "(memory)". Anything I am not sure of is marked **unverified**. Section 14.3 collects them. Every size, count and period is an initial proposal, not a measured value.

**Terms.**
- *Root*: code running after a VM exit / `#VMEXIT`, on the host stack, interrupts masked (Intel: IF=0; AMD: GIF=0, IF=0). One physical CPU; the other CPUs keep running guest code concurrently.
- *Control plane*: ordinary driver code at PASSIVE_LEVEL (IOCTL handlers, worker threads, notify callbacks). It runs inside the guest OS and may use any kernel API.
- *Launch context*: driver code at DISPATCH_LEVEL on a pinned thread, interrupts disabled by the launch stub, between VMXON/SVME and the first guest instruction.
- *NP*: nested paging (EPT on Intel, NPT on AMD). *GPA*: guest-physical address; the NP map is identity, so GPA equals host-physical.
- *Backend*: the Intel or AMD half. *Core*: the vendor-neutral half. *Analysis*: the write-then-execute, syscall, hook, memory and driver tracing logic specified in `02-capabilities.md`.

**Where this document departs from `02-capabilities.md`.** These are deliberate; each is argued where it appears.

| Id | 02 says | This document says | Section |
|---|---|---|---|
| D1 | Hypercall channel is `VMCALL`/`VMMCALL` with magic, CPL 0 and token | Channel is a CPUID leaf (random per session) with CPL 0 and token. `VMCALL`/`VMMCALL` are never ours, so a foreign one is never mistaken for ours | 10.1 |
| D2 | Fatal errors call `KeBugCheckEx` from root, fallback is devirtualize first | Root never calls ntoskrnl. Every fatal error devirtualizes the failing CPU and bugchecks from a safe guest context | 11.3 |
| D3 | Host CR3 is the System process root; the root-safe physical-memory window is left open | One private host address space (kernel upper half copied from System, plus a physical direct map and guarded host stacks). This also closes 02's open question | 6.1 |
| D4 | UNLOAD runs on all CPUs at once through `KeIpiGenericCall` | UNLOAD runs one CPU at a time under affinity. Failure is attributed to a CPU and nothing runs at IPI_LEVEL except the SYNC callback | 9.2 |
| D5 | When an optional control does not survive adjustment, also mask the CPUID bit (01b N-3) | Masking CPUID after boot cannot help for features the running kernel already uses (RDTSCP, INVPCID, XSAVES). Those controls are required, and START refuses if absent | 12.2 |
| D6 | AMD single-step by RFLAGS.TF with `#DB` intercept (hooks, memory trace) | The single-step primitive is Intel-only in v1 (MTF). On AMD the `HV_F_SINGLE_STEP` feature bit is absent and dependent capabilities return `HV_ERR_CAP_UNAVAILABLE`. TF stepping is not correct in the presence of interrupts (8.7) | 8.7 |

---

## 1. Architecture in one page

```
                     user mode: aletheia workbench / client
                                   |  IOCTL (METHOD_BUFFERED, SeDebug + SYSTEM/Admin ACL)
  ============================ PASSIVE_LEVEL control plane ==========================
   driver.c  ioctl.c  session.c  power.c  scope/arm/drain (analysis)   [owner C, L]
        |  per-CPU work via affinity loop; tightening via KeIpiGenericCall(SYNC)
        |  channel: CPUID(session leaf, service, token)  <- the ONLY guest->root call
  ===================== ROOT (no ntoskrnl, no allocation, no locks) ==================
   asm entry (vendor)  ->  <vendor>_exit_dispatch  ->  hv_core_exit()  ->  analysis hooks
        ^                         |  decode, field cache, advance/inject      |
        |  const HV_BACKEND_OPS   v                                           v
   [Intel owner I]  [AMD owner A]       shared nested-page tree + watch table + per-CPU rings
        |                                      (one tree, all CPUs; pure builders, user-mode tests)
        v
   VT-x / EPT                SVM / NPT
```

Ten decisions carry the design. Each has a rejected alternative.

| # | Decision | Rejected alternative and why |
|---|---|---|
| A1 | Core plus two backends behind one `const HV_BACKEND_OPS` table. Exit entry points are vendor-specific and call core by direct name; core calls backend through the ops table | One `#ifdef` file per concern: Intel and AMD engineers would edit the same files |
| A2 | One shared nested-page tree. Core owns walk/build/split/pool. Each backend supplies only a pure entry-format table (`HV_NP_FORMAT`) | Per-CPU trees (today): watches miss other CPUs (I-F14, A-F17) |
| A3 | Launch is an assembly stub with an explicit register frame, a defined guest entry label, and one return path used by success and failure alike | setjmp-style "return twice" (today): depends on RAX being 1 at an unrelated instruction (I-F2, A-F4) |
| A4 | Private host address space: one PML4 whose upper half is copied from the System process, plus a physical direct map and guard-paged host stacks | System CR3 (02): no root-safe physical window; caller's CR3 (today): freed when the analyzer exits (I-F3, A-F7d) |
| A5 | Root calls no kernel API. Fatal path: record, devirtualize this CPU, bugcheck from a prepared guest context with our own code and parameters | `KeBugCheckEx` from root: runs ntoskrnl on a foreign stack with foreign GS; dump behaviour unknown |
| A6 | CPUID channel with per-session random leaf plus 64-bit token | `VMCALL`/`VMMCALL` channel: collides with Hyper-V enlightenment hypercalls under nested virtualization (01a, 01b N-2, 01c 9.21) |
| A7 | Per-CPU unload through a service call that is its own continuation point; sequential under affinity | Global latch (today): every CPU unloads at an arbitrary exit (I-F5, A-F8b) |
| A8 | START refuses unsupported states with a named reason. It never silently degrades | Runtime fallback inside root: unrecoverable and invisible |
| A9 | Intel keeps a software field cache for VMCS reads/writes. One VMREAD can be an L0 exit under nested virtualization | Unconditional VMREAD of RIP/RSP/RFLAGS every exit (today) |
| A10 | Flight recorder always on in every build; every unexpected condition ends in `HV_BUGCHECK_CODE` with state | Silent resume (today: default case of both dispatchers) |

---

## 2. Reading guide for the audit mapping

Section 13 maps every finding I-F1..I-F26 and A-F1..A-F19 to the section, file and function that resolves it. Per-function verdicts for the current code are in 01a/01b/01c. Section 3.3 below routes each current function to its new file; it does not repeat the reasoning.

---

## 3. Source layout and ownership

### 3.1 Owners

| Tag | Role | Edits |
|---|---|---|
| C | Core and platform | `include/hv/*`, `include/x86/*`, `include/abi/*`, `src/driver.c`, `src/ioctl.c`, `src/core/*`, `src/x86/*`, `tools/gen_asm_offsets.c` |
| I | Intel backend | `include/intel/*`, `src/intel/*` |
| A | AMD backend | `include/amd/*`, `src/amd/*` |
| L | Analysis logic | `src/analysis/*`, `include/hv/analysis.h` (shape agreed with C at M0) |
| T | Test harness and build | `tests/*`, `build.ps1`, `hv.manifest`, `tools/*` except `gen_asm_offsets.c`, `aletheia.inf`, documents |

**Rules.**
1. Every file has exactly one owner. A change by another owner is a request to the owner.
2. I and A never include each other's headers and never share an editable file. T enforces this with a grep over include paths in CI (`tools/check_layering.py`).
3. Shared headers (`include/hv/*`, `include/x86/*`, `include/abi/*`) are owned by C and frozen at milestone M0 (14.2). After M0, a change needs a written note to I, A, L and T.
4. Pure modules (marked PURE below) include only `hv/types.h`, `hv/status.h`, `hv/assert.h` and `hv/plat.h` (function table for page allocation and PA/VA conversion). They never include `ntddk.h`.
5. Each backend exports exactly one symbol: `const HV_BACKEND_OPS g_hv_ops_intel` or `g_hv_ops_amd`. Core references both in `include/hv/backend.h` (two `extern` lines, C-owned, never edited by I or A).

### 3.2 Tree

Classes: ROOT = may execute in root (no kernel API, no allocation, no `/GS`, no `/guard:cf`; section 6.5). PASSIVE = control plane or launch context, ordinary kernel code. PURE = additionally compiles in user mode in `tests/`.

```
hv/
  include/
    abi/aletheia_hv_abi.h        C   shared with the workbench; IOCTL codes, QUERY/START/ARM structs, HV_EVENT (64 B), versions. No WDK include.
    hv/types.h status.h assert.h plat.h        C   u8..u64, HV_STATUS, HV_STATIC_ASSERT, HV_PLAT function table
    hv/core.h                    C   HV_GLOBAL, HV_VCPU, HV_CPU_STATE, HV_LAUNCH_FRAME, HV_DEVIRT_IMAGE, HV_EXIT_FRAME
    hv/backend.h                 C   HV_BACKEND_OPS, HV_EXIT, HV_ACTION, HV_REG, HV_INJECT, HV_NP_FORMAT, core-exported root services
    hv/np.h  host.h  events.h  fatal.h  flight.h  analysis.h   C (analysis.h shape: L)
    x86/arch.h                   C   current arch.h minus the ntddk include (PURE constants, BIT/BITMASK)
    x86/x86_desc.h               C   GDT_DESCRIPTOR_64, PSEUDO_DESCRIPTOR_64, selector helpers (shared by both backends)
    intel/vmx_defs.h ept_defs.h vmx_priv.h     I
    amd/svm_defs.h npt_defs.h svm_priv.h       A
  src/
    driver.c                     C   DriverEntry, unload, create/close/cleanup, device and ACL (strings for tools/release_check.py stay here)
    ioctl.c                      C   IOCTL dispatch, buffer validation, SeDebug gate
    core/session.c               C   START/STOP/rollback, state machine, control_mutex                       PASSIVE
    core/probe.c                 C   per-CPU probe loop, intersection, plan, start refusals                  PASSIVE
    core/vcpu.c                  C   HV_VCPU allocation/free                                                 PASSIVE
    core/launch.c                C   hv_cpu_launch, launch dispatch (called by asm_hv_launch)                PASSIVE
    core/unload.c                C   hv_cpu_unload (affinity), rollback, liveness probe                      PASSIVE
    core/power.c                 C   power-state callback, processor-change veto                             PASSIVE
    core/affinity.c              C   hv_for_each_cpu, KeIpiGenericCall wrapper                               PASSIVE
    core/host_as.c               C   private host address space build/free, direct map                       PASSIVE
    core/host_cpu.c              C   per-CPU host stack alias, GDT/IDT/TSS image                             PASSIVE
    core/exit_core.c             C   hv_core_exit: classification switch, epoch check, flight record          ROOT
    core/hypercall.c             C   CPUID channel services PING/SYNC/UNLOAD                                ROOT
    core/cpuid_policy.c          C   rule-table CPUID filter                                                 ROOT PURE
    core/msr_policy.c            C   MSR allow-list and shadow decisions                                    ROOT PURE
    core/xsetbv_check.c          C   XSETBV validation                                                       ROOT PURE
    core/fatal.c                 C   hv_root_fatal, crash record, bugcheck callback, guest-side thunk        ROOT + PASSIVE
    core/flight.c ev_ring.c      C   flight recorder, per-CPU event rings                                    ROOT PURE
    core/np.c                    C   shared tree: walk, split from pool, perm change, coverage              PASSIVE (+ROOT read-only walk)  PURE
    core/rootlib.c               C   hv_memcpy/memset/memcmp, safe rdmsr/wrmsr, spin-free helpers          ROOT
    x86/asm_common.asm           C   segment/descriptor readers, rflags, asm_hv_launch, asm_hv_call, root IDT stubs, safe-MSR fixups
    intel/vmx_probe.c            I   capability read per CPU, feature mask, forced-control table             PASSIVE PURE(decode)
    intel/vmx_cpu.c              I   cpu_create/destroy/enable/disable, VMXON/VMCS regions                    PASSIVE
    intel/vmx_launch.c           I   cpu_launch: VMCS host/guest/control setup                               PASSIVE
    intel/vmx_fields.c           I   field cache read/write, VMREAD/VMWRITE wrappers (checked variants)      ROOT
    intel/vmx_exit.c             I   vmx_exit_dispatch, handlers, re-injection, advance                     ROOT
    intel/vmx_devirt.c           I   devirt image gather                                                     ROOT
    intel/vmx_ops.c              I   g_hv_ops_intel table and root ops (inject, step, flush, crash capture)  ROOT
    intel/ept_format.c           I   HV_NP_FORMAT for EPT; perm legality                                     PURE
    intel/mtrr.c                 I   MTRR snapshot arithmetic (given a snapshot struct)                      PURE
    intel/asm_vmx.asm            I   vmxon/vmclear/vmptrld/vmread/vmwrite/vmxoff/invept/invvpid, asm_vmx_vmlaunch, asm_vmx_exit_entry, asm_vmx_devirt
    amd/svm_probe.c svm_cpu.c svm_launch.c vmcb_setup.c svm_exit.c svm_devirt.c svm_ops.c   A   mirror of the Intel set
    amd/npt_format.c             A   HV_NP_FORMAT for NPT                                                    PURE
    amd/vmcb_attr.c msrpm.c      A   segment-attribute packing, MSRPM bit arithmetic                         PURE
    amd/asm_svm.asm              A   vmsave/vmload/clgi/stgi/invlpga, asm_svm_host_entry (the run loop), asm_svm_devirt
    analysis/scope.c watch.c snapshot.c   L   process scope, watch table (shared), snapshot arena            PASSIVE + ROOT lookups
    analysis/watch_sm.c gva_walk.c emu_syscall.c   L   state machine, guest page walker, SYSCALL/SYSRET emulation   ROOT PURE
    analysis/hook.c syscall.c memtrace.c drvtrace.c   L   later stages (02 sections 5, 6, 7, 12)
  tests/                         T   user-mode harness (14.1)
  tools/                         T   gen_asm_offsets.c (C), check_layering.py, check_root_imports.py, release_check.py update
  build.ps1  hv.manifest  aletheia.inf  README.md  BRINGUP.md  VALIDATION.md   T
```

`hv.manifest` lists every source with its class (ROOT, PASSIVE, PURE) and owner. `build.ps1` reads it, so a file cannot be added without a class. A missing file is a build error (today it is skipped silently, 01a section 7).

### 3.3 Where the current code goes

Verdicts are from 01a/01b/01c; this table only routes. "rm" means delete.

| Current file | Function / item | New home | Verdict |
|---|---|---|---|
| `driver.c` | `DriverEntry` (device, ACL, symlink, vendor probe) | `driver.c` | rewrite shell, keep device/ACL block; adds System CR3 capture (6.1), callbacks (9.5, 11.3) |
| | `HvDriverUnload` | `driver.c` | rewrite (9.4) |
| | `HvDispatchCreateClose` | `driver.c`, plus new `IRP_MJ_CLEANUP` | fix |
| | `HvDispatchDeviceControl`, `HvCallerMayControl`, `HvStatusToNtStatus` | `ioctl.c`, `core/status.c` | rewrite / keep / fix |
| | `HvAllocVcpu`, `HvFreeVcpu` | `core/vcpu.c` + backend `cpu_create/cpu_destroy` | rewrite |
| | `hv_virtualize_current_processor`, `_amd` | `core/launch.c` + backend `cpu_enable/cpu_launch` | rewrite (one body) |
| | `hv_devirtualize_current_processor` | `core/unload.c` | rewrite |
| | `hv_for_each_cpu` | `core/affinity.c` | fix |
| | `hv_virtualize_all_processors`, `hv_devirtualize_all_processors` | `core/session.c` | rewrite |
| | `hv_current_vcpu` | rm | root finds its VCPU from the host stack top (8.2) |
| | `hv_detect_vendor` | `core/probe.c` | keep (use `arch.h` constants) |
| | `hv_alloc_state`, `hv_free_state` | `core/ev_ring.c`, `core/session.c` | rewrite |
| `vmi.c` | `vmi_log_event`, `vmi_drain_events` | `core/ev_ring.c` (`hv_ev_emit`, `hv_ev_drain`) | rewrite |
| | `vmi_read_guest_physical` | `ioctl.c` (control plane: validated `MmCopyMemory` physical read, unverified fit) and `core/host_as.c` (`hv_host_read_phys`, root) | rewrite |
| | `vmi_read_guest_virtual` (declared, undefined) | `analysis/gva_walk.c` | new |
| | `vmi_decode_ept_violation` | `intel/vmx_exit.c` (decode into `HV_EXIT.np`) | rewrite |
| | `vmi_on_ept_violation`, `vmi_on_page_fault` | `analysis/watch_sm.c` | rewrite as one state machine |
| | `hv_vmexit_finish_unload`, `hv_vmx_failure`, `HV_LOG` | rm; `core/fatal.c`, 9, 11 | rm / rewrite |
| `asm_x64.asm` | `GR_*`/`LC_*` EQUs | generated `build/asm_offsets.inc` (T tool) | keep as generated |
| | `VMX_RESULT_DECODE`, `asm_vmxon/vmclear/vmptrld/vmxoff/vmread/vmwrite/invept/invvpid` | `intel/asm_vmx.asm` | keep |
| | `asm_vmlaunch` | `intel/asm_vmx.asm` as `asm_vmx_vmlaunch(regs)` | rewrite |
| | `asm_vmexit_entry`, unload tail | `intel/asm_vmx.asm` as `asm_vmx_exit_entry` | rewrite (8.3) |
| | `asm_devirtualize_and_resume` | `intel/asm_vmx.asm` as `asm_vmx_devirt` | rewrite (9.3) |
| | `asm_vmresume`, `asm_restore_context` | rm | no callers |
| | `asm_capture_context` | rm; replaced by `asm_hv_launch` in `x86/asm_common.asm` | rewrite |
| | `asm_read_cs/ss/ds/es/fs/gs/tr/ldtr/gdtr/idtr/rflags`, `asm_read_seg_access_rights`, `asm_read_seg_limit` | `x86/asm_common.asm` | keep; LAR/LSL return success separately |
| | `asm_vmcall`, `asm_vmmcall` | rm; `asm_hv_call` (CPUID) in `x86/asm_common.asm` | rewrite |
| | `asm_svm_run` | `amd/asm_svm.asm` as `asm_svm_host_entry` | rewrite (7.4, 8.4) |
| | `asm_vmsave/vmload/clgi/stgi/invlpga` | `amd/asm_svm.asm` | keep |
| | `asm_svm_vmexit_entry` | rm | stub |
| `vmx.c` | `vmx_check_support`, `vmx_read_capabilities`, `vmx_is_intel` | `intel/vmx_probe.c`; `vmx_is_intel` rm | fix / fix / rm |
| | `vmx_enable_on_cpu`, `vmx_disable_on_cpu` | `intel/vmx_cpu.c` (`cpu_enable`, `cpu_disable`) | fix / rewrite |
| | `vmx_adjust_controls/cr0/cr4`, `vmx_last_instruction_error` | `intel/vmx_probe.c`, `intel/vmx_fields.c` | keep |
| `vmcs.c` | `vmcs_alloc/free` | `intel/vmx_cpu.c` | fix; host stack allocation moves to core (6.2) |
| | `vmcs_setup_host/guest/controls` | `intel/vmx_launch.c` | fix / fix / rewrite |
| | `vmcs_read/write` | `intel/vmx_fields.c` | rewrite (checked in root) |
| | segment helpers, `GDT_DESCRIPTOR_64` | `include/x86/x86_desc.h`, `x86/asm_common.asm` | keep |
| `ept.c` | MTRR functions, `ept_memtype_for_gpa`, `ept_mtrr_fixed_type` | `intel/mtrr.c` | keep (snapshot struct, `MTRRCAP.FIX` check) |
| | `ept_2mb_uniform` | `intel/mtrr.c` (interval list) | rewrite |
| | `ept_split_2mb`, `ept_get_pte`, `ept_locate_pde`, `ept_alloc_pages`, `ept_build_identity`, `ept_destroy`, `ept_invalidate`, watch functions | `core/np.c` (generic) + `intel/ept_format.c` (entries) + `analysis/watch.c` | rewrite / fix / rm per 01b |
| `vmexit.c` Intel half | `hv_vmexit_dispatch`, `vmexit_handle_*`, `vmexit_advance_rip`, `vmexit_inject_*`, `vmexit_read/write_gpr` | `intel/vmx_exit.c` | rewrite / keep per 01b |
| | CPUID, MSR, XSETBV policy | `core/cpuid_policy.c`, `msr_policy.c`, `xsetbv_check.c` | rewrite as vendor-neutral tables |
| | `vmexit_handle_vmcall` | rm; `core/hypercall.c` | rewrite (10.1) |
| `vmexit.c` AMD half | `hv_svm_vmexit_dispatch`, `svm_handle_*`, `svm_decode_*`, `svm_advance_rip` | `amd/svm_exit.c` | rewrite / fix |
| | `g_vmexit_unload_requested` | rm | per-VCPU state |
| `svm.c` | `svm_check_support`, `svm_enable_on_cpu`, `svm_disable_on_cpu` | `amd/svm_probe.c`, `amd/svm_cpu.c` | fix |
| | `svm_launch`, `svm_last_exit_code`, `svm_result_str` | rm (loop is `asm_svm_host_entry`) | rm |
| `vmcb.c` | `vmcb_alloc/free`, `hv_alloc_contig_pages` | `amd/svm_cpu.c`; allocator to `core/plat` | fix / keep |
| | `vmcb_pack_seg_attr`, `msrpm_*` | `amd/vmcb_attr.c`, `amd/msrpm.c` | fix / keep |
| | `vmcb_setup_guest/intercepts/msrpm`, `vmcb_setup_iopm` | `amd/vmcb_setup.c` | rewrite; `vmcb_setup_iopm` rm |
| `npt.c` | entry constructors | `amd/npt_format.c` | keep |
| | `npt_child_va`, `npt_alloc_page`, split, watch, invalidate | `core/np.c` (VA tracked beside PA) | rewrite |
| headers | `hv.h` | split into `hv/core.h`, `hv/backend.h`, `hv/status.h`, `hv/events.h`, `abi/*` | rewrite |
| | `arch.h` | `x86/arch.h` (constants), `x86/x86_desc.h` | keep content |
| | `vmx_defs.h`, `ept_defs.h` | `intel/` | keep |
| | `svm_defs.h`, `npt_defs.h` | `amd/` | keep; fix `VMCB_SEG_ATTR_*`; remove `NPT_PERMS_*`, `SVM_RESULT` |
| | duplicate `C_ASSERT`, `HV_STATIC_ASSERT`, five `HV_LOG` | `hv/assert.h` | rm duplicates |
| other | `build.ps1`, `aletheia.inf`, `VALIDATION.md` | T | fix |
| | `README.md`, `BRINGUP.md` | T | rewrite |
| | `hv/vc140.pdb`, committed `build/` objects | T | rm from the tree, ignore in VCS |

### 3.4 Generated and enforced

- `tools/gen_asm_offsets.c` is compiled and run by `build.ps1` in user mode. It prints `build/asm_offsets.inc` from `offsetof`/`sizeof` of `GUEST_REGISTERS`, `HV_EXIT_FRAME`, `HV_LAUNCH_FRAME`, `HV_DEVIRT_IMAGE`, `HV_VCPU` fields used by assembly, and the backend-private structs used by `asm_*.asm`. Hand-written EQUs are deleted, so C and assembly cannot drift (today they are pinned only by `C_ASSERT`).
- `tools/check_root_imports.py` runs `dumpbin /symbols` over every ROOT object and fails on any undefined external that is not on the allow-list: `hv_*` ROOT symbols and compiler intrinsics. Kernel imports (`Ke*`, `Mm*`, `Ex*`, `Io*`, `Dbg*`, `__imp_*`) in a ROOT object fail the build. This mechanically enforces "root calls no kernel API" (6.5).
- `tools/release_check.py` currently reads `driver.c` for three `IOCTL_ALETHEIA_(START|STOP|READ_GPA)` defines. The IOCTL codes move to `abi/aletheia_hv_abi.h`. The checker and the move land in the same change (T). The strings `IoCreateDeviceSecure`, `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`, `SeDebugPrivilege` stay in `driver.c`/`ioctl.c` as literals. `docs/suite-plan/08` expects the `HV_EVENT_LOG` layout; the event layout in `abi` is the new contract and that plan is updated with it (open question 14.4 Q1).

---

## 4. Backend interface

All types live in `include/hv/backend.h` (owner C). Names are proposals; the shape is the contract.

### 4.1 Basic types

```c
typedef enum { HV_VENDOR_UNKNOWN, HV_VENDOR_INTEL, HV_VENDOR_AMD } HV_VENDOR;

typedef enum {                       /* HV_ACTION: what core tells the backend to do on resume */
    HV_ACT_ADVANCE = 0,              /* instruction emulated: backend advances RIP by its own rule (8.6) */
    HV_ACT_RETRY,                    /* resume at the same RIP (nested-page fault resolved, stale event) */
    HV_ACT_INJECTED,                 /* core already called ops->inject; do not advance */
    HV_ACT_STEP,                     /* resume with single-step armed (ops->step_arm already called) */
    HV_ACT_DEVIRT                    /* devirtualize this CPU (UNLOAD service, abort-launch); does not resume */
} HV_ACTION;                         /* There is no "fatal" action: hv_root_fatal() does not return. */

typedef enum {                       /* guest permission, abstract; backend maps to EPT or NPT bits */
    HV_PERM_R = 1, HV_PERM_W = 2, HV_PERM_X = 4
} HV_PERM;                           /* NPT has no execute-only: format returns HV_PERM_BAD for X without R */

typedef enum {                       /* HV_REG: operands of ops->reg_get/reg_set (all 64-bit) */
    HVR_RIP, HVR_RSP, HVR_RFLAGS, HVR_CR0, HVR_CR2, HVR_CR3, HVR_CR4,
    HVR_DR6, HVR_DR7, HVR_EFER_REAL, HVR_EFER_SHADOW,
    HVR_FS_BASE, HVR_GS_BASE, HVR_KERNEL_GS_BASE,
    HVR_STAR, HVR_LSTAR, HVR_CSTAR, HVR_SFMASK,
    HVR_CS_SEL, HVR_SS_SEL, HVR_CPL, HVR_INTR_SHADOW      /* CPL and shadow are read-mostly */
} HV_REG;                            /* GPRs are not here: they are in HV_EXIT_FRAME (4.3) */

typedef struct _HV_INJECT {          /* event to deliver at next entry */
    u8  vector;
    u8  type;                        /* HV_EVT_EXCEPTION, HV_EVT_NMI, HV_EVT_EXT_INTR, HV_EVT_SOFT_INT */
    u8  has_error_code;
    u8  ins_len;                     /* for SOFT_INT / software exceptions */
    u32 error_code;
    u64 cr2;                         /* written for #PF */
} HV_INJECT;
```

### 4.2 Probe and plan

```c
typedef struct _HV_CPU_PROBE {       /* produced on each CPU by ops->probe_cpu; core intersects */
    u32  vendor;                     /* HV_VENDOR */
    u32  family_model_stepping;      /* diagnostics only; no logic depends on it */
    u8   maxphyaddr;                 /* CPUID 80000008h EAX[7:0]; 36 if the leaf is absent */
    u8   parent_present;             /* CPUID.1 ECX[31] */
    u8   parent_kind;                /* HV_PARENT_NONE/HYPERV/VMWARE/KVM/OTHER from CPUID 40000000h signature (policy default only) */
    u8   already_in_use;             /* CR4.VMXE set / EFER.SVME set / VM_CR says locked-off: reason in `refusal` */
    u32  refusal;                    /* HV_REFUSE_* bit mask: ALREADY_IN_USE, LOCKED_OFF, CET_ACTIVE, LA57_ACTIVE, ... */
    u64  features;                   /* HV_F_* (4.2.1) */
    u32  asid_or_vpid_count;
    u64  vendor_caps[16];            /* raw capability words: IA32_VMX_* snapshot or CPUID 8000000A + VM_CR; backend-defined */
    u64  forced_on;                  /* Intel: control bits that adjustment forces on and we did not request (12.2) */
} HV_CPU_PROBE;

#define HV_F_NESTED_PAGING   BIT(0)  /* EPT / NPT, 4-level walk */
#define HV_F_NP_1GB          BIT(1)
#define HV_F_NP_EXEC_ONLY    BIT(2)  /* Intel EPT cap; never on AMD */
#define HV_F_SINGLE_STEP     BIT(3)  /* Intel MTF only in v1 (8.7) */
#define HV_F_TSC_OFFSET      BIT(4)
#define HV_F_PREEMPT_TIMER   BIT(5)  /* Intel only */
#define HV_F_NP_ACCESSED_DIRTY BIT(6)
#define HV_F_DECODE_ASSIST   BIT(7)  /* AMD */
#define HV_F_VPID_OR_ASID    BIT(8)  /* INVVPID single+all, or ASID with flush-by-ASID */
#define HV_F_FIELD_SHADOW    BIT(9)  /* Intel VMCS shadowing present (unused in v1; see 12.4) */
#define HV_F_REQUIRED_OK     BIT(63) /* all backend-required features present on this CPU */

typedef struct _HV_START_CONFIG {    /* from IOCTL START, validated by ioctl.c */
    u32 abi_version; u32 flags;      /* HVS_KEEP_ON_CLOSE, HVS_ALLOW_SLOW_KERNEL_HOOK, ... */
    u32 max_watch_pages, split_pool_pages, ring_records, snapshot_slots, hook_pool_pages;
    u32 hide_level;                  /* best-effort hiding policy (02 section 10) */
} HV_START_CONFIG;

typedef struct _HV_BACKEND_PLAN {    /* produced by ops->plan from the intersected probe; immutable afterwards */
    u64  enabled_features;           /* subset of HV_F_* actually turned on */
    u32  np_levels;                  /* 4 */
    u32  np_leaf_max_level;          /* 3 if 1 GiB leaves usable, else 2 */
    u64  np_coverage_bytes;          /* 5.5 */
    u32  asid_or_vpid;               /* value used by every CPU (1) or 0 = off */
    const struct _HV_CPUID_RULE *cpuid_rules; u32 n_cpuid_rules;   /* vendor part of the CPUID table */
    u64  intercept_set;              /* HV_ICPT_* currently required: CR3_LOAD, UD, BP, DB, MSR_EFER, ... */
    u32  foreign_hypercall_policy;   /* HV_FHC_FORWARD, HV_FHC_UD, HV_FHC_PASS (12.3) */
} HV_BACKEND_PLAN;
```

### 4.3 Exit description and frame

```c
typedef struct _HV_EXIT_FRAME {      /* on the host stack; built by asm; 0xF0 bytes; asserted */
    GUEST_REGISTERS gpr;             /* 0x00: rax rcx rdx rbx (rsp slot unused) rbp rsi rdi r8..r15. RAX always valid (AMD: copied in/out of the VMCB by the dispatcher) */
    u8   xmm[6][16];                 /* 0x80: XMM0..5 as of the exit */
    u32  mxcsr; u32 pad[3];          /* 0xE0: guest MXCSR as of the exit */
} HV_EXIT_FRAME;
/* GUEST_REGISTERS.rsp_dummy is renamed `rsp_unused`: guest RSP is only reachable through ops->reg_get(HVR_RSP). */

typedef enum {
    HVX_CPUID = 1, HVX_NP_FAULT, HVX_MSR, HVX_CR3_LOAD, HVX_EXCEPTION,
    HVX_STEP_DONE, HVX_XSETBV, HVX_NESTED_VIRT_INSN,   /* VMX/SVM instruction in guest: core injects #UD */
    HVX_FOREIGN_HYPERCALL,                              /* Reviewer: both vendors. Intel VMCALL (always exits); AMD VMMCALL (intercept on, 12.3) */
    HVX_INTR_WINDOW                                     /* internal to a backend; core never sees it */
} HV_EXIT_CLASS;

typedef struct _HV_EXIT {
    u32 cls;                         /* HV_EXIT_CLASS */
    u32 flags;                       /* HVXF_VECTORING_VALID (an event was being delivered), HVXF_NMI_UNBLOCKED, HVXF_FIRST_ENTRY_FAILED */
    u64 rip;  u64 cr3;               /* cr3 masked to bits 51:12; PCID and no-flush stripped */
    u8  cpl;  u8 ins_len;  u8 ins_len_valid;  u8 pad;
    u32 raw_reason;                  /* Intel basic exit reason | flags; AMD exit code (low 32) */
    u64 raw_qual, raw_aux;           /* Intel qualification, VM-instruction-info; AMD EXITINFO1/EXITINFO2 */
    union {
        struct { u32 leaf, subleaf; }                                   cpuid;
        struct { u64 gpa, gla; u8 access;      /* HV_PERM_R/W/X, one bit */
                 u8 perm_present;              /* permissions the entry had */
                 u8 gla_valid, paging_struct;  /* fault on a guest page-table access, not the final translation */
                 u8 nmi_unblocked; }                                    np;
        struct { u32 index; u8 is_write; u64 value; }                   msr;
        struct { u64 new_cr3; }                                         cr3;
        struct { u8 vector, has_ec; u32 ec; u64 aux; }                  exc;   /* aux: CR2 for #PF, DR6 for #DB */
        struct { u32 ecx; u64 value; }                                  xsetbv;
    } u;
} HV_EXIT;
```

### 4.4 The ops table

Context column: P = PASSIVE, any CPU. D = DISPATCH_LEVEL on `v`'s CPU. R = root on `v`'s CPU. "Machine effect" says what changes outside our memory.

```c
typedef struct _HV_BACKEND_OPS {
    u32        abi;                  /* HV_BACKEND_ABI, checked at registration */
    HV_VENDOR  vendor;
    const char *name;                /* "intel-vtx", "amd-svm" */

    /* A. Probe and plan. No machine effect. */
    HV_STATUS (*probe_cpu)(HV_CPU_PROBE *out);                                         /* P, runs ON the target CPU (core pins the thread); read-only CPUID/MSR with SEH around rdmsr */
    HV_STATUS (*plan)(const HV_CPU_PROBE *common, const HV_START_CONFIG *cfg,
                      HV_BACKEND_PLAN *out);                                           /* P, pure, user-mode testable */

    /* B. Allocation. All allocation happens here, before any CPU is enabled. */
    HV_STATUS (*global_create)(const HV_BACKEND_PLAN *plan, void **be_global);         /* P: MSR bitmap or MSRPM/IOPM (one per session, shared read-mostly) */
    void      (*global_destroy)(void *be_global);                                      /* P */
    HV_STATUS (*cpu_create)(HV_VCPU *v);                                               /* P: VMXON+VMCS pages, or VMCB+HSAVE+host VMCB; sets v->be */
    void      (*cpu_destroy)(HV_VCPU *v);                                              /* P: precondition v->state is CREATED or DISABLED */

    /* C. Per-CPU transitions. */
    HV_STATUS (*cpu_enable)(HV_VCPU *v);                                               /* D: CR4.VMXE+VMXON, or EFER.SVME+VM_HSAVE_PA. Refuses if already in use. Machine effect: VMX/SVM on. */
    void      (*cpu_disable)(HV_VCPU *v);                                              /* D: exact inverse of cpu_enable. Valid only when this CPU is not virtualized. */
    HV_STATUS (*cpu_launch)(HV_VCPU *v, const HV_LAUNCH_FRAME *lf);                    /* D, IF=0: program state, enter guest. Returns ONLY on failure (7.3, 7.4). */

    /* D. Root-context operations. Exit-safe: no allocation, no kernel API, no blocking. */
    u64       (*reg_get)(HV_VCPU *v, HV_REG r);                                        /* R */
    void      (*reg_set)(HV_VCPU *v, HV_REG r, u64 value);                             /* R: value validated by core before the call; backend asserts */
    HV_STATUS (*inject)(HV_VCPU *v, const HV_INJECT *ev);                              /* R: HV_ERR_BUSY if an event is already queued for this entry */
    void      (*advance_rip)(HV_VCPU *v);                                              /* R: RIP += length (Intel exit length, AMD NRIP), clear interrupt shadow, apply TF rule (8.6) */
    HV_STATUS (*step_arm)(HV_VCPU *v);                                                 /* R: HV_ERR_CAP_UNAVAILABLE if !HV_F_SINGLE_STEP */
    void      (*np_flush)(HV_VCPU *v, u32 kind);                                       /* R and D(IPI): HV_FLUSH_THIS (single-context/this ASID) or HV_FLUSH_ALL */
    void      (*cfg_apply)(HV_VCPU *v, const struct _HV_CFG_EPOCH *cfg);               /* R: apply intercept set and filters (CR3 exiting, #UD/#BP/#DB, MSR bitmap bits) */
    void      (*tsc_adjust)(HV_VCPU *v, s64 delta_cycles);                             /* R */
    void      (*devirt)(HV_VCPU *v, u64 rax_status);                                   /* R, noreturn: build HV_DEVIRT_IMAGE, leave virtualization, resume guest after the exiting instruction with RAX=rax_status */
    void      (*crash_capture)(HV_VCPU *v, struct _HV_CRASH_RECORD *out);              /* R: VMCS field set / VMCB copy into the record */

    /* E. Data. */
    const HV_NP_FORMAT *np_format;                                                     /* pure entry encoders */
} HV_BACKEND_OPS;
```

`probe_cpu` runs at PASSIVE on the target CPU (core pins the thread by affinity) and may not change machine state.

**Reviewer: what the frozen interface is.** 04, 05, 06 and 07 filed about thirty changes against this table and none was folded back here. The interface that P1 writes into `include/hv/backend.h` is this section **plus** the decisions M0-1 to M0-25 in `08-build-plan.md` section 2; where they differ, 08 section 2 wins. In particular: `memtype_map`, `probe_merge`, `set_syscall_segments` are added ops; `entry_with_perm` takes `enabled_features`; `HV_BACKEND_PLAN` carries `vendor_plan`; `HVX_FOREIGN_HYPERCALL` comes from both vendors.

**Reviewer: `devirt` has two entry forms (the original text conflated them).** (a) Normal: the handler returns `HV_ACT_DEVIRT`, the backend dispatcher fills the image and returns 1, and the exit stub jumps to the tail. (b) Fatal: `hv_root_fatal` is deep in a C call chain, possibly on an IST stack, and calls `ops->devirt(v, status)`, which must not return. In form (b) there is no exit frame at `[rsp+110h]`, so the tails in 9.3, 04 section 7.3 and 05 section 10.2, which fetch `v` from `[rsp+FRAME_TOTAL]`, would read garbage. Rule: the assembly tail takes `v` in RCX (`asm_vmx_devirt(v)`, `asm_svm_devirt_tail(v)`) and reads nothing else from the stack it arrives on; the exit stub loads RCX from `[rsp+FRAME_TOTAL]` before its `jmp`; `ops->devirt` in fatal mode calls the same label directly. The tail moves `v` to a callee-saved register that the image restores last.

```c
typedef struct _HV_NP_FORMAT {       /* pure; compiled and tested in user mode */
    u32  caps;                       /* HV_NPF_EXEC_ONLY, HV_NPF_AD_BITS */
    u64 (*table_entry)(u64 child_pa);                                          /* non-leaf entry, all permissions the format needs */
    u64 (*leaf_entry)(u32 level, u64 pa, u32 perm, u32 memtype);               /* level 1 = 4 KiB, 2 = 2 MiB, 3 = 1 GiB */
    u32 (*entry_perm)(u64 e);                                                  /* HV_PERM mask */
    u64 (*entry_with_perm)(u64 e, u32 perm);                                   /* returns HV_NP_BADENTRY when the combination is illegal (W without R; X without R unless EXEC_ONLY) */
    int (*present)(u64 e);  int (*is_leaf)(u64 e, u32 level);  u64 (*pa)(u64 e);
    u64 (*root_value)(u64 pml4_pa);                                            /* EPTP (WB, walk 3, A/D per plan) or nested CR3 */
} HV_NP_FORMAT;
```

Memory type is a core input to `leaf_entry`: `HV_MT_WB`, `HV_MT_UC`, `HV_MT_WT`, `HV_MT_WC`, `HV_MT_WP`. Intel maps it to the EPT memory-type field using the MTRR arithmetic from `intel/mtrr.c`. AMD ignores it and leaves the cache bits zero (A "checked correct", medium confidence).

### 4.5 Core services callable from root (exported by core, direct calls)

| Symbol | Used by | Purpose |
|---|---|---|
| `HV_ACTION hv_core_exit(HV_VCPU *v, const HV_EXIT *x)` | both `*_exit_dispatch` | The single callback from a backend into core. Core runs: epoch check already done by the backend wrapper, then the switch below |
| `void hv_root_fatal(HV_VCPU *v, u32 reason, u64 p1, u64 p2, u64 p3)` | both backends, core, analysis | Record state, devirtualize, bugcheck (11.3). Does not return |
| `void hv_flight(HV_VCPU *v, u32 cls, u32 act, u64 rip, u64 qual)` | both backends | One 32-byte flight record |
| `int hv_host_read_phys(u64 pa, void *dst, u32 len)` | core, analysis | Root-safe physical read through the direct map (6.1) |
| `void hv_ev_emit(...)` | core, analysis | Event ring producer (02 section 9) |
| `u64 hv_epoch_read(void)` | backend exit wrapper | See 5.6 |

`hv_core_exit` dispatch (core, `exit_core.c`):

| Class | Handler | Result |
|---|---|---|
| `HVX_CPUID` | `hv_cpuid_policy()`; channel check first (10.1) | `ADVANCE`, or `DEVIRT` for UNLOAD |
| `HVX_NP_FAULT` | `hv_an_np_fault()` (analysis state machine); unwatched and unresolvable: `hv_root_fatal(NP_UNRESOLVED)` | `RETRY`, `STEP`, or fatal |
| `HVX_MSR` | `hv_msr_policy()` | `ADVANCE` (value filled) or `INJECTED` (#GP) |
| `HVX_CR3_LOAD` | scope update, then `hv_an_cr3()` | `ADVANCE` |
| `HVX_EXCEPTION` | `hv_an_exception()` (#UD syscall emulation, #BP hook, #DB step) else re-inject | `ADVANCE`, `INJECTED`, `STEP` |
| `HVX_STEP_DONE` | revoke step grants, `hv_an_step_done()` | `RETRY` |
| `HVX_XSETBV` | `hv_xsetbv_check()` | `ADVANCE` or `INJECTED` (#GP 0) |
| `HVX_NESTED_VIRT_INSN` | inject #UD | `INJECTED` |
| `HVX_FOREIGN_HYPERCALL` | policy from plan (12.3) | per policy |

Backend-private exits (CR8 or CR access when forced on, INVLPG, HLT, interrupt window, MTF bookkeeping, I/O if forced) never reach core. The backend implements the minimal emulation or START refused the configuration (12.2).

The analysis hooks (`hv_an_*`) are a `const HV_ANALYSIS_OPS` table registered at START by `analysis/`, owned by L, compiled as ROOT.

---

## 5. State, ownership, lifetime, locking

### 5.1 Session and CPU state machines

```
HV_SESSION:  UNLOADED -> PROBED -> STARTING -> RUNNING -> STOPPING -> PROBED
                                      |            |  ^
                                      |            v  |
                                      |        SUSPENDED (power)
                                      +--> (failure, rolled back) -> PROBED
             any -> FAULTED   (rollback or unload could not confirm every CPU; memory retained, 9.3)
HV_CPU:      ABSENT -> CREATED -> ENABLED -> LAUNCHING -> RUNNING -> UNLOADING -> DISABLED -> (destroy) ABSENT
                          |          |          | (launch failed)       |
                          |          +----------+--> DISABLED           +--> FAULTED
```

`g_hv.session` is changed only with `control_mutex` held, except `FAULTED` which may be set by any control-plane thread with an interlocked exchange. `v->state` is written by the control plane before `LAUNCHING`, by the owning CPU between `LAUNCHING` and `UNLOADING`, and read with acquire semantics by anyone.

### 5.2 Structures

```c
typedef struct _HV_GLOBAL {                  /* one instance, g_hv, in non-paged .data; ROOT-readable fields marked [R] */
    volatile u32  session;                   /* [R] HV_SESSION */
    KMUTEX        control_mutex;             /* serializes START/STOP/arm/disarm/scope/power */
    FAST_MUTEX    drain_mutex;               /* one event consumer at a time */
    const HV_BACKEND_OPS *ops;               /* [R] chosen at DriverEntry, never changed */
    HV_VENDOR     vendor;                    /* [R] */
    u32           cpu_count;                 /* [R] snapshot at START; every array below has this length */
    HV_VCPU     **vcpus;                     /* [R] array of cpu_count pointers; entries written before launch, cleared after destroy */
    HV_CPU_PROBE  common;                    /* [R] intersection over all CPUs */
    HV_BACKEND_PLAN plan;                    /* [R] immutable while RUNNING */
    void         *be_global;                 /* backend shared data (MSR bitmap / MSRPM) */
    HV_HOST_AS    host_as;                   /* [R] private address space (6.1) */
    HV_NP         np;                        /* [R] the shared nested-page tree (5.5) */
    HV_ANALYSIS_OPS an;                      /* [R] analysis hook table */
    u64           system_cr3;                /* captured in DriverEntry from the System process (6.1) */
    u64           hypercall_token;           /* [R] 64-bit per-session secret; never written to a log or ring */
    u32           hypercall_leaf;            /* [R] per-session random CPUID leaf (10.1) */
    volatile s64  np_epoch;                  /* [R] bumped by every permission tightening (5.6) */
    volatile s64  cfg_epoch;                 /* [R] bumped by every intercept/filter change */
    HV_CFG_EPOCH  cfg[2];                    /* double-buffered config; root reads cfg[cfg_epoch & 1] */
    volatile u32  fatal_cpus;                /* count of CPUs that entered hv_root_fatal */
    HV_REPORT     last_report;               /* last START/STOP outcome for QUERY */
} HV_GLOBAL;

typedef struct DECLSPEC_ALIGN(64) _HV_VCPU {
    /* A. identity: written in vcpu.c at creation, read-only afterwards */
    u32  magic;                              /* 'HVCP' */
    u32  index;                              /* dense CPU index, == KeGetProcessorIndexFromNumber */
    PROCESSOR_NUMBER pn;
    HV_GLOBAL *g;
    const HV_BACKEND_OPS *ops;
    /* B. lifecycle */
    volatile u32 state;                      /* HV_CPU */
    u32  launch_status;                      /* HV_STATUS of the launch attempt, for the report */
    u8   first_entry_done;                   /* set by the exit wrapper at the first exit with a valid code (abort-launch rule, 7.5) */
    u8   vmxe_was_set_by_us;                 /* Intel: cpu_disable clears CR4.VMXE only if we set it */
    /* C. host environment, one allocation set per CPU (6.2) */
    HV_HOST_CPU host;                        /* stack alias VA, top-of-stack block, GDT/IDT/TSS, IST stacks, host CR3 copy */
    /* D. images; kernel VA, mapped in both the private and the guest CR3 */
    HV_LAUNCH_FRAME launch;                  /* written by asm_hv_launch */
    HV_DEVIRT_IMAGE devirt;                  /* pop-able frame the devirt tail executes on (9.3) */
    /* E. exit-time state, owned by this CPU while in root */
    HV_EXIT_FRAME *frame;                    /* current frame on the host stack */
    HV_EXIT exit;
    s64  seen_np_epoch, seen_cfg_epoch;
    HV_STEP_STATE step;                      /* 8.7 */
    u32  pending_root_nmi;                   /* NMIs received in root by the private IDT stub, to be injected at next entry (Intel) */
    /* F. diagnostics */
    HV_FLIGHT    *flight;                    /* 1024 x 32 B, separate allocation */
    HV_EV_RING   *ring;                      /* per-CPU event ring (02 section 9) */
    HV_CRASH_RECORD crash;
    HV_CPU_STATS stats;                      /* exits by class, cycles in root, root_nmi, spurious faults, min free host stack */
    /* G. backend-private */
    void *be;                                /* HV_VMX_CPU* or HV_SVM_CPU*, allocated by ops->cpu_create */
} HV_VCPU;
```

`HV_VCPU` is allocated from non-paged NX pool on the CPU's node, so it has a kernel virtual address that is valid in the private host address space (kernel upper half copied) and in every guest CR3. Root and the devirtualize tail rely on that.

### 5.3 Allocation table (one owner per allocation)

All allocation happens at PASSIVE before the first `cpu_enable`. No allocation, free or `Mm*` call happens in root, in the launch context, or in `KeIpiGenericCall` callbacks (A-F13). All objects are non-paged, NX (`ExAllocatePool2` with `POOL_FLAG_NON_PAGED`, or contiguous memory with `PAGE_READWRITE`), tag `HV_POOL_TAG` (configurable, 12.5).

| Object | Size | Allocated by | When | Freed by | When | Notes |
|---|---|---|---|---|---|---|
| `HV_VCPU[]` pointer array | 8 x N | `session.c` | START step 5 | `session.c` | after all CPUs DISABLED | |
| `HV_VCPU` | ~8 KiB | `vcpu.c` | START step 5 | `vcpu.c` | after `cpu_destroy` | node-local |
| Host stack (contiguous) | 9 pages | `host_cpu.c` | START step 5 | `host_cpu.c` | after DISABLED | Mapped twice: a plain kernel VA that the driver never executes on, and the slot-L alias with a guard hole (6.2) |
| IST fault/NMI stack | 2 pages | `host_cpu.c` | same | same | same | Plain kernel VA only (must work under any CR3, 6.3) |
| GDT/IDT/TSS image | 1 page | `host_cpu.c` | same | same | same | |
| Intel: VMXON page, VMCS page | 2 x 4 KiB | `intel/vmx_cpu.c` | `cpu_create` | `cpu_destroy` | after VMXOFF | |
| AMD: VMCB, HSAVE, host VMCB | 3 x 4 KiB | `amd/svm_cpu.c` | `cpu_create` | `cpu_destroy` | after SVME cleared | |
| Intel MSR bitmap / AMD MSRPM and IOPM | 4 KiB / 8 KiB + 12 KiB | backend `global_create` | START step 4 | `global_destroy` | last | One per session, read-mostly |
| Host address space (PML4 + direct-map and stack tables) | few hundred KiB | `host_as.c` | START step 4 | `host_as.c` | after all CPUs DISABLED | 6.1 |
| NP tree: PML4, upper levels, initial leaves | 2 MiB..tens of MiB (5.5) | `np.c` | START step 4 | `np.c` | after all CPUs DISABLED | Frees tracked by a PA-to-VA table, never by `MmGetVirtualForPhysical` (01c `npt_child_va`) |
| Split pool | `split_pool_pages` x 4 KiB (default 2048) | `np.c` | START step 4 | `np.c` | same | Consumed only by the control plane (5.5) |
| Watch table, snapshot arena, hook pool, scope table | per 02 | `analysis/*` | START step 4 | `analysis/*` | before NP tree | |
| Flight recorder | 32 KiB per CPU | `core/flight.c` | step 5 | same | after DISABLED | Included in the bugcheck dump |
| Event ring | `ring_records` x 64 B | `core/ev_ring.c` | step 5 | same | after DISABLED | |

Free order is the reverse of allocation. Nothing is freed while any CPU's state is not `DISABLED` or `ABSENT`.

### 5.4 Locking

| Lock or rule | Protects | Taken by | IRQL | Held across |
|---|---|---|---|---|
| `control_mutex` (KMUTEX) | session state, START/STOP, scope, arm/disarm, power transitions, NP and watch structure changes | IOCTL handlers, power callback, sync agent | PASSIVE | the whole operation including `KeIpiGenericCall` and affinity loops |
| `drain_mutex` | single consumer of event rings | DRAIN IOCTL | PASSIVE | one drain |
| none in root | | | | Root uses no lock. Shared root-visible data is lock-free (below) |
| Per-CPU ownership | `HV_VCPU` fields in section E and F | the owning CPU while in root | | |

Lock order: `control_mutex` is the outermost and the only lock that can be held while calling `KeIpiGenericCall` or the affinity loop. `drain_mutex` is never held while taking `control_mutex`. There is no spin lock anywhere.

Root-visible shared data and its protocol:
- Watch `ctl` word: 64-bit CAS (02 section 3.2). NP entries: aligned 64-bit stores; a tightening store is followed by the epoch protocol (5.6).
- `np_epoch`, `cfg_epoch`: `InterlockedIncrement64` (control plane or root). Reader loads, then acts (acquire).
- Event rings: single producer (owning CPU in root), single consumer (drain); head published with release; global `seq` by `InterlockedIncrement64`.
- `HV_CFG_EPOCH`: writer fills `cfg[(e+1)&1]`, then increments `cfg_epoch`; root reads `cfg[cfg_epoch&1]`. The control plane never rewrites the buffer root is reading: a second change waits for a SYNC round that proves every CPU has moved past the old epoch.
- `HV_VCPU.state`: see 5.1.

### 5.5 The shared nested-page tree (`HV_NP`)

One tree for the whole machine. Core owns the structure and algorithms; the backend format table owns bit layouts.

```c
typedef struct _HV_NP {
    u64   root_pa;                 /* PML4; identical EPTP / nested CR3 on every CPU */
    u64   root_value;              /* format->root_value(root_pa) */
    u64   coverage_bytes;          /* mapped extent; any access above is an unresolvable fault */
    HV_NP_PAGE_MAP pages;          /* PA -> VA for every table page we own (open addressing, built at START, read-only afterwards) */
    HV_NP_POOL     pool;           /* split_pool_pages free table pages; take index is control-plane only */
    const HV_NP_FORMAT *fmt;
} HV_NP;
```

**Coverage (I-F12, A-F11b-c).** `coverage = min(2^MAXPHYADDR, 2^48)` when 1 GiB leaves are usable: 2^18 leaf entries, about 2 MiB of PDPT pages. Without 1 GiB leaves, 2 MiB leaves cover `[0, 512 GiB)` only, and START refuses if any RAM range reported by `MmGetPhysicalMemoryRanges` ends above that. A GPA above coverage faults and is fatal (`HV_FATAL_NP_UNRESOLVED`), not a livelock. START also refuses if `CR4.LA57` is set on any CPU (A-F11d). Intel checks `VMX_EPT_CAP_1GB_PAGE`; AMD checks CPUID `8000_0001h` EDX[26].

**Memory types.** Intel: per 2 MiB/1 GiB span, the MTRR arithmetic (verified correct, I "checked" list, moved to `intel/mtrr.c`) decides WB/UC/...; a span with mixed types is split at build time into 4 KiB entries using an interval list instead of the current per-page scan (I-F25, 01b `ept_2mb_uniform`). AMD: cache bits zero (01c, medium confidence).

**Build.** Pure function `hv_np_build(plat, fmt, plan, ranges, &np)` at START. Leaves are RWX; no watches. The first VM entry sees an identity map with no restrictions, so a half-launched machine behaves like an unvirtualized one.

**Splits.** A 1 GiB or 2 MiB leaf is split only by the control plane (arm path), from the pool, building the 512-entry child table completely, then replacing the parent entry with one 64-bit store, then running the strict sync (5.6). Splitting in root is forbidden (A-F13). Pool exhaustion fails the arm call with `HV_ERR_NO_RESOURCES`.

**Hypervisor pages in the NP tree.** v1 maps them guest-accessible (as today, A-F19, I-F25). The hole list (VMCS/VMCB, host stack, host AS tables, NP tables) is carried in `HV_NP` from the start so stage 7 can unmap them without a layout change; an unmapped access then reports `HV_FATAL_HV_PAGE_TOUCHED`.

### 5.6 Making a change visible on every processor

**Tightening** (removing permission, splitting, changing watched PFNs, changing intercepts) takes one of two paths. Loosening needs neither: a stale more-restrictive entry causes a spurious fault that the state machine resolves ("stale, invalidate, retry", 02 section 3.3).

*Strict path (control plane, exact).* With `control_mutex` held at PASSIVE:
1. Perform the table stores (5.5 rules).
2. `InterlockedIncrement64(&np_epoch)`; if intercepts or filters changed, also `cfg_epoch`.
3. `KeIpiGenericCall(hv_sync_ipi, 0)`. The callback runs at IPI_LEVEL on every CPU simultaneously. It is in non-paged code, calls nothing, and does exactly: `if (g_hv.vcpus[idx]->state == RUNNING) asm_hv_call(SYNC, token)`. `asm_hv_call` is a CPUID (10.1), so it exits. The IPI interrupt itself is delivered into the guest (interrupts are not intercepted), which is what forces the exit on a CPU running pure compute.
4. In root, the SYNC service runs: `ops->np_flush(v, HV_FLUSH_THIS)`; `if (cfg_epoch changed) ops->cfg_apply(v, ...)`; `v->seen_np_epoch = epoch_loaded_before_the_flush`.
5. `KeIpiGenericCall` returns only after every CPU has run the callback, so on return no CPU holds a stale translation. The arm IOCTL then completes.

Rules: no strict sync while any CPU is not `RUNNING` (arm calls are refused outside session state `RUNNING`; START does its own all-CPU flush at commit). `KeIpiGenericCall` is documented for IRQL at most DISPATCH_LEVEL (memory); calling it at PASSIVE is the intended use.

*Lazy path (root, from an exit handler: the state machine's `ARMED <-> DIRTY` flips).* The handler stores the entry, increments `np_epoch`, then calls `ops->np_flush(v, HV_FLUSH_THIS)` and sets its own `seen_np_epoch` to the value it just produced. (**Reviewer:** this sentence said flush-then-increment and contradicted the *Ordering* paragraph below; the order below is the rule. Store before increment is what other CPUs depend on.) Every other CPU compares `seen_np_epoch` with `np_epoch` at the top of its next exit wrapper and flushes if different. A periodic sync agent (a system thread on a timer, default 2 ms target, timer API **unverified**) runs the strict path whenever `np_epoch` moved since the last strict sync, which bounds staleness by the agent period plus scheduling latency. The bound and the cases it affects are in 02 section 3.4 and are not repeated here.

*Ordering.* Store the entry, then increment the epoch (the interlocked increment is a full barrier on x86), then flush. A reader loads the epoch before its flush and stores that value as `seen_np_epoch`, so an increment that races with the flush is seen again next time.

*Intel flush.* `INVEPT` single-context for the shared EPTP. When VPID is on, a permission change in EPT needs no INVVPID (EPT combined mappings are invalidated by INVEPT; memory). *AMD flush.* Set `tlb_control` to flush this ASID before the next `VMRUN` and reset it to `DO_NOTHING` after the entry, instead of leaving it set forever (01c `vmcb_setup_intercepts`, "never reset"). The VMCB clean bit for NP is cleared on every change.

*Forced exit "kick" on AMD without a preemption timer.* There is none; the IPI plus the sync agent is the mechanism, the same as Intel without the preemption timer.

---

## 6. Host environment

### 6.1 Private host address space (D3)

Root runs on CR3 = `g_hv.host_as.cr3`, built at START at PASSIVE by `host_as.c` using the pure builder `hv_pt_build` (tested in user mode).

**Why not System CR3 and why not a minimal private map.** System CR3 gives the right kernel upper half but no way to map arbitrary physical memory in root (02 section 8.2 left this open), and modifying Windows' own PML4 page is out. A minimal private map (only our image and stacks) would need the devirtualize tail to switch to a guest CR3 while running on a stack and code that the guest CR3 cannot see. Copying the upper half solves that: every kernel VA the root code or the tail needs is valid under both CR3 values.

**Construction.**
1. In `DriverEntry`, capture `g_hv.system_cr3`: `KeStackAttachProcess(PsInitialSystemProcess)`, `__readcr3()` masked to bits 51:12, detach. This is the kernel-mode root of the System process (with KVA shadow on, a CR3 read in kernel mode while attached gives the kernel root; **unverified**).
2. Read the System PML4 page with `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` (no mapping of arbitrary RAM).
3. Allocate one PML4 page `P`. Copy entries 0x100..0x1FF from the System PML4 verbatim. This shares the System PDPT pages, so later changes below the PML4 level in the kernel (pool growth, new driver images) are visible to root automatically, as for any process. Entries 0x000..0x0FF are left empty: no user half, so root can never touch a user address (SMAP/SMEP behaviour is moot).
4. **Reviewer: changed.** K and L are fixed slots in the *lower* half of the private PML4, not "the first two free upper-half slots". K = indexes 0x080..0x0FF (`K_BASE = 0x0000_4000_0000_0000`, covers PA below 2^46). L = index 0x001 (`L_BASE = 0x0000_0080_0000_0000`). Index 0x000 and 0x002..0x07F stay empty, so a NULL or small-offset dereference in root still faults. All K and L entries are supervisor (U/S = 0), NX, non-global; SMEP and SMAP act on the U/S bit, not on the address, so host `CR4.SMEP/SMAP` do not interfere. START refuses (`HV_ERR_CAP_UNAVAILABLE(HOST_DIRECT_MAP)`) if any RAM range ends at or above 2^46. Reasons: (a) whether System has any zero entry in 0x100..0x1FF is unverified (some Windows builds may pre-populate the whole kernel half), and a design that needs two free slots would then fail START on every machine; (b) a slot that is free at START can be populated by Windows later, and the drift audit below had no answer for a collision; (c) nothing in the lower half belongs to Windows in this PML4, so there is nothing to collide with. This supersedes the phrase "no user half" in step 3: there are no *user* mappings, but the lower half is used. Slot K holds the physical direct map. Slot L holds the host stacks.
5. **Direct map (slot K).** For every range returned by `MmGetPhysicalMemoryRanges`, rounded outward to 2 MiB, map `K_BASE + pa` to `pa` with 2 MiB leaves, supervisor, RW, NX, not global, caching per PAT index 0 (WB with the default PAT). MMIO is not mapped. `hv_host_read_phys(pa, dst, len)` bounds-checks `[pa, pa+len)` against a sorted range table and copies from `K_BASE + pa`; an unmapped range returns failure and zero-fills. Hot-added memory is not supported (refused by the processor-change callback, 9.5). A RAM page that Windows maps WC/UC elsewhere is read here as WB: an attribute alias that is acceptable for reads of normal memory and is a known caveat (**unverified** in practice).
6. **Host stacks (slot L).** For each CPU, map the stack's physical pages at a slot-L VA with 4 KiB entries, leaving the lowest page not-present (guard) and one not-present page between consecutive CPUs. A stack overflow in root is a `#PF` into the private IDT (6.3), which reaches `hv_root_fatal(ROOT_FAULT)` on the IST stack.
7. `host_cr3 = pml4_pa` with PCID field 0 and bit 63 clear (flush semantics).

**Drift audit.** The sync agent calls `hv_host_as_audit()` periodically (default every 1 s): compare private entries 0x100..0x1FF with the System PML4 (read via `MmCopyMemory`). A new non-zero System entry that is zero in the private PML4 is copied in (a not-present to present change needs no invalidation; memory). A changed non-zero entry emits `EV_DIAG(HOSTAS_DRIFT)` and, because global TLB entries could be stale, requests a strict sync that includes a CR4.PGE toggle on each CPU in the SYNC service. Whether Windows ever populates PML4 entries lazily after boot is **unverified**; root uses only addresses that were mapped at START (everything we allocate then), so a late population cannot affect root.

**Image residency.** The driver's code and data are in non-pageable sections: no `PAGE`/`INIT`/`PAGEDATA` section holds anything reachable from root. T enforces it by listing the sections of ROOT objects in the manifest check. HVCI or any configuration that makes driver text non-executable by us is refused at START (it also precludes our hypervisor).

### 6.2 Host stack layout

Per CPU, one contiguous physical allocation of `HV_HOST_STACK_PAGES` = 9 pages (36 KiB). Page 0 is the guard; pages 1..8 are the stack (32 KiB). Top of the stack holds an `HV_HOST_TOP` block:

```c
typedef struct _HV_HOST_TOP { HV_VCPU *v; u64 aux; } HV_HOST_TOP;   /* 16 bytes; aux = VMCB PA on AMD, 0 on Intel */
```

`HOST_RSP` (Intel VMCS field; AMD loop entry value) is the address of that block, 16-byte aligned. At the first instruction of root, `[rsp]` is the VCPU pointer and `[rsp+8]` is `aux`. Nothing else is needed to find the CPU (8.2). The stack is painted with a pattern at creation in checked builds; the watermark is reported at unload.

Allocation stays with `host_cpu.c`; `vmcs_alloc` no longer allocates a stack (the double allocation of I-F8 cannot recur because the backend never allocates host stacks).

### 6.3 Host descriptor tables and root faults

Per-CPU private GDT, IDT and TSS in the one-page `HV_HOST_CPU` image (kernel VA).

- **GDT.** Entries are placed at the same selector numbers as the guest's kernel CS, SS and TR captured at launch (on current Windows these are 0x10, 0x18, 0x40; **unverified**, so read them live): `[cs>>3]` 64-bit code DPL 0, `[ss>>3]` data DPL 0, `[tr>>3]` available 64-bit TSS (16 bytes). Reason: if an NMI lands in the window of the devirtualize tail (9.3) after the guest GDT is installed but before `iretq`, the interrupt frame carries our CS/SS selector values, and `iretq` back through the guest GDT finds a valid code and stack segment.
- **TSS.** `IST1` points to the per-CPU fault stack (2 pages, plain kernel VA, valid under any CR3).
- **IDT.** 256 gates, all `IST=1`, all to per-vector stubs in `x86/asm_common.asm` that normalize the frame (push a dummy error code where the CPU pushes none, push the vector) and jump to `asm_root_fault_common`.
  - Vector 2 (NMI): `asm_root_nmi`: `lock inc [v->pending_root_nmi]` and `iretq`. This is the only non-fatal stub apart from the safe-MSR fixup.
  - Vector 13 (#GP) and 14 (#PF): first test whether the faulting RIP lies in the **fixup table** (`hv_rdmsr_safe`, `hv_wrmsr_safe`, and nothing else). If so, set the result register to failure and resume at the fixup address (this is what makes pass-through MSR access safe, I-F10, A-F10e).
  - Everything else: save all GPRs and the interrupt frame into `v->crash`, then call `hv_root_fatal(ROOT_FAULT, vector, error_code, cr2)` on the IST stack.
- **Reviewer: changed (bug in the original).** The stubs must NOT find `v` through GS. The devirtualize tails (9.3) run for many instructions with the private IDT still loaded and the *guest* GS base already restored (Intel: from `mov gs` until `lidt`; AMD: a fault after `vmload`). An NMI or fault there would execute `lock inc gs:[pending_root_nmi]` against the Windows KPCR (silent corruption) or against base 0 (`#PF` inside the NMI stub). Under a parent every `wrmsr` in that window can be an L0 exit, so the window is microseconds wide, not nanoseconds. Rule: each IST stack is its own power-of-two sized, size-aligned block (8 KiB at an 8 KiB boundary) whose top 16 bytes hold `{ HV_VCPU *v; u64 magic }`. A stub computes `top = (rsp | (HV_IST_SIZE-1)) - 15`, checks `magic`, and only then uses `v`. If the magic is wrong (the CPU was on a foreign TSS, see next bullet) the stub goes straight to the last-resort path of 11.3 step 6. The host GS base is still set to `v` (Intel `HOST_GS_BASE`; AMD `wrmsr` in the host entry), as a debugger aid only. No root code, C or assembly, reads GS.
- **Reviewer: added.** Three IST stacks per CPU, not one: IST1 for faults, IST2 for NMI (vector 2), IST3 for `#DF` (8) and `#MC` (18). With one shared IST an NMI that arrives while the fatal path is running on IST1 pushes its frame at the IST1 top and destroys the fatal path's own frames. The per-CPU allocation table (5.3) grows from 2 pages to 3 x 8 KiB.
- **Reviewer: added (AMD).** Between `#VMEXIT` and `vmload host`, and between `vmload guest` and `VMRUN`, TR is the guest's, so a fault there switches to an IST stack of the *Windows* TSS and the magic check above fails. GIF = 0 excludes NMIs in those windows; only a fault in our own few instructions can reach it, and the outcome is the last-resort reset. The AMD owner keeps those windows free of memory operands other than the host stack.

NMI policy by vendor. Intel: NMI exiting is on and virtual NMIs are used when the capability allows; an NMI in non-root becomes an exit and is re-injected by the backend. An NMI that arrives while already in root goes through the private IDT stub above and is injected at the next entry (8.3 step 7). AMD: with GIF=0 an NMI in root is held by hardware and delivered by the guest on the next VMRUN; nothing is lost and nothing needs counting. If the capability for virtual NMIs is missing on Intel, START refuses (the alternative, dropping NMIs, is not acceptable).

### 6.4 CET and other state root does not manage

v1 refuses START when `CR4.CET` is set on any CPU (`HV_REFUSE_CET_ACTIVE`). The setjmp-free launch in 7.2 would need guest SSP/ISST set from `rdsspq` at stub entry, and root code would need `CR4.CET` cleared with the load-CET-state controls (Intel) or host state (AMD). Both are cheap to add later and need hardware to test; the refusal is the safe v1. Same for PKRS and supervisor shadow stacks (01b N-6, unverified need). Root-mode code is built for baseline SSE2 only and never executes x87, MMX, AVX, XSAVE-managed or PKU instructions, so guest FPU/AVX state outside XMM0-5/MXCSR is never touched.

### 6.5 Rules for ROOT code (checked)

1. No call to any function outside ROOT objects and compiler intrinsics. `memcpy/memset/memcmp/memmove` are provided by `core/rootlib.c` (`rep movsb`/`stosb`) and replace the library versions for our objects.
2. No allocation, no free, no `Dbg*`, no `KeBugCheckEx`, no `Ke*`/`Mm*`/`Ex*`/`Io*`/`Ps*`/`Rtl*` call, no SEH (`__try`), no floating point.
3. No guest pointer is dereferenced. Guest memory is read only through `hv_host_read_phys` and `gva_walk` with that callback.
4. Compiled with `/GS-` (a failed cookie check traps through the fast-fail path onto the private IDT), `/guard:cf-` (no CFG dispatch call on the host stack), `/arch:SSE2`, `/kernel`, and `/Qspectre` as the project decides (a performance question).
5. Indirect calls are allowed only through `const` tables (`g_hv_ops_*`, `HV_ANALYSIS_OPS`, `HV_NP_FORMAT`).
6. Root asserts are always on in every build: `HV_ASSERT(c)` expands to `if (!(c)) hv_root_fatal(v, HV_FATAL_ASSERT, __LINE__, 0, 0)`.

---

## 7. Launch protocol

### 7.1 Session START (control plane)

Executed in the IOCTL thread at PASSIVE with `control_mutex` held. Nothing is written to the machine until step 6.

| Step | Where | Action | On failure |
|---|---|---|---|
| 1 | P | Require `session == PROBED`. Snapshot `N = KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS)`; require `N <= HV_CPU_HARD_LIMIT` (1024) and `N == probe-time count` (hot-add veto). Set `session = STARTING` | `HV_ERR_WRONG_STATE`, `HV_ERR_TOO_MANY_CPUS`, `HV_ERR_CPU_COUNT_CHANGED`; nothing allocated |
| 2 | P, each CPU | Affinity loop: `ops->probe_cpu`. Intersect features; require every required feature on every CPU; compare `refusal` masks | `HV_ERR_CPU_MISMATCH(cpu)` or the refusal reason (`ALREADY_IN_USE`, `CET_ACTIVE`, `LA57_ACTIVE`, `LOCKED_OFF`, `FORCED_CONTROL`); nothing allocated |
| 3 | P | `ops->plan`: pure; chooses enabled features, NP coverage and leaf size, VPID/ASID, intercept set, foreign hypercall policy | `HV_ERR_CAP_UNAVAILABLE(feature)` |
| 4 | P | Allocate global objects in this order: hypercall token and leaf (CNG random; **unverified** link details), host AS (6.1), `be_global`, NP tree and pool, analysis tables | free in reverse; `HV_ERR_NO_RESOURCES` |
| 5 | P | For each CPU: `HV_VCPU`, host stack and descriptors (`host_cpu.c`), flight recorder, ring, then `ops->cpu_create` | free everything allocated so far, reverse; `HV_ERR_NO_RESOURCES` |
| 6 | D, each CPU, affinity loop | `ops->cpu_enable(v)`; `v->state = ENABLED`. After this step every CPU is ready but none is virtualized | `ops->cpu_disable` on every ENABLED CPU, free, `session = PROBED` |
| 7 | D, each CPU, in index order | `hv_cpu_launch(v)` (7.2); `v->state = RUNNING` on return | rollback (7.5) |
| 8 | P | Commit: strict sync with `HV_FLUSH_ALL` on every CPU (INVEPT all-context, INVVPID all or ASID flush; I-F15), verify each CPU answers PING with the session signature, `session = RUNNING` (release store) | rollback |

Two-phase enable/launch (steps 6 and 7) means the common failures (VMX busy, feature control locked, SVME in use) are found before any CPU is virtualized.

### 7.2 One CPU: from Windows to Windows-as-guest, returning once

The thread has group affinity to the target CPU and runs at DISPATCH_LEVEL (`KeRaiseIrql`) after `cpu_enable`. `hv_cpu_launch(v)` is plain C:

```c
HV_STATUS hv_cpu_launch(HV_VCPU *v)            /* DISPATCH_LEVEL, interrupts enabled on entry, on v's CPU */
{
    v->state = LAUNCHING;
    HV_STATUS s = (HV_STATUS)asm_hv_launch(v);  /* returns exactly once: success (as guest) or failure (still host) */
    if (s == HV_OK) { /* we are now the guest */ v->state = RUNNING; }
    else             { v->launch_status = s; v->state = ENABLED; }   /* cpu_disable is the caller's job */
    return s;
}
```

`asm_hv_launch(v)` in `x86/asm_common.asm`, `PROC FRAME` with unwind data. Windows x64 calling convention; `RCX = v`; `RSP mod 16 == 8` on entry.

```
; --- 1. capture the caller's state; this is the whole "setjmp" ---
pushfq                              ; caller RFLAGS, IF normally 1 (kept for the guest)
cli                                 ; from here to the first guest instruction no interrupt can alter captured state
push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; push r15   ; 9 qwords total => RSP mod 16 == 0
sub  rsp, 0B0h                      ; XMM6..XMM15 (160 B) + MXCSR slot (16 B); RSP stays 16-aligned
movaps [rsp+00h], xmm6 ... movaps [rsp+90h], xmm15 ; stmxcsr [rsp+0A0h]
; resume_rsp := RSP here (the value the caller's frame has been reduced to)
mov  [rcx+V_LAUNCH_RESUME_RSP], rsp
lea  rax, asm_hv_launch_resume
mov  [rcx+V_LAUNCH_RESUME_RIP], rax
mov  rax, [rsp+0B0h+64]             ; the pushed RFLAGS
mov  [rcx+V_LAUNCH_RFLAGS], rax
; guest GPR image: nonvolatile registers as they were at entry; volatile ones are dead; RAX := 0 (HV_OK)
mov  [rcx+V_LAUNCH_GPR+RBX], rbx ... (rbp, rsi, rdi, r12..r15); rcx..r11 := 0; rax := 0
mov  [rcx+V_LAUNCH_GPR+RSP], rsp    ; informational
; --- 2. program and enter ---
sub  rsp, 20h                       ; shadow space; RSP still 16-aligned
call hv_launch_dispatch             ; C: v->ops->cpu_launch(v, &v->launch); returns only on failure; RAX = HV_STATUS
add  rsp, 20h
jmp  common_epilogue

; --- 3. the guest enters HERE, with RSP = resume_rsp and all nonvolatile GPRs restored by the VMCS/VMCB-independent launch image ---
asm_hv_launch_resume:
common_epilogue:                    ; EAX = status (0 for the guest; error code for a failed launch or an abort)
movaps xmm6.., ldmxcsr [rsp+0A0h]
add  rsp, 0B0h
pop  r15; pop r14; pop r13; pop r12; pop rdi; pop rsi; pop rbp; pop rbx
popfq                               ; same RFLAGS the caller had (IF back to its old value)
ret
```

Why this returns exactly once. There is no code path that re-executes the captured prefix. The failure path (`cpu_launch` returned) and the success path (guest resumes at `asm_hv_launch_resume`) both end in the same epilogue, with EAX carrying the status. A local variable of the caller is never re-read as guest, because the guest does not return into the C function that called `cpu_launch`; it returns into the frame of `asm_hv_launch` that was captured, with the registers the C caller expected.

Why the stack is safe. Everything `cpu_launch` and its callees push is below `resume_rsp`. The guest later resumes at `resume_rsp` and overwrites that dead area. Nothing above `resume_rsp` is touched by the C call chain. The XMM6..15 values are reloaded from the stub's own save area, so the guest's non-volatile XMM state equals the caller's even though C code may have used those registers.

What the guest sees after the first entry: `RIP = asm_hv_launch_resume`, `RSP = resume_rsp`, `RFLAGS = launch.rflags & ~(RF|VM|TF)` with bit 1 set, `RAX = 0`, all other GPRs per the image.

### 7.3 Intel: `vmx_cpu_launch(v, lf)`

Runs at DISPATCH_LEVEL with IF=0 (set by the stub), on the target CPU, VMXON already executed by `cpu_enable`. Order (all VMWRITEs are checked; a failed write returns `HV_ERR_VMWRITE` with the field encoding in `v->launch_status` detail):

1. `VMCLEAR`, `VMPTRLD` the VMCS (already done in `cpu_enable`; repeated is harmless and removes ordering assumptions).
2. **Host state.** `HOST_CR0` = live CR0, `HOST_CR4` = live CR4 (VMXE already set), `HOST_CR3` = `g_hv.host_as.cr3` (I-F3), `HOST_RSP` = address of `HV_HOST_TOP` (slot-L alias, 6.2), `HOST_RIP` = `asm_vmx_exit_entry`, `HOST_CS/SS/DS/ES/FS/GS` = private selectors (RPL 0, TI 0), `HOST_TR_SELECTOR` and `HOST_TR_BASE` = private TSS, `HOST_GDTR_BASE`/`HOST_IDTR_BASE` = private tables, `HOST_FS_BASE` = 0, `HOST_GS_BASE` = `v`, `HOST_SYSENTER_*` = live values, `HOST_PAT`/`HOST_EFER` = live (with the matching exit controls). On a CPU with CET, START has already refused (6.4).
3. **Guest state.** Live CR0/CR3/CR4/DR7/RFLAGS(from `lf`)/DEBUGCTL/PAT/EFER, all segment selectors, bases, limits (LSL), access rights (LAR, with the unusable bit when LAR fails: 01b `vmcs_segment_access_rights`), GDTR, IDTR, SYSENTER MSRs, `GUEST_RIP = lf->resume_rip`, `GUEST_RSP = lf->resume_rsp`, activity state active, interruptibility 0, pending debug 0, VMCS link pointer all-ones. `HV_ASSERT_LAUNCH(resume_rip != 0 && resume_rsp != 0)` (always on; I-F1).
4. **Controls** from `plan` per 12.2 (required vs optional table), composed through `vmx_adjust_controls`; any requested control that does not survive and is required fails here with the control name. EPTP from `g_hv.np.root_value`. VPID = 1 when planned, else control off. MSR bitmap PA. CR4 guest/host mask and shadow for VMXE (guest reads VMXE as 0, I-F19). Exception bitmap, CR3-load exiting, MTF per `plan.intercept_set`. XSS exiting bitmap is written only when ENABLE_XSAVES survived (01b N-4).
5. `INVEPT` all-context and `INVVPID` all-context (I-F15), results checked.
6. Call `asm_vmx_vmlaunch(&lf->gpr)`:

```
asm_vmx_vmlaunch(rcx = GUEST_REGISTERS *regs):
  push rbx; push rbp; push rsi; push rdi; push r12; push r13; push r14; push r15
  mov  rax, rcx
  mov  rcx,[rax+RCX]; mov rdx,[rax+RDX]; mov rbx,[rax+RBX]; mov rbp,[rax+RBP]; mov rsi,[rax+RSI]; mov rdi,[rax+RDI]
  mov  r8..r15,[rax+...]; mov rax,[rax+RAX]        ; guest RAX = 0
  vmlaunch                                         ; success: never returns here; guest RIP/RSP/RFLAGS come from the VMCS
  ; failure only (VMfailInvalid CF=1, VMfailValid ZF=1): RSP is untouched
  setc/setz -> eax = 1 or 2
  pop r15 .. pop rbx
  ret                                              ; back into vmx_cpu_launch, which reads VM_INSTRUCTION_ERROR and returns HV_ERR_VMLAUNCH
```

If `vmlaunch` fails inline, the CPU is still Windows on the Windows stack with VMX on; `cpu_launch` returns the status, the stub's epilogue returns it, `hv_cpu_launch` records it. A VM-entry failure after the checks (exit reason with bit 31 set) arrives in root through `asm_vmx_exit_entry` and is handled by the abort-launch rule (7.5).

### 7.4 AMD: `svm_cpu_launch(v, lf)` and `asm_svm_host_entry`

Runs at DISPATCH_LEVEL with IF=0, EFER.SVME=1, `VM_HSAVE_PA` set (by `cpu_enable`).

C part (`amd/svm_launch.c`):
1. Fill the VMCB control area: intercept words (VMRUN mandatory; CPUID; VMLOAD, VMSAVE, CLGI, STGI, SKINIT, SHUTDOWN; MSR_PROT with the MSRPM; exceptions per plan; CR3 write when planned); `np_enable = 1`, `n_cr3 = np.root_value`; ASID = `plan.asid_or_vpid`; `tlb_control = FLUSH_THIS_GUEST` for the first entry only; `vintr = 0` (A-F6: `V_INTR_MASKING` off, so guest IF gates physical interrupts); `iopm_base_pa` valid and IOIO_PROT off; clean bits 0 (A-F19).
2. Fill guest state from live registers: ES/CS/SS/DS selector, 12-bit attribute (`vmcb_pack_seg_attr`, AVL/L/D/B/G at bits 8..11, A-F2), limit, base; GDTR, IDTR; CR0/CR2/CR3/CR4; DR6/DR7; EFER with `SVME` forced to 1 (VMRUN consistency check) and the real value kept in `be->efer_shadow` (10.3); G_PAT; DBGCTL; `CPL = 0`; `RFLAGS`, `RIP = lf->resume_rip`, `RSP = lf->resume_rsp`, `RAX = 0` from `lf`.
3. `asm_vmsave(vmcb_pa)` into the guest VMCB: stores the live FS/GS/TR/LDTR, `KernelGsBase`, STAR, LSTAR, CSTAR, SFMASK and SYSENTER state exactly as Windows has it now (replaces the hand-filled FS/GS/TR/LDTR, A-F7c).
4. Copy `lf->gpr` into `v->be->guest_gpr` (the register image the loop loads before the first `VMRUN`; A-F3, A-F4: one struct, `HV_LAUNCH_FRAME`, used by both vendors).
5. Fill the host VMCB later (inside the host entry).
6. Call `asm_svm_host_entry(v)`; it does not return to this function on success or failure of the first `VMRUN`.

`asm_svm_host_entry(rcx = v)`, never returns. Interrupts are off (`cli` from the launch stub); GIF handling is explicit:

```
  clgi                                     ; GIF=0: NMI/INIT/SMI held pending by hardware until the first VMRUN
  cld
  ; Reviewer: added. Host CR0 is whatever is live at VMRUN and is restored at every #VMEXIT. Root executes movaps/stmxcsr,
  ; so CR0.TS and CR0.EM must be clear in the HOST value (the guest value is already captured in the VMCB and is unaffected):
  ;   mov rax, cr0 ; and rax, NOT (CR0_TS OR CR0_EM) ; mov cr0, rax
  ; svm_cpu_launch also asserts CR4.OSFXSR and CR4.OSXMMEXCPT are set (the Intel backend checks the same for HOST_CR0/CR4).
  mov  cr3, [rcx+V_HOST_CR3]               ; private PML4. We are still on the Windows stack and executing kernel text; both are kernel VAs present in the private map
  mov  rsp, [rcx+V_HOST_RSP]               ; slot-L alias of the host stack top; [rsp]=v, [rsp+8]=vmcb_pa (set at create)
  lgdt [rcx+V_HOST_GDTR]; lidt [rcx+V_HOST_IDTR]
  ; reload CS through a far return; SS/DS/ES with the private data selector; ltr private TR (descriptor is "available")
  ; FS/GS: load null, then wrmsr FS_BASE=0, GS_BASE=v, KERNEL_GS_BASE=0 (null-selector loads treat the base differently on the two vendors; do not rely on it)
  mov  rax, [rcx+V_HOST_VMCB_PA]
  vmsave                                   ; capture the private FS/GS/TR/LDTR/KGS/syscall MSR state into the host VMCB
  ; ---- loop ----
.enter:
  ; guest GPRs except RAX/RSP/RIP (those are in the VMCB) are loaded from the image g = v->be->guest_gpr,
  ; with v read from [rsp] into a scratch register first and RCX loaded last
  mov  rax, [rsp+8]                        ; guest vmcb PA
  vmload                                   ; guest FS/GS/TR/LDTR/KGS/STAR/LSTAR/CSTAR/SFMASK/SYSENTER
  vmrun                                    ; GIF becomes 1 for the guest (memory); #VMEXIT clears it again
  ; ---- after #VMEXIT: hardware has restored host RSP, RIP, CR3, GDTR, IDTR, CS/SS/DS/ES, EFER, CR0/CR4, RFLAGS from HSAVE. All other GPRs hold guest values. Do not trust RAX.
  mov  rax, [rsp+8]
  vmsave                                   ; write the guest's FS/GS/... back to the VMCB (they may have changed)
  sub  rsp, 110h                           ; 20h shadow + F0h HV_EXIT_FRAME
  store rcx,rdx,rbx,rbp,rsi,rdi,r8..r15 -> frame.gpr; store XMM0..5 and MXCSR -> frame; ldmxcsr default 1F80h
  mov  rax, <host VMCB PA>                 ; from v->be->host_vmcb_pa, reached through [rsp+110h]
  vmload                                   ; private FS/GS/TR/LDTR/KGS/MSRs
  mov  rcx, [rsp+110h]                     ; v
  lea  rdx, [rsp+20h]                      ; frame
  call svm_exit_dispatch                   ; reads/writes the guest RAX in the VMCB through frame.gpr.rax
  test eax, eax
  jnz  .devirt
  restore XMM0..5, MXCSR, GPRs from frame; add rsp, 110h
  jmp  .enter
.devirt:                                   ; svm_exit_dispatch has filled v->devirt (9.3)
  jmp  asm_svm_devirt_tail
```

The host VMCB PA is read from the VCPU, so no RAX-after-exit assumption is made. Whether RAX holds the host value after `#VMEXIT` is **unverified** (KVM re-pops it; memory), which is why the loop reloads it from the stack.

First `VMRUN` failure (`SVM_EXIT_INVALID`, exit code -1) arrives in `svm_exit_dispatch` as an exit before `first_entry_done`; 7.5 handles it by the abort-launch rule: resume Windows at `asm_hv_launch_resume` with a failure status. No separate error-return protocol exists for the host entry.

### 7.5 Failure and rollback

**Abort-launch.** If `v->first_entry_done == 0` when the exit wrapper sees a VM-entry failure (Intel exit reason bit 31 / AMD `SVM_EXIT_INVALID`), the failure is the launch's. The backend gathers the guest image from the VMCS/VMCB (which still hold exactly the Windows state captured at launch) and calls `devirt(v, rax = HV_ERR_VMLAUNCH or HV_ERR_VMRUN)`. The devirtualize tail (9.3) resumes at `asm_hv_launch_resume`, the stub epilogue returns the status to `hv_cpu_launch`. This is the same code that handles UNLOAD; there is no second return protocol.

**Rollback after CPU k fails to launch** (session step 7):
1. CPUs 0..k-1 are `RUNNING`: UNLOAD each, sequentially (9.2). A CPU that does not answer with the signature is marked `FAULTED`.
2. CPU k: if `ENABLED` call `cpu_disable`.
3. CPUs k+1..N-1 (`ENABLED`): `cpu_disable`.
4. If every CPU is `DISABLED`: free in reverse (5.3), `session = PROBED`, return `HV_ERR_LAUNCH_FAILED` plus a report `{cpu, status, vendor detail}`.
5. If any CPU is `FAULTED`: `session = FAULTED`, memory retained, `DriverUnload` stays cleared (9.4), return `HV_ERR_ROLLBACK_FAILED`. A leak is chosen over freeing memory a CPU may still exit into.

Launch is serialized per CPU; there is no parallel launch, so at most one CPU is ever in a transitional state.

### 7.6 Invariants checked at the end of a successful START

Every CPU `RUNNING`; every CPU answers PING with `signature(token, cpu_index)`; every CPU's `seen_np_epoch == np_epoch`; `fatal_cpus == 0`; flight recorders non-empty; CR3 of a freshly spawned probe thread differs from `host_cr3` (sanity that root does not depend on the caller's CR3). A failure of any of these rolls back.

---

## 8. Exit path

### 8.1 Frame, registers, XMM

Both vendors build an `HV_EXIT_FRAME` (4.3) on the host stack: GPRs, XMM0..5 and MXCSR. Only XMM0..5 are volatile in the Windows x64 ABI; C code in root preserves XMM6..15 by the ABI on return, and root code never uses AVX or x87, so nothing else needs saving (I-F16, A-F7e). MXCSR: the stub stores the guest value and loads the default (0x1F80) before calling C, because an unmasked guest exception mask would turn an SSE instruction in root into `#XM`. The stub also executes `cld` (DF may be set by the guest). RFLAGS in root is architecturally reset (Intel: bit 1 only; AMD: the host RFLAGS from HSAVE, IF=0 since the loop ran `cli`).

Frame size is `0x110` including the 32-byte shadow area: `RSP` at the `call` is `HOST_RSP - 0x110`, 16-byte aligned, because `HOST_RSP` is 16-byte aligned and `0x110` is a multiple of 16.

### 8.2 Finding the per-processor structure

`v = ((HV_HOST_TOP *)HOST_RSP)->v`. On Intel `HOST_RSP` is a fixed VMCS value, so the exit stub finds `[rsp]` on entry. On AMD the hardware restores host RSP at `#VMEXIT`, so `[rsp]` is the same location. No `KeGetCurrentProcessorNumberEx`, no KPCR, no GS use, no table lookup, no assumption about guest GS or the guest's CR3 (I-F9 NULL deref, A-F7b). `hv_current_vcpu` is deleted. The dispatcher asserts `v->magic == 'HVCP'` and `v->index` is in range before anything else; a mismatch is a fatal with a pointer to the stack top for the dump.

### 8.3 Intel exit entry and wrapper

`asm_vmx_exit_entry` (`HOST_RIP`), `PROC FRAME`:

```
  ; RSP = HOST_RSP; IF=0; CR3, GDT, IDT, TR, segments, GS base are the private ones (loaded by hardware from the VMCS host state)
  sub  rsp, 110h
  mov  [rsp+20h+GR_RAX], rax ... store rcx,rdx,rbx,rbp,rsi,rdi,r8..r15
  movaps [rsp+20h+80h+0*16], xmm0 ... xmm5 ; stmxcsr [rsp+20h+0E0h] ; mov dword [tmp],1F80h ; ldmxcsr [tmp] ; cld
  mov  rcx, [rsp+110h]                 ; v
  lea  rdx, [rsp+20h]                  ; frame
  call vmx_exit_dispatch               ; EAX: 0 = resume, 1 = devirt (image filled)
  test eax, eax
  jnz  asm_vmx_devirt
  ldmxcsr / movaps back ; mov rax..r15 from frame (RSP excluded)
  add  rsp, 110h
  vmresume
  ; reached only if VMRESUME failed (VMfailInvalid or VMfailValid)
  mov  rcx, [rsp]                      ; v
  call vmx_resume_failed               ; hv_root_fatal(RESUME_FAILED, VM_INSTRUCTION_ERROR, ...). Does not return
```

`vmx_exit_dispatch(v, frame)` (C, `intel/vmx_exit.c`), in order:

1. `v->frame = frame; v->stats.exits++`; `HV_ASSERT(v->magic == 'HVCP')`; invalidate the field cache (all fields stale).
2. Epoch check: `if (v->seen_np_epoch != hv_epoch_read()) { ops->np_flush(v, THIS); v->seen_np_epoch = e; }` and the same for `cfg_epoch` (5.6).
3. Read the exit reason (one VMREAD, cached). If bit 31 (VM-entry failure) is set: apply the abort-launch rule when `!first_entry_done`; otherwise `hv_root_fatal(ENTRY_FAILURE, reason, qualification, rip)`. Set `first_entry_done`.
4. Basic reason to `HV_EXIT_CLASS`; decode into `v->exit` (qualification, instruction length when architecturally defined for this reason, GPA/GLA for EPT violations, MSR index from `RCX`, CR3 value, exception vector and error code). Unknown basic reason: `hv_root_fatal(UNKNOWN_EXIT, reason, qualification, rip)` (I-F9, A-F19; 8.9).
5. Read the vectoring information (cached): `HVXF_VECTORING_VALID` if set. Rule in 8.5.
6. `hv_flight(...)` begin record; `a = hv_core_exit(v, &v->exit)`.
7. Apply: `ADVANCE` -> `advance_rip` (8.6); `RETRY` -> nothing; `INJECTED` -> already queued; `STEP` -> MTF armed; `DEVIRT` -> return 1.
8. Pending root NMI: if `v->pending_root_nmi` and no event queued and guest not NMI-blocked, queue a virtual NMI and decrement; if queued-event conflict or NMI-blocked, request the NMI-window exit (virtual-NMI mode).
9. Re-injection per 8.5, EPT-violation NMI-unblocking bit (set interruptibility bit 3 when `HVXF_NMI_UNBLOCKED`, I-F17).
10. Flush dirty cached fields with checked VMWRITEs; return 0.

**Field cache (A9).** `vmx_fields.c` keeps `u64 val[N]; u64 valid_mask; u64 dirty_mask` for the dozen fields touched per exit (RIP, RSP, RFLAGS, exit reason, qualification, instruction length, interruptibility, interruption info, error code, GPA, GLA, entry interruption-info fields). `vmx_get(v, F)` reads on first use; `vmx_set(v, F, x)` marks dirty; step 10 writes only dirty fields. Under a nested parent without VMCS shadowing every VMREAD/VMWRITE can itself be an L0 round trip (01b, unverified), so the count per exit matters. In root, a failing VMREAD or VMWRITE is fatal with the field encoding and the VM-instruction error (01b `vmcs_read` returning 0 on failure is removed).

### 8.4 AMD exit wrapper

The loop in 7.4 is the exit entry. `svm_exit_dispatch(v, frame)` (C, `amd/svm_exit.c`):

1. As steps 1-2 of 8.3. Copy `vmcb->state_save.rax` into `frame->gpr.rax`.
2. Read `exit_code` (low 32 bits sign-extended compare for -1). `SVM_EXIT_INVALID` with `!first_entry_done` is the abort-launch rule; otherwise fatal with the full VMCB control area and state-save area copied into the crash record (A-F19).
3. Decode: NPF (EXITINFO2 = GPA, EXITINFO1 bits including 32/33 with the corrected meaning), MSR (EXITINFO1 bit 0 = write, index in RCX), CPUID, exceptions (`SVM_EXIT_EXCP_BASE + n`), SHUTDOWN (fatal, A-F19), nested-virt instructions (`HVX_NESTED_VIRT_INSN`), CR3 write when planned, everything else: fatal.
4. `EXITINTINFO` (`exit_intinfo`): `HVXF_VECTORING_VALID` if V is set. Rule in 8.5.
5. Call `hv_core_exit`; apply the action as in 8.3 step 7. `advance_rip` uses `nrip`; NRIPS is required at probe (A-F14), and `nrip == 0` on an instruction exit is fatal.
6. Copy `frame->gpr.rax` back into `vmcb->state_save.rax`. Reset `tlb_control` to `DO_NOTHING` unless a flush was requested.
7. Return 0 (resume) or 1 (devirt).

### 8.5 Re-injection of events that were being delivered

Rule, both vendors, applied after the core handler returns:

- If the exit was an **instruction exit** (CPUID, MSR, XSETBV, CR, VMX/SVM instruction), the vectoring information must be invalid: instruction exits occur at instruction boundaries, not during event delivery. If it is valid, `hv_root_fatal(EVENT_STATE, ...)`; this catches a backend decode bug.
- If the exit was a **nested-page fault or an intercepted exception**, and the vectoring information is valid, and the handler did not inject: copy the vectoring event to the entry-injection field. Intel: the interruption-information word with its error code (if the error-code-valid bit is set) and instruction length (for types 4, 5, 6). AMD: `exit_intinfo` into `eventinj`, error code included. The faulting instruction or delivery is retried by resuming without advancing RIP.
- If the vectoring information is valid and the handler also injected, `hv_root_fatal(EVENT_COLLISION, ...)`. In the current design no NP-fault or exception handler injects over a delivery in progress except re-injecting the same exception, which is the copy above.
- Intel: when the EPT-violation qualification reports NMI unblocking by IRET (bit 12, with virtual NMIs), set guest interruptibility bit 3 before resuming (I-F17). AMD has no equivalent in use (NMIs are not intercepted).
- An NMI queued for injection and a vectoring event are not both injectable: the NMI waits for an NMI-window exit (Intel) or is simply left pending in hardware (AMD).

### 8.6 Advancing RIP and the TF rule

`advance_rip(v)` does, in this order:
1. `RIP += ins_len` (Intel: from the exit; AMD: `RIP = nrip`).
2. Clear the STI/MOV-SS interrupt shadow (Intel interruptibility bits 0 and 1; AMD `int_shadow` bit 0). The skipped instruction completed, so its shadow expired (A-F14).
3. If `RFLAGS.TF` is set after the skip: Intel sets `PENDING_DBG_EXCEPTIONS.BS` (bit 14); AMD injects `#DB` with `DR6.BS` set (`DR6 |= 0x4000`) as a trap-class event at the new RIP (I-F18; the AMD handling mirrors what KVM does after skipping an emulated instruction, from memory). This makes a debugger that single-steps over `CPUID` see the step.

### 8.7 Single-step primitive

`HV_STEP_STATE { u8 active; u8 nrestore; u8 orig_tf; u8 pad; u64 start_rip; HV_STEP_RESTORE restore[8]; }`. A step is armed only by an exit handler that has just granted exactly the permissions needed for one retried instruction and recorded how to revoke each grant.

Rules:
- S1. `ops->step_arm` is available only with `HV_F_SINGLE_STEP`. Intel: Monitor Trap Flag. AMD: not available in v1 (D6).
- S2. The step ends at the first `HVX_STEP_DONE` exit. All grants in `restore[]` are revoked there, in reverse order, with a local flush, regardless of where RIP is: if an interrupt was delivered first, the step exit still fires at the next boundary.
- S3. Another nested-page fault while a step is active (an instruction touching two watched pages, or a fetch plus a data access) is resolved by granting the additional permission, appending to `restore[]` (maximum 8, more is `HV_FATAL_STEP_OVERFLOW`), and retrying; the step stays armed.
- S4. Any other exit while stepping is processed normally; the step state survives (Intel MTF remains pending in the VMCS; the exit-reason "pending MTF" flag position needs checking before use, 01b N-8, **unverified**).
- S5. A `rep` instruction produces one step exit per iteration (memory); each iteration may fault again and the grants are re-applied; progress is guaranteed because each retry makes at least one iteration of progress.
- S6. The guest never sees our MTF. RFLAGS.TF is not touched on Intel.
- S7. TF-based stepping on AMD is rejected for v1: an interrupt delivered after the stepped instruction clears TF in the gate, so the `#DB` never arrives and the grant would stay open indefinitely; `PUSHF` during the step exposes TF. Revisit only with a bounded-exposure design (**unverified** feasibility).

### 8.8 Intel-specific handlers that are always present

Every control bit that adjustment can force on has either a minimal handler or a START refusal (12.2). The always-implemented set: CPUID, XSETBV, RDMSR/WRMSR, EPT violation, EPT misconfiguration (fatal, with the walked entries), `#UD`/`#BP`/`#DB` exceptions (when intercepted), MTF, NMI and NMI-window, external-interrupt exit is never enabled, CR access (emulated with the fixed-bit checks of I-F24 and `INVVPID` on a CR3 write without bit 63), INVLPG, HLT (set the activity state to HLT and resume; if the capability is missing START refuses forced HLT exiting), RDTSC/RDTSCP (pass through with the TSC offset), MOV-DR (execute on the guest register values with a #GP check), IO (refuse a forced I/O-exit configuration), VMX instructions (`HVX_NESTED_VIRT_INSN`), VMCALL (`HVX_FOREIGN_HYPERCALL`), triple fault, INIT, SIPI, GETSEC, VM-entry failures (fatal), MCE during entry (fatal).

### 8.9 Unrecognised exits and diagnostics

Every `switch` over exit reasons ends in `default: hv_root_fatal(v, HV_FATAL_UNKNOWN_EXIT, raw_reason, raw_qual, rip)`. There is no `return resume` without progress anywhere. A **livelock guard** runs in `hv_core_exit`: the flight recorder keeps the previous `(cls, rip, gpa)`; more than 16 consecutive identical NP faults, or a BUSY watch retried for more than 100 ms of TSC time, is `HV_FATAL_LIVELOCK` (02 section 3.3, I-F13, A-F11a). The crash record (11.4) is filled before the devirtualization attempt.

---

## 9. Devirtualize, unload, rollback, power

### 9.1 What must be true afterwards

When a CPU leaves virtualization normally (UNLOAD service) or abnormally (abort-launch, fatal), the machine state on that CPU must equal what the guest would have if the hypervisor had never existed, with the guest resuming at the instruction after the exiting one. The table is the complete list of what exit/entry or our own use changed. "Restore" is done in the order of 9.3.

| State | Why it differs | Intel source | AMD source | Restored by |
|---|---|---|---|---|
| GPRs, RIP, RSP, RFLAGS | exit saves in VMCS/VMCB, GPRs in the frame | frame + VMCS | frame + VMCB | `iretq` image |
| CR0, CR4 | host values loaded at exit / VMXE added | VMCS guest CR0/CR4 (apply shadow) | VMCB | `mov cr0/cr4` |
| CR3 | host CR3 is the private PML4 | VMCS guest CR3 | VMCB | `mov cr3` |
| CR2 | guest CR2 not in VMCS | live (unchanged; root never faults) | VMCB `cr2` | `mov cr2` (AMD) |
| DR7, DR6 | cleared on exit (Intel DR7=400h) | VMCS guest DR7; DR6 live | VMCB | `mov dr7/dr6` |
| IA32_DEBUGCTL | Intel: cleared on exit. AMD: not switched at all unless LBR virtualization is enabled, which this design never enables (**Reviewer:** corrected; the VMCB `dbgctl` field then holds only the launch-time copy and writing it back would overwrite the guest's live value; APM from memory, unverified) | VMCS | none: the live MSR is already the guest's | Intel `wrmsr`; AMD nothing |
| EFER | host EFER loaded; AMD guest has SVME forced on | VMCS (shadow wins) | VMCB value with SVME cleared | `wrmsr` |
| PAT, SYSENTER_CS/ESP/EIP | host values loaded on exit | VMCS guest fields | AMD: unchanged (PAT) / VMLOAD (SYSENTER) | `wrmsr` / VMLOAD |
| FS/GS base, KernelGsBase, STAR/LSTAR/CSTAR/SFMASK | KGS and syscall MSRs are not switched on Intel; GS base switched | VMCS FS/GS base; MSRs unchanged by us | VMLOAD from VMCB | `wrmsr` / VMLOAD |
| Segment selectors DS/ES/FS/GS/SS/CS (RPL-stripped host values) | exit loads host selectors | VMCS guest selectors | VMLOAD + VMRUN state | `mov seg` / `iretq` for CS, SS |
| TR (and its busy bit) | host TR loaded; guest TR descriptor is busy in the guest GDT | VMCS guest TR | VMLOAD | Intel: `ltr` through a temporary GDT copy with the busy bit cleared (below); AMD: VMLOAD |
| LDTR | | VMCS | VMLOAD | `lldt` / VMLOAD |
| GDTR, IDTR | Intel exit sets limits to 0xFFFF | VMCS | VMCB | `lgdt/lidt` |
| TLB | VPID 0 or ASID 0 entries created in root, including global kernel entries | | | CR4.PGE toggle after CR3 and CR4 are restored; INVPCID all-context if present (I-F15) |
| VMX/SVM enable | | VMCLEAR, VMXOFF (CF/ZF checked), CR4.VMXE cleared only if `vmxe_was_set_by_us` | EFER.SVME cleared, `VM_HSAVE_PA` = 0 | |
| XMM6..15, MXCSR | untouched by root | | | - |
| XMM0..5, MXCSR | saved in the frame | frame | frame | `movaps`, `ldmxcsr` |

*Intel TR.* A running TR's descriptor has the busy type, and `ltr` faults on a busy descriptor. The tail copies the guest GDT page range covering TR into a per-CPU temporary GDT (in `v->devirt`), clears the busy bit in the copy, `lgdt` the copy, `ltr`, then `lgdt` the real guest GDT. The Windows GDT is never written (it may be read-only; **unverified**).

### 9.2 UNLOAD, one CPU at a time (D4)

Control plane, `control_mutex` held, session `STOPPING`:
1. Disarm all watches and hooks, remove scope entries, unpin MDLs, strict sync (5.6). Stop the sync agent, notify callbacks and timers; `KeFlushQueuedDpcs`.
2. For each CPU in index order under affinity, at DISPATCH_LEVEL: `r = asm_hv_call(UNLOAD, token)`. Success means `r.eax == signature(token, index)` and the CPU is no longer virtualized. A CPU whose CPUID returns ordinary data (it was not virtualized, for example after a missed power transition) is marked `DISABLED` with a note and counted as "already off". Any other result is `FAULTED`.
3. If every CPU is `DISABLED`: free in reverse order of 5.3 at PASSIVE, `session = PROBED`, restore `DriverUnload` (9.4). Otherwise `session = FAULTED`, free nothing.

Sequential unload leaves CPUs k+1.. virtualized while CPU k is already native. That is safe: the NP tree has no restrictions after step 1, the host AS and all memory stay allocated, and the CPUs share no root state that a native CPU can invalidate.

### 9.3 The devirtualize tail (both vendors)

Entered from root on `HV_ACT_DEVIRT` with `HV_DEVIRT_IMAGE` filled. `HV_DEVIRT_IMAGE` is laid out so it can be used as a stack:

```c
typedef struct _HV_DEVIRT_IMAGE {
    u8   temp_gdt[...];                 /* Intel TR trick (9.1); sized to the guest GDT limit, clamped */
    u64  r15, r14, r13, r12, r11, r10, r9, r8, rdi, rsi, rbp, rbx, rdx, rcx, rax;   /* pop order */
    u64  rip, cs, rflags, rsp, ss;       /* iretq frame */
    u64  cr0, cr3, cr4, cr2, dr6, dr7, efer, pat, debugctl, sysenter_cs, sysenter_esp, sysenter_eip;
    u64  fs_base, gs_base, kernel_gs_base, star, lstar, cstar, sfmask;
    u16  ds, es, fs, gs, tr, ldtr;  u16 pad[2];
    PSEUDO_DESCRIPTOR_64 gdtr, idtr;
    u8   vmxe_clear; u8 rdmsr_fixups;
} HV_DEVIRT_IMAGE;
```

The image lives in `HV_VCPU` (kernel VA, valid under both CR3 values). The backend's C function `*_devirt_prepare` fills it from the exit frame and the VMCS/VMCB, with `rax = status or signature`, `rip = guest RIP + instruction length` (for the UNLOAD service the exiting instruction is CPUID, so after it) or `rip = launch.resume_rip` (abort-launch). Then the assembly tail runs on the host stack until it switches to the image.

**Intel `asm_vmx_devirt`** (IF=0, private CR3, private tables; steps in order):
1. `vmclear` the VMCS; `vmxoff`; check CF and ZF; on failure `hv_root_fatal(VMXOFF_FAILED)`.
2. `mov rsp, &v->devirt.<top of pop area>`: leave the host stack. All remaining accesses are to the image, a kernel VA mapped under both CR3 values.
3. `mov cr4, image.cr4 & ~VMXE` unless the guest set VMXE itself (`vmxe_clear == 0`); then `mov cr0`. CR4 is written before CR3 because `CR4.PCIDE` may be set and requires `CR3[11:0] == 0` at that moment; the private CR3 has PCID 0.
4. `mov cr3, image.cr3` (guest CR3). Valid only because UNLOAD requires CPL 0 on a kernel CR3 where our code VA is mapped (the caller was our driver code); the fatal path uses a different tail (11.3).
5. TLB: write CR4 with PGE toggled and back, then `invpcid` all-contexts if present.
6. Descriptor tables: `lgdt` temp GDT, `ltr image.tr`, `lgdt image.gdtr`, `lldt image.ldtr`. Keep the private IDT still active; an NMI here lands on the IST stub, which only counts and `iretq`s.
7. Segment selectors DS/ES/FS/GS from the image. Then `wrmsr` FS_BASE, GS_BASE, KERNEL_GS_BASE, EFER, PAT, SYSENTER_*, DEBUGCTL, DR7, DR6; STAR/LSTAR/CSTAR/SFMASK are not modified by Intel root and need no write.
8. `lidt image.idtr` (guest IDT). From here an NMI uses Windows' own handler on a consistent state: kernel GS base is loaded, CS/SS selector numbers are valid in the guest GDT (6.3).
9. `pop` r15..rax from the image, then `iretq`. The `iretq` pops RIP, CS, RFLAGS, RSP, SS atomically; RFLAGS.IF is restored here and nowhere earlier (I-F7: no `popfq` on the hypervisor stack).

**AMD `asm_svm_devirt_tail`** (GIF=0, IF=0, private CR3; steps in order):
1. `mov rsp, &v->devirt...` (leave the host stack).
2. `mov rax, guest_vmcb_pa; vmload`: FS/GS/TR/LDTR, KernelGsBase, STAR/LSTAR/CSTAR/SFMASK, SYSENTER. No busy-bit trick is needed.
3. CR4 (PCIDE rule as above), CR0, CR2; `mov cr3, guest`; TLB flush as step 5 above. DR7, DR6; `lgdt image.gdtr`; `lidt image.idtr`; DS/ES selectors.
4. `stgi` (A-F8: STGI before changing EFER; the audit recommends it, the behaviour of clearing SVME with GIF=0 is **unverified**). IF is still 0.
5. `wrmsr VM_HSAVE_PA, 0`; `wrmsr EFER, image.efer` with SVME cleared.
6. `pop` r15..rax; `iretq`.

**Reviewer: corrected AMD order (supersedes steps 2 to 5 above; 05 section 10.2 carries the register-level text).** `vmload` replaces root's TR and GS with the guest's, after which a fault in the tail can no longer reach `hv_root_fatal` (6.3). So everything that can fault goes first and `vmload` goes last: (1) leave the host stack; (2) CR4, CR0, CR2, CR3, PGE toggle; DR7, DR6; `wrmsr PAT` from `g_pat` only when nested paging is on (with `np_enable = 0` the PAT MSR is shared and already the guest's); no `wrmsr DEBUGCTL` (9.1); (3) `vmload` from `devirt_vmload_pa`; `lgdt`; `lidt`; DS/ES; (4) `stgi`; (5) `wrmsr VM_HSAVE_PA`, `wrmsr EFER` (SVME clear); (6) pops, `iretq`. Abort-launch takes every image field and the `vmload` source from the launch-time snapshot (the safe VMCB), not from the guest VMCB: what the processor or a parent writes into the VMCB when `VMRUN` fails its checks is unverified.

After the `iretq` the guest executes the instruction after the CPUID it issued. The caller (`hv_cpu_unload` in `core/unload.c`) checks `eax` against the signature. If the tail itself faults, the private IDT (Intel) or, after step 3 of the AMD sequence, the guest IDT takes it; before the IDT switch a fault goes to `asm_root_fault_common` and `hv_root_fatal`, which is the diagnosable outcome.

### 9.4 Refusing to unload while virtualized

- At START commit, `DriverObject->DriverUnload = NULL`. With no unload routine the I/O manager refuses `sc stop` / `ZwUnloadDriver` for the service (memory; **unverified** exact status). It is set again by `session.c` when the session returns to `PROBED`.
- `HvDriverUnload` (when reached) first checks `session == PROBED`. If not, it attempts a full STOP. If that fails it calls `hv_root_fatal`-style guest-context bugcheck `HV_FATAL_UNLOAD_WHILE_VIRTUALIZED` rather than freeing memory a CPU may still exit into.
- `IRP_MJ_CLEANUP`: when the owner handle closes, STOP unless `HVS_KEEP_ON_CLOSE` was set at START, so a crashed client does not leave traps armed.

### 9.5 Power transitions and processor changes

- A callback is registered in `DriverEntry` with `ExCreateCallback`/`ExRegisterCallback` on `\Callback\PowerState`. On "going to sleep or hibernate" the callback takes `control_mutex`, saves the session configuration and the watch list (resolved GPAs are discarded), runs STOP (9.2, with disarm), sets `session = SUSPENDED`. On "back to S0" it re-runs START from the saved configuration and re-resolves and re-arms the watches. The IRQL at which the callback runs is **unverified**; if it can run above PASSIVE the callback queues a system work item and waits on an event with a bounded timeout, and on timeout marks `FAULTED`.
- If the callback is missed (S3/S4 without notification, or a VM save/restore), CPUs return outside VMX/SVM while `session == RUNNING`. Every control-plane use of the channel is preceded by a liveness probe: `asm_hv_call(PING)` on that CPU; a native CPU returns ordinary CPUID data, not the signature, so the control plane marks the CPU "already off", `session = FAULTED`, and issues no further hypercalls. This is I-F21. Hyper-V checkpoint, save and restore with an active L1 hypervisor is treated as unsupported (**unverified**, 02 section 11.5).
- `KeRegisterProcessorChangeCallback` vetoes processor hot-add while a session runs (A-F19; exact flags **unverified**). Memory hot-add is not detectable and not supported.

---

## 10. Hypercall and IOCTL boundary

Detail of individual services and IOCTLs lives in `02-capabilities.md` and the ABI header. This section fixes the boundary rules.

### 10.1 The guest-to-root channel is CPUID (D1)

`VMCALL` always exits on Intel and `VMMCALL` is optional on AMD, and under a Hyper-V parent Windows itself issues both for Hyper-V hypercalls (01a, 01b N-2, 01c 9.21; unverified in the exact paths used). A channel built on them has to tell ours from foreign calls and would break Windows when it guessed wrong. CPUID exits on both vendors unconditionally, is already intercepted for the CPUID policy, and is not used by Windows with our leaf.

ABI (defined once in `abi/aletheia_hv_abi.h`):

| Register | Meaning |
|---|---|
| `EAX` | the session leaf `g_hv.hypercall_leaf`, a random value chosen at START from the unused gap `0x20000000..0x3FFFFFFF`, upper 32 bits zero |
| `ECX` | service: `HV_CALL_PING = 1`, `HV_CALL_SYNC = 2`, `HV_CALL_UNLOAD = 3` |
| `RDX` | `g_hv.hypercall_token` (64 bits) |
| `R8`, `R9` | arguments, scalars only |
| Return `EAX` | `HV_STATUS`; `EBX:ECX:EDX` carry up to 96 bits of result. `PING` and `UNLOAD` return `signature(token, cpu_index)` in `EAX:EDX` |

Checks in `hv_cpuid_policy` before any rule table is consulted, in this order: (1) `EAX == session leaf` (cheap; almost every CPUID fails here), (2) guest CPL == 0 (Intel from the guest SS access-rights DPL, via `reg_get(HVR_CPL)`; AMD from the VMCB `cpl`), (3) token equals, constant time, (4) service in range, (5) session state allows it. If (1) matches but any of (2)-(4) fails, the CPUID is executed natively and returned as ordinary data: a sample cannot distinguish a failed call from a CPUID of an unimplemented leaf. If (5) fails with a valid token, the call returns `HV_ERR_WRONG_STATE` in EAX (the caller is our own driver).

`hv_call` is `asm_hv_call(service, a0, a1)` in `x86/asm_common.asm`: loads `EAX/ECX/RDX/R8/R9`, preserves `RBX` around `cpuid`, returns `EAX` and `EDX`. It is the only instruction sequence in the driver that talks to root.

Foreign `VMCALL` (Intel, always exits) and `VMMCALL` (AMD, intercept off) are not ours; see 12.3 for what happens to them.

### 10.2 Hypercall services

`PING` (liveness, returns signature), `SYNC` (flush the local nested TLB, apply `cfg_epoch`, record `seen_np_epoch`), `UNLOAD` (per-CPU devirtualize; returns through the tail in 9.3). The current `WATCH_GPA`, `UNWATCH_GPA` and `DRAIN_EVENTS` hypercalls are removed (I-F6, A-F13, A-F16): watches are armed by the control plane, events are drained by IOCTL. No service takes or returns a pointer. Root never dereferences a guest pointer on behalf of a service.

### 10.3 Privilege, secret, state

- The token is 64 random bits from the system CNG RNG at START, held only in `g_hv` (non-paged memory not mapped to user mode), never printed, never put in an event, never returned by QUERY. The leaf is random per session. Neither is stored in source.
- CPL 0 is necessary but not sufficient: any ring-0 code can read `g_hv`. A kernel-mode sample is out of scope (02 section 10.1).
- Because the token is checked after the CPL, a ring-3 sample issuing the right leaf without the token gets native CPUID data.

### 10.4 IOCTL boundary (control plane only)

- Device created with `IoCreateDeviceSecure`, SDDL `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`, `FILE_DEVICE_SECURE_OPEN`, no exclusive-open flag but a single owner handle with write access (the first); other handles may only QUERY. START, STOP, READ_GPA, arm, disarm, scope, hook and trace operations additionally require `SeSinglePrivilegeCheck(SE_DEBUG_PRIVILEGE)` (`HvCallerMayControl`, kept).
- All IOCTLs `METHOD_BUFFERED` with an `abi_version`, `size` and `reserved` that must be zero. `ioctl.c` validates length, version and every field range before calling core, then calls core with a kernel copy. No user-mode pointer is ever passed into core, root or analysis code. `READ_GPA` copies the request out of the shared buffer before writing the reply (verified correct in the current code) and validates `[gpa, gpa+len)` against `MmGetPhysicalMemoryRanges` before an `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` read; MMIO is refused. The read goes through the normal guest view, so a hooked page reads as its original bytes.
- `DRAIN`, event delivery, `SELECT_TARGET`, `ARM` and the rest follow `02-capabilities.md`. A zero-copy mapped ring is not v1.
- `IOCTL_ALETHEIA_QUERY` returns: ABI version, vendor, `HV_F_*` available and enabled, session state, parent kind, per-CPU states, counters, last report. It never returns the token, the leaf, or kernel addresses.

---

## 11. Error policy

### 11.1 Status codes

`HV_STATUS` (internal) is the only error type below `ioctl.c`. It keeps the current names that are still meaningful and adds the ones this design needs.

| HV_STATUS | NTSTATUS from `HvStatusToNtStatus` |
|---|---|
| `HV_OK` | `STATUS_SUCCESS` |
| `HV_ERR_INVALID_ARG`, `HV_ERR_ABI_VERSION` | `STATUS_INVALID_PARAMETER`, `STATUS_REVISION_MISMATCH` |
| `HV_ERR_NO_RESOURCES` (replaces `HV_ERR_ALLOC`) | `STATUS_INSUFFICIENT_RESOURCES` |
| `HV_ERR_WRONG_STATE`, `HV_ERR_BUSY` | `STATUS_INVALID_DEVICE_STATE`, `STATUS_DEVICE_BUSY` |
| `HV_ERR_NO_VT`, `HV_ERR_NO_SVM`, `HV_ERR_UNSUPPORTED_VENDOR` | `STATUS_NOT_SUPPORTED` |
| `HV_ERR_VMX_LOCKED_OFF`, `HV_ERR_SVM_LOCKED_OFF` | `STATUS_DEVICE_CONFIGURATION_ERROR` |
| `HV_ERR_ALREADY_IN_USE` (CR4.VMXE or EFER.SVME already set), `HV_ERR_CET_ACTIVE`, `HV_ERR_LA57_ACTIVE`, `HV_ERR_FORCED_CONTROL` | `STATUS_NOT_SUPPORTED`; the detail is in the report |
| `HV_ERR_CAP_UNAVAILABLE` | `STATUS_NOT_SUPPORTED` |
| `HV_ERR_NO_EPT`, `HV_ERR_NO_NPT` | `STATUS_NOT_SUPPORTED` |
| `HV_ERR_CPU_MISMATCH`, `HV_ERR_CPU_COUNT_CHANGED`, `HV_ERR_TOO_MANY_CPUS` | `STATUS_NOT_SUPPORTED` |
| `HV_ERR_VMXON`, `_VMCLEAR`, `_VMPTRLD`, `_VMWRITE`, `_VMLAUNCH`, `_VMRUN` | `STATUS_UNSUCCESSFUL` plus report detail (they were previously folded into `STATUS_UNSUCCESSFUL`, A-F18) |
| `HV_ERR_LAUNCH_FAILED`, `HV_ERR_ROLLBACK_FAILED`, `HV_ERR_UNLOAD_FAILED` | `STATUS_UNSUCCESSFUL`; `ROLLBACK_FAILED` also sets session `FAULTED` |
| `HV_ERR_TIMEOUT` | `STATUS_IO_TIMEOUT` |
| `HV_ERR_NOT_VIRTUALIZED` | `STATUS_INVALID_DEVICE_STATE` |

The IOCTL output for START and STOP is an `HV_REPORT { hv_status, nt_status, cpu, phase, vendor_code, vendor_code2, flags }`, so a caller sees which CPU and which step failed. An unmapped `HV_STATUS` is mapped to `STATUS_UNSUCCESSFUL` and asserted in checked builds.

### 11.2 Bugcheck code and parameters

`HV_BUGCHECK_CODE = 0xA1E7A000` (a value I have not verified to be unused; pick and register one before M1). Reasons live in `HV_FATAL_*`.

| Parameter | Meaning |
|---|---|
| P1 | `reason` (bits 0-15) \| `cpu index` (16-31) \| `HV_CPU state` (32-39) \| `vendor` (40-47) \| `session` (48-55) \| `abi/arch version` (56-63) |
| P2 | guest RIP at the failure (0 if unknown) |
| P3 | backend primary code: Intel exit reason word (low 32) \| VM-instruction error (high 32); AMD exit code (low 32) \| `exit_intinfo` valid flag |
| P4 | kernel VA of that CPU's `HV_CRASH_RECORD` |

Reason set (initial): `UNKNOWN_EXIT`, `ENTRY_FAILURE`, `RESUME_FAILED`, `TRIPLE_FAULT`, `SHUTDOWN`, `NP_UNRESOLVED`, `NP_MISCONFIG`, `LIVELOCK`, `ROOT_FAULT`, `ROOT_STACK`, `EVENT_STATE`, `EVENT_COLLISION`, `STEP_OVERFLOW`, `VMXOFF_FAILED`, `VMREAD_FAILED`, `VMWRITE_FAILED`, `INVEPT_FAILED`, `FORCED_CONTROL_UNHANDLED`, `TABLE_CORRUPT`, `HOSTAS_BAD`, `SCE_STATE`, `HV_PAGE_TOUCHED`, `UNLOAD_FAILED`, `UNLOAD_WHILE_VIRTUALIZED`, `ASSERT`, `NO_NRIP`, `UNKNOWN_MSR_POLICY`.

### 11.3 What a fatal error does in root (D2)

`hv_root_fatal(v, reason, p1, p2, p3)` never returns. Steps, all root-safe:
1. `fatal_cpus++` (interlocked). If this CPU is already fatal (recursion), skip to step 6 with the minimal record.
2. Fill `v->crash` (11.4): registers, `ops->crash_capture`, the last 1024 flight records stay in place.
3. Build a `HV_DEVIRT_IMAGE` for a **safe guest context** instead of the failing one: `rip = hv_guest_fatal_thunk`, `cr3 = g_hv.system_cr3` (kernel root, valid kernel half), `rsp = v->host.fatal_guest_stack_top` (a separate kernel-VA stack allocated at create; **Reviewer:** 32 KiB, not 8 KiB. `KeBugCheckEx` runs the bugcheck callbacks and the crash-dump I/O path on this stack; the normal x64 kernel stack is 24 KiB (`KERNEL_STACK_SIZE`), and 8 KiB would overflow into adjacent pool during the dump, which is exactly the moment the record matters. The top is 16-byte aligned minus 8, as after a `call`), `rflags = 2` (IF=0), `gs_base = v->kpcr_base` (captured at launch from the guest GS base), `kernel_gs_base` as at launch, GDT/IDT/TR/selectors as captured at launch (`v->launch_desc`). `rcx..r9` carry the bugcheck arguments (code, P1..P4).
4. Run the devirtualize tail of the vendor (9.3). It uses the system CR3 and never touches the failing guest CR3, so a fatal taken while the guest was in user mode with a user-shadow CR3 is safe.
5. `hv_guest_fatal_thunk` (C, PASSIVE-style code but executing at raised IRQL with IF=0) calls `KeBugCheckEx(HV_BUGCHECK_CODE, P1, P2, P3, P4)`. Other CPUs are still virtualized and transparent; `KeBugCheckEx` freezes them by IPI as for any bugcheck.
6. Last resort, if the tail itself cannot run (VMXOFF failure, bad image): copy the record to a fixed per-CPU slot (already in the per-CPU allocation), execute `ud2` with a null IDT (triple fault) so the platform resets rather than hangs. This is the only path that can lose the guest, and the record plus the memory dump (if the platform keeps it) is the diagnostic.

Why not `KeBugCheckEx` from root: it would run ntoskrnl on the host stack with the private CR3 and a host GS, call into paged or unmapped data (the private CR3 maps the kernel upper half only, so the user half and per-session regions are missing), and whether a crash dump can be written from there is **unverified**. Bugchecking from a prepared guest context uses the exact environment the kernel expects.

The bugcheck reason callback `KeRegisterBugCheckReasonCallback` (secondary dump data) adds, for every CPU: the flight recorder, the crash record, and the `HV_GLOBAL` header (state, epochs, plan, watch-table header). Exact limits on secondary dump data size are **unverified**.

### 11.4 Crash record and flight recorder

`HV_FLIGHT`: 1024 entries of 32 bytes per CPU, written by every exit in every build: `{u64 tsc; u64 rip; u64 qual; u16 reason; u8 cls; u8 action; u32 seq}`. `HV_CRASH_RECORD`: `{magic, reason, cpu, tsc, p1..p3, GPRs, RIP, RSP, RFLAGS, CR0, CR2, CR3, CR4, EFER, exit_raw[4], u64 vendor[64] (Intel: a selected VMCS field set; AMD: first 0x100 bytes of the control area plus the whole state-save), stats snapshot, flight head index}`. A recursion guard stops a fault inside the fatal path from overwriting a record already written.

### 11.5 What is logged where, and DBG behaviour

| Where | Sink | Always | Checked build adds |
|---|---|---|---|
| Root | Flight recorder (32 B per exit) and `hv_ev_emit` events | yes | per-exit extra fields, NP table audit every N exits, poisoned free pages checks |
| Launch context, control plane | `DbgPrintEx(DPFLTR_IHVDRIVER_ID, level)` plus `HV_REPORT` | errors only | START/STOP phase traces, allocation sizes, probe results |
| Analysis | `EV_*` records in the bounded rings | per capability | |
| Bugcheck | crash record, flight recorders, bugcheck callback data | yes | |

No `DbgPrintEx` from root in any build (I-F26, A-F19). In a checked build the sync agent drains the flight recorders to `DbgPrintEx` at PASSIVE. `HV_ASSERT` is on in every build for root code. `NT_ASSERT` is used in control-plane code and is active in DBG builds only. The checked build (`/DDBG=1 /Od`) additionally enables: field read-back verification after writes, failure injection (`HV_INJECT_FAIL_AT(n)`) at every allocation and per-CPU enable/launch step for rollback tests, and host-stack watermark reporting. The free build (`/O2`) is built only after the checked build passes stage 1.

---

## 12. Running nested (Hyper-V, VMware, KVM)

The usual test environment is a guest of Hyper-V on an AMD host, so the hypervisor runs as L1 and Windows becomes L2. Intel will run the same way when a nested environment exists. The rule is: probe, record, negotiate at START, refuse by name.

### 12.1 Detection

- `CPUID.1:ECX[31]` set means a parent hypervisor. `CPUID 0x40000000` signature (`Microsoft Hv`, `VMwareVMware`, `KVMKVMKVM`) selects `parent_kind` for **policy defaults only**; no feature decision is keyed on the vendor string.
- Every feature is detected from the CPU model state the parent exposes: Intel capability MSRs (`IA32_VMX_*`, with the TRUE controls when `IA32_VMX_BASIC[55]`), AMD `CPUID 8000_000A`, `VM_CR`.
- Probe MSR reads run under SEH at PASSIVE; a faulting capability MSR is treated as "feature absent", not a crash (01c: `MSR_VM_CR` may fault under a parent, unverified).
- Starting on a machine where VMX or SVM is already in use (Windows with VBS or its own Hyper-V root, `CR4.VMXE` set, `EFER.SVME` set, another hypervisor's `VM_HSAVE_PA`) is refused (I-F23, A-F15). The physical development host runs Hyper-V; START there refuses.

### 12.2 Feature matrix and required versus optional

"Required": START refuses with a named reason if absent on any CPU. "Optional": the capability that needs it reports `HV_ERR_CAP_UNAVAILABLE`; the session starts.

| Feature | Intel | AMD | Class | If absent |
|---|---|---|---|---|
| Nested paging, 4-level | EPT, `IA32_VMX_EPT_VPID_CAP` walk-4, WB EPTP | `CPUID 8000_000A` EDX NP | required | refuse (`HV_ERR_NO_EPT`, `HV_ERR_NO_NPT`) |
| MSR bitmaps / MSR_PROT | primary control | MSR_PROT intercept | required | refuse |
| Secondary controls | activate-secondary | n/a | required (Intel) | refuse |
| Virtual NMIs and NMI-window exiting | pin and primary controls | n/a (GIF holds NMIs) | required (Intel) | refuse |
| NRIPS | n/a | `8000_000A` EDX | required (AMD, A-F14) | refuse |
| NASID >= 2 | VPID optional | required | required (AMD) | refuse |
| Controls for instructions the running OS already uses: RDTSCP, INVPCID, XSAVES, WAITPKG | secondary-control "enable" bits | not applicable (always native) | required **if CPUID advertises the instruction** (D5) | refuse (`HV_ERR_FORCED_CONTROL`/`CAP_UNAVAILABLE`, naming the control). Masking CPUID after boot cannot stop a kernel that already uses the instruction, so START must not proceed |
| Unrestricted guest | not requested (guest always paged 64-bit) | n/a | not used | - |
| 1 GiB NP leaves | EPT cap bit 17 | `8000_0001` EDX[26] | optional | 2 MiB leaves, coverage limit in 5.5 |
| Execute-only | EPT cap bit 0 | none | optional | hook tier 1 unavailable (02 section 5) |
| Single-step | MTF primary control | none in v1 (D6) | optional | hook tier 2 and exact memory trace return `CAP_UNAVAILABLE` |
| VPID / ASID with flush control | VPID + `INVVPID` single and all | ASID + FlushByASID (else flush-all) | optional | VPID off (every transition flushes VPID 0 mappings), AMD flush-all |
| TSC offsetting | primary control | `tsc_offset` | optional | hide level lowers, `EV_SESSION(hide_degraded)` |
| Decode assist, VMCB clean, A/D bits, preemption timer | various | `8000_000A` | optional | not used in v1 beyond optional clean bits set to 0 |
| EPT A/D, `#VE`, VMFUNC, PML, MBEC, tertiary controls | - | - | not used in v1 | - |

**Forced-on controls (Intel).** `vmx_adjust_controls` ORs in the allowed-0 bits, so a parent can force controls on that we did not request. `probe_cpu` computes `forced_on = adjusted & ~requested` for every group. A table in `intel/vmx_probe.c` lists, for each primary, secondary and pin bit that could appear in `forced_on`, either the minimal handler (8.8) or "unsupported". If `forced_on` contains an unsupported control, START refuses with `HV_ERR_FORCED_CONTROL` and the control name, instead of failing later with an unrecognised exit. The same table is the test oracle for the user-mode unit test of control composition (14.1).

**AMD forced behaviours.** SVM has no "forced-on" intercepts in the architecture; whether a parent adds exits that reach us is a parent matter. Required intercepts are the ones in 7.4.

### 12.3 Foreign hypercalls and synthetic MSRs

- **CPUID** leaves in the `0x40000000` range pass through unchanged, so Windows enlightenments keep working. We never set our own hypervisor-present bit or signature (02 section 10.2).
- **Intel `VMCALL`**: always exits. Policy `HV_FHC_*` chosen by the plan: with a parent present, `HV_FHC_FORWARD` executes `VMCALL` in root with the guest's argument registers (RCX, RDX, R8 and the XMM registers in the frame) and returns RAX to the guest. This is **unverified** under Hyper-V: `VMCALL` in VMX root operation is a VMfail on bare metal (SDM, memory), but when the root is itself an L1 guest, Hyper-V may treat it as a hypercall to L0 with the same vCPU. Input GPAs remain valid because the NP map is identity. Without a parent the policy is `HV_FHC_UD` (inject `#UD`, as a CPU not in VMX operation does).
- **AMD `VMMCALL`**. **Reviewer: changed; this was the most likely cause of a bugcheck on the first nested AMD run.** The original text left `VMMCALL` un-intercepted and proposed to "record every occurrence", which is impossible for an exit that is not taken. A non-intercepted `VMMCALL` is `#UD` by the architecture (memory), and a parent that implements nested SVM faithfully injects that `#UD` into L2. Windows in the lab VM booted as a Hyper-V guest and keeps issuing hypercalls through its hypercall page (`vmmcall; ret` on AMD) for IPIs, TLB flushes and spin-wait notifications after we launch, so it would take `#UD` in kernel mode within the first seconds. New rule, same as Intel: with a parent present the plan sets `HV_FHC_FORWARD`, the `VMMCALL` intercept (word 4 bit 1) is **on**, the exit is `HVX_FOREIGN_HYPERCALL`, and the backend re-executes `VMMCALL` in root with the guest's RAX/RCX/RDX/R8..R11 and XMM0..5 only when the guest CPL is 0 (CPL 3 gets `#UD`); results go back to the frame; RIP advances by NRIP. Without a parent the policy is `HV_FHC_UD` with the intercept on (inject `#UD`, counted). `HV_FHC_PASS` (intercept off) remains only as a diagnostic flag. Still **unverified** and now measurable: whether Hyper-V accepts a `VMMCALL` from L1 host mode as a hypercall of the same partition and virtual processor (the forward relies on that), and whether a forwarded `HvFlushVirtualAddressSpace`/`List` (call codes 2, 3, 0x13, 0x14; memory) also flushes the *L2* translations of the target processors. For the second point the backend additionally requests a flush of its own guest ASID on the calling CPU and bumps a `guest_tlb_epoch` that every other CPU applies at its next exit; that is not synchronous, so 07 gains a multi-processor TLB stress rung that must pass before more than one vCPU is trusted. The same caveat applies to the Intel `VMCALL` forward.
- **Synthetic MSRs** `0x40000000..0x400000FF`: outside the Intel bitmap ranges and the AMD MSRPM ranges, so they always exit. `hv_msr_policy` returns `PASS`; the backend executes `rdmsr`/`wrmsr` in root through the fixup-protected `hv_rdmsr_safe`/`hv_wrmsr_safe` (6.3). A faulting access injects `#GP(0)` into the guest. Whether Hyper-V treats an L1 root access as the same vCPU is **unverified**.
- Stage-1 gate: an AMD Hyper-V run of at least 10 minutes with disk and network activity, recording the count of foreign exits in the flight recorder. A non-zero count of unhandled classes is a defect.

### 12.4 Cost under nested virtualization

Each of our exits is also an L0 exit, and on Intel each `VMREAD`/`VMWRITE` may be one too (parent without VMCS shadowing; unverified). Mitigations in this design: the field cache (8.3), no `VMREAD` of unneeded fields, VMCB clean bits left 0 (nothing to get wrong), no per-CPUID logging, TLB flush only on change, `cfg_epoch` instead of reprogramming every exit. The slowdown is not estimated here; measure it at stage 1.

### 12.5 What the nested case does not change

The architecture is the same for bare metal and nested; only the `HV_CPU_PROBE` contents and the plan differ. Bare-metal specifics (SMM, INIT, #MC, real NMIs) use the same fatal path.

### 12.6 Test matrix this architecture supports

| Environment | Available | Verifies |
|---|---|---|
| AMD, Hyper-V nested (this host) | yes | AMD backend, core, nested policy, rollback, repeat start/stop, Driver Verifier |
| Intel, bare metal or cloud nested VT-x | no hardware yet | Intel backend. Until then Intel is covered by user-mode logic tests and is untested on silicon |
| VMware | not on this host (Hyper-V on) | same code path as above if run elsewhere |
| Bare-metal AMD | possible on another machine | Only without a parent; START on this host refuses |

---

## 13. Audit findings resolved by this architecture

"Backend detail" means the finding is a local defect that the owning backend fixes inside the interface above. File names are from section 3.2.

### 13.1 Intel audit

| Id | Finding | Resolved by |
|---|---|---|
| I-F1 | Guest RIP/RSP never programmed | 7.2: `launch.resume_rip/rsp` written by `asm_hv_launch`; 7.3 step 3 programs them and asserts non-zero in every build (`intel/vmx_launch.c`) |
| I-F2 | "Second return" never nonzero | 7.2: no capture/re-entry; the guest resumes at `asm_hv_launch_resume`; success and failure share one epilogue |
| I-F3 | Host CR3 is the IOCTL caller's | 6.1: private PML4 `host_as.cr3` in `HOST_CR3`; independent of any user process |
| I-F4 | STOP hangs in `hv_vmexit_finish_unload` | 9.2, 9.3: UNLOAD service and `asm_vmx_devirt`; the halt loop is deleted |
| I-F5 | Unload latch global and sticky | 5.1, 9.2: per-CPU state; no global latch; UNLOAD is the continuation point |
| I-F6 | VMCALL has no CPL check | 10.1: CPUID channel, CPL 0 + token; `VMCALL` is foreign (12.3) |
| I-F7 | Devirtualize stub restores too little | 9.1 table and 9.3 Intel sequence: CR3, GDTR/IDTR, selectors, DR7, DEBUGCTL, EFER, PAT, TR trick, VMCLEAR, checked VMXOFF, TLB flush, atomic `iretq` |
| I-F8 | Double allocation, mismatched frees | 5.3: one owner per allocation; host stack in `host_cpu.c`, regions in `vmx_cpu.c`; (already removed from `driver.c` in the tree) |
| I-F9 | Dispatcher resumes unknown exits | 8.9: every default is `hv_root_fatal`; EPT misconfig fatal; VMREAD/VMWRITE failures fatal; NULL VCPU impossible (8.2) |
| I-F10 | RDMSR/WRMSR pass-through faults the host | `core/msr_policy.c` allow-list; `hv_rdmsr_safe` with fixup on the private IDT (6.3); `#GP(0)` injection |
| I-F11 | XSETBV unvalidated | `core/xsetbv_check.c` (pure) plus `#GP(0)` injection |
| I-F12 | Identity map stops at 512 GiB | 5.5: coverage by MAXPHYADDR, 1 GiB leaves, unresolvable access is fatal |
| I-F13 | Write-then-execute logic missing | `analysis/watch_sm.c` per 02 section 3.3; interface `HVX_NP_FAULT` and `HV_PERM` (4.3, 4.5); initial state ARMED = R+X is entered only from the control plane, a write then flips to DIRTY |
| I-F14 | EPT and watches per VCPU | 5.5, 5.6: one shared `HV_NP` and watch table |
| I-F15 | TLB invalidation gaps | 5.6 flush rules; 7.3 step 5 INVEPT/INVVPID all-context before launch; 7.1 step 8 commit flush; 9.3 PGE toggle; `invept` result checked in `intel/vmx_ops.c` (`np_flush`); CR3-write path uses INVVPID (8.8) |
| I-F16 | XMM0-5 and MXCSR not preserved | 8.1: `HV_EXIT_FRAME`, MXCSR default load |
| I-F17 | Event-delivery state ignored | 8.5: vectoring re-injection and NMI-unblock handling |
| I-F18 | `vmexit_advance_rip` ignores TF | 8.6 step 3 |
| I-F19 | Control composition | `intel/vmx_launch.c` per 7.3 step 4 and 12.2: required/optional table; USER_WAIT required if advertised; VMXE guest/host mask and shadow; XSS bitmap written only when XSAVES survived |
| I-F20 | VMX still advertised | `core/cpuid_policy.c` rule `CPUID.1:ECX[5]=0`, `msr_policy.c` shadows `IA32_FEATURE_CONTROL` and `0x480-0x491`; nested-virt instructions inject `#UD` |
| I-F21 | No power handling | 9.5 |
| I-F22 | START/STOP orchestration | 5.4, 7.1, 7.5: lock, serialized, stop on first failure, rollback frees every CPU; 9.4 unload gate |
| I-F23 | `vmx.c` hardening | 7.1 step 2 per-CPU probe and intersection; `vmxe_was_set_by_us` and refusal when VMXE already set (`vmx_cpu.c`); `vmx_disable_on_cpu` replaced by the tail |
| I-F24 | Latent exception/CR handling | `HVX_EXCEPTION` path in analysis; `HV_INJECT.cr2` written with `__writecr2`; CR emulation with fixed-bit checks (8.8), backend detail |
| I-F25 | EPT hardening | `intel/ept_format.c` rejects W-without-R and X-only without the capability; `intel/mtrr.c` checks `MTRRCAP.FIX`, interval-list uniformity; arm checks capacity before consuming a split; hypervisor-page hole list (5.5, stage 7) |
| I-F26 | Miscellaneous | 11.2/11.3 own bugcheck code with recorded state; unwind data on every asm routine (`PROC FRAME`); RW NX contiguous pages (5.3); no `DbgPrintEx` in root (11.5, 6.5); `READ_GPA` range validation (10.4) |

### 13.2 AMD audit

| Id | Finding | Resolved by |
|---|---|---|
| A-F1 | VMCB state-save layout wrong | Already applied in `svm_defs.h` (01c 8.3). Remains: complete the field-offset asserts (dr7, dr6, star, kernel_gs_base, cr2, g_pat); A owner; tested in user mode (14.1) |
| A-F2 | Segment attribute packing uses Intel bits | `amd/vmcb_attr.c`: AVL/L/D/B/G at bits 8..11; fix `VMCB_SEG_ATTR_*`; pure and unit-tested with LAR samples |
| A-F3 | `vmcb_setup_guest` reads the wrong struct | 7.4 step 2: only `HV_LAUNCH_FRAME` exists and both vendors use it |
| A-F4 | Guest GPRs and RAX not seeded | 7.4 steps 2 and 4: `lf->gpr` copied to the loop image, `rax = 0` |
| A-F5 | Host and guest share the launching stack | 7.4: `asm_svm_host_entry` switches to the slot-L host stack before the first `VMRUN` |
| A-F6 | `V_INTR_MASKING=1` without INTR intercept | 7.4 step 1: `vintr = 0` (`amd/vmcb_setup.c`); CR8/TPR behaviour is backend detail with a first-run check (**unverified**) |
| A-F7 | Host side runs interruptible on guest GS/CR3 | a) no `STGI` after `VMRUN`: GIF stays 0 in root (7.4). b) `vmsave`/`vmload` pairs in the loop; VCPU found from the stack top, not the GS (8.2). c) FS/GS/TR/LDTR from one `vmsave` at launch. d) private host CR3 (6.1). e) XMM0-5/MXCSR in the frame (8.1) |
| A-F8 | No AMD devirtualize path | 9.3 AMD sequence; per-CPU state; driver uses the CPUID channel, not `VMCALL` |
| A-F9 | Event injection executes VMWRITE | `ops->inject` (4.4): AMD `amd/svm_ops.c` writes `eventinj`; core never calls Intel helpers |
| A-F10 | MSR interception dead and wrong | `MSR_PROT` set; `core/msr_policy.c` decides; EFER shadow (10.3) with only `state_save.efer` changed; `VM_HSAVE_PA`/`VM_CR` shadowed; out-of-range MSRs use `hv_rdmsr_safe` and `#GP` injection |
| A-F11 | NPF handling never resolves | 5.5 coverage and Page1GB gating, LA57 refusal; `hv_core_exit` NP path with state machine and fatal on unresolvable (4.5, 8.9) |
| A-F12 | EXITINTINFO never re-injected | 8.5 (AMD rule) |
| A-F13 | Allocation inside the exit handler | 5.3, 5.5: split pool preallocated; root forbidden to allocate (6.5, enforced by `check_root_imports.py`) |
| A-F14 | RIP advance without NRIPS | NRIPS required at probe (12.2); `advance_rip` uses `nrip`, clears `int_shadow` (8.6, 8.4 step 5) |
| A-F15 | SVMDIS with LOCK clear | `amd/svm_probe.c` and `svm_cpu.c`: refuse on SVMDIS, refuse if SVME already set (12.1) |
| A-F16 | VMMCALL ABI mismatch, no privilege check | 10.1: one ABI in `abi/aletheia_hv_abi.h`; CPUID channel; `VMMCALL` not intercepted (12.3) |
| A-F17 | Watches per VCPU | 5.5, 5.6 |
| A-F18 | `driver.c` AMD plumbing | `core/session.c` vendor-neutral; backend `cpu_create/cpu_destroy` (frees VMCB, HSAVE, host VMCB); one interlocked counter in the session; rollback clears `g_hv.vcpus[]`; QUERY reports vendor and AMD flags |
| A-F19 | Hardening and definitions | Unknown exit: fatal (8.9). SHUTDOWN intercepted: fatal with record (8.4). NPF bits 32/33: already corrected; `NPF_INFO.flags` widened to `u64` (A). VGIF/VGIF_ENABLE names: **unverified** conflict between audit and header; A checks APM Table B-1 (neither used in v1). `NPT_PERMS_*` removed. CR2 captured (7.4 step 2). S_CET/SSP/ISST: CET refused (6.4). Hypervisor pages in NPT: hole list, stage 7 (5.5). Sleep: 9.5. INVLPGA: not intercepted, **accepted** (ASID-separated; guest executes natively). Per-CPUID logging: removed. Clean bits: stay 0. Stale `build/` objects and `vc140.pdb`: removed from the tree (T) |

### 13.3 Items accepted with a reason

- **No host-side defence against kernel-mode samples** (the sample can read our driver and our `g_hv`): out of scope per 02 section 10.1.
- **NMI during the AMD or Intel devirtualize window** can in the worst case arrive while the private IDT is active; the stub counts it. At unload the count may be replayed by the control plane with `int 2` after the CPU is native (**unverified**) or dropped; accepted, counted in `HV_CPU_STATS.root_nmi_unreplayed` and logged.
- **Descriptor-cache hiding of root-mode TLB entries** is not attempted; the PGE toggle on devirtualize is the only guarantee (9.3).

---

## 14. Test strategy, milestones, open items

### 14.1 What the user-mode harness (`tests/`, owner T) covers

Compiled with plain `cl`, no WDK, from the PURE files; a fake platform (`HV_PLAT` with aligned allocation and a PA<->VA map) and a software backend `tests/fake_backend.c` that implements `HV_BACKEND_OPS` and can fail any step on a chosen CPU.

| Area | Tests |
|---|---|
| Layout | All `C_ASSERT`/`HV_STATIC_ASSERT` for `GUEST_REGISTERS`, `HV_EXIT_FRAME`, `HV_LAUNCH_FRAME`, `HV_DEVIRT_IMAGE`, `HV_EVENT`, VMCB state-save offsets, EPT/NPT entry unions; `asm_offsets.inc` generation |
| NP builders | `hv_np_build` for both formats against hand-written expectations; leaf splits keep identity PFNs and per-4 KiB memory types; coverage limits; entry-permission legality (W-without-R, X-only) |
| MTRR | `intel/mtrr.c` on constructed snapshots: fixed ranges, variable overlap precedence, interval-list uniformity, `MTRRCAP.FIX` absent |
| Host AS | `hv_pt_build`: upper-half copy, slot choice, direct map, guard holes; software page walk proves every direct-map and stack address translates and guard addresses do not |
| Plan and probe decode | `vmx_adjust_controls` with forced-on bits, the forced-control table; CPUID/VM_CR decode; refusal reasons; common-subset intersection |
| Policies | CPUID rule table (VMX/SVM bits hidden, hypervisor leaves untouched, channel leaf), MSR allow-list, XSETBV validation (I-F11 list) |
| State machine | `watch_sm.c` transition table including stale violations, ping-pong budget, unwatched fault (fatal), livelock guard |
| Event ring | single producer/consumer, critical reserve, drop accounting, `EV_LOST` |
| Guest walk | `gva_walk.c`: 4 KiB/2 MiB/1 GiB, not-present as a result, canonical checks |
| SYSCALL/SYSRET emulation | written from the manuals; run on constructed register states |
| Orchestration | `session.c` with the fake backend: START success; failure at each of steps 1..8 on first, middle and last CPU; rollback leaves no allocation (allocation counter returns to zero); UNLOAD failure on one CPU yields `FAULTED` and retains memory; repeat START/STOP 1,000 times |
| Fatal path | `hv_root_fatal` builds the devirt image and parameters correctly from a synthetic record |

What user mode cannot test: the assembly, `cpu_launch` bodies, actual VMX/SVM semantics, root faults, the devirtualize tail. Those are covered by the stage-1 acceptance list in 02 section 13 on the AMD nested host; Intel waits for hardware.

### 14.2 Milestones and freeze points

| Milestone | Content | Who | Gate |
|---|---|---|---|
| M0: interfaces frozen | `hv/*.h`, `abi/*.h`, `HV_BACKEND_OPS`, `HV_EXIT`, `HV_NP_FORMAT`, file ownership and manifest, `tools/gen_asm_offsets`, user-mode test skeleton and fake backend | C with T; I, A, L review | Both backends can compile against the headers; fake-backend orchestration tests pass |
| M1a | Core: session, probe, vcpu, launch, unload, host AS, host CPU, fatal, flight, rootlib; both backends launch with nested paging OFF, exit loop with CPUID only, unload; `DriverUnload` gating | C, I, A in parallel | AMD nested: 1,000 START/STOP, Driver Verifier clean; Intel: logic tests pass (no hardware) |
| M1b | NP tree identity, hypercall services, MSR/XSETBV policy, power callback, bugcheck callback, QUERY | C, I, A, L (rings) | Stage 1 acceptance in 02 section 13 on AMD |
| M2 | Write-then-execute, scope, snapshots, drain | L, with core and both backends for NP-fault decode | 02 stage 2 acceptance |
| M3+ | Syscall trace, hooks, memory trace, driver trace, hardening per 02 sections 6, 5, 7, 12, 13 | L, I, A | |

C owns `core/*` and the interface; I and A each deliver a backend that passes the same user-mode backend-contract tests (T writes one contract test suite, run against `fake_backend`, then reused as a checklist for the real ones).

### 14.3 Unverified items (SDM/APM and Windows behaviour, from memory)

1. `KeIpiGenericCall` IRQL range and behaviour with some CPUs virtualized (5.6).
2. Timer API for the 2 ms sync agent (5.6).
3. Kernel-mode CR3 read while attached to the System process under KVA shadow (6.1).
4. Whether Windows ever adds PML4 upper-half entries lazily after boot (6.1).
5. Kernel selector numbers 0x10/0x18/0x40 (6.3; read live instead).
6. AMD: RAX after `#VMEXIT`; GIF set by `VMRUN`; host IF after exit; clearing SVME with GIF=0; CR8/TPR with `V_INTR_MASKING = 0`; behaviour of non-intercepted `VMMCALL` from L2 (7.4, 9.3, 12.3).
7. Intel: exit-reason flag bit positions for pending MTF and VMX-root (01b N-8); MTF priority versus interrupt delivery (8.7); whether `INVEPT` alone suffices for EPT permission changes with VPID on (5.6).
8. `VMCALL` from an L1 root under Hyper-V, and Hyper-V's handling of L1 root access to synthetic MSRs (12.3).
9. `DriverUnload = NULL` refusing `sc stop` and the exact status returned (9.4).
10. IRQL of the `\Callback\PowerState` callback; Hyper-V checkpoint with an active L1 hypervisor (9.5).
11. Whether a crash dump can be written after `KeBugCheckEx` from the prepared guest context, and secondary dump data limits (11.3).
12. CNG random generation link details in a driver (7.1 step 4).
13. RAM pages aliased WB in the direct map while Windows maps them WC/UC (6.1).
14. Windows GDT mutability (9.1, avoided by the temporary GDT).
15. Free bugcheck code value (11.2).

### 14.4 Open questions for the orchestrator

1. **Release checker and suite plan.** `tools/release_check.py` and `docs/suite-plan/08` depend on `driver.c` defines and the `HV_EVENT_LOG` layout. This design moves the IOCTL codes and replaces the event layout. Update both in the same change as the ABI header (owner T for the checker; suite-plan 08 belongs to whoever owns the workbench adapter). 01a flagged the same dependency.
2. **Bugcheck code.** Which value to register (11.2).
3. **Names and tag.** Device name, service name, `.sys` name and pool tag are visible to a sample (02 section 10). The design makes them build/registry configurable; the defaults and the install story are for the document that owns hiding.
4. **Guest-visible EFER shadow on AMD.** The shadow of `EFER.SVME` is needed for correctness (the hardware requires SVME=1 in the guest VMCB). The EFER intercept list belongs in `core/msr_policy.c`; confirm with 02 section 6.2 so SCE toggling and SVME shadowing use one mechanism.
5. **AMD exact memory tracing and tier-2 hooks** depend on a bounded single-step (D6). If the project wants them on AMD, the first deliverable is a design for a bounded-exposure step, not code.
6. **`HV_CPU_HARD_LIMIT` = 1024** and per-CPU memory (about 100 KiB of root structures plus the ring and recorder, excluding NP) suit a test VM; confirm there is no target with more CPUs.

---

## 15. Reviewer additions (senior review; binding on the builders)

Changes made in place above are marked "Reviewer:". The items below had no natural home. Manual statements are from memory.

**15.1 Races and ordering.**
1. *Affinity versus the UNLOAD/PING/SYNC target.* 06 adds `R8 == v->index` to the channel checks. Keep it: it is the only thing that stops a thread that migrated between `KeSetSystemGroupAffinityThread` and `KeRaiseIrql` from unloading the wrong CPU. The caller raises to DISPATCH first, then re-reads the processor number, then issues the call.
2. *`v->state` at launch.* `hv_cpu_launch` writes `LAUNCHING` as host and `RUNNING` as guest. A fatal between the two (first exit before the guest returns) reports state `LAUNCHING`; the fatal path treats `LAUNCHING` exactly like `RUNNING` (the CPU is virtualized as soon as the first entry succeeded, which `first_entry_done` records).
3. *Launch context length.* From `cli` in `asm_hv_launch` to the first guest instruction the CPU ignores IPIs. Other processors that send a TLB-shootdown or freeze IPI spin until it answers. On Intel under a parent the VMCS program is roughly 150 `VMWRITE`s that may each exit to L0. Requirement: `cpu_launch` does no table building, no MTRR scan and no allocation; the measured IF=0 time per CPU is a rung-R4 observable with a 2 ms budget.
4. *SYNC IPI and UNLOAD.* `KeIpiGenericCall` is never issued while any CPU is `LAUNCHING` or `UNLOADING` (already implied by `control_mutex`; stated because a deadlock here is silent). The SYNC callback tolerates a CPU that is already native during STOP (it tests `state == RUNNING` first).
5. *Lazy flips are racy by design.* A CPU with a stale, more permissive translation can execute a page for up to one sync-agent period after another CPU flipped it to DIRTY. 02 section 3.4 states the bound; the capture path must therefore snapshot at the exec fault, not assume no execution happened earlier, and the event carries `WRITE_UNSEEN`/generation so the workbench can see it.
6. *Fatal on one CPU while another is in a strict SYNC.* The bugcheck freeze IPI then arrives on CPUs spinning inside `KeIpiGenericCall`; that is Windows' normal behaviour and needs nothing, but the fatal thunk must not take `control_mutex` or any lock.

**15.2 IRQL and context.**
1. `ops->probe_cpu` uses SEH around `rdmsr`; it is PASSIVE code and must not be linked into a ROOT object.
2. `cpu_enable` on AMD wraps `wrmsr EFER` in SEH at DISPATCH_LEVEL. SEH works at DISPATCH; a `#GP` there is caught. It must not be attempted with IF=0 from the launch stub.
3. The `IRP_MJ_CLEANUP` STOP runs from a work item; the work item must hold a reference on the driver object (`IoAllocateWorkItem` on the device object does) so that the image cannot unload under it.
4. The power callback may block only if it is called at or below APC_LEVEL (unverified, 14.3 item 10). If it is not, there is no way to stop synchronously and the missed-transition path (liveness probe) is the only mechanism; the callback must then do nothing except set a flag.

**15.3 Architectural requirements that were missing.**
1. *Host CR0.TS/EM* (both vendors): 7.4 and 04 section 6.2.
2. *Segment access rights, accessed bit* (Intel): 04 section 6.3.
3. *AMD DEBUGCTL and PAT at devirtualize*: 9.1 and 9.3.
4. *Private GDT descriptors are created with the accessed bit set and the TSS as "available"*, and are rebuilt at every START. On AMD every `#VMEXIT` reloads CS/SS/DS/ES from the host GDT by selector (memory), so those four descriptors must exist and be valid at exactly the selector values saved at `VMRUN`; `host_cpu.c` asserts it at create.
5. *The private PML4 is never the target of a guest `MOV CR3`* and is not in any Windows structure; the direct map makes every RAM page readable by root, so the root reader's deny set (06 section 3.6) is part of the M1b definition of done, not a later hardening.

**15.4 Diagnostics that were missing.**
1. A per-CPU counter of forwarded hypercalls by call code (low 16 bits of RCX; first 64 in the flight recorder) and of synthetic-MSR exits by index, on both vendors, reported by DIAG. They answer the nested questions of 12.3 with numbers.
2. `HV_CRASH_RECORD` gains `launch_phase` (which numbered step of 7.3/7.4 the CPU last completed) and the IST magic result, so a reset on first entry is not a blank.
3. A "last-resort" breadcrumb: before the `ud2` of 11.3 step 6 the code writes the reason and the CPU index to I/O port 0x80 (two `out` instructions, no kernel call). A parent that traces port I/O then shows why the guest reset. Usefulness under Hyper-V is unverified.
