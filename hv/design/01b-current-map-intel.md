# 01b - Current-state map, Intel half (VT-x / EPT)

Scope: `src/vmx.c`, `src/vmcs.c`, `src/ept.c`, the Intel handlers in `src/vmexit.c`, the Intel routines in `src/asm_x64.asm`, `include/vmx_defs.h`, `include/ept_defs.h`. Where those files depend on shared structures (`hv.h`, `arch.h`) or on callers in `driver.c` / `vmi.c`, those are listed so the call graph is readable, but their verdicts belong to the core-map file.

## 0. How to read this file

Sources opened in full for this file: both audits (`intel-vtx-ept-audit.md`, `amd-svm-npt-audit.md`), all seven assigned files, `hv.h`, `vmi.c`, the Intel parts of `driver.c`, the relevant parts of `arch.h`, `build.ps1` (flags only). Nothing was built or run. Another agent is editing the tree; everything below cites function and symbol names. One edit I could see already in the tree: the double allocation of the MSR bitmap and host stack (I-F8) is gone. `HvAllocVcpu` no longer allocates them and `HvFreeVcpu` has a comment saying so. I did not re-verify any other audit finding against the current tree beyond what each function entry says.

Ids: **I-Fn** is finding n in the Intel audit, **A-Fn** is finding n in the AMD audit. "Audit verified" means the audit's "checked and found correct" list covers it (Y), covers part of it (P), or does not mention it (N, meaning only my own read supports the entry).

Verdicts:
- **KEEP**: use as is (possibly moved to another file).
- **FIX**: logic is right, a bounded change is needed.
- **REWRITE**: control flow or design is wrong; reuse constants and verified rules only.
- **REMOVE**: dead, duplicated, or misleading.

SDM statements that I make from memory are marked "(SDM, from memory)"; anything I am not sure of is marked "unverified". The audits made the same caveat about section numbers; I do not repeat section numbers.

## 1. Intel control flow today (what actually happens)

Start (`IOCTL_ALETHEIA_START` -> `hv_virtualize_all_processors` -> `hv_for_each_cpu`, one CPU at a time under group affinity):

1. `hv_virtualize_current_processor` (PASSIVE): `HvAllocVcpu` -> `vmcs_alloc` (VMXON page, VMCS page, MSR bitmap, host stack, `host_rsp = top-0x10`, back-pointer stored there) -> `ept_build_identity` (private EPT for this VCPU).
2. `KeRaiseIrql(DISPATCH_LEVEL)`, `vmx_enable_on_cpu` (feature control, CR0/CR4 fixed bits, VMXON), `vmcs_clear_and_load`, `vmcs_setup_host`, `vmcs_setup_controls`.
3. `asm_capture_context(vcpu->launch_context)` returns 0, `vmcs_setup_guest` (reads `vcpu->guest_rip/rsp`, which nothing sets: I-F1), `asm_vmlaunch`.
4. Intended: guest re-emerges after `asm_capture_context` with a nonzero return (nothing arranges that: I-F2).

Exit: VMCS_HOST_RIP = `asm_vmexit_entry` -> push 16 GPR slots -> `hv_vmexit_dispatch(regs)` -> handler -> nonzero: pop GPRs, `vmresume`; zero: `hv_vmexit_finish_unload` (infinite `hlt` in `vmi.c`: I-F4).

Stop (`hv_devirtualize_current_processor`): `asm_vmcall(MAGIC, UNLOAD)` from the guest -> `vmexit_handle_vmcall` sets the global latch -> every later exit on every CPU returns 0 (I-F5) -> `hlt` forever.

Intel hardware facts that make the exit path simpler than AMD: VMCS_HOST_RSP/RIP/CR3/GS_BASE/FS_BASE are loaded by hardware on every exit, so the host stack and `hv_current_vcpu()` (via KPCR GS base) work without extra assembly. The AMD audit's A-F5 and A-F7b do not apply here. A-F7d (host CR3) does: it is I-F3.

## 2. Per-file inventory

### 2.1 `include/vmx_defs.h` (definitions only)

| Block | Contents | Used by | Audit verified | Verdict |
|---|---|---|---|---|
| 16/64/32-bit/natural-width VMCS encodings | Guest, host, control, read-only fields | `vmcs.c`, `vmexit.c`, `ept.c` (only a subset is referenced; many fields have no user) | Y for every encoding the code uses (I "checked" list) | KEEP. Unused encodings are harmless; add missing ones when needed (section 5). |
| `PIN_CTL_*`, `PROC_CTL_*`, `PROC2_CTL_*`, `EXIT_CTL_*`, `ENTRY_CTL_*` bit masks | Control bits | `vmcs_setup_controls` uses a handful | Y (bit positions) | KEEP. `PROC_CTL_MONITOR_TRAP_FLAG`, `PROC_CTL_USE_TSC_OFFSETTING`, `PROC2_CTL_ENABLE_VMFUNC`, `PROC2_CTL_ENABLE_USER_WAIT`, `PROC2_CTL_MODE_BASED_EXEC_EPT` are defined and unused; later features need them. |
| `VMENTRY_INTR_*`, `VMEXIT_INTR_INFO_*`, `GUEST_INTR_STATE_*`, `GUEST_ACTIVITY_*` | Event injection and state layouts | `vmexit_inject_interruption`, `vmexit_advance_rip`, `vmexit_handle_exception_nmi`, `vmcs_setup_guest` | Y | KEEP. `VMEXIT_INTR_INFO_NMI_UNBLOCK` has no user (I-F17). |
| `EXIT_REASON_*` basic reasons | 0-68 | `hv_vmexit_dispatch` | Y (exit reasons) | KEEP. |
| `EXIT_REASON_FLAG_MODUL`, `_PENDING_MTF`, `_VMX_ROOT`, `_VMENTRY_FAIL` | Exit-reason word flags | only `_VMENTRY_FAIL` (bit 31) is used | P. Bit 31 is right. `MODUL` and `PENDING_MTF` are both bit 28, `VMX_ROOT` is bit 29. From memory the SDM has pending-MTF at 27, exit-from-VMX-root at 28, bit 29 reserved (unverified). | FIX before anyone uses them. Two names for one bit cannot both be right. |
| `CR_ACCESS_*`, `IO_EXIT_*` qualification layouts | | `vmexit_handle_cr_access` (CR only); IO unused | Y | KEEP. |
| `VMX_ERROR_*` | VM-instruction error numbers | only a comment in `vmx.c` | N (not in audit list) | KEEP. Needed by the bugcheck decoder. `VMX_ERROR_VMCALL_IN_VMX_ROOT` (1) matters for section 4, N-2. |
| `INVEPT_TYPE_*`, `INVVPID_TYPE_*`, `INVEPT_DESCRIPTOR`, `INVVPID_DESCRIPTOR` + C_ASSERTs | | `ept_invalidate`; INVVPID has no user | Y | KEEP. |
| `VECTOR_*` | #DE #DB NMI #BP #UD #GP #PF #MC | handlers | Y | KEEP. |
| Local `C_ASSERT` redefinition | Same macro redefined in `arch.h`, `ept_defs.h`, `vmx_defs.h`, `hv.h` | all | N | FIX. Keep one definition in the lowest header (it exists to dodge a WDK strict-mode problem; one copy is enough). |

Not defined at all (checked by grep and by reading): CET guest/host fields and the "load CET state" entry/exit controls; PKRS; tertiary controls field; any `IA32_RTIT_CTL` handling; `IA32_VMX_VMFUNC` use. See N-6.

### 2.2 `include/ept_defs.h` (definitions only)

| Item | What it is | Used by | Audit verified | Verdict |
|---|---|---|---|---|
| `EPT_MEMTYPE_*`, `EPT_PAGE_WALK_LENGTH_4`, `EPT_*_INDEX`, `EPT_ENTRIES_PER_TABLE` | Index and type helpers | `ept.c` | Y | KEEP. |
| `EPT_PML4E`, `EPT_PDPTE`, `EPT_PDE`, `EPT_PDE_2MB`, `EPT_PTE`, `EPT_ENTRY`, `EPTP` unions + size asserts | Entry layouts | `ept.c` | Y ("entry and EPTP layouts") | KEEP. Add field-offset asserts for each bitfield (only total size is asserted). `EPT_PDPTE_1GB` has no user until 1 GiB leaves are built (I-F12). `EPT_PTE.user_execute` and `EPTP.enable_sss` are defined, unused. |
| `EPT_ACCESS_*` | R/W/X masks | `ept.c` | Y | KEEP. `EPT_ACCESS_RX` is the wrong initial trap permission (I-F13), see `EPT_WATCH_INITIAL_ACCESS` in `ept.c`. |
| `EPT_VIOLATION_*` qualification bits | bits 0-13 | nothing yet (`vmi_decode_ept_violation` is a stub) | Y per audit for bits 0-7; bits 8-13 are the "advanced information" bits that depend on `VMX_EPT_CAP_ADVANCED_VMEXIT_INFO` (unverified here) | KEEP; bits above 7 must be gated on that capability when decoded. |
| `EPT_VIOLATION_INFO` | Decoded form | declared; `vmi_decode_ept_violation` zeroes it | N | FIX. `qualification` is `u32` but the VMCS field is 64 bits wide; make it `u64`. |
| `EPT_IDENTITY_PDPT_COUNT`, `EPT_IDENTITY_PD_COUNT`, `EPT_IDENTITY_PDE_PER_PD` | Fixed 512 GiB geometry | `ept_build_identity` (`PDPT_COUNT` has no user) | Y as constants; wrong as a design (I-F12) | REMOVE. Geometry must come from MAXPHYADDR. |
| Local `C_ASSERT` redefinition | duplicate | | N | REMOVE (see 2.1). |

### 2.3 Intel-relevant structures in `hv.h` / `arch.h`

| Structure | Role | Problem | Verdict |
|---|---|---|---|
| `VMX_CAPABILITIES` | Cached capability MSRs, one global copy in `g_hv.caps` | Read once on one CPU (I-F23). No fields for `IA32_VMX_VMFUNC`, `IA32_VMX_PROCBASED_CTLS3`, `IA32_VMX_VMCS_ENUM`. | FIX: per-CPU snapshot plus a computed common subset. |
| `EPT_STATE` | Per-VCPU EPT pointers, split pool, `highest_gpa` | Per VCPU (I-F14). Stores the split pool VA only, so every PA<->VA step calls `MmGetPhysicalAddress`. | REWRITE: one shared instance. |
| `EPT_WATCH` (x64 per VCPU in `VCPU.watches`) | Watch slot with `pte` pointer and counters | Per VCPU; no `state` enum beyond `current_access`, `saw_write`, `saw_exec`; no owner CR3; no budget fields. | REWRITE (shared, keyed by GFN, with process scope and counters). |
| `VCPU` Intel fields (`vmxon_*`, `vmcs_*`, `host_stack`, `host_rsp`, `msr_bitmap*`, `ept`, `watches`, `launched`, `in_vmx_root`, `launch_context`, `guest_rip/rsp/rflags`, `gpr`) | | `gpr` is unused on Intel; `guest_*` are written on every exit but are the cause of I-F1 when read at launch; no per-VCPU unload flag, no exit counters, no crash-state area, no `unloading` state. | FIX/REWRITE as part of the core design. |
| `GUEST_REGISTERS` | 16 slots in push order, `rsp_dummy` at index 4 | Correct and asserted against the asm EQUs. No XMM/MXCSR area (I-F16). | KEEP, extend with an XMM save area. |
| `HV_LAUNCH_CONTEXT` | 18 u64 | Asserted against asm EQUs. The way it is consumed is wrong (I-F1/F2). | KEEP the layout if the capture design survives; otherwise REMOVE. |
| `VMX_RESULT` | 0 / 1 / 2 | Asserted against the asm macro. | KEEP. |
| `VMX_SEGMENT_ACCESS_RIGHTS`, `PSEUDO_DESCRIPTOR_64` | Segment AR word, SGDT image | Audit verified use. AMD packs attributes differently (A-F2), so only the Intel packing belongs here. | KEEP. |

### 2.4 `src/vmx.c`

| Symbol | What it does | Callers | Audit | Verified | Verdict and reason |
|---|---|---|---|---|---|
| `HV_LOG` macro | DbgPrintEx under `DBG` | local | I-F26 (DbgPrintEx from root can deadlock) | N | REWRITE. `build.ps1` defines `NDEBUG`, not `DBG`, so it is empty today. Replace with a lock-free per-CPU trace ring that is safe in VMX root. |
| `VMX_MSR_ALLOWED0/1` | Split a capability MSR | `vmx.c`, `vmcs.c` (via `vmx_adjust_controls`) | none | Y (allowed-0/allowed-1 split is implied by "vmx_adjust_controls" being verified) | KEEP. |
| `vmx_result_str` | VMX_RESULT to string | logging only | none | N | KEEP (move to shared diagnostics). |
| `vmx_last_instruction_error` | VMREAD of `VMCS_RO_VM_INSTRUCTION_ERROR`; 0 if VMREAD fails | none in the tree | I-F26 (the bugcheck does not record it) | N | KEEP. Correct; needs callers: `hv_vmx_failure`, the launch-failure path, the entry-failure handler. |
| `vmx_read_capabilities` | Reads all capability MSRs, selects TRUE MSRs by BASIC bit 55, gates `PROCBASED_CTLS2` on the primary allowed-1 bit 31 and `EPT_VPID_CAP` on allowed-1 EPT/VPID | `vmx_check_support` only | I-F23 | Y (gated reads, TRUE-MSR selection) | FIX. Logic stays. Run on every CPU, intersect, refuse to start on a mismatch; also read `IA32_VMX_VMFUNC` (when allowed), `PROCBASED_CTLS3` (when allowed) and decode `MISC` (CR3-target count, MSR-list size, activity states). Fix the "per-CPU" comment, which the code does not honour. |
| `vmx_is_intel` | CPUID.0 vendor compare | `vmx_check_support` | none | N | REMOVE. Duplicates `hv_detect_vendor` in `driver.c`. |
| `vmx_check_support` | Vendor, CPUID.1:ECX.VMX, FEATURE_CONTROL lock/enable probe (read-only), then capability read | `DriverEntry` (once, on whatever CPU loads the driver) | I-F23; shared note: START gate is Intel-only | Y (detection, FEATURE_CONTROL) | FIX. Return a structured feature mask instead of pass/fail: EPT, 4-level walk, WB EPTP, 2 MiB and 1 GiB pages, exec-only, INVEPT types, VPID and INVVPID types, unrestricted guest, MTF, TSC offsetting, VMFUNC/EPTP switching, advanced EPT-violation info, A/D bits. Today only `VMX_EPT_CAP_PAGE_WALK_4` is looked at (in `DriverEntry`), and unrestricted guest is never checked although `vmcs_setup_controls` calls it "mandatory". Needed for nested use (req 8). |
| `vmx_adjust_controls` | `(desired | allowed0) & allowed1` | `vmcs_setup_controls` x5 | none | Y | KEEP. Add a sibling that reports which requested bits did not survive (the caller currently checks only EPT and secondary-activate; see N-3). |
| `vmx_adjust_cr0` / `vmx_adjust_cr4` | OR FIXED0, AND FIXED1; CR4 forces VMXE | `vmx_enable_on_cpu` | none | Y | KEEP. Valid for the VMXON host value only. |
| `vmx_enable_on_cpu` | Lock+enable FEATURE_CONTROL if unlocked, adjust and write CR0/CR4, stamp revision, `asm_vmxon`; on failure clears CR4.VMXE | `hv_virtualize_current_processor` | I-F23 (VMXE clear when it was already set: #GP), I-F15 (no INVEPT after VMXON), I-F26 (RTIT_CTL, unverified) | P (FEATURE_CONTROL write, fixed-bit adjustment verified; the failure path is the finding) | FIX. Record whether VMXE was set on entry and restore that; fail early if the CPU is already in VMX operation or VMXE was already set by someone else; `INVEPT` all-context straight after VMXON; check `IA32_VMX_BASIC` size/memtype; do not rewrite CR0 when the value is unchanged. |
| `vmx_disable_on_cpu` | VMXOFF, clear VMXE | none (dead; `driver.c` open-codes it) | I-F23, I-F7 | N | REWRITE. It becomes the final step of the real devirtualize path (VMCLEAR, check VMXOFF result, restore the VMXE state saved at entry, flush TLB). |

Summary vmx.c: 10 functions: 5 keep, 3 fix, 1 rewrite, 1 remove (plus one macro to rewrite).

### 2.5 `src/vmcs.c`

| Symbol | What it does | Callers | Audit | Verified | Verdict and reason |
|---|---|---|---|---|---|
| `VMCS_WR` macro | VMWRITE; early-return HV_ERR_VMWRITE | all setup functions | none | N | KEEP the pattern; extend it to record the failing field encoding and VM-instruction error into the bring-up diagnostics. A failed setup write must say which field. |
| `vmcs_cap_msr` | TRUE vs legacy MSR | `vmcs_setup_controls` | none | Y (TRUE-MSR selection) | KEEP. |
| `GDT_DESCRIPTOR_64` + asserts | 16-byte descriptor image | `vmcs_segment_base_from_gdt` | none | Y (TR 16-byte descriptor base) | KEEP, move to a shared x86-state module. The AMD side also reads descriptors. |
| `vmcs_segment_base_from_gdt` | Base from GDT, including the upper 32 bits for system descriptors | `vmcs_setup_guest`, `vmcs_setup_host` | none | Y | KEEP. Add a bounds check against the GDT limit. TI=1 selectors are unsupported (documented TODO). |
| `vmcs_segment_access_rights` | LAR to VMX AR: `(lar>>8)&0xF0FF`, null index to unusable | `vmcs_setup_guest` | none | Y (`(lar>>8)&0xF0FF`, unusable for null LDTR) | FIX. A LAR failure returns AR 0 (not present, not unusable), which fails VM entry. Surface LAR's ZF and mark unusable (the code's own TODO). Intel packing only; AMD packing is different (A-F2). |
| `vmcs_segment_limit` | LSL, 0 for null | same | none | Y | KEEP. |
| `vmcs_alloc_contiguous_page` / `vmcs_free_contiguous_page` | One zeroed, contiguous, PAGE_READWRITE page | `vmcs_alloc`, `vmcs_free` | I-F26 (contiguous allocations are executable) is about `MmAllocateContiguousMemory`; this code already uses the Node variant with PAGE_READWRITE | P | KEEP. No memtype check against `IA32_VMX_BASIC[53:50]` (documented TODO). |
| `vmcs_write` | VMWRITE wrapper; NT_ASSERT (compiled out); returns HV_ERR_VMWRITE | every handler and setup function | I-F9, I-F26 | N | REWRITE. In the exit path a failed VMWRITE must not be ignored: `vmexit_*` all cast it to `(void)`. Make exit-path writes bugcheck with field, value, VM-instruction error; keep a checked variant for setup. |
| `vmcs_read` | VMREAD wrapper; returns 0 on failure | every handler | I-F9 | N | REWRITE. Returning 0 on failure turns a bad field into silent wrong behaviour (for example exit reason 0 = exception/NMI). |
| `vmcs_alloc` | Allocates VMXON page, VMCS page, MSR bitmap page, host stack (`ExAllocatePool2`, `KERNEL_STACK_SIZE`), zeroes it, 16-byte-aligns top, `host_rsp = top-0x10`, stores `&vcpu` at `[host_rsp]` | `HvAllocVcpu` | I-F8 (double allocation: now fixed in `driver.c`), A-F18 (shared) | Y (VMXON region and VMCS stamping, alignment with `asm_vmexit_entry`) | FIX. Add a guard page below the host stack (overflow in root is currently silent memory corruption), a per-VCPU crash-state area, and VMCS size/memtype checks. The `[host_rsp]` back-pointer is currently unused (the dispatcher uses KPCR); I recommend using it. |
| `vmcs_free` | Frees stack (`ExFreePoolWithTag`), bitmap, VMCS, VMXON | `HvFreeVcpu`, `vmcs_alloc` fail path | I-F8 (mismatched free; the mismatch is gone now that `driver.c` no longer allocates the stack) | Y | FIX. Must never run while this CPU can still take an exit; assert `!in_vmx_root` and that VMXOFF completed. |
| `vmcs_clear_and_load` | VMCLEAR then VMPTRLD, `launched=0` | `hv_virtualize_current_processor` | none | Y (VMCLEAR then VMPTRLD, CF/ZF decode) | KEEP. |
| `vmcs_setup_guest` | Snapshots CRs, DR7, all segments (selector/base/limit/AR), GDTR/IDTR, DEBUGCTL, PAT, EFER, SYSENTER, link pointer = ~0, activity/interruptibility 0, RIP/RSP/RFLAGS from `vcpu->guest_*` | `hv_virtualize_current_processor` | I-F1 (RIP/RSP never set), I-F2 (RAX), I-F7 (guest-field use at unload) | Y except RIP/RSP | FIX. Take the resume context as an explicit parameter instead of reading `vcpu->guest_*`; fail on RIP 0 in non-debug builds (the current `NT_ASSERTMSG` is compiled out). The rest (~90% of the function) stays. Guest CR0/CR4 are read live, after `vmx_enable_on_cpu` has already adjusted them and set VMXE; keep that order so the guest snapshot matches the host fields. |
| `vmcs_setup_host` | Host selectors (RPL/TI stripped), CR0/CR3/CR4, FS/GS/TR/GDTR/IDTR bases, SYSENTER, PAT, EFER, RSP, RIP = `asm_vmexit_entry` | `hv_virtualize_current_processor` | I-F3 (host CR3 = the IOCTL caller's CR3), I-F7 (GDTR/IDTR limits 0xFFFF after exit) | Y except CR3 | FIX. Use a CR3 saved in `DriverEntry` from the System process. Decide separately (N-1) whether host GDT/IDT/TSS stay Windows's or become private. |
| `vmcs_setup_controls` | Pin = required bits only; proc = MSR bitmaps + secondary; proc2 = EPT, unrestricted guest, VPID, RDTSCP, INVPCID, XSAVES, conceal-VMX-from-PT; entry = IA-32e, debug, PAT, EFER; exit = host addr-size, debug, PAT, EFER; EPTP, VPID = index+1; MSR bitmap; exception bitmap 0; CR masks 0 | `hv_virtualize_current_processor` | I-F14, I-F15, I-F17, I-F19, I-F20 | P. Bit choices Y; composition is the finding. | REWRITE. Keep the adjust-per-group pattern and the bit choices the audit verified. Replace the unconditional composition with a table of required vs optional controls where a required control that does not survive adjustment fails the launch with a reason, and an optional one is dropped together with the matching CPUID bit (N-3). Add: CR4.VMXE guest/host mask and shadow (I-F19), explicit XSS-exiting bitmap only when the control survived (N-4), USER_WAIT when allowed, EPTP from the shared EPT, populated MSR bitmap, exception bitmap policy, the controls needed by the new analysis features (section 5). |

Summary vmcs.c: 14 functions: 6 keep, 5 fix, 3 rewrite.

### 2.6 `src/ept.c`

| Symbol | What it does | Callers | Audit | Verified | Verdict and reason |
|---|---|---|---|---|---|
| `EPT_SPLIT_POOL_PAGES` (128) | Size of the per-VCPU 4 KiB PT pool | `ept_build_identity` | I-F25 | N | REWRITE. 128 PTs = 128 distinct 2 MiB regions that can ever be watched or split for MTRR boundaries (N-11). Size from the watch budget; refill from a PASSIVE worker. |
| `EPT_WATCH_INITIAL_ACCESS` = RX | Initial trap permission | `ept_watch_page` | I-F13 | N | REMOVE. R+X can never let the write that is being trapped complete. |
| `MTRR_FIXED_TOP`, `MTRR_VAR_RANGE`, `g_mtrr` | File-static MTRR snapshot | `ept.c` | I-F25 | Y (fixed-range index arithmetic, variable-range matching) | KEEP the data and rules; move to a pure-logic module that takes a snapshot struct, so it compiles in user mode. |
| `ept_alloc_pages` / `ept_free_pages` | Zeroed contiguous PAGE_READWRITE allocation bounded by `g_mtrr.phys_mask`; free | `ept_build_identity`, `ept_destroy` | none | N | KEEP. PASSIVE only. Requests up to 2 MiB contiguous per call; that can fail on a long-running machine, so the shared EPT should allocate once, early. |
| `ept_entry_set_access` | Sets R/W/X bits on any entry | `ept_set_access`, `ept_watch_page`, `ept_unwatch_page` | I-F25 (W without R and X-only are misconfigurations unless exec-only is supported) | Y (entry layouts) | FIX. Reject W-without-R; accept X-only only with `VMX_EPT_CAP_EXEC_ONLY`. |
| `ept_maxphyaddr` | CPUID.80000008h EAX[7:0], 36 as legacy fallback | `ept_mtrr_init` | I-F25 (map not bounded by it) | N | KEEP. Use it to size the map (I-F12). |
| `ept_mtrr_init` | Reads fixed and variable MTRRs, default type, enable bits; tracks highest described address | `ept_build_identity`, `ept_memtype_for_gpa` (lazy) | I-F25 | P. Variable-range reads Y; fixed-range reads are unconditional (the finding). | FIX. Read the fixed MSRs only when `IA32_MTRRCAP.FIX`. Make initialization single-shot and reentrancy-safe (it is a file-static global with no lock; today it is only called serially from PASSIVE). Re-read after resume. |
| `ept_mtrr_fixed_type` | Type for an address below 1 MiB | `ept_memtype_for_gpa` | none | Y | KEEP. |
| `ept_memtype_for_gpa` | MTRR precedence: disabled gives UC; fixed first; variable overlap UC wins, WT+WB gives WT, otherwise UC | `ept_2mb_uniform`, `ept_split_2mb`, exported in `hv.h` | none | Y (precedence) | KEEP. Drop the unused `vcpu` parameter. |
| `ept_2mb_uniform` | Per-4 KiB memtype scan of a 2 MiB span | `ept_build_identity` | I-F25 (over 10^9 calls per VCPU when an MTRR reaches the top of the map) | N | REWRITE. Compute memory types as a sorted interval list once, then answer "is this 2 MiB span uniform" by interval lookup. Pure logic; testable in user mode against hand-made MTRR snapshots. |
| `ept_locate_pde` | PML4[0] only; `pd_pages + pdpt_i*4K` | `ept_split_2mb`, `ept_get_pte` | I-F12 | N | REWRITE. Generic multi-PML4E walker. |
| `ept_pt_va_from_pde` | PT VA = pool base + (PA - pool PA), calls `MmGetPhysicalAddress` on the pool each time | `ept_get_pte` | none | N | REWRITE. Store the pool PA; do not call Mm in the exit path. |
| `ept_split_pool_take` | Bump allocation from the pool | `ept_split_2mb` | none | N | FIX. Per VCPU today; shared EPT needs an interlocked or locked bump, exhaustion accounting, and a deferred refill. Calls `MmGetPhysicalAddress` per take. |
| `ept_split_2mb` | Builds 512 identity PTEs with per-4 KiB memtype, RWX; publishes the PDE with one 64-bit store | `ept_get_pte`, `ept_build_identity` | I-F15 (comment cites a post-build INVEPT that does not exist) | Y (identity PFNs, per-4 KiB types, single 64-bit publish) | FIX. Correct as written; the caller contract about INVEPT must be real. Also needs a 1 GiB-leaf split once 1 GiB pages are used, and must not split a leaf that carries watch permissions without carrying them to the children. |
| `ept_get_pte` | Walk to the 4 KiB PTE, splitting if asked | `ept_set_access`, `ept_watch_page` | I-F12 | N | FIX. Returns a raw pointer into a table that other CPUs may be changing; with a shared EPT the caller needs the lock held. |
| `ept_set_access` | Set R/W/X on one 4 KiB page, then `ept_invalidate` | none outside `ept.c` (no callers) | I-F25 | N | FIX. Becomes the single permission-change primitive of the shared EPT (with the all-CPU invalidation protocol). |
| `ept_find_watch` | Linear scan of `vcpu->watches[64]` | `ept_watch_page`, `ept_unwatch_page` | I-F14 | N | REWRITE. Shared table keyed by GFN (hash or sorted), not a per-VCPU array. |
| `ept_watch_page` | Split, install RX, record watch, INVEPT | `vmexit_handle_vmcall` (WATCH_GPA) | I-F13, I-F14, I-F25 (consumes a split before checking for a free slot) | N | REWRITE. Check capacity first; arm from an IOCTL path at PASSIVE with a pre-split page rather than from a VMCALL in the exit path; initial state must allow the planned write (see section 5). |
| `ept_unwatch_page` | Restore RWX, free the slot | `vmexit_handle_vmcall` (UNWATCH_GPA) | I-F14 | N | REWRITE with the shared table. The split PT is never returned (acceptable, but accounted). |
| `ept_invalidate` | INVEPT single-context if `INVEPT_SINGLE` else all-context; ignores the result | `ept_set_access`, `ept_watch_page`, `ept_unwatch_page`, `vmexit_handle_ept_violation` | I-F15 | Y (descriptor and type choice) | FIX. Check the result and bugcheck on failure (SDM, from memory: a failing INVEPT means a bad type or descriptor, which is a hypervisor bug). With a shared EPT: invalidate on the local CPU immediately, request it on the others. |
| `ept_build_identity` | Capability gate, MTRR init, allocate PML4 + PDPT + 512 PDs + 128-PT pool per VCPU, fill 2 MiB WB/UC/other leaves, split mixed spans, build EPTP (WB, walk 3, A/D off) | `HvAllocVcpu` | I-F12, I-F14, I-F25; A-F18 (START gate and `HvAllocVcpu` call this on AMD) | P. EPTP and capability gating, entry composition Y. Geometry is the finding. | REWRITE the geometry and allocation (one shared map sized from MAXPHYADDR, 1 GiB leaves where `VMX_EPT_CAP_1GB_PAGE`, one allocation). KEEP the entry-composition and EPTP rules. About 2.6 MiB contiguous per VCPU today. |
| `ept_destroy` | Frees the four allocations, zeroes the EPT state, clears the watch table | `HvFreeVcpu`, `ept_build_identity` fail path | none | N | FIX. Idempotent today (good: it is called twice on a build failure). Must only run after every CPU has left VMX operation. |

Summary ept.c: 20 functions: 5 keep, 8 fix, 7 rewrite; 2 constants to remove or rewrite.

### 2.7 `src/vmexit.c`, Intel handlers

The AMD half of this file (`svm_*`, `hv_svm_vmexit_dispatch`) is out of scope. Shared state noted: `g_vmexit_unload_requested` is used by both.

| Symbol | What it does | Callers | Audit | Verified | Verdict and reason |
|---|---|---|---|---|---|
| `g_vmexit_unload_requested` | Process-global unload latch | `vmexit_handle_vmcall`, `hv_vmexit_dispatch`, `svm_handle_vmmcall` | I-F5, A-F8b | N | REMOVE. Replace with a per-VCPU flag set only by that CPU's own request. |
| `vmexit_read_gpr`, `vmexit_write_gpr` | Index to GPR; RSP through the VMCS | `vmexit_handle_cr_access` | none | Y (GPR index decoding incl. RSP) | KEEP. `vmcs_write` failure is ignored here. |
| `vmexit_advance_rip` | RIP += exit length; clears STI and MOV-SS shadow; caches `guest_rip` | most handlers | I-F18 | Y (advance, instruction length) | FIX. Handle RFLAGS.TF (pending-debug BS bit or inject #DB). Does not touch `guest_rsp/rflags` caches. |
| `vmexit_inject_interruption` | Builds the entry interruption-info word; error code; instruction length for types 4/5/6 | `vmexit_inject_exception`, `vmexit_handle_exception_nmi` | I-F17, I-F24 (CR2) | Y (instruction length for software-type injections) | FIX. Check whether an event is already pending at entry (IDT-vectoring re-injection, I-F17) before overwriting the field; load CR2 for #PF with `__writecr2`. |
| `vmexit_inject_exception` | Hardware-exception wrapper | `vmexit_handle_msr_write`, `vmexit_handle_vmcall`, `vmexit_handle_vmx_instruction`, AMD handlers (A-F9: executes VMWRITE on AMD) | A-F9 | Y (#UD, #GP error code 0) | KEEP. The AMD handlers must stop calling it. |
| `vmexit_handle_cpuid` | `__cpuidex` passthrough; clears ECX[31] on leaf 1; synthetic leaf 0x40000000 only for EDX == magic; zero-extends results; logs; advances | dispatcher | I-F20 (VMX bit still reported) | Y (zero-extension and advance) | REWRITE as a table-driven filter. Keep passthrough as the default and the knock-gated vendor leaf. Add the VMX bit, other bits that must match granted controls (N-3), and a policy for the hypervisor bit that does not break nested guests (N-2). Logging every CPUID is not acceptable at CPUID rates (shared `vmi_log_event`). |
| `vmexit_handle_ept_violation` | Calls `vmi_decode_ept_violation` (stub), `vmi_on_ept_violation` (stub, returns 0), `ept_invalidate`, ignores the result; no RIP advance | dispatcher | I-F9, I-F12, I-F13, I-F17 | N | REWRITE. Decode (qualification bits 0-2 and 7, `VMCS_RO_GUEST_PHYSICAL_ADDR`, `VMCS_RO_GUEST_LINEAR_ADDR`, bit 12 NMI-unblock), call the shared state machine, re-arm; an unwatched or unresolvable violation restores RWX once or bugchecks. |
| `vmexit_handle_ept_misconfig` | Logs and returns (no-op) | dispatcher | I-F9 | N | REWRITE as a bugcheck with GPA, the walked entries, and the VMCS. A misconfiguration is a hypervisor bug by construction. |
| `vmexit_handle_cr_access` | Emulates MOV to/from CR0/3/4/8, CLTS, LMSW | dispatcher | I-F15 (no INVVPID on CR3 write), I-F24 (no FIXED checks, no reserved-bit checks, CR8 dropped) | Y for the qualification layout | REWRITE if CR3-load exiting is adopted for process scoping; REMOVE otherwise. It is unreachable today: CR masks are 0 and CR3 exiting is not requested. |
| `vmexit_is_vmx_capability_msr` | `IA32_VMX_BASIC..IA32_VMX_PROCBASED_CTLS3` range test | `vmexit_handle_msr_write` | none | N | KEEP. Dead until the MSR bitmap actually traps these MSRs (it traps nothing now). |
| `vmexit_handle_msr_read` | `__readmsr(ecx)` in root, split to EDX:EAX, advance | dispatcher | I-F10 | N | REWRITE. Allow-list; inject #GP(0) for anything out of range or not allowed. Reached today only for MSRs outside 0-1FFFh / C0000000h-C0001FFFh, which exit regardless of the bitmap (SDM, from memory). |
| `vmexit_handle_msr_write` | #GP for FEATURE_CONTROL and VMX capability MSRs; EFER mirrored into the VMCS; everything else `__writemsr` in root | dispatcher | I-F10, I-F24 | N | REWRITE. Same allow-list; every context-switched MSR (EFER, PAT, SYSENTER, FS/GS base) goes to its VMCS guest field. Writing EFER must also revisit `ENTRY_CTL_IA32E_MODE_GUEST` consistency (the code's own TODO). |
| `vmexit_handle_xsetbv` | Executes `_xsetbv` in root unvalidated | dispatcher | I-F11 | N | REWRITE (small): the validation list in I-F11, #GP(0) otherwise. |
| `vmexit_handle_exception_nmi` | Logs; re-injects HW/SW/privileged exceptions with the same type; NMI dropped | dispatcher | I-F24 (NMI dropped, #DB without DR6, CR2) | N | REWRITE. Unreachable now (exception bitmap 0, NMI exiting off). Needed once #BP/#DB/#PF are intercepted for hooks. |
| `vmexit_handle_vmcall` | Non-magic gives #UD; PING, UNLOAD (global latch), WATCH_GPA, UNWATCH_GPA, DRAIN (unsupported) | dispatcher | I-F5, I-F6, N-2 | N | REWRITE. CPL 0 check plus a per-boot secret; per-VCPU unload; arm watches from the control IOCTL, not from a guest VMCALL; non-magic VMCALL policy is an open problem (N-2). |
| `vmexit_handle_vmx_instruction` | #UD, no RIP advance | dispatcher | I-F20 | Y (#UD for guest VMX instructions) | KEEP. Pair with hiding the VMX CPUID bit. |
| `hv_vmexit_dispatch` | `hv_current_vcpu()`, three VMREADs (RIP/RSP/RFLAGS) cached into the VCPU, exit-reason decode, `switch`, check latch, return 1/0 | `asm_vmexit_entry` | I-F5, I-F9, I-F17 | P. Routing of the handled reasons Y. | REWRITE. Keep the `switch` shape. Entry-failure and every unhandled reason (TRIPLE_FAULT, INIT, SIPI, GETSEC, MCE-during-entry, unexpected) bugcheck with recorded state; NULL VCPU bugchecks; per-VCPU unload; re-inject IDT-vectoring events; avoid the three unconditional VMREADs (every VMREAD can itself be a nested exit under some parents; unverified). |

Summary vmexit.c Intel: 17 functions: 5 keep, 2 fix, 10 rewrite; 1 variable to remove.

### 2.8 `src/asm_x64.asm`, Intel routines

| Symbol | What it does | Callers | Audit | Verified | Verdict and reason |
|---|---|---|---|---|---|
| `GR_*`, `LC_*`, `SHADOW_SPACE` EQUs | Struct offsets mirrored from `hv.h` | asm | none | Y (EQUs match both structs) | KEEP. `hv.h` pins them with `C_ASSERT`. |
| `VMX_RESULT_DECODE` macro | CF to 2, ZF to 1, else 0 | all wrappers | none | Y (CF/ZF decoding) | KEEP. |
| `asm_vmxon`, `asm_vmclear`, `asm_vmptrld` | Operand through the stack, then decode (POP preserves flags) | `vmx_enable_on_cpu`, `vmcs_clear_and_load` | none | Y | KEEP. |
| `asm_vmxoff` | VMXOFF, decode | `hv_virtualize_current_processor` failure path, `hv_devirtualize_current_processor` | I-F7 (unchecked in the devirtualize stub) | Y | KEEP. |
| `asm_vmread` | `vmread rax, rcx`; store through RDX; decode | `vmcs_read`, `vmx_last_instruction_error` | none | Y (operand order) | KEEP. Stores a stale RAX on failure; callers must use the result. |
| `asm_vmwrite` | `vmwrite rcx, rdx`; decode | `vmcs_write` | none | Y | KEEP. |
| `asm_vmlaunch` | VMLAUNCH, decode on failure | `hv_virtualize_current_processor` | I-F2 | Y as a wrapper | REWRITE. Folds into a launch stub that seeds guest GPRs and RAX (I-F2). A bare wrapper cannot do that. |
| `asm_vmresume` | VMRESUME, decode | none (the exit stub inlines its own) | none | Y | REMOVE (or keep only as a test hook). Unused. |
| `asm_invept` | `invept rcx, xmmword ptr [rdx]`; decode | `ept_invalidate` | none | Y (descriptor). ml64 acceptance of the mnemonic is unverified (audit "not verified"). | KEEP. |
| `asm_invvpid` | INVVPID, decode | none | I-F15 (no callers) | Y | KEEP. Needs callers. |
| `asm_read_cs/ss/ds/es/fs/gs`, `asm_read_tr`, `asm_read_ldtr` | `mov ax, seg` / `str` / `sldt`, zero-extend | `vmcs_setup_guest`, `vmcs_setup_host`; AMD `vmcb.c` too | none | Y | KEEP, shared. |
| `asm_read_gdtr`, `asm_read_idtr` | `sgdt`, `sidt` into a 10-byte struct | same | none | Y (GDT/IDT bases and limits) | KEEP, shared. |
| `asm_read_seg_access_rights`, `asm_read_seg_limit` | LAR/LSL; 0 on failure (ZF lost) | `vmcs_segment_access_rights`, `vmcs_segment_limit`; AMD `vmcb.c` | none | Y | FIX. Return success separately so a failed LAR is not indistinguishable from AR 0. |
| `asm_read_rflags` | `pushfq; pop rax` | `vmcs_setup_guest` | none | N | KEEP. |
| `asm_capture_context` | setjmp-style: stores GPRs, RFLAGS, RSP = rsp+8, RIP = return address; returns 0 | `hv_virtualize_current_processor` (+ AMD) | I-F1, I-F2, A-F3, A-F4 | Y as a capture (AMD audit: "correct setjmp-style capture") | REWRITE. Replace the "return twice" scheme (it depends on `rax` being 1 at an unrelated `vmlaunch`, and on the compiler preserving locals across a setjmp-like call) with an explicit guest entry stub; see the core design. Also no unwind data. |
| `asm_restore_context` | Reload GPRs and jump to `ctx.rip` | none | I-F2 | N | REMOVE. No callers; the design that needed it is gone. |
| `asm_vmexit_entry` (entry, dispatch call, resume path, VMRESUME-failure path) | 16 pushes in struct order, `rcx = &regs`, shadow space, call, pop, `vmresume`; failure path calls `hv_vmx_failure` | VMCS_HOST_RIP only | I-F16 (no XMM/MXCSR), I-F26 (no unwind data), I-F9 | Y (push/pop order, EQUs, RSP/RIP/RFLAGS source, alignment with `host_rsp` = top-0x10, VMRESUME failure reaches `hv_vmx_failure`) | FIX. Keep the structure. Add XMM0-5 + MXCSR save/restore, `.pdata/.xdata`, a recorded exit counter, and read the VCPU from `[host_rsp]` instead of KPCR so a bad GS cannot send the dispatcher to the wrong VCPU. |
| `vmexit_unload` tail (inside `asm_vmexit_entry`) | Calls `hv_vmexit_finish_unload` | | I-F4 | N | REWRITE. The callee is `for(;;) hlt`. |
| `asm_devirtualize_and_resume` | VMXOFF; `popfq` on the hypervisor stack; plant RIP at `guest_rsp-8`; reload GPRs; `ret` | `hv_vmexit_finish_unload` (declared; the stub callee never reaches it) | I-F7 | N | REWRITE. Missing: guest CR3, GDTR/IDTR limits, DS/ES/FS, DR7, DEBUGCTL, VMXOFF result check, VMCLEAR, TLB flush, atomic RFLAGS+RSP+RIP load (IRETQ), and CPL handling (I-F6). |
| `asm_vmcall` | RAX/RCX/RDX/R8 shuffle, `0F 01 C1`, RAX return | `hv_devirtualize_current_processor` | I-F6 | Y (opcode bytes verified for the AMD twin; VMCALL = 0F 01 C1 from memory) | KEEP as the guest-side hypercall wrapper. |

The AMD block of the file (`asm_svm_run`, `asm_vmsave`, `asm_vmload`, `asm_clgi`, `asm_stgi`, `asm_invlpga`, `asm_vmmcall`, `asm_svm_vmexit_entry`) is out of scope.

Summary asm Intel, by table row: keep 12 rows (EQUs, decode macro, vmxon/vmclear/vmptrld, vmxoff, vmread, vmwrite, invept, invvpid, segment-register reads, gdtr/idtr reads, rflags, vmcall: counted as listed), fix 2 (`asm_read_seg_*` pair, `asm_vmexit_entry`), rewrite 4 (`asm_vmlaunch`, `asm_capture_context`, the unload tail, `asm_devirtualize_and_resume`), remove 2 (`asm_vmresume`, `asm_restore_context`). Rows group several symbols, so these are row counts, not symbol counts.

### 2.9 Intel-touching code outside the assigned files (verdicts owned by the core map)

| Symbol | File | Role | Audit | Intel-side note |
|---|---|---|---|---|
| `hv_virtualize_current_processor` (Intel branch) | `driver.c` | Order shown in section 1 | I-F1, I-F2, I-F22, A-F18 | Rewrite; the order VMXON -> VMCLEAR/VMPTRLD -> host -> controls -> guest -> launch is right and should survive. |
| `hv_devirtualize_current_processor` | `driver.c` | Hypercall unload via `asm_vmcall` | I-F4, I-F5, I-F22 | Rewrite; shares the problem on AMD (A-F8a). |
| `hv_current_vcpu` | `driver.c` | `g_hv.vcpus[KeGetCurrentProcessorNumberEx]` | A-F7b (AMD only) | Works on Intel because host GS base is loaded on exit. NULL is not checked by the dispatcher. |
| `hv_vmx_failure` | `vmi.c` | KeBugCheckEx(0xE1, rflags,0,0,0) | I-F26 | Rewrite: own bugcheck code, VM-instruction error, VMCS snapshot. |
| `hv_vmexit_finish_unload` | `vmi.c` | `for(;;) __halt()` | I-F4, A-F8b | Rewrite. |
| `vmi_decode_ept_violation`, `vmi_on_ept_violation`, `vmi_on_page_fault`, `vmi_log_event`, `vmi_drain_events`, `vmi_read_guest_physical` | `vmi.c` | All stubs | I-F13 | New code. The vendor-neutral state machine belongs in core; only the qualification decode is Intel. |
| `HvAllocVcpu`, `HvFreeVcpu`, `hv_for_each_cpu`, `DriverEntry` probe | `driver.c` | Allocation, serial affinity loop, probe | I-F8 (fixed), I-F22 | `DriverEntry` gates `ept_supported` on 4-level walk only. |

## 3. Which audit findings land where (reverse index)

| Finding | Function(s) in the Intel half |
|---|---|
| I-F1 | `vmcs_setup_guest`; `hv_virtualize_current_processor` |
| I-F2 | `asm_capture_context`, `asm_vmlaunch`; `hv_virtualize_current_processor` |
| I-F3 | `vmcs_setup_host` |
| I-F4 | `hv_vmexit_finish_unload`; the `vmexit_unload` tail of `asm_vmexit_entry` |
| I-F5 | `g_vmexit_unload_requested`, `hv_vmexit_dispatch`, `vmexit_handle_vmcall` |
| I-F6 | `vmexit_handle_vmcall`, `asm_devirtualize_and_resume` |
| I-F7 | `asm_devirtualize_and_resume`, `vmx_disable_on_cpu`, `vmcs_setup_host` (limits), `vmcs_setup_guest` (source of restore values) |
| I-F8 | `vmcs_alloc`, `vmcs_free`, `HvAllocVcpu` (apparently fixed) |
| I-F9 | `hv_vmexit_dispatch`, `vmexit_handle_ept_misconfig`, `vmexit_handle_ept_violation`, `vmcs_read`, `vmcs_write` |
| I-F10 | `vmexit_handle_msr_read`, `vmexit_handle_msr_write` |
| I-F11 | `vmexit_handle_xsetbv` |
| I-F12 | `ept_build_identity`, `ept_locate_pde`, `EPT_IDENTITY_*` |
| I-F13 | `ept_watch_page`, `EPT_WATCH_INITIAL_ACCESS`, `vmexit_handle_ept_violation`, `vmi.c` stubs |
| I-F14 | `ept_build_identity` (per VCPU), `EPT_STATE`, `EPT_WATCH`, `ept_find_watch`, `ept_watch_page`, `ept_unwatch_page`, `vmexit_handle_vmcall` |
| I-F15 | `vmx_enable_on_cpu`, `ept_invalidate`, `ept_split_2mb` (comment), `vmexit_handle_cr_access`, `asm_invvpid` (no callers), `asm_devirtualize_and_resume` |
| I-F16 | `asm_vmexit_entry`, `GUEST_REGISTERS` |
| I-F17 | `hv_vmexit_dispatch`, `vmexit_handle_ept_violation`, `vmexit_inject_interruption` |
| I-F18 | `vmexit_advance_rip` |
| I-F19 | `vmcs_setup_controls` |
| I-F20 | `vmexit_handle_cpuid`, `vmexit_handle_vmx_instruction` |
| I-F21 | none yet (no power handling exists) |
| I-F22 | `driver.c` orchestration |
| I-F23 | `vmx_enable_on_cpu`, `vmx_read_capabilities`, `vmx_disable_on_cpu` |
| I-F24 | `vmexit_handle_exception_nmi`, `vmexit_inject_interruption`, `vmexit_handle_cr_access` |
| I-F25 | `ept_mtrr_init`, `ept_entry_set_access`, `ept_watch_page`, `ept_2mb_uniform`, `ept_build_identity` |
| I-F26 | `hv_vmx_failure`, `asm_vmexit_entry` (unwind), `vmcs_alloc_contiguous_page` (already RW), `vmi_log_event`, `HV_LOG` |
| A-F5, A-F7b | do not apply to Intel (hardware loads host RSP/RIP/GS) |
| A-F7d | same as I-F3 |
| A-F18 | `vmcs_alloc` double allocation (shared); `ept_build_identity` called on AMD |

## 4. Things I found that the audits do not list

Each is from reading the code, with the confidence marked.

**N-1. Root-mode faults land in Windows's IDT.** `vmcs_setup_host` points VMCS_HOST_IDTR_BASE at the live Windows IDT and GDT. Any exception in VMX root (a bug in a handler, a stack overflow, NMI, #MC) dispatches to Windows's handlers on the host stack, with host CR3 and IF=0, and Windows does not know it is in a hypervisor. That produces an unrelated bugcheck or a triple fault, not the "diagnosable bugcheck with recorded state" the quality bar asks for. Hardware behaviour (host IDTR base is loaded from the VMCS on exit) is certain; what Windows then does is unverified. Recommendation for the design: a private host GDT/IDT/TSS with IST stacks whose vectors all end in a root-fault bugcheck stub that saves state. This also removes the I-F7 GDTR/IDTR-limit restoration problem for the host side (the guest ones are still restored on unload).

**N-2. Foreign VMCALL breaks an enlightened nested guest, and cannot be replayed.** `vmexit_handle_vmcall` injects #UD for any VMCALL whose RAX is not the magic. The test guest is a Hyper-V VM. Windows detects Hyper-V from CPUID before this hypervisor launches and then issues VMCALL hypercalls through the hypercall page (TLFS, unverified): TLB flushes, IPIs, spin-wait notifications. After launch each one would become #UD. Hiding CPUID.1:ECX[31] (done in `vmexit_handle_cpuid`) does not help, because the guest has already decided. Replaying the VMCALL from root is not possible either: VMCALL in VMX root operation fails with VM-instruction error 1 (`VMX_ERROR_VMCALL_IN_VMX_ROOT` is in `vmx_defs.h`; SDM, from memory). Hyper-V synthetic MSRs 0x40000000 and up also always exit (outside the bitmap ranges), so the guest's EOI and timer MSR traffic is routed through `vmexit_handle_msr_*`. This needs a decision in the core design (which environments are supported, or whether the analysis VM must run without Hyper-V enlightenments). The AMD side has the same class of problem with VMMCALL. I mark the whole N-2 chain unverified: it rests on TLFS behaviour from memory.

**N-3. Requested features silently dropped while CPUID still advertises them.** `vmcs_setup_controls` ORs RDTSCP, INVPCID, XSAVES, unrestricted guest, VPID and PT-concealment into `proc2`, runs `vmx_adjust_controls`, and checks only that EPT survived. If a platform does not allow RDTSCP-enable and CPUID.80000001h still advertises RDTSCP, the guest executes RDTSCP and gets #UD (the same mechanism the audit gives for USER_WAIT in I-F19). This is likely under a nested parent with a reduced VMX capability set (unverified). The fix has to be two-sided: on a dropped optional control, also mask the CPUID bit.

**N-4. A caution on the I-F19 XSS-bitmap fix.** Writing `VMCS_CTRL_XSS_EXITING_BITMAP` when the XSAVES control did not survive adjustment would fail with VM-instruction error 12 (VMREAD/VMWRITE of an unsupported component, SDM from memory) and `VMCS_WR` would abort the launch. Write it only when the control is on.

**N-5. Host CR0/CR4 are frozen at launch.** VMCS_HOST_CR0/CR4 are loaded on every exit. A handler that relies on a CR4 bit Windows can change later runs with the launch-time value. Today nothing relies on that except `_xsetbv` needing CR4.OSXSAVE; the I-F11 fix must not read the guest CR4 and assume the host matches.

**N-6. No CET, PKRS, tertiary-control or perf-counter state anywhere.** `vmx_defs.h` has no CET fields (S_CET, SSP, ISST), no "load CET state" controls, no PKRS, no `IA32_RTIT_CTL` handling, and `VMCS_GUEST_PERF_GLOBAL_CTRL` is defined but never written. On CPUs where Windows enables kernel shadow stacks, root code runs with the guest's CR4.CET and SSP; whether VM exit needs those loaded for a host that uses CALL/RET with CR4.CET=1 is a question I cannot answer from memory. It is cheap to test on real Intel hardware and expensive to find by crash. Unverified, Intel hardware only.

**N-7. Build flags apply to root-mode code.** `build.ps1` compiles with `/GS`, `/guard:cf`, `/Qspectre`, `/kernel`. `/guard:cf` routes indirect calls through the CFG dispatch routine and `/GS` failure ends in a fast-fail trap; in VMX root both run on the host stack with Windows's IDT (N-1). The exit path should contain no indirect calls and no GS-checked arrays; if that cannot be guaranteed, compile the exit-path files without those flags.

**N-8. `EXIT_REASON_FLAG_*` constants contradict themselves** (two names for bit 28), see 2.1.

**N-9. The 128-entry split pool bounds the analysis.** Every 2 MiB region that contains a watched page, or a memory-type boundary, consumes one PT permanently (`ept_unwatch_page` never gives it back). Memory tracing (reqs 3, 4) will touch many regions. The pool size and a growth path (a PASSIVE worker that pre-splits on request) are a design input, not a tunable.

**N-10. The Intel half cannot be exercised on the development host.** The host is a Ryzen under Hyper-V; a nested guest there sees SVM, not VMX. No Intel machine is available. Everything in this file therefore has to be backed by pure-logic user-mode tests (control adjustment, CR fixed bits, MTRR arithmetic, EPT builder, watch state machine, layout asserts), and the first real Intel run needs a hardware or cloud nested-VT-x environment plus a debugger. The current code ties these to `__readmsr` and `Mm*`; the seams are listed in section 5.

## 5. Missing entirely on the Intel side

Grouped by the owner's numbered requirements. "Missing" means no code exists, not that it is wrong.

**Launch, unload, resilience (reqs 7, 8)**
- A launch stub that starts the guest at a defined RIP with all GPRs seeded and a defined return value (I-F1, I-F2).
- A complete devirtualize path: per-VCPU unload flag, restore of guest CR3, GDTR/IDTR (bases and limits), DS/ES/FS/GS, DR7, DEBUGCTL, EFER if changed, VMCLEAR, checked VMXOFF, TLB flush, atomic RFLAGS/RSP/RIP load, and a defined behaviour when the requester runs at CPL3 (I-F6, I-F7).
- A cross-CPU teardown protocol: no CPU may free memory another CPU can still exit into; STOP must wait for every VCPU, and a CPU that fails to leave VMX must produce a bugcheck, not a hang.
- Partial-start rollback that frees every VCPU (I-F22) and a START/STOP lock.
- Power transitions: callback that devirtualizes before sleep or hibernate and re-virtualizes on resume; re-read MTRRs after resume (I-F21).
- Private host GDT/IDT/TSS with a root-fault bugcheck stub (N-1) and a host stack guard page.
- A bugcheck framework: one driver-specific bugcheck code; a per-CPU crash record (exit reason word, qualification, GPA, GLA, guest RIP/RSP/RFLAGS/CR0/CR3/CR4, interruption info, IDT-vectoring info, VM-instruction error, the last N exit reasons); safe recursion handling. `hv_vmx_failure` is the only bugcheck today and uses a placeholder code.
- A check that after control adjustment every required control is present (and every must-be-zero bit absent), run in both the launch path and a user-mode test.
- Per-CPU capability snapshots, a common-subset computation, and refusal on a mismatch.
- Runtime fallbacks driven by detection (req 8): no EPT, no unrestricted guest, no VPID, no INVVPID type, no exec-only, no MTF, no 2 MiB or 1 GiB pages, EPTP memory type WB not allowed. Today the answer to each is a flat `HV_ERR_NO_EPT`.
- Nested-parent behaviour: policy for Hyper-V enlightenments (N-2); a software shadow for hot VMCS fields if VMREAD/VMWRITE are expensive under the parent (unverified).

**Exit handling (reqs 1-6)**
- Exit reasons with no handler: TRIPLE_FAULT, INIT, SIPI, GETSEC, VM-entry failure (guest state, MSR load, machine check), MTF, MOV-DR, INVLPG, RDTSC/RDTSCP, I/O, HLT, VMFUNC, XSAVES/XRSTORS, interrupt-window and NMI-window, APIC-related, EPT-violation #VE conversion.
- IDT-vectoring re-injection and NMI-blocking maintenance (I-F17), TF handling (I-F18).
- CPUID filter table, MSR allow-list and MSR bitmap builder, FEATURE_CONTROL and VMX capability MSR shadows (I-F10, I-F20).
- XSETBV validation (I-F11).

**EPT and analysis features (reqs 1-4)**
- One shared EPT for all CPUs, sized from MAXPHYADDR, with 1 GiB leaves when allowed; a lock and an all-CPU invalidation protocol (I-F12, I-F14, I-F15).
- A real write-then-execute state machine with the correct initial permission (the first write must be able to complete): watched page starts R+X or R+W with X cleared depending on the chosen scheme; on a write exit grant W and clear X; on a fetch exit capture the page, clear W and restore X. Per-page state, counters, budgets. The logic is vendor-neutral and belongs in the core; only the decode and the permission writes are Intel-specific (I-F13).
- Capture of the page at the exec exit: a physical-memory read primitive for root (nothing exists: `vmi_read_guest_physical` is a stub) and a guest-virtual walk for pointers.
- Invisible breakpoints and hooks (req 2): two views of a page (original and hooked) with the PFN swapped in the PTE, or two EPTs switched by VMFUNC EPTP-switching (defined: `VMCS_CTRL_EPTP_LIST_ADDR`, `PROC2_CTL_ENABLE_VMFUNC`; no code), or execute-only pages (`VMX_EPT_CAP_EXEC_ONLY`) with R/W exits. Monitor trap flag for single-step re-protect (control and exit reason defined, no code). Cross-page fetches, instructions that read their own page, and 4 KiB split bookkeeping for all of it.
- Process scoping (reqs 1, 3, 4): a guest-CR3 test in the EPT exit handler (cheap, uses `VMCS_GUEST_CR3`) or CR3-load exiting (control defined, handler exists but is unreachable). Resolving a process to its CR3 needs a guest-structure walk and offsets that are not in the tree.
- System-call tracing for one process (req 3): an entry trap (EPT execute trap on the syscall entry page, or a trap on the MSR it is read from), then a resume step (MTF), plus budgets and a drop counter. Not started. How Windows's syscall entry is laid out with page-table isolation is unverified.
- Memory-access tracing for one process: R/W traps over selected GFNs with MTF resume and budgets. Not started.
- Driver tracing (req 4): trap on the IOCTL dispatch routine of a chosen driver, read the IRP and I/O stack through the guest-virtual walk, record the control code and buffer lengths; driver data accesses as in the previous item. Not started.
- Hypervisor self-protection: hide the hypervisor's own pages (VMCS, EPT tables, host stack, log) from the guest in the EPT (I-F25). Not started.

**Stealth (req 5), best-effort**
- TSC offsetting to subtract exit overhead from timing probes (`PROC_CTL_USE_TSC_OFFSETTING`, `VMCS_CTRL_TSC_OFFSET` defined, unused). CPUID-timing detection remains possible; label it best-effort.
- Hypervisor-present and VMX CPUID bits, FEATURE_CONTROL, and VMX MSR reads (I-F20), applied per process rather than globally if a nested parent needs the bit (N-2).

**Event delivery (req 6)**
- No Intel-specific work, except stamping `guest_cr3` and TSC into `HV_EVENT` from the VMCS; the log is vendor-neutral and `vmi.c` is a stub.

**Pure-logic seams (design direction)**
These are compilable in user mode today only after the MSR/Mm access is lifted out: `vmx_adjust_controls`, `vmx_adjust_cr0/4`, the `g_mtrr` arithmetic (`ept_mtrr_fixed_type`, `ept_memtype_for_gpa`) given a snapshot struct, EPT table construction given an allocator callback, the watch state machine, `GUEST_REGISTERS`/`HV_LAUNCH_CONTEXT`/EPT entry layout asserts, and the segment-descriptor helpers given a GDT image. None of it is split that way yet.

## 6. What I did not check

- That any of the Intel files compiles or assembles; `build\` lacks `vmx.obj`, `vmexit.obj` and `vmi.obj`, consistent with the compile fixes still in progress.
- Anything on the SDM beyond what the audit and my memory give; nothing was looked up.
- Real-hardware and nested-parent behaviour for N-1, N-2, N-3, N-6 and the VMREAD cost point; all marked unverified.
- `asm_x64.asm` `invept`/`invvpid`/`sgdt` mnemonic acceptance by ml64 (same as the audit).
- Whether other edits since the audits changed an audit finding besides the I-F8 allocation fix.
