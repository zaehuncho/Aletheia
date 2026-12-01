# 01a - Current-state map: vendor-neutral code

Scope: `src/driver.c`, `src/vmi.c`, `src/asm_x64.asm`, `include/hv.h`, `include/arch.h`, `build.ps1`, `aletheia.inf`, `README.md`, `BRINGUP.md`, `VALIDATION.md`. Intel-only and AMD-only units (`vmx.c`, `vmcs.c`, `ept.c`, `vmexit.c`, `svm.c`, `vmcb.c`, `npt.c`, `*_defs.h`) are mapped elsewhere. Here they appear only where a shared file calls them.

## 0. Method and conventions

- Every statement about the current code comes from files opened for this document: the ten files above, plus targeted reads of `vmexit.c` (CPUID, VMCALL, VMMCALL, dispatcher heads), `vmcs.c` (`vmcs_alloc`), and greps over `src/*.c` for callers. Caller lists marked "grep" were produced by symbol grep over `src/*.c` and are exact for the tree as read. Another agent is editing sources, so cite by symbol, not line.
- Finding ids: "Intel Fn" is `D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, "AMD Fn" is `amd-svm-npt-audit.md`. I read both in full.
- Verdicts: **keep** (use as is), **fix** (structure survives, edit in place), **rewrite** (same job, new body or shape), **remove** (delete), **new** (does not exist). One line of reasoning each.
- "Unverified" marks anything I state from memory of the Intel SDM or AMD APM, or that needs a build or run to confirm.
- Build state at time of reading: `hv/build/` already holds `aletheia_hv.sys` and `.obj` files for every source (the other agent's compile work, or older builds; `docs/suite-plan/08-dynamic-analysis-instrumentation.md` says a 43,008-byte `.sys` dated Aug 31 existed). `hv/vc140.pdb` is a stray compiler PDB in the project root. Nothing here has been loaded.

## 1. One-screen summary

| File | Verdict | Reason |
|---|---|---|
| `driver.c` | rewrite (keep device creation, ACL, privilege gate, IOCTL buffer checks, vendor detect) | Orchestration is wrong on both vendors: launch/return, rollback, unload, locking, vendor gating, per-CPU duplicated allocation. The control-plane edge is mostly sound. |
| `vmi.c` | rewrite as new analysis layer | Every function is a stub except two fatal stubs; the two fatal stubs are wrong (halt loop, placeholder bugcheck code). |
| `asm_x64.asm` | split and rewrite | 11 of 36 exported symbols have no callers in C; the exit stub, devirtualize stub, capture/launch model, and SVM run loop are all wrong. The VMX instruction wrappers and descriptor readers are correct and survive. |
| `hv.h` | split and rewrite | Mixes ABI, both vendors' per-CPU state, events, and prototypes; not compilable outside WDK; several comments describe code that does not exist. |
| `arch.h` | keep content, split include | Constants verified correct (Intel audit). Hard `#include <ntddk.h>` blocks user-mode tests. |
| `build.ps1` | fix | Works as a compile loop; no debug configuration, no user-mode test target, no install/catalog step. |
| `aletheia.inf` | fix | Minimal and plausible; lacks catalog generation, carries misleading metadata. |
| `README.md` | rewrite | Contains at least eleven false or stale statements (section 8). |
| `BRINGUP.md` | rewrite | Procedure depends on a tool and IOCTLs that do not exist and on VMware settings that this host cannot provide. |
| `VALIDATION.md` | fix | Accurate about status; needs a real validation plan. |

Cross-file dependencies a rewrite must respect (found while reading, not asked for): `tools/release_check.py` (repo root) reads `hv/src/driver.c` and requires (a) exactly three `#define IOCTL_ALETHEIA_(START|STOP|READ_GPA)` lines, none using `FILE_ANY_ACCESS`; (b) the literal strings `IoCreateDeviceSecure`, `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`, `SeDebugPrivilege` (today satisfied only by a comment; the code uses `SE_DEBUG_PRIVILEGE`); (c) `VmOnlyAcknowledged` in `hv/build.ps1`. `docs/suite-plan/08-dynamic-analysis-instrumentation.md` plans an offline adapter that reads the `HV_EVENT_LOG` layout from `hv.h` (64-byte `HV_EVENT`, `dropped`). Moving IOCTLs to another header or changing `HV_EVENT` breaks the checker and that plan unless both are updated in the same change.

---

## 2. `src/driver.c`

### 2.1 Globals, constants, ABI types

| Item | What it does | Used by | Findings | Verdict |
|---|---|---|---|---|
| `HV_STATE g_hv` | The one global: vendor, capability caches, `vcpus[256]`, counters, event log pointer, device object. Zeroed in `DriverEntry`. | Every `.c` via `extern` in `hv.h`. | Intel F5/F14/F22; AMD F18 | rewrite. Content wrong (single `caps`, per-VCPU EPT/watches, no lock); see 5.3. |
| `ALETHEIA_DEVICE_NAME` `\Device\AletheiaHv`, `ALETHEIA_SYMLINK_NAME` `\DosDevices\AletheiaHv` | Control device names. | `DriverEntry`, `HvDriverUnload`. | none (design: detection surface, requirement 5) | fix. Make names configurable or randomized per install; they are visible to the sample (section 9). |
| `ALETHEIA_DEVICE_TYPE 0x8000` | Customer device type. | `CTL_CODE`. | none | keep |
| `ALETHEIA_CONTROL_ACCESS` = READ\|WRITE | Access bits for START/STOP/READ_GPA. | IOCTL defines. | none. Intel audit lists access bits as checked and correct. | keep |
| `ALETHEIA_DEVICE_CLASS_GUID` | Class GUID for `IoCreateDeviceSecure`. | `DriverEntry`. | none | keep |
| `ALETHEIA_STATUS_OUT` (8 x u32) | QUERY output. | `HvDispatchDeviceControl`. | AMD F18 ("QUERY reports nothing for AMD") | rewrite. Has `vt_supported`/`ept_supported` only; no vendor, no SVM/NPT flags, no ABI version, no per-CPU state, no nested-virtualization indicator. On AMD it reports `vt_supported=0`, which reads as "unsupported". |
| `ALETHEIA_READ_GPA_IN` (16 bytes) + `ALETHEIA_READ_MAX` 1 MiB | READ_GPA request and size cap. | READ_GPA case. | Intel F26 (needs physical-range validation) | fix. Add range validation and make it part of a shared user/kernel ABI header. |
| `C_ASSERT` on both structs | Pins sizes. | compile time | none | keep (move with structs) |
| Comment "usermode client's own header ... Keep the two in sync" | Admits the ABI is duplicated by hand. | n/a | none | remove. Replace with one `aletheia_hv_abi.h` with no WDK includes, compiled by both driver and workbench. |

### 2.2 IOCTLs (all METHOD_BUFFERED)

| IOCTL | Access | Does today | Callers | Findings | Verdict |
|---|---|---|---|---|---|
| `IOCTL_ALETHEIA_START` 0x800 | R+W, SeDebug | `hv_virtualize_all_processors()`. | none in tree (no user-mode client; grep finds none outside `hv/`) | Intel F1-F5, F22; AMD F1-F8, F18 | rewrite. Must take parameters (target process, budgets, hide policy), be idempotent and serialized, and refuse if any prior session is dirty. |
| `IOCTL_ALETHEIA_STOP` 0x801 | R+W, SeDebug | `hv_devirtualize_all_processors()`. | none in tree | Intel F4, F5, F21, F22; AMD F8 | rewrite. Today it hangs (Intel) or bugchecks (AMD). |
| `IOCTL_ALETHEIA_QUERY` 0x802 | R | Fills `ALETHEIA_STATUS_OUT`. | none in tree | AMD F18 | rewrite (see 2.1). |
| `IOCTL_ALETHEIA_READ_GPA` 0x803 | R+W, SeDebug | Validates length, calls `vmi_read_guest_physical`, which always fails. Request is copied before the shared buffer is reused (correct per Intel audit). | none in tree | Intel F13, F26 | rewrite. The driver is itself a guest component: a physical read does not need the hypervisor; use `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` after validating against `MmGetPhysicalMemoryRanges` (from memory; unverified). Note this read goes through the EPT read view, so it sees original bytes of a hooked page. |
| `IOCTL_ALETHEIA_DRAIN` 0x804 | R | Calls `vmi_drain_events`, which returns 0. | none in tree | Intel F13 | rewrite. Copy-out of a 4096-slot ring through a METHOD_BUFFERED IRP is the wrong delivery model for requirement 6; see section 10. |
| default | | `STATUS_INVALID_DEVICE_REQUEST`. | | none | keep |

`HvDispatchDeviceControl` also: refuses anything not at PASSIVE_LEVEL (keep, correct), gates START/STOP/READ_GPA on `HvCallerMayControl` (keep), but does not hold any lock and the device is not exclusive (Intel F22): rewrite the function around a session lock.

### 2.3 Functions

| Function | What it does | Called by | Findings | Verdict |
|---|---|---|---|---|
| `DriverEntry` | Zeroes `g_hv`; sets unload and dispatch table; `IoCreateDeviceSecure` with `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` and `FILE_DEVICE_SECURE_OPEN`; symlink (device deleted on failure); `hv_detect_vendor`; `vmx_check_support` or `svm_check_support` on the executing CPU only; sets support flags. Load is probe-only. | I/O manager | Intel F23 (caps read once on one CPU); Intel "checked correct" (ACL, cleanup) | rewrite shell, keep the device/ACL block. Probe must run on every CPU and require agreement; must also capture System-process CR3 here (Intel F3, AMD F7d); must detect nested virtualization; must register power and processor-change callbacks; ignores `RegistryPath` (fine). `device->Flags` ordering is fine. |
| `HvDriverUnload` | `hv_devirtualize_all_processors`, delete symlink and device, `hv_free_state`. Frees everything regardless of devirtualization result. | I/O manager | Intel F4, F22; AMD F8 | rewrite. Must refuse (or bugcheck with state) if any CPU failed to devirtualize; must not free memory a CPU may still execute. Whether the I/O manager defers unload while handles are open is from memory, unverified. |
| `HvDispatchCreateClose` | Completes CREATE and CLOSE with success. | I/O manager | none | fix. No `IRP_MJ_CLEANUP`; if the analyzer exits without STOP the hypervisor stays resident with nobody draining. |
| `HvDispatchDeviceControl` | IOCTL switch (2.2). | I/O manager | see 2.2 | rewrite |
| `HvCallerMayControl` | Kernel-mode callers pass; user-mode must hold `SE_DEBUG_PRIVILEGE` (`SeSinglePrivilegeCheck`). | START, STOP, READ_GPA | Intel "checked correct" | keep. Policy note: elevated admins have the privilege but not enabled; the client must enable it. Not applied to DRAIN/QUERY, acceptable given the SYSTEM+Admin ACL. |
| `HvStatusToNtStatus` | Maps 7 `HV_STATUS` values; everything else (every SVM code, VMXON/VMCLEAR/VMLAUNCH/VMWRITE/EPT_BUILD) becomes `STATUS_UNSUCCESSFUL`. | `HvDispatchDeviceControl` | AMD F18 | fix. Add the SVM codes and a distinct code for "nested parent refused". |
| `HvAllocVcpu` | `ExAllocatePool2` the `VCPU` and a 4 KB launch-context page; then `vmcs_alloc` and `ept_build_identity` for **both vendors**. | both per-CPU bring-ups | Intel F8 (double allocation, mismatched frees; this copy is already removed, the comment documents it), F14 (EPT per VCPU, about 2.5 MB each); AMD F18 (on AMD, `vmcs_alloc` allocates unused VMX pages and `ept_build_identity` returns `HV_ERR_NO_EPT`, so START cannot succeed even past the gate) | rewrite. Vendor-neutral part (VCPU, launch page, host stack) stays in core; VMXON/VMCS/VMCB/HSAVE belong to the backend; EPT/NPT become one shared structure. |
| `HvFreeVcpu` | `vmcs_free`, `ept_destroy`, frees launch context and VCPU. Never calls `vmcb_free` or `npt_destroy`. | alloc failure, `hv_devirtualize_all_processors`, both rollback paths | AMD F18 (leaks VMCB, HSAVE, IOPM, MSRPM, NPT) | rewrite as backend `free` callback plus core free. |
| `hv_virtualize_current_processor` (Intel body; dispatches to `_amd` first) | Alloc at PASSIVE; `KeRaiseIrql(DISPATCH)`; `vmx_enable_on_cpu`; `vmcs_clear_and_load`; `vmcs_setup_host`/`controls`; `asm_capture_context`; if nonzero return "as guest"; else `vmcs_setup_guest`, `asm_vmlaunch`, failure unwind. Publishes `g_hv.vcpus[index]` before launch. | `hv_for_each_cpu` via `hv_virtualize_all_processors` | Intel F1 (guest RIP/RSP never programmed), F2 (second return never nonzero; locals not volatile), F3 (host CR3 = caller's), F8, F22, F23, F26 (VMLAUNCH error discarded: `vm_error` read then `(void)`) | rewrite. The capture-and-return model is the root of F1/F2 on Intel and AMD F3/F4/F5. Replace with a launch that has a dedicated guest-entry stub and a diagnosable failure path (bugcheck code plus recorded VM-instruction error). |
| `hv_virtualize_current_processor_amd` (static) | Alloc, `vmcb_alloc`, `npt_build_identity`, raise IRQL, `svm_enable_on_cpu`, `vmcb_setup_*`, capture, `vmcb_setup_guest`, `svm_launch`, unwind. | `hv_virtualize_current_processor` | AMD F1-F8, F15, F18 | rewrite (same reason). `vcpus_virtualized` is incremented here and again in `svm_enable_on_cpu` (AMD F18). |
| `hv_devirtualize_current_processor` | If `launched`: `asm_vmcall(HV_VMCALL_MAGIC, HV_VMCALL_UNLOAD, 0, 0)` (Intel opcode on both vendors), clear flags, decrement count; else VMXOFF if in root. Always clears CR4.VMXE. | `hv_for_each_cpu` (STOP, unload, rollback) | Intel F4, F5, F6, F7, F21, F23; AMD F8a-c | rewrite. Issues `VMCALL` on AMD (#UD, bugcheck); unconditional `CR4.VMXE` clear is wrong on AMD and can #GP on Intel if VMXE was set by another VMM (Intel F23). Needs per-CPU result protocol, timeout/diagnosis, and CPL/secret on the hypercall. |
| `hv_for_each_cpu` (static) | For `KeQueryActiveProcessorCountEx(ALL_PROCESSOR_GROUPS)` indices: `KeGetProcessorNumberFromIndex`, group-affinity pin, call worker, revert. Keeps going after first failure. | virtualize/devirtualize all | Intel "checked correct" (group affinity); Intel F22; AMD F18 | fix. Correct mechanism; add: stop on first failure and roll back deterministically, snapshot CPU count once (hot-add), serialize. |
| `hv_virtualize_all_processors` | Gates on `g_hv.vt_supported` and `ept_supported` (Intel-only), `hv_alloc_state`, per-CPU loop, rollback by devirtualizing all. | START | Intel F4, F22; AMD "START never reaches SVM" (top section), F18 | rewrite. Gate on vendor-neutral `hv_backend_supported`. Rollback today hangs (Intel) or bugchecks (AMD). `HV_MAX_VCPU` of 256 is not checked against the CPU count before starting. |
| `hv_devirtualize_all_processors` | Devirtualize loop, then free all VCPUs regardless of result, clear `vcpu_count`. | STOP, unload | Intel F22 | rewrite |
| `hv_current_vcpu` | `KeGetCurrentProcessorNumberEx(NULL)` then `g_hv.vcpus[index]`. Called from VMX root / SVM host context by both dispatchers. | `hv_vmexit_dispatch`, `hv_svm_vmexit_dispatch` | AMD F7b (GS is the guest's after a user-mode exit, no VMLOAD); Intel F9 (no NULL check); Intel F26 (calling an ntoskrnl routine from root with IF=0) | remove. The VCPU must come from a pointer the exit path owns (top of the host stack on Intel, `CONTAINING_RECORD(regs, VCPU, gpr)` on AMD), never from a kernel API. |
| `hv_detect_vendor` | `__cpuidex(0)`, compares literal dwords to "GenuineIntel"/"AuthenticAMD". | `DriverEntry` | none | keep. Use `arch.h` constants (they exist and are unused). Add Hygon ("HygonGenuine") as unverified optional. |
| `hv_alloc_state` | Allocates one `HV_EVENT_LOG` (about 256 KiB) from `NonPagedPool`; idempotent. | `hv_virtualize_all_processors` | Intel F26 (`DbgPrintEx` deadlock concern); log design is wrong for multi-CPU (see `HV_EVENT_LOG`) | rewrite |
| `hv_free_state` | Frees the event log. | `HvDriverUnload` | none | fix (frees only at unload; STOP leaves it; document or free at STOP). |
| `hv_virtualize_current_processor` parameter `context` | Unused; "reserved for KeIpiGenericCall". | | none | remove |

Not present in `driver.c`: any lock, any power or processor-change callback, any bugcheck callback, any `IRP_MJ_CLEANUP`, any session or target state, any shared user/kernel ABI header.

---

## 3. `src/vmi.c`

Header comment says "SCAFFOLD ONLY". Prototypes match `hv.h`. Callers are in `vmexit.c` (Intel and AMD handlers) and `driver.c`.

| Function | Today | Callers | Findings | Verdict |
|---|---|---|---|---|
| `HV_LOG` macro | `DbgPrintEx` under `#if DBG`, else empty. `build.ps1` defines `/DNDEBUG` and never `DBG`, so it is always empty. | `vmi.c` (other units define their own `HV_LOG` copies: `vmx.c`, `svm.c`, `vmcb.c`, `npt.c`) | Intel F26 (`DbgPrintEx` from root at IF=0 can deadlock); AMD F19 (prints on every CPUID in DBG builds) | remove. Replace with one trace facility that writes to a per-CPU lock-free ring and never calls the kernel from root. |
| `vmi_log_event` | Drops everything. | every handler | Intel F13 | rewrite. This is the event producer; it needs per-CPU rings, budgets, sequence numbers, drop accounting. |
| `vmi_drain_events` | Returns 0. | `HvDispatchDeviceControl` DRAIN; `svm_handle_vmmcall` (casts a guest pointer to `HV_EVENT *`) | Intel F13; AMD F16 | rewrite. Remove the VMMCALL path. |
| `vmi_read_guest_physical` | Zero-fills destination, returns `HV_ERR_INVALID_ARG`. | READ_GPA | Intel F13, F26 | rewrite (see 2.2). Note it zeroes the caller's output buffer then fails, so the IOCTL could in principle return zeroes if the caller ignores status; it does set info only on success, so no leak today. |
| `vmi_read_guest_virtual` | Declared in `hv.h`, **no definition anywhere** (grep: only `hv.h` and comments in `vmexit.c`). | none | none | new (guest page-table walk with a fault-safe mapping; required for requirements 1, 3, 4) |
| `vmi_decode_ept_violation` | Zeroes output. | `vmexit_handle_ept_violation` (Intel) | Intel F13 | rewrite. NPT has its own decode (`svm_decode_npf`); the neutral decode is a core function over a vendor-neutral fault record. |
| `vmi_on_ept_violation` | Returns 0 (continue). The caller then resumes without changing permissions, so any watched page livelocks on its first write. | Intel handler | Intel F13 | rewrite. This is the write-then-execute state machine (requirement 1). |
| `vmi_on_page_fault` | Returns 0. | `svm_handle_npf` | AMD F11a | rewrite; merge with `vmi_on_ept_violation` into one vendor-neutral entry. Its `kind` argument encodes access (0 read, 1 write, 2 exec); keep that idea, widen it. |
| `hv_vmexit_finish_unload` | `for(;;) __halt();` in VMX root with IF=0. Declared "owned by vmexit.c" in `hv.h` but defined here. | `asm_vmexit_entry` (unload branch) | Intel F4 (every STOP, unload, rollback hangs, then watchdog) | remove. Replace with the real continuation (section 4, `asm_devirtualize_and_resume` replacement). |
| `hv_vmx_failure` | `KeBugCheckEx(0xE1, rflags, 0, 0, 0)` with a code named "WORKER_THREAD_RETURNED_AT_BAD_IRQL - placeholder". Does not read `VMCS_RO_VM_INSTRUCTION_ERROR`. `#pragma warning(suppress: 28159)`. | `asm_vmexit_entry` after failed `vmresume` | Intel F9 (VMRESUME failure path), F26 | rewrite. A hypervisor needs its own bugcheck code and parameter convention carrying: reason enum, vendor exit code, qualification, guest RIP, VM-instruction error or VMCB exit info, CPU index. 0xE1 means something else and will mislead the debugger. |

Nothing in `vmi.c` is worth keeping except the prototypes' intent. The two fatal stubs are the only ones with callers on a path that executes today.

---

## 4. `src/asm_x64.asm`

All routines are undecorated x64 MASM, no `.pdata`/`.xdata` anywhere (Intel F26: `asm_vmexit_entry` is non-leaf with no unwind data; the header comment lists it as a TODO). EQUs mirror `GUEST_REGISTERS` and `HV_LAUNCH_CONTEXT`; both structs have offset `C_ASSERT`s in `hv.h` (checked: the EQU values match the asserted offsets).

### 4.1 Macro and EQUs

| Item | Notes | Verdict |
|---|---|---|
| `GR_*` EQUs (16 slots, size 0x80) | Match `GUEST_REGISTERS`. Intel audit: push/pop order and EQUs match. | keep (generate from a shared header so C and asm cannot drift) |
| `LC_*` EQUs (18 slots, size 0x90) | Match `HV_LAUNCH_CONTEXT`. | keep only if the capture model survives; it should not (see `asm_capture_context`) |
| `VMX_RESULT_DECODE` macro | CF to 2, ZF to 1, else 0. Intel audit: correct. Requires only flag-preserving instructions before it; the wrappers obey. | keep |

### 4.2 Intel VMX wrappers

| Routine | Vendor | Callers (grep) | Findings | Verdict |
|---|---|---|---|---|
| `asm_vmxon`, `asm_vmclear`, `asm_vmptrld` | Intel | `vmx.c`; `vmcs.c` | Intel "checked correct" (CF/ZF decode, operand via stack slot) | keep |
| `asm_vmxoff` | Intel | `driver.c`, `vmx.c` | Intel F7 (CF/ZF unchecked in the devirtualize stub, which does not call this wrapper) | keep |
| `asm_vmread`, `asm_vmwrite` | Intel | `vmcs.c`, `vmx.c` | Intel "checked correct" (operand order) | keep |
| `asm_vmlaunch` | Intel | `driver.c` | Intel F2 (guest RAX at launch is 0, not 1) | keep as a primitive; the glue around it is wrong |
| `asm_vmresume` | Intel | none (grep). The exit stub inlines its own `vmresume`. | | remove, or keep and use for a C-callable fallback; no current role |
| `asm_invept` | Intel | `ept.c` | Intel F15 (result ignored by `ept_invalidate`); ml64 acceptance of `invept rcx, xmmword ptr [rdx]` unverified (Intel audit not verified list; the other agent's compile scope) | keep, check encoding |
| `asm_invvpid` | Intel | none (grep) | Intel F15 | keep. It will be needed once VPID invalidation is implemented. |
| `asm_vmcall` | Intel | `driver.c` only | Intel F6; AMD F8a (called on AMD: #UD) | rewrite. Comment says the vendor switch "happens inside the HV against g_hv.vendor": it does not, the wrapper is a bare `vmcall`. Replace with a vendor-neutral `hv_hypercall()` that selects the opcode, passes a per-boot secret, and is callable only at CPL 0. |
| `asm_vmexit_entry` | Intel (VMCS_HOST_RIP) | `vmcs.c`, `vmexit.c` (symbol address) | Intel F5 (unload latch), F7, F9, F16 (XMM0-5/MXCSR not preserved), F26 (no unwind data, non-leaf) | rewrite. Saves GPRs by 16 pushes into `GUEST_REGISTERS`; shadow space and alignment are correct per Intel audit given `vmcs_alloc`'s host_rsp. Needs XMM save, per-CPU context from the stack (not a kernel API), explicit exit-loop result protocol, and a real unload continuation. |
| `asm_devirtualize_and_resume` | Intel | **none**. `hv_vmexit_finish_unload` (the only intended caller) just halts; the symbol is referenced only in a comment in `svm.c`. Not `EXTERN`/`PUBLIC` consistency checked; it is declared in `hv.h`. | Intel F4, F7 (CR3 not restored, GDTR/IDTR limits stay 0xFFFF, DS/ES/FS selectors wrong, DR7 and DEBUGCTL not restored, IF restored while on the hypervisor stack, VMXOFF unchecked, no VMCLEAR, no TLB flush); AMD F8c (no SVM equivalent) | rewrite. Intel audit gives the required restore list; build the exit as an IRETQ frame. A parallel SVM path is needed (AMD F8 gives the sequence). |

### 4.3 Descriptor and state readers (both vendors)

| Routine | Callers (grep) | Findings | Verdict |
|---|---|---|---|
| `asm_read_cs/ss/ds/es/fs/gs`, `asm_read_tr`, `asm_read_ldtr` | `vmcs.c`, `vmcb.c` | Intel "checked correct" | keep. These could be inline intrinsics (`__readcs` etc. exist for some); asm is acceptable. |
| `asm_read_gdtr`, `asm_read_idtr` (`sgdt [rcx]`, `sidt [rcx]`) | `vmcs.c`, `vmcb.c` | ml64 acceptance of `sgdt [rcx]` unverified; limit stays valid for later restore (Intel F7) | keep |
| `asm_read_seg_access_rights` (LAR), `asm_read_seg_limit` (LSL) | `vmcs.c`, `vmcb.c` | Intel "checked correct" (`(lar>>8)&0xF0FF`). AMD F2: AMD attribute packing is different and `vmcb_pack_seg_attr` is wrong, not these readers. Returning 0 on failure is ambiguous with a legal zero; `vmcs.c` treats it as unusable. | keep |
| `asm_read_rflags` | `vmcs.c` only | | keep |

### 4.4 Capture/restore

| Routine | Callers (grep) | Findings | Verdict |
|---|---|---|---|
| `asm_capture_context` | `driver.c`, `vmcs.c`, `vmcb.c` (comments in the latter two) | Intel F1, F2; AMD F3 (reader used a local 3-field struct), F4 | rewrite. It is a correct setjmp-style capture (AMD "checked correct") but the design relies on guest RAX becoming 1 on the second return, which nothing arranges (`hv.h` and its own header comment say "the launch glue" does it; no glue exists). Replace with a launch stub that is the guest's first RIP, reloads all captured GPRs, sets EAX=1, returns to the captured RIP. Capture should also record XMM6-15 and MXCSR (non-volatile in the Windows ABI) or the launch stub must tolerate their loss. |
| `asm_restore_context` | none (grep) | | remove. Dead; the "non-VMX abort path" it describes does not exist. |

### 4.5 AMD SVM block

| Routine | Callers (grep) | Findings | Verdict |
|---|---|---|---|
| `asm_svm_run` | `svm.c` | AMD F4, F5 (runs on the launching thread's stack), F7a (`stgi` right after `vmrun`), F7b (no `vmsave`/`vmload`), F7e (XMM), F6 context; AMD "checked correct" (RAX = VMCB PA, 14 GPRs saved, non-volatiles preserved) | rewrite. The save/restore skeleton is usable; the loop must move to a no-return entry on a dedicated host stack with `vmload guest; vmrun; vmsave guest; vmload host` and GIF held 0. `hv.h` documents `VMSAVE`, `CLGI`, `STGI` and `VMLOAD` inside it; only `clgi`, `vmrun`, `stgi` are present. |
| `asm_vmsave`, `asm_vmload`, `asm_clgi`, `asm_stgi`, `asm_invlpga` | **none** (grep over `src/*.c`) | AMD F7b, F19 (INVLPGA not intercepted) | keep (needed by the rewritten loop and by `npt_invalidate`); currently dead. Opcode bytes verified correct by AMD audit (`vmsave`, `vmload`, `vmrun`, `vmmcall`, `invlpga`). |
| `asm_vmmcall` | **none** (grep). `driver.c` calls `asm_vmcall` on both vendors. | AMD F8a, F16 | rewrite into the vendor-neutral hypercall (4.2 `asm_vmcall`). Its register shuffle (RCX magic to RAX, RDX service to RCX) is the documented ABI; the AMD handler expects something else (AMD F16). |
| `asm_svm_vmexit_entry` | `hv.h` declaration; the only mention in `vmexit.c` is documentary | | remove. `int 3; ret` stub never used at runtime. |

### 4.6 Externs

`hv_vmexit_dispatch` (Intel handler, in `vmexit.c`), `hv_vmexit_finish_unload` and `hv_vmx_failure` (both defined in `vmi.c`, not `vmexit.c`, contrary to the `hv.h` ownership comments). The AMD dispatcher `hv_svm_vmexit_dispatch` is called from `svm_launch` in C, not from asm. Verdict: rewrite the extern set with the new exit loop.

---

## 5. `include/hv.h`

Pulls in `arch.h` (which pulls `ntddk.h`), both vendors' `*_defs.h`. Every translation unit therefore needs the WDK. It also redefines `C_ASSERT` (duplicated in `arch.h`).

### 5.1 Constants, macros

| Item | Used by | Findings | Verdict |
|---|---|---|---|
| `HV_POOL_TAG 'ThvA'` | all allocations | none | keep (consider a different tag: pool tags are visible in `poolmon` to the sample; requirement 5) |
| `HV_HOST_STACK_SIZE = KERNEL_STACK_SIZE` | `vmcs_alloc` | Intel F8 (also a stack alignment latent bug in a deleted copy) | fix. A fixed explicit size with guard page; the C handlers run on it with IF=0. |
| `HV_MSR_BITMAP_SIZE` | `vmcs_alloc` | none | keep, move to Intel backend |
| `HV_EVENT_LOG_CAPACITY 4096` | log, QUERY | design | rewrite as runtime config |
| `HV_MAX_VCPU 256` | VCPU array and every index check | no finding; consequence: CPU index 256+ fails after earlier CPUs are already virtualized (`hv_virtualize_current_processor` returns `HV_ERR_INVALID_ARG` per CPU) | fix. Reject at START before any CPU is touched. |
| `HV_VMCALL_MAGIC 0x416C657468` ("Aleth") | both handlers | Intel F6; AMD F16 | rewrite. A public constant in an open-source repo is no authentication, and both vendors decode it differently (Intel: whole RAX equals magic, service in RCX, arg0 in RDX; AMD: RAX high 32 bits equal 0x41, service in RAX low 32, args in RCX/RDX). |
| `HV_VMCALL_PING` 1, `_UNLOAD` 2, `_WATCH_GPA` 0x10, `_UNWATCH_GPA` 0x11, `_DRAIN_EVENTS` 0x20 | `vmexit_handle_vmcall`, `svm_handle_vmmcall`; UNLOAD also `hv_devirtualize_current_processor` | Intel F6 (no CPL check, ring 3 can reach UNLOAD/WATCH), F5 (UNLOAD sets a global latch), F14/AMD F17 (WATCH is per-CPU), AMD F16 (DRAIN dereferences a guest pointer), AMD F13 (WATCH allocates inside the exit handler) | PING: keep as a liveness probe behind the privilege check. UNLOAD: rewrite (per-CPU, CPL 0, secret). WATCH, UNWATCH, DRAIN: remove from the hypercall surface; control plane goes IOCTL to driver to per-CPU message, not guest-reachable instructions. |
| `_AL_HV_CAT*`, `C_ASSERT` redefinition | all headers | none | fix. Move to one `hv_assert.h`; keep user-mode compatibility (use `_Static_assert`/`static_assert` if the compiler flags allow, unverified). |

### 5.2 Structures and enums

| Item | What it is | Used by | Findings | Verdict |
|---|---|---|---|---|
| `HV_VENDOR` | UNKNOWN/INTEL/AMD. | `driver.c`, `vmexit.c` | none | keep |
| `GUEST_REGISTERS` (16 x u64, `rsp_dummy` at 0x20) | Exit-stub register frame; asserted offsets. | both dispatchers, `asm_vmexit_entry`, `asm_svm_run`, `VCPU.gpr` | Intel F16, AMD F7e (no XMM) | fix. Add an XMM0-5 + MXCSR save area (so a handler may use SSE), make RSP a real field filled by the backend, keep GPR order. `rsp_dummy` is misleading. |
| `enum GPR_INDEX` | Architectural order for CR-access decoding. | Intel `vmexit_handle_cr_access`, GPR accessors | Intel "checked correct" | keep |
| `HV_LAUNCH_CONTEXT` (18 x u64) | `asm_capture_context` output. | `driver.c`, `vmcs.c` (intended), `vmcb.c` (via wrong local struct, AMD F3) | Intel F1, F2; AMD F3, F4 | remove with the capture model; if retained as the launch stub's input, keep layout and asserts. |
| `VMX_CAPABILITIES` | Cached capability MSRs. | `vmx.c`, `vmcs.c`, `ept.c`, `driver.c` | Intel F23 (read once, on one CPU) | keep, move into Intel backend, make per-CPU or verify equality across CPUs. |
| `EPT_STATE`, `EPT_WATCH` (64 per VCPU) | Per-VCPU EPT root and watch records; watch holds a raw `EPT_PTE *`. | `ept.c`, `vmexit.c`, `VCPU` | Intel F14, F25; `EPT_STATE.split_pt_pool` capacity is a fixed pre-allocation | rewrite. One shared nested-page structure plus a system-wide watch table; vendor backend owns only the leaf-entry format. |
| `HV_EVENT_TYPE` | NONE, EPT_WRITE, EPT_EXEC, EPT_READ, CR_WRITE, MSR_WRITE, CPUID, EXCEPTION, VMCALL. | handlers, `vmi_log_event` | none | rewrite. Names are Intel-flavored ("EPT_"); no syscall, memory-access, IOCTL, driver, unpack-capture, or diagnostic events (requirements 1, 3, 4). Also `HV_EVENT_NONE` is used as the type for unhandled-exit diagnostics and EPT misconfig. |
| `HV_EVENT` (64 bytes: tsc, vcpu_index, type, guest_rip, guest_cr3, gpa, gla, aux0, aux1) | Event record copied verbatim to user mode. | `vmi.c`, DRAIN, planned adapter in suite-plan 08 | none (size and one offset asserted) | fix. Keep 64-byte fixed-size framing; add sequence number, flags, process identity beyond CR3, and a way to reference a captured page. |
| `HV_EVENT_LOG` (4096 x `HV_EVENT` + head/tail/dropped as 32-bit `volatile long`) | One global ring in non-paged pool. | `driver.c`, `vmi.c` | Hv.h comment admits "multi-VCPU producer case needs an interlocked head reservation"; Intel F26 | rewrite. Per-CPU rings, lock-free, bounded, with overwrite/drop policy and a mapped consumer view. |
| `VCPU` | Per-CPU state: both vendors' regions, EPT and NPT state, 64+64 watch slots, GPR copy, cached guest RIP/RSP/RFLAGS, launch context, back-pointer. | everything | Intel F8, F14; AMD F5, F17, F18 | rewrite. Split into a small core header and an opaque backend pointer; one vendor's fields should not occupy the other's memory. `host_stack`/`host_rsp` are documented as holding a VCPU back-pointer at the stack top; the Intel audit says that back-pointer is unused. |
| `HV_STATE` | `g_hv` type. | everything | Intel F22/F23; AMD F18 | rewrite (no lock, one `VMX_CAPABILITIES`, `vcpu_count` ambiguous between "tried" and "virtualized", `vcpus[]` populated before success). |
| `HV_STATUS` (19 codes) | Internal error enum. | everywhere | AMD F18 (mapping gaps) | fix. Add: nested-parent refused, already running, bad target, ring overflow, timeout. |
| `VMX_RESULT` + asserts | Wrapper results 0/1/2. | `vmx.c`, `vmcs.c` | none | keep |
| `SVM_RESULT` | `SVM_SUCCEED`/`FAIL_ENTRY`/`FAIL_GENERAL`. | `svm.c` | `asm_svm_run` only ever returns 0 | remove or redefine as the new run-loop's exit reason. |

### 5.3 Declarations (all prototypes)

Shared function prototypes live in 2.3, 3 and 4. For vendor-owned prototypes the declaration verdict follows the implementation (owned by the Intel and AMD maps); notes only where the shared header misdescribes them.

| Group | Note | Verdict |
|---|---|---|
| `asm_*` exports | `__stdcall` is ignored on x64; harmless. `hv.h` comment for `asm_svm_run` describes VMSAVE/CLGI/VMRUN/STGI/VMLOAD; reality is clgi/vmrun/stgi only. Comment for `asm_capture_context` claims `1` is returned "when re-entered as the running guest": no code does that (Intel F2, AMD F4). `asm_vmcall` documented as "TODO implement in asm"; it is implemented. | rewrite with the asm |
| `vmx_*`, `vmcs_*`, `ept_*`, `hv_vmexit_dispatch`, `vmexit_*` handlers | Intel; `hv_vmexit_finish_unload` comment says "HEADER ADDITION (owned by vmexit.c)": it lives in `vmi.c`. | owned by the Intel map |
| `hv_virtualize_all_processors` comment | "Run a callback on every logical processor (KeIpiGenericCall-style broadcast)". It is a serial affinity loop. | fix comment |
| `svm_*`, `vmcb_*`, `npt_*`, `hv_svm_vmexit_dispatch`, `svm_handle_*` | AMD | owned by the AMD map |
| `vmi_*` | stubs (section 3) | rewrite |
| `hv_current_vcpu` | see 2.3 | remove |
| `DriverEntry` as `DRIVER_INITIALIZE` | fine | keep |
| `vmi_read_guest_virtual` | declared, undefined | new |

---

## 6. `include/arch.h`

Content is vendor-neutral and Intel-flavored by name. The Intel audit verified: MSR indices, `IA32_VMX_BASIC` fields, `EPT_VPID_CAP` bits, CR0/CR4 bits, MTRR MSRs and bits. AMD-specific MSRs and CPUID bits live in `svm_defs.h`, not here.

| Group | Contents | Used by | Verdict |
|---|---|---|---|
| Includes | `<ntddk.h>`, `<intrin.h>` | everything | fix. This is why no unit compiles in user mode. Isolate the pure constants and the `u8..u64`/`BIT`/`BITMASK` helpers in a header with no OS include; keep a thin `arch_km.h` for kernel-only pieces. |
| `u8/u16/u32/u64`, `BIT`, `BITMASK`, page geometry (`PAGE_SIZE_4K` etc.) | helpers | all | keep. `BITMASK(hi,lo)` arithmetic checked: correct. |
| MSR indices (`IA32_FEATURE_CONTROL`, `IA32_VMX_*`, `IA32_EFER`, SYSENTER, STAR/LSTAR/CSTAR/FMASK, FS/GS/KERNEL_GS base, TSC, TSC_AUX, DEBUGCTL, PAT, MTRR family) | constants | `vmx.c`, `vmcs.c`, `ept.c`, `vmexit.c` | keep (verified). `IA32_VMX_PROCBASED_CTLS3` is listed but not used by any code I saw. Unverified whether it is needed. |
| `VMX_EPT_CAP_*` | EPT/VPID capability bits | `ept.c`, `driver.c` | keep (verified), move to Intel header. |
| CR0/CR4 bits | constants | `vmx.c`, `driver.c` | keep. `CR4_LA57` exists; no code checks it (AMD F11d: NPT depth follows host LA57 per KVM-like behavior, unverified). |
| `CR3_ADDR_MASK` | mask | `vmexit.c` | keep |
| `RFLAGS_*` | constants | handlers | keep |
| CPUID leaves | feature leaf, ext leaves, `CPUID_LEAF_ADDR_WIDTH` 0x80000008 | `vmx.c`, `vmexit.c` | keep. `CPUID_LEAF_ADDR_WIDTH` is not used to size the nested-page map (Intel F12, AMD F11b). |
| `CPUID_VENDOR_INTEL_*` | vendor dwords | none (grep: `driver.c` hard-codes the same values) | fix: use them; add AMD equivalents here. |
| `CPUID_LEAF_ALETHEIA_PRESENT 0x40000000`, `CPUID_HV_VENDOR_*`, `CPUID_ALETHEIA_MAGIC_EDX 0x6874656C` | Synthetic vendor leaf gated on an EDX "knock". | `vmexit_handle_cpuid` (Intel) and the SVM CPUID handler | requirement 5 | rewrite. A fixed, source-published knock is detectable by any sample that reads this repository; a single guest-side `cpuid` with EDX=magic reveals the hypervisor. Also under nested virtualization the leaf 0x40000000 range is answered by the parent (Hyper-V), so the sample sees the parent's hypervisor leaves while `CPUID.1:ECX[31]` is stripped; that combination is inconsistent and would itself be a tell, and stripping bit 31 under a Hyper-V parent could change how Windows uses enlightenments (unverified). Remove the leaf; use the driver-privileged hypercall instead. |
| Segment helpers (`SELECTOR_*`) | masks | `vmcs.c` | keep |
| `VMX_SEGMENT_ACCESS_RIGHTS` | VMX access-rights bitfield | `vmcs.c` | keep, Intel only (AMD packing differs; AMD F2) |
| `C_ASSERT` redefinition | duplicate of `hv.h` | all | remove duplicate |
| `PSEUDO_DESCRIPTOR_64` (packed, size 10) | SGDT/SIDT result | asm, `vmcs.c`, `vmcb.c` | keep |
| `HV_STATIC_ASSERT` | alias | unused by what I read | remove |

---

## 7. `build.ps1`

| Item | Behavior | Findings | Verdict |
|---|---|---|---|
| `-VmOnlyAcknowledged` gate; `-Clean`; `-Sign`; `-OutName` regex | Refuses to build without acknowledgment. `tools/release_check.py` requires the string. | none | keep (and keep the literal) |
| WDK discovery | Newest `Lib\<ver>`; requires `km\x64` lib and `Include\<ver>\{km,shared,ucrt}`. With 10.0.26100.0 installed this selects it unless a newer one exists. | none | keep |
| MSVC discovery | `VCINSTALLDIR` or newest VS under `Program Files`; newest toolset | none | keep. Fragile if several toolsets are installed; pin a version. |
| `$clFlags` | `/W4 /WX /GS /Gy /Zi /sdl /Qspectre /guard:cf /ZH:SHA_256 /utf-8 /kernel`, `/DNDEBUG`, `_AMD64_`, `KERNEL_MODE=1`, `POOL_NX_OPTIN=1`. No `/O` flag, no `DBG`. | Intel audit (header): code is `/Od`, `HV_LOG` and `NT_ASSERTMSG` compile out. `/guard:cf` on code that does indirect calls is fine, but unverified for host-mode code. | fix. Add checked/free configurations: checked = `/DDBG=1 /Od` plus real assertions that bugcheck; free = `/O2` after the checked build is stable. `/Qspectre` on handlers is a performance question, not a correctness one. |
| Source list | Hard-coded 9 `.c` files filtered by `Test-Path` | A missing file is skipped silently and fails later as a link error. | fix. Fail loudly; enumerate from a manifest shared with the user-mode test build. |
| `ml64 /nologo /c /W3 /WX` | Assembles one `.asm`; no `/Zi`. | Intel audit "not verified": ml64 acceptance of some mnemonics. | fix. Debug info for asm; emit `.pdata` via `PROC FRAME` once added. |
| Link flags | `/DRIVER /SUBSYSTEM:NATIVE,6.01 /ENTRY:GsDriverEntry /NODEFAULTLIB`, `/INTEGRITYCHECK /GUARD:CF /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT`, libs `ntoskrnl hal wdmsec BufferOverflowFastFailK`. | Subsystem version 6.01 is Windows 7; the target is Windows 11. Unverified effect. | fix: raise to the supported floor. |
| `-Sign` | Creates `CN=AletheiaHVTest` in `Cert:\CurrentUser\My`, signs with SHA-256 and `https://timestamp.digicert.com`. Does not install the certificate into any trust store or copy the driver. | BRINGUP.md says "build script does this already (copy into drivers)": false. Whether test mode accepts a self-signed cert without it being in the machine Root/TrustedPublisher stores is from memory, unverified. | fix. Either script trust installation inside the VM or state it; drop the network timestamp for test signing or make it optional. |
| No catalog generation | `aletheia.inf` names `aletheia_hv.cat`; nothing creates it (`inf2cat`/`New-FileCatalog`). | | new |
| No user-mode test target | No way to compile the pure logic (MTRR arithmetic, table builders, event ring) outside the driver; `arch.h`/`hv.h` include `ntddk.h`. | | new |
| No static analysis or Driver Verifier hook | `VALIDATION.md` asks for Verifier; nothing enables PREfast `/analyze` or SDV. | | new |
| Stray artifacts | `hv\vc140.pdb` in project root; `/Fd` now points into `build\`, so the root one is stale. | | remove the stale file in a later cleanup (not by this task) |

---

## 8. `aletheia.inf`

| Section | Content | Issue | Verdict |
|---|---|---|---|
| `[Version]` | Class System, ClassGuid `{4D36E97D-...}`, `DriverVer = 01/01/2026,1.0.0.0`, `CatalogFile = aletheia_hv.cat`, `PnpLockdown = 1` | A fixed version/date presented as 1.0.0.0 for code that has never been loaded; catalog is not produced by any script. | fix |
| `[SourceDisksFiles]`, `[DestinationDirs] DefaultDestDir = 12`, `[DefaultInstall] CopyFiles = @aletheia_hv.sys` | Copies to `System32\drivers`. | No `[Manufacturer]` or model sections: this works only as a `DefaultInstall` INF (right-click install or `pnputil /add-driver /install` behavior is from memory, unverified). | fix |
| `[AletheiaHV_Service]` | `ServiceType=1`, `StartType=3` demand, `ErrorControl=1`, `ServiceBinary=%12%\aletheia_hv.sys`, `LoadOrderGroup=Base` | Demand start is correct and safe (never auto-start). `LoadOrderGroup=Base` has no purpose for demand-start. | keep, drop load order group |
| `[Strings]` | Description: "Clean-room VT-x/EPT + AMD-V/NPT introspection hypervisor." | Claims a capability the code does not have. Service name `AletheiaHV`, display name, and file name `aletheia_hv.sys` are visible to the sample (requirement 5). | fix |

The `.inf` does not set up any registry parameters; the driver ignores `RegistryPath`. Fine for now; see "missing" for configuration.

---

## 9. Documents

### 9.1 `README.md`

Statements that are false, stale, or overclaiming (all checked against the files):

1. "invisible to the guest", "the sample cannot see a debugger" (intro, architecture footer "none the wiser", and "All from ring -1, invisible"). Requirement 5 says best-effort. The tree exposes a device name, service name, `.sys` file, pool tag, and an EDX-knock CPUID leaf (arch.h row above), and stealth against timing is not addressed anywhere.
2. "dump the code it writes to memory at its original entry point" (intro): nothing dumps anything; `vmi_*` are stubs.
3. Write-then-execute step 2: "re-arm the page as R + X, not W" after a write. A page armed R+X faults on the very write that is supposed to proceed, forever (Intel F13). `ept_defs.h` documents the workable order (grant W and strip X, then flip on the exec fault).
4. "All of this is driven by `vmi_on_ept_violation()` flipping the ... bits ... followed by an `INVEPT`": that function returns 0 and does neither.
5. Architecture diagram: `DriverEntry` does not call `hv_virtualize_all_processors` (the START IOCTL does); "broadcast to every logical CPU" is a serial thread-affinity loop; "VMLAUNCH → guest (the live Windows host) runs" does not occur (Intel F1/F2).
6. Vendor table: "Save / restore: VMSAVE / VMLOAD" for AMD and "The write-then-execute unpacking trap works identically on both": neither is implemented and the AMD run loop contains no VMSAVE/VMLOAD (AMD F7b, F11a).
7. Component map: `svm.c`, `vmcb.c`, `npt.c`, `vmi.c`, and the AMD half of `vmexit.c` are marked "(to build)"; all exist and are in `build\`.
8. "The four headers in this commit are the interface": there are six headers (`arch.h`, `hv.h`, `vmx_defs.h`, `ept_defs.h`, `svm_defs.h`, `npt_defs.h`).
9. "Struct sizes are pinned with `C_ASSERT`; field encodings are transcribed from the public tables ... cited inline": the VMCB state-save offsets are pinned to wrong values and pass their own asserts (AMD F1), and the segment attribute packing uses the Intel layout (AMD F2). The APM citation "VMCB layout → §15.5 Tables 15-1/15-2" disagrees with the audit's citation of Appendix B Table B-2 (unverified which is right).
10. "Honest status ... must not be built on the development host": `hv\build\aletheia_hv.sys` and all `.obj` files exist.
11. "Actual validation ... Intel: ...; AMD: ... confirm NPT `SVM_EXIT_NPF` faults fire on watched pages": no mechanism exists to arm a watch from outside the guest (the only path is the guest-reachable hypercall).
12. Clean-room provenance paragraph: cannot be confirmed or refuted from the tree; keep only if the author attests, drop the sentence "consulted only for architecture" otherwise.

Verdict: rewrite. A new README should state requirements, current status per requirement, supported hardware matrix (including nested), and the explicit limits of hiding.

### 9.2 `BRINGUP.md`

1. "It has never been compiled or run" and "Expect 30-80 errors on the first try": a build exists; `suite-plan/08` already marks this stale.
2. Phase 1: `.\build.ps1` throws without `-VmOnlyAcknowledged`; so does the Phase 2 `.\build.ps1 -Sign`.
3. Phase 2: "copy ... (build script does this already)": the script copies nothing.
4. Phase 3: asks for a user-mode tool that sends `HV_VMCALL_PING`. A VMCALL/VMMCALL before virtualization raises `#UD` in a normal process, and no such tool or IOCTL exists. The text also says the first `sc start` "populate[s] `g_hv.vendor / .caps / .svm_caps`": it does (probe in `DriverEntry`), but QUERY exposes only six fields and not the vendor.
5. Phase 4: "mirror `svm_disable_on_cpu` / `vmx_disable_on_cpu` must run cleanly": `vmx_disable_on_cpu` is dead code (Intel F23); `hv_virtualize_all_processors` has no "stop after enable" mode.
6. Phase 5: "try one launch on CPU 0 only": no such mode; `hv_for_each_cpu` covers all CPUs.
7. Phase 6: "wire an IOCTL that calls `ept_watch_page` / `npt_watch_page`" is the correct direction but no such IOCTL exists, and the expected `HV_EVENT_EPT_WRITE` then `HV_EVENT_EPT_EXEC` sequence cannot occur (Intel F13).
8. Phase 0: "On VMware Workstation ... tick Virtualize Intel VT-x/EPT or AMD-V/RVI": VMware cannot expose these on the development host while Hyper-V is on (test environment facts). The Failure-recovery section uses `vmrun` against VMware.
9. Ground rules: "Log liberally via `DbgPrintEx`": from VMX root with IF=0 this can deadlock (Intel F26) and the build never defines `DBG`.

Verdict: rewrite for a Hyper-V nested-guest AMD flow, with Intel flow marked "no hardware yet".

### 9.3 `VALIDATION.md`

Accurate about status ("source-only, not runtime-validated"). Issues: static checks listed are the release checker's, not hypervisor validation; "Driver Verifier only for the Aletheia driver" will flag the current double allocation (Intel F8); no test matrix (vendor, nested/bare, sleep/resume, repeat start-stop, many-CPU), no pass criteria, no definition of "bugcheck with recorded state". Verdict: fix; keep the VM-only boundary text.

---

## 10. Dead or misleading: remove

Code and declarations:
- `hv_vmexit_finish_unload` halt loop (`vmi.c`), `hv_vmx_failure`'s placeholder 0xE1 bugcheck.
- `hv_current_vcpu` and every use from a host context.
- `HV_VMCALL_WATCH_GPA`, `UNWATCH_GPA`, `DRAIN_EVENTS` and the `svm_handle_vmmcall` cast of a guest pointer to `HV_EVENT *`.
- The global `g_vmexit_unload_requested` latch (`vmexit.c`, referenced from shared flow).
- `asm_restore_context` (no callers), `asm_vmresume` (no callers), `asm_svm_vmexit_entry` (stub), `SVM_RESULT` (never produced by asm), `HV_STATIC_ASSERT` alias.
- `HV_LAUNCH_CONTEXT` and the "capture twice" launch model (unless re-expressed as stub input).
- The duplicate `C_ASSERT` redefinition in `arch.h` or `hv.h`.
- `vmx_disable_on_cpu` (dead, Intel F23) and the `context` parameter of the per-CPU workers.
- The CPUID EDX-knock vendor leaf (`CPUID_LEAF_ALETHEIA_PRESENT`, `CPUID_ALETHEIA_MAGIC_EDX`, `CPUID_HV_VENDOR_*`) as designed.
- Five per-file copies of `HV_LOG` (`vmi.c`, `vmx.c`, `svm.c`, `vmcb.c`, `npt.c`) that compile to nothing.
- The hand-maintained duplicate ABI note in `driver.c` ("keep the two in sync").

Misleading comments (code claims that are false):
- `hv.h`: "the launch glue places 1 in guest RAX" (Intel F2, AMD F4); `asm_svm_run` "saves host state (VMSAVE) ... VMLOAD host" (AMD F7b); `hv_vmexit_finish_unload` "owned by vmexit.c" (defined in `vmi.c`); "KeIpiGenericCall-style broadcast"; "`vcpus[]` allocated on that CPU's node" (`HvAllocVcpu` has a TODO, not NUMA placement); `asm_vmcall` "TODO implement in asm_x64.asm" (implemented).
- `asm_x64.asm`: `asm_vmcall` header says vendor switch happens inside the HV (it does not).
- `vmi.c`: `hv_vmexit_finish_unload` and `hv_vmx_failure` labelled "Fatal-path stubs"; the first is not a safe halt.
- `driver.c`: header "Clean teardown: VMXOFF on all CPUs on unload" (Intel F4).

Documents: the false statements enumerated in 9.1 to 9.3. Also `docs/suite-plan/08` quotes stale BRINGUP wording; update it when BRINGUP changes.

---

## 11. Missing entirely

Orchestration and lifecycle
- A session lock and state machine (UNLOADED, PROBED, STARTING, RUNNING, STOPPING, FAULTED). None exists (Intel F22).
- A launch mechanism with a defined first guest RIP and register hand-off, and a real unload continuation on both vendors (Intel F1, F2, F4, F7; AMD F3, F4, F5, F8).
- A saved System-process CR3 captured in `DriverEntry` (Intel F3, AMD F7d), and a decision on which thread and context runs bring-up.
- Per-CPU capability probe with cross-CPU agreement check (Intel F23).
- Power-state handling (Intel F21), processor hot-add handling (AMD F19), and a `KeRegisterBugCheckCallback` or equivalent to dump recorded hypervisor state.
- A diagnosable-failure contract: HV bugcheck code, parameter convention, a per-CPU record of last exit/reason, and a rule that every unexpected exit ends in a bugcheck (Intel F9, AMD F19).
- Nested-virtualization detection and policy: how the driver behaves when `CPUID.1:ECX[31]` is set, which controls a parent forces on (unverified, Intel audit), whether foreign hypercalls from the Windows guest (Hyper-V enlightenments use `VMCALL` on Intel, `VMMCALL` on AMD; from memory, unverified) must be forwarded rather than answered with `#UD`. Today every non-Aletheia VMCALL/VMMCALL injects `#UD` (`vmexit_handle_vmcall`, `svm_handle_vmmcall`), which under a Hyper-V parent would break any Windows code path that uses a hypercall.

Hypervisor internals
- Per-CPU context lookup that does not call the kernel.
- A shared nested-page table with one watch table and a cross-CPU invalidate protocol (Intel F14, F15; AMD F17).
- A hypercall privilege model (CPL 0 and per-boot secret) and an ABI that is the same on both vendors.
- A bounded per-CPU trace ring and counters.
- A way for the driver to force a CPU into the hypervisor (to apply a watch or a mode change on every CPU).

Analysis features (requirements 1 to 4)
- Target selection (process by CR3 and image identity) and CR3-change tracking. `HV_EVENT.guest_cr3` is a field; nothing selects a target.
- Write-then-execute state machine and page snapshot capture (Intel F13, AMD F11a).
- Invisible hooks: dual-view pages (read view versus execute view), per-CPU or shared; none exists.
- System-call tracing (LSTAR/SYSCALL interception strategy), memory-access tracing, budgets and rate limits.
- Kernel-driver tracing: IOCTL dispatch (IRP_MJ_DEVICE_CONTROL entry points) and driver memory access.
- Guest virtual memory reader (`vmi_read_guest_virtual`) that tolerates not-present pages.
- Hiding policy: which CPUID leaves, MSRs, timing sources, and device artifacts are covered; a "best-effort" statement of limits.

Control plane and delivery (requirement 6)
- A user/kernel ABI header shared with the workbench, with a version handshake.
- IOCTLs: set target, arm and disarm watch, set budgets, set hide policy, map or poll the log, get diagnostics.
- A delivery model for the bounded log: a mapped consumer view or inverted-call pattern; the current copy-out IOCTL is the weakest option.
- `IRP_MJ_CLEANUP` handling (what happens if the analyzer dies).
- A reader in the workbench that converts the log to its trace format (planned as T08-M14 in `docs/suite-plan/08-dynamic-analysis-instrumentation.md`; does not exist).

Build, test, and docs
- A user-mode test target for pure logic (MTRR arithmetic, nested-page table builders, event ring, layout asserts) and headers free of `ntddk.h`.
- Layout/offset asserts generated for the `.asm` EQUs.
- Checked and free build configurations; PREfast/SDV; Driver Verifier plan; catalog generation.
- A validation matrix: Intel (hardware needed), AMD under Hyper-V nested, repeat start/stop, sleep/resume, Driver Verifier, many-CPU, large-memory (above 512 GiB or 2^39).
- A hardware compatibility statement and a nested-support matrix.

---

## 12. What I did not verify

- I did not build, assemble, or disassemble anything. Statements about codegen (F2 RAX at launch, XMM use) are the audits' reasoning, not mine.
- Caller lists come from symbol grep over `src/*.c`; indirect or macro-built references would not appear.
- I did not read `vmx.c`, `vmcs.c`, `ept.c`, `svm.c`, `vmcb.c`, `npt.c`, or the `*_defs.h` files in full; where I describe them, it is from the audits or from the targeted excerpts listed in section 0.
- From memory, unverified: `MmCopyMemory(MM_COPY_MEMORY_PHYSICAL)` and `MmGetPhysicalMemoryRanges` fitness for READ_GPA; whether the I/O manager defers `DriverUnload` while handles are open; whether test-signing mode accepts a self-signed catalog without trust-store entries; whether Hyper-V guests issue hypercalls through `VMCALL`/`VMMCALL` in the configuration used here; Hygon vendor string; the `_Static_assert` option under `cl /kernel`.
