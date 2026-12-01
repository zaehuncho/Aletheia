# 01c - Current map of the AMD half (SVM / NPT)

Aletheia HV, the `hv/` tree of this repository. Inventory of the AMD code as it exists today, with a verdict per function, structure and table. Input to the rebuild design; it does not propose the new architecture beyond the verdicts.

## 0. How to read this

Sources opened for this map: `src/svm.c`, `src/vmcb.c`, `src/npt.c`, `src/vmexit.c` (AMD section and the shared helpers it calls), `src/asm_x64.asm`, `src/vmi.c`, `src/driver.c` (AMD bring-up and the shared plumbing the AMD path goes through), `include/svm_defs.h`, `include/npt_defs.h`, `include/hv.h` (AMD fields and prototypes), and both audits in `D:/Aletheia-build/hv-audit/`. `vmx.c`, `vmcs.c`, `ept.c` were only grepped for the facts the AMD path depends on. Nothing was built, run or edited. Statements about code come from those files; I cite function and symbol names, not line numbers, because another agent is editing the tree.

Audit ids. The AMD audit is `A-F1` to `A-F19`; the Intel audit is `I-F1` to `I-F26`. Where I write "audit verified" I mean the item is on the "CHECKED AND FOUND CORRECT" list of the AMD audit (or the Intel audit for shared code). Where I write "not audited" the item was not on either list and not in a finding. Where I rely on the AMD APM or Intel SDM from memory I say so and mark open points "unverified".

Verdicts. keep = use as is. fix = the structure is right, specific lines change. rewrite = the logic or control flow is wrong, replace the body and often the signature. remove = dead or misleading, delete. Things that do not exist yet are in section 9.

Tree drift since the audit. Two audit findings were already applied to `svm_defs.h` by the compile-fix agent before I read it: the VMCB state-save layout (A-F1) and the NPF EXITINFO1 bits 32/33 (A-F19). The C_ASSERTs there now pin the corrected offsets. Everything else in A-F1..A-F19 is still present in the code as the audit describes it. A `build/` directory with `.obj` and `aletheia_hv.sys` dated Nov 26 16:27 exists, so the tree compiled and assembled at that time (including the `clgi`/`stgi` mnemonics in `asm_x64.asm`); I did not run any build.

## 1. What an AMD START does today

Sequence as written, with the point where it stops:

1. `IOCTL_ALETHEIA_START` (PASSIVE_LEVEL, caller's thread) calls `hv_virtualize_all_processors`. It tests `g_hv.vt_supported` and `g_hv.ept_supported`, which `DriverEntry` sets only on Intel. On AMD it returns `HV_ERR_NO_VT`. The AMD path is unreachable here (A-F18).
2. If that gate were passed: `hv_for_each_cpu` pins the thread to each logical processor in turn and calls `hv_virtualize_current_processor`, which dispatches to the static `hv_virtualize_current_processor_amd`.
3. `HvAllocVcpu` allocates the VCPU and the launch-context page, then calls `vmcs_alloc` (Intel VMXON/VMCS/MSR bitmap/host stack, unused on AMD, but it reads only the cached `caps.basic`, so it does not fault) and `ept_build_identity` (returns `HV_ERR_NO_EPT` on AMD because `caps.ept_vpid_cap` is 0). Fails here.
4. If that were passed: `vmcb_alloc`, `npt_build_identity`, `KeRaiseIrql(DISPATCH_LEVEL)`, `svm_enable_on_cpu`, `vmcb_setup_intercepts`, `vmcb_setup_msrpm`, `vmcb_setup_iopm`, `asm_capture_context`, `vmcb_setup_guest`, `svm_launch`.
5. `svm_launch` loops `asm_svm_run` then `hv_svm_vmexit_dispatch`. First VMRUN fails clean with `SVM_EXIT_INVALID` if the VMCB state is bad. Each further defect (A-F2 to A-F8) is fatal in turn.

Call graph, AMD functions only (callers verified by grep over `src/*.c`):

```
DriverEntry -> hv_detect_vendor, svm_check_support
hv_virtualize_current_processor_amd
  -> HvAllocVcpu (shared; Intel-only allocations)
  -> vmcb_alloc -> hv_alloc_contig_pages
  -> npt_build_identity -> npt_alloc_page, npt_make_table, npt_make_large_1gb
  -> svm_enable_on_cpu
  -> vmcb_setup_intercepts, vmcb_setup_msrpm (-> msrpm_intercept -> msrpm_bit_index), vmcb_setup_iopm
  -> asm_capture_context
  -> vmcb_setup_guest -> vmcb_fill_seg -> vmcb_pack_seg_attr ; asm_read_* (shared)
  -> svm_launch -> asm_svm_run ; hv_svm_vmexit_dispatch
        -> svm_handle_{cpuid,npf,msr_read,msr_write,vmmcall,exception}
        -> svm_decode_exit, svm_decode_npf, svm_advance_rip
        -> vmexit_inject_exception (INTEL, VMWRITE), vmi_log_event, vmi_on_page_fault, vmi_drain_events (stubs)
        -> npt_watch_page / npt_unwatch_page -> npt_find_watch, npt_alloc_watch_slot, npt_get_pte,
           npt_split_2mb -> npt_split_1gb, npt_set_page_perms, npt_invalidate
  fail path: svm_disable_on_cpu, npt_destroy -> npt_free_subtree -> npt_child_va, vmcb_free, HvFreeVcpu
```

No caller exists for: `svm_last_exit_code`, `asm_vmsave`, `asm_vmload`, `asm_clgi`, `asm_stgi`, `asm_invlpga`, `asm_vmmcall`, `asm_svm_vmexit_entry`, `npt_split_2mb` (outside npt.c), `npt_find_watch` (outside npt.c), `svm_decode_npf` (only `svm_handle_npf`).

## 2. `src/svm.c` (258 lines): lifecycle and VMRUN loop

| Symbol | What it does | Callers | Audit | Verdict and reason |
|---|---|---|---|---|
| `HV_LOG` (local macro) | `DbgPrintEx` under `DBG`, empty otherwise. Duplicated in `vmx.c`, `vmcb.c`, `npt.c`, `vmi.c`. | all four AMD files | I-F26 (DbgPrintEx from root with IF=0 can deadlock); A-F19 (`vmi_log_event` prints per CPUID) | remove. Replace with one shared logging facility that is safe in exit context (ring write only) and used from PASSIVE code via `DbgPrintEx`. |
| `svm_result_str` | Name for `SVM_RESULT`. | `svm_launch` only | none | remove. Only consumer is a dead branch (`asm_svm_run` always returns 0). |
| `svm_check_support(SVM_CAPABILITIES*)` | PASSIVE-or-above probe, run once in `DriverEntry` on whichever CPU loads the driver. CPUID 8000_0000 max leaf, 8000_0001 ECX[2], 8000_000A EAX/EBX/EDX; reads `MSR_VM_CR`; rejects NASID < 2 and missing NP. Fills `g_hv.svm_caps`. | `DriverEntry` | verified: CPUID bit positions, NASID check, max-leaf check, VM_CR layout. Findings: A-F14 (must require NRIPS), A-F15 (SVMDIS=1 with LOCK=0 also forbids SVME; current test needs both bits), A-F11c (Page1GB never read), A-F11d (LA57 not checked) | fix. Add: require NRIPS; fail on SVMDIS=1 regardless of LOCK (or clear it when LOCK=0); read CPUID 8000_0008 (MAXPHYADDR) and 8000_0001 EDX[26] (Page1GB); refuse if CR4.LA57; refuse if EFER.SVME already set on any CPU; record hypervisor-present (CPUID.1 ECX[31]) and the 0x40000000 vendor leaf so the nested case is explicit. Split the pure CPUID-register-to-struct decode from the `__cpuidex`/`__readmsr` calls so the decode runs in user mode. Probe runs on one CPU only (homogeneity assumed, same as Intel I-F23); the new version should run it on every CPU during bring-up. Reading `MSR_VM_CR` may fault under some nested parents: unverified; wrap in SEH at PASSIVE and treat as "unreadable, assume unlocked". |
| `svm_enable_on_cpu(VCPU*)` | On the current CPU at DISPATCH_LEVEL: re-checks VM_CR, sets EFER.SVME (reads back), writes `MSR_VM_HSAVE_PA`, increments `g_hv.vcpus_virtualized` with a plain `++`. | `hv_virtualize_current_processor_amd` | verified: EFER bits, VM_CR layout, HSAVE as one zeroed page programmed on that CPU before VMRUN. Findings: A-F15, A-F18 (counter incremented here and again in the resumed-guest branch; not decremented on failure) | fix. Same checks as `svm_check_support` on this CPU, fail on SVME already set (another hypervisor's HSAVE would be overwritten), delete the counter increment (one owner, interlocked, in the orchestration layer). |
| `svm_disable_on_cpu(VCPU*)` | Clears EFER.SVME if set, zeroes `MSR_VM_HSAVE_PA`. `vcpu` unused. | only the pre-launch failure path (`fail_svm`) | A-F8 (no devirtualize path exists; this is not it). A-F8 / "not verified": behaviour of clearing SVME while GIF=0, recommended STGI first | fix. Keep as the last step of both the failure path and the new unload stub; order is `stgi`, clear SVME, zero HSAVE (order unverified). Never callable while a VMCB is running on the CPU. |
| `svm_launch(VCPU*)` | Per-CPU loop: `asm_svm_run(vmcb_pa, &vcpu->gpr)`; sets `svm_launched`; on `SVM_EXIT_INVALID` returns `HV_ERR_VMRUN`; calls `hv_svm_vmexit_dispatch(&vcpu->gpr)`; returns `HV_OK` when it returns 0. | `hv_virtualize_current_processor_amd` | A-F5 (host and guest share the launching thread stack; `host_stack`/`host_rsp` allocated for Intel and never used), A-F7a-e, A-F8b (returning `HV_OK` goes to a dead frame), A-F19 (unknown exit resumes) | rewrite. The loop must run on a dedicated per-VCPU host stack entered by a no-return asm routine, never return into the launching frame, and leave only via the devirtualize stub. The `r != SVM_SUCCEED` branch is dead (`asm_svm_run` always returns 0). `exit_code == SVM_EXIT_INVALID` must bugcheck with the VMCB state, not return. No iteration cap exists (a TODO). |
| `svm_last_exit_code` | Returns `vmcb->control.exit_code` or `SVM_EXIT_INVALID`. | none | none | remove (declared in `hv.h`, no callers). |

Comments in this file that are false against the code: "VMSAVE(host) / VMLOAD(guest bits) / VMLOAD(host) / STGI" (the asm has none of the VMSAVE/VMLOAD; A-F7b), and "svm_launched ... hardware handles the launched vs resumed delta" (VMRUN has no such distinction; the flag is only a diagnostic).

## 3. `src/vmcb.c` (382 lines): VMCB allocation and population

| Symbol | What it does | Callers | Audit | Verdict and reason |
|---|---|---|---|---|
| `hv_alloc_contig_pages(size,&pa)` / `hv_free_contig_pages` | `MmAllocateContiguousNodeMemory` with `PAGE_READWRITE`, zeroed, PA via `MmGetPhysicalAddress`. | `vmcb_alloc`, `vmcb_free` | verified (indirectly): 4 KiB alignment, IOPM 3 pages, MSRPM 2 pages contiguous | keep, but move to one shared allocator. `npt_alloc_page` in `npt.c` and the Intel allocators repeat it. The allocator should also take a node, and track VA by PA so tables need no `MmGetVirtualForPhysical` (see `npt_child_va`). |
| `vmcb_alloc(VCPU*)` | Allocates VMCB (4 KiB), HSAVE (4 KiB), IOPM (12 KiB), MSRPM (8 KiB) per VCPU; sets `svm_asid = index+1`, falls back to 1 if >= NASID. On failure calls `vmcb_free`. | `hv_virtualize_current_processor_amd` | verified: HSAVE one zeroed page, IOPM/MSRPM size and contiguity, ASID nonzero and < NASID. A-F18: `HvFreeVcpu` never calls `vmcb_free`, so the normal STOP path leaks all four | fix. Allocation stays at PASSIVE. Add a per-VCPU host VMCB page and host stack (needed for A-F5/A-F7b). The MSRPM and IOPM are read-only after setup and identical on every CPU: allocate once and share. ASID can be 1 on every CPU (the TLB is per logical processor); the per-index scheme is harmless but pointless. `HvFreeVcpu` must call `vmcb_free` (owner is one free path, vendor-split). |
| `vmcb_free` | Frees the four regions, nulls the fields. | `vmcb_alloc` (oom), bring-up failure path | A-F18 (never reached from normal teardown) | keep. |
| `vmcb_pack_seg_attr(u32 lar)` | Converts the LAR access-rights word to the VMCB 12-bit attrib. Type, S, DPL, P go to bits 0-7 (correct); AVL/L/DB/G go to bits 12-15. | `vmcb_fill_seg` | A-F2 (AVL/L/D/B/G must be bits 8/9/10/11; with the Intel positions the guest CS has L=0, D=0 under LMA=1 and triple-faults). The `VMCB_SEG_ATTR_*` constants in `svm_defs.h` carry the same wrong values and are still unfixed | fix. Replace the body with `(u16)(((lar >> 8) & 0xFF) | ((lar >> 12) & 0xF00))` (audit's form; matches my recollection of the APM attrib format, high confidence) and correct the four `#define`s. Pure function, testable in user mode with LAR samples. Its TODO about AMD family 15h AVL position is unverified. |
| `vmcb_fill_seg` | Stores selector, packed attrib, limit, base. | `vmcb_setup_guest` | A-F7c | keep. |
| `vmcb_setup_guest(VCPU*)` | On the setup pass of the CPU being launched: fills ES/CS/SS/DS/FS/GS/TR/LDTR from `asm_read_*` + LAR/LSL, FS/GS base from MSRs, GDTR/IDTR from `asm_read_gdtr/idtr`, CR0/CR3/CR4/EFER/DR6/DR7, CPL=0, STAR/LSTAR/CSTAR/SFMASK/KernelGsBase/SYSENTER*/PAT, RIP/RSP/RFLAGS from `launch_context`, RAX from `vcpu->gpr.rax`. | `hv_virtualize_current_processor_amd` | verified (values): EFER with SVME, CR0/3/4, DR6/DR7, GDTR/IDTR, g_pat, CPL=0. Findings: A-F3 (RIP/RSP/RFLAGS are read through a local `struct {rip,rsp,rflags}`; `HV_LAUNCH_CONTEXT` has them at 0x88/0x20/0x80, so the guest starts with RIP=captured RAX, RSP=captured RCX, RFLAGS=captured RDX), A-F4 (GPRs and RAX never seeded; the guest "returns" from `asm_capture_context` with RAX=0 and re-runs bring-up), A-F7c (TR and LDTR base are 0; fatal once VMLOAD(guest) exists), A-F19 (CR2 not captured; S_CET/SSP/ISST_ADDR left 0, correct only while supervisor CET is off) | rewrite. Use `HV_LAUNCH_CONTEXT` fields; seed `vcpu->gpr` and RAX=1 so the second "return" is distinguishable; take TR/LDTR/FS/GS/KernelGsBase/STAR/LSTAR/CSTAR/SFMASK/SYSENTER state from one `VMSAVE` into the guest VMCB instead of hand-filling; capture CR2, G_PAT (APM B-2), DEBUGCTL. Magic MSR numbers (`0xC0000100` etc.) in this function belong in `svm_defs.h`/`arch.h`. `LSL` returns the scaled limit; whether the VMCB limit field expects scaled or raw granularity-limit is unverified (KVM stores the scaled value as I recall). CR8/TPR (Windows IRQL) is not carried anywhere in this function; see section 9. |
| `vmcb_setup_intercepts(VCPU*)` | Programs intercept words, NP enable, nCR3, IOPM/MSRPM PAs, ASID, TLB control, V_INTR, clean bits. Intercepts: CPUID (word3); VMRUN, VMMCALL, EFER_WRITE trap, VMLOAD, VMSAVE, STGI, CLGI, SKINIT (word4). `intercept_cr/dr/exceptions` = 0; word5 = 0. | `hv_virtualize_current_processor_amd` | verified: intercept bit positions of words 3/4/5, VMRUN set, `np_enable` bit 0 and nCR3, TLB_CONTROL encodings, ASID. Findings: A-F6 (`vintr = V_INTR_MASKING` with INTR not intercepted: physical interrupts go through the guest IDT regardless of IF or IRQL; fix `vintr = 0`), A-F10a (`SVM_ICPT_MSR_PROT` is never set, so the MSRPM is not consulted and guest writes to EFER/VM_CR/VM_HSAVE_PA reach the real MSRs), A-F10b (EFER_WRITE trap relied on; behaviour for non-SEV-ES guests unverified), A-F19 (SHUTDOWN not intercepted, INVLPGA not intercepted; the comment "hardware fills clean bits" is false: software sets them; leaving 0 is safe) | rewrite. Keep the verified bit math. Change: `vintr`, MSR_PROT on, SHUTDOWN on (diagnostic bugcheck), INVLPGA on if the host ever invalidates by VA, drop the EFER-write-trap dependence in favour of MSR_PROT shadowing. Exception intercepts (#DB/#BP/#UD/#PF) and CR3-write intercept are decided by the analysis layer, not here. TLB control is left at `FLUSH_THIS_GUEST` after the first VMRUN because hardware does not clear it (audit: "never reset, correct but slow"); the new loop should reset it to `DO_NOTHING` after each entry and set it only when it changes NPT or ASID state. |
| `msrpm_bit_index`, `msrpm_intercept` | MSR to (byte, bit) in the MSRPM: bases 0x000 / 0x800 / 0x1000 for 0x0-0x1FFF, 0xC000_0000-0x1FFF, 0xC001_0000-0x1FFF; 2 bits per MSR, read then write. | `vmcb_setup_msrpm` | verified: range bases and indexing | keep. Pure logic: move to a header-only module for user-mode tests. |
| `vmcb_setup_msrpm` | Marks EFER (write), VM_CR (rw), VM_HSAVE_PA (rw) in the MSRPM. | `hv_virtualize_current_processor_amd` | A-F10a (MSRPM never consulted), A-F10c-f (handlers wrong; see `svm_msr_common`) | rewrite. With MSR_PROT on, every MSR outside the three ranges exits unconditionally (the audit's A-F10e), so the handler must treat out-of-range and unknown MSRs explicitly (#GP injection for non-existent ones). The list of intercepted MSRs is policy, to be derived from the requirements (SVM MSRs shadowed; syscall MSRs if used for tracing; hypervisor synthetic MSRs `0x40000000+` must be passed through under nested Hyper-V, see section 9). |
| `vmcb_setup_iopm` | No-op. | `hv_virtualize_current_processor_amd` | none | remove. The IOPM is zeroed at allocation and `SVM_ICPT_IOIO_PROT` is not set, so the IOPM is not read by hardware. If no I/O interception is ever needed the IOPM allocation can go too, but the VMCB field must still hold a valid, 4 KiB-aligned address (I believe the CPU does not check it when IOIO_PROT=0; unverified). |

## 4. `src/npt.c` (446 lines): identity NPT and the watch primitive

| Symbol | What it does | Callers | Audit | Verdict and reason |
|---|---|---|---|---|
| `npt_alloc_page`, `npt_free_page` | One contiguous zeroed 4 KiB page, `PAGE_READWRITE`. | `npt_build_identity`, `npt_split_1gb`, `npt_split_2mb`, `npt_free_subtree`, `npt_destroy` | A-F13 (allocation reached from the exit handler via `npt_watch_page`; `MmAllocateContiguousMemory` at arbitrary guest IRQL with locks possibly held) | rewrite as a preallocated page pool filled at PASSIVE; no allocation or free in exit context. The pool replaces the unused `NPT_STATE.split_pool`. |
| `npt_make_leaf_4k`, `npt_make_large_2mb`, `npt_make_large_1gb`, `npt_make_table`, `npt_entry_child_pa` | Entry constructors: P=1, RW=1, US=1, PFN field, PS for large pages; NX=0; cache bits 0. | `npt_build_identity`, split routines | verified: U/S=1 at every level (required; the comments saying NPT ignores US are wrong), PFN encoding, PS at PDPTE/PDE, cache bits 0 give correct types for an identity map (medium confidence, 15.25.8) | keep. Fix the comments. These are the first candidates for user-mode unit tests. Whether large-page PAT bit 12 stays 0 is implied by alignment of the HPA; not separately tested. |
| `npt_child_va(pa)` | `MmGetVirtualForPhysical` to turn a table PA back into a VA. | all walkers, `npt_free_subtree` | not audited. My concern, unverified: `MmGetVirtualForPhysical` is not documented to return the original contiguous-allocation VA, and the result is passed to `MmFreeContiguousMemory` in `npt_free_subtree`; a different alias would bugcheck on free | rewrite. Track VA beside PA in the page pool (parallel array or a side table keyed by PFN), or keep a pointer in each table's parallel shadow structure. |
| `npt_build_identity(VCPU*)` | Allocates a PML4 and one PDPT, sets `PML4[0]` to it, fills all 512 PDPT entries with 1 GiB identity leaves, no MTRR/PAT handling. Per VCPU (`vcpu->npt`). | `hv_virtualize_current_processor_amd`; declared in `hv.h` as "MTRR-correct types", which is not true | verified: table/entry structure. Findings: A-F11b (only 512 GiB mapped; any access above loops), A-F11c (1 GiB leaves without checking Page1GB), A-F11d (4-level table misread under CR4.LA57), A-F17 (per VCPU), A-F18, A-F19 (hypervisor pages mapped guest-writable) | rewrite. One shared NPT for all VCPUs; size from MAXPHYADDR; 1 GiB leaves only if Page1GB, else 2 MiB; refuse under LA57; no mapping, or read-only mapping, of the hypervisor's own VMCB/NPT/stack pages; memory-type policy decided explicitly (the file's own TODO to mirror the MTRR walk in `ept.c`; whether MMIO above RAM mapped as WB with PWT/PCD 0 is acceptable on AMD is unverified, APM 15.25.8 combines nested and guest PAT/MTRR types and the audit rates this medium confidence). On the partial-failure path `pml4_pa` is left set after `pml4` is freed. |
| `npt_free_subtree`, `npt_destroy` | Recursive free by level; large leaves skipped (level 2/3 with PS). | bring-up failure path; (not called from normal teardown, A-F18) | verified: skips large leaves. A-F18 (never called on STOP) | fix. Needs the VA-tracking change above; free from the pool owner, at PASSIVE only. Does not touch armed watches; with a shared NPT the watch table must be cleared first. |
| `npt_split_1gb` (static), `npt_split_2mb` | Idempotent splits: allocate a PD (resp. PT), fill 512 identity children, publish with one 64-bit store into the parent. `base` in `npt_split_1gb` is `pdpt_i << 30` and ignores the PML4 index (valid only while PML4[0] is the sole slot). | `npt_get_pte` (with `allocate_split=1`); `npt_split_2mb` also exported in `hv.h` | verified: identity children, single-store parent update. A-F13 (allocation in handler; arms from VMMCALL path) | fix. Take pages from the pool; take the PML4 index into account; do the parent publish then the invalidate on every VCPU (A-F17). Splitting resets the whole 2 MiB range to RWX, which is correct only while no neighbouring page is watched: with 4 KiB watches the PT is created once and kept. |
| `npt_get_pte(vcpu,gpa,allocate_split)` | Walk to the 4 KiB PTE; optionally split first. | `npt_set_page_perms`, `npt_watch_page` | covered by A-F13 | fix. The `allocate_split` argument disappears from the exit path; splitting happens at arm time from an IOCTL at PASSIVE (A-F13 fix). |
| `npt_set_page_perms(vcpu,gpa,state)` | Writes RW/NX per state (`NORMAL` RW=1 NX=0, `W_TRAP` RW=1 NX=1, `X_TRAP` RW=0 NX=0), then `npt_invalidate`. | `npt_watch_page`, `npt_unwatch_page` | A-F11a (nothing ever advances the state; the first exec of a watched page re-faults forever), A-F17 | rewrite as part of the W-then-X state machine owned by the vendor-neutral layer. State encodings themselves are right for NPT (execute-only does not exist; R is implied by P). Open points (unverified, from memory of APM 15.25): guest page-table A/D-bit updates are writes in the nested walk, so write-protecting a page that holds guest page tables faults; NX in NPT needs host `EFER.NXE`. |
| `npt_alloc_watch_slot`, `npt_find_watch`, `npt_watch_page`, `npt_unwatch_page` | 64-slot linear table in the VCPU (`npt_watches[64]`); watch records `gpa`, a cached `pte` pointer, `pfn`, `current` state; `npt_watch_page` splits, sets W_TRAP and records. | `svm_handle_vmmcall` (WATCH/UNWATCH) | A-F11a (`NPT_WATCH.current` never advanced; no events produced), A-F13, A-F17 (each VCPU has its own NPT and table: a watch armed on one CPU misses every other CPU) | rewrite. One global watch table (keyed by GPA page), under a lock that is safe in exit context, with the cross-CPU invalidation protocol. The cached `pte` pointer survives only as long as the PT page does; fine once the pool is permanent. |
| `npt_invalidate(vcpu)` | Sets `tlb_control` to FLUSH_THIS_GUEST or FLUSH_ALL_ASIDS; clears `VMCB_CLEAN_NP` in `vmcb_clean`. | `npt_set_page_perms` | A-F17 (affects only the calling VCPU), A-F19 ("hardware fills clean bits" is false) | rewrite. The clean-bit clear is a no-op while `vmcb_clean` is always 0. Other VCPUs need a forced exit and flush (IPI-induced exit, or each VCPU compares a generation counter at its next exit). `hv.h` comment says INVLPGA; the code does not use it. |

## 5. `src/vmexit.c` AMD section (`hv_svm_vmexit_dispatch` and `svm_*`)

All of these run in host context at GIF=0 after `VMRUN` returns (once the loop is fixed; today STGI re-enables interrupts, A-F7a), on the CPU that took the exit.

| Symbol | What it does | Callers | Audit | Verdict and reason |
|---|---|---|---|---|
| `g_vmexit_unload_requested` (static, shared with Intel) | Global latch set by `HV_VMCALL_UNLOAD`; `hv_svm_vmexit_dispatch` returns 0 when set. | both dispatchers | A-F8b, I-F5 (global, sticky, never cleared; every CPU takes the unload path at its next exit) | remove. Per-VCPU flag set only by that CPU's own VMMCALL; unload handled in the exit that set it. |
| `svm_decode_exit(vcpu,out)` | Copies `exit_code`, `exit_info_1/2`, `exit_intinfo`, `nrip`, `guest_insn_len`, `guest_insn_bytes` into `SVM_EXIT_INFO`. | `svm_handle_npf`, `svm_handle_exception` | none | keep. Take the snapshot once at the top of the dispatcher and pass it down. |
| `svm_decode_npf(in,out)` | `gpa = info2`, `flags = (u32)info1`, `is_write` = RW bit, `is_exec` = ID bit. | `svm_handle_npf` | verified: EXITINFO2 = GPA, P/RW/US/RSV/ID bits. A-F19 (flags truncated to 32 bits, losing bits 32/33) | fix. `NPF_INFO.flags` to `u64`; add `is_guest_final`, `is_guest_pt`; pure function, user-mode testable. |
| `svm_advance_rip(vcpu)` | `rip = nrip` if NRIPS and `nrip != 0`; else `rip += guest_insn_len`. | CPUID, MSR, VMMCALL handlers | A-F14 (`guest_insn_len` is the decode-assist fetched-byte count for #PF/NPF, not an instruction length; for CPUID/MSR/VMMCALL it is 0 or stale) | rewrite. Require NRIPS at probe, use `nrip` only, bugcheck if it is 0 on an instruction exit. Also clear `control.int_shadow` bit 0 when skipping an instruction (A-F14). Intel counterpart `vmexit_advance_rip` also clears STI/MOV-SS shadow; I-F18 notes it ignores RFLAGS.TF, an equivalent gap exists here. |
| `svm_handle_cpuid` | Runs `__cpuidex` with leaf from `state_save.rax`, subleaf from `regs->rcx`, masks CPUID 8000_0001 ECX[2] (SVM), writes RAX via the VMCB and RBX/RCX/RDX via `regs`, advances RIP, logs. | dispatcher | verified: zero-extends results, masks the SVM bit | fix. Policy additions belong to the hiding layer (hypervisor bit, leaf 8000_000A, 0x4000_00xx leaves). Remove the per-CPUID `vmi_log_event` (A-F19). Calling `__cpuidex` in host context is fine; note it is slower and observable (timing). |
| `svm_handle_npf` | Decodes the fault, maps to kind 0/1/2, calls `vmi_on_page_fault`; if it returns 0 logs a diagnostic as `HV_EVENT_EPT_READ` and resumes without advancing. | dispatcher | A-F11a (livelock), A-F11b (out-of-map GPA livelocks), A-F12 (EXITINTINFO interaction) | rewrite. The handler must resolve every fault (state transition, or permission restore) or bugcheck with EXITINFO1/2, guest RIP and CR3. `vmi_on_page_fault` is a stub returning 0 in `vmi.c`, so today every NPF is "unresolved". The log type reuses an Intel-named event. |
| `svm_msr_common`, `svm_handle_msr_read`, `svm_handle_msr_write` | RDMSR/WRMSR emulation by executing the same MSR in host context; EFER writes force SVME and are written to the real EFER; logs; advances RIP. | dispatcher (only if MSR_PROT were enabled; it is not) | A-F10c (`__writemsr(MSR_EFER, ...)` changes host EFER; only `state_save.efer` should change, with reserved-bit validation and #GP otherwise), A-F10d (VM_HSAVE_PA and VM_CR passed through both ways; must be shadowed), A-F10e (`__readmsr` of a non-existent MSR faults in host), A-F10f (EFER reads not intercepted; guest sees SVME=1 while CPUID hides SVM) | rewrite. The reads log as `HV_EVENT_MSR_WRITE` with "dir in aux"; fix the event model in the vendor-neutral layer. |
| `svm_handle_vmmcall` | Expects magic in RAX[63:32] (`HV_VMCALL_MAGIC >> 32`, i.e. 0x41) and service in RAX[31:0]; services PING, UNLOAD, WATCH_GPA, UNWATCH_GPA, DRAIN_EVENTS. Bad magic injects #UD. Result in `state_save.rax`. | dispatcher | A-F16 (ABI mismatch with `asm_vmmcall` and `hv.h`, which pass RAX=magic, RCX=service, so every service decodes as 0x6C657468 and returns `HV_ERR_INVALID_ARG`; no CPL check, ring 3 can reach UNLOAD/WATCH; `DRAIN_EVENTS` dereferences a guest pointer directly), A-F9 (the #UD goes through `vmexit_inject_exception`, which is `VMWRITE`), A-F13 (WATCH allocates), A-F17, A-F8 | rewrite. One documented ABI; require `state_save.cpl == 0` (CPL field at VMCB offset 0x4CB); never dereference guest pointers; WATCH/UNWATCH arm through the global table, not per VCPU; UNLOAD per-VCPU. Open design point (my observation, unverified): under nested Hyper-V the guest Windows issues `VMMCALL` itself for Hyper-V hypercalls. If VMMCALL is intercepted, foreign VMMCALLs must be forwarded, not answered with #UD. A CPUID-leaf channel avoids that conflict. |
| `svm_handle_exception` | For an exception intercept, logs and re-injects the same vector with no error code via `vmexit_inject_exception`. | dispatcher (range 0x40..0x5F) | A-F9 (VMWRITE on AMD), error code (EXITINFO1) and CR2 (EXITINFO2) not carried for #PF | rewrite. Unreachable today (`intercept_exceptions == 0`); becomes live when #DB/#BP/#PF intercepts are added, using `svm_inject_event` (section 9). |
| `hv_svm_vmexit_dispatch(GUEST_REGISTERS*)` | `hv_current_vcpu()`; null or `vmcb == NULL` returns 0 (the unload path); exception range; switch on CPUID, NPF, MSR, VMMCALL, nested-SVM instructions (inject #UD), EFER write trap (forces SVME, writes real EFER); default logs and resumes; returns 0 if the latch is set. | `svm_launch` | A-F7b (`hv_current_vcpu` uses `KeGetCurrentProcessorNumberEx`, which reads the KPCR via GS; after a user-mode exit GS holds the TEB, so it faults under SMAP or returns a garbage index; NULL then returns 0 which is the fatal teardown), A-F8, A-F9, A-F10b, A-F12 (EXITINTINFO never re-injected), A-F19 (default resumes without progress; SHUTDOWN not intercepted) | rewrite. Derive the VCPU with `CONTAINING_RECORD(regs, VCPU, gpr)`; unknown exit code: bugcheck with code/EXITINFO1/EXITINFO2/RIP; re-inject `exit_intinfo`; save XMM0-5/MXCSR in the asm (A-F7e); the EFER write-trap case becomes MSR_PROT shadowing. Shared helper `vmexit_inject_exception` (Intel, VMWRITE) must not be called from AMD code. |
| Shared handlers not used by AMD | `vmexit_advance_rip`, `vmexit_inject_interruption`, `vmexit_inject_exception`, `vmexit_handle_*`, `hv_vmexit_dispatch` | Intel only | A-F9 | out of scope here; AMD must not call them. |

## 6. `src/asm_x64.asm` AMD routines

| Symbol | What it does | Callers | Audit | Verdict and reason |
|---|---|---|---|---|
| `asm_svm_run(vmcb_pa, regs)` | Pushes nonvolatile GPRs and `regs`; RAX = `vmcb_pa`; loads 14 GPRs from `*regs`; `clgi`; raw `0F 01 D8` (vmrun); `stgi`; stores 14 GPRs and guest RAX (from CPU RAX, not the VMCB) to `*regs`; pops nonvolatiles; returns 0. | `svm_launch` | verified: RAX = VMCB PA, all 14 other GPRs saved and loaded, nonvolatiles preserved, no C call so no alignment issue. A-F5 (runs on the launching thread's stack), A-F7a (STGI right after VMRUN re-enables interrupts in host context on guest GS; #VMEXIT already leaves GIF=0), A-F7b (no VMSAVE/VMLOAD: FS/GS/TR/LDTR, KernelGsBase, STAR/LSTAR/CSTAR/SFMASK, SYSENTER not restored), A-F7e (XMM0-5 not saved around the C dispatcher), A-F8, A-F19 comment ("RAX holds guest value after exit": it holds the VMCB PA, nothing reads it) | rewrite. Keep the GPR load/store pattern (verified). New shape: no-return entry that switches RSP to `vcpu->host_rsp` (16-byte aligned plus 0x20 shadow space) and loops `vmload guest; vmrun; vmsave guest; vmload host`, calls the dispatcher with host GS valid, saves/restores XMM0-5 and MXCSR, never executes `stgi` except on the unload path. The guest RAX is in `state_save.rax`; do not use CPU RAX after exit. Window: after VMRUN the dispatcher is entered with GIF=0 and host IF as the CPU restored it (A-F7a says IF=1; I could not confirm this from the APM from memory, unverified). |
| `asm_vmsave(pa)`, `asm_vmload(pa)` | RAX = RCX; raw `0F 01 DB` / `0F 01 DA`. | none | verified: opcode bytes | keep; callers come with the new loop. |
| `asm_clgi`, `asm_stgi` | Thin wrappers. | none | not separately audited; `clgi`/`stgi` mnemonics assemble (a build exists); "MASM acceptance" was listed unverified | keep. |
| `asm_invlpga(va, asid)` | RAX=va, ECX=asid; raw `0F 01 DF`. | none | verified: opcode | keep. |
| `asm_vmmcall(rax,rcx,rdx,r8)` | Shuffles Windows ABI args into RAX/RCX/RDX/R8; raw `0F 01 D9`; returns RAX. | none (driver unload uses `asm_vmcall` unconditionally) | verified: opcode. A-F16 ABI mismatch with the handler, A-F8a (teardown issues `asm_vmcall` = `0F 01 C1`, which is #UD in an AMD guest and not intercepted) | fix. Decide the ABI once, in a shared header, then make wrapper and handler match; add the vendor switch for the driver call site, or route through one `hv_hypercall()`. |
| `asm_vmcall` | Intel peer, `0F 01 C1`. | `hv_devirtualize_current_processor` | A-F8a | out of scope (Intel); mention only because the AMD teardown wrongly calls it. |
| `asm_svm_vmexit_entry` | `int 3; ret` stub; `hv.h` documents it as the "SVM VM-exit trampoline" that saves GPRs and calls `hv_vmexit_dispatch`. | none | none | remove. Misleading: SVM exit is a return from VMRUN, there is no host-RIP trampoline. The comment in `svm.c` and `hv.h` that the dispatcher is "called by `asm_svm_vmexit_entry`" is false. |
| `asm_capture_context`, `asm_restore_context` (shared) | setjmp-style capture of GPRs, RSP+8, return address, RFLAGS into `HV_LAUNCH_CONTEXT`; returns 0. `asm_restore_context` reloads and returns. | AMD bring-up uses capture; restore has no callers (I-F2) | verified: `asm_capture_context` correct (A "checked correct" list) | keep for now. Whether the rebuild keeps the setjmp-style launch is a decision for the launch design. If it does, the guest RAX/GPR seeding (A-F4) must be explicit and the locals after the capture must be volatile. |
| `asm_read_cs/ss/ds/es/fs/gs/tr/ldtr`, `asm_read_gdtr/idtr`, `asm_read_seg_access_rights`, `asm_read_seg_limit` (shared) | Segment and descriptor-table readers; LAR/LSL return 0 for unusable selectors. | `vmcb_setup_guest` | verified (Intel audit: LSL limits, LAR access rights, per-CPU GDT/IDT/TR) | keep. |

## 7. `src/driver.c` and `src/vmi.c`: shared code the AMD path goes through

Listed for completeness; these are owned by the shared-core map, with the AMD-relevant verdict.

| Symbol | AMD relevance | Audit | Verdict |
|---|---|---|---|
| `DriverEntry` AMD branch | Calls `svm_check_support`; sets `svm_supported`, `npt_supported`. Does not distinguish `HV_ERR_NO_SVM` from `HV_ERR_SVM_LOCKED_OFF` for the operator. | A-F18 | fix. |
| `hv_detect_vendor` | CPUID.0 vendor compare ("AuthenticAMD" EBX/EDX/ECX constants). | verified (detection) | keep. |
| `hv_virtualize_all_processors` | Gate on `vt_supported`/`ept_supported` blocks AMD. Partial failure calls `hv_devirtualize_current_processor` on every CPU. | A-F18, A-F8, I-F22 | rewrite as vendor-neutral orchestration. |
| `HvAllocVcpu` / `HvFreeVcpu` | Always calls `vmcs_alloc` and `ept_build_identity`; never calls `vmcb_free` or `npt_destroy`. | A-F18 | rewrite as vendor-split alloc/free through the backend interface. |
| `hv_virtualize_current_processor_amd` | Whole AMD per-CPU bring-up. Increments `vcpus_virtualized` itself and in `svm_enable_on_cpu`; failure path leaves nothing wrong only if never launched; on success the "resumed guest" branch sets `launched=1` and lowers IRQL. | A-F4, A-F5, A-F8, A-F18 | rewrite. |
| `hv_devirtualize_current_processor` | `asm_vmcall` on AMD (#UD in guest, not intercepted); no VMMCALL path; no per-VCPU unload. | A-F8a/b | rewrite. |
| `hv_current_vcpu` | `KeGetCurrentProcessorNumberEx` via KPCR/GS. | A-F7b, I-F8 | rewrite. On the AMD exit path derive from the register-frame pointer instead; for any other context use a host-saved per-CPU pointer. |
| `vmi_log_event`, `vmi_drain_events`, `vmi_read_guest_physical`, `vmi_on_page_fault`, `hv_vmexit_finish_unload` | All stubs in `vmi.c` ("SCAFFOLD ONLY"): log drops, drain returns 0, readback fails, page-fault seam returns 0, `hv_vmexit_finish_unload` halts forever. The AMD path never calls `hv_vmexit_finish_unload`; it has no unload at all. | A-F8, A-F11a, I-F4, I-F13 | rewrite, vendor-neutral. |

## 8. Definitions

### 8.1 `include/svm_defs.h` (656 lines)

| Group | Content | Audit | Verdict |
|---|---|---|---|
| MSR and bit defs (`MSR_EFER`, `EFER_*`, `MSR_VM_CR`, `VM_CR_*`, `MSR_VM_HSAVE_PA`, `MSR_TSC_AUX`) | | verified: EFER bits, VM_CR layout, HSAVE MSR | keep. `MSR_EFER` and `EFER_*` are AMD names for what Intel also uses (`IA32_EFER`); belongs in the shared `arch.h` to avoid two spellings. Add the syscall MSR numbers now hard-coded in `vmcb_setup_guest`. |
| CPUID leaf/bit defs (`CPUID_FN_*`, `CPUID_SVM_EDX_*`) | | verified: NP, SVML, NRIPS, VmcbClean, FlushByAsid, DecodeAssists, VGIF positions | keep. Add `CPUID_FN_ADDR_SIZES` (8000_0008) and Page1GB (8000_0001 EDX[26]). |
| Region sizes, `SVM_TLB_CONTROL_*` | | verified: encodings, IOPM 3 pages, MSRPM 2 pages | keep. |
| `SVM_ICPT_*` words 3, 4, 5 and CR/DR/exception macros | | verified: bit positions of words 3, 4, 5 and the VMRUN requirement. `SVM_ICPT_CR_WRITE_TRAP(n)` (word 4 bits 16..31) and `SVM_ICPT_EFER_WRITE` (word 4 bit 15) rest on APM trap-style intercepts that apply to SEV-ES guests as I recall; A-F10b lists their behaviour for non-SEV-ES guests as unverified | keep the verified words; mark `*_WRITE_TRAP` unverified and unused. |
| `SVM_EXIT_*` codes, `SVM_EXIT_INVALID` | Full table plus `SVM_EXIT_EXCP_BASE` range. | verified: code table including NPF 0x400 and INVALID -1 | keep. `SVM_EXIT_EXCP_NMI` (0x42) and `SVM_EXIT_EXCP_VE` carry comments saying reserved; harmless, unused. |
| EXITINFO decoders (MSR, IOIO) | | verified: MSR bit 0, IOIO EXITINFO1 encodings | keep. |
| NPF decoders | `SVM_EXITINFO1_NPF_*`. | A-F19 (bits 32/33 swapped): already corrected in the file as read (32 = final guest PA, 33 = guest page-table walk) | keep. |
| EVENTINJ / EXITINTINFO encoding (`SVM_INTINFO_*`) | Vector, type (0 INTR, 2 NMI, 3 EXCEPTION, 4 SOFTINT), EV bit 11, V bit 31, error code in 63:32. | verified: EVENTINJ encoding | keep; first consumer is the missing `svm_inject_event`. |
| `VMCB_CLEAN_*` | Bits 0..12. | verified: clean-bit numbering | keep; unused beyond one clear in `npt_invalidate` and `vmexit.c`. |
| `VMCB_CONTROL_AREA` + asserts | 0x000..0x3FF; every field asserted. | verified: all offsets 0x000..0x108 and total size 0x400 | keep. I re-added the offsets: `pause_filter_threshold` 0x3C, `iopm_base_pa` 0x40, `msrpm_base_pa` 0x48, `tsc_offset` 0x50, `asid` 0x58, `tlb_control` 0x5C, `vintr` 0x60, `int_shadow` 0x68, `exit_code` 0x70, `exit_info_1/2` 0x78/0x80, `exit_intinfo` 0x88, `np_enable` 0x90, `eventinj` 0xA8, `n_cr3` 0xB0, `lbr_virt_control` 0xB8, `vmcb_clean` 0xC0, `nrip` 0xC8, `guest_insn_len` 0xD0, `vmsa_pa` 0x108. Fields after 0x108 are one reserved block; later APM revisions define more (unverified, not needed). |
| `VMCB_NP_*` bits | | partially verified (`np_enable` bit 0) | keep bit 0; SEV/GMET bits unused, mark unverified. |
| `VMCB_VINTR_*` | V_TPR 7:0, V_IRQ 8, VGIF 9, prio 19:16, IGN_TPR 20, INTR_MASKING 24, VGIF_ENABLE 25, AVIC_ENABLE 31, vector 39:32. | A-F19 claims the VGIF (bit 9) and VGIF_ENABLE (bit 25) names are swapped. In the file as read, bit 9 is `VMCB_VINTR_VGIF` ("V_GIF value") and bit 25 is `VMCB_VINTR_VGIF_ENABLE`; that matches KVM as I remember it (V_GIF at 9, V_GIF_ENABLE at 25), so I could not reproduce the audit's claim. Unverified; resolve against APM Table B-1 before relying on either name | keep, with that flag. Neither is used today. |
| `VMCB_SEG_ATTR_*` | Type 3:0, S 4, DPL 6:5, P 7, AVL 12, L 13, DB 14, G 15. | A-F2: AVL/L/DB/G are wrong; correct values are bits 8, 9, 10, 11 | fix. Also fix the block comment ("bits 8..11 reserved"). |
| `VMCB_SEG`, `VMCB_STATE_SAVE_AREA`, `VMCB` | See table in section 8.3. | A-F1 (corrected in the file) | keep as it stands now; verify the asserts survive. |
| `SVM_EXIT_INFO` | Decoded exit snapshot. | none | keep. |
| `NPF_INFO` | `gpa`, `u32 flags`, `is_write`, `is_exec`, reserved. | A-F19 (truncation) | fix (`u64 flags`, plus the two guest-translation bits). |
| `SVM_CAPABILITIES` | Probe result. Fields present, nested_paging, nrips, vmcb_clean, flush_by_asid, decode_assist, svml, vgif, asid_count, revision, vm_cr, svmdis, svmlock. | partially verified | fix: add `page1gb`, `maxphyaddr`, `la57`, `hypervisor_present`, `lbrv`, `avic`; `svml` and `vgif` are read and unused. |
| `C_ASSERT` redefinition boilerplate | Repeated in `svm_defs.h`, `npt_defs.h`, `hv.h`. | not audited | remove duplicates; one shared definition. |
| `#pragma pack(push,1)` around the whole VMCB block | | not audited | keep; the layout asserts guard it. |

### 8.2 `include/npt_defs.h` (193 lines)

| Item | Audit | Verdict |
|---|---|---|
| `NPT_P`..`NPT_NX`, shift constants, index macros, region sizes | verified: standard IA-32e entry encodings, U/S=1 required | keep. Add 5-level shift for `LA57` refusal only if a check is added; no use otherwise. |
| `NPT_PAT_4K`, `NPT_PAT_LARGE`, `NPT_ADDR_MASK_2MB/_1GB`, `NPT_G` | unused | remove unused; keep `NPT_ADDR_MASK`. |
| `NPT_ENTRY` union with bitfields, level typedefs and asserts | verified: layout (P..PS, G, AVL, PFN 40, AVL, NX) | keep. The bitfield layout makes the SME C-bit (high PFN bit) handling unverified; not needed unless SME is active. |
| `NPT_PERMS_NORMAL/W_TRAP/X_TRAP` macros | A-F19 (lack U/S: every access would fault; unused) | remove. Operations are done on entries through the builders. |
| `NPT_MASK_PERMS_CLEAR` | unused | remove. |
| `NPT_STATE` | A-F13 (`split_pool` never used); A-F17 (per VCPU) | rewrite as one shared structure with a page pool and the PA/VA table. |
| `NPT_WATCH` | A-F11a (`current` never advanced; `saw_write`, `saw_exec`, `write_count`, `exec_count` unused) | rewrite as part of the global watch table. |
| `NPT_WATCH_STATE_*` | state encodings correct for NPT | keep names, move the state machine to the vendor-neutral layer. |
| Header comment "NX requires `EFER.NXE`, which Windows and Linux always set" | not audited | keep with an "unverified how the nested walk consults EFER.NXE" note. |

### 8.3 VMCB state-save offsets: wrong (as found by the audit) against corrected

Offsets are relative to the start of the state-save area (the VMCB-absolute offset is this value plus 0x400). "Audit-time" is the value the audit reports for the code before the layout fix (the C_ASSERTs pinned these wrong values, so they passed). The audit lists CPL, EFER, CR4, CR3, CR0, DR7, DR6, RFLAGS, RIP, RSP, RAX, STAR and G_PAT explicitly; the remaining wrong values are derived by me (marked `+`) because the error was a uniform 0x28 shift from CPL onward. "Corrected" is APM Appendix B Table B-2 as the audit gives it (high confidence there, matches SimpleSvm and KVM; I could not re-check the APM). The last column is the file as I read it now.

| Field | Audit-time (wrong) | Corrected | VMCB-absolute | `svm_defs.h` now |
|---|---|---|---|---|
| ES | 0x000 | 0x000 | 0x400 | 0x000 asserted |
| CS | 0x010 | 0x010 | 0x410 | 0x010 |
| SS | 0x020 | 0x020 | 0x420 | 0x020 |
| DS | 0x030 | 0x030 | 0x430 | 0x030 |
| FS | 0x040 | 0x040 | 0x440 | 0x040 |
| GS | 0x050 | 0x050 | 0x450 | 0x050 |
| GDTR | 0x060 | 0x060 | 0x460 | 0x060 |
| LDTR | 0x070 | 0x070 | 0x470 | 0x070 |
| IDTR | 0x080 | 0x080 | 0x480 | 0x080 |
| TR | 0x090 | 0x090 | 0x490 | 0x090 |
| reserved | 0x0A0 | 0x0A0 - 0x0CA (0x2B bytes) | 0x4A0 | `reserved_0A0[43]` |
| CPL (u8) | 0x0A0 | 0x0CB | 0x4CB | 0x0CB asserted |
| reserved | 4 bytes after CPL | 0x0CC - 0x0CF | 0x4CC | `u32 reserved_0CC` |
| EFER | 0x0A8 | 0x0D0 | 0x4D0 | 0x0D0 |
| reserved | | 0x0D8 - 0x147 (112 bytes) | 0x4D8 | `reserved_0D8[112]` |
| CR4 | 0x120 | 0x148 | 0x548 | 0x148 |
| CR3 | 0x128 | 0x150 | 0x550 | 0x150 |
| CR0 | 0x130 | 0x158 | 0x558 | 0x158 |
| DR7 | 0x138 | 0x160 | 0x560 | 0x160 |
| DR6 | 0x140 | 0x168 | 0x568 | 0x168 |
| RFLAGS | 0x148 | 0x170 | 0x570 | 0x170 |
| RIP | 0x150 | 0x178 | 0x578 | 0x178 |
| reserved | | 0x180 - 0x1D7 (88 bytes) | 0x580 | `reserved_180[88]` |
| RSP | 0x1B0 | 0x1D8 | 0x5D8 | 0x1D8 |
| S_CET | 0x1B8 + | 0x1E0 | 0x5E0 | 0x1E0 |
| SSP | 0x1C0 + | 0x1E8 | 0x5E8 | 0x1E8 |
| ISST_ADDR | 0x1C8 + | 0x1F0 | 0x5F0 | 0x1F0 |
| RAX | 0x1D0 | 0x1F8 | 0x5F8 | 0x1F8 |
| STAR | 0x1D8 | 0x200 | 0x600 | 0x200 |
| LSTAR | 0x1E0 + | 0x208 | 0x608 | 0x208 |
| CSTAR | 0x1E8 + | 0x210 | 0x610 | 0x210 |
| SFMASK | 0x1F0 + | 0x218 | 0x618 | 0x218 |
| KernelGsBase | 0x1F8 + | 0x220 | 0x620 | 0x220 |
| SYSENTER_CS | 0x200 + | 0x228 | 0x628 | 0x228 |
| SYSENTER_ESP | 0x208 + | 0x230 | 0x630 | 0x230 |
| SYSENTER_EIP | 0x210 + | 0x238 | 0x638 | 0x238 |
| CR2 | 0x218 + | 0x240 | 0x640 | 0x240 |
| reserved | | 0x248 - 0x267 (32 bytes) | 0x648 | `reserved_248[32]` |
| G_PAT | 0x240 | 0x268 | 0x668 | 0x268 |
| DBGCTL | 0x248 + | 0x270 | 0x670 | 0x270 |
| BR_FROM | 0x250 + | 0x278 | 0x678 | 0x278 |
| BR_TO | 0x258 + | 0x280 | 0x680 | 0x280 |
| LASTEXCPFROM | 0x260 + | 0x288 | 0x688 | 0x288 |
| LASTEXCPTO | 0x268 + | 0x290 | 0x690 | 0x290 |
| tail pad | | 0x298 - 0xBFF | 0x698 | `reserved_298[0xC00-0x298]`; `sizeof(VMCB_STATE_SAVE_AREA) == 0xC00` asserted |

Note on the audit's own text for the tail: it says to change the pad to `0xC00 - 0x298`; that is what the file has now. I checked the sum of the current struct: it ends at 0x298 and the pad brings it to 0xC00. The file also asserts `sizeof(VMCB) == 0x1000` and `FIELD_OFFSET(VMCB, state_save) == 0x400`. State-save fields beyond 0x298 that newer APM revisions define (for example the guest SPEC_CTRL area) are not modelled; unverified and not needed while MSRs pass through.

### 8.4 `include/hv.h` AMD parts

| Item | Audit | Verdict |
|---|---|---|
| VCPU AMD region: `vmcb`, `vmcb_pa`, `hsave_region/_pa`, `iopm/_pa`, `msrpm/_pa`, `npt`, `npt_watches[64]`, `npt_watch_count`, `svm_asid`, `svm_launched` | A-F17, A-F18 | rewrite: one backend-private struct; shared NPT/watch state moves out of the VCPU; add host VMCB, host stack, per-VCPU unload flag, per-VCPU diagnostics. |
| `GUEST_REGISTERS gpr` inside `VCPU` (and `rsp_dummy`) | verified layout (pinned by asserts); A-F7b uses it for `CONTAINING_RECORD` | keep the layout and asserts. `rsp_dummy` is an Intel artefact (RSP in VMCS); on AMD the RSP is in the VMCB. |
| `launch_context`, `guest_rip/rsp/rflags` | A-F3, A-F4 | rewrite with the launch protocol. |
| `SVM_RESULT` enum | only `SVM_SUCCEED` is ever returned (A-F5 context) | remove. |
| `HV_VMCALL_MAGIC 0x416C657468ull` ("Aleth", 40 bits), `HV_VMCALL_*` | A-F16 (handler tests `rax >> 32`, i.e. 0x41) | rewrite: one ABI, one definition, comments updated (they say "vmxoff", "EPT"). |
| Prototypes for `svm_*`, `vmcb_*`, `npt_*`, `hv_svm_*` | | fix with the symbol changes above. The `npt_build_identity` comment says "MTRR-correct types" (untrue); `npt_invalidate` comment says INVLPGA (untrue). |
| `g_hv.svm_caps`, `svm_supported`, `npt_supported` | A-F18 (never consulted by START) | keep, consulted by the neutral orchestration. |
| Error codes `HV_ERR_NO_SVM`, `HV_ERR_SVM_LOCKED_OFF`, `HV_ERR_NO_NPT`, `HV_ERR_NPT_BUILD` | | keep; `HV_ERR_NPT_BUILD` has no user. |

## 9. What is missing entirely on the AMD side

Nothing below exists in any form in the tree. Items marked (unv) rest on my memory of the AMD APM or on behaviour I have not been able to check.

Launch, host context and return

1. A host execution environment: a per-VCPU host stack entered by a no-return asm routine, a per-VCPU host VMCB used with `VMSAVE`/`VMLOAD` around every VMRUN, host CR3 pinned to the System process (A-F7d; the host CR3 today is whichever process sent START), XMM0-5/MXCSR save/restore in the loop (A-F7e). `vcpu->host_stack`/`host_rsp` exist for Intel only.
2. A launch protocol that seeds the guest: captured GPRs, RAX=1 as the second-return discriminator, valid RIP/RSP/RFLAGS (A-F3, A-F4), and a way for the bring-up code to learn the per-CPU result (success or reason) without returning into the launch frame.
3. TPR/IRQL handling. Windows IRQL is CR8. With `vintr = 0` (A-F6) the guest CR8 behaviour must be specified and the V_TPR field set to match; with `V_INTR_MASKING = 1` the physical TPR stays frozen (A-F6). The code carries no CR8 state either way. Exact V_TPR semantics when masking is off: unv.
4. DR0-DR3 are not in the VMCB (unv, from memory). The hyperjack shares them with the host; any use of hardware breakpoints by the hypervisor would clobber the guest's.

Devirtualize, failure and power

5. The whole devirtualize path (A-F8): per-VCPU unload flag, handler sets guest RIP from NRIP, `VMLOAD` guest, `cli`, `stgi`, clear EFER.SVME, zero `VM_HSAVE_PA`, restore guest CR3 if it differs from host, GPRs, RFLAGS, switch to guest RSP, jump. The driver must call it with `VMMCALL`, never `VMCALL`. Free VCPU memory afterwards at PASSIVE only.
6. Partial-failure rollback that devirtualizes only the CPUs that launched, clears `g_hv.vcpus[]`, frees every VCPU (A-F18, I-F22).
7. Sleep/resume and processor hot-add: after S3/S4 a CPU comes back outside SVM while the global state says virtualized (I-F21, A-F19 "no sleep or CPU hot-add handling"). Needs a power callback that devirtualizes before sleep and re-virtualizes after.
8. Interlocked, single-owner `vcpus_virtualized` accounting (A-F18).

Event handling

9. `svm_inject_event`: write `control.eventinj` (vector, type 3, EV, V, error code in 63:32) without advancing RIP, with CR2 for #PF (A-F9). Today AMD handlers reach `vmexit_inject_exception`, which executes `VMWRITE` in host context.
10. EXITINTINFO re-injection when no new injection is pending (A-F12), and `int_shadow` maintenance on skipped instructions (A-F14).
11. Exits that currently have no handling: SHUTDOWN (triple fault), INIT, SMI, NMI, INTR (not intercepted so none), `SVM_EXIT_INVALID` as a fatal bugcheck with VMCB state, every exit code in the dispatch default. "Every unexpected exit becomes a diagnosable bugcheck" needs a per-VCPU crash record (last N exits, exit code, EXITINFO1/2, RIP, CR3, counters) written before `KeBugCheckEx`; no such structure exists on either vendor (I-F9, I-F26).

NPT and the analysis features (requirements 1 to 4)

12. One shared NPT sized from MAXPHYADDR, 2 MiB fallback when no Page1GB, refusal under LA57, pool of pre-allocated table pages, and the decision on memory types for MMIO/above-RAM (A-F11b-d, A-F13).
13. A write-then-execute state machine and the NPF decision logic behind it, one global watch table with a lock safe at GIF=0, and a cross-CPU invalidation protocol (A-F11a, A-F17). The vendor-neutral `vmi_on_page_fault` seam exists but returns 0.
14. Capturing the unpacked code at the W-to-X transition: a safe read of guest physical memory from the exit handler, bounded by budgets. `vmi_read_guest_physical` always fails. Reading arbitrary guest physical memory from host context needs a mapping strategy that avoids `Mm*` calls at GIF=0 (identity map of RAM through the host's own tables is the obvious route; not designed).
15. Per-process selection: filtering exits by guest CR3 (`state_save.cr3`, or an intercept on CR3 writes with `SVM_ICPT_CR_WRITE(3)`; the macro exists, nothing uses it), plus a process-start hook to learn the directory base.
16. Hooked-copy execution with an unmodified read view (requirement 2). NPT permits no execute-only mapping, so a read view and an exec view need PFN swapping on faults, and returning to the other view for the next access needs single-stepping. SVM has no monitor-trap-flag; stepping is done with RFLAGS.TF and a #DB intercept (unv, from memory). Neither the intercepts (`intercept_exceptions == 0`) nor any #DB handling exists.
17. System-call tracing (requirement 3). SVM has no SYSCALL intercept (unv). Options are an NPT execute trap on `LSTAR`'s target page, clearing `EFER.SCE` and intercepting #UD, or a trap on the syscall dispatch path. None is built; `intercept_exceptions` is 0 and `svm_handle_exception` is unreachable.
18. Driver tracing (requirement 4): IOCTL dispatch and driver memory access tracing, built on the same NPT exec/write traps keyed by driver image ranges. Nothing exists.
19. Budgets and bounded logging: per-watch, per-process and global event budgets; a lock-free per-CPU event ring the exit handler writes without allocating or calling `Dbg*`. `HV_EVENT_LOG` exists in `hv.h` and `hv_alloc_state` allocates it, but `vmi_log_event` drops everything.

Stealth and nested virtualization (requirements 5 and 8)

20. Hiding (best effort): CPUID.1 ECX[31] hypervisor bit, 0x4000_0000+ vendor leaves, CPUID 8000_000A, EFER.SVME visibility, `VM_CR`/`VM_HSAVE_PA` shadows, and timing (a `tsc_offset` field exists but nothing compensates exit time). Only the CPUID 8000_0001 ECX[2] mask exists. Under nested Hyper-V the hypervisor bit is legitimately set for Windows; whether clearing it after boot breaks enlightened code paths is unv.
21. Nested-virtualization hazards for an L1 hypervisor on Hyper-V (all unv; to be checked on the Hyper-V guest, not assumed):
    - Windows in a Hyper-V guest issues `VMMCALL` for Hyper-V hypercalls and uses synthetic MSRs `0x40000000..0x400000FF` and a hypercall page. Intercepting VMMCALL for our own ABI and answering foreign calls with #UD would break the guest; foreign calls must be forwarded and the synthetic MSR range passed through.
    - The L0 may expose a subset of CPUID 8000_000A features (NRIPS, FlushByAsid, VMCB clean, decode assists, NPT depth, Page1GB). The current code requires NP and assumes the rest; the new probe must negotiate, and fall back where it can (not for NRIPS, A-F14).
    - Whether the L0 honours TLB_CONTROL encodings and VMCB clean bits in the same way as hardware; whether it enforces `EFER.SVME` restrictions, `VM_CR` writes and `VM_HSAVE_PA`.
    - Starting on the physical development host (Hyper-V enabled) is not a supported case; START must refuse when SVME is already set or when CPUID shows no usable SVM.
22. Feature negotiation records. `SVM_CAPABILITIES` has no representation of "what the hypervisor will require" versus "what is optional", and nothing logs the detected set at START for diagnosis.

Test support and hygiene

23. Pure-logic modules that can compile in user mode: SVM capability decode, MSRPM bit arithmetic, segment-attribute packing, NPT entry builders and identity builder with an injectable allocator, NPF/EXITINFO decode, EVENTINJ encode, VMCB layout asserts, the W-then-X state machine, the event ring. Today every one of these lives in a file that includes `hv.h` (WDK headers), so none compiles in user mode. The layout C_ASSERTs in `svm_defs.h` and `npt_defs.h` are the only checks that run at build time.
24. Verifier and hygiene: no tagged pool use in exit paths (none today besides the unused allocator calls), no executable data pages (contiguous allocations use `PAGE_READWRITE`, which is good; IOCTL pool uses `ExAllocatePool2`), no `Dbg*` in host context, unwind data for the asm routines (a TODO in `asm_capture_context`, none for `asm_svm_run`).
25. Protection of the hypervisor's own memory from the guest: the identity NPT maps VMCB, NPT, host stack and HSAVE pages guest-writable (A-F19). No "hole" list exists to carve them out.

## 10. Summary count

| Verdict | Items |
|---|---|
| keep | `svm_decode_exit`, `vmcb_free`, `vmcb_fill_seg`, `msrpm_bit_index`, `msrpm_intercept`, `hv_alloc_contig_pages` / `hv_free_contig_pages` (move), NPT entry constructors, `npt_entry_child_pa`, `asm_vmsave/vmload/clgi/stgi/invlpga`, `asm_capture_context` and the shared segment readers, most of `svm_defs.h` and `npt_defs.h`, `hv_detect_vendor` |
| fix | `svm_check_support`, `svm_enable_on_cpu`, `svm_disable_on_cpu`, `vmcb_alloc`, `vmcb_pack_seg_attr`, `npt_free_subtree`/`npt_destroy`, `npt_split_*`, `npt_get_pte`, `svm_decode_npf`, `svm_handle_cpuid`, `asm_vmmcall`, `VMCB_SEG_ATTR_*`, `NPF_INFO`, `SVM_CAPABILITIES`, DriverEntry AMD branch |
| rewrite | `svm_launch`, `asm_svm_run`, `vmcb_setup_guest`, `vmcb_setup_intercepts`, `vmcb_setup_msrpm`, `npt_alloc_page` (as pool), `npt_child_va`, `npt_build_identity`, `npt_set_page_perms`, watch table and its four functions, `npt_invalidate`, `svm_advance_rip`, `svm_handle_npf`, `svm_msr_*`, `svm_handle_vmmcall`, `svm_handle_exception`, `hv_svm_vmexit_dispatch`, `NPT_STATE`, `NPT_WATCH`, VCPU AMD region, `hv_virtualize_current_processor_amd`, `hv_devirtualize_current_processor`, `hv_current_vcpu`, `hv_virtualize_all_processors` gate, the `vmi.c` stubs |
| remove | local `HV_LOG` copies, `svm_result_str`, `svm_last_exit_code`, `vmcb_setup_iopm`, `g_vmexit_unload_requested`, `asm_svm_vmexit_entry`, `SVM_RESULT`, `NPT_PERMS_*`, `NPT_MASK_PERMS_CLEAR`, unused `NPT_PAT_*`/`NPT_ADDR_MASK_2MB/_1GB`, duplicate `C_ASSERT` blocks |

The audit-verified items that carry forward unchanged are the definitions and bit arithmetic: CPUID/VM_CR/EFER/HSAVE detection, the control-area layout and intercept bits, exit-code table, EXITINFO and EVENTINJ encodings, MSRPM indexing, NPT entry encodings and split mechanics, and the opcode bytes. The code that has to be replaced is the control flow around them: launch and return, host stack and VMSAVE/VMLOAD, exit loop, unload, shared watches, and everything under the analysis requirements.
