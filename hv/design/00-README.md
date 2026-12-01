# Aletheia HV design: summary, review verdict, conditions

Status: design reviewed on paper. Nothing has been built, run, loaded or signed. Statements about the Intel SDM and AMD APM in this file are from memory.

## 0. What the reviewer read, and what he did not

Read in full: both audits (`intel-vtx-ept-audit.md`, `amd-svm-npt-audit.md`), `03-architecture.md`, `04-intel-backend.md`, `05-amd-backend.md`, `06-interface-and-safety.md`, `08-build-plan.md`.

Read in part: `07-test-and-bringup.md` (section list, the whole AMD and Intel ladder tables and the canary section; not sections 2, 3, 6 to 11 line by line). `02-capabilities.md` (section list and its AMD single-step and hook statements only).

Not opened: `01a`, `01b`, `01c` (maps of the current code). Instead I checked the current tree directly for the facts the corrections rely on: `include/svm_defs.h` (state-save asserts are already at the corrected offsets; `VMCB_SEG_ATTR_AVL/L/DB/G` are still bits 12 to 15, so A-F2 is open in the tree; VGIF bit names), `include/vmx_defs.h` (exit-reason flag bits), `src/vmcb.c` (`VMMCALL` intercept and `V_INTR_MASKING` as the audit says), `src/vmcs.c` (`HOST_CR3 = __readcr3()`), `src/driver.c` (Intel-only START gate). I did not read the `.c` and `.asm` sources in full.

This is less than the brief asked for. The verdict below covers launch, exit, devirtualize, host environment, interface and build plan, which are the documents read in full. It does not certify 02's capability logic (write-then-execute state table, syscall emulation, hooks) or 07's harness rules. Condition C7 covers the gap.

## 1. The design in one page

- **Shape.** A vendor-neutral core plus an Intel and an AMD backend behind one `const HV_BACKEND_OPS` table. One shared nested-page tree (identity map, covers MAXPHYADDR with 1 GiB leaves) and one watch table for all processors. Pure logic (table builders, MTRR arithmetic, control composition, VMCB packing, state machines, event ring, IOCTL parser) compiles and is tested in user mode against a fake backend.
- **Launch.** `asm_hv_launch` captures the caller's non-volatile state once, calls the backend, and the guest resumes at a fixed label with RAX = 0. No setjmp-style second return. Enable on all processors first, then launch one at a time; any failure rolls back through the same devirtualize path.
- **Host environment.** Root runs on a private PML4 (kernel half copied from the System process; a physical direct map and guard-paged host stacks in the lower half), private GDT, IDT and TSS with dedicated IST stacks, interrupts off (Intel IF = 0, AMD GIF = 0). Root calls no kernel API; a build tool enforces it.
- **Exits.** Intel: `HOST_RIP` stub, field cache, table of every exit reason, forced-on controls either handled or refused at START. AMD: a host loop `vmload guest; vmrun; vmsave guest; vmload host; dispatch`. Both save XMM0-5 and MXCSR, re-inject events that were being delivered, advance RIP with the TF rule, and treat every unknown exit as fatal.
- **Channel.** Driver to root is a CPUID leaf chosen at random per session, CPL 0 plus a 64-bit token, three services (PING, SYNC, UNLOAD), no pointers. `VMCALL`/`VMMCALL` are never ours; under a parent they are forwarded for CPL 0 callers.
- **Unload.** Per processor, sequential, through the UNLOAD service; the devirtualize tail restores every register that exit or entry changed and leaves with one `iretq`. `DriverUnload` is removed while virtualized.
- **Errors.** Every unexpected condition records a crash record and flight recorder, devirtualizes that processor into a prepared kernel context and calls `KeBugCheckEx` there with a project bugcheck code. No silent resume anywhere.
- **Analysis.** Write-then-execute by flipping R+X and R+W on watched pages (both vendors); syscall tracing by EFER.SCE toggling and `#UD` emulation (both); hooks, exact memory trace and IOCTL-dispatch trace need execute-only pages or a single-step primitive and are Intel-only in v1. Events go to bounded per-processor rings, drained by IOCTL with acknowledgement.
- **Nested.** Features are probed per processor, intersected, and START refuses by name. The test environment is an AMD Hyper-V guest; Intel has no hardware and stays "written, unit-tested, never launched".

## 2. Verdict

**Approved to build, with the conditions below.** The structure is sound and every audit finding has a mechanism that removes it, not just a mention. The documents as I found them contained six errors that would each have ended a bring-up rung in a bugcheck, a reset, or silent corruption; they are corrected in place (section 3). I expect the first AMD launch to take several cycles regardless.

Conditions:

- **C1.** Human step H-A0 runs before any package: the lab guest must show SVM, NP and NRIPS. If it does not, stop and decide (owner decision 5).
- **C2.** The interface is `03` section 4 plus `08` section 2 decisions M0-1 to M0-25; where they differ, 08 wins. P1 is split into P1a (moves, manifests) and P1b (headers, skeletons); a second agent reviews P1b before the freeze.
- **C3.** Every paragraph marked "Reviewer:" is binding. The builders do not revert to the original text where the two differ.
- **C4.** Rungs R4a, R4b, R5a, R5b, R6a and R-fatal-0 (added to `07` section 5.3) are gates. No claim for more than one virtual processor under Hyper-V before R5b passes. No "diagnosable bugcheck" claim before R-fatal-0 passes.
- **C5.** Before the rung that first executes it, each manual-sourced fact is checked against the PDF by a person or an agent that has the manual: `05` section 15 (U1 to U37) before AMD R3/R4, `04` section 16 before any Intel run, and section 5 of this file.
- **C6.** SG8 review of every assembly routine includes a table, per instruction group, of which CR3, GDT, IDT, TR, GS base, RSP, IF and GIF are live. The worst error I found (section 3, item 1) is visible in such a table and invisible without it.
- **C7.** Where `02` contradicts 03 to 08 (hypercall by `VMCALL`, `KeBugCheckEx` from root, AMD single-step by TF), 03 to 08 win. The package that implements a capability from 02 (P8, P21, P24, P27) starts with a written reconciliation of that section of 02 against 03 to 08, reviewed before code.

## 3. Corrections and additions, by file

**03-architecture.md**
1. 6.3: the private fault and NMI stubs located the processor structure through GS. In the devirtualize tails the guest GS base is live while the private IDT is still loaded, so an NMI there would write into the Windows KPCR or fault inside the NMI handler. Stubs now derive `v` from a magic-checked block at the top of the IST stack. Three IST stacks instead of one (an NMI during the fatal path destroyed its frames).
2. 6.1: direct map and stack aliases moved to fixed lower-half slots. The original needed two free kernel-half PML4 slots, which may not exist, and had no answer if Windows populated one later.
3. 12.3, 4.3: AMD `VMMCALL` is intercepted and forwarded under a parent (was: not intercepted). The original would have given Windows `#UD` on its first Hyper-V hypercall after launch. Added a guest-TLB epoch for forwarded flush hypercalls.
4. 9.1, 9.3: AMD devirtualize order corrected (`vmload` after the steps that can fault); no DEBUGCTL write on AMD (not switched without LBR virtualization); PAT write only with nested paging on; abort-launch from the launch-time snapshot.
5. 4.4: `devirt` has two entry forms; the tails read `v` from `[rsp+110h]`, which is garbage on the fatal path. Tails now take `v` in RCX. Stated what the frozen interface is.
6. 7.4: host CR0.TS/EM cleared before the first `VMRUN` (root executes SSE in the exit path).
7. 11.3: fatal stack 32 KiB (was 8 KiB; the crash-dump path runs on it).
8. 5.6: lazy-path ordering sentence contradicted the ordering rule; fixed.
9. New section 15: races (affinity versus target CPU, launch-context length, SYNC during transitions, lazy-flip window), IRQL rules, missing requirements, missing diagnostics.

**04-intel-backend.md**
1. 1.3: exit-reason flag bits (27 enclave, 28 pending MTF, 29 VMX root); the header is right except the `MODUL` duplicate.
2. 6.3: force the accessed bit in guest segment access rights; otherwise a possible "invalid guest state" on the first VMLAUNCH.
3. 7.3: NMI window in the tail, order of the GS-base writes, SG8 table requirement.
4. 8.10.4: NMI-unblocking bit is undefined whenever vectoring information is valid.

**05-amd-backend.md**
1. 2.4, 6.2, 7.3, 7.6, 11.3: `VMMCALL` intercept and forward stub specified; default policy changed; diagnostic modes renamed.
2. 6.4: host-entry additions (CR0, null LDTR, GS not a dependency, host GDT descriptors valid at `#VMEXIT`).
3. 10.2: three corrections to the tail listing (order, DEBUGCTL/PAT, RCX used both as `v` and as the MSR index).
4. 10.3: abort-launch uses the safe VMCB.
5. 11.5: ladder additions. 4.1: VGIF names (the header is right; the audit is wrong on this point, I believe).

**06-interface-and-safety.md**: 3.5: `VMMCALL` statement superseded; rule R3 (forward only at CPL 0) applies to both vendors.

**07-test-and-bringup.md**: six rungs added after the AMD ladder (R4a, R4b, R5a, R5b, R6a, R-fatal-0).

**08-build-plan.md**: M0-15 changed; M0-21 to M0-25 added; P14 scope; risk 2 rewritten; P1 split and H-A0 first.

Checked and left unchanged: the launch stub arithmetic (stack alignment, RFLAGS slot, single return), Intel host and guest state tables, control composition and the default1 masks, forced-control table, AMD loop alignment and `vmsave`/`vmload` placement, EXITINTINFO and vectoring re-injection rules, MSR bitmap and MSRPM arithmetic, NPT and EPT entry formats, the IOCTL validation order, file ownership (one owner per file holds after 08's three fixes).

## 4. Residual risks that paper cannot remove

| # | Risk | Exposed by |
|---|---|---|
| 1 | Hyper-V does not accept a hypercall issued from L1 host mode on behalf of L2 | R4, R5a: root fault at the forwarded `VMMCALL` with the call code recorded |
| 2 | A forwarded TLB-flush hypercall does not flush L2 translations: silent guest memory corruption on more than one processor | R5b |
| 3 | Hyper-V withholds NRIPS, or mishandles `V_INTR_MASKING = 0` without an INTR intercept, or synthetic timers/SynIC/APIC-assist state does not follow the processor into L2 | R1 probe dump; R5, R5a (lost IPIs, hangs, clock drift) |
| 4 | Private host address space: System CR3 capture under KVA shadow, kernel-half copy, lower-half map | R4a (live CR3, RSP, tables read in root), R4b, R7 |
| 5 | The bugcheck from the prepared guest context does not produce a dump | R-fatal-0 |
| 6 | NMI or machine check in a transition window | R6a; soak S1/S2 |
| 7 | AMD: clearing SVME, GIF handling, host state reload from the private GDT at `#VMEXIT` | R3, R4, R6 fingerprints |
| 8 | PatchGuard reaction to EFER.SVME/CR4.VMXE between enable and launch, or to state after unload | soak S1 to S3 (a 0x109 bugcheck minutes to hours later) |
| 9 | Driver Verifier, `KeIpiGenericCall` with virtualized processors, 2 ms sync agent timer | R9, S5 |
| 10 | Sleep and resume; missed power callback | R10 |
| 11 | The whole Intel backend: never executed; 38 SDM facts from memory | H-I ladder; expect the first VMLAUNCH to fail a check |
| 12 | Memory types: NPT cache bits zero, EPT MTRR-derived types with guest PAT | Bare metal only (07 section 5.4 memory-type test); the nested lab cannot show it |
| 13 | Lazy permission flips leave a window in which another processor executes a page unseen | R8 cross-CPU case, R11 multi-threaded unpacker |
| 14 | A kernel-mode sample (and, under test signing, an administrator) can read the token and disable or crash the hypervisor | Not tested; out of scope and stated |
| 15 | Assembly is unreviewable by test before hardware | SG8 with the C6 table; R4 |

## 5. Facts I could not verify from memory

AMD: that a non-intercepted `VMMCALL` is `#UD`; that `#VMEXIT` reloads CS/SS/DS/ES from the host GDT by selector; that DEBUGCTL is switched only with LBR virtualization; what the VMCB holds after a `VMRUN` that fails consistency checks; `STGI` before clearing SVME; host RAX and DR7 after `#VMEXIT`; V_GIF bit positions (9 value, 25 enable). Hyper-V: hypercall call codes for the flush family (2, 3, 0x13, 0x14) and `HV_STATUS_INVALID_HYPERCALL_CODE = 2`; behaviour of a hypercall from L1 host mode; whether a VP flush covers nested contexts; `Debug-VM -InjectNonMaskableInterrupt`. Intel: exit-reason flag bit positions; that the VM-entry segment checks require the accessed bit as I state; NMI blocking across an NMI exit and VM entry with virtual NMIs. Windows: whether the System PML4 has free kernel-half entries; kernel stack size 24 KiB; IRQL of the `\Callback\PowerState` callback; `DriverUnload = NULL` refusing `sc stop`; that `KeBugCheckEx` works on a non-thread stack with interrupts off. Each document's own unverified list (03 section 14.3, 04 section 16, 05 section 15, 06 section 10.1) stands in addition.

## 6. Decisions for the owner before building starts

1. **AMD requirements 2 and 4.** Invisible hooks, IOCTL-dispatch tracing and exact memory tracing cannot be shown on the only test machine in v1. Accept, or fund a design for a bounded single-step on AMD first. My view: it is feasible (TF with `#DB` intercepted, all exceptions and NMI intercepted for the one instruction, physical interrupts held with `V_INTR_MASKING = 1` and host IF = 0 for that entry, the stepped instruction pre-decoded to refuse `PUSHF`/`POPF`/`IRET`/`SYSCALL`), but it is a separate design with its own review, not a patch.
2. **Intel environment.** Rent or buy one, or accept that Intel ships as "never launched".
3. **Real-machine START path.** I recommend compiling it out for v1.
4. **Bugcheck code.** Choose the value.
5. **If Hyper-V blocks nested AMD** (H-A0 fails, or risk 1 or 2 materialises): bare-metal AMD on a second machine, a single-processor limit, or stop.
6. **Who checks the manuals** (condition C5).

## 7. First three work packages

0. (Human, now) H-A0: build the lab VM and record what the guest sees.
1. **HV-P1**, as P1a then P1b, P1b reviewed before the freeze.
2. **HV-P3** (harness, fake backend, contract suite; completes M0), with **HV-P2** (build and static checks) alongside.
3. **HV-P7** (AMD pure units) and **HV-P4** (core pure library) together; they unblock P11 and P14, the AMD critical path to the first launch.

## Owner decisions (2026-11-26)

The owner delegated these choices on 2026-11-26; the recommendations below are adopted and are binding on the build.

1. **AMD in v1.** Accepted: v1 on AMD ships without invisible hooks and without exact IOCTL-dispatch and memory-access tracing (requirements 2 and 4). A bounded single-step design for AMD is a separate later design with its own review.
2. **Intel.** No Intel machine yet. The Intel backend is built and labelled "never launched" until a cloud Intel VM with nested virtualization is rented, which happens once the AMD side loads and unloads cleanly.
3. **Loading on a real (non-VM) machine.** Kept, not compiled out, in line with the suite's rule that risky actions warn and ask but are not forbidden: it is off by default and needs an explicit acknowledgement that names the risk. It is never selected implicitly.
4. **Bugcheck code.** The builders choose one value in the range reserved for third-party drivers, document it in the fatal-path section, and use it everywhere with the parameter convention in 03 section 11.
5. **Manual facts (condition C5).** An agent with web access checks the memory-sourced facts against published sources; its report is `D:/Aletheia-build/hv-audit/manual-verification.md`. Contradictions it finds are fixed before the rung that first executes them.
6. **Test environment.** Open. The existing VMware VM cannot expose AMD-V to its guest on this host: VMware runs in user-level monitor mode because Hyper-V is active (vmware.log: "Hyper-V detected by CPUID", "Monitor Mode: ULM"), and its nested configuration file points at a disk that is not in the VM folder. H-A0 therefore still needs either a Hyper-V guest with nested virtualization or Hyper-V turned off on the host.
7. **Build before H-A0.** HV-P1a and HV-P1b were started before H-A0 on the orchestrator's judgement, because restructuring and the interface do not depend on the test environment. Condition C1 still gates every package that depends on what the guest exposes.

## Manual verification result (2026-11-26)

The check in owner decision 5 is done: `D:/Aletheia-build/hv-audit/manual-verification.md`. Sources were AMD APM Vol 2 rev 3.38 (2021) and Intel SDM Vol 3 (2016 edition), read as full text, with Linux kernel headers as the secondary source. Of 115 rows: 88 confirmed from a manual, 8 confirmed from the secondary source only, 7 contradicted, 12 could not be verified. Anything newer than those manual editions is secondary-only or unverified.

Confirmed from the manual, which settles earlier doubts: the full VMCB control and state-save layout as corrected (CPL +0xCB, EFER +0xD0, CR4/CR3/CR0 +0x148/+0x150/+0x158, RSP +0x1D8); every VMCS encoding in `vmx_defs.h`; V_GIF is bit 9 and V_GIF_ENABLE is bit 25, so the header and the reviewer are right and audit finding A-F19's "names swapped" is wrong.

Contradictions that must be fixed before the rung that first executes them (ids from the report):

- **C-1 (launch-blocking, AMD).** `VMCB_SEG_ATTR_AVL/L/DB/G` in `svm_defs.h` sit at bits 12 to 15; the 12-bit attribute puts them at 8, 9, 10, 11. Design 05 section 4.3 is right; the header is not.
- **C-2 (AMD).** `NPT_PERMS_*` in `npt_defs.h` omit the U/S bit, which every nested level needs for any guest access. Design 05 section 9.1 already says to remove the macros.
- **C-3.** Design 05 section 3 reads CPUID 8000_0008 EAX[15:8] as the guest physical address size; that field is the linear address size, and guest physical size is EAX[23:16] (secondary source only).
- **C-4 (Intel).** Exit-reason flags: enclave mode is bit 27, pending MTF bit 28, exit from VMX root bit 29, entry failure bit 31. `EXIT_REASON_FLAG_MODUL = BIT(28)` in `vmx_defs.h` is wrong.
- **C-5 (unused in v1).** `VMCB_NP_VTE` should be bit 5, bit 7 is INVLPGB/TLBSYNC enable, and the V_TPR mask is 0x0F.
- **C-6, C-7 (benign).** After #VMEXIT host RAX is the VMCB address and host DR7 has breakpoints disabled; the design's extra reloads are harmless.

Still unverified and left to the lab rungs: Hyper-V and Windows behaviour under nesting, silicon behaviour the manuals do not state, and the Intel items listed at the end of the report.

## Build status and pause (2026-11-26)

**Done.** HV-P1a (restructuring) and HV-P1b (shared headers, backend interface, skeletons, golden layout) are complete, built by Mythos agents. The driver compiles and links with 0 errors and 0 warnings at /W4 /WX; it is unsigned and has never been loaded. P1a was verified as a pure restructuring: every function is byte-identical to the pre-move build at the build's flags. After P1b the old control flow is replaced by skeletons: START returns `HV_ERR_NOT_IMPLEMENTED` and no path enables VMX or SVM.

**Interface review (condition C2): verdict "freeze".** A second Mythos agent rebuilt the tree, ran the user-mode checks, and found no must-fix item (0) and 9 should-fix items. Take the should-fix items first when work resumes, before the backends are built against the interface:

- include/abi/aletheia_hv_abi.h (HV_FINGERPRINT lines 836-851, HV_CALL_*: The test affordances of M0-8 have no backend-facing half. HV_FINGERPRINT carries feature_control (Intel), hsave_pa (AMD), vmxe and svme 'as the hardware has it' (07 5.2), but no op supplies them. Core would have to hold MSR numbers 0x3A and C001_0117 and branch on vendor, which M0-25 forbids, or interpret the backend-defined cra…
- include/hv/core.h lines 322-328 (launch_vendor_code, launch_vendor_cod: Nobody is named as the writer of the launch failure detail. The fields sit in the CTL section ('written by the control plane'), but only the backend knows the values: the failed VMCS field and VM-instruction error (04 6.1 keeps them in be->fail_field / fail_vminstr), the VMCB checker rule (05 6.1), and the abort-launch exit code…
- include/hv/backend.h lines 652-663 (devirt, v->fatal == 1); core.h lin: The fatal image is built by vendor-neutral core code from HV_LAUNCH_DESC, which hv_launch_dispatch captures after cpu_enable. So launch_desc.cr4 has VMXE set on Intel and launch_desc.efer has SVME set on AMD. The devirt contract says the backend 'adds only its own parts (temporary GDT / safe VMCB)', and the comment at core.h:110…
- include/hv/backend.h lines 107-119 (HV_EVT_*, HV_INJECT), line 395 (HV: Core re-injects an intercepted exception that analysis does not consume, but HV_EXIT.u.exc carries no event type and HV_EVT_* has no privileged software exception. 04 8.10.1 requires re-injection with the original type (3 hardware, 5 privileged software, 6 software; SDM from memory, unverified). The header marks ins_len_valid 'o…
- include/hv/backend.h lines 72-104 (HV_REG): Core cannot tell whether the guest is in 64-bit or compatibility mode at a #UD exit: HV_REG has HVR_CS_SEL, HVR_SS_SEL and HVR_CPL, but no CS attribute and no GDTR base. SYSCALL emulation needs it: in compatibility mode SYSCALL is a genuine #UD on Intel and goes through CSTAR on AMD (manuals from memory, unverified). Without it …
- include/hv/core.h lines 210-218 (HV_CFG_EPOCH.sce_forced_off); backend: SCE forcing can only be expressed session-wide: one flag per configuration epoch, applied by cfg_apply on every CPU. 02 6.2 and 6.5 need it per CPU, set only while a scoped target is scheduled ('SCE must be 1 whenever the CPU is not running a scoped target', backed by HV_FATAL_SCE_STATE). The header does not say whether reg_set(…
- include/x86/arch.h lines 50-92 (IA32_FEATURE_CONTROL, IA32_VMX_*), 155: A core-owned header that freezes at M0 holds Intel-only content (the VMX capability MSR numbers and their field layouts, the EPT/VPID capability bits, a VMCS access-rights type), while the AMD equivalents are in the AMD-owned header. After the freeze the Intel role cannot correct or extend its own constants without a request to …
- src/x86/asm_offsets.inc: Check 3 fails for the legacy code. (1) C-owned legacy_driver.c calls about twenty Intel and AMD legacy functions (vmcs_alloc, vmx_enable_on_cpu, vmcs_setup_*, vmcb_*, svm_launch, npt_build_identity, ...), so neither backend engineer can delete or rename a legacy function without a link error in a file only C may edit. (2) A-owne…
- include/hv/analysis.h lines 63-67: Core installs g_hv_an_none. When role L delivers g_hv_an_ops, role C has to edit probe.c to select it, so landing the analysis table needs two roles. The backends avoided this: HV-P1 wrote an I-owned and an A-owned skeleton that the owner later replaces.

Full builder reports and the complete review, with proposed fixes: `D:/Aletheia-build/hv-audit/p1-build-and-interface-review.json`. The builder's own open decisions are in `hv/requests/R001-C-to-owner.md` (16 it took and wants confirmed, 3 that need the owner) and `hv/requests/P1-decisions.md`.

**Paused.** On the owner's agreement no further hypervisor package starts until a test VM exists and human step H-A0 passes (the guest sees SVM, nested paging, and NRIPS). Nothing in the suite plan depends on the hypervisor. To resume: (1) apply the manual-verification contradictions C-1 to C-5 above; (2) apply the should-fix items above; (3) continue with HV-P3 and HV-P2, then HV-P7 and HV-P4, as the build plan orders.

**Housekeeping left open.** The repository's `tools/release_check.py` passes again after two links in `hv/README.md` were corrected and a status note added there; it still reads the three sensitive IOCTL definitions from `hv/src/driver.c`, where duplicates are kept for it (moving that check to `include/abi/aletheia_hv_abi.h` is a request to the adoption track's owner). `hv/BRINGUP.md` and `hv/VALIDATION.md` still describe the old layout. `HV_BUGCHECK_CODE` is a placeholder. The moves are unstaged, so git shows deletions plus untracked files until the next checkpoint commit.
