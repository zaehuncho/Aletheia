# Aletheia HV: build plan

Status: plan for coding agents. Nothing here has been built, run, loaded or signed.

## 0. Sources and limits

What I opened in full: both audits (`D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, cited I-Fn; `amd-svm-npt-audit.md`, cited A-Fn), `design/01a-current-map-shared.md`, `02-capabilities.md`, and the parts of `03-architecture.md` that define owners, source tree, routing table, backend interface, structures, allocation table, milestones, unverified items and open questions (sections 0 to 5, 14). From `07-test-and-bringup.md` I read sections 2 (harness), 3 (static checks), 4.3 and 4.4, 5 (ladder), 8, 9, 10 in full. From `04-intel-backend.md` I read the file table (1.1) and the open questions (17). From `05-amd-backend.md` I read 0.1, 1.1, 11.5, 12, 13, 14. From `06-interface-and-safety.md` I read the IOCTL table and state matrix (2.3, 2.4). I read only headings and line counts of `01b`, `01c`, and the other sections of 04, 05, 06 and 03 (sections 6 to 13 of 03 were not read line by line; I rely on the summaries given to me and on 04, 05 and 07 quoting them). I opened `src/` and `include/` only for line counts (8,120 lines in `src/*` and `include/*`) and a grep of `HV_STATUS`. Statements about current code come from the audits and 01a.

Where this plan disagrees with, or must choose between, the earlier design files, it says so in section 2 (decisions P1 must land) and in the per-package text. Every size, count and duration here is a proposal. Nothing about Intel silicon has been tested by anyone. The plan names which steps need a human with a VM (section 5) and does not assume an agent can load anything.

---

## 1. Roles and files

### 1.1 Roles

03 has five owner tags (C, I, A, L, T) with documents under T. The request asks for a separate documents role, so this plan has six.

| Tag | Role | Writes |
|---|---|---|
| C | Core and platform | `include/abi/*`, `include/hv/*` except `analysis.h`, `include/x86/*`, `src/driver.c`, `src/ioctl.c`, `src/core/*`, `src/x86/*` |
| I | Intel backend | `include/intel/*`, `src/intel/*` |
| A | AMD backend | `include/amd/*`, `src/amd/*` |
| L | Analysis logic | `src/analysis/*`, `include/hv/analysis.h` |
| T | Test harness, build, tooling | `tests/*`, `tools/*` (including `tools/release_check.py` at the repo root `tools/`), `build.ps1`, `aletheia.inf`, `hv.manifest` (generated), `test-corpus/canary` changes and `test-corpus/unpackers` |
| D | Documents | `README.md`, `BRINGUP.md`, `VALIDATION.md`, `design/*` (after this task), `docs/hv-*` |

Two corrections to 03 that remove co-ownership:
1. 03 lists `include/hv/analysis.h` under both C and L. It goes to L. C consumes the `HV_ANALYSIS_OPS` struct and freezes its shape with L at M0.
2. 03 gives `tools/gen_asm_offsets.c` to C, but the generated include must also cover backend-private structs (`HV_VMX_CPU`, `HV_SVM_CPU`) that C may not read. Split: T owns the generator driver `tools/gen_asm_offsets.c` (reads a list of offset sources, runs them, writes `build/asm_offsets.inc`); each role owns its own offset source: `src/core/offsets_core.c` (C), `src/intel/vmx_offsets.c` (I), `src/amd/svm_offsets.c` (A). Each is a tiny user-mode-compilable file that prints `EQU` lines for the structs its role owns.
3. 03 has T own `hv.manifest`, which every role must edit to add a file. Instead each role owns a manifest fragment in `hv.manifest.d/` (`core.manifest`, `intel.manifest`, `amd.manifest`, `analysis.manifest`, `tests.manifest`), and T owns the script (`tools/merge_manifest.py`) that generates `hv.manifest` from them. `hv.manifest` is never edited by hand. The ownership check (SG6 below) reads the fragments.

### 1.2 Rules (apply to every package)

1. One owner per file. If a package needs a change in a file it does not own, it files a request: a new file `hv/requests/R<nnn>-<from>-to-<owner>.md` created by the requester (never edited by anyone else). The owner answers with `hv/requests/R<nnn>.reply.md`. The requester owns its own file; the owner owns the reply. A package is not done while a request it filed against a frozen interface is open.
2. Headers in `include/abi`, `include/hv`, `include/x86` freeze at M0. After M0 a change needs a request, a reply, and a note to I, A, L and T in the reply. A header change that breaks the frozen layout golden file (`tests/data/layout.golden`) needs the reply to say so and T to regenerate the golden file in the same merge.
3. Each package merges on its own branch, `hv/pNN-<name>`, one at a time, fast-forward after rebase. A package's diff may touch only files whose manifest owner is its role (SG6).
4. Every package starts by publishing an interface drop (headers and stub prototypes, compiling) within its first commit, so that dependent packages and T's oracle suites can build against it before the bodies exist.
5. Implementers do not write the oracle tests for their own pure units (07 rule O1). T writes them from the manual or from a second public implementation. Implementers write only test vectors they submit as requests to T, and the contract-suite hookups.
6. Root rules (03 6.5) apply to every ROOT file: no kernel import, no allocation, no guest pointer dereference, `/GS- /guard:cf-`, bounded loops with a `/* bound: ... */` comment, always-on `HV_ASSERT`.

### 1.3 Standard gate (SG)

Every package must meet SG in addition to its own acceptance. "Warning level" means the one in 07 section 3 and the current `build.ps1`: kernel `/W4 /WX` with the existing flag set, `ml64 /W3 /WX`, `link /WX`, user-mode tests `/W4 /WX`.

| Id | Check |
|---|---|
| SG1 | Kernel build clean in three configurations: free (`/O2 /DNDEBUG`), checked (`/Od /DDBG=1`), checked with `/DHV_TEST_HOOKS` (from P11 on). Zero warnings. ROOT files compiled `/GS- /guard:cf-`. |
| SG2 | User-mode build of the package's PURE files, `/W4 /WX /fsanitize=address`, at `/Od` and `/O2`; each PURE file also compiles alone in a one-line translation unit with the poison `ntddk.h` first on the include path. |
| SG3 | `cl /analyze` (settings from the current `VALIDATION.md`): zero findings in the package's files. Each `#pragma warning(suppress)` has a reason and is listed in `tools/suppressions.txt`; the count may only rise by review. |
| SG4 | Tools green: `check_layering.py`, `check_root_imports.py`, section check, loop-bound check, layout golden. Before P2 lands these are replaced by the P1 interim script and manual grep; P2 then re-runs them over everything. |
| SG5 | The package's suites pass in `hvtests.exe` in `/Od`, `/O2`, ASan, and (where the package has atomics) `--sched=exhaustive`. No table row without a test row (O2). |
| SG6 | `tools/check_ownership.py` (P2): every changed path belongs to the package's role per the manifest fragments. |
| SG7 | Every request the package filed or received is answered or deferred in writing. |
| SG8 | For packages marked "R" (ROOT code or assembly): a second agent, not the author, records a review against the 07 section 8 item 13 checklist in `hv/reviews/P<nn>-review.md` (created by the reviewer). Stack alignment, XMM and MXCSR, flags, interrupt state, which CR3/GDT/IDT is live at each instruction, every `cli/sti/clgi/stgi`, every MSR write has a restore, unwind data present. |

SG says nothing about correctness on hardware. 01a and the compile report show that a tree can be warning-clean and still fail its first VMLAUNCH. SG is the floor.

### 1.4 Final file list with owners

Paths relative to `hv/`. Class: ROOT, PASSIVE, PURE (03 3.2); HOSTABLE (07 section 10 Q3) means ROOT code that also compiles in user mode against the fake backend. "Src" is the current file the content comes from; the full function routing is 03 section 3.3 and not repeated.

| File | Owner | Class | Notes |
|---|---|---|---|
| `include/abi/aletheia_hv_abi.h` | C | PURE | IOCTL codes, START/QUERY/DRAIN/DIAG structs, `HV_EVENT` (64 B), states, versions. No WDK include. |
| `include/hv/types.h status.h assert.h plat.h` | C | PURE | `plat.h` also declares `hv_memcpy/memset/memcmp`, `HV_CAS64`, `HV_INC64`, `HV_BARRIER`, `HV_YIELD` (07 Q2). `assert.h`: `HV_ASSERT` carries a manifest file id. |
| `include/hv/core.h backend.h np.h host.h events.h fatal.h flight.h` | C | PURE | `backend.h` has the two `extern` lines for `g_hv_ops_intel` and `g_hv_ops_amd`. |
| `include/hv/analysis.h` | L | PURE | `HV_ANALYSIS_OPS` and the ioctl-extension table. |
| `include/x86/arch.h x86_desc.h` | C | PURE | `arch.h` minus `ntddk.h`. |
| `include/intel/vmx_defs.h ept_defs.h` | I | PURE | from `vmx_defs.h`, `ept_defs.h` |
| `include/intel/vmx_priv.h` | I | PURE | new |
| `include/amd/svm_defs.h npt_defs.h` | A | PURE | from `svm_defs.h`, `npt_defs.h`; fix `VMCB_SEG_ATTR_*`, NPF bits, VGIF names; drop `NPT_PERMS_*`, `SVM_RESULT` |
| `include/amd/svm_priv.h` | A | PURE | new |
| `src/driver.c` | C | PASSIVE | device, ACL, `DriverEntry`, unload, create/close/cleanup. The strings `IoCreateDeviceSecure`, `SDDL_DEVOBJ_SYS_ALL_ADM_ALL`, `SeDebugPrivilege` stay here or in `ioctl.c` as literals for `release_check.py`. |
| `src/ioctl.c` | C | PASSIVE | dispatch, buffer validation, owner/cookie, state matrix; calls the analysis extension table for stage 2+ codes |
| `src/core/status.c` | C | PURE | `HV_STATUS` to `NTSTATUS` and names |
| `src/core/session.c probe.c vcpu.c launch.c unload.c affinity.c power.c sync_agent.c` | C | PASSIVE | `sync_agent.c` is new (03 puts it under session/power) |
| `src/core/host_as.c host_cpu.c` | C | PASSIVE | |
| `src/core/pt_build.c` | C | PURE | `hv_pt_build` split out of `host_as.c` (07 Q1) |
| `src/core/np.c` | C | PURE | walk, build, split, pool, permission change; `hv_np_walk_entries` |
| `src/core/exit_core.c` | C | HOSTABLE | `hv_core_exit` |
| `src/core/hypercall.c` | C | ROOT | services PING/SYNC/UNLOAD |
| `src/core/hypercall_check.c` | C | PURE | `hc_check` split out (07 Q1) |
| `src/core/cpuid_policy.c msr_policy.c xsetbv_check.c` | C | ROOT PURE | |
| `src/core/fatal.c` | C | ROOT + PASSIVE | `hv_root_fatal`, crash record, bugcheck callback, guest thunk |
| `src/core/fatal_image.c` | C | PURE | `hv_fatal_build_image`, P1 pack/unpack |
| `src/core/fingerprint.c` | C | PASSIVE | `hv_fingerprint_capture` (test builds) |
| `src/core/fingerprint_cmp.c` | C | PURE | compare with allow-list |
| `src/core/flight.c ev_ring.c` | C | ROOT PURE | |
| `src/core/rootlib.c` | C | ROOT | memcpy family, safe rdmsr/wrmsr |
| `src/core/plat_km.c` | C | PASSIVE | kernel `HV_PLAT` |
| `src/core/offsets_core.c` | C | PURE | offsets for asm |
| `src/x86/asm_common.asm` | C | ROOT | readers, `asm_hv_launch`, `asm_hv_call`, root IDT stubs, fixup table |
| `src/intel/vmx_probe.c vmx_cpu.c vmx_launch.c` | I | PASSIVE | |
| `src/intel/vmx_controls.c vmx_msrbm.c mtrr.c ept_format.c` | I | PURE | |
| `src/intel/vmx_exit_decode.c` | I | ROOT PURE | |
| `src/intel/vmx_fields.c vmx_exit.c vmx_devirt.c vmx_ops.c` | I | ROOT | |
| `src/intel/asm_vmx.asm` | I | ROOT | |
| `src/intel/vmx_offsets.c` | I | PURE | |
| `src/amd/svm_probe.c svm_cpu.c svm_launch.c vmcb_setup.c` | A | PASSIVE | |
| `src/amd/svm_decode.c svm_plan.c vmcb_check.c vmcb_attr.c msrpm.c npt_format.c` | A | PURE (`svm_decode.c` ROOT PURE) | |
| `src/amd/svm_exit.c svm_devirt.c svm_ops.c` | A | ROOT | |
| `src/amd/asm_svm.asm` | A | ROOT | |
| `src/amd/svm_offsets.c` | A | PURE | |
| `src/analysis/watch_sm.c gva_walk.c emu_syscall.c watch_table.c` | L | ROOT PURE | `watch_table.c` is the lookup/CAS/state half of `watch.c` split out (07 Q1) |
| `src/analysis/scope.c watch.c snapshot.c an_ioctl.c` | L | PASSIVE (+ROOT lookups via `watch_table.c`) | `an_ioctl.c` is new: stage 2+ IOCTL handlers, so C is not a bottleneck for stages 2 to 6 |
| `src/analysis/syscall.c hook.c memtrace.c drvtrace.c` | L | ROOT / PASSIVE | later stages |
| `tests/harness/*` (runner, `plat_user.c`, scheduler shim, poison includes) | T | | |
| `tests/fake/fake_backend.c` | T | | with failure injection |
| `tests/suites/*.c`, `tests/data/*` (golden layout, oracle tables, `findings.csv`, `caps/*`) | T | | |
| `tests/build_tests.ps1 run_tests.ps1` | T | | |
| `tools/merge_manifest.py check_layering.py check_root_imports.py check_root_loops.py check_ownership.py check_sections.py gen_asm_offsets.c suppressions.txt hvctl hvlab.ps1 hvdump.js release_check.py` | T | | `hvctl`, `hvlab.ps1`, `hvdump.js` per 07 section 10 Q9 |
| `tests/tools/xmmprobe.exe hvtest.exe hvhide-probe.exe` sources | T | | |
| `build.ps1 aletheia.inf hv.manifest hv.manifest.d/tests.manifest` | T | | |
| `hv.manifest.d/core.manifest intel.manifest amd.manifest analysis.manifest` | C, I, A, L | | one each |
| `README.md BRINGUP.md VALIDATION.md` | D | | |
| `requests/*`, `reviews/*` | creator | | create-only files |
| `test-corpus/canary/*`, `test-corpus/unpackers/*` | T | | the canary is outside `hv/`; needs owner permission (question Q9) |

To be removed in P1 (by the P1 agent, the one exception to ownership): `vc140.pdb`, the committed `build/*.obj` and `build/aletheia_hv.sys`, `asm_x64.asm` after its content is moved, and the old `hv.h`. Ignore `build/` in `.gitignore`.

---

## 2. Decisions package P1 must land

The three backend documents and 07 each filed requests against 03. Left open they would be re-discovered by the Intel and AMD agents separately, with two different answers. P1 resolves them before the freeze. My recommendation for each is below; the owner can overrule in the questions of section 8. Source ids in brackets.

| Id | Decision | From |
|---|---|---|
| M0-1 | Add `ops->memtype_map(be_global)` returning `const HV_MEMTYPE_MAP *` (NULL on AMD) and pass it to `hv_np_build`. Type in `include/hv/np.h`. | I-Q1 |
| M0-2 | `HV_NP_FORMAT.entry_with_perm(e, perm, enabled_features)`. Permission 0 (no access) is legal; AMD encodes it with a software bit. X-only is legal only when `HV_NPF_EXEC_ONLY`. | I-Q2, A 14.12 |
| M0-3 | `HV_BACKEND_PLAN` gains `const void *vendor_plan; u32 vendor_plan_size`. `ops->probe_merge(acc, cpu)` added; core calls it per CPU. Removes the file-static workarounds both backends proposed. | I-Q3 |
| M0-4 | Fatal path uses a `v->fatal` flag read by `ops->devirt`, not a second op. AMD also uses it to select the safe VMCB. | I-Q4, A-10.4 |
| M0-5 | `HV_HOST_CPU` is two pages (IDT alone is 4,096 bytes; GDT and TSS on the second page). | I-Q5 |
| M0-6 | `HV_CRASH_RECORD.vendor[]` is `u64 vendor[120]` (920 bytes needed on AMD). | A-R2 |
| M0-7 | `HV_CFG_EPOCH` fields: exception-intercept mask (`#UD`, `#BP`, `#DB`), CR3-load intercept flag, `sce_forced_off`, added MSR intercept list (index, read, write). New op `set_syscall_segments(v)` for the flat SYSCALL/SYSRET descriptors. | A-R1, R3 |
| M0-8 | New refusal bits `HV_REFUSE_SME_ACTIVE`, `HV_REFUSE_NXE_OFF`; new start flags `HVS_NP_OFF`, `HVS_BRINGUP_MIN`, `HVS_DIAG_UD`, `HVS_FHC_FORWARD`, `HVS_STOP_AFTER_ENABLE`, and the whole `HV_TEST_HOOKS` set of 07 4.4 (stop-after, CPU mask, `no_np`, unload-immediately, fingerprint, dump-CPU, fail-alloc, fail-step, force-native, simulated power, fatal injection, root stall). The test fields are compiled only under `HV_TEST_HOOKS`; the free build returns `STATUS_NOT_SUPPORTED`. | A-R4, I-Q18, 07 4.4 |
| M0-9 | AMD allocates four pages per CPU (VMCB, host VMCB, safe VMCB, HSAVE); update the allocation table. | A-R5 |
| M0-10 | `HVX_FOREIGN_HYPERCALL` valid on both vendors under `HV_FHC_FORWARD`; `HV_PERM_UNKNOWN = 0x80` valid for `np.perm_present`; core never depends on it. | A-R6, R7 |
| M0-11 | For `HV_ACT_DEVIRT` core fills `frame->gpr.rdx` (signature) before returning; `devirt(v, rax_status)` sets RAX only. `HV_DEVIRT_IMAGE` has at least 0x100 bytes of writable slack below the pop area and carries `pat` and `dbgctl`. | A-R8, R9 |
| M0-12 | Core exports root-safe `hv_np_walk_entries(gpa, u64 e[4])` for misconfiguration records. | I-Q8, A-R10 |
| M0-13 | Contracts: `cpu_disable` and `cpu_destroy` are free-only after a backend already left VMX/SVM; core never calls `cpu_disable` on a CPU it knows is off. `HVX_CR3_LOAD` is accepted at any time and returns ADVANCE. `HV_EXIT.cr3` and `cpl` are valid only for the classes listed in `backend.h`. `HVR_CR4` returns the guest-visible value. | I-Q9, Q14, Q15, Q16 |
| M0-14 | One hypercall result convention: EAX = `HV_STATUS`, EBX:EDX = 64-bit keyed signature, ECX = aux. 03 10.1 contradicts itself; fix it in `include/hv/core.h` comments and in the abi header. After a matching token, a bad service number returns `HV_ERR_INVALID_ARG`. A CPUID whose R8 CPU index does not match the executing CPU is refused. | 06 R1, R2 |
| M0-15 | Foreign `VMCALL` is forwarded only when guest CPL is 0, otherwise `#UD`. **Reviewer: changed.** With a parent present the default on *both* vendors is intercept and forward at CPL 0 (`HV_FHC_FORWARD`); AMD intercepts `VMMCALL` (03 12.3, 05 7.6 as corrected). Without a parent: intercept and `#UD`. "Pass" (AMD intercept off) is a diagnostic flag `HVS_FHC_PASS` only. The forward stub and its counters are part of P13/P14, not a later fallback. | 06 R3, review |
| M0-21 | **Reviewer.** Private fault and NMI stubs never read GS. Three IST stacks per CPU (fault, NMI, `#DF`/`#MC`), each an 8 KiB size-aligned block with `{v, magic}` at the top; stubs derive `v` from RSP and check the magic. `HV_HOST_CPU` layout and `asm_common.asm` follow (03 6.3 as corrected). | review |
| M0-22 | **Reviewer.** Host direct map and host-stack aliases live in fixed lower-half slots of the private PML4 (`K_BASE = 0x0000_4000_0000_0000`, stacks in slot 1); no search for free upper-half slots. START refuses RAM at or above 2^46 (03 6.1 step 4 as corrected). `pt_build.c` and its suite follow. | review |
| M0-23 | **Reviewer.** Fatal guest stack is 32 KiB. `HV_CRASH_RECORD` gains `launch_phase` and the IST magic result. DIAG gains forwarded-hypercall counts by call code and synthetic-MSR counts by index. A core `guest_tlb_epoch` exists beside `np_epoch` (bumped by a forwarded flush hypercall; each CPU flushes its guest ASID/VPID when it sees a new value). | review |
| M0-24 | **Reviewer.** AMD devirtualize: `vmload` last among the fault-prone steps, no DEBUGCTL write, PAT write only with nested paging on, abort-launch from the safe VMCB (03 9.1, 9.3; 05 10.2, 10.3 as corrected). Both vendors: host CR0 has TS and EM clear. Intel: accessed bit forced in guest segment access rights (04 6.3). | review |
| M0-16 | Rule F1: nothing a user-mode sample can do may reach `hv_root_fatal`. The reasons `LIVELOCK`, `STEP_OVERFLOW` and the BUSY-wait timeout are reclassified as degrade actions (release the page, count, retry) in the status/fatal header, and the BUSY window runs at DISPATCH_LEVEL. | 06 5.3 |
| M0-17 | Split `HV_VCPU` into a root control block (fields root reads and the control plane never writes) and the control-plane part, now, because stage 7 self-protection needs it and a layout change after M0 breaks the golden file for everyone. | 06 6.4 |
| M0-18 | Add the manifest class HOSTABLE, the PURE splits of section 1.4, and `HV_ASSERT(c)` carrying a file id. | 07 Q1 to Q3, Q8 |
| M0-19 | One constant `HV_BUGCHECK_CODE` in `include/hv/fatal.h`, placeholder `0xA1E7A000`, not verified free; every tool and doc reads that constant. | 03 14.4 Q2 |
| M0-20 | The ABI header follows 06 (32-byte request header, no pointers, append-only, zero-tail). Numeric session states UNLOADED 0, PROBED 1, STARTING 2, RUNNING 3, STOPPING 4, SUSPENDED 5, FAULTED 6. The five stage-1 IOCTLs keep function numbers 0x800 to 0x804 and the names `IOCTL_ALETHEIA_START/STOP/READ_GPA`, with no other name beginning `START`, `STOP` or `READ_GPA`. | 06 2.3 |
| M0-25 | **Reviewer.** The devirtualize tails take `v` in RCX and read nothing from the incoming stack; the exit stubs load RCX before jumping; `ops->devirt` in fatal mode calls the same label from any stack (03 4.4 reviewer note). Vendor MSR shadows: Intel `IA32_FEATURE_CONTROL` and 0x480..0x4FF are rows of a backend-supplied `plan.msr_rules` table consumed by `core/msr_policy.c`; AMD EFER, `VM_CR`, `VM_HSAVE_PA` are handled inside the AMD backend before core is called (05 8.2). P5's text below that puts the AMD three in `msr_policy.c` is superseded; core contains no vendor MSR number. | review |

**Reviewer: on P1's size (question 15).** Split it. P1a: baseline tag, moves, manifest fragments, interim build; no header content. P1b: headers, structures, M0-1 to M0-25, skeletons, golden layout. P1b is reviewed by a second agent against 03 section 4 and this table before the freeze; that review is the cheapest point in the project to catch an interface error. Human step H-A0 (does Hyper-V expose SVM, NP and NRIPS to the lab guest) runs before P1a starts; if it fails, the AMD plan has no test environment and the owner must decide before any code is written.

If the P1 agent finds that a decision conflicts with something the three backend documents rely on and that is not listed here, it files a request to the owner and records the decision it took in `hv/requests/` before freezing.

---

## 3. Work packages

Format. Role is the single role that writes the package's files (P1 is the one exception, described there). Tier is my suggestion: M = Mythos-tier agent, O = Opus-tier. ROOT, assembly and launch/devirtualize logic are M; pure tables and tooling are O. Size is S (a few hundred lines), M, L (more than 1,500 lines or an unusually risky rewrite), a guess. "Enables" names the bring-up rung (07 section 5) that the package makes possible; no package passes a rung by itself, the human steps do (section 5). "Accept" lists checks beyond SG.

### Foundation

**HV-P1: restructure, core skeleton, frozen interfaces.** Role C (exception, below). Tier M. Size L.
- Goal: land the new tree and the interface so that I, A, L, T can work in parallel. Mechanical first, no behaviour change in the moved code, then skeletons.
- Exception: P1 is the only package allowed to write outside its role, because it moves files between role directories and writes first versions of every owner's manifest fragment and each backend's `g_hv_ops_*` skeleton. After it merges, rule 1 holds without exception. It must not start before the other agent that is fixing compile errors in the current sources has finished and the baseline is committed and tagged (`hv-baseline`).
- Steps: (1) tag baseline; (2) `git mv` per 03 3.3 into the tree of 1.4: `vmx.c`, `vmcs.c`, `ept.c`, `vmexit.c` (Intel half) into `src/intel/` under their old names, `svm.c`, `vmcb.c`, `npt.c`, `vmexit.c` (AMD half) into `src/amd/`, `driver.c`, `vmi.c`, headers split from `hv.h` and `arch.h`; (3) write the headers of 1.4 with every structure of 03 section 4 and 5 and the M0 decisions of section 2, with `C_ASSERT`/`HV_STATIC_ASSERT` layouts and a first `tests/data/layout.golden`; (4) core skeleton: `driver.c`, `ioctl.c`, `session.c`, `probe.c`, `vcpu.c`, `launch.c`, `unload.c` as compiling functions with the final signatures, bodies return `HV_ERR_NOT_IMPLEMENTED` or do the old probe-only `DriverEntry`; `asm_common.asm` with the unchanged segment readers and `asm_hv_launch`/`asm_hv_call` as declared-only; (5) `g_hv_ops_intel` and `g_hv_ops_amd` skeletons whose entries return `HV_ERR_NOT_IMPLEMENTED`, and the old Intel/AMD code compiled but unreferenced (so P6 to P14 move code out of it, not write from nothing); (6) an interim `tools/build_interim.ps1` (a 30-line variant of `build.ps1` that reads `hv.manifest.d/*.manifest` and fails on a missing file) so every package can compile before P2; (7) `hv.manifest.d/*.manifest` with owner and class per file; (8) request/review directories with a README.
- Files: all (exception). After P1, the owner of each is per 1.4.
- Must not: change the behaviour of moved code beyond include paths and the `HV_STATIC_ASSERT` consolidation; edit `design/*`; edit `README.md`, `BRINGUP.md`, `VALIDATION.md`.
- Depends: baseline compile-fix agent finished.
- Accept: SG1 and SG2 for what exists; every manifest entry has owner and class; `include/hv/*` and `include/abi/*` compile alone with no WDK header; both `g_hv_ops_*` link; `DriverEntry` still probes only and returns the same QUERY content (nothing virtualizes); `tools/release_check.py` still passes against the moved IOCTL definitions (P1 makes the minimal change to it, the other exception; P2 then owns it); `layout.golden` generated; section 2 decisions each have a line in `hv/requests/P1-decisions.md`.
- Enables: R1 (probe-only load) in a degraded form only. Declares M0 once P3 is also merged.

### Wave 1 (all start after P1; independent of each other)

**HV-P2: build system and static-check tooling.** Role T. Tier O. Size M.
- Goal: the real `build.ps1`, and every check in SG4 and SG6.
- Files: `build.ps1`, `tools/merge_manifest.py`, `check_layering.py`, `check_root_imports.py`, `check_root_loops.py`, `check_ownership.py`, `check_sections.py`, `gen_asm_offsets.c`, `suppressions.txt`, `tools/release_check.py` (update for the moved IOCTLs, per 03 3.4), `aletheia.inf` (fix `DriverVer`, drop `LoadOrderGroup`, neutral strings; the names are configurable per 03 14.4 Q3).
- Content: free, checked and checked+`HV_TEST_HOOKS` configurations; ROOT files `/GS- /guard:cf- /arch:SSE2`; manifest-driven source list, missing file is an error; `ml64 /Zi`; link subsystem version raised from 6.01 to the supported floor (unverified effect, flag in the commit); `build/asm_offsets.inc` generated, grep rule rejects hand `EQU` in `*.asm`; catalog generation (`inf2cat` or `New-FileCatalog`, unverified which works with the installed WDK 10.0.26100.0); keep `-VmOnlyAcknowledged` and the literal `VmOnlyAcknowledged` that `release_check.py` requires.
- Must not: touch `src/`, `include/`, `tests/suites`.
- Depends: P1.
- Accept: SG1 to SG4 and SG6 run end to end on the P1 tree; each tool has a self-test with a deliberately bad input (a ROOT object importing `KeBugCheckEx`, `intel/` including `amd/`, a file changed by the wrong role, an unannotated loop) and fails on it.
- Enables: nothing on its own. Gate for all later packages.

**HV-P3: user-mode harness, fake backend, contract suite.** Role T. Tier O. Size L.
- Goal: M0's second half (03 14.2) and 07 section 2.
- Files: `tests/harness/*`, `tests/fake/fake_backend.c`, `tests/fake/plat_user.c`, `tests/build_tests.ps1`, `tests/run_tests.ps1`, `tests/suites/contract.c`, `tests/suites/orchestration.c` (initial), `tests/data/layout.golden` maintenance.
- Content: `hvtests.exe [--suite --seed --iterations --list --sched=none|random|exhaustive --depth --fail-alloc N]`; poison `ntddk.h`; `plat_user.c` with allocation counter, poison-on-free, graveyard, write log; scheduler shim behind `HV_CAS64/HV_INC64/HV_YIELD`; `fake_backend.c` implementing every op over a software model with `fail[step][cpu]`; the contract suite of 07 2.4 (mandatory ops non-null, `plan()` pure, `np_format` laws, probe decoders reject malformed words, `cpu_destroy` precondition) parameterised by `HV_BACKEND_OPS*`.
- Must not: edit production files; write oracle tests for pure units (that is P9).
- Depends: P1.
- Accept: SG2; orchestration suite runs the P1 skeleton `session.c` against the fake backend (START refused as not implemented; the harness itself green); contract suite green on the fake backend; deliberately introduced use-after-free in a scratch copy is caught by the graveyard.
- Enables: M0 (with P1).

**HV-P4: core pure library.** Role C. Tier M. Size L.
- Goal: the pure, testable core units, so that orchestration and backends rest on tested code.
- Files: `src/core/np.c` (`hv_np_build`, split from pool, permission change, coverage, page map, `hv_np_walk_entries`), `pt_build.c`, `ev_ring.c`, `flight.c`, `rootlib.c`, `hypercall_check.c`, `fatal_image.c`, `fingerprint_cmp.c`, `status.c`, `plat_km.c`, `offsets_core.c`.
- Must not: touch `intel/`, `amd/`, `analysis/`, `session.c`.
- Depends: P1; P3 for local testing (a P4 agent may use the P3 harness once merged; before that it uses its own scratch main, not committed).
- Accept: SG; the P9 suites `np_build`, `np_split`, `np_perm`, `np_fuzz`, `host_as`, `ev_ring`, `flight`, `hc_check`, `fatal`, `fingerprint` green (P9 writes them; P4 is not done until they pass); coverage rule from 03 5.5 (`min(2^MAXPHYADDR, 2^48)` with 1 GiB leaves, 512 GiB without and refusal above); nothing in these files includes anything but the four allowed headers.
- Enables: input to every later rung; no rung directly.

**HV-P5: policy tables.** Role C. Tier M. Size M.
- Goal: vendor-neutral rule tables for CPUID, MSR and XSETBV.
- Files: `src/core/cpuid_policy.c`, `msr_policy.c`, `xsetbv_check.c`.
- Content: CPUID rule table (leaf 1 ECX[5] cleared on Intel; `8000_0001` ECX[2] cleared and leaf `8000_000A` zero on AMD; leaf 1 ECX[31] and the `0x40000000` range unchanged; channel leaf never in the table); MSR allow-list (everything else `#GP(0)`; `IA32_FEATURE_CONTROL` and `IA32_VMX_*` shadows; AMD `VM_CR`, `VM_HSAVE_PA`, EFER shadow; synthetic MSR window 0x40000000 to 0x400000FF pass with safe access); XSETBV validation of I-F11.
- Must not: reference vendor MSR numbers that belong to a backend header (the AMD EFER intercept list is a request to A, per 03 14.4 Q4).
- Depends: P1; P7 (A) and P6 (I) interface drops for the shadow hooks.
- Accept: SG; P9 suites `cpuid_policy`, `msr_policy`, `xsetbv_check` green (rule-table enumeration, O2).
- Enables: R5 content (policy behaviour under load) later.

**HV-P6: Intel pure units.** Role I. Tier O. Size L.
- Goal: everything Intel that can be proven in user mode.
- Files: `include/intel/vmx_priv.h`, `src/intel/vmx_controls.c` (`vmx_adjust_controls` kept, `vmx_compose_controls`, `vmx_forced_check`, `vmx_cr_check`, `vmx_probe_decode`, `vmx_probe_merge`), `vmx_msrbm.c`, `mtrr.c` (interval map), `ept_format.c`, `vmx_exit_decode.c`, `vmx_offsets.c`, `vmx_plan` in `vmx_probe.c`, fixes to `vmx_defs.h`/`ept_defs.h` (the duplicate bit 28 in exit-reason flags; check against the SDM, 04 section 16 U1/U8).
- Must not: `src/intel/asm_vmx.asm`, anything ROOT or launch (P13, P17); `include/amd`, `src/amd`; core files.
- Depends: P1. Interface drop first (headers and prototypes in the first commit).
- Accept: SG; P9 suites `vmx_plan` (including the exhaustive forced-bit test: every one of 32 bits in each of the five groups either maps to a handler row or returns `HV_ERR_FORCED_CONTROL` naming it; D5 rule for RDTSCP/INVPCID/XSAVES/WAITPKG), `np_format` for EPT, `mtrr` (interval map against the brute-force per-page model for 2,000 random snapshots; the 2^48 top-of-map case in under 100 ms), `layout`; contract suite green against `g_hv_ops_intel` pure entries; `caps_replay` loads a synthetic Intel snapshot (labelled synthetic, never counted toward an Intel claim).
- Enables: Intel M1a groundwork. No rung.

**HV-P7: AMD pure units.** Role A. Tier O. Size L.
- Files: `include/amd/svm_priv.h`, `svm_defs.h` (verify the VMCB offsets against the audit table before adding the missing asserts; A-F1 says the file as audited had wrong offsets, 05 says it is already corrected: the P7 agent checks and says which), `src/amd/svm_decode.c`, `svm_plan.c`, `vmcb_check.c`, `vmcb_attr.c`, `msrpm.c`, `npt_format.c`, `svm_probe.c` (raw reads), `svm_offsets.c`.
- Must not: `asm_svm.asm`, launch or exit code (P14, P18); `include/intel`; core files.
- Depends: P1. Interface drop first.
- Accept: SG; P9 suites `vmcb_attr` (the six rows of 05 4.3 both ways), `msrpm`, `svm_plan`, `svm_decode` (every refusal alone and combined; every NPF bit combination including 32 and 33; the EVENTINJ vectors of 05 13.1), `vmcb_check` (one VMCB per rule), `np_format` for NPT (the encoded vectors of 05 13.1), `layout` with the A-F1 offsets from `tests/data/vmcb_state_save_offsets.txt`; contract suite green against `g_hv_ops_amd` pure entries.
- Enables: R1 for AMD once P12 and P15 exist (probe and QUERY content).

**HV-P8: analysis pure units.** Role L. Tier M. Size L.
- Goal: the write-then-execute machine and the guest walker as pure code, and the syscall emulator written but not enabled.
- Files: `include/hv/analysis.h`, `src/analysis/watch_sm.c`, `watch_table.c`, `gva_walk.c`, `emu_syscall.c`, `hv.manifest.d/analysis.manifest`.
- Content: the 02 section 3.3 table including groups, ping-pong, lazy variant, paging-structure release; rule F1 variants (degrade, not fatal) per M0-16; the table lookup with CAS and `BUSY`; 4-level walker with structured NOT_PRESENT; SYSCALL/SYSRET emulation written from the manuals, not from 02 6.2.
- Must not: `scope.c`, `snapshot.c`, `an_ioctl.c`, any file with kernel imports; `include/hv/*` other than `analysis.h`.
- Depends: P1; P3 for the interleaving explorer.
- Accept: SG including `--sched=exhaustive` on `watch_mt` and the epoch protocol; P9 suites `watch_sm`, `watch_mt`, `gva_walk`, `emu_syscall` green; every cell of the transition table has an expected outcome.
- Enables: R8 and R11 later (with P21).

**HV-P9: independent oracle suites.** Role T. Tier O (a different agent family from the implementers where possible). Size L.
- Goal: write the tests of 07 section 2.3 for each pure unit from the manual or a second public implementation, not from the production header (rule O1), tests-first against the interface drops.
- Files: `tests/suites/*.c` (all suites named in 07 2.3), `tests/data/*.txt` (hand-transcribed tables with the manual section named in a comment; two transcriptions must agree before a value is trusted), `tests/data/vmcb_state_save_offsets.txt`, `tests/data/findings.csv` (every I-F and A-F mapped to a suite or rung, no empty row).
- Must not: production files. A test must not `#include` the header it checks for expected numbers.
- Depends: P1, P3; the interface drop of whichever pure package a suite targets (so P9 proceeds in slices as P4 to P8 publish drops).
- Accept: SG2, SG5; every suite fails when run against a deliberately wrong copy of its unit (mutation spot check, five mutants per unit minimum); `findings.csv` complete.
- Enables: the pure-unit half of acceptance for P4 to P8.

**HV-P10: documents, pass 1.** Role D. Tier O. Size S.
- Goal: remove the false statements. Not a rewrite for the final design.
- Files: `README.md` (the twelve false statements in 01a 9.1: invisible, dumps unpacked code, R+X re-arm, `vmi_on_ept_violation` flip, architecture diagram, vendor table, "(to build)" markers, "four headers", the pinned-asserts claim, "must not be built", the validation claims, the clean-room sentence), `BRINGUP.md` (the nine items of 01a 9.2: stale build state, `-VmOnlyAcknowledged`, nonexistent copy step, `HV_VMCALL_PING` tool, phases that need hooks that do not exist, VMware on this host), `VALIDATION.md` (claim ladder L0 to L5 with the current level per vendor).
- Must not: any other file.
- Depends: P1 (so the doc describes the new tree).
- Accept: every claim sourced to a design file section or deleted; "not validated" is the default status; no sentence claims invisibility without the best-effort limits of 02 section 10.
- Enables: nothing.

### Wave 2: launch and unload (M1a)

**HV-P11: host environment and launch machinery.** Role C. Tier M. Size L. R.
- Goal: everything core needs to put a CPU into a backend and get it back.
- Files: `src/core/host_as.c`, `host_cpu.c`, `launch.c` (`hv_cpu_launch`, `hv_launch_dispatch`), `fatal.c` (`hv_root_fatal`, crash record, devirtualize into the prepared guest context, `hv_guest_fatal_thunk`, `KeRegisterBugCheckReasonCallback`), `exit_core.c` (`hv_core_exit` for CPUID and the unload service; every other class ends in `hv_root_fatal` for now), `hypercall.c` (PING and UNLOAD), `src/x86/asm_common.asm` (`asm_hv_launch`, `asm_hv_launch_resume`, `asm_hv_call`, root IDT stubs, `hv_rdmsr_safe`/`hv_wrmsr_safe` and the fixup table), `src/core/offsets_core.c`.
- Must not: `intel/`, `amd/`, `analysis/`, session or IOCTL files.
- Depends: P1, P4 (`pt_build`, `fatal_image`, `flight`, `rootlib`), P2 (tools), P3 (tests).
- Accept: SG including SG8; the P9 suites `host_as` and `fatal` against the real files; check_root_imports reports zero kernel imports in every ROOT object; loop-bound check zero unannotated; the assembly has unwind data or an explicit exception recorded; `asm_hv_launch` frame offsets come from the generated include.
- Enables: R4 (with P13 or P14).

**HV-P12: control plane, stage-1 IOCTLs.** Role C. Tier M. Size L.
- Goal: START/STOP/QUERY/DRAIN/ATTACH/DIAG, state machine, rollback, unload gating, device exclusivity.
- Files: `src/driver.c`, `src/ioctl.c`, `src/core/session.c`, `probe.c`, `vcpu.c`, `unload.c`, `affinity.c`, `power.c` (stub callback registered; real handling in P16), `fingerprint.c`, test-hook IOCTLs under `HV_TEST_HOOKS`.
- Content: per-CPU probe with agreement check; START steps 1 to 8 of 03 7.1 with the two-phase enable then launch; rollback that never frees memory a CPU may still exit into; `DriverUnload = NULL` while virtualized; FAULTED state; `IRP_MJ_CLEANUP` stops the session unless `HVS_KEEP_ON_CLOSE`; owner and cookie; 06's state-by-IOCTL matrix; System CR3 capture in `DriverEntry`.
- Must not: `core/*` files owned by other packages of C (P4, P5, P11, P16) beyond calling their interfaces.
- Depends: P1, P3, P4 (np, ev_ring), P11 interface drop.
- Accept: SG; P9 suite `orchestration` (the full list of 07 2.3: success for N = 1, 2, 3, 8, 64; failure injected at each of steps 1..8 on first, middle, last CPU; allocation sweep; 1,000 START/STOP cycles with flat counters; concurrency; refusals; liveness probe; IOCTL validation) green against the fake backend; every `HV_STATUS` maps to an `NTSTATUS`.
- Enables: R1, R2 (with hooks).

**HV-P13: Intel launch, devirtualize, CPUID loop.** Role I. Tier M. Size L. R.
- Goal: Intel M1a, nested paging off.
- Files: `src/intel/vmx_cpu.c`, `vmx_launch.c`, `vmx_fields.c`, `vmx_exit.c` (dispatcher with CPUID, VMCALL, VMX-instruction `#UD`, unknown exit fatal), `vmx_devirt.c`, `vmx_ops.c`, `asm_vmx.asm` (`asm_vmx_vmlaunch`, `asm_vmx_exit_entry`, `asm_vmx_devirt`, wrappers kept), `vmx_probe.c` bodies.
- Content: full VMCS program (04 section 6) with pre-launch guest-state validation; TR-busy trick in the devirtualize tail; abort-launch sharing the tail; `HVS_NO_NESTED_PAGING` plan that drops EPT.
- Must not: pure files of P6 other than bug fixes by request; `amd/`; core.
- Depends: P1, P6, P11 (hard, to link and for `asm_hv_launch`).
- Accept: SG including SG8; P9 contract suite; fake-backend orchestration unchanged; the exit handlers have a user-mode table-driven test with a synthetic VMCS field cache if the field layer is HOSTABLE (request).
- Enables: Intel R3, R4 (needs an Intel environment: step H-I).

**HV-P14: AMD launch, devirtualize, CPUID loop.** Role A. Tier M. Size L. R.
- Files: `src/amd/svm_cpu.c`, `svm_launch.c`, `vmcb_setup.c`, `svm_exit.c` (dispatcher: CPUID, SHUTDOWN and unknown fatal, SVM instruction `#UD`), `svm_devirt.c`, `svm_ops.c`, `asm_svm.asm` (`asm_svm_host_entry`, `asm_svm_devirt_tail`, keep `vmsave/vmload/clgi/stgi/invlpga`).
- Content: 05 sections 5, 6, 10 (host entry loop with CLGI first, `vmload guest; vmrun; vmsave guest; vmload host`, GIF held 0; safe VMCB; abort-launch that keeps SVME and HSAVE; `V_INTR_MASKING = 0`); **Reviewer:** the `VMMCALL` intercept with `asm_svm_vmmcall_forward` and its counters (05 7.6 as corrected) is in this package and on by default under a parent; `HVS_DIAG_UD` and `HVS_FHC_PASS` are diagnostics. The tail follows the corrected order of 05 10.2. SG8 for this package includes the per-instruction-group table of live CR3/GDT/IDT/TR/GS/RSP/GIF/IF for `asm_svm_host_entry` and `asm_svm_devirt_tail`.
- Must not: `include/intel`, `src/intel`, core.
- Depends: P1, P7, P11 (hard).
- Accept: SG including SG8; the `svm_exit_dispatch` simulator test (05 13.2) with a stubbed `hv_core_exit` green.
- Enables: R3, R4 on AMD.

**HV-P15: lab tooling.** Role T. Tier O. Size M.
- Files: `tools/hvctl` (query, start with test flags, stop, ping, fingerprint, dump-cpu, drain, selftest), `tools/hvlab.ps1` (the 07 4.2 lab recipe as a script, first thing R0 runs and corrects), `tools/hvdump.js` (WinDbg extension decoding `HV_CRASH_RECORD`), `tests/tools/cpuid_probe.c` (the 20-line independent CPUID reader R1 needs).
- Must not: driver sources.
- Depends: P1 (abi header) for `hvctl`; P11 for the crash-record layout used by `hvdump.js`.
- Accept: `hvctl` and `hvdump.js` unit-tested against fixture records; PowerShell passes `Invoke-ScriptAnalyzer` if installed (unverified); every cmdlet in `hvlab.ps1` is marked unverified until R0 runs.
- Enables: R0, R1, and every later rung.

### M1b: both vendors complete stage 1

**HV-P16: core stage-1 completion.** Role C. Tier M. Size L. R.
- Files: `src/core/hypercall.c` (SYNC), `sync_agent.c` (strict sync, lazy epoch, host-AS audit), `power.c` (real sleep/resume path; processor-change veto), `fatal.c` (bugcheck reason callback adding rings and recorders), `ev_ring.c` wiring (DRAIN with ack, replay, QUIESCE), `session.c` (`hv_np_build` at START, commit flush, `np_epoch`), QUERY complete, `ioctl.c` (`READ_GPA` stays stage 2).
- Depends: P11, P12, P4, P5.
- Accept: SG including SG8; `orchestration` suite extended with power and sync; `ev_ring` stress.
- Enables: R5 with nested paging, R10.

**HV-P17: Intel stage-1 completion.** Role I. Tier M. Size L. R.
- Files: `vmx_exit.c` (full exit table of 04 section 8: MSR, XSETBV, CR, CPUID hide, EPT violation decode, misconfiguration fatal, vectoring re-injection, NMI queue, RIP advance with TF, forced-control handlers), `vmx_cpu.c` (VMX hiding: `CR4.VMXE` shadow, FEATURE_CONTROL), EPT enable, `vmx_ops.c` (`np_flush`, `cfg_apply`, `crash_capture`), power.
- Depends: P13, P5, P16 (interface).
- Accept: SG incl. SG8; no exit class outside the table reaches the default branch in the table-driven test.
- Enables: Intel R5, R8 decode.

**HV-P18: AMD stage-1 completion.** Role A. Tier M. Size L. R.
- Files: `svm_exit.c` (MSRPM, EFER shadow, `VM_CR`/`VM_HSAVE_PA`, NPF decode, EXITINTINFO re-injection per 05 7.4, `#GP` injection for unknown MSRs), `svm_ops.c` (`np_flush` via `tlb_request`, `inject`, `advance_rip` with NRIPS), NPT enable.
- Depends: P14, P5, P16.
- Accept: SG incl. SG8; simulator tests for every exit code in the 05 7.3 table.
- Enables: AMD R5 with nested paging, R10.

**HV-P19: soak, fatal-path matrix, hide probe.** Role T. Tier O. Size M.
- Files: `tests/tools/hvhide-probe.c`, `xmmprobe.c`, `hvtest.exe`, soak scripts S1 to S5 (07 section 7), fatal-injection matrix (one row per inducible `HV_FATAL_*`), `run_tests.ps1` extensions (fuzz, long scheduler runs).
- Depends: P12, P16.
- Accept: matrix has a row for every `HV_FATAL_*` reason with an injection method or an explicit "not inducible" note.
- Enables: R-fatal, R9 automation, S1 to S5.

### Stage 2: unpack capture (M2)

**HV-P20: core support for analysis.** Role C. Tier M. Size M. R.
- Files: `exit_core.c` (`HVX_NP_FAULT` to `hv_an_np_fault`, unresolved becomes fatal, degrade per M0-16), analysis registration at START, `ioctl.c` (the extension table call, `READ_GPA` with `MmCopyMemory` physical read, RAM-range validation and `HV_PA_SET` deny), strict sync API for analysis (`hv_np_tighten_sync`), snapshot read through `hv_host_read_phys`.
- Depends: P16, P8.
- Accept: SG incl. SG8; HOSTABLE test: `hv_core_exit` against the fake backend with synthetic NP faults.
- Enables: R8.

**HV-P21: stage-2 analysis.** Role L. Tier M. Size L.
- Files: `scope.c` (process scope by CR3, PsLookupProcessByProcessId, create-time identity, notify callbacks), `watch.c` (arm/disarm under `control_mutex`, split pool, pinning with MDL, revalidate), `snapshot.c` (arena, slot CAS), `an_ioctl.c` (`TARGET`, `ARM`, `DISARM`, `REVALIDATE`, `READ_VA`, `SNAPSHOT_GET/RELEASE`, `SCAN_PROCESS`), registration of `HV_ANALYSIS_OPS`.
- Depends: P8, P20, P17/P18 (np decode merged).
- Accept: SG; P9 suites for scope and watch table; `watch_mt` with arm/disarm interleaved; process exit releases all watches (fake process shim).
- Enables: R8, R11.

**HV-P22: unpacker corpus and canary harness mode.** Role T. Tier O. Size M.
- Files: `test-corpus/canary` pause mode (`ALETHEIA_CANARY_PAUSE=1`, default unchanged), `test-corpus/unpackers/` (two-layer, same-page decryptor, multi-threaded, DMA-like, copy-on-write, each with an expected-event description), `hvctl run-canary`, golden-log replay test of the workbench converter.
- Depends: P15; needs owner permission to change `test-corpus/` (question Q9).
- Accept: unchanged default behaviour of the canary verified by its existing tests (`cargo test` in the canary directory if present; unverified).
- Enables: R11.

### Stage 3: syscall trace and hide baseline (M3)

**HV-P23: core for syscall trace.** Role C. Tier M. Size M. R. Files: `msr_policy.c` (EFER shadow with SCE forced off), `exit_core.c` (`HVX_CR3_LOAD`, `HVX_EXCEPTION`), cfg epoch application, TSC compensation policy. Depends: P21. Accept: SG incl. SG8; policy suites extended.
**HV-P24: syscall analysis.** Role L. Tier M. Size L. Files: `syscall.c` (CR3 tracking, filter bitmap, token buckets, thread identity with the KPCR offset validated at START), `emu_syscall.c` enable, `an_ioctl.c` (`SYSCALL_TRACE`, `SET_HIDE`). Depends: P23, P25, P26. Accept: SG; SCE-invariant assertion test; P9 `emu_syscall` against a second model.
**HV-P25: Intel stage 3.** Role I. Tier M. Size M. R. Files: `vmx_ops.c` (`cfg_apply`: CR3-load exiting, exception bitmap `#UD`, `tsc_adjust`, `set_syscall_segments`), `vmx_exit.c` (`#UD` instruction-byte read via core). Depends: P23.
**HV-P26: AMD stage 3.** Role A. Tier M. Size M. R. Files: same list on `svm_*` (CR3 write intercept needs DecodeAssists, per 05 7.7; `#UD` intercept, `set_syscall_segments` in the VMCB state save). Depends: P23.
- Enables (P23 to P26): R12 (syscall trace against an independent user-mode trace; SCE invariant over a context-switch storm).

### Stage 4: hooks (M4)

**HV-P27: hook analysis.** Role L. Tier M. Size L. Files: `hook.c` (Tier 1 shadow page with exec-only; Tier 2 page trap with single step; budgets), `an_ioctl.c` (`HOOK_ADD/REMOVE/REVALIDATE`). Depends: P24, P28. Accept: SG; self-checksum canary passes while the hook fires on Intel.
**HV-P28: Intel hooks.** Role I. Tier M. Size M. R. Files: `vmx_ops.c` (`step_arm` MTF, `#BP`, view switch via `np_flush`), `vmx_exit.c` (MTF exit). Depends: P17, P23.
**HV-P29: AMD hooks, conditional.** Role A. Tier M. Size S now. `HOOK_ADD` returns `HV_ERR_CAP_UNAVAILABLE` (D6, no execute-only in NPT). It becomes a design-then-build package only if the owner funds a bounded single-step primitive for AMD (question Q2); that design has to precede code.
- Enables (P27 to P29): R13 on Intel; on AMD only the refusal.

### Stages 5, 6 (M5, M6)

**HV-P30: memory-access trace.** Role L. Tier M. Size M. Files: `memtrace.c`, `an_ioctl.c` (`MEMTRACE`), coarse A/D scan where `HV_F_NP_ACCESSED_DIRTY`. Depends: P27/P28 (the single-step primitive). Intel only in v1. Enables R14.
**HV-P31: driver trace.** Role L. Tier M. Size L. Files: `drvtrace.c` (module tracking by `PsSetLoadImageNotifyRoutine`, `SystemModuleInformation`, IRP decode with `FIELD_OFFSET`, hook on `MajorFunction[IRP_MJ_DEVICE_CONTROL]`, image-range memory trace), `an_ioctl.c` (`DRIVER_TRACE`). Depends: P27, P30. Enables R15 (against the project's own sample driver).
**HV-P32: Intel privileged-op trace.** Role I. Tier O. Size S. `vmx_msrbm.c` and `vmx_ops.c` (`cfg_apply` MSR bits, CR guest/host mask, I/O bitmap). Depends: P23.
**HV-P33: AMD privileged-op trace.** Role A. Tier O. Size S. `svm_ops.c`, `msrpm.c` bits, CR and IOPM. Depends: P23.

### Stage 7: hardening (M7)

**HV-P34: core hardening.** Role C. Tier M. Size L. R. Self-protection levels L0/L1 on, L2 behind a flag (06 6.4), zero-frame alias, device-name randomisation with bootstrap and session device, NMI cross-CPU kick, root watchdog (07 section 10 Q5), optional user-mapped rings. Depends: P16 and the root control block split (M0-17).
**HV-P35: Intel hardening.** Role I. Size M. R. NMI kick, hypervisor-page unmap handling, preemption timer if present.
**HV-P36: AMD hardening.** Role A. Size M. R. Hole list, `HV_FATAL_HV_PAGE_TOUCHED`.
**HV-P37: dual-root KVAS.** Role L. Size M. Depends: P24. Only if KVAS detection (unverified) says a scoped session refuses on the target build.

### Recurring

**HV-P38: documents at each milestone.** Role D. Tier O. Size S per milestone. At M0, M1a, M1b, M2, ...: rewrite `README.md`, `BRINGUP.md`, `VALIDATION.md` per 07 section 9 to say what is true on that date, with the claim level and the evidence path per claim. Default for any claim without evidence is "not validated". Depends: the milestone's evidence.

---

## 4. What runs at the same time

Dependencies in one line each; a package is released when every dependency has merged.

```
P1
 +-- P2  P3  P4  P5  P6  P7  P8  P10        (wave 1: eight packages, all eight can run concurrently)
 |     P9 follows each of P4..P8 as its interface drop lands (a slice per unit)
 +-- P11 (needs P4 drop + P2, P3)   P12 (needs P4, P11 drop)   P15 (needs P1; hvdump needs P11 layout)
      P13 (needs P6, P11 merged to link)   P14 (needs P7, P11 merged to link)
 M0 = P1 + P3
 M1a = P11 P12 P13 P14 P15 merged + AMD rungs R0..R7 pass (Intel: logic tests only)
      P16 -> P17, P18 -> P19
 M1  = M1b = P16..P19 merged + R5..R7, R9, R10 pass (AMD), same on Intel when an environment exists
      P20 -> P21, P22
 M2  = P20 P21 P22 merged + R8, R11
      P23 -> P24, P25, P26
 M3  = ... + R12
      P27, P28, P29(cond)
 M4  ...
```

Concurrency limits worth stating:
- Wave 1 can have eight agents at once with no shared file (P2 to P8 and P10; P9 runs in slices). Two have soft dependencies: P5 needs the backend interface drops (P6, P7) and P9 needs the drop of whichever unit it tests. Start P5 and P9 a little after the others, or let them begin on units that do not depend on a drop.
- P13 and P14 write the two most dangerous files (`asm_vmx.asm`, `asm_svm.asm`) and run concurrently with each other and with P11 (`asm_common.asm`). They share no file. They share the contract of `asm_hv_launch` and `hv_launch_dispatch` frozen in P1. If P11 changes that contract the change is a request to I and A, not a silent edit.
- P16, P17, P18 can run concurrently; P19 only needs P16.
- Stages 3 to 7 each fan out to L, C, I, A. Within a stage C goes first (it owns the interface the others need), L, I, A follow with interface drops available from day one of the stage.
- Human gates (section 5) serialize with the packages that fix what they find; they do not block unrelated packages (for example P21 can proceed while R4 on AMD is still failing, as long as it compiles and its user-mode tests pass).

Critical path to the first working version on AMD: P1, then P7, P11, P12, P14, P15 in parallel, then human steps H-A1 to H-A7, then P16 and P18 and H-A8 to H-A11. P1 is the only fully serial package. The slowest steps are human: every failing rung is a cycle of build, push, run, collect, decode, fix.

---

## 5. Verification: what agents can do, what needs a human

### 5.1 Without loading the driver (agents)

- Everything in SG: kernel compile in three configurations, ml64, link, `/analyze`, user-mode build with ASan at `/Od` and `/O2`.
- All suites in 07 2.3: layout and golden file, VMCB attribute and MSRPM vectors, Intel capability decode and control composition (including the exhaustive forced-bit test), SVM capability decode, probe intersection, nested-page format laws, tree builder, split, permission change and fuzz, MTRR interval map, private host address-space builder, CPUID, MSR and XSETBV rule tables, hypercall check, write-then-execute machine and its interleavings, event ring and stress, flight recorder, guest walker, SYSCALL emulation, orchestration with the fake backend including failure injection at every step and CPU and every allocation failure, the fatal-image builder, fingerprint compare.
- The `svm_exit_dispatch` simulator, and table-driven tests of Intel exit handlers if the field layer is HOSTABLE.
- Static tools: layering, root imports, section check, loop bounds, ownership, asm offsets generated.
- Replaying real capability snapshots (`caps_replay`) once a human has produced them.
- Decoding crash records and dumps a human hands back, if a debugger is installed on the machine the agent runs on (I did not check; unverified).
- Review of ROOT and assembly against the SG8 checklist.

What this does not prove (07 section 2.5): any behaviour of `asm_*`, `cpu_launch` VMCS/VMCB programming, VM-entry and VMRUN consistency checks, real exit decode, interrupts, NMIs, IPIs, memory types, Verifier, sleep, nested-parent behaviour.

### 5.2 Human steps, in order, per vendor

Prerequisite for all of them: the lab VM exists, is a disposable guest, has no useful data, has kernel debugging attached, and every rung starts from a reverted checkpoint (07 5.1). The driver is never loaded on the development host; START there refuses by design because Hyper-V is the parent.

Each step returns artifacts (`D:\hvlab\runs\<date>\<rung>-<build>\`: rung log, `hvctl` output, debugger transcript, dump) to the agents, who decode them with `hvdump.js` and fix the responsible package. A failing rung is repeated from its revert point after the fix.

**AMD (available now: Ryzen 7 5800X host, Hyper-V guest with nested virtualization).**

| Step | Rung | Needs | Human does | Result back |
|---|---|---|---|---|
| H-A0 | R0 | `hvlab.ps1` (P15) or the 07 4.2 recipe by hand | Create the lab VM, expose virtualization extensions, 8 GB static memory, Secure Boot off after install, test signing, KDNET, crash dump settings, checkpoints `s0-os` and `s1-driver`. Run `coreinfo -v`. | List of cmdlets that errored; features the guest sees (SVM, NP, NRIPS, NASID, DecodeAssists, Page1GB, MAXPHYADDR). **Can be done at once, before any package.** If SVM is not exposed, the AMD plan stops here. |
| H-A1 | R1 | P12, P7, P15 | Push the probe-only build; `sc start`; `hvctl query --raw`; compare against the independent CPUID reader; `sc stop`; repeat 10 times. | Raw probe JSON for `tests/data/caps/amd-hyperv-<date>.json`. |
| H-A2 | R2 | P12 with hooks | Refusals and rollback of the safe steps: stop-after PROBE/PLAN/ALLOC; the allocation-failure loop; `bcdedit hypervisorlaunchtype auto` in the guest so SVME is already set, `START` must refuse. | Report and pool-tag baselines. |
| H-A3 | R3 | P14 (`cpu_enable`/`cpu_disable`) | Enable one CPU and disable, read real EFER and `VM_HSAVE_PA` in the debugger; loop each CPU and 100 times on CPU 0. | Fingerprints. First instruction-level contact with SVM. |
| H-A4 | R4 | P11, P14 | Launch CPU 0 only, no nested paging, unload immediately; then last CPU, a middle CPU; then with the identity tree. | Flight recorder and VMCB dump on failure. First time any of the asm runs. Expect several cycles. |
| H-A5 | R5 | P12, P14 | START all CPUs, idle 10 minutes, 30 minutes under load, at 1, 2, 4, 8 vCPUs; record foreign-hypercall and synthetic-MSR counts. | Exit histogram. Decides the VMMCALL risk (section 7 risk 2). |
| H-A6 | R6 | same | STOP with the tree active; `sc stop` while RUNNING must be refused. | Fingerprints equal. |
| H-A7 | R7 | same | 10, 100, 1,000 START/STOP cycles; client exit after START with and without `KEEP_ON_CLOSE`. | Pool/handle slopes. **This completes M1a on AMD.** |
| H-A8 | R5 to R7 again | P16, P18, P19 | Same with nested paging, policies, power and DRAIN. | M1b evidence. |
| H-A9 | R9 | P19 | Driver Verifier with the extra checks; repeat R1 to R8; low-resources simulation. | Verifier results. |
| H-A10 | R10 | P16 | Simulated sleep/resume and force-native; real hibernate if the guest offers it. | |
| H-A11 | S1 to S5 | P19 | Soak runs (8 h, 24 h and the cycle counts of 07 section 7, which are proposals). | **Completes M1 on AMD.** |
| H-A12 | R8, R11 | P21, P22 | Watched page, canary, unpacker corpus, cross-CPU and kill-while-armed cases. | Golden logs. **M2.** |
| H-A13 | R12, R16 | P24, P26, P19 | Syscall trace comparison; hide probe with and without the driver. | **M3.** |

**Intel (no hardware today).**

| Step | Needs | Human does | Result back |
|---|---|---|---|
| H-I0 | an owner decision | Choose and provision one environment: a physical Intel PC with a native-boot differencing VHDX (only option that gives a bare-metal claim), an Intel cloud VM with nested VT-x (1 vCPU first), or a VMware/KVM host that is not this machine. Verify with `coreinfo -v` that VMX and EPT show. | `coreinfo` output, what the parent exposes (VMCS shadowing, MTF, preemption timer, exec-only EPT, 1 GiB pages, virtual NMIs, TRUE controls, INVVPID types). Virtual NMIs absent would block the whole backend (04 Q11). |
| H-I1 to H-I7 | P13, P6, P11, P12 | The same sequence R1 to R7 with the substitutions of 07 5.4. The first VMLAUNCH is R4. Read the VM-instruction error from the crash record on failure. | `tests/data/caps/intel-<env>-<date>.json` and rung logs. |
| H-I8 to H-I13 | P17 and later | R5 with nested paging, R9, R10, S1 to S5, R8, R11, R12, R13 (hooks need exec-only EPT and MTF, both unverified under a parent). | |
| extra | bare metal only | The memory-type test of 07 5.4 (a UC/WC region read before and after START). | Only this yields L4. |

Until H-I0 is done every Intel row is "not run", and the only claim for Intel is L1 (compiles, unit-tested, never launched).

---

## 6. Milestones

Claim levels are those of 07 section 8: L0 designed, L1 unit-tested and clean, L2-AMD nested AMD, L3-Intel nested Intel, L4 Intel bare metal, L5 AMD bare metal.

| Milestone | Packages | Definition of done | Claim |
|---|---|---|---|
| M0 interfaces frozen | P1, P3 | Section 2 decisions recorded; headers, abi, ops, manifest fragments, fake backend, contract suite green; both backends compile against the headers and link; `layout.golden` committed; ownership check enforces the file list. | L0 |
| M1a first launch, no nested paging | P2, P4 to P7, P9 to P15 | AMD: R0 to R7 pass at 1 vCPU, then 2 and 4, on the checked build: START launches every CPU, they run, STOP unloads each, repeated start/stop with flat counters, a client exiting after START does not crash the machine. Intel: all logic tests pass; the same ladder cannot be claimed. | L1 for Intel, L2-AMD (partial: M1a scope) |
| **M1 first working version** | add P16 to P19 | Owner requirement 7 and 8 on AMD: load, virtualize every processor with nested paging and the identity tree, run, unload; Driver Verifier clean (R9); sleep/resume or its simulation (R10); 1,000 START/STOP cycles; forced failure on the last CPU rolls back to a normal system; unsupported features refuse by name; bugchecks are class H (diagnosable) not F, X or R; soak clean; 13-item near-bug-free list of 07 section 8 ticked, with `findings.csv` complete. Intel: same acceptance when H-I0 produces an environment; until then Intel is L1 and the document says "never launched". | L2-AMD, Intel L1 (L3 when run) |
| M2 unpack capture | P20, P21, P22 | Requirements 1 and 6: R8 and R11 on both vendors where hardware exists: exactly one write event and one exec-after-write event with matching snapshot hash, cross-CPU visibility, kill-while-armed releases, unpacker corpus event sequences as described, `DRAIN` converts in the workbench. | per vendor level |
| M3 syscall trace, hide baseline | P23 to P26 | Requirement 3 part 1 and 5 baseline: R12 matches an independent trace, SCE invariant never fires across a context-switch storm, R16 differences equal the table of 02 10.2. | |
| M4 hooks | P27 to P29 | Requirement 2 on Intel: self-checksum passes while the hook fires; AMD returns `CAP_UNAVAILABLE` unless Q2 is funded. | Intel only |
| M5 memory trace | P30 | Requirement 3 part 2 on Intel; AMD coarse A/D scan only if NPT A/D is confirmed. | |
| M6 driver trace | P31 to P33 | Requirement 4 on Intel (IOCTL dispatch against the sample driver's known sequence); AMD only privileged-op trace. | |
| M7 hardening | P34 to P37 | Self-protection L2 default on, device-name randomisation, NMI kick, root watchdog; requirement 5 completion (best effort). | |

Requirement coverage on the only machine available today (AMD): 1, 6, 7, 8 and the syscall half of 3 are deliverable and testable; 2 and 4 (IOCTL dispatch, driver memory) and exact memory trace are not, until a bounded single-step primitive exists on AMD or an Intel environment exists. The owner should decide that before M4 (Q2).

---

## 7. Risks

Ordered by how much of the plan each one can stop.

1. **Hyper-V does not expose SVM to the guest on this host.** Then the AMD ladder cannot run at all (07 section 4.2 and R0). Mitigation: do H-A0 now, before any code. Fallback: a cloud or physical AMD machine; no VMware path exists on this host while Hyper-V is on.
2. **`VMMCALL` from the L2 guest under Hyper-V (L0).** 03 does not intercept `VMMCALL` so Hyper-V enlightenment hypercalls pass through. If L0 does not service a `VMMCALL` that L1 did not intercept, Windows under our hypervisor may fault on every hypercall (05 section 11.3). Unknown until R5 (counted by `HVS_DIAG_UD`). The fallback (intercept and forward, `HVX_FOREIGN_HYPERCALL` on AMD) is specified but not enabled, and forwarding itself may not work. This decides whether nested AMD works. **Reviewer:** the plan is reversed: intercept-and-forward is the default from the first launch (M0-15), because an un-intercepted `VMMCALL` is `#UD` by the architecture and the lab guest issues hypercalls continuously. The open risks are now (a) the parent rejecting a hypercall from L1 host mode, seen at R4/R5a as a root fault with the call code recorded, and (b) a forwarded TLB-flush hypercall not flushing L2 translations, tested at R5b before more than one vCPU is trusted (07 section 5.3 reviewer rungs).
3. **L0 may not support `V_INTR_MASKING = 0` with INTR not intercepted, or may not expose NRIPS.** The AMD design has no fallback for the first and refuses to start without the second. Both are found at R4 to R5 on AMD.
4. **No Intel machine.** Every Intel line (VMCS program, exit table, devirtualize tail, EPT) will be written without ever having executed. Expect the first VMLAUNCH to fail checks; the pre-launch validator and the recorded VM-instruction error make that diagnosable but do not remove the iterations. 04 lists 38 SDM statements from memory (U1 to U40), including default-1 control masks and exit-reason flag bit positions; they need checking against the SDM before the first hardware run. The virtual-NMI requirement can make the entire Intel backend unusable under some parents.
5. **Crash dump from the prepared guest context may not be written** (03 14.3 item 11, 07 section 10 Q12). If it cannot, the "diagnosable bugcheck" promise weakens to a live debugger session. Test it first, as part of R4 or R-fatal.
6. **Assembly cannot be tested without hardware.** `asm_hv_launch`, the exit entries and the devirtualize tails are where the audits found the worst defects (I-F1, I-F2, I-F4, I-F5, I-F7, A-F3 to A-F8). Mitigations: generated offsets, SG8 review, the fake-backend model of the launch/return protocol, the ladder. Residual risk is high and accepted.
7. **Interface churn after M0.** The Intel, AMD and test documents already filed about thirty requests and corrections against 03 (04 Q1 to Q20, 05 R1 to R10, 07 section 10). P1 resolves them in section 2; a new gap found by an implementer costs a header change and a golden-file update for everyone. Mitigation: interface drops in every package's first commit, the request protocol, and keeping P1 small enough to be reviewed by a second agent before the freeze.
8. **Parallel backends drift.** Intel and AMD agents never read each other's code (layering check) so a shared-behaviour assumption can diverge. Mitigation: the contract suite and the same exit-class table in core.
9. **Agent-written tests share the implementer's mistakes.** The old VMCB offset asserts passed their own checks while wrong (A-F1). Mitigation: P9 by a different agent, O1 rule, mutation spot check.
10. **Human bottleneck.** Every rung failure is a cycle that waits for a person to push a build and return artifacts. Plan for several cycles on R4 and R5 on each vendor, and one VM at a time on a 32 GB host (8 GB per lab VM; the 07 recipe suggests at most one lab VM at a time). A hypervisor bug in an L1 guest can crash or hang that guest; whether it can affect the L0 host is not known and unlikely, but save work on the host before every run.
11. **Scope.** The target is roughly the size of the audited tree several times over (the file list in 1.4 has on the order of 100 files, against about 8,000 lines in 10 source files today). Size labels in section 3 are guesses. M1 alone is eleven packages with four of them in ROOT or assembly.
12. **Nested cost.** Each exit is also an L0 round trip; syscall tracing and Tier-2 hooks multiply exits. A bounded log and token buckets keep it safe, not fast. Unmeasured.
13. **Windows behaviour I could not confirm** (all in 03 14.3 and 02 section 15): CR4/EFER/GDT state PatchGuard checks, KVA shadow dual roots, whether Windows adds PML4 upper-half entries lazily (private host address space), `KeIpiGenericCall` with some CPUs virtualized, timer resolution for the 2 ms sync agent, process-exit callback ordering.
14. **Detection by a sample.** The device name, service name, `.sys` name and pool tag are visible; hiding is best effort and the test environment is itself a hypervisor guest. This is a limit on requirement 5, not a build risk. An administrator-level sample can load a driver under test signing and must be treated as kernel mode (06).
15. **External consumers.** `tools/release_check.py` (P1 minimal change, P2 full) and `docs/suite-plan/08` (expects the `HV_EVENT_LOG` layout; M1 replaces it) depend on moved or changed definitions. Nobody in this plan owns the workbench adapter or the `.altrace` mapping.

---

## 8. Questions for the owner

Each has a default the plan uses if no answer comes, so work is not blocked.

1. **Intel environment.** Buy or rent one: a physical Intel PC with VT-x/EPT and a disposable disk, an Intel cloud VM with nested VT-x, or neither for now? Default: neither; Intel packages are written and unit-tested, and Intel stays at L1.
2. **AMD requirements 2 and 4.** AMD NPT has no execute-only, and 03 D6 withholds single-step on AMD, so invisible hooks, IOCTL-dispatch tracing and exact memory tracing cannot be shown on the one machine available. Do you accept that for v1, or fund a design for a bounded-exposure single-step on AMD (P29) before M4? Default: accept; P29 stays a refusal.
3. **Bugcheck code.** Which value to register for `HV_BUGCHECK_CODE`? Default: placeholder `0xA1E7A000` behind one constant; not verified free; no public release before it is chosen.
4. **Visible names.** Device name, symlink, service, `.sys` name and pool tag default to what? Default: configurable at build and install, neutral placeholders in the repository, no claim of invisibility.
5. **Real machines.** Keep the gated real-machine START path (registry opt-in plus typed phrase, 06 section 7) in v1, or compile it out? Default: compile out; START refuses anything that is not a recognised VM.
6. **`HVS_KEEP_ON_CLOSE` and `ATTACH`.** Keep (R7 needs a session that outlives the client) or delete both? Default: keep, checked builds first.
7. **Secret lifetime.** Per session (06 and 03) rather than per boot as first requested. Default: per session.
8. **Version control and merging.** One branch per package, one reviewer per ROOT/asm package, merge order by dependency. Who merges, and is rebasing allowed? Default: the orchestrating agent merges after SG; no force pushes.
9. **Test-corpus changes.** May T change `test-corpus/canary` (pause mode, default behaviour unchanged) and add `test-corpus/unpackers`? Default: yes, only for P22, with the canary's own tests rerun.
10. **Workbench side.** Who owns the converter from drain output to `.altrace` (06 4.8 is a proposal; I did not read the writer), the update of `docs/suite-plan/08`, and the `tools/release_check.py` change beyond the minimum? Default: T does `release_check.py`; the workbench adapter is outside this plan and is a dependency of M2.
11. **Who runs the human steps.** Default: the owner runs H-A0 to H-A13, and each step is bounded to one rung and one revert. Is that realistic, and how many rung cycles per week?
12. **CPU limit.** 1,024 processors and about 100 KiB of root structures per CPU plus rings are sized for test VMs. Confirm no target needs more. Default: confirm.
13. **Hygon, LA57, CET, HVCI/VBS guests.** All refused in v1 (03 6.4). Default: yes, refused; revisit only on request.
14. **Model assignment.** Section 3 suggests Mythos for ROOT, assembly, launch and devirtualize packages and for every SG8 review, and Opus for pure code and tooling. Adjust?
15. **Review at the end.** The request asks for a Mythos agent to approve or extend the plan before the builders start. The points I would most like that reviewer to check: the section 2 decisions (M0-4, M0-14 to M0-17), the package boundaries around `asm_hv_launch`, and whether P1 is too large for one agent (it moves every file and writes every header; a split into P1a "move and manifests" and P1b "headers and skeleton" is possible but adds a second serial step).
