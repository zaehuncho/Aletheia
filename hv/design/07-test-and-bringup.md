# Aletheia HV: test strategy, bring-up ladder, diagnostics, acceptance

Status: design. Nothing here has been built, run, loaded or signed.

## 0. Inputs, sourcing, conventions

**What I read.**
- In full: both audits (`D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md`, cited `I-Fn`; `amd-svm-npt-audit.md`, cited `A-Fn`), `design/03-architecture.md` (cited by section number, "03 s7.2"), `design/02-capabilities.md` ("02 s13"), the current `hv/BRINGUP.md`, `hv/VALIDATION.md`, `test-corpus/canary/{README.md,Cargo.toml,src/main.rs}`.
- Partly: `hv/build.ps1` (header, WDK/MSVC discovery, compile flags and the start of the compile loop), `hv/.gitignore`, the `hv/` and `hv/build/` directory listings. `01a-current-map-shared.md`, `01b-current-map-intel.md` and `01c-current-map-amd.md` I read by heading and by targeted search (test, nested, Hyper-V, Verifier, C_ASSERT), not line by line. What I say about the current code comes from the audits, 03, and the files above. I did not open any `.c` or `.h` under `src/` or `include/`.
- Another agent is editing the tree. I cite symbols, not line numbers.

**Sourcing.** Where I rely on the Intel SDM, AMD APM, Hyper-V behaviour, PowerShell cmdlet behaviour or WinDbg syntax from memory I write "(memory)". Anything I am not sure of is **unverified**. Section 11 collects them. Every count, duration and threshold below is an initial proposal, not a measured value.

**Terms.** *PURE*, *ROOT*, *PASSIVE*, *backend*, *core*, *root*, *control plane*, *NP* are as in 03 s0 and s3.2. *Rung* is one step of the bring-up ladder (section 5). I use "rung" and "R-number" so they cannot be confused with "stage" in 02 s13 or "milestone" in 03 s14.2. *Lab VM* is the Hyper-V guest of section 4.

**Where this document needs something 03 does not define.** 03 says the checked build has failure injection (`HV_INJECT_FAIL_AT(n)`) and a nested-paging-off first milestone (M1a), but not the mechanism that lets a tester stop START after step N, launch a single CPU, or provoke a fatal reason. I specify that mechanism (section 4.4, "test affordances") as a request to owner C. It is checked-build only and does not alter the free build. Further requests are collected in section 10.

---

## 1. What each layer of evidence can and cannot prove

| Layer | Proves | Cannot prove |
|---|---|---|
| User-mode harness (s2) | Pure logic is right against independent oracles: table builders, MTRR arithmetic, state machines, layouts, policy tables, ring, orchestration and rollback with a fake backend | Anything the CPU does: VMCS/VMCB acceptance, VM-entry checks, exit semantics, the assembly, the devirtualize tail, real interrupt and NMI behaviour, real memory types |
| Static checks (s3) | No class of coding error the tools know, enforced boundaries (root imports, sections, layering) | Behaviour |
| Nested AMD ladder (s5) | The AMD backend and core on an L1 hypervisor under Hyper-V on a Zen 3 host | Intel anything. Bare-metal AMD behaviour. Anything an L0 hides or emulates differently from silicon |
| Intel ladder (s5, needs Intel) | The Intel backend | Everything else |
| Soak and fault injection (s7) | Absence of rare faults to the extent the workload reaches them | A proof. It lowers risk, it does not remove it |

Consequences stated up front:
- **Intel is untested on silicon until an Intel environment exists.** Until then the honest claim for Intel is "pure logic unit-tested; never launched". 07 never lets that sentence change without Intel evidence (s8, s9).
- The unit tests are only as good as their oracles. The current tree is the proof: VMCB state-save offsets were pinned by `C_ASSERT`s that were themselves wrong, so they passed (A-F1). Rule O1 in s2.1 exists for this.

---

## 2. User-mode test harness

### 2.1 Rules that make the tests mean something

- **O1, independent oracles.** Every hardware constant or expected value in a test comes from a source other than the production header it checks: the manual (transcribed by hand into `tests/data/*.txt` with the manual section named in a comment), or a second public implementation (for VMCB layout, a public KVM/Xen/SimpleSvm layout (memory; unverified which revision)). Two transcriptions must agree before a value is trusted; a disagreement is resolved from the manual, then recorded in the data file. A test must not `#include` the header it is checking for its expected numbers. The audit's A-F1 offset list is the first data file (`tests/data/vmcb_state_save_offsets.txt`).
- **O2, enumerate, don't sample, where the space is small.** Transition tables, forced-control tables, refusal reasons and `HV_FATAL_*` reasons are tested by enumerating the table and asserting every row has an expected outcome. A new table row without a test row fails the suite. This replaces a coverage percentage for those units.
- **O3, property tests against a brute-force model** where the space is large (nested-page trees, MTRR types, guest walks): a simple, obviously correct model (flat map from page to permission/type) and a few thousand random operation sequences, seed printed, seed replayable (`--seed N`).
- **O4, every failure path is a test.** Every `HV_STATUS` that a pure function can return has a test that produces it, and a test that the state afterwards is unchanged (no partial update).
- **O5, tests of a safety net must trip the net.** For each `HV_ASSERT`-class check in PURE code there is a test that violates it and observes the assertion firing (user mode: the platform shim's `hv_assert_fail` longjmps to the harness).

### 2.2 How the same C files build for kernel and user mode

03 s3.1 rule 4 already requires PURE files to include only `hv/types.h`, `hv/status.h`, `hv/assert.h`, `hv/plat.h`. Mechanism:

1. **Manifest drives both builds.** `hv.manifest` (03 s3.2) lists each source with class, owner and, new here, a `test=` field naming its suite. `build.ps1` compiles every manifest entry with kernel flags. `tests/build_tests.ps1` compiles every PURE entry (and the HOSTABLE entries, 10 Q3) with user-mode flags and links them with `tests/suites/*.c`, `tests/fake/*.c` into `hvtests.exe`. A PURE file with no suite, or a suite whose file is not in the manifest, is a build error in both scripts.
2. **No ntddk.h reachable.** The test build puts a poison include directory first on the path containing `ntddk.h`, `wdm.h`, `ntifs.h` that `#error`. A PURE file that includes them by any route fails to compile. Additionally each PURE file is compiled **alone** (a one-line TU that includes only that `.c`) with only `include/hv`, `include/x86`, `include/abi` and its own backend directory on the path. This catches a missing include that another file was masking.
3. **Fixed-width types without the WDK.** `hv/types.h` defines `u8..u64`, `s64` from MSVC built-in types (`unsigned __int64`) so it works in both modes with no CRT or WDK header.
4. **Platform shim.** `hv/plat.h` declares the `HV_PLAT` function table (aligned page allocation, PA<->VA conversion, `hv_assert_fail`) and the memory helpers PURE code may call (`hv_memcpy`, `hv_memset`, `hv_memcmp`). Kernel: `core/rootlib.c` and `core/plat_km.c`. User: `tests/fake/plat_user.c` (CRT-backed, with a PA<->VA map, allocation counters, poison-on-free, and a **write log** that records every table store with a sequence number). Assumption: `plat.h` is the place for the memory helpers (03 does not say which allowed header declares them; 10 Q2).
5. **Atomics by intrinsic.** Watch-table CAS, ring head/tail publish and epoch counters use `_InterlockedCompareExchange64`, `_InterlockedIncrement64` and `_ReadWriteBarrier` through macros in `hv/plat.h` (`HV_CAS64`, `HV_INC64`, `HV_BARRIER`). The same intrinsics compile in both modes. The test build can redefine the macros to insert a **scheduling point** (s2.4) before each atomic.
6. **Privileged instructions only behind a table.** No PURE file executes `rdmsr`, `cpuid`, `vmread` or any instruction that faults in ring 3. Backends call them through `asm_*` wrappers that are not part of PURE files. A PURE function that needs a CPU value takes it as a parameter (for example `intel/mtrr.c` takes a snapshot struct; `vmx_adjust_controls` takes the capability words).
7. **Compile matrix for the user build.** `/W4 /WX` always. Variants: `/Od` and `/O2` (flow warnings only appear at `/O2`: the existing BRINGUP.md notes this); `/fsanitize=address` (MSVC; memory) on every run; `/analyze` once per push. A 32-bit build of PURE files is optional and catches `unsigned long` and pointer-width mistakes (kernel is x64 only).
8. **Same source, different codegen.** The kernel build uses `/kernel /GS /Qspectre /guard:cf` (PASSIVE) or `/GS- /guard:cf-` (ROOT, 03 s6.5); the user build does not. Running the user build under `/Od` and `/O2` and ASan narrows, but does not close, that gap. The residual risk is one reason the ladder exists.
9. **Output and determinism.** `hvtests.exe [--suite name] [--seed N] [--iterations M] [--list]`. TAP-style lines, nonzero exit on any failure, every random suite prints its seed first. `tests/run_tests.ps1` runs the matrix in 7.
10. **Layout golden file.** `tools/gen_asm_offsets.c` (03 s3.4) is also built in user mode by the tests; its output is compared to `tests/data/layout.golden` (offsets and sizes of `GUEST_REGISTERS`, `HV_EXIT_FRAME`, `HV_LAUNCH_FRAME`, `HV_DEVIRT_IMAGE`, `HV_EVENT`, `HV_CRASH_RECORD` header, VMCB areas). A layout change produces a visible diff that a reviewer must approve by updating the golden file. A grep rule rejects any hand-written `EQU` in `*.asm` outside the generated include (03 s3.4).

### 2.3 Units and test cases

File names are from 03 s3.2. "Request" in the last column means the unit is not PURE in 03 and needs a split (10 Q1). Suite names are the `--suite` values.

| Unit (suite) | Test cases | Oracle |
|---|---|---|
| **Layouts** (`layout`) | `sizeof`/`offsetof` of every fixed structure: VMCB control (0x400) and state-save (0xC00 total pad) fields incl. `cpl` at 0x0CB, `efer` 0x0D0, `cr4` 0x148, `cr3` 0x150, `cr0` 0x158, `dr7` 0x160, `dr6` 0x168, `rflags` 0x170, `rip` 0x178, `rsp` 0x1D8, `rax` 0x1F8, `star` 0x200, `kernel_gs_base` 0x220, `cr2` 0x240, `g_pat` 0x268; `VMCB_SEG`; EPT and NPT entry unions (bit positions via set-one-bit tests, since C bitfields can only be size-asserted at compile time); EPTP; INVEPT/INVVPID descriptors; `PSEUDO_DESCRIPTOR_64`; `GDT_DESCRIPTOR_64`; `HV_EVENT` = 64 B with every offset; `HV_EXIT_FRAME` = 0xF0; `HV_HOST_TOP` = 16; layout golden file. Also a handful of Intel VMCS encodings, written from SDM Appendix B (memory; verify before use as oracle): `GUEST_RIP` 0x681E, `GUEST_RSP` 0x681C, `GUEST_RFLAGS` 0x6820, `HOST_RIP` 0x6C16, `HOST_RSP` 0x6C14, `HOST_CR3` 0x6C02, `GUEST_CR3` 0x6802, `EPT_POINTER` 0x201A, `MSR_BITMAP` 0x2004, exit reason 0x4402, VM-instruction error 0x4400, qualification 0x6400, guest-physical 0x2400, guest-linear 0x640A, instruction length 0x440C, IDT-vectoring info 0x4408. The audit found the encodings correct; this makes it a regression test rather than a belief | `tests/data/*.txt` by O1 |
| **Segment attribute packing** (`vmcb_attr`, `amd/vmcb_attr.c`) | LAR-format inputs to 12-bit VMCB attribute: bits 55:52 -> 11:8 (AVL=8, L=9, D/B=10, G=11) and 47:40 -> 7:0 (A-F2); flat 64-bit code, flat data, TSS (busy and available), null LDTR (unusable), 32-bit code, expand-down data; round trip with a decoder; assert that the Intel packing of the same LAR is different (the bug A-F2 was using the wrong one) | APM Appendix B attrib format (memory), plus the audit's statement of the fix |
| **MSRPM arithmetic** (`msrpm`, `amd/msrpm.c`) | Range bases 0x000/0x800/0x1000 for MSR 0..0x1FFF, 0xC0000000..0x1FFF, 0xC0010000..0x1FFF; 2 bits per MSR (read then write); first and last MSR of each range; an index outside all ranges reports "always exits"; setting one bit changes exactly one bit of the 8 KiB image | APM 15.11 (memory) |
| **Intel capability decode and control composition** (`vmx_plan`, `intel/vmx_probe.c`) | `vmx_adjust_controls` over synthetic `IA32_VMX_*` words: allowed-0 forced bits, allowed-1 missing bits, TRUE-MSR selection when `IA32_VMX_BASIC[55]`; `vmx_adjust_cr0/cr4` fixed bits; `forced_on = adjusted & ~requested` per group. **Exhaustive forced-bit test**: for each of the pin, primary, secondary, exit, entry groups and each of 32 bits, make that bit forced-on in the capability word and assert `plan()` returns either "handled by handler H" (table row) or `HV_ERR_FORCED_CONTROL` naming the control (03 s12.2). Required-control missing (EPT, MSR bitmaps, activate-secondary, virtual NMI, NMI-window): `plan()` refuses with the named reason. D5 rule: RDTSCP/INVPCID/XSAVES/WAITPKG advertised by CPUID but control not offered -> refuse | SDM Vol 3 Appendix A (memory) for capability layout; independent hand-built capability words |
| **SVM capability decode** (`svm_plan`, `amd/svm_probe.c`) | CPUID `8000_0001` ECX[2], `8000_000A` EAX/EBX/EDX bits (NP, SVML, NRIPS, VmcbClean, FlushByAsid, DecodeAssists, VGIF); NASID < 2 refuses; NP absent refuses; NRIPS absent refuses (A-F14); `VM_CR` SVMDIS=1 with LOCK=0 refuses (A-F15); EFER.SVME already set refuses; Page1GB absent -> leaf max level 2; LA57 refuses; max-extended-leaf too small | APM (memory) + audit "checked correct" list |
| **Golden capability snapshots** (`caps_replay`) | Raw `HV_CPU_PROBE` (and the raw words in `vendor_caps[]`) captured by rung R1 on each real environment and stored under `tests/data/caps/<env>.json`; the test replays them through `ops->plan` and asserts the recorded outcome (enabled features, NP leaf level, refusals). First entry: the AMD Hyper-V nested guest. No Intel entry until an Intel environment produces one; synthetic Intel snapshots are labelled `synthetic` and never count toward an Intel claim | Real captures |
| **Probe intersection** (`probe_merge`) | Per-CPU probes that differ (one CPU lacks a feature, different `maxphyaddr`, one CPU with `already_in_use`): intersection is the minimum; `HV_ERR_CPU_MISMATCH(cpu)` names the CPU; refusal masks OR together | By construction |
| **Nested-page format laws** (`np_format`, `intel/ept_format.c`, `amd/npt_format.c`, and the fake format) | For random legal `(level, pa, perm, memtype)`: `pa(leaf_entry(...)) == pa`; `entry_perm(leaf_entry(...)) == perm`; `is_leaf` true at the level, false for a table entry; `present` true; `entry_with_perm` round trip; illegal combinations return `HV_NP_BADENTRY`: W without R on both; X without R on NPT always, on EPT unless `HV_NPF_EXEC_ONLY` (I-F25); NPT entries have U/S=1 at every level (A "checked correct"); NX bit 63 on NPT; PS bit 7 at levels 2 and 3; EPT bits: R=0, W=1, X=2, memtype 5:3, IPAT 6, large page 7 (SDM Table 29-x, memory); `root_value`: EPTP = PML4 PA | WB(6) | walk-length-minus-1 (3) << 3, A/D bit 6 only when the plan enables it | Hand-written bit tables (O1) |
| **Nested-page tree builder** (`np_build`, `core/np.c`: `hv_np_build`) | Over a fake PA space, both formats: for GPAs at 0, 4 KiB-1, 2 MiB-1, 1 GiB-1, 512 GiB-1, 512 GiB, coverage-1, coverage: software walk gives `pa == gpa`, permission RWX, expected memory type; above coverage: not present. Coverage from `MAXPHYADDR` = 36, 39, 40, 46, 48, 52 (clamped to 2^48). With 1 GiB leaves: table size equals the formula (2^18 leaves needs 512 PDPT pages, 03 s5.5); without: 2 MiB leaves cover exactly 512 GiB and the builder returns `HV_ERR_CAP_UNAVAILABLE` for a RAM range above (I-F12, A-F11b). **Page map**: every table page the builder owns is in the PA->VA map; free walks every page and the plat allocation counter returns to zero (no `MmGetVirtualForPhysical`, 01c finding) | Model: flat map; software walker written independently of `core/np.c` |
| **Split** (`np_split`) | Split a 1 GiB and a 2 MiB leaf: all 512 children identity, same permissions, same memory type per 4 KiB (including a 2 MiB span with mixed MTRR types); the parent entry is replaced by **one** 64-bit store and only **after** every child entry was written (check with the plat write log); pool index advances by exactly the pages used; pool exhaustion returns `HV_ERR_NO_RESOURCES` with the parent entry, the pool index and the tree unchanged; splitting an already split page is a no-op | Write-log ordering; model |
| **Permission change** (`np_perm`) | Tighten and loosen a page through random sequences; after each op the full walk equals the model; loosening needs no flush request, tightening reports "flush required" (the epoch protocol input) | Model |
| **Random tree fuzz** (`np_fuzz`) | 10^5 operations (split, tighten, loosen, unwatch) over a 16 GiB fake space, both formats, model compared after every operation; run with `--iterations` larger nightly | Model |
| **MTRR arithmetic** (`mtrr`, `intel/mtrr.c`) | Snapshots built by hand from SDM examples: `MTRRdefType.E=0` -> all UC; `FE=0` -> fixed ranges ignored; `MTRRCAP.FIX=0` -> fixed MSRs never read (I-F25); fixed-range index arithmetic at each boundary of the 11 fixed MSRs; variable ranges: `VCNT` 0..10, base/mask match at boundaries, non-contiguous mask, range ending at the top of the address space, overlap precedence (UC wins, WT beats WB, WP, then the rest as in the SDM); default type; **interval list**: uniformity query for a 2 MiB or 1 GiB span returns (uniform, type) or mixed; compared to a brute-force per-4 KiB evaluation for 2000 random snapshots over an 8 GiB space; a range reaching the top of a 2^48 map must finish within 100 ms (replaces the 10^9-call loop of `ept_2mb_uniform`, I-F25) | Brute-force per-page type function (verified correct by the Intel audit) |
| **Private host address space** (`host_as`: `hv_pt_build`) | Fake System PML4 with entries in 0x100..0x1FF: upper half copied verbatim (shared PDPT pointers equal); lower half empty; slot K and L are the first two zero System entries in 0x100..0x1FF; direct map: every RAM range rounded outward to 2 MiB maps `K_BASE+pa -> pa`, NX, RW, supervisor; MMIO not mapped; stack slots: guard page not present and a not-present page between CPUs; software walk proves every stack and direct-map address translates and every guard address does not; `hv_host_read_phys` bounds-check: inside range copies, partial overlap fails with zero-fill, above range fails; System PML4 with no free slots in 0x100..0x1FF -> `HV_ERR_NO_RESOURCES` | Independent software walker |
| **Policy: CPUID** (`cpuid_policy`) | Rule table: leaf 1 ECX[5] (VMX) cleared on Intel; `8000_0001` ECX[2] (SVM) cleared and Fn8000_000A zeroed on AMD (the exact AMD rule set is for the hiding document; the test pins whatever the table says); leaf 1 ECX[31] and `0x40000000..` range **unchanged** (no hypervisor-present edits, 03 s12.3); zero-extension of results; the channel leaf never appears in the rule table; the rule order is stable | Rule table (O2: every row has a test row) |
| **Policy: MSR** (`msr_policy`) | Allow-list pass; every index outside the allow-list -> `#GP(0)`; `IA32_FEATURE_CONTROL` shadow (locked, VMX off); `IA32_VMX_*` 0x480..0x491 -> `#GP`; AMD: `VM_CR` SVMDIS=1, `VM_HSAVE_PA` reads 0 and writes `#GP`, EFER shadow (SVME read as 0, SCE per shadow, write validation: reserved bits -> `#GP`, only the state-save value changes); synthetic MSRs 0x40000000..0x400000FF -> PASS with safe access; out-of-range indices (0x4000_xxxx outside the synthetic window, 0xC001_xxxx unknown) -> `#GP` | Rule table (O2) |
| **Policy: XSETBV** (`xsetbv_check`) | ECX != 0 -> `#GP`; bit 0 clear -> `#GP`; AVX without SSE; the AVX-512 trio must be all or none; bits above the CPUID.(0Dh,0) EDX:EAX mask; valid combinations pass (I-F11) | SDM XSETBV (memory) + audit list |
| **Hypercall validation** (`hc_check`, request: pure function split from `core/hypercall.c`) | Inputs `(eax_leaf, cpl, token_given, service, session_state)`. Order is fixed: leaf, CPL, token, service range, state. Leaf mismatch -> NATIVE. Leaf match with CPL != 0 -> NATIVE. CPL 0, wrong token -> NATIVE. Valid token, service out of range -> NATIVE. Valid token, service valid, state forbids it -> `HV_ERR_WRONG_STATE` to the caller. All NATIVE outcomes: the produced output registers equal what a fake native `cpuid` returned (marker values), so a sample cannot tell a failed call from an unimplemented leaf. Token compare examines all 8 bytes regardless of where they differ (instrumented comparator counts bytes). Leaf generation: always within 0x20000000..0x3FFFFFFF, upper 32 bits zero, never in the 0x40000000 window; 10^5 draws with a fake RNG. `signature(token, index)` differs per CPU index and per token; two sessions with different tokens give different signatures | 03 s10.1 |
| **Write-then-execute state machine** (`watch_sm`, `analysis/watch_sm.c`) | Table from 02 s3.3: states IDLE, ARMED, DIRTY, RELEASED, BUSY x accesses R, W, X x variants (eager, lazy) x scope (in, out) x group-stage. Every cell has an expected (action, new state, event emitted, flush requested). Specific cases: ARMED+W -> DIRTY, one `EV_PAGE_WRITE` for the first write of a generation only; DIRTY+X -> ARMED, one exec event, generation+1, snapshot requested; DIRTY+W and ARMED+X are stale (counted, retried, no event); watched page + R -> fatal `HV_FATAL_NP_UNRESOLVED`-class reason (cannot happen with R granted); unwatched PFN -> fatal; BUSY -> retry bounded by 100 ms of fake TSC then fatal; **ping-pong**: same-page writer and fetcher: the exec event is coalesced and the budget decremented; at zero the page becomes RELEASED with reason PINGPONG and one final snapshot; per-page `exit_budget` exhaustion; paging-structure access (qualification bits / NPF bit decode already done by the backend) releases the page with reason PAGING_STRUCTURE; **groups**: exec on a group page snapshots the page plus up to `snap_pages_per_event` dirty neighbours, increments `stage`, clears the dirty bitmap, flips only the faulting page to ARMED; second layer in the same pages yields stage+1; **livelock guard**: 16 identical consecutive faults pass, the 17th is `HV_FATAL_LIVELOCK`; the previous-fault memory resets on any different fault. Lazy mode: `baseline_hash` mismatch at exec -> `WRITE_UNSEEN`; content change with no write event -> `LOST_WRITE` | 02 s3.3 table; written by someone other than the implementer (O1) |
| **Watch-table concurrency** (`watch_mt`) | Deterministic interleaving explorer: two or three simulated CPUs each run one handler invocation on the same watch entry (and on two entries sharing a group); the macro `HV_CAS64` yields to a scheduler that enumerates **every** interleaving of the atomic points (bounded by a depth limit, small because handlers have a few atomics). Invariants after quiescence: `ctl` state equals one that is reachable by a serial order of the same operations; generation increments exactly once per DIRTY->ARMED; snapshot requested exactly once per exec event; PTE permission equals `permissions(state)` (the model PTE is a plain store; the test allows the transient violation only between the CAS and the store); no lost update of counters beyond the documented saturating behaviour. Control plane `BUSY` update interleaved with a root fault. Request: `analysis/watch.c` is PASSIVE+ROOT in 03; the lookup, CAS and table code must be PURE (10 Q1) | Serial-order model |
| **Event ring** (`ev_ring`, `core/ev_ring.c`) | Single producer, single consumer: empty, one, fill to capacity - reserve (normal records rejected, critical accepted), fill to capacity (everything rejected), drain, wrap-around many times; drop accounting: `dropped` increments per rejected record and the next accepted record is preceded by `EV_LOST{count}` that uses a reserve slot; `seq` strictly increasing per ring, gaps only at `EV_LOST`; CONT records (1..3) contiguous and either fully inserted or fully dropped; every byte of every record is written (ring memory prefilled with 0xA5; drained output contains no 0xA5, including pad fields: no uninitialised kernel byte reaches user mode); merge of N rings by `seq` is stable and sorted; `DRAIN(max)` honours `max*64 <= 1 MiB`; a consumer that stops reading never makes the producer block or loop. **Two-thread stress**: one producer thread, one consumer thread, 10^8 records, consumer checks order and absence of torn records (x86 TSO; MSVC; this is a stress test, not a proof) | 02 s9 |
| **Flight recorder** (`flight`, `core/flight.c`) | 1024-entry wrap, `head` index correct after wrap, 32-byte entries, `hv_flight()` never writes outside the allocation (ASan), record order recoverable from `head` | By construction |
| **Guest page walker** (`gva_walk`, `analysis/gva_walk.c`) | Fake physical memory with hand-built 4-level tables: 4 KiB, 2 MiB, 1 GiB mappings; U/S, W, NX accumulation across levels; not-present at each of the four levels returns a structured NOT_PRESENT with the level (never an error); non-canonical GVA; PCID bits 11:0 and bit 63 of CR3 masked; reserved bit set -> fault result; `read_phys` callback failing at each of the four reads -> propagated; PS bit set at PML4 -> reserved fault; a read crossing a page boundary is split correctly; LA57 request refused | Hand-built tables; SDM Vol 3 ch 4 (memory) |
| **SYSCALL/SYSRET emulation** (`emu_syscall`) | Written from the SDM/APM pseudocode, not from 02 s6.2. SYSCALL: `RCX = next RIP`, `R11 = RFLAGS`, `RIP = LSTAR`, `RFLAGS &= ~SFMASK` with RF cleared and bit 1 set, CPL 0, CS selector `STAR[47:32] & 0xFFFC`, SS `+8`, flat descriptor caches; non-canonical LSTAR handling. SYSRET64: non-canonical `RCX` -> `#GP(0)`; `RIP = RCX`; `RFLAGS = (R11 & mask) | 2`; CS `STAR[63:48]+16 | 3`, SS `+8 | 3`; compatibility-mode return; with `EFER.SCE=0` real hardware raises `#UD` and the emulator must be called only for exact byte matches `0F 05`, `0F 07`, `48 0F 07`: the byte matcher has its own cases including prefixes that must not match (`66 0F 05`, `F3 0F 05`: **unverified** what hardware does; the test pins the decision once made). Many random register states against a second, independently written reference model in the test file | SDM Vol 2 SYSCALL/SYSRET (memory) |
| **Orchestration** (`session`, `core/session.c`, `core/unload.c`, `core/vcpu.c`, `core/launch.c` with `tests/fake/fake_backend.c`) | See s2.4. START success for N = 1, 2, 3, 8, 64. Failure injected at each of START steps 1..8 on the first, a middle and the last CPU. Rollback leaves no allocation (plat counter back to zero), every fake CPU DISABLED/ABSENT, `session == PROBED`, `DriverUnload` restored. UNLOAD failure on CPU k yields `FAULTED`, memory retained (counter non-zero by design), `DriverUnload` still NULL, report names CPU k. Repeat START/STOP 1,000 times with counter and handle count flat. Concurrent START/STOP/arm from threads is serialised by `control_mutex` (user-mode mutex shim): no deadlock, no state tear, error codes as specified. START refused with `ALREADY_IN_USE`, `CET_ACTIVE`, `LA57_ACTIVE`, `LOCKED_OFF`, `FORCED_CONTROL`, `CPU_MISMATCH`, `CPU_COUNT_CHANGED`, `TOO_MANY_CPUS`: nothing allocated, nothing enabled. Liveness probe: a fake CPU that answers natively marks the CPU "already off" and the session `FAULTED` with no further hypercalls. Power: sleep callback during RUNNING stops, resume restarts from the saved config and re-arms; callback during STARTING/STOPPING waits for `control_mutex`. IOCTL validation (`ioctl.c` with a fake IRP shim): wrong abi version, short buffers, non-zero reserved, METHOD_BUFFERED aliasing (request copied before the reply is written) | 03 s5, s7, s9 |
| **Fatal path decision** (`fatal`, request: pure function `hv_fatal_build_image` in `core/fatal.c`) | From a synthetic crash record: the devirt image has `rip = hv_guest_fatal_thunk`, `cr3 = system_cr3`, `rsp` 16-byte aligned inside the fatal stack, `rflags = 2` (IF=0), `gs_base = kpcr_base`, GDT/IDT/TR as captured at launch, `rcx,rdx,r8,r9` = code, P1, P2, P3 and P4 on the stack per the x64 convention; P1 packing round trip (reason, cpu, state, vendor, session, version); recursion guard: a second entry for the same CPU selects the last-resort path; `fatal_cpus` count | 03 s11.2-11.3 |
| **Fingerprint compare** (`fingerprint`) | The "native-state diff" used by rungs R4, R6, R7: two fingerprints equal; each field changed alone is reported by name; fields allowed to differ (TSC, CR2, DR6 sticky bits, RFLAGS arithmetic flags) are ignored by an explicit allow-list | s5.2 field list |

### 2.4 Fake backend, fake machine, failure injection, scheduling points

`tests/fake/fake_backend.c` implements `HV_BACKEND_OPS` (03 s4.4) over a software model:

- **Fake CPU** per logical processor: state in the 03 s5.1 machine (`ABSENT..FAULTED`), a "virtualized" flag, a `generation` tag, a fake CPUID service that answers the channel exactly as 03 s10.1 (`PING`, `SYNC`, `UNLOAD` signatures) or natively when not virtualized, a fingerprint struct.
- **Failure injection**: a table `fail[step][cpu]` consulted by `probe_cpu`, `plan`, `global_create`, `cpu_create`, `cpu_enable`, `cpu_launch` (returns the injected status), the UNLOAD service (reports failure), the fake `PING` (answers wrong). Allocation failure: the plat shim fails the Nth allocation (`--fail-alloc N`), looped from 1 to the total count of allocations in a successful START, so **every** allocation failure branch is executed.
- **Use-after-free detection**: freed plat memory is poisoned (0xDD) and its address is recorded in a graveyard; the fake CPU's "exit" routine validates that every pointer it follows (`HV_VCPU`, host stack, NP root) is not in the graveyard. Freeing memory while a fake CPU is virtualized trips it. This is the user-mode image of 03 s7.5: "a leak is chosen over freeing memory a CPU may still exit into".
- **Scheduling points**: `HV_CAS64`/`HV_INC64` and a `HV_YIELD()` macro (no-op in the kernel build) call into a scheduler in the test build. Modes: `--sched=none`, `--sched=random --seed N`, `--sched=exhaustive --depth D`.
- **Contract suite** (owner T): one set of tests parameterised by a `HV_BACKEND_OPS*` that checks what a backend must satisfy without hardware: non-null mandatory ops; `plan()` is pure (same input, same output, no side effects: run twice, compare); `np_format` laws; `probe_cpu`-decode functions reject malformed capability words; `cpu_destroy` precondition. Run against the fake backend, then against `g_hv_ops_intel` and `g_hv_ops_amd` (their pure entries only). A backend owner's M0 acceptance is "contract suite green" (03 s14.2).

### 2.5 What user mode does not test, and where it moves

| Not testable in user mode | Covered by |
|---|---|
| `asm_hv_launch`, `asm_vmx_*`, `asm_svm_*`, root IDT stubs, devirtualize tails | Ladder R3-R7 (s5) |
| `cpu_launch` bodies (VMCS/VMCB programming), VM-entry/VMRUN checks | R4 |
| Exit decode against real hardware; vectoring re-injection | R5-R8 under load |
| Interrupt, NMI, IPI behaviour; `KeIpiGenericCall` with virtualized CPUs | R5, R7 |
| Memory types and MTRR effect | Intel bare metal only (s4.3) |
| Verifier interaction | R9 |
| Sleep/resume | R10 |
| Whether the kernel and user builds of PURE code behave identically | `/O2` + ASan runs and the ladder |

---

## 3. Static checks

All of these run on every push; "clean" means the gate in the last column, not "no output".

| Check | Command shape (existing flags kept) | Applies to | Must be clean |
|---|---|---|---|
| Compile warnings | `cl /W4 /WX` with the existing flag set (`/GS /Gy /Zi /sdl /Qspectre /guard:cf /ZH:SHA_256 /utf-8 /kernel`), `ml64 /W3 /WX`, `link /WX`. Matrix: free (`/O2 /DNDEBUG`), checked (`/Od /DDBG=1`), checked with `/DHV_TEST_HOOKS` | All manifest files. ROOT files: `/GS- /guard:cf-` (03 s6.5) | 0 warnings in all three configurations (the existing BRINGUP.md says `/O2` produces flow-analysis warnings that `/Od` cannot) |
| User-mode test build | `cl /W4 /WX /fsanitize=address` at `/Od` and `/O2` | PURE and HOSTABLE files and `tests/` | 0 warnings, 0 ASan reports |
| Microsoft code analysis | `cl /analyze /analyze:only /analyze:stacksize1024 /analyze:plugin <EspXEngine.dll> /analyze:plugin <WindowsPrefast.dll> /analyze:plugin <drivers.dll>` as in the current `VALIDATION.md`, with `DriverRecommendedRules.ruleset`; once with kit headers excluded (`/external:env:INCLUDE /external:W0 /analyze:external-`). ROOT files additionally `/analyze:stacksize512` so any frame over 512 bytes is flagged (host stack is 32 KiB, 03 s6.2) | All kernel-build files, ROOT strictest | 0 findings in `hv` sources. Each suppression is a one-line `#pragma warning(suppress: N)` with a comment naming the reason, and is listed in `tools/suppressions.txt`; the count is a tracked number that may only be raised by review |
| IRQL and annotation correctness | SAL on every control-plane function (`_IRQL_requires_max_`, `_Requires_lock_held_`, `_Acquires_lock_`, `_Must_inspect_result_` on `HV_STATUS` returns); rules C28118, C28121, C28159, C28167 (memory: IRQL rules in the WDK driver plug-in) are not suppressed | PASSIVE files | 0 |
| Root import check | `tools/check_root_imports.py`: `dumpbin /symbols` over every ROOT object; fails on any undefined external not on the allow-list (`hv_*` ROOT symbols, compiler intrinsics, `__security_*` must not appear because `/GS-`); fails on any `__imp_` symbol | ROOT objects | 0 |
| Section check | `dumpbin /headers` over the linked image and over ROOT objects: no code or data of ROOT reachable in `PAGE`, `INIT`, `PAGEDATA` sections; no section both writable and executable | image | 0 |
| Layering check | `tools/check_layering.py` (03 s3.1 rule 2): grep of include paths; `intel/` and `amd/` never include each other; PURE files include only the four allowed headers | all | 0 |
| Loop-bound check (proposal) | `tools/check_root_loops.py`: every `for`, `while`, `do` in ROOT files must carry a comment `/* bound: <expression or constant> */` on the same or previous line, and the bound must be a constant or a field limited by a constant asserted in the same function; asm loops (`rep`, `loop`, jumps backward) are listed and reviewed | ROOT files and ROOT asm | 0 unannotated. Reason: a hang in root on AMD (GIF=0) cannot be broken by NMI (s6.3), so unbounded loops in root must not exist |
| Layout check | s2.2 item 10 (golden file) and "no hand `EQU`" grep | headers, asm | 0 |
| Image properties | existing: `dumpbin /headers /imports /loadconfig` review: PE32+, native subsystem, dll characteristics 0x41E0, single import module `ntoskrnl.exe`, no exports, no section W+X, certificate directory present only after signing | linked `.sys` | as listed |
| CodeQL for Windows drivers | CodeQL CLI with the Windows driver supplemental query packs (memory; availability and applicability to this driver **unverified**) | PASSIVE files | Advisory until proven useful; any finding is triaged, not auto-gating |
| Static Driver Verifier (SDV) | SDV works through MSBuild on a driver project (memory), and `build.ps1` bypasses MSBuild: there is no `.vcxproj` today. Applicable at most to the control-plane shell (`driver.c`, `ioctl.c`, `session.c`, `power.c`), not to ROOT or asm, and whether SDV supports the installed toolset (VS 2022 17.14, WDK 10.0.26100.0) is **unverified** | control plane | **Not a gate.** Decision: create a throw-away `.vcxproj` that lists only the control-plane files and try it once, in a spike of at most half a day; keep it only if it produces useful, understandable results. Record the outcome in `VALIDATION.md` either way |
| Unresolved-marker inventory | `TODO(hv)` count (93 at the 2026-11-26 compile check, per the current `VALIDATION.md`); new marker format `TODO(hv:<owner>:<rung>)` | all | Count must be **zero** for any marker tagged with a rung already passed; total reported, not gated |
| Secrets / names | `release_check.py` (updated with the ABI move, 03 s3.4) | repo | as today |

**Warning levels are not evidence of correctness.** The compile and analysis results in the current `VALIDATION.md` coexisted with the first VMLAUNCH being fatal (I-F1, I-F2) and the VMCB offsets being wrong (A-F1). They are a floor, listed first because they are cheap.

---

## 4. Test environments

### 4.1 Environment rules

1. The hypervisor is loaded **only** in a lab VM or on a dedicated test machine with a disposable disk. Never on the development host. The development host runs Hyper-V as L0; START on it refuses by design (03 s12.1) and the refusal itself is test R2-c.
2. Every rung begins from a reverted checkpoint (s5.1).
3. Nothing in a lab VM holds credentials, personal data or a network route to anything valuable. The lab network is an isolated switch.
4. A lab VM is never moved by Live Migration, exported while running, or checkpointed while running (s4.2: **unverified** whether running checkpoints are supported with nested virtualization; the ladder does not depend on them).

### 4.2 AMD: Hyper-V guest with nested virtualization on the Ryzen 7 5800X host

Host: Windows 11 Pro with Hyper-V active, 32 GB RAM. Create at most one lab VM at a time with 8 GB static memory; leave the other VMs stopped.

The following PowerShell is **from memory and unverified against this host build**. The first thing R0 does is run it and note every cmdlet that errors; edit this document accordingly. Run in an elevated host PowerShell.

```powershell
# --- 1. variables ---
$name  = 'hvlab-amd'
$root  = 'D:\hvlab'                       # any path with 100 GB free; not the system drive if avoidable
$iso   = 'D:\iso\Win11_x64.iso'           # any Windows 11 x64 ISO the owner holds
New-Item -ItemType Directory -Force $root | Out-Null

# --- 2. isolated network: an Internal switch, not bridged to the LAN ---
if (-not (Get-VMSwitch -Name 'hvlab-int' -ErrorAction SilentlyContinue)) {
    New-VMSwitch -Name 'hvlab-int' -SwitchType Internal
}
# Give the host side of that switch a fixed address (used as the kernel-debug host IP below)
$ifIndex = (Get-NetAdapter | Where-Object Name -like '*hvlab-int*').ifIndex
New-NetIPAddress -InterfaceIndex $ifIndex -IPAddress 10.77.0.1 -PrefixLength 24

# --- 3. the VM: generation 2, static memory, no automatic checkpoints ---
New-VHD -Path "$root\$name.vhdx" -SizeBytes 80GB -Dynamic
New-VM -Name $name -Generation 2 -MemoryStartupBytes 8GB -VHDPath "$root\$name.vhdx" -SwitchName 'hvlab-int'
Set-VM  -Name $name -StaticMemory -AutomaticCheckpointsEnabled $false -CheckpointType Standard
Set-VMProcessor -VMName $name -Count 4 -ExposeVirtualizationExtensions $true
Add-VMDvdDrive  -VMName $name -Path $iso
Set-VMFirmware  -VMName $name -FirstBootDevice (Get-VMDvdDrive -VMName $name)
Enable-VMIntegrationService -VMName $name -Name 'Guest Service Interface'   # for Copy-VMFile

# Windows 11 setup wants Secure Boot + a TPM. Install with them on, then turn Secure Boot off (test signing needs it off).
Set-VMKeyProtector -VMName $name -NewLocalKeyProtector
Enable-VMTPM -VMName $name
Start-VM $name
```

After Windows is installed and updated, **inside the guest**, before the first checkpoint:

```powershell
# a. no BitLocker/device encryption (it will ask for a recovery key after the firmware change below)
manage-bde -status
manage-bde -off C:               # wait for decryption to finish

# b. no Hyper-V / VBS inside the guest: if the guest runs its own hypervisor, CR4.VMXE / EFER.SVME is already in use and START refuses (03 s12.1)
bcdedit /set hypervisorlaunchtype off
Disable-WindowsOptionalFeature -Online -NoRestart -FeatureName Microsoft-Hyper-V-All,VirtualMachinePlatform,HypervisorPlatform -ErrorAction SilentlyContinue
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 0 /f

# c. crash dumps that contain non-paged pool (the flight recorder and crash record live there): kernel dump or complete dump, not a minidump
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v CrashDumpEnabled /t REG_DWORD /d 2 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v AutoReboot       /t REG_DWORD /d 0 /f
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CrashControl" /v Overwrite        /t REG_DWORD /d 1 /f

# d. fixed IP on the lab switch
New-NetIPAddress -InterfaceAlias 'Ethernet' -IPAddress 10.77.0.2 -PrefixLength 24 -DefaultGateway 10.77.0.1

# e. kernel debugging over the network (primary) -- KDNET over the Hyper-V synthetic NIC works for generation 2 guests (memory; unverified on this build)
bcdedit /debug on
bcdedit /dbgsettings net hostip:10.77.0.1 port:50000      # prints the key; copy it to the host
# test signing last, after Secure Boot is off (host step below)
```

Back on the host:

```powershell
Stop-VM $name
Set-VMFirmware -VMName $name -EnableSecureBoot Off        # test signing and bcdedit testsigning need this
Start-VM $name
```

Inside the guest again: `bcdedit /set testsigning on`, reboot. On the host start the debugger: `windbg -k net:port=50000,key=<key>` (the 4-part key printed above). Install the lab's test certificate into the guest's `LocalMachine\Root` and `LocalMachine\TrustedPublisher` stores (a belt-and-braces step; whether test signing accepts a self-signed certificate without it is **unverified**, 01a notes the same doubt).

*Serial fallback if KDNET does not attach:* `Set-VMComPort -VMName $name -Number 1 -Path \\.\pipe\hvlab-amd` on the host, `bcdedit /dbgsettings serial debugport:1 baudrate:115200` in the guest, `windbg -k com:pipe,port=\\.\pipe\hvlab-amd,resets=0,reconnect` on the host (memory; whether generation 2 VMs expose the COM port is **unverified**).

**Checkpoints (revert points).** Standard checkpoints taken while the VM is **off** are a disk and configuration snapshot with no memory state (memory). That is what the ladder uses, because running checkpoints with nested virtualization are of uncertain support (**unverified**).

| Checkpoint | Contents | Taken |
|---|---|---|
| `s0-os` | OS installed and updated, guest steps a-e done, Secure Boot off, test signing on, debugger attached and verified, test certificate installed, `coreinfo`, `hvctl.exe` copied in, **no driver** | `Stop-VM; Checkpoint-VM -Name $name -SnapshotName s0-os` |
| `s1-driver` | `s0-os` + the driver service created (`sc create AletheiaHV type= kernel binPath= ... start= demand`) but not started, no driver binary | taken once after s0 |
| (none per rung) | Each rung starts from `s1-driver`, pushes the build under test with `Copy-VMFile -Name $name -SourcePath build\aletheia_hv.sys -DestinationPath C:\hv\ -FileSource Host -CreateFullPath` (Guest Service Interface), and runs. The driver binary is never baked into a checkpoint, so a stale driver can never be tested by mistake | |

Revert after every rung and every failure: `Stop-VM $name -TurnOff; Restore-VMCheckpoint -VMName $name -Name s1-driver -Confirm:$false; Start-VM $name`.

**VM variants** (processor count changes need the VM off): `Set-VMProcessor -VMName $name -Count N` for N = 1, 2, 4, 8. One vCPU makes "launch all processors" equal "launch one", which is the simplest first target (s5.3).

**Unverified Hyper-V facts the ladder depends on** (each is checked in R0 and the answer written into the lab record `docs/hv-lab-<date>.md`): that `-ExposeVirtualizationExtensions` is accepted on this AMD host and build; that the guest then sees SVM and NPT (`coreinfo -v` shows `SVM` and `NP`, memory); which of NRIPS, DecodeAssists, VMCB clean bits, Flush-by-ASID, Page1GB, VGIF, NASID the guest sees; that `VMMCALL` and `VMRUN` behave as 03 s12.3 assumes; that guest hibernate or sleep exists at all (`powercfg /a`).

### 4.3 Intel: what is needed, and what cannot be tested without it

No Intel machine is available (task facts; 01b N-10). Options, best first:

1. **A physical Intel PC with VT-x and EPT, booted from a native-boot differencing VHDX** (memory: `bcdboot` and a `.vhdx` parent plus child; revert by deleting the child and recreating it), Hyper-V role off, Windows 11, KDNET to a second machine over a supported Ethernet NIC (or serial). Gives real EPT, MTRRs, VPID, MTF, preemption timer, NMI behaviour, S3/S4. A hypervisor bug can corrupt memory the host did not intend; use a separate disposable disk and never attach the system drive of a machine that matters. **Only this option can produce an Intel bare-metal claim.**
2. **A cloud VM that exposes VT-x** (Azure: sizes documented as nested-virtualization capable, such as the Dv3/Ev3 families and later Intel families (memory; **verify against current Azure documentation**); the L0 is Hyper-V, as on the AMD host, which keeps nested behaviour comparable). Needs a "Standard" security type (no Trusted Launch / Secure Boot) so test signing can be enabled, KDNET from a second VM in the same virtual network or the serial console (memory; unverified), and snapshot discipline through disk snapshots of a stopped VM. Verify with `coreinfo -v` that `VMX` and `EPT` show.
3. **VMware Workstation or ESXi on a different Intel machine without Hyper-V** (`vhv.enable = "TRUE"` in the `.vmx`, memory), or **KVM** (`-cpu host,+vmx`). Not possible on the development host (VMware cannot expose extensions while Hyper-V is on).

What can be said about Intel without any of them: all of s2 (layouts, EPT format, MTRR, control composition against synthetic capability words, orchestration with the fake backend, SYSCALL emulation). What **cannot**: VMCS programming (an unknown number of VM-entry checks), `asm_vmx_*`, `vmlaunch` success, devirtualize tail incl. the TR busy-bit trick, EPT violation decode, MTF, vectoring re-injection, VMX-instruction `#UD`, forced-on controls on a real parent, VPID/INVVPID, exec-only EPT hooks, the field cache under a real parent, memory types for real MMIO/RAM maps.

What neither environment tests: SMM, INIT, `#MC`, real NMI storms, real PCI hot-add, S3 on AMD bare metal (no AMD bare-metal machine is available other than the development host, which runs Hyper-V; a dual boot with Hyper-V off is possible but **not** recommended on the owner's daily machine).

### 4.4 Test affordances the driver must have (request to owner C)

Compiled only when `HV_TEST_HOOKS` is defined (checked build). The free build rejects every one of them with `STATUS_NOT_SUPPORTED`; a QUERY flag reports whether hooks are compiled in, and `hvctl` refuses to run ladder rungs against a build that reports "hooks off" except R1 and R2-a.

| Affordance | Form | Used by |
|---|---|---|
| Stop START after step N | `HV_START_CONFIG.test.stop_after` in `{PROBE, PLAN, ALLOC, ENABLE, LAUNCH_CPU_SET}`; session ends in a state `TEST_HELD` that allows only QUERY, STOP, and the fingerprint IOCTL | R2, R3 |
| CPU subset | `test.cpu_mask` (64 bits per group): launch only those CPUs; others stay native. Arm calls are refused outside `RUNNING` (03 s5.6), so a partially launched machine cannot be used for analysis | R3, R4 |
| Nested paging off | `test.no_np` with CPUID as the only required intercept (milestone M1a, 03 s14.2). It bypasses the "nested paging required" rule of 03 s12.2 and is the reason this flag is hook-only | R4, R5 |
| Launch then immediately unload | `test.unload_immediately`: after `cpu_launch` returns, issue PING then UNLOAD on that CPU, verify signatures, run the fingerprint check | R4 |
| Fingerprint IOCTL | `IOCTL_HV_T_FINGERPRINT(cpu)`: runs `hv_fingerprint_capture` on that CPU (as guest, under affinity) and returns the struct (s5.2); also called automatically before START and after STOP when `test.fingerprint` is set | R3, R4, R6, R7 |
| Dump-CPU IOCTL | `IOCTL_HV_T_DUMP_CPU(cpu)`: returns the backend `crash_capture` of a running CPU without fatal (Intel: VMCS field set; AMD: VMCB) and the live flight recorder head. The hypervisor-true values (kd shows the guest view, s6.2) | R5, R8 |
| Allocation failure | `test.fail_alloc_n` (03: `HV_INJECT_FAIL_AT(n)`) | R2 |
| Step failure | `test.fail_step`, `test.fail_cpu`: make `cpu_enable`, `cpu_launch` or UNLOAD of that CPU return an error | R2, R6 |
| Force a CPU native behind the driver's back | `IOCTL_HV_T_FORCE_NATIVE(cpu)`: UNLOAD that CPU without changing session state (simulates a missed power transition) | R10 |
| Simulated sleep/resume | `IOCTL_HV_T_POWER(sleep|resume)`: runs the power-callback code path without an actual power transition | R10 |
| Fatal injection | `IOCTL_HV_T_INJECT_FATAL(reason)` for the reasons marked "inducible" in the table of s7.3; the next matching condition in root produces the real fatal path, or a synthetic exit condition does | s7.3 |
| Root stall injection | `test.root_stall_ms` for a chosen exit class: root spins (bounded) to exercise the watchdog (10 Q5) | s7.3 |
| Test context in the crash record | the active `test` flags are copied into `HV_CRASH_RECORD` | every dump |

---

## 5. Bring-up ladder

### 5.1 Procedure common to every rung

For each rung: revert to `s1-driver`; push the build under test; record the build id (SHA-256 of the `.sys`, build time, git state, `/analyze` result) into the rung log; attach the debugger; run the action; evaluate the observables **in the order listed**; classify the outcome with the table below; save artifacts under `D:\hvlab\runs\<date>\<rung>-<build>\`: the rung log, the `hvctl` output, the debugger transcript (`.logopen`), the dump if any; revert.

A rung passes only if **every** listed observable is true **and** the pass conditions in the "no unexplained" list hold.

**Outcome classes.**

| Class | What it is | What it means | Action |
|---|---|---|---|
| P | Pass | All observables true | record; proceed |
| E | Clean refusal | The driver refused with the expected named reason and the machine is unchanged (fingerprint equal) | pass if the rung expected it, else defect |
| H | HV bugcheck | `BUGCHECK_CODE = HV_BUGCHECK_CODE` (placeholder 0xA1E7A000, 03 s11.2) and a valid `HV_CRASH_RECORD` | **diagnosable**: decode (s6.3), fix, rerun |
| F | Foreign bugcheck while any CPU was virtualized | A Windows bugcheck code (0x7E, 0x1E, 0x3B, 0x50, 0xA, 0x133...) rather than ours | **defect class "root leaked or guest state corrupted"**: the design says this must not happen (03 s6.5, s11.3); decode as in s6.3, then also add a fatal check that would have caught it first |
| X | Hang | No progress; debugger cannot break in; VM CPU pegged | **defect class "silent loop"**: the design says this must not happen (03 A10). Collect per s6.4, revert |
| R | Reset / triple fault | VM resets or powers off with no dump | **defect class "silent loss"**: root fault path should have caught it. Collect Hyper-V event log and VM state (s6.4). Intel launch failures arrive as exit reasons and AMD guest triple faults as `SHUTDOWN` intercepts, both diagnosable (03 s11.3); only a triple fault in root or in the devirtualize tail can reset |
| W | Wrong result | No crash, an observable false (event missing, fingerprint differs, count wrong) | defect; add a unit test if the cause is in PURE code |

**"No unexplained" list** (all must hold at the end of every passing rung): no bugcheck; no `DbgPrintEx` error line from the driver; pool tag count (`!poolused` on the driver tag, or `poolmon` in the guest) equals the pre-rung baseline after STOP; `QUERY` reports session `PROBED` and every CPU `ABSENT`/`DISABLED` after STOP; fingerprint pre-START equals post-STOP (s5.2) for every CPU; Windows event log shows no new error from the driver.

### 5.2 The machine-state fingerprint

`hv_fingerprint_capture(cpu)` runs on the CPU under affinity at PASSIVE, as guest, and returns: CR0, CR4, EFER, PAT, `STAR`, `LSTAR`, `CSTAR`, `SFMASK`, `SYSENTER_CS/ESP/EIP`, `IA32_DEBUGCTL`, DR7, XCR0, GDTR base+limit, IDTR base+limit, selectors CS, SS, DS, ES, FS, GS, TR, LDTR, FS base, GS base, KernelGsBase, `IA32_FEATURE_CONTROL` (Intel), `CR4.VMXE` (Intel) or `EFER.SVME` and `VM_HSAVE_PA` (AMD) **read through a path that bypasses the guest shadows** (the Dump-CPU IOCTL path when virtualized; direct reads when native). Ignored by the comparison: TSC, CR2, DR6 sticky bits, RFLAGS arithmetic flags, CR3 (depends on the calling thread). Unit-tested in `fingerprint` (s2.3). This is what turns "unload worked" from a belief into a diff.

### 5.3 The rungs, AMD (Hyper-V nested guest, s4.2)

Order is fixed. One vCPU first (it removes inter-CPU effects), then 2, 4, 8 on rungs R5 and later. All AMD rungs run on a **checked** build first (`/Od /DDBG=1 /DHV_TEST_HOOKS`), then the free build repeats R1, R4-R7 only after the checked build passes (03 s11.5).

| Rung | Action | Expected observable | Failure vs success | Revert to |
|---|---|---|---|---|
| **R0 Environment** (no driver) | Build the lab (s4.2). Run `coreinfo -v`. Run `systeminfo`/`msinfo32`, `Get-CimInstance Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard`. `bcdedit /enum`. `powercfg /a`. Attach debugger, `.reload`, break in and continue 10 times | `SVM` and `NP` present; VBS not running (`SecurityServicesRunning` empty); `hypervisorlaunchtype Off`; test signing on; debugger attaches; Hyper-V guest integration services up. Record every cmdlet that errored and every feature bit visible, into `docs/hv-lab-<date>.md` | Failure: `Set-VMProcessor -ExposeVirtualizationExtensions` rejected, or no SVM in the guest. Then **nothing in this ladder can run**; the AMD test path is closed until that is solved. Report to the owner, do not work around | create `s0-os`, then `s1-driver` |
| **R1 Load, probe only** | Push the build. `sc start AletheiaHV`. Run `hvctl query --raw`. `sc stop`. Repeat load/unload 10 times, then once with Driver Verifier off | `sc start` succeeds. `QUERY`: abi version, vendor AMD, `parent_present=1`, `parent_kind=HYPERV` (policy default only), session `PROBED`, `HV_F_*` mask per CPU and the intersection, `maxphyaddr`, NASID, refusal mask (empty, because VBS is off). The mask matches the bits seen by `coreinfo` and the CPUID values read independently in the guest (a 20-line user-mode CPUID tool, owner T). **No** CR4/EFER change: fingerprint pre/post equal. `sc stop` succeeds (session is `PROBED`, `DriverUnload` set); pool tag count back to baseline. Save the raw probe JSON as `tests/data/caps/amd-hyperv-<date>.json` (feeds the `caps_replay` suite) | Success: all of the above. Failure: bugcheck at load (H/F), `sc start` error, QUERY values disagree with the independent CPUID read (W) | `s1-driver` |
| **R2 Refusals and rollback of the safe steps** | With hooks: (a) `START` with `stop_after=PROBE`, `PLAN`, `ALLOC`; (b) `fail_alloc_n` from 1 to N_alloc (loop in `hvctl`, one boot per 5-10 iterations is acceptable because nothing is virtualized); (c) enable VBS in the guest or run on the development host's own OS is not allowed, so (c) is instead: in the lab VM set `bcdedit /set hypervisorlaunchtype auto` (guest now runs Hyper-V as its own L1: **EFER.SVME already set**), reboot, `START`; then set it back to off; (d) `test.fail_step` at each START step before any CPU is enabled | (a) states reached, `STOP` returns to `PROBED`. (b) every START returns `HV_ERR_NO_RESOURCES` (or the injected status), pool tag count baseline after each, session `PROBED`. (c) `START` -> `HV_ERR_ALREADY_IN_USE`, report names SVME; machine unchanged. (d) clean status naming the step | Failure: any residual allocation, any state other than `PROBED`, START proceeding when SVME is set (H/F/W) | `s1-driver` (and `s0-os` settings restored for (c)) |
| **R3 Enable the extension on one CPU, then disable** | Hooks: `stop_after=ENABLE`, `cpu_mask` = one CPU; then `STOP`. In `TEST_HELD` read the **real** registers with the debugger on that CPU (`~Ns` then `rdmsr c0000080`, `rdmsr c0010117`; memory for the MSR numbers: EFER C000_0080, VM_HSAVE_PA C001_0117) and via the fingerprint IOCTL. Then STOP. Loop: each CPU index in turn, then 100 times on CPU 0 | While held: `EFER.SVME=1`; `VM_HSAVE_PA` = the physical address in the report; guest still runs normally (no exits happen: nothing is launched). After STOP: `SVME=0`, `VM_HSAVE_PA=0`; fingerprint equal; pool baseline | Failure: `#GP`/`#UD` bugcheck at enable (the extension was exposed but does not work: closes AMD), `SVME` stays set after STOP (disable bug), HSAVE not zero, a CPU in the loop leaves state behind (W/H) | `s1-driver` |
| **R4 Launch one CPU, immediately devirtualize** | Hooks: `no_np`, `cpu_mask` = CPU 0 (vCPU count 1 on the first pass), `unload_immediately`, `fingerprint`. Then the same on the last CPU, then a middle CPU (vCPU count 4). Then with `no_np` off (identity tree, M1b) | `cpu_launch` returns once, as guest: `hv_cpu_launch` returns `HV_OK` with `v->state = RUNNING`. `PING` returns the signature `signature(token, index)` in `EAX:EDX`. `UNLOAD` returns the signature and the CPU is native again. **Fingerprint equal.** Flight recorder shows the launch exit sequence (CPUID PING, CPUID UNLOAD) and nothing else. Host stack watermark reported (checked build). Failure injection: `fail_step=LAUNCH` returns the injected status, CPU `DISABLED`, state unchanged | Failure H: abort-launch fatal reason with VMCB dump (`SVM_EXIT_INVALID`, first VMRUN fails: decode with the VMCB copy and consistency checks, s6.3). Failure F: bugcheck while the guest is "us" with the stub epilogue wrong. Failure X: stuck in the host entry loop. Failure R: triple fault in root | `s1-driver` |
| **R5 Launch all processors and idle** | Normal `START` (no stop-after), `no_np` first, then identity nested paging. Leave idle 10 minutes with the debugger attached and the guest otherwise quiet; then 30 minutes under load (`diskspd`-style disk copy, a PowerShell busy loop on every vCPU, file copy over the lab switch, `ping -t`). Periodically: `hvctl query`, `hvctl ping --all`, Dump-CPU. vCPU = 1, then 2, 4, 8 | `START` returns success and a report with every CPU `RUNNING`. `PING` on every CPU returns the right signature. `fatal_cpus == 0`. `seen_np_epoch == np_epoch` on all CPUs. Exit counters grow; exit classes seen are only the expected ones (CPUID, MSR, and any foreign hypercall or synthetic-MSR counts, which 03 s12.3 requires to be recorded: **record them**; a non-zero count of an unhandled class is a defect). No livelock-guard hits. The guest remains responsive (keyboard, network, `Get-Date` monotonic, timers) | Failure: any bugcheck (H/F), unresponsive (X: break in via `Debug-VM -InjectNonMaskableInterrupt`; if root is not hung the guest NMI handler responds, s6.4), time jumps or timer drift (W: TSC/timer passthrough) | `s1-driver` |
| **R6 Unload** | `STOP` after R5, with the nested tree active. Then `sc stop AletheiaHV`. Also: `sc stop` **while RUNNING** (must be refused: `DriverUnload` is NULL, 03 s9.4), STOP while an IOCTL is pending, STOP from a second handle (refused: only the owner handle) | Per-CPU UNLOAD signatures in order; every CPU native; fingerprint equal on every CPU; `QUERY` shows `PROBED`; `DriverUnload` restored; pool baseline; **no** CPU executes a VMRUN afterwards (flight counters stop). `sc stop` while RUNNING returns an error (the exact status is **unverified**, 03 s14.3 #9) and the machine keeps running | Failure: STOP hang (X), `FAULTED` (UNLOAD signature wrong or missing on a CPU: decode which), unload frees memory a CPU still uses (F, caught by the use-after-free test in the fake backend first) | `s1-driver` |
| **R7 Repeated start/stop** | A host-side script loops: START; PING all; STOP; compare fingerprint; compare pool; N = 10, then 100, then 1,000 cycles at 4 vCPUs; interleave 1 in 10 cycles with a client that exits after START with `HVS_KEEP_ON_CLOSE` (host-CR3 independence, I-F3/A-F7d) and with a client that exits without it (cleanup stops the session). Log wall time per cycle | Every cycle passes; pool and handle counts flat (slope zero over the last 500 cycles); no memory growth in `!vm`/`Get-Process System`; per-cycle time stable; **a client exiting after START does not crash the machine** and the session keeps running for 10 minutes with `KEEP_ON_CLOSE` | Failure: slow leak (W), crash after the client exits (F/H: root running on a freed CR3: should be impossible, 03 s6.1), a cycle that returns `FAULTED` | `s1-driver` |
| **R8 A single watched page** (needs M2 pieces: scope, arm, drain, snapshot) | `hvtest.exe` (new, owner T) allocates one private page, writes a known pattern, tells `hvctl` its PID and the page VA; `hvctl` resolves and arms it (eager variant); the process then (1) reads, (2) writes, (3) copies code bytes and executes them from the page, (4) exits. Repeat with the write on one CPU and the execution on another (affinity). Repeat in lazy mode. Repeat with the process killed while armed | Events in `seq` order: `EV_SCOPE ADD`, one `EV_PAGE_WRITE` (first write only; writer RIP inside `hvtest`), one `EV_PAGE_EXEC_AFTER_WRITE` (GLA equals the page address, snapshot hash equals the hash `hvtest` computed of what it executed), then `EV_SCOPE ZOMBIE/REMOVE` and `EV_PAGE_RELEASED` at exit. Read produced no event. Cross-CPU: both events appear (the whole point of the shared tree, I-F14/A-F17). Killed while armed: all watches released, no stale PFN left armed (`QUERY` watch count 0), pool baseline. Spurious-fault counter is reported and small | Failure: write never completes (the I-F13 livelock): livelock guard must make it **H** (`HV_FATAL_LIVELOCK`), never X. Missing event (W). Event on a CPU other than the writer missing (W: cross-CPU visibility). Event count above expectation (the page was shared: expected only for image pages, not for a private page) | `s1-driver` |
| **R9 Driver Verifier on** | `verifier /standard /driver aletheia_hv.sys`, then add the extra checks: special pool, force IRQL checking, low resources simulation, deadlock detection, security checks, DDI compliance checking (the exact `/flags` bit value for "standard plus these" is read from `verifier /?` on the lab guest, not assumed). Reboot. Repeat **R1, R2, R3, R4, R5 (10 min), R6, R7 (100 cycles), R8**. Then run R2 again with "low resources simulation" at its aggressive setting so allocation failures occur at random inside START and arm | No Verifier bugcheck (0xC4, 0xC9, 0xD6, 0xC1, 0xC5, 0xE6 families, memory); no `!verifier` violations; pool tracking shows zero outstanding allocations of the driver after `sc stop`; under low-resources simulation every START either succeeds or fails cleanly and **rolls back**; no `FAULTED` from an allocation failure | Failure: any Verifier stop. Decode with `!analyze -v`, `!verifier 3`, `!verifier 0x80 <addr>`. A Verifier stop **inside a ROOT file** is a design violation (root has no imports) and means a PASSIVE object leaked into the exit path | `s1-driver` with verifier cleared (`verifier /reset`) |
| **R10 Sleep and resume** | First `powercfg /a` (R0). If the guest offers hibernate: with a session RUNNING (`KEEP_ON_CLOSE`), hibernate and resume; else use the hooks: `IOCTL_HV_T_POWER(sleep)` / `(resume)` and `IOCTL_HV_T_FORCE_NATIVE(cpu)` (missed-callback simulation, I-F21). Also Hyper-V `Save-VM`/`Restore-VM` of a VM with **no** session (must work), then with a session (expected unsupported, record the result) | Real hibernate (if available): session `SUSPENDED` then `RUNNING` with the watches re-armed from the saved configuration (re-resolved GPAs); every CPU PING signature after resume. Simulated: same. `FORCE_NATIVE`: next control-plane call performs the liveness probe, marks that CPU "already off", session `FAULTED`, **no** `VMMCALL`/`CPUID`-channel instruction issued afterwards (the flight recorder of the other CPUs shows no further calls from that thread) | Failure: `#UD` or fatal from a hypercall on a native CPU (F), `FAULTED` after a clean resume (W) | `s1-driver` |
| **R11 Write-then-execute canary** (needs M2) | `hvctl run-canary`: runs `test-corpus/canary` (`aletheia_canary.exe`, built with `cargo build --release`) under a session scoped to its PID, drains the log, feeds it to the workbench converter. Requires the canary to stop between steps, see below | See "Canary" below | See below | `s1-driver` |

**Reviewer: rungs added by the senior review (AMD ladder; the Intel ladder takes the same rows with `VMCALL` for `VMMCALL`).** They sit between the rungs named in their id and are gates like the others. All statements about Hyper-V cmdlets and bugcheck codes are from memory.

| Rung | Action | Expected observable | Failure means | Revert to |
|---|---|---|---|---|
| **R4a First-entry forensics** | During R4, with the test hook `dump_cpu`: read in root, once, the live CR0, CR3, CR4, EFER, GDTR, IDTR, TR selector, GS base and RSP, and the top-of-IST magic words | CR0.TS = CR0.EM = 0; CR3 = private PML4 PA; GDTR/IDTR = private tables; RSP inside the slot-L alias (lower-half address); three IST magics intact; `launch_phase` = last step | Any mismatch is a launch-protocol defect; do not go to R5 | `s1-driver` |
| **R4b Analyzer exits** | START from `hvctl`, kill `hvctl` (with `KEEP_ON_CLOSE`), run 5 minutes of process churn so the dead process's page tables are reused, then PING every CPU and STOP from a new process | PING and UNLOAD signatures correct | Host CR3 still depends on a user process (I-F3, A-F7d). R7 repeats this at volume; this rung exists so the first proof does not wait for R7 | `s1-driver` |
| **R5a Enlightenment accounting** | During R5 at 1, 2, 4 vCPUs: record DIAG counters for forwarded hypercalls by call code, synthetic-MSR exits by index, foreign-hypercall `#UD` injections (CPL 3) | Non-zero forwarded counts with zero root faults; Windows timers, IPIs and the clock keep running (compare `w32tm /stripchart` or a simple wall-clock drift check against the host over 10 minutes, under 1 s drift) | A root `#UD`/`#GP` at the forwarded instruction: the parent does not accept hypercalls from L1 host mode (03 §12.3); stop and decide. Clock drift or stuck IPIs: synthetic timer or SynIC state is not following the vCPU into L2 | `s1-driver` |
| **R5b Guest TLB-flush integrity** | 2 and 4 vCPUs, 30 minutes: many threads doing `VirtualAlloc`/`VirtualProtect`/`VirtualFree`, mapped-file churn, thread migration; Driver Verifier special pool on a stress driver or on all drivers for this run. Nested paging still off for the first pass, then on | No bugcheck; flush call codes present in the forwarded counts | 0x50/0x1A/0x139/0xC4-class bugchecks with nested paging off point at stale L2 translations after a forwarded flush hypercall. Root cannot make other processors flush synchronously (it has no IPI), so there is no in-design fix; the fallback is to support one vCPU only under that parent and to state it as a limit | `s1-driver` |
| **R6a NMI in the transition windows** | Host script: `Debug-VM -InjectNonMaskableInterrupt` at random 50 to 500 ms intervals while the guest runs 200 START/STOP cycles (guest configured so an NMI does not bugcheck: `NMICrashDump` off) | No bugcheck; `root_nmi` + `root_nmi_unreplayed` + guest NMI count add up to the number injected, within the documented drop allowance of 03 §13.3 | A corrupted KPCR or a fault in the NMI stub: the stub still uses GS, or the IST layout is wrong (03 §6.3 as corrected) | `s1-driver` |
| **R-fatal-0 Dump from the fatal path** | Before the full R-fatal matrix, and as early as R4: test hook `fatal_inject(ASSERT)` on CPU 0 with 1 vCPU, then on a non-boot CPU with 4, with the guest in a user-mode loop on that CPU | A bugcheck with `HV_BUGCHECK_CODE`, P1..P4 as specified, a complete kernel dump on disk after reboot, `!analyze` stack unwinding through `hv_guest_fatal_thunk`, crash record readable by `hvdump.js` | No dump or a second bugcheck inside the dump path: the prepared guest context is wrong (stack size, GS base, IRQL, CR3). The "diagnosable bugcheck" claim is not met until this passes | `s1-driver` |

**Canary (R11) in detail.**

The canary (`test-corpus/canary/src/main.rs`) calls `VirtualAlloc` for one 4 KiB `PAGE_EXECUTE_READWRITE` page, copies `48 31 C0 C3` (`xor rax,rax; ret`) into it, jumps to it, then `VirtualFree`s and exits. It prints a banner (`[ALETHEIA_TEST_CANARY] ...`) at each step. It does not print the address and does not pause, and the whole run takes microseconds, so a harness **cannot arm the page between allocation and write**: the page does not exist before step 1 and the copy happens right after step 2's banner. Without a change, R11 cannot be done deterministically. **Request (10 Q7): add a harness mode to the canary** (environment variable `ALETHEIA_CANARY_PAUSE=1`): print the region address after allocation, then block on a line of stdin before step 2, and again before step 3. The default behaviour (no pause) stays as it is, so existing detector tests are unaffected. Until then R11 is "blocked", not "passed". I have not edited the canary.

The harness: `hvctl run-canary` starts the process with the pause variable and stdout/stdin pipes, reads the address line, selects the target by PID, arms the page (eager, group of one), then writes a line to release step 2, waits for the arm events, releases step 3.

Expected, in `seq` order, on both vendors:
1. `EV_SESSION`/`EV_SCOPE ADD` (pid, cr3).
2. `EV_PAGE_WRITE`: gpa of the page, gla = the printed address, writer RIP inside the canary image (the `memcpy` it uses; the exact module is not asserted), `cpl = 3`, generation 0.
3. `EV_PAGE_EXEC_AFTER_WRITE`: same gpa, gla = the printed address (first fetched address equals the page start), generation 0, stage 0, snapshot slot valid. Snapshot bytes 0..3 = `48 31 C0 C3`; the remaining 4092 bytes zero (page freshly committed); snapshot hash equals the hash of the same page read afterwards with `READ_VA` before `VirtualFree`.
4. `EV_SCOPE ZOMBIE`/`REMOVE` at exit, `EV_PAGE_RELEASED` (reason PROCESS_EXIT) if the page was still armed when the process exited.
Exactly one of each of 2 and 3; no `EV_LOST`; zero events from other CPUs' processes; no bugcheck; `STOP` clean; fingerprint equal.

The workbench converter then turns the drained binary into its trace format; success is: the converter accepts it without unknown-type errors, and the dynamic detectors the canary's README says should fire (`PAGE_EXECUTE_READWRITE`, memcpy-then-execute) fire from the hypervisor-sourced events. The golden binary log from the first passing run is stored under `tests/data/golden/canary-<vendor>.bin` and replayed by the converter's own tests in user mode from then on. (I have not read the workbench's trace schema; the mapping is owned by the workbench side, 02 s9.1.)

Additional unpacker corpus (owner T, new): `test-corpus/unpackers/` with a **two-layer** packer (layer 2 is decoded into a buffer layer 1 allocated), a **same-page decryptor** (writer and executor in one page: ping-pong budget), a **multi-threaded** unpacker (write on thread A, execute on thread B on a different CPU), a **DMA-like** write (page filled by `ReadFile` with `FILE_FLAG_NO_BUFFERING`: `WRITE_UNSEEN`), and a copy-on-write case. These are the 02 s13 stage 2 acceptance programs. Each ships with an expected-event description next to it.

**Later rungs** (acceptance defined in 02 s13; the test program and the expected events are written when the stage is designed): R12 syscall trace (compare with an independent user-mode trace of the same program; SCE invariant over a context-switch storm), R13 hooks (self-checksum of a hooked function passes while the hook fires; Tier 2 only where the single-step primitive exists, Intel in v1, D6), R14 memory-access trace (against an instrumented reference), R15 driver trace (against the project's own sample driver's known IOCTL sequence), R16 hide checks (s5.5).

### 5.4 The rungs, Intel

The ladder is **the same sequence** with these substitutions. It cannot start until an Intel environment exists (s4.3).

| Rung | Difference |
|---|---|
| R0 | `coreinfo -v` shows `VMX` and `EPT`; also `VPID`/`UG` if listed. In a nested environment, whether the parent exposes VMCS shadowing, MTF, preemption timer, exec-only EPT, 1 GiB EPT pages, INVVPID types is recorded (01b says unknown; each result changes the plan, not the code) |
| R1 | QUERY: vendor Intel, `forced_on` per group, `IA32_VMX_BASIC[55]`, MAXPHYADDR, EPT/VPID capability word. Golden snapshot `tests/data/caps/intel-<env>-<date>.json` |
| R2 | (c) is `CR4.VMXE` already set by a guest Hyper-V (`hypervisorlaunchtype auto`) -> `HV_ERR_ALREADY_IN_USE`. Add: START with `IA32_FEATURE_CONTROL` locked-off (only on bare metal or an environment that exposes it) -> `HV_ERR_VMX_LOCKED_OFF`; START on a parent that forces a control the table lists as "unsupported" -> `HV_ERR_FORCED_CONTROL` naming it |
| R3 | `CR4.VMXE=1`, VMXON region active. Observe with `r cr4` (real, not yet launched) and `IA32_VMX_BASIC` revision. After STOP `CR4.VMXE` equals its pre-value (`vmxe_was_set_by_us`, I-F23), `VMCLEAR`/`VMXOFF` succeeded |
| R4 | The first VMLAUNCH. On failure read `VM-instruction error` from the crash record. Common entry-check failures (SDM Vol 3 ch 26 list, memory): invalid control field (error 7), invalid host-state field (8), invalid guest state (VM-entry failure exit reason 33, qualification names the check). A VM-entry failure arrives as the abort-launch rule in 03 s7.5 and must return `HV_ERR_VMLAUNCH` with the error number. Devirtualize tail: TR busy-bit trick (`ltr`), `CR4.VMXE`, GDTR/IDTR limits, DR7, DEBUGCTL, EFER, TLB: all in the fingerprint |
| R5 | Plus: exit-reason histogram; no exit class outside the table in 03 s8.8; `VMCS` field-cache hit statistics (nested cost, 03 s12.4); EPT misconfiguration is fatal and records the walked entries |
| R8 | EPT violation decode (qualification bits, `GUEST_PHYSICAL_ADDR`, GLA validity, NMI-unblock bit 12, I-F17), RX/RW flip, INVEPT single-context, cross-CPU epoch |
| R10 | Real S3/S4 are possible on bare metal; `FORCE_NATIVE` as above |
| extra | Memory-type test on bare metal: a page that the BIOS maps UC/WC via MTRR (for example the frame buffer region on a machine with integrated graphics) is read and written through the guest before and after START and results compared (catches wrong EPT memory types, a class of error user-mode tests can only check arithmetically) |

### 5.5 Hide checks (requirement 5, best effort, R16)

A user-mode program `hvhide-probe.exe` (owner T) prints: `CPUID.1:ECX[31]`, `ECX[5]` (VMX), `8000_0001:ECX[2]` (SVM), leaves `0x40000000..0x40000010`, `IA32_FEATURE_CONTROL`/`VM_CR`/`EFER` where readable (via the driver's own test IOCTL, since ring 3 cannot `rdmsr`), the result of `VMCALL`/`VMMCALL` from ring 3 under SEH (expected `#UD`), the channel CPUID leaf with a wrong token (expected native data identical to an unimplemented leaf's data on the same machine), `RDTSC` delta around `CPUID` repeated 10^5 times. It runs once without the HV and once with, in the lab. Expected differences are exactly the table in 02 s10.2 (VMX/SVM bits, leaf 1 bit 31 unchanged, hypervisor leaves unchanged); any other difference is a defect; the timing delta is recorded, not asserted (02 s10.2 says only the TSC is corrected). The result is a table in the lab record, labelled "best-effort; the sample sees the L0 hypervisor regardless".

---

## 6. Diagnostics

### 6.1 What a bugcheck must record

03 s11.2-11.4 defines the mechanism. This list is the acceptance content for "diagnosable".

1. **Bugcheck code and parameters** (03 s11.2): `HV_BUGCHECK_CODE`; P1 packs reason (bits 0-15), cpu index (16-31), `HV_CPU` state (32-39), vendor (40-47), session (48-55), version (56-63); P2 guest RIP; P3 backend code (Intel exit reason word and VM-instruction error; AMD exit code and `exit_intinfo` flag); P4 kernel VA of that CPU's `HV_CRASH_RECORD`. Every `HV_FATAL_*` reason in 03 s11.2 appears in a table `hv_fatal_names[]` so a debugger script can print the name.
2. **`HV_CRASH_RECORD`** (03 s11.4): magic, reason, cpu, tsc, p1..p3, all GPRs, RIP, RSP, RFLAGS, CR0, CR2, CR3, CR4, EFER, exit raw words, vendor block (Intel: VMCS field set; AMD: first 0x100 bytes of the control area plus the whole state-save area), stats snapshot, flight head index.
3. **Flight recorders of every CPU**, not only the failing one: they are in the dump because they are in non-paged pool (kernel or complete dump, s4.2 step c) and reachable from `g_hv.vcpus[]`.
4. **Intel VMCS field set** must at least contain: exit reason, exit qualification, guest-physical and guest-linear address, VM-exit instruction length and information, IDT-vectoring information and error code, VM-exit interruption information and error code, VM-instruction error, guest RIP/RSP/RFLAGS, CR0/CR3/CR4 and their shadows and masks, guest interruptibility, activity state, pending debug exceptions, all guest segment selectors, bases, limits and access rights, entry interruption information, and the **actual** pin, primary, secondary, exit and entry control words as programmed, EPTP, VPID, MSR bitmap address, exception bitmap, TSC offset, host CR3/RSP/RIP. For a VM-entry failure also the failing check's qualification.
5. **AMD VMCB**: the full control area (the first 0x400 bytes; at least the first 0x100 plus `exit_code`, `exit_info_1/2`, `exit_int_info`, `nrip`, `event_inj`, `n_cr3`, `tlb_control`, ASID, intercept words) and the whole state-save area.
6. **Session context**: `HV_GLOBAL` header (state, epochs, plan, watch-table header counts), `HV_REPORT`, `np.coverage_bytes`, `host_cr3`, `system_cr3`.
7. **Build identity**: image timestamp or hash id, `HV_ABI_VERSION`, `HV_BACKEND_ABI`.
8. **Test context**: the active `test` flags (s4.4). A dump taken during an injected fatal must say so.
9. **Assert identity**: for `HV_FATAL_ASSERT` both line number and a file id from the manifest (03 passes only `__LINE__`; 10 Q8).

**Tests of this list** (`fatal` suite and rung R-fatal in s7.3): unit test that every field of the crash record is non-zero after a synthetic fatal; in the lab, for each injected reason, a script verifies the dump decodes with the debugger script (s6.3) and that fields 1-9 are populated.

### 6.2 What the debugger shows and does not show once launched

Once a CPU is virtualized, the Windows kernel debugger executes inside the guest, so register and MSR reads go through our policy. `r cr4`, `rdmsr`, `.cpuid` and `!pcr` show the **guest view**: on Intel `CR4.VMXE` reads 0 through the shadow; on AMD `EFER.SVME` reads 0 through the EFER shadow; `rdmsr` of an MSR outside the allow-list returns an error because we inject `#GP`. The hypervisor-true values are in the crash record, in `IOCTL_HV_T_DUMP_CPU`, and in the `g_hv`/`HV_VCPU` structures. Therefore rung R3 (extension enabled, not yet launched) can use the debugger for true values and rungs R4 onward cannot. Say this in every rung record where it matters.

### 6.3 Reading a dump or a live debugger

Symbols: keep `aletheia_hv.pdb` with the build id of every tested binary (the existing `.gitignore` ignores `*.pdb`; the lab archive keeps them). The commands below are indicative of WinDbg usage (memory; syntax of `dx` expressions and exact type names **unverified** until the types exist, M0). `tools/hvdump.js` (owner T) wraps them as a WinDbg JavaScript extension: `!hvdump` prints everything in this section.

```
.symfix; .sympath+ D:\hvlab\symbols; .reload /f aletheia_hv.sys
!analyze -v                                   ; bugcheck code and P1..P4
.bugcheck                                     ; the same four parameters, raw
? (P1 & 0xffff)                               ; reason number; table: dx aletheia_hv!hv_fatal_names
? ((P1 >> 16) & 0xffff)                       ; cpu index
dt aletheia_hv!_HV_CRASH_RECORD P4            ; the failing CPU's record
dx -r2 ((aletheia_hv!HV_GLOBAL*)&aletheia_hv!g_hv)->vcpus        ; every CPU's HV_VCPU
dx -g ((aletheia_hv!HV_VCPU*)<ptr>)->flight   ; flight recorder of one CPU, last 1024 exits
dt aletheia_hv!_HV_EXIT <ptr>.exit            ; last decoded exit
dt aletheia_hv!_HV_DEVIRT_IMAGE <ptr>.devirt  ; what the tail was about to restore
.enumtag                                      ; secondary dump data from the bugcheck callback (usage unverified)
```

Procedure for a **diagnosable fatal (class H)**:
1. `!analyze -v`; decode reason, CPU, vendor, state, session from P1.
2. Print the failing CPU's `HV_CRASH_RECORD` and the vendor block. For an Intel entry failure compare the guest-state fields with the checks of SDM Vol 3 ch 26 (memory; the failing qualification names the area); for AMD `SVM_EXIT_INVALID` run the VMRUN consistency list in APM 15.5.1 (memory): EFER.SVME=1, CR0 CD/NW, CR3 MBZ bits, CR4 MBZ, EFER/CR0/CR4 long-mode consistency, CS.L and CS.D, ASID 0 or above NASID, VMRUN intercept clear, MSRPM/IOPM/n_cr3 addresses valid, DR6/DR7 upper bits.
3. Print the last 32 flight records of that CPU, then of every other CPU (what were they doing; a second CPU in a livelock shows as repeated records).
4. `dt` the `HV_DEVIRT_IMAGE` the failing CPU prepared: the safe guest context should show `rip = hv_guest_fatal_thunk`, `cr3 = system_cr3`.
5. Determine the rung and test context (field 8) and whether the same fault appears in the unit tests as an unproven path; add the case.

Procedure for a **foreign bugcheck (class F)** while the session was not `PROBED`:
1. `dt aletheia_hv!g_hv session` and `vcpus`. Which CPUs were `RUNNING`? What did each flight recorder do last? Is `fatal_cpus` non-zero?
2. `!analyze -v` for the faulting stack. If the stack passes through our driver (`kb`, `!thread`), check IRQL (`!irql`), the module (`lm m aletheia_hv`), and whether the code is a PASSIVE file running at the wrong IRQL or a ROOT file that called out.
3. If the fault is in Windows code with no HV frame, suspect guest state corruption by an exit (bad RIP advance, lost event, XMM/MXCSR, a wrong register restored). Check the flight records for the last exits on that CPU before the bugcheck (their `rip` and `cls`).
4. Add a root-side check that would have raised an HV fatal at the first inconsistency (03 s8.9) and a unit or fake-backend test.

### 6.4 Hangs and resets

- **Guest hang, root not involved** (the guest CPUs execute, Windows is wedged): debugger break-in (Ctrl+Break in WinDbg) works if some CPU takes the debug IPI; if it does not, use the host: `Debug-VM -VMName $name -InjectNonMaskableInterrupt` (memory) and configure the guest to bugcheck on NMI (`bcdedit /set nmi...` is not required; Windows treats an unhandled NMI as bugcheck 0x80 `NMI_HARDWARE_FAILURE` (memory)). Then analyse as a normal dump; `g_hv` and the flight recorders are in it.
- **A CPU stuck in root** (class X proper). **Intel**: an NMI reaching root goes to the private IDT NMI stub and is only counted (03 s6.3), so the NMI trick above produces no dump. **AMD**: with GIF=0 an NMI is held pending and cannot break root. The design therefore needs a guard: (a) the loop-bound check in s3, (b) an NMI-based watchdog on Intel (10 Q5), (c) acceptance rule "no X outcome in any rung; every X is a P1 defect", (d) a fallback of capturing VM memory from the host: standard checkpoint of the hung running VM (memory) and converting it to a dump with Hyper-V's saved-state dump tooling (name and availability **unverified**). Do not rely on (d); keep the root code bounded instead.
- **Reset or power-off without a dump** (class R): in the Hyper-V host's event log (`Microsoft-Windows-Hyper-V-Worker-Admin`, memory) look for a virtual-processor fatal error or a triple fault; note the time. Record the last flight records are lost (the record lives in guest RAM, which the reset cleared). Reproduce with a **checked** build with `no_np` and `cpu_mask` narrowed until the faulting rung is found; then add `HV_ASSERT`s on the path.
- **The bugcheck did not produce a dump** (the open question of 03 s11.3): treat it as a **stage-1 acceptance test**: R-fatal (s7.3) injects `HV_FATAL_ASSERT` on CPU 0 and on the last CPU, and the lab verifies that a kernel dump file is written and opens with the crash record intact. Failing this, the whole "diagnosable bugcheck" claim fails and the fallback is to read the record live over the debugger (the bugcheck breaks into kd when attached: the debugger stays attached in every rung for this reason).

### 6.5 Event-log hygiene during bring-up

- `DbgPrintEx` is used only from the control plane and launch context (never root, 03 s6.5), at error level by default. In the checked build, the sync agent drains the flight recorders to `DbgPrintEx` at PASSIVE (03 s11.5). The rung logs keep the full debugger transcript.
- The driver's own `HV_REPORT` for START and STOP is saved by `hvctl` verbatim in every rung log.

---

## 7. Soak, fault injection, fatal-path matrix

### 7.1 Soak

Each at 4 vCPUs on AMD nested (Intel when available), checked build then free build:

| Soak | Duration | Load | Pass |
|---|---|---|---|
| S1 idle | 8 h | idle, debugger attached, a ping every 10 s from the host | no bugcheck; `PING` all CPUs every 60 s; flight counters advance |
| S2 mixed | 24 h | scripted: disk copy loops, PowerShell CPU burners with affinity changes, network transfers, timer-heavy tasks, process creation churn, random `Sleep` and thread migration | no bugcheck; no growth of non-paged pool beyond noise (slope test); no `EV_DIAG(OVERLOAD)` unexplained |
| S3 cycle | 1,000 START/STOP, then 10,000 (nightly, unattended) | as R7 | zero failures; each cycle's fingerprint equal |
| S4 watch churn (needs M2) | 8 h | arm/disarm hundreds of pages of several processes concurrently while the processes create and free memory and exit; unpacker corpus in a loop | no leak of armed pages (`QUERY` watch count returns to 0); no livelock; no stale CR3 match |
| S5 Verifier | 24 h | S2 under Verifier (R9 settings) | no Verifier stop |

### 7.2 Allocation and step fault injection

- **Allocation sweep**: for `n` = 1..N_alloc of a successful START, `fail_alloc_n = n`; every START returns an error and rollback leaves baseline (also in user mode with the fake plat shim, s2.4; the lab run confirms the real allocators).
- **Step/CPU matrix**: for each of START steps 1..8 and CPU positions first, middle, last: inject a failure; verify rollback. For the UNLOAD service: inject failure on CPU first/middle/last: verify `FAULTED`, memory retained, `DriverUnload` NULL, QUERY report, and that a subsequent reboot is the only recovery (documented).
- **Interleaving**: S-matrix repeated with `KeIpiGenericCall` sync rounds racing with arm calls from two client threads.

### 7.3 Fatal-path matrix (R-fatal)

Every `HV_FATAL_*` reason (03 s11.2) has a row. "Inducible" reasons get a hook; for the others the pure builder is unit-tested and a code review checks the call site. Acceptance: for every inducible reason the lab produces class H, the dump is written, `tools/hvdump.js` decodes it, and after reboot the machine is intact.

| Reason | Induced by (checked build hook) |
|---|---|
| `ASSERT` | `IOCTL_HV_T_INJECT_FATAL(ASSERT)` on a chosen CPU: next exit on that CPU asserts false |
| `UNKNOWN_EXIT` | Intel: set an exit-causing control not in the table (for example RDPMC exiting) behind the plan's back; AMD: intercept an instruction the dispatcher has no case for (for example `RDTSC`) |
| `ENTRY_FAILURE` | Corrupt one guest-state field before the first entry (Intel: set an illegal guest CR0 combination; AMD: clear `EFER.SVME` in the VMCB): the abort-launch rule then returns `HV_ERR_VMLAUNCH/VMRUN` (class E for the launch, **not** a fatal: both outcomes are tested). After `first_entry_done`: corrupt a field between exits: class H |
| `RESUME_FAILED` | Intel only: corrupt the VMCS launch state or the revision id before `vmresume` |
| `TRIPLE_FAULT` / `SHUTDOWN` | Make the guest triple fault from the test driver or from the debugger (invalid IDT, `int 8` double fault chain) |
| `NP_UNRESOLVED` | Access above `coverage_bytes` by temporarily lowering coverage, or arm a page then clear its table entry |
| `NP_MISCONFIG` | Intel only: write an illegal EPT entry (W without R) to a page that is then touched |
| `LIVELOCK` | Watch whose resolution action is disabled by the hook (`test.no_resolve`): 17 identical faults |
| `ROOT_FAULT` | Hook: a root `ud2` or null read in the exit path for a chosen class; also `rdmsr` of a bad MSR through the **unsafe** variant behind a hook, to verify that the safe variant is the only one used in production code |
| `ROOT_STACK` | Hook: recursion in root to exhaust 32 KiB: the guard page faults on the IST stack |
| `EVENT_STATE`, `EVENT_COLLISION` | Hook forcing the vectoring-valid flag on an instruction exit, and an injection over a delivery |
| `STEP_OVERFLOW` | Intel only: hook grants nine permissions in one step |
| `VMXOFF_FAILED`, `VMREAD_FAILED`, `VMWRITE_FAILED`, `INVEPT_FAILED` | Intel only: hook passes an invalid field encoding or descriptor |
| `FORCED_CONTROL_UNHANDLED` | Intel: a control forced by the parent that the table lists as handled but the dispatcher lacks (test with the dispatcher's handler removed in a hook build) |
| `TABLE_CORRUPT`, `HOSTAS_BAD` | Hook: write a bad `ctl` state; zero a private PML4 slot |
| `SCE_STATE` | Stage 3 only |
| `HV_PAGE_TOUCHED` | Stage 7 only |
| `UNLOAD_FAILED`, `UNLOAD_WHILE_VIRTUALIZED` | `fail_step=UNLOAD`; clear `DriverUnload` manually and call it |
| `NO_NRIP` | AMD: hook zeroes `nrip` on a CPUID exit |
| `UNKNOWN_MSR_POLICY` | Hook: an MSR table row with an undefined action |

---

## 8. Acceptance definitions

Claims are made at the lowest level whose evidence exists. The level appears in every document that mentions support.

| Level | Meaning | Evidence |
|---|---|---|
| L0 | Designed | This design |
| L1 | Pure logic unit-tested; compiles and analyses clean; never launched | `hvtests.exe` green, static checks green |
| L2-AMD | Runs under AMD nested virtualization on Hyper-V (L1 hypervisor) | AMD ladder R0-R11 pass (checked and free builds), s7 soak pass, evidence archive |
| L3-Intel | Runs under Intel nested virtualization | The same ladder on an Intel nested environment |
| L4-Intel | Runs on bare-metal Intel | The same ladder on a physical Intel machine, plus the memory-type test |
| L5-AMD | Runs on bare-metal AMD | The same ladder on a physical AMD machine without a parent hypervisor |

**"Runs on both Intel and AMD" is a claim that may be made only when the following is true and the sentence includes the level.**

Checklist (tick only with evidence attached under `evidence/<date>/`; each item names the file):

1. [ ] All user-mode suites pass in the `/Od`, `/O2`, ASan, and exhaustive-scheduler configurations (`run_tests.ps1` log). Seed(s) recorded.
2. [ ] Static checks of s3 green for the free and checked builds; `tools/suppressions.txt` reviewed.
3. [ ] AMD: R0-R11 pass at 1, 2, 4 and 8 vCPUs (R5, R7, R8 at all four; the rest at 1 and 4), checked build and free build. Rung logs and dumps (if any) archived. Hyper-V version and Windows build of the host recorded.
4. [ ] Intel: R0-R11 pass at the same vCPU counts in at least one Intel **nested** environment. A bare-metal Intel pass is separate (L4); until then the wording is "Intel: tested nested under <parent> only".
5. [ ] Both vendors: golden capability snapshots checked in from real runs; `caps_replay` green on them.
6. [ ] Both vendors: the same unpacker corpus produces the expected event sequences (R8, R11, and the corpus), and the canary log converts in the workbench with the canary's detectors firing (requirement 1, 6).
7. [ ] Both vendors: START rollback on a failure injected at each step and CPU (s7.2) leaves a normal system.
8. [ ] Both vendors: 1,000 START/STOP cycles with flat pool and handle counts; client-exit-after-START survives (requirement 7).
9. [ ] Both vendors: Driver Verifier R9 settings clean through R1-R8, plus 24 h S5.
10. [ ] Both vendors: sleep/resume or simulated sleep passes (R10); if real S3/S4 was not available on a platform, the report says so.
11. [ ] Both vendors: nested policy matrix of 03 s12.2 exercised: each "required" feature missing in a hook-simulated plan refuses by name; each "optional" feature missing degrades the dependent capability with `HV_ERR_CAP_UNAVAILABLE` (requirement 8).
12. [ ] Both vendors: the foreign-hypercall and synthetic-MSR counts from R5 are recorded and no unhandled class occurred (03 s12.3).
13. [ ] Documents `README.md`, `BRINGUP.md`, `VALIDATION.md` state the achieved level and the untested list (s9), and contain no claim above the evidence.

**"Near bug-free" is not a claim the evidence can make; the owner's quality bar is operationalised as the following checklist.** It does not prove the absence of bugs. It makes the remaining bugs ones the tests do not reach.

1. [ ] **Zero silent outcomes.** Across all rungs, soak and injection runs, classes X (hang) and R (reset without dump) occurred zero times in the final candidate's runs; every earlier X or R has a root-cause note and a regression test.
2. [ ] **Every fatal is diagnosable.** The fatal-path matrix (s7.3): every inducible reason produces class H, a kernel dump with the record, decoded by `tools/hvdump.js`; fields 1-9 of s6.1 populated.
3. [ ] **No foreign bugcheck with a virtualized CPU** (class F zero) in the final candidate's runs.
4. [ ] **Every unit-tested table is exhaustively covered** (O2): transition table, forced-control table, CPUID/MSR rule tables, refusal reasons, `HV_STATUS` mapping to `NTSTATUS`, fatal reasons: the suite fails if a row has no test.
5. [ ] **Every allocation failure branch executed** (allocation sweep in user mode and in the lab, s7.2).
6. [ ] **Every rollback path executed** at each step and CPU position.
7. [ ] **Interleaving explorer** run exhaustively over the watch protocol and the epoch protocol at the documented depth, zero violations.
8. [ ] **Independent oracle rule (O1)** honoured: each hardware-derived test constant lists its source; no test includes the header it checks.
9. [ ] **Root rules enforced by tools**: `check_root_imports`, section check, loop-bound check, `/GS-` and `/guard:cf-` on ROOT objects, always-on `HV_ASSERT`, zero findings; the number of ROOT files and functions is reported.
10. [ ] **Every audit finding has a test or a rung**: a table `tests/data/findings.csv` maps `I-F1..I-F26`, `A-F1..A-F19` to the suite or rung that would catch a regression; no row empty. Examples: I-F1/I-F2 -> R4; I-F3/A-F7d -> R7 client-exit; I-F4/I-F5/A-F8 -> R4, R6; I-F6/A-F16 -> hide probe, `hc_check`; I-F8/A-F18 -> pool baseline, Verifier; I-F10/A-F10 -> `msr_policy`, R5 foreign MSR count; I-F11 -> `xsetbv_check`; I-F12/A-F11b -> `np_build`; I-F13/A-F11a -> `watch_sm`, R8; I-F14/A-F17 -> R8 cross-CPU, `watch_mt`; I-F15 -> R4, R7 (repeat START/STOP), fingerprint; I-F16/A-F7e -> a rung that checks XMM0-5 and MXCSR across CPUID in a user-mode test program (`xmmprobe.exe`: sets known XMM values, executes `CPUID` 10^6 times, compares); I-F17/A-F12 -> rungs under interrupt load plus a hook-forced vectoring flag; I-F18 -> `hvtest` single-stepping CPUID under a debugger; I-F20 -> hide probe; I-F21 -> R10; I-F22/A-F18 -> orchestration suite; A-F1/A-F2 -> `layout`, `vmcb_attr`, R4; A-F3/A-F4/A-F5 -> R4; A-F6 -> R5 (interrupt delivery and `cli` behaviour test, with the unverified V_INTR_MASKING caveat); A-F13 -> `check_root_imports`; A-F14/A-F15 -> `svm_plan`; others per the table in 03 s13.
11. [ ] **Soak** S1-S5 clean in the final candidate.
12. [ ] **Free build equals checked build in behaviour**: the full ladder was run on both; no test that passes only under `/Od /DDBG`.
13. [ ] **Review gate**: each ROOT file and each assembly routine has a second-person review recorded against a checklist (stack alignment, XMM, flags, interrupt state, which CR3/GDT/IDT is live at each instruction, every `cli`/`sti`/`stgi`/`clgi`, every MSR write has a restore, unwind data present).

---

## 9. Rewrite outlines for `BRINGUP.md` and `VALIDATION.md`

Principle for both: say what is true on the date, name the evidence file for each claim, and describe the default state of any claim without evidence as **"not validated"**. Remove sentences that were true of the old tree only.

### 9.1 `BRINGUP.md` outline

1. **Status table (top of file).** One row per rung R0-R16: AMD nested, Intel nested, Intel bare metal, AMD bare metal. Cells: `not run`, `pass <date> <build id> <evidence path>`, `fail <date> <class> <link>`. Default is `not run`. At the time of this design every cell is `not run`.
2. **Boundary.** Lab VM or disposable machine only. Never the development host. START on a host that already runs Hyper-V or VBS refuses by design (and R2-c tests that).
3. **Which environments exist.** AMD: Hyper-V guest with nested virtualization on the Zen 3 host (s4.2). Intel: none yet; list of options (s4.3). VMware: **not usable on the development host while Hyper-V is on**. This replaces the current Phase 0 text about ticking VT-x/AMD-V in VMware Workstation and the `vmrun` revert commands, which do not apply.
4. **Lab construction.** The s4.2 PowerShell and guest steps, with the checkpoints `s0-os` and `s1-driver`, KDNET setup, crash dump settings, Secure Boot and test-signing order, and the list of Hyper-V facts to verify in R0 (and the answers once known).
5. **Build.** `build.ps1` options (manifest-driven, fails on a missing file, free and checked configurations, `-Test` for the user-mode suite, `-Sign` test signing and what trust-store steps it does **and does not** do: the existing note that "the build script copies the driver" was wrong and is removed).
6. **Procedure common to every rung** (s5.1) and the outcome classes.
7. **The ladder** R0-R11 in detail as s5.3 with the exact commands and expected output copied from the first successful run (initially: the s5.3 text marked "expected, unverified"). Intel substitutions (s5.4).
8. **What the debugger shows once launched** (s6.2).
9. **Diagnosing failures**: bugcheck decoding, foreign bugcheck, hangs and resets (s6.3-6.4) with `tools/hvdump.js` usage.
10. **Known defects.** Replace "Known defects found by reading, NOT fixed" with a link to the audit-finding table (`tests/data/findings.csv`) showing the status of I-F1..I-F26 and A-F1..A-F19. The old text said the tree compiled and listed seven Intel and AMD defects; after the rewrite those are fixed or tracked, and the document must not repeat a defect list that is no longer true.
11. **Failure recovery** with the Hyper-V commands of s4.2, not VMware.
12. **Ground rules.** Keep: never enable test signing on a daily machine; every load starts from a revert. Change: root code never calls `DbgPrintEx` (the old rule "log liberally via `DbgPrintEx`" is right only for the control plane); small targeted edits during bring-up stay as a rule.

Remove from the current file: Phase 3's `HV_VMCALL_PING` tool description (hypercalls are CPUID now), Phase 4's "comment out the launch" method (replaced by the hook mechanism in s4.4), the sentence "That's the whole point of the HV" in Phase 6 (replaced by R8 with expected events), the toolchain/command block (moves to `VALIDATION.md` s9.2 or is generated from `build.ps1 -PrintCommands`).

### 9.2 `VALIDATION.md` outline

1. **Claim ladder (top).** The levels L0-L5 of s8 and the **current level per vendor** with date. At this design: L0 for the new design; L1 only once `hvtests.exe` and the static checks are green on the new tree. Nothing above L1 is claimable without lab evidence.
2. **Non-negotiable boundary** (kept from the current text): disposable VM, nested virtualization, debugger, rollback.
3. **Static checks** (s3 table): exact commands and gates, the suppressions list, SDV spike result, CodeQL status.
4. **Unit test suite** (s2): how to run, what each suite proves, the oracle rule O1, what it cannot prove (s2.5).
5. **Compile status**: toolchain versions and results *for the current tree*, dated. The current section (2026-11-26, MSVC 14.44.35207, WDK 10.0.26100.0, zero warnings at `/W4 /WX`, `/analyze` zero findings) is kept only as long as it describes the tree; each result carries the commit and the date. State explicitly that **compile and analysis cleanliness coexisted with a non-functional launch path in the previous tree**.
6. **Runtime validation matrix**: the table of s8 per vendor and environment, rung by rung, with evidence paths and the build id.
7. **Acceptance checklists** (s8): "runs on both" and the operationalised "near bug-free" list, ticked or not.
8. **Untested list (must be present and current).** At this design: everything on Intel; bare-metal AMD; real S3/S4; hot-add; HVCI/VBS guests; performance under nested virtualization; sample behaviour beyond the canary and the unpacker corpus; hiding beyond the s5.5 probe; timing channels.
9. **Reproducing the build** (command block, versions), with the statement that `build.ps1` has been run end to end (or not) as of the date.
10. **Release status.** Keep the principle of the current section: no public `.sys`, no automatic installer, no "production-ready" wording. Replace the `TODO(hv)` count with the s3 marker policy (count reported; zero markers for passed rungs).
11. **Data handling note**: lab records and dumps may contain the session token and kernel addresses (the token never goes to a log by design, but a complete memory dump contains `g_hv`); they stay in the lab archive and are not published with a release.

---

## 10. Open questions and requests to other owners

Following 03 where I disagree; each item names who must act.

1. **PURE splits (owner C, L).** 03 classes `analysis/watch.c` as "PASSIVE + ROOT lookups", `core/hypercall.c` ROOT, `core/fatal.c` ROOT + PASSIVE, and `hv_pt_build` has no file. For s2.3 the following pieces must be separate PURE functions or files: watch-table lookup/CAS/state code; `hc_check` (the leaf, CPL, token, service, state ordering); `hv_fatal_build_image` and the P1 pack/unpack; `hv_pt_build` (suggest `core/pt_build.c`); the fingerprint comparison. Also `analysis/watch_sm.c` is already PURE.
2. **Where `hv_memcpy/memset/memcmp` are declared (owner C).** PURE files may include only four headers (03 s3.1 rule 4); I assume `hv/plat.h` declares them and the atomic macros `HV_CAS64`, `HV_INC64`, `HV_BARRIER`, `HV_YIELD`. Confirm.
3. **A HOSTABLE class (owner C, T).** `core/exit_core.c`, the decision parts of `core/hypercall.c` and `core/fatal.c`, and `core/flight.c` can be compiled and run in user mode if their privileged work sits behind the ops table. Adding class HOSTABLE to the manifest lets the harness run `hv_core_exit` against the fake backend with synthetic exits, which tests the dispatch table of 03 s4.5 without hardware.
4. **Test affordances (owner C).** s4.4. 03 has `HV_INJECT_FAIL_AT(n)` only. The rest (stop-after, CPU mask, no-NP, fingerprint, dump-CPU, force-native, simulated power, fatal injection, root stall) are new IOCTLs and `HV_START_CONFIG` fields compiled under `HV_TEST_HOOKS`. 03 s12.2 says nested paging is required while milestone M1a launches without it: the `no_np` hook is the sanctioned exception and must be hook-only.
5. **Root watchdog (owner C, I, A).** A CPU stuck in root cannot be diagnosed today: on Intel an NMI in root is counted and discarded (03 s6.3), on AMD GIF=0 holds NMIs. Proposal: record a TSC timestamp at exit entry and clear it at resume; the Intel root NMI stub compares it to `now` and, if older than a threshold (proposal: 2 s), calls `hv_root_fatal(ROOT_STUCK)`; `Debug-VM -InjectNonMaskableInterrupt` then becomes a hang breaker on Intel. AMD has no equivalent (design remains: bounded loops, loop-bound check). Whether the Hyper-V NMI injection reaches an L1 vCPU in root is **unverified**.
6. **Bugcheck code (owner C).** 03 s11.2 open question. The dump and `hvdump.js` use whichever value is chosen.
7. **Canary pause mode and unpacker corpus (owner T or the canary's owner).** s5.3. I did not edit `test-corpus/canary`. R11 is blocked until the pause mode exists.
8. **Assert identity (owner C).** `HV_ASSERT` passes `__LINE__` only (03 s6.5). Add a file id from the manifest.
9. **`hvctl`, `hvlab.ps1`, `hvdump.js`, `hvtest.exe`, `xmmprobe.exe`, `hvhide-probe.exe` (owner T).** None exists. `hvctl`: query, start with test flags, stop, ping, fingerprint, dump-cpu, arm/disarm, drain, run-canary, selftest. Which of them live in this repository versus the workbench is for the orchestrator.
10. **Intel environment (owner of the project, not an agent).** Decision needed: physical Intel machine, cloud nested VM, or neither for now. Until then every Intel row stays "not run" and the Intel claim stays L1.
11. **Hyper-V nested AMD support on this host (R0).** The whole AMD ladder depends on it; it is unverified. R0 is the first action and the first thing to report.
12. **Crash dump from root-initiated fatal (03 s11.3).** R-fatal (s7.3) is the test; if no dump is written, 03's fatal design needs a rethink (read the record live over the debugger only).
13. **Foreign VMCALL/VMMCALL under Hyper-V (03 s12.3).** The lab gate is R5's foreign-exit counters; the AMD side can be settled on the lab, the Intel side only with Intel.
14. **SDV and CodeQL applicability (s3).** Spike results go in `VALIDATION.md`.
15. **How "enough" is measured.** The thresholds in s7 and s8 (8 h, 24 h, 1,000 and 10,000 cycles, 10^5 fuzz operations, 2 s watchdog) are proposals. They should be revised after the first soak reveals the failure rate.

---

## 11. Unverified items (memory-sourced facts this document relies on)

1. Hyper-V accepts `Set-VMProcessor -ExposeVirtualizationExtensions $true` on this AMD host and build, and the guest sees SVM/NPT (and which sub-features).
2. PowerShell cmdlet names and parameters in s4.2: `New-VM`, `Set-VMProcessor`, `Set-VMFirmware`, `Set-VMKeyProtector`, `Enable-VMTPM`, `Copy-VMFile`, `Checkpoint-VM`, `Restore-VMCheckpoint`, `Debug-VM`, `Set-VMComPort`, `Save-VM`.
3. KDNET works over the Hyper-V synthetic NIC for a generation 2 guest on this build; serial fallback exists for generation 2.
4. Standard checkpoints taken while the VM is off carry no memory state, and running-VM checkpoints are unsupported (or unreliable) with nested virtualization.
5. Test signing accepts a self-signed certificate without the certificate being in the machine trust stores.
6. Windows guest hibernate/sleep availability in a Hyper-V guest; `Save-VM` with an active L1 hypervisor.
7. `Debug-VM -InjectNonMaskableInterrupt` reaches the guest and yields bugcheck 0x80; whether it reaches an L1 vCPU in root.
8. Hyper-V standard checkpoint of a running hung VM can be converted to a dump (tool name and availability).
9. WinDbg syntax: `dx` expressions over the future types, `.enumtag` for secondary dump data, `~Ns`/`rdmsr` per CPU, Verifier bugcheck code families and `!verifier` extensions, `verifier /flags` bit values.
10. SDM/APM details used as oracles or in diagnostic recipes: VMCS encodings listed in s2.3, EPT entry bit layout, EPTP format, VMLAUNCH error numbers 7 and 8, VM-entry failure exit reason 33 and the check lists, AMD VMCB attrib format, VMRUN consistency checks, MSRPM layout, SYSCALL/SYSRET semantics, MSR numbers EFER C000_0080 and VM_HSAVE_PA C001_0117.
11. MSVC `/fsanitize=address` availability for the chosen toolset and `/analyze` plug-in command shape beyond what the current `VALIDATION.md` states.
12. SDV and CodeQL-for-drivers applicability to this toolset and driver.
13. Azure size names with nested virtualization, `vhv.enable`, KVM `+vmx`, native-boot differencing VHDX procedure, the Windows 11 setup requirements with vTPM and Secure Boot.
14. `coreinfo -v` output wording (`SVM`, `NP`, `VMX`, `EPT`) and its behaviour in a nested guest.
15. Everything 03 s14.3 lists as unverified; this document inherits it, in particular items 1, 4, 9, 10, 11 (crash dump from the guest-context bugcheck) and 15 (the bugcheck code value).
