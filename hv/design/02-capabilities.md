# Aletheia HV: capability specification (vendor-neutral)

Status: design, not code. Nothing here has been built or run.
Inputs read in full: `D:/Aletheia-build/hv-audit/intel-vtx-ept-audit.md` (cited as I-Fn) and `D:/Aletheia-build/hv-audit/amd-svm-npt-audit.md` (cited as A-Fn). Source files opened for this document: `include/hv.h`, `include/ept_defs.h`, `include/npt_defs.h` (watch section), `src/vmi.c`, `src/driver.c` (IOCTL section), `src/vmexit.c` (`vmexit_handle_ept_violation`, `vmexit_handle_vmcall`), `src/vmcs.c` (`vmcs_setup_controls`), `README.md`. Statements about current code cite function and symbol names.

Where I rely on the Intel SDM or AMD APM from memory I say so. Anything I am not sure of is marked **unverified**. Every default number (budgets, sizes, periods) is an initial proposal to be tuned on a running system, not a measured value.

---

## 0. Conventions

**Contexts.**
- *Root*: code running after a VM exit / `#VMEXIT`, on the host stack, interrupts masked (IF=0 on Intel; GIF=0 on AMD). One physical CPU, other CPUs keep running guest code concurrently.
- *Control plane*: ordinary driver code at PASSIVE_LEVEL (IOCTL handlers, worker threads, process/image notify callbacks). It is inside the guest OS, so it can use normal kernel APIs.
- *Client*: the user-mode analyzer process that opens `\\.\AletheiaHv`.

**Exit-safe rules** (these apply to every capability below; a violation is a bug, not a trade-off):
1. Root code never allocates, never frees, never takes a kernel lock, never calls `DbgPrintEx`, never touches pageable memory, and never dereferences a guest pointer. All memory it uses is non-paged pool allocated before launch, or a pre-reserved arena.
2. Guest memory is read only through the safe walker (section 8.2), which returns failure instead of faulting.
3. Any condition the handler does not understand ends in `KeBugCheckEx` with recorded state (section 11.6). No handler resumes silently without progress. (I-F9, A-F19.)
4. Every state transition in root is an idempotent function of (entry state, access kind), so a stale or duplicate exit is harmless (section 3).

**Terms.** *GPA* = guest-physical address. Because the map is identity, GPA == host-physical, and all watches are keyed by GPA page frame number (PFN). *Nested paging* = EPT (Intel) or NPT (AMD). *Scope* = the set of CR3 values (or image ranges) an analysis session is interested in.

**Mechanism in root, policy in the client.** The hypervisor provides traps, snapshots, and bounded logs. Which pages to watch, which syscalls to log, and how to rebuild a PE from dumps are decided by the client and the workbench. The hypervisor never needs an in-guest agent beyond the driver itself.

---

## 1. Hardware feature matrix and capability gating

The test host is an AMD Zen 3 machine running a Hyper-V guest with nested virtualization, so the AMD hypervisor usually runs as L1 under Hyper-V (L0). Intel will run the same way. Features are detected per CPU at load, intersected over all CPUs, and recorded in the `QUERY` result as a capability mask. Nothing is assumed.

| Feature | Intel | AMD | Needed by |
|---|---|---|---|
| Nested paging | EPT (`IA32_VMX_PROCBASED_CTLS2` bit EPT, 4-level) | NP (CPUID 8000_000A EDX bit 0) | all analysis capabilities; required for START of a session |
| Execute-only mapping | `IA32_VMX_EPT_VPID_CAP` bit 0 | not available in NPT | fast shadow-page hooks (section 5, tier 1) |
| Hardware single-step | Monitor Trap Flag (proc-based control, bit 15) | none; use RFLAGS.TF + `#DB` intercept | hooks, memory tracing (sections 5, 7) |
| Accessed/dirty bits in nested tables | EPTP bit 6 + capability bit | NPT entries carry A/D (**unverified**: APM statement from memory, medium confidence) | coarse access scan (section 7.2) |
| 1 GiB leaves | EPT cap bit | CPUID 8000_0001 EDX[26] (A-F11c) | table size only |
| Next-RIP save | n/a (instruction length field) | NRIPS (CPUID 8000_000A EDX) | required on AMD (A-F14) |
| Decode assist | n/a | DecodeAssists | optional on AMD (instruction bytes for NPF/#PF) |
| TSC offsetting | proc-based control | VMCB `TSC_OFFSET` | hide measures (section 10) |
| Preemption timer | pin-based control | none | optional periodic exit (section 3.5) |
| CR3-load exiting | proc-based control | CR3 write intercept | syscall tracing, scoped tracing |
| MBEC (user/kernel execute split) | proc-based control 2 | none | not used in v1 |

Gating rules:
- Missing nested paging or (on AMD) NRIPS: START fails with `HV_ERR_CAP_UNAVAILABLE`; the system is left untouched.
- Missing optional feature: the capability that needs it degrades along the documented fallback, or its arm call returns `HV_ERR_CAP_UNAVAILABLE`. It never silently runs a weaker mode.
- LA57: if CR4.LA57 is set on any CPU, START fails (A-F11d; Intel's 4-level EPT walk is unaffected by guest paging depth, but the safe walker in section 8.2 supports 4-level guest paging only).
- KVA shadow active (dual page-table roots per process) and a CR3-scoped capability requested: refuse until dual-root scope lands (section 2.4). Detection method for KVAS: **unverified** (I would query `SystemKernelVaShadowInformation` via `ZwQuerySystemInformation`; the information class number is from memory).
- A hypervisor already owns VMX/SVM (Windows with VBS/HVCI running its own Hyper-V as L1, or EFER.SVME already set): START refuses. Do not overwrite another hypervisor's state (A-F15, I-F23).

Current code: `vmx_check_support` / `svm_check_support` and the capability structs (`VMX_CAPABILITIES`, `SVM_CAPABILITIES`) are the right shape and verified correct for detection (both audits). `hv_virtualize_all_processors` gates only on Intel flags (`vt_supported`, `ept_supported`) and must be rewritten to gate on the capability mask. Disposition: keep detection, rewrite gating, new `QUERY` capability mask.

---

## 2. Process scoping

### 2.1 Analyst-visible behaviour
`SELECT_TARGET(pid, flags)` names one process. Events produced by process-scoped capabilities (write-then-execute, syscalls, memory tracing) are attributed to it. `flags.follow_children` adds child processes automatically. Process exit removes the process from scope and releases its watches. Starting a session never touches any other process.

### 2.2 Mechanism
The hypervisor's identity for a process is its page-table root: `cr3 & PA_MASK` (bits 51:12 on a 52-bit machine; low 12 bits hold PCID and bit 63 is the no-flush hint, both stripped before comparing).

The control plane resolves the CR3 at PASSIVE:
1. `PsLookupProcessByProcessId`, keep the `EPROCESS` reference for the life of the scope entry (prevents the object being freed and its address reused under us), record `PsGetProcessCreateTime`-style identity (create time) to defeat PID reuse.
2. `KeStackAttachProcess` to the target and read `__readcr3()`. This avoids hard-coding the `DirectoryTableBase` offset in `EPROCESS` (I recall offset 0x28 on x64 NT; **unverified**, and not needed with this method).
3. Store the masked value in the scope table.

Scope table: a fixed array of 16 `HV_SCOPE_ENTRY { u64 cr3; u32 state; u32 id; PEPROCESS proc; u64 create_time; }` read lock-free by root. The control plane builds a new copy and publishes it with a pointer swap followed by a sync (section 3.4). Root reads the pointer once per exit and uses that snapshot for the exit.

Process creation/exit tracking is a driver function, not an exit handler:
- `PsSetCreateProcessNotifyRoutineEx` (runs at PASSIVE in the creating thread). On create with `follow_children` and a parent in scope: attach, read CR3, add scope entry (state ACTIVE), emit `EV_SCOPE`. The address space exists at this point (**unverified** for the exact ordering relative to `DirectoryTableBase` being initialised; if the read fails or yields 0, retry from the first image-load notification of the child).
- On exit (callback with `CreateInfo == NULL`): move the entry to ZOMBIE, disarm and unpin all its watches synchronously (section 3.4 strict sync), then REMOVED. Disarm uses stored GPAs only, never virtual addresses, so it is correct even if the address space is already torn down. The exact ordering of the exit callback relative to address-space teardown is **unverified**; the design is correct either way because disarm/unpin are idempotent.
- CR3 reuse hazard: after the process dies its PML4 page is freed and may become another process's CR3. Defence: scope entries are removed at exit-callback time, and root additionally requires `entry.state == ACTIVE`; a ZOMBIE entry never matches new events.

CR3-load exiting (Intel proc-based control, AMD CR3 write intercept) is not needed for write-then-execute (section 3: the faulting CR3 is read from the VMCS/VMCB at exit time and compared to the scope table). It is enabled only when a capability needs "the target is now scheduled on this CPU" (syscall tracing, section 6). Intel's CR3-target list (up to 4 values that do not exit) can be used to exempt the most frequent non-target roots (System, idle) to cut exit count; benefit **unverified**. AMD has no equivalent.

### 2.3 Events
`EV_SCOPE {action: ADD|ZOMBIE|REMOVE, pid, cr3, flags}`; critical priority (section 9.4).

### 2.4 Failure and limits
- KVA shadow: a process then has a kernel root and a user root. Until dual-root support exists, a CR3-scoped session refuses to start when KVAS is detected. Dual-root plan: scope entry carries two roots; learn the user root by comparing the user-half PML4 entries against the kernel root when a CR3 load with an unknown value appears. Not in v1.
- PCID: mask before comparing (above).
- Shared pages: a physical page mapped in several processes (image sections) traps for all of them. Events carry `cr3`, so the client can see non-target hits; the budget (section 3.6) bounds the cost. The client should prefer private pages and avoid arming shared image pages unless it wants exactly that.
- Scope never auto-extends to processes the target injects into. Syscall tracing logs `NtWriteVirtualMemory`/`NtMapViewOfSection` with foreign handles so the client can call `ADD_TARGET` for the victim. Out of scope for v1: automatic injection following.

Disposition: new (`scope.c`, driver-side notify callbacks). Nothing exists today; `HV_EVENT.guest_cr3` is the only related field and is kept.

---

## 3. Shared watch table and cross-CPU consistency

### 3.1 Why this exists
Today each `VCPU` builds its own EPT (`ept_build_identity` per VCPU in `HvAllocVcpu`) and its own `watches[64]` / `npt_watches[64]`, and `HV_VMCALL_WATCH_GPA` arms the page only in the EPT of the CPU that executed the hypercall (I-F14, A-F17). A watch must trap on every CPU. The replacement is one nested-page tree and one watch table shared by all vCPUs, with an explicit protocol for making changes visible everywhere.

### 3.2 Data structures
- **One nested-page tree** (`NP_TREE`) for the whole machine: identical EPTP / nCR3 value on every vCPU. Built at START at PASSIVE, covering physical addresses up to the maximum of CPUID MAXPHYADDR-derived range and the highest RAM/MMIO range (I-F12, A-F11b). It starts as RWX identity with correct memory types (MTRR/PAT arithmetic is verified correct on Intel, I-F25 caveats apply: check `IA32_MTRRCAP.FIX` before reading fixed ranges).
- **Split pool**: a pre-allocated array of 4 KiB page-table pages (default 2048 pages = 8 MiB, tunable). Splitting a 2 MiB (or 1 GiB) leaf into 4 KiB entries happens only in the control plane at arm time, consuming one pool page per 2 MiB region touched. Exhaustion fails the arm call. Splitting in root is forbidden (A-F13).
- **Watch table** (`HV_WATCH_TABLE`): open-addressed hash keyed by PFN, capacity 8192 entries default (64 bytes each = 512 KiB). Entries are never moved or freed while a session runs; removal leaves a tombstone. Root lookups are lock-free.

```
HV_WATCH {                       // 64 bytes, atomic 64-bit control word
  u64 pfn;
  volatile u64 ctl;              // state:4 | generation:20 | owner_scope:8 | group:16 | flags:16
  u64 first_writer_rip, last_writer_rip;   // for analyst context
  u64 last_writer_cr3;
  u32 write_count, exec_count;   // saturating
  u32 pingpong_budget;           // remaining flips
  u32 exit_budget;               // remaining exits for this page
  u32 snapshot_slot;             // last snapshot, or NONE
  u64 baseline_hash;             // hash of the page at arm / last exec
}
```
`ctl` is changed only with `InterlockedCompareExchange64`. The nested-page-table entry (PTE) for the page is a plain aligned 64-bit store. The invariant "PTE permissions == permissions(state)" may be transiently violated between the CAS and the store; handlers are written so that is harmless (3.3).

### 3.3 Write-then-execute state machine (the core algorithm)
This section also specifies capability 1 of the owner's list (catch unpacking). It is placed here because the shared-table protocol is part of it.

States and the permissions installed (R is always granted):

| State | Intel EPT | AMD NPT | Meaning |
|---|---|---|---|
| `IDLE` | R W X | P RW=1 NX=0 | not watched |
| `ARMED` | R X (no W) | P RW=0 NX=0 | waiting for a write |
| `DIRTY` | R W (no X) | P RW=1 NX=1 | written this generation; waiting for first fetch |
| `RELEASED` | R W X | P RW=1 NX=0 | budget exhausted or unwatched; kept for statistics |
| `BUSY` | unchanged | unchanged | control plane is changing this entry |

(Names differ from `NPT_WATCH_STATE_W_TRAP` / `X_TRAP` in `npt_defs.h`, whose naming is confusing: `W_TRAP` there is R+W-X, which is my `DIRTY`. The Intel README step 2, "re-arm R+X after a write", can never let the write complete, I-F13; the workable sequence is the one below and is the one `ept_defs.h` describes in the `EPT_PTE` comment.)

Transitions (exit handler, one atomic step each):

| Entry state | Access that faulted | Action | New state |
|---|---|---|---|
| `ARMED` | write | emit `EV_PAGE_WRITE` (first write of the generation only), record writer RIP/CR3, set PTE to R W (no X), local invalidate, retry the instruction (no RIP advance) | `DIRTY` |
| `DIRTY` | exec | emit `EV_PAGE_EXEC_AFTER_WRITE` with snapshot, generation++, set PTE to R X, local invalidate, retry | `ARMED` |
| `DIRTY` | write | stale violation: allowed by state. Local invalidate, retry. Count as spurious. | `DIRTY` |
| `ARMED` | exec | stale violation: allowed by state. Local invalidate, retry. | `ARMED` |
| any watched | read | cannot happen (R always granted). Bugcheck with state; it means a misconfigured entry. | n/a |
| `RELEASED`/`IDLE` | any | stale violation. Local invalidate, retry. | same |
| `BUSY` | any | control plane is mid-update; local invalidate, retry (bounded by time, below) | same |
| not in table | any (not a watched PFN) | unexpected violation on an unwatched page: bugcheck `HV_BC_UNEXPECTED_NP_FAULT` with GPA/qualification/RIP. Never resume blind (I-F9, I-F13, A-F11a). | n/a |

Spurious-exit guard: per vCPU, remember the last (GPA, RIP, access) and a count; more than 16 consecutive identical violations, or any single `BUSY` retry loop longer than 100 ms of TSC time, is a livelock: bugcheck with state. This converts the current infinite-loop failure mode into a diagnosable crash.

Multi-stage unpackers. A *group* (`HV_WATCH_GROUP`, 16-bit id in `ctl`) is a set of pages the client declares as one region (for example one `VirtualAlloc` region). The group keeps `stage` (counter) and a bitmap of pages dirty since the last stage. An `EV_PAGE_EXEC_AFTER_WRITE` on any page of the group:
1. takes the snapshot of the faulting page, plus up to `snap_pages_per_event` (default 16) adjacent dirty pages of the group, at that instant;
2. increments `group.stage`, clears the dirty bitmap;
3. flips only the faulting page to `ARMED` (other dirty pages stay `DIRTY` until they themselves are fetched or the client re-arms them).

Layer N+1 in the same pages is therefore seen as a new write fault, a new dirty period, and a new exec event with `stage = N+1`. Layered packers that decode stage 2 in a buffer that stage 1 allocated produce a chain of events the workbench can link by `(group, stage)` and by writer RIP.

Variants:
- **Eager (default)**: arm to `ARMED`, so the first write is seen with its writer RIP (identifies the unpacking loop).
- **Lazy** (`track_writes = 0`): arm directly to `DIRTY`. No write exits; the first fetch faults, and "was it written?" is decided by comparing `baseline_hash` with the current page hash. Use when many pages are armed and the budget is tight.

Same-page decryptors. If the writer's RIP lies in the page being written (an in-place decryption loop), the sequence write, exec-fault, write, exec-fault ping-pongs at instruction rate. Handling: each page has `pingpong_budget` (default 64). When the exec fault's RIP is in the same page as the previous writer RIP, the exec event is coalesced (not emitted) and the budget decremented. At zero the page goes to `RELEASED` with `EV_PAGE_RELEASED(reason=PINGPONG)` and one final snapshot. The limit is stated plainly in the output: layers inside the same page as their decryptor are captured only at budget exhaustion, not per layer.

Writes the nested tables cannot see: DMA (unbuffered file reads straight into the page; devices write behind the CPU) and writes from outside the guest. Lazy mode and the hash audit catch the change at exec time and tag the event `WRITE_UNSEEN`. The exec-time audit also compares against the previous snapshot hash and tags `LOST_WRITE` when content changed with no write event (the cross-CPU case, 3.5).

Guest page-table accesses. A guest paging-structure write to a watched page (hardware setting accessed/dirty bits in a PTE that lives in a watched page) is not a data write by the program. Intel: EPT violation qualification bit 7 set and bit 8 clear means the fault was on a paging-structure access, not on the final translation (layout verified in `ept_defs.h`: `EPT_VIOLATION_GLA_VALID`, `EPT_VIOLATION_GLA_TO_PAGE`). AMD: NPF error bits 32/33 distinguish "final translation" from "guest page-table walk" and are swapped in `svm_defs.h` today (A-F19). Handler: release the page (`RELEASED`, reason `PAGING_STRUCTURE`) and emit `EV_PAGE_RELEASED`. Page-table pages should not be armed in the first place; the scan tool (8.3) marks them where it can.

### 3.4 Making a change visible on every CPU

Two paths. Their guarantees differ and are stated exactly.

**Strict path (control plane: arm, unarm, scope change, policy change).** Used for every change that tightens permissions or changes which pages are watched.
1. Take `watch_mutex` (a PASSIVE-level mutex; one writer at a time).
2. For new watches: split the 2 MiB region if needed using a pool page, build the 512-entry table completely (identity PFNs, correct memory types) while it is not yet linked, then replace the parent entry with one 64-bit store.
3. Set the entry state with CAS (`BUSY` while changing multi-field state), then store the PTE.
4. Run the sync: `KeIpiGenericCall` with a callback that executes the `HV_CALL_SYNC` hypercall on every CPU. The hypercall exit does the local invalidate (INVEPT single-context on Intel; set `TLB_CONTROL` to flush this ASID before the next VMRUN on AMD) and records `vcpu->seen_epoch = g_epoch`. `KeIpiGenericCall` returns only when every CPU has run the callback, so on return no CPU holds a stale translation.
5. Release the mutex. The arm/disarm IOCTL returns.

Semantics visible to the client: *a page is armed when the arm call returns*. Writes or fetches before that are not tracked. The split of a leaf needs the same sync (a CPU may hold a cached large-page translation; do not rely on equivalence).

The callback runs at IPI_LEVEL. It must be in non-paged code and must not call anything but the hypercall. **Unverified**: that `KeIpiGenericCall` is safe to use while some CPUs are virtualized and others are mid-launch; the design avoids this by forbidding arm calls until all CPUs are launched (section 11.2).

**Lazy path (root, from an exit handler).** `DIRTY -> ARMED` after an exec event tightens permissions (removes W) and `ARMED -> DIRTY` removes X, from inside root, where no IPI is possible. The handler:
1. stores the PTE, `INVEPT`s / flushes locally;
2. sets `g_epoch_pending = 1` and increments `g_epoch` (interlocked).

Other CPUs may hold a stale, more permissive translation until they next invalidate. Their next exit of any kind checks `vcpu->seen_epoch != g_epoch` at the top of the dispatcher and invalidates. In addition, a **sync agent** (a kernel thread woken by a periodic timer, default target 2 ms) runs the strict path whenever `g_epoch_pending` is set. Timer resolution caveat: a plain `KeSetTimerEx` rounds to the system clock tick unless resolution is raised; **unverified** which timer API gives a dependable 1-2 ms on a stock Windows 11 VM. The same agent signals the client's wait event when event rings are non-empty (9.5), so one timer serves both.

Guarantee: after a tightening done in root, a CPU *other than the one that took the exit* can keep using the old permissions for at most (sync agent period + scheduling latency). Consequences, all documented as limits rather than hidden:
- A fetch on another CPU of a page just moved `ARMED -> DIRTY` may go unseen in that window. This needs a page that was executed (so an X translation is cached) before being written, so it affects self-modifying code in executed pages and multi-generation layering, not the common "never-executed buffer" case. First-generation pages armed by the strict path have no cached X translation anywhere.
- A write on another CPU after `DIRTY -> ARMED` may go unseen; the hash audit reports `LOST_WRITE`.
- Loosening (adding permission) never needs a cross-CPU flush: a stale entry produces a spurious violation, which the table above resolves as "stale, local invalidate, retry".

Options for the analyst to close the window entirely, in order of cost: run the VM with one vCPU (a classic sandbox heuristic, so detectable by the sample); pin the target to one CPU (visible via affinity queries); an NMI-based cross-CPU kick from root (deferred to stage 7, section 13; needs NMI exiting and careful virtual-NMI re-injection, not specified further here).

On AMD there is no preemption timer, so the periodic exit does not exist and the sync agent is the only bound. On Intel the VMX preemption timer can additionally force an exit every N microseconds (optional; absent under some nested parents: **unverified**).

### 3.5 Hypercall surface
The hypercall interface shrinks to three services. All data moves through IOCTLs and shared memory, never through the hypercall (this removes the unsafe `HV_VMCALL_DRAIN_EVENTS` path, which today casts guest pointers, and the guest-pointer arguments of `WATCH_GPA`).

| Service | Purpose |
|---|---|
| `HV_CALL_PING` | liveness; also used to ask "is this CPU virtualized right now" (section 11.5) |
| `HV_CALL_SYNC` | local nested-TLB invalidate, update `seen_epoch` |
| `HV_CALL_UNLOAD` | per-CPU devirtualize (section 11) |

ABI: RAX = fixed magic, RCX = service, RDX = per-session token, R8/R9 = args; result in RAX. Handler checks, in this order: guest CPL is 0 (Intel: SS access-rights DPL from the VMCS; AMD: `state_save.cpl`) (I-F6, A-F16), magic matches, token matches. On any failure: inject `#UD` and do not advance RIP, which is exactly what `VMCALL`/`VMMCALL` does on a CPU not in virtualization. The token is a 64-bit random value generated at START (kernel CNG at PASSIVE) and known only to the driver.

### 3.6 Budgets and failure behaviour of the watch layer
- `max_watch_pages` (default 4096). Over the limit: arm call fails `HV_ERR_NO_RESOURCES`.
- Per page `exit_budget` (default 4096 exits) and `pingpong_budget` (64). Exhaustion: `RELEASED` + `EV_PAGE_RELEASED(reason)` with counters.
- Global exit-rate guard: if sustained exits exceed 200,000 per second for 2 s, release the pages with the highest exit counts first and emit `EV_DIAG(OVERLOAD)`. The guard sheds watches; it never stops the guest.
- Unresolvable condition, table corruption (state not in the enum), PFN above the mapped range, `ctl` CAS contention beyond a bound: bugcheck with state.

Current code: `EPT_STATE`/`NPT_STATE`, `EPT_WATCH`/`NPT_WATCH`, `ept_watch_page`, `npt_watch_page` are per-VCPU and are removed or rewritten as the shared tree and table. `ept_split_2mb` and `npt_split_2mb` logic (correct per both audits: identity PFNs, per-4 KiB memory types, single 64-bit parent publish) is kept as the table-builder core. `vmi_on_ept_violation` and `vmi_on_page_fault` are stubs and become the state machine above (new). The `vmi_on_page_fault(vcpu, gpa, kind)` seam in `hv.h` is the right vendor-neutral entry; keep its shape, change the return to an action code plus the faulting access decoded by the backend.

---

## 4. Write-then-execute tracking: per-vendor specifics

(The algorithm is in 3.3; this section is only where the vendors differ.)

**Intel.** Permissions are independent R/W/X bits in `EPT_PTE`; `ARMED` = R+X (bits 0 and 2), `DIRTY` = R+W. Do not install W without R, or X without R unless `EXEC_ONLY` is reported (I-F25; the `ept_set_access` function accepts both today and must reject them). Violation decode: exit qualification bits 0-2 (read/write/fetch), bits 3-5 (permissions the entry had), bit 7/8 (linear address validity / translation vs paging structure), bit 12 (NMI unblocking); guest-physical address from `VMCS_RO_GUEST_PHYSICAL_ADDR`; guest-linear from `VMCS_RO_GUEST_LINEAR_ADDR` when bit 7 is set. Bit 12 must set the guest NMI-blocking interruptibility bit on resume (I-F17). `EPT_MISCONFIG` is always fatal (I-F9). Invalidate with `INVEPT` single-context for the shared EPTP after every PTE change on the local CPU.

**AMD.** NPT entries are IA-32e entries. `ARMED` = P, RW=0, NX=0; `DIRTY` = P, RW=1, NX=1. U/S must be 1 at every level (verified correct today). `NPF` exit: EXITINFO2 is the GPA, EXITINFO1 has P/RW/US/RSV/ID bits plus the two high bits that distinguish translation from page-walk (swapped in `svm_defs.h`, A-F19). Invalidate by setting the VMCB `TLB_CONTROL` flush request for this ASID before the next VMRUN (the verified-correct encodings are in `svm_defs.h`); `INVLPGA` is page-granular and optional. Two additional requirements: if the exit occurred during event delivery, copy `EXITINTINFO` back into `EVENTINJ` before resuming (A-F12), and apply the same re-injection of `IDT_VECTORING_INFO` on Intel (I-F17). Without this, a watched-page fault taken while delivering an interrupt loses the interrupt, and a lost IPI hangs Windows.

Disposition: Intel violation decode (new, in the backend); Intel `ept_set_access` fix; AMD `svm_handle_npf` rewrite; NPF bit-order fix in `svm_defs.h` (`svm_decode_npf` truncates to 32 bits today, A-F19).

---

## 5. Invisible breakpoints and hooks

### 5.1 Analyst-visible behaviour
`HOOK_ADD(kind, scope, address, action, max_hits)`; `address` is a guest-virtual address in a given address space (or a kernel address); the control plane resolves it to a GPA. Kinds:
- `BP_OBSERVE`: report registers (RIP, RSP, RCX, RDX, R8, R9, RAX, return address) at the address, resume unchanged.
- `HOOK_REDIRECT`: set guest RIP to another address (a detour the client placed).
- `HOOK_RETURN`: emulate an immediate return with a chosen RAX (pop the return address into RIP, add 8 to RSP, set RAX). The client supplies the value.

The sample reads the original bytes; self-checksums, `ReadProcessMemory`, and `memcmp` over the code pass.

### 5.2 Mechanism: three tiers
Selection is automatic from the capability mask, per vendor, and recorded in the `HOOK_ADD` result. No tier is silently substituted for another.

**Tier 1, shadow page with execute-only (Intel with `EXEC_ONLY`).** Two physical pages: `O` (original) and `S` (a copy of `O` with an `INT3` at the hook address, or a patched detour). The EPT entry for the hooked GPA has two configurations, switched in root:
- *Run view*: PTE points to `S`, permissions X only (R=0, W=0, X=1). Instruction fetches run from `S` at full speed. Any data read or write of that page faults.
- *Data view*: PTE points to `O`, permissions R+W (no X). Reads and writes see the original bytes.
Switching: fetch from the page while in data view faults (exec violation) -> switch to run view, resume. Data access in run view faults (read/write violation) -> switch to data view, resume. Each switch is an exit, so a page that the sample alternately reads and executes costs two exits per alternation; budgeted (5.5). The `INT3` hit is a `#BP` exception exit (exception bitmap bit 3 armed only while Tier-1 hooks exist). The handler runs the action; to execute the *original* instruction it temporarily switches the PTE to `O` with R+X, sets MTF, resumes, and on the MTF exit switches back to run view. Intel exec-only makes `S` unreadable, so a sample that reads the page while in run view still gets `O` through the data-view switch.

**Tier 2, zero-modification page trap (Intel without exec-only, and AMD).** No shadow page and no patched byte. The hooked page's original bytes are never altered, so nothing can checksum a difference:
- Page state: `R W` (no X) / AMD `RW=1, NX=1`. Every instruction fetch from the page faults.
- Handler: if RIP equals a hook address in this page for this scope: run the hook action. Otherwise nothing interesting happens on this instruction.
- Either way the instruction must execute: switch the page to executable, single-step exactly one instruction, then restore no-execute.
This costs two exits per *instruction executed on that page* (not per hook), so it is for pages that are not hot or are hooked briefly. Mitigation: hook pages are scoped (the handler first tests CR3/scope and, for non-scoped CR3, still must step; a shared kernel page hooked this way slows all processes, which is why kernel hooks (section 12) prefer Tier 1 and warn loudly on Tier 2).

**Single-step primitive.**
- Intel: Monitor Trap Flag. Set MTF, resume, take the MTF exit after one instruction. Availability under nested parents is **unverified**.
- AMD: no MTF. Use guest RFLAGS.TF=1 with `#DB` intercepted, and shadow TF so the guest does not see it (clear TF in the pushed RFLAGS if an exception frame is built inside the step; handle `POPF`/`IRET` clearing TF by re-checking). Limits, stated honestly: an instruction that faults during the step delivers the exception with TF visible in the pushed frame until our `#DB` completes; `PUSHF` during the step reads TF; interrupts between instructions can interleave. These are the known costs of TF-based stepping (KVM's guest-debug path handles the same set). If `DecodeAssists` is present, instruction bytes for NPF are available and help validation. If this primitive proves unreliable on the AMD test host, AMD ships without Tier 2 hooks and `HOOK_ADD` returns `HV_ERR_CAP_UNAVAILABLE`; the write-then-execute capability does not depend on it.

### 5.3 State machine (Tier 1)
`HOOK_ADD` (control plane, strict sync): allocate `S` from a pre-allocated hook-page pool, copy `O`, patch `S`, set run view, sync all CPUs. Per-hook counters. `HOOK_REMOVE` (strict sync): set `O` RWX, free `S`. A page can carry several hooks (patched bytes in the same `S`).

Handler dispatch on `#BP`: look up the faulting RIP minus 1 in the hook table for the scope; if not a hook, re-inject `#BP` (a real breakpoint of the sample or a debugger); if a hook, apply the action, adjust RIP.

### 5.4 Events
`EV_HOOK_HIT {hook_id, rip, rsp, return address, RCX, RDX, R8, R9, RAX}` (two records: header plus continuation), critical-priority only on first hit per hook, otherwise normal priority.

### 5.5 Budgets and failure behaviour
- `max_hits` per hook: on reaching it the hook is removed with `EV_DIAG(HOOK_EXPIRED)`.
- Per-page switch budget (default 100,000 switches); exhaustion removes all hooks on the page and emits an event. A page that is mostly data (the sample constantly reads and executes it) therefore ends in a clean removal, not a slow machine.
- A hook whose address does not translate, whose page is not present, or whose resolved GPA is unavailable fails `HOOK_ADD`; no partial hook is left behind.
- The `S` pool is allocated at START; exhaustion fails `HOOK_ADD`.

### 5.6 What a hostile sample can do and the response
- Read the code bytes: sees `O`. Passes.
- Copy the code to a new page and run the copy: the copy has a different GPA, so the hook is absent. Response: write-then-execute tracking on the destination (section 3.3) reports the exec of freshly written code; the client re-hooks the copy's GPA. Not automatic.
- Remap fresh code from disk to unhook (the EDR-unhook trick): if the new mapping is a second view of the same image section, the pages are shared and the same GPA, so the hook still applies (from memory of Windows image-section sharing, **unverified** on this build). If the sample reads the file into private memory and executes that, the GPA differs (same as the copy case).
- Patch the page itself (`WriteProcessMemory` on a hooked image page): copy-on-write gives the sample a private PFN; the hook on the shared PFN no longer applies to that process. Response: the syscall trace (section 6) logs `NtProtectVirtualMemory` and `NtWriteVirtualMemory`; the client revalidates hooks (`HOOK_REVALIDATE` walks the page tables and re-resolves GPAs, re-hooking any moved page). Automatic revalidation is not provided in v1.
- Timing the hook: Tier 2 adds two exits per instruction. TSC compensation (section 10) removes most of it from RDTSC-based timing; it does not hide wall-clock sources outside the TSC.
- Use `INT3`/TF/debug registers itself: not intercepted unless it is our hook address; `#BP` not at a hook is re-injected.

### 5.7 Out of scope
Hooking code the sample maps at addresses the client cannot resolve in advance (it must re-hook after exec events). Emulating arbitrary instruction effects in a hook (only the three actions above). Hooks across context switches in user space beyond what the GPA key provides.

Current code: none exists. `vmcs_setup_controls` sets `VMCS_CTRL_EXCEPTION_BITMAP` to 0 and requests no MTF; exception interception (`vmexit_handle_exception_nmi`) is reached only as latent code (I-F24). Disposition: new (`hook.c` core, backend single-step and view-switch functions).

---

## 6. System-call tracing

### 6.1 Analyst-visible behaviour
For the target process only, one record per system call entry (service number, four register arguments, user RIP, user RSP, thread identity) and, where it can be observed, one record per return (service number, RAX). The client supplies a bitmap of service numbers to log; calls not in the bitmap are executed but not logged. A token bucket bounds the rate.

### 6.2 Mechanism (both vendors): EFER.SCE toggling with instruction emulation
`SYSCALL` does not exit by itself. The design clears `EFER.SCE` in the guest's real EFER while a target thread is scheduled on that CPU, so `SYSCALL` raises `#UD`, which is intercepted; the handler emulates it. `SYSRET` then also raises `#UD` (it requires SCE) and is emulated, which yields the return value for free.

Pieces:
1. **CR3 tracking** (the one capability that needs it, section 2): enable CR3-load exiting; on each CR3 load, if the new CR3 is in scope, set the real guest EFER.SCE=0 and mark `vcpu->in_target = 1`; otherwise restore SCE=1 and clear the flag. The CR3 load is emulated (write new CR3; INVVPID / flush per the table in the audits (I-F15); keep PCID bit-63 semantics).
2. **EFER shadow**: intercept `RDMSR`/`WRMSR` of `IA32_EFER`. The guest always reads its intended EFER (SCE=1; on AMD also SVME=0, section 10). A guest `WRMSR EFER` updates the shadow; the real value is recomputed (shadow with SCE forced to 0 while `in_target`). This also fixes A-F10f.
3. **`#UD` intercept** (Intel exception bitmap bit 6; AMD exception intercept 6). Handler: read the instruction bytes at guest RIP with the safe walker (Intel does not give an instruction length for hardware `#UD` faults; AMD's decode assist covers only NPF/`#PF`). Match exactly `0F 05` (SYSCALL) or `0F 07` / `48 0F 07` (SYSRET). Anything else is a genuine `#UD`: re-inject unchanged. This exactness is the safety property.
4. **SYSCALL emulation** (pure function, unit-testable in user mode): `RCX = next RIP; R11 = RFLAGS; RIP = LSTAR; RFLAGS = (RFLAGS & ~FMASK) with RF cleared and bit 1 set; CPL = 0; CS.selector = STAR[47:32] & 0xFFFC; SS.selector = STAR[47:32] + 8`; CS and SS descriptor caches set to flat 64-bit kernel code and flat data (base 0, limit 0xFFFFF, G=1, DPL 0; CS L=1). From memory of the SDM/APM; **unverified** in detail; the unit tests must be written from the manuals, not from this paragraph.
   Argument capture before the emulation: service number = EAX; arguments 1-4 = R10 (caller's RCX), RDX, R8, R9; additional arguments are on the user stack at RSP+0x28 and following (from memory of the x64 Windows calling convention, **unverified** for the stub frame). The first `syscall_stack_args` (default 4) qwords are read with the safe walker; failures are recorded as `ARGS_PARTIAL`.
5. **SYSRET emulation**: canonical-check `RCX` (else inject `#GP(0)` as hardware does); `RIP = RCX; RFLAGS = (R11 & 0x3C7FD7) | 2` (mask value from memory, **unverified**); `CPL = 3`; selectors from `STAR[63:48]`: 64-bit return CS = `+16 | 3`, SS = `+8 | 3`; compatibility-mode return CS = `STAR[63:48] | 3`.
6. **Thread identity**: read the guest `IA32_KERNEL_GS_BASE` (after SYSCALL emulation and before the kernel's `swapgs`, the kernel PCR base is in KernelGsBase) and read `KPCR + 0x188` for `KPRCB.CurrentThread` (offset from memory, **unverified**; the driver validates it at START by comparing against `KeGetCurrentThread()` on each CPU and refuses syscall tracing if it does not match). `ETHREAD` pointer is the thread id. A small hash table keyed by thread pointer holds the pending service number so the return record can name the call even if the thread migrates CPUs. Entries are replaced, not grown (bounded).
7. **MSR values**: `STAR`, `LSTAR`, `FMASK` are live MSRs on Intel (readable in root with `__readmsr`, because VMX does not swap them); on AMD they live in the VMCB state-save area (offsets after the layout fix, A-F1). The backend interface exposes `get_syscall_msrs(vcpu)`.

### 6.3 Per-vendor differences
- Intel: exception bitmap `#UD`; segment descriptor caches updated through VMCS guest segment fields (selector, base, limit, access rights; rights encoding verified correct in the audit); instruction length is not used.
- AMD: `#UD` is an exception intercept; guest segment state in the VMCB state-save area uses the 12-bit attribute encoding (bits 8-11 for AVL, L, D/B, G, A-F2) which must be fixed first; `NRIPS` not applicable to emulated instructions (we advance by the decoded length).
- Both: two exits per traced syscall, plus one exit per context switch while syscall tracing is on. Under nested virtualization each exit also costs an L0 round trip, so slowdown is larger. Rough scale only; **unverified** until measured. A cost guard emits `EV_DIAG(OVERHEAD)` when time spent in root exceeds 25% of wall time over 5 s; it does not stop anything.

### 6.4 Events
`EV_SYSCALL_ENTER {service, thread, user rip, user rsp, r10, rdx}` + 1-2 continuation records (`r8, r9, stack args`). `EV_SYSCALL_EXIT {service, thread, rax}` when a `SYSRET` is observed. Calls that leave the kernel by `IRETQ` (for example after APC delivery or `NtContinue`) produce no exit record; the enter record always exists. Service number to name mapping is done by the workbench from the target build's tables, not by the hypervisor.

### 6.5 Budgets and failure behaviour
- Log filter bitmap: 8192 bits (service numbers, with the Win32k table bit as in the service-number high bits; **unverified** exact layout) in non-paged memory, read in root.
- Token bucket per class per CPU (default 20,000 records/s/CPU, burst 2,000). Over budget: drop and count; the next successful record is preceded by `EV_LOST`.
- Total event cap per session (default 10 million) then `EV_SESSION(budget_exhausted)`; tracing keeps running for emulation but stops emitting.
- Invariant to protect against a very bad failure: SCE must be 1 whenever the CPU is not running a scoped target. Enforced by: CR3 handler, the devirtualize path (restore from shadow before leaving), and an assert in the flight recorder at every non-scoped exit (mismatch is a bugcheck, `HV_BC_SCE_STATE`).
- If `#UD` bytes do not match, or emulation preconditions fail (non-canonical RIP etc.), the handler injects the architectural fault; it never "skips" an instruction.

### 6.6 Hostile behaviour and response
- Direct `syscall` instructions (not via ntdll): same path, caught.
- Heaven's gate / WoW64: 32-bit code far-calls into 64-bit and uses `syscall`; handled the same (the emulation does not depend on the caller's code segment, only the 64-bit-mode semantics).
- `int 2e` (legacy gate) and `sysenter` (not used by x64 Windows): not traced. **Unverified** whether 32-bit processes on x64 Windows can reach the kernel by either; I believe WoW64 uses the 64-bit `syscall` path, from memory.
- Sample reads EFER: shadow returns the intended value.
- Sample measures syscall latency with RDTSC: two extra exits per call; TSC compensation (section 10) applies. Other clocks are not corrected.
- Sample changes thread priority/affinity to sit on a CPU we do not track: the CR3 path is per CPU and covers all CPUs.

### 6.7 Out of scope in v1
`IRETQ`-return exit records; per-syscall result decoding (NTSTATUS names, structure arguments); tracing win32k graphics batching; kernel-originated `Zw*` calls.

Current code: nothing exists. `vmcs_setup_controls` requests neither CR3 exiting nor `#UD`; the MSR bitmap is all zero (no MSR exits); `svm_msr_common`/EFER trap handlers write the host EFER (A-F10c) and are removed. Disposition: new (`syscall.c`, `emu_syscall.c` pure logic) plus rewritten MSR handling.

---

## 7. Memory-access tracing (scoped, budgeted)

### 7.1 Behaviour
`MEMTRACE_ADD(scope, va range or gpa range, kinds = R|W|X, budget)`: log accesses to chosen pages. For one chosen process this is the "memory access" half of requirement 3. It is page-granular and costs two exits per access, so it is intended for small, chosen regions (a configuration blob, a decrypted key buffer, an import table), not whole heaps.

### 7.2 Mechanism
Same watch table (section 3), additional states:
- `TRACE_NOACCESS`: Intel R=W=X=0; AMD P=0 (NPF on any access). Every access faults.
- On a fault in scope: log `EV_MEM_ACCESS`, grant the faulting access kind for one instruction (read -> R; write -> R+W; fetch -> R+X), single-step (section 5.2 primitive), then restore `TRACE_NOACCESS`.
- Out-of-scope faults on the same page (another process mapping it): step without logging, count in `exit_budget`.

Access size and value are not available from the hardware exit. The event records GPA, linear address (when valid), RIP, CR3, CPL and access kind; the workbench disassembles the instruction at RIP to get operand size and registers. The hypervisor does not decode instructions in v1.

**Coarse alternative (no per-access exits).** Where nested-table accessed/dirty bits exist (Intel EPTP bit 6 when the capability is present; AMD NPT: see the matrix, **unverified**), `MEMTRACE_SCAN` clears A/D on the chosen pages, lets the guest run, and reads them back on a timer from the control plane. The result is "pages touched in this interval", with no RIP. Overhead is near zero. Useful as a first pass to decide which pages deserve exact tracing. Stage 5 (section 13).

### 7.3 Budgets and failure
Per-page `exit_budget`, per-region event budget, global rate guard (3.6). When a page is exhausted it becomes `RELEASED` with `EV_PAGE_RELEASED(reason=BUDGET, counts)`. Dropped accesses are counted per page.

### 7.4 Hostile behaviour
Same as hooks (5.6): copying data to another page defeats a page-keyed trace; the client re-resolves. A sample can also make the traced page hot (tight loop over it); the budget turns that into a bounded loss of detail, not a stall. Timing exposure and the TSC compensation caveat apply.

Disposition: new, built on the shared watch table (section 3). Existing `HV_EVENT_EPT_READ` type is unused today and is replaced by `EV_MEM_ACCESS`.

---

## 8. Guest memory read and dump

### 8.1 Behaviour
- `READ_GPA(gpa, len)`: read guest-physical memory (existing IOCTL; `vmi_read_guest_physical` is a stub returning `HV_ERR_INVALID_ARG` today and the IOCTL path already caps a request at `ALETHEIA_READ_MAX` = 1 MiB).
- `READ_VA(pid or cr3, va, len, flags)`: read from the target's virtual address space without inducing page-ins (`flags.no_fault`), returning per-page status.
- `SNAPSHOT_GET(slot)` / `SNAPSHOT_RELEASE(slot)`: retrieve and free a page captured at an event instant.
- `SCAN_PROCESS(pid)`: list present user pages (VA, GPA, W/NX/U flags), bounded output, to help the client choose what to watch.

### 8.2 Mechanism
There are two readers with one shared walker.

**Shared pure-logic walker** (`gva_walk.c`, user-mode testable): input `(cr3, gva, read_phys callback)`; handles 4-level paging, 2 MiB and 1 GiB leaves, canonical checks, and masks PCID/no-flush bits; returns GPA and the accumulated U/S, W, NX. It supports only 4-level guest paging (LA57 refused at START). It treats not-present entries as a result (not an error) and never faults.

**Control-plane reader (PASSIVE).** `read_phys` = `MmCopyMemory(..., MM_COPY_MEMORY_PHYSICAL)`. Physical reads from inside the guest go through the guest's normal nested-paging data view, so a hooked page reads as the original bytes (shadow pages are never visible to data reads). No hypercall is needed.

**Root reader.** `read_phys` = a per-CPU window into a hypervisor-owned host mapping of physical memory (the host address-space design owns how this window is created; this specification requires only: valid in root, non-allocating, per-CPU scratch pages or a full direct map, bounds-checked against the highest mapped GPA). Used for event-time snapshots and for reading syscall arguments, IRP contents and instruction bytes. Reads that cross into an unmapped or non-RAM GPA fail with a status code and a zero-fill.

**Snapshot arena.** 1024 slots of 4 KiB (default 4 MiB), allocated at START. Root takes a snapshot by copying the page into a free slot (slot allocation is a lock-free bitmap CAS). Arena full: the event is emitted with `flags.SNAPSHOT_DROPPED`; the client then reads the page through `READ_GPA` (content may have moved on).

**Pinning.** Watch arm (control plane, strict path) locks the target pages with `MmProbeAndLockPages(IoReadAccess)` on an MDL for the target range (inside `KeStackAttachProcess`) so the memory manager cannot page them out and reuse the PFN under the watch. Read access is used on purpose: asking for write access would force copy-on-write on shared pages and perturb the target. Unverified interactions to test: behaviour of `VirtualFree`/`NtProtectVirtualMemory`/section unmap on MDL-locked pages, and the locked-page quota. A page-table walk records, per watched VA, the PFN at arm time; `WATCH_REVALIDATE` re-walks and moves watches whose PFN changed (rate-limited).

### 8.3 Dump semantics (what "capture the unpacked code at that moment" means)
- At `EV_PAGE_EXEC_AFTER_WRITE` the faulting page, and up to `snap_pages_per_event` adjacent dirty group pages, are copied at exit time. The instant is consistent for that vCPU; other CPUs can still write during the copy. The hash audit detects a page changed between snapshot and later reads.
- The client reconstructs a region by calling `READ_VA` for the remainder; the hypervisor cannot freeze other threads. Spinning a vCPU in root waiting for the client is rejected: interrupts are masked, other CPUs would stall in IPIs, and the system would watchdog-bugcheck.
- PE reconstruction, import repair and relocation are workbench work.

### 8.4 Failure and limits
Reads above the highest RAM/MMIO GPA fail without touching hardware. `READ_GPA` of MMIO ranges is refused (device side effects); only ranges the memory manager reports as RAM are allowed (`MmGetPhysicalMemoryRanges` at START, **unverified** that it is complete for hot-added memory; VM memory is fixed size on this setup). Reads from the page-table walker that hit a page paged out return `NOT_PRESENT` for that page; with `no_fault` the hypervisor does not bring it in.

Disposition: `vmi_read_guest_physical` rewrite; `vmi_read_guest_virtual` new; the IOCTL length checks in `HvDispatchDeviceControl` are verified correct and kept; snapshot arena new.

---

## 9. Bounded event log delivered to user mode

### 9.1 Behaviour
The client receives an ordered, bounded stream of fixed-size records. Overflow never blocks the guest and never loses the fact that events were lost. The workbench converts records to its trace format (the `.altrace` format referenced by the suite-plan documents; I did not read its schema, so the mapping from record type to trace item is owned by the workbench side, not defined here).

### 9.2 Record format (ABI v1)
64 bytes, no implicit padding, every field written on every record (no uninitialised kernel bytes cross to user mode). The existing `HV_EVENT` is 64 bytes and `C_ASSERT`ed, but has no sequence number and no flags, and its type enum is incomplete. Replacement layout, same size:

```
typedef struct _HV_EVENT {      // 64 bytes
    u64 seq;       // 0   global sequence (interlocked); gaps appear only at EV_LOST
    u64 tsc;       // 8   guest-visible TSC (after hide-compensation offset) at exit entry
    u16 type;      // 16  HV_EVENT_TYPE
    u16 cpu;       // 18  logical processor
    u32 flags;     // 20  priority class, CONT count, SNAPSHOT_DROPPED, WRITE_UNSEEN, ...
    u64 rip;       // 24
    u64 cr3;       // 32  masked
    u64 a0, a1, a2;// 40/48/56 per-type payload (below)
} HV_EVENT;
```
A `HV_LOG_ABI_VERSION` constant is returned by `QUERY`. Unknown types are skipped by the converter. A record may be followed by 1-3 continuation records (same CPU ring, contiguous, `flags.CONT_COUNT`), used by syscalls, hooks, IOCTLs.

Types (initial set):

| Type | Priority | a0 / a1 / a2 |
|---|---|---|
| `EV_SESSION` | critical | state / detail / - |
| `EV_LOST` | critical | count lost / since seq / - |
| `EV_DIAG` | critical | code (OVERLOAD, OVERHEAD, SPURIOUS, ...) / value / - |
| `EV_SCOPE` | critical | action / pid / flags |
| `EV_PAGE_WRITE` | normal | gpa / gla / generation+cpl+group |
| `EV_PAGE_EXEC_AFTER_WRITE` | critical | gpa / gla (first fetched address) / generation, stage, snapshot slot |
| `EV_PAGE_RELEASED` | critical | gpa / reason / counters |
| `EV_SYSCALL_ENTER`, `EV_SYSCALL_EXIT` | normal | service / thread / (continuations carry args, rax) |
| `EV_MEM_ACCESS` | normal | gpa / gla / kind+cpl+budget_left |
| `EV_HOOK_HIT` | normal (critical on first) | hook id / rsp / return address (+ continuation regs) |
| `EV_DRV_IOCTL` | normal | control code / in len, out len / buffer ptr (+ continuation: first input bytes) |
| `EV_DRV_LOAD`, `EV_DRV_UNLOAD` | critical | base / size / name hash |
| `EV_DRV_PRIV` | normal | op (MSR, CR, IO) / index or port / value |

### 9.3 Structure
One ring per vCPU, single producer (that CPU in root, no lock) and one consumer (the drain path). Default 4096 records (256 KiB) plus a **critical reserve** of 256 slots usable only by critical-priority types, so a flood of syscall records cannot starve `EV_PAGE_EXEC_AFTER_WRITE`. Ring memory is non-paged pool allocated at START. Producer: write all 64 bytes of the slot, then publish `head` with a release store (x86 TSO plus a compiler barrier, `_ReadWriteBarrier`; the record must be fully written before `head` moves). Consumer: read `head` with acquire, copy records, then publish `tail`.

Ordering: the global `seq` comes from one interlocked increment per event (small cost next to an exit). The consumer merges rings by `seq`. A late event with a lower `seq` can arrive in a later batch; the converter sorts. The log does not promise a total real-time order across CPUs.

### 9.4 Overflow and rate limits
- Ring full: drop the new record (keep earliest context, which matters for unpacking), increment a per-CPU `dropped` counter, and on the next successful write emit `EV_LOST{count}` first (uses a reserve slot).
- Token buckets per event class per CPU before the ring (6.5, 3.6), so a rate limit is applied without consuming slots.
- Session-wide cap on records and bytes (default 10 million records) -> `EV_SESSION(budget_exhausted)`.

### 9.5 Delivery
`DRAIN(max)`: copies up to `max` records (`max * 64 <= 1 MiB`, as today), merged and sorted. A wait variant (`DRAIN_WAIT(timeout)`) pends the IRP and is completed by the sync agent timer (3.4) when any ring is non-empty. A user-mapped ring (zero-copy) is a possible later optimisation, not v1: it adds a user-visible shared mapping and a trust boundary.

Root never calls `DbgPrintEx`, so the existing `HV_LOG` macro in `vmi.c` (compiled out in release; deadlock-prone in debug, I-F26) is removed. Diagnostics use the flight recorder (11.6).

Disposition: `HV_EVENT_LOG` single ring with an unspecified multi-producer story is rewritten as per-CPU rings; `HV_EVENT` layout changes (new `seq`, `type`/`cpu`/`flags` split, `a0..a2`); `vmi_log_event`, `vmi_drain_events` become real; `IOCTL_ALETHEIA_DRAIN` and `ALETHEIA_STATUS_OUT` (`events_dropped`, `event_capacity`) are kept and extended (capability mask, ABI version, per-CPU drops).

---

## 10. Hiding from a sample (best effort)

### 10.1 Scope of the claim
These measures reduce what a *user-mode* sample can learn about the hypervisor. The test environment is itself a Hyper-V guest, so the sample can always see that it runs under a hypervisor (the L0 one). This capability does **not** hide the VM and does not defeat generic sandbox checks (CPU count, uptime, MAC, driver and registry artefacts of integration services). It addresses detection of Aletheia HV as an additional layer. A kernel-mode sample (a rootkit, a vulnerable-driver abuser) can find us: the driver image and device exist in the guest. That is out of scope.

### 10.2 Measures, mechanism, and honest limits

| Vector | Measure | Limit |
|---|---|---|
| CPUID hypervisor-present bit and 0x4000_0000 leaves | Never set our own; forward the L0 leaves unchanged if L0 exists. Do not hide L0's leaves: Windows already uses them as an enlightened guest, and hiding them can break it (**unverified** exact breakage; the safe policy is pass-through). | Sample sees L0. |
| CPUID VMX (Intel leaf 1 ECX[5]) / SVM (AMD 8000_0001 ECX[2]) | Report absent, because we do not emulate nested virtualization (I-F20). Matching shadows: `IA32_FEATURE_CONTROL` reports locked with VMX off; `IA32_VMX_*` MSR reads (0x480-0x491) inject `#GP`; CR4.VMXE write attempts inject `#GP` and the guest reads CR4.VMXE as 0 via the CR4 guest/host mask and read shadow (I-F19); AMD: `EFER.SVME` reads as 0 via the EFER shadow (section 6), `VM_CR` reports SVMDIS=1, `VM_HSAVE_PA` reads 0 and writes inject `#GP` (A-F10). | A CPU that is known to support VMX under L0 now looks like it does not. Inconsistent if the sample cross-checks model-specific tables. |
| `VMCALL`/`VMMCALL` probes | Inject `#UD` unless CPL 0 and magic and token match (3.5). Identical to a CPU not in virtualization. | None known at ring 3. |
| Timing (RDTSC around a trapped instruction) | TSC offsetting: at the end of each non-trivial exit, subtract the measured cycles spent in root from the VMCS/VMCB TSC offset, so the guest TSC does not advance during our time. | Only the TSC is corrected. HPET, APIC timer, `KUSER_SHARED_DATA` interrupt time, network time, and cross-CPU TSC comparison are not. Under Hyper-V the reference-time page is TSC-based, so QueryPerformanceCounter follows the TSC; wall-clock sources do not. Cache and TLB timing (EPT/NPT double walk) is not hidden. |
| Device name probes | Control device not reachable by name during a session: randomise the device and symlink name at START, return it to the client, and remove the symlink after the client has opened its handle. SDDL already limits opens to SYSTEM/Administrators (verified in `HvDispatchDeviceControl` setup). | An administrator-level sample can still enumerate handles and device objects. |
| Hypervisor memory | Pages the guest never needs after launch (VMCS/VMCB, HSAVE, host stacks, MSR bitmaps, host page tables) are marked not-present in the nested tables with a handler that bugchecks on any guest access (`HV_BC_HV_PAGE_TOUCHED`). This is hardening against corruption as much as hiding. Nested-table pages themselves stay guest-accessible because the control plane writes them. | A kernel-mode sample can scan the rest of the driver. Stage 7 (section 13). |
| Debug artefacts | No hardware debug registers, no `INT3`, no code patches in the sample: hooks use shadow pages or page traps (section 5). | None beyond hook-specific limits. |
| Exit side effects | Guest-visible CR4/EFER/MSR shadows complete; `RDTSCP`, `INVPCID`, `XSAVES` enabled so instructions do not `#UD` (already requested in `vmcs_setup_controls`); `WAITPKG` instructions enabled when allowed (I-F19). | A differential test (run the same binary with and without the HV and compare) will show behavioural differences wherever the measures above leave a gap. |

### 10.3 Failure behaviour
Hide measures never fail a session. If a shadow cannot be installed (feature absent), the hide level reported in `QUERY` drops and the session records `EV_SESSION(hide_degraded, bitmask)`. Exceptions to this rule are correctness shadows (EFER.SCE shadow, VMXE/SVME masking), which are required for the capability they serve and fail the arm call if unavailable.

### 10.4 Hostile responses and out-of-scope
A sample that detects the HV and behaves differently: the event stream shows it (syscalls for `NtQuerySystemInformation(SystemModuleInformation)`, `NtOpenFile` on our device names, `cpuid` leaf probes via `EV_DIAG(CPUID_PROBE)` if enabled). Out of scope: defeating timing side channels, hiding L0, hiding the guest driver from kernel code, anti-anti-VM for other VM checks.

Disposition: CPUID/MSR handlers (`vmexit_handle_cpuid`, `vmexit_handle_msr_read/write`, `svm_handle_cpuid`, `svm_msr_common`) rewritten per I-F10, I-F19, I-F20, A-F10; detection code kept.

---

## 11. Load, start, stop, rollback, power

### 11.1 Load
`DriverEntry` only probes (verified safe today: vendor, VMX/SVM checks, no VMXON). Creates the control device with the existing SDDL; records the System-process address-space root for host use (done in `DriverEntry` or by attaching to the System process, not from an IOCTL caller's context, I-F3/A-F7d); registers the power-state callback (11.5), the process/image notify callbacks only when a session needs them, and the bugcheck callback (11.6). It does not touch VMX/SVM. Exclusive control: the first handle that opens the device with write access becomes the owner; others get read-only `QUERY`; closing the owner handle disarms everything and, unless `auto_keep` is set, stops the session (a crashed client does not leave traps armed).

### 11.2 START (all-or-nothing)
1. **Preflight at PASSIVE**: capability gating (section 1). On failure return a status naming the missing feature; nothing allocated.
2. **Allocate everything for every CPU** at PASSIVE: per-vCPU region (VMXON/VMCS or HSAVE/VMCB), host stack, MSR bitmap or MSRPM/IOPM, event ring, flight recorder; global shared tree, split pool, watch table, snapshot arena, hook-page pool, scope table. One owner per allocation (the double allocation between `HvAllocVcpu` and `vmcs_alloc` goes away, I-F8, A-F18). Failure at any point frees everything and returns insufficient resources.
3. **Prepare phase on each CPU** (affinity loop at DISPATCH, as the audit found correct): enable VMX/SVM, load structures, run no guest. Failure anywhere: undo prepare on CPUs already done (VMXOFF/clear SVME), free, fail.
4. **Launch phase**, CPU by CPU. Each launch returns a status into the orchestrator. If CPU *k* fails to launch, CPUs 0..k-1 are running as guests; unload them (11.3) and fail the START. Running with some CPUs not virtualized is rejected because the sample could then execute on an untraced CPU.
5. **Commit**: all-context nested-TLB invalidation on every CPU (INVEPT all-context, INVVPID; AMD flush request for all ASIDs) (I-F15); set `g_hv.state = READY`; reset epochs and counters.
6. Only then are arm calls allowed. During steps 3-4 the nested tree is identity RWX with no watches, so a half-launched machine behaves like an unvirtualized one.

Two-step bring-up milestone for risk containment (also in section 13): first run with nested paging disabled (Intel: EPT off; AMD: NP off) to validate launch, exit, and unload paths in isolation; then enable the identity tree. Both are legal for a guest that is already in 64-bit paged mode.

### 11.3 STOP and unload
1. Disarm all watches and hooks; strict sync (3.4). Remove scope entries; unpin MDLs.
2. Stop the sync agent and notify callbacks; flush queued DPCs; the agent thread is waited for.
3. Devirtualize every CPU **simultaneously** through `KeIpiGenericCall`, each CPU executing the `HV_CALL_UNLOAD` hypercall. The hypercall is the continuation point: each CPU resumes at the instruction after the hypercall. This replaces the global "unload latch" which makes every CPU unload at an arbitrary exit (I-F5, A-F8b). The handler: restores guest state not preserved by exit (GDTR/IDTR limits, FS/GS/DS/ES selectors and bases, DR7, DEBUGCTL, guest CR3 if the host CR3 differs, EFER from the shadow with SCE=1, RFLAGS via an `IRETQ`-style atomic frame, no `popfq` while on the hypervisor stack) (I-F7); Intel: VMCLEAR, VMXOFF (check CF/ZF), clear CR4.VMXE only if it was clear before we set it (I-F23), flush stale TLB state (toggle CR4.PGE), INVVPID/INVEPT as needed; AMD: VMLOAD guest state, `STGI` first, clear EFER.SVME, zero `VM_HSAVE_PA`, flush. Then `ret` into the guest.
4. At PASSIVE, free every region. Only now, and only if every CPU confirmed devirtualization, may the driver unload. `HvDriverUnload` must refuse (bugcheck is worse than a leak) if a CPU did not confirm; the confirmation is the hypercall's return value. (This replaces the current halt loop in `hv_vmexit_finish_unload`, a `for(;;) __halt();`, I-F4.)

### 11.4 Partial failure at runtime
A processor that cannot continue (unexpected exit reason, VM-entry failure, inconsistent state) bugchecks with recorded state (11.6). There is no mode in which one vCPU is silently dropped from virtualization mid-session.

CPU hot-add: `KeRegisterProcessorChangeCallback` vetoes a new processor while a session runs (the callback may fail the add; **unverified** for the exact flags, from memory). Hyper-V does not hot-add vCPUs in the configurations I expect to use, so this is a safeguard.

### 11.5 Power transitions and liveness
- Sleep/hibernate: register for the system power-state callback (`\Callback\PowerState`, `ExRegisterCallback`; argument values from memory, **unverified**). On "going to sleep": disarm, devirtualize all CPUs (same path as STOP) but keep the session configuration in non-VMX memory. On "back to S0": re-virtualize and re-arm from the saved configuration. Watch GPAs are re-resolved on re-arm.
- If a sleep/resume or a VM save/restore occurs without the callback running, CPUs return outside VMX/SVM. Any hypercall on such a CPU would `#UD` in the kernel (I-F21). So every control-plane use of `HV_CALL_*` is preceded by a liveness probe: a CPUID with a private leaf and the session token in ECX; a virtualized CPU answers with the signature; an unvirtualized one returns ordinary CPUID data (and the probe cannot be distinguished from "unknown leaf" by a sample without the token). On mismatch the control plane marks the session `FAILED` and does not issue hypercalls.
- Hyper-V checkpoint/save/restore with nested virtualization: **unverified** whether it is supported with an active L1 hypervisor. Treat save/restore as unsupported until tested; document "stop the session before checkpointing".

### 11.6 Failure policy and diagnosability
Every unexpected condition ends in `KeBugCheckEx` with a driver-specific bugcheck code (not an existing Windows code; the current placeholder 0xE1 is `WORKER_THREAD_RETURNED_AT_BAD_IRQL`, I-F26) and parameters `(reason, vcpu, guest RIP, packed exit reason/qualification/state)`. The code value is to be chosen unused; I have not verified a free range.

Flight recorder: per CPU, 1024 entries of 32 bytes `{tsc, exit reason, guest RIP, qualification, action}` written by every exit, non-paged, always on, including release builds. A bugcheck reason callback (`KeRegisterBugCheckReasonCallback`) adds the recorders and the watch-table header to the dump. This is what makes "a bug crashes the machine" into "a bug crashes the machine with the last 1024 exits per CPU".

KeBugCheckEx from root: the bugcheck path runs on the hypervisor stack with IF=0, the host GS base set to the guest's KPCR, and host CR3 equal to the System root, so the kernel can still find its data; other CPUs remain virtualized and transparent. Whether the crash dump write succeeds from that state is **unverified** and must be tested early (stage 1 acceptance). Fallback if not: devirtualize the failing CPU, then bugcheck from guest context.

### 11.7 Driver Verifier survivability
- All HV code that can run at DISPATCH or above, or in root, lives in non-paged sections. No `PAGE` or `INIT` code is reachable from the IPI callbacks or the exit path.
- Every allocation is `ExAllocatePool2` non-paged NX with the pool tag; freed on every path. Low-resources simulation drives each failure branch of START and arm calls to rollback.
- Special pool and force-IRQL checking: root never touches pageable memory; an out-of-bounds write in root faults and becomes a diagnosed bugcheck.
- Nothing remains scheduled at unload: timers cancelled, threads waited, DPCs flushed (`KeFlushQueuedDpcs`), notify callbacks removed, MDLs unlocked, `ObDereferenceObject` of every `EPROCESS`.
- Repeated START/STOP: the code allocates fresh regions each time and does a full TLB invalidation at commit, because a freed table page can be reallocated at the same physical address (I-F15).

Disposition (whole section): `hv_virtualize_all_processors`, `hv_devirtualize_all_processors`, `hv_virtualize_current_processor`, `hv_devirtualize_current_processor`, `HvDriverUnload` are rewritten. `hv_vmexit_finish_unload` and `hv_vmx_failure` (placeholder bugcheck code) are rewritten. `asm_devirtualize_and_resume` is rewritten (I-F7). `hv_for_each_cpu` affinity loop is kept for prepare and launch.

---

## 12. Kernel-driver tracing

### 12.1 Behaviour
`DRIVER_TRACE(name or image base, flags)` traces one kernel driver: (a) IOCTL dispatch: each `IRP_MJ_DEVICE_CONTROL` entering the driver is logged with control code, buffer lengths, caller identity, and the first bytes of the input buffer; (b) memory access by the driver and to the driver's data; (c) optionally its privileged operations (MSR, CR, I/O port). Together this is the trace layer for dynamic driver analysis (for example vulnerable-driver triage).

### 12.2 Mechanism
**Module tracking** (control plane): `PsSetLoadImageNotifyRoutine` reports image base/size for kernel images; `ZwQuerySystemInformation(SystemModuleInformation)` at START covers drivers already loaded. The driver's `DRIVER_OBJECT` is found through `ObReferenceObjectByName` on `\Driver\<name>` (undocumented export; **unverified** availability and exact signature; alternative: walk the loaded-module list and the object directory). Events `EV_DRV_LOAD/UNLOAD`.

**IOCTL dispatch**: an execution hook (section 5) on the address stored in `DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL]`, resolved at arm time. Tier 1 is strongly preferred for kernel code (shared text pages are executed by the whole system; Tier 2 would trap every instruction on that page for every process and is refused for kernel hooks unless the analyst passes `allow_slow_kernel_hook`). At the hook, with the x64 convention RCX = `DEVICE_OBJECT*`, RDX = `IRP*`: read through the safe walker (never a direct dereference: a kernel pointer can be paged out or invalid):
- `IRP.Tail.Overlay.CurrentStackLocation` -> `IO_STACK_LOCATION`: `Parameters.DeviceIoControl.IoControlCode`, `InputBufferLength`, `OutputBufferLength`, `Type3InputBuffer`; `IRP.AssociatedIrp.SystemBuffer`; `IRP.RequestorMode`.
- Offsets are derived at compile time with `FIELD_OFFSET` against the WDK headers (WDK 10.0.26100.0 is installed), not hard-coded. The input buffer is read for METHOD_BUFFERED from `SystemBuffer` (kernel VA) up to `drv_input_bytes` (default 256); METHOD_NEITHER user pointers are logged as pointers only (the user address space may not be the current one).
- Caller identity: `IRP.Tail.Overlay.Thread` -> `ETHREAD`; PID resolution from `ETHREAD` uses offsets that are build-specific and not in the WDK headers. v1 logs the `ETHREAD` pointer and the current CR3; the client maps it to a PID via the process notify records.

**Return/completion** is not traced in v1. A hook on `IofCompleteRequest` filtered by a pending-IRP table gives completion status but traps a very hot kernel function; defer to a later stage.

**Driver memory access**: the memory-trace machinery (section 7) on the driver's data sections (and optionally code for execution coverage), with scope kind `IMAGE_RANGE` instead of `CR3`: events are kept when the access RIP lies inside `[base, base+size)` or when the target page lies inside it, per policy. The shared watch-table entry carries the scope id, so one kernel page can be traced for one driver without logging unrelated hits.

**Privileged operations (stage 6)**: Intel MSR bitmap bits for chosen MSRs (read/write), CR0/CR4 guest/host masks for chosen bits (for example CR0.WP), I/O bitmaps; AMD MSRPM bits (requires `SVM_ICPT_MSR_PROT` set, A-F10a), CR intercepts, IOPM. The handler logs the operation with the RIP and passes it through by executing the same operation in root *only for allow-listed indices* (non-allow-listed MSR indices inject `#GP(0)`, which is what I-F10/A-F10e require anyway). A privileged-op trace is filtered by RIP-in-driver.

### 12.3 Events
`EV_DRV_IOCTL` + continuation (input bytes). `EV_DRV_LOAD/UNLOAD`. `EV_DRV_PRIV`. `EV_MEM_ACCESS` with scope kind in `flags`.

### 12.4 Budgets and failure
Hook budgets (5.5); per-driver event cap; Tier-2 refusal for kernel pages (above). If the `MajorFunction` slot changes after arming (the driver or a filter rewrites it), a write watch on the `DRIVER_OBJECT` page notices it; because that page is nonpaged pool shared with other objects, it is rate-limited and the hook is re-resolved by the control plane. If it cannot be re-resolved, the hook is removed with `EV_DIAG`.

### 12.5 Hostile behaviour and response
A driver under analysis can unhook itself, overwrite its own dispatch pointer, run its IOCTL code from a different page, or hide the IOCTL path behind `IRP_MJ_INTERNAL_DEVICE_CONTROL` or a filter. Responses: dispatch-slot write watch (above); `EV_DRV_LOAD` for any new image; multiple `IRP_MJ_*` slots hookable by the client. A driver that probes for hypervisors uses the same vectors as 10.2. PatchGuard: shadow-page hooks keep the original bytes visible to reads, which is what PatchGuard's integrity checks perform; whether PatchGuard reacts to anything else (CR4/CR0 changes, descriptor limits after unload, stale GDTR/IDTR) is **unverified** (both audits).

### 12.6 Out of scope
Completion status and output buffer decoding; DMA and hardware-level traces; hypervisor-level tracing of other kernel-mode drivers that run before ours loads (boot drivers); HVCI/VBS-protected guests (cannot start, section 1).

Disposition: all new (`drvtrace.c`, driver-side module tracking).

---

## 13. Delivery order

Each stage is an engineering milestone with acceptance conditions that can fail. Intel and AMD backends proceed in parallel against the common core; the AMD backend is testable now (Hyper-V guest on the Zen 3 host); the Intel backend waits for hardware or a nested-virtualization cloud VM, so no Intel claim is validated before then and every Intel path is **untested on silicon** until that point.

**Stage 1: load, virtualize every CPU, run stably, unload (both vendors). This is the first working version.**
Contents:
- Pure-logic library with user-mode tests: MTRR/memory-type arithmetic, nested-table builder, safe walker, ring buffer, state-machine transition table, `emu_syscall` (written but not enabled), layout asserts (VMCB offsets per A-F1 etc.).
- Capability probe and gating (section 1); `QUERY` returns capability mask and ABI version.
- START/STOP orchestration (section 11): all-or-nothing, rollback, serialised under a lock, per-vCPU launch continuation, per-vCPU unload via hypercall continuation, device exclusivity.
- Both backends: launch with correct guest RIP/RSP/RAX seeding, host stack and host CR3, exit loop with XMM save/restore, event re-injection, MSR/CPUID/XSETBV/CR handlers with validation and `#GP` injection for unknown MSRs, VMX/SVM instruction `#UD`, `RDMSR`/`WRMSR` shadows needed for correctness (EFER.SVME, CR4.VMXE, FEATURE_CONTROL), per-vendor TLB invalidation including after launch, nested paging identity tree covering all of MAXPHYADDR with no watches. Milestone 1a without nested paging, then 1b with the identity tree.
- Hypercall with CPL + token checks; `PING`, `SYNC`, `UNLOAD` only.
- Event rings and flight recorder with bugcheck callback; `EV_SESSION`, `EV_DIAG`, `EV_LOST` only; `DRAIN`.
- Power callback devirtualize/re-virtualize; process-affinity independence (host CR3 = System).
- Fail-safe: default branch of every dispatcher bugchecks with state.
Acceptance: 1,000 START/STOP cycles on a 4-vCPU VM; Driver Verifier (special pool, force IRQL, low resources simulation, deadlock detection) with no violation; forced START failure on the last CPU rolls back and leaves a normal system; the analyzer process exiting after START does not crash the machine (I-F3); a sample issuing `CPUID`, `RDMSR` of a nonexistent MSR, `XSETBV` with bad values, `VMCALL`/`VMMCALL` from ring 3 produces the same behaviour as without the HV (`#UD`/`#GP`), not a bugcheck; sleep and resume (if the VM supports it) recovers.

**Stage 2: unpacking capture (requirements 1 and 6, minimum).**
Guest-memory read (8.2), scope (section 2) without CR3 exiting, shared watch table and strict sync (section 3), write-then-execute state machine, snapshot arena, event types for pages, `DRAIN`, group/stage tracking, pinning, revalidation, per-page budgets. Acceptance: a test unpacker (one-layer, then two-layer, then same-page decryptor, then multi-threaded) in a test VM produces the expected event sequence on both vendors; the exec event's snapshot hash matches the in-process unpacked buffer; killing the target releases all watches and pages.

**Stage 3: syscall trace and the correctness-level hide measures (requirement 3 part 1, and 5 baseline).**
CR3-load exiting, EFER shadow, `#UD` intercept, `emu_syscall` enabled, thread identity, filter bitmap and rate limits, TSC compensation. Acceptance: traced syscall streams of a known test program match an independent trace (for example the same program under a user-mode tracer), return values agree, SCE-invariant assertion never fires across context-switch storms, no slowdown beyond a stated budget on non-target processes.

**Stage 4: hooks and invisible breakpoints (requirement 2).**
Single-step primitive on both vendors; Tier 1 on Intel; Tier 2 on AMD and on Intel without exec-only; `HOOK_*` calls; revalidate. Acceptance: self-checksum of a hooked function passes while the hook fires; copy-and-run and copy-on-write cases behave as described in 5.6.

**Stage 5: memory-access tracing (requirement 3 part 2).**
Exact page trace with budgets; coarse A/D scan where supported. Acceptance: access sequence on a test buffer matches an instrumented reference.

**Stage 6: kernel-driver tracing (requirement 4).**
Module tracking, dispatch hook, IRP decoding, image-scope memory trace, privileged-op traps. Acceptance: IOCTL sequence of a test driver (the project's own sample driver) matches its known IOCTL sequence.

**Stage 7: hardening and extended hide (requirement 5 completion).**
Hide hypervisor private pages from the guest, randomised device name and symlink removal, dual-root KVAS support, LA57 support, NMI cross-CPU kick (strict visibility without sync-agent lag), optional user-mapped rings, IOCTL completion tracing.

Why this order: stage 1 is the foundation both audits show is entirely broken; every later capability is meaningless without a machine that survives load, launch and unload. Stage 2 is the project's headline value with the least invasive mechanism (no instruction emulation, no CR3 exiting). Stage 3 adds the first guest-state emulation (syscalls), higher risk, so it follows a working trap path. Stage 4 needs the single-step primitive, which stage 3 and 5 share, so it goes after the exit/emulation machinery is trusted. Kernel tracing reuses hooks, memory trace, and module tracking, so it is last among features.

---

## 14. Current-code disposition summary (by capability)

| Area | Keep | Fix | Rewrite | Remove | New |
|---|---|---|---|---|---|
| Detection and capability MSR reads (`vmx_check_support`, `svm_check_support`, adjust helpers) | yes (verified) | per-CPU read, `SVMDIS`, SVME-already-set checks (I-F23, A-F15) | gating in `hv_virtualize_all_processors` | | capability mask, `QUERY` |
| VMCS field/encoding tables, EPT/NPT entry formats | yes (verified) | VMCB state-save layout, segment attributes, NPF bits, VGIF names (A-F1, F2, F19) | | | |
| Launch/return, host stack, host CR3, exit loops, unload, orchestration | | | all | `g_vmexit_unload_requested`, halt loop | per-vCPU unload continuation, rollback |
| EPT/NPT identity builders and split | MTRR arithmetic, split logic (verified) | size to MAXPHYADDR, 1 GiB gating, MTRRCAP.FIX check | per-VCPU ownership -> shared tree | | split pool, shared tree |
| Watches (`EPT_WATCH`, `NPT_WATCH`, `ept_watch_page`, `npt_watch_page`) | | | all | per-VCPU arrays | shared watch table, groups, states |
| Violation handling (`vmexit_handle_ept_violation`, `svm_handle_npf`) | | | both | | state machine, spurious guard |
| `vmi_*` (`vmi_log_event`, `vmi_decode_ept_violation`, `vmi_on_ept_violation`, `vmi_on_page_fault`, `vmi_read_guest_*`, `vmi_drain_events`) | `vmi_on_page_fault` shape | | all (stubs today) | `HV_LOG` in root | event rings, snapshot arena, walker |
| Hypercall (`vmexit_handle_vmcall`, `svm_handle_vmmcall`, `asm_vmcall`, `asm_vmmcall`) | magic idea | ABI unification (A-F16) | both | `WATCH_GPA`, `UNWATCH_GPA`, `DRAIN_EVENTS` | CPL + token checks, `SYNC` |
| MSR/CPUID/XSETBV/CR handlers | CPUID zero-extension (verified) | | validation, `#GP` injection, shadows | pass-through MSR execution | |
| Event log (`HV_EVENT_LOG`, `HV_EVENT`) | 64-byte size rule | | layout v2, per-CPU rings | | flight recorder |
| IOCTL surface (`IOCTL_ALETHEIA_*`, device security, length checks) | verified correct | `READ_GPA` implementation | `START`/`STOP` orchestration | | `SELECT_TARGET`, `ARM`, `HOOK_*`, `SNAPSHOT_*`, `SCAN`, `DRIVER_TRACE` |
| Scoping, syscall tracing, hooks, memory tracing, driver tracing, hide measures | | | | | all new |

---

## 15. Open questions and unverified points (collected)

1. Which cross-CPU visibility bound is acceptable for tightening done from root (section 3.4): sync-agent lag, single vCPU, or the NMI kick brought forward.
2. Hyper-V nested exposure: execute-only EPT, MTF, NPT A/D, DecodeAssist, NRIPS, preemption timer. Unknown until probed on the test VMs; the capability mask exists so the answer changes behaviour, not code.
3. Whether `KeBugCheckEx` from root produces a usable dump (11.6).
4. Whether `KeIpiGenericCall` and the sync agent period behave as assumed on a Hyper-V guest with a few vCPUs (3.4).
5. EFER.SCE toggling cost under nested virtualization (two exits per syscall plus one per context switch); acceptable only if measured.
6. AMD TF-based single-step reliability (5.2); if not reliable AMD ships without Tier 2 hooks and without exact memory tracing.
7. Process-exit callback ordering versus address-space teardown, MDL-lock interactions with `VirtualFree`, and CR3-set races at child creation (2.2, 8.2).
8. KVA shadow detection and dual-root scope (2.4); LA57.
9. Hyper-V checkpoint/save/restore with an active L1 hypervisor (11.5).
10. Exact SDM/APM details used from memory: SYSCALL/SYSRET semantics and masks, EPT violation qualification bits beyond those verified in `ept_defs.h`, EPT/NPT invalidation requirements for permission changes.
