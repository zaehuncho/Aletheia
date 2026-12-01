# T08 — Dynamic Analysis & Runtime Instrumentation

## 1. Outcome

The analyst keeps the workbench on the host, chooses where the sample runs (4.1), and presses
**Run**: by default in a built-in disposable sandbox the suite starts and discards itself, else in
the analyst's own VM, or on this machine as a warned, never-implicit last choice (per master plan
"Operating constraints", S3); region emulation needs no VM and is offered first where it suffices.
In a VM, Aletheia reverts it, delivers the sample and a probe, runs the sample under the chosen
instrumentation, collects one bounded bundle (API timeline with decoded arguments and return
values, block coverage, optional step and memory-access records, memory captures, a log of every
instrumentation change, all keyed to RVAs despite ASLR) and reverts again.

One `dynamic::Target` interface (breakpoints, stepping, registers, memory, call stack) drives a
live process, a recorded trace replayed read-only, a minidump, and an IR emulation of a selected
region that uses a modelled TEB/PEB/loader and never executes the sample. `drcov` coverage and Time
Travel Debugging (TTD) recordings can be imported. T08 owns the engine, the providers and the
seams; T15 owns the desktop debugger pane, the provider picker and overlays.

Definition of done:

- `.altrace` v1 is documented, versioned and bounded, including step (register and memory delta)
  and memory-access records as ROADMAP requires; the probe, emulator, drcov and TTD importers write
  it; truncated or corrupt traces load as partial results with diagnostics.
- `dynamic::win` supports software, hardware and page breakpoints on all threads, with page traps
  made by `PAGE_GUARD` or by W^X protection flips with re-arming (per master plan D19), return
  hooks, budgets and a stop reason on every result. T01's unpacker runs on it as a policy client.
- The API monitor decodes arguments from Win32 metadata and a native-API table and records return
  values and OUT parameters. The CLI prints the timeline; `trace::timeline::build` feeds T15.
- The `standard` cloak clears every in-scope check of a known-source anti-debug probe, logging
  each patch; region emulation recovers a known-source PEB-walking, hash-based API resolver.
- At least two VM providers complete revert → run → collect → revert; the this-machine provider
  runs only after its explicit acknowledgment. All output is parsed as hostile input, and the
  original sample file is never modified.
- Tier A fixture DLLs run natively in tests (S1). In-repo debuggee EXEs (raw canary,
  `antidebug_probe`, `dyn_*.c`) wait on decision S7: until confirmed, they run only in a guest
  behind `ALETHEIA_DYNAMIC_GUEST=1`. Tier B fixtures run on a host only behind a warned opt-in;
  default runs and hosted CI skip them and record it (4.11).
- A scan compares a live process or a dump with the on-disk images and lists injected executable
  regions, hollowed modules, inline hooks and patched import slots with the differing bytes (4.13).
  A run can keep a pcap, off by default (4.14). A kernel-debug transport seam serves T20 (4.15).
- When a sample defeats emulation, the job moves up the places in the owner's order (region
  emulation, the built-in sandbox, the analyst's VM with the experimental `hv` layer where available,
  this machine only by the existing acknowledgment). Detection, each move, and its reason are
  recorded as evidence (4.16; owner decision 2026-11-27).
- Anti-debug, anti-VM, anti-emulation, and timing checks are treated as branches. Execution is
  steered down the side the sample did not want, every forced outcome is recorded, and the checks
  that could not be forced are listed with the reason (4.17; owner decision 2026-11-27).

## 2. Current state

### Verified by reading

**Python dynamic layer.** `aletheia/debugger.py` `Debugger`: `spawn` (`DEBUG_ONLY_THIS_PROCESS`),
`attach`, `run()` over `WaitForDebugEvent(INFINITE)` with no budget, int3 re-armed through the trap
flag (`_handle_user_breakpoint`, `_handle_single_step`), thread handles from debug events, aligned
`CONTEXT`; no hardware or memory breakpoints, no stack walk, WOW64 detected but unsupported.
`aletheia/behavior.py` `BehaviorMonitor` hooks the 21 `DEFAULT_WATCHLIST` rows (loader, memory,
process, file, registry) at entry only, clamps strings at `_MAX_STR_BYTES` = 520, disarms at
`max_events`, and pins live-checked slots (LdrLoadDll `DllName` in R8, NtAllocateVirtualMemory
`Protect` at `[rsp+0x30]`). `aletheia/antidebug.py`: `cloak_peb` (BeingDebugged, NtGlobalFlag,
heap flags only with `heap=True`) and `DebugCloak` (NtQIP classes 7, 0x1E, 0x1F via a return
breakpoint, `_on_nqip_return`). `aletheia/procdump.py` rebuilds PEs from a live process with
read-only rights; nothing reads minidump files.

**Rust unpacker: `rust/aletheia-core/src/unpack.rs`.** `run_unpack` and `run_unpack_with_capture`
call one loop, `win::run_unpack_impl`; there is no reusable debugger type. `UnpackOptions` defaults:
`max_steps` 200,000, `timeout_ms` 30,000, `anti_anti_debug` and `api_hooks` on, `guard_pages` off.
`UnpackEvent` is `Alloc`, `ProtectFlipToX`, `ThreadFromNonImage` or `Wrote`.

- Each step calls `read_rip` and `set_trap_flag`, which each reopen the thread
  (`open_thread_for_ctx`) and fetch `CONTEXT_ALL`; `VirtualQueryEx` (`is_dynamic_executable`) runs
  only when RIP is outside every module (`is_image_address` short-circuits it).
- Only `stepping_tid` is traced; `CREATE_THREAD_DEBUG_EVENT` is ignored. Breakpoint exceptions it
  does not own get `DBG_CONTINUE` (swallowed), which int3-with-handler anti-debug checks detect.
- Hooks: three ntdll functions, no return values (`read_api_call`). The only page mechanism is
  `PAGE_GUARD` (`arm_guard_pages`, behind `guard_pages`); the field's doc comment says guard pages
  and hooks "share the BP replant pool and can double-plant a `0xCC`". The only cloak is the PEB
  patch (`apply_anti_debug_patches`). No `FlushInstructionCache` after int3 writes.
- A fire calls `capture_entry` → `capture::encode_entry_region` (`MAX_CAPTURE_BYTES` 64 KiB).

**Desktop.** `run_unpack` in `rust/aletheia-app/src-tauri/src/lib.rs` refuses UNC paths
(`ensure_local_execution_path`) and changed files (`ensure_execution_snapshot`), asks for a native
confirmation titled "Run sample in a disposable VM", accepts `0x8664` only, hosts DLLs via
`rundll32 …,#1`, runs one job at a time (`MAX_DYNAMIC_JOBS`), and bounds timeout to 1–120 s and
steps to 1,000–2,000,000; `App.tsx` requests `timeoutMs: 15000`. The sample runs on the
workbench's machine. Per master plan S2 this pane stays permanently as group 3 (4.1), relabelled
"executes on this machine, not recommended" by T15 and Codex; T08 does not edit the app.

**IR evaluator and lifter.** `ir/evaluate.rs` `Machine` exposes `map_memory` (`MAX_MEMORY_REGIONS`
64, `MAX_MEMORY_BYTES` 1 MiB), `run` and register accessors; `run_to_calls` is `pub(super)`.
Budgets: `MAX_STEPS` 100,000, call depth 8, 32 call visits. It runs one IR `Function` plus helpers
indexed by direct entry VA; an indirect call or unknown target ends the run with the call's
`Source`, and `Operation::Unknown` is `EvalError::Unsupported`. Users: `ir/strings.rs`
(`Program::observe`), `ir/simplify`, `fixture_vm.rs`. `ir/win64.rs` rejects FS/GS memory operands,
lifts `Shl/Shr/Sar` only with an imm8 count, and lifts no rotates or `movs/stos`, so a ROR-13 API
hash cannot be evaluated today.

**Other foundations.**

- `win32_api::prototype(machine, library, symbol)` reads `data/win32/imports.tsv` (18,319 keys,
  Win32Metadata 71.0.45-preview). Its 72 `ntdll` rows are all `Rtl*` (no `Nt*`, `Zw*`, `Ldr*`), and
  `Parameter {name, ty, enum_key}` has no in/out direction.
- `pe/unwind.rs::for_entry` is `pub(crate)`, reads file bytes through `PeInfo`, matches an exact
  entry RVA, decodes v1 only and rejects chained records (`Error::Chained`).
- `recovered.rs`: `.alrec` magic `ALTR\x01\r\n\0`, 256 mappings, 16 MiB. `recovered::is_artifact`
  checks only the 4-byte prefix `ALTR`; `cli/report.rs` and desktop `snapshot.rs` dispatch on it.
  Fixture VMs use `ALVM` (`fixture_vm.rs`), the static worker `ALTH` (the app's
  `static_worker.rs`). Project schema 1 links artifacts, not traces.
- `hv/include/hv.h`: `HV_EVENT_LOG` of 4,096 `HV_EVENT {tsc, vcpu_index, type, guest_rip,
  guest_cr3, gpa, gla, aux0, aux1}` plus `dropped`. `hv/BRINGUP.md` says "never been compiled",
  but `hv/build/aletheia_hv.sys` (43,008 bytes, Aug 31) exists, so that line is stale; its
  provenance is unknown and it was never signed, loaded or runtime-validated (`hv/VALIDATION.md`,
  `docs/limits.md`).
- `test-corpus/qualification.wsb` disables networking, clipboard, vGPU, audio/video and printers
  and maps no folders. `tools/guest_runtime_preflight.ps1` checks kit SHA-256 manifests in the
  guest. `bindings/python` builds the static-only `aletheia-native` PyO3 wheel. The raw canary is
  in-repo Rust source (`test-corpus/canary`); `test-corpus/pack.ps1` adds the UPX stub. The canary
is an EXE, so running it natively as Tier A is not covered by S1 (DLLs only); it waits on S7 (4.11).

**Recorded guest results and the key finding.** Per `docs/implementation-checklist.md` section 4,
the desktop's raw-canary run timed out at 15,000 ms, the UPX canary fired at RVA `0x20071` (one
byte past the packed entry `0x20070`), and a core probe through the Sandbox CLI timed out at 30 s
but succeeded at 60 s. The false positive is T01's: `read_packer_target_sections` tags every W+X
section `"self-modifying"`, including UPX1, which holds `AddressOfEntryPoint`, so the first step
after the entry breakpoint satisfies `hit_in_image` (T01-M1 fixes it). The 60 s need is T08's: a
measured stepping cost of about nine API calls per step through CRT and DLL code.

### Not verified

Python dynamic test results and unpacker steps per second (nothing was run); the Sandbox CLI
command set (inferred from the checklist); vsock/hvsocket from Sandbox or VMware guests;
debug-register inheritance on build 26100; drcov versions; TTD data-model calls; windows-sys
features for `MiniDumpWriteDump`; `hv/` at runtime; every QEMU command line and accelerator
behaviour in 4.10 and 4.14; ETW or `pktmon` capture in a guest; the serial-port settings in 4.15.

## 3. Gap to best-in-class

| Capability | Ghidra | IDA Pro | Binary Ninja | Specialist tools | Aletheia |
|---|---|---|---|---|---|
| Debugger synced to listing | Trace RMI (dbgeng, gdb, lldb) | Mature | Open-source debugger | x64dbg, WinDbg | None |
| Remote debugging into a VM | gdb, dbgeng remotes | `win64_remote` | Debug server | WinDbg kd/net | None |
| Trace database, time travel | Time-indexed trace DB | Tracing | TTD via dbgeng | WinDbg TTD | None |
| API timeline, decoded args | Manual | Plugins | Manual | API Monitor, CAPE, DRAKVUF | Python: 21 entries, entry only |
| Coverage | Plugins | Lighthouse | bncov, Lighthouse | drcov, TinyInst | None |
| Emulation with an OS model | p-code, minimal OS | Bochs, Appcall | Plugins | Speakeasy, Qiling | IR evaluator, no OS model |
| Anti-anti-debug | Via debugger | Plugins | Little | ScyllaHide, TitanHide | Rust: PEB; Python: + NtQIP |
| VM orchestration | No | No | No | CAPE, DRAKVUF | Manual Sandbox steps |

**Clearly better:** runtime facts link run identity, module SHA-256, RVA and bytes under
static-grade budgets; traces state coverage and drops; the default run is in a disposable VM the
suite creates and destroys, host execution is an explicit labelled choice; every byte written into
the process is logged; the emulator reuses the lifter; MIT, unlike x64dbg, ScyllaHide and CAPE.
**Far behind:** no interactive debugger, remote stub, WOW64 or kernel debugging (T20 builds on
4.15; CLR and script events are T19's); stepping is far slower than DBI or Intel PT; a small part
of ScyllaHide; no TTD; no field hardening.

## 4. Design

### 4.1 Where the sample runs

```
 host workbench / CLI / API -> guest::providers(), offered in this order:
   1. built-in disposable sandbox (default): Windows Sandbox | QEMU/KVM + analyst image (M16)
   2. analyst's VM with snapshot revert: VMware, Hyper-V, VirtualBox, manual
   3. this machine: not recommended, per-run acknowledgment, never implicit
 guest::run_job: revert -> deliver probe + job -> exec -> collect run.albundle -> revert
   aletheia-probe.exe drives dynamic::win::DebugApi; trace::Reader parses its bundle as hostile
 no VM at all: emulate::run_region, offered first where it suffices
```

`guest::providers()` lists every provider in that order with `isolation` (`disposable-sandbox`,
`analyst-vm`, `this-machine`), `available` and `recommended`; the default is the first available
provider of group 1, then group 2. Group 3 is listed on Windows hosts but is never a default, a
fallback, or chosen by a project file. Each run needs an acknowledgment that names the risk: the desktop's native
confirmation, the CLI flag `--allow-host-execution` (T14 owns the spelling, C27), or
`HostExecution::Accepted` in the API. Per D46, `HostExecution::Accepted` is the single
host-execution acknowledgment: the desktop confirmation and the CLI flag both produce it, and T01's
`HostRiskAck` is replaced by it. Its reports say "executed on this machine".
Topology B (probe in a VM; batch collection first, a live channel in M12) is the default for
groups 1 and 2. Topology A (all in one OS) is group 3 and the qualification layout.

### 4.2 Module placement

All paths are new and under `rust/aletheia-core/src/` unless marked existing.

| Path | Contents |
|---|---|
| `trace.rs`, `trace/{format,event,writer,reader,coverage,timeline,overlay}.rs`, `trace/import/{drcov,ttd}.rs` | Platform-neutral format, views, importers |
| `dynamic.rs`, `dynamic/{target,addrmap,stack,apimon,cloak,replay,dump_target}.rs` | `Target` trait, VA ↔ (module SHA-256, RVA) map, unwinder, API decoding, cloak, read-only targets |
| `dynamic/win/{process,threads,breakpoints,pagetrap,step}.rs` | `#[cfg(windows)]` engine with one breakpoint arbiter. T01's spec calls this core `src/dbg/`; it is this component (per master plan D17) |
| `native_api.rs`, `../data/ntapi/{prototypes.tsv,provenance.json}` | Native-API prototypes with directions, shared with T02, T06, T09 (per master plan C23) |
| `emulate.rs`, `emulate/{env,synthetic_modules,heap,stubs}.rs` | Process-environment model over `ir2::eval` (4.8) |
| `dynamic/{scan,kernel}.rs` | Memory and process scanning (4.13); kernel-debug transport seam (4.15) |
| `netcap.rs`, `netcap/{pcap,sim,decrypt}.rs` | pcap reader and writer, simulated services, stream decryption (4.14) |
| `escalate.rs`, `escalate/{defeat,ladder,goal}.rs`, `../data/emu_probes.tsv` | Emulation-defeat detection, the escalation ladder, consumer goals (4.16) |
| `dynamic/force.rs` | Path-forcing of anti-analysis checks (4.17) |
| `minidump.rs` | Bounded reader producing a new `MemoryImage`, convertible to T13's `MemoryMap` |
| `guest.rs`, `guest/{provider,sandbox,qemu,iso,vmware,hyperv,virtualbox,manual,local,job,bundle}.rs` | Host orchestration in provider order, `.albundle`, the kit ISO writer for QEMU |
| `bin/aletheia-probe.rs` | Probe; Cargo auto-discovers `src/bin/*.rs` (`Cargo.toml` has no `[[bin]]`/`autobins`) |
| `unpack.rs` (existing) | Rebased onto `dynamic::win` in M3; predicates stay with T01 |
| Outside core: `tools/ttd_export/aletheia_ttd_export.js`, `tools/guest_image/prepare_windows_guest.ps1` | MIT WinDbg JavaScript TTD exporter; one-time preparation of an analyst's QEMU image (M16) |

### 4.3 Trace format `.altrace` v1

**Layout.** Magic `ALTT\x01\r\n\0`, a u32 header length, a JSON `Header` (≤ 256 KiB), then chunks
`tag [u8;4] | flags u32 | len u32 | crc32 u32 | payload`. `recovered::is_artifact` sniffs 4 bytes,
so the prefix registry of master plan C10 (`ALTR`, `ALVM`, `ALTH`, `ALTT`, `ALBD`) is tested in P1.
Flag bit 0 marks a chunk critical: unknown critical chunks are rejected, unknown non-critical ones
skipped with a diagnostic. CRC-32 is in-tree.

| Chunk | Encoding | Content |
|---|---|---|
| `MODS` | JSON lines | Index, base, size, reported path (untrusted), timestamp, SizeOfImage, checksum, header SHA-256, file SHA-256 when hashed, match evidence |
| `THRD` | JSON lines | tid, start VA, TEB, create/exit seq |
| `EVNT` | JSON lines, `#[serde(tag="kind")]` | `ProcessStart`, `ModuleLoad/Unload`, `ThreadStart/Exit`, `Exception{code,va,first_chance,disposition}`, `ApiCall{call_id,parent_call_id,api,args[{name,ty,raw,decoded}],caller}`, `ApiReturn{call_id,ret,out_args}`, `MemoryOp{op,pid,base,size,old,new}`, `MemoryAccess{va,size,rw,pc}`, `ChildProcess`, `BreakpointHit`, `Capture{artifact_sha256}`, `Stop{reason}` |
| `COVR` | binary, sorted | `{module u16, rva u32, size u16, hits u32}` |
| `STEP` | binary, non-critical | `{seq, tid, va, insn_bytes (1-15), reg_writes[], mem[{addr,size,value,rw}]}`: instruction bytes, not a hash (D47; T09's request; per master plan C9, its own reader limit) |
| `BLOB` | binary | Content-addressed memory snapshots and buffer previews |
| `INST` | JSON lines | Every instrumentation write: int3 VA, DR7, page protection old/new, PEB field, register override, original-bytes hash |
| `DIAG` | JSON lines | Lost events, failed hook installs, unreadable arguments, unreturned calls |
| `END ` | JSON | Totals, `CoverageStatement`, SHA-256 of all preceding bytes |

Events carry `seq: u64` (debugger-serialized order) and `tid`; guest ticks are advisory. Addresses
are `Loc { va, module: Option<u16>, rva: Option<u32> }`. The `Header` has `schema {1, 0}`,
`producer {name, version, backend}` (`debug-api`, `ir-emulator`, `drcov-import`, `ttd-import`,
`hv`), `subject`, `environment {windows_build, provider, isolation, accelerator, snapshot_label}`,
budgets and cloak profile. `CoverageStatement` lists event kinds, threads, modules, drops and
budget stops; without `END` the reader reports `Truncated{last_good_chunk}`. Minor versions add
optional fields or non-critical chunks; unknown kinds decode to `Event::Unknown{kind}`.
**Budgets** (writer and reader enforce them independently; the reader never trusts the header,
per master plan C9): file 512 MiB default, 2 GiB hard; 4,096 modules and threads; 1,000,000 events
of ≤ 64 KiB; strings 520 bytes, `UNICODE_STRING` 2 KiB; blobs 4 KiB each, 64 MiB total; 4,000,000
coverage and 1,000,000 step records. The reader streams by chunk; a CRC mismatch ends it at the
last good chunk.

### 4.4 Debugger seam

```rust
pub trait Target {
    fn wait(&mut self, budget: &mut Budget, cancel: Cancellation<'_>) -> Result<Stop, DynError>;
    fn resume(&mut self, how: Resume) -> Result<(), DynError>; // Continue|StepInto|StepOver|StepOut|RunTo(va)
    fn set_breakpoint(&mut self, spec: BreakpointSpec) -> Result<BpId, DynError>; // Software|Hardware{len,access}|Page{range,access,mechanism}
    fn modify_page_trap(&mut self, id: BpId, access: PageAccess) -> Result<(), DynError>; // exec-armed <-> write-armed
    fn clear_breakpoint(&mut self, id: BpId) -> Result<(), DynError>;
    fn read_memory(&mut self, va: u64, out: &mut [u8]) -> Result<usize, DynError>; // original bytes under int3
    fn write_memory(&mut self, va: u64, bytes: &[u8]) -> Result<usize, DynError>;   // logged to INST
    fn registers(&mut self, tid: u32) -> Result<RegisterFile, DynError>;
    fn set_registers(&mut self, tid: u32, regs: &RegisterFile) -> Result<(), DynError>;
    fn threads(&self) -> &[ThreadInfo];
    fn modules(&self) -> &[ModuleInfo];
    fn regions(&mut self, limit: usize) -> Result<Vec<Region>, DynError>;
}
```

`Budget` (steps, events, wall clock) is new; `Cancellation` is `cancellation::Cancellation`.
Implementations: `dynamic::win::DebugApi` (inside the probe on any provider, this machine
included; spawn, attach, detach, kill), `emulate::EmulatedTarget`, `dynamic::replay::TraceTarget`
(both directions; memory only where recorded), `dynamic::dump_target::DumpTarget`.

**Breakpoint arbiter.** A per-thread queue owns every restore → step → re-arm sequence, removing
the replant-pool conflict. Thread handles come from `CREATE_PROCESS`/`CREATE_THREAD` events, as in
`debugger.py`. DR0–DR3/DR7 are applied to each new thread. Software breakpoints keep shadow bytes,
so reads and captures never show 0xCC, and each code write is followed by `FlushInstructionCache`.
Foreign breakpoint and single-step exceptions are passed to the debuggee after the loader break.
**Stops:** `Initial` (loader breakpoint; T01 arms TLS callbacks here), `Breakpoint` (page stops
carry access kind and fault VA), `Step`, `Exception`, `ModuleLoad`, `ThreadEvent`, `Exited{code}`,
`Budget{kind}`, `Timeout`, `Cancelled`, `TargetLost`.

**Page traps (D19).** T01-M7's execute and write traps are protection flips, so T08-M3 supports
them besides `PAGE_GUARD`. `Guard` is one-shot `PAGE_GUARD`, re-armed after a step (as
`unpack.rs::arm_guard_pages` does). `ProtectionFlip`: write-armed is RX without W (fault with
`ExceptionInformation[0] == 1`), exec-armed is RW without X (DEP fault, `[0] == 8`), and
`modify_page_trap` flips between them. `pagetrap.rs` keeps original and current protection per page,
logs each change in `INST`, passes foreign access violations to the debuggee, and for T01's
ping-pong case restores one page for a single step with other threads suspended. The target's own
`NtProtectVirtualMemory` changes fold into the tracked state through M4's return values.

**Call stacks.** `dynamic::stack::unwind` reads `.pdata`/UNWIND_INFO from target memory with
bounds and handles partial prologues. Reusing `pe/unwind.rs` needs an in-memory `pub(crate)` decode
entry and chained support, both T07 edits (T07-P3, T07-M4). Fallbacks: frame pointer, then a bounded
return-address scan. Frames record `method: Unwind | FramePointer | Scan`; `Scan` is heuristic.

### 4.5 API monitor and timeline

`dynamic::apimon` hooks curated categories (a port of `DEFAULT_WATCHLIST`), the export targets of
the main image's resolved IAT (callee breakpoints, never IAT patches) and analyst picks. Prototypes
come from `win32_api::prototype` or `native_api::prototype`; argument *n* > 4 is at
`[rsp + 0x28 + 8(n-5)]` on entry. Decoders cover bounded `PCWSTR`/`PCSTR`, `UNICODE_STRING*`,
`OBJECT_ATTRIBUTES*.ObjectName`, and enums/flags via `enums.tsv`. Buffers become blob hashes with a
256-byte preview; handles are annotated from the creating `ApiReturn`. Direct syscalls bypass the
hooks, and the coverage statement says so.

**Returns.** A one-shot breakpoint at `[rsp]`, keyed by `(tid, rsp)`, captures RAX and OUT
parameters. Pending returns are capped per thread and dropped on thread exit, unwind or process
exit, each logged as `Unreturned`. Win32 OUT directions need `tools/win32_metadata/Program.cs`
changes coordinated with T02 and T06; P4's native table has directions from the start.
**Timeline.** A call made while another on the same thread is in flight gets `parent_call_id`, so
kernel32 → kernelbase → ntdll chains collapse. `trace::timeline::build(&Trace, &Filter)` returns
rows of seq, tid, category, API, decoded summary, caller `Loc` and static function.

### 4.6 Anti-anti-debug (`dynamic::cloak`)

| Profile | Behaviour |
|---|---|
| `off` | No patches; foreign exceptions still passed through |
| `basic` | Today's Rust PEB patch (BeingDebugged, NtGlobalFlag `& !0x70`) |
| `standard` | `basic`; heap Flags/ForceFlags (version-gated, as Python does); NtQIP classes 7, 0x1E, 0x1F (port of `DebugCloak`); swallow `NtSetInformationThread(ThreadHideFromDebugger)`; strip the hide flag from `NtCreateThreadEx`; scrub `NtQueryObject` debug-object counts; suppress the `NtClose` invalid-handle exception; hide DR0–DR7 in `NtGetContextThread` and keep ours across `NtSetContextThread`; clear `SystemKernelDebuggerInformation` |

Every patch is logged in `INST`. Out of reach for a user-mode debugger (`hv` is the long-term
route): kernel-side checks, RDTSC timing, KUSER_SHARED_DATA, integrity checks over hooked ntdll
bytes, and protection flips seen through `VirtualQuery`. `test-corpus/dynamic/antidebug_probe`
is our own source and prints an in-scope and an out-of-scope bitmask.

The cloak patches known sources up front, for every run. It does not decide anything at the check.
The checks it cannot reach, and checks the sample writes itself, are handled at the branch by
path-forcing (4.17, M22), which records each forced outcome and lists what it could not force. The
two share one rule: every change is an `INST` row.

### 4.7 Instrumentation backends and recommendation

| Backend | Role | In a VM | Decision |
|---|---|---|---|
| Debug API (int3, trap flag, DR0–3, `PAGE_GUARD` and protection-flip page traps) | Control, hooks, captures, watches | Yes | **Default** |
| One-shot block breakpoints from Aletheia's CFG | Coverage, ~one exception per new block | Yes | **Default coverage (M5)** |
| Range-limited single-step | `STEP` records for a selected function | Yes | M15, small budgets |
| DynamoRIO drcov | Coverage the analyst already recorded | Yes | Import only |
| TinyInst | In-process DBI for hooks and coverage | Yes | Evaluate after M5 |
| Frida | Scriptable DBI | Yes | Optional external tool, never bundled |
| Intel PT | Full branch trace | Rarely in guests (not verified) | Defer |
| WinDbg TTD | Full replay | Yes | Import via our exporter; never parse `.run` |
| `hv` EPT/NPT | Stealthy page watches | Nested VT-x, test signing | Offline adapter (M14) |

**Recommendation.** One native backend; CFG block coverage covers statically known code only
(unpacked stages after T01 captures them); IR emulation first wherever it suffices. **Rejected:**
Frida or DynamoRIO as primary tracer (licences, guest payload, perturbation) and dbgeng (closed).

### 4.8 Region emulation (`emulate`)

`Environment::build(&AnalysisSnapshot, EnvSpec) -> ir2::eval::Machine` maps the following. Offsets
follow public x64 layouts and are pinned by tests, not checked on every Windows build.

| Mapping | Contents |
|---|---|
| Stack | 64 KiB |
| TEB at the GS base | StackBase +0x08, StackLimit +0x10, Self +0x30, PEB +0x60 |
| PEB | BeingDebugged +0x02, ImageBaseAddress +0x10, Ldr +0x18, NtGlobalFlag +0xBC |
| `PEB_LDR_DATA` | Three `LDR_DATA_TABLE_ENTRY` lists (DllBase +0x30, SizeOfImage +0x40, BaseDllName +0x58) |
| Synthetic ntdll, kernel32, kernelbase | Valid PE headers and export directories; every export is a trap stub |

NT field offsets move to the shared `data/nt/fields.tsv` once T18-M11 creates it (C36); the table
above is the pinned set until then. T20 asks that `EnvSpec` accept extra synthetic modules and
kernel `native_api` rows; neither is planned here yet.
Export names come from Win32 metadata plus `native_api` (metadata has no `Nt*` names and few
kernelbase rows), or `EnvSpec` seeds modules from a minidump's real export bytes (M7). Stubs in
`stubs.rs`: a bump heap for `VirtualAlloc`/`HeapAlloc`/`malloc`/`free` (the last two requested by
T18); `GetProcAddress`, `LoadLibraryA/W`, `GetModuleHandleA/W`, `lstrlenA/W`, `memcpy`, `memset`. Each stub call is an `ApiCall` in an
`ir-emulator` trace, which also writes `STEP`. Other imports stop with `UnmodeledImport{symbol}`.
Reports state "emulated under environment model vN, stubs used: …", never "observed".

**Base and prerequisites.** `emulate` targets `ir2::eval::Machine`, not v1's
`ir::evaluate::Machine` (per master plan D5, C1, A19). T13-M3 supplies what it needs in `ir2`: FS/GS
segment bases, an external-call handler that resolves `Target::Indirect` values to stubs (in v1
such a call ends the run), a `Limits` struct (about 16 regions, 8 MiB; `MAX_*` defaults unchanged),
rotates, shift-by-CL and `rep movs/stos`. T08 adds no hook to `ir/evaluate.rs`; anything it ever
needs from v1 goes through T03's single hook surface (per master plan C2). T13-M3 is a hard
dependency of M9. T18 owns FLOSS-style string decoding and runs decoders at their call sites
through `emulate::run_region`; its named PEB/TEB fields reuse the offsets pinned here.

### 4.9 Minidumps

`minidump::read(&[u8], Limits, Cancellation) -> MemoryImage` checks `MDMP` and reads streams 3, 4,
5, 6, 7, 9, 16, 17 (thread, module, memory, exception, system info, Memory64, memory info, thread
info lists); limits 4,096 modules and threads, 65,536 regions; memory as spans into the input.
Modules keep CodeView GUID and age for PDB lookup. The image converts to `recovered::Manifest`
mappings; `DumpTarget` is read-only; opening a dump as a project target is T13's (T13-M15). In the
probe, `MiniDumpWriteDump` replaces `procdump.py`'s PE rebuilding for whole-process capture.

### 4.10 Providers and jobs

`guest::Provider` exposes `revert`, `start`, `deliver`, `exec`, `collect`, `stop`, `status`, plus
`info()` for `guest::providers()`. Rows are in offer order (per master plan S3, D34).

| Group | Provider | Implementation |
|---|---|---|
| 1 | Windows Sandbox (Windows Pro/Enterprise hosts with the feature on) | Each start is fresh, so revert is free. `.wsb` generated from `qualification.wsb` plus a read-only kit folder; `exec` and a per-run collection share via the Sandbox CLI, the route the checklist's core-probe run used (syntax not verified) |
| 1 | QEMU/KVM (Linux and macOS hosts; M16) | The analyst's Windows x64 image is only a backing file: each run creates a qcow2 overlay (`qemu-img create -f qcow2 -b <base> -F <fmt>`) and deletes it afterwards, so revert is free. `-nic none`, no shared folder, no guest agent. Delivery: a per-run kit ISO (in-tree ISO 9660 writer, fixed short names) on a read-only CD-ROM; `prepare_windows_guest.ps1`, run once in the image, sets up a throwaway autologon account and a logon task that starts the probe from that volume. Collection: the probe writes the bundle raw to a fixed-size disk tagged with the job's nonce, read by the host only after QEMU exits. Stop: QMP `quit` on a host-only socket; the host timeout kills the process. Accelerator: KVM on Linux, HVF on Intel macOS; an x64 guest on Apple Silicon gets TCG only (slow, timing-visible), recorded in `environment.accelerator` |
| 2 | VMware | `vmrun revertToSnapshot`, `start`, `CopyFileFromHostToGuest`, `runProgramInGuest`, `CopyFileFromGuestToHost`; `-gp` exposes the guest password in the host process list, so use a throwaway guest account |
| 2 | Hyper-V | `Restore-VMSnapshot`; `Copy-VMFile` is host → guest only, so the probe writes the bundle raw to a small fixed VHD read after power-off; no guest filesystem is mounted |
| 2 | VirtualBox | `VBoxManage snapshot restore`, `guestcontrol` with `--passwordfile` |
| 2 | Manual | The analyst moves the files |
| 3 | This machine (`guest::local`, Windows hosts) | Not recommended. Runs `aletheia-probe` as a child in a `KILL_ON_JOB_CLOSE` job against a per-run copy of the sample in a fresh working folder; `revert` returns `NotSupported` and the bundle gets a `local.no_revert` diagnostic (changes the sample makes to the host persist). Shows ROADMAP's advisory "host does not look like a disposable VM" warning before the acknowledgment (4.1) |

`JobSpec` carries sample SHA-256, command template, probe options, budgets, isolation, a per-run
nonce and a host wall clock. The probe runs a copy of the delivered sample from a working folder
and emits exactly one `run.albundle` (magic `ALBD\x01\r\n\0`, same chunk layout) whose members are
`.altrace`, `.alrec`, `.dmp` and (4.14) `.pcap` files with size and hash; nothing is extracted to disk. Imported
bundles add `Trace` and `Dump` lineage nodes through `Method::External`, by hash and derivation,
never by path (per master plan C12).

### 4.11 Security

- **A guest is compromised from sample start.** Afterwards the host sends only stop and revert,
  collects after the probe's done marker or the host timeout (which powers the VM off), and treats
  every channel as hostile; a Sandbox share is a fresh, empty, size-capped folder per run.
- **This machine has no guest boundary.** The bundle is still parsed as hostile input, but the
  host is exposed; hence group 3's rules in 4.1 (per master plan "Analyst flexibility").
- **Hard blockers on every provider.** The original sample file is never modified (the probe runs
  a copy). Sandbox and QEMU start with networking off; turning it on is a per-run "not
  recommended" option, so nothing leaves the machine without an explicit analyst action.
- **External CLIs** run from argument vectors, no shell; guest strings never become host paths;
  credentials come from the OS credential store or a prompt, never from projects.
- **Parsers** (bundle and raw collection disks, trace, drcov, TTD export, minidump) fail closed
  with capped allocations, get `rust/test-support/mutations.rs` regressions, and escape control
  characters; v1 has no compression. The **probe** checks its own hash and the job-spec hash from
  its command line before running anything, as `guest_runtime_preflight.ps1` checks kit manifests.
- **Tests** (per master plan "Operating constraints", S1, S7). S1 approves Tier A fixture DLLs
  only (`/NOENTRY`, allowlisted imports, hash-checked loads in a job-object child). The debuggees
  below are executables: `cmd.exe`, the raw canary (`test-corpus/canary`),
  `test-corpus/dynamic/antidebug_probe`, and `tests/fixtures/dyn_*.c`. Whether they may run
  natively on Windows hosts and hosted CI is decision S7, which is open; this spec does not assume
  it. If S7 is confirmed, they run natively, each SHA-256-checked, built in the same run and run in
  a `KILL_ON_JOB_CLOSE` job; if not, every test that starts one moves behind
  `ALETHEIA_DYNAMIC_GUEST=1` and runs in a guest (M3, M4, M5, M10, M13, M15, M17 live part). The
  `ir_*.c` fixtures are only compiled and lifted or emulated, never started, and need no S7.
  MSVC builds are `#[ignore]` with `ALETHEIA_TEST_CL`, as `tests/ir_msvc.rs` does. Tier B (`aletheia_canary_upx.exe` from `test-corpus/pack.ps1`, any
  packed, protected or third-party-stub build) runs on a host only with
  `ALETHEIA_DYNAMIC_TIER_B_HOST=1`, which prints a warning naming the risk; otherwise, and always on
  hosted CI, it reports skipped with the reason (T08 adopts T17's flag name if T17 defines one).
  Real-VM tests are gated by `ALETHEIA_DYNAMIC_GUEST=1`. The emulator executes nothing.

### 4.12 Public seams for other tracks

| Seam | Consumers |
|---|---|
| `trace::Reader::open(bytes, Limits, Cancellation) -> Trace` (`events()`, `coverage(sha)`, `steps()`, `statement()`) | T01, T02, T03, T09, T10, T12, T14, T15, T17 (per master plan C9) |
| `trace::overlay::executed(&Trace, &AnalysisSnapshot) -> Overlay {blocks, unmatched}` | T15, T10 |
| `dynamic::Target` | T01, T14, T15; T19 (managed, script) and T20 (kernel, firmware) may build on it |
| `emulate::run_region(snapshot, entry, EnvSpec, budget) -> EmulationReport` (plus a trace) | T02, T03, T09, T12, T18 |
| `native_api::prototype(symbol)` | T02, T06, T09 (per master plan C23) |
| `minidump::MemoryImage` | T13 |
| `guest::providers() -> Vec<ProviderInfo>`, `guest::run_job(&dyn Provider, JobSpec) -> Bundle` | T14 (headless, CLI flags), T15 (provider picker), T17 (harness) |
| `dynamic::scan::scan(&mut dyn Target, &ImageSet, ScanOptions) -> ScanReport` | T01 (post-unpack check), T10, T15 (evidence), T17 |
| `netcap::pcap::Reader`, `netcap::decrypt::apply(&Pcap, &KeySet) -> Streams` | T11 (IOC input from a run; the analyst sends it, C31), T14, T15 |
| `dynamic::kernel::{KernelTransport, KernelEndpoint}`, `Provider::kernel_endpoint` | T20 (kernel and driver work in the analyst's VM; no T20 milestone yet, G8) |
| `escalate::{detect, run}`, `Goal`, `EscalationRecord` (4.16) | T01 (staged unpacking), T12 (trace-assisted lifting), T14 (CLI and API flags), T15 (report view); T18 and T19 may pass their own `Goal` |
| `force::{plan, apply}`, `ForcedOutcome`, `UnforcedCheck` (4.17) | T01, T12, T09 (consumes the environment solutions), T15 (report view) |

### 4.13 Memory and process scanning

`dynamic::scan::scan` takes any `Target` (a live process at a stop, `DumpTarget`, or `TraceTarget`
where memory was recorded) and an `ImageSet` of on-disk modules the analyst supplies; a reported
path is untrusted, so a match needs the header SHA-256. It reads `regions()`, `modules()` and
`read_memory` only. Each finding has the module SHA-256, VA and RVA where one exists, and
`expected`/`actual` bytes (64 per finding, plus the differing count):

- `InjectedExecutable`: an executable region not backed by any listed module.
- `HollowedModule`: headers match the file but executable section bytes differ beyond relocations,
  or the module is gone from the list while its region remains.
- `InlineHook`: the first bytes of an export, or a function the main image imports, differ from disk
  and decode to a jump, call or push-ret into another region.
- `PatchedImportSlot`: an IAT slot that no longer points at the module and export the import table
  names (slots resolved through `pe::resolve_import_slots`, C22).

Relocations are applied to the disk bytes first, so a rebased image is not a finding. If the PE
parser has no base-relocation walk (not checked), the milestone adds a bounded one. Findings may be
written as non-critical `Finding` events. A scan lists what it could not read.

### 4.14 Network capture for a run

Networking is off by default (4.11). A job may turn it on per run, labelled "not recommended";
nothing leaves the machine without that explicit action, and the report records it.

- **Capture.** One `.pcap` per job in the bundle. QEMU: `-object filter-dump` on the netdev,
  written by the host (not verified; no QEMU was run). Analyst VMs: the provider's capture if it
  has one, else the probe captures in the guest (ETW or `pktmon`; neither verified). Windows
  Sandbox is guest-side. The capture states its point of view and is parsed as hostile.
- **Simulated services.** Optional. `netcap::sim` runs bounded DNS, HTTP and raw-TCP responders on
  a loopback or host-only address, never routed, from an analyst-written script, and logs each
  exchange. It accepts only the guest's address.
- **Decryption.** `netcap::decrypt::apply` rebuilds TCP streams and decrypts with keys the analysis
  recovered: TLS secrets in NSS key-log format, or raw keys and algorithms (AES-CBC/GCM, RC4, XOR)
  from T18 or T12. No key leaves the stream encrypted and says so; a wrong key gives a diagnostic.
- Limits: file 256 MiB, 1,000,000 packets, 64 MiB per stream; drops go in the coverage statement.

### 4.15 Kernel-debug transport seam

The Windows Sandbox cannot load test-signed drivers (owner's statement; not verified), so driver
work uses the analyst's own VM (group 2, or the QEMU image in group 1). T08 supplies the transport;
the debugger protocol and a `Target` over it are T20's.

```rust
pub enum KernelEndpoint { NamedPipe(String), UnixSocket(PathBuf), Net { host: IpAddr, port: u16 } }
pub trait KernelTransport {
    fn send(&mut self, frame: &[u8]) -> Result<(), DynError>;
    fn recv(&mut self, max: usize, timeout: Duration, cancel: Cancellation<'_>) -> Result<Vec<u8>, DynError>;
    fn close(&mut self);
}
```

`Provider::kernel_endpoint(&self, job) -> Result<KernelEndpoint, NotSupported>` attaches a virtual
serial port to a host pipe or socket (Hyper-V `Set-VMComPort`, VirtualBox `--uartmode`, QEMU
`-serial`, VMware serial; from memory, unverified) or returns the network endpoint the analyst set
up. Sandbox and this machine return `NotSupported` with a reason. T08 never changes the guest's
boot configuration (test signing, debug mode); the analyst does that once in their image. A network
key is entered per run, never stored in a project. Frames over 1 MiB are rejected.

### 4.16 Escalation from emulation to observed execution (`escalate`; M20, M21)

Region emulation (4.8) executes nothing, but a sample can defeat it: an import the model does not
answer, a timing or CPU-feature probe, an exception it handles differently, a field the model leaves
at a default. Today a partial emulation result only "offers the places below" (T01 §4.4). Owner
decision 2026-11-27: the move is automatic, in the owner's order, and every move is evidence.

```
 rung 0  region emulation                  executes nothing; detection runs on every emulated run
 rung 1  built-in disposable sandbox       runs the sample inside the throwaway VM (4.1 group 1)
 rung 2  analyst's VM                      group 2; observed from below with the `hv` layer where available
 rung 3  this machine                      never entered by the ladder; HostExecution::Accepted only
```

**Detection** (`escalate::detect`, M20) takes the emulation report and trace plus a consumer `Goal`
(a small trait: `check(&Trace, &Report) -> Verdict`; T01's goal is an OEP-scored stage or an output
node, T12's is "at least N dispatch iterations with `STEP` records") and returns an
`EmulationDefeat { reason, site, evidence }` or nothing. The reasons:

| Reason | Meaning |
|---|---|
| `GoalUnmet` | The run ended, or hit a budget, without meeting the goal. The stop reason is carried. |
| `ProbeExecuted` | A row of `data/emu_probes.tsv` ran: CPUID leaf 1 ECX bit 31 and leaf `0x40000000`, a read of PEB `BeingDebugged` or `NtGlobalFlag` or a KUSER_SHARED_DATA time field, an RDTSC or QueryPerformanceCounter pair feeding a compare, a trap-flag or `int 2d` exception probe, or an `UnmodeledImport` of a known probe API. Each row cites a public source or a known-source fixture. Static sites come from T03-M16; the emulator's own access log supplies the dynamic hits, so a site the lifter misses is still caught when it runs. |
| `Stall` | No new block and no store for 10,000 steps while a recognized check or API poll repeats, which means the sample waits for a value the model never changes. |
| `Divergence` | A reference exists (a native `.altrace` the analyst supplies, or `ImageOracle`'s partner run) and the emulated API sequence differs from it at the first call. |

`ProbeExecuted` escalates by default, because the model answered the probe and the answer decides
which path the sample took, even when the goal looks met. A job can set `probes: record`, which
keeps the run, labels it `EmulationSuspect` with the executed rows, and does not escalate. The model's
answers to the probe rows are an explicit table (`EnvSpec.answers`; the TSC advances by 1 per
emulated instruction, CPUID reports no hypervisor, and so on, each pinned by a test), which is also
the test seam M22 uses. M20 also classifies an observed guest run as defeated: the goal is unmet and
the run's last events precede a stop that follows a recognized VM or sandbox check site.

**The ladder** (`escalate::run`, M21).
- **Consent.** Rungs 1 and 2 run the sample. They are entered without a further prompt only when the
  job already allows guest execution (`--allow-guest` through T14, the desktop's dynamic setting, or
  `allow_guest` in the API). Otherwise the ladder stops at rung 0 with `escalation.needs_guest`,
  naming the defeat and the rung it would use. This keeps the owner's "automatic" inside the
  existing rule that nothing executes without the analyst having allowed it (C42).
- **Rung 0 to 1.** Any detected defeat. The provider is the first available group-1 provider (4.1).
  No provider: stop with `session.no_sandbox_provider`.
- **Rung 1 to 2.** The rung-1 run is itself defeated (4.16 detection of an observed run), and the job
  names an analyst VM provider from group 2. Not named: stop with `escalation.no_analyst_vm`. The
  ladder never picks a group-2 provider the analyst did not configure.
- **The `hv` layer.** `ProviderInfo` gains `hv_trace: Available | NotInstalled | Unvalidated`. When a
  group-2 provider reports `Available`, the job asks for `backend: hv`: the sample runs natively and
  is observed from below through page watches, so no debugger is attached and there is no emulator to
  detect. The probe returns the `HV_EVENT_LOG` image as a bundle member and M14's adapter converts it
  to `MemoryAccess` events with `producer.backend: hv`. Limits, stated in every report that uses it:
  the `hv` tree has never been compiled or run (`hv/BRINGUP.md`, `hv/VALIDATION.md`); it yields
  page-access events, not `STEP` records, API arguments, or memory contents, so a consumer whose goal
  needs those (T12's slicing) gets `escalation.hv_no_steps` and the run is repeated debugger-observed
  in the same VM; and it never edits anything, so 4.17 records checks seen there as observed, not
  forced. `NotInstalled` or `Unvalidated` runs the debugger-observed job and records `hv.unavailable`.
- **Rung 3.** The ladder never enters it, never converts a failed guest job into a host run, and
  never selects it from a project file (C42, T14-M15). The stop record says that host execution is
  available only with `HostExecution::Accepted`; an analyst who supplies it gets one host run,
  recorded as in C42.
- **Evidence.** Each move is an `EVNT` of kind `Escalation { from, to, reason, defeat, provider,
  job_nonce }` in the destination trace, and the report carries the ordered list. A stop is
  `EscalationStopped { at, reason }`. The kinds are additive (unknown kinds decode to
  `Event::Unknown`), so `.altrace` v1 does not change. From a final bundle alone a reader rebuilds the
  chain and every reason. Each rung keeps its own label: emulation "tested on N emulated runs" (A27),
  guest runs "observed on N runs", `hv` runs "observed" with the backend named.
- **Consumers.** T01 runs its region-emulation route (T01-M13) first and calls `escalate::run` with
  its goal when the result is `partial`; T12 does the same for trace-assisted lifting (T12-M11).
  Neither waits on M21: until it lands they keep offering the places by hand.

### 4.17 Path-forcing for anti-analysis checks (`dynamic::force`; M22)

A check is a branch whose condition depends on an analysis artifact: a debugger flag, a hypervisor or
CPU-feature bit, a timing gap, an emulator quirk. Forcing means steering execution down the side the
sample did not want, recording that it did so, and reporting every check it could not force. Owner
decision 2026-11-27. The owning track is T08: orchestration, the edits, and the evidence. T03-M16
owns static recognition of the check sites and T03-M15 the self-checksum sites; M22 consumes both
and detects neither. T09-M9 and T09-M15 own concolic flipping.

| Method | Place | How |
|---|---|---|
| `StateEdit` | Region emulation | The state the check reads is edited at the read: PEB fields, KUSER_SHARED_DATA time, CPUID results, the TSC delta, a stub's return value. Rows for known probes come from `data/emu_probes.tsv`. |
| `Concolic` | Region emulation, or a planned guest rerun | The check's condition depends on environment values. T09-M15 marks them symbolic, T09-M9 solves for an assignment that takes the other side, and M22 applies it as a `StateEdit` (emulation) or as a `ForcePlan` in the next `JobSpec` (guest), then replays or reruns to confirm. Needs a solver; without one the check is unforced with `no_solver`. |
| `GuestEdit` | Disposable sandbox, analyst's VM (debugger-observed) | The probe, through `dynamic::win` (4.4), edits flags, a register, or a return value at the branch (clear ZF, set RAX), or skips the compare. Each edit is an `INST` row. A batch run cannot react, so the plan is computed first and the job is rerun, at most 8 jobs. |

Not available in the `hv` place (observe only) and not on this machine unless the run is already an
acknowledged host run. Where the cloak (4.6) has already patched a source, the check does not fire
and nothing is forced; the evidence says which of the two handled it.

**Evidence.** `ForcedOutcome { site, kind, method, original_side, forced_side, edits, confirmed }`
as an `EVNT` kind (additive, as in 4.16). `confirmed` means the trace shows execution on the forced
side afterward. A forced run is labeled "forced"; it is never reported as the sample's natural
behavior, and an emulation result keeps "tested on N emulated runs" (A27) while a guest result keeps
"observed on N runs", both with the word "forced" and the edit list.

**What is reported as not forced.** `UnforcedCheck { site, kind, reason }`, with these reasons:
- `no_solver`: a `Concolic` check with no solver configured.
- `kernel_side`: the check runs in kernel mode or through a driver, which 4.6 lists as out of reach.
- `timing_unforceable`: a hardware time source in a guest that cannot be edited without TSC
  offsetting. `hv` offsetting is not planned.
- `integrity_over_edited_bytes`: a T03-M15 site whose range the forcing or a breakpoint would change.
- `not_branch_shaped`: the checked value is used as data, for example to derive a decryption key.
  Forcing would silently produce wrong output, so nothing is edited and the report says so.
- `unrecognized_effect`, `budget`, `hv_observe_only`.

The report ends with one line, "forced N of M recognized checks; K not forced", and states that a
check nobody recognized is not counted. It never says the sample is fully analyzed.

## 5. Milestones

| Id | Deliverable | Acceptance check | Depends on | Size |
|---|---|---|---|---|
| T08-M1 | `.altrace` v1 writer, reader, `docs/trace-format.md`, `analyze --trace-dump FILE` (per master plan C27) | A golden trace assembled byte by byte in the test (not by the writer) reads back exactly, and the writer's output for those events is byte-equal. Truncation at each chunk boundary gives `Truncated{last_good_chunk}`; a flipped CRC byte, an oversize length and an unknown critical tag give typed errors plus the good prefix; 5,000 `byte_mutations` cases never panic. | — | M |
| T08-M2 | drcov import, executed-block overlay in the CLI report | Over a minimal x64 PE built in the test (as `analysis.rs` tests do with `fixture`) with three known blocks, a synthetic drcov file with two block starts, one mid-block offset and one unknown module yields exactly two executed blocks, one `unmatched` entry and one module-match diagnostic. P2's malformed cases are rejected. | M1, P2 | S |
| T08-M3 | `dynamic::win` engine with `Guard` and `ProtectionFlip` page traps (per master plan D19); `unpack.rs` rebased onto it | Host, `cmd.exe /c exit 7`: entry, `Guard` page (entry page), exec-armed `ProtectionFlip` page (entry page, stop with access `Execute`) and hardware (`ntdll!RtlExitUserProcess`) breakpoints all hit with an API breakpoint armed; exit code 7. Tier A `dyn_pageflip.c` writes code into its own RWX section, calls it, then takes a deliberate access violation on an untracked page: with the section write-armed there is one write stop, `modify_page_trap` to exec-armed, one execute stop at the written VA, the fixture's handler sees its own fault, and the exit code is unchanged. Tier A `dyn_threads.c`: a hardware breakpoint armed before `CreateThread` hits on the new thread. Guest: the raw canary is detected within the 30 s default (today 60 s). | P5, T01-M1 | M |
| T08-M4 | Prototype-driven API monitor with returns; CLI timeline | Tier A `dyn_api_fixture.c` (CreateFileW on a temp file, VirtualAlloc, GetProcAddress): decoded arguments, return values and caller RVAs equal what the fixture prints and its PDB call sites; no `Unreturned` diagnostics. | M1, M3, P4 | M |
| T08-M5 | CFG-driven block coverage | Tier A `dyn_branches.c` with two argument sets covers exactly the blocks predicted from its source for each set. Raw-canary coverage includes its `main` block (RVA from its PDB). | M1, M3 | M |
| T08-M6 | `standard` cloak profile. T01-M7 does not wait on it (per master plan D36) | `antidebug_probe`'s in-scope mask is 0 with no debugger, all ones under `off`, 0 under `standard`; the out-of-scope mask is reported, not asserted. `INST` lists every patch; the probe's exit code is unchanged. | M3, M4 | M |
| T08-M7 | Minidump reader, `DumpTarget` | P3's synthetic dumps return exact modules, regions and bytes. Windows-gated host test: a `MiniDumpWriteDump` of a `cmd.exe` child held at the engine's `Initial` stop lists the module bases `EnumProcessModulesEx` reports for it. | P3, P5 | M |
| T08-M8 | `aletheia-probe`, `.albundle`, `guest::providers()`; Sandbox, manual, VMware, Hyper-V and this-machine providers | A recording fake CLI checks argument vectors and call order per provider. Each real VM provider has one recorded raw-canary run whose trace names the canary SHA-256 and whose `.alrec` opens via `recovered::Snapshot::from_bytes`; logs and tool versions are kept. Bundle mutations are rejected. This machine: without the acknowledgment it returns a typed error naming the risk; `guest::providers()` never makes it the default, even when no other provider is available; a `cmd.exe /c exit 7` job completes with `isolation: this-machine` and a `local.no_revert` diagnostic, and the original file's SHA-256 is unchanged. An imported bundle adds `Trace` and `Dump` lineage nodes (per master plan C12). | M1, M3, T01-P2 | L |
| T08-M9 | Region emulation environment on `ir2::eval` (per master plan D5); T18 consumes it | `emu_peb_walk.c` (FNV-1a and ROR-13 variants) is emulated, never executed: the resolver's indirect call lands on the expected export's trap stub, and the report names it and the stubs used. A separate native Tier A run of the same build resolves the same name. | M1, P4, T13-M3 | M |
| T08-M10 | Live, replay and dump targets behind `Target`; unwinder; address map | Replaying the M4 trace visits every event forward and back and returns to the start state. At a breakpoint in the innermost function of a Tier A build of `tests/fixtures/ir_call_chain.c`, the unwinder returns the return addresses after the static call sites, all `Unwind`. | M3, M4, M7, T07-M4 | M |
| T08-M11 | TTD import | A checked-in exporter JSONL, recorded once from `dyn_api_fixture`, converts to a trace whose ordered (API, caller RVA, decoded args, return) tuples equal M4's for the same build. Malformed JSONL is rejected. | M1, M4 | S |
| T08-M12 | Live channel (vsock or hvsocket) | Through the channel the `Target` API breaks, steps and unwinds on the guest fixture. Frames over 1 MiB and unsolicited messages are rejected. | M8, M10 | L |
| T08-M13 | Child-process and cross-process write events (mechanism; T01-M8 owns capture policy, per master plan D18) | Tier A parent/child fixture: two linked process records and a `MemoryOp` write into the child at the address the parent prints. | M3, M4 | M |
| T08-M14 | `hv` adapter (experimental; T20 owns kernel and firmware targets and may consume it) | Offline: a synthetic `HV_EVENT_LOG` image (layout from `hv.h`, size asserted) converts to `MemoryAccess` events, with `dropped` in `DIAG`. Live check only after BRINGUP phase 6. | M1 | M |
| T08-M15 | Range step tracing, memory-access watches | Emulated and native Tier A runs of `ir_integer.c`'s `integer_branch_loop` give `STEP` records whose final registers agree. A hardware write watch on its output buffer yields one `MemoryAccess` per store. | M1, M3, M9 | M |
| T08-M16 | QEMU/KVM provider with an analyst-supplied Windows image, the built-in sandbox on Linux and macOS hosts; ISO 9660 kit writer; image preparation script | A recording fake `qemu-img` and `qemu-system-x86_64` plus a fake QMP socket check argument vectors (`-nic none`, base image only as a backing file, kit ISO as a read-only CD-ROM, collection disk, accelerator) and call order. The ISO writer's output for a fixed kit equals a golden byte for byte, and its directory records parse back. Collection disks with a bad magic, a wrong nonce or a length past the disk are rejected. One recorded raw-canary run on a Linux KVM host gives a bundle whose trace names the canary SHA-256 with `isolation: disposable-sandbox`, and the base image's SHA-256 is unchanged afterwards. A macOS run is recorded with its accelerator and reported, not asserted. | M8, T16-M8 | M |
| T08-M17 | Memory and process scanning (4.13): `dynamic::scan`, `analyze`-side report of `InjectedExecutable`, `HollowedModule`, `InlineHook`, `PatchedImportSlot` with differing bytes | Synthetic, host-independent: a PE built in the test and a dump built with P3's test-only writer holding it with (a) a 6-byte `jmp [rip+x]` over a function prologue, (b) one IAT slot pointed outside every module, (c) a second module whose `.text` bytes are replaced with headers intact, (d) a private RWX region of 64 bytes. The scan returns exactly four findings, one per kind, each with module SHA-256, VA, RVA and the expected and actual bytes. A clean dump, and the same module rebased with relocations applied, give zero findings. A truncated dump gives a "could not read" diagnostic, not a finding. Live part (an EXE, so gated by S7 or `ALETHEIA_DYNAMIC_GUEST=1`): Tier A `dyn_selfpatch.c` patches its own prologue and import slot and allocates RWX, and a scan at the engine's stop returns those three kinds. | M1, M3, M7, M10 | M |
| T08-M18 | Network capture for a run (4.14): one `.pcap` per job, networking off by default, optional simulated services, decryption with recovered keys | (1) A recording fake `qemu-system-x86_64`: default argv has `-nic none` and no capture object and the bundle has no `.pcap`; with the per-run networking option the argv has the netdev, the capture object and a host-only restriction, and the bundle member's hash matches. (2) `netcap::sim` on loopback in the test: a test client (not a sample) gets the scripted DNS answer and HTTP body, two exchanges are logged, a connection from another address is refused, byte caps hold. (3) A checked-in capture of a loopback TLS 1.3 session produced once with `openssl s_server` and `s_client` (recorded with their key log) decrypts to the known request and response with that key log, stays encrypted without it, and a wrong key gives a diagnostic. An AES-CBC stream built in the test decrypts with its raw key. (4) 5,000 `byte_mutations` cases on the pcap and bundle readers never panic. | M1, M8, M16, P6 | L |
| T08-M19 | Kernel-debug transport seam (4.15) for T20: `KernelTransport`, `KernelEndpoint`, `Provider::kernel_endpoint` | An in-process pipe pair with a scripted fake debugger peer: frames round-trip; a 1 MiB + 1 frame, a timeout and a cancel each give a typed error. Recording fake `VBoxManage`, `powershell` and `qemu-system-x86_64` check the serial-port argument vectors per provider and that no boot setting of the guest is changed. Windows Sandbox and this-machine providers return `NotSupported` with a reason, and `guest::providers()` shows kernel debugging only on providers that return an endpoint. | M8, M16 | M |
| T08-M20 | Emulation-defeat detection (4.16): `escalate::detect`, the `Goal` trait, `data/emu_probes.tsv`, `EnvSpec.answers` with the model's probe answers documented and pinned, `EmulationDefeat` and `EmulationSuspect` event kinds, and the classification of a defeated observed run | New benign Tier A fixture `emu_defeat.c` (known source, `/NOENTRY`, import-free, built through `test-support/msvc.rs`, MSVC-gated `#[ignore]`). Each export writes an 8-byte marker to its output buffer only along the path a bare-metal run takes: `e_control` (no probe), `e_cpuid` (leaf 1 ECX bit 31), `e_tsc` (RDTSC pair around a loop, compared with a threshold), `e_peb` (`BeingDebugged`), `e_trapflag` (`pushfq`, set TF, `popfq`, expect a single-step exception), `e_poll` (loops on a flag only another thread would set). Under `emulate::run_region` with a "marker present" goal: `e_control` gives no defeat. `e_cpuid`, `e_tsc`, `e_peb`, and `e_trapflag` each give exactly one `ProbeExecuted` naming the probe row and a site RVA equal to the build's `/MAP` value, whether or not the model's answer let the marker be written. `e_poll` gives `Stall` after 10,000 steps with no new block and no store. With `probes: record` the probe runs end as `EmulationSuspect` and nothing escalates. Negative controls are not flagged: a CPUID leaf 7 feature test, and an RDTSC read used only as a seed. A canned guest trace whose last event follows a T03-M16 VM-check site and whose goal is unmet is classified as a defeated observed run, and the same trace with the goal met is not. The `Divergence` reason is checked against a hand-built reference trace that differs at the third API call. Every `data/emu_probes.tsv` row has a source column and a parsing test. `EmulationDefeat` and `EmulationSuspect` events round-trip through the `.altrace` writer and reader, an older reader skips them as `Event::Unknown`, and 5,000 `byte_mutations` cases never panic | M1, M9, T03-M16 | M |
| T08-M21 | Escalation ladder (4.16): `escalate::run`, `ProviderInfo.hv_trace`, the `hv` job backend through M14's adapter, `Escalation` and `EscalationStopped` event kinds, the `escalation` report array | Against the recording fake providers of M8 and the M20 fixtures with a "marker present" goal: (1) Without guest permission the ladder stops at rung 0 with `escalation.needs_guest`, calls no provider, and names the defeat and the rung it would use. (2) With permission, a defeated emulated run goes to the sandbox provider; a canned bundle whose trace holds the marker `Capture` meets the goal, and the report lists exactly one move, `emulation to sandbox`, with its reason and defeat reference. With no group-1 provider the result is `session.no_sandbox_provider`. (3) A canned sandbox bundle that stops right after a T03-M16 VM-check site with the goal unmet moves to the group-2 provider the job names; with none named the result is `escalation.no_analyst_vm`, and a configured provider the job did not name is never used. (4) With the fake VM provider reporting `hv_trace: Available` and a canned `HV_EVENT_LOG` image, the `JobSpec` asks for `backend: hv`, and the resulting trace has `producer.backend: hv`, `MemoryAccess` events, and no `STEP` chunk. A goal that needs `STEP` is reported unmet with `escalation.hv_no_steps`, and the next job is debugger-observed. With `hv_trace: NotInstalled` the job runs debugger-observed and the record says `hv.unavailable`. The live hv check is gated like M14's (after BRINGUP phase 6) and is not asserted. (5) The host provider fake is never called by the ladder, including when every provider fails (`EscalationStopped { reason: all_places_failed }`). A request that carries `HostExecution::Accepted` runs the host fake once and the record shows `isolation: this-machine`. (6) From the final bundle alone, a test rebuilds the ordered chain of moves and their reasons and equals the truth; each rung's report carries its label (A27 for emulation, "observed" for guest and `hv` runs). 1,024 mutations of the escalation events never panic. T01 and T12 goal doubles (an OEP-scored stage; N dispatch iterations with `STEP`) both run through the ladder in the test, and neither real consumer is required | M20, M8, M14, M9; M16 (soft: QEMU provider on non-Windows hosts) | M |
| T08-M22 | Path-forcing of anti-analysis checks (4.17): `dynamic::force`, `ForcePlan`, the `StateEdit`, `Concolic`, and `GuestEdit` methods, `ForcedOutcome` and `UnforcedCheck` event kinds, and the report line | New benign Tier A fixture `force_probe.c` (known source, `/NOENTRY`, import-free, MSVC-gated `#[ignore]`): exports return 1 along the path a bare-metal run takes and 2 along the detected path. `f_peb`, `f_ntglobal`, `f_cpuid_hv`, `f_tsc_gap`, and `f_trapflag` are branch-shaped probes. `f_custom` tests `(cpuid_ecx ^ (peb_flag * 7)) & 0xFF == 0x5A`, which no probe row covers. `f_derive` uses a checked value as a key with no branch. `f_checksum` wraps `ir_selfcheck.asm`'s helper (T03-M15). Region emulation with `EnvSpec.answers` set so that every probe answers as an analyzed machine, and sites from T03-M16: every branch-shaped export returns 2 without forcing and 1 with `StateEdit`, each with one `ForcedOutcome` whose site RVA matches `/MAP`, original and forced side, edit list, and `confirmed: true`. `f_custom` is forced through `Concolic` (T09-M15's solution, confirmed by replay) with a solver and is `UnforcedCheck { no_solver }` without one. `f_derive` is `not_branch_shaped` with nothing edited, and `f_checksum` with one byte edited inside the checked range is `integrity_over_edited_bytes`. The report line equals "forced 6 of 8 recognized checks; 2 not forced" with a solver and "forced 5 of 8 recognized checks; 3 not forced" without one, and a check absent from T03-M16's output is not counted. Forced results carry "forced" and never "observed" as natural behavior. With the cloak profile `standard` active, a PEB check that the cloak already patched yields no `ForcedOutcome` and the evidence names the cloak. Guest, against recording fakes with `ALETHEIA_DYNAMIC_GUEST=1`: the `JobSpec` carries the `ForcePlan`, the canned bundle's `INST` rows list each edit, no more than 8 jobs run, and a canned bundle with a `SystemKernelDebuggerInformation` query site yields `kernel_side`, and a fake `hv` place records `hv_observe_only` with no edit. Plan and event readers survive 5,000 mutations. The sample file's SHA-256 is unchanged | M3, M6, M8, M9, T03-M16, T09-M9, T09-M15; T03-M15 (soft: integrity sites) | L |

## 6. First work packages

All six can start now and run in parallel. None touches `rust/aletheia-app/`, `cli/`,
`unpack.rs`, `Cargo.toml` or `project.rs`. Each adds one `pub mod` line to `src/lib.rs` through the
master plan's module-line ledger (P2 and P5 both sit between `disasm` and `file_input`).

**T08-P1 — Trace format v1 core.** *Goal:* the types, writer, reader, limits and diagnostics of
4.3, including `STEP` and `MemoryAccess` encodings without producers. *Files:* create `src/trace.rs`,
`src/trace/{format,event,writer,reader,coverage}.rs`, `examples/trace_dump.rs` and
`docs/trace-format.md`. The `--trace-dump` flag edits `src/cli/args.rs`, which other tracks also
edit, so it waits for the rest of M1. *Tests:* CRC vectors, chunk skip/reject, every budget, a
hand-assembled golden in `tests/fixtures/trace/`, `byte_mutations` via `test_mutations`, and the
C10 prefix registry (`ALTR`, `ALVM`, `ALTH`, `ALTT`, `ALBD` pairwise distinct; `ALTH` as a literal,
since it lives in the app's `static_worker.rs`). *Do not touch:* `recovered.rs`, `ir/`, `project.rs`.

**T08-P2 — drcov parser.** *Goal:* a bounded reader with module tables keyed by the `Columns:` line
and the binary BB table `{u32 start, u16 size, u16 mod_id}`. Check version numbers against
DynamoRIO's drcov documentation first; reject text BB tables with a diagnostic. Output is a
standalone `DrcovCoverage`. *Files:* create `src/drcov.rs` (moves under `trace::import` in M2).
*Tests:* hand-built `tests/fixtures/drcov/` cases: truncated tables, counts beyond the data, bad
and duplicate module ids, CRLF headers. *Do not touch:* `trace/` (P1).

**T08-P3 — Minidump reader.** *Goal:* `minidump::read` for the streams in 4.9, returning
`MemoryImage` with spans into the input. *Files:* create `src/minidump.rs`. *Tests:* a test-only
writer builds dumps with two modules, a Memory64List, a MemoryInfoList, a thread context and an
exception; the reader rejects overlapping ranges, RVAs outside the file and oversized counts.
*Do not touch:* `recovered.rs`, `image.rs`.

**T08-P4 — Native-API prototype table.** *Goal:* `native_api::prototype(symbol)` for about 40 ntdll
functions (including every ntdll API 4.6 names, the three `unpack.rs` hooks, LdrLoadDll), each
parameter with a direction and each row citing a public source (Microsoft's `Zw*` docs where they
exist; nothing copied from GPL projects). *Files:* create `src/native_api.rs`,
`data/ntapi/prototypes.tsv`, `data/ntapi/provenance.json`; it is the one table, and T02 appends its
loader and memory APIs here (per master plan C23, D16). *Tests:* pin the slots
`aletheia/behavior.py` and `unpack.rs::read_api_call` use live (LdrLoadDll arg 3/R8,
NtAllocateVirtualMemory arg 6/`[rsp+0x30]`, NtProtectVirtualMemory arg 4/R9); reject a malformed
TSV. *Do not touch:* `win32_api.rs`, `data/win32/`, `tools/win32_metadata/` (shared by T02 and T06).

**T08-P5 — `dynamic::win` engine skeleton.** *Goal:* a reusable debug-API session with no unpack
policy: spawn with `DEBUG_ONLY_THIS_PROCESS`, a thread table from debug events, aligned `CONTEXT`,
a software and hardware breakpoint arbiter with shadow bytes and `FlushInstructionCache`, step,
event and wall-clock budgets, `Stop` reasons. Page traps come in M3. Existing windows-sys features
cover the calls `unpack.rs` already makes. *Files:* create `src/dynamic.rs`,
`src/dynamic/target.rs`, `src/dynamic/win/{process,threads,breakpoints,step}.rs`. *Tests:*
Windows-gated on `cmd.exe /c exit 7`: `Initial` and entry stops; a read of a patched byte returns
the original; a hardware execute breakpoint on `ntdll!RtlExitUserProcess` hits; a 1,000-step
budget stops with `Budget{Steps}` and the process is then killed; a plain run exits 7. Off Windows
the module is a `NotSupported` stub and tests report skipped. *Do not touch:* `unpack.rs`,
`unpack/` (rebased in M3 with T01).

**T08-P6 — pcap reader and writer.** *Goal:* bounded pcap and pcapng parsing and a pcap writer
(4.14), with packet, file and per-stream limits and diagnostics; no TCP reassembly or decryption
yet. *Files:* create `src/netcap.rs`, `src/netcap/pcap.rs`, `tests/fixtures/netcap/`. *Tests:* a
hand-assembled golden read and rewritten byte-equal, truncation at every record, bad link types,
oversize lengths, `byte_mutations`. One `lib.rs` line through the module ledger. *Do not touch:*
`trace/` (P1), `guest/`.

## 7. Risks and open decisions

### Risks

| Risk | Mitigation |
|---|---|
| Stepping stays too slow for real samples | CFG block breakpoints, event-driven unpack triggers (T01), return breakpoints over DLL calls, cached thread handles |
| The debugger is detected or changes behaviour | `INST` log, correct exception pass-through, hardware breakpoints, published cloak limits (protection flips are visible to `VirtualQuery`), `hv` long term |
| Two debugger cores (T01 `src/dbg/`, T08 `dynamic::win`) | One core here (D17). M3 includes protection flips (`dyn_pageflip.c`) or T01-M7 is blocked (D19). T01-M7 waits on M3 and M4, uses the M6 cloak when it exists, and moves after M6 only if a canary detects the debugger (D36) |
| An analyst runs a hostile sample on this machine | Group 3 is off by default, labelled, acknowledged per run, never implicit; VM-likeness advisory; job-object kill; runs from a copy; reports say "this machine" |
| Analysts over-trust the emulator | Reports name model version, name source and stubs; T09/T17 compare with real runs |
| Provider CLIs drift or guest copy is unreliable | Recording fake-CLI harness, manual fallback, tool and accelerator versions in each bundle |
| TTD data-model APIs change | Record the exporter version; test the importer on a checked-in JSONL fixture |
| Guest networking on lets a sample reach the internet | Off by default; the per-run option is labelled "not recommended" and recorded; simulated services bind host-only or loopback; capture never sends anything out |
| Scanner false positives (JIT code, shims, legitimate hooks) | Each finding carries its bytes and region type; reports say "differs from the supplied image", never "malicious" |
| Kernel debug needs a changed guest and a protocol T08 does not own | Seam only; the analyst prepares the image; T20 owns the protocol |
| Automatic escalation runs a sample the analyst did not mean to run | Rungs 1 and 2 are entered only when the job allows guest execution; the ladder never enters this machine, never converts a failed guest job into a host run, and records every move and reason (4.16) |
| The emulator's own answers decide the path, and a defeated emulation looks like a success | `ProbeExecuted` escalates by default and `probes: record` labels the run `EmulationSuspect`; reports name the model version and the executed probe rows |
| The `hv` layer is unvalidated source and gives page events only | It is used only where a provider reports it `Available`; every report says it was never run before this job, that it has no `STEP` records, and that nothing was edited; a goal needing `STEP` repeats the run debugger-observed |
| Forcing produces output that looks natural but is not | Forced runs are labeled "forced" with the edit list; a check whose value is used as data is never edited (`not_branch_shaped`); the report counts only recognized checks and never says "fully analyzed" |
| Probe tables and check recognition go stale as protectors change | `emu_probes.tsv` rows cite a source or fixture and are versioned; new probes are table rows, not code; this is ongoing maintenance, stated in `docs/limits.md` |

### Decisions for the project owner

1. **Default topology.** Settled (per master plan S3): B for groups 1 and 2; A is group 3.
2. **First providers.** Settled (per master plan S3, D34): the order in 4.1 and 4.10.
3. **Sandbox collection** (rec. recorded in S3): a fresh, empty, size-capped host folder per run,
   read only after the Sandbox closes; never the kit folder.
4. **Native-API source** (per master plan A14): hand-written P4 table now; WDK metadata or phnt
   only after a verified MIT-compatible licence.
5. **Python dynamic layer** (per master plan A15): frozen as reference; reached through the wheel.
6. **Second backend** (per master plan A19): decide on TinyInst after M5 measurements.
7. **Live writes.** Allowed on whichever provider the analyst chose, always logged to `INST`,
   never written to the sample file (owner decision, 2026-11-26; recorded as S6, which replaces
   S3's "live writes only in the guest").
8. **Emulator base.** Settled: `ir2::eval` (per master plan D5, A19); T08 adds no v1 segment hooks.
9. **Tier A executables (S7, open).** S1 approves Tier A fixture DLLs only; T08's debuggees
   (raw canary, `antidebug_probe`, `dyn_*.c`, and the system `cmd.exe` the tests start) are
   executables. This spec does not assume them approved. *Rec. (as in S7):* yes for in-repo EXEs
   under the same build, hash and job rules; otherwise those tests move behind
   `ALETHEIA_DYNAMIC_GUEST=1` (4.11 lists them).
10. **QEMU on Apple Silicon.** An x64 Windows guest gets TCG only (slow, timing-visible). *Rec.:*
    offer it labelled so; assert M16's acceptance on Linux KVM only.
11. **What "automatic" escalation means (master plan A38; owner request 2026-11-27).** *Rec.:*
    automatic once the job allows guest execution, never into this machine, always recorded (4.16).
    If the owner wants escalation to run a guest without that allowance, that is a change to C42 and
    needs a new decision.

## 8. Dependencies and licenses

No new crate is required for P1–P5 or M16; CRC-32, every parser and the ISO 9660 writer are in-tree.

| Component | Use | License | Status |
|---|---|---|---|
| windows-sys 0.59 (existing) | Debug, memory, thread APIs | MIT OR Apache-2.0 | In `aletheia-core/Cargo.toml`; not in `THIRD_PARTY_NOTICES.md`; not re-checked |
| serde, serde_json, thiserror, sha2 (existing) | JSON chunks, hashes | MIT OR Apache-2.0 | First three in `THIRD_PARTY_NOTICES.md`; sha2 not listed |
| Microsoft Win32 metadata (existing) | Prototypes, enums | MIT | Verified in `THIRD_PARTY_NOTICES.md` |
| WDK metadata / System Informer phnt | Native-API prototypes (decision 4) | Believed MIT | Not verified |
| `minidump` crate (rust-minidump) | Optional dev-dependency, differential oracle | MIT | Not verified |
| DynamoRIO / drcov | External tool; we parse its output | BSD-3-Clause core, some extensions LGPL-2.1 | Not verified; not linked |
| TinyInst; libipt; Frida | Possible later backends; PT import; optional external tool | Apache-2.0; BSD-3-Clause; wxWindows 3.1 | Not verified; not linked, Frida never bundled |
| WinDbg / TTD; dbghelp `MiniDumpWriteDump` | External; we ship only our exporter; called in the probe and one host test | Proprietary; Windows component | Not redistributed |
| Sandbox CLI, vmrun, Hyper-V PowerShell, VBoxManage | External CLIs | Vendor terms; VirtualBox GPL-3.0 | Invoked, not linked |
| QEMU (`qemu-system-x86_64`, `qemu-img`, QMP) | Group 1 provider on Linux and macOS (M16) | GPL-2.0 (from memory) | Not verified; analyst-installed, invoked by argument vector, never linked or bundled; our QMP client is in-tree |
| Analyst's Windows image; OVMF and a TPM emulator if that image needs them | Guest OS for M16 | Microsoft terms; OVMF BSD-2-Clause-Patent, swtpm BSD-3-Clause (from memory) | Not verified; analyst-supplied, never redistributed |
| pcap/pcapng, TCP reassembly, decryption framing | M18, P6 | In-tree | No crate |
| AES/RC4 primitives for stream decryption (RustCrypto `aes`, `cbc`, `aes-gcm`) | Only if in-tree code is not enough | MIT OR Apache-2.0 (from memory) | Not verified; not added until checked |
| OpenSSL `s_server`/`s_client` | Records the TLS golden once, offline | Apache-2.0 for 3.x (from memory) | Not verified; not a build or test dependency |
| Unicorn, Qiling, Wireshark/tshark, Npcap, x64dbg, ScyllaHide | Not used; techniques from public docs, no code copied; at most out-of-tree oracles | GPL-2.0 or GPL-3.0; Npcap restricted | Excluded |
