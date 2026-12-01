# T01 — Unpacking & Payload Extraction (Pre-Lifting)

## 1. Outcome

An analyst opens a packed, wrapped, or installer-delivered Windows sample and gets a protection
profile listing each protection with the bytes that show it. Aletheia statically carves embedded
PEs, archives, and compressed streams, and lists or extracts bundle and installer contents without
running anything. A small depacker routine is decoded by region emulation with no VM. Otherwise
one action runs the sample through each stage transfer (TLS callbacks, decrypted stages, child
processes, cross-process writes) in the place the analyst picks: the built-in disposable sandbox
by default, the analyst's own VM, or this machine as an explicit, warned, not-recommended choice
(§4.4). Each stage becomes a capture on one timeline, and a capture can be rebuilt into a loadable
PE for the full PE pipeline. Every derived artifact sits in a lineage graph that records parents,
method, source ranges, completeness, and, for dynamic results, where it ran.

Definition of done:
- In the sandbox, the T17-M25 UPX canary yields OEP RVA `0x125cc` (the raw canary's entry RVA),
  never a hit inside UPX1 such as the recorded `0x20071`, and the raw canary is detected in under
  5 s at default settings, both from the event-driven engine (M7).
- Fixtures F1, F2, F4, and F5 (§7: TLS callback, three-stage, self-hollowing child, APC into own
  child) produce stages in order, each payload hash equal to its known payload.
- A session with no place chosen never runs on the host. A host run needs the one shared
  acknowledgment (T08 `HostExecution::Accepted`; CLI `--allow-host-execution`, T14), and every
  artifact it produces records that it ran on the host.
- The rebuilt UPX-canary PE parses with `pe::parse_bytes`, has its entry at `0x125cc`, and lists
  every slot the capture resolved as `Status::ExactExport`. `fingerprints::index` at the raw
  canary's `.pdata` function RVAs (≤ 64 per call) returns equal fingerprints for both files.
- PyInstaller, .NET single-file, Electron `asar`, NSIS, Inno Setup, MSI, and 7z SFX fixtures
  (F8, F9) list entries matching their build manifests, and extracted entries hash-match.
- A static unpack of the `upx --lzma` canary (F7) agrees with the raw canary section by section
  after base-delta normalization through the raw `.reloc` table (import ranges excluded and
  listed), and its cross-check against a dynamic capture reports 0 unexplained pages.
- An emulated depacker's output equals the native call's output on a Tier A fixture (M13).
- Every producer reports `complete`, `partial` with diagnostics, or `failed` within published
  budgets. Each container parser has a regression over `test-support/mutations.rs::byte_mutations`.

## 2. Current state

### Handoff, 2026-11-26

Codex handed all of T01 to Claude (agent claude-aletheia) with a hash-verified checkpoint,
`E:/Aletheia-build/unpack-target-evidence-20261126/t01-source-handoff/checkpoint.json` (branch
`codex/workbench-reliability`, HEAD `335af17a`). It lists SHA-256s for `unpack.rs`,
`unpack/targets.rs`, `unpack/capture.rs`, `unpack/capture/imports.rs`, and three docs; I read it and
did not recompute them. Its results (`isolated-results/verified-guest-results.json`) come from a
Windows Sandbox guest (non-admin, no network adapter) with `anti_anti_debug`, `api_hooks`, and
`guard_pages` off, `max_steps` 800,000, `timeout_ms` 90,000:
- **Raw canary** (`f1e295a8…`): detected at a fresh `MEM_PRIVATE` region in 26,179 ms, with a
  verified 4,096-byte capture whose entry bytes (`4831c0c3…`) match the known entry. This misses
  §1's 5 s.
- **UPX canary** (`501900fe…`): 90,434 ms to `timeout after 90000 ms`, no candidate, no capture,
  `gave_up` false. `gave_up` is `step_count >= max_steps`, so fewer than 800,000 steps ran in 90 s
  (under about 8,900 steps/s); `UnpackResult` does not record the count.

**T01-P6, the first work package, finds out why the UPX run times out** (§6).

### Verified by reading

**Dynamic engine, `rust/aletheia-core/src/unpack.rs`.** Exposes `run_unpack`,
`run_unpack_with_capture`, `UnpackOptions` (`max_steps` 200,000, `timeout_ms` 30,000,
`anti_anti_debug` on, `guard_pages` off, `api_hooks` on), `UnpackResult` (no
`deny_unknown_fields`, built only in `win::run_unpack_impl`), and `UnpackEvent` (`Alloc`,
`ProtectFlipToX`, `ThreadFromNonImage`, `Wrote`). `win::run_unpack_impl`:
- **Process and stepping.** `CreateProcessW` with only `DEBUG_ONLY_THIS_PROCESS` (children never
  debugged; only the root gets `TerminateProcess`). A one-shot `int3` at `AddressOfEntryPoint` is
  planted at `CREATE_PROCESS_DEBUG_EVENT`, then one thread (`stepping_tid`) is single-stepped.
- **Fire predicates** (OR-combined; first hit ends the run). (a) RIP in committed `MEM_PRIVATE`
  executable memory outside every module (`is_dynamic_executable` checks `Type == 0x20000`, so
  `MEM_MAPPED` views never fire). (b) `unpack/targets.rs::PackerTarget::matches` over sections from
  `read_targets`: a `ReservedEmpty` section (`SizeOfRawData == 0`) fires on any RIP in an
  executable page; a `WritableExecutable` section (`MEM_WRITE|MEM_EXECUTE`, raw data present)
  fires only when the bytes at RIP (≤ 15) differ from a baseline taken at the entry breakpoint
  (`snapshot_targets`, 8 MiB budget) and still decode as an instruction. (c) Opt-in
  `arm_guard_pages`.
- **The recorded UPX false positive is already fixed in this loop.** The old rule fired one byte
  past the UPX entry (`0x20071`; real OEP `0x125cc`); the byte baseline removes it, and the
  `targets.rs` test `unchanged_upx_stub_is_ineligible_even_when_a_later_instruction_changes` pins
  it. Still missing: M1's pure `classify` with `Layout`/`Transfer`, `UnpackResult.candidates`, any
  `rsp` or `MEM_MAPPED` signal. The remaining UPX failure is the timeout above.
- **Per-step cost.** Each step runs `read_rip` (`OpenThread`, `GetThreadContext` with
  `CONTEXT_ALL`, `CloseHandle`), `is_dynamic_executable` (`VirtualQueryEx`), `matches` for a RIP in
  a target (`VirtualQueryEx` and `ReadProcessMemory` via `read_capture_image_page`), `set_trap_flag`
  (`OpenThread`, `Get/SetThreadContext`, `CloseHandle`), then `ContinueDebugEvent` and
  `WaitForDebugEvent`. The UPX stub runs inside UPX1, a `WritableExecutable` target. This is the
  first suspect for the timeout, unmeasured. The timeout is checked once per debug event.
- **Not handled.** TLS callbacks are not armed, though `pe/metadata/tables.rs::Tls` parses them.
  `read_api_call` never reads `ProcessHandle` (`rcx` for allocate and protect, `r9` for
  `NtCreateThreadEx`), so remote calls look local; it reads `BaseAddress`/`RegionSize` at entry,
  leaves `old_protect` 0, reads no return value, and fires `ThreadFromNonImage` for any nonzero
  start. `NtWriteVirtualMemory`, `NtMapViewOfSection`, `NtQueueApcThread`, `NtSetContextThread`,
  `NtResumeThread`, and `NtCreateUserProcess` are not hooked. Guard pages share the hooks' `0xCC`
  replant path, so they default to off. Stealth covers only `PEB.BeingDebugged` and
  `NtGlobalFlag` (`apply_anti_debug_patches`); `aletheia/antidebug.py::DebugCloak` is not ported.
- **Where it runs today.** `run_unpack(command, opts)` runs the target on the calling machine with
  no confirmation (`examples/unpack_{any,canary,toggle}.rs` call it directly); off Windows it
  returns `UnpackError::NotSupported`. No file under `src/cli/` names `unpack`. The desktop
  command `run_unpack` (`aletheia-app/src-tauri/src/lib.rs`) shows a `native_confirmation` titled
  "Run sample in a disposable VM", but nothing checks where it runs: it executes on the machine
  running the app. It bounds `timeout_ms` to 1,000–120,000 and `max_steps` to 1,000–2,000,000,
  and hosts DLLs as `rundll32.exe "<dll>",#1`, so `main_base` and the packer targets describe
  rundll32. `App.tsx::DynamicInside` lists `UnpackEvent`s by kind.

**Capture.** `unpack/capture.rs::encode_entry_region` keeps at most `MAX_CAPTURE_BYTES` (64 KiB)
from the entry page within the queried protection run. `unpack/capture/imports.rs::collect`
records the declared IAT (directory 12) or descriptor-derived `FirstThunk` ranges (≤ 128
descriptors), plus module headers and export bytes (≤ 128 KiB per module, 512 KiB total). In
Sandbox the raw canary resolved 78 exact exports from 90 slots, the UPX canary 10 of 12.

**`.alrec`, `recovered.rs`.** Magic `ALTR\x01\r\n\0`, a u32 manifest length, a JSON `Manifest`
(`machine`, `entry_va`, `mappings`, `capture{parent_sha256, event, observed_entry_va}`,
`imports`), then the payload. Every manifest struct uses `deny_unknown_fields`: an optional
`serde(default)` field still reads v1 files, but older builds reject files that carry it. Limits:
`MAX_MANIFEST_BYTES` 256 KiB, `MAX_PAYLOAD_BYTES` = `MAX_MAPPED_CODE_BYTES` (16 MiB),
`MAX_MAPPINGS` 256, `MAX_IMPORTS` 1024; `Backing` offsets are `u32`. `cli/report.rs::analyze_bytes`
limits `.alrec` input to code mode (no simplification, no PE metadata); the desktop routes it to
`Snapshot::Recovered` (`src-tauri/src/snapshot.rs`). `recovered.rs::clean_text` (`pub(crate)`)
rejects empty, control-character, or > 256-byte text.

**Project, detection, static inputs.** `project.rs` (`SCHEMA_VERSION` 1, `MAX_PROJECT_BYTES`
3 MiB) stores a flat `recovered_artifacts: Vec<RecoveredArtifact{path, sha256}>` (≤ 16) with no
parent edges, methods, or stages. `detect.rs::analyze(&PeInfo, Option<&[u8]>)` returns
`Verdict{packed, confidence, likely_packer, signals: Vec<String>}` from first-match section-name
rules for 11 protectors, the `LETHE01` magic, and entropy, RWX, entry-section, import-count, and
inflation heuristics; signals have no spans, and there are no entry-stub, installer, or bundle
rules. `AnalysisSnapshot` already exposes `file_bytes(range)`, `byte_len()`, `pub verdict`, and
`pe_metadata(cancel)`, so profile and carve need no edit to `analysis.rs`.
`pe/metadata.rs::Overlay` spans everything after the last raw section, including the file-offset
Authenticode table; `pe/metadata/resources.rs::Resource.payload` is a `Span`.

**Desktop worker and views.** `src-tauri/src/static_worker.rs` has a closed `Operation` enum
(`deny_unknown_fields`), `MAX_REQUEST` 2 MiB, `MAX_RESPONSE` 32 MiB, and an AppContainer launch in
`static_worker/windows.rs`; no profile, carve, or bundle operation exists. A PE Triage view exists
(`aletheia-app/src/PeTriage.tsx`, loaded through `pe_triage_at`).

**Fixtures, references, and test support.**
- Python: `aletheia/unpack.py::UnpackMonitor` uses only the private-executable predicate;
  `dump.py::dump_pe` rebuilds a raw=virtual PE and patches the OEP, not imports;
  `procdump.py::dump_process` zero-fills unreadable pages; `extract.py` has no carving.
  `ir/evaluate.rs` runs one pre-lifted function (`MAX_STEPS` 100,000, 1 MiB, 64 regions).
- `test-corpus/canary` is the Rust source of the `VirtualAlloc(RWX)` canary; `test-corpus/pack.ps1`
  runs `upx --best` (no `--lzma`) and optionally Lethe; `qualification.wsb` is the Sandbox profile
  (networking, clipboard, vGPU, audio and video input, printers off; 4,096 MB). `.gitignore`
  ignores `test-corpus/**/*.exe`; `tools/release_check.py` fails on tracked `.exe`, `.dll`,
  `.sys`, or `.msi` files.
- Untracked local builds in `test-corpus/canary/target/release/`, read with `od` (not run): raw
  `809f9187…` has entry RVA `0x125cc`, `.text` at `0x1000`, and an empty TLS callback array. UPX
  `0caee0fa…` has a UPX 4.24 `PackHeader` at file offset `0x3e0` (format 36, method byte 2, level
  10, `u_file_size` `0x1b600` = the raw file's size); UPX0 `[0x1000, 0x14000)` raw size 0, flags
  `0xE0000080`; UPX1 `[0x14000, 0x22000)` flags `0xE0000040`, entry `0x20c20`; UPX2
  `[0x22000, 0x23000)`; TLS `AddressOfCallBacks` 0. The guest-run fixtures (raw `f1e295a8…`, UPX
  `501900fe…`, entry `0x20070`) are a later kit build not in this checkout.
- `rust/test-support/` holds only `mutations.rs` (`lib.rs` includes it as `test_mutations`); test
  PEs are built inline in `pe.rs` and `pe/metadata/tests.rs`. The core has no compression
  dependencies; `miniz_oxide`, `flate2`, `cfb`, and `crc32fast` are in `rust/Cargo.lock` through
  desktop dependencies.

### Not verified
- Why the UPX run times out. Candidates, none measured: syscall cost per step (above); an NRV stub
  inflating about 125 KiB needing a few million instructions (then 2,000,000 steps or 120 s cannot
  reach the OEP); the trap flag trapping once per `rep` iteration on string instructions; a stall
  with no steps (a wait, an unhandled exception, or events from a thread other than `stepping_tid`).
  T01-P6 separates them.
- That method byte 2 is NRV2B_LE32 (UPX numbering, from memory), and the guest-kit UPX method.
- Whether the UPX win64 stub writes into its own UPX1 pages (then the changed-page signal fires
  there); whether conhost or WER appear as debug children; the order of the system breakpoint and
  TLS callbacks (expected first; M7 confirms); whether the desktop cache admits a 256 MiB capture;
  `hv/` behavior. The §4.4 kernel-write and ping-pong behaviors are hypotheses until F6 runs.

## 3. Gap to best-in-class

| Tool | Capability here | Aletheia today |
|---|---|---|
| Ghidra | No unpacker; its Debugger records memory into a trace (documentation, not verified here) | OEP capture works on the raw canary (26 s in Sandbox); the UPX canary times out |
| IDA Pro | `uunp` debugger-based universal PE unpacker; memory snapshots | Same idea, slower, narrower predicate |
| UPX `-d`, innoextract, 7-Zip, pyinstxtractor, asar CLI | Format-exact extractors, one tool per format | None |
| Scylla, PE-sieve/HollowsHunter | IAT rebuild into a dump; live scanning for implants and hollowing | Slot evidence only, no rebuilt PE |
| CAPE, unipacker, speakeasy | Sandbox capture with injection following; emulation-based unpacking | None |
| ScyllaHide | Dozens of anti-debug countermeasures | 2 PEB fields |
| Detect It Easy | Thousands of packer and installer signatures | 11 section-name rules plus Lethe magic |

**Where Aletheia can be clearly better:** one lineage graph holds the sample and every stage,
carve, extraction, and rebuild; every rebuilt byte maps to a capture offset or a named synthesis
step; captures feed the same decompiler, deobfuscation, and devirtualization views; static
unpacks are cross-checked against captures page by page; the sandbox is one click and every
result says where it ran; hostile containers are parsed in the desktop's AppContainer worker (the
CLI parses in-process, as for PE input today). **Far behind:** OEP accuracy, speed, stealth,
injection following, import rebuild, format coverage, and signature breadth.

## 4. Design

### 4.1 Architecture

```
sample (immutable, sha256) ─────────────────────────────┐
  │ static: worker in desktop, never executes            │ dynamic: emulation first (M13), then
  ├─ payload::profile ─► ProtectionProfile               │   sandbox | own VM | this machine (§4.4)
  ├─ payload::carve ───► CarveReport ─┐                  ├─ unpack::session (T01 policy)
  ├─ payload::bundle ──► BundleListing├─► extract        │    on T08 dynamic::Target; triggers:
  └─ payload::static_unpack::upx ─────┘  (bounded        │    system BP, TLS, entry, exec of written
              │                          decoders)       │    page, private or mapped X, remote ops
              ▼                                          │
       payload::lineage::ArtifactGraph ◄── Derivation ───┤ StageEvent ─► .alrec captures
              ▲                                          │
       payload::rebuild::rebuild_pe(capture) ◄───────────┘
              │ PE bytes + provenance map
              ▼
       AnalysisSnapshot::from_bytes (full PE pipeline)    payload::cross_check(static, dynamic)
```

### 4.2 Module placement

- **`rust/aletheia-core/src/payload.rs`** and `payload/` (new, platform-neutral): `lineage.rs`,
  `profile.rs`, `carve.rs`, `decode.rs` (bounded deflate, zlib, gzip, LZNT1, LZMA/LZMA2, aPLib),
  `bundle/{pyinstaller,dotnet,asar,nsis,inno,msi,cab,sevenzip}.rs`, `rebuild.rs`,
  `static_unpack/upx.rs`, `cross_check.rs`, and `emulated.rs` (M13, over `emulate::run_region`).
- **`unpack/predicate.rs`** (new, pure, compiled on every host): stage and OEP classification.
- **`unpack/session.rs`** (new): T01 policy and `Place` (§4.4) over T08's `dynamic::Target`
  (`dynamic::win::DebugApi`, T08-M3), as a policy client of T08's debugger core (per master plan
  D17). T08 owns breakpoints, return hooks (T08-M4), cloaks with the `DebugCloak` port (T08-M6),
  child and cross-process events (T08-M13, per D18), providers and the probe (T08-M8), and the
  `.altrace` `INST` log. T01 owns triggers, stages, capture kinds, place selection, and the
  stage-to-artifact mapping. `run_unpack(_with_capture)` stay as the desktop host place's wrappers.
- **`unpack/capture/image.rs`** (new): whole-allocation and whole-image capture;
  `capture/imports.rs` stays the slot collector shared with T02 (T02-M9 extends it). Section
  append, checksum, and certificate clearing start as `pub(crate)` helpers in `payload/rebuild.rs`;
  the first of T01-M6 and T03-M9 to need sharing extracts `pe/write.rs` (per master plan C25, A8).

### 4.3 Core data

```rust
// payload/lineage.rs
pub struct ArtifactNode { pub id: Sha256Hex, pub kind: ArtifactKind, pub byte_len: u64,
    pub display_name: Option<String>, // passes clean_text; the store path lives in T11's `local`
    pub derivation: Option<Derivation> }                               // None only for the root sample
pub enum ArtifactKind { Sample, Capture, RebuiltPe, Carved, BundleEntry, StaticUnpack,
    Trace, Dump, Derived }                                             // last three: T08, T03, T12
pub struct Derivation { pub parents: Vec<Sha256Hex>, pub method: Method, pub sources: Vec<SourceRef>,
    pub producer: Producer, pub completeness: Completeness, pub diagnostics: Vec<Diagnostic>,
    pub diagnostics_dropped: u32 }
pub enum Method { DynamicCapture { session: u32, stage: u32, place: PlaceKind },
    Emulated { entry_va: u64 }, Carve { format: CarveFormat },
    BundleExtract { format: BundleFormat, entry: EntryName }, StaticUnpack { packer: String },
    Rebuild { options: RebuildOptions }, Attached, External { track: String, method: String } }
pub enum PlaceKind { Sandbox, OwnVm, ThisMachine }
pub struct EntryName { pub text: String /* escaped, ≤ 256 bytes */, pub raw_sha256: Sha256Hex }
pub struct SourceRef { pub artifact: Sha256Hex, pub file_range: Option<Range<u64>>, pub va_range: Option<Range<u64>> }
pub enum Completeness { Complete, Partial, Failed, Unknown } // Unknown: v1 links via Attached
pub struct Diagnostic { pub code: &'static str /* stable, e.g. "decode.ratio_limit" */,
    pub severity: Severity, pub message: String, pub at: Option<SourceRef> }

// unpack/predicate.rs
pub struct Layout { pub image: Range<u64>, pub static_entry: u64, pub sections: Vec<SectionView> }
pub struct SectionView { pub range: Range<u64>, pub reserved_empty: bool, pub rwx: bool, pub contains_entry: bool }
pub struct Transfer { pub from: u64, pub to: u64, pub rsp: u64, pub entry_rsp: Option<u64>,
    pub region: RegionInfo /* state, type (private/mapped/image), protect, in_module */,
    pub page_changed: Option<bool> /* since arming: entry BP in M1, system BP in M7 */ }
pub struct StageCandidate { pub va: u64, pub trigger: Trigger, pub score: u8, pub evidence: Vec<Evidence> }
pub fn classify(layout: &Layout, transfer: &Transfer) -> Option<StageCandidate>;
```

`ArtifactGraph::validate` enforces unique IDs, existing parents, no cycles, depth ≤ 16, ≤ 1,024
nodes, ≤ 16 stored diagnostics per derivation (the rest counted in `diagnostics_dropped`, full
lists in the store's `<sha256>.json` sidecar), ≤ 1 MiB serialized (T11's project caps), and names
that pass `clean_text`; longer or control-character entry names are escaped, keep `raw_sha256`,
and raise `bundle.name_escaped`. Schema `aletheia.lineage/1` is the project-wide artifact graph
(per master plan C12): stored in T11's never-exported `local` section and carried in exchange
bundles by hash and derivation, never by path. T03, T08, and T12 add `Derived`, `Trace`, and
`Dump` nodes through `Method::External`; T13's `program.parent` references node ids; T10, T11,
T15, and T17 read it. If the spine defines an engine-wide `Diagnostic` or outcome type first
(T13's `Outcome`), T01 adopts it.

**Candidate classification.** One hard signal is required: execution of a page that changed since
arming (content hash or write-trap record), including any page of a reserved-empty section, which
loads as zeros; or execution of committed executable `MEM_PRIVATE` or `MEM_MAPPED` memory outside
every module. Soft signals raise the score: a transfer out of the entry section, `rsp ==
entry_rsp` (the stub restored registers), a T05 `entry_stub` match (per master plan C24), or an
MZ/PE header at the region's allocation base (a reflective load). A cross-section transfer alone
is not hard, because multi-code-section binaries make them normally. An unchanged RWX entry
section never fires, which removes the `0x20071` false positive. `MEM_IMAGE` addresses past a
module's `SizeOfImage` stay non-candidates, as in `unpack.py`.

### 4.4 Dynamic sessions: places and the event-driven engine

**Places** (owner decision 2026-11-26; master plan "Operating constraints", S2, S3, D34). Risky
choices are off by default, labeled, and confirmed; only the master plan's hard blockers refuse.
They are offered in this order:
0. **Region emulation, no VM (M13).** A depacker routine the analyst selects, or a depacker call
   T03 marks, with a bounded input span and output cap, runs under T08-M9 `emulate::run_region`
   and yields an `Emulated` node. A budget stop, an unmodeled API, or `Operation::Unknown` is
   `partial` with a named diagnostic, and the places below are offered. A sample can also defeat the
   emulator without a budget stop (a CPUID or timing probe, a PEB read, a poll the model never
   satisfies). T08's `escalate::detect` (T08-M20) finds those cases, and `escalate::run` (T08-M21)
   then moves the job to place 1, then place 2 with T08's experimental `hv` observation where the
   analyst's VM has it, recording each move and its reason. T01 passes it a goal (an OEP-scored stage,
   or an output node that parses) and does not wait on it: until it lands, the places are offered by
   hand. It moves on its own only when the job allows guest execution, and it never enters place 3. An
   `hv` run gives stage-timing page events but no captured memory, so T01 still captures in the
   debugger-observed run of the same place (owner decision 2026-11-27).
1. **Built-in disposable sandbox (default).** On Windows, T08-M8's Windows Sandbox provider: fresh
   per start, networking and clipboard off as in `qualification.wsb`, sample and probe in a
   read-only folder. `aletheia-probe` runs `unpack::session` on `dynamic::win::DebugApi` in the
   guest (T01 options in `JobSpec` probe options) and returns captures as `.alrec` members of
   `run.albundle`, which the host parses with bounds. Other hosts use T08-M16's QEMU/KVM provider
   with an analyst-supplied Windows image (S9: on Apple Silicon an x64 guest runs under TCG, labeled
   slow and timing-visible, and T08-M16's acceptance is asserted on Linux KVM only). Until it
   exists or when no image is configured, the session reports `session.no_sandbox_provider` and
   offers place 2.
2. **The analyst's own VM** with snapshot revert: VMware and Hyper-V (T08-M8), VirtualBox last
   (D34; in T08 §4.10, not in T08-M8). Same probe and bundle path.
3. **This machine.** `unpack::session` drives `DebugApi` in-process (T08-M3 already runs on the
   host for its `cmd.exe` check; T08's "guest only" note is overridden). Never implicit: `Place`
   has no `Default`, and `Place::ThisMachine` needs T08's `HostExecution::Accepted` (D46: T01
   defines no acknowledgment type), which only the desktop confirmation, T14's `--allow-host-execution`
   (C27), or a named API constructor creates, once per run. The prompt says "executes on this machine,
   not recommended" and that the sample gets this machine's files and network; per the ROADMAP
   hardening item it warns harder when the host does not look like a disposable VM, never calling
   that check reliable and never refusing. A host run writes `environment.provider = "host"` into
   the `.altrace` header (C42: `isolation: this-machine`, `executed_on_host: true`),
   `PlaceKind::ThisMachine` into each capture's method, and `session.ran_on_host` into its
   diagnostics. The desktop Dynamic pane (`run_unpack`,
   `DynamicInside`) is this place permanently (S2); its copy changes in Codex's tree (T15/T16).
   Off Windows this place does not exist for PE samples.

Guest networking is off by default; turning it on is an explicit action that names the risk. The
CLI and API reach sessions through T14 (T14-M15; §7) with the same places and no host default.

**Engine (every place).**
- **Execute traps** are T08 page breakpoints made by changing protections, not `PAGE_GUARD`;
  T08-M3 must support them in `BreakpointSpec::Page`, or M7 is blocked (per master plan D19). A
  *write-armed* page is RX without W: a write fault (`ExceptionInformation[0] == 1`) marks it
  changed and flips it to RW without X. An *exec-armed* page is RW without X: a DEP fault
  (`ExceptionInformation[0] == 8`) records a `StageEvent`, calls `classify`, and re-arms it for
  write. Traps are the default; precise single-step is one option away (B18).
- **Tracked pages.** Reserved-empty section pages start exec-armed (this wins over RWX, as in
  UPX0); other RWX section pages start write-armed; memory made executable through
  `NtAllocateVirtualMemory` or `NtProtectVirtualMemory` starts exec-armed, from T08 return-hook
  output values. The target's own protection changes fold into the tracked state.
- **Edge cases.** An instruction writing its own page alternates faults: after 2 alternations at
  one RIP it runs once as RWX under single-step (`trap.ping_pong`); after 64 flips the page falls
  back to precise mode. A kernel write into a write-armed page fails without an exception, so an
  API return of `STATUS_ACCESS_VIOLATION` records `trap.kernel_write` and disarms the page.
  CFG-tracked images use precise mode (single-stepping bounded by `max_steps`).
- **Stages.** Arming happens at the system breakpoint (T08's `Initial` stop). Each TLS callback
  (≤ 64, re-read from the in-memory directory after each one) and the image entry (hardware
  breakpoint where available) are separate execution points. The engine continues past the first
  hit, up to `max_stages` (16), and stops at an OEP-scored stage, process-tree exit, or a budget.
- **DLL targets.** `Layout` comes from the DLL's own `LOAD_DLL_DEBUG_EVENT` base, matched by the
  file handle's final path, not from rundll32.
- **Process tree.** `DEBUG_PROCESS`, the root in a `KILL_ON_JOB_CLOSE` job before
  `CREATE_PROCESS_DEBUG_EVENT` is continued. T08-M13 links writers to targets (write, map, APC,
  context, resume); T01 exec-arms the written ranges, and the target's first execution of them
  becomes a `ChildProcess` or `RemoteWrite` stage linked to its parent. Pre-existing non-child
  processes are recorded, not followed, unless the analyst opts in for that run with the PID
  shown (B18). Child fixtures inject only into T17-built hosts.
- **Capture kinds.** `EntryRegion` (today); `Allocation` (the whole `AllocationBase` span);
  `MainImage` (`[base, base + SizeOfImage)` page by page with state and protection); `Modules`
  (opt-in, like `procdump.py`). Pages identical to the previous stage's are referenced, not
  stored again. Values read from target memory are clamped as hostile.

### 4.5 `.alrec` capture extensions and PE rebuild

**Versioning** (T01 owns the format, per master plan C11, D4, A7; read by T02, T03, T13, T15).
New manifest fields are optional (`serde(default)`) under `ALTR\x01`; older builds reject such
files with "invalid manifest", which is documented. `ALTR\x02` comes only with a required field
or a changed meaning; T02-M9 and T03-M9 text that cites `.alrec` v2 is overridden. New optional
fields: `capture_kind`, `place`, `process{pid, parent_pid, image_name}`, `stage{index, trigger,
thread_id, sequence}`, per-mapping `protect`/`state`/`type`/`allocation_base`, and `image_layout`
(header VA, section table). Reader limits rise to `MAX_PAYLOAD_BYTES` 256 MiB and `MAX_MAPPINGS`
4,096 (equal-protection runs coalesced); each disassembly request stays bounded by
`MAX_MAPPED_CODE_BYTES`. The desktop cache admits one 256 MiB capture or reports
`capture.too_large_for_view`.

**`rebuild_pe(image: &dyn MappedImage, oep_va, imports, &dyn ImportEncoder, &RebuildOptions)`**
writes a new artifact and never patches the capture. `MappedImage` is implemented over
`recovered::Snapshot` (M5), T08 `DumpTarget` memory (minidumps), and the test builder.
- **Layout and header.** Raw=virtual as in `dump.py`, optional zero-tail trimming;
  `AddressOfEntryPoint` = OEP RVA, `ImageBase` = runtime base; `DYNAMIC_BASE` cleared and
  relocations dropped (captured pointers are already relocated); certificate and bound-import
  directories cleared; checksum recomputed.
- **Imports.** The default `ImportEncoder` appends `.alimp` descriptors and INTs with each
  `FirstThunk` at the original slot RVAs, emitting only `Status::ExactExport` observations (named,
  or ordinal-only with `ordinal` set); other slots stay verbatim with `rebuild.import_unresolved`.
  T02-M11 swaps in `api::rebuild::ImportTablePlan::encode`, so T01 never waits on T02.
- **Output.** `RebuiltPe { bytes, provenance: Vec<(Range<u64>, ProvenanceSource)> }`, each range
  `Captured{artifact, payload_range}` or `Synthesized{step}`, opened through
  `AnalysisSnapshot::from_bytes`. Loadability is claimed only after a recorded load run, and the
  claim names its place.

### 4.6 Static producers

Static producers take `&[u8]` and an optional `&AnalysisSnapshot`, because nested inputs (NSIS →
7z → `app.asar`) and standalone `.asar`, `.7z`, or `.msi` files are not PEs; the desktop needs a
container input kind (T13 loader seam, T15 UI). Installer stubs may be PE32. CLI wiring (per
master plan C27): each listing is one `analyze` flag (`--profile`, `--carve`, `--bundle-list`) with one
optional report field, landed one at a time; extraction to the store needs a command (§7).

**`profile`** embeds `snapshot.verdict` unchanged and adds `ProtectionFinding`s with spans: the
UPX `l_info`/`PackHeader` (version, format, method, level, filter, `u_len`, `c_len`,
`u_file_size`); entry-stub signatures from a declarative Rust table (no Detect It Easy import, per
master plan B16); the NSIS first header; the Inno Setup loader marker (bytes not verified); WiX
Burn `.wixburn`; the PyInstaller cookie `MEI\x0c\x0b\x0a\x0b\x0e` and TOC header; the .NET
single-file bundle header; 7z, RAR, and ZIP SFX overlays; the OLE CFB signature for MSI; the
Lethe magic; TLS callbacks, overlay presence, and Authenticode state. T03 and T12 read it to
choose passes.

**`carve`** scans sections, resource payloads, and the overlay minus the certificate span for PE
(MZ, `e_lfanew`, then `PE\0\0` before any parse), ZIP (EOCD-validated), CAB `MSCF`, 7z, CFB,
gzip, zlib (header plus trial inflate), xz, LZMA-alone, bzip2, DER X.509/PKCS#7, ELF, and Mach-O.
Each candidate records its `length_source` (declared, validated, or to-end) and nests to depth 3.
aPLib has no header, so it is decoded only at analyst-chosen offsets or T03-identified depacker
calls; an unknown depacker goes to M13.

**`bundle`** lists entries first and extracts one on request. PyInstaller lists the CArchive TOC;
the PYZ TOC is read with T19's `embedded::pyc::marshal` (T19-P4; D43), so T01 writes no marshal
reader. MSI needs CFB stream-name decoding plus bounded
`_StringPool`, `_StringData`, `File`, `Component`, `Directory`, and `Media` tables, with cabinets
through `bundle/cab.rs`. Inno Setup headers are version-specific and need a version table.

**`static_unpack::upx`** parses the UPX structures and decodes LZMA natively; dynamic capture
covers NRV, and no UCL or UPX code is ported (B16). The canary uses method byte 2 (§2), so M10
needs F7. The output carries the image layout `rebuild_pe` consumes. **`cross_check`** compares a
static unpack with a capture page by page, applying the base delta through the original
relocation table and masking IAT ranges (compared by resolved name). Each differing page is
explained (`reloc`, `iat`, `stub_write`) or unexplained.

**Boundaries.** T01 extracts containers but does not interpret them. T19 (Managed, Script &
Embedded Code) owns `.pyc`/PYZ decompilation, .NET assemblies, `asar` JavaScript, MSI custom
actions, NSIS scripts, and Inno Setup's Pascal script, consuming M9, M11, and M12 entries.
`payload::decode` is compression only; XOR, Base64, and hex string decoding belong to T18 (String
Recovery & Generated Annotations) and T11-M11, which may chain it. Packed drivers and firmware
containers belong to T20 (Attack Surface, Vulnerability Research, Kernel & Firmware Targets),
which may reuse `carve`, `decode`, and `profile`; `unpack::session` is user-mode only.

### 4.7 Budgets, diagnostics, security

| Producer | Defaults (hard cap in parentheses) |
|---|---|
| carve | input ≤ 128 MiB (`MAX_PE_BYTES`), ≤ 512 candidates, depth ≤ 3 |
| decode | ≤ 64 MiB per item, ratio ≤ 256:1, ≤ 256 MiB per run |
| emulated (M13) | T08-M9 region budgets; output under the decode caps |
| desktop transfer | ≤ 32 MiB per worker response (`MAX_RESPONSE`). Larger items need a chunked frame that nobody has designed; T01 asks for it in protocol v2 (C28, T15-M3). Until then they stop with `worker.response_limit` |
| bundle | ≤ 65,536 listed entries, names ≤ 1,024 bytes, header or TOC ≤ 16 MiB |
| session | timeout 30 s (600 s; the desktop caps 120 s today), 16 stages, 8 processes, ≤ 10,000 stored events (excess counted), ≤ 65,536 tracked pages |
| capture | ≤ 64 MiB per stage, ≤ 256 MiB per session |
| rebuild | ≤ 96 sections, ≤ 16,384 imports |
| lineage | ≤ 1,024 nodes, ≤ 1 MiB serialized, ≤ 16 stored diagnostics per derivation |

Every producer returns `{value, completeness, diagnostics, budget_used}`.

Security: `payload/` uses checked slicing and no `unsafe`, and in the desktop runs in the static
worker through new `Operation` variants agreed with Codex first (C28). T01 opens no network
connection (C31). The sample is never modified; every rewrite is a new linked artifact. Artifacts
live in a content-addressed `<project>.artifacts/<sha256>.bin` store, created on first consent,
with no executable extension, its path in T11's `local` section (A6). Entry names never become
store paths; an explicit export writes where the analyst chooses and proposes the escaped name.
The static path never runs an extracted entry; the analyst may send one to a session like any
sample. Every change to the target (protections, hardware breakpoints, PEB edits) is logged in
T08's `INST` chunk and summarized per stage.

### 4.8 Rejected alternatives

- **Whole-process emulation as the primary unpacker** (unipacker, speakeasy): a modeled Windows
  falls far short of a real process (syscalls, VEH/SEH tricks, thousands of APIs). Region
  emulation of one depacker routine is kept and tried first (M13).
- **`hv/` EPT as the primary engine:** unexecuted, unsigned, needs kernel deployment; later via
  T08-M14 behind the same `Target`.
- **Bundled UPX, 7-Zip, or innoextract subprocesses:** GPL (UPX) and LGPL (7-Zip) terms (from
  memory), and all three would parse hostile input outside the worker.

## 5. Milestones

"Sandbox" in a check means the Windows Sandbox provider; the same check may run in an analyst VM.
Tier B fixtures and, per §7 decision 9, F1–F6 run on a developer host only with the opt-in flag
that warns (master plan S1, S5; `--tier-b-on-host`, C30); default local runs and hosted CI skip
them and record the skip. Per D38, T17-M25 builds and hashes F1–F9 and the canaries; T17-M9 only
scores them. A check that names "T17-M25 fixtures" needs the builds, not the scorer.

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T01-M1 | `unpack/predicate.rs` with §4.3 scoring in the current single-step loop; additive `UnpackResult.candidates`. The `targets.rs` byte baseline already removes the entry+1 hit (§2); M1 adds the pure `classify`, `rsp`, and `MEM_MAPPED` signals | Pure replay with the local UPX build's section table (§2) and base `0x7ff680700000`: the entry→entry+1 step in UPX1 gives no candidate, and the UPX1→`0x125cc` transfer into UPX0 is the top candidate. Raw-canary private-region and `MEM_MAPPED` replays fire. A `.text`→`.text2` transfer in an unchanged image does not. The `targets.rs` tests still pass. Sandbox re-run: no candidate inside UPX1; the result is `0x125cc` or a stop that reports steps taken (P6, M14). The Sandbox re-run waits on P6; the pure part does not. | — | S |
| T01-M2 | Lineage in T11's never-exported `local` section of project schema 2 (per master plan C12, C13), with v1 `recovered_artifacts` as `Attached` nodes; lineage JSON through the `project` subcommand (C27) | Round-trip, cycle, missing-parent, depth-17, 1,025-node, and 1 MiB tests pass. A v1 project with 2 artifacts reopens as 2 `Attached` nodes with identical hashes. The desktop tree is T15-M10. | P2, T11-M1 | M |
| T01-M3 | `payload::profile` with spans: `analyze --profile` (C27), a static-worker operation on protocol v2 (per master plan C28), and findings in the existing PE Triage view (`PeTriage.tsx`, so T15's view rule does not apply) | Synthetic PyInstaller, .NET bundle, UPX header (the §2 `PackHeader` values), overlay 7z, CFB, and PE32 NSIS-stub inputs classify with exact spans. MSVC fixtures built by `tests/ir_msvc.rs` (skipped without MSVC) report no installer. The T17-M25 NSIS, Inno, and MSI fixtures (F9) classify. | P4, T15-M3 (worker), T17-M25 (F9) | M |
| T01-M4 | `carve` plus `decode` (deflate, zlib, gzip, LZNT1, LZMA); aPLib at chosen offsets; carved items as lineage nodes. Consumer: T11-M11 | A builder PE carries a builder DLL raw in RCDATA, zlib-compressed (`miniz_oxide`) in the overlay, and LZNT1-compressed (test-only encoder) in `.data`. Each carved SHA-256 equals the DLL's. A crafted bomb stops at `decode.ratio_limit` with a partial result. Mutation regressions pass. | P3, M2 | M |
| T01-M5 | `MainImage` and `Allocation` capture; optional `.alrec` fields (C11); raised reader limits | Like `windows_capture_reads_an_executable_region_in_the_test_process`, the test process captures its own main image, and the reparsed section table equals `pe::parse_bytes` of its file. v1 fixtures still load. In Sandbox (`qualification.wsb`, manual until T08-M8), captures of the local `pack.ps1` raw and UPX builds carry per-page protections. | M1 | M |
| T01-M6 | `rebuild_pe` with a provenance map and the default ExactExport encoder | Offline: map a builder PE, fill its IAT with synthetic resolved pointers, and capture a synthetic export table. The rebuilt file parses, entry = OEP, the `module!symbol` set is equal, and each byte has one provenance entry. Sandbox, local `pack.ps1` UPX build: the rebuild meets the §1 fingerprint check. | P5, M5 | M |
| T01-M7 | Staged session on T08 `Target`: places (§4.4), exec/write traps, system-breakpoint and TLS arming, threads, DLL target layout, stage timeline | Sandbox: the T17-M25 raw canary is detected in < 5 s and the T17-M25 UPX canary gives OEP `0x125cc`. F1 records `TlsCallback{0}` before entry. F2 yields 3 ordered stages with known hashes. F3's layout uses the DLL base. `INST` lists every change. Against T08-M8's recording fake provider: a request with no place runs in the sandbox provider, or stops with `session.no_sandbox_provider` when none is configured, and never on the host; a host request without `HostExecution::Accepted` is rejected with `session.host_not_acknowledged`; an accepted host run of `cmd.exe /c exit 7` (as in T08-M3) records `provider: host` and `session.ran_on_host`, and a synthetic host-place stage capture carries `PlaceKind::ThisMachine`. Uses the T08-M6 cloak when it exists (per master plan D36) | M1, M5, M14 (budget finding), T08-M3 (page traps, D19), T08-M4, T08-M8, T17-M25 (canaries, F1–F3, F6) | L |
| T01-M8 | Child-process and cross-process stage capture under a job object (capture policy; T08-M13 owns the mechanism, D18) | Sandbox: F4 and F5 produce child stages whose hashes equal the known payload, linked parent to child. No fixture process survives the session. A system-spawned helper, if any, is recorded but not captured. A pre-existing process is followed only with the per-run opt-in naming its PID (B18). | M7, M2, T08-M13, T17-M25 (F4, F5) | L |
| T01-M9 | Listing and extraction for PyInstaller (CArchive; the PYZ TOC through T19's `embedded::pyc::marshal`, D43), .NET single-file, and `asar`. Consumer: T19 | Each F8 fixture's listing equals its build manifest, and extracted entries hash-match their sources. Traversal names (`..\`, absolute, ADS) are shown escaped and never used as paths. A PYZ TOC with a cyclic marshal reference stops at T19's limits (depth ≤ 64, ≤ 1M objects) with a named diagnostic and a partial listing. T01 contains no marshal code (grep check in the test). | M2, M4, T19-P4, T17-M25 (F8) | M |
| T01-M10 | Static UPX (LZMA natively, NRV per B16) plus `cross_check` | The static unpack of F7 meets the §1 section check. Cross-checked against its M5 capture (Sandbox), it reports 0 unexplained pages. A capture with one patched byte reports exactly one unexplained page. | M3, M5, M6, T17-M25 (F7); scored by T17-M9 | M |
| T01-M11 | MSI tables plus CAB with MSZIP (LZX deferred). Consumer: T19 (custom actions) | The F9 WiX MSI lists its `File` rows with directories, and the extracted files hash-match. Aletheia's own Tauri MSI (checklist §1) lists without error. | M9, T17-M25 (F9) | M |
| T01-M12 | NSIS (zlib and LZMA; bzip2 deferred), Inno Setup (version table), 7z SFX (LZMA/LZMA2, BCJ). Consumer: T19 (installer scripts) | F9's NSIS, Inno, and 7z SFX fixtures list and extract with hash matches. An unsupported version or method stops with a named diagnostic and a partial listing. | M9, M4, T17-M25 (F9) | L |
| T01-M13 | Region-emulation route (§4.4 place 0): `payload::emulated` over `emulate::run_region`, `Method::Emulated` nodes | A Tier A fixture DLL from in-repo C source (`/NOENTRY`, import-free; built through `test-support/msvc.rs` or a private copy, C30) exports `t01_depack(src, len, dst, cap)`, an RLE-plus-rolling-XOR decoder. Emulated on a P0 builder input, its output equals the native call's output (S1), and the node's `sources` cite the input span. A step-budget stop is `partial` with `emulate.budget`; an unmodeled API call stops with a named diagnostic. MSVC-gated (`#[ignore]`). | M4, T08-M9 | M |
| T01-M14 | Close the UPX timeout in the current engine, using what P6 finds: the P6 findings decide the fix, for example one `GetThreadContext` per step with `CONTEXT_CONTROL`, a cached thread handle, a skip of `VirtualQueryEx` and the baseline read while RIP stays on one page, and stepping `rep` string instructions as one step. It adds `UnpackResult.steps` and `elapsed_ms` (`#[serde(default)]`) so a stop always says how far it got | Sandbox, `#[ignore]` Windows test with `UnpackOptions` at the desktop caps (`max_steps` 2,000,000, `timeout_ms` 120,000) and the T17-M25 UPX canary: OEP RVA `0x125cc` and a capture, or a stop whose `steps` and `elapsed_ms` show the budget was reached. The raw canary finishes in ≤ 10 s (from 26 s). A pure test over a fake reader and context source asserts the per-step syscall count of the loop no longer exceeds the P6 baseline minus the removed calls. Fallback: if P6 shows the stub needs more steps than 2,000,000 at any measured rate, this row is marked withdrawn ("single-step cannot reach the UPX OEP; M7 supersedes") and §1's UPX claim stays with M7 | P6, M1 | M |

## 6. First work packages

None touches `rust/aletheia-app/**`, `project.rs`, `recovered.rs`, `cli/**`, `detect.rs`,
`analysis.rs`, `pe/**`, or any `Cargo.toml`. **P6 runs first** (it is the handoff's open question,
§2); P0 lands next; P1 is independent; after P0, P2–P5 run in parallel. P1 and P6 both edit
`unpack.rs`, so they land in that order, one at a time, and Codex's edits there are merged first. Each creates `payload/<name>.rs` and adds one `pub mod` line to `payload.rs`
(trivial merges); `lib.rs` lines go through the master plan's module-line ledger.

**T01-P0 — Shared scaffolding (S).** *Goal:* a minimal PE32+/PE32 test writer (headers; sections
with raw and virtual sizes and flags; entry; import descriptors with INT/IAT; an export directory;
one RCDATA resource; overlay bytes; a security directory) and an empty `payload` module. *Files:*
create `rust/test-support/pe_builder.rs` and `src/payload.rs` (doc comment only); in `lib.rs` add
`pub mod payload;` and `#[cfg(test)] #[path = "../../test-support/pe_builder.rs"] mod
test_pe_builder;`. *Tests:* each variant parses with `pe::parse_bytes`, and `pe_metadata` reports
the placed directories, resource span, and overlay. It is shared test support (per master plan
C30): T15-P3 reuses it, and T17 seeds fuzz targets from it.

**T01-P1 — Stage predicate and OEP scoring.** *Goal:* move the fire decision from
`win::run_unpack_impl` (today `PackerTarget::matches` and `is_dynamic_executable`) into a pure
`classify`: keep the `targets.rs` baseline idea but hash the entry section's pages at the entry
breakpoint (≤ 16 MiB), re-check only the page RIP enters, track `prev_rip` and `entry_rsp`, read
the region type so `MEM_MAPPED` qualifies, and record §4.3-scored candidates. The `targets.rs`
tests move with the logic or stay green beside it. *Files:* create
`src/unpack/predicate.rs` (no `cfg`); in `unpack.rs`, declare it, call `classify`, and add
`UnpackResult.candidates` with `#[serde(default)]`. *Tests:* the M1 replays, plus reserved-empty,
changed and unchanged RWX, a `MEM_IMAGE` thunk past `SizeOfImage`, and a module boundary. *Do not
touch:* `unpack/capture*`; reuse the read helpers so `unpack.rs` adds no `unsafe` (59 lines
contain `unsafe {` now, against the 60 in T16's baseline), or update it with T16. *Parallel:*
after P6; only P1 and P6 edit `unpack.rs`, and T08-M3 rebases it afterwards.

**T01-P2 — Lineage types.** *Goal:* the §4.3 types (with `PlaceKind` and `Method::Emulated`) and
`ArtifactGraph::validate` (`deny_unknown_fields`, schema `aletheia.lineage/1`) in
`payload/lineage.rs`, plus v1 `project::RecoveredArtifact` lists as `Attached` nodes with
`Completeness::Unknown`; no project-file change (M2). *Tests:* each §4.3 limit at its boundary
(depth 17, 1,025 nodes, 1 MiB), cycles, duplicate IDs, a missing parent, control characters, a
300-byte entry name (escaped, `raw_sha256` kept), round-trip, v1 conversion.

**T01-P3 — Carver detection core, no decompression.** *Goal:*
`payload/carve.rs::scan(bytes, pe: Option<&AnalysisSnapshot>, &CarveBudget) -> CarveReport` over
the `pe_metadata` regions of §4.6 (or the whole non-PE input), validating each format; a PE
candidate goes through `pe::parse_bytes` and ends at its last raw section. *Tests
(`test_pe_builder`):* a PE carrying a copy of itself in its overlay; a valid ZIP; a truncated ZIP
(`length_source` to-end plus a diagnostic); a certificate-only overlay (no candidates); a
`byte_mutations` regression.

**T01-P4 — Container and protector profile v0.** *Goal:*
`payload/profile.rs::profile(bytes, pe: Option<&AnalysisSnapshot>) -> ProtectionProfile` with
`ProtectionFinding{class, name, confidence, evidence: Vec<Span>}` for the UPX `PackHeader`, the
PyInstaller cookie and TOC header, the .NET bundle header, the NSIS first header, `.wixburn`, and
SFX overlays. *Tests:* synthetic bytes per marker (the §2 `PackHeader`, a PE32 stub), and
wrong-offset and truncated variants giving no finding plus a diagnostic; `detect.rs` tests pass.

**T01-P5 — PE rebuild core over a mapped-image trait.** *Goal:* `payload/rebuild.rs::rebuild_pe`
with the §4.5 rules, the `MappedImage` and `ImportEncoder` traits, the ExactExport encoder, and
the C25 helpers, reading `recovered::imports::Observation` without editing it; do not touch
`recovered/` or `test-support/*`. *Tests (`test_pe_builder`):* build, map, write synthetic
resolved pointers into the IAT, rebuild; it parses, entry and import set match, provenance covers
every byte exactly once, and unresolved slots raise diagnostics.

**T01-P6 — Diagnose the UPX single-step timeout (first; S).** *Goal:* say which §2 candidate
explains `timeout after 90000 ms` on the UPX canary, with numbers, before anyone changes the loop.
Add `unpack/profile.rs` (pure, every host): `StepProfile{steps, elapsed_ms, last_rip,
last_thread, rep_steps, steps_by_class (`image_target`, `image_other`, `module`, `private`,
`other`), debug_events_by_code, wait_timeouts, micros_by_phase (`read_rip`, `region_query`,
`target_match`, `set_trap`, `wait_continue`)}`. Wire it into `win::run_unpack_impl` with
`Instant` around each phase, set `UnpackResult.profile: Option<StepProfile>` and `steps` (both
`#[serde(default)]`), and put the step count in the timeout and step-budget `reason`. `rep_steps`
counts steps whose previous RIP decoded (iced-x86, already used by `targets.rs`) to a string
instruction with a `rep` prefix and an unchanged RIP. *Files:* create `src/unpack/profile.rs`;
edit `unpack.rs` (declare the module, record, extend `UnpackResult`; no new `unsafe`); optional
`examples/unpack_profile.rs` modelled on `examples/unpack_canary.rs`. *Tests:* pure tests feed a
scripted RIP and phase-time sequence and check each counter and the class split, including one
`rep movsb` iteration sequence counted as `rep_steps`; an `#[ignore]` Windows test runs the
local UPX and raw builds of `test-corpus/canary` (§2; path from an environment variable) and
checks `steps > 0` and that the class counts sum to `steps`. *Result to record:* in
`docs/implementation-checklist.md` §4, steps per second by phase for both canaries in Sandbox (the
`qualification.wsb` profile), `steps` at timeout, the share of `rep_steps`, and a one-line verdict
(throughput, step count, `rep`, or stall). The verdict sets M14's fix list or withdraws it.
*Do not touch:* `targets.rs` logic, `capture*`. *Parallel:* no; it edits `unpack.rs` and lands
before P1. The run is manual in Sandbox until T08-M8 exists.

## 7. Risks, fixture requests, and open decisions

**Risks.**
- **Protectors detect the instrumentation** (protections seen through `VirtualQuery`, debug
  registers, `int3` in ntdll, the debug port, timing). Mitigation: T08 cloak profiles logged in
  `INST`, precise mode, `hv` later via T08-M14. If a canary detects the debugger in practice, M7
  moves after T08-M6 (D36).
- **Protection changes break targets** (CFG bitmaps, kernel writes, ping-pong): the §4.4
  fallbacks and diagnostics, tested by F6.
- **Slow single-step.** The UPX canary times out at 90 s in Sandbox (§2). P6 finds the cause; M14
  fixes it or is withdrawn; either way the UPX OEP claim in §1 belongs to M7, after which T01 has
  no event loop of its own.
- **Host runs** expose the analyst's files and network; §4.4's prompt and `session.ran_on_host`
  keep host results from being mistaken for sandbox results.
- **Fixture timing.** Per D38, T17-M25 (wave 3) supplies the canaries and F1–F9, so T01-M3 and M7
  stay in wave 4 and M10 in wave 5; only the scoring waits for T17-M9. T15-M3 also puts M3 at
  wave 4 or later (master plan "Known gaps").
- **Sizes, claims, hostile containers.** Pinned tool versions in T17 recipes; capture caps, page
  deduplication, and a chosen capture kind; a static unpack is "not cross-checked" until
  `cross_check` passes, a rebuilt PE "parses and analyzes" until a recorded load run succeeds;
  worker isolation, caps, and per-format mutation regressions.
- **Lineage is not a multi-binary model.** It links artifacts, not references between them
  (master plan "Known gaps" item 4).

**Fixture requests to T17.** Each is benign and known-source, with source, recipe, tool version,
SHA-256, and truth. T17-M25 builds and hashes F1–F9 (F1–F6 as `msvc-exe-o2` programs marked
`execution: opt_in`; F7–F9 with pinned tools and build manifests); T17-M9 scores them. Per the owner decision of 2026-11-26, F10–F12 are local recipes from T17-M34 (Lethe) and T17-M35 (VMProtect Demo) and a later free-packer recipe, never committed and never run in hosted CI (T17 section 4.15); a missing tool skips them with `LocalOnly` or `ToolMissing`. None is committed (`release_check.py` bans tracked binaries);
Tier B outputs are hashed release assets of `aletheia-corpus-assets` with per-file license notes
(UPX and PyInstaller exceptions, NSIS zlib license, Inno Setup license) (per master plan A6);
unit tests use the P0 builder. T01's unpacking scorer lands with T17-M9 as `score/t01_*.rs` (C29).

| id | fixture | tier / execution | used by |
|---|---|---|---|
| F1 | EXE with one TLS callback that writes a marker, then a normal entry | in-repo source; decision 9 | M7 |
| F2 | Three-stage EXE: stage 1 decrypts stage 2 into private RW memory, flips it to RX, and jumps; stage 2 decrypts stage 3 into a `MEM_MAPPED` view; per-stage payload hashes in truth | in-repo source; decision 9 | M7, DoD |
| F3 | DLL with an entry point whose `DllMain` runs a write-then-execute stage | in-repo source; decision 9 | M7 |
| F4 | Self-hollowing child: the parent starts a T17-built host EXE suspended, replaces its image, sets context, resumes | in-repo source; decision 9 | M8 |
| F5 | APC into own child: the parent writes a payload into a suspended T17-built host and queues an APC | in-repo source; decision 9 | M8 |
| F6 | `/guard:cf` write-then-execute target; same-page self-modifying loop; `ReadFile` into a page the stub then executes (kernel write) | in-repo source; decision 9 | M7 risks |
| F7 | `upx --lzma` variant of the canary, beside the `--best` variant | Tier B | M10 |
| F8 | PyInstaller one-file, .NET single-file, and Electron `asar` (built by `@electron/asar`) from in-repo sources, with build manifests | Tier B (`asar` is not executable) | M9 |
| F9 | NSIS (zlib and LZMA), Inno Setup (two versions), WiX MSI with MSZIP cabinets, 7z SFX (LZMA2 with BCJ), with manifests | Tier B | M3, M11, M12 |
| F10 | Lethe-packed builds of in-repo known-source `msvc-exe-o2` programs (default packing; the owner's own protector, T17-M34 local recipe, `LETHE_BIN` required) | Tier B rules, recipe `local`; owner decision 2026-11-26 | M7 and M10 once their loops can capture it; scored by T17-M9 |
| F11 | Packed builds from other free packers (candidates: MPRESS, kkrunchy, PEtite, FSG, MEW; licence and availability not verified; the list is a starting point, not a commitment), each a T17 local recipe added only after its licence is checked | Tier B rules, `local` | M10 and M13 when a candidate is adopted |
| F12 | VMProtect Demo packing, if the demo offers a packing option (not verified; T17-M35 records what the demo offers). Later fixture, after F10 and F11 | Tier B rules, `local` | Later |

**Requests to T14.** C27 has no subcommand for dynamic sessions or for extraction to the store;
T01 needs both, with the three places and `--allow-host-execution` (D46). T14-M15's "a host
provider is refused" rule is overridden by the master plan.

**Decisions for the project owner.** Decisions 1–8 are master-plan rows, and this spec follows
their recommendations: d1 UPX NRV and d7 Detect It Easy [B16] (§4.6; a clean-room NRV spec only
on demand, since M13's budgets are far below an NRV inflate; DIE only after its database license
and a script-free subset are checked); d2 fixture home and d6 artifact store [A6] (above, §4.7);
d3 following pre-existing processes and d4 execute traps [B18] (§4.4); d5 schema 2 [A3] (§4.3);
d8 PE writer [A8, C25] (§4.2). Open:
9. *How do F1–F6 run?* They come from in-repo source with no third-party stub, so neither Tier A
   (`/NOENTRY` DLLs) nor Tier B fits, but they inject and self-modify. Recommendation: in a T08
   provider by default; on a developer host only with the Tier B opt-in flag that warns; hosted CI
   skips them and records the skip.

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| `miniz_oxide` 0.8.9 / 0.9.1 (+ `adler2` 2.0.1) | deflate, zlib, gzip (NSIS, PyInstaller, .NET bundle, ZIP, MSZIP); test compression | MIT OR Zlib OR Apache-2.0 (`adler2`: 0BSD OR MIT OR Apache-2.0) | Yes: local registry `Cargo.toml`; in `rust/Cargo.lock` |
| `crc32fast` 1.5.6 | ZIP and gzip CRCs | MIT OR Apache-2.0 | Yes: local registry; in lock |
| `cfb` 0.7.3 (+ `byteorder`, `fnv`, `uuid`) | MSI and OLE compound files | MIT (deps: Unlicense OR MIT; Apache-2.0/MIT; Apache-2.0 OR MIT) | Yes: local registry; in lock (via `infer`) |
| `flate2` 1.1.10 | optional wrapper; prefer `miniz_oxide` | MIT OR Apache-2.0 | Yes: local registry |
| `windows-sys` 0.59 | existing; add `Win32_System_JobObjects` (present in 0.59.0) | MIT OR Apache-2.0 | Yes: local registry |
| `iced-x86` | existing (`targets.rs`); P6 decodes `rep` string instructions | MIT | Yes: local registry `Cargo.toml` (1.21.0, 1.22.0) |
| `lzma-rs` | LZMA and xz (UPX `--lzma`, NSIS, 7z) | MIT (expected) | Not verified; not in the local registry. Alternative: an in-tree bounded decoder |
| `cab` / `lzxd` | CAB MSZIP and LZX for MSI | MIT / MIT OR Apache-2.0 (expected) | Not verified; not in the local registry |
| bzip2, pure Rust | NSIS bzip2 mode | — | Not verified; deferred |

No crate lands before its license is checked in the local registry. Providers, the probe, and the
emulator are T08's and add no T01 dependency.

**References, structure only, no code taken:** PE/COFF; MS-XCA (LZNT1) and MS-CAB; the LZMA SDK
and xz format (public domain, from memory); the .NET single-file bundle format (MIT); `asar`
(MIT); NSIS headers (zlib/libpng); innoextract (zlib); the PyInstaller CArchive layout (GPL-2.0
with bootloader exception); aPLib (license not verified; decoder in-tree). Design references
(licenses from memory, not verified): UPX GPL-2.0+ with exception; Scylla, ScyllaHide, x64dbg,
CAPE GPL-3.0; PE-sieve, HollowsHunter BSD-2-Clause; unipacker GPL-2.0; speakeasy, binwalk, Detect
It Easy MIT. Fixture tools build T17 fixtures only; Aletheia never ships them or runs them on
samples.
