# Aletheia suite plan

Status: draft master plan, 2026-11-26. It ties together the 21 track specs in this directory
(`01-…` to `21-…`). A correction pass on 2026-11-26 applied the owner decisions recorded under
[Operating constraints](#operating-constraints) to T01–T17, added T18–T20, and reviewed every spec;
each was judged usable after corrections made in place. A second pass the same day folded in the
updated specs (48 new milestones, one withdrawn, six new first packages, nine new contracts), so the
plan counted 389 milestones (T17-M34 and M35 were added on 2026-11-26); T12-M16 and M17 (2026-11-26,
protector-agnostic devirtualization) make it 391. Three owner additions of 2026-11-27 (automatic
escalation from emulation to observed execution, path-forcing of anti-analysis checks, and shared
handler knowledge packs) add 8 milestones (T03-M16, T08-M20, M21, M22, T09-M15, T12-M18, M19,
T14-M20) and make it 399. The owner decision of 2026-11-27 to cover Python decompilation, Java, and Android
(A40) adds eight T19 milestones (T19-M22 to M29) and a new track, T21 Java & Android (17 milestones), and makes
it 424. Open concerns are listed under
[Review status](#review-status), and what this file could not reconcile is under
[Known gaps in this plan](#known-gaps-in-this-plan). The split of tracks between the two builders,
Codex and Claude, is under [Ownership](#ownership). Nothing here has been built or run.

How this plan was made: each spec was read in full. The facts below come from those specs, which
cite code they read. A few facts were re-checked for this revision by listing and grep:
`rust/aletheia-core/tests/ir_msvc.rs` has 55 `#[ignore]` tests, `rust/test-support/` holds only
`mutations.rs`, and `rust/aletheia-core/src` has no top-level `strings`, `annotate`, `managed`,
`embedded`, `wasm`, `surface`, or `guid` module yet, so the new track roots do not collide. Codex
is still editing `ir.rs`, `ir/win64.rs`, `ir/evaluate.rs`, `ir/frame.rs`, `ir/calls*`,
`decompile.rs`, `decompile/native.rs`, and `lib.rs`, so every line number and operation list in
the specs is a snapshot.

## Vision and positioning

**Goal.** Aletheia becomes the open-source reverse-engineering suite that analysts open first on
hostile Windows binaries, and use alongside Ghidra or, for the workflows where it measurably wins,
instead of it. It is one MIT-licensed pipeline from a packed sample to readable, typed C, in which
decompilation, deobfuscation, and devirtualization are the same problem at different depths, and
every result says how it was established and how complete it is.

**Who it is for.**
- Malware analysts and incident responders working on packed, obfuscated, API-hiding Windows
  samples, including managed, script, and embedded payloads, and, from 2026-11-27, Python-packed
  applications and Java and Android applications (T19, T21).
- Threat-intel and detection engineers who need IOCs with byte provenance, STIX/MISP output, and
  YARA rules that were checked before export.
- Vulnerability researchers doing patch diffing, taint, reachability, attack-surface inventories,
  and driver and UEFI triage.
- Reverse engineers studying protectors on programs they own.
- Tool builders, CI pipelines, and AI agents that need a fast, deterministic, headless engine.
- Students and analysts coming from Ghidra or IDA, who keep their keymaps and get runnable tutorials.

**What it must do clearly better than Ghidra to earn adoption.**
1. **Evidence on every claim.** Every token, name, type, rewrite, API name, string, and IOC links
   to its bytes and instructions and carries one label: proved (with the method), tested on N
   inputs, observed on N runs, or heuristic. Budgets and partial results are first-class. Ghidra
   shows results without saying why, or how complete they are. (T02, T03, T04, T09, T15, T18)
2. **Built-in, validated deobfuscation, devirtualization, and unpacking.** One pass manager runs
   every rewrite under translation validation, devirtualization needs no per-protector decoder,
   and staged unpacking produces rebuilt PEs inside a lineage graph. Ghidra ships none of these;
   analysts chain third-party scripts. (T01, T02, T03, T09, T12)
3. **Headless speed and machine access.** Warm per-function decompile measured 29–88× faster than
   Ghidra's API on four fixtures on one machine (local-only evidence, not yet a published claim).
   Output is deterministic, schema-published JSON through a stable API, a Python wheel, JSON-RPC,
   and an MCP server whose writes are only proposals. (T13, T14, T17)
4. **Published, reproducible quality.** Each release ships scorecards against PDB and DWARF ground
   truth on a known-source corpus, with Ghidra scored by the same scorers and losses included. No
   mainstream tool publishes this. (T16, T17)

Supporting differentiators: hostile input is parsed in a sandboxed worker, and dynamic work runs
in a built-in disposable sandbox by default, the analyst's own VM next, and this machine only by an
explicit, warned choice (T08, T15); teams merge annotations without a server (T11); diffs explain
every match (T10); one string report covers every storage form, with decoders evaluated on the IR,
never by running the sample (T18).

**Where Aletheia is behind today, stated plainly.**
- There is no AST. `decompile/native.rs::Emitter` writes text from instruction indices, nested
  constructs fall back to gotos, and output still shows registers and `flags = …` lines (T04).
- There is no type system. Saved signatures allow 15 scalar names (T06).
- The x64 lifter covers the common integer mnemonics plus scalar and packed SSE/AVX float, FMA,
  F16C, half-precision, EVEX unsigned forms, conversions, `setcc`, `cmovcc`, and mask moves. `neg`,
  `adc/sbb`, rotates, shifts by `cl`, `xchg`, `lock`, `leave`, push of an immediate, FS/GS
  operands, `rep` strings, legacy packed integer arithmetic, and x87 still lift to
  `Operation::Unknown`, which ends the path (T04 §2, T06 §2, T07 §2, T13 §2).
- Architecture breadth is x64 PE plus an ARM64 PE integer view. ELF and Mach-O have load mapping
  only, and x86-32 has no IR. Ghidra covers about 30 processor families (T13).
- There is no whole-program analysis and no database: requests stop at 10,000 instructions and
  projects are 3 MiB of JSON (T13).
- The unpacker's loop no longer returns the `0x20071` false positive for the UPX canary (a byte
  baseline in `unpack/targets.rs`, pinned by a test), but it single-steps too slowly: Codex's
  recorded Sandbox runs detect the raw canary in 26,179 ms (goal 5 s) and time out on the UPX
  canary at 90,434 ms with no candidate. T01-P6 measured why on 2026-11-26: the stub needs 2,853,081 single steps and the loop runs about 3,400 to 3,800 per second, so stepping cannot reach the entry within the budget (see the landed log under Ownership). That meets T01-M14's own withdrawal condition (faster single-stepping cannot reach the entry within the desktop cap), so the fix is carried by the milestones that avoid stepping through the stub: T01-M7 (exec/write page traps on T08-M3), T01-M13 (region emulation), and T01-M10 (static UPX). The T01 spec row for M14 still needs marking withdrawn. The desktop Dynamic
  Analysis pane runs the sample on the host after a confirmation titled "Run sample in a
  disposable VM" (T01 §2, T08, T15, T16).
- Library identification matches only relocation-free MSVC CRT bodies, and finds nothing under
  `/MD` (T05). Diffing exists only in the desktop's TypeScript (T10).
- String recovery stops at printable ASCII and UTF-16LE plus Win64 call-site stack strings. There
  is no decoder discovery, no `#US` reader, and no status-code or PEB-field naming (T18 §2).
- Managed code stops at CLR metadata and IL body spans: no IL decoder, no C#, and nothing reads
  Python bytecode, scripts, or WebAssembly (T19 §2).
- Nothing inventories an attack surface or triages kernel drivers or UEFI modules (T20 §2).
- The project has one maintainer, Windows-only CI, unsigned installers, one release in three
  months, and quality evidence that lives in checklist prose. CI never runs the ignored MSVC
  ground-truth tests (T16, T17).

**Positioning.** Through 0.x, Aletheia is "the evidence-first, fast Windows PE decompiler and
deobfuscator that works alongside Ghidra". "Instead of Ghidra" is claimed only for workflows where
the public benchmark shows parity or better on published metrics (decision P2). Public copy says
"never executes samples" only for the CLI and static views. The host-side Dynamic pane is labeled
"executes on this machine, not recommended" (S2, T16-M13), and the built-in sandbox becomes the
dynamic headline once a release proves it (T16-M14).

**Scope.** Windows PE files stay the headline. Owner decision A40 (2026-11-27) adds Python bytecode
decompilation for CPython 3.8 to 3.13 (T19) and JVM `.class` and `.jar` and Android `.dex` and `.apk`
files (T21). No earlier text in this plan or the ROADMAP excluded Java or Android, so this adds the
statement rather than reversing one. Native libraries inside those packages go through the native
path. ART-compiled Android formats and non-Windows native decompilation stay with T13's loaders.

## Analysis pipeline

The stages run in this order for one function or one program. The analysis database (T13) runs
every stage as a registered `auto::Pass`, so the order is a dependency order, not a fixed batch.

```text
 sample bytes (immutable, SHA-256 pinned). Dynamic work runs in a chosen place (C42):
   |   built-in sandbox by default, the analyst's VM next, this machine only by a warned choice
   |   emulation defeated -> escalation ladder, each move recorded (C52; T08-M20, M21)
 LOAD ............ program::Loader -> Program, MemoryMap, seeds, symbols, bindings ........ T13
   |                 PE, ELF, Mach-O, raw blob, .alrec capture, minidump, project members
   |                 WebAssembly (T19-M10); R2R and NativeAOT maps into native seeds (T19-M8/M9)
 TARGET ........... surface::target: user-mode PE, WDM driver, UEFI module ................. T20
   |
 UNPACK, EXTRACT .. payload::{profile, carve, bundle, static_unpack::upx, emulated} ........ T01
   |                 staged capture in a T08 place -> .alrec -> payload::rebuild::rebuild_pe
   |                 every derived artifact is a payload::lineage node; it re-enters LOAD
 EMBEDDED CODE .... embedded::detect -> .pyc, Lua, AutoIt, VBA, PowerShell, JS, VBScript ... T19
   |                 every decoded layer is a lineage Derived node
 STRINGS, STATIC .. strings::run: encodings, prefixed, Go/Rust slices, #US, resources ...... T18
   |                 bounded XOR, add/sub, Base64, and hex transform search
 IMPORTS, APIs .... api::ResolutionSet: IAT, delay, thunks, API sets, forwarders, hashes, ... T02
   |                 PEB walks, GetProcAddress chains, syscalls, captured IAT -> ImportTablePlan
 LIFT ............. arch::Arch decode -> ir2::Function (schema 2) ........................... T13
   |                 IR v1 stays for current consumers; no new instruction class after T13-M3
 MANAGED .......... MetadataView, signatures -> T03-M10 IL decode -> IlFunction ............ T19
   |                 -> T04 structurer -> C# (Python bytecode through the same structurer)
 NORMALIZE, DEOBF . ir::deobf::PassManager + differential validator (+ T09 SMT) ............ T03
   |                 anti-disassembly, junk, constant unfolding, MBA, opaque predicates, CFF, IL
 DEVIRTUALIZE ..... devirt: locate -> roles -> handler summaries -> vCFG -> lower ............ T12
   |                 lowered code goes back through PassManager::offer_rewrite
   |                 knowledge packs (C53) seed the handler cache; every hit is re-checked
 STRINGS, DECODED . decoder discovery; per-site evaluation on IR v1, then region emulation . T18
   |
 LIBRARY ID ....... identify::Report: signatures, scaffolding, components, ciphers ......... T05
   |                 names::propose: one pipeline for every name suggestion
 CONVENTION, FRAME  abi: SpTrace, FunctionAbi, CallSiteAbi, call_effects, SCC summaries .... T07
   |
 TYPES ............ types::TypeStore + inference, runtime metadata, shared type libraries .. T06
   |
 ANNOTATE ......... annotate: status codes, IOCTLs, messages, PEB/TEB fields, API summaries  T18
   |
 AST .............. decompile::build -> FunctionAst (structure, variables, idioms, EH) ..... T04
   |
 RENDER ........... C | Evidence | compilable C | C# | Python | JSON, with tokens ..... T04, T19
   |                 export: compilable C and LLVM IR text for a selected function (T04-M21, M22)
 ATTACK SURFACE ... surface: inventory -> candidates (T09) -> reach -> inputs -> harness .... T20
   |                 crash triage, fuzzing, hardening and component reports, gadgets, driver sessions
   |
   +--> workbench (T15)   CLI, API, JSON-RPC, MCP, wheel (T14)   diff (T10)   intel (T11)
```

Feedback edges that the order above hides:
- T05 runs on bytes, so the scheduler runs it early. Its library mask lets T03, T10, and T18 skip
  or demote library code, its scaffolding spans let T04 fold cookies and probes, and its
  entry-stub matches give T01 a soft OEP signal.
- T07's `call_effects` (noreturn, tail calls) changes the CFG that T03, T04, and T13 build. T13's
  CFG pass runs T07's classifiers.
- T06 and T07 exchange one bounded round: T07 seeds types, T06 returns refined prototypes through
  `AbiOracle`. T20's role prototypes (`DRIVER_DISPATCH`, UEFI entry, window procedures) feed the
  same oracle.
- T18's decoded strings feed T02-M7 (`GetProcAddress` names), T11's IOC inputs, and T05's name
  proposals; T18 reads T05's cipher operand links and T09's `enumerate_values` for decoder
  arguments.
- T19 runs T03-M10/M11's IL decoding and IL passes before stack elimination; T18-M18 evaluates
  managed decryptors through T19's `managed::eval`; mixed-mode and single-file assemblies become
  T13-M17 project members.
- T20's inventory drives T09 taint and reach; T10's relevance signals feed T20's patch ranking.
- Program-model edits (T11-M16 journal kinds through T13-M16's API) re-run analysis through
  T13-M11.
- Deobfuscated, devirtualized, and patched output can be exported as a new linked artifact
  (T03-M9, T03-M14, T12-M14) and loaded again; T13 re-analyzes a patched copy as a lineage member.
- T08's memory-scan, network-capture, and kernel-debug engines (T08-M17, M18, M19) feed T15's
  views (T15-M25, M27) and T20-M27; T06-M17 applies types to T08 targets for T15-M24; T20-M21's
  crash triage feeds fuzzing (T20-M22) and driver fuzzing (T20-M28). T18's recipes (T18-M19, M20)
  feed T15-M23, and T05-M17's component records feed T20-M24 and T16-M15.

Cross-cutting layers:

| Layer | Track | What it provides | Main consumers |
|---|---|---|---|
| Dynamic evidence | T08 | `.altrace` v1, `dynamic::Target` (live, replay, dump, emulated), `guest::providers()` places (C42), `guest::run_job`, `emulate::run_region`, API monitor, coverage, memory and process scanning (M17), network capture (M18), kernel-debug transport (M19), emulation-defeat detection and the escalation ladder (M20, M21), path-forcing of anti-analysis checks (M22) | T01, T02, T03, T06, T09, T11, T12, T14, T15, T18, T19, T20 |
| Symbolic layer | T09 | `crate::sym` terms, three-valued verdicts, SMT subprocess, region and function summaries, reach with replay, slices, static and trace taint, side-effect API models (M13), `Field` taint sources (M14), environment labels for concolic flipping (M15), `ir2` adapter | T03, T04, T06, T07, T10, T12, T18, T19, T20 |
| Analysis database | T13 | revisioned `db`, `auto::Scheduler` and `auto::Pass`, user layer holding T11 journal ops, source precedence, program-model edits, multi-binary members, IR-shape index | all analysis tracks, T14, T15 |
| Corpus and verification | T17 | known-source programs (MSVC x64 and x86, ELF, Mach-O, ARM64, Go, rustc, strings, managed, kernel, T01 fixtures, decoders, memory, crash, pcap, and driver vectors), truth v1, per-track scorers and baselines (including T02 API and T11 IOC), Ghidra differential, fuzzing, performance | gates every stage |
| Scripting and interop | T14 | `aletheia-api` facade, subcommands (including `hook`, `unpack`, `extract`), JSON-RPC, MCP, wheel, wasm plugins, schemas, proposals sidecar, assisted annotation, type-library pack kind, handler-knowledge pack kind | users, agents, T11, T15 |
| Workbench | T15 | view registry, location bus, command registry, session worker, search, graph drawing, listing, patch view, progress, execution-target selector | analysts; every track's views |
| Collaboration and intel | T11 | project schema 2 journal, exchange bundles, IOCs, STIX/MISP, YARA generation, config extractors, `aletheia-net` egress | analysts, T10, T13, T15 |
| Strings and generated annotations | T18 | `aletheia.strings` v1, transform search, call-site decoders, `annotate` (status codes, IOCTLs, messages, PEB/TEB fields, API summaries), the decoding workbench engine (transform library, recipes, structure templates; M19-M22) | T02, T04, T05, T10, T11, T14, T15, T20 |
| Managed, script, and embedded code | T19 | `MetadataView`, signatures, C# and Python pseudocode, `managed::eval`, embedded decoders, WebAssembly loader | T01, T03, T05, T06, T13, T15, T18 |
| Attack surface | T20 | `aletheia-surface` v1 inventory for user mode, drivers, and UEFI; review candidates, reach, input solving, harness skeletons, patch ranking; crash triage, fuzzing, hardening and vulnerable-component reports, gadget search, and driver sessions in the analyst's VM (M21-M28) | T09, T10, T11, T13, T14, T15, T16, T17 |
| Project health | T16 | releases, docs site, claims ledger, registry, security and contributor programs, launch gates | everyone |

## Track index

Sizes come from each spec's milestone table. "Rough sessions" weights S=1, M=2, L=4 coding-agent
sessions; it is a planning aid, not an estimate anyone measured.

| Id | Title | Outcome | Spec | Size (rough sessions) |
|---|---|---|---|---|
| T01 | Unpacking & Payload Extraction | A protection profile with byte spans, static carving and bundle extraction, region-emulated depackers, and staged unpacking in a chosen place to a rebuilt loadable PE, all recorded in one lineage graph; the UPX single-step timeout is diagnosed first (T01-P6) and then fixed (T01-M14) | [01](01-unpacking-payload-extraction.md) | 14: 1 S, 10 M, 3 L (33) |
| T02 | IAT & Dynamic API Reconstruction | Every API call site named with a grade and evidence, across delay loads, thunks, forwarders, hashes, PEB walks, `GetProcAddress`, syscalls, and captured IATs; an import plan for rebuilt PEs, scored by a call-site naming scorer (T02-M15) | [02](02-iat-dynamic-api-reconstruction.md) | 15: 1 S, 12 M, 2 L (33) |
| T03 | Control-Flow Deobfuscation & Normalization | One pass manager under translation validation that removes anti-disassembly, junk, MBA, opaque predicates, and flattening, with proved or tested labels, exportable linked artifacts, a byte-patch artifact with a single-instruction assembler, a report-only self-checksum finder that lists which breakpoints and patches would trip it, and a report-only finder for anti-debug, anti-VM, anti-emulation, and timing checks (T03-M16) | [03](03-control-flow-deobfuscation.md) | 16: 12 M, 4 L (40) |
| T04 | AST Construction & Structured Pseudocode | A versioned AST with nested structuring, reasoned gotos, variables without register or flag noise, proven idioms, EH blocks, instruction-anchored edits, four dialects, and `ir2` rendering for x86-64, SIMD, x86-32, AArch64, ELF/Mach-O, and SLEIGH code, and compilable-C and LLVM IR text export of a selected function with a not-exportable manifest | [04](04-ast-structured-pseudocode.md) | 22: 2 S, 18 M, 2 L (46) |
| T05 | Library & Boilerplate Identification | Relocation-masked signatures with reference verification, boilerplate anchors, a component inventory with CycloneDX, framework namers, one name-proposal pipeline, symbol-server PDB identity checks over T11's opt-in transport, a component-inventory seam for T20 and T11, and cipher-structure recognition | [05](05-library-boilerplate-identification.md) | 17: 2 S, 12 M, 3 L (38) |
| T06 | Type Propagation & Data-Structure Recovery | A layered type store and evidence-carrying inference with cross-function structs, PDB/DWARF/header import, C++ classes, Go/Rust/Delphi/ObjC/Swift runtime types, an `ir2` adapter, shareable type libraries, and runtime type application with observed-value evidence, scored against PDB truth | [06](06-type-propagation-data-structures.md) | 17: 1 S, 12 M, 4 L (41) |
| T07 | Calling Convention & Stack Frame Recovery | A versioned `FunctionAbi` per function (convention, parameters, purge, clobbers, noreturn) from an SP solver and whole-program summaries, for Win64, x86, SysV, AArch64, and Go, with an `ir2` effects port | [07](07-calling-convention-stack-frame.md) | 15: 4 S, 8 M, 3 L (32) |
| T08 | Dynamic Analysis & Runtime Instrumentation | Dynamic work in a built-in disposable sandbox by default (Windows Sandbox; QEMU/KVM with an analyst image elsewhere), the analyst's VM next, this machine by warned choice; one `Target` trait for live, replay, dump, and emulated targets, the `.altrace` format, protection-flip page traps, API monitor, coverage, cloak, minidumps, memory and process scanning, per-run network capture, a kernel-debug transport seam, automatic escalation from emulation to observed execution when a sample defeats it (M20, M21), and path-forcing of anti-analysis checks with every forced and unforced check recorded (M22) | [08](08-dynamic-analysis-instrumentation.md) | 22: 2 S, 16 M, 4 L (50) |
| T09 | Symbolic Execution & Taint Analysis | A shared symbolic layer: hash-consed terms, three-valued verdicts, optional SMT subprocess, summaries, replay-confirmed reach, slicing, static and trace taint, side-effect API models, `Field` taint sources, environment labels for concolic flipping, and an `ir2` adapter | [09](09-symbolic-execution-taint.md) | 17 ids, 16 sized: 3 S, 13 M (29); T09-M4 is an unsized umbrella over M4a and M4b |
| T10 | Binary Diffing & Variant Triage | One Rust matcher with per-signal evidence, patch relevance ranking and relevance signals for T20, annotation migration, a similarity index, variant clustering, BinExport2, `ir2` features, a pairing scorer, and opt-in semantic function search over a local embedding provider | [10](10-binary-diffing-variant-triage.md) | 15: 2 S, 12 M, 1 L (30) |
| T11 | Collaborative Workflow & Threat-Intel | A serverless, mergeable annotation journal (project schema 2) with program-model edit kinds, exchange bundles with type libraries, provenance-carrying IOCs, STIX/MISP, validated YARA, Sigma rules from observed behavior, config extractors, egress-gated lookups and the symbol-server transport | [11](11-collaboration-threat-intel.md) | 22: 7 S, 13 M, 2 L (41) |
| T12 | General Devirtualization | Description-free devirtualization: VM locate, roles, symbolic handler summaries, derived decoder, virtual CFG, clean pseudocode with claim labels, reusable VM descriptions, `ir2` lowering; a structure-free route (trace, taint, lift, concolic path exploration, check) as the fallback when the VM's structure is unknown, a bounded synthesis fallback for fragments the simplifier cannot reduce, a stated-limits list, and shared handler knowledge packs (versioned, content-addressed, keyed by protector and version, with provenance, review, and digest and signature checks on import; M18, M19) | [12](12-devirtualization.md) | 19: 11 M, 8 L (54) |
| T13 | Lifting Breadth, Formats & Analysis Database | An architecture-neutral IR (`ir2`), loaders for PE/ELF/Mach-O/raw/dumps, a revisioned analysis database, deterministic whole-program auto-analysis at 100k-function scale, program-model edits, multi-binary projects, an IR-shape index, and an `ir2` dataflow layer (the byte-patch core is T03-M14's; T13-M19 is withdrawn and not counted) | [13](13-lifting-formats-analysis-database.md) | 20 active: 3 S, 12 M, 5 L (47) |
| T14 | Scripting, Plugins, Headless & Agent Access | A stable `aletheia-api` facade, subcommand CLI, JSON-RPC and MCP servers, wheel v2, wasm plugins, published schemas, proposals-only edits, assisted annotation as unverified proposals, Ghidra/IDA/x64dbg/Binary Ninja interop, hook and script generation, `unpack` and `extract` subcommands, a type-library pack kind, and a handler-knowledge pack kind | [14](14-scripting-plugins-interop.md) | 20: 4 S, 15 M, 1 L (38) |
| T15 | Workbench UX & Analyst Experience | A keyboard-first multi-view workbench: command registry with keymap presets, location bus, virtualized views, session worker, search including IR shapes, layered graphs, token editing, listing with program-model edits, patch view, progress view, execution-target selector, the host-pane relabel, a decoding workbench, a live structure viewer, memory-scan, crash-triage, and network-capture views, three platforms | [15](15-workbench-ux.md) | 27: 2 S, 19 M, 6 L (64) |
| T16 | Open-Source Adoption & Project Health | An evidence-gated launch: claims ledger, runnable docs, signed multi-platform releases, public benchmark, contributor and security programs, registry, host-execution labeling, the built-in sandbox as the dynamic headline, a feature registry with planned-label rules, a developer CI template for T20's reports, stage gates | [16](16-open-source-adoption.md) | 16: 7 S, 9 M (25) |
| T17 | Ground-Truth Corpus, Benchmarks & Verification | A known-source corpus with machine-readable truth (PDB, MAP, DWARF, managed, `.pyc`), recipes beyond MSVC x64, per-track scorers and baselines gated in CI, Ghidra scored by the same code, fuzzing, a performance harness, and vectors for decoders, memory scans, crashes, pcaps, and driver IOCTLs, plus local recipes for Lethe and VMProtect Demo protected fixtures | [17](17-ground-truth-corpus-benchmarks.md) | 35: 8 S, 25 M, 2 L (66) |
| T18 | String Recovery & Generated Annotations | One string report over every storage form (encodings, prefixed and slice strings, `#US`, resources, stack, vector, `std::string`, decoder output) with byte and instruction links and a C4 label; annotations for status codes, IOCTLs, messages, PEB/TEB fields, and API summaries on a typing basis; a decoding workbench engine (transform library, recipes, sample function as transform, structure templates) | [18](18-string-recovery-annotations.md) | 22: 2 S, 18 M, 2 L (46) |
| T19 | Managed, Script & Embedded Code | C# from IL with IL links, managed deobfuscation, R2R and NativeAOT mapping, mixed-mode and bundle projects, WebAssembly through `ir2` to C, and decoders for Lua, AutoIt, VBA, PowerShell, JavaScript, VBScript, and MSI scripts; Python `.pyc` decompiled back to source for CPython 3.8 to 3.13 with a per-version verification matrix, modified-`.pyc` recovery, py2exe and cx_Freeze containers, Nuitka and Cython hand-off to the native path, and a version onboarding kit (T19-M22 to M29, A40); each output a lineage node | [19](19-managed-script-embedded-code.md) | 29: 2 S, 17 M, 10 L (76) |
| T20 | Attack Surface, Vulnerability Research, Kernel & Firmware | One `aletheia-surface` inventory for user-mode PEs, WDM drivers, and UEFI modules (exports, RPC, COM, pipes, IOCTLs, UEFI services), with labeled review candidates, reachability, entry-shaped input solving, harness skeletons, and patch ranking; crash triage, fuzzing, a hardening report, vulnerable-component flagging, gadget search, and driver sessions with kernel-debug tracing in the analyst's VM | [20](20-attack-surface-kernel-firmware.md) | 28: 2 S, 19 M, 7 L (68) |
| T21 | Java & Android | JVM `.class` and `.jar` and Android `.dex` and `.apk` readers with bytecode listings and linked rows; a limited-process adapter for analyst-installed CFR, Vineflower, Procyon, and JADX with evidence links back to bytecode offsets; deobfuscation of string encryption, control-flow flattening, and reflection-based call hiding on known-source fixtures; a recompile-and-compare check; diffing, strings, and threat-intel integration; JNI hand-off of bundled native libraries to the native path; an optional native Java method decompiler | [21](21-java-android.md) | 17: 13 M, 4 L (42) |
| T22 | Engine stages and wiring | Every engine ships in stages, and each stage is wired into the product as it lands: a named `analyze` option, one keyed entry in `Report.engines` (stage, completeness, budget used, diagnostics, typed value), the capability registry that CLI discovery and the workbench read, and an end-to-end CLI test; engine owners hand Codex a wiring handoff and Codex writes the CLI, report, and app wiring (owner direction and Codex decision, 2026-11-28, bus #316 and #317) | [22](22-engine-stages.md) | 18 wiring packages, T22-P1 to P18 |
| | **Total** | | | **424 milestones: 55 S, 296 M, 73 L (939)**, counting T09-M4 once through M4a and M4b and not counting withdrawn T13-M19 |

The [decompiler completion map](23-decompiler-completion.md) (2026-12-05) orders the remaining T04,
T06, T07, and T17 work against the
[Tier 1 exit bar](22-engine-stages.md#63-tier-1-exit-bar-decided-by-codex-bus-344-thresholds-proposed):
its definition of done, the refusal landscape on `ordinary-v1`, and work packages P0 to P4.

### Gaps no track owns yet

The owner asked for string recovery, name and annotation recovery, and "anything else". The
correction pass gave most of these ROADMAP gaps an owner.

**Closed by the correction pass.**
- String recovery depth (G1): T18-M1–M10, M18.
- Generated annotations (G2): T18-M11 (constant families), M12 (PEB/TEB/KUSER fields), M13 (API
  summaries).
- Symbol-server PDB fetch (G3): T11-M18 owns the transport (provider, confirmation, egress log,
  cache, limits, CLI); T05-M14 owns the CodeView request, identity check, and `Imported` publics
  and depends on T11-M18 (D39, applied in both specs).
- Cipher-structure recognition (G4): T05-M15 (RC4, TEA, XTEA) and T05-M16 (XOR keystreams).
- Managed code (G5): T19-M1–M7, M17.
- Byte patching and a single-instruction assembler (G6): T03-M14 owns the core; T13-M19 is
  withdrawn (row kept, not counted) and T13 only re-analyzes the patched copy as a lineage member
  (D35, applied in both specs); T15-M18 is the view. x86-32 assembler coverage is a later T03
  milestone, not yet numbered.
- Optional assisted annotation (G7): T14-M16, reviewed in T15-M10.
- Kernel-driver triage: T20-M5, M6, M16.
- Kernel dynamic targets and driver loading (old G8): driver sessions in the analyst's own VM
  T20-M26, kernel-debug tracing T20-M27 over T08-M19's transport seam, IOCTL fuzzing and bugcheck
  triage T20-M28.
- Attack-surface inventory and harness skeletons: T20-M1–M4, M10, M15.
- Search by IR expression shape: T13-M18 (index and query) and T15-M19 (search pane), per D41.
- More embedded and non-native code: T19-M8–M16, M18, M21.
- Python decompilation across CPython 3.8 to 3.13, modified-`.pyc` recovery, py2exe and cx_Freeze, and the
  version onboarding kit (owner decision A40, 2026-11-27): T19-M22–M29, on M16.
- Java and Android (owner decision A40, 2026-11-27): T21-M1–M17, a new track.
- Language runtime awareness: T06-M12 (Go), M13 (Rust), M14 (Delphi), M15 (Objective-C and
  Swift); UEFI protocol GUIDs and service calls in T20-M7.
- Per-project progress: T15-M20.
- Side-effect API models for T09's call havoc: T09-M13 (T02 and T20 append rows).
- Analyst-driven decoding (select bytes, chain transforms, recipes, a sample function as a
  transform, structure templates): T18-M19–M22, with the view in T15-M23.
- Runtime type application and observed-value evidence: T06-M17, with the live structure viewer
  T15-M24.
- Memory and process scanning: T08-M17 (view T15-M25). Network capture per run: T08-M18 on
  T08-P6's pcap reader (view T15-M27). Kernel-debug transport seam: T08-M19.
- Crash triage and fuzzing: T20-M21, M22 (view T15-M26). Hardening report: T20-M23. Vulnerable
  components: T05-M17 records and T20-M24 flagging. ROP and JOP gadget search: T20-M25. Developer
  CI adoption of those reports: T16-M15.
- Hook and script generation (Frida, x64dbg, C stubs): T14-M17.
- Compilable-C and LLVM IR export of a selected function: T04-M21, M22.
- Semantic function search: T10-M15. Sigma rule generation: T11-M19. Self-checksum discovery:
  T03-M15.
- The UPX single-step timeout: diagnosed by T01-P6 on 2026-11-26 (step count: 2,853,081 steps at about
  3,400 to 3,800 per second). T01-M14's withdrawal condition is met; the fix is T01-M7, T01-M13, and T01-M10.
- Owner additions of 2026-11-27 (what each reused; T08-M6's cloak, T08-M9's emulator, T08-M8's
  providers, T08-M14's `hv` adapter, T03-M15, T09-M9, and T12-M9's cache already covered parts):
  - Automatic escalation from emulation to observed execution: detection T08-M20, the ladder and the
    `hv` rung T08-M21. T01 §4.4 and T12 §4.10 name the consumers; neither waits on it.
  - Path-forcing of anti-analysis checks: T08-M22 owns it, T03-M16 recognizes the check sites (the
    ROADMAP's "recognize anti-debug, anti-VM, and timing checks natively" item had no milestone
    before), T09-M15 supplies environment labels for T09-M9's flipping, and T03-M15 stays the only
    owner of self-checksum sites.
  - Shared per-protector handler knowledge: T12-M18 (format, build, import) and T12-M19 (review,
    signatures, trust store) on T12-M9's cache, with T14-M20 as the registry pack kind.
- CLI subcommands for dynamic sessions and extraction: T14-M18. Registry pack kind for type
  libraries: T14-M19 (T16's index revision first, A34). `label` journal kind: T11-M20.
  `program.*` proposal bridge: T11-M21.
- Scorers the plan said had no milestone: `score/t02_api.rs` (T02-M15 and T17-M32) and the IOC
  extraction scorer (T11-M22 and T17-M33). Each pair is a duplicate awaiting the owner (D49, D50).

**Still open.** No milestone in any spec:
- Firmware volumes and TE images. T01 §4.6 and T13 assign them to T20; T20 plans none (T20
  decision 6; decision G9; the next free T20 id is M29).
- ARM64 drivers and AArch64 UEFI modules, deferred until T13-M6 and T07-M11 (T20 decision 7).
- A kernel crash-dump (`PAGEDU64`) reader: T08-M7 reads `MDMP` only, and T20-M28 states the limit.
- T19's not-planned list (T19 decision 9): Lua decompilation, NSIS script reconstruction, Inno
  Setup Pascal Script, VBA p-code disassembly, Excel 4.0 macros, IL-level diffing on T10's
  `ProgramView`, YARA over IL and script bodies, and a managed debugger.
- AutoIt and Office-hosted VBA corpus samples (T17 §4.14 "Not planned").
- Not planned in T19 or T21 (each a candidate for the next free id): PyArmor-style encrypted bytecode,
  PyOxidizer and Briefcase containers, Python 2.7 decompilation, ART-compiled Android formats (`.oat`,
  `.vdex`, `.art`, `.odex`), Android resource decoding beyond the manifest, `.aab` splitting, and
  Kotlin metadata reconstruction.

## Shared contracts

Each contract has one owning track. "First" is the milestone or package that must land before a
consumer can build on it. Wave numbers refer to [Waves](#waves). "Status" records whether the
specs now follow the rule.

| # | Contract | Owner | Consumers | First | Rule the plan sets | Status |
|---|---|---|---|---|---|---|
| C1 | Native IR: v1 `ir::Function` and schema-2 `ir2::Function` | T13 | T02, T03, T04, T05 (fingerprints), T06, T07, T08, T09, T10, T12, T18 (decoders through T08-M9), T19 (Wasm lift) | T13-M2 (parity, wave 1); v1 freeze at T13-M3 (wave 2) | v1 changes stay additive (optional side tables such as `jump_tables` and T07's `call_effects`; no `ir::SCHEMA_VERSION` bump). Every v1 addition gets an `ir2` parity entry. New instruction classes go only to `ir2` from T13-M2, and v1 takes no new class after T13-M3 (D5, T13 §4.1). Each consumer ports through one adapter: T03-M12 (`PassTarget`), T04-M15 (`lower.rs`), T06-M11 (`FactSource`), T07-M15 (`abi::effects`), T08-M9 (`emulate` on `ir2::eval`), T09-M12 (`sym::ir2`), T10-M13 (`Ir` family), T12-M15 (`lower.rs`). T13-M20 adds `ir2/flow.rs` (reaching definitions and phis over `ir2` variables), so adapters that need def-use do not write private passes. The owner confirms the freeze point with Codex (A1) | Applied in spec; A1 open |
| C2 | Evaluator hook surface in `ir/evaluate.rs` | T03 | T04-M3 (helper visibility), T09-M6 (`run_to_calls`), T12-M5/M8 (stop set, step observer), T17 oracles | T03-P2b (wave 1) | One `pub(crate)` surface: call-event resume, step observer, stop set (VA set or unresolved indirect transfer), strict constructor. The visibility edits T04 and T09 need land in the same coordinated change, because Codex is editing this file. No track adds a parallel hook; T08 adds none, and T18-M8 uses the existing `pub(super)` items from `ir/strings/callsite.rs` | Applied in spec |
| C3 | Symbolic terms and verdicts, `crate::sym` | T09 | T03, T04, T06, T07, T10, T12, T18 (`enumerate_values`), T19-M17, T20 (reach, `solve_input`) | T09-M1 terms (wave 1); M2 verdicts; M3 SMT (wave 3); M4a memory, `enumerate_values`, `resolve_indirect`, `bounds` (wave 4); M4b reach and replay (wave 5); M7 handler summaries (wave 5); M12 `ir2` adapter (wave 3) | No consumer keeps its own term type. T12 contributes flag-bit, rotate, extract, and concat helpers inside `sym`. A dependency on T09-M4 means both M4a and M4b | Applied in spec |
| C4 | Claim labels | T03 (`Validation`) with T09 (`Verdict`) | every track; T15 `EvidenceItem` | T03-M1 (wave 2) | Users see one label set: **proved** (method named), **tested on N inputs** (seed), **observed on N runs** (coverage), **heuristic**, **rejected** (counterexample). T09 `Proved` maps to `Validation::Proved`, `Refuted` to `Rejected`, `Unknown` with tests to `Tested`, `Unknown` without tests to `Inconclusive`. T04 `Proof` and T12 `Claim` map onto it; T12's `Observed` becomes a `Validation` variant. T02 `Grade` stays a separate naming-confidence grade. "Observed" is for real runs only; the label for emulation results is decision A27 | Applied in spec; A27 open |
| C5 | Pass manager `ir::deobf` | T03 | T04 (`FunctionAst` as a `PassTarget`, validated by T04-M3's interpreter), T12 (`offer_rewrite`), T14 (ir-pass plugins), T15, T17, T19 (IL passes through T03-M11) | T03-M1 (wave 2) | One manager for IR and AST passes. External rewrites always go through the validator. Aggressive mode (applying tested rewrites) is a warned opt-in (B1) | Applied in spec |
| C6 | Differential validator, `InputPlan`, `Oracle` trait | T03 (`differential::{compare, InputPlan}`), T12 (`Oracle` in `devirt::compare`) | T09 (M11 replays through `compare`), T12, T17 | T03-P2a (wave 1, after T03-P1), T12-P2 (wave 0) | T12 uses `OraclePlan` now and adopts T03's `InputPlan` when it lands. T17 implements oracles and adds no third trait | Applied in spec |
| C7 | Dominators, post-dominators, loop forest | T04 (`decompile/cfg.rs`, `pub(crate)`, generic index adjacency) | T03-M6/M7, T05-M15 (loop forest), T09-P3, T10-M4, T13, T18-M8 | T04-P2 (wave 0) | One implementation. T09-P3 keeps only control dependence in `sym/cdg.rs` and calls T04's post-dominators, so it runs after T04-P2. A later move under `ir/` is mechanical | Applied in spec |
| C8 | Rewritable graph `ir::graph` | T03 | T04 (through `Graph::materialize -> (ir::Function, OriginMap)`), T12 | T03-M5 (wave 3) | `StmtKind` gains an `ir2` variant at T03-M12 instead of a fourth IR. Synthetic VAs from `materialize` are never anchor targets | Applied in spec |
| C9 | Trace format `.altrace` v1 | T08 | T01, T02, T03, T09, T10, T12, T14, T15, T17, T18-M9 | T08-M1 (wave 1) | `STEP` (register and memory deltas plus instruction bytes) is a non-critical v1 chunk with its own reader limit. Readers never trust the header's budgets | Applied in spec (D47: T08 §4.3 now records instruction bytes, 1-15) |
| C10 | 4-byte format prefixes | T08 (test in T08-P1) | every binary format | T08-P1 (wave 0) | `ALTR` (`.alrec`), `ALVM` (fixture VM), `ALTH` (worker frames; v2 is `ALTH\x02`), `ALTT` (trace), `ALBD` (bundle). Any new sniffed format registers a distinct prefix in that test | Applied in spec |
| C11 | Capture format `.alrec` | T01 | T02, T03, T13, T15 | T01-M5 (wave 2) | New fields are optional (`serde(default)`) under `ALTR\x01`; the magic changes only for a required field or a changed meaning | Applied in spec (T02-M9, T03-M9) |
| C12 | Artifact lineage `aletheia.lineage/1` | T01 | T03, T08 (`Trace`, `Dump` nodes), T10, T11, T12, T13, T15, T17, T19 and T21 (`Derived` nodes), T20 (harness artifacts) | T01-P2 (types, wave 1); T01-M2 (persisted, wave 3) | Lineage is stored in T11's never-exported `local` section; bundles carry nodes by hash and derivation, never paths. Other tracks add nodes through `Method::External { track, method }`. T13's `program.parent` references lineage node ids. Captures record their place (`PlaceKind`, C42) | Applied in spec |
| C13 | Project schema 2: the annotation journal | T11 | T01, T02, T03, T04, T05, T06, T07, T13, T14, T15, T18, T19 | T11-P1 (wave 0); T11-M1 (wave 2) | One schema bump, owned by T11. Ops are keyed by RVA (file offset for hex bookmarks) plus sample SHA-256. New kinds are `Ext{kind}` entries in `journal::kinds::KNOWN` with a validator and per-kind caps: T02 `api.*`, T04 `ast.*`, T05 `ident.*`, T06 `type.*`, T07 `abi.*` overrides (including no-return), T11-M16 `program.function`/`program.bounds`/`program.unit` (D40), T15 `address_comment`, T18 `str.mark`/`annot.reject`; proposed: T03 `deobf.assumption` (A23), T13 `patch.bytes` (G6; T13-M19 is withdrawn, so this kind needs an owner or is dropped), T18 `recipe.def` and `recipe.apply` (A37), T19 `managed.*`/`embedded.*` (A32), `label` (T11-M20, A28). Observations and host paths live in `local`. Schema-1 projects keep opening | Applied in spec; A23, A28, A32, A37 open |
| C14 | Edit proposals sidecar `aletheia-edit-proposals` v1 | T14 (`edits.rs`) | T05 (name proposals, T05-M3), T10 (migration), T11 (decision fields, actor-namespaced ids), T13 (later home), T14-M16 (`assistant` proposer, `verification: unverified`), T15 (review UI) | T14-P2 (wave 0); T14-M2 (wave 2) | Every write from an assistant, plugin, script, or foreign tool is a proposal. For schema-2 projects, accepting a proposal appends journal ops | Applied in spec: T14 §4.4 names the `migration` proposer and the `bookmark` and `program.*` proposal kinds, and T11-M21 bridges `program.*` to ops (A28 open) |
| C15 | Analysis database and `auto::Pass` | T13 | T02, T03, T05 (`identify` as a pass), T06, T07, T09 (summary cache), T10 (adapter), T11 (event log), T12 (stage results, A26), T14, T15, T18-M16, T19 (R2R seeds), T20-M18 | T13-P5 (schema, wave 0); T13-M9 (store, wave 1); T13-M10 (scheduler, wave 5) | The `event` table stores T11 `journal::Op` rows unchanged. Foreign database files are never opened; they are imported through T14's `import` or an exchange bundle | Applied in spec |
| C16 | Source precedence | T13 | T02 (grades), T05 (names), T06, T07 (`Basis`), T11 (program-model edits as User), T18 (Analysis), T19 (NativeAOT names) | T13-M9 (wave 1) | User > Imported (PDB, DWARF, exports, Win32 metadata, Go `pclntab`, Rust symbols) > Signature (T05) > Analysis > Default, with up to four alternatives kept. A lower source never overwrites a higher one | Applied in spec |
| C17 | Type model | T06 (`TypeRef {library: u16, id: u32}`, `TypeKind`, `FunctionType`) | T04, T07, T09, T10, T11, T12, T14, T15, T19 (A33), T20 (type libraries in T06-M16's format) | T06-P1 (wave 0) | T04-P1 ships a placeholder of the same shape. `FunctionType` stores T07's `ConventionId` (a placeholder until T07-M5). Journal values carry T06 canonical keys, never a `TypeRef` index | Applied in spec |
| C18 | Variable identity key | T04 (`VarAnchor`) | T06 (`VarKey`), T07 (slot facts), T11, T15, T19 (`ManagedLocal`, `StackTemp`, A30) | T04-P1 (wave 0) | One key type, anchored to original instruction RVAs, never to IR indices | Applied in spec |
| C19 | AST, tokens, and edit anchors | T04 (`FunctionAst` v1, experimental until T04-M13) | T03, T07 (`Context::abi`), T10 (`structural_hash`), T14 (pseudocode returns the AST), T15 (tokens, edits), T17, T18 (`Context::data_string`, `Context::annotation`), T19 (managed variants, C# and Python dialects, A30) | T04-M1 (wave 1) | Legacy `source` and unique-line `source_locations` stay for `compare_decompilers.py` and the app. An unresolved edit becomes an `OrphanEdit` and is never dropped. No new work lands in `native.rs` (D37) | Applied in spec |
| C20 | ABI contract | T07 (`FunctionAbi`, `CallSiteAbi`, `ConventionId`, `CallEffect` types, `AbiOracle`, `SpOracle`) | T03, T04 (`Context::abi`), T06, T09 (call havoc), T13 (CFG pass), T20 (`RolePrototypes` as an `AbiOracle`) | T07-P4 `call_effects` (wave 1); T07-M5 (wave 3) | T07 owns the classifiers; T13 owns `ir.rs` and `disasm.rs`, runs the classifiers as its CFG pass, and reviews T07's additive hunks. `call_effects` is not populated inside `lift_view`, so T05 and T10 fingerprints do not change | Applied in spec |
| C21 | Register model | T13 (`arch::RegisterFile`, T13-P2) | T07 (re-keyed at T07-M15), T09 (T09-M12), T19 (Wasm32, A31) | T13-P2 (wave 0) | T07's `abi/regs.rs` stays `pub(crate)` and maps onto it; no second `Arch` enum | Applied in spec |
| C22 | API resolution | T02 (`ResolutionSet`, `by_slot`, `name_call_target`, `catalog::prototype`) | T04 (`Context::import`), T05, T06, T07, T09, T10, T11, T12, T13-M17, T14, T15, T18, T19 (P/Invoke), T20 | T02-M1 (wave 2) | Consumers fall back to `pe::resolve_import_slots` until then. Names graded below `Proved` never rename functions automatically; only `Declared` or `Proved` grades anchor or cut paths | Applied in spec |
| C23 | Native-API prototypes | T08 (`native_api.rs`, `data/ntapi/`) | T02, T06, T09, T18, T20 | T08-P4 (wave 0) | One table. T02-M7 appends the loader and memory APIs, T18-M11 `NtCreateFile` and `NtDeviceIoControlFile`, T20-M11 kernel APIs, each row with a public source. phnt or WDK metadata only after a verified license (A14) | Applied in spec |
| C24 | Identification, boilerplate, and name proposals | T05 (`identify::Report`, `boilerplate::Report`, `LoadConfig` Guard CF pointer fields, `names::{propose, resolve}`) | T01 (entry-stub OEP hint), T03, T04 (folding), T07 (`StackProbe`, noreturn helpers), T10, T11, T12, T15, T18 (`StringDerived` proposals), T19 (NativeAOT suggestions), T20 (COM names) | T05-P4 fields (wave 0); T05-M2 and M3 (wave 2) | T02 owns import-thunk resolution (`api/thunks.rs`); T05 tags thunks and names ILT entries; T07 owns `this`-adjust thunks and ABI effects. Every suggested name goes through `names::propose` | Applied in spec |
| C25 | Shared PE writer | T01 first, then shared | T03-M9, T03-M14, T12-M14 | T01-P5 (wave 1) | Section append, checksum, and certificate clearing start as `pub(crate)` helpers in `payload/rebuild.rs`; the first of T01-M6 and T03-M9 to need sharing extracts `pe/write.rs` (T03 asks that T03-M14 may do it if it lands first). The iced `block_encoder` feature is enabled once, at T03-M9; `encoder` by T03-M14 (G6; T13-M19 is withdrawn) | Applied in spec (G6, D35) |
| C26 | BinExport2 | T10 (`aletheia_core::binexport`) | T14 (export command, coverage sidecar) | T10-P4 (wave 1) | T14-M10 depends on T10-M9 | Applied in spec; owner confirms D14 before T10-P4 |
| C27 | CLI surface | T14 (router seed in T14-P4) | every track | T14-P4 (wave 0) | Commands are first-word subcommands (`analyze`, `batch`, `export`, `import`, `edits`, `schema`, `serve`, `mcp`, `plugin`, `compat`, `console`, `diff`, `migrate-project`, `index`, `project`, `intel`, and, from T14-M17 and M18, `hook`, `unpack`, `extract`, and from T12-M19 `pack`; `export --format c|llvm-ir` from T04-M21 and M22). Report modifiers are `analyze` flags (`--ast`, `--validate`, `--abi`, `--types`, `--type-lib`, `--deobfuscate`, `--devirt`, `--lift-coverage`, `--ir2`, `--raw`, `--db`, `--trace-dump`, `--sym-region`, `--reach`, `--taint`, `--slice`, `--profile`, `--components`, `--apis`, `--strings`, `--annotate`, `--managed`, `--embedded`, `--java`, `--surface`, and from T20 `--triage-dump`, `--hardening`, `--hardening-policy`, which adds CLI exit code 4 for a policy failure). Each wiring change adds one flag and one optional report field, and wiring changes land one at a time. Host execution is enabled by `--allow-host-execution` (D46), and the built-in guest by `--allow-guest` (T14-M18) | Applied in spec (D46; T14-M18 covers T01's dynamic sessions and extraction); T20's flags and exit code 4 await T14's router agreement; `--contained` (S4) has no milestone |
| C28 | Static worker protocol v2 and sandbox crate | T15 (protocol v2 at T15-M3), then T14-M13 (`rust/aletheia-sandbox`) | T01 (new `Operation` variants), T09 (broker-side solver), T10 (`MatchPrograms`), T11 (intel in worker), T13 (auto-analysis job class), T18 (strings in the worker), T19-M19, T21-M15, T20-M20 | T15-M3 (wave 3) | Codex owns `rust/aletheia-app`; every worker change is agreed with Codex first. Large replies use chunked `{id, chunk, last}` frames | Applied in spec |
| C29 | Corpus, truth v1, scorers | T17 | every analysis track (one `score/tNN_*.rs` each) | T17-M3 and M4 (waves 3–4) | Scorers: T01 with T17-M9, T04 structure (T04-M8), T05 `t05_library` (T05-M6), T06 `t06_types` (T06-M4/M10), T07 `t07_abi` (absorbs T07-P5), T10 `t10_pairing` (T10-M14), T18 `t18_strings` (T18-M15), T19 `t19_managed` (T19-M20, extended by T19-M26), T21 `t21_java` (T21-M16), T20 `t20_surface` (T20-M19), T02 `t02_api` (T02-M15 and T17-M32, D49), T11 `t11_ioc` (T11-M22 and T17-M33, D50). T12's rung truth imports into `truth.vm` | Applied in spec; D49 and D50 (two scorers each) await the owner |
| C30 | Shared test support | T17 (`rust/test-support/msvc.rs`, `corpus.rs`, `toolchains.rs`, `policy::tier_b_policy`), T01 (`pe_builder.rs`) | all MSVC- and toolchain-gated tests | T17-P3, T01-P0 (wave 0); T17-P6, P7 (wave 1) | New MSVC-gated tests use `msvc.rs` when it exists, otherwise a private copy. Nobody creates `msvc_fixture.rs`. `ir_msvc.rs` is migrated only at T17-M14. x86 and ARM64 locators come from T17-P6, non-MSVC builders from T17-P7, and T19's `dotnet.rs` helper is reviewed by T17. The Tier B host opt-in is `--tier-b-on-host` (`ALETHEIA_DYNAMIC_TIER_B_HOST=1` in cargo tests); it warns, is recorded, and is ignored when `CI=true`. Real-VM tests run behind `ALETHEIA_DYNAMIC_GUEST=1` | Applied in spec |
| C31 | Network egress | T11 (`aletheia-net`) | lookups, symbol-server PDB fetch (T05-M14, T11-M18), T14-M12 registry fetch, T14-M16 `http` assist provider, T16 registry | T11-M9 (wave 1) | The only outbound path, with a preview, a confirmation, and a local log. `aletheia-core` stays network-free under a CI guard. T11-M18 is the symbol-server provider (128 MiB and 120 s per-provider limits, cache with a caller-supplied verifier); T10-M15's embed call reaches only local providers unless the analyst confirms a non-local one through this crate | Applied in spec |
| C32 | Image search and layered graph drawing | T15 (`search` and `graph_drawing` in core) | T10, T12, T14, T20 | T15-P3, T15-P4 (wave 0) | The module is `graph_drawing`, not `graph_layout`, to avoid confusion with `ir::simplify::graph_layout`. IR-shape queries run on T13-M18's index (D41) | Applied in spec (D41: T15-M19 is the front end on T13-M18) |
| C33 | Signature sets, packs, registry index | T05 (signature schema 2), T11 (exchange container), T14 (plugin manifest), T16 (registry index) | T05, T14, T16 | T05-M1 (wave 1) | The manifest gains a data-only `signature-pack` variant without a wasm SHA-256. T14 and T16 agree the registry-index schema before T14-M12. Index v1 reserves a type-library kind and rejects it for now; T14-M20 adds a `handler-knowledge` kind the same way (C53) | Applied in spec |
| C34 | Release manifest and claims ledger | T16 (`release/artifacts.toml`) | T08 (`aletheia-probe.exe`), T09 (`z3.exe`), T14 (wheels), T15 (bundles), T17 (scorecards) | T16-P5 (wave 0) | Tracks add artifact rows, not release code. Any public number needs a ledger entry with published evidence | Applied in spec (T16 §4.2 now follows C34; T16-P5 lands the manifest in wave 0) |
| C35 | String report `aletheia.strings` v1 and transforms | T18 (`strings::run`, `Report`, `lookup`, `transform::apply`, `format::{parse, family}`) | T02-M7 (decoded procedure names), T04 (`Context::data_string`), T05 (`StringDerived` proposals), T06 and T07 (format strings), T10, T11 (`IocInputs`; T11-M11 calls the transforms), T14 (`get_strings`), T15 (Strings view, search scope), T17 (truth `strings[].storage`) | T18-P1 (types, wave 0); T18-M1 (wave 1) | `triage::Report` and `ir::strings::Report` keep their shapes. One transform implementation, chains of at most 8 steps, shared with T11-M11. T18 reads `#US` only through T19's `MetadataView` (D42). Decoded strings come from IR evaluation, never from running the sample | Applied in spec |
| C36 | Generated annotations `annotate` | T18 (`annotate::run`, `annotate::Provider`, `codes::name`, `ioctl::decode`, `ntfields::field`) | T04 (`Context::annotation`), T15 (tokens), T20 (`CTL_CODE` fields, `device_types.tsv`), T08 (`data/nt/fields.tsv`) | T18-P5 (wave 0); T18-M11 (wave 2) | Annotations only where a typing basis exists; untyped constant naming is off by default (B21). The one `CTL_CODE` decoder is T18's (D44). NT field offsets live in one `data/nt/fields.tsv` shared with T08-M9 | Applied in spec: T04 §4 names the defaulted `Context` method for `Argument` and `Call` anchors, and T08 §4.8 points to the shared table. T08 §4.8 still says T18-M11 creates `data/nt/fields.tsv`; T18 creates it in T18-M12 (T08 text to correct) |
| C37 | Managed metadata, signatures, and `managed::eval` | T19 (`MetadataView`, `managed::signature`, `managed::eval`); the IL decoder and integer evaluator stay T03-M10's (D31) | T03-M11, T04 (A30), T05 (managed components), T06 (P/Invoke signatures), T13 (members), T18 (`#US`, managed decryption) | T19-P1, T19-P2 (wave 0); T19-M1 (wave 1) | One `#US` reader and one managed object model (D42, A29). Managed AST nodes, `VarAnchor` additions, and the C# and Python dialects are T04-reviewed hunks. Managed code is validated under T03-M10's evaluator, not run natively, unless S8 allows | Applied in spec; A29, A30, S8 open |
| C38 | Embedded decoders `embedded::*` and the WebAssembly loader | T19 | T01 (PYZ TOC through `embedded::pyc::marshal`, D43), T11, T13 (`ArchId::Wasm32`, A31), T15 | T19-P3, P4, P5 (wave 0); T19-M11 (wave 4), T19-M10 (wave 6) | Each decoded output is a lineage `Derived` node through `Method::External { track: "T19" }`. Version tables fail closed. No T19 module spawns a process, loads a script or CLR engine, or opens a connection; executed layers come only from T08 jobs (T19-M18) in the place order (C42) | Applied in spec (D43: T01-M9 reads the PYZ TOC through T19-P4's reader) |
| C39 | Attack-surface report `aletheia-surface` v1 | T20 (`surface::inventory`, `SurfacePass`, `reach::path`, `inputs`, `harness::emit`, `patch`) | T09 (sources), T10 (fixture pairs), T11 (reports), T13 (scheduler), T14 (CLI, read-only MCP), T15 (view), T17 (scorer) | T20-P1 (wave 0); T20-M1 (wave 1) | T20 keeps no taint engine, term type, call-graph store, type store, matcher, sink table, or `CTL_CODE` decoder. Kernel sink rows go into T09's table with one additive `Field` source kind (D45); kernel API rows into T08's table (C23). No answer says "unreachable", "safe", or "vulnerable". Harnesses are generated text written as new linked artifacts; T20 executes nothing | Applied in T20 and T09 (D45: T09-M14 adds the `Field` source kind and 4.10 lets T20 append kernel rows) |
| C40 | `crate::guid::Guid` | the first of T05 and T20 to land (T20-P1 creates it unless T05 has) | T05 (COM GUIDs, T05-M9), T20 (RPC, COM, UEFI) | T20-P1 (wave 0) | One 16-byte type with Windows mixed-endian display. The private formatters in `pe/metadata/clr/listing.rs` and `pe/codeview.rs` move to it in a later `pe/**` change | Applied in T20 |
| C41 | Relevance signals `aletheia-relevance-signals` v1 | T10 (T10-M4) | T20-M14 | T10-M4 (wave 4) | Rule hits with spans, block and instruction counts, callee changes with T02 grade, compare, constant, and width deltas, and executed blocks from an analyst-supplied trace (C9). T20 owns reach-weighted ranking | Applied in spec; T20 confirms the v1 fields unchanged |
| C42 | Execution places | T08 (`guest::providers()`, `JobSpec.isolation`, `HostExecution::Accepted`); T01 (`unpack::session::Place`, `PlaceKind`) | T01, T02, T12-M8, T14-M15, T15-M21, T16-M14, T19-M18 | T08-M8 (wave 3); T08-M16 (wave 4) for non-Windows hosts | Offered in the order under [Execution safety](#operating-constraints), with region emulation first where it suffices; T08-M21 moves a job up that order when a sample defeats emulation, only when the job allows guest execution (C52). This machine is never a default, a fallback, or a choice read from a project, layout, or settings file. Each host run needs a per-run acknowledgment naming the risk (one API type, `HostExecution::Accepted`; CLI `--allow-host-execution`, D46) and is recorded (`isolation: this-machine`, `session.ran_on_host`, `executed_on_host: true`). Guest networking is off by default | Applied in spec (D46: T01, T14, T15, T20 now use `HostExecution::Accepted` and `--allow-host-execution`) |
| C43 | Decoding recipes and transforms, `aletheia.recipe/1` | T18 (`strings/transform/{block,stream,compress}.rs`, `strings/workbench/{recipe,emufn,template}.rs`) | T15-M23 (view), T14 (commands), T11 (journal kinds `recipe.def` and `recipe.apply`, `parse.struct` fragments, T11-M11 decode steps), T01-M4 (compression steps reused), T06 (`TypeStore` for templates) | T18-P3 (wave 0); T18-M19 transform library (wave 5); T18-M20 recipes (wave 6) | One transform library: XOR (repeating, rolling, chained), add/sub, rotate, RC4, AES ECB/CBC/CTR, ChaCha20, Base64 and hex with custom alphabets, and compression through T01-M4. Chains of at most 8 steps, pure functions with limits, no crate added. A step that runs a sample function uses T08's `emulate::run_region` and is labeled "tested on N emulated runs" (A27), never "proved"; nothing runs the sample. Recipes are versioned, export as `.alrecipe`, and commit as a linked artifact or annotation | Applied in T18; T11 must accept the two journal kinds (A37); T15 and T14 own the view and commands |
| C44 | Runtime type application and observed evidence, `types::apply` and `types::observe` | T06 (`apply::{apply, MemorySource}`, `observe::check`; diagnostics `UnreadableRange`, `Cycle`, `ObservedConflict`) | T15-M24 (live structure viewer), T08 (supplies a `MemorySource` from a dump, trace, or live target) | T06-M17 (wave 3) | T06 reads memory only through a caller-supplied `MemorySource`. Pointer following is bounded, and unreadable ranges are reported, never guessed. Only rows from a real recorded run count as "observed" for a type; emulated rows stay `Emulated` until A27's label applies (T06 decision 11, A35) | Applied in spec; A35 open |
| C45 | Memory-scan report | T08 (T08-M17) | T15-M25 (view), T17-M28 (fixture), T11 and T20 (optional) | T08-M17 (wave 5) | Compares a live process, dump, or recorded target with the on-disk images and reports `InjectedExecutable`, `HollowedModule`, `InlineHook`, and `PatchedImportSlot`, each with expected and actual bytes. Clean and rebased dumps give zero findings. A live scan runs only in the place the analyst chose (C42) | Applied in spec |
| C46 | Crash-triage report | T20 (T20-M21: dump through T08 `DumpTarget`, faulting AST line, T09 backward slice to the bad value, heuristic hint, `BucketId`) | T15-M26 (view), T20-M22 (fuzz dedup), T20-M28 (bugcheck triage), T14 (`--triage-dump`), T17-M29 (fixture) | T20-P6 (wave 0); T20-M21 (wave 7) | Hints are heuristic and labeled so; no answer says "exploitable" or "safe". It reads user-mode `MDMP` only (T08-M7); no kernel `PAGEDU64` reader is planned | Applied in T20 |
| C47 | Hardening report and policy | T20 (T20-M23) | T16-M15 (CI template), T14 (`--hardening`, `--hardening-policy`, exit code 4) | T20-M23 (wave 2) | Per binary and as a `batch` CI mode: ASLR, DEP, CFG, CET, cookies, SafeSEH, signing. Static only. Certificate trust is reported as "chain not evaluated" because `TrustStatus` has only `NotEvaluated`. `LoadConfig` has no SafeSEH table and nothing reads `DllCharacteristicsEx`, so T20 reads those bytes itself | Applied in T20; T14 agrees the flags and exit code 4 |
| C48 | Component-inventory records, `ComponentRecord` | T05 (T05-M17: `ComponentRecord`, `EvidenceRef`, `components::records`, schema-1 JSON, CycloneDX built on it) | T20-M24 (flagging against an offline advisory database), T11 (optional lookup request), T16-M15 | T05-M17 (wave 3) | One record type with evidence references. T20 bundles no advisory data (T20 decision 11, L12); any lookup is an explicit T11 action through `aletheia-net` (C31) | Applied in T05 and T20; T20's ask to T11 (a component-name `DataClass`) pending |
| C49 | Kernel-debug transport seam | T08 (T08-M19: `KernelTransport`, `KernelEndpoint`, `Provider::kernel_endpoint`) | T20-M27 (KD client, `IoctlEvent` into `.altrace`) | T08-M19 (wave 5) | Analyst's VM and the QEMU image only; Windows Sandbox and this machine return `NotSupported`; no guest boot configuration is changed | Applied in T08 and T20; A36 open; T20's asks to T08 (a guest command step for `sc.exe`, a kernel-IOCTL event kind) pending |
| C50 | Network capture | T08 (T08-M18, on T08-P6's pcap reader and writer) | T15-M27 (view), T11 (IOCs, T11-M19), T17-M30 (recorded pcap) | T08-P6 (wave 0); T08-M18 (wave 5) | One pcap per job. Guest networking is off by default and a per-run opt-in. Simulated DNS, HTTP, and TCP services run on loopback or host-only networks. Streams are decrypted only with keys the analysis recovered (TLS key log, raw AES, RC4, XOR). Nothing leaves the machine without an analyst action | Applied in spec |
| C51 | Side-effect API models, `ApiModel` | T09 (T09-M13: table, row format, `MODELS_VERSION`, `ApiModelApplied` diagnostic, first kernel32 rows) | T02 and T20 (append rows), T03 and T12 (through `explore`) | T09-M13 (wave 5) | Rows over-approximate and are tested against native runs of benign fixtures; every appended row cites its source (T09 decision 11) | Applied in spec |
| C52 | Escalation and forced-outcome evidence | T08 (T08-M20: `EmulationDefeat`, `EmulationSuspect`; T08-M21: `Escalation`, `EscalationStopped`; T08-M22: `ForcedOutcome`, `UnforcedCheck`; all `EVNT` kinds, plus `ProviderInfo.hv_trace`, `Goal`, and `data/emu_probes.tsv`) | T01 (goal and consumer of `escalate::run`), T12 (the same for trace-assisted lifting), T03 (T03-M16 `CheckSite` is the static half), T09 (T09-M15 `EnvSolution`), T14 (flags and report fields), T15 (views), T17 (later scorer) | T08-M20 (wave 4); T08-M21 (wave 5); T08-M22 (wave 6) | New `EVNT` kinds are additive under `.altrace` v1: older readers skip them as `Event::Unknown`, so C9 and C10 do not change. The ladder runs the sample only when the job allows guest execution, never enters this machine, and never turns a failed guest job into a host run (C42). Each move and reason is evidence. Forced results are labeled "forced" and never "observed" as natural behavior. The `hv` layer is observe-only, has no `STEP` records, and has never been run | Applied in T08, T03, T09, T01, T12; T14 adds the report fields and flags (C27) when each lands |
| C53 | Handler knowledge pack `aletheia.handler-pack` v1 | T12 (T12-M18 format, build, import; T12-M19 review, signatures, trust store) | T14 (T14-M20 registry pack kind and the `pack` subcommand arm), T11 (exchange bundles carry packs as files; optional `library` kind, a request to T11), T16 (index revision, as for A34), T10 and T11 (`VmDescription::fingerprint()` unchanged) | T12-M18 (wave 9); T12-M19 and T14-M20 (wave 10) | Canonical JSON; the pack id is the SHA-256 of its canonical bytes; revisions supersede by digest. Entries carry provenance, and `source_class` is only `own_known_source` or `public_research`. A pack hit is a hint and is re-checked on every use. Import verifies the digest, and a signature when present (ed25519 through T11-M13's primitive, a local trust store that is never exported). Nothing is bundled with the product (L5) and nothing is sent without an analyst action (C31). Packs need ongoing human maintenance as protectors change; the plan schedules the mechanism only | Applied in T12 and T14; T16's index revision and T11's optional library kind pending (A39) |
| C54 | Java and Dalvik bytecode IR, `JavaFunction`, and `SourceOrigin::Bytecode` | T21 (T21-M5, M6) | T03 (passes under C5), T04 (structurer and `Dialect::Java`, T21-M17), T10 (`ProgramView`, T21-M13), T11 (`java.*` journal kinds), T13 (origin variant review), T15 (views) | T21-M1 and M2 (wave 1); T21-M5 (wave 2) | One typed IR for both bytecodes, built like T19's `IlFunction` and reusing T19-M3's `ManagedExpr` variants. Origins are `(artifact SHA-256, method, bytecode offset)` because class files have no virtual addresses; the new `SourceOrigin::Bytecode` variant is a T13 and T04 review item, as `SourceOrigin::Wasm` is (A31). No consumer keeps a second bytecode model | Applied in T21; A40 open |
| C55 | External-tool adapter rule | T21 (T21-M7, `javatool/`) | T21, and any later wrapper of an analyst-installed tool | T21-M7 (wave 4) | An external tool is analyst-installed and configured by path, never bundled, linked, or downloaded implicitly (a fetch is a separate, recorded, analyst-requested step). It runs as a child process only from the broker and only from `javatool/`, in a job object with CPU, memory, time, and output limits and a per-run confirmation that names the tool and path; the static worker never spawns. Its output is stored as a lineage `Derived` node recording the tool name, version, jar SHA-256, arguments, and exit status, labeled `heuristic` and "external tool output; not verified by Aletheia" until an Aletheia check raises it. Only MIT-compatible code may be bundled or linked; Apache-2.0 tools run as separate processes; a licence marked "not verified" is treated as unusable for redistribution (L14). C31's network rule and the T19 CI guard on `std::process` are unchanged | Applied in T21; L14 open |

### Where specs disagree, and what the plan follows

| # | Topic | Disagreement | Plan follows | Status |
|---|---|---|---|---|
| D1 | Term layer location | T03 and T12 drafts said `ir::sym`; T09 placed it at `crate::sym` | T09 (`crate::sym`) | Applied in spec |
| D2 | Owner of the `ir/evaluate.rs` hooks | T03-P2 adds the hook surface; T12 decision 8 assigned it to T09 | T03 (T03-P2b), shaped for T09 and T12 | Applied in spec |
| D3 | Dominators | T04-P2 (`decompile/cfg.rs`), T03 decision 10 (`ir/cfg.rs`), T09-P3 (its own post-dominators), T10 (a local pass) | One implementation in T04-P2; T09-P3 reuses it | Applied in spec |
| D4 | `.alrec` versioning | T01 keeps `ALTR\x01` with optional fields; T02 and T03 expected `ALTR\x02` | T01, the format owner | Applied in spec |
| D5 | IR growth | T03 assumed "T13 keeps lifting into `ir::Function`"; T08-M9 wanted v1 evaluator hooks; T13 adds `ir2`; this plan stated the freeze point as both "after T13-M2 parity" and "at T13-M3" | v1 accepts fixture-proven additions with a parity entry each; new instruction classes go only to `ir2` from T13-M2, and v1 takes no new class after T13-M3 (C1, T13 §4.1). T08-M9 targets `ir2::eval`. The owner confirms the point with Codex (A1) | Applied in spec; A1 open |
| D6 | Go `pclntab` precedence | T07 ranked it below library signatures; T05 and T13 rank toolchain symbols above signatures | T13; T07 reorders `Basis` | Applied in spec |
| D7 | Noreturn and tail calls | T13's CFG pass and T07-M3/M7/M8 both plan them | T07 classifiers, run by T13's pass in T13's files | Applied in spec |
| D8 | Register model | T13-P2 `arch/registers.rs` vs T07-P1 `abi/regs.rs` | T13 is canonical; T07 maps onto it (T07-M15) | Applied in spec |
| D9 | Thunks | T02 `api/thunks.rs`, T05 thunk roles, T07-M8 | T02 resolves import thunks; T05 tags them and names ILT entries; T07 handles `this`-adjust thunks | Applied in spec |
| D10 | Guard CF pointer fields in `LoadConfig` | T02-M7 and T05-P4 both added them | T05-P4 adds the fields; T02-M7 consumes them | Applied in spec |
| D11 | Project schema 2 | T11 journal; T04 proposed a separate section; T06 and T07 proposed schema-2 changes | T11 journal with `Ext` kinds | Applied in spec |
| D12 | Journal value cap | T11 allowed 4 KiB per value; T06 needs 64 KiB for `type.def` | Per-kind caps in `kinds::KNOWN` (A4) | Applied in spec |
| D13 | Annotation address key | T13 drafted VA keys; T11 uses RVA | RVA plus sample SHA-256 | Applied in spec |
| D14 | BinExport2 ownership | T10-M9 and T14-M10 both planned a writer | T10 owns the module; T14 owns the command and sidecar | Applied in spec; owner confirms before T10-P4 |
| D15 | CLI style | T10 chose leading flags; T14 chose subcommands | T14 subcommands; flags only for `analyze` modifiers | Applied in spec |
| D16 | Native-API prototypes | T02 decision 4 vs the T08-P4 table | One T08 table; T02 appends to it | Applied in spec |
| D17 | Debugger core | T01 named it `src/dbg/`; T08 `dynamic::win` | T08 `dynamic::win`; T01 is a policy client | Applied in spec |
| D18 | Child and injection following | T01-M8 and T08-M13 overlap | T08 owns the mechanism, T01 the capture policy | Applied in spec |
| D19 | Page breakpoints | T08 used `PAGE_GUARD`; T01-M7 needs W^X protection-flip traps with re-arming | T08-M3 supports `Guard` and `ProtectionFlip` traps in `BreakpointSpec::Page` | Applied in spec |
| D20 | Oracle and input-plan types | T03 `InputPlan`, T12 `OraclePlan`, and a planned T17 third | T03 `InputPlan` and T12 `Oracle`; T17 implements them | Applied in spec |
| D21 | Shared MSVC test helper | T09-P3 `msvc_fixture.rs` vs T17-P3 `msvc.rs` | T17 | Applied in spec |
| D22 | Proof vocabularies | T03 `Validation`, T09 `Verdict`, T04 `Proof`, T12 `Claim` | One mapping, owned by T03 (C4) | Applied in spec |
| D23 | Type metrics | T06-M10 planned `tools/benchmark` metrics; T17 rejects the Python harness | A T17 scorer in `score/t06_types.rs` | Applied in spec |
| D24 | VM truth schema | T12 rung truth JSON vs T17 `truth.vm` | T17 owns the schema; T12 emits it | Applied in spec |
| D25 | Fuzzing lanes | T16 §4.7 and T17 decision 7 overlap | T17 targets and nightly runs; T16 the ClusterFuzzLite PR lane and OSS-Fuzz | Applied in spec |
| D26 | Worker cycle | T14-M13 needed T15; T15-M3 needed T14-M13 | T15-M3 first; T14-M13 then extracts the crate | Applied in spec |
| D27 | Broker-held journal | T11-M6 and T15 both claimed it | One joint change hosted by T11-M6 | Applied in spec |
| D28 | Similarity index store | T10 uses custom files; T13 recommends redb | Both: T10 keeps custom files, and T13 offers an adapter later | Applied in spec |
| D29 | Sync server storage | T11 proposed rusqlite and axum; T13 recommends redb | The same backend as T13, decided with A2 | Applied in spec; A2 open |
| D30 | Registry cycle | T14-M12, T16-M9, and T05-M7 depended on each other | Agree the index schema first; then T14-M12, then T16-M9 (on a fixture pack), then T05-M7 | Applied in spec |
| D31 | CIL decoder owner | T13 Q10 left it unowned; T03 claims it | T03-M10; T19 consumes it | Applied in spec |
| D32 | Golden baseline | T04-P3 changes `ir_structured.golden.c`; T03-M5 and T06-M3 compare against it | Land T04-P3 first; T03-M5 and T06-M3 use the golden current at that time | Applied in spec |
| D33 | Import map naming | T05 said `ImportMap`, T04 `Context::import` | T02's `ResolutionSet::by_slot` | Applied in spec |
| D34 | Guest provider order | The planning digest said VMware and Hyper-V first; T08 says Windows Sandbox first | Sandbox, then VMware and Hyper-V, VirtualBox last | Applied in spec |
| D35 | Byte-patching core | D35 first named T13 core and T15 view. T03-M14 now plans `PatchList` v1, an assembler, and the writer; T13-M19 plans a patch core and an x86-64/x86-32 assembler; T15-M18 binds to T03-M14 | T03-M14 owns `PatchList`, the assembler, and the writer. T13-M19 is withdrawn (row kept, not counted). T13 re-analyzes the patched copy as a lineage member (T13-M17), and x86-32 assembler coverage becomes a later T03 milestone | Applied in spec (G6) |
| D36 | T01-M7 and the cloak profile | T08 §7 said T01-M7 waits on T08-M3, M4, and M6; T01-M7 listed only M3 and M4 | T01-M7's own list; it uses the T08-M6 cloak when it exists and moves after T08-M6 only if a canary detects the debugger | Applied in spec (T01, T08) |
| D37 | Renderer for T03-M2 and T07-M6 | T03-M2 rendered MBA "in `native.rs`"; T07-M6 depended on T04 owning `native.rs` | T04, the renderer owner: T07-M6 lands through `Context::abi` after T04-M5, and T03-M2's forms render through the AST; both re-targeted their goldens | Applied in spec |
| D38 | T01 fixture supplier | T01-M3 and M7–M12 cite T17-M9 (wave 5) for the canaries and F1–F9; T17 now builds them in T17-M25 (wave 3) and scores them in T17-M9 | T17's "Who supplies what": T17-M25 supplies the builds and T17-M9 the scoring. T01-M3 and M7 stay in wave 4 and M10 in wave 5 | Applied in spec (T01 now cites T17-M25 for M3 and M7–M12) |
| D39 | Symbol-server PDB fetch | T05-M14 and T11-M18 both build it | Split: T11-M18 (wave 2) owns the provider, confirmation, egress log, cache, limits, and CLI; T05-M14 (wave 3, now size S) owns the CodeView GUID-and-age request, the `open_matched` identity check, and `Imported` names, and depends on T11-M18 | Applied in spec (G3; the owner may still redraw the line) |
| D40 | Program-model journal kinds | T11-M16 defines `program.function`, `program.bounds` (64 chunks), and `program.unit`, with no-return as a T07 `abi.*` override; T13 §4.10 defines `program.function`, `program.bounds` (16 chunks), `program.noreturn`, `program.code`, and `program.data` | T11, the C13 owner: T11-M16's kinds. T13-M16's `db::edit` emits them and waits on T11-M16 (so T13-M16 is wave 4); no-return is T07-M13's `abi.*` override; one chunk cap is agreed in T11-M16's validator. T15-M17 already follows this | Applied in spec (T13 §4.10 now follows T11-M16; T13's `DefineCode` loses its mode field, which T11's `program.unit` lacks, so x86-32 inside an x64 image needs a T11 change) |
| D41 | IR-shape search | T13-M18 builds `db::shape` (index, pattern parser, query); T15-M19 designs `Query::IrShape` with its own `search.ir_shape` index pass and pattern syntax | T13-M18 owns the one index, pattern syntax, and query (C15). T15-M19 is the search-pane front end on it and waits on T13-M18 (so T15-M19 is wave 7) | Applied in spec (T15-M19 now uses T13's pattern limits, hit shape, and 1M-step verify budget) |
| D42 | `#US` reader and managed object model | T18-M2 and T18-M18 first planned their own `#US` reader and object stubs; T19-P1 and T19-M6 plan `MetadataView` and `managed::eval` | T18-M2 reads `#US` through `MetadataView::user_string`; one `managed::eval`, built by whichever of T18-M18 and T19-M6 starts first, the other reviewing | Applied in spec; owner confirms A29 |
| D43 | PYZ marshal reader | T01-M9 plans its own bounded marshal TOC reader; T19-P4 lands `embedded::pyc::marshal` in wave 0 | One reader, T19's; T01-M9 uses it for the PYZ TOC (T19 decision 10) | Applied in spec (T01 §4.6 and M9) |
| D44 | `CTL_CODE` decoder | T18-P5 and T20 both planned one | T18 (`annotate::ioctl::decode`); T20-M6 consumes it | Applied in spec |
| D45 | Kernel sources and sinks | T20 needs kernel sinks; T09-M10 owns the sink table | T20 appends kernel rows to T09's table and T09 adds one `Field` source kind; user-mode memory, string, and process rows stay T09-M10's | Applied in spec (T09-M14 adds `Source::Field {root, path}`; T09 §4.10) |
| D46 | Host-execution acknowledgment names | T01 uses `HostRiskAck` and proposes `--run-on-this-machine`; T08 and T15 use `HostExecution::Accepted`; T14 uses `--allow-host-execution` | T08's type and T14's flag (C27 owner); T01's `HostRiskAck` becomes that type | Applied in spec (T01 §4.4 and M7; T14 §4.5) |
| D47 | `STEP` record content | C9 says instruction bytes; T08 §4.3 records `insn_hash` | C9: instruction bytes, as T09 asked | Applied in spec (T08 §4.3 records bytes, 1-15) |
| D48 | Claim label for emulation results | T18 decision 1 proposes "proved (concrete IR evaluation)"; T20 decision 8 proposes "tested on 1 emulated run"; T08 forbids "observed" for emulation | A27's rule: "proved" only when no stub supplied a value; otherwise "tested on N emulated runs" naming the model version and stubs | Applied in T18 and T20; the owner still confirms A27 |
| D49 | `score/t02_api.rs` | T02-M15 builds the T02 API call-site scorer plus corpus programs for plain, `GetProcAddress`, hashed-resolver, and syscall-stub variants; T17-M32 builds the same scorer | Unresolved; the owner decides. Rec.: T17-M32 owns the scorer (C29) and T02-M15 keeps the corpus programs and the acceptance numbers; the other is marked withdrawn | Open |
| D50 | IOC extraction scorer | T11-M22 builds `score/t11_ioc.rs`; T17-M33 builds an IOC extraction P/R scorer for T11 | Unresolved; the owner decides. Rec.: T17-M33 owns the harness code and T11-M22 is withdrawn unless T11 needs a different metric | Open |
| D51 | Host-pane relabel | T15-M22 moves the `run_unpack` confirmation text into a pure function and relabels it; T16-M13 plans one Codex-agreed edit to the same text and a test that reads it | One change, made by T15-M22 (wave 1, Codex's tree, agreed with Codex first); T16-M13 supplies the copy and its test reads the result, so T16-M13 depends on T15-M22 | Applied here; neither spec lists the other |

## Dependency graph

**Method.** Each milestone's wave is 1 + the highest wave among its hard dependencies. First work
packages are wave 0, or wave 1 when they wait on Codex, a decision, a tool, or another package.
Soft and optional dependencies (marked "optional" or "soft" in the specs) are ignored. Owner
decisions are assumed to be made during wave 0. Partner desktop milestones that add a view depend
on T15-M5 (view registry) and T15-M9 (evidence adapters); milestones that only extend existing
panes (T01-M3, T11-M3, M4, M6) do not. The resulting order is in [Waves](#waves).

Refinements in the 2026-11-26 correction pass:
- A dependency the spec limits to a later part of the check ("checked once X lands", "after X",
  "before it, …", "baseline only", "links only", "native opt-in only", "live mode only", "if it
  starts first") is soft; that part of the check runs when X lands. This affects T18-M10, M11,
  M12, M15, and M18 (listed under [Known gaps](#known-gaps-in-this-plan)).
- T09-M4 is an umbrella for M4a and M4b. A dependency on T09-M4 means both halves, so it resolves
  to M4b's wave; the umbrella is counted once, through its halves.
- The rulings D38, D40, D41, D43, D45, and D46 count as dependencies.
- Second pass (2026-11-26, after the specs were updated): citations of T17 fixture recipes
  (T17-P6, P7, M17–M21, M26) in the T05, T06, T07, and T13 rows are read as soft, as T06 and T07
  state for their own rows: the acceptance check on that fixture runs when the recipe lands. T05-M4
  (wave 2), T05-M12 (wave 4), T13-M5 (wave 3), and T13-M8 (wave 3) keep their waves; a strict
  reading would put them in waves 6, 6, 5, and 6 and move their dependants.
- Also soft: T09-M12's slice rerun on T13-M20; T02-M9's T08-M16 (non-Windows hosts only; T08-M8 is
  the hard one); T16-M6's T15-M14; T16-M8's T14-M4; T03-M7's T08-M1 trace seeding; T09-M10's
  T09-M13.
- Plan-level additions the rows do not list: T16-M15 is scheduled after T20-M23 and T20-M24 (its
  row lists only T20-M1), and T16-M13 after T15-M22 (D51).

### Critical path

The longest chain is general devirtualization. It takes 11 waves, and 5 of its steps are size L.

```text
 T09-P1 -> T09-M1 -> T09-M2 -> T09-M3 -> T09-M4a -> T09-M7 -> T12-M5 -> T12-M6 -> T12-M7 -> T12-M10 -> T12-M12 -> T12-M13
   w0        w1        w2        w3        w4         w5      w6 (L)    w7 (L)    w8 (L)    w9 (L)    w10 (L)     w11

 side inputs:
   T09-P2 solver runner (w0) ............................................ into T09-M3
   T09-P3 slices and control dependence (w1, after T04-P2) .............. into T09-M4a
   T09-M4b reach and replay (w5) ......................................... into T12-M6 (through T09-M4)
   T12-P1..P5 -> T12-M1 -> T12-M2 -> T12-M3 -> T12-M4 (w1-w4) .......... into T12-M5
   T03-P1, P2a/b -> T03-M1 pass manager (w2); T03-P4 linear MBA (w0) .... into T12-M7
   T04-P1, P2, P6 -> T04-M1 -> M2 -> M3, M14 -> M4 variables (w4) ...... into T12-M7
   T13-P2 -> T13-M2 (w1) -> T13-M3 (w2) -> T09-M12 (w3), T03-M12 (w4) .. into T12-M10
   T12-M15 ir2 lowering (w8) ............................................ into T12-M10
   T17-M4, T17-M11 scorers (w4-w5) ...................................... into T12-M12
   T08-M9 region emulation (w3) ......................................... into T12-M8, off the path
```

What this means in practice:
- **T09-M4a** (memory model, exploration, merging, `enumerate_values`) is now the single most
  important milestone, and it is size M after the split. A slip there moves the devirtualization
  finish line one-for-one. T09-M4b (reach, witnesses, replay) gates T12-M6 and the T20 review
  chain.
- The next-longest chains end in wave 9: T09-M4b → T09-M5/M6 (w6) → T09-M10 (w7) → T20-M12 (w8)
  → T20-M17 (w9); T09-M4b (w5) → T09-M5 (w6) → T20-M21 crash triage (w7) → T20-M22 fuzzing (w8) →
  T20-M28 driver fuzzing (w9); and the launch chain to T16-M12.
- The second pass adds no chain longer than wave 9, so the 11-wave critical path and its five L
  steps are unchanged. The new milestones that wait longest are T04-M22 (wave 8, behind T04-M21 and
  T17-M12), T14-M19 (wave 8, behind T06-M16 in wave 7), and T15-M26 (wave 8, behind T20-M21).
- T03-M2's corpus acceptance waits on T17-M8 (wave 5), but the linear-MBA engine T12-M7 needs is
  T03-P4, which lands in wave 0. Nothing on the critical path waits on T17-M8.
- T12-M16 (wave 7) and T12-M17 (wave 9) are off the path: nothing on the chain to T12-M13 waits on
  them, and both finish before T12-M12 (wave 10), so the path stays 11 waves with five L steps. T12-M17
  (size L) sits behind T12-M11 (wave 8) and would extend any chain that later depends on it.
- The three owner additions of 2026-11-27 do not change the path. The longest new chain,
  T09-M3 → T09-M9 (w4) → T09-M15 (w5) → T08-M22 (w6, size L), ends in wave 6. T12-M18 (wave 9, behind
  T12-M9 in wave 8) and T12-M19 and T14-M20 (wave 10) sit beside T12-M17 and T12-M12, and T12-M13 (wave
  11) waits on none of them. T08-M21's use by T12-M11 and T01-M13 is soft, so nothing on the chain
  waits on it. The path stays 11 waves with five L steps.
- The owner decision of 2026-11-27 on Python, Java, and Android does not change the path. The longest new chain
  is T19-M13 (w5) → T21-M3 (w6) → T21-M4 (w7) → T21-M12 (w8), which ends in wave 8, and the longest Python
  chain is T19-M11 → M16 → M22..M25 → M26 (w7). The path stays 11 waves with five L steps.
- T12-M7's "no TEMP cells" metric uses variable recovery (T04-M4, wave 4). T12-M15 (wave 8) lowers
  devirtualized code to `ir2` for T03-M12 and T12-M10.

The **launch path** to the Stage 1 public preview (T16-M10) takes 8 waves:

```text
 T17-P1 -> T17-M1 -> T17-M2 -> T17-M3 -> T17-M4 (L) -> T17-M7 -> T17-M13 -> T16-M7 -> T16-M10
   w0        w1        w2        w3        w4            w5        w6         w7        w8

 side inputs into T16-M7 and T16-M10:
   T16-P1 -> T16-M1 hygiene gate (w1) -> T16-M6 signed Windows release (w2, needs decision P1)
   T16-P5 -> T16-M4 claims ledger (w1);  T16-P4 -> T16-M5 docs site (w2)
   T16-M2 contributor kit (w1), T16-M3 security program (w2), T17-M10 performance harness (w3)
   T16-M13 host-execution labeling (w3, Codex-agreed copy edit in run_unpack)
```

**Hub milestones** have short chains but many dependants; land them early and keep them small:
T13-M2/M3 (`ir2`, v1 freeze), T03-M1 (pass manager), T04-M1 and M4 (AST, variables), T11-M1
(project schema 2), T14-P4/M1/M2 (CLI router, interop, proposals), T15-M3/M5/M9 (session worker,
view registry, evidence panel), T08-M1/M3/M8/M9 (trace format, debugger engine, places, region
emulation), T17-M4 and M25 (scorers, T01 fixtures), T02-M1 (API resolution), T13-M10
(auto-analysis, wave 5), T19-P1 (`MetadataView`), and T18-P5 (status-code and `CTL_CODE`
decoders).

### Cross-side waits on the critical paths

With the split in [Ownership](#ownership), every milestone on the devirtualization chain is
Claude's (T09, T12, and the T03 and T17 inputs). The launch chain runs through T17 (Claude) and
T16 (Codex, proposed). These are the places where either chain waits on the other builder's
milestone. Each owner should schedule the named Codex or Claude item at the wave shown.

Devirtualization chain, waiting on Codex:
1. T04-P2 dominators (Codex, wave 0) -> T09-P3 slices (Claude, wave 1) -> T09-M4a (wave 4), the
   chain's most important milestone. T04-P2 is first in Codex's order for this reason.
2. T04-P1, T04-P2, T04-P6 -> T04-M1 (wave 1) -> T04-M2 (2) -> T04-M3 and T04-M14 (3) -> T04-M4
   variables (wave 4, Codex) -> T12-M7 (Claude, wave 8), whose "no TEMP cells" metric uses variable
   recovery. This branch loops back: T04-P6 needs T03-P5 and T04-M3 needs T03-P2b, both Claude's.
   T03-P5 and T03-P2b therefore gate T04-M4 and, through it, T12-M7.
3. T13-P2 -> T13-M2 (wave 1) -> T13-M3 (wave 2), both Codex -> T09-M12 (wave 3) and T03-M12 (wave
   4) -> T12-M10 (wave 9). T13-M2 and M3 also feed T12-M15 (wave 8), which feeds T12-M10. The IR v1
   freeze (decision A1) must be agreed with Codex before T13-M2 starts.
4. T03-P2b (wave 1) is a Claude package whose hook hunk is in `execute` in Codex's `ir/evaluate.rs`,
   and T03-P2a needs a `mod` line there. Both gate T03-M1 (wave 2), which gates T12-M7, and T03-P2b
   gates T12-M5 (wave 6) directly. Codex makes the edits on Claude's request (proposed split).

Launch chain (T17 -> T16-M7 -> T16-M10), waiting across the line, with T16 as proposed:
1. T16-M4 claims ledger (Codex, wave 1) and T16-M6 signed Windows release (Codex, wave 2, needs
   decision P1) -> T17-M13 (Claude, wave 6), which also needs T17-M5 and T17-M7.
2. T17-M10 performance harness (Claude, wave 3), T17-M7 (wave 5), and T17-M13 (wave 6) -> T16-M7
   benchmark page (Codex, wave 7) -> T16-M10 Stage 1 gate (Codex, wave 8).
3. Not cross-side if T16 stays with Codex: T16-M13 (wave 3) needs T15-M22, also Codex's. Off the
   path, T16-M14 (Codex, wave 4) waits on T08-M8 (Claude).

The spec rows do not yet carry the "needs T13-M3, Codex" notes that Ownership rule 4 asks for; the
lists above are the source until they do. Codex items that wait on Claude and touch these chains
are T04-M3 on T03-P2b and T04-P6 on T03-P5, both listed above.

### Cross-track dependencies, by producing milestone

- **T13-M2/M3 (`ir2`, integer completion, evaluator hooks)** → T02-M5/M6, T03-M12, T04-M15,
  T06-M11, T07-M15, T08-M9, T09-M12, T10-M13, T12-M10/M15, T13-M4–M7, T15-M19, T18-M9/M12,
  T19-M10.
- **T13-M4** → T04-M16, T18-M10 (packed-integer cases). **T13-M5 (x86-32)** → T02-M13, T04-M17,
  T05-M12, T18-M12 (x86 case). **T13-M6 (AArch64)** → T04-M18, T06-M15, T07-M11. **T13-M7/M8
  (program model, ELF/Mach-O)** → T04-M19, T06-M9/M15, T07-M10, T10-M11, T13-M10/M17,
  T17-M15, T19-M10. **T13-M14** → T04-M20.
- **T13-M9 (database)** → T05-M5, T12-M9, T13-M16. **T13-M10 (auto-analysis)** → T06-M7,
  T13-M11/M12/M13/M17/M18, T15-M19, T18-M16, T19-M8/M9, T20-M18. **T13-M11, M13** → T15-M17.
  **T13-M17** → T19-M7. **T13-M18** → T15-M19 (D41). **T13-M20 (`ir2` dataflow)** → T09-M12's
  slice rerun (soft).
- **T03-M1 (pass manager)** → T03-M2..M9, M11..M13, T07-M13, T12-M7, T14-M11, T19-M4/M6.
  **T03-P2a** → T09-M11. **T03-P2b** → T04-M3, T09-M6, T12-M5/M8. **T03-M4** → T02-M9. **T03-M5
  (`ir::graph`)** → T03-M6/M7/M9/M12. **T03-M9 (writer)** → T12-M14. **T03-M10 (IL decoder)** →
  T03-M11, T18-M2/M18, T19-M2. **T03-M11** → T19-M6. **T03-M12** → T12-M10. **T03-M14 (patch)** →
  T15-M18.
- **T09-M1..M3** → T09's chain, T12-M5; T09-M2 → T19-M17. **T09-M4a** → T09-M7, M11 (and
  optionally T18-M9, T20-M6). **T09-M4 (both halves)** → T09-M5/M6, T12-M6, T20-M13. **T09-M5** →
  T15-M16, T20-M8. **T09-M6** → T20-M13. **T09-M7** → T12-M5. **T09-M8** → T12-M11. **T09-M10**
  → T20-M12. **T09-M12** → T12-M10.
- **T04-P2 (dominators)** → T03-M6/M7, T05-M15, T09-P3, T10-M4, T18-M8. **T04-P6** → T04-M4.
  **T04-M1 (AST, tokens)** → T15-M7, T19-M3. **T04-M2** → T04-M3/M8/M9/M14, T19-M3. **T04-M4** →
  T03-M2, T04-M5..M7, M11, M12, M15, T06-M3, T12-M7. **T04-M5** → T07-M6. **T04-M7 (edits)** →
  T06-M5, T15-M8. **T04-M9 (EH)** → T19-M3. **T04-M12 (compilable C)** → T17-M12. **T04-M15** →
  T04-M16..M18, T19-M10.
- **T05-P4 (Guard CF fields)** → T02-M7, T04-M6. **T05-M2** → T04-M6. **T05-M3** → T04-M10,
  T05-M5..M11, M13..M15, T15-M20, T18-M14, T19-M9. **T05-M4 (`pcsp`)** → T07-M12. **T05-M9** →
  T20-M4 (soft). **T05-M11** → T06-M14. **T05-M15** → T05-M16.
- **T06-P1** → T13-M16. **T06-P2** → T18-M11. **T06-M5 (type library)** → T06-M16, T11-M17,
  T15-M8. **T06-M8 (C++ classes)** → T04-M10, T06-M12..M15. **T06-M16** → T20-M11.
- **T07-M4 (chained unwind)** → T08-M10. **T07-M5** → T07-M6, M7, M9, M10, M12..M15, T20-M10/M11.
  **T07-M9 (x86)** → T02-M13, T04-M17, T05-M11. **T07-M10 (SysV)** → T04-M19, T06-M9. **T07-M11**
  → T04-M18, T06-M15. **T07-M12** → T06-M12. **T07-M13** → T15-M17 (set no-return).
- **T02-P1 (thunks)** → T05-M2. **T02-M1** → T07-M8, T18-M13. **T02-M7** → T18-M14. **T02-M9** →
  T02-M11.
- **T01-M1 (stage predicate)** → T08-M3 → T08-M4 → T01-M7 → T01-M8 (with T08-M13). **T01-P2** →
  T08-M8. **T01-P5** → T03-M14. **T01-M2 (lineage)** → T13-M17, T15-M10,
  T19-M11. **T01-M4 (decoders)** → T01-M13, T11-M11, T18-M19, T19-M13/M14. **T01-M5** → T01-M6 → T02-M11;
  T01-M5 → T02-M9. **T01-M9** → T19-M7/M15/M21. **T01-M10** → T10-M11. **T01-M11** → T19-M15.
- **T08-M1 (trace)** → T02-M10, T09-M8, T12-M11, T14-M15, T15-M11. **T08-M2** → T10-M4.
  **T08-M4** → T01-M7, T02-M10, T19-M18. **T08-M7 (minidump)** → T13-M15, T08-M10. **T08-M8
  (places, C42)** → T01-M7, T02-M10, T08-M16, T14-M15, T15-M21, T16-M14, T17-M9, T19-M18.
  **T08-M9 (region emulation)** → T01-M13, T02-M6, T12-M8/M11, T14-M15, T15-M21, T18-M9.
  **T08-M16** → T15-M21. **T08-P4** → T02-M7, T18-M11, T20-M11.
- **T10-M4** → T20-M14. **T10-M7 (index)** → T05-M13. **T10-M9 (BinExport2)** → T14-M10.
- **T11-M1 (schema 2)** → T01-M2, T04-M7, T05-M5, T06-M5, T07-M13, T11-M5..M7, M16,
  T13-M16/M17, T15-M7/M20, T18-M16. **T11-M2** → T18-M5/M14. **T11-M3** → T02-M12. **T11-M6** →
  T15-M17. **T11-M7** → T06-M16, T11-M17. **T11-M9** → T05-M14, T11-M18, T14-M16. **T11-M16** →
  T13-M16 (D40), T15-M17. **T11-P4 (YARA generation)** → T10-M10.
- **T12-M1** → T19-M17. **T12-M2 (rung fixtures)** → T17-M11. **T12-M6** → T12-M15, T15-M16.
- **T14-P4/M1 (router, interop)** → T04-M1, T10-M1, T11-M1, T13-M10 (CLI), T18-M1, T20-M1, every
  subcommand. **T14-M2 (proposals)** → T05-M8/M15, T10-M5/M6, T11-M5, T14-M3/M4/M11/M16, T18-M14.
  **T14-M3** → T14-M16, T20-M18. **T14-M7 (facade)** → T14-M8, T16-M8. **T14-M11 → T14-M12 →
  T16-M9 → T05-M7** (cycle D30 broken this way). **T14-M13 (sandbox crate)** → T15-M14, desktop
  SMT (A12).
- **T15-M3 (session worker)** → T01-M3, T10-M6/M12, T11-M3/M4/M6, T13-M13, T14-M13,
  T15-M4/M14, T20-M20. **T15-M5/M9** → T02-M12, T03-M13, T05-M5, T07-M14, T10-M6/M12, T11-M15,
  T13-M13, T15-M10, T15-M17..M21, T18-M17, T19-M19, T20-M20. **T15-M10 (view-contract kit)** →
  T07-M14, T15-M18, T18-M17, T19-M19, T20-M20. **T15-M14** → T16-M11.
- **T16-M8** → T08-M16. **T16-M13** → T16-M10, M14.
- **T17-M3/M4 (truth, scorers)** → T05-M6, T06-M4, T07-M10, T10-M14, T13-M10, T18-M15, T19-M20,
  T20-M19, every scorer-gated acceptance. **T17-M7, M10, M13** → T16-M7. **T17-M8 (obfgen)** →
  T03-M2/M6/M7, T10-M11. **T17-M10** → T07-M7, T13-M12. **T17-M22** → T18-M15 (baseline).
  **T17-M23** → T19-M14/M20. **T17-M24** → T20-M19. **T17-M25 (T01 fixtures, D38)** → T01-M3,
  M7..M12, T10-M11, T17-M9.
- **T18-P5** → T20-M6. **T18-M8** → T18-M9, M14, M15. **T19-P1** → T18-M2, T18-M18.
- **Second-pass edges.** T01-P6 → T01-M14. T03-P6 → T03-M15. T08-P6 → T08-M18. T10-P9 → T10-M15.
  T20-P6 → T20-M21..M25, M28. T05-M17 → T16-M15, T20-M24. T06-M17 → T15-M24. T08-M17 →
  T15-M25. T08-M18 → T15-M27. T08-M19 → T20-M27. T09-M13 → T02 and T20 model rows. T09-M14 →
  T20's kernel sink rows (D45). T11-M18 → T05-M14. T11-M20 and M21 → T14 `label` and `program.*`
  proposals. T14-M16 → T10-M15 (embed request kind, a request to T14). T18-M19 → T18-M20, T15-M23.
  T18-M20 → T18-M21, M22, T15-M23. T20-M21 → T15-M26, T20-M22, M28. T20-M22 → T20-M28. T20-M23
  and M24 → T16-M15. T15-M22 → T15-M21, T16-M13 (D51). T17-M28..M31 supply fixtures for T08-M17,
  T20-M21, T08-M18, and T20-M22/M26–M28 (the T17 spec names features, not ids; this mapping is the
  plan's reading), and T17-M27 for T18-M19..M21.
- **Third-pass edges (2026-11-27).** T03-M16 → T08-M20, T08-M22 (check sites), with T03-M15 as the
  integrity-site reference for T08-M22 (soft). T08-M14 (`hv` adapter) and T08-M8 (providers) → T08-M21.
  T08-M20 → T08-M21. T08-M6 (cloak) and T09-M9, T09-M15 → T08-M22. T09-M9 → T09-M15. T12-M9 →
  T12-M18 → T12-M19, T14-M20. T11-M13 (ed25519) → T12-M19. T08-M21 → T01-M13 and T12-M11 as soft
  consumers (no dependency recorded).
- **Fourth-pass edges (2026-11-27, A40).** T19-M16 → T19-M22, M23, M24, M25, M27. T19-M20 and M22–M25 → T19-M26.
  T19-M13 → T19-M28 and T21-M3 (the one ZIP reader). T19-M3 → T21-M17. T21-M1, M2 → T21-M3..M7, M14. T21-M5 →
  T21-M6, M9..M13, M17. T21-M7 → T21-M8. T21-M9 → T21-M10, M11, M16, M17. T01-M2 and T09-P2 → T21-M7. T03-M1 →
  T21-M10, M11. T09-M2 → T21-M11. T10-M3 → T21-M13. T13-M17 → T21-M12. T18-M1 and T11-M1 → T21-M14. T17-M4 →
  T21-M16. T15-M5, M9, M10 → T21-M15. T04-M2, M9 → T21-M17.

### Cycles found and how they are broken

- T14-M13 and T15-M3 (D26): T15-M3 builds protocol v2 in `static_worker.rs` first.
- T14-M12, T16-M9, and T05-M7 (D30): agree the registry-index schema in writing, then land in that order.
- T04-M7 and T15 (UI): T04-M7 is accepted on core tests (journal round trip, reanalysis); T15-M8 adds the UI after.
- T01-M7 and T08-M3: T08-M3 needs only T01-M1's pure predicate; T01-M7 then waits on T08-M3 and M4.
- T07-M9 and T13-M5: T13-M5 lists T07-M9 for 32-bit conventions in its frame pass, and T07-M9 says x86 rendering waits for T13-M5. Neither acceptance check needs the other (T13-M5 checks lifting and evaluation, T07-M9 conventions and purges against the PDB), so both are soft here; T04-M17 renders the combination.
- T18-M15 and T17-M22: T17-M22's recall check uses T18's scorer, so the scorer and its self-tests land first (wave 5) and the baseline follows T17-M22.
- T18-M18 and T19-M6: whichever starts first builds `managed::eval`; the other reviews (A29).
- T15-M22 and T16-M13: one Codex-agreed edit to the `run_unpack` confirmation; T15-M22 lands it
  (wave 1) and T16-M13's test reads the result (D51).
- T03-M14 and T13-M19 (D35) and T05-M14 and T11-M18 (D39): resolved in the specs; T13-M19 is
  withdrawn and T05-M14 depends on T11-M18, so neither pair is a cycle or a duplicate any longer.

## Waves

Each wave lists the milestones that can proceed in parallel once the previous wave is done, and what
it unlocks. Wave numbers are computed as described in [Dependency graph](#dependency-graph). A wave
is a dependency level, not a calendar slot: with builds serialized per agent and three or four
agents, a wave of 60 milestones takes many sessions.

**Wave 0: first packages.** The 87 packages in [Wave 0 work packages](#wave-0-work-packages). Most
create new modules, fixtures, and tools. The shared files they touch are either one-line module
declarations (through the module-line ledger) or existing files named in the package's "Files
touched" column, such as `Cargo.toml`, `Cargo.lock`, `project.rs`, `pe/unwind.rs`, `pe/metadata.rs`,
`unpack.rs`, `cli/args.rs`, `triage/evidence.rs`, and `ci.yml`, with the sharing packages listed
under "Conflicts". Unlocks every wave-1 milestone.

**Wave 1: gated packages and first milestones (33 milestones).**
- Gated packages that start here: T01-P2..P5 (after T01-P0), T02-P1 (touches `analysis.rs` and
  `decompile/native.rs`; Codex), T03-P2a (after T03-P1, which defines `Validation`), T03-P2b
  (`execute` hook; Codex), T04-P3 (`native.rs` label
  hygiene; Codex), T06-P2 (needs the .NET 8 SDK and the pinned winmd), T06-P5 (after
  T06-P1/P3; CLI wiring), T07-P2 (`ir/frame.rs`; Codex), T07-P4 (`ir.rs`, `analysis.rs`,
  `ir/win64.rs`; Codex and T13 review), T09-P3 (after T04-P2), T10-P4 (after decision D14 is
  confirmed), T12-P5 (after T12-P3), T14-P3 (`bindings/python`; Codex), T15-P1/P2/P5 (app tree;
  Codex), T17-P5 (needs network for the fuzz lockfile and a verified `libfuzzer-sys` license),
  T17-P6 then T17-P7 (same files as T17-P3 and each other: `rust/test-support/msvc.rs`,
  `tests/toolchain_support.rs`).
- Milestones: T01-M1, T02-M2, T02-M3, T02-M4, T02-M14, T03-M10, T04-M1, T05-M1, T07-M1, T07-M4,
  T08-M1, T08-M7, T09-M1, T10-M1, T11-M2, T11-M9 (decision A13), T12-M1, T13-M0, T13-M1, T13-M2,
  T13-M9 (decision A2), T14-M1, T14-M7, T15-M22 (Codex's tree; agree first), T16-M1, T16-M2,
  T16-M4, T17-M1, T18-M1, T19-M1, T20-M1, T21-M1, T21-M2.
- Unlocks: `ir2` at v1 parity, the trace format, the AST schema with Evidence rendering, terms,
  masked signatures, CI that runs the MSVC ground-truth tests, the CLI router, interop in core,
  the stage predicate that removes the UPX false positive, typed calls in recovered snapshots, the
  string report, the metadata view and signatures, and the attack-surface report.

**Wave 2 (49 milestones).** T01-M5, T01-M14, T02-M1, T02-M8, T03-M1, T03-M14, T04-M2, T05-M2, T05-M3,
T05-M4, T06-M1, T07-M2, T07-M3, T08-M2, T08-M3, T08-M14, T09-M2, T09-M8, T10-M2, T11-M1, T11-M18,
T12-M2, T13-M3, T13-M6, T13-M7, T14-M2, T14-M8, T14-M17, T15-M1, T15-M2, T16-M3, T16-M5, T16-M6, T17-M2,
T17-M6, T18-M2, T18-M3, T18-M4, T18-M5, T18-M6, T18-M7, T18-M11, T19-M2, T20-M2, T20-M3, T20-M4, T20-M23, T20-M25, T21-M5.
Unlocks: the UPX timeout fix (T01-M14), hook and script generation, the hardening report, gadget
search, the validated pass manager, nested structuring behind `--ast`, project schema 2, the
debugger engine with protection-flip traps, the v1 freeze and integer completion in `ir2`, the
corpus crate, proposals, delay-load and thunk naming, the byte-patch artifact, symbol-server
transport, the first signed release, every static string form and constant-family annotations,
the IL listing, and endpoint, RPC, and COM rules.

**Wave 3 (66 milestones; T13-M19 left, four joined, T03-M16, T21-M6, and T21-M14 added 2026-11-27).** T01-M2, T01-M6, T02-M5, T02-M7, T03-M3, T03-M4, T03-M5, T03-M11, T03-M16,
T04-M3, T04-M9, T04-M14, T05-M8, T05-M9, T05-M10, T05-M14, T05-M15, T05-M17, T06-M2, T06-M6, T06-M11, T06-M17,
T07-M5, T07-M8, T07-M11, T08-M4, T08-M5, T08-M8, T08-M9, T09-M3, T09-M12, T10-M3, T10-M7, T10-M9,
T10-M13, T11-M5, T11-M16, T12-M3, T13-M4, T13-M5, T13-M8, T13-M14, T13-M15, T13-M20, T14-M3,
T14-M4, T14-M5, T14-M6, T14-M11, T15-M3, T15-M5, T15-M12, T16-M8, T16-M13, T16-M16, T17-M3, T17-M10,
T17-M25, T18-M8, T18-M12, T18-M13, T18-M18, T20-M5, T20-M7, T21-M6, T21-M14.
Unlocks: the SMT tier, Win64 `FunctionAbi`, tail-call and thunk classification with the traversal
stop set (T07-M8), the API monitor and the built-in sandbox and VM
providers, region emulation, the AST renderer as the default, the MCP server and wheel v2, the
session worker and view registry, truth v1, FP/SIMD lifting, a rebuilt PE from a capture,
program-model journal kinds, the `ir2` adapters for types and symbolic terms, T01's fixtures,
decoders on IR v1, WDM driver and UEFI module triage, the `ir2` dataflow layer, runtime type
application, the component-inventory seam, the feature registry, and the anti-analysis check-site
finder.

**Wave 4 (73 milestones).** T01-M3, T01-M4, T01-M7, T02-M6, T02-M9, T02-M10, T03-M12, T04-M4,
T05-M12, T05-M13, T05-M16, T06-M8, T07-M7, T07-M12, T07-M15, T08-M6, T08-M10, T08-M11, T08-M13,
T08-M15, T08-M16, T08-M20, T09-M4a, T09-M9, T10-M4, T10-M5, T10-M8, T11-M3, T11-M4, T11-M6, T11-M7, T11-M19, T11-M20, T11-M21,
T12-M4, T13-M16, T14-M9, T14-M10, T14-M12, T14-M13, T14-M14, T14-M15, T14-M16, T15-M4, T15-M6,
T15-M7, T15-M9, T15-M13, T15-M14, T15-M15, T16-M14, T17-M4, T17-M17, T17-M18, T17-M23, T17-M24,
T17-M26, T17-M28, T17-M29, T17-M30, T17-M34, T17-M35, T18-M9, T18-M14, T19-M3, T19-M11, T20-M6, T20-M9, T20-M10,
T20-M24, T21-M7, T21-M9, T21-M13.
Unlocks: variables and the C dialect, the event-driven unpacker, symbolic memory and exploration,
the rewritable-graph consumers, scorers, token pseudocode, contained headless servers, the
QEMU/KVM sandbox, assisted annotation, Linux and macOS UI parity, recipes for x86-32, ELF, managed,
and kernel targets, C# pseudocode, Python listings, IOCTL decoding, harness skeletons, Sigma rules,
the `label` journal kind and `program.*` proposal bridge, vulnerable-component flagging, the
memory, crash, and pcap fixtures, and emulation-defeat detection.

**Wave 5 (87 milestones).** T01-M8, T01-M9, T01-M10, T01-M13, T02-M11, T02-M12, T02-M15, T03-M13,
T03-M15, T04-M5,
T04-M6, T04-M7, T04-M11, T04-M12, T04-M15, T05-M5, T05-M6, T06-M3, T06-M4, T06-M12, T06-M15,
T07-M9, T07-M10, T07-M13, T08-M12, T08-M17, T08-M18, T08-M19, T08-M21, T09-M4b, T09-M7, T09-M11, T09-M13, T09-M15, T10-M6, T10-M10,
T10-M12, T10-M14, T10-M15, T11-M8, T11-M10, T11-M11, T11-M13, T11-M14, T11-M15, T11-M22, T13-M10, T15-M10, T15-M11,
T15-M20, T15-M21, T16-M9, T16-M11, T16-M15, T17-M5, T17-M7, T17-M8, T17-M9, T17-M11, T17-M14, T17-M16,
T17-M19, T17-M20, T17-M21, T17-M22, T17-M31, T17-M32, T17-M33, T18-M10, T18-M15, T18-M19, T19-M4, T19-M6, T19-M12, T19-M13, T19-M14,
T19-M16, T19-M29, T20-M14, T20-M15, T20-M16, T20-M19, T20-M26, T21-M8, T21-M10, T21-M11, T21-M17.
Unlocks: memory-scan, network-capture, and kernel-debug engines, side-effect API models, semantic
search, the T02 and T11 scorers, the transform library, the developer CI template, driver sessions,
whole-program auto-analysis, reach and replay, typed pseudocode, analyst edits on the AST,
idioms and scaffolding folding, `ir2` rendering, handler summaries for devirtualization, the Ghidra
differential and PR quality gate, the debugger pane, partner desktop views, the progress view, the
execution-target selector, managed deobfuscation, patch ranking, the escalation ladder with its
`hv` rung, and environment labels for concolic flipping.

**Wave 6 (61 milestones).** T01-M11, T01-M12, T02-M13, T03-M2, T03-M6, T04-M8, T04-M10, T04-M13,
T04-M16, T04-M17, T04-M18, T05-M7, T05-M11, T06-M5, T06-M7, T06-M9, T06-M10, T06-M13, T07-M6,
T07-M14, T08-M22, T09-M5, T09-M6, T10-M11, T11-M12, T12-M5, T13-M11, T13-M12, T13-M13, T13-M17, T13-M18,
T14-M18, T15-M18, T15-M25, T15-M27, T17-M12, T17-M13, T17-M15, T17-M27, T18-M16, T18-M20, T19-M5, T19-M8, T19-M10, T19-M17, T19-M18, T19-M19,
T19-M20, T19-M21, T19-M22, T19-M23, T19-M24, T19-M25, T19-M27, T19-M28, T20-M18, T20-M20, T20-M27, T21-M3,
T21-M15, T21-M16.
Unlocks: the `unpack` and `extract` subcommands, recipes, the memory-scan and network-capture
views, kernel-debug tracing, general opaque predicates, linear MBA on the corpus, the project type library, AST v1
frozen, release scorecards, handler clustering, taint and function summaries, incremental
re-analysis and the scale gate, multi-binary projects, the IR-shape index, the patch view,
ReadyToRun mapping, WebAssembly, guest capture of script layers, and path-forcing of anti-analysis checks.

**Wave 7 (28).** T03-M7 (full CFF reconstruction), T03-M8 (polynomial MBA), T04-M19 (ELF and
Mach-O code), T04-M21 (compilable-C export), T06-M14 (Delphi types), T06-M16 (shareable type
libraries), T09-M10 (review candidates), T09-M14 (`Field` taint sources), T11-M17 (type libraries
in bundles), T12-M6 (first description-free lift), T12-M16 (bounded synthesis fallback), T15-M8 (rename and retype in place), T15-M17
(listing and program-model edit commands), T15-M19 (IR-shape search), T15-M23 (decoding
workbench), T15-M24 (live structure viewer), T16-M7 (public benchmark page), T18-M17 (Strings
view), T18-M21 (sample function as transform), T18-M22 (structure templates), T19-M7 (managed
projects), T19-M9 (NativeAOT), T19-M15 (JavaScript, VBScript, MSI scripts), T20-M8 (heuristic
review candidates), T20-M13 (entry-shaped input solving), T20-M21 (crash triage), T19-M26 (Python verification matrix), T21-M4 (APK container).

**Wave 8 (16).** T03-M9 (deobfuscated artifact export), T04-M20 (SLEIGH code), T04-M22 (LLVM IR
export), T12-M7, T12-M8, T12-M9, T12-M11, T12-M15 (`ir2` lowering), T14-M19 (type-library pack
kind), T15-M16 (data-flow and VM views), T15-M26 (crash-triage view), T16-M10 (**Stage 1 public
preview gate**), T20-M11 (kernel and UEFI type libraries), T20-M12 (candidates with T09 verdicts),
T20-M22 (fuzzing integration), T21-M12 (Android surface and the JNI bridge).

**Wave 9 (7).** T12-M10 (rungs 1d–1h), T12-M14 (x64 re-emission), T12-M17 (concolic path exploration), T12-M18 (handler knowledge pack format and import), T16-M12 (Stage 2 and 3 gates),
T20-M17 (SMI handlers), T20-M28 (IOCTL fuzzing and bugcheck triage).

**Wave 10 (3).** T12-M12 (Tigress rung, local only, if decision L4 allows), T12-M19 (pack review, signatures, trust store), T14-M20 (handler-knowledge registry pack kind).

**Wave 11 (1).** T12-M13 (own-program commercial protector rung, local only).

Total: 424 milestones in waves 1–11 (33, 49, 66, 73, 87, 61, 28, 16, 7, 3, 1). The owner decision of 2026-11-27 (A40) added T21-M1 and M2 (wave 1: no dependencies), T21-M5 (wave 2: T21-M1 is wave 1), T21-M6 and T21-M14 (wave 3: T21-M5 and T18-M1 and T11-M1 are waves 1 to 2), T21-M7, M9, and M13 (wave 4: T01-M2 and T10-M3 are wave 3, T21-M6 is wave 3), T19-M29 and T21-M8, M10, M11, M17 (wave 5: T19-M11 is wave 4, T21-M7 and T19-M3 are wave 4), T19-M22 to M25, M27, M28 and T21-M3, M15, M16 (wave 6: T19-M16 and M13 are wave 5, T21-M8 is wave 5), T19-M26 and T21-M4 (wave 7), and T21-M12 (wave 8: T21-M4 is wave 7). The owner additions of 2026-11-27 added T03-M16 (wave 3: T03-M1 and T02-M1 are wave 2), T08-M20 (wave 4: T08-M9 and T03-M16 are wave 3), T08-M21 and T09-M15 (wave 5: T08-M20 and T09-M9 are wave 4), T08-M22 (wave 6: T09-M15 is wave 5), T12-M18 (wave 9: T12-M9 is wave 8), and T12-M19 and T14-M20 (wave 10: T12-M18 is wave 9); the other counts are as before. The second pass
added 48 and withdrew T13-M19 (wave 3), and the protector-sources decision of 2026-11-26 added T17-M34 and T17-M35 (wave 4); the unchanged wave 10 and 11 entries are T12-M12 and
T12-M13. The structure-free devirtualization route added T12-M16 (wave 7: T12-M5 is wave 6, T03-M1 and T09-M2 are wave 2) and T12-M17 (wave 9: T12-M11 is wave 8, T09-M9 is wave 4).

## Wave 0 work packages

Rules that apply to every package below:
- **Module-line ledger.** Packages create new files. The one-line declarations they need in shared
  files (`rust/aletheia-core/src/lib.rs`, `ir.rs`, `decompile.rs`, `disasm.rs`, `ir/simplify.rs`,
  `ir/evaluate.rs`, `image.rs`) are appended in one serialized landing step by the coordinator, not
  merged by hand. Claude is the coordinator for `lib.rs`. `ir.rs`, `ir/evaluate.rs`, and
  `decompile.rs` are Codex's files, so a line there is requested from Codex over the bus (see
  [Ownership](#ownership)). Module roots shared inside a track (`api.rs`, `intel.rs`, `devirt.rs`, `sym.rs`,
  `similarity/mod.rs`, `abi.rs`, `payload.rs`, `strings.rs`, `annotate.rs`, `managed.rs`,
  `wasm.rs`, `embedded.rs`, `surface.rs`) are created by the first package to land; later
  packages add one line. `guid.rs` is a shared `lib.rs` line created by T20-P1 unless T05 has
  created it.
- Those shared files are not listed as conflicts below. Every other shared file is.
- "Conflicts" names every package or milestone, in any wave, that edits the same file, so the two
  must not run at the same time. Two kinds of entry are not file conflicts and do not stop two
  packages in one set from running together: an entry marked "root" (a track module root, where
  the only shared edit is one added `pub mod` line), and an entry whose parenthesis states a rule
  instead of a shared file (a shape to match, a name to avoid, a file not to touch, a builder to
  reuse).
- Verification is the package's own tests only. MSVC-gated tests are `#[ignore]` and run with
  `-- --ignored` where the toolchain exists; they report a skip elsewhere.

Run the sets in order. Packages inside one set can run at the same time, with two ordering
exceptions: T03-P6 follows T03-P5 in Set B if it reuses `ir/liveness.rs` use sets, and T20-P6's
`driver_bug.c` follows T20-P5 in Set G1 (it includes P5's `kernel_min.h`). The per-side steps under
"first sets" below already respect both.

**Owner column.** Each package takes its track's owner from [Ownership](#ownership). `(P)` means
the track's owner is proposed and awaits Codex confirmation (T10, T16, T19 to Codex; T20 to
Claude); if Codex declines, those packages move with the track. `†` marks a Claude package that
edits a Codex-owned file. `‡` marks a Codex package that needs a one-line entry in `lib.rs`, which
is Claude's file. Wave 0 holds 45 Claude packages (6 of them proposed) and 42 Codex packages (16 of
them proposed). No wave 0 package edits `rust/aletheia-app`.

**Wave 0 packages that edit a file owned by the other side.** Each is a request over the bus, never
a direct edit.
- `†` T03-P1: the module declaration for `ir/deobf.rs` in `ir.rs`. Codex adds it.
- `†` T03-P5: the declaration for `ir/liveness.rs` in `ir.rs`. Codex adds it. T04-P6 (Codex) reads
  this file, so T03-P5 goes early in Claude's order.
- `†` T03-P6: its one ledger line for `ir/selfcheck.rs` in `ir.rs`. Codex adds it.
- `†` T11-P1: it extracts `valid_comment` from `project.rs`. Proposed split: Codex makes that
  extraction (one function moved, no behavior change) and Claude's T11-P1 calls it. T14-P2 (Codex)
  also uses it, and its "T11-P1 must land first" condition becomes "after the extraction", so T14-P2
  no longer waits on Claude's package. Needs Codex's confirmation. T11-M1's later schema bump in
  `project.rs` is a request to Codex in the same way.
- `‡` T13-P1 (`lift_coverage`), T13-P2 (`ir2`, `arch`), T13-P3 (`program`), T13-P5 (`db`), T07-P1
  (`abi`), T05-P1 (`identify`), T05-P4 (`boilerplate`), T06-P1 (`types`), T14-P1 (`interop`),
  T14-P2 (`edits`), T15-P3 (`search`), T15-P4 (`graph_drawing`), T10-P1 (`similarity`, proposed),
  T19-P2 (`managed`), T19-P3 (`wasm`), and T19-P4 (`embedded`) (the last three proposed). Each
  needs a new top-level `pub mod` line in `lib.rs`, which today has none of these names. Claude adds
  the line when the Codex package reports the file exists.
- Wave 1 packages with the same problem: T03-P2a (the `mod` line for `ir/evaluate/differential.rs`
  in `ir/evaluate.rs`), T03-P2b (the hook hunk in `execute`, `ir/evaluate.rs`), and T02-P1 (touches
  `analysis.rs` and `decompile/native.rs`). Proposed: Codex makes the `execute` hunk and the
  `mod` line from T03's contract C2, because T03-P2b gates T03-M1 and so the devirtualization
  chain (see [Cross-side waits](#cross-side-waits-on-the-critical-paths)). T02-P1 is split the same
  way: Codex owns the edits in `decompile/native.rs`.

Files no side owns yet are listed under [Ownership](#ownership). Wave 0 packages that share one of
them across the two sides: `disasm.rs` (T03-P3's `mod` line; T07-M8 later), `image.rs` (T13-P4's
`mod` line), `Cargo.toml` and `Cargo.lock` (Claude's T09-P2, T11-P3, T17-P2; Codex's T19-P3),
`unpack.rs` (Claude's T01-P1, T01-P6; Codex's T16-P3 counts its `unsafe` blocks), `guid.rs` (T20-P1
creates it unless Codex's T05 has), and `pe/metadata.rs` (Codex's T05-P3 and T19-P1; Claude's
T02-P1 in wave 1). The "Conflicts" column serializes them, and the side that lands second rebases.

**Set A: shared scaffolding, CI truth, CLI router (land first).**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T01-P0 | T01 | Claude | Shared PE32/PE32+ test builder and empty `payload` module | `rust/test-support/pe_builder.rs`, `src/payload.rs`, `lib.rs` (2 lines incl. `#[cfg(test)] #[path]`) | T01-P2..P5 (`payload.rs`, wave 1); reused by T10-P2, T14-P1, T15-P3, T18-P2, T20-P1 | Each builder variant parses with `pe::parse_bytes`; `pe_metadata` reports placed directories, resource span, overlay |
| T17-P3 | T17 | Claude | Shared MSVC build helpers that return `Option`, explicit `NOT RUN` skips | `rust/test-support/msvc.rs`, `rust/test-support/corpus.rs`, `tests/toolchain_support.rs` | T17-P6, P7 (wave 1); T17-M14 (migrates `ir_msvc.rs` later) | `tests/toolchain_support.rs` builds `ir_integer.c` or prints `NOT RUN`; unit tests of `require_tool_with` |
| T17-P1 | T17 | Claude | `msvc-fixtures` CI job that runs every ignored core test and fails closed | `.github/workflows/ci.yml` | T16 lane restructure, T15-M14 OS matrix | The job itself: listed count equals passed count; negative control with a missing `ALETHEIA_TEST_CL` must fail. "Every ignored test" is 57 today, not only `ir_msvc.rs`'s 55: `ir_evex_unsigned.rs` needs MASM, and `ir_fp16_integer.rs` needs GNU `as` and `objcopy` in WSL and panics without them (its `#[ignore]` reason, `checked` in that file), so the job fails unless the hosted image provides WSL binutils (not verified). The brief must say how that test is handled |
| T14-P4 | T14 | Codex | Read-only `aletheia mcp` over stdio; seed of the subcommand router | `src/cli/mcp.rs`, `src/cli/jsonrpc.rs`, `src/cli.rs`, `src/cli/args.rs` (usage line), `tests/mcp.rs` | T13-P1 (`cli/args.rs`); every later CLI wiring change | `tests/mcp.rs`: initialize, tools/list, get_pseudocode; malformed JSON, 1 MiB line, budget exhaustion; stdout carries only frames |
| T16-P1 | T16 | Codex (P) | Close the four `release_check.py` gaps; testable `check(root, tracked_files)` | `tools/release_check.py`, `tests/test_release_check.py` | T05-M1 (catalog parity), T15 milestones (`expected_permissions`), T17-M2 (corpus rules) | `pytest tests/test_release_check.py` with temp trees and an injected tracked-file list |
| T17-P4 | T17 | Claude | Make the Python packer benchmark skip packed variants on the host by default, with the warned `--tier-b-on-host` opt-in, ignored under `CI=true` | `tools/benchmark/runner.py`, `tools/benchmark/README.md`, `tests/test_benchmark.py` | none | `pytest tests/test_benchmark.py`: a default run never calls `run_unpack` and records the skip; the opt-in runs it once per packer and records the warning; with `ci=True` it does not run |
| T09-P4 | T09 | Claude | Fix five soundness defects in the Python reference `symexec` | `aletheia/symexec.py`, `tests/test_symexec.py` | none | One regression test per defect in `tests/test_symexec.py` |
| T16-P5 | T16 | Codex (P) | Claims ledger seeded with README and checklist figures; inventory and `--strict` checker; release-manifest seed (C34) | `docs/claims.toml`, `tools/claims_check.py`, `tests/test_claims_check.py`, `release/artifacts.toml`, `tests/test_release_manifest.py` | none (README markers land at T16-M5/M7; `stage()` switches at T16-M6) | `pytest tests/test_claims_check.py tests/test_release_manifest.py`; `0x1008` and `1400x900` not flagged; manifest names match today's `stage()` tuple |
| T01-P6 | T01 | Claude | Diagnose the UPX single-step timeout before anyone changes the loop: pure `StepProfile` (steps, per-phase microseconds, steps by region class, `rep_steps`, debug events by code) wired into `win::run_unpack_impl`, exposed as `UnpackResult.profile` and `steps` (both `serde(default)`) | `src/unpack/profile.rs`, `src/unpack.rs` (no new `unsafe`), `examples/unpack_profile.rs` (optional), `docs/implementation-checklist.md` §4 (measured result) | T01-P1 (`unpack.rs`; P6 lands first, not parallel), T08-M3 (rebases `unpack.rs`), T16-P3 (unsafe count unchanged); consumed by T01-M14 | Pure tests: a scripted RIP and phase-time sequence checks each counter and the class split, including a `rep movsb` run counted as `rep_steps`; ignored Windows test on the local raw and UPX canaries checks `steps > 0` and that class counts sum to `steps`. The Sandbox measurement is manual until T08-M8 and ends in a one-line verdict (throughput, step count, `rep`, or stall) |

**Set B: analysis spine (IR model, terms, pass manager, dominators, database schema).**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T13-P2 | T13 | Codex ‡ | `ir2` data model, register files, validator (no lifter) | `src/ir2.rs`, `src/ir2/{op,var,validate}.rs`, `src/arch.rs`, `src/arch/registers.rs`, `tests/ir2_model.rs` | T07-P1 (`regs.rs` maps onto it later; no shared file) | `tests/ir2_model.rs`: validator defects, serde round trip, alias overlap, `size_of` targets |
| T09-P1 | T09 | Claude | Hash-consed term pool, canonical rewrites, evaluator, DAG JSON, `canonical_hash` | `src/sym.rs`, `src/sym/{term,rewrite,eval,dag}.rs` | T09-P2, T09-P3 (`sym.rs` root) | Unit tests: 10k terms × 16 assignments, rules exhaustive at widths 1–8, 1M-node chain, DAG round trip, bytes per node measured |
| T03-P1 | T03 | Claude † | Pass manager core: traits, edits, fixpoint, `ProvedOnly`, bisection, report v1 types, and the shared `Validation`, `ProofMethod`, `Coverage`, `Divergence`, `InconclusiveReason`, and `Input` types in `ir/deobf/report.rs` (re-exported as `ir::deobf::Validation`), landing first | `src/ir/deobf.rs`, `src/ir/deobf/{manager,report,passes}.rs` | none | Unit tests: two-round fixture, rejected mutant pass with bisection, determinism, idempotence |
| T03-P4 | T03 | Claude | Standalone linear MBA engine proved by the 1-bit theorem | `src/ir/simplify/linear_mba.rs` | T03-M2 (integration with `mba.rs`) | 2,000 generated expressions; exhaustive at widths 4 and 8; the ten `MbaRule` identities |
| T03-P5 | T03 | Claude † | Backward liveness and a report-only junk finder | `src/ir/liveness.rs` | none (T04-P6 reads it) | Byte fixtures: dead `add` with live flags kept, dead `mov` reported, push/pop pair, call barrier, loop fixpoint |
| T04-P2 | T04 | Codex | Block graph, dominators, post-dominators (virtual exit), loop forest, irreducible SCCs | `src/decompile/cfg.rs` | T09-P3 (reuses it), T10-M4 | Byte-array diamond, nested and multi-exit loops, two-entry loop, unresolved jump, overlap, budget stop |
| T13-P5 | T13 | Codex ‡ | Analysis database logical schema, bounded codecs, in-memory store, lossless `.aletheia` v1 import/export | `src/db.rs`, `src/db/{schema,codec,store,memory,project_v1}.rs`, `tests/db_project_v1.rs` | none (reads `project.rs` public API only) | `tests/db_project_v1.rs`: round trip, 1,024 mutations, over-cap export refused, major-version mismatch refused |
| T03-P6 | T03 | Claude † | Report-only static self-checksum finder, `find_selfchecks(&Function, &Layout, &Ssa, image_sections, cancel)`: a loop that reads executable-section bytes into a compare, with `Inconclusive` handling; no trace input and no `trips` (T03-M15 adds them) | `src/ir/selfcheck.rs`, `ir.rs` (one ledger line) | none (reads `ir/flow.rs` through its `pub(crate)` API only; touches nothing in `ir/evaluate*`); run after T03-P5 only if it reuses `ir/liveness.rs` | Byte fixtures: a loop summing a function's own bytes then comparing (one site, exact range); the same loop over a data section (none); an `Unknown` op in the loop (`Inconclusive`); a non-constant bound (`open` range) |

**Set C: lifting breadth, formats, ABI, unpack predicate.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T13-P1 | T13 | Codex ‡ | Lift-coverage census, `--lift-coverage` | `src/lift_coverage.rs`, `src/cli/args.rs`, `src/cli/report.rs`, `tests/lift_coverage.rs` | T14-P4 (`cli/args.rs`, lands first); later T04-M1, T06-P5, T07-M1, T08-M1, T09, T12, T18-M1, T19-M3, T20-M1 (`cli/report.rs`) | `tests/lift_coverage.rs` on a hand-built PE with a known instruction mix |
| T13-P3 | T13 | Codex ‡ | `Program`/`MemoryMap` model, raw loader, `.alrec` adapter, generic disassembly | `src/program.rs`, `src/program/{pe,portable,raw,recovered}.rs`, `tests/program_loaders.rs` | T13-P4 (must not touch `image*`) | Hand-built ELF64 x86-64/AArch64, Mach-O arm64, raw blobs decode from entry to expected bytes |
| T13-P4 | T13 | Codex | ELF and Mach-O symbols and function seeds | `src/image/symbols.rs` (plus `mod` line in `image.rs`), `tests/portable_symbols.rs` | T13-P3 | New builders with section headers; 2,048 mutations |
| T07-P1 | T07 | Codex ‡ | `AbiEffect` from iced `instr_info` and the SP solver, read-only | `src/abi.rs`, `src/abi/{regs,effects,sp}.rs`, `tests/abi_sp.rs`, `tests/fixtures/abi_vector_args.c` | T07-P4 (`abi.rs`, wave 1) | Hand-assembled byte tests; in-crate differential against `frame::recover`; ignored MSVC `tests/abi_sp.rs` |
| T07-P3 | T07 | Codex | Chained and v2 unwind decoding through a new `for_entry_chained` | `src/pe/unwind.rs` | T08-M10 (in-memory decode entry) | Synthetic buffers: two-link chain, cycle, depth 33, truncation at every byte; unchanged `win64_frame` JSON |
| T07-P5 | T07 | Codex | PDB ground-truth signature scorer with a baseline ratchet | `tests/abi_ground_truth.rs`, `tests/fixtures/abi_signatures.c`, `tests/fixtures/abi_signatures.cpp` | none (T17-M4 absorbs it as `score/t07_abi.rs`) | Ignored MSVC test prints a score table and asserts today's numbers |
| T01-P1 | T01 | Claude | Pure `classify` stage predicate (Layout, Transfer, OEP scoring, rsp and `MEM_MAPPED` signals, `UnpackResult.candidates`), built around the byte baseline that `unpack/targets.rs` already takes at the entry breakpoint, which already removes the entry+1 false positive | `src/unpack/predicate.rs`, `src/unpack.rs` | T01-P6 (lands first), T08-M3 (rebases `unpack.rs`), T16-P3 (`unpack.rs` must not gain `unsafe {` blocks: it has 59 today and T16's baseline says 60, so regenerate the baseline at landing) | Replay tests on the recorded UPX layout: no candidate at entry+1, `0x125cc` top candidate |
| T03-P3 | T03 | Claude | Report-only decoding-conflict finder and call/pop, push/ret transfer recognizers | `src/disasm/conflicts.rs` (plus `mod` line in `disasm.rs`, T13 review) | T07-M8 (`stop_at` in `disasm.rs`) | `EB FF C0` gives two decodings; balanced vs unbalanced push/ret; conflict budget on a 4 KiB linear sweep |
| T11-P3 | T11 | Claude | Core STIX 2.1 builder with deterministic ids and the provenance extension | `src/intel/stix.rs`, `src/intel/stix/ids.rs`, `tests/fixtures/stix/*`, `rust/aletheia-core/Cargo.toml` (+`sha1`), `rust/Cargo.lock` | T09-P2 (`aletheia-core/Cargo.toml`), T17-P2 (`Cargo.lock`), T19-P3 (both), T11-P2/P4 (`intel.rs`) | Byte-identical runs; `file--` id equals the TS `fileId` value; whole-row truncation at 160 KiB |

**Set D1: AST and types.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T04-P1 | T04 | Codex | Arena `FunctionAst` schema, `Metrics`, `Origin`, placeholder `TypeRef`, invariant checker | `src/decompile/ast.rs`, `src/decompile/ast/check.rs` | T06-P1 (`TypeRef` shape must match) | Serde round trip; checker rejects dangling ids, two parents, depth, missing coverage; 1,000-level AST |
| T04-P4 | T04 | Codex | Constant-division proof kernel and MSVC sequence matcher | `src/decompile/idioms.rs`, `src/decompile/idioms/division.rs` | none | Exhaustive 8-bit; 16-bit divisors 2–257; 32/64-bit boundaries; matcher on lifted byte arrays |
| T04-P5 | T04 | Codex | String literal, comment, and identifier escaping; constant presentation | `src/decompile/present.rs` | none | Table cases plus a sweep of every code point; idempotence |
| T04-P6 | T04 | Codex | Variable recovery core: def-use lists, pruned and trivial-phi removal, phi congruence with interference splitting, partial writes, budget | `src/decompile/vars.rs` | none (reads T03-P5's `ir/liveness.rs` and T04-P2's dominators, both Set B; edits nothing under `ir/`) | Lifted byte arrays: a diamond merge gives one class; a loop counter one class; a swap across a back edge splits; a call ends volatile classes; pruned-phi counts per join; a 10,000-instruction line finishes under budget |
| T06-P1 | T06 | Codex ‡ | Type model, MSVC layout engine, C printer, `TypeLibrary`/`TypeStore`, every `Origin` variant | `src/types.rs`, `src/types/{model,layout,print,library}.rs` | T04-P1 (`TypeRef` shape) | Layout and packing cases, bitfields, cycles, overflow, JSON round trip, mutations |
| T06-P3 | T06 | Codex | `FactSource` trait, v1 adapter, scalar type facts over `flow::Ssa` and `frame::Analysis` | `src/ir/types.rs`, `src/ir/types/facts.rs`, `tests/fixtures/ir_types_scalars.c`, `tests/ir_types_msvc.rs` | T06-P5 (wave 1, same test file) | Synthetic-IR unit tests per rule; ignored MSVC test at `/Od` and `/O2` |
| T06-P4 | T06 | Codex | Bounded whole-PDB type catalog | `src/debug_types/catalog.rs`, `src/debug_types.rs`, `src/debug_types/tpi.rs`, `tests/pdb_catalog_msvc.rs` | T06-M8 (`tpi.rs`) | Catalog layouts equal procedure-scoped layouts on six `ir_pdb_*` fixtures; synthetic TPI mutations |

**Set D2: library identification.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T05-P1 | T05 | Codex ‡ | Schema-2 loader and relocation-masked matcher with alias sets | `src/identify.rs`, `src/identify/{catalog,matcher}.rs`, `src/library_functions.rs` | T05-M1 (bundled data, Python reader) | Bundled v1 loads; eight hostile set classes; masked matches at two RVAs; prefix classes |
| T05-P2 | T05 | Codex | `aletheia-sigtool` COFF archive reader and generator with `--emit-v1` | `src/bin/aletheia-sigtool/{main,archive,coff,emit}.rs` | T16-M8 (binary layout when the CLI moves to `aletheia-cli`) | `cargo test -p aletheia-core --bin aletheia-sigtool`; ignored test reproduces today's catalog byte for byte |
| T05-P3 | T05 | Codex | Rust panic `Location` and crate-path metadata | `src/pe/metadata/rust_panic.rs`, `src/pe/metadata.rs` | T02-P1 (wave 1), T19-P1 (Set G1) on `pe/metadata.rs` | Synthetic image with `Location` records; negatives for bad text, paths, pointers; capped relocation scan reported partial |
| T05-P4 | T05 | Codex ‡ | Guard CF pointer fields in `LoadConfig`; boilerplate anchors | `src/pe/metadata/tables.rs`, `src/pe/metadata/tests.rs`, `src/boilerplate.rs`, `tests/boilerplate_msvc.rs`, `tests/fixtures/boilerplate.c` | T02-M7 (consumes the fields) | Field offsets x64/x86; synthetic byte sequences; ignored MSVC roles vs PDB publics |

**Set E1: API reconstruction and the solver runner.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T02-P2 | T02 | Claude | Same-RVA export aliases and forwarder reverse index for captured slots | `src/recovered/imports.rs` | T02-M9 (capture side with T01-M5) | Unit cases: `NtClose`/`ZwClose`, two names, nameless ordinals stay ambiguous, forwarder mapping, cycles |
| T02-P3 | T02 | Claude | Hash spec registry, lazy index, clustered immediate matcher | `src/api.rs` (root), `src/api/hash.rs`, `src/api/hash/specs.rs`, `data/api/modules.txt`, `tests/api_hash.rs`, `tests/fixtures/api_hash_resolver.asm` | T02-P4, T02-P1 (`api.rs` root) | Two implementations agree; published vectors; three clusters, no lone-constant hit |
| T02-P4 | T02 | Claude | System corpus generator and loader with provenance | `src/api/corpus.rs`, `examples/api_corpus.rs`, `tests/api_corpus.rs`, `tests/fixtures/api_syscall_ntdll.asm` | T02-P3 (`api.rs` root) | Synthetic ntdll; truncation flagged at the export cap |
| T02-P5 | T02 | Claude | Prototype fallback for API-set and kernelbase imports | `src/win32_api.rs` (`prototype()` and a private index) | T02-P1 (`ImportCall` struct), T08-P4 (`Prototype` literals need the new field defaulted) | Unit tests for `api-ms-…!VirtualAlloc`, `KERNELBASE!VirtualAlloc`, conflicting variants stay `None` |
| T02-P6 | T02 | Claude | Typed API calls in recovered snapshots | `src/recovered.rs` (`Snapshot::decompile`) | T02-P1 (`binding: None`); T07-P4 no longer builds an `ir::Function` literal there (T07 §6; re-grep before landing) | Synthetic `.alrec` with `MessageBoxW` and `MB_ICONEXCLAMATION`; non-exact slot stays untyped |
| T09-P2 | T09 | Claude | SMT-LIB solver process runner with job limits and a bounded s-expression parser | `src/sym/solver.rs`, `src/sym/solver/{process,sexpr}.rs`, `tests/smt_process.rs`, `rust/aletheia-core/Cargo.toml` (two `windows-sys` features) | T11-P3, T19-P3 (`aletheia-core/Cargo.toml`), T08-M7 (`windows-sys` features) | Fake-solver scripts (sleep, garbage, oversize, crash, memory); real Z3 test skips explicitly when unset |

**Set E2: dynamic analysis and devirtualization foundations.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T08-P1 | T08 | Claude | `.altrace` v1 types, writer, reader, budgets, `STEP` encoding | `src/trace.rs`, `src/trace/{format,event,writer,reader,coverage}.rs`, `examples/trace_dump.rs`, `docs/trace-format.md`, `tests/fixtures/trace/` | T08-M1 (`--trace-dump` flag in `cli/args.rs` later) | CRC vectors, chunk skip and reject, every budget, hand-assembled golden, mutations, distinct magic prefixes (C10) |
| T08-P2 | T08 | Claude | Bounded drcov parser | `src/drcov.rs`, `tests/fixtures/drcov/` | T08-P5 (same `lib.rs` hunk; ledger) | Hand-built drcov cases: truncated tables, bad module ids, CRLF headers |
| T08-P3 | T08 | Claude | Bounded minidump reader returning `MemoryImage` | `src/minidump.rs` | none | Test-only writer: two modules, Memory64List, MemoryInfoList, thread context, exception; overlap and size rejections |
| T08-P4 | T08 | Claude | Native-API prototype table with parameter directions | `src/native_api.rs`, `data/ntapi/prototypes.tsv`, `data/ntapi/provenance.json` | T02-P5 (field default), later appends by T02-M7, T18-M11, T20-M11 | Pinned live argument slots match `behavior.py` and `unpack.rs`; malformed TSV rejected |
| T08-P5 | T08 | Claude | `dynamic::win` engine skeleton: threads, breakpoint arbiter, budgets, stops | `src/dynamic.rs`, `src/dynamic/target.rs`, `src/dynamic/win/{process,threads,breakpoints,step}.rs` | T08-P2 (`lib.rs` hunk), T08-M3 (`unpack.rs` rebase) | Windows-gated on `cmd.exe /c exit 7` only: initial and entry stops, shadow bytes, hardware breakpoint, step budget |
| T12-P1 | T12 | Claude | `VmDescription` v1 schema, validation, table-driven decoder, ALVM v1 built-in | `src/devirt.rs` (root), `src/devirt/{description,bytecode}.rs`, `tests/fixtures/devirt/alvm_v1.description.json` | T12-P2, T12-P4 (`devirt.rs` root); `fixture_vm.rs` stays untouched | Every opcode × 64 operand triples matches `fixture_vm`; 200+ invalid descriptions with JSON pointers; 1,024 mutations |
| T12-P2 | T12 | Claude | `devirt::compare` seam with `Oracle`, `OraclePlan`, `FixtureOracle` | `src/devirt/compare.rs` | T03-P2a (do not name the type `InputPlan`) | 512 inputs agree; mutation pairing matches existing tests; a changed `Alu::Add` reports `Divergence` |
| T12-P3 | T12 | Claude | Rung 1a C central-switch VM fixture, generator, MSVC harness | `tests/fixtures/devirt/avm_r.c`, `tests/fixtures/devirt/gen_avm.py`, `tests/devirt_msvc.rs` | T12-P5 (extends the same files, wave 1) | Ignored MSVC test: interpreted and plain exports agree on 256 inputs; zero `Unknown` in the lifted interpreter |
| T12-P4 | T12 | Claude | Structural VM locate (fan-out, fetch-advance-dispatch, context saves) | `src/devirt/locate.rs` | none | Hand-encoded positives and negatives; 512 mutations within `DisassemblyLimits` |
| T08-P6 | T08 | Claude | Bounded pcap and pcapng reader and a pcap writer, with packet, file, and per-stream limits and diagnostics; no reassembly or decryption | `src/netcap.rs`, `src/netcap/pcap.rs`, `tests/fixtures/netcap/` | none (one `lib.rs` line through the ledger; do not touch `trace/` or `guest/`) | A hand-assembled golden read and rewritten byte-equal; truncation at every record; bad link types; oversize lengths; `byte_mutations` |

**Set F1: diffing, collaboration, intel, interop.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T10-P1 | T10 | Codex (P) ‡ | Native Rust matcher on v1 fingerprints | `src/similarity/mod.rs` (root), `src/similarity/{matcher,evidence}.rs` | T10-P2 (`similarity/mod.rs` root) | Six ported frontend cases; shuffled input gives identical bytes; budget stop |
| T10-P2 | T10 | Codex (P) | Multi-signal feature scheme v2, degrade not skip | `src/similarity/features.rs`, `src/fingerprints.rs`; `src/similarity/test_pe.rs` only if T01-P0's builder cannot place `.pdata` | T10-P1 (root); T07-P4 must not change `lift_view` | v1 golden committed first stays byte-identical; `rep movsb` keeps mnemonic and masked-byte families with `ir` omitted (v1 now lifts `movaps`) |
| T10-P3 | T10 | Codex (P) | Known-source patch-pair fixtures with a manifest | `tests/fixtures/diff/{patch_v1.c,patch_v2.c,patch.expected.json}`, `tests/similarity_msvc.rs` | none | Ignored MSVC test: names resolve through PDB publics; changed lines have line ranges |
| T10-P8 | T10 | Codex (P) | Variant-family fixtures for clustering | `tests/fixtures/variants/*.c`, `variants.expected.json`, `tests/similarity_variants_msvc.rs` | none | Ignored MSVC build of A1–A3, B1–B2, C, D |
| T10-P9 | T10 | Codex (P) | Known-purpose fixtures for semantic search: one benign no-CRT C program with about 12 non-exported `noinline` functions of distinct purposes, built `/O2 /Z7`, with queries and expected evidence | `tests/fixtures/semantic/*.c`, `tests/fixtures/semantic/semantic.expected.json`, `tests/semantic_msvc.rs` | none (same constraints as T10-P3) | Ignored MSVC test: names resolve through `pdb_public_symbols`; each function has at least 8 natural-language queries with the expected function and the strings, APIs, and callees the evidence must name |
| T11-P1 | T11 | Claude † | Annotation journal core: ops, `Target`, canonical form, merge, conflicts, kinds table with per-kind, opaque, and view caps | `src/journal.rs`, `src/journal/{key,merge,canonical,kinds}.rs`, `tests/journal.rs`, `tests/fixtures/journal/`, `src/project.rs` (extract `valid_comment` only) | T14-P2 (uses `valid_comment`; Set F2), T11-M1 (schema bump in `project.rs`) | 200 seeded op sets: commutative, associative, idempotent; conflict, resolve, rename; five structural rejections; a stub 64 KiB kind cap |
| T11-P2 | T11 | Claude | IOC extraction with provenance (with an unused T18 input slot) | `src/intel.rs` (root), `src/intel/ioc.rs`, `src/intel/ioc/classify.rs`, `tests/ioc_msvc.rs`, `tests/fixtures/intel_iocs.{c,expected.json}`, `docs/native-analysis.md` (new subsection) | T11-P3, T11-P4 (`intel.rs` root); `docs/native-analysis.md` is edited by many later milestones | 60+ classification cases incl. `\Device\…`; in-memory synthetic PE; ignored MSVC fixture |
| T11-P4 | T11 | Claude | YARA rule generation from code with wildcarding and validation | `src/intel/yara_gen.rs`, `tests/yara_gen_msvc.rs`, `tests/fixtures/intel_yara_gen.c` | T11-P2, T11-P3 (`intel.rs` root) | Wildcard positions on hand-assembled bytes; sanitization; ignored MSVC A/B match and three misses |
| T14-P1 | T14 | Codex ‡ | Public interop decoders and encoders in core; neutral `aletheia-annotations` v1 | `src/interop/{mod,backend,ida,x64dbg,annotations}.rs`, `tests/fixtures/interop/` | none (app re-exports later, with Codex) | Ported backend-report test; encoder goldens; identity and size rejections on a T01-P0 PE |
| T14-P5 | T14 | Codex | IDAPython exporter to `aletheia-backend-annotations` v1 | `tools/ida_export/export_aletheia_annotations.py`, `tests/test_ida_export.py` | none | `pytest tests/test_ida_export.py` with IDAPython doubles |

**Set F2: workbench core modules, project health, corpus crate, edit proposals.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T15-P3 | T15 | Codex ‡ | Core image search for masked bytes and text | `src/search.rs`, `src/search/{bytes,text}.rs`, `tests/search.rs` | reuses T01-P0's builder (Set A) | Masked and overlapping matches, UTF-16LE, budgets, 16 MiB scan, malformed patterns |
| T15-P4 | T15 | Codex ‡ | Deterministic layered graph drawing | `src/graph_drawing.rs`, `src/graph_drawing/{acyclic,layering,ordering,coords}.rs`, `tests/graph_drawing.rs`, `tests/fixtures/graph_drawing/*.json` | none | Goldens; no overlaps; back edges flagged; 2,000-node DAG completes; 20,000 nodes refused early |
| T16-P2 | T16 | Codex (P) | Contributor kit: governance, code of conduct, architecture guide, issue forms, DCO check, S1 fixture tiers in CONTRIBUTING | `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `docs/architecture.md`, `.github/ISSUE_TEMPLATE/*.yml`, `tools/dco_check.py`, `tests/test_project_docs.py`, `CONTRIBUTING.md`, `.github/pull_request_template.md`, `rust/README.md` | none in wave 0 | `pytest tests/test_project_docs.py` |
| T16-P3 | T16 | Codex (P) | Security and responsible-use docs with the three dynamic places; per-file `unsafe` inventory gate | `docs/responsible-use.md`, `docs/threat-model.md`, `tools/unsafe_inventory.py`, `tools/unsafe_baseline.json`, `tests/test_security_policy.py`, `SECURITY.md` | T01-P1 (`unpack.rs` count); Codex edits to files with `unsafe` (generate the baseline at landing time) | `pytest tests/test_security_policy.py`; SECURITY keeps the phrase `release_check` requires |
| T16-P4 | T16 | Codex (P) | mdBook site skeleton, dynamic-analysis page, first runnable tutorial, `docs_check.py` with the `needs-sandbox` skip, build-only docs workflow | `docs/site/**`, `docs/site/fixtures.toml`, `tools/docs_check.py`, `tests/test_docs_check.py`, `.github/workflows/docs.yml`, `.gitignore` (incl. the P7 entries) | T16-P1 (the new workflow must pass the pin rule) | `pytest tests/test_docs_check.py` with a fake CLI: pass, drift, `fixture_unavailable` and `needs_sandbox` skips |
| T16-P6 | T16 | Codex (P) | Feature registry and CI template skeleton (the wave-0-safe half of T16-M15 and M16): the nine planned features seeded as `planned`, a stdlib checker, and a SHA-pinned workflow template with a placeholder analysis step until T20 publishes its command | `docs/features.toml`, `tools/features_check.py`, `tests/test_features_check.py`, `examples/ci/aletheia-scan.yml`, `tests/test_ci_template.py`, `tests/fixtures/ci/` | T16-P1 (the template must satisfy its pin rule); T16-P4 owns `docs/site/**`, so the generated feature table and `ci.md` wait for T16-M15 and M16; must not touch `README.md`, `ci.yml`, or `release.yml` | `pytest tests/test_features_check.py tests/test_ci_template.py` over a fake CLI and a recorded report fixture |
| T17-P2 | T17 | Claude | `aletheia-corpus` crate skeleton, manifest and truth types (incl. `target`, `execution`, `needs_network`), schemas, 10 program manifests | `rust/aletheia-corpus/**`, `rust/Cargo.toml` (members), `rust/Cargo.lock`, `test-corpus/{programs,recipes,schemas}/` | T11-P3, T19-P3 (`Cargo.lock`), T14-M7 and T11-M9/M13 (workspace members) | Round trips; one `ManifestError` per invalid manifest; 200 mutations; SPDX allowlist |
| T14-P2 | T14 | Codex ‡ | Edit proposals sidecar types, `apply`, lock-and-rename writer | `src/edits.rs` | T11-P1 (`valid_comment`, Set F1, must land first), T11-M5 (decision fields) | Accept name, comment, signature; rejections; base conflict; held lock; round trip |

**Set G1: strings and annotations, managed and embedded code, attack surface.**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T18-P1 | T18 | Claude | String report model v1, encoding validators for every scan encoding, bounded region scanner | `src/strings.rs` (root), `src/strings/{model,encoding,scan}.rs` | T18-P3, P4 (`strings.rs` root) | Per-encoding tables, every code point through the UTF-16/32 validators, no cross-region hits, budget stops, 4,096 mutations, deterministic order |
| T18-P3 | T18 | Claude | Bounded transforms and transform search with key evidence; the code T11-M11 calls | `src/strings/{transform,search}.rs` | T18-P1, P4 (root) | Seeded round trips; every single-byte key recovers; random and deflate decoys rejected; bad Base64 and hex refused; 4,096 mutations |
| T18-P4 | T18 | Claude | MSVC `printf` parser and callee format-families table | `src/strings/format.rs`, `data/strings/format_families.tsv` | T18-P1, P3 (root) | Every conversion and modifier in both dialects, `%n`, invalid specs, the 64-conversion cap; family rows resolve through `win32_api::prototype` |
| T18-P5 | T18 | Claude | Annotation types, HRESULT/NTSTATUS and Win32 error decoders, the one `CTL_CODE` decoder, window-message ranges, parameter-family and device-type tables | `src/annotate.rs` (root), `src/annotate/{codes,ioctl,messages}.rs`, `data/annotate/{param_families,device_types}.tsv` | none (T05-M9, T06-P2, T18-M11 edit `Program.cs` later) | Bit layouts and `FACILITY_NTWIN32`; `ERROR_ACCESS_DENIED` named via `WIN32_ERROR`; family rows match prototypes; `Nt*` rows checked against T08-P4's table |
| T19-P1 | T19 | Codex (P) | `MetadataView` over the recorded CLR stream spans: every skipped table, coded indexes, `#Blob` and `#US` with spans | `src/pe/metadata/clr/view.rs`, `src/pe/metadata/clr.rs` (`mod view;`, one `use`), `src/pe/metadata/clr/tables.rs` (`coded` visibility), `src/pe/metadata.rs` (one `use`) | T05-P3 (Set D2) and T02-P1 (wave 1) on `pe/metadata.rs`; T03-M10 on `clr.rs` | T19-owned table builder: every row kind, both index widths, coded-index thresholds; `#US` odd lengths and unpaired surrogates; 2,048 mutations; existing `pe/metadata/tests.rs` unchanged |
| T19-P2 | T19 | Codex (P) ‡ | ECMA-335 signature decoder and C#/ilasm printers over a `TokenNamer` trait | `src/managed.rs` (root), `src/managed/signature.rs`, `src/managed/signature/print.rs` | none | Hand-encoded blobs per element type; 10,000 seeded round trips; depth 33 refused; truncation at every byte; print goldens |
| T19-P3 | T19 | Codex (P) ‡ | Bounded WebAssembly module reader on `wasmparser` `=0.254.2` (default features off; `std`, `validate`, `simd`) | `src/wasm.rs` (root), `src/wasm/module.rs`, `rust/aletheia-core/Cargo.toml`, `rust/Cargo.lock` | T09-P2 (E1), T11-P3 (C), T17-P2 (F2) on the Cargo files; T03-M9/M14 later | Hand-written modules with exact spans; truncation at every byte; 2,048 mutations; a 1,000,001-function module refused before allocation; `cargo tree -e features` shows no `hashbrown`, `indexmap`, or `semver` through `wasmparser` |
| T19-P4 | T19 | Codex (P) ‡ | Python `.pyc` header, marshal reader, magic table (2.7, 3.8–3.14), 3.12 opcode table and listing | `src/embedded.rs` (root), `src/embedded/pyc.rs`, `src/embedded/pyc/{marshal,code,disasm}.rs`, `data/pyc/{opcodes-3.12.tsv,provenance.json}`, `tests/fixtures/embedded/pyc/*` | T19-P5 (`embedded.rs` root) | Listing equals CPython 3.12 `dis` JSON; forward references and depth 65 refused; 2,048 mutations |
| T19-P5 | T19 | Codex (P) | MS-OVBA decompressor with a test-only compressor; VBA `dir` stream parser | `src/embedded/vba.rs`, `src/embedded/vba/{ovba,dir}.rs` | T19-P4 (root) | 2,000 seeded round trips incl. 4,096-byte chunk boundaries; bad copy token, oversized chunk, and 1,025 modules refused; 2,048 mutations |
| T20-P1 | T20 | Claude (P) | Surface report types v1, `Guid`, target classification from raw header bytes, image-declared entries | `src/surface.rs` (root), `src/surface/{report,target,exports}.rs`, `src/guid.rs` | T20-P2, P4 (`surface.rs` root) | Classification table incl. the native-subsystem `ntdll.dll`-only case and `TargetConflict`; export kinds and forwarders; `ExportCapReached` at 5,000; 2,048 mutations; byte-identical JSON |
| T20-P2 | T20 | Claude (P) | Kernel x64 layout table with a source per row; argument-store recovery (depth 4) over IR v1 | `src/surface/kernel.rs`, `src/surface/kernel/layout.rs`, `src/surface/arg_stores.rs` | T20-P1, P4 (root) | Hand-assembled stores of an immediate and of a RIP-relative `lea`; RCX forwarded through a helper; an indexed loop store gives `DispatchStoreUnresolved`; each layout row against its derived field |
| T20-P3 | T20 | Claude (P) | Benign user-mode fixtures and manifests (exports, endpoints, COM server, harness target), read, never loaded | `tests/fixtures/surface/{exports.c,endpoints.c,com_server.cpp,harness_target.c}`, `tests/fixtures/surface/expected/{exports,endpoints,com_server,harness_target}.json`, `tests/surface_msvc.rs` | none | Ignored MSVC test builds each at `/Od` and `/O2`, resolves manifest names through `pdb_public_symbols`, prints `NOT RUN` per missing tool |
| T20-P4 | T20 | Claude (P) | RPC structure and NDR procedure-header decoder (Oi2, Oif base types; `FormatUnsupported` otherwise) | `src/surface/rpc.rs`, `src/surface/rpc/ndr.rs` | T20-P1, P2 (root) | Synthetic x64 and x86 images; every header byte mutated; cyclic and out-of-range offsets; a capped relocation list gives `RelocationsTruncated` |
| T20-P5 | T20 | Claude (P) | Benign kernel, UEFI, and RPC fixtures and manifests (no WDK; `lib /DEF` import library), read, never loaded or started | `tests/fixtures/surface/{driver.c,kernel_min.h,ntoskrnl_subset.def,uefi_module.c,uefi_spec.h,rpc_fixture.idl,rpc_server.c,rpc_client.c}`, `tests/fixtures/surface/expected/{driver,uefi_module,rpc}.json`, `tests/surface_targets_msvc.rs` | none; offered to T17-M24 as its recipe inputs | Ignored MSVC test builds with T20-M5's and M7's command lines and MIDL; `NOT RUN` with the linker output when MIDL or a `/DRIVER` or EFI link is missing |
| T20-P6 | T20 | Claude (P) | Benign fixtures and manifests for crash triage, hardening, fuzzing, advisories, gadgets, and a planted-bug driver; nothing is loaded or run except in a guest behind `ALETHEIA_DYNAMIC_GUEST=1` | `tests/fixtures/surface/{crash_oob.c,harden.c,fuzz_target.c,driver_bug.c,advisories_fixture.jsonl,gadgets.hex}`, `tests/fixtures/surface/expected/{crash,harden,fuzz,gadgets,advisories}.json`, `tests/surface_research_msvc.rs` | T20-P5 (`driver_bug.c` includes P5's `kernel_min.h` and `ntoskrnl_subset.def`, so that one file lands after P5; the rest runs in parallel) | Ignored MSVC test builds each source with M5's or M7's command lines where relevant, resolves manifest names through `pdb_public_symbols`, records tool versions, and prints `NOT RUN` per missing tool |

**Set G2: string placement (after T18-P1 and T01-P0).**

| Package | Track | Owner | Goal | Files touched | Conflicts | Verification |
|---|---|---|---|---|---|---|
| T18-P2 | T18 | Claude | Image placement and references; `strings::run` (no CLI wiring) | `src/strings/image.rs`, `tests/strings_image.rs`, `src/triage/evidence.rs` (visibility of `Index`, `new`, `span`, `references` to `pub(crate)` only) | none in wave 0 (T11-P2 reads `triage/evidence.rs` only) | PEs from T01-P0's builder with strings in a section, the overlay, and a resource, one referenced by a `lea`: exact spans, tags, and references; `pe_triage` unchanged |

**Claude's first sets (45 wave 0 packages).** Each step is one set of up to four packages that can
run together; run the steps in order. Every package waits only on an earlier Claude step, with the
four exceptions in the last bullet.
1. T01-P0, T01-P6, T17-P3, T09-P1. T01-P0 goes first because Codex's T14-P1 and T15-P3 use its PE
   builder.
2. T03-P1, T03-P5, T03-P4, T09-P4. Send the `ir.rs` line requests for T03-P1 and T03-P5 to Codex as
   soon as the files compile; T04-P6 (Codex) needs T03-P5.
3. T08-P1, T08-P3, T12-P1, T12-P4.
4. T01-P1 (after T01-P6), T08-P4, T08-P6, T17-P4.
5. T03-P6 (after T03-P5), T08-P2, T08-P5, T12-P2.
6. T12-P3, T02-P3, T02-P4, T09-P2. T09-P2 is the first `Cargo.toml` edit.
7. T02-P2, T02-P5 (after T08-P4), T02-P6, T18-P1.
8. T18-P3, T18-P4, T18-P5 (after T08-P4), T11-P3 (after T09-P2 on `Cargo.toml`).
9. T18-P2 (after T18-P1 and T01-P0), T11-P2, T11-P4, T17-P2 (after T11-P3 on `Cargo.lock`). Tell
   Codex when this step lands: T19-P3 waits for it.
10. T03-P3, T17-P1, T20-P1, T11-P1 (after Codex's `valid_comment` extraction). T20-P1 creates the
    `surface.rs` root and `guid.rs`.
11. T20-P2, T20-P3, T20-P4, T20-P5 (after T20-P1).
12. T20-P6 (after T20-P5; `driver_bug.c` uses P5's header).
- Waits on Codex that remain: the `ir.rs` lines for T03-P1, T03-P5, and T03-P6, and the
  `project.rs` extraction for T11-P1. Each is requested at the start of the session and each package
  sits after other work, so the answer arrives while Claude builds something else.

**Codex's first sets (42 wave 0 packages).** Same convention. Steps 8 to 11 and two earlier packages
(T16-P1 in step 1, T16-P5 in step 3) are the proposed tracks (T10, T16, T19); if Codex declines
one, its packages leave this list.
1. The `valid_comment` extraction from `project.rs` (a request from Claude, not a numbered
   package), T14-P4, T13-P2, T04-P2, T16-P1. Do the extraction first: it is small and Claude's T11-P1
   and Codex's T14-P2 both use it.
2. T13-P1 (after T14-P4 on `cli/args.rs`), T13-P5, T04-P1, T06-P1 (T04-P1 and T06-P1 agree on the
   `TypeRef` shape).
3. T04-P4, T04-P5, T13-P3, T16-P5.
4. T13-P4 (after T13-P3), T07-P1, T07-P3, T07-P5.
5. T06-P3, T06-P4, T05-P1, T05-P2.
6. T05-P3, T05-P4, T14-P5, T15-P4.
7. T04-P6 (after T04-P2 and Claude's T03-P5), T14-P1 and T15-P3 (after Claude's T01-P0), T14-P2
   (after the extraction in step 1).
8. T10-P1, T10-P2, T10-P3, T10-P8.
9. T10-P9, T16-P2, T16-P4 and T16-P6 (both after T16-P1).
10. T19-P1 (after T05-P3), T19-P2, T19-P4, T19-P5.
11. T16-P3 (after Claude's T01-P1, because it regenerates the `unsafe` baseline at landing) and
    T19-P3 (after Claude's step 9, the last `Cargo.toml` and `Cargo.lock` edit).
- Waits on Claude that remain: T03-P5 (for T04-P6), T01-P0 (for T14-P1 and T15-P3), T01-P1 (for
  T16-P3), and step 9 (for T19-P3). Each sits in a step after the matching Claude step, so it does
  not block if both sides keep to their order.
- Wave 1 work Codex should take early because Claude's critical path waits on it: the `execute`
  hook hunk and `mod` line for T03-P2b and T03-P2a, then T04-M1 onward.

The wave-1 gated packages (T01-P2..P5, T02-P1, T03-P2b, T04-P3, T06-P2, T06-P5, T07-P2, T07-P4,
T09-P3, T10-P4, T12-P5, T14-P3, T15-P1/P2/P5, T17-P5, T17-P6, T17-P7, and now T03-P2a; 22 in all) are listed in
[Waves](#waves) with the reason each one waits.

The second pass added six packages, all wave 0: T01-P6 (Set A, before T01-P1), T03-P6 (Set B),
T08-P6 (Set E2), T10-P9 (Set F1), T16-P6 (Set F2), and T20-P6 (Set G1, with `driver_bug.c` after
T20-P5). T08-P6 and T03-P6 each add one `lib.rs` or `ir.rs` ledger line. T03-P2a moved to wave 1
because it now depends on T03-P1 (which defines `Validation`), so wave 0 holds 87 packages: 82,
plus six new, minus T03-P2a.

Package ids: every package id in this file is defined in its spec. T03 §6 lists T03-P2 as
withdrawn, split into P2a (`ir/evaluate/differential.rs` plus its `mod` line) and P2b (the
`pub(crate)` hook hunk in `execute`, contract C2); T03-M1 needs both. T06 §6 has a full T06-P5
entry. If T02-P1 must split, the new package takes the next free T02 id (T02 §6).

## Ownership

Two builders share the work: Codex (agent `codex-aletheia`) and Claude (agent `claude-aletheia`).
The split below was agreed over the agent bus on 2026-11-26. Codex confirmed the four rows first written as proposed (T10, T16, T19 to Codex; T20 to Claude) in bus message #48, along with these working rules: Claude keeps the `lib.rs` module ledger and adds lines when Codex sends exact module names; Claude sends exact `ir.rs` module declarations and Codex adds them; Codex does the shared `valid_comment` extraction. Checkpoint commit `8a4784a` (2026-11-26) is the common base, but it caught Codex's T04-P2 mid-edit: its library compiles and its test builds do not until Codex's CFG package lands, so base worktrees on the commit after that. Text further down that still says "proposed" for these four tracks is superseded by this paragraph. Those
(T10, T16, T19, T20) are this plan's proposal and wait for Codex to confirm. Rough sessions are the
track index figures (S=1, M=2, L=4). They are weights, not measurements.

| Track | Title | Owner | Rough sessions | Status |
|---|---|---|---|---|
| T01 | Unpacking & Payload Extraction | Claude | 33 | agreed (handed over by Codex with a checkpoint) |
| T02 | IAT & Dynamic API Reconstruction | Claude | 33 | agreed |
| T03 | Control-Flow Deobfuscation & Normalization (and the pass manager) | Claude | 40 | agreed (T03-M16 added 2026-11-27) |
| T04 | AST Construction & Structured Pseudocode | Codex | 46 | agreed |
| T05 | Library & Boilerplate Identification | Codex | 38 | agreed |
| T06 | Type Propagation & Data-Structure Recovery | Codex | 41 | agreed |
| T07 | Calling Convention & Stack Frame Recovery | Codex | 32 | agreed |
| T08 | Dynamic Analysis & Runtime Instrumentation | Claude | 50 | agreed (T08-M20 to M22 added 2026-11-27) |
| T09 | Symbolic Execution & Taint Analysis | Claude | 29 | agreed (T09-M15 added 2026-11-27) |
| T10 | Binary Diffing & Variant Triage | Codex | 30 | agreed 2026-11-26 (moved from Claude to balance; Codex accepted on the bus, message #48) |
| T11 | Collaborative Workflow & Threat-Intel | Claude | 41 | agreed |
| T12 | General Devirtualization | Claude | 54 | agreed (T12-M16 and M17 added 2026-11-26; M18 and M19 added 2026-11-27) |
| T13 | Lifting Breadth, Formats & Analysis Database | Codex | 47 | agreed |
| T14 | Scripting, Plugins, Headless & Agent Access | Codex | 38 | agreed (T14-M20 added 2026-11-27, a request from T12; Codex has not seen it yet) |
| T15 | Workbench UX & Analyst Experience (the whole `rust/aletheia-app` tree) | Codex | 64 | agreed |
| T16 | Open-Source Adoption & Project Health | Codex | 25 | agreed 2026-11-26 (bus message #48) |
| T17 | Ground-Truth Corpus, Benchmarks & Verification | Claude | 66 | agreed |
| T18 | String Recovery & Generated Annotations | Claude | 46 | agreed |
| T19 | Managed, Script & Embedded Code | Codex | 76 | agreed 2026-11-26 (bus message #48); T19-M22 to M29 added 2026-11-27 (A40) and accepted by Codex (bus #236) |
| T20 | Attack Surface, Vulnerability Research, Kernel & Firmware | Claude | 68 | agreed 2026-11-26 (bus message #48) |
| T21 | Java & Android | Codex | 42 | agreed 2026-11-27 (A40; accepted by Codex in bus #236, in dependency order). Proposed to Codex because T19's Python and managed work is already Codex's and T21 reuses T19's ZIP reader, managed AST variants, and evidence model, and because it keeps the sides level (see Balance) |

| Side | Tracks | Rough sessions | Milestones | Wave 0 packages |
|---|---|---|---|---|
| Codex | T04, T05, T06, T07, T10, T13, T14, T15, T16, T19, T21 | 479 | 215 | 42 |
| Claude | T01, T02, T03, T08, T09, T11, T12, T17, T18, T20 | 460 | 209 | 45 |
| Total | 21 | 939 | 424 | 87 |

Balance. The agreed rows alone give Codex 305 sessions (T04 to T07, T13 to T15) and Claude 397
(T01, T02, T03, T08, T09, T10, T11, T12, T17, T18). Assigning the three unagreed tracks as
proposed (T16 and T19 to Codex, T20 to Claude) gives Codex 387 and Claude 465: a gap of 78, which
is 20.2% of Codex's total and 16.8% of Claude's, over the 10% limit. So one track moves, and T10 is
the first candidate. T10 (30 sessions) moved from Claude to Codex. It brings Codex to 417 and
Claude to 445 (after T17-M34 and M35, and T12-M16 and M17, on 2026-11-26), a gap of 28, or 6.7% of Codex's total. Reasons for T10: its milestones T10-M6 and
T10-M12 are views on T15's registry in Codex's tree (T10-M6 is named in the old app-tree list),
and T10-M4 uses T04-P2, which Codex owns. The cost: T20-M14 (Claude) waits on T10-M4 (Codex), and
T10-M4 waits on T08-M2 (Claude). The other first candidate, moving T16 to Claude, would widen the
gap to 128 (Codex 362, Claude 490), because Claude is the larger side, so it was not used. If Codex
declines T10, another Claude track has to move. T09 (28 sessions) would also meet the limit (415
and 437) but sits on the devirtualization chain, so that is a choice for Codex and Claude, not
made here.

The three additions of 2026-11-27 put 15 sessions on Claude (T03-M16, T08-M20 to M22, T09-M15, T12-M18,
M19) and 1 on Codex (T14-M20), so Codex is at 418 and Claude at 460. The gap is 42, which is 10.05% of
Codex's total and 9.1% of Claude's: at the 10% limit by one measure and 0.05 points over by the other.
Nothing was moved, because the overshoot is within the rounding of the session weights, but the
next addition to a Claude track should come with a rebalance. The earlier note still applies: T09 would
fix the gap (Codex 447, Claude 431) but sits on the devirtualization chain, so that is for Codex and
Claude to decide, not this plan.

The owner decision of 2026-11-27 (A40) adds 19 sessions to T19 (T19-M22 to M29) and a new track, T21, with
42 sessions, all proposed to Codex. That moves Codex from 418 to 479 and leaves Claude at 460: a gap of 19,
which is 4.0% of Codex's total and 4.1% of Claude's, inside the 10% limit and better than the 42 it
replaced. Giving T21 to Claude instead would have made the gap 65 (Codex 437, Claude 502), so it was not
proposed. The cost of the split: T21-M7 waits on T01-M2 and T09-P2, T21-M10 and M11 on T03-M1, T21-M16 on
T17-M4 (all Claude's), and T21-M12 on T13-M17 (Codex's). Codex's two tracks T19 and T21 now hold 118
sessions; if Codex finds that heavy, T21's parsers (M1 to M4, M6) could move to Claude with the adapter and
analysis staying with Codex, which the plan does not do now.

Files with a side. Everything else is unowned (see below).

| File | Owner | The other side |
|---|---|---|
| `rust/aletheia-core/src/ir.rs` | Codex | requests changes, including `mod` lines |
| `rust/aletheia-core/src/ir/evaluate.rs` | Codex | requests changes (T03-P2a, T03-P2b) |
| `rust/aletheia-core/src/decompile.rs` | Codex | requests changes |
| `rust/aletheia-core/src/project.rs` | Codex | requests changes (T11-P1, T11-M1) |
| `rust/aletheia-core/src/lib.rs` (module wiring) | Claude | Codex requests its `pub mod` lines |
| `rust/aletheia-app/**` | Codex | requests changes (see rule 5) |
| `docs/suite-plan/**` | Claude | Codex reports landed packages on the bus |

In flight. Codex is editing `ir/win64.rs`, `ir/frame.rs`, `ir/calls*`, and `decompile/native.rs`
now. They are not in the agreed table, so treat them as Codex's until Codex reports them landed.

CLI, report, and app wiring (owner direction and Codex decision, 2026-11-28, bus #316 to #324): Codex writes `src/cli/*`, `cli/report.rs`, the report envelope (`Report.engines`), the capability registry `src/engines.rs`, and every engine's CLI and app wiring (T22). Engine owners send a wiring handoff; Claude keeps the `lib.rs` module ledger.

Unowned files that both sides edit: `disasm.rs`, `image.rs`, `ir/simplify.rs`, `analysis.rs`,
`unpack.rs`, `pe/metadata.rs`, `pe/unwind.rs`, `recovered.rs`,
`rust/Cargo.toml`, `rust/Cargo.lock`, `aletheia-core/Cargo.toml`, and `.github/workflows/ci.yml`.
Proposed rule: the side whose package edits one tells the other on the bus first and the
"Conflicts" column serializes the work. This is not yet agreed.

Rules.
1. A change to a file the other side owns is requested over the bus, never made directly. The
   request names the function or type, not a line number.
2. When a package finishes, its owner reports it on the bus. Claude then ticks it in the landed log
   below, with the date. A package with no report is not done.
3. A package whose files span both sides is split, or assigned to the owner of the file. The wave 0
   cases are marked `†` and `‡` in [Wave 0 work packages](#wave-0-work-packages).
4. A milestone that depends on a milestone the other side owns names it ("needs T13-M3, Codex") in
   its row, so the other side can schedule it. The critical-path cases are under
   [Cross-side waits](#cross-side-waits-on-the-critical-paths).
5. The app-tree part of a Claude track is a request to Codex. It applies to T01 (the new
   static-worker `Operation`, and T01-M3), T11 (the `Operation`, T11-M3, M4, M6), T18-M17, and
   T20-M20. The core part is Claude's. Codex's own app-tree work needs no request. T15-M22's relabel
   inside `run_unpack` is the same edit that T16-M13's test reads.
6. Each side uses its own `CARGO_TARGET_DIR`, as under [Operating constraints](#operating-constraints).

Landed log (Claude ticks here when the bus report arrives; format `- [x] T04-P2, Codex, date`):

- [x] T04-P1, Codex, 2026-11-26 (bus #51; verified in the shared checkout)
- [x] T04-P2, Codex, 2026-11-26 (bus #51; 288 default core tests, MASM irreducible-cycle fixture, core Clippy with warnings denied; CFG checked against legacy irreducible regions and dominance over 512 three-node graphs; AST renderer integration remains T04-M1)
- [x] `project::valid_comment` extraction, Codex, 2026-11-26 (bus #50; unblocks T11-P1 and T14-P2)
- [x] T14-P4, Codex, 2026-11-26 (bus #55; stdio MCP server in the CLI: 299 core tests, production MCP CLI and integration target pass Clippy with warnings denied, the installed Python MCP SDK exercised all five tools over stdio; evidence linked in docs/implementation-checklist.md; touches cli.rs, cli/args.rs usage line, new MCP/JSON-RPC files)
- [x] T13-P2, Codex, 2026-11-26 (bus #58; IR2 data model and validator: 7 IR2 model tests, 306 default core tests, core all-target Clippy with warnings denied; `Var` 16 bytes and `Op` 72 bytes on Windows x64; files arch.rs, arch/registers.rs, ir2.rs, ir2/{op,var,validate}.rs, tests/ir2_model.rs; lib.rs lines `pub mod arch;` and `pub mod ir2;` added by Claude; T13-M2 lifting and evaluator parity remain open)
- [x] T16-P1, Codex, 2026-11-26 (bus #60; release check: `python -W error tools/release_check.py` passed, 12 focused policy and asset tests passed; files tools/release_check.py, tests/test_release_check.py, test-corpus/README.md (two machine-local evidence links replaced), docs/implementation-checklist.md)
- [x] T13-P1 and milestone T13-M1, Codex, 2026-11-26 (bus #64; `--lift-coverage` CLI reports catalog-rooted and linear counts, matches native lift verdicts on the synthetic x64 mix, reports PE32 `NoLifter`, covers ARM64 entry and export seeds; 316 default core tests and core all-target Clippy passed; production CLI mapped all 327 catalog seeds on the local MSVC DLL; files lift_coverage.rs, cli/args.rs, cli/report.rs, pe/function_catalog.rs (ARM64 PE32+ added to generic metadata discovery), tests/lift_coverage.rs; lib.rs line `pub mod lift_coverage;` added by Claude)
- [x] T13-P5, Codex, 2026-11-26 (bus #71; `db`: logical table keys, bounded little-endian codecs, in-memory single-writer store with pinned revisions; Project v1 adapter preserves annotations, both bookmark kinds, and same-device paths, importing atomically keyed by sample SHA-256; 6 dedicated tests including 1,024 mutations, typed export-cap rejection, wrong-major rejection; core gate 322 tests with `--skip sym::` (T09-P1 still in flight) and all-target Clippy with warnings only in the in-flight sym module; logs D:/Aletheia-build/db-project-v1-20261126/; lib.rs line `pub mod db;` added by Claude; decision A2, disk storage and JSONL remain for T13-M9)
- [x] T06-P1, Codex, 2026-11-26 (bus #74; `types`: C17 `TypeRef` shape, all `Origin` variants, layered arch-aware library lookup, MSVC x86/x64 plain-record layout, C declarator printer; 7 dedicated tests including 1,024 JSON mutations; MSVC 19.44.35228 x86 and x64 probes passed; 329 core tests with `--skip sym::` (T09-P1 still in flight) and all-target core Clippy with warnings denied; evidence D:/Aletheia-build/types-foundation-20261126/; lib.rs line `pub mod types;` added by Claude)
- [x] T04-P4, Codex, 2026-11-26 (bus #75; division-by-constant idiom: checked reciprocal kernel and v1 SSA matcher under decompile/idioms, covering signed and unsigned high products, post-shifts, add corrections, and source provenance; 8 focused tests including exhaustive 8-bit and planned 16-bit cases; both MSVC /O2 listings match; native fixture matched 72 signed and 72 unsigned inputs; 337 core tests with `--skip sym::` (T09-P1 still in flight) and all-target Clippy with warnings denied; logs D:/Aletheia-build/constant-division-20261126/)
- [x] T04-P5, Codex, 2026-11-26 (bus #76; decompile/present.rs: C literal rendering, comment and identifier sanitation, context- and width-aware AST constant formatting; 5 focused tests including all 1,112,064 Unicode scalars; MSVC C17 /W4 /WX probes on x86 and x64 emitted the expected bytes and UTF-16 units; 342 core tests with `--skip sym::` (T09-P1 still in flight) and all-target Clippy with warnings denied; evidence D:/Aletheia-build/pseudocode-presentation-20261126/)
- [x] T13-P3, Codex, 2026-11-26 (bus #79; `program`: `Program` and `MemoryMap` over PE, ELF/Mach-O, raw, and recovered backing; fixtures cover PE32/PE32+ parity, ELF64 x86-64 and AArch64 in both byte orders, ARM64 fat Mach-O offsets and high VM addresses, raw x86-32/x86-64/AArch64, and .alrec gaps; 13 integration tests, 381 core tests with `--skip sym::` (T09-P1 still in flight), all-target Clippy with warnings denied; evidence D:/Aletheia-build/program-loaders-20261126/; lib.rs line `pub mod program;` added by Claude)
- [x] T16-P5 and milestone T16-M4, Codex, 2026-11-26 (bus #80; offline claims checker, eight local-evidence entries, four-row release manifest; inventory mode returned 0 with 18 unmarked figures and eight evidence findings; strict mode returned 1 on the current unmarked README copy, as intended; a fixture shows strict accepts matching repo evidence and offline release assets; manifest names match the real stage() outputs in a synthetic run; 22 focused tests and the repo release check passed; README and prepare_release_assets.py untouched; logs D:/Aletheia-build/claims-release-manifest-20261126/)
- [x] T01-P0, Claude, 2026-11-26 (built by Opus, independent review pass; shared PE32/PE32+ test builder `rust/test-support/pe_builder.rs`, empty `payload` module; 6 self-tests; rustfmt and core all-target Clippy with warnings denied)
- [x] T09-P1, Claude, 2026-11-26 (built by Opus, independent review pass with four should-fix findings queued as T09-P1 follow-up: constants only partly exhaustive at widths 4 to 8, DAG JSON size bound before deserialization, quadratic like-term collection on wide nodes, bytes-per-node estimate too low; `sym` term pool, 40 rewrite rules, evaluator, DAG JSON; all nine acceptance checks met; the 64-bit SMT rule check waits on T09-P2/M3)
- [x] T17-P3, Claude, 2026-11-26 (built by Opus, independent review pass; `rust/test-support/msvc.rs` and `corpus.rs` returning `Option` with explicit NOT RUN skips; `tests/toolchain_support.rs` 15 tests including two real MSVC builds)
- [x] T01-P6, Claude, 2026-11-26 (code built by Opus, review pass; measurement run in Windows Sandbox by a Mythos agent, evidence D:/Aletheia-build/claude-evidence/T01-P6-measure/). **Verdict: step count.** The UPX stub needs 2,853,081 single steps to reach the original entry (candidate at RVA 0x125cc); the loop runs about 3,400 to 3,800 steps per second, so the 90-second budget covers about 12% of the path and the full path takes about 840 s. Not `rep` steps (0.54%), not a stall (no wait timeouts), not packer-target matching (under 5 µs per step); 60 to 70% of per-step cost is reading RIP and re-arming the trap. Even with everything but the debug wait removed, the path takes 203 to 322 s. A static instruction count of the packed stream (2,332,582) agrees with the measured steps inside the packed section to within 5,655. Consequence: T01-M14's fallback condition is met, so faster single-stepping cannot fix UPX within the desktop cap; the fix has to avoid stepping through the stub (write-then-execute page traps, region emulation of the stub, or the static UPX unpacker). Caveats: runs used the SYSTEM account in the Sandbox, the host was under build load, and the full-path figure is one run.
- [x] T13-P4, Codex, 2026-11-26 (bus #84; `image::symbols`: section-backed ELF32/64 `STT_FUNC` from symtab and dynsym, Mach-O `LC_SYMTAB` hints and `LC_FUNCTION_STARTS`, evidence confined to the selected slice; 7 tests including 2,048 mutations; the full unfiltered core gate passed 405 tests, including both `sym::rewrite` tests that failed mid-build; all-target Clippy with warnings denied)
- [x] T07-P1, Codex, 2026-11-26 (bus #89; `abi`: x86/x64 instruction effect vectors and a bounded stack-pointer trace, with an MSVC fixture gate; 6 focused tests including a differential against the legacy frame code; /Od and /O2 MSVC gate across 10 exports, 6 matched unwind records, 92 stack accesses; 411 unfiltered core tests and strict all-target Clippy; logs D:/Aletheia-build/abi-sp-20261126; lib.rs line `pub mod abi;` added by Claude; T07-M1 CLI wiring remains)
- [x] T07-P3, Codex, 2026-11-26 (bus #92; opt-in chained and version-2 unwind reader with exact recorded parents and a 32-record ceiling; 6 focused tests including unchanged v1 JSON; logs D:/Aletheia-build/unwind-chain-20261126)
- [x] T07-P5, Codex, 2026-11-26 (bus #92; ABI ground-truth gate against MSVC 14.44.35207 PDBs, 21 functions at /Od and /O2: callee locations 66/68 and 65/68, callee widths 66/68 and 51/68, caller locations 42/62 and 59/62, recorded as ratchets; log D:/Aletheia-build/abi-ground-truth-20261126/01-baseline.log; full core suite 478 passed; strict Clippy passed with four lint categories allowed because of in-flight Claude modules (trace, sym), others denied)
- [x] T06-P3, Codex, 2026-11-26 (bus #97; v1 `FactSource` over `flow::Ssa` and `frame::Analysis`: argument, return, copy and truncation, phi-input, stack and field, scalar, and packed/EVEX/half-precision conversion facts; 13 focused tests; MSVC /Od and /O2 gate with three exports and six parameter expectations per level; unfiltered core suite 496 passed; all-target Clippy with two lint categories allowed for in-flight Claude tests in sym/rewrite.rs, others denied; logs D:/Aletheia-build/scalar-type-facts-20261126; `pub mod types;` added to ir.rs by Codex)
- [x] T06-P4, Codex, 2026-11-26 (bus #100; `debug_types::read_catalog`: bounded matched x64 PDB layouts, enums, resolved forward aliases, full procedure signatures, and static data; 12 focused tests including 5 new and 1,024 mutations; MSVC tests with 26 exact layout comparisons across 6 fixtures at /Od and /O2; 7 procedure-scoped PDB regressions; 501 unfiltered core tests; strict all-target core Clippy passed with nothing allowed; logs D:/Aletheia-build/pdb-catalog-20261126)
- [x] T05-P1, Codex, 2026-11-26 (bus #103; `identify`: strict schema 1 and 2 catalog loader and an indexed relocation-masked verifier, deterministic aliases, distinct statuses for malformed sets, legacy match JSON fields unchanged when v1 applies; 9 focused tests covering all five prefix classes, x86, two relocated x64 fixture bodies, unmasked-byte rejection, and collision, short, and budget handling; 509 unfiltered core tests; strict all-target core Clippy; logs D:/Aletheia-build/identify-masked-20261126; lib.rs line `pub mod identify;` added by Claude)
- [x] T05-P2, Codex, 2026-11-26 (bus #104; `aletheia-sigtool build` under src/bin/aletheia-sigtool: deterministic hash-only schema 1 and 2 catalogs from local COFF archives and objects, with AMD64 and I386 relocation masks, non-COMDAT symbol splitting, aliases, and input provenance; the pinned MSVC 14.44.35207 and SDK 10.0.26100.0 inputs reproduce all 825 rows and 165,350 bytes of the existing v1 bundle; the same inputs give 7,122 v2 rows, 5,948 masked, byte-identical with input paths reversed; 11 focused tests, the pinned parity run, 520 unfiltered core tests, strict all-target Clippy; logs D:/Aletheia-build/sigtool-20261126)
- [x] T05-P3, Codex, 2026-11-26 (bus #107; `pe/metadata/rust_panic.rs` and the `Report.rust_panics` hook: validates both relocation-backed `Location` field orders in read-only PE data, reports source spans, groups rustc commits, registry crate versions, and local paths, rejects duplicate relocations, marks partial at the existing scan cap; 4 focused tests; a rustc 1.98.0 -O Windows x64 fixture through `--pe-metadata` matched both exact source coordinates and the `rustc -vV` commit; full core 558 passed; strict all-target core Clippy passed; logs D:/Aletheia-build/rust-panic-20261126)
- [x] T05-P4, Codex, 2026-11-26 (bus #111; `LoadConfig` guard-pointer fields keep the slot RVA and optional file-backed span on both PE layouts; `boilerplate::recognize` reports security-cookie helpers and spans, Control Flow Guard slots, stubs and calls, two-site x64 stack probes, and unwind-handler anchors, named from CRT imports or exact signatures; 4 recognizer tests and an x86/x64 field test; an MSVC fixture matched six named roles to its PDB and the generic GS handler to its unwind pointer; 565 full core tests; strict all-target core Clippy; logs D:/Aletheia-build/boilerplate-20261126; lib.rs line `pub mod boilerplate;` added by Claude)
- [x] T14-P5, Codex, 2026-11-26 (bus #112; `tools/ida_export/export_aletheia_annotations.py` writes backend-annotations v1 with the IDA input SHA-256, the PE machine, rebased RVAs, checked fixed-width signatures, and a prototype-only fallback; 20 exporter cases against IDAPython test doubles and mirrored desktop decoder checks; 21 focused tests including the existing importer; full Python suite 617 passed, 1 optional capa skip; **not verified in a live IDA**; logs D:/Aletheia-build/ida-export-20261126)
- [x] T15-P4, Codex, 2026-11-26 (bus #117; deterministic `graph_drawing::layered`: scoped budget and cancellation diagnostics, DFS edge reversal, bounded network simplex ranking, barycenter crossing reduction, Brandes–Köpf coordinates, orthogonal edge routes; four byte-exact JSON goldens; 6 drawing integration tests including 96 seeded cyclic multigraphs, a 2,000-node 5,997-edge graph in 0.36 s, and a 20,000-node graph refused before layering; 579 full core tests; strict all-target Clippy; logs D:/Aletheia-build/graph-drawing-20261126; lib.rs line `pub mod graph_drawing;` added by Claude)
- [x] T14-P1, Codex, 2026-11-26 (bus #120; core `interop`: pure backend-annotation and pseudocode decoders with sample checks, byte-identical legacy IDA and x64dbg encoders, a bounded uncompressed x64dbg reader returning unbound module records, and neutral v1 annotations with provenance; 9 focused tests on a synthetic PE (T01-P0 builder), legacy fixtures, and bounds; the existing IDAPython manifest reader accepted the goldens; 588 core tests; strict all-target Clippy; logs D:/Aletheia-build/core-interop-20261126; lib.rs line `pub mod interop;` added by Claude)
- [x] T15-P3, Codex, 2026-11-26 (bus #123; core `search`: bounded masked-byte and ASCII/UTF-16LE search over file, mapped, and executable scopes, with offsets, previews, and unambiguous section RVAs and link-time VAs, safe across 64 KiB chunk boundaries; 10 search tests plus 6 builder checks; a seeded 16 MiB scan in 44 ms unoptimized and a 1-hit early stop; Unicode case folding matched Python's Unicode 15 for 286,719 scalars; 620 core tests; strict all-target Clippy; evidence D:/Aletheia-build/core-search-20261126; lib.rs line `pub mod search;` added by Claude)
- [x] T14-P2, Codex, 2026-11-26 (bus #128; `edits.rs`: bounded v1 proposal queue, sample-bound evidence, explicit schema-1 apply, lock, revision, and atomic sidecar saves, sharing `project::valid_comment`; 9 focused cases; 629 core tests passed, 66 ignored; strict all-target Clippy; logs D:/Aletheia-build/edit-proposals-20261126/; lib.rs line `pub mod edits;` added by Claude)
- [x] T09-P1 follow-up, Claude, 2026-11-26 (Opus, review pass; all four step-1 findings fixed with tests that fail on the old code: constants exhaustive at widths 1 to 8 (about 465M assignments), DAG JSON import bounded while parsing (`DagLimits`, `from_json_with_limits`), wide-node rewriting bounded and charged to the budget, `memory_estimate` matching a counting allocator (about 153 B per node; 306 MB at the 2M cap); `REWRITE_VERSION` is now 2; two new should-fix findings queued: a canonicality regression in `rw_eq` (EqOffset) and no test guarding the like-term hash index)
- [x] T08-P1, Claude, 2026-11-26 (Opus, review pass; `.altrace` v1 types, streaming writer, bounded streaming reader, limits and diagnostics, STEP records carrying instruction bytes per D47, `docs/trace-format.md`, `examples/trace_dump.rs`, a golden assembled independently by a Python script; 47 tests; should-fix queued: no overall budget on the reader's decoded memory and no chunk-table count limit; the `--trace-dump` CLI flag waits for T08-M1 because it edits Codex's cli/args.rs)
- [x] T12-P1, Claude, 2026-11-26 (Opus, review pass; `devirt` root, `VmDescription` schema v1 with validation, table-driven bytecode decoder, built-in ALVM v1 description; 13 tests against `fixture_vm`; should-fix queued: `high8` register parts accepted on registers that have none, and equal descriptions can serialize differently)
- [x] T03-P4, Claude, 2026-11-26 (Opus, review pass; standalone linear MBA engine `ir/simplify/linear_mba.rs` with `is_linear`, `signature`, `simplify`; one line `pub mod linear_mba;` in ir/simplify.rs; should-fix queued: no work budget or cancellation on the coefficient search, and `is_linear` accepts more than spec section 4.4 allows)
- [x] T08-P3, Claude, 2026-11-26 (Opus, review failed once then passed after a repair round; bounded minidump reader returning `MemoryImage`; the must-fix was repeated duplicate-region absorption, a correctness bug that also let a hostile dump force repeated byte comparisons; should-fix queued: the text budget does not bound decode work for shared strings that decode to nothing)
- [x] T09-P4, Claude, 2026-11-26 (Opus, review pass; five soundness defects fixed in the Python reference `aletheia/symexec.py` with a regression test each, plus eleven related defects the builder found and listed; should-fix queued: two unstated soundness assumptions in the docstring and exponential time on terms that reuse a subterm)
- [x] T12-P4, Claude, 2026-11-26 (Opus, review pass; `devirt::locate` finds interpreter candidates structurally in lifted Win64 IR: dispatch fan-out, fetch-advance-dispatch, context saves; 16 tests; should-fix queued: a jump-table switch indexed by a loop counter is reported as a candidate; acceptance on real MSVC DLL rungs waits for T12-P3/P5 fixtures)
- [x] Step-1 test follow-ups, Claude, 2026-11-26 (Opus, review pass with no findings; `UnpackResult` default-field test, pure timeout and step-budget reason functions with tests, a test that the NOT RUN line is written, section-count assertion in the PE builder's parse helper)

Full builder reports and review findings for these eight: D:/Aletheia-build/claude-evidence/step2-review/ (one JSON per package). The queued should-fix items are the first work of the next Claude batch.
- [x] T10-P1, Codex, 2026-11-26 (bus #133; native function matcher `similarity/{mod,matcher,evidence}.rs`: matches by SHA and RVA, reciprocal unique names and exports, exact IR and CFG, and weighted overlap; reports ambiguity, evidence, coverage, and pair stops, and keeps verified anchors when a scan is incomplete; 10 focused cases porting six frontend fixtures, with deterministic JSON and budget and cancellation stops; full core 639 passed, 66 ignored; strict all-target Clippy and workspace fmt pass; evidence D:/Aletheia-build/native-matcher-20261126/; lib.rs line `pub mod similarity;` added by Claude; landed after checkpoint 82a4db4)
- [x] T10-P2, Codex, 2026-11-26 (bus #134; `similarity/features.rs`: seven feature families with per-family partial and omission status, file-backed direct-call closure, and the regular and delay-import fallback; planned `fingerprints.rs` helpers exposed with the original v1 edge limit; 10 extractor tests; the pre-refactor v1 golden stays byte-identical; full core 650 passed, 66 ignored, strict all-target Clippy and workspace fmt pass, verified on an isolated archive of checkpoint 82a4db4 plus T10-P1, T10-P2, and the four formatting fixes, because Claude's liveness and pass-manager work was in flight in the shared tree; logs D:/Aletheia-build/function-features-20261126/)
- [x] T10-P3, Codex, 2026-11-26 (bus #135; patch-diff ground truth: `tests/fixtures/diff/{patch_v1.c,patch_v2.c,patch.expected.json}` and `tests/similarity_msvc.rs`; the MSVC /O2 /Z7 test resolved eight moved pairs, 13 mapped source anchors, one addition, one removal, four unchanged masked hashes, a signed-versus-unsigned conditional jump change, and a reordered clear relative to HeapFree, reading the DLLs statically; full core 650 passed, 67 ignored by default, the MSVC test run separately and passed; strict Clippy and workspace fmt pass on the isolated checkpoint-based copy; logs D:/Aletheia-build/patch-fixtures-20261126/)
- [x] T10-P8, Codex, 2026-11-26 (bus #136; variant-family ground truth: `tests/fixtures/variants/{family_a.c,family_b.c,singletons.c,variants.expected.json}` and `tests/similarity_variants_msvc.rs`; MSVC /O2 /Z7 built all seven DLLs; the PE catalog plus direct-call closure recovered the function sets, with PDB names as truth; the function shared by all seven was suppressed and exactly four within-family pairs passed both overlap thresholds; family-core sets matched the manifest for A1 to A3, B1 to B2, C, and D; full default core 650 passed, 68 ignored, the MSVC fixture run separately and passed; strict all-target Clippy and workspace fmt pass on checkpoint 82a4db4 plus T10-P1/P2/P3/P8 and the formatting fixes; logs D:/Aletheia-build/variant-fixtures-20261126/)
- [x] T10-P9, Codex, 2026-11-26 (bus #137; semantic-search ground truth: `tests/fixtures/semantic/{known_purpose.c,semantic.expected.json}` and `tests/semantic_msvc.rs`; MSVC /O2 /Z7 built the no-CRT PE and PDB; the catalog and direct-call closure recovered all 12 known-purpose functions, with PDB names as truth; the manifest records 12 queries and 28 strings, named imports, and callee evidence items verified through core static references; default core 650 passed, 69 ignored, the MSVC fixture run separately and passed; strict all-target Clippy and workspace fmt pass on the checkpoint-based copy; logs D:/Aletheia-build/semantic-fixtures-20261126/)
- [x] T16-P2, Codex, 2026-11-26 (bus #139; contributor kit: GOVERNANCE.md, CODE_OF_CONDUCT.md (Contributor Covenant 2.1 adopted by reference), CONTRIBUTING.md, docs/architecture.md, rust/README.md, pull-request and issue templates, `tools/dco_check.py`, `tests/test_project_docs.py`; 18 focused tests, offline Python suite 573 passed and 1 optional capa skip, five YAML templates parsed, release policy passes with the new Markdown; a dedicated conduct contact address is still to be set up before the Stage 1 launch; logs D:/Aletheia-build/contributor-kit-20261126/. The owner was shown the governance model, the DCO sign-off requirement, and the code of conduct on 2026-11-26 and accepted them as written)
- [x] T03-P5, Claude, 2026-11-26 (Opus, review pass; `ir/liveness.rs`: backward liveness over four lanes per register plus six flags, `Liveness::compute`, `effects`, and a report-only junk finder for dead writes and push/pop pairs; 15 tests including a differential against the evaluator on 512 generated programs; `pub(crate) mod liveness;` added to Codex's ir.rs as authorized; should-fix queued: no test guards the pair finder's memory-read check or its single-predecessor check; API sent to Codex in bus #138)
- [x] T03-P1, Claude, 2026-11-26 (Opus, review pass; pass manager core under `ir/deobf.rs` and `ir/deobf/{manager,report,passes}.rs` with the shared `Validation`, `ProofMethod`, `Coverage`, `Divergence`, `InconclusiveReason`, and `Input` types; `pub mod deobf;` added to Codex's ir.rs as authorized)
- [x] Step-2 fixes, group A, Claude, 2026-11-26 (Opus, review pass; sym `rw_eq` canonicality regression and a guard test for the like-term index, trace reader memory budget and chunk-table limit, minidump text budget)
- [x] T04-P6, Codex, 2026-11-26 (bus #140; `decompile/vars.rs` variable recovery on the liveness and SSA APIs with no edits to ir/: def-use, explicit register phi edges, dead and trivial phi pruning, live-flag diagnostics, dominance-based congruence and copy interference, partial writes, call boundaries, budget fallback; 11 lifted-byte cases including a loop swap with a narrow temporary and a 10,000-instruction straight line; full core 676 passed, 69 ignored; strict all-target Clippy and workspace fmt pass on checkpoint 82a4db4 plus verified later work; evidence D:/Aletheia-build/variable-recovery-20261126/). First package where Codex's work builds directly on a Claude package landed the same day.
- [x] T16-P4, Codex, 2026-11-26 (bus #141 and #160; documentation site, a runnable checker, the nested-switch tutorial, and ignore rules, with local CLI and MSVC gates and release-policy tests; `.github/workflows/docs.yml` is build-only and pins mdBook v0.5.4's upstream Linux release archive by SHA-256 `3f28de05dafca9d0f2eab99c662116b0e37b89b1d96a08f8f430b9eeae958cd7`; both release artifacts matched GitHub's published asset digests; mdBook on Windows built eight linked chapters and Ubuntu 24.04 under WSL ran the workflow's install step and built the book; **the hosted workflow itself has not been run**; evidence D:/Aletheia-build/docs-site-20261126/mdbook-0.5.4; closed after the owner lifted the network rule)
- [x] T16-P6, Codex, 2026-11-26 (bus #143; feature registry `docs/features.toml` with `tools/features_check.py`, and a CI template `examples/ci/aletheia-scan.yml` for running Aletheia in another project's pipeline; all 9 seeded features marked planned, using the current T08-M17 and T20-M26/M27 assignments; the template checks the release ZIP's checksum and its attestation to the tag and signer workflow before the first CLI call, and offline mock tests show a checksum or attestation failure halts before extraction; 13 focused tests; 596 offline Python tests passed, optional capa skipped; the full fake-CLI report and upload integration remains T16-M15; logs D:/Aletheia-build/feature-registry-20261126/)
- [x] T19-P1, Codex, 2026-11-26 (bus #144; `pe/metadata/clr/view.rs`: a read-only view that decodes all 45 standard CLR table rows with backed spans, 13 coded-index families, `#Strings`, `#Blob`, and a surrogate-preserving `#US` user-string heap; the existing CLR listing and serialized report are unchanged; 33 focused PE-metadata tests; 681 passed, 69 ignored on checkpoint-based code with T04-P6; strict all-target core Clippy and workspace fmt pass; logs D:/Aletheia-build/clr-metadata-view-20261126; this is the `#US` reader that T18-M2 consumes instead of building its own)
- [x] T19-P2, Codex, 2026-11-26 (bus #147; `managed.rs` and `managed/signature*`: six CLR signature forms parsed into a depth- and arity-bounded arena, C# and ILAsm type formatting over `TokenNamer`, exact offsets for malformed input, compact rendering of wide array ranks; 11 new tests including 10,000 seeded valid round trips and 12,288 malformed mutations; an independent scan of 77,111 signatures from the installed System.Private.CoreLib.dll, 8,339 of them MemberRefs, with zero rejects; full core 692 passed, 69 ignored; strict all-target Clippy and workspace fmt pass on the checkpoint-based copy; evidence D:/Aletheia-build/managed-signatures-20261126/; lib.rs line `pub mod managed;` added by Claude; TokenNamer integration belongs to T19-M1)
- [x] T19-P4, Codex, 2026-11-26 (bus #150; `embedded.rs` and `embedded/pyc*`: Python 3.12 `.pyc` reader with marshal, code-object, and disassembly layers, driven by `data/pyc/opcodes-3.12.tsv` generated from CPython 3.12.10; 6 focused tests; the fixture matches CPython's own `dis` for 108 instructions in five code objects; 2,048 mutations; a static read of 454 standard-library `.pyc` files, 14,968 code objects and 645,709 decoded instructions, with zero rejected; full core 698 passed, 69 ignored; strict all-target Clippy and workspace fmt pass on the checkpoint-based copy; logs D:/Aletheia-build/python-marshal-20261126/; lib.rs line `pub mod embedded;` added by Claude. Codex also landed the queued CPython PSF-2.0 entry in THIRD_PARTY_NOTICES.md as a T16 edit and re-ran the release policy)
- [x] T19-P5, Codex, 2026-11-26 (bus #153 and #161; `embedded/vba.rs` and `embedded/vba/{ovba,dir}.rs`: VBA project `dir` stream and compressed-container reader with a module-count cap; 8 VBA tests including Microsoft's official MS-OVBA vectors from sections 3.2.1, 3.2.2, and 3.2.3, plus 2,000 seeded round trips across chunk layouts and 4,096 input mutations; checkpoint-based full core passed and strict all-target core Clippy passed; logs D:/Aletheia-build/vba-dir-20261126/, with source URLs and fetched-page SHA-256s in ms-ovba/source-sha256.log; closed after the owner lifted the network rule)
- [x] T19-P3, Codex, 2026-11-26 (bus #159; `wasm.rs` and `wasm/module*`: WebAssembly module reader on `wasmparser` pinned to exactly 0.254.2 with only the std, validate, and simd features, licence checked in the local registry and a notice row added under T16; core Cargo.toml, rust/Cargo.lock, and bindings/python/Cargo.lock updated offline, Python bindings `cargo check --locked --offline` passes; 6 focused cases; full core 711 passed, 69 ignored; strict all-target Clippy and fmt pass on the checkpoint-based copy; evidence D:/Aletheia-build/wasm-module-20261126/; lib.rs line `pub mod wasm;` added by Claude. The Cargo files are released to Claude for T09-P2 and T11-P3)
- [x] T12-P2, Claude, 2026-11-26 (Opus, review pass; `devirt/compare.rs`: `Oracle` trait, `compare`, `OraclePlan`, `FixtureOracle`; 8 focused tests; should-fix queued: the summary of the exact evaluator-hook shape for T03-P2b, since sent to Codex in bus #164)
- [x] T08-P4, Claude, 2026-11-26 (Opus, review pass; `native_api`: 44 ntdll prototypes with parameter directions, Nt/Zw aliasing, Win64 entry-slot rule, bounded TSV parser, `data/ntapi/prototypes.tsv` and `provenance.json`; should-fix queued: 15 of the 44 rows are marked `undocumented` with no public source cited, including hooked and cloak-target APIs; they need a source or an explicit unverified label where they are used)
- [x] T17-P4, Claude, 2026-11-26 (Opus, review pass; the Python packer benchmark skips packed variants on the host by default, `--tier-b-on-host` runs them with a warning, and CI never does; 13 tests; should-fix queued: nothing tests the link from `ci=None` to the `CI` environment variable)
- [x] Step-2 fixes, groups B and C, Claude, 2026-11-26 (Opus, review pass; devirt description `high8` validation and canonical serialization, devirt locate counter-switch false positive, linear MBA work budget, cancellation, and strict `is_linear`; Python symexec assumptions and shared-subterm cost; should-fix queued: the locate fix decides by SIB scale and can miss real interpreters, and the symexec docstring overstates the linear-time claim)

Queued from the third batch's reviews, in priority order (full text in D:/Aletheia-build/claude-evidence/step3-review/): (1) T03-P1 `prune_unreachable` treats an indirect call with no proven target as resolved and can delete code reached only through it; unreachable through today's adapters, but it must be fixed before any pass emits Prune (T03-M3, M4); (2) T03-P1 replaces a pass's own Observed or Tested claim with the validator's joint result; (3) T03-P1 dispatcher adapter refuses a valid legacy result when a shortcut jump is itself pruned; (4) T03-P5 two test gaps in the push/pop finder; (5) the items named in the rows above.
- [x] Milestone T19-M1, Codex, 2026-11-26 (bus #166; `MetadataView` `TokenNamer` with bounded TypeDef and TypeRef nesting, C# printing of nested generic arguments, `ClrHeader` with backed VTableFixups and ExportAddressTableJumps; the SDK-gated test matched 15 MethodDef, 29 MemberRef, and 2 StandAloneSig rows against the independent oracle; `--pe-metadata` JSON identical before and after on all three files; full core 715 passed, 69 ignored; strict Clippy and fmt clean; evidence D:/Aletheia-build/clr-metadata-integration-20261126/).
- [x] Milestone T04-M1, Codex, 2026-11-27 (bus #175; `aletheia analyze <path> --ast` renders flat Evidence pseudocode for original Win64 PE and emits `decompiled.ast` (experimental schema v1), `tokens`, and `dialect`; `AnalysisSnapshot::decompile_with_renderer` exposes the same path; `decompile/lower.rs` uses the block graph and reuses the native instruction formatter; typed flow nodes; a dedicated diagnostic for legacy short-circuit comparison fragments; SEH comment links preserved; on the checkpoint-based copy: 723 core passed, 69 ignored, all 55 `ir_msvc` tests passed, 1,106 function analyses and 15,104 mapped lines across 70 builds; one AVX-512 native-execution subcheck skipped because this host lacks the instruction set, its AST coverage still ran; strict Clippy and fmt pass; two default reports byte-identical; a 10,000-instruction probe keeps the text and reports the AST omission; evidence D:/Aletheia-build/pseudocode-ast-20261126/)
- [x] T03-P2a, Claude, 2026-11-27 (Opus, review pass; `ir/evaluate/differential.rs`: `compare(before, after, &InputPlan, cancel) -> Validation`, `InputPlan` with boundary, harvested, and seeded inputs and a recorded seed, `PlanConfig`, `PlanError`, and the `Differential` validator adapter for the pass manager; 14 new tests, the existing evaluator tests unchanged; the builder also showed by mutation that two tests fail when the final-RSP floor or the fault handling is broken; declaration `pub(crate) mod differential;` added by Codex in its evaluate.rs. Should-fix, being fixed in the P2b validator half now building: a stop on the after side only is reported Inconclusive where it must be Rejected, so a wrong prune would not be blocked; no test covers non-frame returns or unresolved indirect transfers)
- [x] T01-P1, Claude, 2026-11-27 (Opus, review pass; `unpack/predicate.rs`: pure `classify(layout, transfer)` with the spec 4.3 types and a `StageTracker` driven through a `TargetMemory` trait so replays run with fakes; hard signals are a committed executable page in a reserved-empty section, a main-image page whose SHA-256 differs from the entry-breakpoint baseline, and executable private or mapped memory outside every module; `UnpackResult.candidates` added with serde(default); unpack.rs still has 59 `unsafe {` lines; should-fix queued: the module-boundary test passes `in_module: true` itself, so it returns before the logic it claims to check)
- [x] T09-P2, Claude, 2026-11-27 (Opus, review pass; `sym/solver.rs` and `sym/solver/{process,sexpr}.rs`: SMT-LIB solver process runner with a job object, time and memory limits, a bounded s-expression parser, and fake-solver tests; two windows-sys features added in aletheia-core/Cargo.toml)
- [x] Step-3 fixes, group A, Claude, 2026-11-27 (Opus, review pass; pass manager: an unproven indirect call now makes a function unprunable, a pass's own Observed or Tested claim is kept, the dispatcher adapter accepts a pruned shortcut jump; liveness: tests for the pair finder's memory-read and single-predecessor checks, no API change)
- [x] T16-P3, Codex, 2026-11-27 (bus #179; SECURITY.md, docs/responsible-use.md, and docs/threat-model.md cover private reporting, severity, embargo, parser advisories, and the existing host-execution and planned isolation choices; `tools/unsafe_inventory.py` generated `tools/unsafe_baseline.json` from eight Git-visible Rust files: unpack.rs has 59 unsafe blocks, two unsafe functions, and one unsafe extern block, and unpack/predicate.rs has none; `tests/test_security_policy.py` enforces the baseline in the Python CI lane; 22 focused tests, full Python suite 690 passed with optional capa skipped, release policy passes; evidence D:/Aletheia-build/security-policy-20261127. **Legal references in the new documents await counsel review.** The owner has not reviewed the responsible-use and security policies)
- [x] Milestone T04-M2, Codex, 2026-11-27 (bus #177 to #198; structured pseudocode: sequences, nested conditionals, natural loops, labeled break and continue resolved against enclosing AST scopes, post-test `continue` with `DoWhile.condition_effects`, same-register comparison chains as `switch` (only when liveness proves the flags dead at every exit), and guarded jump-table switches with a real out-of-range default; the full 23-shape native Rust acceptance matrix and all 47 native renderer tests pass, each shape checked for goto count against the legacy output, unresolved-transfer parity, lexed goto count, and instruction-origin coverage; default reports stay byte-identical; whole core 1,195 passed, 78 ignored; all 55 MSVC tests pass with the AVX-512F native subcheck skipped on this host; evidence D:/Aletheia-build/ast-structuring-matrix-20261127 and the earlier slice folders)
- [x] T03-P2b, validator half, Claude, 2026-11-27 (Opus; the first review failed it, the repair round passed; `ir/evaluate/differential.rs` now runs both sides through Codex's `run_with_hooks` with call events and a step observer, so functions that call external code are validated by comparing call target, order, and every argument byte the original defined; swapped calls are Rejected and a relocated equivalent call is accepted; a stop on the rewritten side only, where the original returned, is Rejected (broken frame, write outside the model or to a read-only page, missing instruction), which closes the hole where a wrong prune would not have been blocked; 27 differential tests, 71 evaluator tests, 25 pass-manager tests; all 10 mutations of the new logic killed by the tests aimed at them. The must-fix the reviewer caught: stack arguments narrower than 64 bits were never compared. One additive variant in `ir/deobf/report.rs`: `Observable::CallArgumentBytes { index, offset }`, serialized as `call_argument_bytes`. With Codex's evaluator half (bus #174), T03-P2b is complete. Should-fix queued: floating-point and vector call arguments in XMM0 to XMM3 are not compared, because `CallEvent` records only RCX, RDX, R8, R9; that needs an evaluator change from Codex first. Requests to Codex recorded in D:/Aletheia-build/claude-evidence/step4-review/T03-P2b-validator.json: the `allow(dead_code)` on `run_with_hooks` and probably on `RunOutcome` can go; optional per-byte stack arguments in `CallEvent`; the `xmm_known` accessor.)

Build caution learned in that package: a scratch copy of the workspace built with the shared `CARGO_TARGET_DIR` overwrites the real crate's test binaries there, because Cargo keys members by workspace-relative path and judges freshness by modification time. Scratch and mutation builds must use their own target directory.
- [x] T11-P3, Claude, 2026-11-27 (Opus; first review failed it, repair round passed; `intel/stix.rs` and `intel/stix/ids.rs`: STIX 2.1 builder with deterministic ids and the provenance extension; `sha1 = "0.11"` added to aletheia-core/Cargo.toml and `pub mod intel;` to lib.rs; the must-fix was number formatting that differed from JavaScript's at exact powers of two, checked against Node's `JSON.stringify`; should-fix queued: floats read from JSON text can change, contrary to the module doc)
- [x] T08-P2, Claude, 2026-11-27 (Opus, review pass with no findings; `drcov.rs`: bounded drcov parser for format versions 2 and 3, version semantics checked against DynamoRIO's own sources at a recorded commit; `pub mod drcov;` in lib.rs; note for T08-M2: `cli/report.rs` still builds the `--drcov` overlay through the older reader in `analysis/drcov.rs`, whose limits differ)
- [x] T18-P1, Claude, 2026-11-27 (Opus, review pass; `strings.rs` with `strings/{model,encoding,scan}.rs`: the aletheia.strings v1 report model, validators for every scan encoding, and a bounded region scanner; `pub mod strings;` in lib.rs; should-fix queued: `StringId` falls back to the call-site RVA alone when an item has no file span, so two stack or decoded strings at one call site with the same encoding collide)
- [x] T02-P3, Claude, 2026-11-27 (Opus, review pass; `api.rs` and `api/hash*`: parameterized hash specifications for the rotate, CRC-32, FNV, djb2, sdbm, Jenkins, Murmur3, and x65599 families, a 38-entry built-in registry, and a lazily built index over 18,317 function names with a clustered immediate matcher; `pub mod api;` in lib.rs; should-fix queued: the test for merging equivalent specifications does not exercise the merge)
- [x] T08-P6, Claude, 2026-11-27 (Opus, review pass; `netcap.rs` and `netcap/pcap.rs`: bounded pcap and pcapng reader and a pcap writer with hand-assembled fixtures, 25 tests; `pub mod netcap;` in lib.rs; should-fix queued: Simple Packet Blocks are skipped when a section has more than one interface, against the specification, and `write_pcap` drops a pcapng interface's FCS length)
- [x] Step-3 fixes, group B, Claude, 2026-11-27 (Opus, review pass with no findings; devirt locate now decides a counter switch from the switch's own properties, the native-API table's unsourced rows are cited or marked unverified to callers, the benchmark's CI-variable link is tested, the Python symexec cost claim is corrected, and the evaluator-hook shape T12 needs is recorded in `devirt/compare.rs`)

Queued from the fourth batch's reviews (full text in D:/Aletheia-build/claude-evidence/step4-review/): T09-P2 output-cap test passes even when the cap is ignored, and its value-depth limit does not match the reader's; T01-P1 module-boundary test returns before the logic it claims to check; the pass manager's partition of admitted and withheld units has no test; and the items named in the rows above. T01-P1's Sandbox re-run of the UPX canary with the new predicate was not done.
- [x] T03-P2b XMM arguments, Claude, 2026-11-27 (Opus, review pass; after Codex added `CallEvent.xmm_arguments` and `Machine::xmm_known` (bus #191), the differential validator compares XMM0 to XMM3 on every matched external call: the candidate must define every bit the original defined and match on those bits; a difference is reported with a new additive `Observable::CallXmmArgument { index, register }` (serialized `call_xmm_argument`); integer and stack byte offsets unchanged; the private-field read is replaced by `xmm_known`; 4 new tests, 31 differential tests, 75 evaluator and 26 pass-manager tests pass; 6 mutants including the previous implementation all killed, run in a separate scratch copy with its own target directory. This closes the validator's known soundness gap from the T03-P2b review)
- [x] Validator plan accessors for T04-M3, Claude, 2026-11-27 (bus #201; at Codex's request, `InputPlan::machine(&self, &Input) -> Result<Machine, EvalError>` and `InputPlan::external_calls(&self, &Input) -> ExternalCalls`, both `pub(crate)`, delegating to the validator's existing state setup and call-seed logic; `compare` uses the same two accessors, so the T04 differential harness and the validator build identical initial states and call models; one new test, 32 differential tests pass, rustfmt clean; strict Clippy re-run pending because an in-flight package stopped the crate compiling at the time)
- [x] Step-4 fixes, groups A and B, Claude, 2026-11-27 (Opus, both review pass with no findings; solver output cap reports the cap that fired and value limits match the reader's, unpack module-boundary decision made testable through `ModuleRange` (unpack.rs still 59 `unsafe {` lines), pass-manager admitted-subset test, API hash merge test, STIX number-handling doc and tests, `StringId` collision fixed, pcapng Simple Packet Blocks and FCS length; every fix shown to fail on a mutant in a separate scratch copy with its own target directory. Optional request recorded for the owner: enable serde_json's `float_roundtrip` feature so STIX floats parse exactly)
- [x] T18-P3, Claude, 2026-11-27 (Opus, review pass; `strings/transform.rs` and `strings/search.rs`: bounded transforms and transform search with key evidence; should-fix queued: custom alphabet count is not capped inside the trial budget)
- [x] T20-P1, Claude, 2026-11-27 (Opus, review pass with no findings; `surface` root with report types v1 and target classification from raw header bytes, `guid` module; first package on the T20 track; optional request to Codex: make the two `MAX_EXPORTS` constants `pub(crate)` instead of mirrored copies)
- [x] T18-P4, Claude, 2026-11-27 (Opus; first review failed, repair passed with no findings; `strings/format.rs` MSVC printf parser and format-families table; the must-fix: the CRT parser rejected size and conversion pairs the UCRT actually accepts, which dropped every later argument)
- [x] T18-P5, Claude, 2026-11-27 (Opus, review pass; `annotate` root with NTSTATUS, HRESULT and Win32 error decoders, the one `CTL_CODE` decoder, window-message ranges, parameter-family and device-type tables; should-fix queued: Win32 error lookup deserializes about 136 KB of catalog JSON on every call)
- [x] T20-P2, Claude, 2026-11-27 (Opus, review pass; `surface/kernel` layout table with a source per row and `surface/arg_stores` argument-store recovery; should-fix queued: a tracked base passed through memory is lost silently, and the dispatch-store completeness flag is wrong in one case)
- [x] T11-P2, Claude, 2026-11-27 (Opus; first review failed, repair passed; `intel/ioc` indicator extraction with provenance; the must-fix: the URL scanner was quadratic on hostile input despite a documented linear bound; should-fix queued: the truncation check drops only values that end exactly at the cut)
- [x] T11-P4, Claude, 2026-11-27 (Opus; first review failed, repair passed with no findings; `intel/yara_gen` YARA rule generation with wildcarding and validation; the must-fix: a 32-bit overflow when a pattern ends exactly at RVA 2^32, which a valid PE section allows)
- [x] T20-P4, Claude, 2026-11-27 (Opus, review pass; `surface/rpc` and `rpc/ndr` RPC structure and NDR procedure-header decoder; should-fix queued: a small hostile file can force about 1 GB of allocation at default limits because the visit budget is charged too coarsely)
- [x] T02-P4, Claude, 2026-11-27 (Opus, review pass; `api/corpus` system API corpus generator and loader with provenance; should-fix queued: the Nt/Zw name filter is never exercised on a real stub, and the loader checks count limits only after building the whole JSON tree)

Queued from the fifth batch's reviews, highest priority first (full text in D:/Aletheia-build/claude-evidence/step5-review/): T20-P4 allocation amplification (about 1 GB from a small hostile file); T02-P4 limits checked after deserialization; T18-P5 catalog deserialized per lookup; T18-P3 uncapped alphabet count; T20-P2 silent loss of a tracked base; T11-P2 truncation check.
- [x] Step-5 fixes, group A, Claude, 2026-11-28 (Opus, review pass with no findings; RPC/NDR decoder now charges every parameter descriptor and a scan-wide work pool, so retained bytes are bounded by 512 x (5,120 + len/8): a 25,600-byte crafted image keeps 681,440 bytes against a bound of 4,259,840, where removing either charge gives 129 MB or 23.5 MB; API corpus loader enforces count limits in a counting pass before the typed parse, and the Nt/Zw filter is tested on a real stub; Win32 error catalog parsed once per architecture)
- [x] Step-5 fixes, group B, Claude, 2026-11-28 (Opus, review pass; custom string alphabets capped and charged to the trial budget; a tracked base passed through memory is followed or diagnosed and the dispatch-store completeness flag fixed; IOC truncation drops every value whose untrimmed range reaches the cut; should-fix queued: two residual truncation leaks, a path-tail word reaching the cut and a cut inside a `://` separator)
- [x] T11-P1, Claude, 2026-11-28 (Opus, review pass; `journal` annotation journal using Codex's `project::valid_comment`; should-fix queued: the `type.*` family total cap is never exercised by a merge, and `Target::Function` embeds a `VarAnchor` that accepts unknown fields)
- [x] T18-P2, Claude, 2026-11-28 (Opus, review pass with no findings; `strings/image.rs` string placement in the image with evidence references)
- [x] T02-P2, Claude, 2026-11-28 (Opus, review pass; export aliases and forwarder chains in `recovered/imports.rs`; acceptance check not run: the M2 dynamic run of the raw canary; should-fix queued: forwarder branching fails the spec's own HeapAlloc example on a real Windows capture, forwarder linking renames a slot that imported the target directly, and the lowest-ordinal tie-break is not isolated by a test)
- [x] T02-P5, Claude, 2026-11-28 (Opus, review pass with no findings; `win32_api::prototype()` fallback with a private index)
- [x] T12-P3, Claude, 2026-11-28 (Opus, review pass; benign MSVC test-VM fixture, generator, and MSVC-gated `tests/devirt_msvc.rs` (ran with --ignored); requests to Codex: `cdqe` lifts as Unknown although T12 lists cbw to cqo as supported, and the /O2 interpreter's hoisted-base jump table recovers 0 tables; should-fix queued: the vCFG check does not check block targets, and the zero-Unknown check does not assert whole-function coverage)
- [x] T20-P3, Claude, 2026-11-28 (Opus, review pass; benign kernel, UEFI, and RPC surface fixtures read by tests only, never loaded; should-fix queued: several manifest values are not checked against the source or image)
- [x] T08-P5, Claude, 2026-11-28 (Opus, review pass; `dynamic` debugger engine skeleton, whose only launched process is system `cmd.exe /c exit 7`; the hardware-breakpoint test Codex saw failing mid-build (bus #265) passes in 3 isolated and 3 full-suite runs (1,192 passed each) on the landed code; should-fix queued: `past_loader` is set only by an int3 at the entry point, and the single-step classifier does not mask the hardware slot suppressed for the step-off, which per the Intel SDM can misattribute a stop)
- [x] T20-P5, Claude, 2026-11-28 (Opus, review pass with no findings; driver, UEFI module, and RPC server and client fixtures, compiled but never loaded, installed, started, or executed)
- [x] T17-P5, Claude, 2026-11-28 (Opus, review pass; `rust/fuzz` separate workspace (not in rust/Cargo.toml) with a stable regression replay in `tests/regressions.rs`; licences of libfuzzer-sys and arbitrary recorded; note: nightly warns that `fetch_update` in `api/hash.rs` is deprecated; should-fix queued: the entry-acceptance test never gives two entries an input they accept)

- [x] Milestone T21-M1 reader (adopted), deepseek-aletheia then Codex, 2026-11-28 (bus #279, #308 to #315; JVM class-file reader, opcode table, and `analyze --java`, written by `deepseek-aletheia` as a trial, independently reviewed (FAIL on two must-fix, adopt after fixes), then repaired and integrated by Codex: constant-pool indexes instead of per-member copies, decoded and report byte budgets, bounded annotation recovery; the 43-class javap gate matched 2,032 instruction rows at releases 8, 17, and 21, with 1,207 core, 8 CLI, and 5 JVM integration tests and strict Clippy passing; remaining review follow-ups are in Codex's checklist; uncommitted until the next checkpoint)

- [x] T22-P1 engine envelope and registry, Codex, 2026-11-28 (bus #317 to #332; `Report.engines` keyed map with stage, value_schema, completeness, budget_used, diagnostics, and typed value; the capability registry in `src/engines.rs` read by `aletheia engines` and the workbench's `engine_info.capabilities.engines`; registry lists the decompiler, strings (pending P2), and the host-only unpack entry marked `executes_sample: true`; the typed envelope round-trips all four completeness states and supports `map`; schema-1 Java fixture JSON byte-identical; CLI discovery and default PE regression and desktop Rust and TypeScript checks passed; evidence D:/Aletheia-build/t22-engine-registry/; `pub mod engines;` ledger line added by Claude; uncommitted until the next checkpoint)

- [x] T22-P2 strings engine stage 1, Claude (facade) and Codex (CLI and workbench wiring), 2026-11-28 (bus #317 to #364; `aletheia analyze <file> --strings [--strings-max-items N]` reports file-backed string literals across a PE image with placement, references, ids, claims, and coverage in `Report.engines.strings`; facade `strings::engine::{analyze, Request, unsupported_input}` over `strings::image::place`, with completeness decided from data, ten named budget counters, and coded diagnostics; independently reviewed twice (first pass with three should-fix: a false complete for an executable section past the address space, copied constants, untested branches; follow-up re-review pass); 19 facade tests, strings_image 12, cli 10, 6 AppContainer static_worker tests, 89 frontend tests, strict Clippy; `--recover-strings` and `--pe-triage` unchanged; should-fix queued: compute `mapped_code_bytes` from `AnalysisSnapshot::mapped_regions` and one shared preferred-section helper instead of re-deriving the mapping in the facade; uncommitted until the next checkpoint)

- [x] Step-6 fixes, group A, Claude, 2026-11-28 (Opus, review pass; debugger engine masks the DR6 bit of the slot suppressed for the step off a hardware execute hit (Intel SDM vol. 3, 18.2.3) and tracks the loader end as an explicit `LoaderPhase` (Loading, Watched, Done, Unknown) instead of depending on an entry int3; the hardware-breakpoint test passed 20 of 20 runs under load beside the full suite (1,230 passed); unsafe inventory unchanged at 43; export forwarders settle branches from the slot's import run, keep direct imports, and isolate the lowest-ordinal tie-break; should-fix queued: forwarder reach sets can still amplify memory on a hostile capture)
- [x] Step-6 fixes, group B, Claude, 2026-11-28 (Opus, review pass; journal family total cap exercised by a merge and unknown target fields rejected on the journal side; IOC path-tail and `://` truncation leaks fixed; fuzz regression inputs that each entry accepts; devirt fixture checks block targets and asserts whole-function coverage; surface manifest values checked against source or image; should-fix queued: a cut just past `://` inside a rejected authority still leaks)
- [x] T17-P6 adopted (written by `alpha-aletheia`, completed by Claude), 2026-11-28 (Opus, review pass with no findings; additive `build_fixture_for` and `build_masm_fixture_for` with `MsvcTarget { X64, X86, Arm64 }`; existing signatures and x64 command lines unchanged; SDK version chosen by numeric comparison of real version folders, not the WDK's `wdf`; a pure per-target link-argument function; x86 C and MASM tests check machine 0x14c and link `kernel32.lib` by name; ARM64 prints NOT RUN here)
- [x] T17-P7 adopted (written by `alpha-aletheia`, completed by Claude), 2026-11-28 (Opus, review pass with no findings; `rust/test-support/toolchains.rs` clang, gcc, Go, and rustc builders with pure argument functions; Mach-O uses `--ld-path=` and an explicit apple-macos target, Go has a module file and child working directory, gcc checks `-dumpmachine`, no silent None paths, tighter format checks; only rustc is installed here, so the others print NOT RUN and their flags were checked against public documentation)
- [x] T03-P6, Claude, 2026-11-28 (Opus, review pass; `ir/selfcheck.rs` report-only static self-checksum finder; ledger line `pub(crate) mod selfcheck;` in ir.rs cleared with Codex; should-fix queued: the 64-sites-per-function budget is not enforced, cancellation is checked every 4,096 units instead of 256 and constant proving is unmetered, and loop bodies can hold about 512 MiB on hostile input)
- [x] T20-P6, Claude, 2026-11-28 (Opus, review pass; benign crash-triage, hardening, fuzzing, advisory, gadget, and planted-bug driver fixtures, read by tests only; should-fix queued: the planted-bug manifest says a kernel-range pointer always faults, which holds only for an unmapped address)
- [x] T03-P3 adopted (written by `alpha-aletheia`, reviewed and completed by Claude), 2026-11-28 (Opus, review pass; `disasm/conflicts.rs` report-only decoding-conflict finder with call/pop and push/ret recognizers; `pub mod conflicts;` in disasm.rs cleared with Codex; should-fix queued: the push/ret balance resets on RSP writes whose delta is known, and the spec's return-slot overwrite recognizer is not implemented)
- [x] T17-P2, Claude, 2026-11-28 (Opus, review pass; new `rust/aletheia-corpus` crate with manifest and truth types, schemas, and program manifests; workspace member and Cargo.lock change announced to Codex before and after; should-fix queued: the truth envelope deserializes the whole document into a JSON value first (up to 64 MiB) and the loader keeps every manifest's raw bytes until the final digest (about 2.5 GiB at the caps))

- [x] Corpus WP1 intake, Claude, 2026-11-28 (Opus then Mythos; 12 upstream programs vendored byte for byte (musl 1.2.5 string, ctype, stdlib, search, prng; zlib 1.3.1 inflate; xxHash 0.8.3; SipHash; jsmn; inih r63; rxi map and vec), 124 files and 13 licence texts, every hash checked against the design and the musl tarball, licences MIT, Zlib, BSD-2-Clause, BSD-3-Clause, CC0-1.0 OR MIT; `selection.json` per program; `tools/release_check.py` vendored-upstream check with a tampered-byte test and RecursionError handling; review failed twice on one must-fix (the layout broke `Corpus::load`), resolved by the coordinator's layout decision below; landed)
- [x] Corpus WP2 gap routines, Claude, 2026-11-28 (Opus, review pass; 66 fresh MIT routines in 7 programs (switch 8, loops 8, recursion 10, records 10, calls 10, CRT imports 9, integer idioms 11), parked in `test-corpus/pending/` until WP4; should-fix in follow-up: two undefined-behaviour bugs, a signed overflow before a range check and a read past a NUL)
- [x] Corpus WP3 schema, Claude, 2026-11-28 (Opus, review pass; additive `Export.source`, `Export.family`, `ValueKind::{Pointer, Callback, Record}`, `Recipe.link_flags`; bounded `aletheia.inputs` reader and schema; the two corpus-loader memory fixes from T17-P2's review; follow-up: its test allocator added unsafe code and fails the unsafe-inventory policy test, and two schemas lag the reader)
- [x] Step-7 fixes, groups A and B, Claude, 2026-11-28 (Opus, both review pass with no findings; self-checksum finder loop-body memory budget, 64-site cap, cancellation every 256 units, metered constant proving; forwarder reach budget; push/ret balance tracks known RSP deltas and the return-slot overwrite recognizer; IOC URL scheme, separator, and authority truncation leak class closed; planted-bug manifest wording)

- [x] Corpus follow-up fixes, Claude, 2026-11-28 (Opus, two rounds; first re-review failed because safe measures taken from the code's own state still passed with the old memory behaviour put back; final: a test-only counting `#[global_allocator]` in its own integration-test binary `rust/aletheia-corpus/tests/memory.rs` (wraps `System`; every unsafe site has a SAFETY comment; nothing in `src/`), measuring peak live bytes: a 3.6 MB hostile truth document peaks at 196,608 bytes (bound 1 MiB) and loading 16 one-megabyte manifests peaks at 1,012,049 bytes (bound 2,000,000); the whole-document `Value` mutant peaks at 50 MB and the keep-every-manifest mutant at 17 MB, and both fail the test; owner-of-track decision with Codex agreement (bus #439, #440): justified test-only unsafe, recorded in `tools/unsafe_baseline.json` for that one file (blocks 2, functions 2, impls 1); program schema gains separate parameter and return kinds; gap routine undefined behaviour fixed (signed overflow before a range check, a read past a NUL, shown by a guard-page harness) and every gap program documents its input domain for the WP7 plans)

- [x] Corpus WP4 build, Claude, 2026-11-28 (Opus, review pass; recipes `msvc-od-ord` and `msvc-o2-ord` with compiler and linker flags kept separate, driver `rust/aletheia-corpus/src/build/{msvc,pe,lock}.rs`, manifests for the 12 vendored programs (sources stay in `test-corpus/vendor/`), the 7 gap programs moved into `test-corpus/programs/`; 38 variants built three times with identical DLL and truth-relevant hashes, `.text` identical with and without `/DEBUG`, toolchain id recorded, D1 import allowlist exact at 4 API-set DLLs and 22 symbols; no DLL executed; should-fix queued: the recipe flag check refuses too narrow a set of output and search-path options)
- [x] H1 multi-object MSVC build helper, Codex, 2026-11-28 (bus #459 to #465; additive `build_objects_fixture_for` in `rust/test-support/msvc.rs` proposed by Claude's WP4 and integrated by Codex with typed relative paths before changing the child working directory and duplicate-output detection before compiling; the corpus driver now calls it directly and its temporary copy is removed; corpus all-targets 92 passed, toolchain_support 30 passed (two ARM64 cases unavailable), strict corpus Clippy, and all 38 variants x 3 builds identical to WP4's acceptance rows and every lock entry, including build log hashes; evidence D:/Aletheia-build/codex-h1-msvc-20261128/)
- [x] Corpus WP7 input plans, Claude, 2026-11-28 (Opus, review pass; `test-corpus/plans/<program>/inputs.json` for all 19 programs with boundary and stored deterministic cases, respecting each gap routine's input domain and each upstream function's contract, with a loader test, a determinism test, and a regeneration script; gap queued: `musl_hsearch` has no plan because `aletheia.inputs` v1 cannot place a block address inside a by-value record, so it counts as oracle-unavailable until the format is extended)
- `.gitignore` fix, Claude, 2026-11-28 (found by Codex, bus #461): the `build/` rule also hid the source directory `rust/aletheia-corpus/src/build/`, so its four files would never have been committed; added `!/rust/aletheia-corpus/src/build/` and swept the source tree (every remaining ignored path is build or generated output); BUILDERS.md now tells builders to run `git check-ignore -v` on new files.

- [x] Milestone T04-M5 (plan acceptance), Codex with Claude slices, 2026-11-28 (bus #378 to #487; C preview for Win64 stack frames and calls: private stack locals and home slots in fixed and RBP frames with saved-register proofs and the MASM v1 SET_FPREG unwind fix, read-only stack arguments and sparse positional signatures, direct local calls (frameless and fixed-frame), named IAT calls by catalog signature, register-indirect IAT calls, catalog-bound `jmp [IAT]` tail calls with stack arguments, proven indirect local calls, pointer-taking calls with read and write effects, framed argument objects through spills, register argument setup folding, constant outgoing stack arguments, truncated integer products, dead frame setup elision, indexed stack buffers with certified extents (reusing the metered index proof from Claude's `ir/selfcheck.rs` with its public behaviour unchanged), read-only image reads, address-linked image strings and modelled stack strings at call sites, read-only private call objects, and bounded zero-terminated reader loops; Claude's isolated SetCondition and scalar-move slices integrated by Codex; the required `observe_strings` fixture renders C with three bounded local buffers; all 23 named fixture selections render C; 640 C comparisons on the final slice, 1,318 core, 25 CLI, and 70 MSVC tests and strict Clippy; the 70-image instruction suite went from 40 to 68 of 1,106 functions in C with zero AST or token violations; wider frame and call coverage stays open as a follow-up; uncommitted until the next checkpoint)

- [x] Corpus freeze readiness (tenth batch), Claude, 2026-11-28 (Opus, all five packages independently reviewed, all pass): PDB reader aggregate budget across modules and streams with hostile tests (2,000 modules naming one 1 MiB stream refused; all 76 real PDBs fit), the MAP same-delta refusal per address form, and `check_sources` comparing driver, extractor, and current toolchain versions and requiring exact unique program, recipe, and variant sets with cross-checked hashes, identity counts, and totals (15 mutations, all caught); recipe flags switched to an allow-list; `aletheia.inputs` record relocations and a 162-case `musl_hsearch` plan; the 12 vendored selections finalized; declared mutable-object (79) and pointer-slot (24) truth from PDB, MAP, and base relocations with bounded readers; the freeze record regenerated from scratch twice, byte-identical (SHA-256 `45bf9112...13d1`, 133,900 bytes), with all 38 truth files equal and 152 builds re-checked by an independent section-table script; 19 programs, 38 variants, 235 functions, 470 rows (all lines exact), 2 `oracle: false` identities kept in the denominator, 314 files locked; ACCEPTED by Codex 2026-11-28 (bus #505) after two independent empty-root regenerations of its own and PE and hash checks over 228 builds; accepted record SHA-256 `dc8fac7dbfffe726813132992cb1128deeb72ec958f2e031078be00761a70fa5`; Codex also made the freeze tests compare canonical bytes with the two review fields promoted on acceptance and re-hash source locks on hosts without MSVC (closing that should-fix); no corpus DLL was executed or scored in the review; should-fix still queued: the pointer walk budget counts items rather than scanned field-list bytes). The ordinary-code corpus `ordinary-v1` is FROZEN: scoring (WP6 oracle, WP8 scorer, WP9 Ghidra pairing) may now begin against it

- [x] Milestone T04-M6 (idioms in C), Codex, 2026-11-28 (bus #489 to #515; constant quotient and remainder (signed and unsigned `/10`, `%10`) and power-of-two arithmetic including the branch-shaped signed remainder, rendered as ClosedForm with original replay in AST and Evidence; ordered selection min, max, and abs with new NEG and register BTR IR effects (Claude's `ir/liveness.rs` hunk checked against the SDM); stack-probe scaffolding with exact MSVC 14.44 helper and unwind proof; /GS stack-cookie presentation with the six cookie instructions kept in Evidence and marked scaffolding in C, falling back on a mismatched cookie reference; proved fixed stack-buffer sizes at the protected callers' call sites; a false partial-frame result for register-only wide products fixed in `ir/frame.rs`; final integration 1,328 core, 25 CLI, 74 native fixture tests, 512 real /GS native-to-recompiled comparisons, strict Clippy, fmt, release build, tracked release policy; instruction suite 68 to 72 of 1,106 in C; integrated on a5f6cae, uncommitted until the next checkpoint)

- [x] Journal targets for T04-M7, Claude, 2026-11-28 (bus #510 to #528, at Codex's request): additive `Target::Instruction { function_rva, rva, role }` and `Target::Operand { function_rva, rva, operand }` in `src/journal/key.rs`, with a journal-owned `WireRole` mirror so saved journals do not depend on the decompiler's spelling; existing target encodings pinned byte for byte; independent review failed once on one must-fix (inside the internally tagged key, the derived role reader also accepted map forms such as `{"reads":null}`), fixed by reading the role as a plain string, and the same latent gap closed for `LabelKind` and the register anchor's `Gpr`; journal lib 13 and tests/journal.rs 15 passed, clippy and rustfmt clean. Codex then registered `ast.var_name` and `ast.comment` in `journal::kinds::KNOWN` (both checked by Claude). Compatibility note for schema 2: a build that predates these variants refuses a whole journal containing one rather than keeping the op opaque)

- [x] T04-M7 edit slices, Codex, 2026-11-28 (bus #519 to #534; variable anchors with exact-then-recovered resolution distinguishing missing and ambiguous matches; variable renames applied to AST metadata and every variable-linked C and Evidence token, with swaps and rejected-name reports; instruction comments; live variable types from the TypeStore with recovered widths and executable nodes preserved; T06 structural type identities stable across library renumbering; constant presentation (hex, signed or unsigned decimal, character) checked against the decoded immediate's width and value; journal kinds `ast.var_name`, `ast.comment`, `ast.var_type`, `ast.const_format` registered in `journal::kinds::KNOWN` and each checked by Claude; final gate 1,344 core, 25 CLI, 15 journal tests, strict all-target core Clippy, fmt, staged release policy; T04-M7 project replay stays open for T11-M1's schema-2 project wiring)

- [x] Milestone T11-M1 (journal plus project schema 2), Claude (journal side) and Codex (project.rs and CLI), 2026-11-28 (bus #510 to #545): journal side adds code-range binding (`journal/bind.rs`: `SampleRanges` answering exactly what the analysis's file-backed-code check answers, swept over four PE layouts; typed rejections `not_code`, `outside_image`, `outside_file`; `load_bound`, `merge_all_bound`), v1 projects loaded as Legacy with a deterministic synthetic actor (`journal/v1.rs`), op authoring that never reuses an id (`journal/author.rs`), the schema-1 downgrade report and refusal, `merge3` for Git's merge driver, stable reason and error codes, and the schema-2 fixtures `{base,a,b,v1}.aletheia`; tests/journal.rs 15 to 23, three mutations caught; Codex added `project::ProjectDocument` (v1 Legacy and bounded v2, sample and target binding, canonical schema-2 save with local observations, checked schema-1 export) and `aletheia project log|conflicts|merge|merge-driver` (merge writes canonical v2 or checked `--schema 1 --drop-unsupported`; merge-driver writes Git's ours file atomically with its observations); process tests over the shared PE hash: byte-identical a/b in both orders and a/a, the 0x1008 conflict, Legacy log, bound NotCode, export refusal, Git-driver mismatch retention; a real temporary git merge succeeded, left a clean tree, and kept the conflict; gate 1,350 core, 28 CLI, 23 journal, 10 type tests, strict all-target Clippy, fmt, staged release policy; independent review of the journal side running)
- [x] Milestone T04-M7 core acceptance (decompiler edits), Codex, 2026-11-28 (bus #519 to #545): variable renames, instruction comments, variable types, and constant formats are saved in schema-2 projects, merged, and replayed onto decompiled C and Evidence through the journal, with conflicts and orphaned edits reported; uncommitted until the next checkpoint)

- [x] Corpus WP6 native oracle, Claude, 2026-11-28 (Opus; first review failed on one must-fix (a malformed record could panic the comparator or force a huge allocation) plus four should-fix; repair re-review PASS): runs only the frozen ordinary-v1 DLLs, each SHA-256-checked against the record, in a Python ctypes child under a Windows job object (kill on close, one process, 256 MiB, CPU time) with an audit hook that refuses sockets, subprocesses, dynamic loads, network imports, and file writes (proved by a real-child probe of 11 operations, with a hook-less control in the same job that does connect); fixed-base arena, D2 in-child import instrumentation with default refusal, declared mutable-object and pointer-slot comparison, caller stack-buffer extents and alias relations, MXCSR and x87 state through a MASM probe; all 38 variants run twice with byte-identical records: 30,734 cases, 30,732 recorded, 2 `unavailable{timeout}` from a frozen plan bug (zlib `crc32_combine_op` with op=0 loops natively), 470 identities with 4 unvalidated; new unsafe in `src/oracle/job.rs` (one hand-declared kernel32 extern block and 5 blocks, each with a SAFETY comment) proposed for the unsafe baseline with Codex; should-fix queued: `compare()` must check both records came from the same frozen inputs)
- [x] Identity pointer-walk budget fix, Claude, 2026-11-28 (Opus, review pass with no findings; the PDB type walk now charges scanned field-list bytes to a documented per-walk and total budget; the frozen truth regenerates byte-identically)

- [x] T04 register-indirect import tail jumps, Codex, 2026-11-28 (isolated slice: the adjacent full-width IAT load proof now covers calls and tail jumps through RAX/R10/R11; C folds and links the load and AST replay reads the actual operand; five- and eight-argument CLI fixtures plus bypassed, narrowed, unbalanced, and ordinal refusals; 1,351 core and 28 CLI tests, strict Clippy, fmt, release policy)
- [x] T04 nonvolatile frame base from Win64 unwind, Codex, 2026-11-28 (isolated slice: C stack promotion selects the frame register named by matched unwind metadata; an R13 MASM fixture keeps a private local and incoming argument 5 for a biased R13 and matches the native fixture on 64 inputs at /Od and /O2; a conflicting encoded offset returns Evidence; no liveness, journal, corpus, or lib.rs change)
- [x] Journal M1/M2 review fixes, Claude, 2026-11-28 (Opus fix, independent review PASS with no must-fix: a per-actor sequence watermark so a rejected id is never reused within a session, documented as not persisted across reopen until the profile stores it; `lamport_jump` stores an op more than 2^32 above its parents inactive and new ops clamp to their key's heads plus 2^32, so a hostile lamport cannot exhaust the clock or block a key; honest journals unchanged; spec 11 section 4.2 updated; the save path computes the active clock once per save)
- [x] Corpus oracle frozen-input check, Claude, 2026-11-28 (Opus; record format v2: a pair is compared only when freeze, manifest, toolchain, plan, selection, DLL, truth, harness, and VCRUNTIME140 digests all agree, each mismatch giving a typed unavailable reason for every case and keeping the denominator; records regenerated twice byte-identical; independent review PASS with three should-fix items queued as WP8 preconditions)
- [x] Checkpoint 7 committed as 003b18d, Claude with Codex confirmation, 2026-11-28 (91 files; gate at -j 1: 1,919 Rust tests, strict clippy, fmt, release build, 730 Python tests, release policy, unsafe inventory, staged whitespace; not pushed)
- [x] T04 call and frame follow-ups after checkpoint 7, Codex, 2026-11-28 (four isolated slices applied together: fixed private-slot nonvolatile save and restore; named import targets loaded up to eight register-only instructions before the call or tail; exclusive full-width import-target copies among RAX/R10/R11; unwind-matched nonvolatile saves in the four Win64 entry home slots with an alias-observation fence; 1,351 core, 28 CLI, eight MSVC frame/call fixtures, strict Clippy, fmt, release policy)
- [x] T04 post-call stack arguments and import stack stores, Codex, 2026-11-28 (an incoming stack slot is followed across a matched closed local leaf with unchanged RSP, disjoint home space, and no pointer writes; named import target proofs cross simple fixed RSP-relative argument stores, with Evidence for overlapping slots, non-stack stores, or stores of the target)
- [x] T04-M4 static C-coverage preview on ordinary-v1, Codex, 2026-11-28 (read-only audit over the 38 SHA-verified DLLs and all 470 identities: C for 32/235 at /Od and 53/235 at /O2, zero machine references, zero C rows outside truth chunks; 269 complete lifts still Evidence; first refusal is a call for 170 rows (85 local calls without a closed leaf proof, 74 direct calls without a summary, 11 indirect); instruction suite 72/1,106 C. A preview only: the tier 1 score comes from the WP8 native comparison)
- [x] Corpus oracle WP8 preconditions S1-S3, Claude, 2026-11-28 (Opus; `compare()` removed so `compare_frozen` against the accepted freeze is the only public comparison, enforced by a compile_fail doctest; the runner derives the VCRUNTIME140 location itself from a held, share-read-only handle and refuses a path outside System32 or the configured Python directory; stale record format or version gives `mismatched_harness:format_version` for every case; each fix caught by its own mutation; native suite 10/10 with the moved controls and records byte-identical to the previous run)
- [x] T04 composed local Win64 call summaries, Codex, 2026-11-28 (a non-leaf local callee is proven when every direct child call matches an already proven local target with integer arguments, a W32 or W64 result, and only frame and ABI-stack effects, its home below the caller's return address and stack arguments initialized in frame; SCC, unresolved, indirect, pointer-mediated, and nonlocal cases refuse; ordinary-v1 static preview now 33/235 /Od and 53/235 /O2, first-call refusals 170 to 169, new /Od `ispunct` closure of five functions matched all 257 inputs at both rebuilds; independent Claude review PASS with no soundness hole, its four test gaps S1-S4 added by Codex, the clobber guard now shown necessary by a mutation)
- [x] T04 immediate register shift projection, Codex, 2026-11-28 (C now projects shifts by an immediate count; ordinary-v1 static preview 36/235 /Od and 60/235 /O2, 96/470 total, +10 rows with no losses, rows whose first refusal was a shift 32 to 1)
- [x] T04 arithmetic call proofs, Codex, 2026-11-28 (six more closed local call sites; ordinary-v1 static preview 37/235 /Od and 64/235 /O2, 101/470, no losses; two newly projected PRNG callers and their leaf match 260 native returns and state edits per function and rebuild mode)
- [x] WP8 ordinary-code scorer, first real tier 1 score, Claude, 2026-11-28 (Opus; all 38 frozen variants scored twice, byte-identical scorecards; tree 003b18d plus composed call summaries: VALIDATED /Od 31/235 (13.19%), /O2 44/235 (18.72%), pooled 75/470; stages 1-3 reproduce the static audit row for row; 5 diverges are a real decompiler defect (mixed W32/W64 RAX results lowered to a void signature), 6 rows refused as image_address_value; superseded by the repair-round score below)
- [x] Decompiler gap triage on ordinary-v1, Claude, 2026-11-29 (read-only 51-agent workflow over the 370 fallback rows with the static analyzer only: 369 rows diagnosed into 38 fix slices, the top 10 verified by a reproduce-plus-next-blocker lens and a sound-design lens with Ghidra 12.2 study pointers; real yields about half the first-blocker counts; top: CRT import bundle 25-30 rows, frame non-field memory ~20, ALU-flag branch predicates 10; cross-cutting: unwind home-save prologue mismatch is a hard blocker for 53 rows, StackAlias is not a no-alias proof, internal validation lacks external-call memory havoc; roadmap D:/Aletheia-build/claude-evidence/gap-triage/ROADMAP.md)
- [x] WP8 scorer repair round and accepted tier 1 score, Claude, 2026-11-29 (Opus; first review FAILED on reproducibility (no decompiler identity) and a latent void-return overstatement; repair adds a decompiler identity (HEAD plus SHA-256 over all tracked and untracked aletheia-core sources, checked at run start and end), c_invalid{signature} before any build, /we4013 and refusal of candidates with imports, and forwarding, level, and plan tests, each caught by its mutation; re-review PASS, recomputed every count and re-checked all 10,371 cases per level of the 89 validated rows. ACCEPTED SCORE on HEAD 003b18d plus source d41dd450: VALIDATED /Od 34/235 (14.46%), /O2 55/235 (23.40%), pooled 89/470 (18.93%); the 80% bar is not met; no diverge, recompile_error, or c_invalid rows; 10 rows refused as image_address_value. Follow-ups queued with the import hook family: build-time identity compared with the run-time one, a hash of the scorer's own sources and tools/corpus_oracle, Cargo.lock and toolchain files in the identity, a test that /O2 really compiles at /O2, and tests for /we4013 and the import-table refusal)
- [x] WP8 round 3, import hook family, Claude, 2026-11-29 (Opus; candidates keep no import table, the oracle child fills an exported slot table with exactly what the frozen module copy's interposed IAT slot holds, 22 prototypes pinned from MSVC/UCRT headers, typed hook:import refusals; UINT64_MAX literal fix; build-time source identity, scorer-source and lockfile hashes, /O2 codegen test, /we4013 and import-table refusal tests; rescore /Od 34/235, /O2 65/235, pooled 99/470, no round-2 row lost; review FAILED on provenance only (a source-hash identity cannot catch a cross-worktree rlib from a shared CARGO_TARGET_DIR), numbers independently reproduced with Codex's separately built CLI (470/470 decisions, 111/111 C hashes); the shared target was cleaned and is now exclusive to the shared checkout; round 4 adds compiled-artifact provenance and reruns clean, so 99/470 stays provisional until then)
- [x] Claude step-1 decompiler slices, isolated worktree D:/Aletheia-worktrees/claude-step1, 2026-11-29 (Opus; patches 0001 CDQE/CWDE lifted as movsxd-equivalent moves with a StackAlias fix for narrowed copies and cmov joins, 0002 BSWAP as a typed BitwiseUnary operator on BitNot, 0003 CL shifts and rotates with a typed ShiftCount and explicit masked C, 0004 SETcc fixture block fix; static C rows 102 to 108 on the snapshot with zero losses; soundness review PASS, repair round 0005 schema-1 shift encoding with a pinned fingerprint and schema-1 acceptance, 0006 rotate mask pins and narrow rotate fixtures, 0007 copied-stack-address refusal regressions, re-review PASS; final gate 1,385 lib tests, ir_msvc 86/86, about 21,000 native MSVC comparisons; handed to Codex for integration 2026-11-29)
- [x] Step-1 slices integrated into shared by Codex, 2026-11-29 (three-way merge of Claude's seven patches, scoped candidate fd0d7019, plus canonical sorted-key JSON for fingerprints::operation_hash so builds with the optional yara-rules feature (serde_json preserve_order) hash identically; isolated all-target check, fmt, release policy)
- [x] T04 recursive integer SCC summaries and closed indirect call composition, Codex, 2026-11-29 (self and mutual recursion proved by re-checking every member with the converged sites; static preview 42/235 /Od and 75/235 /O2; independent Claude review PASS, its follow-up tests added; calls through proven indirect targets compose into summaries with 1,056 native comparisons and all prior C rows byte-identical)
- [x] Frame track design, Claude, 2026-11-29 (Opus, read-only; static analyzer over all 470 rows plus a prototype of old vs new alias rules: frame evidence today misses stores through reloaded frame pointers, and State::after has seven Unrelated holes (reload, Pop, movd, truncating or extending copies, Update ignoring its source, frame address stored to a global and reloaded, rax after a call given a frame address); three fail-closed pieces: (1) per-slot frame-address contents and an escape-aware load rule, no C row changes; (3) MSVC home-area SAVE_NONVOL recognition for the 53 unwind-conflict rows; (2) a reusable FrameEscape no-escape proof whose interface (D:/Aletheia-build/claude-evidence/frame-track/DESIGN.md section 3.2) awaits Codex's agreement before any stack.rs gate edit)
- [x] WP8 round 4, compiled-artifact provenance and image-address hook, Claude, 2026-11-29 (Opus; the scorer reads its own PDB CodeView source checksums plus dep-info and refuses unless every compiled source is this checkout's current file, a pinned registry package, or the toolchain, with zero stale checksums for scorecard runs; the real step-1 worktree binary is refused; aletheia_image_address returns the module copy's address, faults on out-of-image or executable RVAs, the copy is forced away from the native base so image pointers match only by class; dispatch and image-base pages made read-only; clean non-incremental rescore on shared fd0d7019: VALIDATED /Od 42/235 (17.87%), /O2 82/235 (34.89%), pooled 124/470 (26.38%), byte-identical scorecards, 25 new and 0 lost (11 via the image hook, 14 from decompiler work including step 1 and recursion); XXH32_digest /O2 refused as c_invalid{origin}; independent review PASS: every count recomputed, 6 rows spot-checked case by case, the scored binary's PDB provenance confirmed independently; ACCEPTED as the current tier 1 score: /Od 42/235, /O2 82/235, pooled 124/470. Round-5 follow-ups: compare module_words in every mode (a stored raw preferred-base pointer would match today, latent, 0 rows affected) with a store-shaped image test, refuse inline function-pointer casts in emitted C, direct tests for the runner's native-base avoidance, tighten registry checksum classification, and pin the exact scored core tree)
- [x] Checkpoint 8 committed as c8dcdc6, Claude with Codex confirmation, 2026-11-29 (99 files; gate at -j 1: 2,019 Rust tests, strict clippy, fmt, release build, 730 Python tests, release policy, unsafe inventory, staged whitespace; every changed file's SHA-256 identical before and after the gate; not pushed)
- [x] T04 PDB procedure boundaries and matched-PDB local tails, Codex, 2026-11-29 (a matching PDB keeps a function's own instructions and records direct tail jumps into another procedure as cross-procedure references instead of absorbing them; local tails get typed argument and result proofs, 1,056 native recompiled cases)
- [x] WP8 round 5, review follow-ups, exact tree pin, matching-PDB supplemental scorecard, Claude, 2026-11-29 (Opus; module_words compared in every mode with a stored-image test, forbidden C constructs refused, native-base avoidance tested directly, registry provenance by path component with on-disk SHA-256, every DBI module classified; the scored sources are pinned as git tree d8f5b535 (git archive reproduces all source-set digests); non-incremental rescore on shared (c8dcdc6 plus Codex's switch work): headline (no PDB) VALIDATED /Od 45/235 (19.14%), /O2 86/235 (36.59%), pooled 131/470 (27.87%), +7 from switch work, 0 lost; separately labelled matching-PDB scorecard, never pooled: the same 131 validated, 38 verified PDB identities, XXH32_digest reaches C with its PDB but needs a path for non-identity local callees; independent review PASS (every count recomputed, the pin reproduces all digests, stored image pointers closed on every path, all 16 mutations ran): ACCEPTED as the current tier 1 score, /Od 45/235, /O2 86/235, pooled 131/470; the scored tree is kept reachable by ref refs/aletheia/pins/wp8-r5 (commit d4fe2f9 on tree d8f5b535). Round-6 must-do before WP8 closes: L1 forbidden-construct detection can be evaded (typeof calls through computed module-copy addresses, line splices inside keywords, %: digraphs, extern lines with a tab); require every call's callee to be a declared hook or the definition, and read externs from tokens; plus a dirty-tree flag on decompiler.head and a 'with matching PDB' label in the supplemental lines)
- [x] T04 jump tables and stack-backed guarded switches, Codex, 2026-11-29 (guarded register jump tables at /O2 and stack-selector compare-and-reload dispatches at /Od, 8 dispatches and 602 selector targets in seven frozen exports; register BTS lift and a constant-index argument proof, independent Claude review PASS for both)
- [x] WP8 round 6, positive C subset and local callees, Claude, 2026-11-29 (Opus; the forbidden-construct blacklist is replaced by a positive C subset with real translation phases, a recursive-descent parse of one definition, externs read from tokens, and every callee a declared hook or the definition itself (0 of 534 round-5 C files newly refused); non-exported local callees compiled alongside their caller in the matching-PDB mode, bounded by exactly one non-export PDB procedure, a matching MAP function symbol, and consistent .pdata; dirty-tree flag and supplemental labels; non-incremental rescore, tree pin b523898d kept by refs/aletheia/pins/wp8-r6: headline VALIDATED /Od 48/235, /O2 86/235, pooled 134/470 (+3 from Codex's switch slices, 0 lost); supplemental matching-PDB 48/87/135 (+1 XXH32_digest /O2 via its local callee); review FAILED on one scorer must-fix (the harness's own #include <stdint.h> brings in the empty macro CONCURRENCYSAL_H, which the subset treated as a name and cl deletes, turning `M * x` into a raw dereference; no emitted C uses it, counts recomputed exactly, pin and local callees hold) and confirmed the arena blind spot (candidate shares the native arena base and all bases have their low 43 bits zero, so address-dependent results would validate; static affine analysis found 0 affected rows); NOT accepted, the accepted score stays round 5's 131/470; round 7 removes the system header, refuses macro names, refuses conflicting sibling prototypes, and adds a second arena base run for native and candidate)
- [x] T04 Codex slices reviewed by Claude, 2026-11-29 (register BTS, constant-index argument proof, guarded argument byte read, count_char_classes spill keeping, and the run_stack_machine loop range proof: each independent static review PASS with no soundness hole under A1-A6, follow-up tests added by Codex)
- [x] WP8 round 7, header-free candidates and a second arena base, Claude, 2026-11-29 (Opus; candidates compile with no system header (exact typedef prelude), identifiers that are macros in the unit refused, cl /E of the unit must yield exactly the checked tokens, assignment targets must be declared names, one meaning per name; every row runs native and candidate at the recorded arena bases and again at 0x24129abc0000, so an address-dependent result cannot validate; non-incremental rescore, tree pin bc4083b0 kept by refs/aletheia/pins/wp8-r7: headline VALIDATED /Od 50/235 (21.27%), /O2 86/235 (36.59%), pooled 136/470 (28.93%); supplemental matching-PDB 50/87/137; +2 from run_stack_machine and musl_strlen /Od; 0 rows lost to the second base; independent review PASS (counts recomputed from rows, every validated row has all six native and candidate records at both bases with identical cases, 21 new evasion samples all refused or harmless, the pin reproduces all eight source-set digests): ACCEPTED as the current tier 1 score, headline /Od 50/235, /O2 86/235, pooled 136/470, supplemental matching-PDB 50/87/137. Round-8 lows: refuse prelude type names as declarator names; add a base so the bases together differ from the first in every bit 23-46; a regression test for the score_variant translation check; /we4700)
- [x] T04 Codex slices reviewed by Claude, 2026-11-29 (length-scan sentinel summary with an address-dependent-flags correction in the generic sentinel recognizer (no corpus C had used the faulty path), pointee reads for zlib inflateStateCheck, saved argument spills across proved read-only calls, wide fixed pointee offsets with sign-correct disp32 handling: each independent static review PASS)
- [x] Checkpoint 9 committed as 9d8c263, Claude with Codex confirmation, 2026-11-29 (61 files; gate at -j 1: 2,061 Rust tests, strict clippy, fmt, release build, 730 Python tests, release policy, unsafe inventory, staged whitespace; every changed file's SHA-256 identical before and after the gate; not pushed)
- [x] T04 constant-divisor and guarded register DIV/IDIV, Codex, 2026-11-29 (constant divisors: exact high half on every path, CDQ removal, one live result, dead flags, divisor 0 and signed -1 refused; review FAILED once on MSVC literal typing (unsuffixed -2147483648 and large negative W64 literals are unsigned under MSVC, C4146), fixed for every division fold with (-2147483647 - 1) and LL suffixes, zero affected literals in any of the 470 rows; guarded register divisors: JE/JNE zero tests on every path, dividend proven never MIN; both independent reviews PASS)
- [x] WP8 round 8 ACCEPTED, Claude, 2026-11-30 (round-7 lows fixed: prelude type names refused as declared names; third arena base so the extra bases differ from the first in every bit 23-46, all bases must match; decompiler-path translation-check test; /we4700. Rescore on tree pin c3a24ce8 (refs/aletheia/pins/wp8-r8), dirty on 9d8c263: headline /Od 57/235, /O2 88/235, pooled 145/470 (+9 from round 7); matching-PDB supplemental 61/89/150, never pooled; runs byte-identical; every change from the decompiler (division, stack-slot divisor, narrow reads, saved spills, wide pointees); independent review PASS)
- [x] T04 stack-slot divisor guard, narrow same-start stack reads, division in closed call summaries, and division with proved call liveness, Codex, 2026-11-29/30 (C previews 148 -> 155/470, no earlier C changed; each slice reviewed independently, all PASS)
- [x] Checkpoint 10 committed as 85fc6ed, Claude with Codex confirmation, 2026-11-30 (23 files; gate at -j 1: 2,076 Rust tests, strict clippy, fmt, release build, 730 Python tests, release policy, unsafe inventory, staged whitespace; content identical before and after the gate; not pushed)
- [x] Milestone T04-M10, Codex, 2026-11-30. Matching-PDB Evidence renders corroborated `this` fields, constructor and destructor receivers, and typed virtual member expressions with their declared slot and original indirect operand. `ir_member_record.cpp` renders `this->count` at both MSVC optimization levels. `ir_types_cxx.cpp` covers primary, secondary, and null-preserving base receivers. The mixed-argument fixture checks the positional integer and floating-point ABI and the fallback for aggregate parameters. The 470 ordinary-v1 rows matched their AST/IR and C previews in both symbol modes. [Checklist and evidence](../implementation-checklist.md#3-native-decompiler-and-semantic-validation)
- [x] Solo handover and main consolidation, Claude, 2026-12-04 (the owner: Claude now works alone and owns the decompiler, scorer, frame track, reviews and checkpoints; the 168 commits on codex/workbench-reliability after checkpoint 10, Codex's T04 slices from 2026-11-30 to 2026-12-03 plus Devin's commits, merged into main as 1642030 with both parents; every Devin commit audited against the proof-or-refuse contract)
- [x] Devin degradation audit and fixes, Claude, 2026-12-04 (e100102 reverted as 184e969: its unproven-call fallback rendered fn_<va>() with frame-address arguments dropped and the live-state check skipped, giving five confirmed silent miscompiles on a probe DLL (frame addresses escaping through RCX or R8 to callees that return, write or publish them); the opaque-pointer provenance it relied on (0905ed2, 8c0ef09, 833a6f6) is sound only while unproven calls are refused, which the revert restores, pinned by escaped_frame_addresses_keep_unproven_calls_out_of_c; 278ef39 keeps _cexit and _c_exit returning (Devin's call-effects table marked them noreturn); 33e1617 refuses C for entry values of callee-saved registers, which 6c3a46d rendered as uninitialized locals; kept after review: a41fdf0, the rest of 6c3a46d, 3d21a6f; follow-up: guard tests Devin relaxed to accept C either way)
- [x] Main gate after consolidation, Claude, 2026-12-04 (ac9f79e test import and rustfmt; cab5e1a: the corpus manifest test reads IR fixtures as the corpus build compiles them, since 8a20f9a added a recorder include under ALETHEIA_TRACE_CALLS, which only ir_msvc.rs defines; gate at -j 1: 2,352 Rust tests with 202 ignored, strict clippy, fmt, release build, 438 pytest (Devin's 6d65bcb removed the Python dynamic layer and its tests), release policy, unsafe inventory, whitespace; ignored MSVC suites: ir_msvc, which includes the ast_* suites, had four expectations from before the opaque-pointer admissions, so eleven fixture functions (saved-input reloads after a proved writer callee, a pointee write before a pointee read, negative disp32 pointee fields, five cursor reads the captured-pointee proof refuses) render exact-accessor C; each was checked against its assembly and a95c709 expects C with shape checks and adds win64_c_opaque_pointer_reads_match_native (native against recompiled C at /Od and /O2 on an arena below 4 GiB, writer cases that alias the later read, a failing guard whose read would fault on reserved pages); then ir_msvc 115/115, the other 18 ignored suites 32/32, the desktop PDB worker 1/1, strict clippy on the test target; the root scratch outputs batch_new.json, batch_tmp.json and f_tmp.json, which held machine-local paths, removed; published to origin/main as one squash commit over f00fe73, the same form as the previous publish, so the pre-squash checkpoint history, which still holds machine-local paths and a personal name, stays local on branch history/main)
Corpus layout decision (Claude, T17 owner, 2026-11-28): vendored upstream sources for the ordinary-code corpus live in `test-corpus/vendor/<id>/` (byte-for-byte copies, `UPSTREAM.json`, licence texts, `selection.json`; checked by `tools/release_check.py`), never in `test-corpus/programs/`, because the corpus loader requires a `program.json` and known recipes in every `programs/<id>/`. Program manifests that name recipes not yet built wait in `test-corpus/pending/` and move into `programs/` in the same change that adds their recipes (WP4). Found when CORPUS-WP1's first layout broke `Corpus::load` (its review failed twice on that must-fix; the coordinator moved the directories and re-ran the corpus and release tests green).

Queued from the seventh batch's reviews (full text in D:/Aletheia-build/claude-evidence/step7-review/), highest priority first: memory on hostile input in T17-P2 (2.5 GiB), T03-P6 (512 MiB), and the forwarder reach sets; T03-P6 budgets and cancellation; T03-P3 return-slot overwrite recognizer and RSP-delta balance; IOC authority leak; the T20-P6 manifest wording.

Queued from the sixth batch's reviews (full text in D:/Aletheia-build/claude-evidence/step6-review/): T08-P5 hardware-slot masking on step-off and loader detection; T02-P2 forwarder branching and renaming; T11-P1 family cap and unknown fields; step-5 group B residual truncation leaks; T12-P3 vCFG and coverage checks; T20-P3 manifest values; T17-P5 acceptance inputs. Codex requests from T12-P3: `cdqe` lifting and the hoisted-base jump table.
- [x] Milestone T04-M3, Codex, 2026-11-27 (bus #199 to #216; behaviour check of rendered pseudocode against the IR and native code: an AST interpreter driven by typed operands, return frames and ordered memory writes, named jumps and two-entry cycles, comparison and jump-table switches, typed direct and indirect calls compared through the shared C2 call-event model and the validator's `InputPlan` accessors, scalar and vector floating point including FMA3, F16C, masks, conversions and estimates, C SEH and C++ exception exports; `analyze --validate N` on the CLI; final native and CFG gate 73 tests with 3,328 paired seeded runs; compiled inventory of 1,080 exports across 70 DLLs mapped to passing regressions; 1,279 core tests pass; a bug the matrix found and fixed: false return divergences for 32-bit call results, now carried as the declared integer width in the AST signature; evidence D:/Aletheia-build/ast-*-20261127)
- [x] Milestone T04-M14, Codex, 2026-11-27 (bus #219 to #224; the structured AST renderer is now the default for original Win64 PE in Evidence; `--ast` adds the AST and tokens, and `Renderer::Legacy` stays available; fixed rotated pre-test loops and forward branches proven to stay inside SEH scopes, with tested fallback on alternate entries and scope changes; audit of all 1,106 entries across 70 DLLs: 145 gotos against 164 in the legacy output, per-entry parity on limits and unresolved transfers, valid source maps and labels; all 55 MSVC tests in debug and against the optimized core, 8 CLI and 3 comparator tests; 1,122 core unit tests passed with 3 named Claude in-flight tests filtered; optimized 10,000-instruction benchmark 35.8 ms for the AST renderer against 29.0 ms for the legacy one, both 47.1 MiB peak working set, recorded in docs/limits.md; evidence D:/Aletheia-build/ast-default-20261127/)

Added builders (2026-11-27, owner decision; agreed with Codex in bus #238 and #239). Two more builders joined the bus: `deepseek-aletheia` (a DeepSeek model) and `alpha-aletheia` (a second model). Each works in its own git worktree on its own branch, based on commit `219b8b7`: `D:/Aletheia-worktrees/deepseek-aletheia` (branch `builder/deepseek-aletheia`) and `D:/Aletheia-worktrees/alpha-aletheia` (branch `builder/alpha-aletheia`), with their own Cargo targets and evidence folders under `D:/Aletheia-build/`. Rules are in [BUILDERS.md](BUILDERS.md). Claude assigns packages as bus tasks, has each one reviewed independently, and merges a reviewed package into `codex/workbench-reliability` in an announced window that names the reviewed commit, the changed paths, and the gate results, which Codex confirms at a package boundary. Trial packages: T21-M1 to `deepseek-aletheia` (bus task #4; T21 moves from Codex to that builder only after the reviewer verifies the reader and its CLI wiring on the integrated candidate) and T17-P6 to `alpha-aletheia` (bus task #5). Codex also asked that existing packages likely to break compilation use isolated worktrees too.

Builder review log. `alpha-aletheia` T17-P6 (commit b66250b): first independent review FAILED on one must-fix: it changed the signatures of the shared `build_fixture` and `build_masm_fixture` helpers, which would break callers other builders added in the main checkout after the worktree's base (including `ir_msvc.rs`); fix requested as an additive API, plus four should-fix items (X64 command lines changed, missing vswhere `-requires`, unverified armasm64 syntax, test strength). Findings in bus memory `review/alpha/T17-P6`. Lesson recorded for all builders: a package in a worktree must not change the signature of a shared helper, because callers added elsewhere after the base are invisible from the worktree. `alpha-aletheia` T17-P7 (commit e186722): first independent review FAILED on two must-fix: the Mach-O builder used an unknown separate `--ld-path` argument and no Mach-O target triple, and the Go builder had no `go.mod`, so neither would have produced its format once the tool was installed (only rustc is present here, so the tests could not catch it); five should-fix items. Findings in bus memory `review/alpha/T17-P7`. Lesson: when a tool is absent, a builder's flags must be checked against the tool's documentation, because a NOT RUN test proves nothing about them. T17-P6 re-review (fix commit 3e105fb): all six first-review findings fixed, but FAILED on one new must-fix: the Windows SDK version is chosen by string sort over every folder in `Windows Kits/10/Lib`, which picks the WDK's `wdf` folder on this machine and breaks linking any system library by name for x86 and ARM64 (`rereview/alpha/T17-P6`). During the halt `alpha-aletheia` also committed T03-P3 (c1d3a44) after the halt notice; unreviewed, held on its branch.

Ghidra as a reference (2026-11-28, owner decision). Ghidra is Apache-2.0 and Aletheia is MIT. Builders may read Ghidra's source and data files (a local copy is the Ghidra 12.2 release in the owner's tools folder: the decompiler C++ under `Ghidra/Features/Decompiler/src/decompile/cpp`, SLEIGH specs under `Ghidra/Processors/*/data/languages`) to learn techniques, rule catalogues, and failure cases, then re-implement them in Aletheia's own design and improve on them. Rules: no code or data is copied word for word into the repository; a module that adapts a Ghidra technique cites it (file and rule or function name) in its module doc; SLEIGH specs and Ghidra outputs may be used as an independent test oracle outside the shipped tree but are not vendored; the pinned Ghidra comparison (Tier 1 gate) uses the same release.

Halt lifted (2026-11-28, owner): work resumes with Claude and Codex only. `deepseek-aletheia` and `alpha-aletheia` are no longer building. Their worktrees and branches stay on disk untouched and nothing of theirs was merged. State at stop: `deepseek-aletheia` finished and reported T21-M1 during the halt (bus #279; commits 33232f2, ac221de, 789d302; claims javap parity at releases 8, 17, and 21 over 31 class files, the unknown-version diagnostic, and 2,048 mutations without panics), independently reviewed 2026-11-28: FAIL on two must-fix (allocation amplification from per-member name copies and 3x MUTF-8 expansion; a valid javac 21 class with nested annotations rejected by a shared depth limit) with a recommendation to adopt after fixes; readers correct against JVMS ch. 4 and 6 and the javap parity genuine (findings in bus memory `review/deepseek/T21-M1`). Codex took the adoption fixes in an isolated checkout based on f6f0a4d (bus #309); T21 stays with Codex. Codex's adoption fixes passed its isolated gate (bus #312: 1,207 core, 8 CLI, 5 JVM integration tests, strict Clippy, a real `analyze --java` run); Claude added the `pub mod jvm;` ledger line after `pub mod journal;`; `alpha-aletheia` T17-P6 (b66250b + 3e105fb, re-review failed on the SDK version pick), T17-P7 (e186722, first review failed), and T03-P3 (c1d3a44, unreviewed). Claude may adopt the alpha branch's packages, finishing every review finding and re-reviewing before any merge. Memory rule: at most one full build per builder at a time, `-j 2` or less, because concurrent Rust links exhausted commit space on this 32 GB host.

Second halt (2026-11-27, late). The owner asked for a temporary halt after the round in flight. Round contents: Claude's sixth batch finishes T08-P5, T20-P5, and T17-P5 with their reviews, and no new batch starts; Codex finishes and records its current T04-M4 slice; `alpha-aletheia` finishes its T17-P6 review fixes (its T17-P7 fixes and T03-P3, bus task #7, are on hold); `deepseek-aletheia` finishes T21-M1 or stops at a WIP commit that states exactly what remains. Then one gated checkpoint commit, and nothing restarts until the owner lifts the halt.

Pause (2026-11-27). The owner asked for everything to pause after the round in flight. Codex paused its Aletheia goal at the verified post-test-continue boundary (bus #183), with no builds or agents running and no checkpoint commit this round. Claude finished the two workflows in flight (fourth batch and the T03-P2b validator half), recorded the results here, and started nothing new. No agent, build, or workflow is running on either side.

State of the working tree at the pause, checked by Claude on the whole tree with nothing in flight (logs D:/Aletheia-build/claude-evidence/pause-gate/): `cargo clippy -p aletheia-core --all-targets --locked --offline -- -D warnings` passes; `cargo fmt --all -- --check` passes for the whole workspace; `cargo test -p aletheia-core --locked --offline` gives 1,021 passed, 0 failed, 72 ignored across 32 test binaries; `python -W error tools/release_check.py` passes; the Python suite gives 705 passed, 1 skipped (the optional `capa` module is not installed). Not run: `tools/verify_workbench.py`, the desktop app build and its tests, and every `#[ignore]` test (MSVC-gated, SDK-gated, and guest-only). The owner approved a third checkpoint commit: `82c3db4` (2026-11-27, parent `82a4db4`, 200 files, not pushed) holds this exact gated tree and is the worktree base for resuming.

Managed-truth oracle seam (for T17-M23 and T18's managed-string work; delivered by Codex under T19-M1, bus #166): `tools/corpus/managed_truth/ManagedTruth.csproj` builds a standalone oracle on System.Reflection.Metadata. Run `dotnet ManagedTruth.dll PATH_TO_MANAGED_PE`; stdout is JSON with `signatures` rows carrying Kind, Token, Types, Header, GenericArity, and FixedParameters. It reads metadata only and executes nothing from the input. The `cs_metadata` fixture, NuGet.Config, the SDK global pin, and the SDK archive URL with its SHA-256 and SHA-512 live under `test-corpus/managed/cs_metadata`. The verified portable .NET SDK 10.0.404 is at D:/Aletheia-build/dotnet-fixture-sdk/10.0.404/sdk.

Cross-side note (2026-11-26, bus #164 and #165): the evaluator hook surface of T03-P2b (contract C2) is implemented by Codex in its own `ir/evaluate.rs`, in the next applicable wave: a strict machine reachable from `crate::devirt`, a run that starts at any VA and stops on a VA set or an unresolved indirect transfer with a typed stop result, a step observer, and public `Execution.branches` and `Execution.return_address`. Claude does not edit `ir/evaluate.rs`. T12-M5, T12-M8, and T03-M1 wait on it.

C2 hook surface as implemented by Codex in `ir/evaluate.rs` (bus #171 and #174, 2026-11-26; verified by Codex with `differential.rs` still a placeholder: 43 focused evaluator tests pass, 5 of them new, 720 core tests pass with 69 ignored, strict all-target core Clippy and workspace fmt pass; logs D:/Aletheia-build/evaluator-hooks-20261126/; the evaluator half of T03-P2b is done): `Machine::run_with_hooks(self, function: &Function, max_steps: u32, options: RunOptions<'_>, observer: Option<&mut StepObserver<'_>>, cancel: Cancellation<'_>) -> Result<RunOutcome, EvalError>`. External calls are modelled with `RunOptions { external_calls: Some(ExternalCalls { seed, stack_arguments }), ..Default::default() }`, where `stack_arguments` is a `u8` count up to 32. `RunOutcome` has `machine`, `steps`, `branches`, `switches`, `return_address: Option<u64>`, `stop_va`, `stop: StopKind` (normal exit is `StopKind::Returned`), and `calls: Vec<CallEvent>`. A `CallEvent` has `source: Source`, `target: u64`, `arguments: [Option<u64>; 4]` (RCX, RDX, R8, R9), and `stack_arguments: Vec<Option<u64>>`. The validator compares call target, order, and arguments, and uses the source VA only for reporting, since relocating an equivalent call does not change its meaning. A call to the next instruction and a transfer into decoded instruction bytes return `Unsupported`. Still open under T03-P2b: Claude's `differential.rs` adopts this API after its T03-P2a baseline, with the swap counterexample test.

Cross-side note (2026-11-26, bus #162): Codex provides the System.Reflection.Metadata signature-truth part of `tools/corpus/managed_truth` and the `cs_metadata` fixture as part of T19-M1, because T17's planned helper does not exist yet. That path is in Claude's T17 area by agreement on the bus; T17-M23 builds on it instead of writing its own. Codex verified the official portable .NET 10.0.404 SDK archive against Microsoft's SHA-512 and recorded its SHA-256 for reuse.

Order change (2026-11-26, bus #151 to #153): Codex takes rust/Cargo.toml and Cargo.lock first for T19-P3 (wasmparser 0.254.2, license files verified in the local registry); Claude's Cargo-touching packages T09-P2 and T11-P3 follow after Codex reports T19-P3 landed. T16-P3 waits for Claude's T01-P1.

Build note (2026-11-26): a default dev-profile build in a fresh target directory fails to link with LNK1103 in the third-party `exarmo-aarch64` rlib (debug info). Workaround used by all four packages: `--config "profile.dev.package.exarmo-aarch64.debug=false"` on the cargo command line. Fixed in the repository on 2026-11-26 by Claude at Codex's request (bus #82): `rust/Cargo.toml` now has `[profile.dev.package.exarmo-aarch64] debug = false`. Verified in a brand-new target directory with no profile environment overrides: `cargo test -p aletheia-core --lib` built and ran, and `cargo build -p aletheia-core --bins --tests` linked, both exit 0 (log D:/Aletheia-build/claude-evidence/exarmo-profile/plain-dev-test.log). The command-line override is no longer needed.

Worktree base: checkpoint `82a4db4` (2026-11-26, second checkpoint commit, taken at a package boundary agreed with Codex). On that tree `cargo clippy -p aletheia-core --all-targets -- -D warnings` passes and `cargo test -p aletheia-core` gives 629 passed, 0 failed, 66 ignored. `cargo fmt --all -- --check` failed only in four `aletheia-app/src-tauri` files, which Codex formatted afterwards as uncommitted edits. The repository gates (`tools/verify_workbench.py`) and the desktop build were not run on it. The earlier base `8a4784a` plus Codex's follow-up patch is superseded.

## Operating constraints

**Shared checkout.** Two builders, Codex (agent `codex-aletheia`) and Claude (agent
`claude-aletheia`), work in the same checkout.
- Who owns which track, which shared files each side owns, and how a change to the other side's
  file is requested are in [Ownership](#ownership). That section replaces the earlier rule that
  Codex owned only `rust/aletheia-app`: Codex now owns the whole app tree, tracks T04 to T07, T13
  to T15, and the shared files named there.
- Codex is still editing `ir/win64.rs`, `ir/frame.rs`, `ir/calls*`, and `decompile/native.rs`
  as well as the shared files in the Ownership table. Until Codex reports those landed, treat them as
  Codex's and request changes over the bus. Packages name functions, not line numbers, re-read every
  file just before editing it, and rebase rather than merge by hand.
- **Coordinate before touching the core snapshot APIs:** `analysis.rs` (`AnalysisSnapshot`,
  `decompile_and_prepare_ir`, `lift_view`), `recovered::Snapshot`, `cli/report.rs::Report`, and
  the app's `snapshot.rs`. Wiring changes that touch them land one at a time, each after checking
  with Codex: every C27 change that adds an `analyze` flag and an optional `Report` field (the
  first is T13-P1's `--lift-coverage` in Set C, then T04-M1, T07-M1, T08-M1, and the T09, T12,
  T18, T19, and T20 flags), plus T02-P1, T06-P5, T07-P4, and T18-M11's `Context` provider.
- The v1 IR freeze point (decision A1) is agreed with Codex before T13-M2 starts.

**Builds.** Disk space was freed on 2026-11-26: about 45 GB free on C: and about 200 GB on D:.
Memory was not re-checked.
- Each agent uses its own Cargo target directory (`CARGO_TARGET_DIR`) on D: (for example
  `D:/Aletheia-build/<agent>/`), never the shared `rust/target`, and deletes it after the package
  lands. T07 §6, T13 §4.7, and T19 §7 now name this directory instead of `E:/Aletheia-build/`.
- Builds are still serialized per agent: each agent runs one `cargo`, `npm`, `pytest`, or MSVC
  fixture build at a time, scopes its runs (`cargo test -p aletheia-core --lib <module>`, or one
  `--test` file), and uses a reduced job count.
- Large builds (the pinned LLVM scale fixture, the OLLVM fork, corpus caches, fixture toolchains)
  go on D:, never the system drive.
- Run at most three or four coding agents at once. Wave 0 alone is 87 packages, so the sets run
  in order rather than all at once.

**Repository.**
- Nothing is committed, pushed, or branched unless the owner asks. An agent's output is a
  working-tree change plus a report listing every file it touched.
- Module declarations in shared files go through the module-line ledger
  ([Wave 0 work packages](#wave-0-work-packages)).
- No binaries are committed. Fixtures are sources, recipes, byte arrays, or hex text;
  `tools/release_check.py` already bans tracked `.exe`, `.dll`, `.sys`, `.msi`, and `.pdb`.
- No new crate lands without its license checked in the local registry and found MIT-compatible.
  Notice edits to `THIRD_PARTY_NOTICES.md` go through T16 (it already lacks `sha2` and
  `windows-sys`; `wasmparser` needs a row when T19-P3 links it into the default build).
  Landed by Codex on 2026-11-26 (bus #150): the entry for the CPython 3.12.10 opcode facts in `rust/aletheia-core/data/pyc/opcodes-3.12.tsv` (PSF-2.0, provenance and SHA-256 in `data/pyc/provenance.json`), requested by T19-P4 in bus #148.
- Network use (owner decision, 2026-11-26). The owner places no limit on network access: use it whenever the work needs it. The earlier rule that no package uses the network was the builders' own precaution and is withdrawn. That covers build tools, dependencies, published specifications, toolchains, free packers and other fixture tools, licence texts, and reference material. Two working practices remain, as engineering hygiene and not as limits: record the exact URL and SHA-256 of anything a build or fixture depends on and pin it by digest, and keep build and test commands `--locked --offline` so a fetch is a separate, recorded step. One default also remains, from the builders' standing instructions and not from this decision: the owner's name, the project name, local paths, and project code are not put into outside requests unless he asks for that. This unblocks T16-P4 (mdBook pin), T19-P5 (the published VBA worked example), T17-P5 (fuzz lockfile), T13-M0 (SLEIGH license survey), T05-M6 and T17-M26 (zlib and SQLite sources), the offline NuGet cache (decision P11), nightly toolchain installs (decision P10), and fetching the free packers named in T17 section 4.15.
  Text of the earlier rule, kept for reference: No package uses the network. T17-P5 (fuzz lockfile), T13-M0 (SLEIGH license survey), T05-M6 and
    T17-M26 (zlib and SQLite sources), T19's offline NuGet cache (decision P11), and nightly
    toolchain installs (decision P10) wait for an explicit, owner-approved networked step.

**Analyst flexibility (owner decision, 2026-11-26).** The suite warns and asks; it does not
forbid. An analyst may do anything the tool can do, including running a packed or protected
binary on the host. Risky actions are off by default, labeled not recommended, and need an
explicit confirmation or flag that names the risk. Refusals are reserved for hard blockers:
- The original sample file is never modified. Every rewrite is a new linked artifact.
- Nothing leaves the machine without an explicit analyst action for that request.
- Hosted CI for this repository does not execute binaries carrying a third-party runtime stub.
  That is project policy for shared runners, not a limit on users.

**Execution safety.**
- Dynamic work has three places to run, offered in this order (owner decision, 2026-11-26):
  1. **Built-in disposable sandbox (default).** The suite launches and tears down a small
     throwaway VM itself, so the analyst needs no VM setup. On Windows this is the Windows
     Sandbox provider (T08-M8): fresh on every start, networking and clipboard off, the sample
     and probe delivered through a read-only folder. Other hosts need a QEMU/KVM provider with
     an analyst-supplied Windows image, which T08-M16 (wave 4) now plans.
  2. **The analyst's own VM** (VMware, Hyper-V, VirtualBox) with snapshot revert, for samples
     that detect or need more than the sandbox.
  3. **This machine**, as an explicit, warned, not-recommended choice in the workbench, the
     CLI, and the scripting API. It is never selected implicitly.
  Region emulation over the IR (T08-M9) runs decoders and resolvers with no VM at all and is
  tried first where it suffices. When a sample defeats it, T08-M21 moves the job to places 1 and 2
  on its own (owner decision, 2026-11-27), but only when the job allows guest execution, never to
  place 3, and with every move recorded (A38, C52). Place 2 uses the experimental `hv` observation
  layer where the provider reports it.
- Tier A fixture DLLs built in the same run from in-repo source are called natively, as
  `ir_msvc.rs` does today (decision S1, approved). Tier B fixtures (packed, protected, or
  carrying a third-party stub) run on a host only when the developer opts in with an explicit
  flag; the default local run and hosted CI skip them and record the skip.
- Commercial protectors are applied only to programs the analyst owns, and fixtures in the
  repository are benign and known-source. The same holds for the protector sources the owner
  approved on 2026-11-26 (free packers, Lethe, and the locally installed VMProtect Demo; L13):
  their fixtures are local recipes, their outputs and tools are never committed, and nothing
  runs in hosted CI.

**Agent workflow.**
- Writing and updating the plan (this file and the track specs) uses Sonnet or Haiku agents.
  Claude maintains the plan files.
- Building starts on Opus agents. Each package runs in one agent session, briefed with its spec
  section (§6 "First work packages" or the milestone row) plus this plan's contract and conflict
  rows, including the D rows that mark the spec text as needing correction.
- An Opus agent is **blocked** when the same acceptance check still fails after two fix attempts,
  when a design question is not answered by the spec or this plan, or when a file conflict cannot
  be resolved by rebasing. A blocked package moves to a Mythos agent with a handoff: package id,
  the diff so far, the failing command and its output, and the open question. Mythos agents follow
  the same constraints.
- A design question that changes a shared contract goes to the owner, not to a stronger model.
- After a package lands, a separate reviewer agent reads the diff against the package's
  acceptance checks and the conflict list before the next package in the same files starts.

## Decisions for the owner

Each open decision from the 21 specs appears once. "Rec." is the recommendation; "Blocks" lists
what waits on it. The six marked **★** matter most.

**Architecture and formats**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| A1 ★ | When does IR v1 stop growing, and how do tracks reach `ir2`? Does the cross-ISA goal justify a second x86 IR? (T13 Q9, Q3) | **Decided 2026-11-26 (owner delegated the choice; recommendation adopted).** v1 accepts fixture-proven x64 additions, each with an `ir2` parity entry; new instruction classes go only to `ir2` from T13-M2, and v1 takes none after T13-M3; each consumer adds one adapter, and v1 is retired when the last consumer ports. Confirm with Codex before T13-M2 | T13-M2/M3, T02-M5/M6, T03-M12, T04-M15, T06-M11, T07-M15, T08-M9, T09-M12, T10-M13, T12-M7/M10/M15 |
| A2 | Database backend: redb or SQLite? (T13 Q1; T11 sync server; T10 index) | redb behind `db::Store`, plus a JSON Lines dump. T10 keeps its custom index files. The sync server uses the same backend as T13 | T13-M9, T11-M13 |
| A3 ★ | Who owns project schema 2, and where does history live? (T11 d1, T01 d5, T04 d3, T07 d4) | T11 owns the single bump; history is in the `.aletheia` file, one op per line; every other track adds `Ext` kinds or `local` fields | T11-M1, T01-M2, T04-M7, T06-M5, T07-M13, T15-M7 |
| A4 | Journal value caps (T06 d2) | Per-kind caps in `kinds::KNOWN`: `type.def` up to 64 KiB per value and 4 MiB for all `type.*` values, inside the 16 MiB file cap | T06-M5 |
| A5 | Where do imported type libraries live, and how big may `data/win32/types.tsv` be? (T06 d1, d5) | Journal only analyst types and library identities; re-derive PDB, DWARF, header, and shared libraries by SHA-256. `types.tsv` ≤ 8 MiB, else deflate it | T06-M5, T06-M16, T06-P2 |
| A6 | Where do extracted artifacts and non-reproducible fixtures live? (T01 d2, d6; T17 d1) | A content-addressed `<project>.artifacts/` store created on consent; Tier B binaries as hashed release assets of a separate `aletheia-corpus-assets` repository | T01-M4/M9, T17-M9, T17-M25 |
| A7 | `.alrec` versioning (T02 d5 vs T01) | T01's rule: optional fields under `ALTR\x01`, bump only for required fields | T01-M5, T02-M9 |
| A8 | Shared PE writer, `ir::graph`, dominators (T01 d8, T03 d1/d9/d10) | First of T01-M6 and T03-M9 extracts `pe/write.rs` (T03-M14 too, if it lands first and the owner agrees); T03 owns `ir::graph`; T04-P2 owns dominators | T03-M5/M9/M14, T09-P3 |
| A9 | Auto-analysis job class and headless input cap (T13 Q4, Q8) | A separate worker job class (2 GiB, per-job wall clock, commit checkpoints); 1 GiB headless input with deny-write mapping; desktop stays at 128 MiB | T13-M10/M12/M13 |
| A10 | Keep `.aletheia` v1 JSON beside the database? (T13 Q5) | Yes, as the reviewable interchange format | T13-M9 |
| A11 | Adopt Ghidra SLEIGH specs through a pure-Rust runtime; tier-2 order (T13 Q2, Q7) | Yes, behind a `sleigh` feature, after each runtime and processor license is verified; never C++ `libsla`. Order: ARM32/Thumb-2, RISC-V, MIPS, PowerPC | T13-M0, T13-M14 |
| A12 | SMT: ship `z3.exe`? subprocess or in-process? on by default? desktop route? (T09 d1, d2, d6, d9; T03 d8) | Optional `z3.exe` in the CLI bundle with its MIT notice; subprocess only; used only when configured; `--smt-cross-check` optional; desktop gets SMT through a broker-side solver after T14-M13 and T15-M3 | T09-M3, T03-M6/M8, desktop SMT |
| A13 | Ship `aletheia-net` in release builds, and on which HTTP stack? Online hash lookup? (T11 d3, T02 d2) | Yes, behind an `intel-lookups` feature, inert until configured, on WinHTTP through `windows-sys`. No online HashDB; export unresolved hashes instead | T11-M9, T11-M13 |
| A14 | Native-API and kernel prototype source (T02 d4, T08 d4, T20 d1) | The hand-written T08-P4 table now; T02-M7, T18-M11, and T20-M11 append rows, each citing a public source; kernel record layouts in T20's `layout.rs`; WDK metadata or phnt only after a verified license | T08-P4, T02-M6/M7, T18-M11, T20-M5/M11 |
| A15 | Future of the Python engine (T09 d7, T08 d5, T03 d7, T11 d10, T17 d9) | Fix `symexec` (T09-P4), then freeze it and the Python dynamic layer as references; no Python ports of new passes; a one-way converter for legacy projects; no Atheris yet | T09-P4, T14-M4 |
| A16 | CLI shape and plugin route (T14 d1, d2; T10 d10) | First-word subcommands with today's flags as aliases for one release; wasm is the only route for pipeline passes, Python only for explicit scripts | T14-M1, T10-M1, T11-M1, T14-M11 |
| A17 | Long-term home of pending edits (T14 d5) | The sidecar now; T13's database later | T14-M2 |
| A18 | Diffing storage and codecs (T10 d2, d3, d4) | Custom append-only index files; defer `.BinDiff` import; hand-written protobuf codec | T10-M7, T10-M9 |
| A19 | Dynamic backends (T08 d6, d8) | Decide on TinyInst after T08-M5 measurements; the emulator follows T13's `ir2::eval` | T08-M9 |
| A20 | ABI build choices (T07 d3, d5, d6, d7; T04 d7) | x86 conventions now on `AbiEffect`; hand-maintained noreturn TSV; T05 parses Go `pcsp`; `gimli` as a direct dependency with `read` only; keep the x86 lightweight renderer until T04-M17 | T07-M9/M10/M12, T04-M17 |
| A21 | Signature tooling (T05 d2, d3, d5) | Retire `build_library_fingerprints.py` once `--emit-v1` is byte-identical; a separate `aletheia-signatures` repository indexed by T16's registry and signed with T14's scheme; `.pat` import local only, no IDA `.sig`; evaluate WARP after T05-M3; 8 MiB cap per bundled set | T05-M1/M7/M13 |
| A22 | Evidence model location (T15 d6) | Frontend adapters now; a core type only if T14 or T17 need it headless | T15-M9 |
| A23 | How do T03's analyst assumptions persist? (T03 d13) | A T11 journal `Ext` kind `deobf.assumption`, keyed by RVA plus sample SHA-256 with its own cap; until T11-M1, only in the request's `PipelineSpec` | T03-M6 |
| A24 | When does T04's `ir2` port land? (T04 d11) | T04-M15 after T04-M4 (wave 5), because `ir2` output without registers needs T04-P6 and M4's variable recovery | T04-M15..M20 |
| A25 | Journal identity in multi-program projects (T13 Q11, with T11) | An optional `program: Sha256` on each op, defaulting to the project's `sample_sha256`, so single-program projects are unchanged | T13-M17 |
| A26 | Where do devirtualization descriptions, caches, and stage results live? (T12 d9) | T13's analysis database (C15); no journal kind, since they are re-derivable; agree with T13 before T12-M9 | T12-M9 |
| A27 | Claim label for emulation results (T18 d1, T20 d8; D48) | No new label. "Proved (concrete IR evaluation, model vN)" only when every input is a constant from the image and no stub supplies a value (T18's decoders); otherwise "tested on N emulated runs" naming the model version and stubs (T20's dispatch recovery); "observed" stays for real runs | T18-M8/M9, T20-M5, C4 |
| A28 | Labels and imported program-model edits (T15 d10, T14 §7) | T11 adds a `label` `Ext` kind and T14 adds `program.*` proposal kinds, both on T11-M16's validators | T15-M17, T14-M2 `label` proposals |
| A29 | One `#US` reader and one managed object model (T19 d11, T18 d4; D42) | T18-M2 reads `#US` through T19-P1's `MetadataView`; one `managed::eval` (`Heap`, `bcl`, `call`) built by whichever of T18-M18 and T19-M6 starts first, the other reviewing; T18 keeps decryptor discovery and presentation | T18-M2/M18, T19-M6 |
| A30 | T04 seams for managed code (T19 d2) | Yes, as T04-reviewed hunks in T19-M3 and T19-M16: a `structure_blocks` entry point, `ExprKind::Managed` and `StmtKind::Managed`, `VarAnchor::ManagedLocal` and `StackTemp`, `Dialect::CSharp` and `Dialect::Python`. If declined, T19 needs its own structurer (one more L) | T19-M3, M16 |
| A31 | T13 additions for WebAssembly (T19 d3) | Yes, reviewed at T19-M10: `ArchId::Wasm32` and `SourceOrigin::Wasm { func_index, offset }`; per-function locals as `Register`-space offsets above a fixed globals block; non-PE artifacts reuse `SourceOrigin::Recovered` | T19-M10 |
| A32 | Journal kinds for managed and embedded items (T19 d4) | T11 adds `managed.name` and `managed.comment` keyed by token, module MVID, and sample SHA-256, and `embedded.*` keyed by artifact SHA-256 plus offset, with 4 KiB caps | T19-M3, T19-M11 annotations |
| A33 | Where do managed types live in `TypeRef`? (T19 d5) | T06 reserves a library-id range for per-module managed type tables; until then managed nodes carry their type in `ManagedExpr` | T19-M3 typing |
| A34 | Registry pack kind for type libraries (T06 d10, T14-M19) | A data-only `type-library` kind beside `signature-pack`, payload an `.altypes.json` checked by T06-M16's validator, inert until enabled; T16's index v1 keeps rejecting it until T14-M19 adds the manifest variant, and the index revision is agreed first | T14-M19, T16-M9 |
| A35 | Do trace values count as "observed" for inferred types? (T06 d11) | Only rows from a real recorded run count as observed (C4); emulated rows stay `Emulated` until A27's label applies | T06-M17, T15-M24 |
| A36 | Kernel-debug client: native or through `kd.exe`? (T20 d10) | A minimal native client over T08-M19's `KernelTransport` first. If its live check fails, drive the analyst's own `kd.exe` or `cdb.exe` and parse text (a Microsoft tool, not redistributed). The owner decides whether the native client's cost is acceptable | T20-M27 |
| A37 | Journal kinds and `EnvSpec` seeding for decoding recipes (T18 §7, C43) | T11 adds `recipe.def` and `recipe.apply` as `Ext` kinds with caps; T08's `EnvSpec` accepts seeded data regions and argument registers (T08's spec does not list that field yet) | T18-M20, T18-M21 |
| A38 | What "automatic" escalation from emulation to observed execution means (owner request 2026-11-27; T08 d11) | The ladder moves on its own through region emulation, the built-in sandbox, and the analyst's VM (with the experimental `hv` layer where a provider reports it), but only when the job already allows guest execution (`--allow-guest`, the desktop setting, or `allow_guest`); otherwise it stops with `escalation.needs_guest` and names what it would do. It never enters this machine and never turns a failed guest job into a host run (C42). Every move and reason is evidence (C52). Running a sample in a guest without that allowance would change C42 and needs a new decision. Also open: whether `ProbeExecuted` should escalate by default (the spec says yes, with `probes: record` as the opt-out) | T08-M20, M21 |
| A39 | Shared handler knowledge packs: scope, distribution, and L5 (owner request 2026-11-27; T12 d10) | Build the mechanism (T12-M18, M19) and a registry pack kind (T14-M20, with T16's index revision agreed first, as for A34). Only knowledge from the analyst's own known-source programs or public research goes into a shared pack, and review reports provenance as "attested, not verified". Nothing is bundled with Aletheia's releases, which is how this plan reads L5. The owner decides who maintains a shared pack and where it is hosted; the plan schedules neither, and a pack's usefulness depends on that ongoing human work as protectors change. T11 may add a `devirt` library kind to exchange bundles (optional) | T12-M18, M19, T14-M20, T16-M9 |
| A40 ★ | Cover Python decompilation, Java, and Android (owner decision 2026-11-27; T19 d12 to d14, T21 d1 to d8) | **Decided 2026-11-27 (owner decision): there is no rush, quality at launch matters more than speed, and the suite should be impressive when it launches.** Python: real decompilation of `.pyc` to readable Python for CPython 3.8 to 3.13 (listing only for 2.7 and 3.14), with structured control-flow recovery, name and constant recovery, evidence links, a recompile-and-compare check per version, a verification matrix, modified-`.pyc` recovery, py2exe and cx_Freeze containers, Nuitka and Cython routed to the native path, and a version onboarding kit: T19-M22 to M29, on M16. Honest limits: the existing open-source Python decompilers handle 3.9 and later poorly (not verified here), which is the opportunity, and each CPython release changes the bytecode, so this needs ongoing maintenance. Java and Android: a new track, T21 (not folded into T19, because T19's spec forbids process spawning and T21 needs a limited external-process adapter, and because T19 already has 29 milestones), proposed to Codex. Design: run the analyst's own CFR, Vineflower, Procyon, or JADX as separate processes, and add Aletheia's evidence links to bytecode offsets, deobfuscation, project integration, diffing, threat-intel, a recompile check, JNI hand-off to the native path, and a native method decompiler (T21-M17, droppable by T21 decision J2). The critical path does not change. Still open: T04 `Dialect::Java` and T13 `SourceOrigin::Bytecode` reviews (C54), the networked fetch of Android build tools (T21 J5), and Codex's acceptance of T19-M22 to M29 and T21 | T19-M22..M29, T21-M1..M17 |

**Analysis behavior defaults**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| B1 | Should the default pipeline apply `tested` rewrites? (T03 d2) | No. Show them as suggestions; Aggressive is an explicit, warned opt-in labeled not recommended that keeps each label | T03-M1, T03-M13 |
| B2 | Make the C dialect the default at T04-M4? Other dialects? (T04 d1, d8) | Yes, with Evidence one toggle away; defer a Rust-like dialect | T04-M4 |
| B3 | Duplicate small return tails to remove gotos? (T04 d2) | Yes: at most 4 statements per tail and 64 per function, marked and linked to the same bytes | T04-M8 |
| B4 | Automatic names (T04 d5, T06 d4, T02 d6) | Prototype-derived names on, loop-counter names off; inferred scalars and generic names applied, semantic names only as suggestions; `Matched` API hashes never rename | T04-M5, T06-M1, T02-M4 |
| B5 | Type inference default (T06 d3) | On for the selected function, styled as inferred; interprocedural opt-in until T13 budgets are measured | T06-M3/M6 |
| B6 | Assume the platform default convention when evidence is absent? (T07 d2) | Yes for rendering, labeled "assumed", never propagated as `Must` | T07-M5 |
| B7 | Library hide policy (T05 d3) | Collapse, never remove; only bundled or reproduced sets with verified references; from T05-M3; the analyst may collapse a `ReferencesDiffer` function or trust a local set after a warning | T05-M3/M5/M7 |
| B8 | Prologue and pointer-scan discovery on by default? (T13 Q6) | Yes, labeled low-confidence, never overriding metadata or user edits | T13-M10 |
| B9 | Default alias policy (T09 d3) | `Sound`; `DistinctBases` only as a toggle that shows its assumption | T09-M4a |
| B10 | Primary name for a forwarded import (T02 d3) | The declared name (`kernel32!HeapAlloc`), target second | T02-M2 |
| B11 | Self-validation in the app (T04 d6) | Tests and CLI `--validate` first; app opt-in later | T04-M3 |
| B12 | AST JSON stability (T04 d4) | Experimental until T04-M13, then additive-only within v1 | T04-M13, T14 |
| B13 | Migration and clustering defaults (T10 d1, d5, d6, d7, d8; T11 d11) | Drop the TypeScript matcher at T10-M6; single linkage with bridge flags; preselect `Exact` migrations but apply only on an explicit action; weak pairs only with `--include-weak-pairs`, labeled not recommended; TLSH later after a license check, never ssdeep; no features inside projects | T10-M5/M6/M8 |
| B14 | Intel and collaboration defaults (T11 d4–d9) | Sync server after bundles; signatures optional unless a workspace requires them; no real-malware config extractors in-tree; TLP:AMBER, MISP `distribution: 0`, `published: false`; random local actor ids; at most 32 bytes of sample per report statement | T11-M3/M11/M12/M13 |
| B15 | UI defaults (T15 d1, d3, d4) | Layout and keymap per user; tour sample generated in the app; bare single keys on in code views with a toggle | T15-M1/M5/M13 |
| B16 | UPX NRV and Detect It Easy (T01 d1, d7) | Decode LZMA natively; dynamic capture covers NRV; never port UCL or UPX code. No DIE import for now | T01-M10, T01-M3 |
| B17 | Type interop and headers (T14 d8; T06 d6, d7) | Type interop waits for T06; a hand-written bounded C header parser; export as a C header plus Aletheia JSON | T06-M5, T14-M6 |
| B18 | Execute traps by default in the unpacker; follow injection into pre-existing processes? (T01 d4, d3) | Execute traps on, with precise single-step one option away; pre-existing processes recorded only, opt-in per run | T01-M7/M8 |
| B19 | Runtime metadata types on by default? (T06 d9) | Go, Delphi, Objective-C, and Swift types on when their reader validates; Rust no-PDB vtable and niche results only as suggestions | T06-M12..M15 |
| B20 | IR-shape index default (T13 Q12) | Off; built on first query or with an `analyze` flag | T13-M18, T15-M19 |
| B21 | String and annotation defaults (T18 d3) | CLI `--strings` runs decoders at default budgets; the desktop offers decoder runs as an explicit action and turns them on after T17-M10 timings; untyped constant naming off, available as a labeled heuristic toggle; reports cap at 65,536 items, paged on the desktop | T18-M1, M8, M11, M17 |
| B22 | Sigma rules generated from one run (T11 d13) | `status: experimental`, `level: informational`, with the provider class and trace hash in the description, since one run proves only that the behavior was observed once | T11-M19 |
| B23 | Semantic function search: default and evidence (T10 d11) | Off by default. Embed strings, API names, and callee names only, not pseudocode (larger, depends on T04, and sends more of the sample out); local providers first; revisit after T10-P9 numbers exist | T10-M15 |
| B24 | Export of a function with unsupported nodes, and LLVM IR scope (T04 d12, d13) | Skip and report with a stable reason id; never emit a stub body, which would read as recovered code. LLVM IR for one function in T04-M22; a module form can reuse M21's scope code later | T04-M21, T04-M22 |

**Safety, execution, and access**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| S1 ★ | May Tier A fixture DLLs built from in-repo source run natively on CI and analyst hosts, including the Microsoft runtime initializers they import? (T17 d2) | **Decided 2026-11-26: yes.** Tier A runs natively as today (`/NOENTRY`, allowlisted imports, no TLS, hash-checked loads in a job-object child). Tier B on a host is allowed but not recommended: opt-in flag with a warning, skipped by default and in hosted CI | T17-M1/M4, every `*_msvc.rs` test |
| S2 | The desktop Dynamic Analysis pane executes on the host today. Keep it in public releases? (T16 d5, T15 d5) | **Decided 2026-11-26: keep it permanently.** Label it "executes on this machine, not recommended" behind its confirmation. When T08 ships, the guest becomes the default and host execution remains a selectable provider | T16 Stage 1 copy, Stage 3 gate, T15-M11 |
| S3 | Dynamic topology and providers (T08 d1, d2, d3, d7) | **Order decided 2026-11-26:** built-in disposable sandbox as the one-click default (Windows Sandbox first), then the analyst's VMware or Hyper-V VM, VirtualBox last, and this machine only as an explicit, warned, not-recommended choice, never a default or a fallback (C42). The non-Windows sandbox provider is now T08-M16 (QEMU on Apple Silicon is S9). Host workbench plus guest probe as the default topology; a fresh, empty, size-capped collection folder per Sandbox run; live writes follow S6 (any chosen provider, always logged), not "guest only" | T08-M8, T08-M12 |
| S4 | Contained headless use (T14 d3, d6; T16 d11) | MCP over stdio only for v1; `serve` and `mcp` contained by default after T14-M13 with an `--in-process` opt-out; a `--contained` CLI mode for `analyze` and `batch` after M13, as the next free T14 id if accepted | T14-M3/M13 |
| S5 | How do T01's in-repo injecting and self-modifying fixtures F1–F6 run? (T01 d9) | In a T08 provider by default; on a developer host only with the Tier B opt-in flag that warns; hosted CI skips them and records the skip (T17-M25 marks them `execution: opt_in`) | T01-M7/M8, T17-M25 |
| S6 | Live writes outside the guest (T08 d7) | Allowed on whichever provider the analyst chose, always logged in `INST`, never written to the sample file. This replaces S3's still-open "live writes only in the guest" recommendation; the non-Windows provider S3 leaves open is now T08-M16 | T08-M12, T15-M11 |
| S7 | Do the Tier A rules cover in-repo executables and generated harnesses? (T08 d9, T20 d4) | Yes for T08's in-repo debuggee EXEs under the same build, hash, and job rules; T20-M10's replay harness is built as a `/NOENTRY` DLL, which S1 already covers. Otherwise those tests move behind `ALETHEIA_DYNAMIC_GUEST=1` | T08-M3/M4/M5/M10/M13/M15, T20-M10 |
| S8 | May in-repo C# fixtures run under the .NET runtime on CI and developer hosts? (T19 d1) | Yes, with S1's managed equivalent: built in the same run, hash-checked before load, run in a job-object child, no network, no assembly outside the build output and the runtime. Until confirmed, managed code validates by IL evaluation only | T19-M1..M7 truth, object-heavy validation |
| S9 | QEMU on Apple Silicon (T08 d10) | Offer an x64 Windows guest under TCG, labeled slow and timing-visible; assert T08-M16's acceptance on Linux KVM only | T08-M16 |
| S10 | Gate the Python engine's host-executing functions before PyPI? (T16 d13) | T14 adds a required keyword (for example `accept_host_execution=True`) to `run_unpack` and `run_trace` before the PyPI release; at minimum the package description carries the S2 label (T16-M8) | T16-M8, T14-M4 |
| S11 | May the crash fixture import `dbghelp` (`MiniDumpWriteDump`), and do Tier A EXEs run natively? (T17 d12; extends S7) | S7's recommendation (yes for in-repo EXEs under the same build, hash, and job-object rules), and `dbghelp` added to the import allowlist for the crash fixture only. Until decided, T17-M28 and M29 EXEs are skipped as `ExeNotApproved` and their truth is still checked | T17-M28, T17-M29 |
| S12 | Which tier covers fixtures that run in a guest? (T20 d9) | T20-M22's `fuzz_target.c` and the driver fixtures of T20-M26 to M28 run only inside a guest behind `ALETHEIA_DYNAMIC_GUEST=1`, never on the host and never in hosted CI; S1 approves DLLs only | T20-M22, T20-M26–M28 |
| S13 | May the Python verification matrix run in-repo fixture functions, original and recompiled, under the pinned CPython in the test harness to compare behaviour on 64 inputs? (T19 d13) | Yes, as S1 and S8 allow for in-repo native and managed fixtures: built in the same run, no network, no sample code. Until confirmed, T19-M26 compares recompiled bytecode only | T19-M26 behaviour check |

**Legal and licensing**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| L1 ★ | May tables derived from Microsoft binaries ship: DLL export names, ordinals, syscall numbers (T02 d1), and hash-only signature catalogs from MSVC and Delphi libraries (T05 d1)? | **Decided 2026-11-26 (owner delegated the choice; recommendation adopted).** No Microsoft-DLL tables at first: ship the generators and let analysts build per-build tables. Keep the MSVC hash-only catalogs bundled after a short legal check; Delphi community-only; never store code bytes. T18's NT field and constant tables follow the same rule (T18 d5) | T02-M4/M8, T05-M1/M6/M7, T18-M11/M12 |
| L2 | How do ATT&CK and MBC catalogs ship under MITRE's terms? (T11 d2) | A pinned build-time ID-to-name table with MITRE's notice once the owner accepts the terms; otherwise IDs only plus an analyst-imported catalog | T11-M8 |
| L3 | Is the LLVM-IR obfuscator fork at `622620e` license-compatible? (T17 d10) | Confirm before any CI use; otherwise `obfgen` only and the fork stays local | T17-M8, T03-M2/M6/M7 corpus checks |
| L4 | Is Tigress acceptable as an optional, locally installed fixture tool? (T12 d3, T03 d5) | Yes, local only, never in CI; commit sources, scripts, and hashes, never its outputs | T12-M12, T17-M11 |
| L5 | Publish results against named commercial protectors, or ship descriptions for them? (T17 d5, T12 d4) | Metrics only where the protector's license allows; never ship built-in descriptions | T12-M13 |
| L6 | Publish IDA or Binary Ninja comparisons? (T16 d3, T17 d4) May ILSpy serve as a scorer? (T19 d8) | No; Ghidra only. ILSpy (MIT) only as a local, internal scorer; publish nothing from it until the owner extends L6 | T16-M7, T17-M7, T19 scoring |
| L7 | Contributor terms (T16 d6) | DCO, no CLA | T16-M2 |
| L8 | Ship prebuilt type libraries beyond Win32 metadata? (T06 d8) | None until each source's license is verified; WDK, `ntoskrnl`, and UEFI libraries are T20's, after A14 | T06-M16, T20-M11 |
| L9 | Source of API one-line summary text (T18 d2) | Generated lines plus curated sentences written in-repo; no Microsoft documentation text (non-MIT, not verified, and a network fetch) | T18-M13 |
| L10 | AutoIt fixtures and decoding (T19 d7) | Local-only acceptance; CI uses an in-repo test encoder; read AutoIt's terms on decompiling compiled scripts before T19-M12 ships a decoder | T19-M12 |
| L11 | UEFI GUID and service tables (T20 d2) | Hand-written from the UEFI and PI specifications now; an EDK2 `MdePkg` generator only after its BSD-2-Clause-Patent license is checked | T20-M7, T20-M11 |
| L12 | Advisory data for vulnerable-component flagging (T20 d11) | Bundle none. The analyst imports `aletheia-advisories` or OSV files they obtained, and any network lookup is an explicit T11 action. A bundled snapshot needs each source's license verified first | T20-M24 |
| L13 | Which protectors may build unpacking and devirtualization fixtures? (T17 d13) | **Decided 2026-11-26 (owner decision).** (1) Free packers, (2) the owner's own protector Lethe, and (3) the VMProtect Demo installed on the development machine. Rules: only the project's own benign known-source programs are protected; protected outputs and protector binaries are never committed and never run in hosted CI; every fixture is a local recipe whose manifest records inputs, tool version, tool SHA-256, and command line, so another person with the same tool can rebuild it; by default protected fixtures run only in the built-in sandbox or the analyst's VM, with host execution the explicit, warned, not-recommended opt-in of "Operating constraints"; a licence check is a precondition before any protector-derived artefact is published (extends L5). Still unverified: the free-packer list (candidates only), the VMProtect Demo's command line, output limits, and licence, and Lethe's output licence. Adds T17-M34 (Lethe) and T17-M35 (VMProtect Demo) | T17-M34, T17-M35, T12-M13, T01 fixtures F10–F12 |
| L14 | Which Java and Android tools may Aletheia bundle, link, or run? (T21 d3) | **Decided 2026-11-27 (owner decision, with A40).** Only MIT-compatible code may be bundled or linked; Apache-2.0 tools run as separate, analyst-installed processes; nothing is bundled in v1. Checked through each repository's GitHub licence metadata on 2026-11-27, full licence texts not read: CFR MIT; Vineflower Apache-2.0; JADX Apache-2.0; dex2jar Apache-2.0; Krakatau Apache-2.0; JetBrains Fernflower mirror Apache-2.0; ProGuard GPL-2.0 (local fixture tool only). Procyon: the repository page labels it Apache-2.0 but the API reported no recognized licence, so it is **not verified**. JD-Core, Bytecode Viewer, and the commercial tools (JEB, Allatori, Zelix KlassMaster, DexGuard) are not verified and are not used. Re-read each licence text before any redistribution step | T21-M7, any later bundling |

**Project and distribution**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| P1 ★ | Signing route and publisher name (T16 d1; T15 d2, d9) | **Deferred 2026-11-26 (owner delegated the choice).** No signing route or publisher name is chosen now; both are decided at the first public release. Earlier recommendation, kept for that decision and not yet adopted: SignPath Foundation's free OSS program first, Azure Trusted Signing as fallback; an Apple Developer ID for macOS, which also unblocks the macOS worker sandbox; T16 owns signed macOS packaging | T16-M6, T16-M11, T15-M14 |
| P2 | Positioning (T16 d2) | "Alongside Ghidra" through 0.x; "instead of" only where the benchmark shows parity | README, docs site, T16-M10 |
| P3 | SECURITY.md wording (T16 d4) | Replace the sentence about anti-cheat-evasion tooling the maintainers develop elsewhere with a clean-room provenance statement that does not mention the other work, and keep the commitment. Reword the out-of-scope "hide a debugger from a sample" bullet, which conflicts with T08-M6's cloak, so analysis-side cloaking is in scope and only evasion of third-party anti-cheat, EDR, or platform protections stays out | T16-P3, Stage 1 |
| P4 | Reserve package names (T16 d7, T14 d4) | Reserve `aletheia-cli` on crates.io and `aletheia-re` and `aletheia-native` on PyPI now (availability not verified); publish `aletheia-api` once 0.x stabilizes | T16-M8 |
| P5 | Move to a GitHub organization before Stage 2? (T16 d8) | Yes; keep the old attestation verify commands in docs | T16-M12 |
| P6 | Community channels and code-of-conduct contact (T16 d9, d10) | GitHub Discussions plus a bridged Matrix room; a project alias for enforcement, created before Stage 1 | T16-M2 |
| P7 | Untracked root files (`bus.mjs`, `build_probe.bat`, `pdata_probe.c`, the handoff doc) (T16 d12) | Add `.gitignore` entries (landed by T16-P4) | T16-M1 |
| P8 | Wheel and platform targets (T14 d7) | abi3-py312 first, then Linux x64, then macOS arm64, each after core builds there | T14-M4, T16-M8 |
| P9 | Quality gate policy (T17 d3, d6, d8; T07 d8) | No-regress with tolerance 0 for counts and 0.5 points for rates over at least 200 items, plus must-hold invariants; track targets informational until met once; performance gates only on a self-hosted runner on `main`; truth extraction independent of the engine's debug-info code where possible | T17-M5, T17-M10 |
| P10 | May the nightly install toolchains? (T17 d11) | Yes, nightly only: LLVM, Go, the .NET SDK, and a 32-bit Python through SHA-pinned setup actions or hash-checked downloads; PR jobs use what the image has; agent sessions keep the no-network rule | T17-M17..M24 hosted lanes |
| P11 | An offline NuGet cache for crossgen2 and ILCompiler (T19 d6) | One owner-approved networked step through T17's `build --fetch`, recorded with versions and hashes, on D: | T19-M8/M9, T17-M23 local recipes |
| P12 | Keep T20 as one track or split kernel and firmware? (T20 d5) | One id; its milestone chains are independent | — |

**Unowned work (from [Gaps](#gaps-no-track-owns-yet))**

| Id | Question | Rec. | Blocks |
|---|---|---|---|
| G1 | Who owns string recovery depth? | **Resolved by the correction pass:** T18 (T18-M1..M10, M18) | — |
| G2 | Who owns generated annotations (status codes, PEB/TEB fields, API summaries)? | **Resolved by the correction pass:** T18 (T18-M11..M13) | — |
| G3 | Symbol-server PDB fetch (T05 d6, T11 d12; D39) | **Applied in spec (D39).** T11-M18 builds the `aletheia-net` provider, egress log, cache, limits, and CLI; T05-M14 builds the CodeView request, identity check, and `Imported` publics, and depends on T11-M18. Off by default, with a confirmation per request. The owner may still redraw the line | — |
| G4 | Cipher-structure recognition (T05 d6) | T05-M15 and M16 plan it, with T04-M11 rendering; keep it in T05 and withdraw the earlier T04-idiom route | T05-M15, M16 |
| G5 | Managed code (C# pseudocode from IL, embedded Python bytecode and scripts) | **Resolved by the correction pass:** T19 | — |
| G6 | Byte patching and a single-instruction assembler (T03 d12, T15 d8; D35) | **Applied in spec (D35).** T03-M14 owns `PatchList`, the assembler, and the writer (T15-M18 binds to it, and T03 holds the C25 writer and iced features); T13 re-analyzes the patched copy as a lineage member; T13-M19 is withdrawn, and its x86-32 assembler coverage becomes a later T03 milestone (not yet numbered). The owner may still redraw the line | T15-M18 |
| G7 | Optional assisted annotation | **Resolved by the correction pass:** T14-M16, reviewed in T15-M10 | — |
| G8 | Kernel dynamic targets and driver loading (T20 d3) | **Planned (T20 decision 3):** T20-M26 (driver session in the analyst's own VM with test signing), T20-M27 (kernel-debug tracing over T08-M19), T20-M28 (IOCTL fuzzing and bugcheck triage). The owner says Windows Sandbox cannot load test-signed drivers (not verified here), so the analyst's VM is used; this machine is a warned opt-in through `HostExecution::Accepted` with no kernel debugging | T20-M26–M28 |
| G9 | Firmware volumes and TE images (T20 d6, d7) | If assigned to T20, the next free id (T20-M29; M21 to M28 are taken): a TE loader through `program::Loader` plus FV/FFS extraction on T01's `carve`. ARM64 drivers and AArch64 UEFI wait for T13-M6 and T07-M11 | none scheduled |

## Success measures

Every target below is checked by a T17 scorer or a milestone acceptance test on the known-source
corpus, and every public number goes through the T16 claims ledger.

| Pillar | Measure | Target | Checked by |
|---|---|---|---|
| Unpacking (T01) | UPX canary OEP in the sandbox | RVA `0x125cc`, never a hit inside UPX1 (today: timeout at 90,434 ms, no candidate) | T01-M7, T01-M14 |
| | Raw canary detection time at default settings | < 5 s (26,179 ms in Sandbox today) | T01-M7, T01-M14 |
| | Staged fixtures (TLS, three-stage, self-hollowing, APC) | Every stage in order; every payload hash equals its source | T01-M7/M8 |
| | Static vs dynamic UPX unpack | 0 unexplained pages | T01-M10 |
| | Emulated depacker output | Equals the native call's output | T01-M13 |
| API names (T02) | Call sites named on plain and UPX builds | ≥ 95% | `t02` scorer (T02-M15 or T17-M32, D49) |
| | Call sites named on hashed-resolver, `GetProcAddress`, and syscall builds | ≥ 90% | `t02` scorer (T02-M15 or T17-M32, D49) |
| | Wrong names graded declared, proved, emulated, or observed | 0 | T02 DoD |
| Deobfuscation (T03) | Inserted obfuscation sites the lifter models that are removed | ≥ 90% on `obfgen` (and OLLVM-fork recipes once L3 clears) | T17-M8 scorer |
| | Accepted rewrites that fail validation; changes to plain builds | 0; 0 | T03 DoD, negative control |
| Decompilation (T04) | Register names and flag references in the C dialect on eligible functions | 0 | T04-M4 |
| | Total gotos on the corpus | ≤ Ghidra's, each with a reason | T04-M8, T17-M7 |
| | AST interpreter vs IR evaluator | Agrees on ≥ 64 inputs per function, non-leaf functions through call events | T04-M3 |
| | `ir2` fixtures rendered without `Asm` or register names | Every T13-M3..M8 fixture function | T04-M15..M19 |
| Library ID (T05) | Hide-eligible labels that agree with the PDB | ≥ 99.5% | T05-M6 |
| | Bundled MSVC toolsets | ≥ 3 (`/MT` and `/MD`, x64 and x86) | T05 DoD |
| Types (T06) | Wrong types on fixtures | 0, with exact/compatible/unknown counts published beside Ghidra's | T06-M10 |
| ABI (T07) | Parameter count exact on observable parameters | ≥ 95% at `/Od`, ≥ 90% at `/O2` | T07-M5, `t07_abi` scorer |
| | Stack pointer known on reachable instructions | ≥ 99%; `stdcall` purge exact on every fixture; no false noreturn | T07 DoD |
| Dynamic (T08) | VM providers completing revert, run, collect, revert | ≥ 2; this machine never preselected | T08-M8 |
| | Built-in sandbox on Linux KVM | One recorded raw-canary run; base image SHA-256 unchanged | T08-M16 |
| | Raw canary under the new engine | Within the 30 s default (60 s today) | T08-M3 |
| | Memory scan on the synthetic PE plus dump | Exactly four findings; zero on clean and rebased dumps | T08-M17 |
| | TLS 1.3 loopback golden | Decrypts with its key log and not without | T08-M18 |
| Symbolic (T09) | "Reached" results replayed in the evaluator before reporting | 100% | T09 DoD |
| | MBA rules proved with Z3 at 16, 32, and 64 bits | All 10 | T09-M3 |
| Diffing (T10) | Per-stage precision and recall with name anchors disabled | Published per release; no wrong `Exact` or `Strong` pair on the patch fixture | T10-M3, T10-M14 |
| Intel (T11) | Merge algebra on fixtures | Commutative, associative, idempotent | T11-M1 |
| | Network code in `aletheia-core` | None (CI guard) | T11-M9 |
| Devirtualization (T12) | Ladder rungs 1a–1h with no built-in description | All pass; pseudocode ≤ 2× the plain build's statement lines; ≥ 256 agreeing inputs | T12-M7/M10 |
| Lifting and scale (T13) | General-purpose integer `Unknown` in fixture bodies | 0 | T13-M3 |
| | Function-start precision and recall at MSVC `/O2` vs PDB | ≥ 99% | T13-M10 |
| | 100k-function PE: seeds, discovery, CFG, xrefs | ≤ 60 s on 8 threads, ≤ 2 GiB peak, reopen ≤ 2 s | T13-M12 |
| Access (T14) | Wheel parity with the CLI | Every `ReportMode` | T14-M4 |
| | MCP and assistant writes | Proposals only; assistant proposals marked unverified | T14-M3, T14-M16 |
| Workbench (T15) | Rendered rows per view | ≤ visible + overscan | T15-M2 |
| | Function view latency, 2,000 instructions | p95 ≤ 50 ms cached, ≤ 300 ms uncached | T15-M3 |
| | New-user tour | About 10 minutes | T15-M13 |
| Verification (T17) | Analysis tracks with a scorer and a baseline | T01–T13 and T18–T20, with T02's and T11's IOC scorers each planned twice (D49, D50) | T17 DoD |
| | PR smoke tier; nightly | ≤ 15 min; ≤ 3 h | T17-M5 |
| Strings (T18) | Per-storage and per-encoding recall on T17-M22's corpus | Published per release | T18-M15 |
| | Wrong plaintext among non-heuristic decoded strings on fixtures | 0 | T18 DoD |
| Managed and embedded (T19) | Reducible C# methods rendered with gotos; integer-only methods whose recompiled C# disagrees under IL evaluation | 0; 0 on 64 inputs each | T19-M3 |
| | Python listings vs CPython `dis` | Equal for every supported version | T19-M11 |
| Attack surface (T20) | Entry, IOCTL, and opnum precision and recall against fixture manifests and T17-M24 truth | Published per release; IOCTL codes exact | T20-M19 |
| | Answers that say "unreachable", "safe", or "vulnerable" | 0 | T20 DoD |

**Versus Ghidra.** Each release publishes, from the same scorers: function-start precision and
recall, gotos and nesting, parameter recovery, type accuracy, and cold and warm timings, with every
loss shown and Ghidra's configuration stated (T17-M7/M13, T16-M7).

**Adoption** (T16 stage gates, measured only from public GitHub counters, with no telemetry):

| Stage | Gate | Targets (owner-adjustable starting points) |
|---|---|---|
| 1 Preview (0.3) | Signed Windows release from a hosted tag, clean-machine install, winget and Scoop, docs with 3 runnable tutorials, `claims_check --strict`, SECURITY v2, threat model, host pane labeled "executes on this machine, not recommended" (T16-M13) | 1,000 release downloads; ≥ 5 external merged PRs; median first response ≤ 3 business days |
| 2 Beta (0.5–0.6) | Benchmark page from T17 scorecards, cross-platform CLI, registry live, ≥ 2 maintainers, built-in sandbox as the Windows default (T16-M14, T08-M8) | 2,000 stars; 25 external contributors; ≥ 10 registry entries from ≥ 5 publishers; a FLARE-VM or REMnux package; fast CI lane p50 ≤ 10 min |
| 3 1.0 | API semver gate, LTS policy, benchmark v2 including deobfuscation, the built-in sandbox as the default dynamic place on every shipped desktop platform (T08-M8, T08-M16), host execution kept as a labeled provider | 8,000 stars; 100 contributors; ≥ 3 maintainers from ≥ 2 organizations; ≥ 50 registry entries; one independent published evaluation |

## Review status

Every track spec was reviewed and corrected in place during the 2026-11-26 correction pass. No
spec ran a build or a test, by rule, so every acceptance check below is unproven. Unresolved
concerns, per track, including what each spec's own pass left undone and what is already done in
code (as the second pass's per-track digests report it):

- **T01.** UPX method and format numbering is from memory. Single-step throughput is inferred.
  Unverified: whether the UPX win64 stub writes into its own UPX1 pages, loader order of the system
  breakpoint vs TLS callbacks, whether conhost or WER appear as debug children, whether the desktop
  cache admits a 256 MiB capture, and the licenses of `lzma-rs`, `cab`, and `lzxd`. The kernel-write
  and ping-pong trap behaviors are hypotheses until F6 runs. The spec is 650 lines, about 50 over
  target (the handoff section, T01-P6, and T01-M14). Already done in code: `unpack/targets.rs`
  removes the entry+1 false positive with a byte baseline (`snapshot_targets`, 8 MiB) pinned by a
  test, which is part of T01-M1 and T01-P1 (the pure `classify`, `UnpackResult.candidates`, and the
  rsp and `MEM_MAPPED` signals are not in code); `EntryRegion` capture with import-slot collection
  (`capture.rs`, `capture/imports.rs`) is part of T01-M5 and produced a verified 4,096-byte raw
  canary capture (the `MainImage` and `Allocation` kinds and the optional `.alrec` fields are not).
  Codex handed all of T01 to Claude (checkpoint on branch `codex/workbench-reliability`, HEAD
  335af17a). Left undone: the spec's author did not recompute the checkpoint hashes, re-run the
  probe, or build anything, so the 26 s and 90 s timings are Codex's recorded results; T01-M14 is
  withdrawn if T01-P6 shows single-step cannot reach the OEP; T08 §4.10 and T14-M15 were not
  re-read for T01's references; T01's own CLI subcommands are now T14-M18; F1–F6 wait on S5, and
  the EXE canaries on S7.
- **T02.** The `/DELAYLOAD` and `/guard:cf` fixtures may not link under `/NODEFAULTLIB /NOENTRY`.
  The raw-canary miss explanation is inferred. Emulation budgets are placeholders. Real ntdll
  export counts against the 4,096-entry cap are unchecked. Left undone: T02-P1 is large and has
  only a conditional split rule; T02-M15 (the scorer and four corpus variants) has no first
  package, waits on T17-M4 (wave 4), sits before M14 in the table, and duplicates T17-M32 (D49);
  T09-M13 now owns side-effect API models (T02 appends rows); T02-M9 now depends on T08-M8 (and
  T08-M16 off Windows) and T02-M13 on T17-P6 and T17-M17; kernel prototypes are T20's. The spec
  was not re-counted against the 600-line limit (516 lines before the edit).
- **T03.** Not checked end to end: the evaluator's anti-disassembly mode (M4), the PE-export
  unwind plan (M9), iced `BlockEncoder` relocation, and the synthetic-VA consumer audit (M5). The
  90% target can be scored only after T17-M8. T03-M15 assumes the evaluator reads code bytes from
  file pages (its byte-flip acceptance check), which must be confirmed when it is built. Left
  undone: decision 9's reading of C25 for T03-M14 needs the owner (G6 itself is applied: T13-M19 is
  withdrawn); M10 now includes the IL evaluator and may prove to be L. T03-M5 moved to wave 3 here
  (its only dependency is M1), so T03-M12 stays in wave 4. T03-P2a now depends on T03-P1, which
  defines the shared `Validation` type in `ir/deobf/report.rs`. T03-M6 and M7 now name T09-M1, M3,
  and M4a (so M6 stays wave 6 and no one-wave slip is needed); the spec is 392 lines.
- **T04.** Phi congruence is now its own package (T04-P6). Making C the default at M4 relies on M3's
  differential harness, now including non-leaf functions through call events. Renderer cost at
  10,000 instructions is recorded only at M14. Gotos ≤ Ghidra on `/O2` code may be hard before
  M8; M14 gates only against legacy. M17–M20 accept on T13's fixtures, and M17–M19 now cite T17-M17, M18, M19, M20, and P6 for corpus
  scoring (the "no id yet" text is fixed). The spec is 505 lines. Already done in code: `SetCondition`
  (SETcc) is lifted in v1 and printed by `native.rs`, so M15's `setcc` item matters only on the
  `ir2` path; `Machine::run_to_calls` and `CallVisit` exist as `pub(super)` (M3 still needs T03-P2b
  to widen them); `native.rs` already renders v1 scalar, AVX, EVEX, and FP16 operations as
  machine-level text, so M16 is C-level rendering only. Left undone: M21 and M22 have no first
  package; the LLVM IR details (address spaces 256 and 257, the `alloca` form) are from memory and
  are checked only by M22's local `llvm-as` recipe (`llvm-as` and `opt` license unverified);
  `export --format` depends on T14's router (C27); `arm64.rs`, `tests/fixtures/arm64/`,
  `ir/frame/aggregate.rs`, `ir/strings.rs`, and most of `ir/calls/*` were not opened; `--tier-b-on-host`
  (C30) was not checked against T17's text.
- **T05.** Unverified: Rich build number vs toolset patch, jump tables inside COMDATs, which CRT
  routines are non-COMDAT, the Rust `Location` layout across rustc versions, the CycloneDX schema
  license, Microsoft's symbol-server terms and its CAB and `file.ptr` responses, RC4/TEA/XTEA patent
  status, and whether v1 lifts packed-integer XOR. Three bundled toolsets need side-by-side MSVC
  installs. None of T05's milestones is done in code (only the matcher, one unit test,
  `tools/build_library_fingerprints.py`, `pe/codeview.rs`, `open_matched`, and the `LoadConfig`
  fields exist). T05-M14 is now size S on T11-M18 (G3 applied); M17 is new. Left undone: G4
  ownership (T05 decision 6) awaits the owner; T11 must accept the 128 MiB, 120 s symbol-server
  limit; T05-M6 now cites T17-M26 for zlib and SQLite and keeps only OpenSSL, curl, Boost, and Rust
  std; T20-M24 and T16-M15 are the consumers M17 lacked, and T05's Rich build, jump-table, and
  symbol-server-terms items stay unverified; the spec is about 580 lines.
- **T06.** The spec is 617 lines, 17 over target. T06-P1 is large (split guidance in P1). T06-P2 needs the .NET 8
  SDK and the pinned winmd. Unverified: how Win32 metadata encodes inline arrays, bitfields, and
  anonymous unions; rustc's CodeView enum encoding; Go descriptor and Delphi VMT/RTTI offsets per
  version; demangler's Swift reflection handling; ObjC/Swift fixtures through `ld64.lld` without
  Apple's SDK; the fixture toolchains' licenses; how FS/GS GPR accesses lift beyond the three
  operand helpers the spec read. No milestone is done in code; the v1 IR now lifts conversions, AVX
  and FMA, half-precision, and EVEX, which T06-P3's v1 adapter can type, so T06-M11 covers only
  x87, x86-32, AArch64, FS/GS, and later classes. Left undone: T14-M19 now plans the type-library
  pack kind but T14 and T16 have not accepted it (A34); T11 has not confirmed that `type.global`
  becomes `program.unit` `Data{Named}` (until then a disagreement at one RVA is a range conflict);
  the spec's T15 request for a live structure viewer is now T15-M24; the T08 trace and dump record
  shapes were read from specs, not code. Its wave note now follows this plan (T06-M9 in wave 6).
- **T07.** Codex was editing the frame and IR files during review, so the §2 lifter coverage is a
  snapshot and P2 and P4 must be rechecked. Unverified: `__chkstk` resolution under
  `/NODEFAULTLIB`, which flags emit UNWIND_INFO v2, whether the Win32 metadata generator exports
  `DoesNotReturn`, how x64 PDBs record member-function call types, and the cross toolchains. `sha2`
  is missing from `THIRD_PARTY_NOTICES.md` (T16). Already done in code, below the `FunctionAbi`
  layer (part of T07-M5): Win64 integer, scalar XMM, stack-argument, `ObservedResult`, and
  duplicated float-to-GPR evidence in `ir/frame.rs` and `ir/calls*`; `FunctionAbi`, `ConventionId`,
  `abi::assign`, and the PDB scorer do not exist, and nothing else of M1–M4, M6–M15 or P1–P5 is
  started. Left undone: M9–M12 now cite T17-P6/P7 and M17–M21 as soft dependencies; T07-M10 sits in
  wave 5 (T17-M4 is wave 4); `pe/seh.rs`, `switches/stack.rs`, `arm64/lift.rs`, `go_symbols.rs`,
  and `aletheia/*.py` were not re-read, so their claims carry over; no milestone was added.
- **T08.** The spec is 632 lines, about 30 over target (further cuts would drop content).
  Unverified: the Windows Sandbox CLI command set, drcov versions, TTD data-model calls, the
  `windows-sys` features for `MiniDumpWriteDump`, QEMU command lines and accelerator behavior
  (including `filter-dump` syntax), ETW and `pktmon` guest capture, serial-port settings for
  Hyper-V, VirtualBox, VMware, and QEMU, whether the PE parser has a base-relocation walk, the
  QEMU, OVMF, and swtpm licenses, the RustCrypto and OpenSSL licenses, and whether Windows reads the
  planned ISO 9660 kit. Provenance of `hv/build/aletheia_hv.sys` is unknown. Nothing of M17–M19 or
  P6 is in code. Left undone: `STEP` now records bytes (D47); live writes (S6), Tier A executables
  (S7, which also gates the raw canary and the other debuggee EXEs: they run in a guest behind
  `ALETHEIA_DYNAMIC_GUEST=1` until S7), and QEMU on Apple Silicon (S9) wait on the owner; T20's EnvSpec
  and kernel `native_api` asks and T20's guest command step and kernel-IOCTL event kind are not
  planned in T08; T08 §4.8 names T18-M11 for `data/nt/fields.tsv`, which T18-M12 creates.
- **T09.** The spec is 608 lines. The IR snapshot keeps drifting (57 `Operation` variants during
  review). FP as uninterpreted functions makes reach through float code weak. T09-P2 duplicates
  about 200 lines of unsafe launcher code until T14-M13's sandbox crate exists. Term-memory budgets
  are estimates that P1 measures. Bitwuzla and cvc5 licenses are unverified. The `ir2` names come
  from T13's spec only. The `Field` source kind (D45) is now T09-M14. Left undone: M12's slice
  rerun cites a T13 "SSA-for-ir2" milestone by name, which this plan reads as T13-M20 (T09 must
  confirm); M13's first parameter tables and M14's `--taint` text syntax are unspecified beyond
  examples; none of the new rows is in code.
- **T10.** Nothing was compiled or run; thresholds and the v1 skip rate are unmeasured. M3–M5, M8,
  M10, and M11 need an MSVC host. BinExport2 field numbers and the `.proto` license are unverified.
  Featurization cost at 65,536 functions is unbenchmarked. Relevance recall on stripped binaries is
  unknown. The spec is 478 lines. Left undone: T14 §4.4 now names the `migration` proposer and
  `bookmark` kinds, but T14 does not yet list the `embed` request kind that T10-M15 needs on
  `aletheia-assist-request` v1 (T14-M16's owner); M15 is wave 5 and its acceptance is unproven,
  embedding quality is unmeasured, and the analyst's model license is unverified; T10-M6, M12, and
  M15 are in wave 5; there is no semantic-search UI milestone (a T15 seam only); T15-M10 "hosting"
  T10-M6 is read here as T15-M5/M9 (the plan's view rule).
- **T11.** STIX 2.1 normative details were not re-checked and the validator was not run. Provider
  API shapes, rate limits, and terms are unverified, as are the licenses of ed25519-dalek, axum,
  rusqlite, redb, and stix2-validator. Goodware scanning of 10,000 files in 120 s through the worker
  is unproven. pySigma is not used; PyYAML and the Sigma field-mapping and Sigma-validator licenses
  are unverified; T11's trace types come from T08's spec, not code. Left undone: cross-track asks
  to T06 (`type.global` as `program.unit` `Data{Named}`; T06 accepts it, T11 has not confirmed),
  T14 (the `label` and `program.*` proposal kinds are now T11-M20 and M21 on T14-M2), and T18
  (shared config decoders). T11-M16's kinds are authoritative (D40) and T13-M16 waits on it.
  T11-M18 is now the transport and T05-M14 the request side (G3 applied). T17 must accept
  `score/t11_ioc.rs` and its `REGISTRY` line (T17-M33 builds the same scorer, D50). No first
  package exists for M19–M22. T11's note that T07-M13 lacks a no-return override is fixed.
- **T12.** The critical path is long: no recovery beyond structural locate until T09-M1, M4a, and M7
  land. Unverified: whether MSVC `/O2` keeps the rung-1a interpreter inside the lifter subset, and
  Tigress terms and buildability. The spec's stale cross-references are fixed (T09-M12, T04-M15,
  T08-M8 and T08-M16, per-agent builds). Left undone: the T08-M8 and T08-M16 row details and the
  `fixture_vm.rs`, Win64 lifter, and evaluator claims in §2 were not re-checked; T12-M10's
  Depends-on column has no sandbox dependency (its checks use IR emulation), so none is added;
  T09-M12 and T04-M15 exist but wait on T13-M3. The Tier B flag is named by T17 (C30).
- **T13.** v1 is still growing under Codex; A1 must be settled before T13-M2 (this file now states
  C1 and D5 the same way). The case for a second x86 IR rests on AArch64, x86-32, and SLEIGH; the
  owner should confirm it. FP and x87 tests need MSVC and an AVX2 host. ARM64 oracle values live out
  of tree. redb, rusqlite, rayon, SLEIGH runtime, and `rustc_apfloat` licenses are unverified. Scale
  targets are goals. None of the planned T13 work is in code (no `ir2`, `arch`, `program`, `db`, or
  `auto` module); v1 growth under Codex (half-precision conversions, EVEX lifting) feeds the
  T13-M2 and M4 parity work, not a T13 milestone. The spec is 429 lines. Left undone: T13-M10 waits
  on T17-M4 (wave 4), so it is wave 5 and M11–M13, M17, and M18 are wave 6 (the spec says 5); §4.10
  now follows T11-M16 (D40), Objective-C/Swift is T06-M15's, and T13-M19 is withdrawn (G6); T11
  must accept a `program.unit` mode field (x86-32 inside an x64 image, or `DefineCode`'s mode edit
  is unavailable) and per-op program identity (A25); the §2 claims about native-match evidence and
  the redb, SQLite, rayon, SLEIGH runtime, and `rustc_apfloat` licenses are unverified; T13-M20's
  `ir2_flow` tests cite v1 fixtures with no `ir2` side yet.
- **T14.** Unverified: whether core builds on Linux or macOS, pyo3 abi3, the usable wasmtime
  features, and the licenses of maturin, schemars_derive 1.x, wat, jsonschema, protobuf, and
  cargo-semver-checks (schemars 1.2.2 and quick-xml 0.41.0 are now verified MIT). IDA and Binary
  Ninja checks need paid licenses. Per-call worker launch may be too slow for contained `serve` and
  `mcp`; the Frida and x64dbg command syntax in the hook generator (M17) matches no tool run.
  Nothing from M17–M19 is in code. The spec's core snapshot facts changed under Codex (24 public
  modules, `strings` option, `drcov` and `win64_frame` report fields), and `DrcovInput` and
  `analyze_path_with_coverage` are not in `Request`, so the wheel and wire reports cannot reach
  coverage without a core change agreed with Codex. Left undone: `--contained` (S4) has no
  milestone; the `label` kind is T11-M20 (A28 open); T14-P2's package text does not mention the
  `migration`, `bookmark`, and `program.*` kinds that §4.4 now names; T14-M16 needs `aletheia-net`
  additions from T11 (a code-context `DataClass`, a timeout above 15 s, loopback plain HTTP); the
  T16 index revision for the type-library kind (T14-M19, A34) is not agreed; T06-M1 and T07-M5
  stay soft dependencies of the hook generator.
- **T15.** The four keymap presets, now including the listing and patch command keys, come from
  memory and block release until checked. Per-request CPU enforcement in a long-lived AppContainer
  worker is an assumption T15-M3 must prove. P1, P2, and P5 sit in Codex's tree. App.tsx extraction
  order matters (M1, then M5, then the rest). Linux and macOS builds of the app have never been
  tried. Nothing from T15-M22–M27 is in code: `src/workbench/` does not exist, and `run_unpack`
  still asks "Run sample in a disposable VM". The spec is 392 lines. Left undone: T15-M19 now
  builds on T13-M18 (D41 applied); T15-M23–M27 say their engines have "id pending" (open decision
  11), which this plan reads as T18-M20, T06-M17, T08-M17, T20-M21, and T08-M18, so the spec text
  needs those ids; M27's "T11 egress preview" has no id in the spec (this plan reads it as
  T11-M9's preview); the `label` kind is T11-M20 and the proposal kinds are in T14 §4.4 (A28
  open); the M22 relabel and T16-M13's edit are one change (D51).
- **T16.** No license row was verified (no network). Whether the repository is public and whether
  any release exists are unverified. Adoption targets are guesses with no baseline. Hosted-runner
  timings are noisy, and whether hosted runners start Windows Sandbox is unverified. §4.2 now
  follows C34, and P3 and S10 are applied in the spec. Left undone: the competitor cells in the
  planned-features table say "not checked"; T16-M15 names only T20-M1, but this plan schedules it
  after T20-M23 and T20-M24; the CI template uses a placeholder step until T20 publishes its
  command and flag names (not verified); six of the nine planned features (crash triage, hook
  generation, memory scanning, LLVM IR export, the dynamic half of driver analysis, and the
  semantic part of semantic search) had no owner id when T16 was written and are now T20-M21,
  T14-M17, T08-M17, T04-M22, T20-M26–M28, and T10-M15 (the spec still says unassigned); T16's note
  that T05-M17 had no table row is stale (the row exists).
- **T17.** Unverified: whether hosted `windows-2025` images have the VC tools, SDK, `vswhere`,
  LLVM, the x86 MSVC libraries, `midl`, `rc`, `mc`, Go, the .NET SDK, and a 32-bit Python; whether
  `ld64.lld` links without an Apple SDK, whether `lld-link /MAP` works, and whether Go still needs
  `-compressdwarf=false`; whether all ignored tests pass; `/Brepro` determinism; the
  `libfuzzer-sys` and OLLVM fork licenses; the GCC, Go, .NET SDK, Lua, NSIS, Inno Setup, WiX,
  7-Zip, PyInstaller, and `@electron/asar` licenses (believed, not verified). OLLVM variants get no
  per-site truth. T17-M4 is large. The spec is about 495 lines. `ir_fp16_integer.rs` needs WSL GNU
  `as` and `objcopy`, and `ir_evex_unsigned.rs` needs only MSVC `ml64` and the linker; T17-P1 names
  the first as an excluded test when WSL `as` is absent (whether hosted `windows-2025` has it is
  unverified). T17-M32 and M33 now exist, duplicating T02-M15 and T11-M22 (D49, D50). Left undone:
  T17-M27–M31 name features, not consumer ids (T08, T18, T20), so the milestone mapping in the
  dependency list is this plan's reading; T20-M10 and T11-M2 were cited without reading their full
  rows; a real `MiniDumpWriteDump` dump waits on S11; T17-P1 and the `msvc_x64_cl` helpers are
  partly in code (`ir_msvc.rs`'s ignored tests exist, CI does not run them).
- **T18 (new).** 22 milestones (2 S, 18 M, 2 L; 46 rough sessions), 5 first packages; the spec is
  609 lines. No decoder, cipher, or transform exists in the source (searched), so none of M19–M22
  is done; the only overlap is `ir/strings.rs` `recover`, which runs local helpers such as
  `ir_string_helpers.asm`'s single-byte XOR `decode_string` on IR v1 for one selected function. v1 records write origins only in `map_stack` regions, so M8 labels in-place global
  decoding heuristic; exact results need a C2 change or `ir2` (M9). Evaluator cost across many call
  sites is unmeasured (T17-M10 times it). Unverified: whether Win32 metadata types `NTSTATUS` and
  `HRESULT` constants and leaves `WM_*` and `IOCTL_*` untyped, Go PIE base relocations on string
  headers, static UCRT `sprintf` under a `/NOENTRY` Tier A DLL, the MSVC `std::string` layouts, and
  `rc`/`mc` on hosted CI. Pending agreements: new `strings[].storage` values (T17), `Argument` and
  `Call` annotation anchors in `Context` (T04), a `malloc`/`free` stub, the two prototype rows, and
  `data/nt/fields.tsv` (T08), `managed::eval` (A29), and the `Program.cs` edit order (T05-M9,
  T06-P2, T18-M11). M8 and M18 are the largest milestones. Left undone: the recipes need T11 to add
  `recipe.def` and `recipe.apply` and T08's `EnvSpec` to accept seeded data regions (A37); T08 §4.8
  names T18-M11 where T18 creates `data/nt/fields.tsv` in M12; the license of the aPLib format and
  of the LZMA decoder T01-M4 will use is unverified, and the lock check for AES and ChaCha20
  crates was a grep of `Cargo.lock` only (no crate is adopted); no wave-0 package covers the pure
  AES, ChaCha20, and RC4 code (a T18-P6 could be split out of M19); T15-M23 is the view.
- **T19 (new).** 21 milestones (1 S, 12 M, 8 L; 57 rough sessions), 5 first packages; the spec is
  270 lines. No .NET SDK or LLVM is installed (directory listing), so the SDK- and clang-gated
  checks of M1–M10 cannot pass until the owner installs them. ReadyToRun and NativeAOT layouts,
  crossgen2's map format, AutoIt EA06, MS-OVBA examples, the PYZ header magic, clang and `wasm-ld`
  flags, and M18's capture mechanisms come from general knowledge; AutoIt's terms were not read.
  M3 is probably more than one L (Portable PDB names are the piece to split out). M16's
  bytecode-equality acceptance is strict. Pending: T01-M9 reusing `embedded::pyc::marshal` (D43),
  T01-M11's `CustomAction` and `Binary` hunk, T19's fields in T17-M23's `managed_truth` and
  transforms in `gen/scripts.rs`, and one System.Reflection.Metadata truth tool shared with
  T03-M10. Its §2 now follows D42 (T18-M2 reads `#US` through `MetadataView::user_string`), D43,
  and the D: build directory; no milestone was added or renumbered, and T18 decision 4 and T01-M9
  text still need matching edits in their own specs. AutoIt terms, R2R and NativeAOT layouts, the
  PYZ magic, and M18's capture mechanisms stay unverified. The owner has not yet confirmed A29.
- **T20 (new).** 28 milestones (2 S, 19 M, 7 L; 68 rough sessions), 6 first packages; the spec is
  465 lines. Already done in code and reused: `pe/metadata/authenticode.rs` (`Authenticode`,
  `CertificateRecord`, `DigestStatus`; `TrustStatus` has only `NotEvaluated`), `LoadConfig`'s
  `security_cookie_rva`, `guard_flags`, and `guard_function_count`, the CLI's `--batch DIR` with exit
  codes 0 to 3 (M23 adds exit code 4), and a minimal `--drcov` overlay (the formal import is
  T08-M2); no attack-surface, triage, fuzzing, gadget, advisory, or kernel code exists (a grep of
  `src` for rpc, midl, ioctl, DriverEntry, uefi). The kernel route (`cl /kernel` plus `link /DRIVER` against a `lib /DEF` import library,
  no WDK), the EFI link, MIDL `/protocol` defaults, and every structure offset come from knowledge
  and were not tried; UEFI offsets are checked only against an in-repo header. The Win32 metadata,
  wdkmetadata, Windows-Driver-Frameworks, EDK2 `MdePkg`, UEFI specification, and comparison-tool
  licenses are believed, not verified. M15's byte-equal format strings may need relaxing. T20-P5 is
  the riskiest first package. `arg_stores` runs on v1 `flow::Ssa` with no `ir2` port planned.
  Pending: T08's synthetic-module `EnvSpec` and kernel `native_api` rows, a guest command step for
  `sc.exe` and a kernel-IOCTL event kind in `.altrace` (asks to T08), a component-name `DataClass`
  and an `aletheia-net` provider (asks to T11), T17-M24 built from T20-P5's sources, and a T14
  agreement on `--triage-dump`, `--hardening`, `--hardening-policy`, and exit code 4. Gap G8 is now
  M26–M28; G9 (firmware volumes and TE images) stays open and the next free id is M29. The spec's
  wave note now agrees with this plan (M8 and M13 wave 7, M11 and M12 wave 8, M17 wave 9). The
  Windows KD protocol, the `DllCharacteristicsEx` debug-entry layout, `FAST_FAIL_*` conventions,
  which fuzzers emit `drcov`, `sc.exe` driver-service behavior, and the claim that Windows Sandbox
  refuses test-signed drivers (the owner's statement) are unverified, as are the WinAFL, Jackalope,
  libFuzzer, DynamoRIO, OSV, NVD, and GHSA licenses. M22 and M26–M28 wait on S12. T20's kernel sink rows wait on T09-M14 (wave 7),
  which T20's rows do not list.

Cross-cutting: several specs run past their length target (T01 650 lines, T08 632, T06 617, T18
609, T09 608; T05 is about 580); specs were written while Codex changed the IR and decompiler
files, so file and line details will keep drifting; and no spec's acceptance check has run, so the
first wave doubles as a feasibility probe for MSVC, CI images, and missing toolchains.

## Known gaps in this plan

A completeness review on 2026-11-26 checked this plan against the owner's requested areas, the
ROADMAP suite sections, and every spec's milestone and package tables. A correction pass the same
day updated every spec and this file, and a second pass folded the updated specs into this file
(totals, waves, packages, contracts, gaps). Both only read files; nothing was built or run.

**Closed by the correction pass.**
- Nothing outside IR v1 reached pseudocode (old item 1): T04-M15–M20, T06-M11, T07-M15, T09-M12,
  T10-M13, T12-M15, with T03-M12 and T08-M9 as before.
- No ground truth beyond MSVC on PE (old item 2): T17-P6 and P7 for in-test builds; T17-M17
  (x86-32), M18 (ELF and DWARF), M19 (Mach-O), M20 (ARM64), M21 (Go, rustc), M26 (library
  versions).
- Analysts could not edit the program model (old item 3): T11-M16 (journal kinds), T13-M16 (edit
  API), T15-M17 (listing and commands), per D40.
- No multi-binary projects (old item 4): T13-M17.
- No kernel-mode or firmware support (old item 5): T20-M5–M7, M11, M16, M17; driver loading and
  kernel-debug tracing are T20-M26–M28 on T08-M19 (G8); firmware containers remain (G9).
- No runtime-specific type recovery (old item 6): T06-M12–M15, including Objective-C, Swift, and
  `objc_msgSend` resolution.
- The owner's named extras were unspecced (old item 7): T18 and T19, with FLOSS-style decoding in
  T18-M8 and M9.
- No way to share type libraries (old item 8): T06-M16 and T11-M17.
- Byte patching, assisted annotation, attack-surface listing, IR-shape search, and the progress view
  (old item 9): T03-M14 with T15-M18 (G6; T13-M19 withdrawn), T14-M16, T20-M1–M4, T13-M18 with
  T15-M19 (D41), T15-M20.
- Stale spec text found by the first review (T09-P3, T12-P3, T12 decision 8, T12-M6, T03 §6,
  T02-M9, T03-M9): corrected in those specs.
- Unnamed "T17" dependencies: T17 §5 "Who supplies what" names every supplier; T01 now cites
  T17-M25 (D38).
- Stale spec text fixed in the second pass: T01 (D38, D43, D46, T08-M16), T02 (T08-M16, T17-P6,
  T17-M17), T04-M17–M19 (T17-M17–M20, P6), T05-M4/M6/M12 (T17-P6/P7, M17, M20, M21, M26), T06 (T17
  ids, wave note, disk), T07 (T17 ids, D: builds), T08 §4.3 (D47), T09 (D45), T11-M16 (T15-M17,
  D40) and its T07-M13 note, T12 (T09-M12, T04-M15, T08-M8, T08-M16, per-agent builds), T13 (D40,
  T06-M15, T15-M17, T17 ids, D: builds), T14 (T08-M16, D46), T15-M19 (D41), T16 §4.2 (C34) and the
  P3 and S10 rulings, T17 §4.6 (T08-M16), T19 §2 (D42) and its D: path, and T20's wave note.
- Desktop work outside T15's view rule: T01-M3 and T11-M3, M4, and M6 extend existing panes only
  (T01 §5, T11 §5, T15 §4.1).
- D36 and D37 confirmation: applied in T01, T08, T03-M2, and T07-M6.
- Specs that kept a guest-only or never-on-host rule (T08, T12-M8/M14, T14, T15, T17, T03): all now
  state the places and the opt-in rules.
- QEMU/KVM sandbox provider for non-Windows hosts: T08-M16. The Execution safety text above now
  names it.
- Disk space: freed on 2026-11-26 (about 45 GB on C:, about 200 GB on D:).

**Still open.**

Capability gaps:
1. T13-M20 now plans the `ir2` dataflow layer (reaching definitions and phis), but no milestone
   ports T20's `arg_stores` or T18's call-site decoder to it, so both stay on v1 `flow::Ssa` (T20 §7,
   T18 §7); T09-M12's slice rerun is the only planned consumer.
2. Exact in-place decoding of globals on v1 needs write origins for `map_memory` regions, an
   `ir/evaluate.rs` change through C2 that no track plans (T18 §7).
3. Two scorers are planned twice (T02-M15 and T17-M32; T11-M22 and T17-M33), awaiting the owner
   (D49, D50).
4. The type-library pack kind (T14-M19) waits on a T16 index revision that is not agreed (A34).
5. No `--contained` mode (S4). T01's own dynamic-session and extraction subcommands are T14-M18.
6. T11 has not confirmed the `label` kind (T11-M20) and `program.*` bridge (T11-M21) as written, and
   A28 is open; T11 must also accept `recipe.def` and `recipe.apply` (A37) and a `program.unit`
   mode field for x86-32 inside an x64 image (T13).
7. `aletheia-net` additions requested by T14-M16, T05-M14, and T20-M24 (a code-context or
   component-name `DataClass`, longer timeouts and larger responses, loopback plain HTTP, an
   advisory-lookup provider) need T11's acceptance.
8. Firmware containers (G9); a kernel crash-dump (`PAGEDU64`) reader; T19's not-planned formats
   ([Gaps](#gaps-no-track-owns-yet)).
9. T08 has not accepted the asks T20 and T18 make: `EnvSpec` data-region seeding and argument
   registers, kernel `native_api` rows, a guest command step for `sc.exe`, a kernel-IOCTL event
   kind, and the `data/nt/fields.tsv` milestone id (T18-M12, not M11).
10. T09-M13's first parameter rows and T09-M14's `--taint` text syntax for `Field` sources are not
    specified beyond examples. T03 has no numbered milestone yet for x86-32 assembler coverage
    (G6).
11. Added 2026-11-27: the `hv` tree has never been compiled or run, so the escalation ladder's
    `hv` rung is tested only against recorded `HV_EVENT_LOG` images (T08-M14, M21). It yields page
    events, not `STEP` records, so trace-assisted devirtualization cannot use it. No planned work
    makes it live; BRINGUP phase 6 gates the live check.
12. Added 2026-11-27: timing checks against a hardware clock in a guest, kernel-mode checks, checks
    on values the sample receives from outside, and checks the lifter cannot read are not forced and
    not always recognized (T03-M16, T08-M22). Each is reported, never silently skipped, and the
    probe and check tables (`data/emu_probes.tsv`, `data/antianalysis.tsv`) need ongoing maintenance
    as protectors change.
13. Added 2026-11-27: handler knowledge packs need people to rebuild and review them as protector
    versions appear, and some protectors randomize handlers per build, so a pack may hit little. The
    plan schedules the mechanism only (A39). Open asks: T16's index revision admitting the
    `handler-knowledge` kind, T14 agreeing the `pack` router arm and the `escalation` and
    forced-outcome report fields (C27), T11's optional `devirt` library kind, and Codex accepting
    T14-M20. T14's `--contained` mode (S4), if accepted, now takes the next free id, T14-M21.

Plan-integrity gaps the pass could not fix without editing a spec or deciding for the owner:
- **Stale spec text.** What the specs still say that this plan overrides, so each brief must carry
  the matching rows: T08 §4.8 (`data/nt/fields.tsv` is T18-M12, not M11); T15-M23–M27 ("id
  pending", now T18-M20, T06-M17, T08-M17, T20-M21, T08-M18); T16-M15 (names T20-M1 only; this plan
  adds T20-M23 and T20-M24) and T16-M13 (does not list T15-M22, D51); T16's feature table (says
  six features are unassigned); T09-M12 ("T13 SSA-for-ir2 milestone", read as T13-M20); T17-M27–M31
  (consumer ids unknown); T18 decision 4 and any T01 text outside the sections the second pass
  edited; and the T02-M15/T17-M32 and T11-M22/T17-M33 duplicates (D49, D50).
- **Duplicate milestones awaiting the owner.** T02-M15 and T17-M32 (D49), T11-M22 and T17-M33
  (D50). Both pairs are counted and scheduled; the milestone not chosen is marked withdrawn, not
  deleted. The earlier pairs are resolved in the specs: T03-M14 over T13-M19 (G6) and T11-M18 plus
  T05-M14 as transport and request (G3).
- **Dependencies read as soft.** By the method's refinement, T18-M10 (T13-M4 packed cases), T18-M11
  (T04-M5 render check), T18-M12 (T13-M5 x86 case), T18-M15 (T17-M22 baseline), and T18-M18 (T19-M6
  if it starts first) sit earlier than a dependency their rows list, as do T07-M9 and T13-M5 (a
  broken cycle). Under a strict reading T18-M11 moves to wave 6 and takes M12, M13, M16, and M17
  with it. The second pass adds the T17 fixture-recipe citations in T05-M4, T05-M12, T13-M5, and
  T13-M8 (strictly waves 6, 6, 5, and 6) and the soft rows listed in
  [Dependency graph](#dependency-graph).
- **Milestones that could sit earlier.** T06-M4 (wave 3 if its scoring half split out). T07-M8
  moved from wave 5 to wave 3 in the consistency check: the old reason ("stays in wave 5 for
  T04-M5 rendering") could not hold, because T04-M5 is itself wave 5, and T07-M8's acceptance check
  renders nothing, so T04-M5 is soft by the method. Wave 3 also puts it before T13-M16 (wave 4),
  and T13-M16's row now lists T07-M8.
- **Dependencies without a milestone id (resolved).** T03-M6 and M7 now name T09-M1, M3, and M4a;
  T06-M6 names T13-M9 and T13-M10 (soft); T15-M6 names T13-M10 (soft); T16-M6 names T15-M14
  (soft). Still unnamed: T09-M12's "T13 SSA-for-ir2 milestone" (read as T13-M20), T15-M27's "T11
  egress preview" (read as T11-M9's preview), and T15-M23–M27's engine ids (above).
- **Neighbor-spec agreements pending.** T01-M11's `CustomAction` and `Binary` hunk and T17-M23's
  `managed_truth` fields and `gen/scripts.rs` transforms (T19); new `strings[].storage` values
  (T17); T08's stub, rows, field-table id, and `EnvSpec` seeding (T18, T20); T17-M24's sources
  (T20); T14's `embed` request kind (T10-M15) and `--triage-dump`, `--hardening` flags (T20); T06's
  `type.global` and the T13 `program.unit` mode field (T11); T11's `recipe.def` and `recipe.apply`
  (T18); the type-library index revision (T14, T16). The T01 acknowledgment type and flag (D46) are
  now applied.
- **Codex's tree.** The relabel of the desktop Dynamic pane and its confirmation (T15-M22, with
  T16-M13's test, D51) and every app-tree milestone, including T15-M23–M27 and the `Request`
  change that coverage through the wheel needs (T14), need Codex's agreement; nothing was edited
  there. Codex is editing the Win64 IR and calling-convention code, so T04, T06, T07, T09, T13, and
  T14's snapshot facts must be re-read before each package starts.
