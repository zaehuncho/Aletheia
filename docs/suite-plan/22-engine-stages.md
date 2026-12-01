# 22. Engine stages and wiring

Status: draft, 2026-11-28. Section 2 records the owner's direction and the wiring decision
(bus #317). Section 3.2 records the initial reachability audit before T22-P1 and T22-P2.
The [landed log](README.md#ownership) records implementation and verification.

This file adds no milestones and no scope. It is a view over the milestones of
[README.md](README.md) and specs 01 to 21, plus new wiring packages `T22-P<n>`.

## 1. Purpose and rule

The owner's direction (2026-11-28): build every engine in stages and wire each stage into the
product as it lands, instead of growing library modules that nothing calls. A stage is done only
when a user can run it.

A **stage-1 engine** is done when all four hold:

| Part | Rule |
|---|---|
| (a) Reachable | There is an `analyze` option and a report section. Where the engine has something to show, there is also a workbench panel. |
| (b) Tested end to end | A test runs the real `aletheia` binary on an in-repo fixture and checks the report section. A unit test of the library is not enough. |
| (c) Never silent | The section says what the stage cannot do: completeness, budget used, diagnostics. A limit hit gives partial output plus a diagnostic, never an empty section that looks complete. |
| (d) Stable for later stages | Later stages replace internals but keep the option, the section name, and its schema. Changes are additive only. |

Execution rule. Stage-1 analyzer flags are static or read recorded artifacts. Live execution follows the selected provider and the existing warned host opt-in (Codex review, bus #324): a stage that needs execution runs only in
the place the analyst configured, in the order of the plan's Operating constraints: the built-in
sandbox, the analyst's VM, or this machine by an explicit, warned opt-in. Stage 1 of every engine in
this file is static or reads a recorded artifact. Dynamic stages come from the T08 milestones.

One existing case to check. The app command `run_unpack` in
`rust/aletheia-app/src-tauri/src/lib.rs` calls `unpack::run_unpack_with_capture`, which launches the
sample (`ensure_local_execution_path` gates the path). This file did not verify that the command
shows the host-execution warning. T22-P1's registry must mark the engine "executes sample" so the
check lives in one place.

## 2. The shared wiring pattern

**Decided: Codex, bus #317, 2026-11-28.** Codex owns `cli/*`, the report, and the app, and writes
all wiring. The earlier open options are withdrawn.

| Item | Decision |
|---|---|
| Options | C27's named flags, for example `analyze --strings --annotate`, with typed options where an engine needs them. Existing schema-1 fields and flags, including `--java`, stay intact. |
| Report | A new additive `Report.engines` map keyed by a stable engine id. C27's rule "one new report field" becomes "one keyed entry for each new optional engine", with the same small wiring changes. |
| Entry shape | `stage`, `value_schema`, `completeness`, `budget_used`, `diagnostics`, and a typed `value` when available. |
| `completeness` | One of `complete`, `partial`, `unsupported`, `failed`. `complete` means the declared stage covered this request. |
| `budget_used` | Named counters with units and the applicable limits. |
| Limits and failure | A limit hit gives partial output plus a diagnostic. An explicitly requested engine that fails still takes part in the CLI's existing exit-status handling, and the other sections stay available. |
| Registry | One core capability registry keyed by engine id: supported inputs, declared stage, value schema, availability with a reason. CLI help and discovery, and a typed workbench backend query, both read it. |
| Workbench | A common outcome, budget, and diagnostics presentation, plus an installed per-engine section renderer for the domain view. Static analyzers run on the pinned static-worker path in the app. Journal access goes through the project workflow. Live execution stays an explicit dynamic action through the existing broker policy. |
| Division of work | Codex writes the CLI, report, and app wiring. Each engine's owner hands Codex a wiring handoff: the callable entry point, typed request and result, supported inputs, limits and diagnostics, a benign golden fixture, and the expected outcome. |
| Order | The envelope and registry (T22-P1) and the first reference package `--strings` (T22-P2) go to Codex and come first. |

Facts in the tree that the decision builds on:

- `Report` in `cli/report.rs` has `schema_version` 1 and optional fields `pe_metadata`, `pe_triage`,
  `library_functions`, `lift_coverage`, `pdb_symbols`, `java`, `recovered`, `fixture_vm`,
  `validation`, `ir`, `win64_frame`, `debug_types`, `drcov`, and `errors: Vec<StageError>`. There is
  no `engines` map yet.
- `ReportMode` (`Code`, `Java`, `PeMetadata`, `PeTriage`, `LibraryFunctions`, `LiftCoverage`,
  `PdbSymbols`) selects one report per run, and `parse_args` rejects mixing a mode with code
  options. Engine flags are additive, so they cannot be new `ReportMode` values. Decided (Codex, bus #324): engine flags are per-file
  additions to the selected `ReportMode` and work the same in `--batch` (`Request` is shared with
  `batch.rs`); the existing primary fields and compatibility rules stay. An explicitly requested
  engine that is unsupported or fails adds a `StageError` (exit 1) while the other sections are kept;
  a partial budget hit keeps its evidence and diagnostics and counts as limited in batch. Discovery is
  `aletheia engines` and the workbench's existing `engine_info.capabilities.engines`, both read from
  `src/engines.rs`; help shows each CLI flag, its availability, and the reason. The registry is
  discovery only; the legacy unpack route in the workbench is marked `executes_sample: true` and its
  warnings name execution on this machine. P1 is gated by envelope serialization tests and the real
  strings CLI cases (no fake analysis engine); the common workbench presentation lands with P2's first
  renderer.
- The README lists `cli/args.rs` and `cli/report.rs` as unowned files both sides edit. The decision
  makes Codex their writer. The README Ownership table needs that row updated (the coordinator's
  file). Claude packages hand off and do not edit them.
- `Report::limited_stages` reports only `disassembly` and `lift_coverage` today. The envelope's
  `completeness` replaces that ad hoc list for engine sections.

## 3. Engine table

Owner is the Ownership-table owner of the track. "Reachable today" is verified against the CLI
(`args.rs`, `report.rs`), the app (`src-tauri/src/lib.rs`), and a grep for module uses.

### 3.1 The CLI today

`analyze <path>` takes `--count`, `--out`, `--addr`, `--ir`, `--ast`, `--c`, `--validate N`, `--pdb FILE`,
`--drcov FILE --drcov-module ID`, `--simplify-predicates`, `--simplify-dispatchers`,
`--simplify-mba`, `--recover-strings`, and at most one report mode from `--java`, `--pe-metadata`,
`--pe-triage`, `--library-functions`, `--lift-coverage`, `--pdb-symbols FILE`. Other entries:
`--batch DIR`, `--pack-recovered`, `--write-vm-fixture`, and `mcp --sample FILE`. There is no
`unpack` subcommand (the T14 spec plans one); the unpack engine is called only by
`examples/unpack_*.rs` and the app. A recovered `.alrec` or a fixture-VM artifact given to `analyze`
is read through its own route.

`--c` requests C in the code report and in batch. The source remains in `decompiled`.
`engines.decompiler` reports the actual dialect, the lift budget, and the typed reason
when complete C is unavailable.
The Win64 Workbench's **C preview** control reads the same engine section from the static worker.

### 3.2 Rows

| # | Engine | Track, owner | Modules at the initial audit | Reachable at the initial audit |
|---|---|---|---|---|
| 1 | Decompiler | T04 Codex (T13, T06, T07 feed it) | `decompile/`, `ir/`, `ir/frame`, `ir/calls*`, `analysis.rs` | Yes: default `analyze`, `--ir`, `--ast`, `--validate N` |
| 2 | Deobfuscation | T03 Claude | `ir/simplify/*`, `ir/simplify/linear_mba.rs`, `ir/liveness.rs`, `ir/deobf.rs`, `ir/deobf/{manager,passes,report}.rs`, `ir/evaluate/differential.rs` | Partly: `--simplify-predicates`, `--simplify-dispatchers`, `--simplify-mba` use `ir/simplify`. The pass manager, the `Differential` validator, and the pass list are used only by their own tests and by `decompile/eval`. The finders of T03-M15 and M16 do not exist yet (no file under `ir/deobf`) |
| 3 | Devirtualization | T12 Claude | `devirt/{bytecode,compare,description,locate}.rs`, `fixture_vm.rs` | No for `devirt`. Separate: the fixture-VM route (`--write-vm-fixture`, report `fixture_vm`) is reachable and is a test target, not general devirtualization |
| 4 | Unpacking and payload extraction | T01 Claude | `unpack.rs`, `unpack/{capture,predicate,profile,targets}`, `payload.rs` (empty root), `recovered.rs`, `recovered/` | Partly. CLI: reads recovered `.alrec` artifacts and packs them (`--pack-recovered`); no unpack option. App: command `run_unpack` runs the engine and exports a capture, which launches the sample. No static profile or carving exists (`payload` has no function) |
| 5 | IAT and API reconstruction | T02 Claude | `api/{corpus,hash}`, `recovered/imports.rs`, `native_api.rs`, `win32_api.rs` | Partly: `win32_api` names calls in pseudocode and `recovered/imports.rs` serves captured IATs. `api::corpus` and `api::hash` are called only by `examples/api_corpus.rs` and tests |
| 6 | Symbolic execution and taint | T09 Claude | `sym/{dag,eval,rewrite,term}.rs`, `sym/solver*` | No. `src/sym` holds terms, rewrites, an evaluator, and a solver runner. There is no x64 adapter and no analysis entry point. `symexec` exists only as the Python reference `aletheia/symexec.py` |
| 7 | String recovery and annotations | T18 Claude | `strings/{encoding,format,image,model,scan,search,transform}.rs`, `annotate.rs`, `annotate/{codes,ioctl,messages}.rs`, `ir/strings.rs` (older) | Partly: `--recover-strings` (stack strings, `ir/strings.rs`) and `--pe-triage` (printable strings). The T18 `strings/*` and `annotate/*` modules are not called by the CLI or the app |
| 8 | Library identification and signatures | T05 Codex | `identify/`, `boilerplate.rs`, `library_functions.rs`, `bin/aletheia-sigtool` | Partly: `--library-functions` (exact MSVC x64 library bodies; app `library_functions_at`). `boilerplate::recognize` has no caller outside tests |
| 9 | Type and data-structure recovery | T06 Codex | `types/{layout,print,library,model}`, `debug_types/` | Partly: `--pdb FILE`, `--pdb-symbols FILE` (`debug_types`). The `types` store has no caller |
| 10 | Calling convention and stack frames | T07 Codex | `abi/{effects,sp}.rs`, `ir/frame.rs`, `ir/calls*` | Partly: `--ir` adds `win64_frame`. `abi::sp::trace` and `abi::effects` have no caller outside tests; there is no `FunctionAbi` |
| 11 | Binary diffing | T10 Codex | `similarity/{matcher,features,evidence}.rs` | Partly, in the app only, through TypeScript (`functionSimilarity.ts`, `FunctionComparison.tsx`, `ProjectComparison.tsx`). The Rust `similarity::matcher::match_programs` has no caller and there is no `diff` command |
| 12 | Threat intel | T11 Claude | `intel/{ioc,stix,yara_gen}`, `journal/`, `triage/` | Partly: `--pe-triage`; app `yara_rules_at`, `capa_report_at`, `export_stix_evidence` (which validates a bundle built in TypeScript). Nothing calls `intel::*` or `journal::*` |
| 13 | Attack surface | T20 Claude | `surface/{arg_stores,exports,kernel,report,rpc,target}`, `surface/kernel/`, `surface/rpc/ndr`, `guid.rs` | Partly: `--pe-metadata` shows directories. Nothing calls `surface::*`. There is no `surface/com` (T20-M4 not started) |
| 14 | Dynamic analysis | T08 Claude | `dynamic/{target,win}`, `trace/*`, `drcov.rs`, `minidump.rs`, `netcap/*` | Partly: `--drcov FILE --drcov-module ID` (a recorded log; CLI and app `drcov_at`). `trace` is read only by `examples/trace_dump.rs`; `minidump` and `netcap` have no caller. The `dynamic` debugger skeleton launches only `cmd.exe /c exit 7`, in tests |
| 15 | Managed, script, embedded code | T19 Codex | `managed/`, `embedded/` (`pyc`, `vba`), `wasm/`, `pe/metadata/clr/` | Partly: `--pe-metadata` reports CLR tables. `managed`, `embedded`, `wasm` have no caller outside the CLR view |
| 16 | Python decompilation | T19-M16, M22 to M29, Codex | `embedded/pyc*` (3.12 reader and disassembly only) | No. No decompiler exists, and the reader has no caller. `aletheia/decompile.py` decompiles PE code, not `.pyc` |
| 17 | Java and Android | T21 Codex | `jvm/`, `jvm.rs` | Partly: `--java` lists one `.class` file. No DEX, JAR, or APK reader yet |

Count: 17 engines. 1 is reachable at its present maturity (the decompiler). 4 have no path at all
(devirtualization, symbolic execution, attack surface, Python decompilation). 12 are partly
reachable: an older slice runs, and the newest landed module has no caller (deobfuscation, unpacking,
IAT and API, strings and annotations, library identification, types, ABI, diffing, threat intel,
dynamic, managed and embedded, Java). So 16 of 17 are unwired in the sense of this file: their newest
landed module is not reachable from a user action.

### 3.3 Stages

Stage numbers are views over existing milestones. "Not specified" means the spec gives no
milestone for it.

| Engine | Stage 1 (wired minimum, user-visible) | Stage 2 | Stage 3 | Stage 4 and later | First wiring package |
|---|---|---|---|---|---|
| Decompiler | Shipped: pseudocode, `--ast`, `--validate N` | T04-M4 to M6 (variables, calls, idioms) | T04-M7 to M11 (edits, irreducible flow, EH, C++, idioms 2) | T04-M12, M21, M22 (C and LLVM IR export); T04-M15 to M20 (`ir2`, other architectures) | None; T22-P1 adds its registry row |
| Deobfuscation | `--deobf`: the pass manager runs the native passes on the selected function; the section lists each pass, its label (proved, tested, observed), and rejected steps | T03-M2, M3 (linear MBA, liveness, junk) | T03-M4 to M7 (decoding conflicts, graph, opaque predicates, CFF) | T03-M8, M9, M13, M14 (polynomial MBA, export, toggles, patch artifact); T03-M15, M16 (finders); T03-M10 to M12 (IL, `ir2`) | T22-P7 |
| Devirtualization | `--devirt-locate`: ranked interpreter candidates (dispatch sites, fetch-advance-dispatch cycle) with evidence and limits; T12-M3 names the key `devirt.candidates` | T12-M4 to M6 (roles, handlers, derived decoder, first lift) | T12-M7 to M9 (composition, oracle comparison, description export) | T12-M10 to M19 | T22-P6 |
| Unpacking | `--profile` (T01-M3, static protection profile with byte spans). It needs `payload::profile`, which does not exist, so no wiring-only stage 1 exists | T01-M4, M5 (carve and decode, capture fields) | T01-M6, M10, M13 (rebuild, static UPX, region emulation) | T01-M7, M8 (staged unpacking in a chosen place), M9, M11, M12 (containers); T01-M14 (the README says its withdrawal condition is met) | T22-P17 (blocked) |
| IAT and API | `--api-hashes`: API names recovered from hash constants in the selected function, graded, with the hash spec used | T02-M1, M2, M4 (naming breadth, normalization, corpus comments) | T02-M5 to M8 (resolver roles, emulation, GetProcAddress chains, syscalls) | T02-M9 to M15 | T22-P8 |
| Symbolic execution and taint | None wireable today: no engine entry exists. Stage 1 is T09-M1 and M2 landing with their own option | T09-M3 (solver), T09-M4a, M4b (exploration, reach) | T09-M5, M6 (slicing, taint, summaries) | T09-M7 to M15 | T22-P16 (blocked) |
| String recovery and annotations | `--strings`: every string with encoding, storage form, file offset, RVA, referencing instructions, and a classification label; then `--annotate` | T18-M2 to M6 (length-prefixed, slices, transform search, classification, format parser) | T18-M7 to M10, M14 (tables, decoder discovery, emulation decoders, name proposals) | T18-M11 to M13 (constants, PEB fields, API summaries); T18-M15 to M22 | T22-P2 (strings), T22-P9 (annotate) |
| Library identification | `--boilerplate`: CRT chain to `main` or `DllMain`, exception-handler anchors, with the matched catalog rows | T05-M2, M3 (anchors, reference verification) | T05-M4 to M6 (inventory, packs) | T05-M7 to M17 | T22-P12 |
| Types and data structures | Shipped: `--pdb`, `--pdb-symbols`. A new stage 1 is not specified until T06-M1 lands inference | T06-M2 to M4 (Win32 struct catalog, typed pseudocode, PDB store) | T06-M5 to M7 (library, interprocedural, globals) | T06-M8 to M17 | None: the `types` store has no inference entry |
| Calling convention and frames | `--abi`: stack-pointer trace and call effects per function (x64 and x86), unbalanced or unknown paths listed | T07-M2 to M5 (`__chkstk`, noreturn, unwind, Win64 `FunctionAbi`) | T07-M6 to M8 | T07-M9 to M15 | T22-P14 |
| Binary diffing | `diff A B`: matched, added, removed, and changed functions with per-signal evidence and ambiguity | T10-M2 to M4 (features, propagation, deltas, ranking) | T10-M5 to M8 (migration, desktop review, index, batch) | T10-M9 to M15 | T22-P10 |
| Threat intel | `--iocs`: classified indicators with provenance; then `--yara-gen` and `--stix` | T11-M3, M4, M7 (STIX and MISP export, YARA from a selection, bundles) | T11-M8 to M12 (ATT&CK claims, lookups, imports, extractors, case report) | T11-M13 to M22 | T22-P3 (IOCs), T22-P4 (YARA), T22-P5 (STIX) |
| Attack surface | `--surface`: target class (user PE, WDM driver, UEFI), image-declared entries, RPC interfaces with procedures | T20-M2 to M4 (endpoints, RPC from MIDL, COM) | T20-M5 to M7 (driver triage, IOCTL decode, UEFI) | T20-M8 to M28 | T22-P11 |
| Dynamic analysis | `--trace FILE`: list and summarize a recorded `.altrace` (no execution); `--drcov` already shown | T08-M2 to M7 (drcov overlay, page traps, API monitor, coverage, cloak, minidump) | T08-M8 to M10 (sandbox provider, region emulation, targets) | T08-M11 to M22 | T22-P13 |
| Managed, script, embedded | `--managed` (CLR method list with IL) and `--embedded` (detect and list layers) | T19-M2, M3 (IL listing, C# v1), T19-M10 (WebAssembly), T19-M11 | T19-M12 to M15 (Lua, AutoIt, VBA, PowerShell, JS, VBScript, MSI) | T19-M4 to M9, M17 to M21 | T22-P15 |
| Python decompilation | `--pyc`: code-object tree and bytecode listing for CPython 3.12 | T19-M16 (3.10 to 3.12 decompiler), T19-M21 | T19-M22 to M25 (3.8, 3.9, 3.13, constructs, names and lines) | T19-M26 to M29 | T22-P15 |
| Java and Android | Shipped: `--java` for `.class` | T21-M2 to M4 (DEX, JAR, APK readers) | T21-M5, M6 (lowering), T21-M7, M8 (external decompilers, evidence links) | T21-M9 to M17 | None for stage 1; the readers are milestones |

## 4. Wiring packages

Rules for every package below:

- Each package splits in two, per section 2. **Engine owner: handoff** delivers the callable entry
  point, typed request and result, supported inputs, limits and diagnostics, a benign golden
  fixture, and the expected outcome. **Codex: wiring** writes the flag, the `Report.engines` entry,
  the registry row, the workbench renderer, and the end-to-end test. Codex applies all `cli/*`,
  report, and app hunks. The owner column names the handoff owner, then Codex.
- None of these packages adds a module, so no `lib.rs` line is needed.
- Four checks apply to every package. (1) A test in `rust/aletheia-core/tests/cli.rs` (or a new
  `tests/cli_engines.rs`) runs the `aletheia` binary on the named fixture and asserts the
  `engines.<id>` entry, its `stage`, and its `value_schema`. (2) `completeness`, `budget_used`, and
  `diagnostics` are asserted, including one limit-hit case that returns `partial` plus a
  diagnostic. (3) A hostile-input case through the CLI: a truncated or mutated fixture gives
  `failed` or `unsupported`, never a panic and never `complete`, and the other sections still
  appear. (4) The registry row lists the supported inputs and the app renders the entry. A fixture
  that needs MSVC is `#[ignore]` and reports a skip; each package also names a byte-array fixture
  that runs everywhere.
- "Entry" means the function exists in the tree on 2026-11-28 with the signature shown.
- Order is by user value and by how little each package needs beyond wiring (section 4.3).

### 4.1 Packages

| Id | Owner | Wires | Files | Depends on | Acceptance (beyond the four checks) |
|---|---|---|---|---|---|
| T22-P1 | Codex | The common envelope `EngineSection`, `Report.engines`, the capability registry keyed by engine id, the backend query and common presentation in the app, and the rule for combining engine flags with `ReportMode` and `--batch` | `src/engines.rs` (registry, discovery only; `pub mod engines;` ledger line added by Claude), `cli/report.rs`, `cli/args.rs`, `cli/batch.rs`, `rust/aletheia-app/src-tauri/src/*`, `rust/aletheia-app/src/*` | Section 2 decision | Envelope serialization tests cover all four completeness states, budget counters, and diagnostics (no fake analysis engine is shipped); the real `--strings` CLI cases from T22-P2 (results, partial, unsupported) are the end-to-end gate; `aletheia engines` and `engine_info.capabilities.engines` list decompiler, strings, and the host-only unpack entry with availability and reason; `analyze --help` shows engine flags; the schema-1 fields and flags are byte-identical on an existing fixture (golden compare); the legacy unpack route is marked `executes_sample: true` and its warnings name execution on this machine; the common workbench presentation lands with P2's first renderer |
| T22-P2 | Claude handoff (T18), Codex wiring | `--strings` (id `strings`). Entry: `strings::engine::analyze(snapshot: &AnalysisSnapshot, request: &Request, cancel: Cancellation<'_>) -> EngineSection<Report>`. The facade reads pinned bytes from the snapshot and reports placement, reference coverage, and diagnostics. Callers can use `strings::engine::unsupported_input()` to report unsupported inputs without building a PE snapshot. | `strings/engine.rs`, `strings/image.rs`, `strings/scan.rs`, `strings/model.rs`, `cli/*`, app | T22-P1; T18-P1, P2 landed | A fixture with an ASCII string, a UTF-16LE string, and a referenced string: items carry encoding, offset, RVA, references. `partial` with the cap named in `budget_used` when `max_items` is hit. Hostile case: overlapping-section or oversized PE gives `failed` or `partial` with diagnostics. `.alrec`, ELF, or Mach-O input gives `unsupported` with a reason. The output reads back through the model's `Report::from_json` (T18-M1 already names the `analyze --strings` flag; the spec's schema is `aletheia.strings` v1) |
| T22-P3 | Claude handoff (T11), Codex wiring | `--iocs` (id `iocs`). Entry: `intel::ioc::extract(snapshot: &AnalysisSnapshot, inputs: &IocInputs<'_>, budget: &IocBudget, cancel: Cancellation<'_>) -> Result<IocReport, Error>`, with `IocInputs::new(&triage::Report)`. The triage report already comes from `snapshot.pe_triage`, which `--pe-triage` uses | `intel/ioc.rs`, `cli/*`, app | T22-P1 | Fixture `tests/fixtures/intel_iocs.c` with `intel_iocs.expected.json` (MSVC-gated, `tests/ioc_msvc.rs`) plus a byte-array PE with one URL, one IP, one registry path: indicators carry provenance and the coverage field. A URL-scan budget hit gives `partial` |
| T22-P4 | Claude handoff (T11), Codex wiring | `--yara-gen` (id `yara_gen`); selection from `--addr` (function) or a range. Entry: `intel::yara_gen::generate(snapshot, selection: Selection, inputs: &YaraGenInputs, options: &YaraGenOptions, cancel) -> Result<GeneratedRule, Error>`; `Selection::{Function { entry_rva, max_instructions }, Range { rva, len }}`; `YaraGenInputs::from_metadata(snapshot, &pe_metadata::Report)`; `validate_against_sample` | `intel/yara_gen.rs`, `cli/*`, app | T22-P1 | Rule text with wildcarded relocation slots, and the validation result against the sample in the section. A selection outside executable code gives `failed`. Fixture `intel_yara_gen.c` (MSVC-gated, `tests/yara_gen_msvc.rs`) |
| T22-P5 | Claude handoff (T11), Codex wiring | `--stix` (id `stix`). Entry: `intel::stix::build(input: &ExportInput, options: &StixOptions) -> Result<Bundle, StixError>`; `Bundle::to_json_bytes`. The app today validates a bundle built in TypeScript (`stix_bytes` in `lib.rs`), so this package also moves construction to the core and keeps the export dialog | `intel/stix.rs`, `cli/*`, app `export_stix_evidence` | T22-P1, T22-P3 | The bundle round-trips through `Bundle::from_json_slice` and `validate_for(sha256, size)`; ids are deterministic across two runs; the bundle binds to the fixture's SHA-256. Risk: changing the app export path changes behavior, so the current TypeScript bundle is kept as a compatibility fixture |
| T22-P6 | Claude handoff (T12), Codex wiring | `--devirt-locate` (id `devirt`, value key `devirt.candidates` per T12-M3). Entry: `devirt::locate::locate_view(view: &DisasmView, function: &Function, limits: &LocateLimits, cancel) -> Result<LocateReport, Cancelled>`; also `locate(instructions, functions, limits, cancel)` | `devirt/locate.rs`, `cli/*`, app | T22-P1 | Fixture `tests/fixtures/devirt/avm_r.c` (MSVC-gated, `tests/devirt_msvc.rs`): the benign test VM's dispatcher is the top candidate. A function with a plain counter switch is not reported as a VM. A fixture-VM artifact input gives `unsupported`. A candidate cap hit gives `partial` |
| T22-P7 | Claude handoff (T03), Codex wiring | `--deobf` (id `deobf`). Entries: `ir::deobf::manager::PassManager::new(validator: Box<dyn Validator<T>>)`, `register`, `run(&self, original: &T, spec: &PipelineSpec, cancel) -> Result<Outcome<T>, ManagerError>`; `ir::deobf::passes::native_passes() -> Vec<Box<dyn Pass<Function>>>`; `ir::evaluate::differential::Differential { config: PlanConfig }`, which implements `Validator<Function>`. The handoff also supplies a default `PipelineSpec`; the lift of the selected function is the existing `analysis::decompile_and_prepare_ir` route | `ir/deobf/*`, `ir/evaluate/differential.rs`, `cli/*`, app | T22-P1; the evaluator hook surface (landed) | On a fixture with a proved opaque predicate and a junk run (the `ir_dispatchers.asm` family): each pass reports accepted, rejected, or untested with its `Validation`; the original function is unchanged. A function over the evaluator's instruction limit gives `partial` with the refusal reason. A step the validator only tested is never labeled proved. Not specified: how `--deobf` relates to `--simplify-*`; the handoff must state it so the old flags keep their output |
| T22-P8 | Claude handoff (T02), Codex wiring | `--api-hashes` (id `api_hashes`). Entry: `api::hash::scan_function(...)` (defined at `api/hash.rs:1439`; the handoff gives the final signature) with `api::hash::specs()`. `api::corpus::generate(snapshot, source_name: Option<&str>, cancel) -> Result<Module, GenerateError>` builds a corpus from a system DLL and is a separate tool, not part of this flag | `api/hash.rs`, `api/hash/*`, `cli/*`, app | T22-P1; T02-P3 landed | Fixture `tests/fixtures/api_hash_resolver.asm` (tests in `api_hash.rs`): the resolver loop and each hash constant are named with the hash spec and a grade. With no corpus loaded, naming is `unsupported` and the section lists the specs tried. T02-M4 is the first milestone that needs the corpus; stage 1 must not claim names without it |
| T22-P9 | Claude handoff (T18), Codex wiring | `--annotate` (id `annotate`): names for immediates passed to known APIs. Entries: `annotate::annotate_value(machine: u16, anchor: Anchor, family: Family, value: u64, basis: Basis, evidence: Vec<Source>, options: &Options) -> Result<Annotation, Refusal>`, `annotate::describe`, `annotate::ioctl::decode(code: u32) -> Ioctl`. These take a value and a typing basis. Nothing walks a function and finds the values yet, so the handoff includes that caller (the README names T18-M11's `Context` provider as the seam) | `annotate.rs`, `annotate/*`, `cli/*`, app | T22-P1, T22-P2 | A fixture with `DeviceIoControl(h, 0x222004, ...)` and an NTSTATUS compare: labels carry the C4 claim label and evidence. A value with no typing basis is refused and listed, not guessed |
| T22-P10 | Codex (T10), both halves | `diff A B` (id `diff`): two inputs, so a new subcommand, not an `analyze` flag. Entry: `similarity::matcher::match_programs(base: &Side<'_>, comparison: &Side<'_>, options: &MatchOptions, budgets: &MatchBudgets, cancel) -> MatchResult`; features from `similarity::features::extract` | `similarity/*`, `cli/*`, app `FunctionComparison` | T22-P1; T10-P1, P2 landed | Fixtures `tests/fixtures/diff/patch_v1.c`, `patch_v2.c`, `patch.expected.json` (MSVC-gated, `tests/similarity_msvc.rs`): the patched function is in the changed list with evidence; ambiguity and unmatched counts are reported; an incomplete scan keeps verified anchors and reports `partial`. Not specified: whether the app keeps its TypeScript matcher until the Rust one is at least as good |
| T22-P11 | Claude handoff (T20), Codex wiring | `--surface` (id `surface`). Entries: `surface::report::image_declared(snapshot, limits: &EntryLimits, cancel) -> Result<SurfaceReport, Cancelled>`; `surface::rpc::scan_snapshot(snapshot, limits: &RpcLimits, cancel) -> Result<RpcScan, Cancelled>`; `surface::target::classify(raw, pe, metadata) -> (TargetClassification, Vec<SurfaceDiagnostic>)`. `surface::arg_stores::recover` takes `&mut dyn Program` and needs an adapter, so it is not in stage 1 | `surface/report.rs`, `surface/rpc.rs`, `surface/target.rs`, `cli/*`, app | T22-P1; T20-P1, P3, P4 landed | Kernel, UEFI, and RPC fixtures (read by tests only, never loaded; tests `surface_msvc.rs`, `surface_targets_msvc.rs`): target class and declared entries, and RPC interfaces with procedure counts. The landed review found a small hostile file could force a large allocation; the hostile case must show the work-pool diagnostic and a bounded run time. The section lists COM and IOCTL as not implemented |
| T22-P12 | Codex (T05), both halves | `--boilerplate` (id `boilerplate`). Entry: `boilerplate::recognize(snapshot: &AnalysisSnapshot, raw: &[u8], cancel) -> Result<Report, Cancelled>` | `boilerplate.rs`, `cli/*`, app | T22-P1; T05-P4 landed | Fixture `tests/fixtures/boilerplate.c` (MSVC-gated, `tests/boilerplate_msvc.rs`): the CRT entry chain to `main`. A machine other than x86 or x64 gives `unsupported` |
| T22-P13 | Claude handoff (T08), Codex wiring | `--trace FILE` (id `trace`): reads a recorded `.altrace`, no execution; T08-M1 names this flag. Entry: `trace::reader::Reader::open(bytes: &[u8], limits: Limits, cancel) -> Result<Trace, TraceError>` (streaming form: `Reader::new(bytes, limits)` with `next_frame`); `trace::format::is_trace(&[u8]) -> bool` | `trace/reader.rs`, `trace/coverage.rs`, `cli/*`, app | T22-P1 | A trace written by `trace::writer` in the test: header, event counts by kind, limits hit. A truncated file gives `partial`. A mutated frame CRC gives `failed` with the frame offset. `examples/trace_dump.rs` output is the golden |
| T22-P14 | Codex (T07), both halves | `--abi` (id `abi`). Entry: `abi::sp::trace(...)` (`abi/sp.rs:253`; the handoff gives the final signature) over `abi::effects` | `abi/sp.rs`, `abi/effects.rs`, `cli/*`, app | T22-P1; T07-P1 landed | Fixtures `abi_signatures.c`, `abi_vector_args.c` (MSVC-gated, `tests/abi_sp.rs`, `abi_ground_truth.rs`): stack-pointer change per block, unbalanced paths flagged. No `FunctionAbi` is shown (T07-M5) and the section says so |
| T22-P15 | Codex (T19), both halves | `--pyc`, `--managed`, `--embedded` (ids `pyc`, `managed`, `embedded`). Only modules exist: `managed::signature::TokenNamer`, `pe::metadata::clr::view`, `embedded::pyc` (3.12 marshal and disassembly), `embedded::vba`, `wasm::module`. No single report entry function exists; the handoff defines one per flag | `managed/*`, `embedded/*`, `wasm/*`, `cli/*`, app | T22-P1; T19-P1 to P5 landed | `--pyc` on `tests/fixtures/embedded/pyc` (3.12): code-object tree and instruction listing equal to CPython `dis` (landed P4 evidence: 108 instructions). Other Python versions give `unsupported` with the version. A hostile `.pyc` never panics through the CLI (P4 ran 2,048 mutations). Stage-1 scope of `--managed` and `--embedded` is not specified until T19-M2 and T19-M11 |
| T22-P16 | Claude (T09) | `--sym` or `--taint` (id `sym`). Blocked: no x64 adapter or analysis entry exists in `src/sym`. Nothing to wire; placeholder until T09-M1 and M2 deliver one | `sym/*` | T09-M1, M2 | Not specified; set when T09-M2 lands |
| T22-P17 | Claude (T01) | `--profile` (id `payload_profile`, T01-M3). Blocked: `payload.rs` is an empty root and `payload::profile` does not exist. `unpack::run_unpack(command: &str, opts: &UnpackOptions) -> Result<UnpackResult, UnpackError>` runs the sample, so it is not a static stage and must not become a CLI option without a configured place (section 1) | `payload/*`, `unpack/*` | T01-P1 landed; T01-M3 | Not specified; set when T01-M3 lands. Meanwhile the app's `run_unpack` stays an explicit dynamic action |
| T22-P18 | Claude (T11) | `project log FILE` (id `journal`). Entries exist: `journal::canonical::parse_journal(&[u8]) -> Result<Vec<Op>, Error>` and `journal::merge::load(ops, kinds, cancel) -> Result<Merged, Error>`. The journal has no on-disk home until project schema 2 (T11-M1), and the decision says journal access goes through the project workflow | `journal/*`, `project.rs` (Codex's file) | T11-M1 | Not specified. Stage 1 would list merged annotations with provenance and conflicts |

No package for the dynamic debugger (`src/dynamic`): the skeleton launches only system
`cmd.exe /c exit 7` in tests and has no user feature. Stage 1 of the dynamic engine is `--trace`
(T22-P13). Live runs start with T08-M3 and the T08-M8 sandbox provider and are not wired before
them.

### 4.2 Packages that need more than wiring

| Package | Needs first | Where the spec puts it |
|---|---|---|
| T22-P7 | A default `PipelineSpec` and the relation to `--simplify-*` | T03-M1, T03-M13 |
| T22-P9 | A walker that finds immediates at API call sites, and a typing basis | T18-M11, M12, M13 |
| T22-P15 | One report entry function per flag | T19-M2, M11 |
| T22-P16 | The x64 adapter and verdicts | T09-M1, M2 |
| T22-P17 | `payload::profile` | T01-M3 |
| T22-P18 | Project schema 2 and a journal file location | T11-M1 |

### 4.3 Order

T22-P1 and T22-P2 first (assigned to Codex by the decision). Then, by value and least work beyond
wiring: P3 (IOCs; the triage input already exists), P6 (devirt locate), P11 (surface), P7 (deobf),
P4 (YARA), P13 (trace), P12 (boilerplate), P14 (ABI), P10 (diff), P5 (STIX), P8, P9, P15. P16, P17,
and P18 wait for their prerequisites.

## 5. What stays as is

- Existing milestone ids (`Txx-Mn`) and work package ids (`Txx-Pn`) keep their meaning. Stages are a
  view over milestones, and `T22-P<n>` are new wiring packages only.
- No milestone, size, owner, or dependency in specs 01 to 21 or README.md changes by this file. The
  coordinator links this section and updates the Wave 0 and landed-log tables.
- Where this file says "not specified", the spec is silent and the spec's owner fills it in.
- Where a flag name here differs from a spec's (the specs name `analyze --strings`,
  `analyze --profile`, `analyze --trace`, `analyze --hardening`), the spec's name wins. Names that no
  spec gives (`--deobf`, `--devirt-locate`, `--api-hashes`, `--iocs`, `--yara-gen`, `--stix`,
  `--surface`, `--boilerplate`, `--abi`, `--managed`, `--embedded`, `--pyc`, `--annotate`) are
  proposals for Codex to confirm in T22-P1's registry.

## 6. Tiers

Status: draft, 2026-11-28. Written from an owner direction of the same date. Tier 1's exit bar was
proposed by Codex (bus #344) and accepted in #345, with the coverage thresholds still proposed.
The exit bars of Tiers 2 to 4 are proposals. This section maps implementation to existing
milestones and wiring packages, and records the acceptance checks at tier level.

### 6.1 The rule

Work goes in tiers, one engine at a time. Each tier has:

- A **main focus**: the engine the tier is about.
- A **side stream**: a small amount of work that prepares the next tier's prerequisites. It never
  delays the main focus and has no exit bar of its own beyond landing what the next tier needs.

A tier closes only when its engine is wired through `Report.engines` (section 2) and measured on the
corpora (T17). Landing modules is not closing. Where the tier's engine already has a stage-1 package in
section 4, that package is part of the wiring.

Ownership. Codex leads the decompiler (T04), owns the CLI, report, and app wiring, and reviews and
merges every decompiler slice. Claude contributes decompiler capacity as isolated instruction-family
slices under Codex's rules: first the `SetCondition` pilot; next scalar move, after a lane-representation
proposal; vector families and MXCSR later, as coordinated slices on a shared representation. Claude
also runs the side streams and builds a second known-source MSVC corpus of ordinary integer, branch,
memory, and call-heavy routines after the `SetCondition` pilot. T17-M2 supplies the recipes and
artifact manifests. T17-M3 supplies the function identity records.

### 6.2 Tier table

| Tier | Main focus | Side stream | Milestones covered | Exit bar |
|---|---|---|---|---|
| 1 | Decompiler (T04), native Win64 PE | Symbolic-execution x64 adapter and entry point for devirtualization (T09) | Main: T04-M3, M4, M5, M6, M12, M14; wiring T04-M4 on T22-P1; measurement T17-M2 to M5, M7, M10, M12, M16. Side: T09-M1, M2 (T09-M3 if the solver is needed) | Decided, section 6.3 |
| 2 | Deobfuscation (T03): opaque predicates, control-flow flattening, MBA | Devirtualization handler-lifting groundwork (T12) | Main: T03-M1, M2, M3, M6, M7, M8; wiring T22-P7; measurement T17-M8; T09-M11 (validation oracle). Side: T12-M3, M4, M5 | Proposed, section 6.4 |
| 3 | Devirtualization end to end (T12) | Unpacking rebuild groundwork (T01) | Main: T12-M1, M2, M6, M7, M8, M9, M13; wiring T22-P6; measurement T17-M11, M34, M35. Side: T01-M5, M6 | Proposed, section 6.5 |
| 4 | Unpacking (T01): rebuild, static UPX, staged unpacking in the analyst's chosen place | Not specified; set when the tier starts | Main: T01-M3, M4, M5, M6, M10, M13, then M7 (staged, needs T08-M3); wiring T22-P17; measurement T17-M9, M25 | Proposed, section 6.6 |
| 5 and later | IAT and API reconstruction; types and data structures; strings and annotations; then library identification, calling conventions, diffing, threat intel, attack surface, dynamic, managed, script and embedded code, Python, Java and Android | Not specified | The stage rows of section 3.3 are the starting view. Packages: T22-P8, P2, P9, P12, P14, P10, P3 to P5, P11, P13, P15 | Order and exit bars are set when each tier starts |

Notes on the mapping:

- T04-M13 (AST v1 frozen, Python binding) and T04-M7 to M11 are not in Tier 1. The exit bar does not
  need them. T04-M7 to M11 stay Stage 3 of the decompiler in section 3.3.
- T04-M14 made the structured AST renderer the default, using the Evidence dialect. Its renderer
  parity and source-link checks remain regression gates. T04-M4 owns making C the default dialect
  after the Tier 1 checks. The opt-in C renderer is the M4 handoff to M5, M6, and M12 while
  Evidence is still the default. Their stack and call support, idioms, and recompilation checks
  can contribute evidence for the default switch.
- T03-M4, M5, M9 to M16 are not in Tier 2. T03-M5 (`ir::graph`) may be needed by T03-M7; if so it moves
  into the tier's main focus when the tier starts.
- T12-M10 to M12 and M14 to M19 are not in Tier 3. T12-M12 (Tigress) is conditional on master plan L4.

### 6.3 Tier 1 exit bar (decided by Codex, bus #344; thresholds proposed)

Scope: native Win64 PE. All four items must hold.

1. **C is the default dialect choice** in the CLI and the workbench. Both corpus manifests, the
   compiler versions, and the function identities are frozen before scoring. At least 80% of
   ordinary-code functions and at least 50% of SIMD-workload functions must emit validated C
   (proposed thresholds). Every manifest function counts in the denominator. The fallback reasons are
   published by family and by optimization level.
   Vector workload (Codex decision, bus #361): the 50% threshold applies to a NEW workload manifest
   of known-source Win64 SIMD functions, starting with independently sourced math and codec kernels
   that can be built and exercised natively with benign local inputs under the existing `/Od` and
   `/O2` comparison. Source revisions, toolchain, variants, function identities, and input sets are
   frozen before scoring. The SIMD bodies are selected by a documented rule that does not depend on
   Aletheia's output; every selected function stays in the denominator, including missing oracles and
   fallbacks; counts and reasons are published by family and optimization level.
   Instruction-semantics suite: the existing 1,106 fixture functions (eight MASM DLLs; 884 share a
   fixture-instrumentation wrapper that saves and loads MXCSR and snapshots vector results and flag
   bytes, bus #357) stay a separate, fully counted suite with its own coverage numbers and per-family
   fallback breakdown; 40 of 1,106 is its historical C baseline. The wrapper's observable behaviour is
   preserved, and its repeated forms are never pooled into the workload threshold.
2. **Every emitted C function on both manifests recompiles** at MSVC `/Od` and `/O2` and matches the
   original benign native fixture on recorded deterministic and boundary inputs. The comparison covers
   returns plus observable memory, call events, and relevant floating-point state wherever the fixture
   exercises them. A missing oracle earns no verified coverage. Every emitted C report passes AST and
   source-origin validation and has zero renderer-generated machine register or flag identifiers. M3
   evaluator parity and M14 source-link and structuring regressions stay green. Corpus evidence is
   labelled "tested on N inputs".
3. **The CLI and workbench publish C or a typed, explained Evidence fallback.** The existing
   `Report.decompiled` payload stays. An `engines.decompiler` section adds the selected dialect,
   coverage and limits, and the fallback reason for that function, so the result is discoverable
   without duplicating the pseudocode.
4. **A pinned Ghidra 12.2 comparison** uses the release selected in the
   [reference decision](README.md#ownership). On the frozen ordinary corpus, both tools use
   matched function entries and equivalent input and symbol context. Record behavioural agreement
   and compilable coverage, including errors and untestable rows. Report gotos per 100 matched
   functions, maximum nesting, and duplicated statements. Measure cold analysis and warm
   per-function p50 and p95 on the same machine. The Tier 1 gate uses a reproducible paired baseline.

Milestone mapping for the bar:

| Bar item | Implementation and evidence |
|---|---|
| 1 Default dialect, coverage and fallback reasons | T04-M4 owns dialect selection. T17-M2 and M3 provide the pinned manifests, recipes, and function identities for the ordinary corpus and the SIMD workload manifest. T17-M4 and M16 provide the scoring and fallback breakdown, with separate score rows for the SIMD workload and for the instruction-semantics suite. T17-M5 carries the frozen baseline into the corpus gate. |
| 2 Recompile and behavioural match | T04-M12 and T17-M12 provide the recompilation and native comparisons, including the recorded boundary cases, call events, and floating-point state required by item 2. T04-M3 provides evaluator parity, T04-M4 checks renderer-generated identifiers, and T04-M14 covers source links and structuring regressions. |
| 3 `engines.decompiler` | Codex delivers the decompiler section and CLI and workbench wiring with T04-M4, using the shared T22-P1 envelope and registry. |
| 4 Ghidra comparison | T17-M7 owns the paired function and symbol matching and the behaviour, compilability, and readability scorecard. T17-M10 owns cold and warm timing on the same runner. T17-M13 consumes that scorecard in `QUALITY.md` at release staging. |

Side stream. Land the x64 adapter and an analysis entry point for `src/sym` (T09-M1, with `--sym-region`;
T09-M2 for verdicts without a solver). This is what T12-M5 and T22-P16 need. It has no exit bar in Tier 1.

### 6.4 Tier 2 proposed exit bar (to be decided when the tier starts)

Known obfuscator fixtures come back to C that matches the unobfuscated source's behaviour.

| Part | Proposed | Milestones |
|---|---|---|
| Fixtures | The `obfgen` kinds (opaque predicates, flattening, MBA, junk), 3 seeds each, plus the in-repo `ir_dispatchers.asm` family | T17-M8 |
| Passes wired | `--deobf` runs the pass manager; each pass reports proved, tested, observed, or rejected | T03-M1; T22-P7 |
| Predicates, flattening, MBA | General opaque predicates, full CFF reconstruction, linear and polynomial MBA, each applied rewrite proved or labelled | T03-M2, M6, M7, M8; T09-M11 |
| Behaviour | The deobfuscated function recompiles through the Tier 1 path and matches the plain build's behaviour on the recorded input plan | T04-M12; T17-M12; T03-M7 (its acceptance names the 3-seed recipes) |
| Measurement | Deobfuscation precision and recall reported by the corpus scorer | T17-M8 |

Side stream: devirtualization handler lifting groundwork, meaning `devirt::locate` (T12-M3), roles and
handler enumeration (T12-M4), and handler summaries (T12-M5). Mapping unsure: whether the OLLVM-fork
recipes (T17-M8, gated on decision 10 of the master plan) are part of the bar. Not specified.

### 6.5 Tier 3 proposed exit bar (to be decided when the tier starts)

The in-repo test VM and the approved free and demo protector samples come back to readable C.

| Part | Proposed | Milestones |
|---|---|---|
| In-repo VM | Rung-1 fixtures 1a to 1c are located, described, lifted, and compared against the original interpreter | T12-M2, M3, M4, M5, M6, M7, M8; T22-P6 |
| Description reuse | A derived description exports and imports | T12-M1, M9 |
| Free and demo samples | The owner-approved samples: the owner's own Lethe-protected fixtures and the VMProtect Demo fixture on the development machine, local only, metrics only | T12-M13; T17-M34, M35 |
| Readability and behaviour | Output is C with no virtual stack, context, or temporary memory access, and matches the plain build's behaviour | T12-M7, M8; T04-M12 |
| Measurement | Role, handler, vCFG, and behaviour metrics from the devirtualization scorer | T17-M11 |

Which protector samples are approved is the owner's decision when the tier starts. Tigress (T12-M12)
needs master plan L4 and is outside the proposed bar.

Side stream: unpacking rebuild groundwork, meaning `MainImage` and `Allocation` capture (T01-M5) and
`rebuild_pe` (T01-M6).

### 6.6 Tier 4 proposed exit bar (to be decided when the tier starts)

Packed fixtures rebuild into runnable, analysable files.

| Part | Proposed | Milestones |
|---|---|---|
| Static profile | `--profile` reports protection and byte spans | T01-M3; T22-P17 |
| Carve and decode | Embedded payloads are carved and decoded | T01-M4 |
| Rebuild | A captured image rebuilds into a PE that runs and that Aletheia analyses | T01-M5, M6 |
| Static UPX | UPX fixtures unpack statically and cross-check against capture | T01-M10 |
| Emulated and staged | Region emulation, then staged unpacking in the analyst's chosen place (built-in sandbox, the analyst's VM, or this machine by warned opt-in) | T01-M13; T01-M7 (needs T08-M3) |
| Measurement | Unpacking and IAT scorers over the packed corpus builds | T17-M9, T17-M25 |

T01-M14 is not in the bar: the README says its withdrawal condition is met. Whether IAT reconstruction
for rebuilt files (T02) belongs in this bar or in Tier 5 is not specified.

### 6.7 Open points

- Freeze the ordinary-code fixture and function manifest when the post-pilot corpus is ready.
- The proposed thresholds and complete scorecard requirements are recorded in the Tier 1 gate in
  section 6.3. Confirm the exit bars for Tiers 2 to 4 as each tier starts.
