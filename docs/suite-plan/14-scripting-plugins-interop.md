# T14 — Scripting, Plugins, Headless & Agent Access

Master-plan alignment: `docs/suite-plan/README.md` governs wherever it differs from this file. The rows that bind T14 are contracts C5, C9, C13, C14, C15, C17, C19, C22, C26, C27, C28, C31, C32, C33, and C34, rulings D14, D15, D26, D30, and D46, and the owner decisions under "Operating constraints" (analyst flexibility, the three places dynamic work runs, fixture tiers). Brief every package with those rows as well as its section here.

## 1. Outcome

An analyst or tool author can drive every Aletheia capability without the desktop app. They can use a semver-governed Rust crate, a Python wheel with a scripting console, a JSON-RPC server, or a local Model Context Protocol (MCP) server. All four return the same versioned, schema-published JSON, with budgets and partial-result diagnostics. Third-party analyzers and IR passes run as sandboxed WebAssembly plugins under fixed fuel, memory, and output limits. Their output is checked against the same evidence rules as built-in passes. Names, comments, and signatures move both ways between Aletheia and Ghidra, IDA, x64dbg, and Binary Ninja, and BinExport2 output (T10's writer) is reachable from every front end. Edits from assistants, plugins, scripts, and foreign tools become pending proposals that a person accepts or rejects. Nothing they produce is applied silently.

An analyst who wants machine help can ask a provider they choose, a local model or a remote service, for name and comment suggestions. Each one arrives as an unverified proposal with its evidence, and nothing leaves the machine until the analyst confirms. Scripts and servers reach T08's traces, region emulation, and dynamic jobs in the plan's order: the built-in disposable sandbox, then the analyst's own VM, then this machine only behind a flag that names the risk.

Definition of done:

- `schemas/` holds a JSON Schema for every emitted or persisted format, checked against generated output in CI.
- `aletheia-api` 0.x ships with `cargo-semver-checks` gating releases. 1.0 waits for T13's database API (section 7).
- The `aletheia-native` wheel covers every report the CLI produces, with typed stubs, cancellation, proposal writes, and a console.
- `aletheia mcp` and `aletheia serve` run over stdio. MCP edits land only in the proposal file.
- `aletheia export|import` moves names, comments, and supported signatures to and from Ghidra, IDA, x64dbg, and Binary Ninja. Fixtures check each with test doubles. A recorded manual check in each destination application is required where the project has a licence for it (IDA and Binary Ninja need paid editions for scripting; not verified).
- A wasm `analyzer` plugin and an `ir-pass` plugin built from the SDK pass fixture tests, including fuel exhaustion and forged-evidence rejection.
- `docs/migrating-from-ghidra.md` and the Ghidra-API compatibility shim cover the documented subset, and `aletheia compat check` reports which calls a script uses that the shim does not cover.
- `aletheia edits suggest` does nothing until the analyst configures and names a provider. It writes only unverified proposals, and a remote provider sends only after `aletheia-net`'s preview and confirmation.
- Dynamic access follows the three-place order. The host provider is never chosen implicitly.

## 2. Current state

Verified by reading (re-checked against the checkout on 2026-11-26; the core IR and decompile code is changing under Codex, so re-check before relying on any count here):

- **CLI binary.** `rust/aletheia-core/src/bin/aletheia.rs` calls `aletheia_core::cli::main("aletheia")`, so the CLI lives in core, which must stay network-free (C31); `aletheia-core/Cargo.toml` has no HTTP, TLS, or socket dependency (re-read). T16-M8 plans a thin `rust/aletheia-cli` crate. `cli.rs` `main`/`run` handle a single file, `--batch`, `--pack-recovered`, and `--write-vm-fixture` (the last two by peeking at the first argument before `parse_args`). Single-file flags now also include `--drcov FILE --drcov-module ID`, `--simplify-predicates|dispatchers|mba`, and `--recover-strings`. Exit codes: 0 success; 1 a read, stage, or discovery failure or a truncated batch; 2 bad arguments or a disallowed destination; 3 output or publication failure. The module doc says flag spellings are "details of the binary, not a library contract". `cli/args.rs` `parse_args` is a hand-written flag parser with no subcommands; it already honours `--` (positional-only).
- **Typed seam.** `cli/report.rs` has `SCHEMA_VERSION = 1`, `DEFAULT_INSTRUCTION_COUNT = 1000`, `Request {count, address: u64, ir, mode, simplification: ir::simplify::Options, pdb: Option<PathBuf>}`, and `ReportMode {Code, PeMetadata, PeTriage, LibraryFunctions, PdbSymbols(PathBuf)}`. `analyze_path`/`analyze_bytes` return `Report`, which now also carries `win64_frame: Option<ir::frame::Analysis>` and `drcov: Option<analysis::drcov::Overlay>`. The coverage input (`DrcovInput`, `analyze_path_with_coverage`) is `pub(crate)` and not part of `Request`, so a wire request or the wheel's `report()` cannot reach it until core exposes it (a core change agreed with Codex). `docs/native-analysis.md` "Calling the report path from Rust" documents this module as the typed boundary.
  - `Report` and `StageError` derive only `Serialize`; `StageError.stage` is `&'static str`. Two payloads are also `Serialize`-only (`fixture_vm::Evidence`, `debug_types::Report`), so Rust clients cannot deserialize a report.
  - `Request` and `ir::simplify::Options` (fields `predicates`, `dispatchers`, `mba`, `strings`) derive no serde traits, so there is no wire form of a request yet.
  - The report path passes `Cancellation::NEVER` or calls non-cancellable wrappers (`disassemble`, `analyze_ir`, `debug_types`), so the CLI has no timeout. The engine already has cancellable entry points: `AnalysisSnapshot::{disassemble_cancellable, decompile_with_simplifications, analyze_ir_cancellable, debug_types_cancellable, pe_metadata, pe_triage, library_functions, pdb_public_symbols}`. The gap is wiring, not engine work.
  - `decompile_and_prepare_ir` and `complete_ir_analysis` (the lift-reuse path) are `pub(crate)`; only `analyze_bytes` reaches them from outside the crate.
  - `Report::limited_stages()` only knows that disassembly can be budget-limited.
  - Schema rule (`docs/native-analysis.md` "Single-file report"): within version 1 fields may be added; removing or renaming a field, or changing its `null`/omitted behaviour, needs a new `schema_version`. No machine-readable schema exists and no manifest depends on JSON Schema tooling. `schemars` 1.2.2 (and 0.8.22, 0.9.0) are in `rust/Cargo.lock` only transitively (`tauri-utils` → `serde_with`); `schemars_derive` is locked only at 0.8.22 (re-read). A grep finds about 340 `Serialize` derive lines across 62 files in core.
- **Batch.** `cli/batch.rs` has `BATCH_SCHEMA_VERSION = 1` and `pub(crate) Limits` with DEFAULT (4,096 entries, 256 files, 64 MiB), MIN, and MAX (65,536, 4,096, 1 GiB). `write_envelope` streams within the byte budget. Items run one at a time from a single non-recursive directory; reparse points are skipped. `Outcome` is `Completed`, `Limited`, or `StageError`; each item records `byte_len` and `sha256`. `cli/publish.rs` provides `read_bounded`, `read_bounded_no_follow`, `validate_destination`, `Publication`, and `publish_report`, which never replaces an existing file.
- **Library surface.** `rust/aletheia-core/src/lib.rs` has 24 `pub mod`s (every module except `file_input`, `unpack` included) and no curated facade. `rust/test-support/` holds only `mutations.rs`, mounted in `lib.rs` through `#[path]` (re-read); T01-P0 adds `pe_builder.rs` the same way as `crate::test_pe_builder`.
  - `analysis::AnalysisSnapshot` has public fields `pe`, `verdict`, `x64_function_table`, `function_catalog`. Its methods take a raw `u64` address; for nonzero values a mapped VA is preferred over an RVA (doc comment on `disassemble`; the bindings README says "tries VA first").
  - Budgets are per-call constants: `MAX_PE_BYTES` (128 MiB), `MAX_INSTRUCTION_COUNT` (10,000), `MAX_DISASM_BYTES` (16 MiB). There is no unified budget type.
  - `cancellation::Cancellation<'a>(Option<&'a dyn Fn() -> bool>)` is cooperative only.
  - `pe::resolve_import_slots` is `pub(crate)` (re-read), reachable from the CLI and MCP code in core.
  - Workspace version is 0.2.0; `rust/Cargo.toml` members are `aletheia-core` and the Tauri crate; `aletheia-core` sets no `publish` key. `rust/rust-toolchain.toml` pins 1.98.0 with only the `x86_64-pc-windows-msvc` target.
- **Pass shape.** `ir::simplify::opaque_predicates` and `dispatchers` take `(&ir::Function, Cancellation)` and return `PredicateReduction`/`DispatcherReduction {simplified: Option<Function>, report}`. `mixed_boolean_arithmetic` takes the same arguments but returns only `MbaReport {changes, skipped}`, with no rewritten function. `ir::strings` (stack-string recovery behind `--recover-strings`, serde both ways) and `ir::frame::Analysis` (Win64 frame evidence) are also public. Reports cite `ir::Source {va, rva: Option<u32>, byte_len}` of original bytes. `ir::Function` has `schema_version` (`ir::SCHEMA_VERSION = 1`) and derives `Deserialize`. There is no pass registry or pass manager; T03 plans `ir::deobf::PassManager::offer_rewrite` for external rewrites (C5).
- **Projects.** `project.rs`: `FORMAT = "aletheia-native-project"`, schema 1, `MAX_PROJECT_BYTES` 3 MiB, at most 4,096 names, 256 comments (1,024 bytes each), 256 signatures (16 parameters), 8,192 call references, 4,096 visits, 128 bookmarks, 16 recovered artifacts. Public API: `Project::{new, from_file, from_bytes, validate, bind, sample_checks}`, `is_identifier`, `valid_signature`, `validate_recovered_artifacts`, `SampleChecks::{annotation_addresses, validate}` (serde-serializable so the desktop can ship it to its worker).
  - The comment rule (non-blank, at most 1,024 bytes, no control characters except `\n`, `\r`, `\t`) is inline in `Project::validate`; there is no `valid_comment` function yet (re-read). T11-P1 extracts it.
  - There are no labels and no address comments, only function-keyed names, comments, and signatures. There is no provenance per annotation.
  - Core has no writer. The desktop's `rust/aletheia-app/src-tauri/src/project.rs` `save` writes a temp file with `create_new`, then `rename`s over a valid same-sample project or hard-links a new one. It is app-private.
  - There is no edit or proposal model in core. Desktop undo/redo is React state (`App.tsx`, `MAX_ANNOTATION_HISTORY = 100`). The desktop already reviews foreign edits: `BackendAnnotations.tsx` lists backend entries, keeps existing project values, and applies the selection as one undoable edit. `App.tsx` also has the host-executing "Dynamic Analysis" pane that master-plan decision S2 keeps permanently.
- **Python bindings.** `bindings/python/` is a separate Cargo workspace (`publish = false`, `pyo3 =0.30.1`, built with `maturin==1.12.6` per its `pyproject.toml`, no `abi3` feature). One cp312 win_amd64 wheel is documented.
  - `src/lib.rs` `Snapshot`: `open`, `from_bytes`, `byte_len`, `sha256`, `format`, `pe_info`, `pe_metadata`, `portable_images`, `portable_bytes_at`, `disassemble(follow_calls)`, `decompile`, `analyze_ir`. `Project`: `open`, `sample_path`, `sample_sha256`, `to_dict`, `bind`. Exceptions: `InvalidImageError`, `UnsupportedImageError`, `AddressError`, `ProjectError` (all `ValueError`); `AnalysisError::Cancelled` maps to `RuntimeError`.
  - Results go through serde_json and `json.loads` into untyped dicts. No simplification options, triage, library functions, PDB, recovered artifacts, cancellation, or project writes.
  - `tests/test_installed.py` is a `unittest` file run against the installed wheel; `test_code_results_match_the_native_cli` compares with `ALETHEIA_NATIVE_CLI` output on its own `pe_fixture()`.
- **Ghidra.**
  - `tools/ghidra_export/ExportAletheiaAnnotations.java` (`HeadlessScript`) caps scanned functions at 65,536, rows at 4,096, records at 3 MiB, and decompilation at 30 s. It emits `aletheia-backend-annotations` v1 and `aletheia-backend-decompilation` v1. No automated test covers it (grep finds only its README).
  - `tools/ghidra_export/exporter.py` `build_payload`/`render_script`/`export_project` serve only the legacy Python project (`aletheia.py ghidra-export`), `aletheia_export_version` 1, keyed by hex VA. `tests/test_ghidra_export.py` runs the generated script under CPython with `runpy` and stubbed `ghidra.*` modules and FlatProgramAPI globals. Jython 2.7.4 and PyGhidra runs were manual (checklist). Native `.aletheia` projects have no path into Ghidra.
- **IDA and x64dbg.** `tools/ida_import/import_aletheia_annotations.py` (`_load`, `apply_file`) consumes `aletheia-ida-annotations` v1, 2 MiB and 4,352 rows, identity via `ida_nalt.retrieve_input_file_sha256`; `tests/test_ida_annotations.py` uses monkeypatched IDA modules. Nothing exports from IDA, and nothing imports an x64dbg database.
- **Interop code is app-private** (`pub(crate)` in the Tauri crate):
  - `backend_annotations.rs` and `backend_decompilation.rs` each split a pure `decode(bytes, sha256, machine[, rva])` (4 MiB/4,096 functions; 2 MiB/256 KiB/4,096 lines) from `read(..)`, which validates RVAs through `session.snapshot.validate_project(SampleChecks)`. On Windows release builds that call goes to the worker; the app holds no `AnalysisSnapshot` in-process.
  - `annotation_export.rs` `encode(&Project, module, Format::{X64dbg, Ida})` depends only on core `Project`.
- **Containment.** `static_worker.rs` (`MAX_REQUEST` 2 MiB for the operation JSON, `MAX_RESPONSE` 32 MiB, sample sent as a separate frame) launches one worker per request via `static_worker/windows.rs` (AppContainer profile plus job object). Non-Windows and test builds of the desktop parse in-process, as do the CLI and the wheel.
- **Measured** (from `docs/implementation-checklist.md`, not re-run): fresh Ghidra headless (import plus whole-program analysis) 10.6–11.3 s vs 18–21 ms for the native single-function CLI; warm per-function decompile 9–285 µs in Aletheia vs 0.77–8.20 ms in Ghidra (29–88× per fixture).
- **ROADMAP.** Ticked and reused, not rebuilt: the CLI with batch and schema, the read-only wheel, desktop Ghidra import, desktop x64dbg/IDA export. Open: verifying exports in IDA, the MCP server ("bound to localhost and off by default"), the pass and plugin API, BinExport (T10 owns it: T10-P4, T10-M9), and "Optional assisted annotation" (mark each suggestion unverified, show its evidence, require acceptance, send nothing off the machine unless the analyst picks a provider and confirms, support a local model).

Not verified: whether `aletheia-core` builds on Linux or macOS; pyo3 `abi3-py312` with this code; `static_worker/windows.rs` beyond its function list; anything about Binary Ninja (nothing in the repository); the `base.dll` fixture location (evidence points to `E:/Aletheia-build`); which wasmtime features YARA-X enables (the lock shows `pulley-interpreter` and `wasmtime-internal-cranelift`).

## 3. Gap to best-in-class

| Area | Ghidra | IDA Pro | Binary Ninja | Aletheia today |
|---|---|---|---|---|
| Scripting | Java GhidraScript, Jython, PyGhidra; full Program/Listing/DataType API | IDAPython, IDC, C++ SDK; idalib for headless use | Python, C++, and Rust APIs over multi-level IL | Per-function code views and PE metadata as read-only Python dicts |
| Headless | `analyzeHeadless`, with JVM and whole-program analysis before any result | idalib (Pro edition) | Headless needs a Commercial or Ultimate licence | Fast bounded CLI and batch; no server |
| Passes and plugins | Extensions in-process, full authority | Plugins in-process, full authority | Plugin manager and Workflows API; in-process | None |
| Collaboration and metadata | Ghidra Server, BSim | Lumina, Teams | Enterprise | Saved-project comparison only (T10/T11) |
| AI assistants | Community MCP servers that write straight to the database | Community MCP servers | Sidekick and community MCP servers | None |
| Interop | XML, SARIF, C header exporters; BinExport plugin | Many exporters, BinExport plugin | BinExport plugin | Names, simple signatures, and one function's pseudocode from Ghidra; names and comments to IDA and x64dbg (desktop only) |

The competitor columns come from public documentation and were not re-checked in this session. Specialist tools fill the rest: BinExport/BinDiff; Diaphora (AGPL, file-format peer only); r2pipe-style JSON pipes; angr scripts; capa and FLOSS as Ghidra/IDA scripts.

Where Aletheia can be clearly better:

1. **Machine-checkable partiality.** Every result is meant to carry `complete`/`stop_reason` and every format a published schema. Today only disassembly diagnostics do (`Report::limited_stages`); `Partial<T>` (4.1) extends it. The incumbents do not tell a script that a view was truncated.
2. **Sandboxed plugins** under deterministic fuel and memory limits, with validated evidence. The incumbents run plugins in-process with full user authority.
3. **A built-in, off-by-default, stdio-only MCP server whose writes are proposals.** Community MCP servers mutate the database directly and pass sample strings to the model unmarked. Assisted annotation (M16) uses the same queue, marks every suggestion unverified with its evidence, and sends nothing off the machine without a confirmation.
4. **Latency.** Cold start is about 500× faster than Ghidra headless, though Ghidra's figure includes whole-program analysis Aletheia does not do; warm per-function decompile is 29–88× faster. That suits CI, mass triage, and agent loops.
5. **MIT licence everywhere, with no paid tier for headless or the API.**
6. **SHA-256 identity binding on every import and export.** The existing importers already refuse a mismatched sample.

Where Aletheia is far behind: API breadth (no whole-program model, T13; no type API, T06; no write API, listing, or incoming-reference index); ecosystem (no scripts, documentation site, community plugins, or Java support); packaging (Windows CPython 3.12 only); interop depth (structs, enums, local names, labels, and address comments do not move).

## 4. Design

```text
 Python wheel+console  aletheia CLI   aletheia serve (JSON-RPC/stdio)   aletheia mcp (MCP/stdio)
        \                  |                    |                              |
         +-----------------+---------  rpc::Dispatcher  ----------------------+
                           |
              aletheia-api (stable facade: Session, FunctionRef, Budget, Partial<T>)
                           |
   aletheia-core: analysis, cli::report, project, edits (new), interop (new), assist (new), binexport (T10)
                           |                                   \
          aletheia-plugins host (wasmtime, fuel+memory)   proposals sidecar  <- review (CLI now, desktop T15-M10)
                           |
          ir::deobf::PassManager::offer_rewrite (T03, translation validation)
```

**4.1 Stable Rust API.** A new crate `rust/aletheia-api` (added to `rust/Cargo.toml` members; T17-P2 and T11-M9/M13 also edit that list) wraps `aletheia-core`, which stays an unstable 0.x internal crate.

- `Session` holds `Arc<AnalysisSnapshot>` (already `Sync`; the wheel's frozen pyclass requires it). It offers `open(&Path)`, `from_bytes(Vec<u8>)`, `identity() -> Identity {sha256, byte_len, format, machine, image_base}`, `functions()` (from `function_catalog`), and `function(Address) -> FunctionRef`.
- `Address` is `{Entry, Rva(u32), Va(u64)}`, removing the VA-first guess.
- `FunctionRef` offers `disassembly(&Budget)`, `pseudocode(&Budget, Simplify)`, `ir(&Budget)`, `references(&Budget)`, each `Result<Partial<T>, Error>` with `Partial {value, complete, stop_reason, warnings}`.
- T04 adds an optional `FunctionAst` to `pseudocode` (per master plan C19). Its JSON is experimental until T04-M13 and additive-only within v1 afterwards (B12), so the facade marks it unstable and the semver gate excludes it until then.
- `Budget {instructions, deadline: Option<Instant>, cancel: Option<CancelToken>}`. `CancelToken` is an `Arc<AtomicBool>`; the `Cancellation` closure returns `token || now >= deadline`, so no timer thread is needed.
- Public structs and enums are `#[non_exhaustive]`. Reports are re-exported as owned `Deserialize` types (`StageError.stage: Cow<'static, str>`; the two `Serialize`-only payloads gain `Deserialize`). `cli/report.rs::Report` is a core snapshot API: that change, and M5's envelope fields, are each checked with Codex and land as their own wiring change (master plan "Operating constraints").
- `cargo-semver-checks` runs in CI against the previous release. `cli::report` stays the documented typed boundary; the wheel and CLI move to the facade incrementally.

**4.2 Schemas and versioning.** Every document carries `format`, a major `schema_version`, an additive `schema_revision`, and `producer {name, version}`. Adding these to the schema-1 envelopes is allowed by the documented rule.

- `schemars` (pinned `=1.2.2`, so output is byte-stable) derives behind a core feature `json-schema`. M5 derives only on envelopes and T14-owned formats; stage payloads are typed `#[schemars(with = "serde_json::Value")]` at first. Each owning track adds derives to its payload types when it next touches them (CONTRIBUTING rule). Deriving on all of core's serializable types (about 340 derives) at once would collide with every other track.
- `aletheia schema <format>` prints a schema; `schemas/<format>-<major>.schema.json` is checked in. A test regenerates and byte-compares every schema, and `schemas/revisions.json` maps (format, major, revision) to the schema's SHA-256, so a schema change without a new revision fails.
- A major version stays selectable with `--schema-version N` for two releases after its successor ships.
- Formats: `aletheia-report`, `aletheia-batch`, `aletheia-native-project`, `aletheia-backend-annotations`, `aletheia-backend-decompilation`, `aletheia-ida-annotations`, `ir`, plus the other versioned outputs found by grep (`arm64` view, `fingerprints`, `triage::capa` import, the `.alrec` manifest), and the new `aletheia-annotations`, `aletheia-edit-proposals`, `aletheia-plugin-manifest`, `aletheia-assist-request`, `aletheia-assist-response`, and `aletheia-assist-providers`. T16 owns `aletheia-registry-index` (C33).

**4.3 Interop module.** A new `rust/aletheia-core/src/interop/` holds:

- `backend.rs`: the app's two decoders, moved as pure `decode(bytes, sha256, machine[, rva])` functions plus `Report::sample_checks() -> SampleChecks`. Callers validate addresses wherever their snapshot lives: in-process for the CLI and wheel, through the worker for the desktop. Taking `&AnalysisSnapshot` instead would force the desktop to parse samples outside its AppContainer.
- `ida.rs` and `x64dbg.rs`: encoders moved from `annotation_export.rs`. `x64dbg.rs` also gains a bounded reader for uncompressed x64dbg JSON databases (labels and comments). Compressed databases are refused with a diagnostic naming `dbsave` uncompressed output.
- `annotations.rs`: the neutral `aletheia-annotations` v1 format, with RVA-keyed function names, function and address comments, labels, signatures, and bookmarks. A `types` array is reserved for T06 (C17), each item carries `source {tool, tool_version, origin: user|analysis|import|assistant}`, and a `coverage` block matches the backend reports. Existing formats stay readable and writable. Type interop waits for T06 and then exports as a C header plus Aletheia JSON (master plan B17).
- `ghidra_xml.rs`: a bounded PROGRAM XML reader on the existing `quick-xml` 0.41.0 dependency. It caps input at 64 MiB, depth at 64, and elements at 1M, and does no DTD or entity expansion. It covers Ghidra's XML exporter. The IDA XML exporter plugin in Ghidra's source tree may feed it too (not verified, including for IDA 9).
- BinExport2 is T10's `rust/aletheia-core/src/binexport/` (per master plan C26, D14). T14 only wires it to `export`, the facade, and the wheel (M10).

Every importer checks SHA-256 and machine, validates RVAs with `SampleChecks::validate`, and returns proposals, not edits. Every exporter records producer, sample hash, and image base. Labels and address comments have no home in project schema 1. Their proposals stay pending, and accepting one fails with `unsupported_kind` until the project can hold the kind: `address_comment` arrives with T15-M7's journal kind on schema-2 projects (per master plan C13); no milestone yet adds a `label` kind (section 7). Foreign-tool scripts in `tools/` each produce or consume `aletheia-annotations`:

- `tools/ghidra_export/import_aletheia_annotations.py`, a Python script for both Jython 2.7 and PyGhidra, reusing the identity and rebase checks in `exporter.py`'s script template. It stays testable with the existing `runpy` double pattern; a Java script would have no automated test.
- `tools/ida_export/export_aletheia_annotations.py` (IDAPython), and IDA import of `aletheia-annotations` added to `tools/ida_import/`.
- `tools/binja/aletheia_annotations.py`, both directions in Binary Ninja.
- The app modules become thin re-exports in a later T15-coordinated change, agreed with Codex.

**4.4 Edit proposals.** A new `rust/aletheia-core/src/edits.rs` defines the `aletheia-edit-proposals` v1 sidecar (`<project>.proposals.json`), the one review queue for MCP, plugins, foreign imports, Python, and assisted annotation (per master plan C14).

```json
{"format":"aletheia-edit-proposals","schema_version":1,"revision":7,"sample_sha256":"…",
 "proposals":[{"id":"p-0017","proposer":{"kind":"mcp","client":"<clientInfo.name>"},"created_unix":1795000000,
  "kind":"function_name","rva":4104,"base":{"name":null},"value":{"name":"parse_header"},
  "rationale":"…","evidence":[{"rva":4104},{"rva":4120}],"status":"pending","decision":null}]}
```

- **Limits.** At most 1,024 proposals in 1 MiB. Each `rationale` is at most 2,048 UTF-8 bytes and cites at most 32 evidence RVAs. Kinds: `function_name`, `function_comment`, `function_signature`, `label`, `bookmark` (T10's request, C14), `program.*` (T11-M16's program-model kinds, A28), and `address_comment` keyed `{rva, slot: eol|pre|plate|repeatable}` with text up to 4 KiB, matching T15 §4.3's journal key.
- **Proposers.** `proposer.kind` is `mcp`, `plugin`, `import`, `script`, `assistant`, or `migration` (T10's, per C14). An `assistant` proposal also carries `provider`, `model`, and `verification: "unverified"` (4.9), added as a schema revision.
- **Value checks.** The project's own rules: `project::is_identifier(name, 128)`, `valid_signature`, and `project::valid_comment`, which T11-P1 extracts from `Project::validate` before P2 starts (master plan Wave 0, Set F2).
- **Apply.** `edits::apply(&mut Project, &[id]) -> ApplyReport` for schema-1 projects. A changed `base` gives `conflict`; a full project (for example 256 comments) gives `project_limit`. The result re-validates with `Project::validate`. For schema-2 projects (after T11-M1), accepting appends journal ops through T11 instead of editing the `Project` vectors (per master plan C14; T11 §4.3).
- **Writes.** Core gains a writer lifted from the app's `project::save`: temp file, then rename or hard link. A writer takes `<sidecar>.lock` with `create_new`, re-reads, refuses a stale `revision`, then renames atomically. This is the one deliberate replace-in-place file; accepted proposals still go to a new project file through the no-clobber `publish_report`.
- **Consumers** (per master plan C14). T05 (string hints) and T10 (annotation migration) write proposals. T11-M5 adds `decision {reviewer, decided_lamport, reason}` as a T14 schema revision, and ids travel as `<actor hex>/<local id>` in bundles and sync. T13's database is the later home (A17). T15-M10 renders the review panel, reusing `BackendAnnotations.tsx` semantics.

**4.5 Headless CLI and server.**

- **Subcommands** (per master plan C27, D15). Commands are first-word subcommands: T14's `analyze`, `batch`, `export`, `import`, `edits`, `schema`, `serve`, `mcp`, `plugin`, `compat`, `console`, and (M17, M18) `hook`, `unpack`, and `extract`, plus other tracks' `diff`, `migrate-project`, `index`, `project`, and `intel`. Report modifiers are `analyze` flags (`--ast`, `--abi`, `--types`, `--deobfuscate`, `--devirt`, `--lift-coverage`, `--trace-dump`, `--sym-region`, `--reach`, `--taint`, `--slice`). Each wiring change adds one flag and one optional report field, and wiring changes land one at a time. Today's flag forms stay as aliases for one release (decision 1). A sample named like a subcommand needs `--` (already supported by `parse_args`) or `./`. P4's `mcp` dispatch is the seed of this router.
- **Batch additions.** `--recursive` with `--max-depth`, reusing `classify`'s link and reparse-point skips. `--jobs N`, clamped to 1..=8 with a documented peak-memory bound of N × 128 MiB plus analysis; analysis runs in parallel with `std::thread::scope` and output stays in name order through a bounded reorder buffer. `--format ndjson`. `--cache DIR`, keyed by (sample SHA-256, canonical request, engine version), with no-clobber cache writes.
- **`aletheia serve --stdio`** speaks JSON-RPC 2.0 with newline-delimited framing.
  - Methods: `session.open {path}` and the PDB path in a request must lie under a `--root` given at launch. `session.open_bytes` is limited by the request cap to about 1.5 MiB of base64. Also `report.analyze {request}`, through a new serde DTO, because `Request`/`Options` have none. Then `function.*`, `project.open`, and `proposals.*`.
  - Bounds follow the desktop's: 4 sessions within a 128 MiB raw cache (`workspace.rs` `MAX_SESSIONS`, `MAX_CACHED_BYTES`), 2 MiB requests, and 32 MiB responses. Every method takes a `budget` clamped to engine maximums. `rpc::Dispatcher` in `cli/rpc.rs` is shared with MCP.
- **Dynamic work** (M15) follows the master plan's three places, in this order (owner decision 2026-11-26). The analyst may use any of them; the risky one is off by default and named.
  1. Region emulation (`emulate::run_region`, T08-M9) needs no VM and is offered first as `function.emulate`.
  2. `dynamic.run_job`, wrapping T08's `guest::run_job`, exists only when `serve` is launched with `--allow-guest`. With no provider named it uses the built-in disposable sandbox: T08's Windows Sandbox provider on Windows, or elsewhere the planned QEMU/KVM provider, which is T08-M16, so there the call fails until that milestone lands with `no_default_sandbox` and lists the configured providers. The analyst's own VM (VMware, Hyper-V, VirtualBox, with snapshot revert) is chosen by name.
  3. T08's local (host) provider is accepted only when `serve` is also launched with `--allow-host-execution`, the single CLI acknowledgment for every track (D46; it maps to T08's `HostExecution::Accepted`, which replaces T01's `HostRiskAck` and its proposed `--run-on-this-machine`). Its help text and every reply say "executes the sample on this machine; not recommended". It is never chosen implicitly, including as a fallback when a guest job fails.
  - The facade and wheel take the same choice as an explicit provider argument, and the host provider needs `allow_host_execution=True`, which names the risk. CLI dynamic commands are T08's and follow C27 with the same flags. The desktop's host Dynamic Analysis pane is option 3 on the desktop (master plan S2). `aletheia unpack` and `aletheia extract` (M18) use these same flags and refusals for T01's sessions.

**4.6 MCP server.** `aletheia mcp --sample S [--project P]` is hand-implemented JSON-RPC over stdio. It handles `initialize`, `notifications/initialized`, `tools/list`, `tools/call`, `resources/list`, `resources/read`, and `ping`, and targets the stable MCP revision current at implementation time.

- **No network listener.** Sample and project are fixed at launch. No tool takes a path, and resource URIs never map to the filesystem.
- **Read tools:** `sample_info`, `list_functions` (paged, at most 200 rows), `get_disassembly`, `get_pseudocode`, `get_ir`, `get_references` (outgoing only until T13), `get_strings` (from `pe_triage` until T18's string report exists), `get_imports` (from `pe::resolve_import_slots` until T02-M1's `ResolutionSet`, per master plan C22), `get_annotations`. After M15: read-only trace tools and `emulate_region`, which executes nothing.
- **Write tools:** `propose_name`, `propose_comment`, `propose_signature`, `list_proposals`, each requiring `rationale` and `evidence`.
- **Dynamic tools** are absent by default. Launching with `--allow-guest` adds `run_job` with 4.5's provider rules; the host provider also needs `--allow-host-execution`, and the launch help then warns that the connected assistant can start the sample on this machine.
- **Limits.** 256 KiB per response. Each call charges its clamped instruction `count` against a 2,000,000-instruction session budget; past it, tools return `budget_exhausted`.
- **Untrusted text.** Sample-derived strings, export, PDB, and foreign-tool names come back as `{"untrusted_text": …, "truncated": bool, "origin": …}` with control characters escaped and lengths capped.
- **Paths.** Reduced to the basename unless `--expose-paths`. The launch help states that a cloud-hosted assistant receives pseudocode and strings. Launching the server is the analyst's explicit choice, matching ROADMAP's "send nothing off the machine unless the analyst picks a provider".

**4.7 Plugins.** Host crate `rust/aletheia-plugins`, behind a `plugins` feature, off by default, using `wasmtime` (48.0.10 already in the lock graph through optional YARA-X). Guest SDK `rust/aletheia-plugin-sdk` targets `wasm32-unknown-unknown`, which `rust-toolchain.toml` does not list today.

- **ABI v1**: a core wasm module with a JSON message format. Exports `aletheia_abi_version`, `alloc`, and `run(kind, ptr, len) -> u64`; one import, `env.read_bytes(rva, len, out)`, bounded by the manifest. No WASI, so no filesystem, clock, or network.
- **Input:** sample identity, `ir::Function` (schema 1), optionally `DisasmView`. **Output:** `findings[]`, `proposals[]`, an optional `rewrite: ir::Function`, and `diagnostics`.
- **Default limits:** 50M fuel (max 1B), 64 MiB memory (max 256 MiB) through a store `ResourceLimiter`, a 5 s epoch deadline ticked by a host thread, and 4 MiB of output.
- **Host checks.** Every cited RVA must equal an `ir::Source.rva` of the input function or an instruction address in the supplied `DisasmView`; otherwise the output is rejected. Rewrites go only to `ir::deobf::PassManager::offer_rewrite` (T03-M1), whose validator must accept them (per master plan C5). Exhausting fuel or memory gives `outcome: budget_exhausted` and discards all output.
- **Kinds:** `analyzer` first, then `ir-pass`; `loader` with T13; data-only `signature-pack` with T05.
- **Manifest** (`aletheia-plugin.json`): id, semver version, ABI range, kind, wasm SHA-256 (absent for `signature-pack`, per master plan C33), requested limits, SPDX licence, source URL. `aletheia plugin install|list|enable|verify` copies into the user data directory; a plugin stays disabled until enabled. M19 adds a data-only `type-library` pack kind (T06-M16's `.altypes.json`), with no wasm. M20 adds a data-only `handler-knowledge` pack kind (T12-M18's `aletheia.handler-pack` file), also with no wasm.
- **Registry.** T16's `aletheia-registry` index (`aletheia-registry-index` v1). T14 and T16 agree its schema in writing first; then M12 lands, then T16-M9 on a fixture pack, then T05-M7 (per master plan D30). Index v1 reserves a type-library kind that T16-M9 rejects until M19 and T16 agree the revision. Entries pin a SHA-256, index text is untrusted and escaped, and the index is fetched only on an explicit command through `aletheia-net` (per master plan C31). M12's tests use a local index fixture.
- **Python scripts are separate.** They run with user authority, are started explicitly, and cannot register pipeline passes.
- The host runs only installed plugins. WebAssembly found inside a sample is T19's to analyze and never runs here.

Rejected: native `cdylib` plugins and Python passes inside the pipeline. Rust has no stable ABI, neither can be budgeted or contained, and one hostile plugin would run with full user authority. WIT and the component model are deferred, because wit-bindgen churn would become public ABI.

**4.8 Python, console, and Ghidra migration.**

- **Wheel v2:**
  - `report(request: dict)`. It calls `cli::report::analyze_bytes` on a copy of the pinned bytes, so each call re-parses the sample. That is the cost of exact CLI parity.
  - `pe_triage`, `library_functions`, `pdb_symbols(bytes)`, `function_catalog`, and a `simplify=` option.
  - A `Cancel` token and a `CancelledError` (a `RuntimeError` subclass, keeping today's mapping).
  - `Project.proposals()` and `propose_*` (needs M2).
  - abi3-py312 wheels and `.pyi` stubs, hand-written first and later generated from `schemas/` by an in-repo script with no new dependency. Wheels enter T16's release manifest as artifact rows, not release code (per master plan C34).
  - The wheel binds the Rust engine. The Python engine in `aletheia/` stays a frozen reference and gets no ports of new passes (master plan A15).
- **Console.** `aletheia console S [--project P]`, or `python -m aletheia_native.console`, starts `code.InteractiveConsole` with `snapshot`, `project`, and `proposals` bound. A T15 desktop pane may host the same module in a child process. It runs with user authority, outside the worker.
- **Ghidra compatibility shim.** `aletheia_native.compat.ghidra` needs maturin's mixed Rust/Python layout (`python-source`, with the extension moved to `aletheia_native._native` and re-exported). It implements a documented FlatProgramAPI subset over `Snapshot` and proposals:
  - Reads: `toAddr`, `getFunctionAt`, `getFunctionContaining`, `getFirstFunction`, `getFunctionAfter`, `getInstructionAt`, `getBytes`, `getReferencesFrom`, `getSymbolAt`.
  - Writes, which become proposals: `createLabel` (kind `label`), `setPlateComment` at a function entry (`function_comment`, elsewhere `address_comment` slot `plate`), and `setPreComment`/`setEOLComment` (`address_comment` slots `pre`/`eol`).
  - Method names come from public Ghidra docs and were not verified in this session.
- **Coverage check.** `aletheia compat check script.py` parses the script with the stdlib `ast` module and lists unsupported Ghidra calls. It reports Python-2-only Jython syntax as a parse diagnostic. Java GhidraScripts are out of scope.

**4.9 Assisted annotation** (M16; ROADMAP "Optional assisted annotation"; master plan G7). Off by default and last in priority. It reuses M3's context builders and M2's queue, so a model can only propose.

- **Entry.** `aletheia edits suggest --sample S --project P --provider NAME [--function RVA]... [--confirm-egress]`. There is no default provider: without a configured provider named on the command line it exits 2 with `no_provider` and starts nothing. T15 owns the desktop command over the same core function, and results appear in T15-M10's review panel.
- **Request.** `rust/aletheia-core/src/assist.rs` builds one `aletheia-assist-request` v1 per batch of at most 8 functions and 64 KiB: the sample SHA-256 and, per function, its RVA, pseudocode, called imports, referenced strings, and current names. Sample-derived text uses M3's `untrusted_text` wrapping; paths never appear. Instruction counts charge M3's 2,000,000-instruction budget, and one run sends at most 32 requests.
- **Response.** `aletheia-assist-response` v1, at most 256 KiB and 64 suggestions, each `{kind, rva, value, rationale, evidence: [rva]}` with kind `function_name` or `function_comment`. Each suggestion needs at least one evidence RVA, and every cited RVA must be an instruction or `ir::Source.rva` the request carried for that function; otherwise it is dropped with `assist.evidence.unbacked`. Values pass 4.4's checks. Unparseable output gives `assist.response.malformed` and no proposals.
- **Marking.** Survivors become pending proposals with `proposer.kind: "assistant"`, the provider and model names, `verification: "unverified"`, and their evidence. `aletheia edits show` and the review panel print "unverified" beside the cited evidence. A suggestion never carries a C4 claim label, and an accepted value keeps `origin: assistant` in `aletheia-annotations`.
- **Providers** live in a user-level `aletheia-assist-providers` v1 file, never in projects or bundles. Keys come from the OS credential store or an environment variable the analyst names, never argv (as T11 §4.5).
  - `command` (local): an analyst-chosen executable started from an argument vector with no shell; request on stdin, response on stdout; 120 s wall clock, output capped at 256 KiB, killed on timeout. This is the local-model route. Nothing leaves the machine, and core needs no network code.
  - `http` (remote): sent only through `aletheia-net` (per master plan C31). `EgressPreview` shows the host, the sample SHA-256, the function RVAs, and the byte counts of pseudocode and strings. The request goes only after a per-request confirmation (`--confirm-egress` in the CLI) and is written to the egress log. Core only builds and parses; the binary that links `aletheia-net` for T11's `intel lookup` sends. This needs a code-context `DataClass` and a timeout above `aletheia-net`'s 15 s (cross-track items for T11).
  - A loopback `http` endpoint for a local model server would need `aletheia-net` to accept plain HTTP to a loopback literal outside tests. T11 decides (section 7).
- **Not done:** no background or automatic suggestions, no retry on reopen, and no auto-accept at any confidence (master plan B4: semantic names only as suggestions).

**4.10 Boundaries with T18–T20.**

- **T18 String Recovery & Generated Annotations** owns string recovery and generated annotations (status-code, PEB/TEB, API one-liners). `get_strings`, the assist request, and the facade read `pe_triage` strings until T18's report lands, then T18's. T14 keeps the tools and formats and exposes T18 output read-only.
- **T19 Managed, Script & Embedded Code** owns IL, script, bytecode, and sample-embedded WebAssembly analysis. Its views reach the facade and MCP as further `FunctionRef`-style `Partial<T>` methods; T19 owns their content. The compat shim stays Ghidra-API only.
- **T20 Attack Surface, Vulnerability Research, Kernel & Firmware Targets** owns the attack-surface inventory, harness skeletons, and driver and firmware triage. They arrive as `analyze` flags or subcommands under C27 and as read-only MCP tools; no T14 milestone builds them.

**4.11 Hook and script generation** (M17). `aletheia hook --sample S [--project P] --function RVA --target frida|x64dbg|c-stub [--out FILE]` (also `FunctionRef::hook`) emits a ready-to-run hook for one function from the recovered signature and types. It runs nothing and never touches the sample.

- **Inputs, in order.** The project's signature (`valid_signature`); T06's `FunctionType` (C17) when present; T02's catalog prototype (C22); else an untyped stub on raw registers.
- **Frida.** `Interceptor.attach` at `module.base + RVA`, argument readers by type (pointer, integer width, C string where T06 says `char*`), and a return logger.
- **x64dbg.** A script of `bp`, `SetBreakpointCommand`, and `log` lines with a module-relative RVA.
- **C stub.** A detour-style stub with the typed prototype, a typedef block, and a trampoline placeholder. It is a template, not a hook engine.
- **Assumptions note.** A header comment lists what was assumed: calling convention and its source (T07 when present), which parameter types were inferred or defaulted, the module-name placeholder, and the image base. Sample-derived names pass `is_identifier` or are escaped. The analyst loads the script into their own tool; Aletheia does not run it.

## 5. Milestones

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T14-M1 | `aletheia_core::interop` (backend, IDA, x64dbg encode and read, `aletheia-annotations`); `aletheia export --format ida\|x64dbg\|annotations` | `cargo test -p aletheia-core --lib interop::` decodes a Ghidra backend report against a synthetic PE from T01-P0's `crate::test_pe_builder` (per master plan C30), `.text` at RVA 0x1000. It rejects a wrong SHA-256, a wrong machine, a duplicate RVA, and an unbacked RVA. Encoder output equals the golden values asserted in the app's `annotation_export.rs` test (`ReviewedAlpha` at 0x1008, multiline comment). A CLI process test exports both formats and the sample's SHA-256 is unchanged afterwards | P1, CLI router seed from P4 | M |
| T14-M2 | Edit proposals; `aletheia edits list\|show\|accept\|reject`; `aletheia import --format ghidra-backend\|annotations\|x64dbg` producing proposals | Process test on the synthetic PE: importing a backend report creates N pending proposals. Accepting the one at RVA 0x1000 writes a new project file that passes `Project::from_bytes`, and the old file is byte-identical. A stale `base` gives `conflict`, and a `label` gives `unsupported_kind`. A malformed or over-limit sidecar exits 1 with a `proposals` stage error; a bad flag exits 2. Two writers racing on one sidecar leave exactly one revision increment | P2, M1 | M |
| T14-M3 | Read-only `aletheia mcp`, then propose tools | `tests/mcp.rs` drives the binary over stdio through initialize, tools/list, and get_pseudocode on the synthetic PE. It covers a `budget_exhausted` reply after the session budget, a response truncated at 256 KiB, a non-protocol byte never appearing on stdout, `tools/list` listing no dynamic tool without `--allow-guest`, and `propose_name` creating a pending proposal while the project and sample SHA-256s stay unchanged. An `#[ignore]`-gated case repeats get_pseudocode on `ir_call_chain.c` built through `rust/test-support/msvc.rs` (T17-P3; per master plan C30) | P4, M2 | M |
| T14-M4 | Wheel v2: report parity, triage, library functions, PDB, cancel, proposals, stubs | `test_installed.py` asserts that `Snapshot.report(...)`, with `path` normalized, equals CLI stdout for every `ReportMode` on `pe_fixture()`, including the stage error for `PdbSymbols` without a PDB. A pre-set `Cancel` raises `CancelledError` from `disassemble`, `decompile`, `analyze_ir`, and `pe_triage`. `ast.parse` accepts the `.pyi`, and its public names and parameters equal the installed module's `__text_signature__`s. `propose_name` then `Project.proposals()` round-trips | P3, M2 | M |
| T14-M5 | JSON Schemas for envelopes and T14 formats; `format`/`schema_revision`/`producer`; `aletheia schema` | `cargo test -p aletheia-core --features json-schema schemas::` regenerates and byte-compares every checked-in schema, and fails when `revisions.json` lacks the new hash. A Python test validates every report emitted by `tests/cli.rs` scenarios, plus a batch envelope, a project, and a sidecar, against the schemas with `jsonschema` | M1, M2 | M |
| T14-M6 | Ghidra Python import script for native projects, IDA export (from P5) and `aletheia-annotations` import, Binary Ninja scripts, PROGRAM XML importer | Pytest doubles in the `tests/test_ida_annotations.py` and `tests/test_ghidra_export.py` (`runpy`) patterns check that each script refuses a wrong SHA-256, rebases RVAs to the loaded base, and skips unmapped addresses. Rust tests use a hand-written PROGRAM XML fixture and reject an entity declaration, depth 65, and an input over 64 MiB. Manual round trips recorded in Ghidra 12.1.2 (Jython and PyGhidra), plus IDA and Binary Ninja when licences exist | P5, M1, M2 | M |
| T14-M7 | `aletheia-api` 0.x facade, rustdoc, semver gate | `cargo test -p aletheia-api` checks that on the synthetic PE `FunctionRef::{disassembly, pseudocode, ir}` equal the matching `analyze_bytes` report fields for counts 1 and 1000. At count 1, `Partial.complete` is false with `stop_reason: "instruction_limit"`. An expired deadline and a set `CancelToken` each return a cancellation error. CI runs `cargo semver-checks` against the previous release. The `Report` serde change is agreed with Codex first | — | M |
| T14-M8 | `aletheia serve`; batch `--recursive`, `--jobs`, `ndjson`, `--cache` | Process test: two sessions; a path outside `--root` and an over-size request are refused with JSON-RPC errors. `--jobs 4` output is byte-identical to `--jobs 1` over the mixed directory from `tests/cli.rs`. A second `--cache` run reports cache hits with identical items. `--recursive` skips a junction. `--jobs 9` exits 2 | M7 | M |
| T14-M9 | Ghidra compatibility shim, `compat check`, migration guide | Pytest runs three checked-in Ghidra-style scripts (list functions, rename by pattern, dump outgoing xrefs) against `pe_fixture()`. The rename writes only proposals and the project bytes are unchanged. `compat check` on a script that calls `getReferencesTo` and `DecompInterface` lists exactly those two | M4 | M |
| T14-M10 | BinExport2 through `aletheia export --format binexport`, the facade, and the wheel, with a coverage sidecar | The exported file decodes with T10's reader and the Python `protobuf` package (7.36.2 in `uv.lock`), and the sidecar lists every function cut by a budget. Function count and call edges for `ir_call_chain.c` (`#[ignore]`-gated MSVC build through `msvc.rs`) match the T10-M9 checks | T10-M9, M1 | S |
| T14-M11 | Wasm plugin host and SDK; `analyzer`, then `ir-pass` | Hostile fixtures are WAT text compiled in the test (a fuel bomb expecting `budget_exhausted`, a `memory.grow` bomb, a plugin citing RVA 0x9999, which is rejected), so no wasm target is needed. The SDK example analyzer builds under an `#[ignore]` test that needs `wasm32-unknown-unknown`. An `ir-pass` rewrite that flips a branch is rejected by `offer_rewrite` | T03-M1 (for ir-pass), M2 | L |
| T14-M12 | Plugin manifest (with the data-only `signature-pack` variant), install/verify/enable, registry client | Installing from a local index fixture works, and the install rejects a SHA-256 mismatch, an ABI-range mismatch, and a requested limit above the host maximum. A freshly installed plugin is disabled. A `signature-pack` manifest without a wasm SHA-256 validates. The network fetch is wired through `aletheia-net` and is not part of this check | M11; registry-index schema agreed with T16 in writing (per master plan D30, C33) | M |
| T14-M13 | Contained headless: extract `rust/aletheia-sandbox` from T15-M3's protocol v2 and run `serve` and `mcp` analysis in the AppContainer worker | The three existing worker tests (`static_worker.rs`, `static_worker/windows.rs`) pass against the shared `rust/aletheia-sandbox` crate, and `sample_info` reports `contained: true`. Per-call worker launch and sample transfer cost is measured on `pe_fixture()` and recorded. Codex agrees the worker change first (per master plan C28) | T15-M3 (per master plan D26), M8 | M |
| T14-M14 | Scripting console | A test drives `python -m aletheia_native.console` through stdin: `snapshot.sha256` prints the fixture hash and `proposals.add(...)` creates a pending proposal | M4 | S |
| T14-M15 | Dynamic and trace access in the three-place order: T08 `trace::Reader`, `dynamic::Target`, `emulate::run_region`, and `guest::run_job` in the facade and wheel; `serve` `function.emulate` and `dynamic.run_job` behind `--allow-guest`, with the host provider only behind `--allow-host-execution` | Facade and wheel read a T08 fixture trace and report coverage equal to T08's own test, and region emulation of T08-M9's fixture (`#[ignore]`-gated MSVC build) names the same export. Against T08's recording fake providers: `dynamic.run_job` without `--allow-guest` is refused with `dynamic_disabled`; with it and no provider named, the job goes to the sandbox provider; naming the host provider without `--allow-host-execution` is refused with `host_execution_not_enabled`, and with it the job runs and the reply carries `executed_on_host: true` and the warning; a failed guest job never falls back to the host. MCP lists `run_job` only under `--allow-guest`. No test executes a sample on the host | T08-M1, T08-M8, T08-M9, M7, M8 | M |
| T14-M16 | Assisted annotation: `aletheia edits suggest`, `assist.rs` request builder and response validator, `command` and `http` providers | `cargo test -p aletheia-core --lib assist::` plus a process test on the synthetic PE. With no provider configured, `edits suggest` exits 2 with `no_provider` and starts nothing. With a fake `command` provider (a test helper that records stdin and returns a fixed response): the recorded request matches `aletheia-assist-request` v1, carries strings only as `untrusted_text`, and contains no path; the name suggestion becomes a pending proposal with `proposer.kind: "assistant"`, `verification: "unverified"`, and its evidence RVAs; a suggestion citing an RVA the request did not carry, a non-identifier name, and a 1,025-byte comment are dropped with diagnostics; the project and sample SHA-256s are unchanged. An `http` provider pointed at a 127.0.0.1 mock (T11-M9's pattern) with a denying `Confirm` leaves zero connections, and an accepting one writes one egress-log line | M2, M3, T11-M9 (http provider) | M |
| T14-M17 | Hook and script generation: `aletheia hook` and `FunctionRef::hook` for Frida, x64dbg, and a C API-hook stub, with an assumptions note (4.11) | Process test on the synthetic PE with a project signature `int f(char *, unsigned)` at RVA 0x1000: each target's output equals a golden file, carries the RVA and signature, and lists "calling convention: assumed Win64" in its assumptions header. With no signature the output is the untyped stub and says so. A hostile function name (`a";process.exit();//`) is escaped or refused. The Frida output passes `node --check` and the C stub a syntax-only compile when those tools are present (the check skips with a message otherwise). The sample SHA-256 is unchanged and nothing is executed | M7, M1 (T06-M1 and T07-M5 improve types and ABI; not required) | M |
| T14-M18 | CLI subcommands for T01's dynamic sessions and extraction: `aletheia unpack` (staged session on a chosen place) and `aletheia extract` (list and extract archive and installer members) | Against T01-M7's recording fake providers: `unpack` without `--allow-guest` is refused with `dynamic_disabled`; with it and no provider named it uses the sandbox place; the host place needs `--allow-host-execution`, and the reply carries `executed_on_host: true` and the warning (D46); a failed guest session never falls back to the host. `extract --list` on T01-M9's F8 fixtures equals each build manifest, extracted members hash-match their sources, traversal names are shown escaped and never used as paths. No test runs a sample on the host | T01-M7, T01-M9, M15, M2 | M |
| T14-M19 | Registry pack kind `type-library` (requested by T06): manifest and registry-client support for T06-M16's `.altypes.json` as a data-only pack | From a local index fixture, a `type-library` entry with the right SHA-256 installs disabled. A digest mismatch, an oversize file, and an x86 library offered for an x64 sample (T06-M16's `LibraryMismatch`) are rejected. Enabling goes through T06-M16's `type.library` journal op; the pack carries no wasm. `aletheia plugin verify` reports the kind. The T16 index revision admitting the kind is agreed in writing first, and T16-M9's rejection test changes with it | M12, T06-M16, T16-M9 | S |
| T14-M20 | Registry pack kind `handler-knowledge` (requested by T12, 2026-11-27): manifest and registry-client support for T12-M18's `aletheia.handler-pack` file as a data-only pack, inert until enabled | From a local index fixture, a `handler-knowledge` entry with the right SHA-256 installs disabled. A digest mismatch, an oversize file (over T12's 64 MiB pack cap), a pack that fails T12-M18's schema or provenance validation (an entry with no `source_ref`), and a manifest that carries a wasm SHA-256 are each rejected. Enabling goes through `devirt::pack::import`, so the pack's own digest is checked again and each entry is re-checked on use. `aletheia plugin verify` reports the kind and the pack's digest. The pack carries no executable code. No network step runs in the check (C31). The T16 index revision admitting the kind is agreed in writing first, as for M19, and T16-M9's rejection test changes with it | M12, T12-M18, T16-M9 | S |

## 6. First work packages

Every package follows the master plan's operating constraints: its own `CARGO_TARGET_DIR`, builds serialized machine-wide, module lines through the module-line ledger, no commits, and no network.

**T14-P1 — Core interop module (no app changes).** Master plan Set F1.

- **Goal:** public, app-independent backend decoders (pure `decode` plus `sample_checks()`), the IDA and x64dbg encoders, and the neutral `aletheia-annotations` v1 types and codec.
- **Create:** `rust/aletheia-core/src/interop/{mod,backend,ida,x64dbg,annotations}.rs`, and JSON fixtures under `rust/aletheia-core/tests/fixtures/interop/`, loaded with `include_bytes!`.
- **Modify:** one `pub mod interop;` line in `rust/aletheia-core/src/lib.rs`, through the ledger.
- **Tests:**
  - Port `backend_report_requires_matching_identity_and_valid_name_and_type_evidence` and add the decompilation decoder's limits.
  - Encoder goldens from the app's `external_annotation_formats_keep_hashes_relocatable_rvas_and_destination_limits`.
  - Size, row, and identity rejections.
  - `SampleChecks::validate(&snapshot, Cancellation::NEVER)` on a PE from T01-P0's `crate::test_pe_builder` (Set A, lands first; per master plan C30).
- **Do not touch:** `rust/aletheia-app/**`, `cli/*`, `project.rs` (read only).
- **Parallel:** yes. Its `lib.rs` line goes through the ledger with P2's and other tracks' lines (T10-P4, T11).

**T14-P2 — Edit proposals model.** Master plan Set F2: starts only after T11-P1 lands.

- **Goal:** `aletheia-edit-proposals` v1 types, bounded decode and validate, `propose_*` builders, `apply(&mut Project, ids) -> ApplyReport` with `conflict`, `project_limit`, and `unsupported_kind`, and a core sidecar writer (lock file plus rename) lifted from the app's `project::save`.
- **Create:** `rust/aletheia-core/src/edits.rs`.
- **Modify:** one `pub mod edits;` line in `lib.rs`, through the ledger.
- **Uses:** `project::valid_comment` from T11-P1, `is_identifier`, `valid_signature`. Proposal kinds include `address_comment {rva, slot}` per 4.4.
- **Tests:**
  - On the synthetic PE: accept a name, a comment, and a signature.
  - Rejections: an invalid identifier, `void` as a parameter type, an unbacked RVA, more than 1,024 proposals, a 1,025-byte comment, and a stale revision.
  - A base-value conflict and a held lock.
  - A round trip through `Project::from_bytes(&serde_json::to_vec(&project))`.
- **Do not touch:** `project.rs` (public functions only), `rust/aletheia-app/**` (the app keeps its own `save` until T15 switches), `cli/*`.
- **Parallel:** yes. Conflicts with T11-M5 (decision fields). `apply` targets `Project` v1 only; T11-M1's schema-2 path appends journal ops instead (C14).

**T14-P3 — Python wheel report parity and cancellation.** Wave-1 gated package: Codex must agree before it starts, because `bindings/python` is in use (master plan "Operating constraints").

- **Goal:** add to `aletheia_native`, using existing public core APIs only:
  - `Snapshot.report(request)`, wrapping `cli::report::{Request, ReportMode, analyze_bytes}`. Its cancellation is not wired, because the report path is `NEVER` inside core.
  - `pe_triage()`, `library_functions()`, and `pdb_symbols(pdb: bytes)` (through `pdb_public_symbols`).
  - `simplify=` on `decompile`, via `decompile_with_simplifications`.
  - A `Cancel` class: a closure over `Arc<AtomicBool>` given to `Cancellation::new` for the direct methods, raising a new `CancelledError(RuntimeError)`.
  - A hand-written `aletheia_native.pyi`.
- **Modify:** `bindings/python/src/lib.rs`, `README.md`, `tests/test_installed.py`. **Create:** `bindings/python/aletheia_native.pyi`.
- **Tests:**
  - CLI-parity asserts for each mode against `ALETHEIA_NATIVE_CLI`, with `path` normalized.
  - A pre-set `Cancel` raising `CancelledError`.
  - An ARM64 `pe_fixture(0xAA64)` raising `UnsupportedImageError` for `simplify=`.
- **Do not touch:** anything under `rust/`.
- **Parallel:** yes, once Codex has agreed.

**T14-P4 — Read-only MCP server over stdio.** Master plan Set A: lands before T13-P1, which also edits `cli/args.rs`.

- **Goal:** a working `aletheia mcp --sample S [--project P]`:
  - A generic `Server<R: BufRead, W: Write>` with JSON-RPC framing.
  - `initialize`, `notifications/initialized`, `tools/list`, and `tools/call` for `sample_info`, `list_functions`, `get_disassembly`, `get_pseudocode`, and `get_annotations`.
  - `untrusted_text` wrapping, the 256 KiB cap, and per-call `count` charging against the session budget.
- **Create:** `rust/aletheia-core/src/cli/mcp.rs`, `cli/jsonrpc.rs`, and `rust/aletheia-core/tests/mcp.rs` (with its own copy of the `tests/cli.rs` `pe()` builder, since T01-P0 runs in the same set).
- **Modify:**
  - `cli.rs`: a first-word `match` (`"mcp"`) next to the `--pack-recovered` peek. This is the seed of the subcommand router (C27); later subcommands add arms.
  - `cli/args.rs`: a usage line only.
- **Tests:**
  - In-memory request scripts against the synthetic PE.
  - Malformed JSON, an unknown method, a line over 1 MiB, and budget exhaustion.
  - A process test confirming stdout carries only protocol frames.
- **Do not touch:** `cli/report.rs`, `cli/batch.rs`, `rust/aletheia-app/**`.
- **Parallel:** yes within T14; no other T14 package edits `cli.rs` or `args.rs`. Every later CLI wiring change (T03-M1 `--deobfuscate`, T10 `diff`, T12 `--devirt`, T13-P1 `--lift-coverage`) rebases on it.

**T14-P5 — IDA to Aletheia name and prototype export script.** Master plan Set F1.

- **Goal:** `tools/ida_export/export_aletheia_annotations.py`.
  - Emits `aletheia-backend-annotations` v1 with `backend: "ida"`, which the desktop's existing **Import Backend Annotations…** accepts today (`backend` is any 64-byte label).
  - Uses `ExportAletheiaAnnotations.java`'s limits (65,536 scanned, 4,096 rows, 3 MiB) and its `unsupported_signature` rule: fixed-width scalars, at most two pointer levels, no `void` parameters.
  - Reads `pe_machine` from IDA's PE header netnode (`idautils.peutils_t`; IDA 9 API not verified).
- **Create:** that script and `tests/test_ida_export.py`.
- **Tests:** IDAPython doubles for SHA-256 from `ida_nalt`, image-base subtraction, the 4,096-row limit with `limit_reached: "function_report_limit"`, IDA types such as `__int64`/`_DWORD` mapped or kept as prototype text, and an output that decodes with the app decoder's rules (mirrored in the test).
- **Do not touch:** `tools/ida_import/`, `tools/ghidra_export/`, `rust/**`.
- **Parallel:** yes.

## 7. Risks and open decisions

Risks:

- **Prompt injection through sample-derived text** (MCP and M16). Mitigation: `untrusted_text` wrapping, length caps, no path-taking tools, evidence-bound and value-checked responses, proposals as the only write channel, and a person accepts each one.
- **Off-machine disclosure.** An MCP host backed by a cloud model, or an `http` assist provider, receives pseudocode and strings. Mitigation: both off by default; MCP is stdio only with launch help that says so; `http` providers send only through `aletheia-net` after a preview and a per-request confirmation, and log each send.
- **Host execution from scripts or an assistant** (M15). Mitigation: allowed but not recommended, off by default, `--allow-host-execution` named on each launch, never a fallback, and a warning in every reply. MCP needs both `--allow-guest` and `--allow-host-execution`.
- **Freezing an API around per-function views before T13 and T06.** Mitigation: 0.x, `#[non_exhaustive]`, the AST marked experimental until T04-M13, and 1.0 only after T13's database API.
- **Schema churn and cross-track collisions.** Mitigation: envelope-first schemas with opaque payloads, the byte-compared test, and owning tracks adding payload derives.
- **Hostile input parsed in-process** by the CLI, wheel, servers, and console. Mitigation: M13 containment, fuzzing interop readers under T17, and bounded readers with no entity expansion.
- **Wasm runtime attack surface.** Mitigation: feature-gated and off by default, no WASI, fuel plus epoch, wasmtime updates tracked in release checks.
- **Concurrent writers** (desktop, CLI, MCP). Mitigation: sidecar lock file, revision check, and rename; accepts write a new project file.
- **CLI surface contention.** T03, T10, T11, T12, and T13 add commands or flags in `cli.rs`/`args.rs`. Mitigation: P4's router lands first (Set A), C27's rule, and one wiring change at a time. T12-M19 asks for a `pack` router arm (build, verify, import, propose, review) and T08-M21 and M22 add report fields for escalation and forced outcomes; each lands alone after checking with Codex.
- **Knowledge packs are distributed code-adjacent data** (M20). They contain no code, but a stale or wrong entry misleads. Mitigation: data-only kind, inert until enabled, digest re-checked on enable, every entry re-checked on use (T12-M18), and T16's index revision agreed first.
- **Project schema 2.** T11 owns the one bump; T06, T04, T07, and T15 add `Ext` kinds (per master plan C13, D11). `edits::apply` covers schema 1 and T11's journal path covers schema 2 (C14).
- **Labels have no journal kind.** C13 plans `address_comment` (T15) but no `label` kind, so `label` proposals from the x64dbg reader, Ghidra shim, and foreign importers stay `unsupported_kind`. T11 should add a `label` `Ext` kind or name where labels live.
- **`aletheia-net` gaps for M16.** A code-context `DataClass`, a provider timeout above 15 s, and (for loopback model servers) plain HTTP to a loopback literal outside tests are T11's to accept. Until then the `command` provider is the local-model route.
- **Foreign API drift** (IDA 9, Ghidra, Binary Ninja). Mitigation: per-version doubles and a tested-version matrix in each tool's README.

Decisions for the project owner (master-plan ids in brackets; none is decided yet):

1. **Subcommands, or keep flag-style entry points?** [A16] Recommendation: subcommands, with today's flags as aliases for one release. C27 already follows this.
2. **Is wasm the only route for pipeline passes, with Python limited to explicit scripts?** [A16] Recommendation: yes.
3. **Is MCP stdio-only for v1?** [S4] Recommendation: yes. ROADMAP says "bound to localhost"; HTTP comes later only on 127.0.0.1 with a per-launch token.
4. **Crate name, and publish to crates.io?** [P4] Recommendation: path `rust/aletheia-api`, published once 0.x stabilises. Name availability not checked.
5. **Where do pending edits live long term?** [A17] Recommendation: the sidecar now, migrated into T13's database later.
6. **Should `serve` and `mcp` run contained by default after M13?** [S4] Recommendation: yes, with an `--in-process` opt-out, once the per-call cost from M13 is acceptable. S4 also asks for a `--contained` mode for `analyze` and `batch` after M13 (T16 decision 11); if accepted, it gets the next free milestone id.
7. **Which wheel targets come next?** [P8] Recommendation: abi3-py312 first, then Linux x64, then macOS arm64. Each needs core to build there (not verified).
8. **Should type and struct interop wait for T06?** [B17] Recommendation: yes. Ship names, comments, and scalar signatures now, labels and address comments once the project can hold them, and types as a C header plus Aletheia JSON after T06-M5.

## 8. Dependencies and licenses

| Dependency | Use | License | Verified |
|---|---|---|---|
| pyo3 =0.30.1, maturin ==1.12.6 | Wheel (existing) | pyo3 MIT OR Apache-2.0; maturin MIT OR Apache-2.0 | pyo3: yes (`THIRD_PARTY_NOTICES.md`); maturin: not verified (no local copy found) |
| serde, serde_json | All formats, assist request and response (existing) | Apache-2.0 OR MIT | Yes (notices) |
| quick-xml =0.41.0 | PROGRAM XML reader (existing core dependency) | MIT | Yes: `license = "MIT"` and `LICENSE-MIT.md` in the local Cargo registry copy |
| schemars =1.2.2 (+ `schemars_derive` 1.2.x, not yet in the lock) | JSON Schema, optional feature | MIT | schemars 1.2.2: yes, `license = "MIT"` and `LICENSE` in the local registry copy. `schemars_derive` 1.x: not verified (only 0.8.22, MIT, is cached) |
| wasmtime 48.0.10 | Plugin host, optional feature | Apache-2.0 WITH LLVM-exception | Yes: notices, lockfile, and local registry copy |
| wat (wasmtime `wat` feature) | Compiling WAT test plugins | Apache-2.0 WITH LLVM-exception | Not verified; not in the lock |
| `aletheia-net` (T11) | Registry fetch (M12), `http` assist provider (M16) | In-repo, MIT | Owned by T11; its HTTP stack is T11's row (master plan A13) |
| T10's `binexport2.proto` layout | Used through T10's module only | Apache-2.0 | Owned and noticed by T10 |
| jsonschema (Python, test only) | Schema validation tests | MIT | Not verified; not in `uv.lock` |
| protobuf (Python, test only) | BinExport decode test | BSD-3-Clause | 7.36.2 present in `uv.lock`; licence not verified |
| cargo-semver-checks (CI tool, not shipped) | API gate | Apache-2.0 OR MIT | Not verified |
| Ghidra 12.1.2, IDA, Binary Ninja, x64dbg | Scripts run inside the user's install; the only link is a file format | Ghidra Apache-2.0; IDA proprietary; Binary Ninja API MIT; x64dbg GPL-3.0 | Not verified. No code is linked or copied, and nothing from the IDA SDK is linked |
| Assist providers (analyst-installed local runtimes or remote services) | M16 `command` and `http` providers | Not linked: the analyst's own program or service, reached over stdio or HTTP | Not applicable; no code is linked or bundled |

Not adopted:

- **The rmcp SDK.** It pulls an async runtime, and the stdio surface is small enough to write by hand. Its licence was not verified.
- **A model SDK or HTTP client for M16.** `command` uses `std::process`; `http` goes through `aletheia-net`.
- **prost with protoc.** A build-time code generator; BinExport is T10's hand-written codec in any case.
- **Diaphora code.** AGPL; only its file outputs are considered.
- **Ed25519 plugin signatures** (ed25519-dalek, BSD-3-Clause, not verified). Deferred to T14-M12.
