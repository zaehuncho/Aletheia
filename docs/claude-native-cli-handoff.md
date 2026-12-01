# Aletheia Python scripting handoff for Claude

The Windows x64 CPython 3.12 binding is now implemented and verified. Use the
[binding guide](../bindings/python/README.md) for the shipped API and the
[checklist](implementation-checklist.md#7-comparison-detection-and-integration)
for qualification results. The assignment below records the original scope.

Build the optional in-process Python API for native analysis snapshots and read-only `.aletheia` projects. The first release target is Windows x64 with CPython 3.12. A Python script should be able to open a local PE, inspect a function through the Rust engine, open a saved project, and verify that its annotations apply to the same bytes. [Implementation checklist](implementation-checklist.md#7-comparison-detection-and-integration) · [Roadmap](../ROADMAP.md#automation-and-interop)

## Assignment and first checkpoint

Start with [the snapshot API](#5-build-the-in-process-snapshot-api). Build a Windows x64 CPython 3.12 wheel and install it in a clean environment outside the checkout. Use `Snapshot.from_bytes` to verify the SHA-256 and PE metadata of one known-source fixture. Save the commands and results as the first checkpoint. Then add bounded path loading and function views, implement [read-only project access](#6-expose-saved-native-projects-to-scripts), and complete [the acceptance checks](#acceptance-checks).

The native CLI passed qualification on 2026-11-26. Use its executable as a parity reference. [Sections 1–4](#1-close-out-the-supported-binary) record its existing contract and recheck commands. The prior CLI evidence is in `E:/Aletheia-build/native-cli-evidence/`.

## Parallel ownership

| Owner | Work | Files and integration points |
| --- | --- | --- |
| Claude | Python extension, wheel, runnable example, and binding compatibility and parity tests | New `bindings/python/` files, scripting documentation, and the scripting checklist item |
| Codex | Native Win64 IR and decompilation, desktop workbench, installer evidence, and Windows qualification | `rust/aletheia-core/src/ir/`, `src/decompile/`, `rust/aletheia-app/`, and qualification artifacts |
| Shared | Typed snapshot APIs, CLI report semantics, the project reader, and repository documentation | `rust/aletheia-core/src/analysis.rs`, `src/cli/report.rs`, `src/project.rs`, `docs/native-analysis.md`, and `docs/implementation-checklist.md` |

Build against the existing engine APIs first. If a shared API needs a change, record the file, proposed signature, and binding behavior it unlocks so Codex can coordinate the edit. The installer rebuild uses a captured fingerprint of the current `rust/` sources, so keep the first checkpoint under `bindings/python/`. Use a binding-owned Cargo target and place build logs and wheels outside the checkout. Keep staging scoped to your files in the shared checkout. Use local static analysis and checked-in or locally compiled fixtures for the wheel and its smoke tests.

## Start here

- The working checkout is `<checkout>`. At handoff on 2026-11-26 it was on `codex/workbench-reliability` at `335af17a17565795370276f99f4af303d7e5ce19`, with extensive tracked edits and untracked sources. Check the actual checkout and applicable `AGENTS.md` instructions before editing. Capture `git status --short` and `git rev-parse HEAD` in your baseline. A separate checkout needs the current tracked edits and untracked sources, including `src/bin/`, `src/cli.rs`, `src/cli/`, `examples/analyze_static.rs`, and `tests/cli.rs` under `rust/aletheia-core/`. A checkout made from the commit alone omits those sources.
- The supported [binary](../rust/aletheia-core/src/bin/aletheia.rs), [shared implementation](../rust/aletheia-core/src/cli.rs), [process tests](../rust/aletheia-core/tests/cli.rs), and [documented contract](native-analysis.md#native-cli) are already present in this checkout. All 11 CLI unit tests and five executable tests passed. The host skipped file symbolic links due to privilege 1314. The directory junction test passed independently.
- A prior workspace run failed `binary_and_example_emit_equivalent_reports` at the example's `--help` assertion. Current source builds the genuine example and selects its executable from Cargo JSON output. Rerun the focused process tests before diagnosing any remaining failure. Cargo's example test harness from `--all-targets` is a different executable.
- Run workspace Cargo commands from `<checkout>/rust` so they pick up `rust-toolchain.toml`, which pins Rust 1.98.0 and the Windows x64 MSVC target. In the separate binding build, select that toolchain explicitly or supply an equivalent local toolchain file. The last disk check showed about 2.4 GiB free on C: and 177 MiB on E:. Recheck before creating a Cargo target directory and keep temporary environments and wheel artifacts on a drive with space. Use a target directory owned by this lane for binding builds. CLI publication tests need a filesystem that supports hard links.

## 1. Close out the supported binary

- Verify the existing supported binary target named `aletheia` under `aletheia-core`. Exercise the binary and the existing `analyze_static` example through their documented invocation paths.
- Have the binary and `cargo run -p aletheia-core --example analyze_static` use one implementation. Existing commands and tests use that example. Preserve its single-file invocation, flags, defaults, report semantics, and no-clobber output behavior. Preserve the existing fixture and artifact helper commands through their current entry point.
- Ship `--help` and a documented build and invocation path. Confirm that the CLI emits machine-readable reports on stdout and sends diagnostics about command invocation or publication to stderr. Exercise the actual binary through process tests.
- Keep analysis offline and static. Inputs are local files read through the existing analysis pipeline. Reuse the byte, instruction, and traversal limits already enforced by the engine. The CLI should work without Tauri, a Python interpreter, or a live process.

## 2. Verify bounded directory batch analysis

The examples below show the current workflow. Use the limits and outcome names in the documented contract when writing assertions.

```powershell
cd <checkout>\rust
cargo run -p aletheia-core --bin aletheia --locked --offline -- C:\samples\fixture.dll --count 400
cargo run -p aletheia-core --bin aletheia --locked --offline -- --batch C:\samples --out C:\reports\batch.json
```

- Start with the directory's immediate regular files. Document how candidates are selected and how subdirectories and symlinks or reparse points are treated. Mixed valid and malformed inputs must be observable in the output. For example, a corrupt `.dll` among two valid files should get an error report while both valid files still get analyzed. Keep discovery order deterministic for a directory within the scan limit.
- Analyze one file at a time initially and reuse the single-file path for every item. Preserve input identity through enumeration, analysis, and reporting. Document which options carry through to each file. Explicit local PDB and artifact-creation operations can remain single-input commands with a clear argument error if combined with batch mode.
- Bound directory discovery, file count, and aggregate report output in addition to the existing per-file caps. Choose and document defaults, accepted ranges, and exactly what happens when any cap is hit. Preserve completed reports and emit a visible batch-level truncation reason. Treat discovery failure and a malformed item as distinct conditions.
- Verify the shared no-clobber publication path. Batch reports stream through a same-directory temporary file and publish with a hard link for `--out`. Verify bounded stdout, parseable output after a normal budget stop, and preservation of source files and existing destinations, including output aliases and publication races.

## 3. Verify the JSON and exit-code contracts

- Preserve the existing single-file `schema_version: 1` format. The stable envelope has the path, existing analysis-stage fields, and `errors` with stage and message. Preserve existing `null` and omitted-field behavior. Document which fields are stable and how additions or future versions will be handled.
- Give batch output a documented, versioned envelope. Include the directory identity, path-bearing per-file reports in processing order, outcome totals, and discovery or budget diagnostics. Define the distinction between a completed item, a report with a stage error, and a usable report whose analysis was limited by the engine. The per-file result should retain the same stage diagnostics and addresses as a direct invocation.
- Preserve the documented single-file exit codes. Use **0** when requested stages succeed, **1** for analysis or read failures, **2** for invalid arguments or disallowed destinations, and **3** for report output and publication failures. Define how these apply to a mixed batch, an empty directory, and an aggregate budget stop. Make the summary useful to clients independently of the process exit code.

## 4. CLI closeout evidence

Exercise these cases against the built executable in temporary directories using benign checked-in or known-source fixtures:

1. A known PE gives equivalent structured results through the example and the supported binary. Verify the stage fields, warnings, and relevant addresses. Exercise a metadata-only invocation and the existing fixture or recovered artifact route where a fixture is already available.
2. A mixed directory includes a valid PE, malformed input, and a subdirectory. Confirm deterministic item order, continued analysis after the bad input, documented exit status, and per-item diagnostics. Test the documented discovery policy for links or reparse points where the host supports them.
3. A small scan or report budget demonstrates explicit truncation, retained completed items, and parseable output. A small instruction budget demonstrates the existing partial-traversal diagnostics on a representative function.
4. An existing file, an input alias, or a destination created during publication keeps its original bytes. Exercise malformed CLI arguments and an output failure as separate exit-code cases.
5. Test paths with spaces and non-ASCII names on Windows. The existing parser uses `args_os` and `PathBuf`.

Run the focused tests first, then run the local repository gate. Give each workbench report a path outside the checkout so the evidence survives and each participant can inspect it independently.

```powershell
Set-Location <checkout>/rust
cargo test -p aletheia-core --locked --offline cli::
cargo test -p aletheia-core --test cli --locked --offline -- --nocapture
Set-Location ..
$cliEvidence = Join-Path $env:TEMP 'aletheia-cli-workbench-results.json'
python tools/verify_workbench.py --offline-python --output $cliEvidence
```

Record the concrete commands, fixture names, observed exit statuses, schema examples, and skipped cases. On Windows, capture any file symlink privilege skip and the separate directory-junction result. Update the CLI portion of [native-analysis.md](native-analysis.md#native-cli) and mark the CLI checklist item complete once the built binary and the acceptance cases pass. If a workspace gate fails in either participant's area, record the exact failing gate and pass it to its owner.

## 5. Build the in-process snapshot API

After CLI closeout, add Python bindings that invoke the existing Rust engine in the Python process. The existing pure-Python package installs through [pyproject.toml](../pyproject.toml). Keep the native extension opt-in so the current install and import paths continue to work without a Rust build. Document an exact local build and install path for Windows x64 and the Python versions actually exercised. Keep the binding and its build dependencies isolated from desktop builds where practical.

Make the smallest end-to-end slice first. Build and install a local wheel, expose `Snapshot.from_bytes`, and verify the digest and PE metadata on a fixture. Then add path loading, function analysis, and project support. Keep any result conversion at the binding boundary and derive its values from the public Rust types. The API below is a starting contract. Record any naming or return-type changes in the binding README and installed-wheel tests.

| Python surface | Rust API and behavior |
| --- | --- |
| `Snapshot.open(path)` and `Snapshot.from_bytes(data)` | Own one `AnalysisSnapshot`. Read once into an owned buffer, with the size checks below. |
| `snapshot.byte_len`, `snapshot.sha256`, `snapshot.format` | Expose properties for the pinned snapshot. Use the cached core digest and the core format values. |
| `snapshot.pe_metadata()` and `snapshot.portable_images()` | Return the core PE report or ELF and Mach-O mappings. Preserve machine identifiers and portable slice indexes. Document how each method handles other formats. |
| `snapshot.disassemble(address=0, count=1000)` | Use `AnalysisSnapshot::disassemble_function` for reachable function analysis. Document this traversal mode and match it when comparing against the CLI. |
| `snapshot.decompile(address=0, count=1000)` and `snapshot.analyze_ir(address=0, count=1000)` | Use the corresponding core methods. Match the CLI's simplification options explicitly when comparing pseudocode. Keep source addresses, warnings, traversal diagnostics, and IR schema fields. |
| `Project.open(path)`, `project.bind(snapshot)` | Use the shared `Project` reader and its identity and address validation. Expose saved records as Python values without following embedded paths. |

- Start with Windows x64 and CPython 3.12, the baseline in the existing package metadata. A separate `bindings/python/` project and `aletheia_native` import are a proposed layout. PyO3 and maturin are suitable for that layout. Keep the extension dependency lock and wheel build isolated so the existing `rust/Cargo.lock` and offline desktop gate stay usable. Verify the wheel from a clean environment outside the source tree as well as verifying the existing `aletheia-re` install on its own.
- Use [AnalysisSnapshot](../rust/aletheia-core/src/analysis.rs) for reusable immutable binary state and [the typed report module](../rust/aletheia-core/src/cli/report.rs) for shared report semantics. Avoid reimplementing PE parsing, lifting, address mapping, or error classification in the binding. When a user asks for multiple results from the same snapshot, keep the bytes and parsed snapshot pinned to that object. Any one-shot report helper should share the CLI's report implementation. `report::analyze_bytes` takes ownership of bytes and creates a snapshot, so use the methods on the pinned snapshot for repeated views. If a one-shot helper needs a bounded path read, the existing `read_bounded` in `cli/publish.rs` is crate-private. Coordinate a small shared seam if needed.
- The snapshot now exposes [typed ELF and Mach-O load mappings](native-analysis.md#elf-and-mach-o-load-mappings) through `format()`, `portable_images()`, and `portable_bytes_at()`. Use those APIs for format and architecture reporting. Universal Mach-O can contain several architectures, so keep the slice index explicit when accessing its mappings. PE disassembly and IR retain their documented address and architecture requirements.
- Enforce `analysis::MAX_PE_BYTES` (128 MiB) at both entry points. The core constructor accepts an already-owned buffer and expects the caller to enforce the bound. Check the borrowed length before copying `bytes`. For a path, check that the opened handle is a regular file, reject an advertised length over the cap, and bound the actual read so a growing file also hits the cap. Use `AnalysisSnapshot::sha256` with the core cancellation API to expose the digest of those bytes.
- Expose a bounded static workflow end to end. Read PE metadata and request disassembly and decompilation/IR from the same snapshot. Use `AnalysisSnapshot::pe_metadata`, `disassemble` or `disassemble_function`, `decompile`, and `analyze_ir`. Return source addresses, warnings, and traversal diagnostics in their engine result shapes. Document which disassembly mode the method uses. Preserve lossless Python integers for 64-bit VAs.
- For original x86/x64 PE code, pass the `u64` address through to the core. `0` selects the recorded entry. For other values the engine tries a mapped VA before a mapped RVA. Exercise a non-default image base and an unmapped hole. Use the CLI's `report::DEFAULT_INSTRUCTION_COUNT` and validate explicit counts against `1..=analysis::MAX_INSTRUCTION_COUNT` before dispatch.
- Return typed errors for invalid arguments and unsupported operations. Preserve the engine's distinct stage errors, warnings, unsupported instructions, and partial results in the corresponding Python results. Keep filesystem access explicit and local. Release the Python interpreter lock around long native work where the binding supports it and Rust owns the data it uses during that work.
- Build a parity test from a known-source PE such as [the switch fixture](../rust/aletheia-core/tests/fixtures/ir_switch.c) or the small generated PE in [the CLI process tests](../rust/aletheia-core/tests/cli.rs). Compare matching requests from the installed binding, the built CLI, and direct Rust calls. Compare selected addresses, instruction bytes, meaningful IR operations, and budget-stop diagnostics. The same request must use the same address, count, and traversal mode at each entry point.
- Test snapshot identity by opening a file, replacing or removing it, and requesting another view from the original snapshot. A newly opened snapshot at the same path must reflect the new bytes and hash. Also cover malformed PE, valid unsupported-machine PE, non-ASCII paths, oversized file and byte input, invalid addresses and counts, and repeated calls. Include an ELF or Mach-O mapping fixture for the advertised format API and test per-slice identity if that fixture is universal.

## 6. Expose saved native projects to scripts

Start by reading native `.aletheia` projects and exposing their saved state. Projects hold the saved sample path and SHA-256, analyst names, comments, signatures, bookmarks, call references, visits, and recovered-artifact references. Keep scope to read-only access and explicit sample binding for this delivery. [Shared Rust project reader](../rust/aletheia-core/src/project.rs)

- Implement `Project.open(path)` by opening the caller's chosen file and passing the handle to `aletheia_core::project::Project::from_file`. The core reader enforces the 3 MiB limit during reading, validates the schema and item limits, and supplies defaults for older schema-1 projects. Expose the saved fields, including embedded paths as metadata. Keep saved project editing and publication in the desktop. [Desktop project adapter](../rust/aletheia-app/src-tauri/src/project.rs)
- Implement `Project.bind(snapshot)` with the core `Project::bind` method. It checks the SHA-256 on the supplied snapshot, then validates annotation RVAs, call sites and targets, function visits, and code and hex bookmarks with the same address validator used by the desktop worker. Let callers open a sample explicitly with `Snapshot.open` before binding. Opening an artifact also takes its own explicit file selection.
- Verify using a desktop-produced project with a function name, comment, signature, and bookmark. Generate the fixture using the desktop save path or coordinate a copy with Codex. Include a pre-bookmark schema-1 project, an unsupported schema, oversized input, a correct hash paired with an invalid annotation address, a changed sample at the same path, and a saved path that points outside the fixture directory. Verify that a moved sample with identical bytes still binds. Compare both readers and rerun the desktop project tests against the shared reader.
- Supply a small runnable Python example that opens a snapshot, requests a function view, reads a saved project, verifies the sample identity, and prints a function name with its associated address. Document the supported binding methods, error categories, build requirements, and the tested platform in the native analysis guide. Record exact acceptance commands and evidence under the scripting checklist item when both snapshot and project access pass.

## Acceptance checks

| Check | Expected evidence |
| --- | --- |
| Build and install | Build the Windows x64 wheel with the selected Rust and CPython versions. Install it into a fresh environment outside the repository and run the example there. Record the wheel filename, versions, commands, and exit statuses. Use a separate environment to import the existing pure-Python package on its own. |
| Snapshot identity | Open a known file and compare its hash with Python's `hashlib.sha256`. Replace the file at that path and show that the original object retains its digest and analysis results while a new object reads the replacement. Include a Unicode path and a `from_bytes` case. |
| Native parity | For a known-source Win64 PE, send matching address and count requests through Python, the CLI, and direct Rust. Check that RVAs, VAs, bytes, IR operations, pseudocode source addresses, and traversal diagnostics agree. Include a deliberately small budget and an address above `2**53` to exercise exact integer conversion. |
| Input handling | Exercise oversized bytes and files, missing paths, malformed PE, unsupported PE machine, unmapped address, and instruction counts outside the supported range. Check the documented error categories. Verify a portable-image mapping with a checked-in fixture. |
| Project compatibility | Verify desktop-saved annotations and schema-1 defaults. Bind a moved sample with identical bytes. Reject changed bytes and invalid saved addresses. Preserve embedded path values as metadata. Match the Rust and desktop reader results and run the relevant desktop project tests against the shared reader. |

Develop the binding tests alongside the wheel. Run package tests against the installed wheel from a directory outside the checkout, where a source import cannot mask packaging errors. Keep the example and exact build, install, and test commands in the binding README. Record skipped cases with the concrete reason. If disk capacity prevents a whole-workspace run, report the focused commands completed and the gate still outstanding.

## What to hand back

1. **Snapshot binding.** Supply the changed paths, source, wheel build and clean-install commands, installed-wheel test, and cross-entry-point parity results. Record the wheel filename and the tested Rust, Python, and Windows versions.
2. **Read-only projects.** Supply the Python project API, desktop and Python parity results, project compatibility cases, and the example that binds a project to a snapshot.
3. **Roadmap evidence.** Link the run logs and the binding README from the scripting checklist entry. Mark the scripting item complete when both parts pass the acceptance checks. Record any skipped checks or shared changes the other lane needs to review.

Keep the snapshot and project changes reviewable independently. Keep detection rules, backend adapters, and annotation import/export available for their separate roadmap items.
