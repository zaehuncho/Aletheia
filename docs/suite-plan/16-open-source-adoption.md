# T16 — Open-Source Adoption & Project Health

## 1. Outcome

When this track is complete, an analyst can install a signed Aletheia desktop build on Windows from winget, Scoop, or the MSI/NSIS installer, and the installer works on a clean machine. They can also install the CLI on Windows, Linux, or macOS from a release archive, Homebrew, or `cargo install`. Every artifact can be checked against `SHA256SUMS.txt`, a CycloneDX SBOM, and a GitHub build-provenance attestation. The documentation site's tutorials are re-run in CI on known-source fixtures. The public benchmark page renders T17's release scorecards against Ghidra, with raw data, commands, and environment, and every comparative number in the README or on the site points to a ledger entry with published evidence. The docs tell analysts plainly where dynamic work runs: in a built-in disposable sandbox by default once T08 ships it, in their own VM, or on this machine as a labeled, not-recommended choice. Contributors get from clone to merged PR through an architecture guide, issue forms, a fast CI lane, DCO sign-off, and a written review policy. Security researchers get a hostile-input policy with stated response times. Plugin and signature authors publish to a reviewed registry where every entry is pinned by hash.

Definition of done:

- On a release tag, `tools/release_check.py`, `tools/claims_check.py --strict`, `tools/docs_check.py`, `tools/unsafe_inventory.py`, `tools/license_check.py`, and `cargo deny check licenses` (for `rust/` and `bindings/python/`) all pass.
- Signed MSI and NSIS installers ship and pass a clean-runner install check. CLI archives ship for `x86_64-pc-windows-msvc`, `x86_64-unknown-linux-gnu`, and `aarch64-apple-darwin`. The winget, Scoop, Homebrew, crates.io, and PyPI entries all resolve to attested artifacts.
- The docs site is live, and at least three worked analyses re-run in CI. The benchmark page renders the release's T17 `scorecard.json` and `scorecard-ghidra.json` (T17-M13) with per-item outcomes.
- `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, `CONTRIBUTING.md` v2, `docs/architecture.md`, `SECURITY.md` v2, `docs/threat-model.md`, `docs/responsible-use.md`, and the issue forms are in place. `CODEOWNERS` assigns at least two maintainers by area.
- The host Dynamic pane ships labeled "executes on this machine, not recommended" (per master plan S2). Once T08-M8 ships, the built-in sandbox is the release's default dynamic provider and the docs lead with it.
- The registry index repository is live, and its validation CI rejects bad entries.
- Developers can run T20's hardening and vulnerable-component report on their own build outputs in CI from a documented, SHA-pinned workflow template that verifies the CLI's attestation first (§4.11, M15).
- `docs/features.toml` lists every planned feature with its owner track and a status; public copy never calls a `planned` feature available (§4.12, M16).
- The Stage 1 launch gate (`tools/launch_gate.py --stage 1`) passes. An adoption snapshot is recorded each month.

## 2. Current state

Verified by reading:

- **License and notices.** `LICENSE` is MIT. `THIRD_PARTY_NOTICES.md` lists the primary components and says the resolved graphs already contain Apache-2.0, BSD, CC0-1.0, ISC, MPL-2.0, Unicode-3.0, Zlib, and similar terms. No machine check enforces a license allowlist, and `rust/deny.toml` does not exist. `rust/aletheia-app/package-lock.json` (lockfile v3) carries 137 `license` fields: 91 MIT, 24 MPL-2.0, 13 `Apache-2.0 OR MIT`, one CC-BY-4.0, and a few ISC, Apache-2.0, BSD-3-Clause, and 0BSD. `sha2` and `windows-sys` are direct dependencies missing from the notices. Notice edits from every track go through T16 (per master plan Operating constraints).
- **Release pipeline.** `.github/workflows/release.yml` runs on `v*` tags on `windows-2025`. It has no `workflow_dispatch` and no environment.
  - It checks that the tag matches `package.json`. It then runs `release_check.py`, pytest, frontend lint (not `npm test`), and Rust fmt, test, and clippy.
  - It builds MSI and NSIS installers, generates CycloneDX 1.5 SBOMs (`cargo-cyclonedx 0.5.9` and `npm sbom`), and stages assets with `tools/prepare_release_assets.py` `stage()`.
  - It attests the assets with `actions/attest`, verifies each one with `gh attestation verify`, and then runs `gh release create`.
  - `stage()` hard-codes a two-installer tuple. No CLI binary, Python wheel, or sdist is released. `dist/` holds a locally built `aletheia_re-0.2.0` wheel and sdist. Their PyPI publication is not verified.
  - `docs/implementation-checklist.md` §2 lists both a hosted tag run and installer signing as still open, so the SBOM and attestation path has never run on a hosted tag. `tools/verify_desktop_repro.py` compares two local builds of the desktop executable. It is not part of `release.yml`.
  - The README says the installers are unsigned and may trigger SmartScreen. It also says "A `v0.2.0` tag builds the MSI and NSIS installers and publishes SHA-256 checksums", which has not been shown on a hosted run.
  - **Clean-machine install.** `docs/native-analysis.md` §Local release evidence records that a standalone candidate failed on a clean guest with missing `VCRUNTIME140.dll` and `VCRUNTIME140_1.dll`, and that WebView2 discovery failed after a successful NSIS install.
- **Policy gate.** `tools/release_check.py` `main()` covers required files, byte-identical MSVC fingerprint catalogs, five version strings checked against a hard-coded `EXPECTED_VERSION = "0.2.0"`, the exact Tauri CLI pin, the Tauri CSP, the capability and permission set, handler/manifest agreement, SHA-pinned actions, HV driver ACL strings, the SECURITY and README phrases, relative Markdown links (`ROOT.rglob("*.md")` over the working tree), personal emails in Cargo metadata, and tracked `.exe/.dll/.pfx/...` files from `git ls-files`. It has four gaps:
  1. It reads only `ci.yml` and `release.yml`, so a new workflow file escapes the SHA-pin rule.
  2. `urlsplit("E:/Aletheia-build/...")` returns scheme `e`, and `<E:/...>` is unwrapped first, so links to drive paths are skipped. At review time there were 41 such links, all in `docs/implementation-checklist.md`, which is still growing. No public reader can open them.
  3. The `bindings/python/Cargo.toml` version (0.2.0) is not in the version set.
  4. The link scan walks the working tree, not the tracked files, so untracked local notes affect the result.
- **CI.** `.github/workflows/ci.yml` has three jobs on `windows-latest`: Python with `release_check` (15 min), Rust fmt, `cargo test --workspace --all-targets`, clippy, and `rustsec/audit-check` on `rust/` (30 min), and frontend (20 min). There is no Linux or macOS job, no Cargo cache, and no merge queue. `dependabot.yml` covers actions, pip, cargo (`/rust` only), and npm weekly. `bindings/python/` is a separate Cargo workspace with its own `Cargo.lock`, and neither Dependabot nor the audit covers it. The Python dynamic tests (`tests/test_unpack.py` and others) execute only benign `cmd.exe`.
- **Contributor docs.**
  - `CONTRIBUTING.md` says "389 tests, ~8s", and the README repository layout says "389 tests". Grep finds 415 `def test_` definitions in `tests/`. Its "Signing your commits" section asks for a `Co-Authored-By:` trailer, which is not a signature or a DCO. Its "What we won't accept" section closes detection-evasion contributions without review.
  - `rust/README.md` is stale: identifier `com.aletheia.dev` and a 1200x800 window, against `com.zaehuncho.aletheia` and 1400x900 in `tauri.conf.json`.
  - `.github/` has only `CODEOWNERS` (`* @zaehuncho`), `dependabot.yml`, a PR template, and the two workflows. There are no issue forms, `GOVERNANCE.md`, `CODE_OF_CONDUCT.md`, or docs site generator. The nearest architecture guide is the "Architecture and data ownership" section of `docs/native-analysis.md`.
  - `tools/verify_workbench.py` already runs all local gates with recorded output. `--offline-python` drops seven Windows and network test groups.
- **Security posture.**
  - `SECURITY.md` covers private GHSA reporting, a 3-business-day acknowledgment, a 30-day fix target, scope, and clean-room boundaries. It has no supported-versions table, severity rubric, or embargo length, and it offers a "fix silently" option. It tells users to bring "a sacrificial machine or a snapshotted VM", calls the dynamic layer "a *debugger*, not a sandbox", and lists "hide a debugger from a sample" as out of scope, which conflicts with T08-M6's cloak profile.
  - The desktop's static parsing runs in a one-shot AppContainer worker under a job object: `rust/aletheia-app/src-tauri/src/static_worker/windows.rs` (`AppContainerSid::acquire`, `job()`). `static_worker.rs` declares `mod windows;` with no cfg gate, so the desktop is Windows-only.
  - **The desktop executes samples on this machine.** The `run_unpack` Tauri command (`src-tauri/src/lib.rs`) calls `aletheia_core::unpack::run_unpack_with_capture`, wrapping DLLs in `rundll32`, after `native_confirmation`. The dialog is titled "Run sample in a disposable VM" and says "Continue only inside a disposable VM"; Cancel is the first, focused button. README, `docs/limits.md`, and SECURITY.md say dynamic analysis runs the binary with the user's rights. Per the owner (master plan S2), this pane stays permanently as the "this machine" option and needs the label "executes on this machine, not recommended".
  - **The Python engine executes on this machine too.** `aletheia/__init__.py` exports `run_unpack` (`aletheia/unpack.py`) and `run_trace` (`aletheia/behavior.py`), which spawn a command under the Win32 debugger with no acknowledgment parameter. They ship in the `aletheia-re` wheel.
  - The CLI (`rust/aletheia-core/src/cli.rs`) has no execution path (no `unpack` call under `cli.rs` or `cli/`) and parses in-process on every OS, as does the wheel. T14-M13 contains only `serve` and `mcp`, only on Windows. On non-Windows, `cli/publish.rs` checks symlinks before opening and says a replacement between the check and the open is not detected.
  - `unsafe {` block counts are `unpack.rs` 60, `pe/metadata/authenticode/windows.rs` 21, `static_worker/windows.rs` 21, and `file_access.rs` 3. `unpack.rs` also has one `unsafe extern` block and two `unsafe fn`. Nothing (`forbid` or `deny(unsafe_code)`) enforces the rest of core staying free of `unsafe`. T01 relies on the `unpack.rs` count of 60.
  - Fuzzing is fixed-seed mutation in tests (`rust/test-support/mutations.rs`, `rust/aletheia-core/tests/decoder_mutations.rs`). There is no coverage-guided fuzzing.
- **Portability.** `aletheia-core` already has non-Windows paths: `unpack::run_unpack` returns `UnpackError::NotSupported`, `cli/publish.rs` falls back to symlink checks, and Authenticode decoding warns when a PKCS signature is present. `rust/rust-toolchain.toml` pins 1.98.0 with the MSVC target. The CLI binary is `rust/aletheia-core/src/bin/aletheia.rs` (`aletheia_core::cli::main("aletheia")`), built in the docs with `cargo run -p aletheia-core --bin aletheia`. It has no `--version` flag (`cli/args.rs`). Compile-time includes stay inside the crate (`data/`, `tests/fixtures/`), so `cargo package` is plausible. Not run.
- **Python packaging.** `pyproject.toml` (`aletheia-re`, `requires-python = ">=3.12"`) uses `packages.find include = ["aletheia*", "tools*"]`, so a PyPI wheel would install a colliding top-level `tools` package. The classifiers say Windows 11 only. `bindings/python` (`aletheia-native`, maturin 1.12.6, `publish = false`) has no abi3.
- **Analysis breadth relevant to T18–T20** (for §3's table). `triage/strings.rs` finds `Encoding::{Ascii, Utf16Le}` strings (minimum 4 characters, at most 8,192) with byte evidence; `ir/strings.rs` recovers strings observed at Win64 call sites through bounded integer IR. `pe/metadata/clr.rs` reports the CLR header, metadata streams and tables, types, methods, `IlBody`, P/Invoke imports, and manifest resources, with no IL decompiler. `pe/metadata/exports.rs` parses exports (cap 4,096). Grep of `rust/aletheia-core/src` for `IOCTL`, `DriverEntry`, `IRP_MJ`, `EFI_`, `MIDL`, and `CLSID` finds nothing.
- **Benchmark tooling.** `tools/benchmark/compare_decompilers.py` `compare()` checks the sample SHA-256, the machine, and the file backing of Ghidra anchors, runs the native CLI with a 60 s timeout, and reports shared and engine-only source-link RVAs and `rendered_gotos`. Ghidra's wall time is passed in, not measured. `tools/benchmark/runner.py` gives packer recovery ratios; `_try_unpack` calls `aletheia.unpack.run_unpack`, so it executes samples (T17-M9 changes this). Recorded results, kept in `docs/implementation-checklist.md` and not re-run: cold 18–21 ms for the native single-function command against 10.6–11.3 s for fresh Ghidra 12.1.2 headless import, analysis, and export (one run per fixture); warm medians 9–285 µs against 0.77–8.20 ms (50 samples after 12 warmups, one Ryzen 7 5800X). Raw data is only under `E:/Aletheia-build/`.
- **README figures.** The table and text cite 30 ms static triage (three rows), 14 ms UPX detection, 2.7 s (and "~3 s") canary detection, and a 6.3 s `notepad.exe` Python pipeline, plus a 20 s budget, which is a limit. The `notepad.exe` figure uses a binary that cannot be redistributed; the dynamic figures come from unpublished local runs.
- **Release history.** `CHANGELOG.md` shows 0.1.0 on 2026-08-30 and 0.2.0 on 2026-08-31. Its "Unreleased" section leaves out ARM64 PE, ELF/Mach-O mappings, full PDB, YARA-X, capa, STIX, and the Python bindings.
- **Messaging conflict.** `SECURITY.md` says the maintainers "develop unrelated anti-cheat-evasion tooling elsewhere".
- **Untracked root files.** A read-only `git ls-files` listing shows `bus.mjs`, `build_probe.bat`, `pdata_probe.c`, and `docs/claude-native-cli-handoff.md` untracked.

Not verified: CI wall times; whether the repository is public or any GitHub release exists; crate and PyPI name availability and other projects named "Aletheia"; whether `aletheia-core` builds on Linux or macOS; installer sizes; whether hosted runners can start Windows Sandbox; all third-party product facts in §3.

## 3. Gap to best-in-class

| Area | Ghidra | IDA Pro | Binary Ninja | Cutter/rizin | Aletheia today |
|---|---|---|---|---|---|
| Install | Zip plus a JDK, all OSes | Signed installers, commercial licence | Signed installers, free tier | Distro packages, AppImage | Unsigned Windows MSI/NSIS only; clean-machine runtime failures recorded |
| Docs | Built-in help, courseware | Extensive docs, many third-party books | Strong API docs, blog | Book, wiki | Long engineering docs mixed with evidence logs; no site |
| Ecosystem | Many extensions, no central index | Large plugin ecosystem | Plugin manager over a community index | rz-pm | None (T14 designs the host) |
| Governance | Agency-led, public GitHub | Vendor | Vendor | Community | Single owner |
| Release trust | Checksums | Vendor signing | Vendor signing | Checksums | SBOM and attestation wired into `release.yml` but never run on a hosted tag; local repro check |
| Where samples run | Debugger runs targets where the analyst starts them | Same | Same | Same | Host-only Dynamic pane; built-in disposable sandbox planned (T08-M8, T08-M16) |
| Strings and annotations (T18) | Defined-strings listing; decoding by script | Strings view, plugins | Strings view, plugins | `iz`/`izz` listings | ASCII/UTF-16LE strings with byte evidence, Win64 call-site recovery; T18 plans decoding and generated annotations |
| Managed, script, embedded code (T19) | PE loader marks up CLR metadata; no C# output | IL disassembly | Not checked | Not checked | CLR metadata, IL bodies, P/Invoke listing, no IL decompiler; T19 plans C#, Python bytecode, script layers |
| Attack surface, kernel, firmware (T20) | Drivers and raw firmware for many processors | Broad loaders and processors | Many architectures, plugins | Many architectures | PE exports only; no driver dispatch, IOCTL, RPC/COM, or UEFI; T20 plans them |

The first five columns come from general knowledge and were not verified in this session. The Aletheia column is from §2. Rows for T18–T20 track planned work; the benchmark page compares them only once T17 scores them.

Newly planned features. None exists in the code today (§2 grep of core finds no driver, IOCTL, or RPC handling, and the only fuzzing is fixed-seed mutation). Competitor cells are "not checked" because nothing in this plan verified them. Each row is `planned` in `docs/features.toml` (§4.12) until a release carries it.

| Feature | Aletheia today | Competitor coverage | Status | Owner and id |
|---|---|---|---|---|
| Decoding workbench (interactive string and data decoding) | ASCII/UTF-16LE strings, call-site recovery; T18 plans decoders | Not checked | planned | T18 (milestone ids per T18 §5); no T16 milestone |
| Crash triage | None | Not checked | planned | No milestone id in T01–T20 when this was written |
| Fuzzing integration (harness generation, corpus and crash import) | Fixed-seed mutation tests; T17-M6 owns Aletheia's own fuzz targets; T20-M10 plans harness skeletons for exports, IOCTL clients, and COM methods | Not checked | planned | T20-M10 for skeletons; remainder unassigned |
| Hook generation | None | Not checked | planned | Unassigned |
| Memory scanning | T08 dump targets and replay (T15-M11 pane); no scanner | Not checked | planned | Unassigned |
| LLVM IR export | None; T13 owns lifting and the program database | Not checked | planned | Unassigned |
| Dynamic driver analysis | PE exports only; T20-M5 plans static WDM triage; kernel dynamic targets are open gaps G8 and G9 | Not checked | planned | T20 static rows; dynamic part unassigned |
| Semantic search | T15-M4 plans global, immediate, and instruction-pattern search; T15-M19 plans IR-shape search | Not checked | planned | T15-M4, T15-M19 for structural search; semantic part unassigned |
| Hardening and vulnerable-component report | T05 §2 plans a component inventory (cited as T05-M17, whose row was not in T05's table when read); T20 reads it | Not checked | planned; run in CI per §4.11 | T20 (report), T05 (inventory) |

An "Unassigned" cell is a request to the master plan, not a commitment. T16 adds the feature to the adoption docs only after an owner track names a milestone.

Specialist tools win adoption through distribution, not features. Detect It Easy, PE-bear, x64dbg, capa, and FLOSS each ship as one download, appear in Scoop, winget, or Chocolatey and in FLARE-VM or REMnux (not verified per tool), and analysts meet them inside those VMs.

Where Aletheia can be clearly better:

- **One-click disposable sandbox** (headline once a release proves it, M14). The suite creates and destroys a Windows Sandbox per run (T08-M8), or a QEMU/KVM overlay of an analyst-supplied image on Linux and macOS (T08-M16), with networking off. The analyst needs no VM setup, and host execution stays available as a labeled choice. None of the four tools above creates a throwaway VM itself (general knowledge, not verified).
- **Evidence-linked, budgeted output.** Every pseudocode line maps to bytes, and partial results carry diagnostics. Ghidra has address mapping, but its exports have no budget or partial-result contract.
- **Speed.** Warm per-function decompiles measured 29–88x faster than Ghidra's API on four fixtures, on one machine. The cold comparison pits one function against whole-program analysis and is not a like-for-like headline. Both need the public benchmark first.
- **Release trust.** SBOM, attestation, and verify-before-upload are designed; they become an advantage once a hosted tag run proves them.
- **Contained parsing** in the desktop's worker, and **built-in deobfuscation and devirtualization** (fixtures only today, T03, T12).

Where it is far behind: architecture breadth (x86/x64 plus ARM64 PE IR against dozens of processors) and the T18–T20 rows above; no Linux or macOS build or CI; community size, maintainer count, newcomer docs, and plugin count; release cadence (one release in three months, and a changelog that missed most of it); signing; no sandbox yet, so the only dynamic path runs on the host.

Positioning follows. Through 0.x, Aletheia is "the evidence-first, fast Windows PE decompiler and deobfuscator that works alongside Ghidra" (per master plan P2), built on `tools/ghidra_export/`. "Instead of Ghidra" is claimed only where benchmark v2 shows parity or better on published metrics. Public copy says "never executes samples" only for static views and the CLI. Dynamic copy says "runs in a built-in disposable sandbox by default" only after T08-M8 ships in a release (M14); until then, and permanently for that option, the host pane is "executes on this machine, not recommended" (M13, per master plan S2).

## 4. Design

The core idea is an **evidence-gated launch**. Public claims, tutorials, artifacts, and launch stages are checked by the same kind of policy gate as code. Stages are gates, not dates.

```
PR ─► fast lane (fmt, clippy, core unit, policy checks) ─► merge queue ─► full lane (MSVC fixtures, AppContainer, docs_check)
        release_check · claims_check · unsafe_inventory · license_check · cargo-deny · dco_check
tag ─► build matrix ─► sign (Windows) ─► stage + SBOM + SHA256SUMS ─► attest ─► verify ─► GitHub release
                                                                          │
     T17 bench and scorecards measure the *attested* CLI ◄───────────────┤──► scorecard assets ─► docs page
     package bumps: winget PR, Scoop bucket, Homebrew tap, crates.io, PyPI ◄┘
```

**4.1 Claims ledger.** New file `docs/claims.toml` (`format = "aletheia-claims"`, `schema_version = 1`). Each `[[claim]]` has `id`, `text`, `scope` (fixtures, runs, hardware), `command`, `measured` (date), `aletheia_version`, `evidence` (`{kind = "release-asset" | "repo" | "local-only", url|path, sha256}`), and `status` (`published`, `unpublished`, or `retired`). Any public number needs a ledger entry with published evidence (per master plan C34).

Public docs reference claims with `<!-- claim:ID -->`; `<!-- not-a-claim: budget -->` marks limits such as "20 s budget". The strict set is README and `docs/site/**`. CONTRIBUTING, SECURITY, `docs/limits.md`, and `docs/native-analysis.md` are scanned in inventory mode until each is reviewed.

`tools/claims_check.py` resolves markers to ledger entries; flags timing, ratio, and percentage figures with no marker in the same paragraph (pattern `(?<![\w.])\d[\d.,]*\s?(ms|µs|s|%|×)(?!\w)` plus `\d+(\.\d+)?x (faster|slower)`; a bare `x` suffix is not used, because it matches `0x` addresses and `1400x900`); flags claims measured more than two minor versions ago; and in `--strict` mode requires `status = published` with a SHA-256 that matches downloadable evidence. Inventory mode exits 0 with a report. Strict mode is the Stage 1 gate.

The seeded ledger holds the README figures (30 ms, 14 ms, 2.7 s, 6.3 s) and the checklist's Ghidra timings as `local-only`. Recommend `retired` for the `notepad.exe` figure (not redistributable). Canary detection is re-measured on the known-source raw canary as published evidence, in the built-in sandbox once T08-M8 exists, through T17.

**4.2 Release engineering and distribution.** `release/artifacts.toml` (`aletheia-release-manifest` v1) lists every expected artifact with its target triple, channel, and whether it must be signed. T16-P5 seeds it with today's two installers and two SBOMs, so other tracks can add rows from wave 0 (per master plan C34). In M6, `prepare_release_assets.py` `stage()` reads it in place of the hard-coded tuple and fails on a missing or extra artifact, so T15 (bundles), T14 (wheels), T17 (scorecards), T08 (`aletheia-probe.exe`, M14), and T09 (optional `z3.exe` in the CLI bundle, per master plan A12) add rows, not release code. Per master plan C34, T17 does not add a `--quality-dir` option: T17-M13 adds `scorecard.json`, `scorecard-ghidra.json`, and `QUALITY.md` as manifest rows, and `stage()` covers them through the same code path. T16-P5 lands the manifest in wave 0, so T17-M13 needs no rebase on T16-M6. `release_check` derives the expected version from `package.json` and, on a tag, requires a matching `## [X.Y.Z]` heading in CHANGELOG.

`release.yml` gains a `workflow_dispatch` dry run (no upload) and these jobs: `cli-archives` for windows-2025, ubuntu-24.04, and macos-14; `python-dists`; and `sign-windows` before staging, through a signing service using OIDC with no PFX in secrets (route per master plan P1). `Get-AuthenticodeSignature` is checked before checksumming. One `publish` job collects everything into a single `SHA256SUMS.txt` and attestation.

**Clean-machine install.** The desktop must not depend on an absent VC++ runtime: link the CRT statically (`+crt-static`) or bundle the signed redistributable. The setting lives in the app tree (Codex's checkout), so M6 requests it as one Codex-agreed edit. No T15 milestone owns installer runtime settings (T15-M14 covers only the Linux and macOS build matrix and the unsigned dmg row), so M6 depends on T15-M14 for the build matrix it extends, not for the CRT change itself. A release job checks `dumpbin /dependents` on the shipped executable and the WebView2 bootstrapper mode in `tauri.conf.json`.

**`cargo install`.** T14 keeps `aletheia-core` unstable, so move `src/bin/aletheia.rs` into a thin `rust/aletheia-cli` crate (binary `aletheia`) rather than publishing core under the install name; two crates cannot both keep a bin named `aletheia` (Cargo output filename collision). The move updates the `cargo run -p aletheia-core --bin aletheia` commands in `docs/native-analysis.md` §Native CLI and coordinates with T14's `aletheia-api` facade and T05's `aletheia-sigtool` layout. `aletheia --version` prints the version, commit, and target triple.

**PyPI.** `aletheia-re` must stop shipping a top-level `tools` package before it is published. The Windows-only classifier stays until the Python engine is tested elsewhere. The package description labels `run_unpack` and `run_trace` "executes on this machine, not recommended" (decision 13). Wheel targets follow master plan P8: abi3-py312 first, then Linux x64, then macOS arm64.

| Channel | Artifact | Stage | Blocker |
|---|---|---|---|
| GitHub release | Signed MSI/NSIS, Windows CLI zip, SBOMs, provenance | 1 | Signing identity (P1); first hosted tag run |
| winget (`microsoft/winget-pkgs` PR per release) | MSI | 1 | Signing (whether winget requires it is not verified) |
| Scoop (project-owned bucket) | Portable CLI zip | 1 | `--version` |
| Linux and macOS CLI archives, Homebrew tap | tar.gz | 2 | Unverified non-Windows build; no-follow open on Unix (M8) |
| crates.io, PyPI | `aletheia-cli`; `aletheia-re` and `aletheia-native` | 2 | Thin crate; `tools` package fix; T14 abi3 wheel; name reservation (P4) |
| FLARE-VM VM-Packages, REMnux | Desktop (Windows), CLI (Linux) | 2–3 | Signed installers; stable Linux CLI |
| Linux and macOS desktop (AppImage, .deb, .dmg) | T15-M14 bundles | 3 | T15-M14 Linux worker sandbox; Apple Developer ID signing and notarization (T16, per master plan P1) |

**4.3 Documentation site.** mdBook in `docs/site/` (`book.toml`, `src/SUMMARY.md`), output in the ignored `docs/site/book/`. Pages stay plain Markdown with relative links, readable on GitHub and covered by the link check. Reference pages pull canonical files with `{{#include ../../limits.md}}`; whether mdBook allows includes outside the book root is not verified, and the fallback is a generated copy.

Sections: install and verify (including `gh attestation verify` for releases that carry the bundle); quickstart for the CLI and the workbench; **where dynamic work runs** (`dynamic-analysis.md`: region emulation first, then the three places in offer order with availability and the risks of each, per master plan Operating constraints); tutorials; Aletheia alongside Ghidra; reference (CLI, T14 `schemas/`, the diagnostic code catalog, limits); benchmark (generated from T17 scorecards); project (governance, security, responsible use, threat model, roadmap). Engineering evidence logs stay out of the site; `implementation-checklist.md` remains the internal record, and its `E:/` links are replaced by release-attached evidence bundles over time.

Runnable docs: `<!-- check: id=… fixture=… -->` precedes a fenced block. In it, lines starting with `PS>` or `$` are commands, and the remaining lines are an ordered subset of the expected output, after replacing `<FIXTURE>`, `<TMP>`, and `<MS>`. `docs_check.py --cli PATH` runs only that binary. `<!-- check: skip reason=needs-ghidra -->` blocks are verified by the T17 Ghidra job. `<!-- check: skip reason=needs-sandbox -->` blocks run only with `--allow-sandbox` on a host where Windows Sandbox is available; elsewhere they report `skipped: docs.needs_sandbox`.

`docs_check.py` resolves `fixture=` through `docs/site/fixtures.toml`, which maps an id to a T17 corpus id. Until T17-M2 lands, it maps to an in-repo recipe such as `rust/aletheia-core/tests/fixtures/ir_nested_switch.c`, built with `cl /O2` found the way `ir_msvc.rs` finds it (`ALETHEIA_TEST_CL` or vswhere). A missing toolchain reports `skipped: docs.fixture_unavailable`, never a pass (unlike `ir_msvc.rs`, which panics).

Planned tutorials:

1. Structured decompile of `ir_nested_switch`, following lines to bytes; the Ghidra comparison with `compare_decompilers` is a `needs-ghidra` block.
2. Static triage of the UPX-packed canary (`test-corpus/pack.ps1`), parsed and never executed.
3. Opaque-predicate and MBA folding on `ir_predicates.asm` and `ir_mba.asm`, using "Show original".
4. (M14) Running a Tier A fixture in the built-in sandbox and reading its trace, a `needs-sandbox` block.

**4.4 Public benchmark.** T17 owns the corpus, ground truth, scorers, the Ghidra differential (T17-M7), the performance harness (T17-M10: five runs, wall and CPU time, peak RSS), and release attachment (T17-M13). T16 owns the publication rules, the rendered page, the claims linkage, and one requirement on T17: release runs measure the tag's attested CLI, verified with `gh attestation verify` first. T16 defines no result format.

Rules:

- The metric set and corpus are fixed per benchmark version; changing either bumps the version.
- Every item records `completed`, `timeout`, `crash`, `tool_error`, or `skipped(reason)`. Aggregates show denominators. Losses are published, with Ghidra's analysis options.
- Per-item limits are 60 s per Aletheia item and 600 s per Ghidra item, with Ghidra's `-analysisTimeoutPerFile 300` inside it, as T17 §4.7 records; other limits are T17's.
- Cold and warm times are published separately. Hosted-runner times are informational unless they come from T17's dedicated runner.
- Only redistributable, known-source items are published; system binaries such as `notepad.exe` are excluded.
- Ghidra and other open-source tools only; no IDA or Binary Ninja numbers (per master plan L6).

The generator reads `scorecard.json` and `scorecard-ghidra.json` and writes `docs/site/src/benchmark/`. Each figure has a claim id. The page refreshes on every release tag and monthly on `main`, labelled "unreleased".

**4.5 Contributor experience.**

- **Docs.** `CONTRIBUTING.md` v2 covers prerequisites per OS, the fast and full test lanes (`tools/verify_workbench.py` as the local full gate), golden-file rules (kept), signature citation rules (kept), DCO `Signed-off-by` (per master plan L7), changelog entries, and the fixture tiers (per master plan S1): Tier A fixtures built from in-repo source run natively; Tier B fixtures run on a host only with the explicit opt-in flag, which warns, and default local runs and hosted CI skip them and record the skip.
- **Architecture guide.** `docs/architecture.md` follows `file_input` → `pe` → `analysis::AnalysisSnapshot` → `disasm` → `ir` → `ir::simplify` → `decompile` → `cli::report`, and links to `docs/native-analysis.md` §Architecture and data ownership for the broker.
- **Issue forms.** Bug, wrong analysis result, signature request, and feature. Each asks for a SHA-256 and a public source, plus `aletheia --version` once it exists. Synthetic or known-source reproducers may be attached; other samples are referenced by hash, never attached to a public issue.
- **Good-first-issue pipeline.** Each names its files, an acceptance test, and a mentor. Candidates come from ROADMAP and from `claims_check` and `docs_check` findings.
- **CI tiers.** The fast lane runs on ubuntu and windows: fmt, clippy, `cargo test -p aletheia-core --lib`, Python tests without the `--offline-python` groups (debugger, unpack, antidebug, behavior, imports, pdb, procdump), and the policy checks. Target p50 ≤ 10 min with `actions/cache` keyed on `Cargo.lock` and the toolchain. The full lane (current jobs plus T17-P1's `msvc-fixtures`) runs in the merge queue and nightly.
- **Review policy.** Once a second maintainer exists, `CODEOWNERS` is set per area. Parsers, containment, `.github/`, and the release tools need two approvals.

**4.6 Governance and releases.** `GOVERNANCE.md` starts with the owner as lead maintainer and defines the path to a council at three maintainers. It lists the satellite repositories: `aletheia-registry` (T16), `aletheia-signatures` (T05), and `aletheia-corpus` (T17). Changes to schema majors, the plugin ABI, the public API, or the responsible-use policy need an RFC in `rfcs/NNNN-*.md` with a 7-day comment window. Cadence: a 0.x minor every 6 weeks, patches as needed, security releases out of band; before 1.0 only the latest minor is supported, after 1.0 a 12-month LTS minor. `release_check` keeps one version across all manifests, including the bindings.

**4.7 Security program for hostile input.**

- **SECURITY.md v2** adds a supported-versions table, a 90-day embargo, CVEs through GitHub's advisory CNA path, a published advisory for every fixed parser vulnerability (replacing "fix silently"), a sample-handling rule, and a severity rubric:
  - Critical: memory corruption or code execution from parsing a file; escaping the worker; reaching the host through Aletheia's handling of a sandbox or guest (bundle, collection disk, kit, channel). A sample compromising its own guest is expected, not a vulnerability.
  - High: a crash or hang the containment does not stop; a host-execution or networked path that runs without its acknowledgment or is selected implicitly; any write to the original sample file.

  It replaces the "debugger, not a sandbox" framing with the three places in §4.9, keeps the phrase "private vulnerability reporting form" that `release_check` requires, and applies master plan P3: the anti-cheat-evasion sentence becomes a clean-room provenance statement that does not mention the other work, and the "hide a debugger from a sample" bullet is reworded so analysis-side cloaking (T08-M6) is in scope and only evasion of third-party anti-cheat, EDR, or platform protections stays out.
- **Threat model.** `docs/threat-model.md` states, per surface, the boundary and the analyst's choice:
  - Desktop static views: the AppContainer worker (Windows); Linux and macOS per T15-M14.
  - Dynamic work, in offer order (per master plan Operating constraints, S3, D34): the built-in disposable sandbox (Windows Sandbox, T08-M8; QEMU/KVM with an analyst image, T08-M16), where the VM is the boundary and the host parses the bundle as hostile; the analyst's VM with snapshot revert; this machine, with no boundary, a per-run acknowledgment, and never chosen implicitly. Today only the last exists: the desktop pane's `run_unpack` (kept permanently, per master plan S2) and the Python engine's `run_unpack` and `run_trace`. Region emulation (T08-M9) executes nothing.
  - CLI and wheel static analysis: in-process on every OS; a VM is recommended until a contained CLI mode exists (per master plan S4). T14-M13 contains `serve` and `mcp` only.
  - Plugins: the T14 wasm sandbox. Network: only T11's `aletheia-net` (per master plan C31).
- **unsafe inventory.** `tools/unsafe_inventory.py` counts `unsafe {` blocks and, separately, `unsafe fn`, `unsafe impl`, and `unsafe extern` per file, ignoring comments, and fails on any new file or increase. The baseline is generated (`--write-baseline`), not typed, because Codex is editing these files. A later step adds `#![deny(unsafe_code)]` to core with module-level allows.
- **License enforcement.** `rust/deny.toml` enforces an allowlist matching `THIRD_PARTY_NOTICES.md`, run for `rust/` and `bindings/python/`. `tools/license_check.py` (stdlib) applies it to `package-lock.json` `license` fields; it must admit MPL-2.0 and CC-BY-4.0, already present. It also reports direct dependencies missing from the notices (`sha2`, `windows-sys`); T16 makes those notice edits for every track.
- **Fuzzing** (per master plan D25). T17-M6 owns the `rust/fuzz` targets and nightly runs. T16 owns a ClusterFuzzLite job of 10 minutes per PR that touches parsers, and an OSS-Fuzz application at Stage 2. T19 (CLR, bytecode, and script layers) and T20 (driver and firmware formats) add parsers; their files join the PR lane's path filter and the severity rubric.

**4.8 Plugin and signature registry.** T14 owns the host, the manifest (`aletheia-plugin.json`, with the data-only `signature-pack` variant that has no wasm SHA-256, per master plan C33), and the client (T14-M12). T05 owns signature-pack sources and reproducible builds in `aletheia-signatures` (T05-M7). T16 owns `aletheia-registry`, the single index both point to. Its `index.json` (`aletheia-registry-index` v1) is generated from `entries/<publisher>/<name>.toml`. Order (per master plan D30): T14 and T16 agree the index schema in writing, then T14-M12 lands, then T16-M9 on a fixture signature pack, then T05-M7.

Each entry holds the T14 manifest fields, an SPDX licence on an allowlist, a source URL, the artifact's SHA-256, a GitHub attestation from the publisher's release workflow, the T14 Ed25519 publisher signature once T14-M12 ships it (per master plan A21), and for signature packs T05's trust level (`reproduced` or `contributed`).

The registry's CI validates hash, attestation, licence, bounded sizes, and runs the plugin fixture tests inside the T14 host. A new publisher's first entry needs two reviewers. Yanking keeps the entry with `yanked = true` and a reason. Signature packs are data-only, carry citations, and record the SPDX licence of the library they describe. The index is untrusted data; T14 escapes all text from it and fetches it only on an explicit command through `aletheia-net` (per master plan C31). Index v1 reserves a data-only `type-library` kind, which T06 proposed (master plan Known gaps, item 8), and rejects it until T06 and T14 define its manifest. Data packs that T18–T20 may define take the same route.

**4.9 Community, responsible use, and where samples run.**

- **Channels.** GitHub Discussions plus a bridged Matrix room (per master plan P6). Release notes ship with a worked analysis.
- **No telemetry.** The product sends none. Network features (registry fetch, symbol-server PDB fetch, any update check) run only on an explicit command, through `aletheia-net` with a preview, a confirmation, and a local log (per master plan C31; symbol-server fetch is T11's, G3).
- **Responsible-use policy.** `docs/responsible-use.md` contains:
  1. **Purpose:** analysis, interoperability, defence, and research on software the analyst is entitled to examine.
  2. **Analyst flexibility** (owner decision, master plan Operating constraints): the suite warns and asks; it does not forbid. An analyst may do anything the tool can do, including running a packed or protected binary on this machine. Risky actions are off by default, labeled "not recommended", and need an explicit confirmation or flag that names the risk. The policy lists them: running a sample on this machine (T08 group 3, the desktop pane, T14-M15's `--allow-host-execution`); guest networking (T08 §4.11); following injection into pre-existing processes (B18); Tier B fixtures on a developer host (S1); and the kernel-target actions T20 defines.
  3. **Hard blockers, the only refusals:** the original sample file is never modified, and every rewrite is a new linked artifact; nothing leaves the machine without an explicit analyst action for that request; hosted CI for this repository does not execute binaries carrying a third-party runtime stub, which is project policy for shared runners, not a limit on users.
  4. **Where dynamic work runs** (owner decision, master plan S3): region emulation first where it suffices; then the built-in disposable sandbox, the one-click default, which the suite launches and tears down; then the analyst's own VM; then this machine, warned and never implicit. The docs lead with the sandbox (M14). Until T08-M8 ships, the host pane is the only path and carries the S2 label (M13).
  5. **Project scope**, which governs what the project builds, reviews, and publishes, not what users may do: tutorials and benchmarks use known-source fixtures; commercial protectors are applied only to programs the analyst owns (master plan Operating constraints); without a plain twin, the T12-M13 harness still runs recovery but computes no metrics and says why; CONTRIBUTING's detection-evasion exclusion and the closing of license-check-removal requests in third-party software stay contribution rules, worded per decision 4.
  6. **Findings in third-party software** from T20's vulnerability-research features: a pointer to coordinated disclosure, not a gate.
  7. A pointer to interoperability and security-research provisions (for example US 17 U.S.C. §1201(f) and (j), and EU Directive 2009/24/EC Art. 6), marked "not legal advice". This needs counsel review.

**4.10 Launch stages and adoption metrics.** `tools/launch_gate.py --stage N` combines the checker reports. `tools/adoption_metrics.py` reads public GitHub REST counters (stars, forks, release-asset downloads, contributors, sampled first-response times) with at most 50 requests per run and writes `aletheia-adoption` v1 snapshots. Targets are guesses with no baseline, for the owner to adjust.

| Stage | Gate (machine-checked) | Adoption targets |
|---|---|---|
| 0 Hygiene | M1–M4 green | — |
| 1 Preview (0.3) | Signed Windows release from a hosted tag, clean-runner install, winget and Scoop, docs with 3 tutorials, `claims_check --strict`, SECURITY v2, threat model, host Dynamic pane kept and labeled "executes on this machine, not recommended" (M13, per master plan S2) | 1,000 release downloads; ≥ 5 external merged PRs; median first response ≤ 3 business days |
| 2 Beta (0.5–0.6) | Benchmark page from T17 scorecards, cross-platform CLI, registry live, ≥ 2 maintainers, built-in sandbox the default dynamic provider on Windows (M14, T08-M8) | 2,000 stars; 25 external contributors; ≥ 10 registry entries from ≥ 5 publishers; FLARE-VM or REMnux package accepted; fast lane p50 ≤ 10 min |
| 3 1.0 | T14 API semver gate, LTS policy, benchmark v2 including deobfuscation, built-in sandbox the default on every desktop platform shipped (T08-M8; T08-M16 on Linux and macOS), host execution kept as a labeled, never-implicit provider (per master plan S2) | 8,000 stars; 100 contributors; ≥ 3 maintainers from ≥ 2 organisations; ≥ 50 registry entries; one independent published evaluation |

**Budgets and diagnostics.**

- Every checker emits `{format, schema_version, outcome: ok|findings|error, findings[{code, path, line, message}], skipped[{id, reason}]}`. Codes are stable and dotted: `policy.unpinned_action`, `policy.local_drive_link`, `claims.unledgered`, `claims.unpublished_evidence`, `claims.stale`, `docs.check_drift`, `docs.fixture_unavailable`, `docs.needs_sandbox`, `unsafe.new_site`, `license.not_allowed`, `license.missing_notice`, `copy.host_label_missing`, `copy.feature_unlisted`, `copy.planned_as_available`, `ci.unpinned_template`, `ci.verify_missing`.
- File limits: Markdown files ≤ 4 MiB each and ≤ 2,000 per scan; ledger ≤ 1 MiB and ≤ 1,000 claims; release manifest ≤ 256 KiB and ≤ 512 rows; registry index ≤ 4 MiB and ≤ 10,000 entries.
- Time limits: `docs_check` allows 60 s per tutorial (300 s for a `needs-sandbox` block, which includes sandbox start and teardown) and 10 min in total. Benchmark limits are in §4.4.

**4.11 Hardening and vulnerable-component report in developers' CI.** Developers adopt a tool when it runs in the pipeline they already have. T20 owns the report (binary mitigations and attack-surface facts over a built PE or driver) and T05 owns the component inventory (library, version, evidence) that T20 matches against advisories. T16 owns the adoption surface only: a page `docs/site/src/ci.md`, a copy-paste workflow template `examples/ci/aletheia-scan.yml`, and the rules below. T16 defines no report format; the template calls whatever command and flags T20 and T14 publish (CLI surface per master plan C27), so the template is written once those exist.

- The template downloads the release CLI archive, checks `SHA256SUMS.txt`, runs `gh attestation verify` on it, and only then runs it. A failed verification stops the job.
- It analyzes the developer's own build outputs statically. It never executes them, so it needs none of the dynamic places. It runs on a hosted runner and is covered by hard blocker 3 (no runtime-stub binaries on shared runners).
- It uploads the JSON report and, where T05 and T11 provide it, the CycloneDX inventory as workflow artifacts. Nothing leaves the runner unless the developer adds a step (hard blocker 2).
- Policy is the developer's. The default exits 0 and prints findings; a `--fail-on` style threshold is opt-in, with the flag name set by T20. Findings are review items, not verdicts (T20 §1 wording).
- Every action in the template is pinned by SHA, so the template passes the same rule as `release_check` (P1).
- The page labels the report `planned` until a release carries it (§4.12). The template's CI test uses a recorded report, so it does not wait on T20.

**4.12 Feature registry and planned labels.** `docs/features.toml` (`format = "aletheia-features"`, `schema_version = 1`) lists each feature with `id`, `name`, `owner_track`, `milestones` (ids or empty), `status` (`planned`, `in-release`, `retired`), and for `in-release` the first release tag and a claims-ledger id. `tools/features_check.py` scans the strict set (§4.1) for feature names and reports `copy.feature_unlisted` for a name present in the docs but missing from the registry, and `copy.planned_as_available` where a `planned` feature appears in a sentence that lacks "planned" within the same paragraph or a link to the roadmap. The §3 feature table is generated from the registry on the site. Seeded entries: the nine rows of the §3 feature table. An entry moves to `in-release` only in the PR that adds its release row to `release/artifacts.toml` or its tutorial to `docs_check`.

**Security of this track's own surfaces.** The site is static, with a CSP meta tag, no third-party scripts, and no analytics. The release environment needs a reviewer. `.github/`, `tools/release_check.py`, and `tools/prepare_release_assets.py` are CODEOWNERS-protected. Docs and benchmark-page jobs on hosted runners execute only the Aletheia CLI under test and Ghidra headless; they never execute a sample, and never a binary carrying a third-party runtime stub (hard blocker 3). `tools/benchmark/runner.py` (`_try_unpack`) is excluded from them.

**Rejected alternatives.**

- **A date-driven launch** with the current README numbers. Aletheia's differentiator is trust; an unverifiable number or a failed SmartScreen or VCRUNTIME install on day one costs more than a delay.
- **cargo-dist generating the release workflows.** It would replace the hand-verified SBOM, attestation, and verify-before-upload flow, and its generated workflows reference actions by tag, which fails the SHA-pin policy (not verified for the current version).
- **A T16-owned benchmark format.** It would duplicate T17's scorecards.
- **Retiring the host Dynamic pane when T08 ships**, or refusing risky actions outright. Overruled by the owner (master plan S2 and Operating constraints): the pane stays as the labeled "this machine" option, and only the three hard blockers refuse.

## 5. Milestones

| id | deliverable | acceptance check | depends on | size |
|---|---|---|---|---|
| T16-M1 | Hygiene gate: `release_check` checks all workflows for SHA pins, rejects drive-letter and `file:` links outside an allowlist, includes the bindings version, and scans tracked Markdown only; `.gitignore` entries for the four untracked root files (per master plan P7; the lines land in T16-P4's `.gitignore` edit) | `pytest tests/test_release_check.py`: temp trees with an injected tracked list each fail with an unpinned action in `docs.yml`, an `E:/x` link and an `<E:/x>` link in README, and a mismatched bindings version. The same link in the allowlisted checklist passes. An untracked `.md` with a broken link is ignored. `.gitignore` names the four files | — | S |
| T16-M2 | Contributor kit: CONTRIBUTING v2, architecture guide, GOVERNANCE, code of conduct, issue forms, `dco_check.py`, PR template, `rust/README.md` fixed | `pytest tests/test_project_docs.py`: the required files exist; each issue form parses as YAML with `name`, `description`, `body`, and an `id: sha256` input; CONTRIBUTING has no literal test count and states the S1 fixture tiers; `rust/README.md` identifier and window size equal `tauri.conf.json`; the DCO check accepts and rejects fixture commit messages | Owner decisions L7, P6 (CoC contact) | S |
| T16-M3 | Security program: SECURITY v2, threat model, responsible use, `unsafe_inventory.py`, `license_check.py`, `rust/deny.toml` in CI | `pytest tests/test_security_policy.py`. The threat model has a row for each §4.7 surface, including all three dynamic places. The responsible-use policy lists the three hard blockers. The inventory fails on a temp copy that adds `unsafe {` to `pe.rs` and on one that adds `unsafe fn` to `unpack.rs`. `license_check` fails on a temp lockfile with a `GPL-3.0-only` entry and passes on the real one. `cargo deny check licenses` passes on `rust/` and `bindings/python/`, and fails on a fixture workspace in `tests/fixtures/deny/` whose path dependency declares `license = "GPL-3.0-only"` | M1; owner decision P3; T17-M6 (soft) | M |
| T16-M4 | Claims ledger and checker, seeded with the README and checklist figures | `pytest tests/test_claims_check.py`: `0x1008` and `1400x900` are not flagged; `20 s` under `not-a-claim` is not flagged. On the repo, inventory mode reports each README figure (30 ms, 14 ms, 2.7 s, ~3 s, 6.3 s) as `claims.unledgered` and each seeded entry as `claims.unpublished_evidence`, and `--strict` exits 1 | — | S |
| T16-M5 | Docs site v1 with three runnable tutorials, the dynamic-analysis page, a build-only docs workflow, README claim markers, and stale README counts fixed | `mdbook build docs/site` runs in CI. `docs_check.py --cli <built aletheia.exe>` passes all three on the Windows MSVC runner and reports them `skipped` on ubuntu. A fake-CLI test detects drift and reports a `needs-sandbox` block as `skipped: docs.needs_sandbox` without `--allow-sandbox` | M1, M4; T17-M2 (soft) | M |
| T16-M6 | Signed Windows release, Windows CLI zip, `stage()` reading the artifact manifest, clean-machine install, winget and Scoop, `aletheia --version`, CHANGELOG catch-up | A `workflow_dispatch` dry run creates a self-signed code-signing certificate in the job, trusts it in the runner's `CurrentUser` stores, and signs. `Get-AuthenticodeSignature` returns `Valid` with that thumbprint for both installers and `aletheia.exe`. `dumpbin /dependents` on the app executable lists no `VCRUNTIME140*.dll` (or the redist is bundled). `msiexec /i … /qn` succeeds and the installed product version equals the tag. `winget validate` passes on the generated manifest. `scoop install` from the local bucket prints the tag version | M1, P5 (manifest seed); owner decision P1; T15-M14 (soft: build matrix and the dmg manifest row; the CRT and WebView2 edit is a Codex-agreed change inside M6, see §4.2) | M |
| T16-M7 | Benchmark page from T17 scorecards, on release and monthly, Ghidra only (per master plan L6) | The generator renders a recorded `scorecard-ghidra.json` fixture, and a `timeout` item appears with its denominator, not dropped. The generated page passes `claims_check --strict`. The release run verifies the attested CLI's attestation before T17's bench uses it | M4, M5, M6; T17-M7, T17-M10, T17-M13 | M |
| T16-M8 | Linux and macOS CLI, thin `aletheia-cli` crate, Homebrew tap, fast lane on ubuntu, no-follow open on Unix, PyPI-ready `aletheia-re` with its host-executing functions labeled. Consumer: T08-M16 (QEMU/KVM provider) | `cargo test -p aletheia-core --lib --locked` passes on ubuntu and macOS. The archive smoke run on the `tests/cli.rs` synthetic PE matches the Windows report after normalizing `path`. A Unix test that swaps in a symlink between check and open is refused. `cargo package -p aletheia-cli --locked` succeeds. `brew test` passes. The built wheel's `top_level.txt` lists only `aletheia`, and its description carries the label for `run_unpack` and `run_trace` | M6; T14-M7 (facade); T14-M4 (S10 keyword, soft for the label-only fallback); owner decisions P4, P8 | M |
| T16-M9 | Registry repository, validation CI, and review and yank policy | Registry tests reject a bad SHA, an SPDX licence not on the allowlist, a missing attestation, a duplicate id, and a `type-library` entry, and accept the fixture plugin and a fixture `reproduced` signature pack. T14-M12 installs from the index | T14-M11, T14-M12; index schema agreed with T14 (per master plan D30; T05-M7 follows this milestone) | M |
| T16-M10 | Stage 1 gate and adoption snapshots | `launch_gate.py --stage 1` is green on a release. `adoption_metrics.py` on recorded API responses reproduces the expected snapshot | M1–M7, M13 | S |
| T16-M11 | Desktop distribution beyond Windows: Apple Developer ID signing and notarization for T15-M14's `.dmg`, plus release-manifest rows and checksums for the AppImage and `.deb` | The dry run signs and notarizes the `.dmg` (`spctl --assess` accepts it on macos-14). The manifest lists all three bundles, and `stage()` fails if one is missing | T15-M14, M6, M8; owner decision P1 (Apple account) | M |
| T16-M12 | Stage 2 and 3 gates: the ClusterFuzzLite PR job and an OSS-Fuzz application, FLARE-VM and REMnux packaging, 1.0 support policy, and the sandbox gate items | On recorded fixtures, `launch_gate.py --stage 2` and `--stage 3` report each gate item as pass or fail with an evidence path, and fail when an item has no evidence. The Stage 3 sandbox item fails on a recorded provider listing for a shipped desktop platform whose default is not `disposable-sandbox` | M10, T14-M7, T17-M6; M14 (soft); owner decision P5 | M |
| T16-M13 | Host-execution labeling for Stage 1 (per master plan S2): "executes on this machine, not recommended" and its three risks (runs with the user's rights; changes persist with no revert; network not blocked) in README, `docs/site/src/dynamic-analysis.md`, `docs/limits.md`, SECURITY v2, the threat model, and the `run_unpack` confirmation. T16 supplies the copy; the edit to the `native_confirmation` title and message inside `run_unpack` is one Codex-agreed change | `pytest tests/test_host_execution_copy.py`: each file contains the label and the three risks; the test reads (never edits) `src-tauri/src/lib.rs` and finds the label in the `native_confirmation` call inside `run_unpack`, and `native_confirmation` still lists `Cancel` first; no strict-set page says "never executes samples" outside a sentence scoped to static views or the CLI. A missing label reports `copy.host_label_missing` | M3, M5; Codex agreement (master plan Operating constraints) | S |
| T16-M14 | Built-in sandbox as the headline dynamic path (owner decision; master plan S3): once T08-M8 ships, README and site lead with it; `dynamic-analysis.md` lists the places in offer order with availability (Windows Sandbox needs a Pro or Enterprise host with the feature on); tutorial 4; `aletheia-probe.exe` as a signed manifest row; the Stage 2 gate item | On hosted runners tutorial 4 reports `skipped: docs.needs_sandbox`. On a Windows host with Sandbox enabled, `docs_check.py --cli <aletheia.exe> --allow-sandbox` passes, and the run's trace header reports `isolation: disposable-sandbox`. `stage()` fails without `aletheia-probe.exe`, and the dry run's `Get-AuthenticodeSignature` returns `Valid` for it. `launch_gate.py --stage 2` fails on a recorded `guest::providers()` listing whose default is not `disposable-sandbox` or whose `this-machine` entry has `recommended: true` | M5, M6, M13; T08-M8; T14-M15 (soft, CLI or facade route to the guest job) | S |
| T16-M15 | Developer CI adoption: `docs/site/src/ci.md`, `examples/ci/aletheia-scan.yml` (verify the attested CLI, run T20's hardening and vulnerable-component report on build outputs, upload artifacts), a docs check that runs the template's commands against a fake CLI | `pytest tests/test_ci_template.py`: the YAML parses; every `uses:` is SHA-pinned; the attestation-verify step precedes the step that runs the CLI (a mutated copy with the order swapped reports `ci.verify_missing`; one with a tag-pinned action reports `ci.unpinned_template`); no step executes a path under the build-output input; with a recorded report fixture and a fake CLI, the job's artifact list holds the JSON report and exits 0 with findings present, and exits 1 only when the opt-in threshold is set | M5, M6; T20-M1 (report envelope); T05 component inventory (T05-M17, row not yet in T05's table); T14-M7 (CLI flags, soft) | M |
| T16-M16 | Feature registry: `docs/features.toml`, `tools/features_check.py`, generated site feature table, the §3 features seeded as `planned` | `pytest tests/test_features_check.py`: the repo's registry parses and lists the nine seeded features; a temp doc that names a registry feature as available without "planned" reports `copy.planned_as_available`; a temp doc naming an unlisted feature reports `copy.feature_unlisted`; an `in-release` entry with no ledger id fails; the generated table contains each feature's owner and status | M4, M5 | S |

## 6. First work packages

None of these touch `rust/aletheia-app`, `ci.yml`, `release.yml`, the root `README.md`, `docs/limits.md`, `docs/native-analysis.md`, `ROADMAP.md`, or Rust sources. Wiring each checker into CI is a later one-line step in M1–M5, owned by whoever is editing `ci.yml` then (T17-P1 also adds a job there). No two packages below edit the same file. No package runs a sample.

**T16-P1 — Policy gate hardening.**

- Goal: close the four `release_check.py` gaps.
- Modify `tools/release_check.py`: refactor `main()` into `check(root, tracked_files) -> list[str]`, with `main()` still calling `git ls-files`; scan `.github/workflows/*.yml` for action pins; add `local_path_link()` for `^[A-Za-z]:[\\/]` and `file:` links, applied after the existing `<>` unwrap, allowlisting only `docs/implementation-checklist.md`; scan only tracked `.md` files; add `bindings/python/Cargo.toml` to the version set.
- Create `tests/test_release_check.py` with temp-tree fixtures and an injected tracked-file list, so no git is needed.
- Must not touch: the `expected_permissions` and Tauri checks (T15 edits them), the MSVC catalog parity check (T05-M1 edits it with `signatures.py`), or `.gitignore` (P4 owns it). Keep the diff inside the new helpers and `main()`.
- Parallel: yes; coordinate merge order with T05-M1.

**T16-P2 — Contributor kit.**

- Goal: M2.
- Create: `GOVERNANCE.md`; `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, copied verbatim only from the upstream text with attribution, or adopted by reference with a link if no verified copy is at hand; the enforcement contact is decision 10); `docs/architecture.md`, written from the modules in §4.5 after reading them; `.github/ISSUE_TEMPLATE/{bug_report,analysis_result,signature_request,feature_request}.yml` and `config.yml` (security link to GHSA); `tools/dco_check.py` (commit messages from a file or stdin); `tests/test_project_docs.py`.
- Modify: `CONTRIBUTING.md` (v2 per §4.5); `.github/pull_request_template.md` (DCO, changelog, and "no test runs a Tier B or third-party-stub binary without the S1 opt-in flag"); `rust/README.md` (identifier and window size).
- Must not touch: `SECURITY.md`, `release_check.py`, or links to files P3 or P4 create. `docs/architecture.md` can split off if the session runs long.
- Parallel: yes.

**T16-P3 — Security and responsible-use policy.**

- Goal: the documentation half of M3, plus the unsafe inventory.
- Create: `docs/responsible-use.md` (§4.9); `docs/threat-model.md` (§4.7 surfaces, stating that today's only dynamic path is the host pane and the Python engine, labeled per S2); `tools/unsafe_inventory.py`, read-only, with `--write-baseline`; the generated `tools/unsafe_baseline.json` (expect `unpack.rs` blocks = 60, generated at landing time); `tests/test_security_policy.py`.
- Modify `SECURITY.md`: supported versions, the severity rubric, the embargo, published advisories in place of silent fixes, sample handling, and the three dynamic places in place of the "sacrificial machine" and "debugger, not a sandbox" text. Keep the phrase "private vulnerability reporting form". Apply master plan P3 to the anti-cheat sentence and the debugger-hiding bullet (§4.7).
- Must not touch: `CONTRIBUTING.md`, `README.md`.
- Parallel: yes.

**T16-P4 — Docs site skeleton and runnable-docs checker.**

- Goal: the M5 foundation.
- Create: `docs/site/book.toml` and `docs/site/src/SUMMARY.md`; `introduction.md`; `install.md`, stating the current truth (unsigned installers, SHA-256 verification, attestation verification only for a release that carries `build-provenance.sigstore.json`, the VC++ and WebView2 prerequisites); `dynamic-analysis.md`, stating the current truth (the host pane is the only dynamic path, labeled "executes on this machine, not recommended"; the built-in sandbox is planned in T08-M8 and T08-M16); `quickstart-cli.md`, `alongside-ghidra.md`, `limits.md` (include), and `tutorials/01-structured-switch.md`; `docs/site/fixtures.toml`; `tools/docs_check.py`, including the `needs-sandbox` skip; `tests/test_docs_check.py` (a fake CLI script in tmp; pass, drift, `fixture_unavailable` and `needs_sandbox` skips); `.github/workflows/docs.yml` (build only; mdBook fetched by pinned URL and SHA-256; actions pinned by SHA).
- Modify `.gitignore`: add `docs/site/book/` and the four untracked root files (per master plan P7, for M1).
- Must not touch: existing docs files, `ci.yml`.
- Parallel: yes. `docs.yml` must already satisfy P1's pin rule.

**T16-P5 — Claims ledger and release-manifest seed.**

- Goal: M4, plus the C34 manifest seed.
- Create: `docs/claims.toml`, seeded with the README figures and the checklist's Ghidra timings as `local-only` with their recorded scope, proposing `retired` for `notepad.exe` (§4.1); `tools/claims_check.py` with inventory and `--strict` modes, a JSON report, and the bounded pattern from §4.1; `tests/test_claims_check.py`; `release/artifacts.toml` (`aletheia-release-manifest` v1) with rows for today's two installers and two SBOMs; `tests/test_release_manifest.py`, which parses it with `tomllib`, checks the format, unique names, required keys, and the limits in §4.10, and checks that its installer names match the tuple `stage()` builds today.
- Must not touch: `README.md`, `tools/prepare_release_assets.py` (M6 switches `stage()` to the manifest). README markers land in M5 or M7, so until then README figures report as `claims.unledgered`.
- Parallel: yes.

**T16-P6 — Feature registry and CI template skeleton.**

- Goal: the wave-0-safe half of M16 and M15.
- Create: `docs/features.toml` seeded with the nine §3 features as `planned`; `tools/features_check.py` (stdlib, JSON report, scans the strict set from §4.1); `tests/test_features_check.py`; `examples/ci/aletheia-scan.yml` with SHA-pinned actions and the verify-then-run order, using a placeholder analysis step until T20 publishes its command; `tests/test_ci_template.py` over a fake CLI and a recorded report fixture in `tests/fixtures/ci/`.
- Must not touch: `README.md`, `docs/site/**` (P4 owns the tree; the generated feature table and `ci.md` land in M15 and M16), `ci.yml`, `release.yml`.
- Parallel: yes. The template must satisfy P1's pin rule.

## 7. Risks and open decisions

Risks:

- **Overclaiming.** A headline number that does not reproduce damages credibility. Mitigation: the ledger, strict mode at the gate, a benchmark that publishes losses, and no sandbox headline before a release proves it (M14).
- **Install failure on clean machines** (VC++ runtime, WebView2). Mitigation: static CRT or a bundled redist, and the M6 clean-runner check.
- **Signing delay or cost.** SmartScreen reputation builds per certificate (current policy not verified). Mitigation: Stage 1 documents SHA-256 and attestation verification, and Scoop ships the CLI zip, which does not depend on signing.
- **Bus factor of one** (`CODEOWNERS * @zaehuncho`). Mitigation: mentored good-first issues, measured response times, two maintainers as a Stage 2 gate.
- **Fixtures need MSVC, so most tests do not run on Linux.** Mitigation: a fast lane that needs no toolchain, plus T17's prebuilt fixture binaries as hashed release assets.
- **Hostile input in-process.** The CLI parses in-process on every OS. Mitigation: the threat model, fuzzing (T17-M6 plus ClusterFuzzLite), a no-follow open on Unix, and a contained CLI mode requested from T14 (S4).
- **Host execution by choice.** The desktop pane and the Python engine run samples with the analyst's rights, and the current dialog title implies the analyst is in a VM. Mitigation: off by default, a per-run acknowledgment that names the risk, the S2 label everywhere (M13), and the sandbox as the default once T08-M8 ships (M14).
- **Sandbox availability.** Windows Sandbox needs a Pro or Enterprise host with the feature on (T08 §4.10); hosted runners may not start it (not verified); the QEMU provider needs an analyst-supplied Windows image. Mitigation: the dynamic-analysis page says so and recommends the analyst's own VM next; sandbox tutorials are `needs-sandbox` and verified on a recorded local run.
- **Benchmark bias.** Ghidra's startup and whole-program analysis dominate its cold time. Mitigation: cold and warm reported separately, Ghidra's configuration published, review invited from Ghidra users.
- **Planned features read as shipped.** Nine features in §3 do not exist in the code. Mitigation: `docs/features.toml`, `copy.planned_as_available`, and the rule that a feature moves to `in-release` only with its release row or tutorial (§4.12).
- **CI template drifts from T20's command.** The report command and flags are T20's and T14's. Mitigation: the template test uses a recorded report and a fake CLI, and M15 lists T20-M1 and the T05 inventory as dependencies; the template is not published before they land.
- **Deobfuscation and devirtualization read as cracking tools.** Mitigation: the responsible-use policy, fixtures-only tutorials, and T12-M13 computing no metrics without a plain twin.

Decisions for the owner (each carried by the master plan row in brackets):

1. **Signing route?** [P1] SignPath Foundation's free OSS programme first, Azure Trusted Signing as fallback (terms not verified); decide the publisher name before Stage 1; an Apple Developer ID for T16-M11 and T15's macOS sandbox.
2. **Positioning?** [P2] "Alongside Ghidra" through 0.x; "instead of" only where benchmark v2 shows parity on published metrics.
3. **IDA or Binary Ninja comparisons?** [L6] No; Ghidra and other open-source tools only (T17 decision 4 agrees).
4. **SECURITY.md wording.** [P3] Ruled: replace the anti-cheat-evasion sentence with a clean-room provenance statement that does not mention the other work, and keep the commitment. Reword the out-of-scope bullet "hide a debugger from a sample", which conflicts with T08-M6's cloak profile, so that analysis-side debugger cloaking is in scope and only contributions that evade third-party anti-cheat, EDR, or platform protections (HVCI, Secure Boot) stay out, as CONTRIBUTING says. T16-P3 applies it.
5. **Host Dynamic pane in public releases?** [S2] **Decided 2026-11-26:** keep it permanently, behind its confirmation, labeled "executes on this machine, not recommended". When T08 ships, the sandbox becomes the default and host execution remains a selectable provider. T16 owns the copy (M13); Codex applies it in `rust/aletheia-app`.
6. **DCO or CLA?** [L7] DCO, no CLA.
7. **Crate and package names?** [P4] Reserve `aletheia-cli` on crates.io and `aletheia-re` and `aletheia-native` on PyPI now (availability not verified).
8. **Move to a GitHub organisation before Stage 2?** [P5] Yes. `gh attestation verify --repo` and `--signer-workflow` embed the repository path, so the docs keep verification commands for releases made before the move.
9. **Community channels?** [P6] Discussions plus a bridged Matrix room.
10. **Code of conduct enforcement contact?** [P6] A project alias created before Stage 1, not a personal address.
11. **A contained CLI mode on Windows?** [S4] Ask T14 for `--contained` after T14-M13 (next free T14 milestone id if accepted).
12. **Untracked local files?** [P7] `.gitignore` entries (M1, landed by P4).
13. **Gate the Python engine's host-executing functions before PyPI?** [S10] Ruled: T14 adds a required keyword (for example `accept_host_execution=True`) to `run_unpack` and `run_trace` before the PyPI release (T14-M4); at minimum the package description carries the S2 label (M8). `run_unpack` and `run_trace` take no acknowledgment today.

## 8. Dependencies and licenses

None of these are linked into shipped binaries. Licences come from general knowledge and were not verified in this session (no network) unless the row says otherwise.

| Component | Use | Licence | Verified |
|---|---|---|---|
| mdBook | Docs build tool, not distributed | MPL-2.0 (already in Aletheia's resolved graphs per `THIRD_PARTY_NOTICES.md`) | No |
| cargo-deny | CI licence and advisory policy | MIT OR Apache-2.0 | No |
| actions/cache | CI Cargo cache (SHA-pinned) | MIT | No |
| Swatinem/rust-cache | Rejected: its licence may be LGPL-3.0 (not verified) | — | No |
| cargo-fuzz, libFuzzer (T17-owned) | Fuzz targets | MIT OR Apache-2.0; Apache-2.0 WITH LLVM-exception | No |
| ClusterFuzzLite | PR fuzzing | Apache-2.0 | No |
| Ghidra 12.1.2 | Benchmark comparator, external process (T17) | Apache-2.0 | Version per checklist; licence not verified |
| Eclipse Temurin JDK | Runs Ghidra in CI only | GPL-2.0 with Classpath Exception; not linked or shipped | No |
| UPX | Builds the tutorial 2 fixture via `test-corpus/pack.ps1`; not shipped | GPL-2.0-or-later with the UPX exception for packed output | No |
| Windows Sandbox; QEMU | Built-in sandbox providers that M14 documents and gates (T08 owns them) | Windows feature under the OS licence; GPL-2.0 (from memory, per T08), analyst-installed, invoked by argument vector, never linked or bundled | No |
| actions/configure-pages, upload-pages-artifact, deploy-pages | Docs deploy (SHA-pinned) | MIT | No |
| Contributor Covenant 2.1 | Code of conduct text | CC BY 4.0, with attribution | No |
| DCO 1.1 | Sign-off text, verbatim | Verbatim copying permitted | No |
| winget-pkgs, Scoop, Homebrew | Package channels; we contribute manifest data | MIT; Unlicense OR MIT; BSD-2-Clause | No |
| cargo-cyclonedx 0.5.9, actions/attest | Existing release tooling | Apache-2.0; MIT | Pinned in `release.yml` (read); licences not verified |
| signtool, dumpbin (runner-provided Windows SDK and MSVC) | Signing and dependency checks | Microsoft tool licences; not redistributed | No |
| SignPath Foundation or Azure Trusted Signing; Apple notarization | Signing services, no code | Service terms | No |

The M15 and M16 additions add no dependency: the template uses `actions/download-artifact` and `upload-artifact` (MIT, not verified, SHA-pinned) and the existing `gh` CLI; the checkers use the Python standard library.

Every proposed code dependency is permissive. MPL-2.0 applies only to a build tool and creates no obligations for Aletheia's MIT sources. The GPL items are external processes or fixture-build tools, none linked or distributed with Aletheia. Python checkers use only the standard library (`tomllib` needs Python ≥ 3.11; `pyproject.toml` requires ≥ 3.12).
