# Aletheia implementation checklist

Start with the Windows x64 analyst workflow. Preserve the Rust and Python
compatibility already covered by fixtures, and keep sample identity and source
addresses intact across analysis, project saves, and recovered artifacts.

The desktop already supports bounded static analysis, function navigation,
lightweight pseudocode with assembly links, SHA-256-checked projects, function
renames, and persisted observed direct calls. The checklist starts from there.

## 1. Persistent Windows analyst workflow

- [x] Save, edit, and clear per-function comments keyed by RVA. Show the comment
  when the function is selected. Open older projects with an empty comment set.
- [x] Add per-project undo and redo for name and comment edits. Verify dirty
  state against the most recently saved annotations, including after undo.
- [x] Add user-defined signatures with validation and a visible indication of
  their source. Include signature edits in history and project round trips.
- [x] Relink a moved sample through a file picker. Compare the new path's bytes
  with the project hash before changing the stored path.
- [x] Persist a function catalog with sourced candidates and reference evidence.
  Seed it from file-backed exports, TLS callbacks, Guard CF tables, exception
  ranges, and observed direct calls. Preserve partial discovery diagnostics.
- [x] Add outgoing calls, jump and data references, and links to resolved strings
  and imports. Synchronize address, block, and pseudocode selection.
- [x] Show instruction-scoped incoming and outgoing references in the desktop.
  The Windows walkthrough selected the mapped pseudocode call at `0x140001001`,
  followed its outgoing target to `0x140001010`, and used the incoming link to
  return to the caller in Assembly and Decompile. Frontend regressions cover
  resolved imports and strings, an incoming jump from a previously visited
  traversal, duplicate edges, saved calls, and clearing history for a new sample.
  All 84 frontend tests passed.
- [x] Add integrated desktop regression coverage for selecting a target,
  following a reference, annotating it, saving it, reopening it, and rejecting
  changed bytes. Verify an interrupted write preserves the previous project.

**Acceptance** — A stripped x64 PE can be navigated and annotated in the
desktop. Save/reopen preserves names, comments, signatures, and references.
Moving the original bytes works through relink. A different binary at either
path leaves the active project intact.

The Rust workspace tests cover comment round trips, older project files, and
comment validation. They also move a PE, relink the project, verify saved
annotations and calls, and reject altered bytes at either path. The frontend
tests cover signature validation and rendering, annotation history, and the
relink flow from both a closed and an open project.
PE32 and PE32+ fixtures cover catalog sources, suppressed Guard CF records,
forwarded exports, and truncated metadata. Project and frontend tests cover
restoring observed calls and partial visits. Static CLI checks on Windows
KernelBase and Notepad also found the expected Guard CF and unwind evidence.
The reference fixture checks direct calls and jumps, named and ordinal IAT
slots, and ASCII and UTF-16LE previews. Frontend regression coverage checks
that choosing a reference or successor updates the active instruction across
Assembly, Blocks, and Decompile.

The [desktop regression procedure](../rust/aletheia-app/README.md#desktop-project-regression)
uses a generated stripped x64 PE with a call from `0x140001001` to
`0x140001010`. The 2026-11-25 Windows tests denied replacement of a real
project at the filesystem boundary. The previous bytes were preserved, the
temporary file was removed, and the next save succeeded. The frontend test
also retained the pending edit and previous destination through an IPC save
error. The 2026-11-25 Windows release walkthrough followed outgoing and incoming
calls, verified both panes highlighted the same instruction, and saved the
function name, comment, signature, and reference through the native dialog.
Undo and redo reverted and restored the signature. The saved project JSON
matched the fixture hash and recorded the call-site and target RVAs. A separate
Windows debug build with the bundled frontend reopened that saved project and
restored the name, comment, signature, and call. Following a reference kept
the title bar in view. The app rejected changed bytes at the saved path and at
a proposed relink path, retaining the active project. Relinking an equal-byte
copy, saving the relinked project, and reopening it restored the new path,
comment, signature, and incoming call.

New Windows projects use a same-directory move with replacement disabled.
All 30 desktop Rust tests passed with temporary files on NTFS and exFAT. The
project round trip covered creation, updates for the same sample, locked
destination rollback, and preservation of unrelated files. The capture export
test also verified destination preservation.
[NTFS tests](<E:/Aletheia-build/no-replace-publication-20261126/desktop-ntfs.log>) ·
[exFAT tests](<E:/Aletheia-build/no-replace-publication-20261126/desktop-exfat.log>)

## 2. Static-input hardening and release checks

Start parser fuzzing alongside project work. Complete worker isolation before
shipping a workflow intended for routine analysis of hostile samples.

- [x] Add bounded fuzz targets and seed corpora for PE/directory, import,
  resource, project, and instruction-decoding inputs. Minimize failures into
  regression fixtures and record the corpus and run time.
- [x] Broker static work to a low-privilege Windows process with explicit IPC,
  CPU and memory bounds, read-only sample access, and cooperative cancellation.
  Verify that a worker crash can be recovered without losing unsaved notes.
- [x] Review Tauri route and dialog authority, CSP, filesystem paths, and
  oversized or malformed IPC messages. Test the permitted paths and operations.
- [x] Require explicit dynamic-run intent before attempting execution.
- [x] Configure and qualify the documented disposable guest workflow. Treat
  environment detection as advisory.
- [x] Compare independent local desktop builds and record SHA-256 sums and
  build provenance.
- [x] Generate and validate CycloneDX inventories for the native desktop and
  frontend dependencies.
- [x] Build local Windows x64 MSI and NSIS installers, verify MSI metadata,
  and record installer checksums.
- [x] Configure the tag workflow to stage both installers and their SBOMs,
  and verify GitHub provenance before uploading the release assets.
- [x] Harden the release policy gate (T16-P1). Require full commit pins
  across workflow files, check the Python bindings crate version, and
  scan only tracked Markdown. Allow drive-letter and `file:` evidence
  links only in this checklist. Resolve the existing DrCov permission
  drift by matching the gate to the registered workbench route. The
  release gate passed on the checkout, and all 12 focused release-policy
  and asset tests passed.
  [Policy run](<D:/Aletheia-build/release-policy-20261126/repo-policy.log>) ·
  [Focused tests](<D:/Aletheia-build/release-policy-20261126/tests.log>)
- [x] Add the contributor kit (T16-P2).
  The contributor and architecture guides cover setup, test lanes,
  fixture tiers, cited signatures, golden files, and the native analysis
  path. Governance and the Contributor Covenant reference establish
  review and conduct policy. The dedicated conduct-reporting alias is
  due before Stage 1. Four public issue forms request version and sample
  evidence, and the contact link directs vulnerabilities to the private
  advisory form. The DCO checker validates message trailers from files
  or standard input. The Rust README matches the Tauri identifier and
  window size. All 18 focused cases passed. The offline Python suite
  passed 573 tests with the optional capa test skipped. PyYAML parsed
  all five issue configuration files, and release policy passed with
  the new Markdown included.
  [Focused tests](<D:/Aletheia-build/contributor-kit-20261126/project-docs.log>) ·
  [Offline Python tests](<D:/Aletheia-build/contributor-kit-20261126/offline-python.log>) ·
  [Release policy](<D:/Aletheia-build/contributor-kit-20261126/release-policy-with-new-docs.log>)
- [x] Document the security and responsible-use policy and add the Rust
  unsafe inventory (T16-P3). The threat model identifies the static
  worker, current host execution, and planned isolation boundaries. The
  reporting policy adds supported versions, severity, sample handling,
  embargo timing, and public advisories for fixed parser vulnerabilities.
  The policy's legal references await counsel review. The generated
  baseline counts explicit unsafe syntax by category across eight Rust
  files. It records 59 blocks, two functions, and one extern block in
  `unpack.rs`. The checkout inventory passed. The focused tests also
  detected unsafe growth in changed and new files without updating the
  baseline. All 22 focused tests and 690 offline Python tests passed.
  The optional capa test was skipped. Release policy passed with both
  new documents included.
  [Inventory](<D:/Aletheia-build/security-policy-20261127/inventory.log>) ·
  [Focused tests](<D:/Aletheia-build/security-policy-20261127/focused-tests.log>) ·
  [Offline Python tests](<D:/Aletheia-build/security-policy-20261127/offline-python.log>) ·
  [Release policy](<D:/Aletheia-build/security-policy-20261127/release-policy-with-new-docs.log>)
- [x] Build the docs site foundation (T16-P4).
  The book structure includes installation and verification, the current
  host-execution risks, the canonical limits, and a structured-switch
  tutorial. The checker ran the tutorial against the native CLI and an
  MSVC `/O2` fixture, verified both jump-table case lists, and reported
  the missing-toolchain and Ghidra skips. All 21 focused tests passed.
  The offline Python lane passed 583 tests with the optional capa test
  skipped. The book's chapter links, canonical include, and release
  policy passed local validation. The P7 ignore rules cover all four
  paths. The handoff Markdown is already tracked at `82a4db4`.
  The build-only workflow pins the mdBook 0.5.4 Linux archive by URL and
  SHA-256. Both Windows and Ubuntu 24.04 built the book from digest-verified
  releases. The generated HTML contains the canonical limits and working
  chapter links. The GitHub-hosted workflow run remains unobserved.
  [Native CLI](<D:/Aletheia-build/docs-site-20261126/cli-examples.log>) ·
  [Toolchain skip](<D:/Aletheia-build/docs-site-20261126/cli-examples-unavailable.log>) ·
  [Focused tests](<D:/Aletheia-build/docs-site-20261126/focused-tests.log>) ·
  [Offline Python tests](<D:/Aletheia-build/docs-site-20261126/offline-python.log>) ·
  [Book and release policy](<D:/Aletheia-build/docs-site-20261126/book-structure-and-release-policy.log>) ·
  [Release digests](<D:/Aletheia-build/docs-site-20261126/mdbook-0.5.4/release-digests.json>) ·
  [Ubuntu build](<D:/Aletheia-build/docs-site-20261126/mdbook-0.5.4/linux-book-build.log>) ·
  [Windows build](<D:/Aletheia-build/docs-site-20261126/mdbook-0.5.4/windows-book-build.log>)
- [x] Add the feature registry and developer CI template skeleton (T16-P6).
  All nine features are labeled planned and linked to current track
  milestones where available. The checker scans the strict Markdown set
  and enforces planned labels and registered feature markers. The Windows
  workflow template checks the CLI archive's checksum and tag-bound build
  attestation before its smoke invocation. The static report and upload
  steps are planned for T16-M15 when the release archive and T20 command
  exist. Offline tests exercised the template with a fake CLI and report,
  and confirmed that bad checksums or attestations prevent extraction and
  invocation. All 13 focused tests and 596 offline Python tests passed.
  The optional capa test was skipped.
  [Feature report](<D:/Aletheia-build/feature-registry-20261126/feature-report.json>) ·
  [Template parse](<D:/Aletheia-build/feature-registry-20261126/template-parse.log>) ·
  [Focused tests](<D:/Aletheia-build/feature-registry-20261126/focused-tests.log>) ·
  [Offline Python tests](<D:/Aletheia-build/feature-registry-20261126/offline-python.log>)
- [x] Seed the claims ledger and release artifact manifest (T16-P5 and
  T16-M4). Eight entries capture the README measurements and the cold and
  warm Ghidra comparisons with their recorded scope. The ledger marks the
  two historical Notepad entries retired. The checker inventories
  unmarked figures and verifies published evidence by SHA-256 from the
  repository or supplied release files. It runs offline.
  Inventory exited 0 and reported 18 unmarked figures and eight
  non-public evidence entries. Strict mode exited 1 on the unmarked
  README figures. The manifest matches the MSI, NSIS, and both SBOM names
  produced by staging. All 22 focused tests and the repository release
  policy check passed. Manifest-driven staging and signing are T16-M6.
  [Claims ledger](claims.toml) · [Artifact manifest](../release/artifacts.toml) ·
  [Inventory](<D:/Aletheia-build/claims-release-manifest-20261126/inventory.json>) ·
  [Strict report](<D:/Aletheia-build/claims-release-manifest-20261126/strict.json>) ·
  [Focused tests](<D:/Aletheia-build/claims-release-manifest-20261126/tests.log>)
- [ ] Verify provenance and SBOM publication on an authorized hosted tag run.
- [ ] Configure installer signing when credentials and release authorization
  are available.

The 2026-11-25 and 2026-11-26 Windows runs covered these fixed-seed mutation
targets. The times measure the individual test bodies.

| Target | Seeds and assertions | Cases and time |
|---|---|---:|
| PE directories and imports | Four PE32/PE32+ seeds with ordinary, header-backed, or truncated imports. Mutations of headers, directories, sections, import records, and truncation points compare Rust/Python parse results and detection verdicts. | 768 in 0.62 s |
| Python resource extraction | Manifest and named-type trees. Directory offsets and lengths, names, and data entries are varied. Assert bounded leaves and file-backed payloads, and compare before and after appending an overlay. | 512 in 0.079 s |
| Native project reader | A legacy document and a fully annotated project. Mutate bytes, check accepted documents round-trip, and exercise eight schema boundaries and the 3 MiB cap. | 1,024 mutations in 0.015 s |
| Native instruction decoding | Arithmetic/branches, calls and memory operands, malformed prefixes, and overlapping paths. Check byte provenance, CFG coverage, and budgets under linear and recursive decoding. | 2,048 runs in 0.025 s |
| Native PE metadata | Eight valid PE32/PE32+ seeds cover core directories, import fingerprints, resources, CLR, Go build and function metadata, and both RTTI layouts. Whole-file and targeted passes checked 157,995 reported spans for exact file backing and unambiguous RVA mappings. | 4,096 in 1.10 s |
| ELF and Mach-O mappings | ELF32 big-endian, ELF64, thin Mach-O, and fat32/fat64 Mach-O. Check slice bounds, exact bytes, and zero-fill behavior across 902 accepted reports and 2,198 backed segments. | 2,560 in 0.174 s |
| Recovered artifacts | Three x86/x64 seeds with partial mappings, split slots, and a captured export table. Checked 426 accepted snapshots, 1,149 decoded instructions, and 1,887 import observations against each accepted artifact's bytes. | 2,304 in 0.096 s |
| Fixture VM bytecode | Three `.alvm` seeds cover branching, looping, and failure paths. Checked bytecode and pseudocode offsets for 575 accepted containers. Three inputs per container produced 142 matching returns and 1,583 matching traps or step-budget stops. | 1,536 in 0.058 s |

Run `cargo test --workspace --all-targets --locked -- --nocapture` from `rust`
and `python -m pytest -q -s tests/test_extract.py` from the repository root.
Focused resource regressions exercise a one-byte-short directory entry, a
directory pointer into an overlay, and a payload that crosses the raw backing
boundary. The extractor bounds the tree to its declared and file-backed extent
and emits an offset only for a fully backed payload.

From `rust`, run the native metadata and portable corpus with
`cargo test -p aletheia-core --lib --test portable_images --locked -- --nocapture`.
The seed name, pass, and case identify each mutation. The 2026-11-26 run
passed 173 core unit tests and eight portable-image tests. The Windows log
is in `E:/Aletheia-build/native-metadata-mutation-evidence/core-and-portable-tests.log`.
The recovered-artifact and fixture-VM corpora run with
`cargo test -p aletheia-core --lib --locked -- --nocapture`. The combined run
passed 175 core unit tests. Its Windows log is in
`E:/Aletheia-build/recovered-mutation-evidence/core-tests.log`.

The Windows desktop now brokers PE parsing, analysis, instruction decoding,
decompilation, and sample-side project checks to a one-shot AppContainer
worker. The broker retains the sample's path and pinned bytes. Each child
receives the bytes over a pipe after the broker verifies the token and its
resource job. The job sets one-process, memory, and CPU limits. The broker
also enforces a wall-clock deadline and frame size limits.

The Windows integration tests launched the desktop executable as a worker for
valid and malformed samples, metadata discovery, decoding, and decompilation.
They also verified that direct execution without the AppContainer is refused
and a failed child leaves the broker available for a fresh request. The
frontend regression checks that an unsaved note survives the error and retry.
The worker suite passed ten runs with three test threads after serializing
profile initialization. Cooperative cancellation uses a wait-only event in the
child and scopes broker request IDs to their issuing webview. Tests covered a
late start acknowledgment, canceling a large request, retrying, preserving the
previous cached session, and denying signal access on the inherited handle.
The current `a_canceled_large_worker_request_allows_a_retry` test canceled a
128 MiB request and successfully sent a fresh request to the broker.
All ten offline workbench gates passed. All four Windows worker integration
tests also passed using the production `tauri build --no-bundle` executable
with SHA-256 `d2f948b11512e7c4e3b43b402c116498a344125d286a6ff29f5f102f6937d12f`.

The Windows desktop uses exact, local main-webview command permissions and
checks decoded JSON payload size before invoking command handlers. The native
broker grants access to files individually and checks the final path on the
open read handle. Path and payload tests cover unsupported names, malformed and
oversized messages, bounded approvals, and rejection before analysis. In the
desktop walkthrough, canceling the linked sample prompt prevented project
open. Retrying and approving the sample restored the project. Dynamic analysis
has a separate native **Run sample** prompt for each invocation. The
[disposable guest procedure](../test-corpus/README.md#disposable-windows-guest)
records the setup and evidence needed to qualify execution. All ten workbench
gates passed after the prompt changes. A later host walkthrough verified the
packaged guest-kit candidate's confirmation with the raw canary, including
the exact path and default **Cancel** action. With the updated workbench at
its default window size, scrolling reached **Run dynamic unpack** for both
the raw and UPX fixtures. Both showed **Request pending…** while the native
prompt was open and reported cancellation without a result or capture after
**Cancel**. The frontend regression also distinguishes a step limit,
timeout without an observed exit, nonzero exit, and exit with code zero.
The host walkthrough exercised the pre-execution path. A fresh Windows 11
Enterprise x64 Sandbox guest (build 26100) later verified the guest kit
hashes, its single local filesystem drive, and the absence of guest network
adapters. Clipboard redirection was disabled after staging. The
`AletheiaQA` standard account reached the Windows loader with the candidate
whose SHA-256 is `0e459ddabe8d9c94b9dec2a77dedfa47ab431de9aa7f43342e6ce6dae274eaa9`.
WebView2 was present. The loader showed separate errors for `VCRUNTIME140_1.dll`
and `VCRUNTIME140.dll`. The guest procedure now documents the standalone
candidate's Visual C++ x64 Redistributable prerequisite.

The signed offline Microsoft redistributable (SHA-256
`cc0ff0eb1dc3f5188ae6300faef32bf5beeba4bdd6e8e445a9184072096b713b`)
exited with code 0. The unchanged candidate loaded both runtime DLLs at
version `14.44.35211.0` from `System32`. The guest's registered Evergreen
WebView2 version was `157.0.4341.60`, and the corresponding browser executable
was missing. The standard-account process displayed the Aletheia window
when the launch selected the installed `158.0.4370.45` browser using
`WEBVIEW2_BROWSER_EXECUTABLE_FOLDER`. That override was scoped to the guest
launch. Normal launch with the guest's stale registration remains unqualified.

A fresh offline Windows Sandbox instance on 2026-11-26 reproduced both
preconditions at the system level on Windows 11 Enterprise x64 `26100.9974`.
Both CRT DLLs were absent from `System32`. Machine-wide Evergreen registered
`157.0.4341.60` and had no matching executable in the inspected locations,
which contained `158.0.4370.33` and `158.0.4370.45`. The optional
[preflight script](../tools/guest_runtime_preflight.ps1) recorded this from
the Sandbox CLI's system context. A temporary evidence share carried the
report out of the guest. The earlier kit remains the one used for the
standard-account launch with the browser-folder override.

The Microsoft-signed x64 WebView2 loader from `webview2-com-sys 0.38.2`
confirmed the discovery failure directly. With no browser-folder override,
`GetAvailableCoreWebView2BrowserVersionString` returned `0x80070002` in the
fresh guest and `158.0.4370.45` on the host. Explicitly supplying either
installed version folder in the guest returned that version. These calls
checked discovery before application or browser startup.

The [Sandbox profile](../test-corpus/qualification.wsb) booted a fresh guest
with no observed network adapters and a single local filesystem root before
any host share was added. The Microsoft-signed x64 Evergreen Standalone
Installer (SHA-256 `45769d66809a9652050f8a91ab5329881b65cc4123fe7c733841deefbef91bf6`)
returned `0x80040902` in a separate guest with the same profile. Its setup log
reported access denied while creating a temporary path for the machine-wide
WebView2 installation. The CRT installer exited successfully and placed
both DLLs at version `14.44.35211.0` in `System32`. WebView2 still registered
`157.0.4341.60` without its executable, and a final default loader query
returned `0x80070002`. Default desktop startup remains open.

The same signed offline WebView2 installer ran in an interactive Sandbox
session as `AletheiaQA`, with a standard token and no browser-folder override.
It returned `0x80040828` and reported an existing system installation. Default
discovery returned `0x80070002` both before and after. Aligning the guest's
registration version and then its uninstall display version and location with
the signed executable already on disk produced the same loader result. The
guest registration was restored before package testing. The repository's
optional SDK preflight also reproduced the failure in the standard account.
Evidence is in `E:/Aletheia-build/disposable-guest-qualification/per-user-webview-20261126/`.

A separate offline guest moved the stale client key aside and started the
signed installer under the standard `AletheiaQA` account. Host C: reached
zero free bytes during the install and a concurrent workbench build. The
guest was stopped before the installer returned, and host free space
recovered after Sandbox cleanup. The installer outcome and default discovery
remain unverified for this attempt. The
workbench verifier now writes each JSON checkpoint atomically. An injected
disk-full error preserved the preceding checkpoint. All ten offline
workbench checks passed using the updated verifier with the Sandbox stopped.
Evidence is in
`E:/Aletheia-build/guest-runtime-repair-20261126-3fd7371e/`.

The staged Windows x64 MSI and NSIS packages each exited successfully in
separate offline Sandbox guests and left the application stopped. The MSI
installed under `Program Files` after both CRT DLLs were installed. Its log
showed that the stale `157.0.4341.60` registration caused it to skip the
WebView2 bootstrapper. The NSIS package installed under the standard account's
local app directory. Both CRT DLLs remained absent in that guest. The
SHA-matched NSIS launcher had zero `VCRUNTIME` or `MSVCP` imports. Default
WebView2 discovery remained `0x80070002` through the NSIS install. The package
installation checks are complete for these builds. Standard-account desktop
startup and the full canary workflow remain open. See `nsis-guest-qualification`
and `per-user-webview-20261126` under the disposable guest evidence directory.

The local CycloneDX 1.5 inventories contain 262 native and 137 frontend
components. Both passed JSON Schema validation and dependency-reference checks.
The [release evidence procedure](native-analysis.md#local-release-evidence)
records the target, tools, and output scope. The raw native inventory contains
local checkout paths in the two workspace component references. Release
staging replaces these references and their dependency edges with portable
identifiers. On 2026-11-26, the staged 270-component native inventory and
137-component frontend inventory both passed CycloneDX 1.5 schema validation.
A locked offline rebuild produced both Windows x64 installers. The staged
MSI identified Aletheia 0.2.0, platform x64, and product language 1033.
Independent checks matched the four staged SHA-256 values. The release
workflow passed actionlint. A mocked GitHub CLI verified that the upload
uses the four attested subjects and stops when verification fails. Evidence
is in `E:/Aletheia-build/release-assets-qualification/`. Hosted attestation
generation and release publication remain unverified.

The 2026-11-26 refresh rebuilt the unsigned Windows x64 desktop and packaged
two unsigned 0.2.0 installers. All 273 recorded inputs matched before and
after the build. Each installer's extracted application matched the rebuilt
standalone byte for byte after accounting for Tauri's three-byte bundle
marker. The MSI database reported version 0.2.0, platform x64, and product
language 1033. Both CycloneDX 1.5 inventories passed schema validation, and
all four staged SHA-256 values matched. This refresh covers a single local
build and package extraction. Standard-account startup on a clean guest and
hosted release attestation remain open for these artifacts. [Release validation](E:/Aletheia-build/release-refresh-20261126-0344/release-validation.json)

The refreshed standalone rendered the workbench and exited successfully on
Windows 11 Pro x64 `26200.9974` under a non-elevated host token with normal
WebView2 discovery. The opt-in startup probe verified candidate identity,
observed the rendered welcome heading, and closed the workbench. The original
inventory-only report retained its shape. A wrong candidate hash and a
WebView2 environment override each returned a distinct outcome before launch.
The standalone has no direct MSVC CRT entries in its normal or delay import
tables. [Host startup report](E:/Aletheia-build/release-refresh-20261126-0344/kit-host-startup.json)

A fresh offline Windows Sandbox on `26100.9974` matched all three kit
executable hashes and reported no active adapters. Default WebView2
discovery returned `0x80070002` from the interactive Sandbox utility account.
Its machine registration still named `157.0.4341.60`, whose executable was
absent. Only runtime preflight ran in that guest. The startup kit carries
the refreshed standalone, both known-source canaries, the pinned SDK loader,
and the probe for a clean VM with working Evergreen discovery.
[Guest preflight](E:/Aletheia-build/release-refresh-20261126-0344/fresh-sandbox-evidence/guest-default-runtime.json) · [Startup kit](E:/Aletheia-build/release-refresh-20261126-0344/aletheia-0.2.0-guest-startup-kit.zip)

A subsequent fresh offline Sandbox on `26100.9974` completed the runtime
repair. The setup confirmed that the machine registration pointed to a
missing `157.0.4341.60` executable, moved that key aside inside the guest,
and copied the signed offline installer to the guest's local disk. The
installer returned `0x00000000` in the interactive `AletheiaQA` standard
account. Default loader discovery in that account changed from `0x80070002`
to `0x00000000` and reported the newly installed per-user `158.0.4370.45`.

The refreshed standalone with SHA-256
`9a6ee519f5d5d3a9d78701bcef0cd7e2944a16dfe88693baf0bc957891a984af`
rendered **Welcome to Aletheia** and closed with exit code 0 in the same
standard account through default WebView2 discovery. The three kit hashes
matched and the guest had no active network adapters. The preparation and
evidence shares were still visible during this startup probe. The fully
disconnected static, dynamic, and recovered-project workflow remains open.
The disposable guest was stopped after copying the reports.
[Installer result](E:/Aletheia-build/guest-webview-repair-20261126/installer-result.json) · [Default startup](E:/Aletheia-build/guest-webview-repair-20261126/default-startup.json) · [Startup environment](E:/Aletheia-build/guest-webview-repair-20261126/startup-environment.json)

Another Sandbox started with the qualification profile and no startup
mappings. The runtime repair reproduced from a folder shared through the
Sandbox menu after boot. The staged candidate and the host folder both
remained accessible after an in-guest restart and after disconnecting the
console. The guest was stopped before canary execution. A verified staging
ISO carries the same candidate, canaries, runtime preflight, and signed
offline WebView2 installer for a clean VM with ejectable virtual DVD media.
VirtualBox attached and ejected the ISO on a powered-off test VM configured
without network adapters or shared folders. This covers media preparation.
[Restart probe](E:/Aletheia-build/guest-staging-isolation-20261126/after-restart.json) · [Console disconnect probe](E:/Aletheia-build/guest-staging-isolation-20261126/after-console-disconnect.json) · [Staging ISO](E:/Aletheia-build/guest-staging-isolation-20261126/aletheia-0.2.0-offline-guest-kit.iso) · [ISO verification](E:/Aletheia-build/guest-staging-isolation-20261126/iso-validation.json) · [Optical media probe](E:/Aletheia-build/guest-staging-isolation-20261126/optical-probe.json)

The standard-account desktop walkthrough passed in a fresh Windows Sandbox
on `26100.9974` with candidate SHA-256
`f5de0beeb28af19479850a7105693a6499ace5b040448445902092251f0bc23c`.
The guest received a hash-verified kit and signed offline WebView2 installer
over the host's virtual switch during preparation. Before runtime setup and
workbench launch, the guest adapter was disabled. The standard account
reported one local drive, no active adapters or default routes, and no guest
SMB mappings. The profile declared no host folders, and the console showed
clipboard, audio, and video redirection off. The signed installer exited
successfully and default discovery returned WebView2 `158.0.4370.45`.

After static analysis and a canceled native confirmation, the raw canary
used the desktop's 60-second timeout and produced a 4,096-byte private
executable capture at `0x2747edf0000`. Canceling export preserved the capture.
The next export was attached, saved, and reopened with the same mapping,
parent hash, and pseudocode. The host CLI independently matched the entry
bytes `48 31 c0 c3` and both source links. The UPX canary used the 120-second
timeout and exhausted the desktop's 200,000-step budget before reaching an
entry candidate. UPX original-entry recovery and instrumentation coverage
remain tracked under [Recovered-code workflow](#4-recovered-code-workflow).
Both fixtures and the workbench had exited before a temporary output share
was added. Guest and host output hashes matched, and the Sandbox stopped.
The locked standalone build, frontend lint, and all 87 frontend tests passed.
[Qualification report](<D:/Aletheia-build/desktop-guest-run-20261126/verified-desktop.json>) ·
[Guest isolation](<D:/Aletheia-build/desktop-guest-run-20261126/guest-evidence/isolation.json>) ·
[Recovered CLI report](<D:/Aletheia-build/desktop-guest-run-20261126/guest-evidence/raw-recovered-cli.json>) ·
[Frontend tests](<D:/Aletheia-build/desktop-guest-run-20261126/frontend-tests.log>) ·
[Standalone build](<D:/Aletheia-build/desktop-guest-run-20261126/desktop-build.log>)

Two optimized Windows x64 builds used separate Cargo target directories and
the same pinned source and tool inputs. Both executables have SHA-256
`af953a9256b609005bf2fb64ae4cc9602f270c3c8c74a6bc83d38e46a9d5efe9`.
The local build record fingerprints 124 source files and includes both logs
and executable checksums. The matching executable passed all four Windows
worker integration tests. Tauri produced unsigned MSI and NSIS installers
from that executable. The MSI database identifies Aletheia 0.2.0 and both
installer checksums were recorded. Installer runtime and signing checks
remain open.

**Acceptance** — Valid, malformed, and budget-limited fixtures produce clear
results. Faulted workers release resources, and the release checklist records
which hardening and signing checks ran.

## 3. Native decompiler and semantic validation

- [x] Define a versioned IR for bit widths, register and flag effects, memory,
  calls, branches, returns, unknown operations, and address provenance.
- [x] Lift a small Win64 integer subset from the existing decoder. Cover
  subregister writes, signed and unsigned conditions, and unsupported effects.
- [x] Lift Win64 unsigned division with register and memory divisors. Track
  both halves of the dividend, quotient and remainder writes, and undefined
  arithmetic flags. Emit `unsigned_divide` and its original instruction span.
  The MASM fixture matched 134 native quotient and remainder pairs at each
  of the four widths. The built CLI linked each division to its instruction
  and pseudocode, including `div32` with a memory divisor at `0x18000101e`.
  Unit tests checked the overlapping `AL` divisor, both divide errors, and
  the restriction of branch proofs to division that cannot fault.
- [x] Lift Win64 one-operand `mul` and `imul` at all four widths. Track both
  product halves, carry, and overflow. Propagate constant halves through
  comparisons and link pseudocode to the original multiplication.
  MASM fixtures matched 576 native products and their carry and overflow
  flags, including register overlap and memory factors. MSVC `/O2` fixtures
  for signed and unsigned division by ten matched 144 native returns,
  including signed minimum and unsigned maximum input values. The built CLI
  exposed `wide_multiply` and matched each checked pseudocode line to the
  corresponding disassembly address.
- [x] Lift and evaluate legacy Win64 `MOVSS` and `MOVSD` register copies and
  memory transfers. Preserve upper XMM bits on register copies, clear them
  on memory loads, and retain exact store widths and integer flags. Track
  positional scalar inputs and consistent XMM0 return widths through
  recovered paths. Render each scalar move with its source address.
  Two MASM exports matched 20 native returns and memory stores bit for bit.
  The interpreter checked 28 patterns, including infinities and NaN
  payloads. The release CLI linked all seven instructions and reproduced the
  previous integer fixture's IR, frame report, and pseudocode. All 198 core
  unit tests, 39 compiler fixture tests, and 30 desktop unit tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-moves-20261126/summary.json>) ·
  [Native fixture results](<E:/Aletheia-build/xmm-scalar-moves-20261126/fixture-native.json>)
- [x] Lift Win64 VEX `VMOVSS` and `VMOVSD` register merges, loads, and
  stores. Keep the low scalar and upper XMM sources distinct, clear upper
  YMM bits on register writes, and preserve source registers on stores.
  Track partial entry-argument evidence when a 64-bit read combines two
  registers. Both register opcodes and both destination alias cases matched
  hardware across 32 complete MASM records, including NaN payloads and
  unchanged MXCSR. The CLI verified 52 source links across six functions,
  including four MSVC `/O2 /arch:AVX` exports that recovered scalar return
  types and store arguments. All 28 native MSVC load and store cases,
  220 core tests, five CLI tests, 47 compiler fixtures, and 30 desktop tests
  passed.
  [CLI verification](<E:/Aletheia-build/avx-scalar-moves-20261126/summary.json>) ·
  [Compiler fixtures](<E:/Aletheia-build/avx-scalar-moves-20261126/compiler-fixtures.log>) ·
  [Core and CLI tests](<E:/Aletheia-build/avx-scalar-moves-20261126/core-cli-final.log>) ·
  [Native MSVC cases](<E:/Aletheia-build/avx-scalar-moves-20261126/native-compiler.json>)
- [x] Lift and evaluate legacy Win64 scalar add, subtract, multiply, and
  divide at both precisions with register and memory operands. Preserve
  upper XMM bits and integer flags, and include the rounding and exception
  effects of MXCSR in the evaluator and pseudocode. The software model
  matched the result bits and MXCSR for 74,048 native cases with masked
  exceptions. Eight Windows SEH cases matched the unmasked flags and
  destination write behavior. The release CLI verified all 76 source links
  in the eight fixture functions, recovered both scalar ABI signatures in
  a separate fixture, and reproduced the recorded scalar-call output.
  All 201 core unit tests, 41 compiler fixture tests, and 30 desktop unit
  tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-arithmetic-20261126/summary.json>) ·
  [Hardware differential](<E:/Aletheia-build/xmm-scalar-arithmetic-20261126/differential-summary.json>) ·
  [Windows SEH verification](<E:/Aletheia-build/xmm-scalar-arithmetic-20261126/trap-native.json>)
- [x] Lift and evaluate Win64 legacy COMI and UCOMI comparisons at both
  scalar precisions. Track the resulting flags through branches and
  SETcc byte writes. Keep unordered cases visible in pseudocode through
  the flags latched by the comparison. The software model matched 42,296
  comparisons on native relation and MXCSR status. Twenty-four Windows SEH
  cases matched the modeled exception behavior, including twelve traps that
  preserved the prior EFLAGS. Two MSVC `/O2` exports matched 162 native
  returns and recovered scalar inputs and 32-bit results. One export used
  SETcc to replace AL after clearing EAX. All 204 core unit tests, 42
  compiler fixture tests, and 30 desktop unit tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-compare-20261126/summary.json>) ·
  [Hardware differential](<E:/Aletheia-build/xmm-scalar-compare-20261126/differential-summary.json>) ·
  [Windows SEH verification](<E:/Aletheia-build/xmm-scalar-compare-20261126/trap-native.json>)
- [x] Lift Win64 AVX `VCOMISS`, `VCOMISD`, `VUCOMISS`, and `VUCOMISD`,
  and model `VLDMXCSR` and `VSTMXCSR`. The eight register and memory forms
  matched 624 native cases for flags, branch outcomes, and MXCSR status with
  exceptions masked. The CLI checked 223 source links across the eight
  MASM exports and two MSVC `/O2 /arch:AVX` functions. Both compiler
  functions recovered their scalar argument types. A core regression covers
  the two- and three-byte VEX prefixes and leaves `VEX.L=1` and EVEX
  comparisons unresolved.
  [CLI verification](<E:/Aletheia-build/avx-scalar-comparison-20261126/summary.json>) ·
  [Compiler fixtures](<E:/Aletheia-build/avx-scalar-comparison-20261126/compiler-fixtures-final.log>) ·
  [Core and CLI tests](<E:/Aletheia-build/avx-scalar-comparison-20261126/core-and-cli.log>)
- [x] Lift and evaluate the 14 legacy Win64 scalar conversion forms with
  register and memory operands, including signed integer widths of 32 and
  64 bits. Distinguish MXCSR rounding from truncation, report masked invalid
  results at the destination width, and keep the upper XMM bits on scalar
  writes. Lift the XMM self-XOR setup used by compiled casts. The software
  model matched 91,456 native result and MXCSR checks. Fourteen Windows SEH
  cases matched, with ten traps withholding the output write.
  The full interpreter matched 1,726 MASM conversion and MXCSR cases and
  146 MSVC `/O2` results. The release CLI verified all 119 assembly fixture
  source links and recovered the argument and result registers for all four
  optimized C casts. All 207 core unit tests, 43 compiler fixture tests, and
  30 desktop unit tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-conversions-20261126/summary.json>) ·
  [Hardware differential](<E:/Aletheia-build/xmm-scalar-conversions-20261126/differential-summary.json>) ·
  [Windows SEH verification](<E:/Aletheia-build/xmm-scalar-conversions-20261126/trap-native.json>)
- [x] Lift and evaluate Win64 scalar square root, minimum, and maximum at
  both precisions. Preserve the destination's upper lane and model MXCSR
  status, invalid operands, and second-operand selection for ties and NaNs.
  Recover scalar arguments forwarded by a legacy whole-register XMM copy.
  The software model matched 219,936 hardware result and MXCSR checks.
  Thirty-six Windows SEH cases matched the modeled exceptions, including
  22 traps that withheld the output write. The full interpreter matched
  746 MASM cases. The release CLI verified all 55 assembly fixture links
  and recovered the scalar signatures of four MSVC `/O2` functions.
  Those functions matched 364 native results. The packed register copies
  matched 144 native results across 12 encodings. All 210 core unit tests,
  44 compiler fixture tests, and 30 desktop unit tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-selection-20261126/summary.json>) ·
  [Hardware differential](<E:/Aletheia-build/xmm-scalar-selection-20261126/differential-summary.json>) ·
  [Windows SEH verification](<E:/Aletheia-build/xmm-scalar-selection-20261126/trap-native.json>)
- [x] Lift Win64 VEX scalar add, subtract, multiply, divide, minimum,
  maximum, and square root at both precisions. Retain explicit sources,
  merge the remaining XMM bits, clear the upper YMM half on success, and
  apply MXCSR before the destination write. Lift the identical-source
  `VXORPS`, `VXORPD`, and `VPXOR` setup idioms. The evaluator matched 2,296
  hardware records across all 28 register and memory forms. Eight native
  SEH traps matched the modeled exception masks, preserved the prior XMM
  destination, and withheld the result store. The CLI verified 420 source
  links across the MASM fixtures and recovered scalar signatures from three
  MSVC `/O2 /arch:AVX` functions. The compiler fixtures also passed 21 native
  result checks. All 223 core, five CLI, 48 compiler fixture, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/avx-scalar-arithmetic-20261126/summary.json>) ·
  [Native SEH](<E:/Aletheia-build/avx-scalar-arithmetic-20261126/native-traps.json>) ·
  [Modeled exceptions](<E:/Aletheia-build/avx-scalar-arithmetic-20261126/model-traps.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/avx-scalar-arithmetic-20261126/compiler-fixtures-final.log>)
- [x] Lift the memory load and store forms of legacy `MOVAPS`, `MOVAPD`,
  `MOVDQA`, `MOVUPS`, `MOVUPD`, and `MOVDQU`. Model the full 16-byte
  transfer, alignment, permissions, and neighboring bytes. Retain the
  width for stack spills and invalidate overlapping scalar evidence.
  An optimized MSVC spill and the two copy exports matched 180 native
  results, including modeled accesses spanning adjacent mappings.
  Eighteen native alignment and page cases passed, including 12 faults
  that left the destination unchanged. All 24 MASM cases matched the
  interpreter. The release CLI verified the six load/store pairs and
  the MSVC stack spill and reload. All 213 core unit tests, 45 compiler
  fixture tests, and 30 desktop unit tests passed. The core suite ran on
  NTFS because the report publisher then required hard links.
  [CLI verification](<E:/Aletheia-build/xmm-packed-memory-20261126/summary.json>) ·
  [Native alignment and page tests](<E:/Aletheia-build/xmm-packed-memory-20261126/native-faults.json>)
- [x] Lift the VEX `VMOVAPS`, `VMOVAPD`, `VMOVDQA`, `VMOVUPS`, `VMOVUPD`,
  and `VMOVDQU` register, load, and store forms at 128 and 256 bits. Model
  the shared XMM/YMM state, `VZEROUPPER`, and `VZEROALL`. Check the entire
  memory operand before a store, retain the width in stack slots, and
  preserve unknown bytes through spills. The interpreter matched 112
  native result buffers. Three native alignment and page faults preserved
  the destination bytes at the faulting instruction. The CLI verified
  170 source links across 14 assembly functions and analyzed two distinct
  MSVC `/O2 /arch:AVX` copy routines. All 33 native compiler copy cases,
  217 core tests, five CLI tests, 46 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/avx-packed-moves-20261126/summary.json>) ·
  [Native memory tests](<E:/Aletheia-build/avx-packed-moves-20261126/native-faults.json>) ·
  [Compiler fixtures](<E:/Aletheia-build/avx-packed-moves-20261126/compiler-fixtures.log>) ·
  [Core and CLI tests](<E:/Aletheia-build/avx-packed-moves-20261126/core-cli.log>)
- [x] Lift packed Win64 VEX add, subtract, multiply, divide, minimum,
  maximum, and square root for `PS` and `PD` at 128 and 256 bits. Read the
  full operand across adjacent modeled mappings. Combine MXCSR flags
  across lanes and commit the result only after exception checks. All 56
  register and memory forms matched 10,752 complete native records. The
  evaluator matched 44 additional MXCSR cases, including 34 Windows traps
  that preserved the prior XMM value and withheld the output store. The CLI
  verified 860 assembly source links and analyzed three optimized MSVC
  functions, which passed 24 native result checks. All 225 core tests, five
  CLI tests, 49 compiler fixtures, and 30 desktop tests passed.
  [CLI verification](<E:/Aletheia-build/avx-packed-arithmetic-20261126/summary.json>) ·
  [Compiler fixtures](<E:/Aletheia-build/avx-packed-arithmetic-20261126/compiler-fixtures.log>) ·
  [Core and CLI tests](<E:/Aletheia-build/avx-packed-arithmetic-20261126/core-cli.log>) ·
  [Native traps](<E:/Aletheia-build/avx-packed-arithmetic-20261126/native-traps.json>) ·
  [Modeled exceptions](<E:/Aletheia-build/avx-packed-arithmetic-20261126/model-traps.log>)
- [x] Lift and evaluate Win64 VEX FMA3 at both scalar precisions and both
  packed widths. Cover all three operand orders, sign and alternating-lane
  variants, and register and memory operands. Preserve exact products until
  final MXCSR rounding, retain the selected NaN payload, and commit the
  destination only after exception checks. All 192 forms matched 24,576
  native result and MXCSR records. The evaluator also matched 8,192
  arithmetic boundary cases and 40 Windows exception cases, including
  26 traps that preserved the prior XMM value and withheld the output store.
  The CLI verified 2,976 assembly source links and analyzed three optimized
  MSVC exports, recovering both scalar signatures. The compiled exports
  passed 16 native result checks.
  All 226 core tests, five CLI tests, 50 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/fma3-20261126/summary.json>) ·
  [Compiler fixtures](<E:/Aletheia-build/fma3-20261126/compiler-fixtures.log>) ·
  [Core and CLI tests](<E:/Aletheia-build/fma3-20261126/core-cli.log>) ·
  [Desktop tests](<E:/Aletheia-build/fma3-20261126/desktop.log>) ·
  [Modeled boundary and exception results](<E:/Aletheia-build/fma3-20261126/model-native.log>)
- [x] Lift, evaluate, and render EVEX binary32 and binary64 FMA3. Cover
  scalar and 128-, 256-, and 512-bit packed operands, all three operand
  orders, the packed alternating variants, writemask merge and zeroing,
  memory broadcasts, and all four embedded rounding modes with SAE.
  Verify that masked-off memory lanes suppress reads, scalar operations
  preserve the rest of XMM, and vector writes clear bits above the
  encoded length. GNU as and the MSVC linker produced 1,836 forms with
  matching IR and pseudocode source links. The evaluator matched 14,688
  full destination and MXCSR cases, including 62,556 active lane
  results captured using native VEX FMA3 arithmetic. The production
  CLI verified four optimized MSVC AVX-512 intrinsic exports. All 311
  workspace tests and 57 compiler and assembler tests passed. Clippy
  passed with warnings denied. Direct AVX-512 hardware qualification
  remains open.
  [Matrix verification](<D:/Aletheia-build/evex-fma3-20261126/parity.log>) ·
  [CLI verification](<D:/Aletheia-build/evex-fma3-20261126/cli-verification.json>) ·
  [Workspace tests](<D:/Aletheia-build/evex-fma3-20261126/workspace.log>) ·
  [Compiler and assembler tests](<D:/Aletheia-build/evex-fma3-20261126/compiler-and-assembler.log>) ·
  [Workspace Clippy](<D:/Aletheia-build/evex-fma3-20261126/clippy.log>)
- [x] Lift legacy and VEX Win64 floating-point mask comparisons. Cover all
  448 scalar and packed register and memory forms across the eight legacy
  and 32 VEX predicates. Preserve the predicate, scalar merge source,
  destination lane behavior, and aligned or unaligned memory form in
  pseudocode. Recover scalar inputs and keep mask returns unresolved.
  The evaluator matched 32,256 native records for destination bits,
  ZF, CF, PF, and MXCSR.
  The evaluator matched 264 additional MXCSR cases, including 124 Windows
  traps that preserved the prior XMM value and withheld the output write.
  It also matched all 24 native alignment cases, including six faults.
  The CLI verified 6,880 assembly source links and analyzed three
  optimized MSVC exports, which matched 24 native result checks.
  All 228 core tests, five CLI tests, 51 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/fp-masks-20261126/summary.json>) ·
  [Core and CLI tests](<E:/Aletheia-build/fp-masks-20261126/core-cli.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/fp-masks-20261126/compiler-fixtures.log>) ·
  [Desktop tests](<E:/Aletheia-build/fp-masks-20261126/desktop-retry.log>) ·
  [Compiled MSVC result checks](<E:/Aletheia-build/fp-masks-20261126/compiler-native.log>) ·
  [Native masked comparisons](<E:/Aletheia-build/fp-masks-20261126/native-masks-independent.json>) ·
  [Modeled alignment and exception results](<E:/Aletheia-build/fp-masks-20261126/model-native.log>)
- [x] Lift legacy SSE2 and VEX packed conversions among signed 32-bit
  integers, single precision, and double precision. Cover all 48 register
  and memory forms, including rounding and truncation. Keep the actual
  eight-, 16-, or 32-byte read width and show where the result is zero
  extended. The evaluator matched 24,576 native records for destination
  bits, ZF, CF, PF, and MXCSR. It also matched 1,980 MXCSR cases with
  702 observed Windows traps and 96 alignment cases with 18 faults.
  The CLI verified 696 assembly source links and an eight-byte packed
  stack read. Four optimized MSVC functions matched 32 native results.
  All 229 core tests, five CLI tests, 52 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/packed-conversions-20261126/summary.json>) ·
  [Core and CLI tests](<E:/Aletheia-build/packed-conversions-20261126/core-cli.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/packed-conversions-20261126/compiler-fixtures.log>) ·
  [Desktop tests](<E:/Aletheia-build/packed-conversions-20261126/desktop.log>) ·
  [Stack read verification](<E:/Aletheia-build/packed-conversions-20261126/stack-source.json>) ·
  [Compiled MSVC result checks](<E:/Aletheia-build/packed-conversions-20261126/compiler-native.log>) ·
  [Modeled alignment and exception results](<E:/Aletheia-build/packed-conversions-20261126/model-native.log>)
- [x] Lift and evaluate all 36 canonical F16C register and memory forms.
  Widen finite half-precision lanes exactly and model explicit rounding or MXCSR
  rounding when narrowing. Keep the 8- or 16-byte memory width in the IR,
  pseudocode, and stack evidence. Check the whole narrowing destination
  before committing a result or delivering a floating-point trap.
  The evaluator matched 71,680 native fixture records, including every
  binary16 value on each of the four widening forms. It matched 17,408
  additional MXCSR records, including 6,178 hardware traps, and 12
  destination-fault priority records. The CLI verified 538 assembly source
  links and a source-linked eight-byte stack store and reload. Four
  optimized MSVC functions matched 32 native results.
  All 230 core tests, five CLI tests, 53 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/f16c-20261126/summary.json>) ·
  [Core and CLI tests](<E:/Aletheia-build/f16c-20261126/core-cli.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/f16c-20261126/compiler-fixtures.log>) ·
  [Desktop tests](<E:/Aletheia-build/f16c-20261126/desktop.log>) ·
  [Native rounding oracle](<E:/Aletheia-build/f16c-20261126/native-rounding-oracle.log>) ·
  [Modeled exception and fault results](<E:/Aletheia-build/f16c-20261126/model-native.log>) ·
  [Stack evidence](<E:/Aletheia-build/f16c-20261126/stack-source.json>) ·
  [Compiled MSVC result checks](<E:/Aletheia-build/f16c-20261126/compiler-native.log>)
- [x] Lift all 20 legacy SSE and VEX reciprocal and reciprocal-square-root
  estimate forms. Preserve scalar merge, upper-lane behavior, and memory
  operand width and alignment in pseudocode. Resolve portable special cases
  and report processor-dependent lanes explicitly. Expose an opt-in x86-64
  host evaluator for concrete comparisons.
  The evaluator matched 28,840 native result, flags, and MXCSR records.
  An optimized host harness matched 10,240 more vectors. A dense native
  boundary probe covered 81,930 reciprocal inputs, and all 10,240 above
  the portable flush bound produced zero. All 40 alignment cases matched,
  including six legacy packed faults. The CLI verified 294 assembly
  source links, a scalar float signature, and a 16-byte packed stack read.
  Four optimized MSVC exports matched 32 native results.
  All 231 core tests, five CLI tests, 54 compiler fixtures, and 30 desktop
  tests passed.
  [CLI verification](<E:/Aletheia-build/float-estimates-20261126/summary.json>) ·
  [Core and CLI tests](<E:/Aletheia-build/float-estimates-20261126/core-cli.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/float-estimates-20261126/compiler-fixtures.log>) ·
  [Desktop tests](<E:/Aletheia-build/float-estimates-20261126/desktop.log>) ·
  [Native estimate oracle](<E:/Aletheia-build/float-estimates-20261126/native-estimate-oracle.log>) ·
  [Optimized host comparison](<E:/Aletheia-build/float-estimates-20261126/optimized-host.log>) ·
  [Flush boundary](<E:/Aletheia-build/float-estimates-20261126/native-flush-boundary.json>) ·
  [Modeled alignment](<E:/Aletheia-build/float-estimates-20261126/model-alignment.log>) ·
  [Scalar signature](<E:/Aletheia-build/float-estimates-20261126/scalar_estimate.json>) ·
  [Packed stack read](<E:/Aletheia-build/float-estimates-20261126/stack_estimate.json>) ·
  [Compiled MSVC result checks](<E:/Aletheia-build/float-estimates-20261126/compiler-native.log>)
- [x] Lift the 56 canonical EVEX scalar unsigned conversion forms for
  XMM0–XMM15, covering 32- and 64-bit integers, binary32 and binary64,
  register and memory operands, embedded rounding, and SAE. Preserve
  destination lanes and register width in the IR and pseudocode. Check
  unsigned range after rounding and write all ones for masked invalid
  integer results. The evaluator matched Berkeley SoftFloat on 14,336
  fixture records with 1,262 modeled traps. Four optimized MSVC functions
  matched another 1,024 modeled records. The CLI verified 960 assembly
  source links and checked the exact u32-to-binary64 rounding encodings.
  The integration oracle matched 45,440 records and 4,010 modeled traps.
  All 232 core tests, five CLI tests, 55 compiler fixtures, and 30 desktop
  tests passed.
  AVX-512 execution remains unverified on the AVX2 qualification host.
  [CLI verification](<E:/Aletheia-build/unsigned-scalar-20261126/summary.json>) ·
  [Core and CLI tests](<E:/Aletheia-build/unsigned-scalar-20261126/core-cli.log>) ·
  [Compiler fixtures](<E:/Aletheia-build/unsigned-scalar-20261126/compiler-fixtures.log>) ·
  [Desktop tests](<E:/Aletheia-build/unsigned-scalar-20261126/desktop.log>) ·
  [SoftFloat comparisons](<E:/Aletheia-build/unsigned-scalar-20261126/model-softfloat.log>) ·
  [SoftFloat reference revision](<E:/Aletheia-build/unsigned-scalar-20261126/softfloat-revision.txt>)
- [x] Lift all 12 EVEX packed unsigned conversion families at vector lengths
  of 128, 256, and 512 bits. Model all 32 vector registers, eight opmask
  registers, and 20 `KMOV` operand forms. Preserve merge and zero masks,
  masked memory fault suppression, broadcast, embedded rounding, SAE,
  and upper-bit clearing in evaluation and pseudocode.
  The assembler fixture matched 22,032 software-reference cases across
  140 canonical forms and two edge encodings. An independent model check
  composed Berkeley SoftFloat lane results into 27,072 packed records,
  including 5,326 modeled traps and 6,912 sparse memory mappings. The CLI
  verified 166 exports and 332 pseudocode source links. All 291 workspace
  tests and all 56 separately run compiler and assembler fixtures passed.
  Workspace Clippy passed with warnings denied. Native AVX-512 execution
  remains unverified on the AVX2 host.
  [CLI verification](<E:/Aletheia-build/evex-fixtures-20261126/cli-verification.json>) ·
  [Assembler fixture](<E:/Aletheia-build/evex-fixtures-20261126/masm.log>) ·
  [SoftFloat comparisons](<E:/Aletheia-build/evex-fixtures-20261126/model-softfloat.log>) ·
  [Workspace tests](<E:/Aletheia-build/evex-fixtures-20261126/workspace.log>) ·
  [Compiler and assembler qualification](<E:/Aletheia-build/evex-fixtures-20261126/compiler-and-assembler.log>) ·
  [Workspace Clippy](<E:/Aletheia-build/evex-fixtures-20261126/clippy.log>)
- [x] Record proven Win64 floating-point register duplication at call sites.
  Trace 32- and 64-bit `MOVD` and `MOVQ` bit copies through register aliases
  and all recovered incoming paths. Report the corresponding XMM/GPR pair
  and transfer addresses for direct and IAT calls. Lift VEX scalar width
  conversion with the encoded merge source so promoted `float` values can
  be followed in optimized callers. Native MSVC and MASM fixtures passed
  162 source-derived oracle cases, including `/Od`, `/O2`, and AVX2 builds.
  The CLI verified 38 entry reports and 58 pairs, including named `float`,
  promoted `double`, register copies, and branch joins. Fixed-argument,
  mismatched-register, clobber, and divergent-branch controls produced no
  duplicate evidence. All 300 workspace tests and 56 separately run
  compiler and assembler tests passed. Clippy passed with warnings denied.
  EVEX bit moves have software coverage and remain unverified on AVX-512
  hardware.
  [Compiler oracle](<D:/Aletheia-build/win64-variadic-fixtures-20261126/oracle-results.json>) ·
  [CLI verification](<D:/Aletheia-build/win64-variadic-fixtures-20261126/aletheia-cli-results.json>) ·
  [Test summary](<D:/Aletheia-build/win64-variadic-fixtures-20261126/summary.json>)
- [x] Lift EVEX FP16 conversions between binary16 and signed or unsigned
  integers. Cover scalar 32- and 64-bit integers and packed 16-, 32-, and
  64-bit integers across the encoded vector lengths. Preserve scalar
  merge lanes, exact memory widths, packed masks and broadcasts, upper-bit
  clearing, rounding, truncation, and SAE in the evaluator and pseudocode.
  Independently assembled bytes verified 330 forms across 66 decoder codes.
  The production CLI lifted the full 330-form byte stream.
  The PE fixture passed 80,040 software cases across 276 exports, and the
  CLI verified all 276 exports and 552 pseudocode source links. The software
  model matched Berkeley SoftFloat on 2,228,224 packed lanes and 1,179,648
  scalar conversions. All 302 workspace tests and 57 separately run
  compiler and assembler tests passed. Clippy passed with warnings denied.
  Native AVX-512 FP16 execution remains unverified on the AVX2 host.
  [Decoder verification](<D:/Aletheia-build/fp16-decode-supplement-20261126/decoder-results.json>) ·
  [330-form CLI lift](<D:/Aletheia-build/fp16-integer-qualification-20261126/supplement-verification.json>) ·
  [CLI verification](<D:/Aletheia-build/fp16-integer-qualification-20261126/cli-verification.json>) ·
  [SoftFloat comparison](<D:/Aletheia-build/fp16-integer-qualification-20261126/model-softfloat.log>) ·
  [SoftFloat reference revision](<D:/Aletheia-build/fp16-integer-qualification-20261126/softfloat-revision.txt>) ·
  [Workspace tests](<D:/Aletheia-build/fp16-integer-qualification-20261126/workspace.log>) ·
  [Compiler and assembler qualification](<D:/Aletheia-build/fp16-integer-qualification-20261126/compiler-and-assembler.log>) ·
  [Workspace Clippy](<D:/Aletheia-build/fp16-integer-qualification-20261126/clippy.log>)
- [x] Implement a bounded concrete interpreter for that subset. Compare
  returns, branch outcomes, and modeled memory with known-source x64 fixtures
  built by MSVC at multiple optimization levels.
- [x] Recover integer arguments and stack slots. Combine ABI rules, decoded
  stack adjustments, and available unwind evidence for stack allocations,
  frame registers, and saves. Preserve uncertainty where evidence conflicts.
- [x] Add SSA/dataflow, safe expression propagation, and if/else and loop
  structuring. Keep original instruction links and explicit unresolved edges.
- [x] Recover bounded Win64 jump-table switches and preserve their case targets,
  default guard, and file-byte provenance through the workbench.
- [x] Recover nested jump tables, including shared table-base registers and
  bounds branches that jump to the dispatch and fall through to the default.
- [x] Recover two-stage switches where a bounded selector is remapped by a
  byte or word table before indexing the jump table. Preserve both byte ranges.
- [x] Recover single-target Win64 indirect jumps and calls from agreeing
  register definitions or read-only pointer slots. Preserve the encoded
  operand and recheck proof after extending traversal.
- [x] Recover single-target Win64 calls and jumps through register-based and
  indexed read-only pointer chains. Retain all definitions and slot bytes.
  Both new MASM exports matched six native inputs. The built CLI verified the
  original memory operands, both file-backed slots, the jump successor, and
  the call's first-argument and return-width evidence. Negative cases left
  targets unresolved for a writable or loader-owned upstream slot and an
  index defined by only a partial-register write.
- [x] Recover Win64 argument layouts from corroborated fixed-offset accesses.
  Keep gaps, conflicting widths, and each supporting instruction visible.
- [x] Recover indexed argument elements from observed widths and explicit
  strides. Preserve the address calculation and leave element count unknown.
- [x] Recover nested pointer layouts and indexed child accesses from fixed-offset
  pointer loads. Keep distinct loads of the same field separate.
- [x] Recover stack-local objects through verified frame-relative bases. Keep
  neighboring stack slots and reserved frame ranges separate.
- [x] Import compound argument layouts from matching local Win64 PDBs in the
  native CLI. Link declared fields to independently observed accesses.
- [x] Import fixed array shapes from matching Win64 PDBs and corroborate
  aligned fixed and matching indexed accesses in the CLI and PDB Types pane.
  The MSVC `/O2` fixture reported four 4-byte elements and a nested array with
  two 12-byte rows. A function that uses only an indexed operand still linked
  the field. An overlapping declaration blocked indexed corroboration, and a
  byte read within a four-byte element stayed unlinked. The frontend test
  opened the indexed operand in Assembly at its decoded address.
- [x] Import declared bitfield ranges and corroborate exact accesses to their
  shared storage. The matched MSVC `/O2` PDB reported three fields in one
  four-byte unit and linked `mov eax,[rcx]` at `0x180001010` once. A byte
  read and conflicting bit ranges did not link to the storage unit. The
  CLI verified the source address, and the frontend test opened it in Assembly.
  All 30 MSVC integration tests and ten offline workbench checks passed.
  Evidence is in `E:/Aletheia-build/pdb-bitfields-20261126-35248/`.
- [x] Import fixed C++ base-class offsets from matched Win64 PDBs and display
  them alongside derived members. The MSVC `/O2` fixture reported bases at
  `0x0` and `0x8` and its own field at `0xc`. The CLI linked the derived field
  to the `mov r8d,[rcx+0xc]` at `0x180001000` seen in MSVC disassembly. The
  overlap regression suppressed that link when the declared base range
  covered the field. A virtual-base record kept the derived declaration
  visible with an incomplete layout. All 31 MSVC integration tests and ten
  offline workbench checks passed, including the Types pane rendering test.
  The Rust test profile disabled Rust debug information after an MSVC linker
  error. The C++ fixture retained its full PDB.
  [CLI report](E:/Aletheia-build/pdb-inheritance-20261126/fixed-bases.json) · [MSVC disassembly](E:/Aletheia-build/pdb-inheritance-20261126/msvc-dumpbin.log) · [Workbench checks](E:/Aletheia-build/pdb-inheritance-20261126/workbench-checks.json)
- [x] Show matched PDB enum declarations and exact values in the CLI and
  desktop Types pane. The MSVC `/O2` fixture preserved the signed 64-bit
  minimum, `9007199254740993`, and both names for the unsigned 64-bit
  maximum. MSVC encoded the unsigned maximum with a signed one-byte leaf,
  and Clang 18.1.8 encoded negative values as unsigned bit patterns. The
  declared width and signedness recovered the same values from both PDBs.
  Two fields and the indexed enum array linked to their decoded operands.
  An enum return preserved the first argument's Win64 ABI slot. Malformed
  value lists preserved available widths and reported unavailable values.
  All 32 MSVC integration tests and ten offline workbench checks passed.
  [Compiler comparison](E:/Aletheia-build/pdb-enums-20261126/compiler-verification.json) · [CLI report](E:/Aletheia-build/pdb-enums-20261126/read_enum_record.json) · [Workbench checks](E:/Aletheia-build/pdb-enums-20261126/final-workbench-checks.json)
- [x] Expand embedded by-value records from matched Win64 PDBs. The CLI
  linked nested members at argument offsets `0xa`, `0xc`, and `0x18` in
  the MSVC and Clang `/O2` fixtures. Repeated instances retained separate
  links and shared one enum declaration. Union alternatives stayed
  unlinked, and the overlap regression removed prior nested links.
  The Windows AppContainer worker returned the nested offsets and original
  instruction links. The Types pane regression opened the linked operand
  in Assembly. All 33 MSVC integration tests and ten offline workbench
  checks passed.
  [Compiler comparison](E:/Aletheia-build/pdb-embedded-20261126/compiler-verification.json) · [Worker response](E:/Aletheia-build/pdb-embedded-20261126/worker-response.json) · [Workbench checks](E:/Aletheia-build/pdb-embedded-20261126/workbench-checks.json)
- [x] Link indexed operands to arrays inside by-value records. MSVC and
  Clang `/O2` fixtures both linked four-byte accesses at argument offsets
  `0xc` and `0x28` with stride four. Accesses through a union or a pointer
  load and accesses with a mismatched width or stride retained their raw
  operand evidence. A sibling overlapping a later element removed the
  typed link even though the array start was unique. The Types pane
  regression opened the nested indexed operand in Assembly. The Windows
  AppContainer worker returned the same instruction addresses as the CLI.
  All ten offline workbench checks and three parallel runs of all 34 MSVC
  integration tests passed after adding a per-process sequence to fixture
  directory names.
  [Compiler comparison](E:/Aletheia-build/pdb-nested-arrays-20261126/compiler-verification.json) · [Worker response](E:/Aletheia-build/pdb-nested-arrays-20261126/worker-response.json) · [Workbench checks](E:/Aletheia-build/pdb-nested-arrays-20261126/final-workbench-checks.json)
- [x] Propagate observed integer-register inputs across local direct calls.
  Link caller definitions and callee reads. Preserve analyst signatures.
- [x] Link local direct calls to the observed accumulator width and the
  callee's contributing writes and returns. Carry that width to the caller's
  inferred result when the call definition reaches its returns.
- [x] Link observed incoming Win64 stack-argument reads to the caller's
  outgoing stack slot and its reaching store. Preserve uncertain values.
- [x] Extend call-site analysis to bounded local direct call chains.
  Preserve register forwarding, stack evidence at each site, and accumulator
  provenance through wrappers. Stop propagation at recursive edges.
- [x] Trace legacy Win64 scalar arguments and results across resolved local
  calls. Link confirmed positional XMM reads to unchanged inputs, copies from
  another register, memory loads, and prior call results. Keep conflicting
  origins merged and require agreement across returns before assigning a
  wrapper result width. The MASM fixtures matched 60 native float results
  and 30 native double returns. The CLI followed a double through two
  wrappers and withheld its width where a branch bypassed the defining call.
  All 199 core unit tests, 40 compiler fixture tests, and 30 desktop unit
  tests passed.
  [CLI verification](<E:/Aletheia-build/xmm-scalar-calls-20261126/summary.json>) ·
  [Double wrapper report](<E:/Aletheia-build/xmm-scalar-calls-20261126/nested_double.json>)
- [x] Decode MSVC x64 C SEH scope tables after identifying the runtime
  handler. Validate the protected range and targets before emitting typed
  filter, landing, and cleanup references.
- [x] Show validated C SEH ranges in native pseudocode. The `__try` outline
  records each half-open range and its scope record. `__except` and
  `__finally` record the validated filter, landing pad, and cleanup targets.
  The compiler-backed `win64_c_seh_regions_match_msvc` test verified all
  outline rows and source addresses under `/Od` and `/O2`, checked 24 native
  observations on the known-source fixtures, and verified that malformed
  metadata suppresses the outline while preserving the ordinary block graph.
  The Windows workbench selected Assembly at `0x18000100d` from the
  protected start and opened the cleanup funclet at `0x1800010a0` from
  References. The default CLI report included the same scopes and mappings.
  [Win64 integer IR](native-analysis.md#win64-integer-ir)
- [x] Decode MSVC x64 FH3 and FH4 exception-state maps, try blocks, catch
  funclets, and unwind actions. Validate state links and target bytes before
  emitting C++ catch and cleanup references.
- [x] Run differential tests for lifting and separate tests for structured
  output. Keep representative readable-output snapshots.
- [x] Report per-function goto and unresolved-transfer counts from the native
  renderer in CLI output and the workbench. The matched Ghidra 12.1.2
  comparison found 18 Aletheia gotos and two unresolved switch defaults in
  `nested_switch`, versus zero Ghidra gotos. The other three Win64 functions
  had zero gotos in both engines. The eight-instruction nested-switch report
  retained the instruction-limit stop with its counts. At the full budget,
  all four Aletheia pseudocode hashes matched the previous rendering.
  All 192 core, 30 desktop, 87 frontend, and 21 Python tests passed. Frontend
  lint and the production build passed.
  [Matched reports](<E:/Aletheia-build/control-flow-metrics-20261126/summary.json>) ·
  [Comparison method](../tools/ghidra_export/README.md#compare-function-source-links)
- [x] Render nested guarded switches with terminal case bodies in place.
  The optimized `nested_switch` fixture went from 18 gotos to zero, matching
  Ghidra's count. All 94 decoded instructions have source links, including
  both guard branches and both dispatches. The two unresolved switch defaults
  are reported explicitly. The eight-instruction run retains its budget stop
  and label-based fallback. Recompiling the rendered body with fixture-specific
  register and memory helpers matched 400 returns and memory writes against
  the original DLL. All 193 core, 30 desktop, and 34 MSVC fixture tests passed.
  [Matched reports](<E:/Aletheia-build/terminal-switches-20261126/comparison.json>) ·
  [Recompile results](<E:/Aletheia-build/terminal-switches-20261126/recompile.json>)
- [x] Render conditional `break` and `continue` for single-entry loop bodies.
  The pre-tested, guarded post-tested, and separate-step MASM loops went from
  four, three, and four gotos to zero. Ghidra emitted zero on the same three
  entries. All 33 decoded instructions retained source links, and the CLI
  emitted identical disassembly and IR before and after the rendering change.
  The IR evaluator and the recompiled pseudocode each matched 918 returns
  from the original DLL. The renderer keeps explicit transfers when a branch
  skips the post-test condition or enters the body from outside the loop.
  All 194 core, 30 desktop, and 35 compiler fixture tests passed.
  [Matched reports](<E:/Aletheia-build/loop-controls-20261126/comparison.json>) ·
  [Recompile results](<E:/Aletheia-build/loop-controls-20261126/summary.json>)
- [x] Render single-entry short-circuit branch chains as `&&` and `||`.
  Three Win64 functions went from seven gotos to zero, matching Ghidra's
  count on the same entries. The CLI kept all 26 instruction links and
  emitted identical disassembly and IR. The recompiled pseudocode matched
  240 returns across terminal, fall-through, and else arms. The guarded
  memory comparison performed one read on each admitted path and zero
  reads on six null-pointer inputs that short-circuited. A separate entry
  into a later clause keeps the explicit branch form. The four-instruction
  run retained its instruction-limit diagnostic and unresolved transfers.
  All 195 core, 30 desktop, and 36 compiler fixture tests passed.
  [Matched reports](<E:/Aletheia-build/short-circuit-20261126/comparison.json>) ·
  [Recompile results](<E:/Aletheia-build/short-circuit-20261126/summary.json>) ·
  [Fall-through and else arms](<E:/Aletheia-build/short-circuit-20261126/arm_forms.json>)
- [x] Structure guarded switches with a common continuation inside pre-tested
  loops. Two Win64 layouts went from nine gotos each to zero, matching
  Ghidra on both entries. The reversed layout placed the real default before
  dispatch and let its last case fall through to the latch. The CLI preserved
  all 44 instruction links and emitted identical disassembly and IR. The
  recompiled pseudocode matched 500 native returns and made 598 table reads,
  all on in-range selectors. A static split-join variant kept its table and
  explicit case jump to the latch. All 195 core, 30 desktop, and 37 compiler
  fixture tests passed.
  [Matched report](<E:/Aletheia-build/switches-inside-loops-20261126/comparison.json>) ·
  [Reversed guard](<E:/Aletheia-build/switches-inside-loops-20261126/reversed/comparison.json>) ·
  [Recompile results](<E:/Aletheia-build/switches-inside-loops-20261126/summary.json>)
- [x] Report irreducible flow with clickable entry and predecessor addresses
  and retain explicit transfers across the affected regions. The release CLI
  reported two entries into each seven-instruction MASM region, including
  one region nested under a single-entry loop. Both fixture functions kept
  their explicit pseudocode and matched 208 native returns in the IR model.
  The 1,702-instruction static stress fixture reached the cycle-analysis work
  limit. The previously structured switch-in-loop fixture retained its exact
  pseudocode and transfer counts. All 195 core, 30 desktop, 38 compiler fixture,
  and 87 frontend tests passed, along with frontend lint and production build.
  [CLI verification](<E:/Aletheia-build/irreducible-flow-20261126/summary.json>) ·
  [Nested region](<E:/Aletheia-build/irreducible-flow-20261126/nested_two_entry_cycle.json>)

The Win64 static API and CLI expose IR schema 1. Each operation carries its
VA, RVA, and decoded length. The integer lifter preserves register slices,
flag changes, memory widths, and direct and unresolved control-flow evidence.
Unit tests cover undefined flags, high-byte and 32-bit writes, signed and
unsigned branch edges, cancellation, and limits on model memory and steps.

The known-source C fixture was built with MSVC 19.44 at `/Od` and `/O2`.
Each build matched the interpreter on 42 inputs across signed and unsigned
branch paths, loop counts, return values, and three written memory words. The
only native code executed by this test came from the C fixture it compiled.

The same static analysis exposes `win64_frame`. Both MSVC fixtures recover
argument registers `RCX`, `RDX`, and `R8`. The `/Od` prologue matches its recorded
24-byte allocation. The `/O2` build uses a register home slot and has no unwind
record. A dedicated x64 fixture verifies frame-register establishment, two
nonvolatile saves, a local, the return slot, a register home slot, and the
fifth argument's stack slot. Tests retain uncertainty through register and
stack joins, reject conflicting unwind bytes, and reject metadata truncated at
the section boundary. Chained and newer unwind formats produce diagnostics.

The Win64 desktop worker and the default static CLI now render pseudocode
from the native IR. Register and flag definitions use phis at control-flow
joins. Width-safe constants and stable register comparisons can propagate into
the rendered expression. The emitter keeps a mapped line for each instruction,
including folded branches. It retains labels for alternate entries and emits
diagnostics or unresolved targets for unmodeled continuations. The native
rendering snapshot and both MSVC builds verify if/else, loops, and exact source
links. The MSVC builds show inferred register arguments and stack accesses.

The Windows desktop walkthrough opened the `/O2` fixture through the native
picker and showed inferred parameters, a stack slot, an if/else, and a guarded
loop. The if and loop conditions selected `0x180001010` and `0x180001056` in
Assembly. Operand highlighting preserves decimal immediates, Intel-style hex
and displacements. The final desktop check verified the intact operands and
branch selection. The packaged Windows worker tests also verified mapped
structured output over IPC.

Win64 switch recovery handles bounded selector guards and read-only file-backed
tables containing preferred VAs, unsigned relative entries, or signed relative
entries. Case blocks and references retain their decoded targets and each table
entry's address, file offset, and bytes. Up to eight rounds share the original
decode budgets, including for switches reached through another case. Each round
rechecks earlier guards and table bases against newly discovered edges. A
conflict rolls back the additional traversal. Tests cover instruction and round
limits, writable and invalid tables, selector width, duplicate case targets,
known alternative entries, and both directions of the bounds branch.
The optimized MSVC switch matched 44 native comparisons across its eight cases
and default. A second MSVC fixture matched 400 comparisons across both nested
selectors and their defaults, including return values and memory writes.
The CLI report ties all 16 nested case references and CFG edges to the table
bytes. The packaged desktop followed outer case 3 to the inner compare at
`0x180001046`, then mapped the jump at `0x180001058` to its switch line. All ten
workbench checks and four packaged worker tests passed for this build.

Two-stage recovery follows an unsigned byte or word lookup to its target-table
slot. The report preserves both file offsets, RVAs, and byte sequences for
each selector, including when selectors share a slot. The optimized MSVC
fixture recovered 27 selectors and six destinations, including in-range gaps
that map to the default block. It matched native returns and writes on 120
inputs. Synthetic tests cover word remaps and reject overlapping, out-of-range,
and signed remaps. The interpreter rejects a changed slot even when the
changed slot points to the same target.
The packaged desktop showed selector and target bytes in the same reference
row. Case 1 showed byte `05` at selector RVA `0x107d`, jumped through entry
RVA `0x1078`, and selected the default instruction at `0x180001058` in Assembly
and pseudocode. All ten workbench checks and four packaged worker tests passed.

The packaged Windows desktop showed all eight case targets, entry RVAs, and
bytes. Selecting case 0 highlighted `0x18000101b` in Assembly and its mapped
pseudocode line. Blocks showed eight dispatch successors and the separate
guard edge to `0x18000106b`. All ten workbench checks and four packaged worker
tests passed. The switch fixture's lack of imports also triggered a false
packing verdict, recorded under native triage below.

The Win64 frame report now recovers argument layouts from at least two distinct
fixed-offset accesses with a shared input-register origin. It carries that
origin through full-width copies, constant adjustments, and tracked stack
spills. The report gives a minimum observed extent and records each field's
access width, access kind, and instruction location. The renderer names
unambiguous fields and preserves raw memory operands for conflicting accesses.
MSVC `/Od` and `/O2` both recovered offsets 0, 8, and 16 plus the six-byte gap.
Each build matched 64 native comparisons of return values and all 24 object
bytes, including the untouched tail outside the observed extent. Additional
tests cover conflicting widths, differing aliases at joins, overwritten
spills, incomplete traversal, and retained analyst signatures.
The packaged desktop linked `field_08` to the load at `0x180001003`. Changing
the signature to `uint32_t func_1000(void* record)` preserved the field view and
instruction link. Undo restored the inferred declaration. All ten workbench
checks and four packaged worker tests passed.

Nested pointer recovery records up to three fixed-offset pointer loads from an
incoming argument. The report identifies each load by its offset, VA, RVA, and
decoded length. A fresh read of the same slot starts a separate layout, and
different load paths at a join leave the resulting access raw. Typed
pseudocode uses the pointer already held by the machine at each access.
The two MSVC builds recovered the same two-hop chain and the 16-bit indexed
field on its final object. Each matched native returns and object bytes on 56
inputs. Synthetic cases verify separate loads after replacement, differing
loads at a join, interior-pointer offsets, and the three-load limit.
The packaged desktop selected the second pointer load at `0x180001028`, a
fixed child field at `0x180001036`, and the indexed child at `0x18000103a` from
their pseudocode lines. The CLI verified the load chain against the original
bytes. All ten workbench checks and four packaged worker tests passed.

The indexed argument report preserves the incoming argument, constant byte
offset, stride, access widths, and separate locations for each access and its
index calculation. It covers direct x64 indexed operands and pointers formed by
one indexed `LEA`, including through copies and recognized stack spills.
Pseudocode renders compatible element widths as typed accesses and leaves
conflicts or widths that differ from the stride raw. The optimized and unoptimized
MSVC builds recovered a 16-bit element at offset 8 and stride 2. Each matched 80
native comparisons of bounds behavior, return values, and all 48 object bytes.
The packaged desktop linked the indexed load at `0x180001011` and the store
through a computed pointer at `0x18000101a` to their assembly. The CLI also
links the store to the address calculation at `0x18000100d`. All ten workbench
checks and four packaged worker tests passed.

Stack-local layouts require an explicit address calculation into the active
frame and corroborating accesses through that base at zero and another offset.
Reports retain the base instruction, entry-RSP offset, and each field's
accesses. Register saves, outgoing home space, and frame areas outside the
allocation cannot supply fields. Distinct bases and deallocated objects stay
separate. Both MSVC builds recovered three fields and a six-byte gap through
pointer spills. Each matched native returns and three copied field values on
64 inputs. The modeled local contained the same values, and its gap bytes
retained their original sentinel.
Both CLI reports matched the base instruction and six field accesses to the
original bytes. The packaged desktop displayed the local at entry RSP minus
`0x28`, kept the output argument as a separate layout, and linked the local
`field_08` store to `0x180001020`. All ten workbench checks and four packaged
worker tests passed.

The native CLI accepts an explicit local PDB. The selected procedure must
start at the requested RVA and map to executable file bytes. The PE RSDS
GUID and age must agree with the PDB identity and original linker age. The
report preserves declared compound names, sizes, and member offsets beside
the inferred layouts. The MSVC full-PDB fixture supplied five members of a
24-byte record. Four decoded instructions independently corroborated three
members. The reserved array and tail have declarations and no observed accesses.
Tests reject a different GUID, changed linker age, truncated input, an
interior procedure address, and oversized or inconsistent type-record counts.
The mismatch report preserved the regular static output and returned a debug
stage error. All ten workbench checks passed.

Local Win64 call evidence links the direct call's address and target to
confirmed incoming-register reads in the callee. Caller operands show a
constant, reaching definition, forwarded entry register, or uncertainty.
Forwarded registers can contribute to the caller's inferred argument list.
The pseudocode annotation stays on the instruction's mapped call line. Both
MSVC builds recovered the three callee inputs, the constant `42`, and the
callee's observed 12-byte output layout. Each matched 24 native comparisons
using the observed inputs to model the callee and compare the wrapper result.
Regression cases cover competing definitions at joins, partial-register
writes, and an unresolved callee.
Both CLI reports matched the call, constant definition, and callee reads to
the original bytes. The packaged desktop selected the call at
`0x18000100c` from pseudocode and kept the call evidence when an analyst
signature replaced the declaration. All ten workbench checks and four
packaged worker tests passed.

A call-site result records the accumulator width and exact contributing
writes and returns. The bounded callee must agree on 32 or 64 bits across
reachable returns. Conflicting widths, missing writes, and unresolved calls
leave the width unknown. Fixtures cover a shared return reached by two
writes, multiple returns, and callers that return the accumulator directly.
The optimized and unoptimized MSVC call fixtures both reported a 32-bit
accumulator result and passed their 24 native comparisons each. Both CLI
reports matched the result write and return to the original instruction
bytes. In the packaged desktop, selecting the result annotation's source
line highlighted the call at `0x18000100c`. All ten workbench checks and four
packaged worker tests passed.

Stack-argument reports link callee reads to the active outgoing slots in the
caller. Optimized and unoptimized MSVC fixtures recovered 32-bit argument 5
and 64-bit argument 6 and matched all 16 native comparisons. Both CLI reports
matched the stores and reads to the original instruction bytes. Regression
cases cover competing stores, partial overwrites, opaque writes, earlier
calls, expired allocations, and callee overwrites. The packaged desktop
showed both constants and mapped the annotation to the call at `0x18000102c`.
All ten workbench checks, eleven MSVC fixture tests, and four packaged worker
tests passed.

Multi-hop reports expose each analyzed wrapper once, keyed by entry VA. A
synthetic callee chain links an accumulator result through a wrapper call
and a reordered integer register through its copy instruction. A shared
callee has one summary. Recursive edges leave dependent results unresolved
while independent edges remain available. Tests also cover an unresolved
leaf and the global callee budget. Both MSVC builds matched six native
comparisons each and linked both calls and the fifth argument to the original
bytes. The packaged desktop showed the forwarded ECX input at
`0x180001004` and mapped the wrapper's stack argument annotation to
`0x18000104d`. All ten workbench checks, twelve MSVC fixture tests, and
four packaged worker tests passed.

Single-target recovery validates full-width register definitions and
read-only pointer bytes against the expanded traversal. Regression tests
cover agreeing and conflicting definitions, rollback after a new path,
writable and import-owned slots, non-code destinations, and modeled pointer
changes. A checked-in MASM DLL matched 18 native comparisons across a
register jump, pointer jump, and pointer call. The CLI matched each proof
to its source reference and original slot bytes. The packaged desktop
opened a definition from the register jump and followed the pointer call
to `0x180001000` while retaining the encoded indirect operand in assembly.
All ten workbench checks, thirteen native fixture tests, and four packaged
worker tests passed.

The C SEH pass matched the handler import thunk and validated scope rows
against protected instruction boundaries and file-backed targets. The
optimized and unoptimized C fixtures matched 24 native observations across
normal execution, a filter, a landing pad, and a nested cleanup. Wrong
handler identity, excessive counts, split instructions, and metadata used
as code suppressed the exception references. The CLI linked emitted
references to their original 16-byte scope records. The packaged desktop
displayed the three roles and navigated to the landing at `0x18000103b`.
All ten workbench checks, fourteen native fixture tests, and four packaged
worker tests passed.

MSVC C++ exception reports identify FH3 and FH4 by their imported runtime
handlers. Both versions link IP states to a typed catch, a catch-all, and
destructor cleanup in optimized and unoptimized builds. The optimized FH4
fixture also preserves the encoded destructor object offset. Malformed
headers, non-progressing unwind states, and data RVAs used as targets
suppress exception references. Four builds matched 36 native observations
across normal return and both catch paths. The CLI cross-checked the state
and target record RVAs, and the packaged desktop followed the typed catch
to `0x180001100`. All ten workbench checks, fifteen native fixture tests,
and four packaged worker tests passed.

- [x] Build the experimental arena-based AST schema and invariant checker
  (T04-P1). Check arena references, statement ownership and duplicate
  chains, structural cycles, node and depth budgets, and cancellation.
  Verify instruction coverage against lifted Win64 bytes using reachable
  origins and explicit elision records. Both 1,001-level statement and
  expression arenas round-trip through default JSON limits and report
  their actual depths. All 280 default core tests passed, and core
  Clippy passed with warnings denied. IR lowering and renderer
  integration are part of T04-M1.
  [Core tests](<D:/Aletheia-build/ast-schema-20261126/core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/ast-schema-20261126/clippy.log>)
- [x] Build the reusable block graph and dominance analyses (T04-P2).
  Preserve instruction ranges, known branches, missing targets, and
  unresolved exits. Compute immediate dominators, post-dominators with
  a virtual exit, natural-loop nesting, and multi-entry regions.
  Qualification checked diamonds, nested and multi-exit loops, terminal
  cycles, overlapping instructions, missing targets, and budget and
  cancellation stops. Independent path queries agreed on all 512
  directed three-block graphs. Both irreducible assembly bodies matched
  the legacy renderer's region sizes and entries. The native MASM
  fixture and all 288 default core tests passed. Core Clippy passed
  with warnings denied.
  [Core tests](<D:/Aletheia-build/cfg-analysis-20261126/core-tests.log>) ·
  [MASM fixture](<D:/Aletheia-build/cfg-analysis-20261126/msvc-fixture.log>) ·
  [Core Clippy](<D:/Aletheia-build/cfg-analysis-20261126/clippy.log>)
- [x] Add a bounded lift-coverage census (T13-M1). The
  `aletheia analyze FILE --lift-coverage` report separates recursive
  traversal from every mapped catalog seed and a linear sweep that may
  decode data. It counts native lift verdicts by mnemonic, x86 ISA
  requirements, prefix, and segment override. PE32 counts use an
  explicit no-lifter category. The ARM64 census uses existing AArch64
  effects and includes aligned PE metadata seeds. ARM64 unwind seed
  discovery remains under T13-M6.
  The synthetic PE tests matched the x64 lifter's verdicts and iced's
  metadata, and checked multi-section budgets, exports without an entry,
  cancellation, and the CLI schema. The production CLI mapped all 327
  catalog seeds on the local MSVC DLL and counted 13,457 lifted and
  322 unknown instructions during recursive traversal. All 316 default
  core tests passed, and core Clippy passed with warnings denied.
  [MSVC census](<D:/Aletheia-build/lift-coverage-20261126/msvc-census.json>) ·
  [Census tests](<D:/Aletheia-build/lift-coverage-20261126/census-tests.log>) ·
  [Core tests](<D:/Aletheia-build/lift-coverage-20261126/core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/lift-coverage-20261126/clippy.log>)
- [x] Build the experimental IR2 data model and validator (T13-P2).
  Define register storage and aliases for x86-64, x86-32, and AArch64,
  with architecture-specific address widths and memory byte order.
  Validate instruction provenance, operation count and ownership, operand
  sizes, space references, instruction-local temporary definitions, and
  relative operation targets. Seven model tests verified full-width
  JSON round trips, narrow register aliases, partial temporary writes,
  memory boundaries, and malformed data. `Var` is 16 bytes and
  `Op` is 72 bytes on the Windows x64 build. All 306 default core
  tests passed, and core Clippy passed with warnings denied. Lifting
  and evaluator parity are part of T13-M2.
  [IR2 model tests](<D:/Aletheia-build/ir2-model-20261126/model-tests.log>) ·
  [Core tests](<D:/Aletheia-build/ir2-model-20261126/core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/ir2-model-20261126/clippy.log>)
- [x] Build the analysis database foundation (T13-P5). The in-memory
  store publishes each write as one revision and keeps existing read
  snapshots stable. Program identities use the full sample SHA-256.
  The v1 adapter round-trips names, comments, signatures, calls, visits,
  recovered artifacts, and both bookmark kinds in canonical JSON.
  Saved paths and visits are local records. Re-importing one program
  replaces its v1 rows and preserves other programs and analysis rows.
  Six database tests covered canonical round trips, rollback and
  concurrent commits, export caps, 1,024 record mutations, and schema
  major rejection. The core suite passed 322 tests with the 16 in-flight
  T09 symbolic tests filtered out. All-target Clippy completed with
  diagnostics confined to the T09 module. The on-disk backend and
  portable JSON Lines interchange are tracked under T13-M9.
  [Database tests](<D:/Aletheia-build/db-project-v1-20261126/tests.log>) ·
  [Core tests](<D:/Aletheia-build/db-project-v1-20261126/core-landed-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/db-project-v1-20261126/clippy-landed.log>)
- [x] Add the shared type model, layout engine, and C printer (T06-P1).
  The type library preserves provenance and reports shadowed and ambiguous
  names by architecture. The MSVC layout engine handles x86 and x64
  scalar and pointer types, plain records, packing, bitfield allocation
  units, and declared offsets. The C printer preserves pointer, array,
  and function declarator precedence and gives invalid identifiers
  stable names. C++ inheritance and vtable layout are tracked under T06-M8.
  Seven tests covered layout, recursive references, integer overflow,
  declaration syntax, library lookup, and 1,024 JSON mutations.
  Native compiler probes passed on MSVC 19.44.35228 for x86 and x64.
  The core suite passed 329 tests with the in-flight T09 symbolic tests
  filtered out. All-target core Clippy passed with warnings denied.
  [Type tests](<D:/Aletheia-build/types-foundation-20261126/types-tests.log>) ·
  [MSVC x86](<D:/Aletheia-build/types-foundation-20261126/msvc-probes-x86.log>) ·
  [MSVC x64](<D:/Aletheia-build/types-foundation-20261126/msvc-probes-x64.log>) ·
  [Core tests](<D:/Aletheia-build/types-foundation-20261126/core-landed-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/types-foundation-20261126/clippy-strict.log>)
- [x] Collect scalar type facts over native SSA (T06-P3). The v1 adapter
  records register definitions and phi predecessors, stack offsets, fields,
  argument and return evidence, and scalar and packed conversion widths.
  Width-preserving copies carry scalar evidence. Truncations, overlapping
  stack writes, and phi inputs retain their individual evidence. Raw vector
  moves carry width, while operations with encoded element types carry lane
  evidence. The report marks incomplete flow, cancellation, and budget limits.
  Thirteen focused tests passed. MSVC `/Od` and `/O2` each verified six
  parameter expectations across three exports, plus the mixed function's
  scalar return. The unfiltered core suite passed 496 tests. All-target
  Clippy passed with two lint allowances for in-progress symbolic-rewrite
  tests. The solver and CLI are tracked under T06-P5.
  [Focused tests](<D:/Aletheia-build/scalar-type-facts-20261126/01-focused.log>) ·
  [MSVC fixture](<D:/Aletheia-build/scalar-type-facts-20261126/02-msvc.log>) ·
  [Full core tests](<D:/Aletheia-build/scalar-type-facts-20261126/04-core.log>) ·
  [Core Clippy](<D:/Aletheia-build/scalar-type-facts-20261126/05-clippy-shared-warnings-allowed.log>)
- [x] Enumerate the matched x64 PDB type catalog (T06-P4). The catalog
  collects record layouts, enums, procedure signatures with scalar parameters,
  and global and file-static data. It resolves unambiguous forward declarations
  by type index and reports incomplete declarations and budget limits.
  Twelve focused tests included five catalog tests and 1,024 byte mutations.
  The MSVC gate matched 26 layouts across all six fixtures at `/Od` and `/O2`.
  It also checked identity mismatch, the x64 restriction, data RVAs, variadic
  scalar parameters, and C++ member receivers. The unfiltered core suite
  passed 501 tests, and all seven procedure-scoped PDB regressions passed.
  All-target core Clippy passed with warnings denied. Type-store integration
  is tracked under T06-M4.
  [Focused tests](<D:/Aletheia-build/pdb-catalog-20261126/01-focused.log>) ·
  [MSVC catalog comparisons](<D:/Aletheia-build/pdb-catalog-20261126/02-msvc.log>) ·
  [Core Clippy](<D:/Aletheia-build/pdb-catalog-20261126/04-all-target-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/pdb-catalog-20261126/05-core.log>) ·
  [Procedure-scoped regressions](<D:/Aletheia-build/pdb-catalog-20261126/06-procedure-regressions.log>)
- [x] Load relocation-masked library signatures (T05-P1). The loader
  validates both catalog schemas and merges duplicate rows. The matcher
  indexes five prefix classes, checks file backing and function ranges,
  and records verification limits. Alias sets stay separate from named
  matches. The default PE analysis uses the bundled schema-1 set.
  Nine focused tests covered malformed catalogs, x86 and x64 matching,
  aliases, limits, and two PE functions whose call and RIP-relative
  displacements differ. Both functions matched the same schema-2
  signature, and changing an unmasked byte rejected the match. The
  unfiltered core suite passed 509 tests. All-target core Clippy passed
  with warnings denied.
  [Focused tests](<D:/Aletheia-build/identify-masked-20261126/01-focused.log>) ·
  [Core Clippy](<D:/Aletheia-build/identify-masked-20261126/02-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/identify-masked-20261126/03-core.log>)
- [x] Generate library signature catalogs from local COFF inputs (T05-P2).
  `aletheia-sigtool build` reads x64 and x86 objects and archives, splits
  code at function symbols, and emits relocation masks, aliases, and
  input provenance. The four pinned MSVC and SDK archives reproduced the
  bundled 165,350-byte schema-1 catalog exactly with `--emit-v1`.
  Schema 2 emitted 7,122 signatures from the same inputs, including 5,948
  with masks, and reversing input order produced identical bytes. The
  11 focused tests and the separate pinned-toolchain test passed. The
  unfiltered core suite passed 520 tests, and all-target core Clippy
  passed with warnings denied.
  [Focused tests](<D:/Aletheia-build/sigtool-20261126/01-focused.log>) ·
  [Pinned MSVC parity](<D:/Aletheia-build/sigtool-20261126/02-pinned-msvc.log>) ·
  [Core Clippy](<D:/Aletheia-build/sigtool-20261126/03-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/sigtool-20261126/04-core.log>) ·
  [CLI verification](<D:/Aletheia-build/sigtool-20261126/05-cli.log>)
- [x] Report relocation-backed Rust panic locations (T05-P3).
  `--pe-metadata` reports source coordinates, byte spans, rustc commits,
  Cargo registry crate versions, and local paths. The reader validates
  both field orders and warns when the PE relocation scan reaches its
  8,192-slot cap. Four focused tests covered valid x64 and x86 records,
  malformed paths and pointers, duplicate relocations, and partial scans.
  A Windows x64 fixture built with rustc 1.98.0 matched both source
  coordinates and the toolchain commit from `rustc -vV`. The unfiltered
  core suite passed 558 tests, and all-target core Clippy passed with
  warnings denied.
  [Focused tests](<D:/Aletheia-build/rust-panic-20261126/01-focused.log>) ·
  [Native Rust fixture](<D:/Aletheia-build/rust-panic-20261126/05-rustc-fixture.log>) ·
  [Full core tests](<D:/Aletheia-build/rust-panic-20261126/04-core.log>) ·
  [Core Clippy](<D:/Aletheia-build/rust-panic-20261126/06-clippy-retry.log>)
- [x] Read Guard CF pointers and identify compiler boilerplate (T05-P4).
  PE32 and PE32+ load configuration metadata preserve both Guard CF slot
  RVAs and any file-backed spans. The recognizer records cookie setup,
  check, and initialization, Guard CF call sites and initial stubs, x64
  stack probes, and unwind handlers. It retains unnamed unwind targets
  when an import or exact signature supplies no handler name. Five focused
  tests covered both PE layouts, truncated and unmapped fields, and byte
  patterns. An MSVC x64 fixture matched six named functions against its
  PDB and checked the unwind evidence for the GS handler. The full core
  suite passed 565 tests and all-target Clippy passed with warnings denied.
  [Recognizer tests](<D:/Aletheia-build/boilerplate-20261126/01-boilerplate.log>) ·
  [Load-config tests](<D:/Aletheia-build/boilerplate-20261126/02-load-config.log>) ·
  [MSVC fixture](<D:/Aletheia-build/boilerplate-20261126/03-native.log>) ·
  [Core Clippy](<D:/Aletheia-build/boilerplate-20261126/04-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/boilerplate-20261126/05-core.log>)
- [x] Prove constant division in lifted instruction sequences (T04-P4).
  The matcher recovers signed and unsigned divisors from high-half
  multiplies, shifts, and supported correction sequences. It records the
  dividend, quotient, and contributing instructions. It declines matches
  when a register write or incoming edge invalidates the evidence, and
  when the reciprocal bounds exceed checked arithmetic.
  Eight tests covered every accepted 8-bit recipe over all dividends,
  exhaustive 16-bit dividends for the planned divisor set, 32-bit and
  64-bit boundaries and seeded inputs, and lifted byte sequences including
  both MSVC `/O2` functions. The existing native fixture matched 72 signed
  and 72 unsigned quotients. The core suite passed 337 tests with the
  in-flight T09 symbolic tests filtered out, and all-target Clippy passed
  with warnings denied. Pseudocode rewriting and remainder recognition
  are tracked under T04-M6.
  [Division tests](<D:/Aletheia-build/constant-division-20261126/division-tests.log>) ·
  [MSVC listing](<D:/Aletheia-build/constant-division-20261126/msvc-div10.asm>) ·
  [Native fixture](<D:/Aletheia-build/constant-division-20261126/msvc-native.log>) ·
  [Core tests](<D:/Aletheia-build/constant-division-20261126/core-landed-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/constant-division-20261126/clippy.log>)
- [x] Add pseudocode escaping and constant presentation (T04-P5).
  The string formatter preserves narrow bytes and UTF-16 code units.
  Comments use visible ASCII escapes for Unicode and neutralize block
  delimiters, trigraphs, and line continuations. Identifiers follow the
  project rules and suffix C and MSVC keywords. Constant formatting uses
  operand width and context for masks, addresses, counts, signed values,
  byte comparisons, and named values. Renderer integration is T04-M5.
  Five focused tests passed, including a sweep of all 1,112,064 Unicode
  scalar values. MSVC C17 probes compiled on x86 and x64 with warnings
  denied and emitted the expected literal bytes. The core suite passed
  342 tests with the in-flight T09 symbolic tests filtered out. All-target
  core Clippy passed with warnings denied.
  [Presentation tests](<D:/Aletheia-build/pseudocode-presentation-20261126/presentation-tests.log>) ·
  [MSVC x86 listing](<D:/Aletheia-build/pseudocode-presentation-20261126/literal-x86.asm>) ·
  [MSVC x64 listing](<D:/Aletheia-build/pseudocode-presentation-20261126/literal-x64.asm>) ·
  [Core tests](<D:/Aletheia-build/pseudocode-presentation-20261126/core-landed-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/pseudocode-presentation-20261126/clippy.log>)
- [x] Recover variable classes from native IR (T04-P6).
  The recovery pass builds register and flag def-use lists from the
  shared SSA and liveness analysis. It records explicit incoming register
  definitions at joins, prunes dead and trivial phis, and retains live
  flags phis with a diagnostic. Dominance and live copied values guide
  class merging. Volatile call results start new classes, narrow writes
  retain their parent class, and budget exhaustion leaves singleton
  definitions. Eleven lifted-byte cases passed, including a loop swap
  through a temporary with a partial write and a 10,000-instruction
  straight line. The full core suite passed 676 tests with 69 ignored.
  Strict Clippy and workspace formatting passed on the checkpoint-based
  copy with reviewed liveness and variable recovery applied.
  [Full core tests](<D:/Aletheia-build/variable-recovery-20261126/checkpoint-core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/variable-recovery-20261126/checkpoint-clippy.log>)
- [x] Render a flat native AST on request (T04-M1).
  `aletheia analyze <path> --ast` lowers the selected Win64 PE function to
  basic blocks and emits an experimental AST, Evidence pseudocode,
  instruction locations, and UTF-8 token spans. Typed branches, switches,
  and unresolved transfers preserve control-flow evidence. The flat view
  records when a comparison appears inside a short-circuit expression
  in the legacy view. MSVC fixture checks validated instruction coverage
  and compared 15,104 mapped lines across 1,106 function analyses in 70
  fixture builds. All 55 MSVC tests passed, with one native AVX-512
  subcheck skipped on this host. The core suite passed 723 tests with 69
  ignored. Strict Clippy and workspace formatting passed. Two default
  CLI reports were byte-identical to their baselines.
  A 10,000-instruction probe kept all 10,002 rendered lines and reported
  that the AST exceeded the report size limit.
  [MSVC checks](<D:/Aletheia-build/pseudocode-ast-20261126/final-msvc.log>) ·
  [Core tests](<D:/Aletheia-build/pseudocode-ast-20261126/final-core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/pseudocode-ast-20261126/final-clippy.log>) ·
  [CLI comparisons and size probe](<D:/Aletheia-build/pseudocode-ast-20261126/sample/final-report-checks.json>)
- [x] Structure control flow in the native AST (T04-M2).
  - [x] Reduce single-entry sequences, nested conditionals, and eligible
    pre-test and post-test loops. The reducer checks incoming CFG edges before
    hiding a block entry and records removed jumps as encoded by the structure.
    The focused byte fixtures cover a nested diamond and an `if` inside a
    `while` inside a `do-while`, both with zero gotos and full AST coverage.
    A separate fixture preserves a branch arm's alternate entry. The nested
    loop's CLI report counts zero gotos in Evidence and three in the legacy
    rendering. Its default report matched the baseline byte for byte.
    The core suite passed 726 tests with 69 ignored, and all 55 MSVC tests
    passed. The host skipped the existing native AVX-512 subcheck.
    Strict Clippy and workspace formatting passed.
    [Core tests](<D:/Aletheia-build/ast-structure-20261127/final-core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-structure-20261127/final-msvc.log>) ·
    [Core Clippy](<D:/Aletheia-build/ast-structure-20261127/final-clippy.log>) ·
    [CLI comparison](<D:/Aletheia-build/ast-structure-20261127/cli-check.json>)
  - [x] Recover short-circuit AND and OR for eligible branch chains,
    including conditions inside loops. Right-hand comparison effects
    remain lazy and retain their instruction origins. The byte fixtures
    cover a 16-clause limit and an alternate entry to a memory
    comparison. Four CLI reports passed 20 condition truth-table checks
    and linked the comparison tokens to their instruction addresses.
    The core suite passed 728 tests with 69 ignored. All 55 MSVC tests
    passed with the existing host AVX-512 subcheck skipped. Strict
    Clippy and workspace formatting passed.
    [CLI condition checks](<D:/Aletheia-build/ast-conditions-20261127/cli-checks.json>) ·
    [Alternate-entry checks](<D:/Aletheia-build/ast-conditions-20261127/bypass-checks.json>) ·
    [Core tests](<D:/Aletheia-build/ast-conditions-20261127/final-core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-conditions-20261127/msvc.log>) ·
    [Core Clippy](<D:/Aletheia-build/ast-conditions-20261127/final-clippy.log>)
  - [x] Structure table-backed switches with a shared continuation,
    including inside loops. Preserve exact case values, shared case
    bodies, and fallthrough. The MASM loop fixture emits zero gotos
    and links all three case breaks to their original jumps. A patched
    case that skips the common continuation retains its explicit jump.
    The unresolved default is preserved, and the fixture's default CLI
    report matched its baseline byte for byte. The core suite passed 729
    tests with 69 ignored. All 55 MSVC tests passed with the existing
    host AVX-512 subcheck skipped. Strict Clippy and formatting passed.
    [CLI switch check](<D:/Aletheia-build/ast-switches-20261127/cli-checks.json>) ·
    [Core tests](<D:/Aletheia-build/ast-switches-20261127/core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-switches-20261127/msvc.log>) ·
    [Core Clippy](<D:/Aletheia-build/ast-switches-20261127/clippy.log>)
  - [x] Recover labeled transfers to an enclosing loop. An exit-only
    arm in an `if` inside a `while` inside a `do-while` renders as a
    labeled break. A second fixture resumes the outer pre-test loop
    with a labeled continue. Both CLI reports link the transfer to its
    original instruction and reduce five legacy gotos to zero. Both
    default reports match their baselines byte for byte. All 55 MSVC
    tests passed, with the existing native AVX-512 subcheck skipped.
    The broad core run found eight failures in the concurrent T18
    scanner tests. The filtered library run passed 794 tests with
    four ignored and 12 scanner tests filtered. The focused AST tests
    and formatting of the changed Rust files passed. Strict Clippy and
    workspace formatting still reported findings in the T18 files.
    [CLI checks](<D:/Aletheia-build/ast-loop-controls-20261127/cli-checks.json>) ·
    [Focused AST tests](<D:/Aletheia-build/ast-loop-controls-20261127/final-focused.log>) ·
    [Core run](<D:/Aletheia-build/ast-loop-controls-20261127/core-retry.log>) ·
    [Filtered library run](<D:/Aletheia-build/ast-loop-controls-20261127/lib-without-inflight-scanner.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-loop-controls-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-loop-controls-20261127/clippy.log>)
  - [x] Recover post-test continues at the original test entry. A continue
    from an inner `while` skips the remaining body of the outer `do-while`
    and executes the test block's decrement before checking the flags.
    Separate fixtures enter either the test's comparison or its final
    branch. The AST retains the comparison exactly on the paths that
    execute it. A jump to the body header and a test with an outside
    entry keep explicit transfers. All five CLI fixtures preserve source
    locations, match legacy unresolved-transfer counts, and have exact
    rendered goto counts. Their default reports match the baselines byte
    for byte. All 19 focused tests passed. The complete core run passed
    949 tests with 71 ignored, and all 55 MSVC tests passed separately
    with the existing native AVX-512 subcheck skipped. Workspace
    formatting passed. Strict Clippy reported three byte-string lints
    in the concurrent T18 model.
    [CLI checks](<D:/Aletheia-build/ast-post-test-20261127/cli-checks.json>) ·
    [Focused tests](<D:/Aletheia-build/ast-post-test-20261127/focused.log>) ·
    [Core run](<D:/Aletheia-build/ast-post-test-20261127/core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-post-test-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-post-test-20261127/clippy.log>)
  - [x] Recover comparison-chain switches. Single-entry equality chains
    on one register produce exact case values, shared bodies, and a
    structured default where the arms share a continuation. Liveness
    proves the comparison flags are dead on every case and default path
    before recording their instructions as elided. A later flag read,
    a change of selector, an alternate entry, or a single compare keeps
    the original tests. Three CLI fixtures recovered switches with zero
    gotos, including a sign-extended immediate and a shared case body.
    Three negative CLI fixtures kept the comparisons. All six default
    reports matched byte for byte, with equal unresolved-transfer counts
    and accurate rendered goto counts. All 22 focused native renderer
    tests passed. The full core suite passed 1,081 tests with 72 ignored.
    All 55 MSVC tests passed separately with the existing native AVX-512
    subcheck skipped. Strict all-target Clippy and workspace formatting passed.
    [CLI checks](<D:/Aletheia-build/ast-comparison-switches-20261127/cli-checks.json>) ·
    [Focused tests](<D:/Aletheia-build/ast-comparison-switches-20261127/final-focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-comparison-switches-20261127/core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-comparison-switches-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-comparison-switches-20261127/clippy.log>)
  - [x] Recover guarded-table switches. The AST keeps the original bounds
    test and runs the table setup only for inputs that pass it. The
    out-of-range branch becomes the structured default, and an in-range
    lookup with no known case retains its unresolved fallback. Byte
    fixtures cover both branch directions and an alternate dispatcher
    entry that keeps the guard separate. Three CLI fixtures verify exact
    cases, source-linked setup and default bodies, and unchanged unresolved
    counts. The absolute table went from seven gotos to zero. All three
    default reports matched byte for byte. All 24 focused tests passed, and
    the full core suite passed 1,083 tests with 72 ignored. All 55 MSVC
    tests passed separately with the existing AVX-512 subcheck skipped.
    Strict all-target Clippy and workspace formatting passed.
    [CLI checks](<D:/Aletheia-build/ast-guarded-tables-20261127/cli-checks.json>) ·
    [Focused tests](<D:/Aletheia-build/ast-guarded-tables-20261127/focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-guarded-tables-20261127/core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-guarded-tables-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-guarded-tables-20261127/clippy.log>)
  - [x] Run the full 23-shape Rust acceptance matrix. All 23 cases
    from the Python structuring suite pass through the native Win64 lift
    and AST renderer. In every case, the AST has at most the legacy goto
    count, the same unresolved-transfer count, full instruction-origin
    coverage, and a goto metric that matches the rendered tokens. The
    empty lift renders an empty body without a CFG budget warning. The
    indirect-jump fixture with two supplied table targets recovers both
    cases and keeps an unresolved fallback for other indices. With only
    separate discovery roots it preserves an unresolved jump.
    All 47 native renderer tests passed, including the zero-goto two-level
    break from an `if` inside a `while` inside a `do-while`. All 55 MSVC
    tests passed with the native AVX-512 hardware subcheck skipped.
    The full core suite passed 1,195 tests with 78 ignored.
    Formatting passed for the changed decompiler files, and all-target
    Clippy reported no decompiler findings. The strict Clippy and
    workspace formatting checks still flagged parallel work in progress.
    [Acceptance tests](<D:/Aletheia-build/ast-structuring-matrix-20261127/matrix.log>) ·
    [Native renderer tests](<D:/Aletheia-build/ast-structuring-matrix-20261127/native.log>) ·
    [Core tests](<D:/Aletheia-build/ast-structuring-matrix-20261127/final-core.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-structuring-matrix-20261127/msvc.log>) ·
    [All-target Clippy findings](<D:/Aletheia-build/ast-structuring-matrix-20261127/clippy-all-findings.log>) ·
    [Workspace formatting](<D:/Aletheia-build/ast-structuring-matrix-20261127/final-fmt.log>)
- [x] Execute and validate structured native ASTs (T04-M3).
  - [x] Interpret structured integer leaves. Evidence intrinsics carry
    typed operands for integer effects, branch conditions, and integer
    return values. The interpreter follows the AST, shares arithmetic,
    flags, and modeled memory with the IR evaluator, and records the
    taken and fallthrough decisions before AST condition inversion.
    Three native byte fixtures matched the IR evaluator on all 192 seeded
    inputs for return values, branch traces, flags, selected registers,
    and the fixture's writable memory. The tests cover lazy memory access,
    both loop timing forms, an outer-loop `continue`, cancellation, the
    execution budget, and detection of an intentionally wrong return.
    The full core suite passed 1,199 tests with 78 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 hardware subcheck
    skipped. Strict all-target Clippy and workspace formatting passed.
    [Focused tests](<D:/Aletheia-build/ast-integer-eval-20261127/final-focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-integer-eval-20261127/core.log>) ·
    [MSVC regression tests](<D:/Aletheia-build/ast-integer-eval-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-integer-eval-20261127/clippy.log>)
  - [x] Compare native return frames and ordered memory writes. A lifted
    return checks the saved caller address and applies the stack adjustment.
    The integer path models register pushes and pops. Optional write traces
    include the instruction, address, and bytes of each store, including
    overwritten and unknown bytes. Four byte fixtures matched on all 256
    seeded inputs, including returned values, final stack pointers, branch
    traces, and ordered writes. The tests also detected a corrupted return
    slot and an omitted store whose value was overwritten before return.
    The core suite passed 1,202 tests with 78 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 hardware subcheck
    skipped. Strict all-target Clippy and workspace formatting passed.
    [Focused AST tests](<D:/Aletheia-build/ast-return-write-20261127/focused.log>) ·
    [Write trace tests](<D:/Aletheia-build/ast-return-write-20261127/write-trace.log>) ·
    [Core tests](<D:/Aletheia-build/ast-return-write-20261127/core.log>) ·
    [MSVC regression tests](<D:/Aletheia-build/ast-return-write-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-return-write-20261127/clippy.log>)
  - [x] Execute named jumps in the native AST. The interpreter resolves
    labels to statement continuations and applies the same execution
    budget to backward jumps. Both entries into a byte-fixture cycle
    matched the IR evaluator across 64 inputs, including branch traces,
    ordered writes, and the return frame. The two irreducible MASM
    exports each matched on 168 inputs, including 64 seeded inputs.
    The tests also cover a self-jump that exhausts the execution budget
    and a jump whose label definition has been removed.
    The full core rerun passed 1,212 tests with 78 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 subcheck skipped.
    Strict all-target Clippy and workspace formatting passed.
    [Focused AST tests](<D:/Aletheia-build/ast-goto-eval-20261127/focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-goto-eval-20261127/final-core.log>) ·
    [MSVC regression tests](<D:/Aletheia-build/ast-goto-eval-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-goto-eval-20261127/clippy.log>)
  - [x] Execute switches recovered from equality comparisons. The AST
    uses the rendered case values for dispatch and replays the original
    comparisons in order for the branch trace, stopping at the first
    match. Separate and shared case bodies matched on 64 inputs each.
    Targeted inputs checked the default and both case values. Changing a
    case value produced a return-register mismatch with the branch trace
    intact. The CLI validated the recovered switch in both single-file
    and batch mode. Control-flow compilation enforces a statement visit
    budget even when AST subtrees are explicitly reused.
    The full core suite passed 1,258 tests with 79 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 subcheck skipped.
    Strict Clippy passed for the library and CLI test target, and the
    changed files passed formatting. Workspace-wide checks reported
    findings in parallel changes.
    [Focused tests](<D:/Aletheia-build/ast-comparison-eval-20261127/final-focused.log>) ·
    [CLI test](<D:/Aletheia-build/ast-comparison-eval-20261127/final-cli.log>) ·
    [Core tests](<D:/Aletheia-build/ast-comparison-eval-20261127/final-core.log>) ·
    [MSVC regression tests](<D:/Aletheia-build/ast-comparison-eval-20261127/final-msvc.log>) ·
    [Scoped Clippy](<D:/Aletheia-build/ast-comparison-eval-20261127/scoped-clippy.log>) ·
    [All-target Clippy](<D:/Aletheia-build/ast-comparison-eval-20261127/clippy.log>) ·
    [Workspace formatting](<D:/Aletheia-build/ast-comparison-eval-20261127/final-fmt.log>)
  - [x] Execute native jump tables in the AST. The interpreter captures
    the index, evaluates the original bounds check, and performs dispatch
    setup only on the in-range path. It checks the computed jump target
    and any remap entry against the recovered table. Validation maps the
    recorded table bytes and compares the ordered dispatch trace.
    The byte fixture and the CLI absolute-table fixture each matched on
    64 inputs. The byte fixture also took the default with no table
    mapping. AST and IR traces matched on 104 MASM relative-loop inputs
    and 120 MSVC remapped-table inputs, along with the native results.
    The CLI fixture's SHA-256 was unchanged.
    All 55 compiler regressions passed, with the native AVX-512 subcheck
    skipped. The core run passed 1,272 tests and recorded one failure in
    the parallel RPC analyzer. Strict Clippy for the library, CLI, and
    MSVC test target passed. Workspace formatting flagged the RPC files,
    and all-target Clippy flagged two API corpus test expressions.
    [Focused tests](<D:/Aletheia-build/ast-jump-table-20261127/focused.log>) ·
    [Absolute-table report](<D:/Aletheia-build/ast-jump-table-20261127/absolute-validation.json>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-jump-table-20261127/msvc.log>) ·
    [Core tests](<D:/Aletheia-build/ast-jump-table-20261127/core.log>) ·
    [Scoped Clippy](<D:/Aletheia-build/ast-jump-table-20261127/scoped-clippy.log>)
  - [x] Extend native AST execution to the lifted integer operation set.
    AST and IR share instruction effects for conditional moves and
    `setcc`, shifts, bit operations, multiplication, dividend extension,
    and division. Focused tests verified a 64-input conditional fixture
    and preserved divide-by-zero, quotient-overflow, and conditional-move
    memory faults. The MSVC integer-loop export matched at `/Od` and
    `/O2`, with 106 inputs at each setting. MASM signed and unsigned
    division matched across all four widths, and eight multiply exports
    matched their native products and flags. The expanded compiler
    tests compared 2,736 AST, IR, and native runs across these fixtures.
    The full core suite passed 1,275 tests with 80 ignored, including the
    RPC test that failed in the preceding shared run. All 55 MSVC
    regression tests passed with the native AVX-512 subcheck skipped.
    Strict all-target Clippy and workspace formatting passed.
    [Focused tests](<D:/Aletheia-build/ast-integer-coverage-20261127/focused.log>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-integer-coverage-20261127/msvc.log>) ·
    [Core tests](<D:/Aletheia-build/ast-integer-coverage-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-integer-coverage-20261127/clippy.log>)
  - [x] Execute modeled floating-point and vector operations in the AST.
    Both evaluators use the same instruction effects for scalar FP,
    packed operations, vector moves, and MXCSR. Validation compares the
    raw bits of scalar returns, known bits of `xmm0`, and final MXCSR.
    The `addss` and `addsd` byte fixtures each matched 64 seeded inputs
    and detected an intentionally changed return expression. The CLI
    matched the `addsd` fixture on 64 inputs and preserved its bytes.
    Eight SSE arithmetic exports matched on 440 native records, and 56
    AVX packed arithmetic and square-root exports matched on 10,752.
    The checks also compared ordered writes, flags, and the return frame.
    The full core suite passed 1,276 tests with 80 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 unsigned-conversion
    subcheck skipped. Strict all-target core Clippy and workspace
    formatting passed.
    [Focused tests](<D:/Aletheia-build/ast-vector-coverage-20261127/focused.log>) ·
    [Scalar CLI report](<D:/Aletheia-build/ast-vector-coverage-20261127/scalar-validation.json>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-vector-coverage-20261127/msvc.log>) ·
    [Core tests](<D:/Aletheia-build/ast-vector-coverage-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-vector-coverage-20261127/clippy.log>)
  - [x] Expand AST execution checks across 14 compiled FP fixture groups.
    The same modeled input feeds AST and IR. The regression tests compare
    declared return bits, the return frame, flags, branches, ordered
    writes, XMM0 through XMM5 including upper vector lanes, and MXCSR.
    FMA3, float masks, packed conversions, F16C, and estimate fixtures
    contributed 181,928 comparisons with native results. Unsigned
    conversions matched on 45,440 inputs against the independent
    reference, including 4,010 modeled traps. The tests also compared
    exact memory, alignment, and approximate-estimate errors.
    The full core suite passed 1,277 tests with 80 ignored. All 55 MSVC
    regression tests passed. The separate native AVX-512 unsigned-conversion
    check was skipped on this host. Strict Clippy, workspace formatting,
    and the release policy check passed.
    [Compiler regression tests](<D:/Aletheia-build/ast-floating-matrix-20261127/msvc.log>) ·
    [Core tests](<D:/Aletheia-build/ast-floating-matrix-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-floating-matrix-20261127/clippy.log>)
  - [x] Replay compiled integer fixtures with mapped inputs and bounded loops.
    The CLI audit found 12 fixture configurations that reached unmapped
    pointer arguments or exhausted the step budget. All 12 matched with
    the fixtures' memory maps or bounded loop inputs. The expanded tests
    compared 8,112 AST, IR, and native runs across switches, short-circuit
    expressions, loops, record and pointer access, dispatchers, arithmetic,
    and optimized constant division. PDB builds added 128 seeded AST and
    IR comparisons. A modified switch target was rejected by both
    evaluators. All 55 MSVC regression tests passed.
    [Initial CLI audit](<D:/Aletheia-build/ast-floating-matrix-20261127/integer-fixture-audit.json>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-integer-matrix-20261127/msvc.log>)
  - [x] Compare seeded execution for the byte-array structuring matrix.
    Eleven shapes matched across 704 terminating inputs. The checks
    include returned bits, registers, branch traces, flags, the return
    frame, and ordered writes. A labeled continue that retains both
    counters exhausted the execution budget in both evaluators.
    All 24 structuring-matrix tests passed. The full core suite passed
    1,279 tests with 80 ignored. Strict Clippy, workspace formatting,
    and the release policy check passed.
    [Byte-array tests](<D:/Aletheia-build/ast-integer-matrix-20261127/byte-matrix.log>) ·
    [Core tests](<D:/Aletheia-build/ast-integer-matrix-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-integer-matrix-20261127/clippy.log>)
  - [x] Replay PDB-built leaf exports and stack-local records.
    Twenty exports matched on 1,280 seeded AST and IR comparisons.
    The tests use the declared sizes for arrays, bitfields, enums,
    nested records, and the pointee of an indexed child. Checks for
    inlined writes and C++ member calls also verify expected returns
    and stores, including both fields in the caller's aggregate return
    buffer. The stack-record fixture matched 128 native runs at
    `/Od` and `/O2`. All 55 MSVC tests passed, with the native
    AVX-512 unsigned-conversion check skipped on this host. Core passed
    1,279 tests with 80 ignored. Strict Clippy, workspace formatting,
    and the release policy check passed.
    [Compiler regression tests](<D:/Aletheia-build/ast-pdb-matrix-20261127/msvc.log>) ·
    [Core tests](<D:/Aletheia-build/ast-pdb-matrix-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-pdb-matrix-20261127/clippy.log>)
  - [x] Account for the compiled leaf exports in the regression suite.
    The compiled inventory accounts for 1,042 leaf configurations.
    The function rebuilt from the rendered carry expression matched
    AST, IR, and native execution across 264 inputs. The intentionally
    nonterminating string fixture reached both execution limits.
    [Compiled fixture coverage](<D:/Aletheia-build/ast-exception-calls-20261127/compiled-fixture-coverage.json>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-exception-calls-20261127/msvc-final.log>)
  - [x] Replay the native renderer and CFG byte fixtures on seeded inputs.
    The final expansion logged 3,328 paired runs in 52 batches of 64.
    The checks cover return bits, register and vector state, flags,
    branch and switch traces, the return frame, and ordered writes.
    Deliberately unresolved targets, unsupported instructions, loops,
    and modeled faults reached their expected stops. The overlapping
    CFG fixture rejected the instruction span on every input, and
    validation reports that lift as inconclusive. All 73 focused tests
    passed, including the deliberately corrupted AST checks. Core passed
    1,279 tests with 80 ignored. The final unit rerun passed 1,096 tests
    with 9 ignored. All 55 MSVC tests passed, with the separate native
    AVX-512 unsigned-conversion check skipped on this host. Strict
    all-target core Clippy, workspace formatting, and the release policy
    check passed.
    [Seeded byte fixtures](<D:/Aletheia-build/ast-byte-coverage-20261127/byte-fixtures.log>) ·
    [Core tests](<D:/Aletheia-build/ast-byte-coverage-20261127/core.log>) ·
    [Final unit tests](<D:/Aletheia-build/ast-byte-coverage-20261127/unit-final.log>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-byte-coverage-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-byte-coverage-20261127/clippy.log>)
  - [x] Add the seeded differential harness and C2 call execution.
    Both evaluators use the shared input plan and synthetic call state.
    The harness compares branch traces, ordered C2 call events, ordered
    writes, the return frame, and the integer return value. It reports
    the first difference and identifies unsupported runs as inconclusive.
    A byte fixture with a direct and an indirect call matched across 64
    inputs. Changed call targets and missing writes produced divergence
    reports. The MSVC direct-call and stack-argument callers each matched
    on 64 inputs at both `/Od` and `/O2`.
    The full core suite passed 1,214 tests with 78 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 subcheck skipped.
    Strict all-target Clippy and workspace formatting passed.
    [Focused tests](<D:/Aletheia-build/ast-differential-20261127/focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-differential-20261127/core.log>) ·
    [MSVC regression tests](<D:/Aletheia-build/ast-differential-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-differential-20261127/clippy.log>)
  - [x] Validate multi-hop, scalar, indirect, and imported call fixtures.
    The validator maps pointer slots recorded by the lift and can replay
    supplied registers and read-only pages. It checks integer return
    expressions at their declared width, including `eax` returns from
    synthetic calls with nonzero upper `rax` bits. Changing one XMM
    argument produces a divergence at the first call event.
    The expanded MSVC suite added 1,984 AST and IR comparisons across
    scalar, multi-hop, indirect, string-helper, and Windows import
    fixtures. The import fixtures replay synthetic targets at `/Od`
    and `/O2`. Both indirect-call CLI reports matched all 64 inputs
    and preserved the sample's SHA-256.
    The full core suite passed 1,277 tests with 80 ignored. All 55 MSVC
    regression tests passed with the native AVX-512 unsigned-conversion
    subcheck skipped. Strict all-target core Clippy, workspace formatting,
    and the release policy check passed.
    [Focused tests](<D:/Aletheia-build/ast-call-matrix-20261127/focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-call-matrix-20261127/core-final.log>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-call-matrix-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-call-matrix-20261127/clippy.log>) ·
    [Pointer call](<D:/Aletheia-build/ast-call-matrix-20261127/pointer-call-validation.json>) ·
    [Indexed call](<D:/Aletheia-build/ast-call-matrix-20261127/indexed-call-validation.json>)
  - [x] Cover the compiled non-leaf exports with ordered C2 comparisons.
    C SEH and C++ exception fixtures matched on 512 supplied inputs
    across eight configurations. The replay initializes each counter
    in writable caller memory, and the imported exception routine uses
    a synthetic address. A changed target was caught at event zero in
    every configuration. The compiled fixture inventory lifted 1,080
    exports across 70 DLLs and identified 38 callers covered by ordered
    call regressions. The direct and stack-argument callees plus the
    multi-hop leaf also matched on 76 native runs. Core passed 1,279
    tests with 80 ignored. All 55 MSVC tests passed with the native
    AVX-512 unsigned-conversion check skipped on this host. Strict
    Clippy, workspace formatting, and the release policy check passed.
    [Export inventory](<D:/Aletheia-build/ast-exception-calls-20261127/export-call-inventory.json>) ·
    [Compiler regression tests](<D:/Aletheia-build/ast-exception-calls-20261127/msvc-final.log>) ·
    [Core tests](<D:/Aletheia-build/ast-exception-calls-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-exception-calls-20261127/clippy.log>)
  - [x] Wire `analyze --validate N` and report its validation outcome.
    The option accepts 1 through 512 inputs and enables the AST for each
    selected native Win64 function. Validation uses the original lift
    already prepared for decompilation. JSON records the seed, input
    counts, and matched, diverged, or inconclusive outcome. Failed
    validation returns exit status 1 and retains available pseudocode.
    The CLI test checks a 64-input match, an inconclusive vector fixture,
    the same reports in a mixed batch, and byte-identical sample files.
    The full core suite passed 1,215 tests and ignored 78. Strict all-target
    Clippy and workspace formatting passed.
    [Focused CLI test](<D:/Aletheia-build/ast-validate-cli-20261127/focused.log>) ·
    [Core tests](<D:/Aletheia-build/ast-validate-cli-20261127/core.log>) ·
    [Clippy](<D:/Aletheia-build/ast-validate-cli-20261127/clippy.log>)
- [x] Use the structured AST renderer by default for native Win64 (T04-M14).
  - [x] Measure parity with the legacy renderer on the compiled fixtures.
    The audit covered 1,106 function entries across the 70 fixture DLLs,
    including exports and exception-range entries. All AST reports passed
    `compare_decompilers.py`'s source-link and goto checks. Unresolved-transfer
    counts matched, and the AST emitted 153 gotos across the corpus compared
    with 164 from legacy. Six entries exceeded their individual legacy
    counts: four C SEH configurations with an unstructured forward branch
    and two loop configurations with a jump to the first test.
    [Baseline results](<D:/Aletheia-build/ast-default-20261127/baseline-summary.json>) ·
    [Affected pseudocode](<D:/Aletheia-build/ast-default-20261127/regressions.txt>)
  - [x] Resolve the six parity cases and verify every compiled fixture.
    The AST structures loops whose first jump skips the update, and
    forward branches that stay within unchanged SEH scopes. Seeded byte
    tests verified execution and preserved alternate entries and scope
    boundaries. Across the 1,106 compiled entries, the AST emitted 145
    gotos and legacy emitted 164. Each entry met the legacy goto limit,
    matched unresolved transfers, and had unique source lines with no
    dangling goto labels. The comparison tool accepted the default CLI
    report for the SEH fixture, including the file-backed filter link.
    All 55 MSVC regressions passed against the optimized core, with the
    separate native AVX-512 unsigned-conversion check skipped on this host.
    [Compiled parity](<D:/Aletheia-build/ast-default-20261127/final-summary.json>) ·
    [Comparator result](<D:/Aletheia-build/ast-default-20261127/seh-comparison-result.json>) ·
    [MSVC regressions](<D:/Aletheia-build/ast-default-20261127/msvc-final-release-core.log>)
  - [x] Switch the default and verify explicit legacy rendering and opt-in AST JSON.
    Original Win64 PE pseudocode uses Evidence in the CLI and native
    snapshot. Rust callers select `Renderer::Legacy` explicitly.
    `--ast` adds the typed tree and tokens to the same text and source
    locations. PE32 pseudocode uses the lightweight x86 renderer.
    `--validate 64` matched all 64 inputs on the synthetic jump table.
    All eight CLI integration tests and three Python comparison tests
    passed. The core unit rerun passed 1,122 tests with 9 ignored and
    3 in-flight RPC and string-search tests filtered. Renderer formatting
    and release policy checks passed. The all-target Clippy scan reported
    findings in the in-flight journal and image-string tests. Workspace
    formatting also flagged files in that batch.
    [Default CLI report check](<D:/Aletheia-build/ast-default-20261127/default-cli-direct.json>) ·
    [CLI validation](<D:/Aletheia-build/ast-default-20261127/default-cli-validate.json>) ·
    [CLI integration tests](<D:/Aletheia-build/ast-default-20261127/final-cli.log>) ·
    [Core unit tests](<D:/Aletheia-build/ast-default-20261127/final-unit-package-dir.log>) ·
    [Clippy findings](<D:/Aletheia-build/ast-default-20261127/clippy-findings.log>)
  - [x] Record renderer time and peak memory for a 10,000-instruction function.
    The optimized Win64 measurement recorded a 29.0 ms legacy median
    and a 35.8 ms AST median. Both peaked at 47.1 MiB of process working
    set. Both covered all 10,000 instructions in their source maps.
    [Analysis limits](limits.md#native-win64-renderer-measurement) ·
    [Timing and memory](<D:/Aletheia-build/ast-default-20261127/benchmark-initial.log>)
- [ ] Render native Win64 pseudocode in C with recovered variables (T04-M4).
  - [x] Report the failing C projection stage. Preserve the existing
    `unsupported_projection` JSON code and accept reports written before
    the stage and optional source address were added. A paired audit
    reproduced all 470 renderings and lifted functions in each symbol mode.
    Debugger source breakpoints traced all 151 generic refusals to the
    stack proof, with identical function identities and return sites in
    both modes. The two largest groups were 78 unproved memory accesses
    and 33 refusals involving home saves or incoming stack slots. The
    stripped trace recorded 111 exact failing instructions. The 78
    accesses comprised 70 reads and eight writes. At
    `musl_memcpy` `/Od` address `0x180001266`, the byte load follows
    a reload of the loop-carried source cursor from a private stack slot.
    All 1,547 core tests passed, with nine ignored. Strict all-target
    core Clippy passed.
    [Stripped audit](<D:/Aletheia-build/c-projection-refusals-20261202/04-stripped.json>) ·
    [Matching-PDB audit](<D:/Aletheia-build/c-projection-refusals-20261202/04-matching-pdb.json>) ·
    [Stack return sites](<D:/Aletheia-build/c-projection-refusals-20261202/05-stack-stripped.json>) ·
    [Failing instructions](<D:/Aletheia-build/c-projection-refusals-20261202/06-stack-instructions-stripped.json>) ·
    [Core tests](<D:/Aletheia-build/c-projection-refusals-20261202/02-core.log>) ·
    [Clippy](<D:/Aletheia-build/c-projection-refusals-20261202/03-clippy.log>)
  - [x] Preserve typed comparisons for branches and verify lazy memory reads.
    The Win64 AST records the source instruction, operands, relation, and
    signedness for proven register and immediate comparisons and bit tests.
    The proof requires the same reaching operand definitions at the branch.
    The evaluator uses the original flag effects for execution. Four
    comparison fixtures matched the IR branch trace on 256 inputs. The
    short-circuit loop on 64 inputs read memory once per admitted iteration
    and zero times when the first condition skipped the load.
    All 114 focused decompiler and 55 MSVC tests passed. The separate
    native AVX-512 unsigned-conversion check was skipped on this host.
    The CLI exposed the typed predicate and validated all 64 jump-table
    inputs. Both targeted CLI integration tests passed. Changed-file
    formatting and the release policy check passed. The all-target
    Clippy scan reported findings in the in-flight journal and
    image-string files.
    [Decompiler tests](<D:/Aletheia-build/ast-typed-conditions-20261127/final-decompile.log>) ·
    [MSVC tests](<D:/Aletheia-build/ast-typed-conditions-20261127/msvc.log>) ·
    [CLI predicate](<D:/Aletheia-build/ast-typed-conditions-20261127/cli-predicate.json>) ·
    [CLI integration tests](<D:/Aletheia-build/ast-typed-conditions-20261127/cli.log>) ·
    [Clippy findings](<D:/Aletheia-build/ast-typed-conditions-20261127/clippy-findings.log>)
  - [x] Bind register reads and writes to the recovered variable classes.
    The detailed AST records input bindings, reads, writes, integer
    returns, and incoming variable IDs at control-flow joins. A diamond
    fixture shared a variable across both writes and the return. A
    loop fixture preserved the separate incoming IDs at an interfering
    join and carried the prior value through a narrow register write.
    The fixtures matched IR execution on 128 inputs. The AST checker
    rejects dangling variable IDs and applies its node limit to the
    binding records. At 2,750 instructions, the CLI omitted the
    oversized binding table and returned the AST and source links.
    All 116 focused decompiler tests, both targeted CLI tests, and all
    55 MSVC tests passed. The separate native AVX-512 unsigned-conversion
    check was skipped on this host. The unfiltered core unit run passed
    1,128 tests with 9 ignored. The all-target Clippy scan was clean.
    Changed-file formatting and the release policy check passed.
    [Decompiler tests](<D:/Aletheia-build/ast-register-bindings-20261127/exact-decompile.log>) ·
    [Core unit tests](<D:/Aletheia-build/ast-register-bindings-20261127/core-unit.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-register-bindings-20261127/cli.log>) ·
    [Report size check](<D:/Aletheia-build/ast-register-bindings-20261127/report-budget.json>) ·
    [MSVC tests](<D:/Aletheia-build/ast-register-bindings-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-register-bindings-20261127/clippy-findings.log>)
  - [x] Render supported Win64 register-only functions in C using recovered
    variables. The Rust API preview emits typed arithmetic and structured
    branches with source-linked tokens. It records folded comparison sites
    and falls back to Evidence for unsupported effects. MSVC builds of the
    golden at `/Od` and `/O2` matched the reference on 256 inputs per build.
    The core run passed 1,132 unit tests,
    eight CLI tests, and 56 MSVC fixture tests. Strict all-target core
    Clippy, changed-file formatting, and the release policy check passed.
    [C golden](../rust/aletheia-core/tests/fixtures/ast_structured.golden.c) ·
    [Core unit tests](<D:/Aletheia-build/ast-c-preview-20261127/core-unit.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-preview-20261127/cli.log>) ·
    [MSVC C recompilation](<D:/Aletheia-build/ast-c-preview-20261127/c-roundtrip.log>) ·
    [MSVC fixture tests](<D:/Aletheia-build/ast-c-preview-20261127/msvc.log>) ·
    [Clippy](<D:/Aletheia-build/ast-c-preview-20261127/clippy.log>)
  - [x] Emit assignments for split control-flow joins in the C preview.
    The copies follow the selected incoming edge and retain its source
    address even when structuring removes a jump. Three loop fixtures
    cover a taken back edge, an unconditional back edge, and a branch
    with different assignments on its two outcomes. Each fixture passed
    64 AST and IR replays and 256 compiled C return checks per MSVC
    optimization setting (`/Od` and `/O2`). The fixed source snapshot passed
    1,146 core unit tests, eight CLI tests, and 57 MSVC fixture tests. Strict
    Clippy passed for the library and both exercised integration targets.
    The all-target run flagged three warnings in the concurrent
    `devirt_msvc` work. The .NET oracle and an AVX-512 execution check
    were unavailable on the test machine.
    [Core unit tests](<D:/Aletheia-build/ast-split-joins-20261127/core-unit-verified.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-split-joins-20261127/cli.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-split-joins-20261127/msvc.log>) ·
    [Scoped Clippy](<D:/Aletheia-build/ast-split-joins-20261127/clippy-scoped.log>) ·
    [All-target findings](<D:/Aletheia-build/ast-split-joins-20261127/clippy.log>)
  - [x] Elide dead register and flag effects in the register-only C preview.
    Win64 liveness keeps each observable register lane and flag. The AST
    records omitted instruction origins as `dead_register` or `dead_flags`,
    and records live comparisons used by predicates as `folded`. Partial
    writes preserve the old value when untouched lanes are live. The two
    generated C fixtures matched 1,024 reference results across MSVC `/Od`
    and `/O2`. The fixed source snapshot passed 1,148 core unit tests,
    eight CLI tests, and 58 MSVC fixture tests. Strict Clippy passed for the
    library and both exercised integration targets. All-target Clippy
    flagged two lints in the concurrent `devirt_msvc` work. The pinned .NET
    oracle and one AVX-512 execution check were unavailable on this host.
    [Core unit tests](<D:/Aletheia-build/ast-c-dce-20261127/core-unit.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-dce-20261127/cli.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-c-dce-20261127/msvc.log>) ·
    [C recompilation](<D:/Aletheia-build/ast-c-dce-20261127/c-roundtrip.log>) ·
    [Scoped Clippy](<D:/Aletheia-build/ast-c-dce-20261127/clippy-scoped.log>) ·
    [All-target findings](<D:/Aletheia-build/ast-c-dce-20261127/clippy-all.log>)
  - [x] Fold proven constant register reads in the C preview. Reaching
    definitions supply typed literals through direct writes, copies, and
    bitwise masks. The consumer retains its defining instruction origin,
    and assignments that feed no remaining C expression are elided. A
    fixture whose paths write different values retains its shared variable.
    The two fixtures matched 1,024 compiled C results at `/Od` and `/O2`.
    The fixed source snapshot passed 1,150 core, eight CLI, and 59 MSVC
    fixture tests, as well as strict all-target core Clippy. The pinned
    .NET oracle and one AVX-512 execution check were unavailable.
    [Core unit tests](<D:/Aletheia-build/ast-c-fold-20261127/core-unit.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-fold-20261127/cli.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-c-fold-20261127/msvc-verified.log>) ·
    [C recompilation](<D:/Aletheia-build/ast-c-fold-20261127/c-roundtrip-verified.log>) ·
    [All-target Clippy](<D:/Aletheia-build/ast-c-fold-20261127/clippy-all-verified.log>)
  - [x] Render scalar memory moves, updates, and effective addresses in the
    C preview. Width-specific helper calls keep memory reads and writes in
    instruction order. Address expressions preserve scaled indices,
    displacement, and 32-bit wrapping. Inferred record arguments render as
    `void *` with the type evidence retained in the AST.
    The MSVC check matched 512 inputs across `/Od` and `/O2`, checking load
    and store order, memory contents, discarded reads, record-pointer
    access, and address wrapping. All 126 decompiler unit tests, eight CLI
    tests, and 60 MSVC fixture tests passed. The full source snapshot had
    1,188 passing unit tests and a failure in the in-flight Windows debugger
    test tracked by T08-P5. Strict Clippy stopped on a lint in that package's
    breakpoint module. The all-target warning inventory reported zero
    warnings in the changed files.
    [Decompiler tests](<D:/Aletheia-build/ast-c-memory-20261127/decompile-unit.log>) ·
    [Core suite](<D:/Aletheia-build/ast-c-memory-20261127/core-unit.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-memory-20261127/cli.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-c-memory-20261127/msvc.log>) ·
    [C recompilation](<D:/Aletheia-build/ast-c-memory-20261127/c-roundtrip.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-memory-20261127/clippy-all.log>) ·
    [Warning inventory](<D:/Aletheia-build/ast-c-memory-20261127/clippy-inventory-summary.log>)
  - [x] Preserve scalar memory comparisons in the C preview. Capture the
    comparison operands at the original instruction so a later write cannot
    change the branch. Keep a short-circuited read lazy and retain reads when
    their flags are dead. The generated C matched 256 inputs each at `/Od`
    and `/O2`, including read counts, write order, and return values.
    Core unit tests passed 1,195 cases with nine ignored. All eight CLI tests
    and 67 MSVC fixtures passed. The host lacked AVX-512F for one native
    unsigned-conversion subcheck.
    [Core and CLI tests](<D:/Aletheia-build/ast-c-memory-predicates-20261128/integration-test.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-c-memory-predicates-20261128/msvc-all.log>) ·
    [C recompilation](<D:/Aletheia-build/ast-c-memory-predicates-20261128/c-roundtrip.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-memory-predicates-20261128/integration-clippy.log>)
  - [x] Recover typed branch predicates for signed orderings and unsigned
    `JBE` and `JA` after `TEST`. They compare the bitwise result with zero
    at the operand width. The AST kept the source of each predicate and
    matched lifted execution. All 129 decompiler tests passed. MSVC C
    recompilation matched 294 return values at `/Od` and 294 at `/O2`.
    The 70-image instruction corpus still produced 40 C reports without
    AST violations or visible machine identifiers. The 68-test MSVC suite
    and strict Clippy passed. The host lacked AVX-512F for the native
    unsigned-scalar conversion subcheck.
    [Decompiler tests](<D:/Aletheia-build/ast-c-test-ordering-20261128/decompile-unit.log>) ·
    [C recompilation](<D:/Aletheia-build/ast-c-test-ordering-20261128/msvc-roundtrip.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-test-ordering-20261128/corpus-preview.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-test-ordering-20261128/msvc-all.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-test-ordering-20261128/clippy.log>)
  - [x] Expose the C preview in the single-file and batch CLI. The
    `--c` flag keeps pseudocode in `decompiled` and reports the rendered
    dialect, instruction budget, and typed reason for an incomplete C
    result in `engines.decompiler`. An incomplete traversal uses Evidence.
    All 11 CLI process tests passed, covering C, unsupported instructions,
    the traversal limit, batch outcomes, unsupported inputs, and malformed
    input. Default, `--ast`, and `--validate` reports matched the prior
    build on the known-source short-circuit fixture.
    [CLI tests](<D:/Aletheia-build/ast-c-preview-cli-20261128/cli.log>) ·
    [Schema comparison](<D:/Aletheia-build/ast-c-preview-cli-20261128/compatibility.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-preview-cli-20261128/corpus-preview.log>)
  - [x] Render integer `SETcc` predicates through the shared comparison
    table and existing byte writes. Capture the predicate at its flag
    definition when the original operands may change or involve memory.
    The CLI reports typed refusals, including the instruction address for
    a parity condition. The optimized C fixture contributed 36 eligible
    exports, and the MASM fixture contributed six. Recompilation matched
    10,212 native results at each of `/Od` and `/O2`. The original `/Od`
    C fixture emitted branches for all 36 exports. The 70-image audit
    still produced 40 C reports with no AST violations or machine names.
    All 139 decompiler tests, 11 CLI process tests, 70 MSVC tests, and
    scoped strict Clippy passed. The native unsigned-scalar conversion
    subcheck required AVX-512F, which the test host lacked.
    [CLI tests](<D:/Aletheia-build/ast-c-setcc-integration-20261128/cli.log>) ·
    [Recompilation](<D:/Aletheia-build/ast-c-setcc-integration-20261128/msvc.log>) ·
    [Decompiler tests](<D:/Aletheia-build/ast-c-setcc-integration-20261128/decompile-unit.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-setcc-integration-20261128/msvc-all.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-setcc-integration-20261128/corpus-preview.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-setcc-integration-20261128/clippy.log>)
  - [x] Render narrow register writes when entry liveness proves the old
    register value is dead. The renderer falls back when a reachable
    path can still observe an incoming lane. The new accumulator fixture
    matched 256 native returns at each of /Od and /O2. Byte-store checks
    also matched the expected write and observed zero reads. All 140
    decompiler tests, 70 MSVC tests, 11 CLI tests, and scoped strict
    Clippy passed. The native unsigned conversion subcheck requires
    AVX-512F and did not run on this host. The fixed 70-image audit
    rendered 40 of 1,106 functions in C with valid ASTs and no machine
    identifiers.
    [Decompiler tests](<D:/Aletheia-build/ast-c-entry-lanes-20261128/decompile-unit.log>) ·
    [Native and recompiled C](<D:/Aletheia-build/ast-c-entry-lanes-20261128/msvc.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-entry-lanes-20261128/msvc-all.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-entry-lanes-20261128/cli.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-entry-lanes-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-entry-lanes-20261128/corpus-preview.log>)
  - [x] Render register-source conditional moves from a proved integer
    comparison. The 16-bit fixture preserves the other register lanes.
    The 32-bit fixture and self-move clear the upper half on both paths.
    The renderer captures a comparison before its operands are overwritten
    and uses Evidence for conditional moves with a memory source. Each
    recompile level, /Od and /O2, matched 10,000 native returns across four
    MASM exports. All 143 decompiler tests, 11 CLI tests, and scoped
    strict Clippy passed. The fixed corpus still produced 40 C reports
    across 1,106 functions with valid ASTs and no register or flag
    identifiers.
    [Decompiler tests](<D:/Aletheia-build/ast-c-cmov-20261128/decompile-gate.log>) ·
    [Native and recompiled C](<D:/Aletheia-build/ast-c-cmov-20261128/recompiled-c.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-cmov-20261128/cli.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-cmov-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-cmov-20261128/corpus-preview.log>)
  - [x] Render proved comparison chains as C switches. The renderer uses
    the recovered selector at the original comparison, groups labels for
    shared case bodies, and emits unsigned literals for high 64-bit case
    values. Each of three MASM exports matched 256 native returns at both
    /Od and /O2. All 145 decompiler tests, 11 CLI tests, and scoped strict
    Clippy passed. The fixed audit increased from 40 to 41 C reports out
    of 1,106 functions, with valid ASTs and no register or flag identifiers.
    [Decompiler tests](<D:/Aletheia-build/ast-c-comparison-switch-20261128/decompile.log>) ·
    [Native and recompiled C](<D:/Aletheia-build/ast-c-comparison-switch-20261128/native-and-c.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-comparison-switch-20261128/cli.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-comparison-switch-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-comparison-switch-20261128/corpus-preview.log>) ·
    [Combined checks on the shared checkout](<D:/Aletheia-build/ast-c-comparison-switch-20261128/shared-integration>)
  - [x] Render legacy and VEX scalar XMM moves in straight-line Win64 leaves
    with supported signatures. The C preview carries 32- and 64-bit values
    through integer locals and width-specific memory hooks. Typed refusals
    distinguish an unsupported scalar ABI signature from an undefined lane
    inside a supported signature. The proof rejects reads of unrepresented
    upper bits and writes to nonvolatile XMM registers.
    Twenty-six exports from optimized SSE and AVX2 builds and the MASM
    fixtures passed 3,936 comparisons across both C recompile levels.
    Return values and final memory came from native execution. MASM event
    order came from the authored instructions, and compiler-generated
    wrappers used the lifted event order. The `/Od` input wrappers stayed
    in Evidence because of stack spills. The fixed 70-image instruction
    corpus produced 55 valid C reports out of 1,106 functions, with no
    visible machine identifiers. All 160 decompiler tests, 18 CLI target
    tests, 73 MSVC tests, and scoped strict Clippy passed. The native
    AVX-512F unsigned conversion subcheck did not run on this host.
    [Scalar MSVC and MASM cases](<D:/Aletheia-build/ast-c-scalar-integration-20261128/focused.log>) ·
    [Decompiler tests](<D:/Aletheia-build/ast-c-scalar-integration-20261128/decompile.log>) ·
    [Call regression tests](<D:/Aletheia-build/ast-c-scalar-integration-20261128/calls.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-scalar-integration-20261128/cli.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-scalar-integration-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-scalar-integration-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-scalar-integration-20261128/corpus-preview.log>)
  - [x] Expose the C preview and typed Evidence fallback in the Workbench.
    The Decompile pane requests it for the selected function in an original
    Win64 PE. The pinned static worker returns the actual dialect, lift
    budget, refusal, and source locations. A refusal address can open its
    instruction when the current code view contains it. All 90 frontend
    tests, 30 desktop unit tests, and six Windows AppContainer tests
    passed. Frontend lint, the production bundle, and scoped strict
    Clippy passed.
    [Frontend tests](<D:/Aletheia-build/ast-c-preview-workbench-20261128/frontend-tests.log>) ·
    [Production bundle](<D:/Aletheia-build/ast-c-preview-workbench-20261128/frontend-build.log>) ·
    [Windows static worker tests](<D:/Aletheia-build/ast-c-preview-workbench-20261128/static-worker.log>) ·
    [Desktop unit tests](<D:/Aletheia-build/ast-c-preview-workbench-20261128/app-unit.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-preview-workbench-20261128/clippy.log>)
  - [ ] Verify the C golden, corpus reference counts, and T04-M3 semantic
    checks before making C the default dialect.
    A baseline scan of 70 MSVC fixture binaries covered 1,106 functions.
    The 14 C reports passed AST validation and had zero visible register or
    flag identifiers. The other 1,092 reports used Evidence. This fixture
    set is skewed toward vector instruction tests. MXCSR and vector memory
    operations were the most frequent unsupported operations, and 186
    fallback functions contained integer memory moves or updates. The
    scalar memory follow-up on the same binaries produced 39 C reports
    and 1,067 Evidence reports. Of the 39 C reports, 24 used memory helpers.
    After adding memory comparisons, the same corpus produced 40 C reports,
    25 with memory helpers, and 1,066 Evidence reports. All 40 C reports
    passed AST validation with zero visible register or flag identifiers.
    The first-refusal audit after comparison switches found 824 functions
    stopped at `StoreMxcsr`, 113 at signature recovery, and 35 at an
    unsupported integer update. The most frequent non-SIMD fixture groups
    among those updates contain calls or stack frames.
    [Memory comparison audit](<D:/Aletheia-build/ast-c-memory-predicates-20261128/corpus-preview-ranked.log>) ·
    [Baseline corpus audit](<D:/Aletheia-build/ast-c-fold-20261127/corpus-preview-ranked.log>) ·
    [Memory coverage audit](<D:/Aletheia-build/ast-c-memory-20261127/corpus-preview-ranked.log>) ·
    [First-refusal audit](<D:/Aletheia-build/ast-c-comparison-switch-20261128/shared-integration/typed-refusal-audit.tsv>)

    The first static `ordinary-v1` audit checked all 38 DLL and truth
    digests and kept all 470 identities in the counts. C rendered 32 of
    235 `/Od` functions and 53 of 235 `/O2` functions. All 85 C reports
    had an AST, token spans, the expected entry, and instructions inside
    the frozen chunks. Their rendered identifiers and AST metrics had
    zero machine-register or flag references. Another 269 Evidence
    reports had complete disassembly and lifting. Calls were the first
    refusal in 170 rows. There were 85 local call records without a
    closed leaf proof, 74 direct calls without a call summary, and 11
    indirect calls without a call summary. Native equivalence across
    the frozen corpus remains required for Tier 1.
    [Ordinary audit by identity, recipe, and program](<D:/Aletheia-build/c-ordinary-v1-audit-20261129/ordinary-preview-audit.json>)

    Rechecked on `51c9695`. The structured C golden matched 512 native
    returns across `/Od` and `/O2`. All 38 frozen DLL and truth digests
    matched. The current C previews cover 122 of 235 `/Od` functions and
    135 of 235 `/O2` functions. All 257 C reports have ASTs and token
    spans, start at the expected entry, stay inside their frozen chunks,
    and contain no renderer-generated machine register or flag references.
    Calls are the first refusal in 87 rows and stack projection in 72.
    Another 182 Evidence reports have complete lifts and frames. The
    native-equivalence and default-dialect gates remain open.
    [Current ordinary audit](<D:/Aletheia-build/t04-current-tail-qualification-20261203/ordinary-preview-audit.json>) ·
    [C golden replay](<D:/Aletheia-build/t04-current-tail-qualification-20261203/c-golden.log>)

    Acyclic Win64 integer call summaries now let the C preview bind a
    non-leaf local target when every direct child call has a closed
    proof. The summary checks local stack allocation, initialized stack
    arguments, and volatile state across calls. Recursive edges, nested
    pointer effects, and insufficient home space prevent composition.
    The `ir_call_chain`
    fixture projects its root and middle for both `/Od` and `/O2`. The
    C rebuilt at both optimization levels matched the native returns.
    On the same 470 frozen identities, C now renders 33 `/Od` and 53
    `/O2` functions. The added projection is musl `ispunct` at `/Od`.
    All 85 prior projections remain available and first call refusals
    fall from 170 to 169. The projected C for `ispunct` and all four of
    its callees matched the frozen DLL for all 256 byte values and EOF
    at each rebuild optimization level.
    [Call-summary audit](<D:/Aletheia-build/c-closed-local-call-summary-20261129/ordinary-preview-audit.json>) ·
    [Frozen `ispunct` native comparisons](<D:/Aletheia-build/c-closed-local-call-summary-20261129/ispunct-native.log>)

    Independent review passed for the composed proof. The follow-up
    cases exercise live flags and volatile registers, parent locals
    adjacent to and overlapping child home space, and outgoing arguments
    initialized on only one path. The suite also covers refusals for
    global reads, pointer-reading children, indirect calls, recursion,
    tail transfers, and partial-width child results. Removing the
    volatile-state guard in an isolated build made the live-flag case fail.
    [Independent call-summary review](<D:/Aletheia-build/claude-evidence/call-summary-review/REVIEW.md>) ·
    [Call-summary regression tests](<D:/Aletheia-build/c-closed-local-call-summary-review-20261129/focused.log>)

    The C preview now renders immediate register shifts when their flags
    are dead. It preserves untouched register bytes, reproduces 32-bit
    zero-extension, and uses the lift's masked count. A live-carry case
    stays in Evidence and identifies the shift instruction in the refusal.
    The MASM fixture matched 1,869 native results at each C rebuild
    optimization level. On the 470 frozen identities, C now renders
    36 of 235 `/Od` and 60 of 235 `/O2` functions. All 86 earlier
    C projections remain, and first refusals at shifts fell from 32 to 1.
    Recompiled C for the newly projected `mix64` and `byte_swap_u32`
    matched the frozen DLL on 517 inputs each at both optimization levels.
    [Immediate-shift corpus audit](<D:/Aletheia-build/c-integer-shifts-20261129/ordinary-preview-audit.json>) ·
    [Frozen integer native comparisons](<D:/Aletheia-build/c-integer-shifts-20261129/frozen-native.log>)

    Local call proofs now accept shifts, negation, bitwise complement,
    and register bit updates with the same operand and memory checks as
    other integer instructions. The multi-hop fixture uses a shifting
    leaf, and a regression rejects a shift that writes outside proved
    memory. Six previously unproved first-call sites now have proofs.
    Five callers gain C, for 37 of 235 `/Od` and 64 of 235 `/O2`
    functions. All 96 earlier projections remain. Recompiled
    `musl_nrand48`, `musl_jrand48`, and their shared projected helper
    matched the frozen DLL's returns and state changes on 260 seeds
    at each rebuild optimization level. The test adapter translates
    the coefficient table's preferred address into the loaded image.
    [Call-proof corpus audit](<D:/Aletheia-build/c-local-call-coverage-20261129/ordinary-preview-audit.json>) ·
    [Recovered call proofs](<D:/Aletheia-build/c-local-call-coverage-20261129/recovered-proofs.json>) ·
    [Frozen PRNG native comparisons](<D:/Aletheia-build/c-local-call-coverage-20261129/frozen-native.log>)

    The same investigation found 49 calls to named import-table stubs
    among the 79 direct calls without a summary. The inventory links
    each call to its file-backed stub, IAT slot, and imported symbol.
    [Direct call target inventory](<D:/Aletheia-build/c-local-call-coverage-20261129/direct-targets.json>)

    Return recovery preserves all 64 bits when reachable definitions
    mix full-width `RAX` writes with zero-extending `EAX` writes. The
    five frozen functions that previously lost their results now emit
    an integer return. The CLI covers the mixed-width case, a partial
    accumulator write, and an untouched accumulator. Evidence marks
    unresolved results explicitly and C reports `unresolved_return`
    when the return is the remaining obstacle. The frozen audit retains
    37 `/Od` and 63 `/O2` C projections. The only newly refused row is
    `musl_remque` at `/O2`, where the input binary leaves RAX untouched
    on one path and writes a scratch value on the other.
    The focused WP8 rerun matched the native oracle on all 375 planned
    cases across the five repaired functions at each C rebuild level.
    The compiled C hashes match the final preview sources for all five.
    [Return-width corpus audit](<D:/Aletheia-build/c-return-width-v2-20261129/ordinary-preview-audit.json>) ·
    [Frozen return projections](<D:/Aletheia-build/c-return-width-v2-20261129/frozen-returns.log>) ·
    [Native return comparisons](<D:/Aletheia-build/claude-evidence/WP8/round2/tests/focused-returns.txt>)

    Direct calls through file-backed six-byte IAT jumps now use the
    named import hook when the thunk is in executable, non-writable
    code. The lift preserves the direct target and the import report
    records the thunk and IAT slot. Selected CRT signatures carry
    pinned SDK or MSVC header hashes, which the Workbench displays.
    The replay test covers the named import, a writable thunk, and an
    unbound slot. The frozen audit resolved 45 of the 49 named direct
    import targets from the previous survey. C reaches 38 of 235
    `/Od` and 64 of 235 `/O2` functions, with every earlier projection
    retained. Recompiled `musl_memcpy` and `musl_lcong48` matched
    272 guarded copies and 258 state updates at each rebuild level.
    The `lcong48` adapter maps the preferred image address to the
    test buffer. The four callback import sites stay in Evidence.
    [Direct import bindings](<D:/Aletheia-build/c-import-thunks-20261129/thunk-bindings.json>) ·
    [Import thunk corpus audit](<D:/Aletheia-build/c-import-thunks-20261129/ordinary-preview-audit.json>) ·
    [Frozen import comparisons](<D:/Aletheia-build/c-import-thunks-20261129/memcpy-native.log>)

    AST validation applies reproducible external-call changes to modeled
    writable memory. The original reload matches on both evaluators.
    A mutation that reuses a pre-call value diverges on the writable
    input, with the same difference on replay. The read-only case
    still matches. The frozen `musl_memcpy` and `musl_lcong48` CLI reports
    still match all 64 synthetic inputs apiece.
    [Stale-load validation regression](<D:/Aletheia-build/ast-external-memory-20261129/focused.log>) ·
    [Frozen caller replay](<D:/Aletheia-build/ast-external-memory-20261129/frozen-synthetic-64.log>)

    The CLI checks the C renderer's full-buffer invalidation separately
    from bounded replay. A reload at offset 24 from a 32-byte stack
    buffer after `memset` stays in Evidence, including when the buffer
    is the import destination. For a private buffer, a fresh store to
    byte 24 after the call restores eligibility for C.
    [Opaque import buffer regression](<D:/Aletheia-build/c-opaque-import-buffer-20261129/cli.log>)

    Known returning void imports emit calls without a result assignment.
    A proven tail jump emits the call and a bare return. The process
    fixtures cover `Sleep`, `free` through a direct thunk, a later
    definition of EAX, and refusal when an undefined result is read,
    when exit results disagree, or when control never returns.
    The same frozen corpus reaches 38 of 235 `/Od` and 66 of 235
    `/O2` functions. Both xxHash free helpers gain C with no losses.
    Each matches 64 synthetic inputs. Rebuilds at both levels match
    128 native return cases per helper and record one exact pointer
    argument per call through the test free hook.
    [Void import process fixtures](<D:/Aletheia-build/c-void-imports-20261129/focused.log>) ·
    [Frozen corpus comparison](<D:/Aletheia-build/c-void-imports-20261129/comparison.json>) ·
    [Recompiled free helper comparisons](<D:/Aletheia-build/c-void-imports-20261129/frozen-free-native.log>)

    Branches can test a register value written by the same ALU
    instruction that supplies their flags. The C operand uses the
    write binding at the original width. Exact `CMP` and `TEST`
    definitions can also reach across a control-flow edge.
    Seven more `/O2` functions reach C, bringing the frozen totals to
    38 of 235 `/Od` and 73 of 235 `/O2` with no losses.
    Recompilation matched 4,568 MASM cases and 2,705 cases across
    `popcount_u64`, `saturating_add_i32`, and `command_weight` at
    each rebuild level. A mutation that reads the pre-update value
    diverges. A rejected C projection now preserves the Evidence
    tree, and a lone backward entry jump with an unproven tail target
    reports its source and target in Evidence.
    [Frozen corpus comparison](<D:/Aletheia-build/c-alu-predicates-20261129/comparison.json>) ·
    [MASM comparisons](<D:/Aletheia-build/c-alu-predicates-20261129/native-recompile-final.log>) ·
    [Frozen return comparisons](<D:/Aletheia-build/c-alu-predicates-20261129/frozen-pure-final.log>) ·
    [Evidence fallback regressions](<D:/Aletheia-build/c-alu-predicates-20261129/fallback-final.log>)

    Full-width RIP-relative data addresses now emit a typed RVA helper
    when the original instruction bytes and image mapping establish
    their origin. Nine WP8 refusals now have exact LEA RVAs in emitted
    C and identical lifted instructions. The remaining refusal came
    from the scorer treating a valid `UINT64_MAX` literal as a parse
    failure. The 470-function preview remains at 38 `/Od` and 73
    `/O2`, and all 89 formerly validated rows still render without the
    new hook. Both zlib accessors match returned RVAs and bytes from
    distinct loaded image copies at each rebuild level. The musl
    `seed48` projection matches 128 returned pointers and global state
    updates per rebuild level. A wrong-RVA mutation diverges. The
    scorer runtime and image-aware score remain in the WP8 follow-up.
    [Exact helper scope](<D:/Aletheia-build/c-image-address-20261129/hook-scope.log>) ·
    [Frozen preview audit](<D:/Aletheia-build/c-image-address-20261129/comparison.json>) ·
    [Relocated native comparisons](<D:/Aletheia-build/c-image-address-20261129/native-relocation.log>)

    Local integer callees can now qualify for a C hook when each
    full-width nonvolatile `PUSH` has a matching `POP` from the same
    private slot on every return path. The proof excludes overlapping
    memory accesses, uses of the caller's original saved bits, pointer
    accesses while saves are live, and saves within a nested call's home
    space. The process fixtures check leaf and nested proofs and seven
    refusal cases. Recompiled C matched 2,112 MASM cases across `/Od`
    and `/O2`, including return values and RBX and R12 preservation.
    Optimized musl `ispunct` gains C, bringing the frozen preview to
    38 of 235 `/Od` and 74 of 235 `/O2` functions with no losses. The
    recompiled five-function `ispunct` call chain matched all 256 byte
    inputs and EOF at each rebuild level.
    [CLI regression](<D:/Aletheia-build/c-callee-saves-20261129/focused.log>) ·
    [MASM comparisons](<D:/Aletheia-build/c-callee-saves-20261129/native-recompile.log>) ·
    [Frozen preview audit](<D:/Aletheia-build/c-callee-saves-20261129/comparison.json>) ·
    [Frozen `ispunct` comparisons](<D:/Aletheia-build/c-callee-saves-20261129/ispunct-native.log>)

    Direct and mutual recursion qualify for integer C hooks when the
    component has a reachable base return and every member passes the
    signature and private frame proofs. The CLI covers a forwarded
    argument and return across a cycle, a component without a base
    return, and a member that reads a clobbered register after a call.
    The frozen preview gains both factorial rows plus `/Od` Fibonacci
    and the two Hofstadter functions. Coverage is 42 of 235 `/Od` and 75
    of 235 `/O2`. All 112 earlier C sources, ASTs, and tokens match their
    previous output. The five gained rows match all 209 frozen inputs
    at each rebuild level. Self-recursive, mutually recursive, and
    enclosing MASM callers match 5,490 results across two- and
    three-member fixtures at both rebuild levels.
    [Recursive CLI fixture](<D:/Aletheia-build/c-recursive-integer-20261129/focused.log>) ·
    [Frozen preview audit](<D:/Aletheia-build/c-recursive-integer-20261129/comparison.json>) ·
    [Frozen native comparisons](<D:/Aletheia-build/c-recursive-integer-20261129/frozen-native.log>) ·
    [Retained C outputs](<D:/Aletheia-build/c-recursive-integer-20261129/retained-c-comparison.json>) ·
    [Two-member MASM fixture](<D:/Aletheia-build/c-recursive-integer-20261129/native-recompile.log>) ·
    [Three-member MASM fixture](<D:/Aletheia-build/c-recursive-integer-20261129/three-member/native-recompile.log>)

    The independent recursion review passed. The CLI regression rejects
    a reload from the outgoing home area after a recursive callee writes
    to it. Moving the same spill to the current function's home slot
    yields C that matches 256 native inputs at each rebuild level. The
    CLI also checks mixed result widths, unbalanced frames, flags live
    across a call, and partial or unwritten base results.
    [Independent review](<D:/Aletheia-build/claude-evidence/recursive-review/REVIEW.md>) ·
    [Stack-home comparison](<D:/Aletheia-build/c-recursive-review-20261129/native-home.log>) ·
    [CLI review regressions](<D:/Aletheia-build/c-recursive-review-20261129/cli.log>)

    The separate archived instruction-semantics suite rendered 72 of
    1,106 functions as C across 70 DLLs. All 72 passed AST validation and
    token checks with zero machine-register or flag references. The
    structured golden matched 256 returns at each of `/Od` and `/O2`.
    All 176 decompiler unit tests and 82 MSVC fixture tests passed,
    including lazy memory reads and ordered call regressions. The native
    unsigned scalar conversion subcheck requires AVX-512F, which is
    unavailable on this host.
    [Instruction suite audit](<D:/Aletheia-build/c-ordinary-v1-audit-20261129/instruction-audit.log>) ·
    [Decompiler unit tests](<D:/Aletheia-build/c-ordinary-v1-audit-20261129/decompile-unit.log>) ·
    [MSVC tests](<D:/Aletheia-build/c-ordinary-v1-audit-20261129/msvc.log>)
- [x] Promote stack variables and render Win64 calls (T04-M5).
  - [x] Promote initialized private stack and register home slots into C
    locals in fixed Win64 frames. Frame analysis supplies their entry-relative
    offsets. The C proof checks balanced stack adjustments, dead adjustment
    flags, non-overlapping typed slots, and writes on every path before a read.
    Tests check fallback for skipped initialization, overlapping slots,
    escaped addresses, and potential external aliases. Three fixtures
    originally compiled at `/Od` and `/O2` each matched 256 native returns
    at both C recompile levels, for 3,072 comparisons. All 147 decompiler
    tests, 11 CLI tests, 70 MSVC tests, and scoped strict Clippy passed.
    The native unsigned conversion subcheck requires AVX-512F and did not
    run on this host. The 70-image audit produced 41 valid C reports with
    no generated register or flag identifiers.
    [Decompiler tests](<D:/Aletheia-build/ast-c-win64-stack-20261128/decompile.log>) ·
    [Native and recompiled C](<D:/Aletheia-build/ast-c-win64-stack-20261128/native-and-c.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-win64-stack-20261128/cli.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-stack-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-stack-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-stack-20261128/corpus-preview.log>)
  - [x] Promote RBP-relative locals and prove nonvolatile push/pop saves in
    fixed Win64 frames. The proof checks save lifetimes at joins and restores
    every saved register from its original slot before returning. Three MASM
    fixtures cover direct and offset RBP setup and the use of R12 as a
    saved register. Each recompile level matched 768 native returns and
    RBX, RBP, and R12 values. All three unwind records matched the decoded
    prologues. The v1 unwind reader accepts MASM's repeated frame-register
    number when it agrees with the header and rejects a mismatched number.
    The CLI validator matched 64 inputs per export. All 149 decompiler tests,
    7 unwind decoder tests, 11 frame analysis tests, 11 CLI tests, 70 MSVC
    tests, and scoped strict Clippy passed. The AVX-512F native conversion
    subcheck did not run on this host. The 70-image audit produced 41 C
    reports with valid ASTs and no generated register or flag identifiers.
    [C preview tests](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/decompile.log>) ·
    [Native and recompiled C](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/native-and-c.log>) ·
    [Unwind decoder tests](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/unwind.log>) ·
    [Frame analysis tests](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/frame.log>) ·
    [CLI validation](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/rbp_offset-validation.json>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/msvc-final.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-frame-pointer-20261128/corpus-preview.log>)
  - [x] Promote read-only incoming scalar stack slots into positional C
    parameters. The existing Win64 argument analysis supplies entry reads
    and widths. The C signature preserves unused positions with 64-bit
    placeholders. The validator maps the recovered stack positions within
    its existing limit. The fixtures matched 3,584 native returns across
    `/Od` and `/O2`, including fifth, seventh, ninth, and RBP-relative
    fifth arguments. The CLI validator matched 448 inputs. Tests also check
    Evidence fallback for an interior byte slice and a write to a caller's
    incoming slot. All 151 decompiler tests, 3 call-analysis tests, 11 CLI
    tests, 70 MSVC tests, and scoped strict Clippy passed. The AVX-512F
    native conversion subcheck did not run on this host. The 70-image
    audit produced 41 C reports with valid ASTs and no generated register
    or flag identifiers.
    [Decompiler tests](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/decompile-final.log>) ·
    [Native returns and CLI validation](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/native-final.log>) ·
    [RBP-relative argument](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/rbp-final.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/cli-final.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/msvc-final.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/clippy-final.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-stack-args-20261128/corpus-preview.log>)
  - [x] Render direct Win64 integer calls to proven local, frameless leaf
    functions. C emits one typed `aletheia_call_<rva>` declaration per target
    and maps each invocation to its original instruction. The proof checks
    argument positions, call-time register definitions, initialized outgoing
    stack slots, and the reserved home area. Recompiled C links a hook for
    the target RVA in the selected image. Callers that read flags, other
    volatile registers, or the clobbered home area after the call fall back
    to Evidence. The `ir/liveness.rs` hunk adds an instruction-effect override
    used by C projection. The default solver and junk finder use their original
    effects. The MSVC and MASM fixtures matched 288 native returns across both
    recompilation levels and checked argument order, a discarded result, and
    the three fallback cases. The CLI validator matched 192 modeled inputs.
    All 151 decompiler, 17 liveness, 3 call-analysis, 11 CLI, and 71 MSVC
    tests passed, along with strict Clippy for core and the CLI and MSVC test
    targets. The native unsigned scalar conversion subcheck requires
    AVX-512F and did not run on this host. The 70-image audit produced
    45 valid C reports, up from 41, with zero AST violations or generated
    register or flag identifiers.
    [Native and recompiled C](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/native-focused.log>) ·
    [CLI validation](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/call_twice.json>) ·
    [Decompiler tests](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/decompile-final.log>) ·
    [Liveness tests](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/liveness.log>) ·
    [Call analysis](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/calls.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/cli.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-direct-calls-20261128/corpus-preview.log>)
  - [x] Render direct calls to integer leaves with bounded fixed RSP frames.
    The caller and callee proofs share fixed adjustment decoding. The
    callee proof requires initialized private reads, restored RSP at every
    return, and dead flags at each adjustment. The caller can pass the low
    bytes of a proven wider stack store at the recovered argument width.
    Recompiled C matched 192 native results for the framed leaf, 96 for the
    widened stack slot, and 512 for the existing six-argument fixture with
    a 64-bit return. The CLI matched 320 modeled inputs. The two MASM
    negatives stayed in Evidence for an uninitialized local read and a
    branch on stack-adjustment flags. The 70-image audit produced 55 valid C
    reports with zero AST violations or generated machine identifiers.
    All 160 decompiler, 11 frame, 3 call-graph, 18 CLI target, and 73 MSVC
    tests passed, along with scoped strict Clippy. The native AVX-512F
    unsigned conversion subcheck did not run on this host.
    [Framed and widened argument cases](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/focused-final.log>) ·
    [Six-argument native results](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/native-stock-final.log>) ·
    [CLI replay and fallback checks](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/cli-replay.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-framed-callees-20261128/corpus-preview.log>)
  - [x] Render local Win64 calls with proven fixed-offset accesses through
    entry pointer arguments. Call evidence records reads, writes, and the
    minimum object extent. C passes the argument through a `void *` hook.
    The callee proof treats incoming objects as separate from its private
    frame and checks every memory operand. The caller proof rejects stack
    address escapes and invalidates promoted locals after pointer writes.
    A read-only pointer call preserved a promoted local in the MASM fixture.
    A pointer into the caller's frame and a promoted stack read after a
    pointer write both produced Evidence fallback. The existing `call_mix`
    fixture matched 192 native and recompiled C runs across `/Od` and `/O2`,
    checking the call inputs and writes to the pointed-to object. The CLI
    matched 128 modeled inputs, with pointer writes covered by native replay.
    The fixed audit produced 57 C reports across 1,106 functions, up from 55,
    with zero AST or token violations. All 160 decompiler, 11 frame,
    3 call-graph, 18 CLI, and 74 MSVC tests passed, along with scoped strict
    Clippy. The host skipped the native unsigned scalar conversion subcheck
    that requires AVX-512F.
    [Native and recompiled C](<D:/Aletheia-build/ast-c-pointer-calls-20261128/focused-final.log>) ·
    [CLI replay](<D:/Aletheia-build/ast-c-pointer-calls-20261128/cli-replay.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-pointer-calls-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-pointer-calls-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-pointer-calls-20261128/corpus-preview.log>)
  - [x] Render named Win64 import calls with supported nonvariadic integer
    and pointer signatures from the pinned Win32 catalog. The hook name uses
    the PE import module and symbol. C shows catalog parameter names and
    proven flag names, retaining the call address on its line and the setup
    address on the argument's AST token. An outgoing stack constant with a
    single immediate store and no other reads folds into the call. Imported
    calls invalidate promoted stack values. A caller that reads result bits
    beyond the catalog width, or flags or other volatile registers after the
    call, falls back to Evidence. All five `DrawTextW` and `MessageBoxW`
    wrappers rendered from `/Od` and `/O2` binaries. Recompiled C matched
    640 fixture cases across both recompile levels, checking argument bits,
    call count, the return value, and mock rectangle mutations. The
    `GetCurrentProcessId` fixture also checks the 32-bit return and the
    fallback when the caller consumes the full register. A catalog
    `cdecl` import from ICU also rendered at both input optimization
    levels. All 151 decompiler, 17 liveness, 11 CLI, and 72 MSVC tests
    passed, along with scoped strict Clippy. The optional native
    AVX-512F unsigned conversion subcheck did not run on this host.
    The 70-image audit produced 55 valid C reports, up from 45, with
    no AST errors or generated register or flag identifiers.
    [Recording-hook tests](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/native-final.log>) ·
    [CLI C output and validator limit](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/O2-draw_known-final.json>) ·
    [cdecl import](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/cdecl-final.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-win64-import-calls-20261128/corpus-preview-final.log>)
  - [x] Model named IAT calls in generated CLI AST/IR validation. The
    validator checks that each reported import matches a lifted call and
    maps its IAT slot as read-only memory. Slots for the same module and
    symbol share one synthetic target. The report lists these bindings in
    `synthetic_imports`; replay uses the existing external-call model.
    The process test covers both renderers, repeated and distinct
    identities, and a mixed case that becomes inconclusive at an unmodeled
    ordinal. Five MSVC Win32 wrappers each matched 64 generated inputs at
    both input optimization levels, for 640 AST/IR comparisons. All 18 CLI
    target tests, 151 decompiler tests, and 72 MSVC tests passed, along
    with scoped strict Clippy. The native AVX-512F
    unsigned conversion subcheck did not run on this host.
    [CLI process test](<D:/Aletheia-build/ast-import-validation-20261128/focused.log>) ·
    [MSVC wrapper replay](<D:/Aletheia-build/ast-import-validation-20261128/msvc-cli-replay.log>) ·
    [CLI suite](<D:/Aletheia-build/ast-import-validation-20261128/cli.log>) ·
    [Decompiler tests](<D:/Aletheia-build/ast-import-validation-20261128/decompile.log>) ·
    [MSVC suite](<D:/Aletheia-build/ast-import-validation-20261128/msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-import-validation-20261128/clippy.log>)
  - [x] Render named import calls through RAX, R10, or R11 when the call's
    sole predecessor loads that register from the import slot. The C hook
    folds the load and retains both instruction addresses in the AST. CLI
    validation replays both instructions with the same synthetic slot model.
    The CLI tests exercise mixed memory and register calls and require
    Evidence fallback when a branch bypasses the load. MASM wrappers for
    all three registers matched 192 modeled inputs. Recompiled C matched
    six native return comparisons across `/Od` and `/O2`. The fixed audit
    produced 57 C previews across 1,106 functions with no AST or token
    violations. All 160 decompiler, 56 analysis, 19 CLI, and 3 focused MSVC
    tests passed, along with scoped strict Clippy.
    [CLI tests](<D:/Aletheia-build/ast-c-register-imports-20261128/cli-final.log>) ·
    [MASM and C replay](<D:/Aletheia-build/ast-c-register-imports-20261128/native-replay.log>) ·
    [MSVC call tests](<D:/Aletheia-build/ast-c-register-imports-20261128/msvc-calls.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-register-imports-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-register-imports-20261128/corpus-preview.log>)
  - [x] Fold same-width 32- and 64-bit register copies into local and
    imported C call arguments when the source definition still reaches the
    call. Folded moves retain their addresses on the call expression. The
    MASM fixtures check a three-copy chain and a copy that must preserve a
    value before its source is overwritten. Recompiled C matched 192 native
    return comparisons at `/Od` and `/O2`. CLI replay matched 128 modeled
    inputs and confirmed each folded origin. The fixed 70-image audit
    produced 57 C previews out of 1,106 functions with zero AST or token
    violations. All 160 decompiler, 19 CLI, and 3 focused MSVC tests
    passed, along with scoped strict Clippy.
    [Native and recompiled C](<D:/Aletheia-build/ast-c-call-copies-20261128/focused.log>) ·
    [CLI replay](<D:/Aletheia-build/ast-c-call-copies-20261128/cli-replay.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-call-copies-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-call-copies-20261128/corpus-preview.log>)
  - [x] Render a jump through a catalog-named IAT slot as `return hook(...)`
    after the wrapper restores its entry stack position. This covers
    supported integer return widths and up to four register arguments.
    Ordinary returns in the same function must agree on the result width.
    Generated validation replays the original jump against its synthetic
    slot and checks the caller's saved return address. A jump with an
    allocated frame or an ordinal-only import remains in Evidence. Three
    native MASM wrappers matched eight recompiled C results across `/Od`
    and `/O2`, including both exits of a mixed-return wrapper. The same
    wrappers matched 384 modeled inputs across AST and C report modes.
    The fixed 70-image audit produced 57 C previews out of 1,106 functions
    with no AST or token violations. All 160 decompiler, 78 evaluator,
    20 CLI, and 3 focused MSVC tests passed, along with scoped strict Clippy.
    [CLI fixtures](<D:/Aletheia-build/ast-c-import-tails-20261128/cli-final.log>) ·
    [Evaluator tests](<D:/Aletheia-build/ast-c-import-tails-20261128/evaluate.log>) ·
    [MASM, native C, and modeled replay](<D:/Aletheia-build/ast-c-import-tails-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-import-tails-20261128/clippy-final.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-import-tails-20261128/corpus-preview.log>)
  - [x] Show address-linked ASCII and UTF-16LE string arguments for
    catalog imports. A proven fixed-address setup within bounded,
    file-backed, read-only PE data can supply an escaped preview. The
    hook receives the original pointer. The source token records the data
    VA, and the call expression records the folded setup instruction.
    CLI fixtures exercise comment delimiters, control characters, Unicode,
    writable data, and a missing terminator. MASM ANSI and Unicode
    wrappers matched 128 modeled inputs. Their C previews compiled at
    `/Od` and `/O2`, and all four recording hooks received both original
    pointer values. The fixed audit produced 57 C previews out of 1,106
    functions with no AST or token violations. All 160 decompiler, 21 CLI,
    and 3 focused MSVC tests passed, along with scoped strict Clippy.
    [CLI tests](<D:/Aletheia-build/ast-c-call-strings-20261128/cli-final.log>) ·
    [MASM, modeled replay, and recompiled C](<D:/Aletheia-build/ast-c-call-strings-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-call-strings-20261128/clippy-final.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-call-strings-20261128/corpus-preview.log>)
  - [x] Present modeled stack strings beside the calls that received them.
    Inline text shows the decoded string, argument position, and entry-RSP
    offset. Tokens link to a contributing instruction, including writes in
    local decoder helpers. Repeat visits retain inline evidence only where
    the argument observation agrees. The full trace records each visit.
    The existing MASM fixtures checked three observations at one call,
    three observations across later calls, and native checksums of 2,352
    and 1,126. CLI replay checked the links in both `--ast` and `--c`
    Evidence output. The fixed audit produced 57 C previews out of 1,106
    functions with no AST or token violations. All 161 decompiler, 21 CLI,
    and 2 native MSVC tests passed, along with scoped strict Clippy.
    [Native string fixtures](<D:/Aletheia-build/ast-modeled-strings-20261128/native-final.log>) ·
    [CLI replay](<D:/Aletheia-build/ast-modeled-strings-20261128/cli-replay.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-modeled-strings-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-modeled-strings-20261128/corpus-preview.log>)
  - [x] Render indirect local calls behind typed RVA hooks when the target
    proof and the callee's scalar ABI evidence agree. Pointer slot evidence
    records the exact read instructions. The C preview folds target-only
    setup and preserves separately used pointer values. Modeled replay
    rejects a resolved address that disagrees with its proof. Writable
    pointer data and an unsaved nonvolatile register both retain Evidence
    output. MASM tests covered memory-slot, register, indexed pointer-chain,
    and agreeing branch-definition forms. They matched 384 native versus
    recompiled C results at `/Od` and `/O2` and 256 modeled inputs. The
    fixed audit rose from 57 to 59 C previews out of 1,106 functions with
    zero AST or token violations. All 321 scoped tests and strict Clippy
    passed.
    [CLI fixtures](<D:/Aletheia-build/ast-c-indirect-local-20261128/cli.log>) ·
    [Native and modeled replay](<D:/Aletheia-build/ast-c-indirect-local-20261128/native.log>) ·
    [Evaluator tests](<D:/Aletheia-build/ast-c-indirect-local-20261128/evaluate.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-indirect-local-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-indirect-local-20261128/corpus-preview.log>)
  - [x] Forward inherited Win64 stack arguments through named import tail
    jumps after proving the caller's frame is restored. C keeps the
    incoming value on paths without a store and preserves the untouched
    bytes after a narrower store at the slot base. An overlapping write
    retains Evidence output. The six CLI fixtures matched 192 modeled
    inputs. Four eight-argument MASM fixtures matched 256 modeled inputs
    and 384 native-versus-recompiled C cases at `/Od` and `/O2`. Another
    96 recording-hook cases checked writes with nonzero upper bits. The
    fixed audit produced 59 C previews across 1,106 functions with zero
    AST or token violations. All 243 scoped tests and strict Clippy passed.
    [CLI fixtures](<D:/Aletheia-build/ast-c-tail-stack-20261128/focused-final.log>) ·
    [Native and modeled replay](<D:/Aletheia-build/ast-c-tail-stack-20261128/native-final.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-tail-stack-20261128/clippy-final.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-tail-stack-20261128/corpus-preview-final.log>)
  - [x] Recover scalar signatures and register-local widths in native C.
    Type constraints follow width-preserving register copies. Matched PDB
    declarations and resolved Win32 prototypes supply compatible signature
    types. C uses unsigned carriers for the register bits and narrows a
    local only for proven zero-extending writes. A 470-function audit
    preserved all 178 stripped and 180 matching-PDB C previews. The typed
    PDB and structured fixtures matched 522 native return comparisons at
    `/Od` and `/O2` in total. Core tests and strict Clippy passed on
    `1565842`. The combined call and PDB preview gate passed 24 tests on
    `37f686a`. Aggregate recovery and interprocedural type propagation
    remain open under T06.
  - [x] Render truncated integer products with dead flags, including products
    that read a promoted stack slot. The 16-bit case preserves the rest of
    the destination register. A live overflow flag retains Evidence output.
    In the T04-M5 fixture matrix, both `mix_stack` builds now render their
    fifth and sixth arguments as C parameters. Recompiled C matched 896
    native cases at `/Od` and `/O2`, including 16-, 32-, and 64-bit MASM
    products. All 224 modeled inputs in the same recompile run matched. The
    fixed audit rose from 59 to 62 C previews out of 1,106 functions with
    zero AST or token violations. All 191 scoped tests passed, including
    the P5 presentation checks, and strict Clippy passed. That checkpoint's
    matrix showed Evidence for the unoptimized pointer-record callee and
    the stack-string decoder.
    [Acceptance matrix](<D:/Aletheia-build/ast-c-m5-acceptance-20261128/matrix-after.log>) ·
    [Native and modeled replay](<D:/Aletheia-build/ast-c-m5-acceptance-20261128/native.log>) ·
    [P5 and decompiler suite](<D:/Aletheia-build/ast-c-m5-acceptance-20261128/decompile.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-m5-acceptance-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-m5-acceptance-20261128/corpus-preview.log>)
  - [x] Render both halves of signed and unsigned wide products when the
    flags are dead. The C output preserves the untouched register bits in
    the 8- and 16-bit forms and zero-extends both results in the 32-bit
    form. The 64-bit form computes the upper half with 32-bit limbs.
    A memory factor is read once, including when it aliases the output.
    Nine MASM functions matched 1,665 native cases at each rebuild level.
    The combined branch reached 207 stripped and 209 matching-PDB C
    previews in the 470-function ordinary corpus. The two optimized
    functions using this projection, `split_seconds` and `mod_prime_digits`,
    matched all 448 frozen native and reference comparisons across both
    symbol modes and rebuild levels. All 25 selected MSVC tests and 1,546
    core tests passed. Nine core tests were ignored. Strict all-target
    core Clippy passed. The full native corpus score remains a separate
    replay.
    [MSVC gate](<D:/Aletheia-build/c-wide-products-20261202/03-native-replay.log>) ·
    [Core tests](<D:/Aletheia-build/c-wide-products-20261202/04-core-lib.log>) ·
    [Clippy](<D:/Aletheia-build/c-wide-products-20261202/05-clippy.log>) ·
    [Stripped audit](<D:/Aletheia-build/c-wide-products-20261202/06-stripped.json>) ·
    [Matching-PDB audit](<D:/Aletheia-build/c-wide-products-20261202/06-matching-pdb.json>) ·
    [Frozen native comparisons](<D:/Aletheia-build/c-wide-products-20261202/07-frozen-native.json>)
  - [x] Fold register-backed constant stores into outgoing stack arguments.
    Use the register definition that reaches the store and link both
    instructions to the call. Independent stack reads and unresolved
    values retain locals. The canonical `call_stack` fixture inlines its
    64-bit sixth argument with both original optimization levels. It and
    three local-call MASM variants matched 896 native-versus-recompiled
    cases at `/Od` and `/O2`. Modeled CLI replay matched 352 inputs across
    the native fixture run and the import regression. The fixed audit
    stayed at 62 C previews out of 1,106 functions with zero AST or token
    violations. All 190 scoped tests and strict Clippy passed.
    [Import regression](<D:/Aletheia-build/ast-c-register-stack-constant-20261128/focused-final.log>) ·
    [Canonical comparison](<D:/Aletheia-build/ast-c-register-stack-constant-20261128/canonical-native.log>) ·
    [MASM comparison](<D:/Aletheia-build/ast-c-register-stack-constant-20261128/asm-native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-register-stack-constant-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-register-stack-constant-20261128/corpus-preview.log>)
  - [x] Preserve unused Win64 register positions before later arguments
    in C signatures. Placeholders have no register-flow bindings, and the
    C signature stops at the last required position. Evidence keeps the
    original width information. Four MASM fixtures with a leaf, a local
    call, and both arms of a branch matched 1,024 native-versus-recompiled
    cases at `/Od` and `/O2` while varying unused arguments. The MASM
    validation and sparse import regression matched 192 modeled inputs.
    The fixed audit rose from 62 to 63 C previews out of 1,106 functions
    with zero AST or token violations. All 247 scoped tests and strict
    Clippy passed.
    [Native and modeled comparison](<D:/Aletheia-build/ast-c-sparse-win64-20261128/native.log>) ·
    [Import regression](<D:/Aletheia-build/ast-c-sparse-win64-20261128/focused.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-sparse-win64-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-sparse-win64-20261128/corpus-preview.log>)
  - [x] Render proven argument-object loads and stores alongside promoted
    private frame slots. Reuse the local-call proof for pointer origins
    across spills and reloads. Frame-address escapes, unproven pointer
    chains, and writes that may alias a caller-owned stack argument
    retain Evidence. Both the `ir_calls.c` caller and callee now render at
    `/Od` and `/O2`, and the native fixture recompiles their C bodies
    together. An independent run matched 512 native returns and all three
    record fields across both original and recompile levels. Another 128
    AST-to-IR comparisons used explicitly initialized records. The fixed
    audit rose from 63 to 64 C previews out of 1,106 functions with zero
    AST or token violations. All 258 scoped tests and strict Clippy passed.
    [Native fixture](<D:/Aletheia-build/ast-c-record-frame-20261128/calls-msvc.log>) ·
    [Native record comparison](<D:/Aletheia-build/ast-c-record-frame-20261128/native.log>) ·
    [Modeled record comparison](<D:/Aletheia-build/ast-c-record-frame-20261128/record-model.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-record-frame-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-record-frame-20261128/corpus-preview.log>)
  - [x] Omit dead stack-address setup and stores to unobserved private
    bytes. The byte proof includes overlapping reads and outgoing argument
    ranges. C edge copies now use liveness from the recovered return
    signature, including void returns. The `missing_terminator`,
    `unknown_branch`, and `unknown_write` fixtures from `ir_strings.asm`
    render their actual helper calls without stack setup or string links.
    All 192 modeled inputs matched, and 384 native and recompiled cases
    checked returns and helper paths at both recompile levels. The fixed
    audit rose from 64 to 67 C previews across 1,106 functions with zero
    AST or token violations. All 249 scoped tests and strict Clippy passed.
    [Native fixture](<D:/Aletheia-build/ast-c-dead-frame-20261128/strings-msvc-final.log>) ·
    [Native and modeled replay](<D:/Aletheia-build/ast-c-dead-frame-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-dead-frame-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-dead-frame-20261128/corpus-preview.log>)
  - [x] Recover bounded indexed stack accesses from constant and induction
    indexes. `ir/selfcheck.rs` shares its metered SSA and trip simulation
    through `prove_index_ranges`. The frame path checks the full initial
    index and meters each cycle edge. A compatibility test checks the
    checksum finder's original heuristic on an index with high initial bits.
    The frame report identifies the instruction, operand shape, and byte
    extent. Tests cover pretest and post-test loops, scaled access,
    descending indexes, side entry, unknown bounds, high initial bits,
    and ranges that cross frame limits. The `observe_strings` byte write
    at RVA `0x1051` now has the exact entry-RSP extent `[-40, -29)`.
    The native string fixture passed, including 64 mapped AST-to-IR inputs
    for the decoder. C still stops at the looping local helper call.
    All 273 scoped tests and strict Clippy passed. The fixed audit produced
    67 C previews out of 1,106 functions with zero AST or token violations.
    [CLI byte ranges](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/ranges.log>) ·
    [Native strings fixture](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/strings-msvc.log>) ·
    [Frame tests](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/frame.log>) ·
    [Checksum compatibility](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/selfcheck.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-indexed-stack-compat-20261128/corpus-preview.log>)
  - [x] Render bounded indexed accesses in C byte buffers. Fixed slots
    that overlap a buffer share its storage. The byte initialization
    proof checks every incoming path and accounts for stack adjustments
    and call clobbers. Tests cover mixed-width overlap, scaled reads, a
    loop reading initialized bytes, disjoint buffers, missing writes on
    one branch, and a callee reusing home space. Four MASM fixtures
    matched 512 native and recompiled cases at `/Od` and `/O2`, plus
    128 modeled inputs. The fixed audit produced 67 C previews out of
    1,106 functions, with zero AST or token violations. All 261 scoped
    tests and strict Clippy passed.
    [Native and modeled replay](<D:/Aletheia-build/ast-c-indexed-buffers-20261128/native.log>) ·
    [Initialization fallbacks](<D:/Aletheia-build/ast-c-indexed-buffers-20261128/fallbacks.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-indexed-buffers-20261128/clippy-final.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-indexed-buffers-20261128/corpus-preview.log>)
  - [x] Render framed reads from a proved file-backed, read-only image
    range. Reuse the metered index bounds and the PE backing checks used
    for string literals. C retains the original load addresses. The test
    matrix rejects writable and executable sections, reads spanning the
    end of a section, and zero-fill. Three MASM fixtures matched 384 native
    and recompiled results at `/Od` and `/O2`, with mapped read counts
    checked on every call. Another 192 AST-to-IR cases used explicit image
    bytes. The fixed audit produced 67 C previews out of 1,106 functions
    with zero AST or token violations. All 266 scoped tests and strict
    Clippy passed.
    [PE fixture matrix](<D:/Aletheia-build/ast-c-image-reads-20261128/image-focused.log>) ·
    [Native recompilation](<D:/Aletheia-build/ast-c-image-reads-20261128/native.log>) ·
    [Mapped input replay](<D:/Aletheia-build/ast-c-image-reads-20261128/model.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-image-reads-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-image-reads-20261128/corpus-preview.log>)
  - [x] Pass initialized private frame buffers to read-only local call hooks.
    Prove the callee uses each relocated pointer only to load fixed fields.
    The caller must pass a fixed frame address directly to the call and
    initialize the full byte range on every reaching path. The shared
    buffer also backs the caller's own reads. Two native MASM callers
    matched 256 return and hook-argument checks across `/Od` and `/O2`,
    including a frame-pointer address with a saved RBP. Evidence fallbacks
    cover conditional initialization, pointer escape and identity use,
    and overlap with the outgoing home area. The fixed audit produced 67
    C previews out of 1,106 functions with zero AST or token violations.
    All 280 scoped tests and strict Clippy passed.
    [Focused native comparisons](<D:/Aletheia-build/ast-c-private-call-objects-20261128/focused.log>) ·
    [Call regression suite](<D:/Aletheia-build/ast-c-private-call-objects-20261128/calls-msvc.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-private-call-objects-20261128/clippy.log>) ·
    [Corpus audit](<D:/Aletheia-build/ast-c-private-call-objects-20261128/corpus-preview.log>)
  - [x] Prove private buffers passed to zero-terminated reader loops.
    The C preview verifies each buffer through a complete zero element
    on every path. A metered counted-loop proof credits an indexed write
    range on the unique loop exit when the stride equals the store width
    and every iteration visits that store. The `observe_strings` call
    now renders with its two byte buffers and one UTF-16 buffer. The
    recompiled C matched 640 comparisons at `/Od` and `/O2`, including
    all 256 byte inputs for the variable-content fixture and each mapped
    image read for `observe_strings`. Six negative cases cover missing,
    bypassed, and overwritten terminators, holes in indexed writes, a
    wider reader stride, and an observed pointer result.
    [Stack-string comparisons](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/focused.log>) ·
    [Variable bytes and refusal cases](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/terminator-msvc.log>)
  - [x] Verify the T04-M5 fixture matrix and P5 presentation checks.
    All 23 selections from the four named fixtures render in C. Both MSVC
    levels retain typed stack arguments, explicit calls with folded setup,
    and import prototype names and constants. The three recovered stack
    strings link to their write addresses. The CLI matched all 304 seeded
    inputs for 19 rows. Explicit replay supplied the three memory cases
    with mapped data, yielding 192 more matches. The deliberate infinite
    loop reaches the evaluator's step limit. All five P5 presentation tests
    passed. The separate 70-image instruction suite produced 68 C previews
    from 1,106 functions with zero AST or token violations.
    The final gate passed 1,318 core tests, 25 CLI tests, 70 MSVC fixture
    tests, and strict Clippy. Nine core tests were ignored. The optional
    AVX-512F native conversion and pinned .NET SDK checks did not run on
    this host.
    [Fixture matrix](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/matrix.log>) ·
    [Call presentation and source links](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/matrix-check.log>) ·
    [Mapped record replay](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/matrix-pointer-model.log>) ·
    [Decompiler and P5 tests](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/decompile.log>) ·
    [Core tests](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/core-final.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/cli-final.log>) ·
    [MSVC fixture suite](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/native-final.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/clippy-final.log>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-sentinel-reads-20261128/corpus-preview.log>)
- [x] Recover arithmetic idioms and compiler scaffolding in C (T04-M6).
  - [x] Render proved constant quotients and remainders with closed-form
    evidence. The signed and unsigned MSVC `/O2` exports render `/ 10`
    and `% 10`. The C preview removes a sequence when its other product
    and flag results are dead. Remainder additionally proves the same
    reaching dividend and the product of the quotient and its divisor.
    The AST evaluator and Evidence retain the original effects. The four
    exports matched 576 native-to-C comparisons across both recompile
    levels, and 288 C AST-to-IR cases. Eight normal wide-product fixtures
    retained Evidence. Frame analysis now tracks the input stack
    provenance of register-only wide products, preserving conservative
    behavior for actual stack inputs. The CLI matched 256 additional
    seeded inputs and published both closed-form rules. The 70-image
    instruction audit produced 70 C previews from 1,106 functions with
    zero AST or token violations. The final gate passed 1,321 core tests,
    25 CLI tests, both focused MSVC tests, and strict Clippy. Nine core
    tests were ignored, and the pinned .NET oracle was unavailable.
    [Native, AST, and recompiled C comparisons](<D:/Aletheia-build/ast-c-closed-division-20261128/idioms-native.log>) ·
    [CLI proof and Evidence checks](<D:/Aletheia-build/ast-c-closed-division-20261128/idioms-cli-fixtures.log>) ·
    [Core tests](<D:/Aletheia-build/ast-c-closed-division-20261128/idioms-core.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-closed-division-20261128/idioms-cli.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-closed-division-20261128/idioms-clippy.log>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-closed-division-20261128/corpus-preview.log>)
  - [x] Render power-of-two idioms expressed as unsigned shifts or low-bit
    masks and as straight-line signed corrections. The signed proof
    checks the exact dividend and truncation toward zero, including
    parity and 32-bit writes inside a 64-bit recipe. A live flag, a
    mismatched sign or mask, and a bare signed shift refuse the fold.
    All 14 MSVC `/O2` exports rendered with closed-form proofs. They
    matched 2,688 native-to-C comparisons across the two recompile
    levels, 1,344 AST-to-IR cases, and 896 seeded CLI cases. The fixed
    instruction suite produced 72 C previews from 1,106 functions with
    zero AST or token violations. The full gate passed 1,322 core tests,
    71 MSVC fixture tests, 25 CLI tests, and strict Clippy. Nine core tests were ignored,
    and the AVX-512F and pinned .NET subchecks did not run on this host.
    [Native, AST, and recompiled C comparisons](<D:/Aletheia-build/ast-c-power-of-two-20261128/native-focused.log>) ·
    [CLI proofs and replay](<D:/Aletheia-build/ast-c-power-of-two-20261128/cli-fixture.log>) ·
    [Core tests](<D:/Aletheia-build/ast-c-power-of-two-20261128/core.log>) ·
    [MSVC fixture suite](<D:/Aletheia-build/ast-c-power-of-two-20261128/native-final.log>) ·
    [CLI tests](<D:/Aletheia-build/ast-c-power-of-two-20261128/cli.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-power-of-two-20261128/clippy.log>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-power-of-two-20261128/corpus-preview.log>)
  - [x] Recover power-of-two remainders when MSVC clears the highest
    register bit with `BTR`. The IR records the old bit in CF, preserves
    ZF, and applies the destination width. The C rule requires a
    highest-bit clear and dead changed flags. The added `% 2147483648`
    export matched 96 native inputs in the AST and in both `/Od` and `/O2`
    recompilations.
  - [x] Render signed and unsigned min and max from an adjacent `CMP` and
    `CMOV` that select between the original operands. Render absolute value
    from a copy, `NEG`, and `CMOVS` when the negation flags are dead after the
    move. Unsigned subtraction preserves the signed minimum's magnitude
    as a bit pattern. The six MSVC `/O2` fixtures matched 752 native inputs
    in the AST and 1,504 native-to-C comparisons across `/Od` and `/O2`.
    The AST and Evidence keep the original effects. The CLI matched 448
    seeded cases across the seven new fixture exports and published each
    closed-form proof. The fixed 70-image audit rendered 72 of 1,106
    functions in C with zero AST or token violations. The core gate
    passed 1,327 unit tests, 25 CLI tests, 10 lift-coverage tests, and
    78 tests in the MSVC harness, including 72 compiler and assembler
    fixtures. Nine core tests were ignored. Strict core Clippy, formatting,
    and the release-profile check passed. Workspace formatting reported
    differences in the concurrent corpus work. A separate MASM memory-operand `NEG` probe matched flags,
    writes, and return values on 64 mapped-memory inputs.
    [Native, AST, and recompiled C comparisons](<D:/Aletheia-build/ast-c-ordered-selection-20261128/native-focused.log>) ·
    [CLI proofs, Evidence, and replay](<D:/Aletheia-build/ast-c-ordered-selection-20261128/cli-fixtures.log>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-ordered-selection-20261128/corpus-preview.log>) ·
    [Core tests](<D:/Aletheia-build/ast-c-ordered-selection-20261128/core-final.log>) ·
    [CLI and lift-coverage tests](<D:/Aletheia-build/ast-c-ordered-selection-20261128/cli-and-lift-coverage.log>) ·
    [MSVC fixtures](<D:/Aletheia-build/ast-c-ordered-selection-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-ordered-selection-20261128/clippy.log>) ·
    [Release check](<D:/Aletheia-build/ast-c-ordered-selection-20261128/release.log>) ·
    [Memory NEG probe](<D:/Aletheia-build/ast-c-ordered-selection-20261128/negate-memory.log>)
  - [x] Recover the terminal MSVC branch shape for signed 32-bit
    power-of-two remainder. The proof checks the sign-and-residue mask,
    both branch destinations, the negative correction, and both returns.
    The C preview renders one signed `%` return with all eight instruction
    origins. The AST evaluator and Evidence preserve the branch and its
    two exits. Four `/O2` fixtures matched native execution on 384 AST
    cases, 768 rebuilt C comparisons across `/Od` and `/O2`, and 256
    seeded CLI cases. The 70-image instruction audit produced 72 C
    previews from 1,106 functions with zero AST or token violations.
    Core tests passed with 1,328 successes and nine ignored. All 25 CLI
    tests and 72 MSVC fixture tests passed, along with strict core Clippy,
    formatting, and the release-profile check.
    [Native, AST, and recompiled C comparisons](<D:/Aletheia-build/ast-c-branch-remainder-20261128/native-focused.log>) ·
    [CLI proofs, Evidence, and replay](<D:/Aletheia-build/ast-c-branch-remainder-20261128/cli-fixtures.log>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-branch-remainder-20261128/corpus-preview.log>) ·
    [Core and CLI tests](<D:/Aletheia-build/ast-c-branch-remainder-20261128/core-cli-final.log>) ·
    [MSVC fixture suite](<D:/Aletheia-build/ast-c-branch-remainder-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-branch-remainder-20261128/clippy.log>) ·
    [Release check](<D:/Aletheia-build/ast-c-branch-remainder-20261128/release.log>)
  - [x] Recover and fold the verified MSVC Win64 stack probe in a C leaf
    with an 8,200-byte frame. The proof checks the original prologue,
    matching unwind size, and the complete file-backed MSVC 14.44 helper.
    The original call and register-based subtraction stay in the native
    IR and Evidence. The C AST records the omitted call as scaffolding
    and retains the call expression. The rebuilt C matched 128 native
    inputs at each of `/Od` and `/O2`. Modeled CLI replay of the probed
    frame was inconclusive. The two cookie-protected functions regained
    complete frames of 8,248 and 12,344 bytes. The test refuses
    the model when unwind evidence is absent or the helper section is
    writable. The 70-image instruction audit produced 72 C previews from
    1,106 functions with zero AST or token violations. The gate passed
    1,328 core tests, 25 CLI tests, 72 MSVC fixture tests, strict core
    Clippy, formatting, and the release-profile check. Nine core tests
    were ignored.
    [MSVC and PDB fixture](<D:/Aletheia-build/ast-c-scaffolding-20261128/c-probe-native.log>) ·
    [CLI preview and native comparisons](<D:/Aletheia-build/ast-c-scaffolding-20261128/probe-recompiled.log>) ·
    [Modeled replay outcome](<D:/Aletheia-build/ast-c-scaffolding-20261128/probe-replay.json>) ·
    [Instruction-suite audit](<D:/Aletheia-build/ast-c-scaffolding-20261128/corpus-preview.log>) ·
    [Core and CLI tests](<D:/Aletheia-build/ast-c-scaffolding-20261128/core-cli.log>) ·
    [MSVC fixture suite](<D:/Aletheia-build/ast-c-scaffolding-20261128/native.log>) ·
    [Strict Clippy](<D:/Aletheia-build/ast-c-scaffolding-20261128/clippy.log>) ·
    [Release check](<D:/Aletheia-build/ast-c-scaffolding-20261128/release.log>)
  - [x] Prove the two protected functions' stack-buffer calls at their
    original call sites. The caller's reaching constant fixes the
    consumer's indexed accesses to 8,192 and 12,288-byte buffers.
    A callee proof checks that every byte read was written first on
    every path. The dynamic-size and read-before-write fixtures keep
    the conservative outcome. The C preview emits private arrays for
    supported calls. Equivalent reproducers using the two large
    buffers matched 512 native-to-C comparisons across `/Od` and `/O2`.
    The smaller MASM case matched 128 additional comparisons.
    [Protected MSVC fixture](<D:/Aletheia-build/c-protected-frame-call-20261128/protected-final.log>) ·
    [Large buffer C comparisons](<D:/Aletheia-build/c-protected-frame-call-20261128/large-call-recompiled.log>) ·
    [MASM native and C comparisons](<D:/Aletheia-build/c-protected-frame-call-20261128/c-call-focused.log>)
  - [x] Fold confirmed security-cookie setup and checks alongside the
    probe in the two protected `/GS /O2` functions in `boilerplate.c`.
    The C preview models the normal return after verifying the CRT
    helper, load-configuration cookie, matching slot, and disjoint
    buffer extent. Its AST records the six original instruction
    locations as scaffolding. IR and Evidence retain the check and
    setup. A nonmatching helper reference falls back to Evidence.
    Both functions matched 512 total native returns with C rebuilt
    at `/Od` and `/O2` using `/GS`.
    The gate passed 1,328 core tests, 25 CLI tests, 74 native fixture
    tests, strict Clippy, formatting, and the release build check.
    [Protected fixture](<D:/Aletheia-build/c-protected-cookie-preview-20261128/protected.log>) ·
    [Core and CLI tests](<D:/Aletheia-build/c-protected-cookie-preview-20261128/core-cli.log>) ·
    [Native fixture tests](<D:/Aletheia-build/c-protected-cookie-preview-20261128/native.log>) ·
    [Native-to-C comparisons](<D:/Aletheia-build/c-protected-cookie-preview-20261128/native-recompiled.log>) ·
    [Strict Clippy](<D:/Aletheia-build/c-protected-cookie-preview-20261128/clippy.log>) ·
    [Release check](<D:/Aletheia-build/c-protected-cookie-preview-20261128/release.log>)
- [x] Persist analyst AST edits by stable anchor (T04-M7).
  - [x] Expose anchored Win64 register and stack parameters at their
    ABI positions. Resolve register classes by their original defining
    instruction when reanalysis changes the class's first definition.
    Unused ABI positions stay unanchored. Tests cover exact, recovered,
    missing, and ambiguous matches.
    [Core and CLI tests](<D:/Aletheia-build/ast-edit-anchors-20261128/core-cli.log>)
  - [x] Render anchored variable renames through the core decompiler API.
    Update the AST, source, and token offsets together while preserving
    instruction links. Allow name swaps and report missing anchors,
    repeated targets, and identifier collisions. The same names resolve
    after reanalysis with a different instruction budget.
    [Core and CLI tests](<D:/Aletheia-build/ast-variable-renames-20261128/core-cli.log>)
  - [x] Register `ast.var_name` in the annotation journal. Validate the
    function target, variable anchor, and identifier. Preserve conflicting
    names in the journal and replay a settled name after a canonical
    save and reload.
    [Journal round trip](<D:/Aletheia-build/ast-journal-names-20261128/core-journal-cli.log>)
  - [x] Register and render `ast.comment` at an original instruction RVA
    and origin role. Keep distinct roles at one RVA as distinct journal
    keys. Escape comment text, link each displayed comment to the
    instruction, and preserve the original source and token links.
    Report roles with no rendered anchor.
    [Core and journal tests](<D:/Aletheia-build/ast-instruction-comments-20261128/core-journal-cli.log>)
  - [x] Resolve anchored variable types from the loaded type store.
    Record the selected type in the AST and show a type note in C and
    Evidence. Preserve recovered ABI widths and expression semantics.
    Report missing anchors and missing or unprintable types.
    [Core and type-overlay tests](<D:/Aletheia-build/ast-variable-types-20261128/core-journal-cli.log>)
  - [x] Register `ast.var_type` using a versioned structural hash and
    architecture and name selectors. Resolve saved types across library
    and node renumbering, including recursive records. Replay a settled
    type after journal reload and require a matching structure when
    different types share a name.
    [Type identity and journal tests](<D:/Aletheia-build/ast-type-identity-20261128/core-types-journal-cli.log>)
  - [x] Register `ast.const_format` and render hex, signed decimal,
    unsigned decimal, and character literals by decoded operand index.
    Preserve the executable AST and source locations, and report edits
    whose original instruction or visible literal cannot be resolved.
    Keep different operand indices distinct through journal reload.
    [Core and journal tests](<D:/Aletheia-build/ast-constant-formats-20261128/core-journal-cli.log>)
  - [x] Replay all four edit kinds from one materialized journal view.
    Verify replay after merge and reload at a different instruction
    budget with dispatcher simplification enabled. Report conflicts
    and edits for a different sample or function as orphans, including
    when a rebuilt fixture moves the original code. Preserve saved ops.
    [Core replay test](<D:/Aletheia-build/ast-journal-replay-20261128/replay.log>)
  - [x] Round-trip the four `ast.*` kinds through a saved schema-2 project.
    Open a schema-1 project as legacy operations and preserve its local
    observations. Report invalid code RVAs on bind and refuse a lossy
    schema-1 export without explicit confirmation.
    [Project document tests](<D:/Aletheia-build/project-schema-2-20261128/document.log>) ·
    [Bound AST replay](<D:/Aletheia-build/project-schema-2-20261128/replay.log>)
- [x] Expose project journal history, conflicts, two-way merge, and the
  three-way Git merge driver (T11-M1). Verify schema-1 legacy loading,
  explicit lossy export, canonical merge bytes, typed bound rejections,
  and preservation of the working file on a sample mismatch.
  [CLI and journal tests](<D:/Aletheia-build/project-cli-20261128/core-cli-journal-types.log>) ·
  [Git merge test](<D:/Aletheia-build/project-cli-20261128/git-merge.log>)
- [x] Lift `CDQE`, `CWDE`, `BSWAP`, and Win64 shifts and rotates with a
  count in `CL`. Render the supported forms in C with the operand-width
  count mask. The evaluator and simplifiers accept schema-1 functions.
  Schema 2 keeps the immediate-count JSON encoding. Fingerprints keep the same
  key ordering with or without `serde_json`'s `preserve_order` feature.
  The merged build passed 1,391 core tests, 38 CLI tests, and 86 MSVC
  tests. The ordinary-v1 audit found 127 C previews across 470 identities,
  up from 117. The retained source and tokens match, and the retained ASTs
  differ only in their IR schema version. `XXH32_digest` at `/O2` follows a
  tail jump into a helper outside its PDB truth chunk. The other 126 C
  previews satisfy the truth chunk check.
  [Merged MSVC tests](<D:/Aletheia-build/c-step1-integration-20261129/msvc.log>) ·
  [Frozen preview comparison](<D:/Aletheia-build/c-step1-integration-20261129/comparison.json>) ·
  [Retained C comparison](<D:/Aletheia-build/c-step1-integration-20261129/retained-c-comparison.json>) ·
  [Merged compile check](<D:/Aletheia-build/c-step1-integration-20261129/check.log>) ·
  [Fingerprint compatibility probe](<D:/Aletheia-build/c-step1-integration-20261129/serde-json-order-probe.log>)
- [ ] Extend Win64 C frame and call coverage beyond the T04-M5 fixtures.
  - [x] Preserve same-argument cursor provenance across private leaf loop
    joins and full-width spills. Different offsets from one direct entry
    argument can join without asserting a field offset. C keeps the
    machine's load or store operand. Layout recovery and closed-call
    footprints still require an exact offset. A synthetic copy loop and a
    sentinel reader each matched lifted IR on 64 inputs. Changing the
    cursor's source argument, narrowing it, or replacing it with an indirect
    load retained Evidence output. The frozen ordinary-v1 sweep added eight
    `/Od` C previews in each symbol mode, from 207 to 215 stripped and 209 to
    217 with matching PDBs, out of 470 each. Every previous C rendering and
    lift matched. The eight new functions matched the original binaries in
    2,064 native comparisons with `/Od` and `/O2` recompiles in both modes.
    The core library suite passed 1,549 tests, with nine ignored. Strict
    all-targets Clippy passed for the core crate.
    [Stripped preview sweep](<D:/Aletheia-build/c-private-cursors-20261202/13-stripped-final.json>) ·
    [Matching-PDB preview sweep](<D:/Aletheia-build/c-private-cursors-20261202/13-matching-pdb-final.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-private-cursors-20261202/14-frozen-gains-native.json>) ·
    [Core tests](<D:/Aletheia-build/c-private-cursors-20261202/10-core-final.log>) ·
    [Clippy](<D:/Aletheia-build/c-private-cursors-20261202/12-clippy-final.log>)
  - [x] Prove argument memory operands in private leaves with validated
    register home saves. Under the Win64 frame separation contract, the
    current activation owns the home slots. The operand must still have a
    proof of its own. A paired fixture passed 64 inputs. The same fixture
    retained Evidence with an address into the save slot, an unproved
    indirect write, or a write that could alias an incoming stack argument.
    The frozen `rect_intersect` `/O2` row gained C in both symbol modes.
    Preview counts rose to 216/470 stripped and 218/470 with matching PDBs.
    Prior C output and lifts matched. Both recompile levels and both symbol
    modes matched the original binary on all 392 native comparisons.
    The other 32 rows from the previous home-save or incoming-stack gate
    split into 21 functions with calls, four with potential writes through
    incoming-stack aliases, six with unproved memory operands, and one at
    frame initialization (`adler32_z`). Five of the six operand refusals
    involve an index register. The core library suite passed 1,550 tests,
    with nine ignored. Strict all-targets core Clippy passed.
    [Stripped sweep](<D:/Aletheia-build/c-home-save-leaf-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-home-save-leaf-20261202/04-matching-pdb.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-home-save-leaf-20261202/06-rect-native.json>) ·
    [Gate follow-up](<D:/Aletheia-build/c-home-save-leaf-20261202/07-home-gate-followup.json>) ·
    [Operand evidence](<D:/Aletheia-build/c-home-save-leaf-20261202/08-remaining-leaf-operands.json>) ·
    [Initialization refusal](<D:/Aletheia-build/c-home-save-leaf-20261202/09-adler-gate.json>) ·
    [Core tests](<D:/Aletheia-build/c-home-save-leaf-20261202/03-core.log>) ·
    [Clippy](<D:/Aletheia-build/c-home-save-leaf-20261202/05-clippy.log>)
  - [x] Prove guarded byte and dword reads across loop entries and back edges.
    Run the argument-range analysis for indexed reads as well as stores.
    Track full-register zeroes from low-dword writes, propagate strict
    unsigned bounds through equal register copies, and intersect those
    equalities at joins. Partial writes clear a copy's proof. The fixture
    compares a register and reads through its copy over 64 paired runs.
    A different entry guard, a partial write, an inclusive comparison, and
    a signed comparison each keep the Evidence view.
    Four frozen rows gained C in each symbol mode. `mix_with_calls` and
    `parse_decimal_u32` gained it at `/O2` and `find_pair_with_sum` at both
    input levels. The paired sweeps reached 220/470 stripped and 222/470
    with matching PDBs. All previous C output and lifted functions matched.
    Across the four rows, the two C rebuild levels and the two symbol modes
    matched 744 native comparisons. A second 744 comparisons placed the
    input and output blocks immediately before inaccessible pages. The core
    library suite passed 1,551 tests, with nine ignored. Strict all-targets
    core Clippy passed.
    [Stripped sweep](<D:/Aletheia-build/c-indexed-leaf-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-indexed-leaf-20261202/04-matching-pdb.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-indexed-leaf-20261202/06-indexed-native.json>) ·
    [Guard-page comparisons](<D:/Aletheia-build/c-indexed-leaf-20261202/07-guard-page-native.json>) ·
    [Paired fixture](<D:/Aletheia-build/c-indexed-leaf-20261202/10-focused-final.log>) ·
    [CLI controls](<D:/Aletheia-build/c-indexed-leaf-20261202/12-control-dll.json>) ·
    [Core tests](<D:/Aletheia-build/c-indexed-leaf-20261202/11-core-final.log>) ·
    [Clippy](<D:/Aletheia-build/c-indexed-leaf-20261202/13-clippy-final.log>)
  - [x] Prove bounded byte stores in forward and cleanup loops.
    The private-frame proof accepts a byte store only with an exact
    argument-derived operand and strict unsigned index bound. A cleanup
    back edge can establish a nonzero decrement result through a bounded
    sequence of intervening instructions. Every link must fall through
    without another incoming edge, and intervening effects must preserve
    the result register and its zero flag. The paired fixture passed 64
    runs and kept Evidence for five controls, including stale flags,
    partial result writes, and a back edge taken on zero.
    Frozen `decode_hex` at `/O2` gained C in both symbol modes. Preview
    counts reached 221/470 stripped and 223/470 with matching PDBs. Prior C
    output and lifts matched. All 51 frozen inputs matched at both C
    rebuild levels and in both symbol modes, with 204 comparisons on the
    frozen buffers and 204 with guard pages at the exact input and output
    limits. Another 400 comparisons with overlapping buffers matched.
    The `/Od` variant still first stops at the byte load from a computed
    base at `0x1800014a6`. The core library suite passed 1,552 tests, with
    nine ignored. Strict all-targets core Clippy passed.
    [Stripped sweep](<D:/Aletheia-build/c-byte-cleanup-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-byte-cleanup-20261202/04-matching-pdb.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-byte-cleanup-20261202/06-byte-native.json>) ·
    [Guard-page comparisons](<D:/Aletheia-build/c-byte-cleanup-20261202/07-guard-page-native.json>) ·
    [Overlapping buffers](<D:/Aletheia-build/c-byte-cleanup-20261202/10-overlapping-buffers.json>) ·
    [CLI controls](<D:/Aletheia-build/c-byte-cleanup-20261202/12-control-dll.json>) ·
    [Unoptimized refusal](<D:/Aletheia-build/c-byte-cleanup-20261202/08-od-stack.log>) ·
    [Core tests](<D:/Aletheia-build/c-byte-cleanup-20261202/03-core.log>) ·
    [Clippy](<D:/Aletheia-build/c-byte-cleanup-20261202/05-clippy.log>)
  - [x] Prove a pair of byte loads through a computed argument address.
    Run the range analysis when a full-width `ADD` or indexed `LEA` can
    materialize the effective address in a register. The provenance pass
    still verifies the argument base and the operand. Preserve unrelated
    scalar registers and private slot facts across a native divide. A
    zero remainder from the exact unsigned division by two establishes
    that the unchanged length argument is even. If the loop index is
    also even and strictly below that length, the adjacent byte is in
    bounds. An exact test of bit zero also establishes even parity. The
    paired fixture passed 64 runs. Four CLI controls retained Evidence
    with an odd-length edge, an odd stride, a different divisor, or a test
    of a different bit.
    `decode_hex` at `/Od` now renders C. Preview counts reached 222/470
    stripped and 224/470 with matching PDBs. Every earlier C rendering and
    lift matched. The two C rebuild levels and two symbol modes matched
    204 frozen, 204 exact guard-page, and 400 overlapping-buffer native
    comparisons. The core library suite passed 1,553 tests, with nine
    ignored. Strict all-targets core Clippy passed.
    Among the remaining 248 stripped refusals, 134 stop at stack proof,
    45 contain an unsupported instruction, and 29 report a partial frame.
    Those three counts match in the PDB sweep.
    [Stripped sweep](<D:/Aletheia-build/c-computed-argument-index-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-computed-argument-index-20261202/04-matching-pdb.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-computed-argument-index-20261202/06-byte-native.json>) ·
    [Guard-page comparisons](<D:/Aletheia-build/c-computed-argument-index-20261202/07-guard-page-native.json>) ·
    [Overlapping buffers](<D:/Aletheia-build/c-computed-argument-index-20261202/10-overlapping-buffers.json>) ·
    [CLI controls](<D:/Aletheia-build/c-computed-argument-index-20261202/12-control-dll.json>) ·
    [Remaining refusals](<D:/Aletheia-build/c-computed-argument-index-20261202/16-remaining-c-refusals.json>) ·
    [Core tests](<D:/Aletheia-build/c-computed-argument-index-20261202/15-core-final.log>) ·
    [Clippy](<D:/Aletheia-build/c-computed-argument-index-20261202/05-clippy.log>)
  - [x] Track argument memory through proved read-only Win64 calls.
    The private-frame argument proof requires direct returning calls with
    closed read-only summaries and aligned outgoing areas entirely below
    the entry stack pointer. It can then preserve argument spills above the
    callee's home area and allow read-only calls to take caller objects while
    nonvolatile registers are saved. Volatile origins still die at the call.
    Unproved calls supply no spill-preservation evidence. The MSVC fixtures
    cover both pushed and home-slot saves, an opaque callee, a writing
    callee, and an explicit pointer to a saved home slot. The saved-pointer
    fixture matched 512 recompiled returns.
    Three frozen rows gained C in each mode, `musl_strlcpy` at both levels and
    `musl___strchrnul` at `/O2`. All three were recompiled with their recovered
    local reader and matched 584 native comparisons on the frozen inputs
    and 584 with guard pages. `XXH64_digest` `/Od` now stays in Evidence
    because its local helpers have open memory effects and it reloads a
    saved argument after a call. The sweeps reached 224/470 stripped and
    226/470 with matching PDBs. All other prior C and lifts matched.
    The core library suite passed 1,553 tests, with nine ignored. The full
    MSVC integration run passed 94 of 98 tests. Three failures still emit
    the same unproven-call C as the baseline. The C++ exception fixture
    still has the same IR and AST at the failing legacy comparison. Strict
    all-targets core Clippy passed.
    [Callee proof inventory](<D:/Aletheia-build/c-home-save-calls-20261202/00-callee-effects.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-home-save-calls-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-home-save-calls-20261202/04-matching-pdb.json>) ·
    [Saved-pointer MSVC fixture](<D:/Aletheia-build/c-home-save-calls-20261202/11-msvc-final.log>) ·
    [Copy native comparisons](<D:/Aletheia-build/c-home-save-calls-20261202/06-call-native.json>) ·
    [Copy guard pages](<D:/Aletheia-build/c-home-save-calls-20261202/07-guard-page-native.json>) ·
    [Search native comparisons](<D:/Aletheia-build/c-home-save-calls-20261202/17-strchrnul-native.json>) ·
    [Search guard pages](<D:/Aletheia-build/c-home-save-calls-20261202/18-strchrnul-guard-pages.json>) ·
    [Core tests](<D:/Aletheia-build/c-home-save-calls-20261202/12-core-final.log>) ·
    [Full MSVC suite](<D:/Aletheia-build/c-home-save-calls-20261202/20-msvc-native-final.log>) ·
    [Baseline comparison](<D:/Aletheia-build/c-home-save-calls-20261202/21-baseline-comparison.json>) ·
    [Clippy](<D:/Aletheia-build/c-home-save-calls-20261202/13-clippy-final.log>)
  - [x] Require a verified Win64 call interface before projecting a call
    to C. The previous fallback omitted live private-buffer setup in the
    sentinel fixtures and lacked an effect proof for the forwarded write
    fixture. Unproved calls now stay in source-linked Evidence.
    Proven traps retain their assembly and stop AST replay at the original
    instruction without adding an unresolved continuation to either renderer.
    The trap regression checked 32 returning paths and 32 trap stops.
    All 98 MSVC integration tests passed. The core library passed 1,554
    tests with nine ignored. The paired ordinary-v1 sweeps kept every lift
    and retained C source identical across 470 identities per mode. Exactly
    38 functions in each mode moved to Evidence, all previously marked with
    an unproved call signature. C now covers 186/470 stripped and 188/470
    with matching PDBs.
    On the stripped corpus, 124 functions first stop at a call, including
    106 direct and 18 indirect calls. Another 81 first stop in C projection
    and 29 at incomplete frame recovery. These counts measure first refusals
    in the preview sweep. Native replay has its own scorecard.
    [Stripped sweep](<D:/Aletheia-build/c-proven-call-boundary-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-proven-call-boundary-20261202/04-matching-pdb.json>) ·
    [First-refusal inventory](<D:/Aletheia-build/c-proven-call-boundary-20261202/06-first-refusal.json>) ·
    [Full MSVC suite](<D:/Aletheia-build/c-proven-call-boundary-20261202/02-msvc-native.log>) ·
    [Core tests](<D:/Aletheia-build/c-proven-call-boundary-20261202/03-core.log>) ·
    [Clippy](<D:/Aletheia-build/c-proven-call-boundary-20261202/05-clippy.log>)
  - [x] Recover the Win64 integer call interface of straight-line import
    wrappers. Require an exact handler-free unwind range, file-backed
    read-only code, an aligned balanced frame, initialized argument
    home saves and reloads, and an unchanged return from a catalogued
    import. Emit the original local call target and retain conservative
    imported-call memory effects.
    With and without matching PDBs, two xxHash copy functions and two
    allocation functions gained C at `/Od`. Coverage rose to 190/470
    stripped and 192/470 with matching PDBs, with identical lifts and
    unchanged retained C across both modes. Recompiled callers and local
    wrappers matched 160 native comparisons with `/Od` and `/O2`
    rebuilds, including output bytes, allocation sizes, and state
    initialization, update, digest, and release.
    The stripped corpus now first stops at 100 direct and 18 indirect calls.
    Both canonical-from-hash functions reach stack projection, where they
    need to pass the address of a saved scalar to the copy wrapper. Both
    update functions reach a different unresolved local call.
    The core library passed 1,556 tests with nine ignored. All 98 MSVC
    integration tests passed.
    [Stripped sweep](<D:/Aletheia-build/c-import-forwarders-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-import-forwarders-20261202/04-matching-pdb.json>) ·
    [Coverage map](<D:/Aletheia-build/c-import-forwarders-20261202/10-coverage-map.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-import-forwarders-20261202/06-native.json>) ·
    [Forwarder fixtures](<D:/Aletheia-build/c-import-forwarders-20261202/03-forwarders.log>) ·
    [Core tests](<D:/Aletheia-build/c-import-forwarders-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-import-forwarders-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-import-forwarders-20261202/09-clippy.log>)
  - [x] Project a private scalar passed by address to a catalogued copy
    call. Prove the source address has no other uses, the count covers
    exactly one initialized scalar, and the destination is an entry
    pointer or a checked full-width spill of one. Support scalars in
    fixed locals and Win64 register home slots. Keep the original
    call and the conservative invalidation of frame data after a copy.
    Catalogued byte-swap imports clobber their outgoing home space
    without invalidating unrelated saved arguments.
    Both xxHash canonical-from-hash functions at `/Od` gained C. Frozen
    coverage reached 192/470 stripped and 194/470 with matching PDBs.
    All lifts and retained C matched. Both functions passed 176 native
    output and guard-byte comparisons at `/Od` and `/O2` rebuild levels.
    Byte-patched controls kept Evidence for uninitialized, shifted,
    oversized, and aliased source spans.
    The core library passed 1,558 tests with nine ignored. All 98 MSVC
    integration tests passed.
    [Stripped sweep](<D:/Aletheia-build/c-scalar-copy-source-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-scalar-copy-source-20261202/04-matching-pdb.json>) ·
    [Coverage map](<D:/Aletheia-build/c-scalar-copy-source-20261202/10-coverage-map.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-scalar-copy-source-20261202/06-native.json>) ·
    [Mutation controls](<D:/Aletheia-build/c-scalar-copy-source-20261202/05-mutation-controls.json>) ·
    [Fixed-local projection](<D:/Aletheia-build/c-scalar-copy-source-20261202/05-fixed-local.json>) ·
    [Core tests](<D:/Aletheia-build/c-scalar-copy-source-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-scalar-copy-source-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-scalar-copy-source-20261202/09-clippy.log>)
  - [x] Recover a scalar initialized by a catalogued Win64 copy call.
    Require an exclusive destination address, an external source traced
    to an entry argument, and an exact whole-scalar copy. Require all
    bits of the returned destination pointer to be dead. The normal
    return edge initializes exactly that scalar after call invalidation.
    The xxHash `/Od` helpers at RVAs `0x1930` and `0x24e0` gained
    standalone C. Recompiled output matched 2,184 native comparisons,
    including 16 at guard-page edges. Six byte-patched controls kept
    Evidence for shortened and bypassed copies, live pointer bits,
    a destination in the outgoing home area, a truncated source pointer,
    and an absent copy. The frozen export sweep found 192/470 C previews
    stripped and 194/470 with matching PDBs. All lifts and retained C
    matched. The xxHash update callers still require a call summary for
    the verified helpers.
    The core library passed 1,559 tests with nine ignored. All 98 MSVC
    integration tests passed.
    [Guarded native comparisons](<D:/Aletheia-build/c-scalar-copy-destination-20261202/04-native.json>) ·
    [Mutation controls](<D:/Aletheia-build/c-scalar-copy-destination-20261202/05-mutation-controls.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-scalar-copy-destination-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-scalar-copy-destination-20261202/04-matching-pdb.json>) ·
    [Update caller chains](<D:/Aletheia-build/c-scalar-copy-destination-20261202/10-update-chains.json>) ·
    [Core tests](<D:/Aletheia-build/c-scalar-copy-destination-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-scalar-copy-destination-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-scalar-copy-destination-20261202/09-clippy.log>)
  - [x] Qualify copy-backed Win64 readers and transport their read effects
    through straight-line callers. Pin the catalogued copy target and a
    file-backed, non-writable procedure range with matched unwind. Prove the
    source is an entry pointer, the copy and return load cover the same
    private scalar, and the wrapper forwards that pointer and the result.
    Publish the bounded read effects through the composed-summary flag.
    Two xxHash forwarding functions and two functions that choose between
    a direct load and a copied load gained C at `/Od`. Recompiled code
    matched 6,552 native comparisons including 48 guard-page edge cases.
    Seven byte-patched controls kept Evidence, including a wrapper that
    offsets the pointer before forwarding it. Both frozen export modes
    matched their prior lifts and C text at 192/470 stripped and 194/470
    with matching PDBs. The update routines next need a read summary for
    the functions that choose between the two load paths.
    The core library passed 1,561 tests with nine ignored. All 98 MSVC
    integration tests and the stack-cookie fixture passed.
    [Native comparisons](<D:/Aletheia-build/c-copy-read-summaries-20261202/04-native.json>) ·
    [Mutation controls](<D:/Aletheia-build/c-copy-read-summaries-20261202/05-mutation-controls.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-copy-read-summaries-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-copy-read-summaries-20261202/04-matching-pdb.json>) ·
    [Update caller chains](<D:/Aletheia-build/c-copy-read-summaries-20261202/10-update-chains.json>) ·
    [Core tests](<D:/Aletheia-build/c-copy-read-summaries-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-copy-read-summaries-20261202/08-msvc.log>) ·
    [Stack-cookie fixture](<D:/Aletheia-build/c-copy-read-summaries-20261202/11-boilerplate.log>) ·
    [Clippy](<D:/Aletheia-build/c-copy-read-summaries-20261202/09-clippy.log>)
  - [x] Compose Win64 read-only summaries across direct loads and calls to
    bounded readers. Trace each full-width child pointer to a fixed offset
    in an entry object and publish the maximum extent across all paths.
    Keep recursive summaries restricted to stack-only effects. An exported
    MSVC caller gained C with the required five-byte bound and matched 2,184
    native comparisons at `/Od` and `/O2`, including 16 guard-page cases.
    Four negative controls retain Evidence for narrowed or unknown pointers,
    unproved indirect reads, and external writes. Two positive controls
    verify that direct and nested offsets both contribute to the bound.
    Nine call sites in the `/Od` xxHash loop helpers gained read-only
    summaries. The remaining calls go through round helpers to the CRT
    `_rotl` and `_rotl64` thunks. Both frozen export sweeps preserved every
    lift and C body, with C at 192/470 stripped and 194/470 with matching PDBs.
    The core library passed 1,562 tests with nine ignored, and all 98
    MSVC integration tests passed.
    [Native comparisons](<D:/Aletheia-build/c-mixed-read-summaries-20261202/04-native.json>) ·
    [Mutation controls](<D:/Aletheia-build/c-mixed-read-summaries-20261202/05-mutation-controls.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-mixed-read-summaries-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-mixed-read-summaries-20261202/04-matching-pdb.json>) ·
    [xxHash call sites](<D:/Aletheia-build/c-mixed-read-summaries-20261202/10-xxhash-sites.json>) ·
    [Core tests](<D:/Aletheia-build/c-mixed-read-summaries-20261202/07-core-final.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-mixed-read-summaries-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-mixed-read-summaries-20261202/09-clippy.log>)
  - [x] Carry `_rotl` and `_rotl64` through Win64 integer call summaries.
    Match the pinned UCRT declarations and the exact file-backed thunk and
    import slot. Check the call's shadow space and the live lanes after the
    call. `_rotl` provides only the low 32 result bits. The 32-bit and 64-bit
    fixture callers matched 19,448 native comparisons at `/Od` and `/O2`.
    Two xxHash round helpers and its 32-bit consume loop gained C. The
    recompiled loop and its five local dependencies matched the frozen
    binary in 1,280 comparisons of accumulator writes and the returned
    cursor. All ten calls in the 64-bit consume loop now have summaries.
    Its C preview still refuses during stack projection. In a static control,
    replacing an always-taken conditional at RVA `0x280f` with its equivalent
    jump allowed C projection. The export sweeps preserved every lift and
    existing C body at 192/470 stripped and 194/470 with matching PDBs.
    The core library passed 1,563 tests with nine ignored, and all 98
    MSVC integration tests and strict Clippy passed.
    [Rotate comparisons](<D:/Aletheia-build/c-rotate-import-thunks-20261202/04-native.json>) ·
    [xxHash call sites](<D:/Aletheia-build/c-rotate-import-thunks-20261202/10-xxhash-sites.json>) ·
    [xxHash native comparisons](<D:/Aletheia-build/c-rotate-import-thunks-20261202/11-xxhash-native.json>) ·
    [64-bit loop control](<D:/Aletheia-build/c-rotate-import-thunks-20261202/12-dead-branch-control.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-rotate-import-thunks-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-rotate-import-thunks-20261202/04-matching-pdb.json>) ·
    [Core tests](<D:/Aletheia-build/c-rotate-import-thunks-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-rotate-import-thunks-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-rotate-import-thunks-20261202/09-clippy.log>)
  - [x] Retry Win64 C projection on proved reachable code. Reuse the
    constant-predicate proof after a refusal from the ordinary C path.
    Publish the retained edge and pruned sources with the C output and
    keep the original lift and frame in the report. Preserve qualified
    PDB signatures on the retry. The original 64-bit xxHash consume loop
    emits C in both symbol modes after proving one branch and removing 23
    unreachable instructions from projection. Recompiled C and its five
    local dependencies matched 1,280 native comparisons at `/Od` and `/O2`
    of the cursor and accumulator writes. Live and input-dependent branch
    controls retain Evidence. Both frozen export sweeps preserved all lifts
    and prior C bodies at 192/470 stripped and 194/470 with matching PDBs.
    The exported xxHash updates still require call summaries for the two
    consume loops.
    The core library passed 1,564 tests with nine ignored. All 98 MSVC
    integration tests and strict Clippy passed.
    [Proof and controls](<D:/Aletheia-build/c-dead-branch-projection-20261202/10-controls.json>) ·
    [Native comparisons](<D:/Aletheia-build/c-dead-branch-projection-20261202/11-xxhash-native.json>) ·
    [Update call sites](<D:/Aletheia-build/c-dead-branch-projection-20261202/12-xxhash-update-chains.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-dead-branch-projection-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-dead-branch-projection-20261202/04-matching-pdb.json>) ·
    [Core tests](<D:/Aletheia-build/c-dead-branch-projection-20261202/07-core-final.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-dead-branch-projection-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-dead-branch-projection-20261202/09-clippy.log>)
  - [x] Compose fixed Win64 reads and writes through nested calls. Trace
    every affected pointer back to a fixed offset in an entry object and
    carry the union of the required spans. Preserve saved locals across a
    writing call after proving that its writes are outside the private frame
    and checking its outgoing home space. Keep the original object addresses
    in C so aliases between arguments retain their write and read order.
    Two exported MASM fixtures and their local call chains recompiled and
    matched 28,800 native comparisons at `/Od` and `/O2`, including
    overlapping inputs and writes through identical pointers. Four controls
    retain Evidence for an indirect pointer, a partial pointer edit, a local
    stack address, and an incoming stack value that could alias the writer.
    The frozen export sweeps preserved all lifts and prior C at 192/470
    stripped and 194/470 with matching PDBs. The xxHash update routines next
    need summaries for the consume loops' length-dependent reads.
    The core library passed 1,565 tests with nine ignored. All 98 MSVC
    integration tests and strict Clippy passed.
    [Native comparisons](<D:/Aletheia-build/c-nested-fixed-writes-20261202/04-native.json>) ·
    [Controls](<D:/Aletheia-build/c-nested-fixed-writes-20261202/05-controls.json>) ·
    [xxHash call sites](<D:/Aletheia-build/c-nested-fixed-writes-20261202/10-xxhash-progress.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-nested-fixed-writes-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-nested-fixed-writes-20261202/04-matching-pdb.json>) ·
    [Core tests](<D:/Aletheia-build/c-nested-fixed-writes-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-nested-fixed-writes-20261202/08-msvc-final.log>) ·
    [Clippy](<D:/Aletheia-build/c-nested-fixed-writes-20261202/09-clippy.log>)
  - [x] Prove indexed memory footprints in Win64 call chains. Resolve
    compiler-formed constant indexes at their producing instruction. For
    pointers passed to a callee, bound the original index and scale before
    extending the entry object's footprint. Counted-loop indexes survive
    across calls whose nonvolatile state is proved. Recompiled constant,
    masked, and counted-loop fixtures matched 14,400 native comparisons at
    `/Od` and `/O2`. Four controls retain Evidence for absent bounds, an
    offset before the object, an unknown loop limit, and a call without a
    nonvolatile preservation proof. The frozen musl `nrand48` and `jrand48`
    exports gained C at `/Od`. Recompiled output matched the frozen binary
    in 42,440 comparisons of returns and mutated seed bytes across five
    coefficient states, both symbol modes, and both optimization levels.
    Overall C coverage is 194/470 stripped and 196/470 with matching PDBs,
    with every lift and prior C body preserved. Each xxHash update has one
    fixed-length consume call and one whose length is computed at runtime.
    The core library passed 1,567 tests with nine ignored. All 98 MSVC
    integration tests and strict Clippy passed.
    [Indexed calls](<D:/Aletheia-build/c-indexed-call-footprints-20261202/04-native.json>) ·
    [Controls](<D:/Aletheia-build/c-indexed-call-footprints-20261202/05-controls.json>) ·
    [xxHash lengths](<D:/Aletheia-build/c-indexed-call-footprints-20261202/10-xxhash-lengths.json>) ·
    [Musl native rebuilds](<D:/Aletheia-build/c-indexed-call-footprints-20261202/11-musl-native.json>) ·
    [Stripped sweep](<D:/Aletheia-build/c-indexed-call-footprints-20261202/04-stripped.json>) ·
    [Matching-PDB sweep](<D:/Aletheia-build/c-indexed-call-footprints-20261202/04-matching-pdb.json>) ·
    [Core tests](<D:/Aletheia-build/c-indexed-call-footprints-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-indexed-call-footprints-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-indexed-call-footprints-20261202/09-clippy.log>)
  - [x] Bound spilled Win64 call cursors in scalar-controlled loops. Track
    each reachable entry-relative offset and retain exact-width spills above
    the callee's home area. A masked count of one to four advances yields a
    16-byte read/write footprint. Unbounded counts and a clobbered count
    spill retain Evidence. Recompiled C matched native returns and memory
    in 4,800 cases at `/Od` and `/O2` and 48 guard-page comparisons. Across
    both frozen symbol modes, all 940 lifts and previously emitted C bodies
    matched. The sweep counted 194/470 stripped and 196/470 with matching
    PDBs. The xxHash update loops still need a pointer-order proof for their
    fixed and computed lengths. The core library passed 1,568 tests with nine
    ignored. All 98 MSVC integration tests and strict Clippy passed.
    [Focused controls](<D:/Aletheia-build/c-spilled-call-cursors-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-spilled-call-cursors-20261202/04-native.json>) ·
    [Guard pages](<D:/Aletheia-build/c-spilled-call-cursors-20261202/05-guard-pages.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-spilled-call-cursors-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-spilled-call-cursors-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-spilled-call-cursors-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-spilled-call-cursors-20261202/09-clippy.log>)
  - [x] Prove unsigned order of spilled Win64 cursors over the full address
    space. Partition the common entry address at both 64-bit wrap points.
    Retain each partition across calls, and use the comparison's exact carry
    and zero flags. A guard before the first call establishes a 12-byte
    footprint. Signed or narrowed comparisons, different origins, inclusive
    limits, and an unchecked first call retain Evidence in the controls.
    At `/Od` and `/O2`, rebuilt C matched 4,800 normal inputs, 50 raw address
    wraparound cases that bypass memory, and 48 guard-page comparisons. The
    frozen xxHash helpers read a block before checking their limits. Their
    fixed lengths still admit a wraparound path in the comparison arithmetic,
    so they require a caller-side address-range proof in addition to length.
    The frozen sweep matched all 940 lifts and each existing C body. It
    emitted C for 194/470 stripped and 196/470 with matching PDBs. On the
    stripped set, 114 first refusals are calls and 83 are stack projections.
    Twenty of those calls target functions that emit C and still need a
    closed integer summary. The core library passed 1,570 tests with nine
    ignored. All 98 MSVC integration tests and strict Clippy passed.
    [Focused proof](<D:/Aletheia-build/c-raw-pointer-order-20261202/02-focused.log>) ·
    [Wrap partitions](<D:/Aletheia-build/c-raw-pointer-order-20261202/03-wrap.log>) ·
    [Native replay](<D:/Aletheia-build/c-raw-pointer-order-20261202/04-native.json>) ·
    [Guard pages](<D:/Aletheia-build/c-raw-pointer-order-20261202/05-guard-pages.json>) ·
    [Static controls](<D:/Aletheia-build/c-raw-pointer-order-20261202/05-static-controls.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-raw-pointer-order-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-raw-pointer-order-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-raw-pointer-order-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-raw-pointer-order-20261202/09-clippy.log>) ·
    [xxHash wrap arithmetic](<D:/Aletheia-build/c-raw-pointer-order-20261202/10-xxhash-wrap.json>) ·
    [Remaining call map](<D:/Aletheia-build/c-raw-pointer-order-20261202/11-remaining-call-map.json>)
  - [x] Render calls to verified Win64 wrappers of catalogued void imports.
    Accept decoded NOP padding in the matched procedure. Keep the local hook
    and the import's opaque memory effect. Live post-call RAX use, reliance on
    pre-call private stack values, a stateful wrapper suffix, and an unknown
    library retain Evidence. Frozen `/Od` `XXH32_freeState` and
    `XXH64_freeState` gain C in both symbol modes. Rebuilt C matched 2,176
    native comparisons at `/Od` and `/O2`, including null and separately
    allocated states. The replay checked the pointer and the single call to
    the same UCRT `free` entry. Frozen C coverage reaches 196/470 stripped and
    198/470 with matching PDBs. Every lift and previously emitted C body
    matched. First refusals at calls fell from 114 to 112 in each mode. The
    core library passed 1,571 tests with nine ignored. All 98 MSVC integration
    tests and strict Clippy passed.
    [Forwarder tests](<D:/Aletheia-build/c-void-import-forwarders-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-void-import-forwarders-20261202/04-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-void-import-forwarders-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-void-import-forwarders-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-void-import-forwarders-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-void-import-forwarders-20261202/09-clippy.log>)
  - [x] Recover the low bits of initialized Win64 register-home slots. A
    narrower read at the exact start of an ABI home slot can reuse its
    wider scalar local. The existing path-sensitive initialization and
    save/restore checks still apply. High-byte reads, overlapping writes,
    potentially uninitialized bytes, and nonvolatile save slots retain
    Evidence in the controls. A trace of all 83 baseline stack refusals
    found 42 at memory provenance checks and seven at range overlaps.
    Frozen `/Od` `musl_memccpy`, `musl_memchr`, and `musl___strchrnul` gain
    C in both symbol modes. Rebuilt C matched 5,184 comparisons at `/Od`
    and `/O2`, including 576 guard-page cases. The replay checked pointer
    offsets and buffer bytes and connected the `__strchrnul` helper with
    an explicit pointer-to-integer cast at its Win64 call boundary. Frozen
    C coverage reaches 199/470 stripped and 201/470 with matching PDBs. All
    940 lifts and prior C bodies matched. Stack projection refusals fell to 80.
    The core library passed 1,572 tests with nine ignored. All 98 MSVC
    integration tests and strict Clippy passed.
    [Baseline trace](<D:/Aletheia-build/c-stack-projection-20261202/trace-map.json>) ·
    [Focused controls](<D:/Aletheia-build/c-stack-projection-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-stack-projection-20261202/05-native.json>) ·
    [Guard pages](<D:/Aletheia-build/c-stack-projection-20261202/05-guards.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-stack-projection-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-stack-projection-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-stack-projection-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-stack-projection-20261202/09-clippy.log>)
  - [x] Preserve Win64 stack evidence across catalogued CRT character calls.
    The renderer matches the pinned UCRT `ctype.h` integer signature for
    `isspace`, `isdigit`, and `tolower`. Returning calls preserve private
    spills outside their ABI home area. The original CRT hooks remain in C
    and resolve to the same runtime entries used by the frozen DLLs.
    The instruction trace distinguishes 45 memory-operand checks and 16
    guarded frame checks among the 80 baseline stack refusals. The change
    recovers seven frozen exports in each symbol mode. Three `/Od` parsers
    and the `/Od` and `/O2` builds of two case-insensitive comparisons emit
    C. Rebuilt C passed 34,056 native comparisons across `/Od`, `/O2`, the
    `C` locale, and the English UTF-8 locale. Frozen C coverage is 206/470
    stripped and 208/470 with matching PDBs. All 940 lifts and prior C
    bodies match. Stack refusals fell to 70, including three `/O2` parsers
    that now reach saved-register joins in C projection. The core library
    passed 1,573 tests with nine ignored. All 98 MSVC integration tests and
    strict Clippy passed.
    [CRT interface](https://learn.microsoft.com/en-us/cpp/c-runtime-library/character-classification) ·
    [Case conversion](https://learn.microsoft.com/en-us/cpp/c-runtime-library/to-functions) ·
    [Instruction trace](<D:/Aletheia-build/c-stack-addresses-20261202/trace-map.json>) ·
    [Native replay](<D:/Aletheia-build/c-stack-addresses-20261202/05-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-stack-addresses-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-stack-addresses-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-stack-addresses-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-stack-addresses-20261202/09-clippy.log>) ·
    [Remaining parser joins](<D:/Aletheia-build/c-stack-addresses-20261202/10-next-joins.json>)
  - [x] Recover Win64 UCRT `toupper` calls with the original runtime binding.
    The pinned UCRT 10.0.26100.0 header gives the `int(int)` signature.
    The renderer preserves spills outside the outgoing call's home area
    and keeps the runtime call so locale handling follows the loaded UCRT.
    The native fixture matched 1,028 comparisons over EOF and every byte
    value across both MSVC rebuild levels and both the C and English UTF-8
    locales. Frozen `upper_pad_copy` advances from a call refusal to a
    stack projection refusal in both optimization and symbol modes.
    All 940 frozen lifts and existing C bodies match. Coverage remains
    259/470 stripped and 261/470 with matching PDBs. All 1,496 named
    fixture projections match.
    [Native replay](<E:/Aletheia-build/t04-win64-toupper-20261203/native-replay.json>) ·
    [Frozen audit](<E:/Aletheia-build/t04-win64-toupper-20261203/ordinary-comparison.json>) ·
    [Remaining call refusals](<E:/Aletheia-build/t04-win64-toupper-20261203/candidate-call-blockers.json>) ·
    [Fixture projections](<E:/Aletheia-build/t04-win64-toupper-20261203/win64-fixture-projection.json>)
  - [x] Report the instruction that blocked Win64 stack projection.
    Instruction-level stack checks and initialization failures reuse the
    optional refusal address. Workbench can open the corresponding
    assembly instruction. Whole-frame checks keep the stack-stage
    diagnostic without an address.
    In each frozen symbol mode, 70 of 77 stack refusals now identify an
    instruction inside the function's truth chunks. The 62 explicit
    memory operands include 40 register-based operands, 13 indexed
    operands, and nine with a recorded frame slot. Seven instructions
    are calls and one is a repeated byte operation. Optimized
    `upper_pad_copy` stops at `strlen` and optimized `abs_histogram` stops at
    `calloc`. Optimized `run_stack_machine` and `musl_strverscmp` stop at
    indexed byte reads. The unoptimized
    `upper_pad_copy` stops at a byte load from a reloaded input pointer.
    All 940 frozen reports match after removing the new addresses, and
    all 1,496 fixture projections match.
    [Frozen instruction map](<E:/Aletheia-build/t04-stack-refusals-20261203/stack-refusal-audit.json>) ·
    [Operand groups](<E:/Aletheia-build/t04-stack-refusals-20261203/operand-groups.json>) ·
    [Assembly excerpts](<E:/Aletheia-build/t04-stack-refusals-20261203/watched-instructions.log>) ·
    [Fixture projections](<E:/Aletheia-build/t04-stack-refusals-20261203/win64-fixture-projection.json>)
  - [x] Verify read-only CRT calls across Win64 private spills.
    `strlen`, `strcmp`, `strchr`, and `memcmp` preserve spill evidence
    when the original IAT binding is read-only, the ABI frame is balanced,
    and each pointer comes from an entry object. The C hook keeps the
    original binding and uses the original pointer values.
    The four native fixtures gained C and matched 3,288 guard-page
    comparisons across `/Od` and `/O2`. Writable code, writable IAT
    slots, and references into the caller's private frame keep Evidence.
    Optimized
    `upper_pad_copy` now passes the `strlen` call at RVA `0x158a` and
    stops at the indexed byte read at `0x15b2` in both symbol modes.
    All 940 frozen lifts, all prior C bodies, and all 1,496 pinned
    fixture projections match. Frozen C coverage holds at 259/470
    stripped and 261/470 with matching PDBs.
    [Native replay](<E:/Aletheia-build/t04-crt-read-calls-20261203/native-replay.json>) ·
    [Writable code controls](<E:/Aletheia-build/t04-crt-read-calls-20261203/writable-code-control.json>) ·
    [Frozen comparison](<E:/Aletheia-build/t04-crt-read-calls-20261203/ordinary-comparison.json>) ·
    [Remaining refusals](<E:/Aletheia-build/t04-crt-read-calls-20261203/watched-rows.json>)
  - [x] Project a clamped Win64 byte transform and its trailing CRT fill.
    The unsigned clamp proves `used < capacity` on the nonzero capacity
    path. The fill reuses that exact value in both `destination + used`
    and `capacity - used`. The byte loop preserves the full-width pointer
    difference and applies the verified scalar CRT call between the native
    load and store. The renderer checks the reaching definition at the
    join and keeps the saved countdown register's materialized result.
    Optimized `upper_pad_copy` emits C in both symbol modes, with a
    destination pointer recovered from the matching PDB. Both outputs
    matched 5,968 native comparisons in total across both C optimization
    levels and both locales, including 1,008 guard-page and 4,608 overlap
    cases. Eight byte-patched controls stayed in Evidence.
    Frozen C coverage reached 260/470 stripped and 262/470 with matching
    PDBs. All 940 lifts, prior C bodies, and 1,496 fixture projections
    matched. The unoptimized `upper_pad_copy` still reaches a stack
    refusal at the read through the reloaded source pointer.
    [Qualification](<E:/Aletheia-build/t04-clamped-padding-20261203/qualification.json>) ·
    [Stripped native replay](<E:/Aletheia-build/t04-clamped-padding-20261203/native-replay-stripped.json>) ·
    [Matching PDB replay](<E:/Aletheia-build/t04-clamped-padding-20261203/native-replay-matching-pdb.json>) ·
    [Mutation controls](<E:/Aletheia-build/t04-clamped-padding-20261203/mutation-controls.json>) ·
    [Frozen comparison](<E:/Aletheia-build/t04-clamped-padding-20261203/ordinary-comparison.json>)
  - [x] Preserve Win64 argument bounds across private spills and returning calls.
    Unsigned comparisons carry bounds through intermediate counts. A proved
    returning call preserves slot facts above its outgoing stack area and
    discards register facts. Imports also require a verified binding. The
    range pass invalidates slots that overlap validated indexed buffer writes.
    Unoptimized `upper_pad_copy` and `mix_with_calls` emit C in both symbol
    modes. The padding proof verifies that the same eight-byte count
    reaches the fill address and length in one straight-line suffix.
    Recompiled C matched 5,976 native comparisons for `upper_pad_copy`
    and 560 for `mix_with_calls` across both MSVC rebuild levels. The copy
    replay included guard pages and overlapping buffers. Twelve machine-code
    controls retained Evidence. C preview coverage reached 262/470 stripped
    and 264/470 with matching PDBs. All 940 lifted reports, prior C bodies,
    and 1,496 fixture projections matched. The core library passed 1,640 tests
    with nine ignored, the MSVC integration suite passed all 115, and strict
    core Clippy and all 11 policy tests passed.
    [Qualification](<E:/Aletheia-build/t04-spilled-padding-20261203/qualification.json>) ·
    [Frozen comparison](<E:/Aletheia-build/t04-spilled-padding-20261203/ordinary-comparison.json>) ·
    [Copy replay, stripped](<E:/Aletheia-build/t04-spilled-padding-20261203/native-replay-stripped.json>) ·
    [Copy replay, matching PDB](<E:/Aletheia-build/t04-spilled-padding-20261203/native-replay-matching-pdb.json>) ·
    [Local-call replay](<E:/Aletheia-build/t04-spilled-padding-20261203/mix-native-replay.json>)
  - [x] Recover joins of computed Win64 nonvolatile register values. A
    worklist checks for a whole-register C definition on every incoming
    path and clears availability after an elided restore. Partial writes
    require an initialized value. The stack and active frame-base checks
    still apply. Controls cover a path carrying the original caller value
    and a read of a restored value after a second save. The frozen `/O2`
    builds of `atoi`, `atol`, and `atoll` gain C in both symbol modes.
    Rebuilt C passed 8,040 native comparisons at `/Od` and `/O2` in the `C`
    and English UTF-8 locales, including 576 guard-page cases. Coverage
    reaches 209/470 stripped and 211/470 with matching PDBs. All 940 lifts
    and all prior C bodies match. The core library passed 1,574 tests with
    nine ignored. All 98 MSVC integration tests and strict Clippy passed.
    One join refusal remains in the sweep. `parse_mode_flags` needs two
    `R8` copies on jump-table edges from `0x1653` to `0x167c` and `0x1684`.
    [Focused controls](<D:/Aletheia-build/c-saved-joins-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-saved-joins-20261202/05-native.json>) ·
    [Guard pages](<D:/Aletheia-build/c-saved-joins-20261202/05-guards.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-saved-joins-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-saved-joins-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-saved-joins-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-saved-joins-20261202/09-clippy.log>) ·
    [Remaining switch joins](<D:/Aletheia-build/c-saved-joins-20261202/10-parse-mode-flags.json>)
  - [x] Emit register copies on verified Win64 jump-table edges. The
    selected cases perform their copies before transferring control.
    Selectors sharing a target use the same copy, and the guard's default
    path retains its own edge. The optimized `parse_mode_flags` gains C
    and clears the last join refusal in the frozen sweep. The output
    retains explicit case transfers where needed. Rebuilt C matched
    14,840 native comparisons at `/Od` and `/O2` in both symbol modes,
    including 2,112 guard-page cases. C coverage is 210/470 stripped and
    212/470 with matching PDBs. All 940 lifts and all prior C bodies
    match. The core library passed 1,575 tests with nine ignored. All 98
    MSVC integration tests and strict Clippy passed. The call coverage
    map identifies 94 direct and 18 indirect instructions among the
    remaining 112 call-related first refusals.
    [Case selection regression](<D:/Aletheia-build/c-switch-edge-copies-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-switch-edge-copies-20261202/05-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-switch-edge-copies-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-switch-edge-copies-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-switch-edge-copies-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-switch-edge-copies-20261202/09-clippy.log>) ·
    [Call coverage map](<D:/Aletheia-build/c-switch-edge-copies-20261202/11-call-refusals.json>)
  - [x] Recover Win64 calls to read-only leaves that advance a cursor
    derived from an entry argument. Carry its origin through registers
    and private spills, verify each memory operand, and retain the
    original pointer address. A cursor supplies no finite extent and
    cannot be used to relocate a caller's buffer. Finite caller-specific
    footprints keep precedence. The `/Od` and `/O2` builds of
    `musl_strnlen` now render C with a closed `memchr` call. Recompiled
    caller-and-callee pairs matched 100,256 native comparisons, including
    336 guard-page comparisons and 64-bit count cases. Frozen C coverage
    reaches 212/470 stripped and 214/470 with matching PDBs. All 940
    lifts and prior C bodies match. The core library passed 1,576 tests
    with nine ignored. All 98 MSVC integration tests and strict Clippy
    passed. Of the 110 remaining first call refusals in the stripped
    sweep, 58 have open callee effects, 49 have no local call-site
    record, and three depend on incoming volatile state. Ten recursive
    functions have no local call-site record because recursive effect
    verification stopped.
    [Cursor proof regression](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/02-focused.log>) ·
    [Native replay](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/05-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/09-clippy.log>) ·
    [Call evidence](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/11-call-gaps.json>) ·
    [Recursive effects evidence](<D:/Aletheia-build/c-leaf-cursor-reads-20261202/12-recursive-gaps.json>)
  - [x] Prove branch-local nonvolatile register saves in Win64 recursive
    functions. Match full-width moves to the same fixed private or home
    slot and check the saved register state through every return. Refuse
    overlapping writes, a missing restore, and saves in a nested call's
    home or stack argument area. The optimized `fibonacci_u32` and both
    Hofstadter functions now render C in both symbol modes. The complete
    recursive C bodies matched 2,424 native comparisons at `/Od` and
    `/O2`, including the original functions' argument guards. Each
    comparison checked RBX and RDI preservation with 64-bit canaries.
    Frozen C coverage reaches 215/470 stripped and 217/470 with matching
    PDBs. All 940 lifts and all prior C bodies match. First call refusals
    fell from 110 to 107. The seven remaining recursive rows whose call
    verification stopped all access memory through pointer arguments.
    The CLI cases for read-only loops now check both the 15-byte finite
    footprint and the 31-byte loop with an unknown extent. Both retain
    their original pointer addresses.
    The core library passed 1,576 tests with nine ignored. All 41 CLI
    tests, 98 MSVC integration tests, and strict Clippy passed.
    [CLI controls](<D:/Aletheia-build/c-conditional-home-saves-20261202/02-focused.log>) ·
    [CLI suite](<D:/Aletheia-build/c-conditional-home-saves-20261202/04-cli.log>) ·
    [Native replay](<D:/Aletheia-build/c-conditional-home-saves-20261202/05-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-conditional-home-saves-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-conditional-home-saves-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-conditional-home-saves-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-conditional-home-saves-20261202/09-clippy.log>) ·
    [Call evidence](<D:/Aletheia-build/c-conditional-home-saves-20261202/11-call-gaps.json>) ·
    [Nested stack-argument controls](<D:/Aletheia-build/c-conditional-home-saves-20261202/12-stack-argument-controls.json>)
  - [x] Verify fixed pointer effects across recursive Win64 calls.
    Reprove each component member against the previous round's effects
    and publish its footprint only when every member verifies a stable
    result. Call-site checks bind each footprint to an entry object.
    The CLI controls cover a mutually recursive forwarder, a pointer
    that advances on every call, and a pointer into the caller's frame.
    The `/Od` and `/O2` builds of `ackermann_bounded` now render C with
    a four-byte read/write effect on the original budget pointer.
    Recompiled C matched 10,512 native return and memory comparisons,
    including 128 guard-page cases. Frozen C coverage reached 217/470
    stripped and 219/470 with matching PDBs. All 940 lifts and prior
    C bodies match. Five recursive rows still stop at call verification.
    All 43 CLI tests, 1,576 core tests, 98 MSVC integration tests, and
    strict Clippy passed.
    [Recursive CLI controls](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/02-focused.log>) ·
    [CLI suite](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/04-cli.log>) ·
    [Native replay](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/05-native.json>) ·
    [Frozen sweep](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/06-corpus.log>) ·
    [Core tests](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/07-core.log>) ·
    [MSVC integration](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/08-msvc.log>) ·
    [Clippy](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/09-clippy.log>) ·
    [Call evidence](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/11-call-gaps.json>) ·
    [Remaining recursive operands](<D:/Aletheia-build/c-recursive-fixed-objects-20261202/12-residual-recursion.json>)
  - [x] Follow exclusive full-width volatile register copies of a private
    stack address into a proven local call. Link every folded setup
    instruction to the C call. Verify a two-copy MSVC fixture and reject
    narrowed copies, additional uses, nonvolatile temporaries, and stack
    changes between the address calculation and the call.
    [Copy proof tests](<D:/Aletheia-build/c-copied-private-arguments-20261128/proof.log>) ·
    [Native-to-C fixture](<D:/Aletheia-build/c-copied-private-arguments-20261128/native.log>) ·
    [MSVC call regressions](<D:/Aletheia-build/c-copied-private-arguments-20261128/native-call-regressions.log>)
  - [x] Recover named import tail jumps after a proven adjacent IAT load
    into a full-width volatile register. Keep the load origin in C and
    replay the actual jump operand. Verify inherited five- and
    eight-argument signatures, bypassed and narrowed load refusals, and
    preservation of the original stack argument positions.
    [CLI differential tests](<D:/Aletheia-build/c-register-import-tails-20261128/tails.log>)
  - [ ] Promote additional recovered frame layouts and stack argument views.
    - [x] Use the nonvolatile base from matched Win64 unwind metadata in
      the C preview. The biased R13 fixture preserves a local and
      positional argument 5, with 64 native comparisons at each of `/Od`
      and `/O2`. An unwind offset that conflicts with the prologue falls
      back to Evidence.
      [MSVC frame and call fixtures](<D:/Aletheia-build/c-alternate-windows-frame-20261128/msvc-calls.log>)
    - [x] Fold an unwind-matched nonvolatile integer save to a private
      stack slot and prove its full-width restore on each return path.
      Verify both exits of the RBX fixture with 64 inputs at each of
      `/Od` and `/O2`. Keep Evidence output when the saved value is
      also read as data.
      [MSVC frame and call fixtures](<D:/Aletheia-build/c-fixed-windows-spills-20261129/msvc-final.log>)
    - [x] Recover unwind-matched saves in Win64's entry home slots when
      every path restores the registers and no unproved access can expose
      the saved bytes. Verify saves at +8 and +32 across a local call
      and preserve argument 5. Keep Evidence for a save over argument 5
      or a pointer read that may alias a saved home slot after restoration.
      [MSVC frame and call fixtures](<D:/Aletheia-build/c-home-space-saves-20261129/msvc-final.log>)
    - [x] Recover an incoming stack argument first read after a proven
      local integer leaf call. Verify the call target, restored RSP,
      disjoint home space, and absence of pointer writes. Recompile the
      home-slot fixture with its fifth argument read after the call.
      [MSVC frame and call fixtures](<D:/Aletheia-build/c-post-call-stack-arguments-20261129/msvc-calls.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-post-call-stack-arguments-20261129/core-cli-final.log>)
  - [ ] Extend call rendering to further indirect calls, additional tail
    call signatures and argument layouts, and more setup moves.
    - [x] Recover named register-indirect calls and tail jumps when the
      import slot load reaches the transfer across up to eight straight-line
      register-only instructions. Keep the load's source link and verify
      tail argument setup from a different incoming position. Refuse a
      skipped load, an observed or overwritten target, and a longer gap.
      [Core and CLI verification](<D:/Aletheia-build/c-scheduled-imports-20261129/core-cli.log>)
    - [x] Follow full-width import target copies among RAX, R10, and R11
      within the same setup bound. Keep the load and every copied
      definition linked to the hook. Verify an ordinary call and a
      two-copy tail jump, with Evidence for a narrowed copy or an earlier
      alias read as data.
      [Core and CLI verification](<D:/Aletheia-build/c-copied-import-targets-20261129/core-cli.log>)
    - [x] Follow an already loaded import target across fixed
      RSP-relative argument stores. Verify an ordinary call and a tail
      jump that each set argument 5 after loading the target. Preserve
      partial-slot writes and keep Evidence for overlapping slots,
      unproved pointer stores, and stores of the target value itself.
      [Core and CLI verification](<D:/Aletheia-build/c-import-stack-stores-20261129/core-cli.log>)
    - [x] Compose a local call proof through a nested indirect call with
      one proven target. The renderer and summary share read-only pointer
      slot evidence. The register and memory fixtures keep the decoded
      indirect transfer and pass an initialized fifth argument at its
      recovered width. C falls back to Evidence for writable slots
      and missing stack arguments. Recompiled C matched 1,056 native
      comparisons across both rebuild levels. The frozen preview covers
      42 of 235 `/Od` and 75 of 235 `/O2` functions. The 117 retained C
      reports match their previous source text, ASTs, and tokens.
      [Native comparisons](<D:/Aletheia-build/c-closed-indirect-summary-20261129/native-recompile.log>) ·
      [Frozen preview audit](<D:/Aletheia-build/c-closed-indirect-summary-20261129/comparison.json>) ·
      [Retained C outputs](<D:/Aletheia-build/c-closed-indirect-summary-20261129/retained-c-comparison.json>)
    - [x] Preserve function boundaries at compiler-generated local tail
      jumps. Verify the target entry from executable metadata, matched
      symbols, or independent code references. Preserve Win64 tail argument
      setup and the return contract. Cover the `XXH32_digest` `/O2` jump to
      `XXH32_finalize` and a same-function branch as a control.
      The shared CLI uses the matched PDB's CodeView extent for disassembly,
      IR, and pseudocode. A direct jump to a proved integer leaf can return
      a typed C hook with a W32 or W64 result and untouched incoming stack
      arguments. The MSVC fixtures matched 1,056 native comparisons across
      both rebuild levels. The validator caught a changed target. Callee
      writes through pointer arguments and wrapper writes to a forwarded
      stack slot stay in Evidence. All 470 default audit rows and all 127
      prior C projections match. At that checkpoint `XXH32_digest` retained
      its 22 caller instructions and tail reference in Evidence. Later
      bounded-read and shared-export proofs enabled C with and without a PDB.
      The `51c9695` replay checked that every caller instruction remains
      inside the frozen extent, the jump at `0x1148` stays within the caller,
      and the jump at `0x1165` binds the separate helper at `0x1170` as a
      read-only tail call. Both symbol modes emitted identical C. Native
      streaming, native one-shot, and both C rebuilds matched 2,250 results.
      [Current native replay](<D:/Aletheia-build/t04-current-tail-qualification-20261203/digest-native-replay.json>) ·
      [Current stripped report](<D:/Aletheia-build/t04-current-tail-qualification-20261203/digest-default.json>) ·
      [Native recompile comparisons](<D:/Aletheia-build/c-proved-local-tail-20261129/native-comparison.log>) ·
      [Tail argument and replay tests](<D:/Aletheia-build/c-proved-local-tail-20261129/msvc-final.log>) ·
      [Default C comparison](<D:/Aletheia-build/c-proved-local-tail-20261129/retained-c-comparison.json>) ·
      [Remaining helper evidence](<D:/Aletheia-build/c-proved-local-tail-20261129/frozen-xxh32-helper.log>) ·
      [MSVC boundary regression](<D:/Aletheia-build/c-pdb-procedure-boundary-20261129/msvc.log>) ·
      [Matched-PDB boundary proof](<D:/Aletheia-build/c-pdb-procedure-boundary-20261129/boundary-comparison.json>) ·
      [Default corpus comparison](<D:/Aletheia-build/c-pdb-procedure-boundary-20261129/unscoped-comparison.json>) ·
      [Frozen boundary trace](<D:/Aletheia-build/c-step1-integration-20261129/xxh32-digest-boundary.log>) ·
      [Matched helper symbol](<D:/Aletheia-build/c-step1-integration-20261129/xxh32-tail-helper-with-pdb.json>)
  - [x] Preserve partially forwarded register slices and register inputs
      that depend on the path taken by a proved call.
      The proof retains the callee's observed register parts and checks
      them against entry liveness. Calls with hidden register inputs stay
      in Evidence. Recompiled nested calls and a compiler-generated,
      matched-PDB tail call matched 1,782 native comparisons across `/Od`
      and `/O2`. Coverage remains 127 of 470 default C previews, with
      identical output for all 127. The matched-PDB audit also retained
      identical output for all 126 C previews across the same 470 rows.
      At this stage `XXH32_digest` still needed a proof for the helper's
      pointer walk. An isolated probe bounded its reads to the first
      15 bytes of argument 2.
      The standalone helper's emitted C matched 16,384 native comparisons
      at `/Od` and `/O2` using buffers adjacent to protected pages.
      The isolated runs passed 1,393 core, 39 CLI, and 87 MSVC tests.
      Strict Clippy, formatting, and the release policy check passed. The
      rebuilt CLI has the same SHA-256 as the executable used in the audits.
      [Call-input regression](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/targeted.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/core-cli.log>) ·
      [MSVC tests](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/msvc.log>) ·
      [Strict Clippy](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/clippy.log>) ·
      [CLI build identity](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/dep-info-check.log>) ·
      [Nested-call comparisons](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/native-comparison.log>) ·
      [Matched-PDB tail comparisons](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/native-pdb-comparison.log>) ·
      [Default corpus comparison](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/retained-c-comparison.json>) ·
      [Matched-PDB corpus comparison](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/matched-pdb-audit.json>) ·
      [Read-bound probe](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/read-footprint-probe.log>) ·
      [Guarded native comparisons](<D:/Aletheia-build/c-path-dependent-call-inputs-20261129/frozen-finalizer-compare.log>)
  - [x] Integrate the bounded read-only call proof and matched-PDB tail
      rendering for `XXH32_digest`.
      The call proof shows the helper reads at most 15 bytes
      through argument 2. Register recovery treats the proved jump as
      a terminal argument use, and the C memory proof recognizes it as
      an exit. The caller keeps all 22 instructions inside its frozen
      procedure chunks. The rebuilt C matched 42 frozen cases and 2,048
      guarded read-only state cases at each of `/Od` and `/O2`.
      AST and IR replay matched all 42 explicitly mapped frozen states.
      Across 470 matched-PDB rows, `XXH32_digest` is the only new C
      preview and all 126 previous C projections match. With the default
      inputs, all 127 prior C projections match. The isolated gate passed
      1,397 core, 40 CLI, and 87 MSVC tests, plus strict Clippy. The shared
      files match the tested code on checkpoint `c8dcdc6` and passed
      the shared core compile, formatting, and release policy checks.
      [Matched-PDB caller](<D:/Aletheia-build/c-bounded-call-reads-20261129/digest-after.json>) ·
      [Native comparisons](<D:/Aletheia-build/c-bounded-call-reads-20261129/native-digest-comparison.log>) ·
      [AST and IR replay](<D:/Aletheia-build/c-bounded-call-reads-20261129/validate-explicit.log>) ·
      [Default audit](<D:/Aletheia-build/c-bounded-call-reads-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-bounded-call-reads-20261129/matched-pdb-audit.json>) ·
      [Shared file checks](<D:/Aletheia-build/c-bounded-call-reads-20261129/shared-apply.log>) ·
      [Shared core compile](<D:/Aletheia-build/c-bounded-call-reads-20261129/shared-check.log>)
  - [x] Prove a bounded read-only helper with a matched nonvolatile save.
      The footprint enumerates a five-bit length mask while the separate
      Win64 save proof checks both accesses to the RBX home slot. Under
      A1, caller-owned argument objects are separate from those saved bytes.
      The proof retains the argument address and bounds the helper's 64-bit,
      32-bit, and byte loads to the first 31 bytes of argument 2.
      Optimized `XXH64_digest` emits identical C in both symbol modes,
      with 65 caller instructions inside the frozen procedure and its
      separate helper at `0x1730`. Both functions were recompiled together
      at `/Od` and `/O2`. Their C matched 2,250 streaming digest results
      and 960 helper comparisons at a guard page. At that checkpoint, the
      one-shot `XXH64` entry still needed its caller frame proof.
      The `XXH64_digest` gain was the only changed report in each 470-row
      symbol mode. All prior C previews and all 1,496 pinned fixture
      projections matched the previous build.
      [Native replay](<D:/Aletheia-build/t04-bounded-saved-reads-20261203/native-replay.json>) ·
      [Both symbol modes](<D:/Aletheia-build/t04-bounded-saved-reads-20261203/tail-reports.json>) ·
      [Proof regressions](<D:/Aletheia-build/t04-bounded-saved-reads-20261203/focused.log>) ·
      [Frozen corpus comparison](<D:/Aletheia-build/t04-bounded-saved-reads-20261203/ordinary-comparison.json>)
  - [x] Follow RBP's reaching value when it is used in an address.
      A full scalar definition replaces the incoming frame uncertainty.
      Copies preserve the source provenance, frame-relative values retain
      their offsets, and an unresolved incoming or restored RBP remains
      conservative. The optimized one-shot `XXH64` now emits identical C
      in both symbol modes and keeps all 92 instructions within its frozen
      chunks. The caller and its rebuilt helper matched 2,100 one-shot native
      comparisons at `/Od` and `/O2`, including 1,340 at a guard page.
      The audits reached 259 of 470 stripped and 261 of 470 matched-PDB C
      previews. All prior C and all 1,496 pinned fixture projections match.
      Nine other optimized functions cleared frame recovery. Their next
      refusals are five calls, three stack projections, and one unresolved
      transfer. `inflate` remains in Evidence and now also reports a possible
      stack alias. The frozen lifts match for every changed report.
      [One-shot and helper replay](<D:/Aletheia-build/t04-rbp-frame-role-20261203/native-replay.json>) ·
      [Tail proof](<D:/Aletheia-build/t04-rbp-frame-role-20261203/tail-reports.json>) ·
      [Frozen corpus comparison](<D:/Aletheia-build/t04-rbp-frame-role-20261203/ordinary-comparison.json>) ·
      [Frame report changes](<D:/Aletheia-build/t04-rbp-frame-role-20261203/frame-deltas.json>) ·
      [Remaining refusals](<D:/Aletheia-build/t04-rbp-frame-role-20261203/next-frame-blockers.json>)
  - [x] Integrate C projection for guarded tables with register selectors.
      The lookup folds only when each read comes from the proved immutable
      table or remap, all in-range selectors have a case, and the dispatch
      setup's register and flag writes are dead at the cases. The AST keeps
      the original guard and lookup for replay. The four frozen `/O2`
      switch exports gained C within their exact procedure boundaries.
      Recompiled C matched 4,562 native comparisons across both rebuild
      levels. The default and matched-PDB audits each gained four of 470
      C previews and preserved all prior projections.
      All eight shared paths match the tested candidate. The isolated
      gate passed 1,398 core, 40 CLI, and 87 MSVC tests. Strict Clippy
      and the shared compile, formatting, and release policy checks passed.
      [Native comparisons](<D:/Aletheia-build/c-guarded-table-switches-20261129/native-comparison.log>) ·
      [Default corpus audit](<D:/Aletheia-build/c-guarded-table-switches-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-guarded-table-switches-20261129/matched-pdb-audit.json>) ·
      [Replay with frozen string buffers](<D:/Aletheia-build/c-guarded-table-switches-20261129/validate-month.log>) ·
      [Selector source links](<D:/Aletheia-build/c-guarded-table-switches-20261129/origins.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-guarded-table-switches-20261129/core-cli-final.log>) ·
      [MSVC tests](<D:/Aletheia-build/c-guarded-table-switches-20261129/msvc-final.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-guarded-table-switches-20261129/shared-apply.log>) ·
      [Shared core compile](<D:/Aletheia-build/c-guarded-table-switches-20261129/shared-check-final.log>)
  - [x] Recover guarded dispatches that compare a stack slot and reload
      the same dword on the in-range edge. Require the exact slot and
      width and a unique entry to the lookup. C also requires proven
      private, initialized stack storage. Evidence and replay preserve
      the guard, reload, and table bytes.
      Eight dispatches across seven frozen `/Od` exports matched all 602
      selector destinations. `opcode_cost`, `http_status_class`, and
      `days_before_month` now emit C. Recompiled C matched 422 native
      comparisons across `/Od` and `/O2`. IR and AST replay matched 389
      frozen inputs, including 74 with changed buffers. Both 470-row
      audits gained three C previews and preserved all 131 prior C
      projections. All 11 rows with additional lifted instructions kept
      the new instructions and case targets inside their frozen procedure
      boundaries.
      The isolated gate passed 1,399 core, 40 CLI, and 87 MSVC tests,
      plus strict Clippy, formatting, and the release policy check.
      [Recovered dispatches and recompiled C](<D:/Aletheia-build/c-spilled-table-switches-20261129/qualification.json>) ·
      [Replay against the frozen native results](<D:/Aletheia-build/c-spilled-table-switches-20261129/replay.log>) ·
      [Default corpus audit](<D:/Aletheia-build/c-spilled-table-switches-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-spilled-table-switches-20261129/matched-pdb-audit.json>) ·
      [Procedure boundary checks](<D:/Aletheia-build/c-spilled-table-switches-20261129/expanded-boundaries.log>) ·
      [Selector source links](<D:/Aletheia-build/c-spilled-table-switches-20261129/origins.log>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-spilled-table-switches-20261129/tests-final.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-spilled-table-switches-20261129/msvc.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-spilled-table-switches-20261129/shared-apply.log>)
  - [x] Integrate the qualified register `BTS` lift and C projection.
      The lift supports immediate and register indices at
      16, 32, and 64 bits. Replay records the prior bit in CF and leaves
      ZF unknown across CPUs. C projects the bit set when the flags are
      dead. Six native forms passed 420 result and carry checks, and
      emitted C passed 840 comparisons across both rebuild levels.
      `parse_mode_flags` completes typed replay and matches all 53 frozen
      inputs. The seven `/Od` switch exports match all 442 replay cases,
      including 74 with buffer changes. Both 470-row audits preserved
      all 134 existing C previews. The isolated gate passed 1,401 core,
      40 CLI, and 87 MSVC tests, plus strict Clippy and formatting.
      Independent review passed.
      [Native instruction cases](<D:/Aletheia-build/c-register-bts-20261129/bts-form-qualification.json>) ·
      [Live flag replay and C refusal](<D:/Aletheia-build/c-register-bts-20261129/live-flags.log>) ·
      [Review controls](<D:/Aletheia-build/c-register-bts-20261129/bts-review.log>) ·
      [Frozen replay](<D:/Aletheia-build/c-register-bts-20261129/replay.log>) ·
      [Default audit](<D:/Aletheia-build/c-register-bts-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-register-bts-20261129/matched-pdb-audit.json>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-register-bts-20261129/tests-final.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-register-bts-20261129/msvc.log>)
  - [x] Integrate bounded constant-index argument accesses for C.
      The proof resolves the full index where it is evaluated,
      checks the entire access against the 4,096-byte model limit for
      argument objects separate from the frame, and preserves the
      machine memory operand. Unknown, conflicting, and oversized
      indices stay in Evidence when the function has a private frame.
      `month_from_abbrev` now emits C. All 20 byte reads retain their
      instruction links, including the reaching multiply. Both recompiled
      DLLs matched the 66 frozen cases and 33,628 additional comparisons
      across exact three-byte read-only buffers next to guard pages.
      Both corpus audits rose from 134 to 135 of 470 C previews and
      preserved all prior C.
      All 442 frozen switch inputs still agree in native, IR, and AST
      replay. The isolated gate passed 1,403 core, 40 CLI, and 87 MSVC
      tests, plus strict Clippy and formatting. Independent review passed.
      [Frozen native results](<D:/Aletheia-build/c-constant-arg-index-20261129/qualification.json>) ·
      [Guard-page comparisons](<D:/Aletheia-build/c-constant-arg-index-20261129/guard-pages-tight.json>) ·
      [Index source links](<D:/Aletheia-build/c-constant-arg-index-20261129/index-origins.json>) ·
      [Assembly controls](<D:/Aletheia-build/c-constant-arg-index-20261129/address-forms-candidate.log>) ·
      [Review controls](<D:/Aletheia-build/c-constant-arg-index-20261129/index-review.log>) ·
      [Default audit](<D:/Aletheia-build/c-constant-arg-index-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-constant-arg-index-20261129/matched-pdb-audit.json>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-constant-arg-index-20261129/tests.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-constant-arg-index-20261129/msvc.log>)
  - [x] Integrate guarded dynamic argument byte reads for C.
      The proof links the exact unsigned guard to the index at
      address computation and traces the bound to an unchanged Win64
      entry argument. C admits the byte read in a closed leaf with
      private frame storage and only fixed stack stores.
      `parse_mode_flags` now emits C. Recompiled `/Od` and `/O2` output
      matched all 53 frozen inputs and 6,230 extra comparisons with
      exact-length read-only buffers. The guard controls passed 14,336
      comparisons and kept six unsupported variants in Evidence.
      All 442 switch replay cases still match. Both 470-row audits rose
      from 135 to 136 C previews and preserved every prior C projection.
      The isolated gate passed 1,405 core, 40 CLI, and 87 MSVC tests,
      plus strict Clippy, formatting, release policy, and unsafe inventory.
      Independent review passed. The review controls confirmed that the
      full-width ADD preserves argument provenance, the 32-bit ADD
      drops it, and the frame-address and buffer-store cases keep their
      range proof while C refuses their frame effects.
      [Recovered guard](<D:/Aletheia-build/c-guarded-arg-read-20261129/guard-proof.json>) ·
      [Frozen native comparisons](<D:/Aletheia-build/c-guarded-arg-read-20261129/qualification.json>) ·
      [Guard-page comparisons](<D:/Aletheia-build/c-guarded-arg-read-20261129/guard-pages.json>) ·
      [Assembly controls](<D:/Aletheia-build/c-guarded-arg-read-20261129/guarded-forms-candidate.log>) ·
      [Frozen replay](<D:/Aletheia-build/c-guarded-arg-read-20261129/replay.log>) ·
      [Default audit](<D:/Aletheia-build/c-guarded-arg-read-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-guarded-arg-read-20261129/matched-pdb-audit.json>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-guarded-arg-read-20261129/tests.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-guarded-arg-read-20261129/msvc.log>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/guarded-read-review/REVIEW.md>) ·
      [Review controls](<D:/Aletheia-build/c-guarded-arg-read-20261129/review-controls.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-guarded-arg-read-20261129/shared-apply.log>)
  - [x] Integrate C for `count_char_classes` on the frozen `/Od` build.
      A proved constant-offset argument store
      preserves saved argument provenance in a closed Win64 leaf with a
      private frame. The byte load still needs its own unsigned guard.
      The projection preserves all 13 buffer access links and the
      length guard. At each rebuild level, all 56 frozen return values
      and output buffers match, along with 1,920 guard-page comparisons
      and 558 overlapping-buffer comparisons. All 442 frozen switch
      inputs match in IR and AST replay. Both 470-row audits reach 137 C
      previews, with every preceding C preview preserved. Independent
      review passed. Seven additional assembly controls stay in Evidence.
      An aliasing load-store-reload control matches all 256 starting byte
      values and every output byte at each rebuild level. The isolated
      gate passed 1,406 core, 40 CLI, and all 87 MSVC tests, plus strict
      Clippy, formatting, release policy, and unsafe inventory.
      [Frozen native comparisons](<D:/Aletheia-build/c-count-char-classes-20261129/qualification.json>) ·
      [Guard-page and overlap comparisons](<D:/Aletheia-build/c-count-char-classes-20261129/memory-controls.json>) ·
      [Buffer access links](<D:/Aletheia-build/c-count-char-classes-20261129/access-origins.json>) ·
      [Frozen replay](<D:/Aletheia-build/c-count-char-classes-20261129/replay.log>) ·
      [Default audit](<D:/Aletheia-build/c-count-char-classes-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-count-char-classes-20261129/matched-pdb-audit.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/count-char-review/REVIEW.md>) ·
      [Review controls](<D:/Aletheia-build/c-count-char-classes-20261129/review-controls.log>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-count-char-classes-20261129/tests-final.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-count-char-classes-20261129/msvc.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-count-char-classes-20261129/shared-apply.log>)
  - [x] Qualify C for the remaining frozen `/Od` switch export, `run_stack_machine`.
      The C proof joins unsigned bounds across the switch and
      its back edge. It checks `pc < length` for all three code-byte reads
      and `sp <= capacity` before the guarded steps and zero-extended
      scaled accesses. The C renderer also supplies a null statement
      for a label that ends the loop body.
      Both rebuild levels match all 56 frozen cases and 9,112 additional
      guard-page and overlapping-buffer comparisons per level. All 21
      buffer accesses retain their instruction links. Nine rejected
      counter variants stay in Evidence. All 442 switch cases agree in
      native, IR, and AST replay. Both 470-row audits reach 138 C previews
      and preserve every prior C preview. Independent review passed 55
      additional instruction controls. The isolated gate passed 1,408
      core, 40 CLI, and 87 MSVC tests, plus strict Clippy, formatting,
      and release policy. The reviewed patch was integrated after the
      WP8 round-six rescore.
      [Frozen native comparisons](<D:/Aletheia-build/c-run-stack-machine-20261129/qualification.json>) ·
      [Guard-page and overlap comparisons](<D:/Aletheia-build/c-run-stack-machine-20261129/memory-controls.json>) ·
      [Buffer access links](<D:/Aletheia-build/c-run-stack-machine-20261129/access-origins.json>) ·
      [Range controls](<D:/Aletheia-build/c-run-stack-machine-20261129/range-controls.log>) ·
      [Frozen replay](<D:/Aletheia-build/c-run-stack-machine-20261129/replay.log>) ·
      [Default audit](<D:/Aletheia-build/c-run-stack-machine-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-run-stack-machine-20261129/matched-pdb-audit.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/run-stack-machine-review/REVIEW.md>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-run-stack-machine-20261129/tests-final.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-run-stack-machine-20261129/msvc-final.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-run-stack-machine-20261129/shared-apply.log>)
      On the same frozen audit, calls are the first unsupported
      instruction in 146 rows. Of those, 131 are direct and 15 are
      indirect. The call audit records exact targets and argument
      evidence for the next call-rendering work.
      [Call refusal audit](<D:/Aletheia-build/c-run-stack-machine-20261129/call-refusals.json>)
  - [x] Recognize NUL-terminated length scans in local call summaries.
      The proof matches the register-cursor and fixed-slot
      forms and requires a full-width difference between the final
      cursor and saved base. It supplies a read-only sentinel summary
      at all 14 affected frozen calls. Those callers retain Evidence
      for later checks. The frozen `musl_strlen` `/Od` body gains C.
      Both 470-row audits reach 139 C previews and preserve all
      prior C output.
      Recompiled scan bodies match 7,680 guard-page cases across
      both source and rebuild levels. The new `/Od` projection passes
      `/W4 /WX`. The existing `/O2` projection needs `/wd4701` for
      MSVC's flow-analysis warning. The linked caller and callee
      fixtures match 1,024 native results. IR and AST agree on 512
      cases, including branch decisions and memory write traces.
      The scan proof rejects a scalar result that observes flags from
      advancing the pointer. The caller rejects a missing terminator
      and post-call reads of the home slot, a volatile register, or
      flags that the C hook cannot supply. Native and recompiled scans
      agree on the first inaccessible byte in 24 boundary checks and
      on the returned length in 20 scans crossing the 4 GiB boundary.
      Independent review, 1,408 core tests, 40 CLI tests, all 88 MSVC
      tests, strict Clippy, and the release policy checks passed.
      [Scan and call qualification](<D:/Aletheia-build/c-length-sentinel-20261129/qualification.json>) ·
      [Linked fixtures](<D:/Aletheia-build/c-length-sentinel-20261129/linked-fixtures.json>) ·
      [Replay](<D:/Aletheia-build/c-length-sentinel-20261129/replay-final.log>) ·
      [Boundary controls](<D:/Aletheia-build/c-length-sentinel-20261129/boundary-controls.json>) ·
      [Relocation controls](<D:/Aletheia-build/c-length-sentinel-20261129/relocation-controls-final.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/length-scan-review/REVIEW.md>) ·
      [Default audit](<D:/Aletheia-build/c-length-sentinel-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-length-sentinel-20261129/matched-pdb-audit.json>) ·
      [Caller refusals](<D:/Aletheia-build/c-length-sentinel-20261129/remaining-callers.json>) ·
      [Scorecard impact audit](<D:/Aletheia-build/c-length-sentinel-20261129/sentinel-corpus-audit.json>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-length-sentinel-20261129/tests-final.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-length-sentinel-20261129/msvc-final.log>) ·
      [Shared file checks](<D:/Aletheia-build/c-length-sentinel-20261129/shared-apply.log>)
  - [x] Qualify read-only pointee fields in closed Win64 leaves.
      The proof follows full-width pointer loads from an incoming
      object and keeps the original address and width for each read.
      The call summary covers the outer object's minimum size without
      allowing relocation. Pointee writes and calls that would move a
      private argument stay in Evidence.
      This gives 14 frozen `/Od` calls to zlib's
      `inflateStateCheck` a read-only summary. The callers still meet
      other refusal checks. The helper C retains all six load origins
      and matches 13,680 native return cases, six exact fault
      comparisons, and eight short-circuit comparisons under `/Od` and
      `/O2` recompilation with `/W4 /WX`. Both frozen audits retain
      all 139 C previews with identical output. The 13 review controls
      cover pointer depth, narrow loads, aliasing, and unsupported
      writes. Recompiled depth, width, and order controls match 1,536
      native returns and four ordered faults. Across both rebuild
      levels, the emitted caller and callee match 4,096 native calls
      with null, self-aliased, distinct, and unaligned objects.
      The promoted-stack aliasing test replays 64 read-only pointee
      cases and keeps frame publication through either argument,
      pointee writes, and incoming-slot aliasing in Evidence. The
      isolated gate passed 1,408 core tests, 40 CLI tests, and all 89
      MSVC tests. Strict Clippy and release policy checks passed.
      [Qualification](<D:/Aletheia-build/c-pointee-reads-20261129/qualification.json>) ·
      [Frozen call sites](<D:/Aletheia-build/c-pointee-reads-20261129/frozen-calls.json>) ·
      [Fixture controls](<D:/Aletheia-build/c-pointee-reads-20261129/fixture-after.json>) ·
      [Linked native comparisons](<D:/Aletheia-build/c-pointee-reads-20261129/linked-native.json>) ·
      [Review controls](<D:/Aletheia-build/c-pointee-reads-20261129/review-controls.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/pointee-review/REVIEW.md>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-pointee-reads-20261129/tests-revised.log>) ·
      [MSVC gate](<D:/Aletheia-build/c-pointee-reads-20261129/msvc-final.log>) ·
      [Default audit](<D:/Aletheia-build/c-pointee-reads-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-pointee-reads-20261129/matched-pdb-audit.json>) ·
      [Remaining caller analysis](<D:/Aletheia-build/c-pointee-reads-20261129/after-call-refusals.json>) ·
      [Shared file checks](<D:/Aletheia-build/c-pointee-reads-20261129/shared-apply.log>)
  - [x] Keep saved incoming pointers across proved read-only local calls.
      The C proof retains full-width argument spills at or above the
      end of the callee's home area, computed from RSP at the call.
      A retained pointer must reach its reload on every path. Volatile
      register origins and any spill overlapping the home area are
      cleared. External writers and unproved calls stay in Evidence.
      A pointer in a proved preserved nonvolatile register can also
      feed a read after a closed direct call.
      The isolated patch gives the frozen `/Od` `inflateSyncPoint`
      and `inflateCodesUsed` exports C. Both sweeps reach 141 of 470 C
      previews and keep all 139 prior outputs byte-identical.
      Linked caller and callee C matches all 44 frozen test runs,
      9,216 additional native comparisons, and eight guard controls
      across both rebuild levels. The assembled fixtures match
      6,144 native comparisons and four conditional guard checks.
      Extended controls match 4,608 native comparisons, covering RBX,
      two register saves, a fifth argument, a shifted stack boundary,
      a full-width rewrite, and a closed call summary. The synthetic
      fifth-argument case uses `/wd4100` for its unused ABI parameters.
      The isolated gate passed 1,408 core tests, 40 CLI tests, and 90
      MSVC tests, plus strict Clippy, formatting, and release checks.
      [Frozen qualification](<D:/Aletheia-build/c-after-call-prototype-20261129/qualification.json>) ·
      [Default audit](<D:/Aletheia-build/c-after-call-prototype-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-after-call-prototype-20261129/matched-pdb-audit.json>) ·
      [Spill fixture reports](<D:/Aletheia-build/c-after-call-prototype-20261129/fixture-reports.json>) ·
      [Fixture qualification](<D:/Aletheia-build/c-after-call-prototype-20261129/fixture-qualification.json>) ·
      [ABI controls](<D:/Aletheia-build/c-after-call-prototype-20261129/extended-controls.json>) ·
      [Extended qualification](<D:/Aletheia-build/c-after-call-prototype-20261129/extended-qualification.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/saved-arg-review/REVIEW.md>) ·
      [Core gate](<D:/Aletheia-build/c-after-call-prototype-20261129/tests.log>) ·
      [Revised CLI and MSVC gate](<D:/Aletheia-build/c-after-call-prototype-20261129/tests-review.log>) ·
      [Strict Clippy](<D:/Aletheia-build/c-after-call-prototype-20261129/clippy-final.log>)
  - [x] Qualify fixed pointee reads beyond the diagnostic layout limit.
      The isolated candidate records exact fixed read operands beyond
      4 KiB in the C proof. Frame diagnostics keep their existing layout
      limit. The controls preserve C below the limit and admit reads
      at the limit and after a proved call. Writes and offsets that
      overflow the field representation stay in Evidence.
      The frozen `/Od` `inflateMark` export gains C. Both sweeps reach
      142 of 470 C previews with all 141 prior outputs byte-identical.
      Linked C matches 26 frozen test runs, 4,608 other native returns,
      and four guard checks across both rebuild levels. Both larger
      reads retain their original instruction links.
      The disp32 controls preserve the negative displacements in IR
      and keep those reads in Evidence. The positive offset
      `0x80000007` matches 512 native results with one committed page.
      The independent review confirmed operand widths, overflow checks,
      and unchanged frame diagnostics. The gate passed 1,408 core tests,
      40 CLI tests, and 91 MSVC tests, plus strict Clippy and release checks.
      [Boundary controls](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/fields-after.json>) ·
      [Frozen qualification](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/qualification.json>) ·
      [Signed displacement controls](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/disp32-qualification.json>) ·
      [Default audit](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/matched-pdb-audit.json>) ·
      [Core and CLI gate](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/tests.log>) ·
      [MSVC gate with reviewed assertions](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/msvc-reviewed.log>) ·
      [Strict Clippy](<D:/Aletheia-build/c-wide-pointee-prototype-20261129/clippy.log>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/wide-pointee-review/REVIEW.md>)
  - [x] Render proved constant-divisor hardware division and remainder.
      The isolated candidate covers 32-bit and 64-bit register `DIV`
      and `IDIV` with a proved high half, one live result, and dead
      flags. A signed divide must see the same low register definition
      as its `CDQ` or `CQO`. Zero and signed `-1` divisors stay in
      Evidence, along with wide dividends and two live results.
      Both frozen sweeps reach 146 of 470 C previews. The four gains
      are `/Od` `split_seconds`, `signed_div_mix`, `mod_prime_digits`,
      and `musl_rand_r`. Source, ASTs, and tokens match for all 142
      prior C previews.
      Review caught that MSVC interpreted some large negative decimal
      divisors as unsigned. The shared C literal printer now emits a safe
      signed spelling for those values. The revised C matches 18,792
      MASM fixture returns, 104 review counterexample returns, and 448
      frozen comparisons across both rebuild levels, including pointed-to
      bytes. The source links identify each divide. The AST records the
      folded sign extensions and constant operand definitions.
      The literal audit found zero affected constants in either frozen
      sweep, before and after the fix. All 1,411 core tests passed,
      along with strict Clippy, formatting, and the release checks.
      [MASM qualification](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/qualification.json>) ·
      [Frozen qualification](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/frozen-qualification.json>) ·
      [Signed literal counterexamples](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/review-counterexamples.json>) ·
      [Register and path refusal controls](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/review-refusal-controls.json>) ·
      [Core gate](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/core-tests.log>) ·
      [Strict Clippy](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/clippy.log>) ·
      [Default audit](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-hardware-division-20261129/review-fix/matched-pdb-audit.json>)
  - [x] Render hardware division by a register proved nonzero along every incoming path.
      The isolated candidate follows same-width zero tests through branches,
      register copies, and loop joins. Signed division also requires proof that
      the dividend cannot be the signed minimum. The existing high-half,
      single-live-result, and dead-flags conditions still apply.
      Both 470-row preview sweeps increase from 146 to 148 C outputs.
      The gains are `/O2` `gcd_u64` and `scale_then_clamp`. Existing C source,
      ASTs, and tokens match. In both modes `/O2` `checked_mul_u32` advances
      to an unresolved return while retaining its Evidence output. The candidate
      matches 8,932 native versus recompiled comparisons across `/Od` and `/O2`,
      including 388 comparisons on frozen functions. Independent review passed
      with 20 additional control-flow, register-width, and dividend cases.
      The isolated core gate passed 1,415 tests. Strict Clippy, formatting, and
      release policy checks passed.
      [Native qualification](<D:/Aletheia-build/c-guarded-division-20261129/qualification.json>) ·
      [Guard and join controls](<D:/Aletheia-build/c-guarded-division-20261129/guard-mutations.log>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/guarded-division-review/REVIEW.md>) ·
      [Core gate](<D:/Aletheia-build/c-guarded-division-20261129/core-tests.log>) ·
      [Strict Clippy](<D:/Aletheia-build/c-guarded-division-20261129/clippy.log>) ·
      [Default audit](<D:/Aletheia-build/c-guarded-division-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-guarded-division-20261129/matched-pdb-audit.json>)
  - [x] Recover divisions guarded by an initialized private stack slot.
      The isolated candidate matches the same-width zero test to the direct
      divisor or its reaching reload. A bypass edge, intervening memory write,
      or change to RSP invalidates the proof. The existing stack promotion
      must resolve both reads to the same initialized private local. The
      C division carries source links to the comparison, branch, and reload.
      The first build matched 10,792 native versus recompiled comparisons
      across `/Od` and `/O2`, with nine refusal controls. Both frozen sweeps
      retained 148 C previews and identical existing C output. Three `/Od`
      rows advanced past division to later refusals. Independent review
      passed 21 additional operand and control-flow cases.
      [Native comparisons](<D:/Aletheia-build/c-stack-divisor-20261129/qualification.json>) ·
      [Stack-divisor review](<D:/Aletheia-build/claude-evidence/stack-divisor-review/REVIEW.md>) ·
      [Default audit](<D:/Aletheia-build/c-stack-divisor-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-stack-divisor-20261129/matched-pdb-audit.json>)
  - [x] Reuse an initialized private stack local for narrower reads at the same address.
      The isolated candidate keeps one full-width local and casts the stored
      value to the width of the original read. Its dataflow must prove the
      full-width local initialized on every incoming path. Different-start
      overlaps and narrow writes still require their own proof.
      With guarded stack division, both frozen sweeps reach 152 of 470 C
      previews. The four `/Od` gains are `clamp_add`, `scale_then_clamp`,
      `parse_decimal_u32`, and `musl___rand48_step`. All 148 existing C
      previews retain the same source, AST, and tokens.
      The combined build matched 17,488 native versus recompiled
      comparisons, including 580 comparisons on the four frozen rows.
      The pointer cases matched the return, every input and output block,
      and the surrounding bytes at both MSVC rebuild levels. All 12
      negative fixtures remained in Evidence. The four new rows also
      passed 32,768 seeded comparisons against native execution and
      independent arithmetic results. Independent review passed 31 further
      width, initialization, aliasing, and call-invalidation cases.
      The final isolated core suite passed all 1,419 enabled tests. Strict
      Clippy, formatting, and release policy checks passed. The final
      non-incremental build matched all 317 compiled checkout checksums.
      [Integer qualification](<D:/Aletheia-build/c-stack-divisor-exact-20261129/qualification.json>) ·
      [Pointer qualification](<D:/Aletheia-build/c-stack-divisor-exact-20261129/pointer-qualification.json>) ·
      [Seeded comparisons](<D:/Aletheia-build/c-stack-divisor-exact-20261129/supplemental-qualification.json>) ·
      [Narrow-read review](<D:/Aletheia-build/claude-evidence/stack-low-read-review/REVIEW.md>) ·
      [Core gate](<D:/Aletheia-build/c-stack-divisor-exact-20261129/core-tests.log>) ·
      [Compiled source proof](<D:/Aletheia-build/c-stack-divisor-exact-20261129/compiled-source-proof.json>) ·
      [Default audit](<D:/Aletheia-build/c-stack-divisor-exact-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-stack-divisor-exact-20261129/matched-pdb-audit.json>)
  - [x] Compose closed Win64 calls through proved hardware division.
      Division rendering and call summaries share high-half, nonzero, and
      signed-overflow proofs. A summary also requires dead divide flags and
      initialized private bytes at both reads of a stack guard. The
      existing ABI and memory checks apply to each callee and its callers.
      The two frozen sweeps reach 154 of 470 C previews. `/Od`
      `normalize_sample` and `dispatch_sample` are the gains. Source, ASTs,
      and tokens match for the 152 prior C previews. MSVC rebuilt both new
      functions and their callees at `/Od` and `/O2`. Native returns matched
      all 57,660 comparisons, including 296 comparisons on frozen inputs.
      Callers with a possibly zero divisor, an unproved high half, an
      uninitialized divisor slot, or `INT32_MIN / -1` remain in Evidence.
      The AST validator matched the lift on 1,024 inputs across both gains.
      Independent review, 1,423 core tests, and strict all-target Clippy
      passed. The non-incremental CLI and PDB identify 318 matching sources.
      [Native qualification](<D:/Aletheia-build/c-division-call-proof-exact-20261129/qualification.json>) ·
      [AST validation](<D:/Aletheia-build/c-division-call-proof-exact-20261129/ast-validation.json>) ·
      [Core tests](<D:/Aletheia-build/c-division-call-proof-exact-20261129/core-tests.log>) ·
      [Compiled source proof](<D:/Aletheia-build/c-division-call-proof-exact-20261129/compiled-source-proof.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/division-call-proof-review/REVIEW.md>) ·
      [Default audit](<D:/Aletheia-build/c-division-call-proof-exact-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-division-call-proof-exact-20261129/matched-pdb-audit.json>)
  - [x] Use proved call liveness for safe hardware division in C previews.
      Hardware division can use the argument registers and clobbers of
      fully recovered calls. This checkpoint required one live result
      and dead divide flags.
      The isolated candidate reaches 155 of 470 C previews with `gcd_u64`
      at `/Od` as its only gain. Its rebuilt C and native DLL match an
      independent GCD implementation on 4,283 cases at each optimization
      level. The AST validator stops at the recursive call, which the IR
      evaluator reports as unsupported. A separate matching-PDB fixture
      recovers a guarded remainder passed to a tail call and matches the
      lifted IR on all 64 AST validation inputs. The tail fixture also
      matches native execution on 4,145 cases at each optimization level.
      [Native qualification](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/qualification.json>) ·
      [Default audit](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/matched-pdb-audit.json>) ·
      [GCD validation](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/ast-validation.json>) ·
      [Tail call validation](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/tail-fixture-report.json>) ·
      [Tail call qualification](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/tail-qualification.json>) ·
      [Core tests](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/review-core-full.log>) ·
      [MSVC integration test](<D:/Aletheia-build/c-division-proved-call-liveness-exact-20261129/review-msvc.log>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/division-call-liveness-review/REVIEW.md>)
  - [x] Render a proved hardware division with two live results.
      Snapshot the dividend and divisor before writing either register
      and emit the quotient and remainder at the native width. Reuse
      the nonfaulting operand proof and require dead divide flags.
      Five Win64 fixtures cover 32- and 64-bit signed and unsigned
      division, including a guarded private stack divisor. Their
      rebuilt C matched 11,344 native comparisons at `/Od` and `/O2`,
      including result buffers and zero-divisor branches. The 32-bit
      ASTs matched the lift on 1,536 generated inputs. The 64-bit
      fixtures matched on 1,024 supplied inputs with writable result
      buffers. Automatic validation reaches unmapped output pointers
      in those 64-bit fixtures. All 940 lifts and previous C bodies match
      across the frozen sweeps. The eight unguarded division rows stay
      in Evidence in both symbol modes.
      The C counts are 217/470 stripped and 219/470 with matching PDBs.
      The 44 CLI, 1,576 core, and 98 MSVC integration tests passed,
      along with strict Clippy.
      [CLI controls](<D:/Aletheia-build/c-dual-hardware-division-20261202/02-focused.log>) ·
      [Direct and recursive call controls](<D:/Aletheia-build/c-dual-hardware-division-20261202/03-call-effects.log>) ·
      [CLI suite](<D:/Aletheia-build/c-dual-hardware-division-20261202/04-cli.log>) ·
      [Native replay](<D:/Aletheia-build/c-dual-hardware-division-20261202/05-native.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-dual-hardware-division-20261202/06-corpus.log>) ·
      [Core tests](<D:/Aletheia-build/c-dual-hardware-division-20261202/07-core.log>) ·
      [MSVC integration](<D:/Aletheia-build/c-dual-hardware-division-20261202/08-msvc.log>) ·
      [Clippy](<D:/Aletheia-build/c-dual-hardware-division-20261202/09-clippy.log>) ·
      [Unguarded division inventory](<D:/Aletheia-build/c-dual-hardware-division-20261202/11-unguarded-divisions.json>) ·
      [AST validation](<D:/Aletheia-build/c-dual-hardware-division-20261202/12-ast-qualification.json>) ·
      [AST output-pointer controls](<D:/Aletheia-build/c-dual-hardware-division-20261202/13-ast-pointer-controls.json>) ·
      [AST validation with supplied buffers](<D:/Aletheia-build/c-dual-hardware-division-20261202/14-ast-supplied.log>)
  - [x] Preserve Win64 divide faults in C previews.
      Admit 32- and 64-bit DIV and IDIV with a proved zero or sign-extended
      high half and a register or initialized private stack divisor. The
      preview checks the captured operands before computing any live results.
      The [Win64 runtime hook](../rust/aletheia-core/runtime/divide_error.asm)
      reproduces the native divide-by-zero and signed overflow exception
      codes, including divisions whose results are both dead. Windows
      exception-handler functions still use Evidence.
      The rebuilt C matched 12,240 native comparisons at `/Od` and `/O2`,
      including 200 divide-by-zero and 16 signed-overflow cases. An
      ordering fixture checks which stores took effect before each fault.
      The frozen sweep gained all four optimized musl division rows in
      both symbol modes. C previews rose to 221/470 stripped and 223/470
      with matching PDBs, with all 940 lifts and previous C bodies unchanged.
      The targeted frozen scorer validated all 426 planned cases in each
      symbol mode with both C optimization levels.
      The unoptimized 32-bit rows still need stack aggregate recovery.
      The unoptimized 64-bit rows first refuse the `rep movsb` copy.
      [Native comparisons](<D:/Aletheia-build/c-checked-hardware-division-20261202/05-native.json>) ·
      [Stripped sweep](<D:/Aletheia-build/c-checked-hardware-division-20261202/04-stripped.json>) ·
      [Matching-PDB sweep](<D:/Aletheia-build/c-checked-hardware-division-20261202/04-matching-pdb.json>) ·
      [Targeted scorer](<D:/Aletheia-build/c-checked-hardware-division-20261202/07-score.log>)
  - [x] Reassemble wide reads from adjacent private Win64 stack fields.
      A wide read can use the same C locals as its component stores when
      whole, disjoint fields cover every byte. Each field must be initialized
      on every path to the read. C assembles the value in little-endian order
      from the current field values. The controls cover mixed field widths,
      reordered writes, a conditional overwrite, and refusal for missing
      initialization, overlapping writes, and escaped frame addresses.
      The rebuilt C matched 16,136 native comparisons including 88 divide
      exceptions. The frozen sweep gained `musl_div`, `musl_ldiv`, and
      `array_min_max` at `/Od` in both symbol modes. It reached 224/470
      stripped and 226/470 with matching PDBs. All 940 lifts and all prior
      C bodies matched. All 274 frozen cases for the three new functions
      passed the targeted scorer at both rebuild levels in each symbol
      mode. The unoptimized 64-bit division routines still need a proof
      for their `rep movsb` copy.
      [CLI controls](<D:/Aletheia-build/c-joined-stack-fields-20261202/01-focused.log>) ·
      [Native replay](<D:/Aletheia-build/c-joined-stack-fields-20261202/03-native.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-joined-stack-fields-20261202/04-frozen.log>) ·
      [Targeted scorer](<D:/Aletheia-build/c-joined-stack-fields-20261202/05-score.log>) ·
      [Repeated byte copy inventory](<D:/Aletheia-build/c-joined-stack-fields-20261202/09-repeat-byte-inventory.json>)
  - [x] Project fixed forward `rep movsb` copies from private Win64 locals.
      Prove a fixed byte count, initialized source fields, a destination
      rooted in an entry argument, and dead count and pointer results. The
      renderer preserves the byte store order. It proves the direction from
      `cld` on every path or from the Win64 clear-at-return convention for
      a direction-preserving leaf with a straight exit. Home-space
      save/restore inference now requires a matching pair for one register.
      [Win64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions#register-volatility-and-preservation)
      The rebuilt C matched 17,822 native comparisons, including 238 page
      faults with exact written prefixes and 88 divide faults. The frozen
      sweep gained `rect_intersect`, `musl_lldiv`, and `musl_imaxdiv` at
      `/Od` in both symbol modes. It reached 227/470 stripped and 229/470
      with matching PDBs. All 940 lifts and previous C bodies matched.
      The targeted scorer validated all 300 planned cases for the three
      new functions in each symbol mode at both rebuild levels.
      `map_iter_` has an unproved four-byte gap in the source span.
      `musl_hsearch` copies from an entry object into the frame.
      [CLI controls](<D:/Aletheia-build/c-repeat-stack-copy-20261202/02-focused.log>) ·
      [Native replay](<D:/Aletheia-build/c-repeat-stack-copy-20261202/03-native.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-repeat-stack-copy-20261202/04-frozen.log>) ·
      [Targeted scorer](<D:/Aletheia-build/c-repeat-stack-copy-20261202/09-score.log>) ·
      [Remaining copy sites](<D:/Aletheia-build/c-repeat-stack-copy-20261202/10-remaining-movsb.json>)
  - [x] Carry mapped image data effects through proved Win64 local calls.
      Close direct RIP-relative accesses within one mapped data section and
      indexed reads from file-backed read-only data when the base comes from
      a proved RIP-relative LEA and the index bounds hold after rebasing.
      Require writable data for stores and exclude loader-owned import slots.
      Preserve image effects through nested and recursive summaries. Image
      writes invalidate caller pointee assumptions and prevent stack-cookie
      elision across the call.
      The frozen sweep gained `crc32_combine64` and `crc32_combine_gen64`
      at `/Od` and `/O2` in both symbol modes, reaching 231/470 stripped and
      233/470 with matching PDBs. All 940 lifts and existing C bodies matched.
      Recompiling the `/Od` previews with MSVC `/Od` and `/O2` matched native
      returns and writable image state in all 928 comparisons. Recompiling
      the complete `/O2` call chains requires the optimized helper's live
      shift flags for the loop latch. The optimized `musl_srand48` callee
      gained a proved image read/write effect. Its caller needed a
      separate home-space projection for the six-byte seed object.
      [Frozen sweep](<D:/Aletheia-build/c-local-call-effects-20261202/final/04-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-local-call-effects-20261202/image-replay-l6ey_5xu/results.json>)
  - [x] Recover adjacent zero branches after a Win64 arithmetic right shift.
      Use the exact W32 or W64 result of `sar` by one for the following
      sole-predecessor `je` or `jne`. The renderer requires ZF to be the
      only live flag. Tests cover signed boundaries, high input bits for
      W32, loop termination, and refusal for other counts, flags, and an
      intervening write through a coalesced register.
      This closes the optimized `x2nmodp` loop latch. The complete emitted
      call chains for `crc32_combine64` and `crc32_combine_gen64` now
      recompile at `/Od` and `/O2` from both frozen build levels and both
      symbol modes. All 1,856 native comparisons matched. The frozen
      preview counts remain 231/470 stripped and 233/470 with matching
      PDBs. All 940 lifts and prior C bodies matched.
      [Native replay](<D:/Aletheia-build/c-local-call-effects-20261202/image-replay-c8u1au2u/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-shift-zero-branch-20261202/final/05-frozen.log>)
  - [x] Project fixed read-only call buffers in Win64 register home space.
      Require the full object to lie at entry RSP offsets `[8, 40)`, outside
      the outgoing area reserved for the callee, with every byte written on every
      reaching path. Use the existing relocatable-pointer proof and a
      returning call. Keep the home buffer distinct from a below-entry
      local at the same absolute offset. CLI controls exercise skipped
      and missing stores, the incoming-argument boundary, and a writer
      whose buffer remains valid below the entry stack pointer.
      The frozen `/O2` `musl_srand48` call chain recompiles and matches
      native state in all 360 comparisons with both PDB modes and both
      C compiler optimization levels. Coverage reached 232/470 stripped
      and 234/470 with matching PDBs. All 940 lifts and prior C bodies
      matched. The `/Od` helper required a separate fixed-size `memcpy`
      proof to preserve disjoint stack spills and compose through local calls.
      [Native replay](<D:/Aletheia-build/c-home-call-buffer-20261202/seed-replay-ynhqhvah/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-home-call-buffer-20261202/05-frozen.log>) ·
      [Copy-effect inventory](<D:/Aletheia-build/c-home-call-buffer-20261202/od-copy-follow-on.json>)
  - [x] Preserve disjoint Win64 spills across fixed CRT copies into image data.
      Bind the catalogued CRT routine and prove the full destination and
      fixed byte count from relocated image operands and reaching integer
      definitions. Reads can come from mapped image data or a proved entry
      object. Rule out writes to the import binding along the reaching CFG
      paths and retain the original copy hook. The verified linear helper
      summary follows entry pointers through full-width private home spills
      and retains their bounded read effects when composing the caller.
      Both `/Od` `musl_seed48` and `musl_srand48` reach C in both symbol
      modes. Rebuilt C matched native execution in 628 comparisons, including
      ordered copy spans, the writable image, and the returned image RVA.
      The frozen sweep reached 234/470 stripped and 236/470 with matching
      PDBs, with all 940 lifts and existing C bodies preserved.
      [Native replay](<D:/Aletheia-build/c-bounded-copy-20261202/copy-replay-y4i4a94g/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-bounded-copy-20261202/final/05-frozen.log>)
  - [x] Preserve private Win64 spills across proved CRT rotate thunks.
      Carry the verified `_rotl` and `_rotl64` sites into reaching stack
      definitions. A spill must lie entirely outside the callee's 32-byte
      home area. The proof refuses an unchecked pointer write that could
      change the import slot. Tests cover an outgoing home slot, a different
      DLL, and a different IAT slot.
      On the frozen `/Od` xxHash build, `XXH32_digest` passes its accumulator
      call and next stops at `XXH32_finalize` in both PDB modes. `XXH64_digest`
      still stops at its accumulator call. The helper C matched native
      execution in 336 comparisons. Coverage stayed at 234/470 stripped and
      236/470 with matching PDBs, with all 940 lifts and existing C bodies
      preserved.
      [Digest replay](<D:/Aletheia-build/c-rotate-spills-20261202/digest-replay-1m_p8787/results.json>) ·
      [Helper replay](<D:/Aletheia-build/c-rotate-spills-20261202/digest-replay-7yz8b2ay/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-rotate-spills-20261202/05-frozen.log>)
  - [x] Compose fixed Win64 call effects on mapped image arguments.
      Start from a verified RIP-relative data address and follow full-width
      register copies and immediate address adjustments to the call. Keep
      each finite callee footprint inside one mapped section, with writes
      confined to writable data outside loader-owned slots. Incomplete
      import walks block the write proof. Summaries carry these accesses
      as image effects and retain the separate bounds on entry objects.
      The `/Od` `musl_lrand48` and `musl_mrand48` builds now emit C in both
      PDB modes. The native oracle matched the emitted code's returns and
      writable image in 2,240 newly covered cases and 2,240 optimized
      control cases across both PDB modes and both C rebuild levels.
      The frozen sweep reached 236/470 stripped and 238/470 with matching
      PDBs. All 940 lifts and previous C bodies matched, and first call
      refusals dropped from 101 to 99 in each mode.
      [Native replay](<D:/Aletheia-build/c-mapped-local-args-replay-20261202/candidate-replay-9yh3rj_j/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-mapped-local-args-20261202/05-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-mapped-local-args-20261202/01-tests.log>)
  - [x] Compose read-only Win64 cursor and sentinel calls on entry pointers.
      Require the same full-width entry pointer on every path to a dynamic
      child read. Carry its read effect through nested calls without a finite
      span or permission to relocate the pointer. Preserve initialized spills
      above the outgoing home area and require the composed cursor proof to
      remain read-only. The controls cover shifted and truncated inputs,
      pointees, frame pointers, mixed roots, and unsafe spill reads.
      Frozen `/O2` `musl_strchr` emits C in both symbol modes. Recompiled
      `strchr`, `strchrnul`, and `strlen` matched native behavior in 576
      comparisons, including exact pointer offsets, intact input bytes, and
      guard-page layouts. Coverage reaches 237/470 stripped and 239/470 with
      matching PDBs. All 940 lifts and previous C bodies matched. First call
      refusals fell from 99 to 97 in each mode. `/Od` `musl_strchr` now has a
      closed call summary and still needs a stack-projection proof for the
      spilled result. Both `strndup` variants and `/Od` `strlcat` also pass
      their first string-read calls and still stop at later calls.
      [Native replay](<D:/Aletheia-build/c-strchr-replay-20261202/6391d4d1495c7a4d/O2/evidence.json>) ·
      [Spill controls](<D:/Aletheia-build/c-read-only-cursor-calls-20261202/spill-controls/evidence.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-read-only-cursor-calls-20261202/05-frozen.log>)
  - [x] Read through a Win64 local return pointer after an exact private spill.
      Bind full-width register copies and a unique reaching stack store to
      the modeled RAX result of a closed local call. Require the load and
      store to cover the same private slot and rule out frame address
      escape. Check intervening writes against the tracked stack operands
      and preserve the slot across proved calls only above their home area.
      The regression rejects partial overwrites, alternative reaching
      stores, outgoing home slots, and unaccounted writes.
      Frozen `/Od` `musl_strchr` now emits C in both symbol modes. Its full
      three-function chain and the existing `/O2` chain passed 1,152 native
      comparisons across both symbol modes and C rebuild levels, including
      guard pages and exact return offsets. Coverage reaches 238/470 stripped
      and 240/470 with matching PDBs. All 940 lifts and existing C bodies
      matched. Core, CLI, native MSVC, strict Clippy, and workspace format
      checks passed with the formatting-only repair to `call_effects.rs`.
      [Native replay](<D:/Aletheia-build/c-strchr-replay-20261202/47efa005317d8b9a/both/evidence.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-spilled-local-results-20261202/05-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-spilled-local-results-20261202/01-tests.log>)
  - [x] Retry acyclic Win64 call summaries after proved predicate reduction.
      Rebuild the callee's frame and call facts from the reduced IR. Match
      each surviving call against its complete original instruction before
      reusing its target binding. Keep the original lifted instructions and
      nested call records for reporting. The tests preserve the exact import
      source, thunk, and slot, and refuse live or input-dependent paths,
      mismatched import bindings, and unproved upper result bits.
      Frozen `/Od` `XXH64_digest` now proves its accumulator reads 32 bytes
      at the input object and advances to the finalizer at RVA `0x1825` in
      both symbol modes. `XXH64_update` still stops at its existing call.
      Recompiled accumulator helpers matched 336 native comparisons. The
      frozen sweep preserved all 940 lifts and existing C bodies at 238/470
      stripped and 240/470 with matching PDBs.
      [Call evidence](<D:/Aletheia-build/c-nested-predicate-summaries-20261202/06-xxh64-edges.json>) ·
      [Native helper replay](<D:/Aletheia-build/c-rotate-spills-20261202/digest-replay-mp3a8kxm/results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-nested-predicate-summaries-20261202/05-frozen.log>)
  - [x] Compose runtime-sized Win64 buffer copies through local calls.
      Trace each byte cursor to an exact entry pointer and keep the machine's
      runtime copy count, access order, and fault behavior. Apply the existing
      Win64 frame model that separates entry objects from private slots. Bind the
      verified CRT `memcpy` wrapper through a read-only import slot with
      one loader write and no overlapping relocation. Preserve the precise
      forwarder signature when it proves a copy into a fixed private buffer.
      Refuse indirect calls to runtime-sized writers and later calls whose
      target could depend on memory changed by a writer.
      Both frozen `mempcpy` builds and `/Od` `memmove` and `strcpy` now emit
      C, reaching 242/470 stripped and 244/470 with matching PDBs. The sweep
      preserved 940 lifts and every previous C body. Recompiled C matched
      3,264 native comparisons, including guard pages, exact copy spans,
      overlapping `memmove` buffers, and the `strcpy` terminator.
      [Frozen sweep](<D:/Aletheia-build/c-direct-copy-release-20261202/05-frozen.log>) ·
      [Mempcpy replay](<D:/Aletheia-build/c-direct-copy-release-20261202/06-mempcpy-native.log>) ·
      [Memmove replay](<D:/Aletheia-build/c-direct-copy-release-20261202/08-memmove-native.log>) ·
      [Strcpy replay](<D:/Aletheia-build/c-direct-copy-release-20261202/09-strcpy-native.log>)
  - [x] Recover the optimized Win64 copy paths across a composed tail call.
      Apply the existing integer call graph proof to the independently
      decoded tail target. Require a restored caller stack, an intact return
      slot, and stable target code and bindings. For the inline copy loops,
      prove a positive full-width entry count, a one-byte step per iteration,
      and the invariant `src - dst` address adjustment. The C preview keeps
      the original branch, byte access order, and `memcpy` wrapper target.
      Frozen `/O2` `musl_memmove` now emits C in both symbol modes, reaching
      243/470 stripped and 245/470 with matching PDBs. The sweep preserved
      all 940 lifts and every previous C body. Recompiled C matched 736
      native comparisons across both rebuild levels, including forward and
      backward overlap, shared disjoint spans, and guard pages. The emitted
      C still has two `goto` statements.
      [Frozen sweep](<D:/Aletheia-build/c-counted-tail-copy-final-20261202/05-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-composed-tail-20261202/dd389512a82a14a4/evidence.json>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-counted-tail-copy-final-20261202/01-tests.log>)
  - [x] Structure C branches around a verified native tail return.
      After the C call plan binds the tail target, reuse the conditional-arm
      proof with the original native branch and entry evidence. The renderer
      keeps edge actions in their original arms and selects the structured
      tree only after AST, source-mapping, and C projection checks pass.
      Optimized `musl_memmove` drops from two gotos to zero in each symbol
      mode. The frozen sweep matches all 940 lifts and frame reports, with
      all other C text reproduced. C coverage stays at 243/470 stripped
      and 245/470 with matching PDBs. Both recompilation levels matched
      736 native comparisons. Reversing the first guard in a scratch C
      build was detected on the destination bytes.
      [Frozen sweep](<D:/Aletheia-build/c-tail-conditionals-20261202/05-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-composed-tail-20261202/cd0596bc50696a6f/evidence.json>) ·
      [Branch mutation](<D:/Aletheia-build/c-tail-conditionals-20261202/09-native-mutation.log>)
  - [x] Carry optimized NUL-terminated copy effects through local calls.
      Share the affine byte-address proof between the C renderer and
      local call summaries. Verify the leading copy and its NUL test, the
      full-width `src - dst` difference, and the exact byte stored before
      each loop test. Keep the pointer extents unbounded and preserve the
      original byte access order and pointer values.
      Frozen `/O2` `musl_strcpy` now emits C through `__stpcpy` in both
      symbol modes. Coverage is 244/470 stripped and 246/470 with matching
      PDBs, with all 940 lifts and prior C bodies reproduced. `/O2`
      `musl_strcat` now proves both local calls and stops at stack projection.
      The optimized copy and helper matched 1,008 native comparisons plus
      416 shared-buffer comparisons. The unoptimized recheck matched all
      1,008 comparisons. The replay checks the whole destination and the
      distinct return pointers of `strcpy` and `__stpcpy`.
      [Frozen sweep](<D:/Aletheia-build/c-affine-string-copy-20261202/05-frozen.log>) ·
      [Optimized native replay](<D:/Aletheia-build/c-affine-string-copy-20261202/06-strcpy-o2-native.log>) ·
      [Unoptimized native replay](<D:/Aletheia-build/c-affine-string-copy-20261202/08-strcpy-od-native.log>) ·
      [Shared-buffer replay](<D:/Aletheia-build/c-affine-string-copy-20261202/shared-buffers.json>)
  - [x] Preserve entry-buffer provenance through exact NUL offsets.
      A verified byte scan records which input supplies its full-width
      length result. Follow that precise call result into `ADD` or `LEA`
      and check that the base is the same entry buffer, including when it
      is reloaded from a preserved home slot. Use the proof for rendering
      and composing the next copy call, with stable read-only code.
      Both frozen `musl_strcat` builds now emit C, for 246/470 stripped
      and 248/470 with matching PDBs. The sweep reproduced all 940 lifts
      and prior C bodies. The root and its three emitted helpers matched
      912 native comparisons across both build and recompilation levels,
      including 456 guard-page comparisons. The regression refuses a
      different base, scaled or truncated sums, a clobbered offset register,
      an altered scan result, and writable code.
      [Frozen sweep](<D:/Aletheia-build/c-string-append-20261202/05-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-string-append-20261202/da0abf52de0aca1b/evidence.json>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-string-append-20261202/01-tests.log>)
  - [x] Recover guarded byte accesses at the end of an entry buffer.
      Require a full-width index no greater than the original entry count
      and a lower bound at least as large as the negative displacement.
      Preserve the exact byte operand and its order in C, including when
      an ADD computes the indexed address or private slots hold the inputs.
      Refuse opaque writes in the guarded path and drop spilled bounds at
      absolute stores. The fixture covers stale guards, partial-width
      checks and address calculations, and off-by-one and wider accesses.
      Replay checked 1,056 native comparisons at both MSVC rebuild
      levels, including 528 guard-page comparisons. The frozen sweep
      reproduced all 940 lifts and all previous C bodies. Coverage is
      246/470 stripped and 248/470 with matching PDBs.
      [Frozen sweep](<D:/Aletheia-build/c-end-indexed-bytes-20261202/05-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-end-indexed-bytes-20261202/fixture-native.json>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-end-indexed-bytes-20261202/01-tests.log>)
  - [x] Prove returning Win64 CRT fills over an aligned entry-buffer span.
      Bind the same full-width masked offset to the destination adjustment
      and the count subtraction. Require a dominating unsigned length check,
      exact rounding mask, Win64 home space, a read-only code mapping, and a
      unique read-only CRT import slot. Keep the original byte stores and
      call in C, and track the fill as a write through the entry buffer.
      The regression covers the guard, the mask, mismatched offsets,
      writable slots, and call ordering. Optimized `musl_memset` now emits C
      in both symbol modes. Both MSVC rebuild levels matched 5,328 native
      comparisons, including 2,664 guard-page comparisons and all four
      destination alignments. The audit preserved all 940 lifts and all
      prior C bodies. Coverage is 247/470 stripped and 249/470 with
      matching PDBs. Three positive controls and eight input mutations
      verified the proof on copies of the frozen DLL.
      [Frozen sweep](<D:/Aletheia-build/c-aligned-crt-fill-20261202/05-frozen.log>) ·
      [Native replay](<D:/Aletheia-build/c-aligned-crt-fill-20261202/memset-native.json>) ·
      [Static controls](<D:/Aletheia-build/c-aligned-crt-fill-20261202/static-controls.json>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-aligned-crt-fill-20261202/01-tests.log>)
  - [x] Recover counted byte-fill loops that spill the cursor and count.
      Prove that the setup derives both W64 spills from the same bounded
      adjustment and that the guarded count cannot underflow. The loop
      checks the live count before one exact byte store, then advances
      the cursor and decrements the count through disjoint private slots.
      Unoptimized `musl_memset` now emits C in both symbol modes. Both MSVC
      rebuild levels matched 5,328 native comparisons, including 2,664
      guard-page comparisons across all four destination alignments. The
      emitted C trace matched all 4,206,624 decoded store addresses and
      byte values in order. The frozen audit preserved all 940 lifts and
      prior C bodies. Coverage is 248/470 stripped and 250/470 with
      matching PDBs.
      [Frozen sweep](<D:/Aletheia-build/c-spilled-byte-fill-20261202/05-frozen.log>) ·
      [Native replay and store trace](<D:/Aletheia-build/c-spilled-byte-fill-20261202/memset-native.json>) ·
      [Static controls](<D:/Aletheia-build/c-spilled-byte-fill-20261202/static-controls.json>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-spilled-byte-fill-20261202/01-tests.log>)
  - [x] Compose guarded byte-fill effects through direct Win64 calls.
      Keep exact fields recovered by the guarded stack walk. Carry
      indexed bytes and the counted loop as writes through the original
      entry buffer, with no finite size or relocation permission. The
      closed leaf requires stable read-only code and exact typed operands.
      Unoptimized `musl_bzero` now emits C using the closed `musl_memset`
      summary in both symbol modes. MSVC /Od and /O2 rebuilds agreed on
      1,232 native comparisons, including 616 guard-page comparisons.
      The C replay verified each call's destination, zero fill, and
      count, along with 742,704 byte stores. Static controls reject
      writable code, corrupted loop guards, and private caller storage
      passed to the non-relocatable pointer.
      The frozen sweep preserved all 940 lifts and all prior C bodies.
      Coverage is 249/470 stripped and 251/470 with matching PDBs. The
      stripped ranking records 85 first call refusals, 71 stack projection
      refusals, and 29 partial frames for the next batches.
      [Frozen sweep](<D:/Aletheia-build/c-guarded-fill-summary-20261202/05-frozen.log>) ·
      [Call and store replay](<D:/Aletheia-build/c-guarded-fill-summary-20261202/bzero-native.json>) ·
      [Static controls](<D:/Aletheia-build/c-guarded-fill-summary-20261202/static-controls.json>) ·
      [Blocker ranking](<D:/Aletheia-build/c-guarded-fill-summary-20261202/blocker-ranking.json>)
  - [x] Recover the indexed Win64 stack table in optimized `musl_strspn`
      and `musl_strcspn`. Logical right shifts preserve the known unsigned
      input bounds. An indexed LEA carries the register value sampled when
      it executed, and each later access must fit in the active frame at
      its own instruction. A regression checks index overwrites before and
      after the LEA and a read after stack release.
      Both frozen `/O2` functions now recover all three 64-bit table
      transfers in entry-RSP offsets `[-40, -8)`. The first C refusals
      advance to zeroing XMM0 for `strspn` and the table fill call for
      `strcspn`. The latter still has a separate unwind conflict.
      The `/Od` builds still need quotient and spill bounds.
      The frozen sweep preserved all 940 lifts and all prior C output.
      The number of first partial-frame refusals fell from 29 to 27 in
      both symbol modes.
      [Pinned span reports](<D:/Aletheia-build/c-bounded-stack-tables-20261202/optimized-spans.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-bounded-stack-tables-20261202/05-frozen.log>) ·
      [Core tests](<D:/Aletheia-build/c-bounded-stack-tables-20261202/02-core-lib.log>) ·
      [CLI and MSVC tests](<D:/Aletheia-build/c-bounded-stack-tables-20261202/03-cli-msvc.log>)
  - [x] Match grouped MSVC unwind saves at the final stack allocation.
      The prologue proof binds each entry home slot to a distinct
      nonvolatile register and keeps the encoded unwind offsets. It
      checks the intervening pushes and leaves RSP out of the saved
      register set. All 48 affected optimized functions now match in
      both symbol modes, including `musl_strcspn`. At 264 instruction
      positions, the Windows unwinder recovered the expected caller
      state and the same save locations. The frozen sweep preserved
      all 940 lifts and all prior C output. `musl_strcspn` still needs
      the table initialization call in its C preview.
      [Windows unwind replay](<D:/Aletheia-build/c-grouped-unwind-saves-20261202/native-grouped-unwind.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-grouped-unwind-saves-20261202/05-frozen.log>) ·
      [Core tests](<D:/Aletheia-build/c-grouped-unwind-saves-20261202/04-core-lib.log>) ·
      [CLI and MSVC tests](<D:/Aletheia-build/c-grouped-unwind-saves-20261202/06-cli-msvc.log>)
  - [x] Project captured indexed stack addresses into a private C buffer.
      The C renderer keeps the address as evaluated at the LEA. It
      binds each later dereference to that definition and the same
      buffer. A control-flow check rejects any observable pointer use,
      including returning it or storing it as data. The existing
      per-byte initialization proof still gates reads.
      A native fixture overwrites the index after the LEA and reads and
      modifies the selected element. The exact C preview matched 4,096
      inputs at each MSVC rebuild level, /Od and /O2. Both pointer-escape
      mutations stay in Evidence. The frozen sweep preserved all 940
      lifts and all prior C output. The optimized string-span functions
      still need their vector or call-based initialization modeled.
      [Native replay](<D:/Aletheia-build/c-captured-stack-lea-20261202/native-results.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-captured-stack-lea-20261202/05-frozen.log>) ·
      [Core tests](<D:/Aletheia-build/c-captured-stack-lea-20261202/03-core-lib.log>) ·
      [CLI and MSVC tests](<D:/Aletheia-build/c-captured-stack-lea-20261202/06-cli-msvc.log>)
  - [x] Preview optimized `musl_strspn` with a matching PDB.
      The C renderer proves the full XMM value is zero on every path
      to each private 16-byte stack store. Aligned stores require a
      matching Win64 stack address. The two scalar C stores initialize
      the same bytes, and the buffered cursor proof retains each
      original input load. XMM0 zeroing requires a matched integer
      return declaration because XMM0 can otherwise carry an ABI
      result. The stripped function and the mismatched-PDB control stay
      in Evidence.
      Native replay matched all 80 frozen inputs and 1,278 controls at
      both ends of read-only pages at each C rebuild level, /Od and /O2.
      C coverage is 249/470 stripped and 252/470 with matching PDBs.
      All 940 lifts and all prior C bodies are unchanged.
      [Native guard-page replay](<D:/Aletheia-build/c-private-zero-stores-20261202/native-strspn.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-private-zero-stores-20261202/09-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-private-zero-stores-20261202/05-core-cli-tests.log>) ·
      [MSVC integration tests](<D:/Aletheia-build/c-private-zero-stores-20261202/06-msvc.log>)
  - [x] Recover bounded Win64 stack-table indexes through unsigned division and spills.
      The range proof tracks a constant positive divisor and a zero dividend
      high half. A reloaded index inherits the bounds from its exact
      reaching store. Overlapping or unresolved writes, unproved calls,
      and reclaimed frame storage stop the spill proof.
      Both frozen `/Od` musl string-span functions now recover all three
      accesses to their 32-byte private tables in both symbol modes.
      The C renderer reaches `REP STOSB` in `strspn` and call-based
      stack initialization in `strcspn`. Optimized `rotate_buffer_left`
      also reaches stack projection with a complete frame.
      A separate MASM fixture exercises
      the full C path and matches the original for 4,096 inputs at each
      rebuild level, `/Od` and `/O2`. The frozen sweep preserves all 940
      lifts and every previous C body. Coverage remains 249/470 stripped
      and 252/470 with matching PDBs.
      [Frozen spans](<D:/Aletheia-build/c-divide-spill-index-20261203/03-spans.log>) ·
      [Frozen sweep](<D:/Aletheia-build/c-divide-spill-index-20261203/04-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-divide-spill-index-20261203/05-core-cli.log>) ·
      [Native replay](<D:/Aletheia-build/c-divide-spill-index-20261203/native-results.json>)
  - [x] Preview unoptimized `musl_strspn` with bounded private `REP STOSB`.
      The preview proves a fixed byte and count, an active private destination,
      and dead register results. The direction proof uses a dominating
      `CLD` or the clear-DF normal-return convention for a closed leaf that
      preserves DF. The byte-initialization proof tracks the exact fill.
      Confined fills and indexed writes preserve pointer spills outside
      their write ranges. A one-byte overlap invalidates the spill.
      [Win64 ABI](https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions#register-volatility-and-preservation)

      The stripped and matching-PDB previews emit identical C. Recompiling
      at `/Od` and `/O2` matched native execution on 5,432 comparisons,
      including both ends of read-only input pages. A separate odd-length
      nonzero fixture matched on 8,192 comparisons. All 940 lifts and
      prior C bodies are unchanged. The frozen sweep reached 250/470
      stripped and 253/470 with matching PDBs.
      [Native string replay](<D:/Aletheia-build/c-private-repeat-fill-20261203/native-strspn.json>) ·
      [Native nonzero fill replay](<D:/Aletheia-build/c-private-repeat-fill-20261203/native-nonzero-fixture.json>) ·
      [Adjacent spill](<D:/Aletheia-build/c-private-repeat-fill-20261203/adjacent.json>) ·
      [Overlapping spill](<D:/Aletheia-build/c-private-repeat-fill-20261203/overlap.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-private-repeat-fill-20261203/03-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-private-repeat-fill-20261203/05-core-cli.log>) ·
      [MSVC integration tests](<D:/Aletheia-build/c-private-repeat-fill-20261203/06-msvc.log>)
  - [x] Preview unoptimized `musl_strcspn` through its local table initializer.
      At a direct call with a fixed byte and count, the callee proof keeps
      the destination and frame addresses symbolic. It checks every
      relevant destination alignment, writes exactly the proved extent,
      and returns the original destination. The renderer folds the
      call when its result is dead and the full extent belongs to the
      caller's active private frame. The stack proof invalidates the
      call's Win64 home area and the exact write span.

      The stripped and matching-PDB previews agree. The rebuilt C,
      including both generated string helpers, matched native execution
      on 5,440 comparisons at the ends of read-only input pages.
      An independent test of the pinned native fill covered all 16
      low-bit alignment classes and counts from 1 to 64 in 3,072
      comparisons with canaries. The frozen sweep preserves all 940 lifts
      and prior C bodies, with 251/470 stripped and 254/470 with matching PDBs.
      [Native string replay](<D:/Aletheia-build/c-local-private-fill-20261203/native-strcspn.json>) ·
      [Native fill alignments](<D:/Aletheia-build/c-local-private-fill-20261203/native-fill-residues.json>) ·
      [Frozen sweep](<D:/Aletheia-build/c-local-private-fill-20261203/06-frozen.log>) ·
      [Core and CLI tests](<D:/Aletheia-build/c-local-private-fill-20261203/08-core-cli.log>) ·
      [MSVC integration tests](<D:/Aletheia-build/c-local-private-fill-20261203/09-msvc.log>)
  - [x] Compose read-only Win64 callees with initialized private lookup tables.
      Call analysis and C projection share the byte-initialization walk.
      The call proof checks the exact private ranges of indexed reads, local
      fills, and stack writes. A materialized address must stay private.
      Register-count shifts account for CL and the flags retained when the
      count is zero. Exact fill ranges exclude outgoing home and saved lanes.

      Both symbol modes qualify six read-only calls into unoptimized musl
      string-span helpers. The four frozen callers advance to stack
      projection at the dereference of a derived pointer. Frozen C preview
      totals are 262/470 stripped and 264/470 with matching PDBs. All 940
      lifts and prior C bodies match.

      A wrapper using both span helpers emits C. Recompiling it with all four
      generated callees matched 11,512 native comparisons in both symbol modes
      and at both MSVC rebuild levels. Eight modified callees lose their
      proofs. The fixture sweep gains 12 C previews across 1,496 exports.
      Their recompiled code matched 188,480 native comparisons. Strict core
      Clippy, 1,642 core tests, 115 MSVC integration tests, and 11 policy tests
      passed.
      [Qualification](<E:/Aletheia-build/t04-span-summaries-20261203/qualification.json>) ·
      [Frozen callers](<E:/Aletheia-build/t04-span-summaries-20261203/aletheia-summary.json>) ·
      [Wrapper replay](<E:/Aletheia-build/t04-span-summaries-20261203/aletheia-wrapper-replay.json>) ·
      [Fixture replay](<E:/Aletheia-build/t04-span-summaries-20261203/aletheia-fixture-roundtrip.json>) ·
      [Negative controls](<E:/Aletheia-build/t04-span-summaries-20261203/aletheia-mutation-controls.json>)
  - [x] Project Win64 byte reads through offsets returned by closed local calls.
      A read-only callee can report a byte cursor or its offset from a specific
      entry argument. A caller must preserve the same full-width root and
      offset through register copies and exact private spills. Partial writes
      and incompatible joins remove the proof. The renderer keeps the byte
      read at the original instruction with its original address arithmetic.

      The frozen unoptimized `musl_strpbrk` emits C in both symbol modes.
      Frozen C preview totals reach 263/470 stripped and 265/470 with matching
      PDBs. All 940 lifts and prior C bodies match. Recompiling the emitted
      function and its three emitted callees under /Od and /O2 matched
      13,552 native comparisons across both symbol modes, including aliased
      inputs and both ends of a guarded page. Seven controls keep Evidence
      when the caller or callee loses the required pointer provenance.
      The 1,496 fixture projections also match.
      [Qualification](<E:/Aletheia-build/t04-byte-results-20261203/qualification.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-byte-results-20261203/ordinary-comparison.json>) ·
      [Native replay](<E:/Aletheia-build/t04-byte-results-20261203/aletheia-strpbrk-replay.json>) ·
      [Negative controls](<E:/Aletheia-build/t04-byte-results-20261203/aletheia-mutation-controls.json>)
  - [x] Project optimized Win64 byte spans through initialized private tables.
      The constant-fill proof follows a read-only VCRuntime binding and
      verifies every address alignment, the exact destination bytes, the
      returned pointer, and saved registers. The call summary and C renderer
      share the check that computed table addresses stay private. Proven
      direct reads can coexist with checked register saves in Win64 home
      space. A displaced byte read supports a returned cursor only after
      the matching full-width advance.

      The frozen optimized `musl_strcspn` and `musl_strpbrk` emit C with
      and without matching PDBs. Recompiling both call chains matched
      27,104 native comparisons across /Od, /O2, aliasing, and both ends
      of a guarded page. Eight controls retain Evidence when a binding,
      save, range, private address, or cursor advance cannot be proved.
      Both symbol modes gain two C previews, reaching 265/470 stripped
      and 267/470 with matching PDBs. All 940 lifts, prior C bodies, and
      1,496 fixture projections match the previous build.
      [Qualification](<E:/Aletheia-build/t04-optimized-private-init-20261203/qualification.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-optimized-private-init-20261203/ordinary-comparison.json>) ·
      [Span replay](<E:/Aletheia-build/t04-optimized-private-init-20261203/sealed-musl_strcspn-replay.json>) ·
      [Pointer replay](<E:/Aletheia-build/t04-optimized-private-init-20261203/sealed-musl_strpbrk-replay.json>) ·
      [Negative controls](<E:/Aletheia-build/t04-optimized-private-init-20261203/sealed-optimized-controls.json>)
  - [x] Project Win64 byte spans based on a loaded pointer.
      The proof associates the span with the exact full-width value passed
      to the local helper. A different load, an overwritten spill, a
      narrowed register, or a scaled index cannot establish the same byte
      address. With a private frame and read-only callees, the renderer
      keeps the byte store and the update of the original pointer field
      in machine order.

      Both frozen `musl_strsep` builds emit C with and without matching
      PDBs. Recompiling the full chain matched 159,136 native calls across
      repeated splits, guard-page placements, and aliased delimiter inputs.
      Each comparison checks the returned pointer, the updated pointer
      field, the string bytes, and the surrounding padding. Seven controls
      retain Evidence when an address, spill, or store cannot be proved.
      Frozen C coverage reaches 267/470 stripped and 269/470 with matching
      PDBs. All 940 lifts, prior C bodies, and 1,496 fixture projections
      match the previous build.
      [Qualification](<E:/Aletheia-build/t04-strsep-20261203/qualification.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-strsep-20261203/ordinary-comparison.json>) ·
      [Unoptimized replay](<E:/Aletheia-build/t04-strsep-20261203/guarded-strsep-od-replay.json>) ·
      [Optimized replay](<E:/Aletheia-build/t04-strsep-20261203/guarded-strsep-o2-replay.json>) ·
      [Negative controls](<E:/Aletheia-build/t04-strsep-20261203/guarded-controls.json>)
  - [x] Preserve a conditional read immediately before a Win64 input pointer.
      The pointer must come from a full-width entry argument. The read
      must fit entirely before that pointer at a bounded fixed displacement.
      The header bytes are subject to conventional Win64 frame separation.
      A single control-flow walk excludes reads that can follow an opaque
      effect, exposed stack address, or write outside verified register saves.
      The emitted C keeps the load in its original branch.

      The pinned canary heap wrapper now emits C with the 32-bit
      `HeapFree` return. Ghidra 12.2 recovered the same conditional load
      and displayed the wrapper as void. The canary gains one C preview
      (5 to 6 of 257); its 15 identified callers still emit Evidence.
      At /Od and /O2, rebuilt C matched 2,112 pairs of native fixture
      calls across guarded loads and valid heap frees. Another 1,408
      calls checked import order, arguments, and the exact 32-bit return.
      All 940 frozen reports and 1,496 existing Win64 fixture projections
      match the previous build.
      [Ghidra output](<E:/Aletheia-build/t04-canary-call-20261203/ghidra-1235.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-canary-call-20261203/canary-comparison.json>) ·
      [Native replay](<E:/Aletheia-build/t04-canary-call-20261203/prefix-replay.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-canary-call-20261203/ordinary-comparison.json>)
  - [x] Recover the direct-call interface of a Win64 import-tail wrapper.
      Verify the wrapper's independent unwind range, read-only code
      pages, return slot, and file-backed read-only import bindings.
      Reuse the validated C projection to recover positional integer
      parameters and the tail's result width. The caller retains the
      local target and treats memory
      effects as opaque. The known `GetProcessHeap` query can precede
      the tail. The shared IR does not grant a closed-call summary.

      Two known-source callers now emit C. Rebuilt /Od and /O2 matched
      1,920 native comparisons. Another 120 cases checked the exact
      32-bit result and ordered import arguments. Undefined high result
      bits and a live private slot across the call retain Evidence.
      All 940 frozen reports and 1,496 prior fixture projections match.
      The 15 canary callers advance past the wrapper call. Parent unwind
      maps identify all 15 as cleanup funclets. Ten report unresolved
      returns and five still require stack coverage.
      [Replay](<E:/Aletheia-build/t04-import-tail-interface-20261203/qualification.json>) ·
      [Writable-page control](<E:/Aletheia-build/t04-import-tail-interface-20261203/code-page-control.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-import-tail-interface-20261203/ordinary-comparison.json>) ·
      [Caller refusals](<E:/Aletheia-build/t04-import-tail-interface-20261203/wrapper-callers.json>) ·
      [Unwind map audit](<E:/Aletheia-build/t04-import-tail-interface-20261203/cleanup-parent-audit.json>)
  - [x] Recover the Win64 C++ cleanup funclet return interface.
      A validated active unwind action in a parent function can give a
      standalone C preview a void cleanup interface. The preview names
      the unwind record and parent RVA. Ordinary IR, call summaries,
      and Evidence retain the machine return observation. Exported
      entries, competing catch roles, FH4 object-destructor entries,
      inactive states, and mutable handler bindings keep Evidence.

      FH3 and FH4 fixtures matched 3,072 native comparisons of event
      state and captured memory across /Od and /O2. Another 256
      comparisons put the skipped handle read on a protected page.
      Ten cleanup funclets now emit C on the pinned canary, for 16 of
      257 previews. Five still need parent-frame or indirect reads.
      All 940 frozen reports and 1,496 fixture projections match the
      previous build.
      [FH3 replay](<E:/Aletheia-build/t04-cxx-cleanup-interface-20261203/qualification-fh3.json>) ·
      [FH4 replay](<E:/Aletheia-build/t04-cxx-cleanup-interface-20261203/qualification-fh4.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-cxx-cleanup-interface-20261203/canary-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-cxx-cleanup-interface-20261203/ordinary-comparison.json>) ·
      [Remaining stack refusals](<E:/Aletheia-build/t04-cxx-cleanup-interface-20261203/remaining-cleanup-stack.json>)
  - [x] Preserve fixed reads through a Win64 cleanup's parent frame.
      Follow full-width reaching definitions from RDX through copies,
      constant address arithmetic, and pointer loads. Keep every
      original load at its native control-flow position. The proof
      uses the cleanup's verified unwind role and conventional frame
      separation, with no field-layout inference. Incoming stack
      slots, preceding opaque effects, and exposed private stack
      addresses stay outside the proof.

      Both known-source forms match 3,584 native comparisons across
      /Od and /O2. Another 256 comparisons put the skipped load on a
      protected page. The narrowed-base, negative-offset, and
      post-call controls retain Evidence, as does the exported entry.
      All five remaining cleanup callers of the heap wrapper now emit
      C on the pinned canary, bringing it to 21 of 257 previews.
      All 940 frozen reports and 1,496 fixture projections match the
      previous build.
      [Native replay](<E:/Aletheia-build/t04-cleanup-parent-reads-20261203/qualification.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-cleanup-parent-reads-20261203/canary-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-cleanup-parent-reads-20261203/ordinary-comparison.json>) ·
      [Remaining canary gaps](<E:/Aletheia-build/t04-cleanup-parent-reads-20261203/canary-next-gaps.json>)
  - [x] Recognize private Win64 XMM saves around verified calls.
      Match each 128-bit unwind save to its decoded register, slot, and
      instruction end. The C preview elides legacy saves and restores only
      after the stack walk proves that both happen on each returning path,
      the slot stays live, and calls cannot clobber it. Matched imports
      need a read-only binding. Verified local import wrappers confine
      their own writes and tail into an API with documented frame effects.

      Three MASM fixtures matched 5,376 native comparisons of event
      state, parent memory, and the XMM6 and XMM7 lanes across /Od and /O2.
      A separate HeapFree wrapper matched 896 native comparisons of the
      result and saved lanes. Another 384 comparisons skipped a load on a
      protected page. The
      controls retain Evidence for a skipped restore, wrong slot or
      unwind register, scalar or call-home overlap, a materialized slot
      address, genuine vector computation, an opaque wrapper, and a
      writable import binding.

      Two more cleanup funclets emit C on the pinned canary, from 21 to
      23 of 257. Four other rows advance to stack projection refusals.
      All 940 frozen reports and 1,496 fixture projections are unchanged.
      [Native replay](<E:/Aletheia-build/t04-frame-census-20261203/qualification.json>) ·
      [Heap wrapper replay](<E:/Aletheia-build/t04-frame-census-20261203/heap-vector-replay.json>) ·
      [Import binding control](<E:/Aletheia-build/t04-frame-census-20261203/import-binding-control.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-frame-census-20261203/canary-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-frame-census-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-frame-census-20261203/fixture-comparison.json>)
  - [x] Preserve ordered scalar effects through a Win64 cleanup's parent frame.
      Trace full-width parent addresses and captured pointees through SSA.
      Keep direct parent reads and stores in order across calls with a
      verified Win64 frame and confined effects. A pointee must be
      captured before any call or external write on a path to that load.
      Increment and decrement use one native memory operation at the
      original width and remain conditional on dead arithmetic flags.
      The exact read-only ReleaseMutex binding participates in the same
      call proof as the other verified kernel handle APIs.

      Eleven known-source MASM fixtures matched 6,144 native comparisons
      across /Od and /O2, 216 protected-page faults with matching access type
      and address, and 152 skipped accesses. The order controls preserve
      the event and mutex state around a failing parent store and a failing
      parent load. Late or overwritten captures, opaque control-flow joins,
      live flags, unrelated pointers and locked updates retain Evidence.

      Twelve cleanup functions now emit C on the pinned canary, from 23
      to 35 of 257. All 940 frozen reports and 1,496 fixture projections
      matched the preceding build.
      [Native replay](<E:/Aletheia-build/t04-cleanup-parent-effects-20261203/qualification.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-cleanup-parent-effects-20261203/canary-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-cleanup-parent-effects-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-cleanup-parent-effects-20261203/fixture-comparison.json>)
  - [x] Preserve a scheduled dividend multiply in reciprocal division previews.
      The preview can keep an immediate register multiply scheduled between
      the reciprocal literal and the wide multiply. The retained multiply
      must produce the exact divisor recipe input and use registers separate
      from the reciprocal literal. The existing control-flow, SSA, and
      liveness checks still apply to the removed instructions.
      The isolated candidate recovers `/O2` `normalize_sample` and
      `dispatch_sample`. Both frozen sweeps reached 157 of 470 C previews
      and preserved the previous 155. Exact runtime qualification matched
      native and recompiled C on 115,106 comparisons and lifted IR on 4,096 AST
      inputs across eight functions. The remainder forms check that a changed
      subtraction factor preserves the quotient and the original arithmetic.
      The regression also checks the retained multiply and rejects aliased
      inputs, incompatible widths, alternate entries, and live outputs of
      the folded recipe. Independent review passed, and all 1,429 core
      tests passed with the permanent review cases.
      [Frozen and signed 64-bit qualification](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/qualification.json>) ·
      [Other widths and unsigned qualification](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/widths-qualification.json>) ·
      [Remainder qualification](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/remainders-qualification.json>) ·
      [Core tests](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/final-core-tests.log>) ·
      [Compiled source proof](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/compiled-source-proof.json>) ·
      [Test source comparison](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/review-source-delta.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/scheduled-reciprocal-review/REVIEW.md>) ·
      [Default audit](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-scheduled-reciprocal-20261129/matched-pdb-audit.json>)
  - [x] Use a matched PDB to resolve narrow integer returns in C previews.
      A compatible declaration can supply the missing byte or word width
      for a complete procedure. The parser checks that any public symbols
      at the procedure address agree with its CodeView name. Every reachable
      return must have a defined value in the declared accumulator lanes.
      The existing C checks still apply to definitions, inputs, side effects,
      and control flow.
      The matching-PDB sweep reached 159 of 470 C previews by recovering
      `checked_mul_u32` at both optimization levels. The default sweep
      held at 157, and both preserved every previously emitted C preview.
      Recompiled C and native execution matched on 17,192 return and
      output-word comparisons. The automatic validator attempted a null
      output pointer. Inputs with writable storage matched the original
      lift on 1,024 AST comparisons. A separate 16-bit return passed
      64 AST comparisons and native execution at both rebuild levels.
      The MSVC integration test covers signed and unsigned declared widths,
      undefined lanes, a wider declaration with a byte-sized write, and
      conflicting public-only names at the selected procedure address.
      [Native qualification](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/qualification.json>) ·
      [Mapped /Od AST inputs](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/Od-mapped-ast-validation.json>) ·
      [Mapped /O2 AST inputs](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/O2-mapped-ast-validation.json>) ·
      [Word return qualification](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/word-qualification.log>) ·
      [Public alias controls](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/public-alias.log>) ·
      [Default audit](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/matched-pdb-audit.json>) ·
      [Core tests](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/core-gate.log>) ·
      [MSVC integration test](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/msvc-regression.log>) ·
      [Compiled source proof](<D:/Aletheia-build/c-pdb-narrow-return-alias-20261129/compiled-source-proof.json>) ·
      [Independent review](<D:/Aletheia-build/claude-evidence/pdb-narrow-return-review/REVIEW.md>)
  - [x] Structure adjacent two-entry loops with a single explicit transfer.
      The AST checks the exact predecessor sets of both blocks and their
      shared exit. The original dispatch retains a goto to the second
      block and labels it `multi_entry_loop`. Both original exit tests
      run inside a loop with a constant condition.
      The C preview reads a private volatile byte on the back edge. The
      watchdog fixture distinguishes returning inputs from inputs that keep
      running and checks both entry paths under MSVC optimization.
      The MASM fixtures render one goto each, from four and three in
      the earlier AST. Ghidra 12.2 also renders one each on the same
      fixture bytes. Native execution matched the recompiled C in
      3,200 comparisons across both fixtures and rebuild levels.
      The core suite passed 1,432 tests. The separate CLR metadata oracle
      was filtered after its SDK restore stalled. Both 10,000-block
      synthetic CFGs passed on a 256 KiB stack, as did the MASM regression.
      Frozen audits recorded 157 default and 159 matched-PDB previews
      with zero C or decode regressions.
      The local Ghidra comparison counted 413 complete pairs with
      699 Aletheia gotos and 57 Ghidra gotos. The remaining 57 rows
      include partial output or an unavailable AST, so the full-corpus
      structuring acceptance is still open.
      [Fixture baseline](<D:/Aletheia-build/irreducible-ast-baseline-20261129/baseline.json>) ·
      [Fixture qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/fixture-qualification.json>) ·
      [Nonterminating paths](<D:/Aletheia-build/irreducible-ast-baseline-20261129/progress-audit/spin-qualification.json>) ·
      [Ghidra 12.2 fixture comparison](<D:/Aletheia-build/irreducible-ast-baseline-20261129/two_entry_cycle-compared.json>) ·
      [Core tests](<D:/Aletheia-build/irreducible-ast-baseline-20261129/reduction-fixed-core.log>) ·
      [MSVC regression](<D:/Aletheia-build/irreducible-ast-baseline-20261129/reduction-fixed-msvc.log>) ·
      [Default audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/default-audit.json>) ·
      [Matched-PDB audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/matched-pdb-audit.json>) ·
      [Local corpus comparison](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/out/structure-comparison-7d4a9b02051b.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/compiled-source-proof.json>) ·
      [Independent review](<D:/Aletheia-build/irreducible-ast-baseline-20261129/REVIEW.md>)
  - [x] Duplicate a short fixed stack return tail at proved direct jumps.
      The tail has a fixed positive RSP restore and a return. The AST
      keeps the original tail for its fallthrough path and copies the
      two native statements at eligible jumps. Each copy retains the
      original instruction origins and return adjustment. A shortcut
      jump with a memory check or an entry into the middle of the tail
      keeps its explicit control flow. The pass copies up to 64 statements
      per function.
      The frozen `command_weight` function went from 32 to 18 gotos in
      both AST and C. The two AST outputs matched the lifted IR on 136
      frozen inputs each. C rebuilt at `/Od` and `/O2` matched native
      results in 272 comparisons. A 40-arm fixture reached the copy cap
      at 64 statements and reduced its goto count from 81 to 49.
      The core gate passed 1,435 tests with the CLR metadata oracle
      filtered after the earlier SDK restore stall.
      The frozen audits found 157 default and 159 matched-PDB C
      previews. Six functions had fewer gotos in their C preview.
      The other five changed previews matched their native functions
      in 1,614 comparisons across both C optimization levels and
      three arena bases. The replay compared returned values, buffer
      changes, module changes, events, and floating-point state.
      On the same 413 complete comparison pairs, Aletheia's AST
      goto count went from 699 to 618. No compared function gained
      a goto or an unresolved transfer.
      [Command weight qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/command-weight-qualification.json>) ·
      [Other changed C previews](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/affected-replay/qualification.json>) ·
      [AST replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/command-weight-ast-validation.json>) ·
      [C AST replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/command-weight-c-validation.json>) ·
      [Copy cap qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/tail-cap-result.json>) ·
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/structure-delta.json>) ·
      [Default preview audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/default-audit.json>) ·
      [Matched-PDB preview audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/matched-pdb-audit.json>) ·
      [Core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/core.log>) ·
      [Independent review](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/REVIEW.md>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/b3-gate/compiled-source-proof.json>)
  - [x] Recover proved two-block post-test loops.
      Two adjacent natural-loop blocks can share a structured post-test loop
      when the latch has only the header as its predecessor. The AST keeps
      each test and its selected edge copies in machine order. An early
      exit to a distinct continuation keeps its own transfer. The C preview
      reads a private volatile byte on the back edge to preserve potentially
      nonterminating execution under MSVC optimization.
      The common-exit fixture went from three gotos to zero. The split-exit
      fixture went from three to one. Both matched native execution in 4,488
      recompiled C comparisons. Native and both C rebuilds also agreed on
      the watchdog fixture. A latch with an extra entry kept its prior
      Evidence output. The isolated core gate passed 1,437 tests with the
      CLR metadata oracle filtered after the earlier SDK restore stall.
      Across the same 413 complete frozen comparisons, Aletheia went from
      618 to 517 gotos. The audits retained 157 default and 159 matched-PDB
      C previews. All 11 changed previews matched their frozen native
      functions in 4,236 comparisons at both C rebuild levels and across
      three arena bases. The scorer tests pin the exact braced do-while
      condition and check that MSVC preprocessing retains the source tokens.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/candidate/structure-delta.json>) ·
      [Fixture qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/candidate/qualification.json>) ·
      [Frozen C replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/candidate/affected-replay/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/candidate/compiled-source-proof.json>) ·
      [Core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/candidate/core.log>) ·
      [Scorer parser and preprocessing gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/natural-loop-proposal/scorer-proposal/parser-gate/braced-test.log>)
  - [x] Structure fixed-stack equality ladders with a proved common join.
      The reducer recognizes three ordered comparisons, one explicit
      default redirect, and four single-entry arms. It preserves each
      comparison and its edge operations in the original order. A later
      probe with an alternate entry or a jump with a snapshot check
      keeps its explicit control flow.
      The frozen /Od zlibCompileFlags function went from 28 gotos to zero
      in both AST and C. Both ASTs matched lifted IR on 64 inputs each.
      The frozen native input and both C rebuilds returned 101.
      The synthetic fixtures went from seven gotos to zero. They
      preserved carry through the join, executed each expected
      selector read, and matched native output in 108 C comparisons.
      After both structuring changes the same 413 complete pairs
      contain 489 Aletheia gotos. The 470-row audits in both debug
      modes changed only zlibCompileFlags among C previews.
      [Frozen output qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/stack-ladder/zlib-qualification.json>) ·
      [Synthetic C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/stack-ladder/candidate-qualification/qualification.json>) ·
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/stack-ladder/structure-delta.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/stack-ladder/compiled-source-proof.json>) ·
      [Core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/stack-ladder/core.log>)
  - [x] Structure bounded post-test loops with private exit arms.
      The reducer proves a single-entry sequence of probes with a back
      edge and private exit arms that lead to one continuation. Each
      probe retains its original predicate and execution order. The
      exit arms and the latch redirect retain their edge copies and
      register effects on their original paths.
      The frozen /O2 inflate_table scan went from 32 gotos to 22.
      Across the same 413 complete comparisons, the total went
      from 489 to 479. The default and matched-PDB C audits kept
      157 and 159 previews respectively, with identical C projections.
      Two assembled fixtures each went from six gotos to zero.
      They matched native execution in 5,808 comparisons at /Od and
      /O2, including exact read counts and conditional edge copies.
      An additional entry into a private exit arm keeps that
      transfer explicit. The isolated core gate passed 1,441 tests.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/post-test-exit-arms/structure-delta.json>) ·
      [Memory-read qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/post-test-exit-arms/qualification.json>) ·
      [Edge-copy qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/post-test-exit-arms/ssa-fixture/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/post-test-exit-arms/compiled-source-proof.json>) ·
      [Core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/post-test-exit-arms/core.log>)
  - [x] Structure fixed-stack dispatch with explicit arm transfers.
      Three- and four-probe ladders keep their original tests in
      order. The reducer encloses uniquely owned arms and leaves
      each native jump and its edge copies available for the
      return-tail pass.
      The frozen `/Od` `command_weight` AST and C went from 18
      gotos to nine. They retained 14 return-tail copy sites and
      each matched lifted IR on all 136 frozen inputs. Its two
      C rebuilds passed 272 native comparisons. A separate
      assembled four-probe ladder passed 2,064 native comparisons
      and retained five return-tail sites. The extra-entry fixture
      kept its explicit path to the arm.
      Across the same 413 complete pairs, the total dropped from
      479 to 470 gotos. The two 470-row C audits kept 157 default
      and 159 matching-PDB previews and identified `command_weight`
      as the only changed C preview in either mode.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/structure-delta.json>) ·
      [Native C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/qualification.json>) ·
      [Frozen AST replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/ast-replay.log>) ·
      [Matching-PDB qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/pdb-projection-qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/compiled-source-proof.json>) ·
      [Core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-stack-ladders/core.log>)
  - [x] Structure adjacent fixed-stack comparisons that share an arm.
      The reducer checks the raw predecessor set before reusing the
      short-circuit fold. A hit on the first comparison skips the
      second stack read. The original branch edges and the arm's
      jump into the epilogue retain their native identities.
      In the frozen `/Od` `command_weight` AST and C, the shared
      arm reduces nine gotos to five and retains 14 return-tail
      copy sites. Both AST dialects matched lifted IR on all 136
      frozen inputs, and both C builds matched native execution.
      Assembled fixtures tested the repeated pair at the beginning
      and end of a four-probe ladder. Together with the frozen
      case, the C rebuilds passed 4,400 comparisons. The focused
      regressions also verify stack read counts and alternate entry.
      The total across 413 complete corpus comparisons dropped
      from 470 to 466. `command_weight` was the only changed C preview
      in either 470-row audit.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/structure-delta.json>) ·
      [Native C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/qualification.json>) ·
      [Frozen AST replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/ast-replay.log>) ·
      [Matching-PDB qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/pdb-projection-qualification.json>) ·
      [Scorer checks](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/scorer-probe.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/shared-core.log>) ·
      [Pinned .NET oracle](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-arm-stack-ladders/shared-clr-oracle.log>)
  - [x] Enclose nested fixed-stack dispatch with a proved common exit.
      An inner ladder can serve as a case only when its original
      transfers all jump to the same continuation. An outer probe
      must own that region's entry. A default that reaches the
      continuation by falling through remains on its original path.
      The matcher checks ownership before scanning a default body
      and uses the inner proof without revisiting its blocks.
      The frozen `/Od` `command_weight` AST and C went from five
      gotos to zero. Both ASTs matched lifted IR on all 136 frozen
      inputs. The two native fixture outputs and the frozen function
      passed 12,812 C comparisons, including a fixture with an
      external entry into an inner arm. The synthetic positive
      retained seven return-tail sites and the frozen function
      retained 14. Across 413 complete comparisons, the total
      dropped from 466 to 461. `command_weight` was the only changed
      C preview in either 470-row audit.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/structure-delta.json>) ·
      [Native C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/qualification.json>) ·
      [Frozen AST replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/ast-replay.log>) ·
      [Matching-PDB qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/pdb-projection-qualification.json>) ·
      [Scorer checks](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/scorer-probe.log>) ·
      [Native irreducible fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/irreducible-msvc.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-stack-ladders/shared-core.log>)
  - [x] Structure forward jumps to a long shared epilogue.
      The native CFG and active AST both have to exclude entries
      into the enclosed prefix from the suffix. An exact direct jump
      outside any existing loop or switch becomes a break with its
      original source location. Snapshot reads keep their original
      jumps. The epilogue stays in one place, and the short-tail copy
      limits still apply.
      A native fixture dropped from five gotos to three. A second
      fixture with a suffix entry into the prefix kept all seven.
      Evidence and C each matched lifted IR on 128 inputs per
      fixture. MSVC rebuilds at `/Od` and `/O2` matched 10,952 native
      results. The frozen comparison changed 5 functions and went
      from 461 to 446 gotos across 413 complete pairs. Both 470-row
      audits preserved every C preview.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/structure-delta.json>) ·
      [Native C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/qualification.json>) ·
      [Scorer checks](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/scorer-probe.log>) ·
      [Native irreducible fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/irreducible-msvc.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/common-exit-region/shared-core.log>)
  - [x] Recover rotated pre-test loops with a private conditional arm.
      Entry starts at the test and later iterations run the update
      after the body. The original body predicate can skip a block
      that falls into the latch or breaks to the continuation.
      The CFG must prove private entries to the arm and latch.
      Both rotated loop paths preserve jumps with snapshot reads.
      The two matching native fixtures render zero gotos. A third
      with an alternate entry keeps all six. Evidence and C matched
      lifted IR on 128 inputs per fixture. MSVC builds at `/Od` and
      `/O2` matched 16,720 native results. The frozen comparison removed
      21 gotos from 6 functions, moving from 446 to 425
      across 413 complete pairs. Two functions kept a single
      epilogue where the previous version copied it. Both 470-row
      audits preserved every C preview. Default AST replay on the
      six frozen rows hit the same modeled memory or call limits
      as the baseline.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/structure-delta.json>) ·
      [Frozen AST replay limits](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/frozen-ast-smoke.json>) ·
      [Native C qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/qualification.json>) ·
      [Scorer checks for optional arm](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/rotated_optional_body-scorer-probe.log>) ·
      [Scorer checks for early exit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/rotated_early_exit-scorer-probe.log>) ·
      [Native irreducible fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/irreducible-msvc.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-conditional-body/shared-core.log>)
  - [x] Structure conditional jumps to shared returning continuations.
      The exact native branch and selected edge must match the
      original predicate, including through one logical inversion.
      The conditional expression and its edge copies stay in place.
      The continuation may do work and branch through forward
      blocks, provided every successor path ends at a native return.
      The native CFG and the active AST still have to exclude jumps
      from the suffix into the enclosed prefix.
      The frozen comparison dropped from 425 to 377 gotos across
      413 complete pairs, with reductions in 18 complete functions.
      One partial row shed two gotos and stayed partial. The only
      changed C preview in either audit was `inflatePrime` `/O2`.
      Its rebuilt C matched returns and memory effects on the 20
      frozen inputs at two compiler levels and three allocation
      bases. The two native fixtures matched 10,952 comparisons.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/structure-delta.json>) ·
      [Native fixture qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/qualification.json>) ·
      [Frozen C replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/affected-replay/provenance-check.json>) ·
      [Frozen control origins](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/frozen-jump-origins.json>) ·
      [Native integration checks](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/ir-msvc.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-failure-edges/shared-core.log>)
  - [x] Close proved jump-table defaults in Evidence.
      Evidence and C share the native bounds and table-address proof.
      Evidence retains the guard's real default edge, table reads, and
      live setup effects. Runtime validation still checks the selector,
      remap, and actual target. The native fixture covered 37 selectors
      and matched lifted IR on 128 inputs. Alternate-entry and forged
      target controls preserve the unresolved fallback or runtime fault.
      The frozen comparison removed 16 synthetic defaults, completing
      14 more rows and taking complete pairs from 413 to 427. The
      original 413 kept 377 gotos. The added rows already contained
      1,292 gotos. Both C preview audits preserved the C outputs.
      [Coverage delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/coverage-delta.json>) ·
      [Win64 coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/coverage-map.md>) ·
      [Native table fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-defaults/shared-core.log>)
  - [x] Group identical jump-table case transfers in Evidence.
      Exact singleton case indices keep their original native
      targets, transfer origins, and fallback reasons. Labels that
      share an identical direct branch render together. The
      evaluator reaches that same branch without adding a step per
      alias. Ordinary fallthrough keeps its original step budget.
      The native fixture covered 37 selectors and matched lifted
      IR on 128 inputs, and the unit fixture compares the exact
      runtime step count before and after grouping. The MSVC remap
      fixture checks the shared default aliases and native outcomes.
      The frozen comparison went from 1669 to 690 gotos over
      the same 427 complete pairs, with reductions in 8 functions.
      The audit matched every grouped index to its prior transfer.
      Both C preview audits
      preserved every C output.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-aliases/structure-delta.json>) ·
      [Native table fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-aliases/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-aliases/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-aliases/core.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/evidence-table-aliases/shared-core.log>)
  - [x] Structure single-entry loops with a shared direct-jump latch.
      Verify the native region and active AST labels before replacing
      a plain jump to the empty latch with `continue` or a jump to
      the following region with `break`. Alternate entries,
      latch effects, and control transfers across nested scopes
      keep their explicit behavior. A native fixture with a distinct
      second exit passed 2,738 comparisons against its emitted C
      rebuilt at /Od and /O2. In the frozen corpus, `inflateBack`
      /Od went from 136 to 105 gotos, and the same 427 complete pairs
      went from 690 to 659. Both symbol-mode audits preserved
      every C preview.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/physical-latch-loop/structure-delta.json>) ·
      [Native loop fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/physical-latch-loop/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/physical-latch-loop/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/physical-latch-loop/core-final.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/physical-latch-loop/shared-core.log>)
  - [x] Recover direct resumes through pure pre-test loop latches.
      The native latch jumps directly to its header. Its AST entry
      label precedes the jump with no intervening effects. A direct
      jump to that label can render as `continue` in the owning loop.
      Tests keep effects, snapshot-bearing jumps, and distinct exits
      on their original paths. `run_stack_machine` /Od went from 22
      to 14 gotos, and the same 427 complete pairs went from 659
      to 648 across three functions. `run_stack_machine` was the
      only changed C preview in either symbol mode. It matched all
      336 frozen native comparisons at three arena bases and both C optimization
      levels. The two-argument MASM fixture matched 2,738 comparisons.
      [Corpus structuring delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/structure-delta.json>) ·
      [Frozen native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/affected-replay-final/provenance-check.json>) ·
      [Native loop fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/compiled-source-proof.json>) ·
      [Isolated core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/core-final.log>) ·
      [Shared core gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/shared-core.log>)
  - [x] Keep proved Win64 import thunks outside the caller's lift.
      The caller's direct jump uses the thunk's exact IAT operand.
      The disassembly retains both machine instructions. Writable
      code, non-import slots, alternate entries, and unresolved
      incoming flow preserve their original lift. The absolute slot
      remains visible even when an Evidence fallback used a synthetic
      return for frame analysis. Across all 470 ordinary rows,
      out-of-range lifted instruction rows fell from 20 to 13.
      [Import ownership audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/native-ownership/ownership-delta.json>) ·
      [CLI regression](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/native-ownership/cli-test-final.log>)
  - [x] Qualify Win64 CRT calls and emitted loop resumes.
      Add the pinned `malloc` and `memmove` signatures and verify
      the VCRuntime header digest. Six previously refused rows
      matched all 228 frozen cases in each symbol mode after
      recompiling at both optimization levels. Existing C previews
      stayed identical, and the complete structural comparison rose
      to 432 of 470. The scorer accepts `continue;` inside `while`
      and `do` bodies. It now validates all 56 `run_stack_machine`
      /Od cases in both symbol modes.
      [Catalog and scorer verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/verification.json>) ·
      [Native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/native-replay-qualified.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/compiled-source-proof.json>) ·
      [Isolated library gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/core-corpus.log>) ·
      [Shared library gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/shared-core-corpus.log>)
  - [x] Structure guarded table cases with one shared default.
      Prove each forward-only case owns its native blocks. The
      guard's default and explicit table aliases share the
      original continuation. Preserve case read order and allow
      forward exits that bypass default initialization, including
      direct jumps to the shared stack epilogue. The frozen
      month parser fell from 23 to 13 gotos at /Od and from 24
      to 8 at /O2 in Evidence. Its C fell from 33 to 13 and 34
      to 8. The /Od character classifier fell from 13 to 6 in
      Evidence. Across the same 432 complete structural pairs,
      total Evidence gotos fell from 648 to 615. Both audits
      found exactly these three C changes among all 470 rows.
      The scorer validated 66 frozen cases per month-parser
      build and 56 for the character classifier, in both symbol
      modes and at both C rebuild levels. The two month-parser
      outputs also matched 48,796 guard-page comparisons,
      including 72 expected read faults.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/coverage-map.json>) ·
      [Month parser delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/month-switch-delta.json>) ·
      [Guard-page replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/guard-page-replay.json>) ·
      [Frozen scorer](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/oracle.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/compiled-source-proof.json>) ·
      [Shared library gate](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-switch-epilogue/core-corpus.log>)
  - [x] Recover Win64 loops with the update laid out before the test.
      Prove that the first entry skips the update and that the
      loop owns every interior entry. Recover inner switches and
      loops before moving the update into the loop condition.
      Both fallthrough and continue execute the update before
      the next test. C uses sequenced comma expressions. The
      scorer accepts the exact progress expression after those
      updates in a braced do loop.
      The 432 complete comparison pairs fell from 615 to 522
      gotos, with improvements in 17 rows. The /Od JSMN parser
      fell from 39 to 10. Its native, IR, and AST runs agreed on
      396 whitespace and first-NUL cases, with 4,170 recorded
      table dispatches. The two changed frozen C outputs matched
      all 56 character-classifier cases and all 53 mode-parser
      cases in both symbol modes and at both rebuild levels.
      The separate rotated-loop fixture passed 1,290 native
      comparisons across /Od and /O2 recompiles.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-region/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-region/coverage-map.json>) ·
      [JSMN native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-region/jsmn-replay.log>) ·
      [Frozen scorer](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-region/oracle-final.log>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/rotated-region/compiled-source-proof.json>)
  - [x] Recover shared outer-loop exits from nested Win64 scopes.
      A direct jump from a nested loop or switch can name the
      outer loop when the existing region proof puts its target
      immediately after that loop. Snapshot reads and distinct
      exits retain their original transfers. Portable C uses a
      forward jump to the loop's continuation.
      The /Od inflateBack output fell from 104 to 96 Evidence
      gotos. All eight rewritten transfers still reach the same
      native continuation, and the lowered IR stayed identical.
      The 432 complete pairs fell from 522 to 514 gotos. Both
      470-row symbol-mode audits preserved every C preview.
      The nested-exit fixture matched 1,950 native comparisons
      across both C rebuild levels.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/named-loop-exit/verification.json>) ·
      [Verified inflateBack exits](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/named-loop-exit/inflateBack-exits.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/named-loop-exit/coverage-map.json>) ·
      [Native fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/named-loop-exit/probe-qualification.json>) ·
      [Compiled source proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/named-loop-exit/compiled-source-proof.json>)
  - [x] Recover post-test loops split around an exit corridor.
      The reduction checks the native loop's entry, latch, and exit
      edges before bringing its cold blocks inside the loop. Transfers
      to the latch run the original effects before testing the condition.
      In /O2 ini_parse_stream, all eight recovered continues still reach
      the reader callback and loop test. The independent epilogue entry
      and lowered IR are unchanged. This row fell from 17 to 8 Evidence
      gotos, and the same 432 complete pairs fell from 514 to 505.
      Portable C sequences the latch effects before the condition.
      The split-loop fixture matched 2,112 native comparisons across
      both C rebuild levels. The /O2 scan_frame gain passed all 49
      frozen cases with and without matching PDBs at both C rebuild
      levels. Existing C previews stayed identical across both audits.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/sparse-post-test/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/sparse-post-test/coverage-map.json>) ·
      [Reader and epilogue proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/sparse-post-test/ini-loop-proof.json>) ·
      [Frozen scorer](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/sparse-post-test/scan-frame-replay.log>) ·
      [Compiled scorer proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/sparse-post-test/score-compiled-source-proof.json>)
  - [x] Recover shared continuations before effectful loop tails.
      A single-pass block ends at the original tail. Only resolved
      jumps to its leading label become breaks, and other transfers
      retain their destinations. The reduction refuses to enclose the
      prefix when the tail can re-enter its interior.
      In /O2 inflate_fast, five breaks reach the same tail and the
      outer loop owns the original back edge. The lowered IR stayed
      identical and Evidence gotos fell from 26 to 20. The same 432
      complete pairs fell from 505 to 499. Both 470-row symbol-mode
      audits preserved existing C previews, and the standalone fixture
      matched 2,112 native comparisons at both C rebuild levels.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-loop-tail/verification.json>) ·
      [Verified tail and back edge](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-loop-tail/inflate-fast-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-loop-tail/coverage-map.json>) ·
      [Native fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-loop-tail/probe-qualification.json>)
  - [x] Recover local forward joins inside structured statement lists.
      A single-pass block replaces repeated direct transfers to the
      same following statement. Entries into the new block must use its
      leading label, and existing loop and switch transfers keep their
      lexical owners. Transfers whose edges carry snapshot reads stay
      explicit.
      The reduction removed 43 Evidence gotos across 12 frozen rows.
      Each replacement reaches the original continuation with the same
      lowered IR. The same 432 complete pairs fell from 499 to 463
      gotos, including 10 to 0 in /Od decode_hex and 12 to 7 in
      /O2 musl_memmem. Both audits held C eligibility and identified
      /Od saturating_add_i32 as the sole changed C output. That
      function matched all 112 frozen cases at both C rebuild levels
      with and without matching PDBs.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/local-forward-joins/verification.json>) ·
      [Verified continuations](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/local-forward-joins/forward-edge-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/local-forward-joins/coverage-map.json>) ·
      [Native fixture](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/local-forward-joins/probe-qualification.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/local-forward-joins/frozen-replay.log>)
  - [x] Recover compound exits and preserve enclosing loop breaks.
      Short-circuit tests keep their order and effects. The reduction
      checks that every branch capable of ending the selected test
      reaches the same native target. A break that crosses the new
      block names its original loop, which supplies the same exit
      in Evidence and portable C.
      The frozen audit verified 39 fewer gotos on 14 rows, including
      21 compound edges, and confirmed the owners of 16 existing
      breaks. The same 432 complete pairs fell from 463 to 427 gotos.
      Two recompiled fixtures matched 7,872 native comparisons across
      /Od and /O2. Both audits held C eligibility. The three changed
      C outputs, month_from_abbrev, musl_strncmp, and inflatePrime,
      matched all 198 frozen inputs at both rebuild levels with
      and without matching PDBs.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compound-forward-joins/verification.json>) ·
      [Verified destinations and owners](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compound-forward-joins/forward-edge-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compound-forward-joins/coverage-map.json>) ·
      [Native fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compound-forward-joins/probe-qualification.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compound-forward-joins/frozen-replay.log>)
  - [x] Recover single-entry conditional arms after structuring the surrounding flow.
      A forward branch can enclose its fallthrough statements when the native
      condition proves the destination, the arm falls through to that join,
      and no outside jump enters it. The pass preserves side exits, branch
      source locations, and enclosing loop and switch targets.
      Evidence gotos across the same 432 complete frozen comparisons fell
      from 427 to 413. Twelve rows improved and none gained gotos. Both
      symbol modes retained their C preview counts of 164 and 166.
      The single-entry and alternate-entry fixtures matched native behavior
      in 784 comparisons across /Od and /O2. Both changed frozen C outputs,
      map_next_ and inflatePrime, matched all 106 inputs in each symbol mode
      at both C rebuild levels. The core and corpus libraries passed all
      1,566 tests they ran.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/conditional-arms-final/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/conditional-arms-final/coverage-map.json>) ·
      [Verified source edges](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/conditional-arms-final/edge-delta.json>) ·
      [Native fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/conditional-arms-final/probe-qualification.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/conditional-arms-final/frozen-replay.log>)
  - [x] Recover shared exits after proving the remaining jump-table defaults.
      Evidence retries the forward-join proof after the table guard and setup
      prove the synthetic default unreachable. Other unresolved transfers
      still prevent the retry. Direct and conditional edges retain their
      original source locations and continuation, including the loop latch.
      The same 432 complete frozen comparisons fell from 413 to 392 gotos.
      All 21 removed edges reached their original continuation. Four rows
      improved and none gained gotos. The no-PDB and matching-PDB audits
      retained the same 164 and 166 C outputs, respectively, including their
      source, AST, and tokens. The two-table fixture preserves the original
      paths through both tables and keeps the jumps when only one default
      can be proved. The loop-switch MASM test matched 104 returns and case
      traces, and both irreducible MASM fixtures passed.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/case-exit-regions/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/case-exit-regions/coverage-map.json>) ·
      [Original continuations](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/case-exit-regions/forward-edge-proof.json>)
  - [x] Preserve outer-loop continues when sharing forward exits.
      The shared-exit pass names any while or do-while loop whose continue
      would otherwise be caught by the new region. Evidence identifies that
      loop explicitly. C jumps to the original header or to the original
      latch effects and test. Existing edge copies remain on their paths.
      Six edges kept their original destinations and four continues kept
      their original owners. The same 432 complete frozen comparisons fell
      from 392 to 386 gotos. Two rows improved and none gained gotos.
      Both symbol-mode audits retained the same C source, AST, tokens, and
      preview counts of 164 and 166. Strict C17 rebuilds of both standalone
      fixtures matched native behavior in 2,304 comparisons across /Od and
      /O2, including 384 comparisons that use the outer-loop continue.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/outer-loop-resume/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/outer-loop-resume/coverage-map.json>) ·
      [Transfer ownership](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/outer-loop-resume/forward-edge-proof.json>) ·
      [Portable fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/outer-loop-resume/probe-qualification.json>)
  - [x] Recover loops from multiple backward edges to a shared header.
      The pass checks the native targets and each incoming edge to the
      region. External transfers to the header still enter before the
      new loop. Back edges become continues, ordinary fallthrough leaves
      the loop, and breaks keep their original enclosing owners. Explicit
      jumps still represent the independently entered loop fixture.
      The same 432 complete frozen comparisons fell from 386 to 335
      gotos. The audit verified 51 back edges, 25 loops and their
      fallthroughs, and nine enclosing breaks. inflateBack fell from
      88 to 40 and scan_frame from 3 to 0. Both symbol modes reproduced
      the prior portable C outputs exactly. Three strict C17 fixtures matched native
      execution in 3,120 comparisons at /Od and /O2, including 1,536
      alternate-entry comparisons.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/backward-joins/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/backward-joins/coverage-map.json>) ·
      [Back edges and fallthroughs](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/backward-joins/backward-edge-proof.json>) ·
      [Portable fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/backward-joins/probe-qualification.json>)
  - [x] Recover paired forward branches that rejoin after both arms.
      The pass verifies the conditional target and the native jump over the
      second arm. Both arms must be closed to other entries. The original
      predicate, side exits, and continuation keep their paths and origins.
      Five frozen rows lost two Evidence gotos each, including `mix_with_calls`
      from two to zero. The same 432 complete comparisons fell from 335 to
      327 gotos, with no row gaining gotos. The two 470-row symbol-mode audits
      reproduced existing C exactly. The four standalone Win64 fixtures
      matched native execution in 3,792 comparisons across `/Od` and `/O2`,
      including the case where an independent entry keeps both jumps.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/paired-forward-arms/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/paired-forward-arms/coverage-map.json>) ·
      [Control path audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/paired-forward-arms/paired-edge-proof.json>) ·
      [Portable fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/paired-forward-arms/probe-qualification.json>)
  - [x] Structure closed conditional arms that end in nested guards or exits.
      Arms ending in `if`, `return`, `break`, or `continue` can now use the
      original predicate inverted at the same source location. Arms with an
      independent entry and explicit multi-entry loop edges retain fallback.
      The edge audit checked 57 branches and 211 enclosing loop or switch
      destinations. Across all paired renderings, 39 rows improved and
      none gained gotos. The same 432 complete pairs fell from 327 to 274.
      Four C outputs changed in each symbol mode, and the C preview counts
      stayed at 164 and 166. Three changed functions matched every frozen
      case at both C rebuild levels in both symbol modes. `crc32_combine_op`
      matched all 47 available cases across the three arena layouts. Its
      zero-polynomial case `b007` still times out in the native oracle.
      Four standalone fixtures matched native execution in 2,848 comparisons.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-conditional-arms/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-conditional-arms/coverage-map.json>) ·
      [Control path audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-conditional-arms/conditional-edge-proof.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-conditional-arms/frozen-output-proof.json>)
  - [x] Move terminal table targets into their Evidence switch cases.
      The dispatch must be the sole native predecessor of the case entry.
      The moved body keeps its order, terminal transfer, and source mapping.
      Shared entries retain their jump, and aliases select the same body
      at the same step budget. Breaks that would otherwise bind to the
      switch explicitly name their original loop.
      Six frozen rows lost 30 table gotos. The audit checked 29 alias
      selectors and six explicitly preserved enclosing-loop destinations.
      The same 432 complete pairs fell from 274 to 244 gotos. All 470 rows
      in each symbol mode reproduced the prior C output exactly. Three
      standalone fixtures matched native execution in 1,120 comparisons
      across `/Od` and `/O2`.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/table-case-bodies/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/table-case-bodies/coverage-map.json>) ·
      [Case and loop audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/table-case-bodies/table-case-proof.json>) ·
      [Portable fixtures](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/table-case-bodies/probe-qualification.json>)
  - [x] Recover loops from single terminal back edges.
      A terminal conditional back edge becomes a `do...while` using the
      original predicate. A terminal unconditional back edge closes a
      `while` loop. Independently entered interiors retain explicit control
      flow. The audit checked 18 removed edges and 39 existing transfer
      bindings across 14 frozen rows. The same 432 complete pairs improved
      from 244 to 227 gotos.
      Both symbol modes kept their 164 and 166 C previews. The changed
      `musl_strncmp` passed all 112 frozen cases at both C rebuild levels.
      The changed `crc32_combine_op` matched the 47 available cases across
      three arena layouts. The zero-polynomial case `b007` retains its native
      oracle timeout. Three standalone fixtures matched 2,752 native
      comparisons. The independent-entry control used the scorer's `/W3`
      setting. `/W4 /WX` flags its existing conditional edge assignments.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-back-edges/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-back-edges/coverage-map.json>) ·
      [Loop audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-back-edges/terminal-loop-proof.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-back-edges/frozen-output-proof.json>)
  - [x] Structure forward exits from nested guards in closed regions.
      A forward jump from inside a nested arm becomes a break from a
      one-pass scope. The reducer proves that the target starts the sibling
      after that scope and that no external edge enters its interior. Named
      breaks preserve the destination when a loop or switch encloses the jump.
      The audit checked 108 exact destinations and 115 existing transfer
      bindings. Across the same 432 complete pairs, Aletheia's goto total
      fell from 227 to 123. Ghidra reports 90. No frozen rendering gained
      a goto. The 38 incomplete rows include 25 with unresolved transfers,
      12 with instructions beyond their frozen chunks, and one without an
      AST. T04-M8 remains open.
      The exact emitted C passed 1,547 frozen cases without PDBs and 1,639
      with matching PDBs at both rebuild levels. The CRC body also matched
      all 47 available cases in three arena layouts per symbol mode. Case
      `b007` still times out in the native oracle. The identical
      `inflateSyncPoint` C body validated with a matching PDB, which lets
      the scorer verify its local callee. Three strict MSVC fixtures
      matched 2,176 comparisons. One of those fixtures gains a C goto
      when the renderer lowers a named break.
      [Qualification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-early-exits/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-early-exits/coverage-map.json>) ·
      [Incomplete renderings](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-early-exits/incomplete-renderings.json>) ·
      [Frozen replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-early-exits/frozen-output-proof.json>)
  - [x] Lift register `BT` and project proved carry branches.
      The IR selects the bit modulo the operand width, writes CF, and
      preserves the source register. Evidence uses a typed effect.
      Portable C folds the test into an adjacent carry branch when the
      instruction is its sole predecessor. Memory bit strings still use
      the unsupported-instruction path.
      The frozen audit found four lifted sites. Complete paired renderings
      increased from 432 to 435. Aletheia reports 123 gotos on these pairs
      and Ghidra reports 90. Across all 469 pairs with renderings,
      Aletheia's total fell from 268 to 247. Of the 35 incomplete rows,
      21 have unresolved transfers, 13 extend beyond their frozen
      function boundaries, and one has no AST.
      `header_bits_check` gained C and passed all 44 frozen cases in both
      symbol modes at both rebuild levels. Four strict MSVC fixtures
      matched 5,136 native-to-C comparisons, including an immediate
      offset outside the register width and a base that also serves as
      the bit index.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/register-bt/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/register-bt/coverage-map.json>) ·
      [Changed sites](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/register-bt/site-delta.json>) ·
      [Incomplete renderings](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/register-bt/incomplete-renderings.json>)
  - [x] Lift Win64 `REP MOVSB` and `REP STOSB` as ordered byte effects.
      The IR and Evidence evaluators model both directions, advance the
      string registers after each successful byte, and budget the total
      repeated work. A zero count needs neither a direction nor an
      address. A nonzero count requires a known direction from the
      model input or a reaching `CLD` or `STD`. The Evidence dialect
      renders these operations directly. Portable C projection for
      repeated strings remains part of T04-M15.
      The frozen audit lifted five copies and three fills. Complete
      paired renderings increased from 435 to 442. Across the same 469
      rendered pairs, Aletheia's goto total fell from 247 to 231.
      Across the 442 complete pairs, Aletheia reports 127 gotos and
      Ghidra reports 91. Of the 28 incomplete rows, 14 have unresolved
      transfers, 13 extend beyond their frozen boundaries, and one
      has no AST. T04-M8 remains open.
      The IR and Evidence outputs matched 144 native MASM cases,
      including overlapping moves, fills, and zero counts.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repeat-byte/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repeat-byte/coverage-map.json>) ·
      [Changed sites](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repeat-byte/site-delta.json>) ·
      [Incomplete renderings](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repeat-byte/incomplete-renderings.json>)
  - [x] Lift the legacy packed-integer operations used by the frozen Win64 reductions.
      IR and Evidence model `PADDD`, `PMULLD`, `PMINSD`, `PMAXSD`, and
      `PSRLDQ` on XMM registers, including aligned memory sources for
      the arithmetic operations. Evaluation preserves the upper vector
      state, tracks which result bits are known, and guards the full
      memory operand before writing the destination. Portable SIMD
      projection remains part of T04-M16.
      The audit lifted all 23 sites in `sum_of_squares` and
      `array_min_max`. Complete pairs increased from 442 to 444. Across
      the same 469 rendered pairs, Aletheia's goto total fell from 231
      to 222. Across the 444 complete pairs, Aletheia reports 127 gotos
      and Ghidra reports 93. T04-M8 remains open.
      The evaluators matched 1,024 native MASM cases and 558 replays
      of the frozen exports, including 252 packed-path executions.
      The frozen replays checked the scalar and packed paths at three
      input alignments. The test harness controlled the ISA selector
      in its private DLL mapping and restored it after replay.
      Of the 26 incomplete rows, 12 have unresolved transfers, 13
      extend beyond their frozen boundaries, and one has no AST.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/packed-dword/verification.json>) ·
      [Frozen native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/packed-dword/frozen-native-replay.json>) ·
      [Changed sites](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/packed-dword/site-delta.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/packed-dword/coverage-map.json>)
  - [x] Lift `BSF` into Win64 IR and Evidence for 16-, 32-, and 64-bit
      register and memory forms. The evaluator preserves defined ZF and
      invalidates the affected destination bits on zero. On nonzero
      input it returns the lowest set bit index with the architectural
      write width. Portable C projection remains open.
      The frozen sweep verified all six sites in `musl___qsort_r`.
      No lifted instruction used `Unknown` across the 470 rows.
      That function's Evidence rendering became complete and its goto
      count fell from 29 to 11. Complete pairs increased from 444 to 445.
      Across the same 469 rendered pairs, Aletheia's goto total fell
      from 222 to 204 and Ghidra reports 211. Across the 445 complete
      pairs, Aletheia reports 138 and Ghidra reports 102.
      The evaluators matched 476 native MASM comparisons, including
      every bit position, guarded zero inputs, and destination/source
      aliasing. Neither C preview mode changed.
      Of the 25 incomplete rows, 11 have unresolved transfers, 13
      extend beyond their frozen chunks, and one has no AST.
      T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/bsf/verification.json>) ·
      [Changed sites](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/bsf/site-delta.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/bsf/coverage-map.json>) ·
      [Indirect transfer inventory](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/bsf/indirect-transfer-inventory.json>)
  - [x] Recover guarded Win64 remap tables with loop-invariant bases.
      The unsigned dword bound also proves the full index when the
      compare's sole predecessor sign-extends into that register.
      The bounded base proof checks incoming paths across back-edges.
      The tests reject a partial base write on a case path, an unproved
      wide selector, and a signed guard. Mixed switches share identical
      adjacent jumps while preserving the other case bodies and their
      fallthrough order.
      The frozen `/O2` functions `count_char_classes` (117 entries) and
      `parse_mode_flags` (121 entries) now have complete Evidence
      control flow. All 238 cases were checked against both tables
      in the DLL. All 109 native, IR, and AST comparisons
      matched, including 6,123 table dispatches. The second function
      renders six gotos after grouping its repeated jumps.
      Complete pairs increased from 445 to 447 of 470. The 469 rendered
      pairs have 205 Aletheia gotos and 211 Ghidra gotos. The 447
      complete pairs have 144 Aletheia gotos and 105 Ghidra gotos.
      Of the 23 incomplete rows, nine have 10 unresolved indirect
      transfers, 13 extend beyond frozen chunks, and one has no AST.
      The C renderer still reports unsupported projection or join
      structure for the two functions. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/mixed-guarded-loop-tables/verification.json>) ·
      [Frozen native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/mixed-guarded-loop-tables/frozen-native-replay.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/mixed-guarded-loop-tables/coverage-map.json>) ·
      [Indirect transfer inventory](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/mixed-guarded-loop-tables/indirect-transfer-inventory.json>)
  - [x] Recover Win64 tables guarded by byte and word comparisons.
      Require a reaching full-register zero-extension from a source
      at most as wide as the guard. Reuse the bounded predecessor proof
      for both table bases and selectors. The tests reject a wider
      source, a clobber, a signed guard, and a back-edge that bypasses
      the zero-extension.
      Frozen `run_stack_machine` at `/O2` now has nine verified jump
      targets and no unresolved transfer. All 56 frozen inputs and
      all 256 first-opcode values matched native results, stack bytes,
      and IR versus AST traces across 169 table dispatches.
      Complete pairs increased from 447 to 448 of 470. The recovered
      error paths bring the 469-pair goto total from 205 to 217,
      compared with Ghidra's 211. On the 448 complete pairs the totals
      are 160 and 105. A replay-checked AST prototype reduced the
      function's 16 gotos to 10 by sharing the epilogue. That
      transformation still needs production integration.
      Of the 22 incomplete rows, eight have nine unresolved indirect
      transfers, 13 extend beyond frozen chunks, and one has no AST.
      The recovered function still has a partial-frame C refusal.
      T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/narrow-guarded-loop-tables/verification.json>) ·
      [Frozen native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/narrow-guarded-loop-tables/frozen-native-replay.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/narrow-guarded-loop-tables/coverage-map.json>) ·
      [Epilogue prototype](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/narrow-guarded-loop-tables/epilogue-layout-prototype-proof.json>)
  - [x] Structure a shared Win64 restore placed before result stubs.
      Move the single-entry restore after the trailing immediate-result
      stubs. A labelled exit preserves normal fallthrough and reaches
      the same restore from nested branches. The pass checks the native
      jump origins, keeps the restore operations in order, and declines
      a restore with another entry.
      The production Evidence renderer reduced `run_stack_machine`
      from 16 gotos to 10. Its 312 native comparisons passed across 169
      table dispatches. The two assembled controls each passed 17
      inputs. The single-entry control went from four gotos to two,
      and the split-entry control still has six.
      Across 469 paired renderings, Aletheia went from 217 gotos to
      211, matching Ghidra. The 448 complete pairs have 154 Aletheia
      gotos and 105 Ghidra gotos. The 22 incomplete rows still leave
      the full-corpus verdict open. C preview coverage is 165 rows
      by default and 167 with matching PDBs.
      Each of the 13 function-boundary gaps starts with one outward
      direct jump. Ten target addresses have independent PE entry
      evidence. Matching PDBs bound all 13 function bodies, with
      11 transfers still unresolved. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-epilogue/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-epilogue/coverage-map.json>) ·
      [Boundary transfers](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-epilogue/boundary-transfers.json>) ·
      [Matching-PDB boundary probe](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-epilogue/boundary-matched-pdb.json>)
  - [x] Scope a direct Win64 tail whose callee has an exact PE unwind range.
      The AST path independently decodes the bounded callee before separating
      it from the caller. It keeps every alternate caller edge, verifies
      disjoint instruction ownership, and requires a closed integer callee
      proof, restored RSP, and an intact caller return slot.
      The assembled forwarding control went from four lifted instructions
      to two and rendered the jump as a typed tail call. MSVC recompilation
      agreed with the native control on 54 cases at `/Od` and `/O2`.
      Controls retain the original traversal for alternate entry, unbalanced
      stack, return-slot writes, an unbounded store, and an interior target.
      The 470 frozen identities retained their structural and C results.
      Four remaining boundary rows lack an exact runtime range for the target.
      Three targets have edges beyond the primary range and four contain
      ordinary calls. The two `XXH64_finalize` callers still need the
      callee and frame effect proof. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-closed-tail-scope/verification.json>) ·
      [Native and recompiled C](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-closed-tail-scope/native-controls.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-closed-tail-scope/coverage-map.json>) ·
      [Remaining boundary facts](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-closed-tail-scope/remaining-boundaries.json>)
  - [x] Report an exact PE tail destination while its effects remain open.
      Evidence keeps the direct jump as a terminal transfer and reports an
      unknown result until a callee effect proof is available. A settled
      stack flow and disjoint stores can establish the caller boundary even
      when an address in the body leaves the frame report partial.
      The frozen `/O2` cases for `musl_bzero`, `XXH64`, and `XXH64_digest`
      recovered their boundaries. The scoped lift excludes the independently
      decoded callee instructions. Structurally complete pairs
      increased from 448 to 451 of 470. Both C audits retained all previews.
      Ten rows still extend outside their frozen chunks. Four targets lack an
      exact runtime range, three leave their primary range, and three contain
      ordinary calls. The unwind records link the outlying blocks for
      `crc32_combine_gen64` and `inflateInit_` to their callee's primary range.
      T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-transfers-balanced/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-transfers-balanced/coverage-map.json>) ·
      [Remaining boundaries](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-transfers-balanced/remaining-boundaries.json>) ·
      [Chained unwind records](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-transfers-balanced/chained-range-inventory.json>)
  - [x] Recover a tail callee split across chained PE unwind ranges.
      Independently decode the primary range and each reached fragment with a
      validated chain to that primary. The scope excludes gaps between
      fragments. Controls cover a wrong parent, a separate primary, an
      alternate entry, and an instruction that straddles a range boundary.
      Accept zero-offset save actions that are already in effect at entry
      to an MSVC chained fragment.
      The frozen `/O2` lifts for `crc32_combine_gen64` and `inflateInit_`
      shrank from 42 to 2 and from 120 to 4 instructions, respectively.
      Structurally complete pairs increased from 451 to 453 of 470. Both
      C audits retained all previews. Eight rows still extend outside their
      frozen function boundaries. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-chained-saves/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-chained-saves/coverage-map.json>) ·
      [Remaining boundaries](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-chained-saves/remaining-boundaries.json>)
  - [x] Recover successive tail transfers across separately decoded PE functions.
      Assign each callee its own decoded instructions and validate its tail
      sites with restored RSP. Check stores on every path that can reach a
      tail site, while retaining stores on paths to ordinary returns.
      The frozen `/O2` chain from `musl_bcopy` through `musl_memmove` to
      `musl_memcpy` now preserves all three bodies. The caller lifts went
      from 53 to 4 instructions for `musl_bcopy` and from 49 to 39 for
      `musl_memmove`. Structurally complete pairs increased from 453 to
      455 of 470. Both C audits retained all previews.
      Six rows still extend outside their frozen function boundaries.
      Four lack exact unwind ranges. In the other two, ordinary calls
      can reach the tail jump. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-nested-scopes/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-nested-scopes/coverage-map.json>) ·
      [Remaining boundaries](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-nested-scopes/remaining-boundaries.json>)
  - [x] Recover an exported tail callee when the caller makes a proved read-only call.
      Use the next PE entry or the file-backed section end as the decoding
      limit for an export without unwind metadata. Independently decode
      every owned instruction. Check that each call on a path to the tail
      has a closed local proof and that its aligned home area lies below
      the caller's return slot.
      The frozen `/O2` lift for `musl_strrchr` went from 24 to 13 instructions.
      The eleven excluded instructions match the separately decoded export.
      Structurally complete pairs increased from 455 to 456 of 470. Both C
      audits retained all previews. The native export and read-only call
      control matched recompiled C on 14 cases.
      Five rows still extend outside their frozen function boundaries.
      Three lack exact unwind ranges and have private targets, and two
      have unproved calls on their tail paths. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-export-call/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-export-call/coverage-map.json>) ·
      [Remaining boundaries](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-export-call/remaining-boundaries.json>)
  - [x] Preserve matched-PDB tail transfers with unresolved callee effects.
      Verify a separate nonoverlapping procedure extent, independently decode
      the destination, and prove the caller's restored stack and intact return
      slot. Nine `/O2` rows gained an exact source-and-target transfer in
      Evidence. Both 470-row C audits retained all previews and C output.
      The no-PDB structural comparison still has 456 complete pairs out of
      470. The MSVC fixture covers a callee that writes through its argument,
      replacement of an inherited stack argument, and the closed tail-call
      cases that still emit C. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pdb-tail-scopes/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pdb-tail-scopes/coverage-map.json>)
  - [x] Recover a private tail entry from a separate Win64 caller.
      A bounded walk from an independent unwind entry must reach an exact
      near call to the destination. The separate destination must pass the
      leaf and instruction-ownership checks, and the tail caller must
      restore RSP and preserve its entry return slot.
      On the frozen `/O2` DLL, `musl_initstate` calls the private helper at
      RVA `0x11a0`. `musl_srandom` now lifts its single tail jump instead of
      including the helper's 32 instructions. Aletheia has 457 structurally
      complete rows of 470. The paired count is 456 because the matching
      Ghidra row is partial. Both modes reproduced every C preview, with
      totals of 165 without PDBs and 167 with matching PDBs. Four no-PDB
      rows still cross their frozen function boundaries. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-call-witness/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-call-witness/coverage-map.json>)
  - [x] Recover a private tail destination shared by two PE exports.
      Independently decode both exported callers. Require their exact
      direct tail jumps, restored RSP and intact entry return slots, and
      a separate closed read-only integer leaf summary.
      `XXH32` now lifts 47 instructions and `XXH32_digest` lifts 22.
      Each excludes the same 41 independently decoded helper instructions
      at RVA `0x1170`. Aletheia has 459 of 470 structurally complete rows
      and 458 complete pairs. The default `XXH32_digest` C matches its
      PDB-assisted output and agreed with the native DLL across 2,250
      cases when recompiled at `/Od` and `/O2`. Both audits retained
      all C previews. Two no-PDB rows still cross their frozen function
      boundaries. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-shared-exports/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-shared-exports/coverage-map.json>) ·
      [Native digest replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-shared-exports/digest-native-replay.json>)
  - [x] Recover a verified tail boundary after stack-confined local calls.
      Prove exact stack writes and preserved nonvolatile registers across
      the direct call graph without requiring a scalar C hook. Keep a
      separate structural decode budget for exact unwind and PDB extents.
      Both symbol modes now lift the 131 instructions of `musl_strstr`
      and an exact tail transfer. The 226 excluded instructions match
      the independent helper decode. Aletheia has 460 structurally
      complete rows and 459 complete pairs out of 470. Both C audits
      reproduced every existing preview. `musl_strdup` is the remaining
      no-PDB lift that extends outside its frozen boundary. T04-M8
      remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-stack-confinement/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-stack-confinement/coverage-map.json>)
  - [x] Preserve exact import tail transfers when the C return is unresolved.
      Record the proven IAT slot, library and symbol in a terminal Evidence
      statement after checking the caller's restored stack and intact
      return slot. AST evaluation reports the slot when reached.
      `clear_words` and `zmemzero` now identify their transfers through
      `VCRUNTIME140.dll!memset` in both symbol modes. Aletheia has 462
      structurally complete rows and 461 complete pairs out of 470.
      Both audits reproduced every C preview and retained the original
      lift. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-import-evidence/verification.json>) ·
      [Import evidence](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-import-evidence/import-tail-records.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-import-evidence/coverage-map.json>)
  - [x] Recover guarded stack tables that dispatch to separate tail callees.
      Prove the unsigned selector range, exact initialized slots, final
      RSP restore and each callee's own closed read-only integer body.
      Evidence preserves the original lookup and shows the loaded-pointer
      switch. The interpreter rejects addresses outside the proved set.
      The frozen `apply_binary_op` keeps its 21 lifted instructions in
      both symbol modes. All 968 native comparisons agreed with the
      recovered destinations and source-defined results. In the corpus,
      Aletheia has 463 structurally complete rows and 462 complete pairs
      out of 470. Both audits reproduced all existing C previews.
      T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-stack-dispatch/verification.json>) ·
      [Native comparisons](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-stack-dispatch/stack-tail-native-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-tail-stack-dispatch/coverage-map.json>)
  - [x] Recover guarded jump tables across secondary Win64 unwind ranges
      and recognize byte remaps with either order of the two SIB registers.
      The frozen optimized `siphash` follows all seven file-backed
      case destinations in both symbol modes, with 275 lifted instructions
      and no unresolved transfer. The ordinary-v1 structural comparison
      now has 464 structurally complete Aletheia rows and 463 complete
      pairs out of 470. Expanded traversal still discards the two
      `jsmn_parse` tables when the loop backedge reaches an unproved call.
      T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-relative-guarded-tables/verification.json>) ·
      [Dispatch evidence](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-relative-guarded-tables/dispatch-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pe-relative-guarded-tables/coverage-map.json>)
  - [x] Recover jump tables with several guarded paths into their setup.
      Recheck every incoming edge after case traversal and capture the
      bounded selector at the shared setup on each visit. The optimized
      zlib fixtures agree with all 51 file-backed entries in both symbol
      modes. `inflateBack` has no unresolved control transfers, and the
      remaining `inflate` continuation stops at `sbb ecx, ecx` at RVA
      `0x2ebb`. The frozen comparison has 465 structurally complete
      Aletheia rows and 464 complete pairs out of 470. Both audits
      reproduced every existing C preview. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-guard-dispatch/verification.json>) ·
      [Dispatch evidence](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-guard-dispatch/dispatch-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/shared-guard-dispatch/coverage-map.json>)
  - [x] Lift ADC and SBB with their incoming carry and arithmetic flags.
      The native comparison covers 276,784 register inputs at all four
      integer widths. The memory and immediate fixture follows carry
      from NEG through a flag-preserving move, ADC and two SBBs.
      Optimized `inflate` now
      lifts the SBB at RVA `0x2ebb` and renders a complete Evidence AST
      in both symbol modes. The corpus has 466 structurally complete
      Aletheia rows and 465 complete pairs out of 470. Both C preview
      audits reproduced their prior output. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/carry-arithmetic/verification.json>) ·
      [Native comparison](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/carry-arithmetic/native-carry-results.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/carry-arithmetic/coverage-map.json>)
  - [x] Project Win64 ADC and SBB through carry chains and control-flow joins.
      Capture CF at every reaching definition and retain it across
      flag-preserving operations. Use unsigned arithmetic at the decoded
      width for register and local results. Addressable memory
      destinations use one native operation, with the original access
      width and fault behavior. Conditional consumers can read the
      arithmetic flags, and closed local summaries accept ADC and SBB
      when their entry data and flags are proved.

      Fifty-two known-source procedures matched 1,090,560 native cases
      and 302 protected-page faults across /Od and /O2. The replay covers
      register, immediate and memory operands, condition codes, joined
      carry, loop-carried flags, and a caller of a closed ADC callee.
      Entry CF and an unproved alternate predecessor retain Evidence.

      Four pinned canary rows reach separate unproved calls after the
      carry checks. The date helper at RVA 0x2de0 now emits C. It sits
      outside the pinned set of 257, which still contains 35 C previews.
      Of the 79 unsupported-instruction first refusals, 70 point at
      call sites (62 direct and 8 indirect) and nine point at XMM loads.
      All 940 frozen reports and all 1,496 fixture lifts and dialects
      matched. One fixture now points at the variable shift that can
      retain unknown carry at count zero.
      [Native replay](<E:/Aletheia-build/t04-call-cohort-20261203/native-replay.json>) ·
      [Canary refusals](<E:/Aletheia-build/t04-call-cohort-20261203/changed-first-refusals.json>) ·
      [Callee census](<E:/Aletheia-build/t04-call-cohort-20261203/direct-callee-census.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-call-cohort-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-call-cohort-20261203/fixture-comparison.json>)
  - [x] Prove read-only table accesses in closed Win64 callees with composed selectors.
      Bound both choices of a register CMOV, then propagate the interval
      through LEA, low-byte SETcc, and full or zero-extending ADC and SBB.
      The carry input may be either bit. A wrapping interval widens to the
      full operand width. The existing image check requires the entire
      accessed span to fit in one backed read-only section.

      A known-source caller gained C output through its table-reading
      callee. The caller and leaf matched 264,212 native comparisons
      across /Od and /O2. Writable tables, unknown selectors, and
      wrapping selectors retain Evidence. The frozen comparison matched
      all 940 reports, and all 1,496 named fixture projections matched.
      The canary stayed at 35 of 257 C previews. The date helper now
      proves eight of its ten image reads. Its previous-entry read at
      RVA 0x2e9d and byte load inside the loop at RVA 0x2ec3 still
      prevent the two callers from gaining closed call proofs.
      [Native replay](<E:/Aletheia-build/t04-callee-index-20261203/native-replay.json>) ·
      [Callee image proof trace](<E:/Aletheia-build/t04-callee-index-20261203/image-proof-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-callee-index-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-callee-index-20261203/fixture-comparison.json>)
  - [x] Preserve bounded Win64 image reads across joins and unscaled address operands.
      Join bounds from every reaching register definition at a branch
      merge. Loop-header ranges use the separate induction proof. An incoming
      entry value or an unproved arm prevents the bound. A read can use a
      proved RIP-relative image pointer in either encoded operand when
      its coefficient is one. The proof preserves the original operand
      for rendering and call effects.

      Two known-source callers gained C output for the two address
      encodings. Their callees and callers matched native results in
      528,424 comparisons across /Od and /O2. An unknown arm, a scaled
      image pointer, and a writable table retained Evidence. A static
      control ending the date helper before its scan completes the
      read-only leaf proof for both callers. The two original callers
      still require a loop-carried index proof. The standalone suffix
      prototype explored all 56 bounded selectors with the byte contents
      and early-exit input kept unknown. All 940 static frozen reports
      and 1,496 named fixture projections matched.
      [Native replay](<E:/Aletheia-build/t04-callee-image-loop-20261203/native-replay.json>) ·
      [Control before the cursor loop](<E:/Aletheia-build/t04-callee-image-loop-20261203/isolated-prefix-comparison.json>) ·
      [Cursor proof prototype](<E:/Aletheia-build/t04-callee-image-loop-20261203/cursor-suffix-exploration.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-callee-image-loop-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-callee-image-loop-20261203/fixture-comparison.json>)
  - [x] Prove Win64 image cursors driven by bounded adjacent table entries.
      Start at a lookup that dominates the pending reads and enumerate
      its bounded integer selector. Check the table against PE loader
      writes and relocations before using its bytes. Reuse the lifted
      integer evaluator with unrelated inputs and other read values
      unknown. Explore both successors of an unknown branch. Only a
      complete traversal can contribute image read effects. The renderer
      keeps the runtime loads.

      The original date helper now has a closed read-only call proof
      at both call sites on the pinned canary. Their caller results
      remain unresolved because some paths define only AL. This leaves
      35 of 257 canary functions with C previews.

      The known-source cursor leaf and caller matched 264,212 native
      comparisons across /Od and /O2. Reversed limits, writable tables,
      base relocations through the limits, and a TLS index in the
      table retain Evidence or an unproved call. All 940 frozen reports
      and 1,496 fixture projections matched.
      [Native replay](<E:/Aletheia-build/t04-callee-cursor-proof-20261203/native-replay.json>) ·
      [Canary call proofs](<E:/Aletheia-build/t04-callee-cursor-proof-20261203/canary-call-proofs.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-callee-cursor-proof-20261203/ordinary-comparison.json>) ·
      [Fixture comparison](<E:/Aletheia-build/t04-callee-cursor-proof-20261203/fixture-comparison.json>)
  - [x] Recover narrow integer results at closed Win64 call sites.
      Check which accumulator lanes are defined on every returning path,
      then check caller liveness against the available result. An AL or
      AX result can supply the corresponding low bits. Wider consumers
      require a wider proof, including through nested calls. A standalone
      narrow signature still needs a matched declaration.

      The authored assembly caller passed 132,102 native comparisons
      across /Od and /O2. With matching PDBs, Aletheia emitted both the
      caller and its byte-returning callee from the known-source fixture.
      Rebuilding both at /Od and /O2 for each input optimization level
      passed 528,408 native comparisons. Controls cover unwritten AL,
      dependence on incoming AH, and wider direct and nested reads.

      Two call sites in canary function `0x1400127a8` now have closed
      byte-result proofs. Its standalone result is still unresolved.
      C preview coverage remains 35 of 257. All 940 frozen reports and
      1,496 named fixture projections matched. The next frame proof
      has a separate control that isolates an unused, unwind-matched RBP
      setup in a callee.
      [Assembly replay](<E:/Aletheia-build/t04-callee-cursor-proof-20261203/narrow-native-replay.json>) ·
      [Matched-PDB replay](<E:/Aletheia-build/t04-callee-narrow-result-20261203/typed-native-replay.json>) ·
      [Corpus comparison](<E:/Aletheia-build/t04-callee-narrow-result-20261203/cohort-comparison.json>) ·
      [Frame anchor control](<E:/Aletheia-build/t04-callee-narrow-result-20261203/frame-anchor-before.json>)
  - [x] Prove unused Win64 frame anchors in closed local calls.
      Match the recorded frame setup to the lifted address calculation
      and its stack state. Elide the calculation only when its value
      is dead and the nonvolatile save and restore are proved. An
      observed frame address or conflicting unwind record keeps the
      call unproved.

      The authored caller passed 132,102 native comparisons after C
      rebuilds at /Od and /O2. Both original framed canary callees have
      closed read-only byte-result proofs in synthetic callers. The
      pinned canary has 35 C previews out of 257. Its original callers
      still stop frame analysis at BSR. All 940 frozen reports and
      1,496 named fixture projections matched.
      [Native replay](<E:/Aletheia-build/t04-callee-frame-anchor-20261203/native-replay.json>) ·
      [Canary wrapper comparison](<E:/Aletheia-build/t04-callee-frame-anchor-20261203/canary-wrappers-12b3db36b997.json>) ·
      [Cohort comparison](<E:/Aletheia-build/t04-callee-frame-anchor-20261203/cohort-comparison.json>)
  - [x] Lift and render Win64 bit scan reverse at 16, 32, and 64 bits.
      Handle register and memory forms, retaining the operation and source
      location in Evidence. Compute the highest set-bit index on nonzero
      inputs and track zero through ZF. The C path either proves the source
      nonzero at the operand width or proves the undefined zero result
      unobserved. The guarded-division analysis supplies nonzero facts
      through a reaching OR and checks them across branch joins.

      The 15 forward and reverse scan fixtures matched 2,090,970 native
      comparisons after /Od and /O2 rebuilds. Controls cover aliased
      operands, exact-width memory loads, skipped or replaced nonzero
      definitions, and flags that the scan leaves undefined. The 940
      frozen reports and 1,496 fixture projections matched the baseline.

      The two distinct BSR instructions on the pinned canary now lift.
      Both target callers have zero unknown IR operations and still
      report partial frames. A static zero-index control clears the
      frame warning at both sites. The range of the original scan-derived
      stack index remains an open proof. Canary C coverage is 35 of 257.
      [Native replay](<E:/Aletheia-build/t04-callee-frame-anchor-20261203/bsr-recompiled-oracle.json>) ·
      [Cohort comparison](<E:/Aletheia-build/t04-bit-scan-reverse-20261203/cohort-comparison.json>) ·
      [Stack provenance controls](<E:/Aletheia-build/t04-bit-scan-reverse-20261203/stack-zero-controls.json>)
  - [x] Recover Win64 stack spans indexed by a defined bit scan.
      Reuse the all-path, width-specific nonzero proof to classify scan
      results as integers. Bound the scan result and carry that bound
      through XOR and shifts. A 16-bit scan preserves the destination's
      upper bits. Unknown zero results and spans outside the allocated
      frame still fail the frame proof.

      The pinned canary callers at `0x1400027d0` and `0x140007dea`
      now recover all four indexed writes and report complete frames.
      Their next C refusals concern the relative jump table and the
      direct call at `0x140007fab`. The canary emitted C for 35 of 257
      functions. All 940 frozen reports and 1,496 named fixture
      projections matched the preceding build.

      The initialized stack fixture emitted C and matched 132,102 native
      comparisons across /Od and /O2. The fixture that initializes bytes
      through the dynamic index itself reached the separate stack
      initialization check. Controls with an out-of-frame index or an
      unproved zero input retained the partial-frame refusal.
      [Canary and corpus audit](<E:/Aletheia-build/t04-bit-scan-stack-20261203/cohort-comparison.json>) ·
      [Fixture controls](<E:/Aletheia-build/t04-bit-scan-stack-20261203/candidate-probes.json>) ·
      [Recompiled C replay](<E:/Aletheia-build/t04-bit-scan-stack-20261203/recompiled-oracle.json>)
  - [x] Use proved Win64 call effects when projecting jump tables.
      Retry setup liveness when the native dispatch domain is proved and
      a call leaves setup registers or flags live. Reuse the C plan's
      verified call contracts and keep the conservative return register
      set for the table proof. The retry retains every previously proved
      dispatch. A callee that reads dispatch scratch registers keeps its
      Evidence rendering.

      The known-source caller now emits C even when the native table
      reaches a closed call with scratch registers still set. It and the
      explicit-reset control matched 1,052 recompiled native comparisons
      across /Od and /O2. The strict cohort audit matched 257 canary
      reports, 940 frozen reports, and 1,496 named fixture projections.
      Both canary callers still need closed summaries for
      `0x140002a90` and `0x140002d00`. Static controls isolate missing
      bounds through a left shift and an immediate add before their
      first unproved image accesses.
      [Recompiled C replay](<E:/Aletheia-build/t04-table-call-liveness-20261203/focused-msvc.log>) ·
      [Cohort comparison](<E:/Aletheia-build/t04-table-call-liveness-20261203/cohort-comparison.json>) ·
      [Canary call dependencies](<E:/Aletheia-build/t04-table-call-liveness-20261203/canary-call-dependencies.json>) ·
      [Index controls](<E:/Aletheia-build/t04-table-call-liveness-20261203/leaf-prefix-controls.json>)
  - [x] Bound Win64 lookup indexes through shifts and constant offsets.
      Propagate intervals through left shifts and immediate additions and
      subtractions at the destination width. Widen the bound when the
      interval crosses the wrap boundary. The existing read-only image
      proof still checks the whole computed access span.

      Both known-source lookup callers gained C. Their emitted C and
      both lookup leaves matched 528,424 native comparisons across /Od
      and /O2. Writable tables, wrapping ranges, and unbounded input
      indexes retained Evidence.

      The pinned canary proves read-only call effects for
      `0x140002a90` at both original call sites. The next refusal in
      `0x140007dea` points to its call to `0x140002d00` at
      `0x140007fd7`. That helper still needs a proof for the byte scan
      after its packed-table lookup. The 35 existing canary C previews,
      940 frozen reports, and 1,496 named fixture projections matched.
      [Canary call evidence](<E:/Aletheia-build/t04-callee-index-arithmetic-20261203/canary-lookup-arithmetic.json>) ·
      [Recompiled C replay](<E:/Aletheia-build/t04-callee-index-arithmetic-20261203/native-replay.json>) ·
      [Cohort audit](<E:/Aletheia-build/t04-callee-index-arithmetic-20261203/cohort-comparison.json>) ·
      [Remaining cursor bounds](<E:/Aletheia-build/t04-table-call-liveness-20261203/leaf-packed-selector-proof.json>)
  - [x] Render Win64 vector moves through matched GPR frames and relocated image data.
      Prove a full-width incoming argument origin through reaching LEA and
      register-copy definitions. Check exact RIP-relative access widths and
      mapped section permissions, then resolve the image operands at runtime.
      Keep each vector operation at its original width and in machine order.
      The stack proof still verifies the private frame and prevents a vector
      store through an argument from invalidating a promoted stack parameter.

      Canary function `0x140010ff0` now renders two 16-byte loads, two
      16-byte stores, and the native 64-bit increment in the original
      order. Canary C coverage went from 35 to 36 of 257, with every other
      canary report unchanged. The MASM fixture matched 2,048 recompiled C
      results across /Od and /O2, with overlapping and separate inputs.
      Controls reject narrowed pointers, private stack pointers, read-only
      stores, a store crossing the mapped section, and a store that can
      alias a captured incoming argument. The corresponding mapped-image
      store with a stack argument still renders C. All 940 frozen reports
      and 1,496 named Win64 fixture reports match the preceding build. The
      CLI cursor fixture now checks a proved extent of 31 as well as the
      cursor-only result for mask 63, confirmed on both predecessor builds.
      [Canary report](<E:/Aletheia-build/t04-framed-packed-image-20261203/qualified/canary-final.json>) ·
      [Recompiled C replay](<E:/Aletheia-build/t04-framed-packed-image-20261203/qualified/focused-final.log>) ·
      [Incoming argument alias witness](<E:/Aletheia-build/t04-framed-packed-image-20261203/incoming-alias-witness.json>) ·
      [Cohort comparison](<E:/Aletheia-build/t04-framed-packed-image-20261203/qualified/cohort-comparison.json>) ·
      [CLI extent controls](<E:/Aletheia-build/t04-framed-packed-image-20261203/cursor-mask-audit.json>)
  - [x] Render Win64 SIMD moves around proved local integer calls.
      Reuse the C plan's call contract and verify the returning frame.
      Invalidate known vector bytes at each call, then require each observed
      byte to have a reaching definition on every path. Preserve vector
      width, alignment, and the original memory order. Projecting floating
      environment effects requires a separate call contract.

      The direct call, composed call, and branch-reload fixtures each
      passed 512 native comparisons at /Od and 512 at /O2. The callees
      update the source before the vector load, and the cases include
      overlapping buffers. Controls retain Evidence for a stale vector,
      a missing reload on one path, a callee that consumes XMM0, and an
      MXCSR observation. All 257 pinned canary reports match the preceding
      build, including its 36 C previews. The 940 frozen ordinary reports
      and 1,496 named Win64 fixture reports match the preceding build.
      [Recompiled C replay](<E:/Aletheia-build/t04-packed-proved-calls-20261203/focused-msvc.log>) ·
      [Composed call C](<E:/Aletheia-build/t04-packed-proved-calls-20261203/packed_after_nested.json>) ·
      [Cohort comparison](<E:/Aletheia-build/t04-packed-proved-calls-20261203/cohort-comparison.json>)
  - [x] Render Win64 reads through pointers captured from entry objects.
      Trace the pointer and limit to distinct qword fields of the same
      entry object, then require a full-width unsigned guard for an
      indexed byte read. Keep each read at its original instruction
      position and width. Capture carry and borrow from register ADD and
      SUB when their reaching flag values control a later branch.

      Fixed and indexed reads, an exit on carry after ADD, and an exit
      on borrow after SUB passed 4,096 recompiled comparisons at
      /Od and /O2. Six controls still return Evidence for an unchecked
      path, a changed index, a narrow guard, fields from different entry
      objects, a capture after an unproved store, and a partial pointer.
      Another 5,560 replay cases passed when the data pointer aliases
      the cursor object's size or position field.
      The pinned 257-function canary increased from 36 to 37 C
      previews, with `0x140006891` newly rendered. The 1,496 named
      fixture reports gained C for `live_carry32`, which passed another
      528 recompiled comparisons. Across both sets and 940 frozen
      ordinary reports, every previous C preview stayed
      byte-identical. The first refusal advanced in `musl___tsearch_balance`
      in both symbol modes. Canary caller `0x140008551` still reports
      its 128-bit load as unsupported.
      The gates passed 1,663 core tests, 49 CLI tests, 120 MSVC tests,
      11 policy tests, formatting, and strict core all-target Clippy.
      [Recompiled C replay](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/focused-final.log>) ·
      [32-bit carry replay](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/carry32-replay.log>) ·
      [Aliasing replay](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/captured-field-alias-replay.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/canary-comparison.json>) ·
      [Frozen comparison](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/ordinary-comparison.json>) ·
      [Named fixture comparison](<E:/Aletheia-build/t04-captured-pointee-guards-20261203/fixture-comparison.json>)
  - [x] Compose Win64 calls that read guarded, captured pointees.
      Share the renderer's proof of a captured pointer and full-width
      limit with local call analysis. Keep the cursor object at its
      original address and carry its unknown extent through the summary.
      Track fixed writes to the cursor and require read-only code before
      composing a writer. The original framed caller now renders C.
      The direct caller and two-level wrapper passed 2,048 recompiled
      comparisons at /Od and /O2 and another 2,780 with the data pointer
      aliasing cursor fields. Three caller controls retain Evidence for a
      narrow guard, a late capture, and a cursor in promoted stack storage.
      The 257 pinned canary reports, 940 frozen ordinary reports, and
      1,496 named fixture reports reproduced their prior results. A paired
      fixture isolates wide multiplication as a separate gap in call
      analysis.
      The gates passed 1,664 core tests, 49 CLI tests, 120 MSVC tests,
      11 policy tests, formatting, and strict core all-target Clippy.
      [Framed caller report](<E:/Aletheia-build/t04-captured-read-calls-20261203/caller-final.json>) ·
      [Recompiled calls](<E:/Aletheia-build/t04-captured-read-calls-20261203/focused-recheck.log>) ·
      [Aliased cursor calls](<E:/Aletheia-build/t04-captured-read-calls-20261203/caller-aliased-cursor-replay.json>) ·
      [Wide-product caller](<E:/Aletheia-build/t04-captured-read-calls-20261203/next-final-call_product_wide.json>)
  - [x] Carry Win64 wide multiplication through local call analysis.
      Check the factor with the same register and memory operand proof
      as other integer operations. Retain the existing accumulator and
      flag effects. The guarded-product fixture now renders C through
      its caller and passed 1,024 native comparisons at /Od and /O2.
      Signed and unsigned 32- and 64-bit memory factors
      passed 4,096 native comparisons of recompiled callers and callees.
      The canary retained all 37 C previews. Two callers,
      `0x140005b4e` and `0x140008551`, now have closed call effects
      and reach the stack projection stage. Both pass a private result
      buffer. A smaller tagged-result fixture reproduces the refusal.
      All 940 frozen and 1,496 named fixture reports reproduced their
      prior results.
      The gates passed 1,665 core tests, 49 CLI tests, 120 MSVC tests,
      11 policy tests, formatting, and strict core all-target Clippy.
      [Canary comparison](<E:/Aletheia-build/t04-wide-multiply-calls-20261203/canary-comparison.json>) ·
      [Recompiled guarded product](<E:/Aletheia-build/t04-wide-multiply-calls-20261203/focused-msvc.log>) ·
      [Memory-factor replays](<E:/Aletheia-build/t04-wide-multiply-calls-20261203/memory-factor-replay.json>) ·
      [Tagged-result baseline](<E:/Aletheia-build/t04-wide-multiply-calls-20261203/next-tagged-result-native.json>)
  - [x] Prove private Win64 call results with byte tags.
      A closed callee records which bytes it writes on every return for
      each tag. The caller can relocate a write-only result buffer once
      it binds the other pointers to entry objects and confines all uses
      of the buffer address, including through a saved register. Exact
      comparisons of the original tag select the initialized bytes.

      Both caller shapes passed 1,344 recompiled comparisons at /Od and
      /O2. The controls cover a wrong arm, a replaced tag, an aliased call
      argument, and a saved address used as data. A same-tag control
      omits the value write on one path and retains only the tag byte in
      its initialization mask. All previously rendered C reproduced
      across 2,693 comparison reports. The canary retains 37 C previews.
      At `0x140005b4e`, projection reaches the byte read guarded by a
      memory limit. The stack refusal at `0x140008551` remains open.
      The gates passed 1,665 core tests, 49 CLI tests, 121 MSVC tests,
      11 policy tests, formatting, and strict core all-target Clippy.
      [Recompiled tagged callers](<E:/Aletheia-build/t04-tagged-call-results-20261203/focused-msvc.log>) ·
      [Same-tag control](<E:/Aletheia-build/t04-tagged-call-results-20261203/same-tag-partial-write.json>) ·
      [Canary comparison](<E:/Aletheia-build/t04-tagged-call-results-20261203/canary-comparison.json>) ·
      [Memory-limit reproduction](<E:/Aletheia-build/t04-tagged-call-results-20261203/next-memory-limit.json>)
  - [x] Return oversized Evidence trees by compacting unused arena entries.
      Retain the body, duplicate-statement originals and idiom originals,
      then validate the remapped tree against the lift before rendering
      tokens. The frozen unoptimized `inflate` now returns a 4,051,183-byte
      AST and 27,275 tokens in both symbol modes. Its 2,919 lifted
      instructions, rendered source and source locations match the prior
      build. Optional register-flow data still exceeds the report budget.
      The corpus now has 467 structurally complete Aletheia rows and
      466 complete pairs out of 470. Both C preview audits reproduced
      their prior output. T04-M8 remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compact-evidence-ast/verification.json>) ·
      [Report proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compact-evidence-ast/inflate-ast-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/compact-evidence-ast/coverage-map.json>)
  - [x] Represent a tail jump through a preserved Win64 callback argument.
      Prove the full-width input value, restored RSP and nonvolatile
      registers, and intact entry return address on every path to the
      jump. Optimized `musl_twalk` now records the transfer at RVA
      `0x1940` through RAX with its original value from RDX in both
      symbol modes. C projection reports `unproven_callback_tail`
      while the callback contract is unknown. The frozen DLL passed
      native null, leaf and branch controls. Synthetic controls also
      exercise truncated inputs, incorrect restores and return-slot
      writes. The frozen corpus now has 468 structurally complete
      Aletheia rows and 467 complete pairs out of 470. The audits
      reproduced all existing C previews and all 470 lifts. T04-M8
      remains open for other coverage and behavioral qualification.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/callback-tail-transfer/verification.json>) ·
      [Transfer proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/callback-tail-transfer/callback-tail-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/callback-tail-transfer/coverage-map.json>)
  - [x] Recheck jump tables across a local call that preserves their base.
      Optimized `jsmn_parse` now recovers both guarded remap tables.
      The predecessor walk checks that all definitions agree and crosses
      the local call only after proving the reachable callee leaves R13
      untouched. The byte audit checks all 234 selector entries, and the
      native, IR and AST replay agrees on 14 inputs in each symbol mode,
      exercising 152 dispatches per mode. Controls reject byte and dword
      writes to R13, an unresolved transfer, and a jump outside the callee
      range. The corpus has 469 structurally complete Aletheia rows and
      468 complete pairs out of 470. Both C preview audits reproduced
      their prior output. T04-M8 remains open for the `musl_strdup` scope
      boundary and full C behavioral qualification.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/jsmn-switch-recheck/verification.json>) ·
      [Switch proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/jsmn-switch-recheck/switch-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/jsmn-switch-recheck/coverage-map.json>)
  - [x] Preserve direct jumps to independently bounded exports.
      Optimized `musl_strdup` keeps its 21 original instructions and
      reports a jump from RVA `0x1a11` to the independent
      `musl_memcpy` entry at `0x10a0` in both symbol modes. The jump
      carries its original address and known destination in the Evidence
      AST. C reports `unproven_procedure_jump` because the preceding
      allocator call leaves the tail-frame proof incomplete. Synthetic
      controls check a modified return slot, a missing or truncated
      caller range, a private destination, and an edge into the callee
      body. Six inputs exercised successful native copying on the frozen DLL.
      The corpus has 470 structurally complete Aletheia rows and 469
      complete pairs. Both C preview audits reproduced their prior
      output. T04-M8 remains open at 373 rendered gotos against Ghidra's
      269, with one incomplete Ghidra row. Full C behavioral
      qualification remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/strdup-tail-boundary/verification.json>) ·
      [Jump proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/strdup-tail-boundary/procedure-jump-proof.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/strdup-tail-boundary/coverage-map.json>)
  - [x] Structure shared Evidence exits while retaining later sibling entries.
      The bounded rewrite preserves jumps to original labels and converts
      verified exits in the displayed order to breaks. It preserves the
      destinations of enclosing breaks and continues. The six affected
      optimized functions removed 29 gotos. `inflate` went from 115 to
      100 and `run_stack_machine` went from 10 to 4. Each symbol mode
      matched 3,375 observable control states before and after the rewrite,
      and replayed 312 native `run_stack_machine` cases against IR and AST.
      The core and corpus libraries passed 1,616 tests, including replay
      of the suffix entry and the loop header's original paths.
      All 470 structural rows remain complete and both C preview audits
      reproduced their output. T04-M8 remains open at 344 gotos versus
      Ghidra's 269 across 469 complete pairs.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-forward-joins/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-forward-joins/coverage-map.json>)
  - [x] Structure shared Evidence back edges with alternate sibling entries.
      The final Evidence layout groups back edges in a verified native
      cycle, keeps earlier and later jumps to the original leading sibling
      labels, and preserves enclosing transfer owners and normal fallthrough.
      Three optimized functions removed eight gotos, including three in
      `inflate` (100 to 97). The three observable control graphs matched
      across 2,343 states. Replacing any of the three new `inflate`
      continues with fallthrough was detected. All 1,617 core and corpus
      library tests passed, including the split-restore epilogue regression.
      T04-M8 remains open at 336 gotos versus Ghidra's 269 across 469
      complete pairs. An AST prototype relocated `inflate`'s terminal
      write-back at RVA `0x2087`, replacing 16 further gotos while matching
      1,622 observable states.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-backward-joins/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-backward-joins/coverage-map.json>) ·
      [Terminal-tail prototype](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/nested-backward-joins/terminal-tail-prototype.json>)
  - [x] Relocate shared terminal paths in the final Evidence layout.
      The bounded pass moves a terminal sequence after the siblings that
      jump back to it. Native entry labels and enclosing transfer owners
      remain intact. The new scopes preserve the original fallthrough in
      both directions. Three optimized functions removed 21 jumps.
      `inflate` moved from 97 to 81 gotos, `inflateSetDictionary` from 6 to 3,
      and `inflate_table` from 14 to 12. The three control graphs matched
      across 2,085 observable states. Omitting `inflate`'s synthetic entry
      or any of its 16 rewritten exits was detected. All 1,618 core and
      corpus library tests passed. The split-restore fixture verifies the
      original jump to the pop and replays its stack and register effects.
      T04-M8 remains open at 315 gotos versus Ghidra's 269 across 469
      complete pairs.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-tail-relocation/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-tail-relocation/coverage-map.json>)
  - [x] Inline single-entry terminal arms in the final Evidence layout.
      Admission checks the sole native predecessor, the old position's
      terminating predecessor, and the absence of other entries into the
      moved body. The original test and its reads stay at the branch site.
      Sixteen frozen functions removed 41 gotos. `tagged_value_widen` and
      `month_from_abbrev` each went from six to zero. The Evidence control
      graphs matched across 9,128 observable states, and omitting any of
      the 12 moved arms in those two functions was detected. The C preview
      audits reproduced their output in both symbol modes. All 1,619 core
      and corpus library tests passed, including the 10,000-block test on
      a 256 KiB stack. Both native MASM irreducible fixtures kept exactly
      one `MultiEntryLoop` goto and matched the interpreter replays.
      T04-M8 remains open at 274 gotos versus Ghidra's 269 across 469
      complete pairs.
      A fresh Ghidra 12.2 export reproduced the partial `musl_srandom`
      row. The wrapper's output matches the body of the function it jumps
      to, and the export gives the wrapper no source anchors.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-arm-inlining/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-arm-inlining/coverage-map.json>) ·
      [Ghidra wrapper probe](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/terminal-arm-inlining/ghidra-thunk-probe.json>)
  - [x] Structure Evidence branches around explicit native exits.
      Evidence treats tail transfers and jumps out of the procedure as
      terminal paths. The audit preserved all 18 explicit exits in 15
      frozen functions and reproduced every C preview in both modes.
      Three optimized functions removed eight gotos. `musl_strstr` went
      from seven to one, and `clear_words` and `zmemzero` each went from
      one to zero. All three changed control graphs matched across 158
      observable states. Every omitted-exit mutation in `musl_strstr`
      was detected. Its AST depth rose from eight to 15. The corpus
      maximum stayed at 39 and statement duplication stayed at 232.
      All 1,620 library tests passed, including an alternate path that
      retains its original tail transfer while the shared return is
      structured.
      The two tools report 266 and 269 gotos respectively across both
      the 469 anchor-complete pairs and all 470 rendered pairs. A byte
      check verified `musl_srandom`'s five-byte jump to the helper that
      Ghidra renders. Both wrapper renderings contain zero gotos. Ghidra
      emits zero wrapper anchors, so the strict complete-corpus result
      remains open.
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/explicit-terminal-exits/verification.json>) ·
      [Coverage map](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/explicit-terminal-exits/coverage-map.json>) ·
      [Thunk boundary](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/explicit-terminal-exits/thunk-boundary-proof.json>)
  - [x] Add the T04 structure scorer to the corpus framework.
      From the Rust workspace, run
      `cargo run -p aletheia-corpus --example t04_structure -- <repo-root> <frozen-build-cache> <ghidra-report-root>`.
      It reads the accepted freeze and exact cached DLLs, uses the native
      AST and IR report path, and checks the Ghidra 12.2 reports against the
      sample hash, entry RVA, executable bytes, and frozen code bounds.
      The scorecard records the source sets, report hashes, goto totals,
      native nesting and duplication, and source-anchor coverage by recipe.
      Two runs were byte-identical and agreed with the external comparison
      on all 470 rows. Controls for wrong sample or entry, missing anchors,
      and missing reports kept the appropriate rows out of the complete
      totals.
      The pooled rendered result is 266 versus 269 gotos. At `/Od` the
      result is 102 versus 109, and at `/O2` it is 164 versus 160.
      Both engines rendered all 470 rows. The complete-corpus gate stays
      open because Ghidra's optimized `musl_srandom` wrapper has no source
      anchors. Source CFG distance is still unmeasured on this freeze.
      [Scorecard](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repository-scorer/scorecard-1.json>) ·
      [Verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/repository-scorer/verification.json>)
  - [x] Structure conditional arms after the final Evidence loop and exit wrappers.
      Reuse the native branch and entry proofs when a wrapper brings both
      arms into one statement list. A terminal body can end in a conditional
      when both arms transfer control. The byte-fixture regression replays
      both outcomes and keeps a conditional with an open arm eligible for
      fallthrough.
      Five frozen rows removed 11 gotos. Optimized `inflate` went from
      77 to 75, unoptimized `inflate` from 51 to 49, and optimized
      `musl_tsearch` from four to one. `musl_twalk` and `musl_memmove` each
      removed two. The five changed control graphs matched across 4,621
      observable states, with identical native IR. The comparison caught
      a deliberate reversal of the recovered `musl_tsearch` branch.
      Corpus maximum AST depth stayed at 39 and duplication stayed at 232.
      The C-preview audit reproduced all 165 default and 167 matching-PDB
      C projections byte for byte. Each mode reproduced the lifts and
      engine results across all 470 rows.
      All 1,624 core and corpus library tests passed. The rotated-loop
      regression verifies the separate loop entry and replays both native
      routes across 64 inputs. The MASM irreducible-flow and the MSVC C and
      C++ exception fixtures also passed.
      Aletheia now renders 100 gotos at `/Od` and 155 at `/O2`. Ghidra
      renders 109 and 160 respectively. All 470 pairs rendered. One
      Ghidra row still lacks source anchors, leaving the strict gate open
      at 469 complete pairs.
      The earlier case-placement experiment added five gotos and failed
      the loop-switch regression. It was discarded. The predecessor audit
      found additional native entries for 20 of the 26 baseline jump-only
      cases in optimized `inflate`.
      [Scorecard](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/final-evidence-conditionals/scorecard.json>) ·
      [Control proof](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/final-evidence-conditionals/control-proof.json>) ·
      [Default preview audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/final-evidence-conditionals/default-preview-proof.json>) ·
      [Matching-PDB preview audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/final-evidence-conditionals/matched-pdb-preview-proof.json>) ·
      [Case predecessor audit](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/early-case-placement/comparison.json>)
  - [x] Verify T04-M8 on all 470 frozen function pairs.
      The opt-in Ghidra export preserves the single-instruction
      `musl_srandom` tail boundary and gets its source anchors from the
      original jump instruction. The scorer checks the encoded jump and
      target against the frozen PE and function range. Repeat exports
      matched byte for byte. The default wrapper output before and after
      the retry also matched, and the other 469 comparator reports matched
      their recorded hashes. Aletheia's scorecard rows matched the
      baseline. A noncanonical Ghidra jump reference was left intact.
      Two strict scorecard runs agree. Aletheia renders 255 gotos to
      Ghidra 12.2's 269, with 100 versus 109 at `/Od` and 155 versus
      160 at `/O2`. The wrong-byte, outside-anchor, and empty-anchor
      controls remain outside the complete totals. Both MASM irreducible
      fixtures render one `MultiEntryLoop` goto and retain both native
      entries. The seeded 10,000-block test passes on a 256 KiB stack.
      [Scorecard](<D:/Aletheia-build/t04-thunk-boundary-20261203/verified-scorecard.json>) ·
      [Verification](<D:/Aletheia-build/t04-thunk-boundary-20261203/verification.json>) ·
      [MASM replay](<D:/Aletheia-build/t04-thunk-boundary-20261203/08-msvc-irreducible.log>) ·
      [Library tests](<D:/Aletheia-build/t04-thunk-boundary-20261203/07-library-tests.log>)
  - [x] Structure ordinary loops outside Win64 exception regions.
      The loop reducer checks the full instruction span and continuation
      against SEH scopes, C++ IP-state ranges, and recorded exceptional
      entries. Pre-test, post-test, and rotated loop proofs share that
      check. The byte fixtures compare both exception formats across 512
      seeded normal-flow executions, including protected bodies and
      continuations.
      In freshly compiled MSVC fixtures, SEH goes from eight to three
      gotos at `/Od` and four to one at `/O2`. C++ FH3 and FH4 go from
      nine to four at `/Od`. All six changed reports retain `break` and
      `continue`. The optimized C++ rows keep five gotos because their
      recorded IP state remains active through the loop.
      The normal-flow graphs agree across 319 states, including the
      unchanged rows. The native fixtures matched 120 source-derived
      observations across ordinary, SEH, and C++ catch paths. The
      ordinary-v1 scorecard matched all 470 baseline rows.
      All 1,625 core and corpus library tests, the MSVC exception regressions,
      strict core Clippy, and formatting passed.
      [Verification](<D:/Aletheia-build/exception-ast-20261130/verification.json>) ·
      [Native observations](<D:/Aletheia-build/exception-ast-20261130/native-observations.json>) ·
      [Handler entry evidence](<D:/Aletheia-build/exception-ast-20261130/handler-entries.json>)
  - [x] Structure validated SEH and C++ protected bodies with inline handler evidence.
      All eight MSVC fixture rows at `/Od` and `/O2` render structured regions.
      The 18 handlers link to their scope, try-block, or unwind records.
      Filter, landing, catch, and cleanup bodies carry instruction links.
      C++ FH3 and FH4 render both `catch (int)` and `catch (...)`.
      Both optimized C++ builds handle the recorded state past the ordinary
      return. The FH3 cleanup retains its explicit tail jump to the destructor.
      The before and after ordinary-flow graphs match across 190 states.
      All 470 ordinary-v1 structure rows and their aggregate score match.
      Default and explicit AST output match on the fixture source and its
      mappings. The rebuilt fixtures passed 512 AST-to-IR comparisons and
      60 native input observations. All 1,625 core and corpus library tests,
      strict all-target Clippy for both crates, and workspace formatting passed.
      This slice originally rendered handler bodies as assembly evidence.
      [Fixture verification](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/verification.json>) ·
      [Ordinary-v1 scorecard](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/ordinary-scorecard.json>) ·
      [SEH test](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/seh-msvc.log>) ·
      [C++ test](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/cxx-msvc.log>) ·
      [Library tests](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/final-library.log>) ·
      [Clippy](<D:/Aletheia-build/exception-ast-20261130/structured-handlers/clippy.log>)
  - [x] Lift native effects inside SEH and C++ handlers.
      The filter, landing, catch, and cleanup fragments use the same typed
      Win64 effects as ordinary Evidence, with their own entry register state
      and raw addressed memory operands. The fixture tests re-lift each
      effect at its exact source address and compare the typed operation.
      Across all eight MSVC rows, 186 of 205 handler instructions lift to
      typed effects. The remaining 19 are assembly branches, jumps, or
      returns. The before and after ordinary CFGs match over 190 states.
      `--c` reports `exception_handling` and shows the same Evidence source
      and links. All 470 ordinary-v1 structure rows matched the baseline.
      The 1,625 library tests, strict Clippy, and formatting passed.
      This slice retained native transfer instructions as assembly.
      [Verification](<D:/Aletheia-build/exception-ast-20261130/lifted-handlers/verification.json>) ·
      [Ordinary-v1 scorecard](<D:/Aletheia-build/exception-ast-20261130/lifted-handlers/ordinary-scorecard.json>) ·
      [SEH test](<D:/Aletheia-build/exception-ast-20261130/lifted-handlers/seh-msvc.log>) ·
      [C++ test](<D:/Aletheia-build/exception-ast-20261130/lifted-handlers/cxx-msvc.log>) ·
      [Library tests](<D:/Aletheia-build/exception-ast-20261130/lifted-handlers/library.log>)
  - [x] Complete T04-M9 handler structuring and verify the exception fixtures.
      The unoptimized filter has both arms of an `if`/`else`. The AST
      represents returns to a funclet caller and direct transfers to their
      exact destinations, including SEH landings that rejoin the parent.
      All eight `/Od` and `/O2` fixture rows retain their handler record
      links. The comparison matched 208 handler states, including 186
      effects, one branch, 16 returns, and five external transfers.
      It also matched 190 ordinary states in those fixtures. A separate
      outside-loop replay matched 291 states and retained both `break` and
      `continue` in all six rows that had them. All 470 ordinary-v1 rows
      matched the baseline. Both MSVC integration tests, 1,625 library
      tests, strict Clippy, and workspace formatting passed.
      The Evidence AST models the decoded handler control flow. Runtime
      exception dispatch and unwinding remain outside its executor.
      [Verification](<D:/Aletheia-build/exception-ast-20261130/handler-control/verification.json>) ·
      [Ordinary-v1 scorecard](<D:/Aletheia-build/exception-ast-20261130/handler-control/ordinary-scorecard.json>) ·
      [SEH test](<D:/Aletheia-build/exception-ast-20261130/handler-control/seh-msvc.log>) ·
      [C++ test](<D:/Aletheia-build/exception-ast-20261130/handler-control/cxx-msvc.log>) ·
      [Library tests](<D:/Aletheia-build/exception-ast-20261130/handler-control/library.log>)
  - [x] Render corroborated `this` fields in Win64 CLI Evidence (T04-M10).
      A matching PDB and complete frame proof bind the unadjusted receiver
      to RCX. `counter::update` names the receiver `this` and prints
      `this->count` and `this->mask` with their actual memory-instruction
      links at both `/Od` and `/O2`. Static methods, hidden return buffers,
      mismatched or omitted PDBs, and incomplete decoding retain generic
      operands. The named AST matched the lifted IR on 64 seeded member
      executions. The native fixtures matched 136 return and write checks.
      All 470 ordinary-v1 structure rows, 1,625 library tests, strict
      Clippy, workspace formatting, and the release policy check passed.
      The next entries track constructor, virtual-call, destructor, and
      Workbench coverage.
      [Verification](<D:/Aletheia-build/cpp-receiver-20261130/verification.json>) ·
      [MSVC test](<D:/Aletheia-build/cpp-receiver-20261130/member-msvc.log>) ·
      [Ordinary-v1 scorecard](<D:/Aletheia-build/cpp-receiver-20261130/ordinary-scorecard.json>)
  - [x] Read C++ vtable-pointer and nested-type declarations from PDBs (T06-M8).
      The x64 reader follows vtable-pointer records to their declared shape,
      retains scoped type declarations, and records byte offsets for
      individually declared introducing virtual methods. These rows count
      toward the PDB catalog and embedded-layout budgets. The new
      `ir_types_cxx.cpp` fixture compiled with MSVC at `/Od` and `/O2`.
      `counter_base` is complete with two slots and a nested `adjustment`
      type. `combined_counter` retains its two base offsets, and virtual
      inheritance still reports an incomplete layout with declared fields.
      The CLI reports match raw TPI records, reject completeness for ten
      altered records, and reproduce 30 earlier procedure reports across
      six existing fixtures at both optimization levels. All three MSVC
      catalog tests, 1,625 library tests, strict Clippy, and formatting passed.
      Call-site slot resolution remains open.
      [Verification](<D:/Aletheia-build/cpp-type-records-20261130/verification.json>) ·
      [Raw type records](<D:/Aletheia-build/cpp-type-records-20261130/raw-type-records.json>) ·
      [MSVC tests](<D:/Aletheia-build/cpp-type-records-20261130/pdb-catalog-msvc.log>)
  - [x] Anchor Win64 C++ constructor receivers in CLI Evidence (T04-M10, T06-M8).
      The matched PDB must describe an unadjusted instance constructor with a
      void declaration, the expected CodeView flags, and a qualified name
      that agrees with its receiver class. Complete decode and a full-width
      incoming RCX use bind `this` to the first ABI slot. Virtual-base
      constructors retain an incomplete object layout. Field labels still
      require independent decoded offset and width evidence.
      All four constructors, including single, multiple, and virtual
      inheritance cases, produced typed receivers with MSVC at both /Od
      and /O2. The audit rejected 16 altered signatures and matched 30
      previous procedure reports. The four constructors at each optimization
      level retained their original lifted IR and frame reports. All 470
      ordinary-v1 CLI AST/IR reports with matching PDBs stayed byte-identical,
      and all 1,626 core and corpus library tests passed. Strict core Clippy,
      workspace formatting, and release policy checks passed.
      [Verification](<D:/Aletheia-build/cpp-constructor-20261130/verification.json>) ·
      [MSVC catalog and constructor tests](<D:/Aletheia-build/cpp-constructor-20261130/pdb-catalog-msvc.log>) ·
      [Ordinary-v1 report comparison](<D:/Aletheia-build/cpp-constructor-20261130/ordinary-matched-pdb.json>)
  - [x] Link fixed-offset C++ constructor vtable writes to PE RTTI (T06-M8).
      CLI Evidence reports the decoded full-width store, its reaching
      RIP-relative address load, and the RTTI address point and locator.
      The receiver must trace to incoming RCX at the RTTI object offset.
      Six stores were corroborated at /Od and /O2, including the two
      optimized `combined_counter` subobjects at offsets 0 and 16.
      The actual receiver spill after base calls at /Od and the dynamic
      virtual-base offset still need proof. Declared virtual call recognition
      is covered in the next entry.
      Eleven byte mutations exercised the owner, exact table address,
      receiver, write width, object offset, and constructor displacement
      guards. Eighty native fixture invocations matched all 96 checked
      vtable values. All three MSVC PDB integration tests passed. All 470
      ordinary-v1 AST/IR reports with matching PDBs and all eight fixture C
      previews matched their respective baselines byte for byte. The 1,626
      core and corpus library tests, strict core Clippy, formatting, and
      release policy checks passed.
      [Static verification](<D:/Aletheia-build/cpp-vtable-writes-20261130/verification.json>) ·
      [Native verification](<D:/Aletheia-build/cpp-vtable-writes-20261130/native-verification.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-vtable-writes-20261130/pdb-catalog-msvc.log>)
  - [x] Label declared Win64 C++ virtual call slots in CLI Evidence (T04-M10, T06-M8).
      The receiver and both pointer reads trace to the same argument
      object and fixed subobject offset. The selected declaration must
      agree with the PDB slot shape and a unique file-backed RTTI table
      for the declared receiver class. The rendered call line names the
      declared method and slot while retaining its indirect expression.
      The JSON records the slot's target for the declared class. A later
      entry tracks exact targets from a decoded vtable installation.
      A later entry covers null-preserving casts to a fixed-offset base.
      MSVC at /Od and /O2 produced six labeled calls covering
      `counter_base::update`, `counter_base::read`, and
      `mask_base::apply` through `combined_counter` at offset 16.
      Fourteen mutations checked the declaration, pointer width, slot
      alignment and bounds, matching receiver, and file-backed table proof.
      A separate control checked a register-indirect call with its own
      slot load. Across 128 native calls, all 96 declared-class slot checks
      and 32 derived override observations matched. All 470 matching-PDB
      ordinary-v1 reports, the six fixture C previews, and the six lifted IR
      and AST pairs matched their baselines. The 1,626 library tests, all
      three MSVC integration tests, strict core Clippy, workspace
      formatting, and release policy checks passed.
      [Static verification](<D:/Aletheia-build/cpp-virtual-call-20261130/verification.json>) ·
      [Native verification](<D:/Aletheia-build/cpp-virtual-call-20261130/native-verification.json>) ·
      [Register target control](<D:/Aletheia-build/cpp-virtual-call-20261130/register-target.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-virtual-call-20261130/pdb-catalog-msvc.log>)
  - [x] Recognize Win64 instance destructors and link their vtable writes to RTTI (T04-M10, T06-M8).
      A matched, unadjusted CodeView member signature must describe a
      void procedure with no explicit arguments and the exact qualified
      destructor name. The CLI Evidence header names the destructor and
      types the incoming RCX as `this`. The optimized derived case
      admits the store in a single-entry prefix and retains its partial
      frame and unresolved transfer. Deleting wrappers and dynamic base
      adjustments require separate proof.
      The /Od and /O2 fixtures confirmed six destructor receivers and
      four vtable writes. Twenty-two byte mutations and four compiler
      generated deleting wrappers exercised the conservative fallback.
      All 96 native invocations produced the expected writes, including
      64 checks of the final vtable pointer. All six lifted IR, frame,
      and C preview comparisons, 18 earlier C++ reports, and 470
      ordinary-v1 AST/IR reports matched their baselines. All 1,627
      library tests, four MSVC integration tests, strict core Clippy,
      workspace formatting, and release policy checks passed.
      [Static verification](<D:/Aletheia-build/cpp-destructor-probe-20261130/verification.json>) ·
      [Native verification](<D:/Aletheia-build/cpp-destructor-probe-20261130/native-verification.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-destructor-probe-20261130/pdb-catalog-msvc.log>)
  - [x] Show matching-PDB C++ decompilation evidence in Workbench (T04-M10, T06-M8).
      Opening a verified full PDB under **PDB Types** attaches its
      SHA-256 to subsequent Decompile requests for that sample session.
      The broker rechecks the selected bytes and sends the PE and PDB
      in separate bounded frames to the existing sandboxed worker.
      Evidence pseudocode shows typed receivers, destructor names, and
      virtual slot labels. The **C++ vtable evidence** panel shows table
      RVAs and links the decoded stores and loads to Assembly.
      **Remove PDB** restores ordinary analysis. Missing procedure records
      produce ordinary output with a warning. A mismatched PDB is rejected.
      The sandbox gate exercised the MSVC constructor, destructor and
      secondary-base virtual call and matched the CLI source, addresses
      and vtable records. It also tested missing procedure metadata, a
      mismatched PDB, and C preview engine metadata. Frontend tests
      exercised selection, removal, sample switching, stale responses,
      source navigation, and analyst rename of an annotated destructor.
      The broker test rejected unselected and replaced PDB files. All 92
      frontend tests, 31 desktop library tests, seven worker integration
      tests, 11 security policy tests, strict core and desktop Clippy,
      and frontend build and lint passed.
      [Sandboxed MSVC integration test](<D:/Aletheia-build/workbench-pdb-20261130/pdb-worker.log>) ·
      [Worker regression tests](<D:/Aletheia-build/workbench-pdb-20261130/worker.log>) ·
      [Frontend test results](<D:/Aletheia-build/workbench-pdb-20261130/frontend-tests.log>)
  - [x] Resolve Win64 virtual calls after a decoded vtable installation (T04-M10, T06-M8).
      The analysis connects a full-width store and the indirect call
      through the same incoming object and fixed subobject offset.
      One straight path with no intervening memory write or call connects
      the store to both pointer loads and the transfer. PE RTTI supplies
      a relocation-backed slot outside loader-written pointer ranges.
      Evidence pseudocode and Workbench show the resolved target RVA.
      MSVC and MASM fixtures at /Od and /O2 resolved six calls without a
      PDB. The cases cover a primary slot, a register-loaded slot, and a
      secondary-base slot. Sixteen controls covered unknown receivers,
      joins, an aliasing write, a stale pointer load, writable and
      loader-owned tables, missing relocation, and a different receiver
      at the store. Native execution checked 96 installed targets and
      96 alternate-dispatch calls. All six original IR and AST pairs
      and C previews matched their baselines. All 470 ordinary-v1 rows
      matched byte for byte, both with and without PDBs. All 1,627
      library tests, five MSVC integration tests, strict core and
      desktop Clippy, workspace formatting, and 11 security policy
      tests passed. Frontend build, lint, and all 92 tests passed.
      [Static verification](<D:/Aletheia-build/cpp-resolved-dispatch-20261130/verification.json>) ·
      [Native verification](<D:/Aletheia-build/cpp-resolved-dispatch-20261130/native-verification.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-resolved-dispatch-20261130/pdb-catalog-msvc.log>)
  - [x] Label Win64 virtual calls after a null-preserving base cast (T04-M10, T06-M8).
      Follow the full-width null comparison of the incoming argument to
      either a conditional move or both arms of an exact stack-slot join.
      The zero arm selects null, and the other arm selects the fixed-offset
      base. The vtable load and RCX must use the same selected value. The
      call remains indirect, and Workbench links the selection instruction.
      MSVC `/Od` and `/O2` covered the stack join and register selection.
      Fourteen mutated controls exercised guard polarity and width, a
      different tested value or receiver, a wrong declared offset, and
      an invalid zero or unrelated stack slot. Across 128 native calls,
      the selected subobject and vtable slot matched. Both null inputs
      faulted at the original vtable load. The two C previews and the
      lifted IR and AST pairs matched their baselines. The 470 ordinary-v1
      rows matched byte for byte in both PDB modes for AST/IR and C preview.
      All 1,627 library tests, five MSVC integration tests, strict core and
      desktop Clippy, workspace formatting, frontend build and lint, 92
      frontend tests, and 11 security policy tests passed.
      [Fixture verification](<D:/Aletheia-build/cpp-nullable-base-20261201/verification.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-nullable-base-20261201/pdb-catalog-final.log>) ·
      [Ordinary-corpus AST and IR](<D:/Aletheia-build/cpp-nullable-base-20261201/ordinary-matched-pdb.json>) ·
      [Ordinary-corpus C preview](<D:/Aletheia-build/cpp-nullable-base-20261201/ordinary-c-matched-pdb.json>)
  - [x] Render typed Win64 C++ member calls (T04-M10).
      A matched method prototype and corroborated slot supply the typed
      RCX receiver, the integer or floating-point argument locations, and
      the result. Evidence shows the member expression next to the original
      indirect operand. A straight dispatch path may spill the loaded vptr
      into an exact private local slot under conventional Win64 frame
      separation. Unsupported prototypes retain their available slot evidence.
      `/Od` and `/O2` produced ten member calls across primary, secondary,
      nullable, and mixed-register fixtures. Four aggregate controls and
      one intervening-store control kept the generic call. All 384 native
      mixed and aggregate fixture calls matched their expected results.
      The same CLI rendered `this->count` and `this->mask` at both levels
      and passed 136 native member-field checks. All 470 ordinary-v1 rows
      matched byte for byte in both symbol modes for AST/IR and C preview.
      All 1,628 library tests, six MSVC integration tests, strict core and
      desktop Clippy, formatting, and 11 security policy tests passed.
      [Member-call verification](<D:/Aletheia-build/cpp-member-expressions-20261201/verification.json>) ·
      [Receiver verification](<D:/Aletheia-build/cpp-member-expressions-20261201/member-receiver/verification.json>) ·
      [MSVC integration tests](<D:/Aletheia-build/cpp-member-expressions-20261201/pdb-catalog-final.log>) ·
      [Ordinary-corpus AST and IR](<D:/Aletheia-build/cpp-member-expressions-20261201/ordinary-matched-pdb.json>) ·
      [Ordinary-corpus C preview](<D:/Aletheia-build/cpp-member-expressions-20261201/ordinary-c-matched-pdb.json>)
  - [x] Annotate Win64 FNV-1, FNV-1a, and djb2 byte loops (T04-M11).
      The recognizer requires a zero-length guard, a single-entry
      byte loop with an unsigned cursor bound, and the final accumulator
      as the return value. It checks the byte load, width, seed,
      multiplier, and arithmetic order. Workbench links the contributing
      instructions and displays exact 64-bit constants.
      Both `/O1` and `/O2` recognized the four fixtures. Eight
      source-level near misses and ten machine-code controls produced
      no annotation. All 16 fixture reports matched their baselines
      after removing the new evidence field. All 940 ordinary-v1 reports
      matched across stripped and matching-PDB runs.
      T04-M11 also tracks CRC32, Murmur, and the remaining memory-loop
      idioms.
      [CLI verification](<D:/Aletheia-build/t04-hash-recurrences-20261203/verification.json>) ·
      [MSVC fixture](<D:/Aletheia-build/t04-hash-recurrences-20261203/01-msvc.log>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-hash-recurrences-20261203/ordinary-comparison.json>) ·
      [Workbench tests](<D:/Aletheia-build/t04-hash-recurrences-20261203/06-workbench.log>)
  - [x] Annotate reflected IEEE CRC-32 and CRC-32C bit recurrences (T04-M11).
      The Win64 proof checks the zero-length exit, unsigned byte cursor,
      all-ones seed, final complement, and data dependency from each
      loaded byte through eight steps with a single known polynomial.
      MSVC `/O1` uses a counted inner loop and `/O2` unrolls it.
      The CLI and Workbench link the seed, polynomial sites, loop edges,
      and final complement to decoded instructions.
      Four positive fixtures matched their baselines after removing
      the annotation. Two altered-polynomial builds and sixteen
      machine-code controls produced no evidence. The fixture DLLs
      matched 432 native comparisons. All 940 ordinary-v1 reports
      matched their stripped and matching-PDB baselines.
      [CLI verification](<D:/Aletheia-build/t04-crc-recognition-20261203/verification.json>) ·
      [Native fixtures](<D:/Aletheia-build/t04-crc-fixture-baseline-20261203/native-baseline.json>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-crc-recognition-20261203/ordinary-comparison.json>) ·
      [Workbench tests](<D:/Aletheia-build/t04-crc-recognition-20261203/02-workbench.log>)
  - [x] Annotate zero-seeded MurmurHash3 x86-32 on Win64 (T04-M11).
      The proof follows the aligned block count, four-byte little-endian
      load, modular update, every tail length, and the finalizer. It
      checks the decoded Win64 home-slot saves and restores. The CLI
      and Workbench link exact constants, loads, and control-flow evidence
      to native instructions.
      Both MSVC optimization levels recognized the complete implementation.
      Four source-level changes and twenty machine-code controls produced
      no annotation. All six fixture reports matched after removing the
      annotation. The fixtures passed 498 native comparisons, and all 940
      ordinary-v1 reports matched their stripped and matching-PDB baselines.
      [CLI verification](<D:/Aletheia-build/t04-murmur-recognition-20261203/verification.json>) ·
      [Native fixtures](<D:/Aletheia-build/t04-murmur-fixture-baseline-20261203/baseline.json>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-murmur-recognition-20261203/ordinary-comparison.json>) ·
      [Workbench tests](<D:/Aletheia-build/t04-murmur-recognition-20261203/02-workbench.log>)
  - [x] Recognize Win64 scalar memory loops and verify the T04-M11 fixture gate.
      The CLI and Workbench cite the guard, loop edge, and proved byte
      access order for forward copies, fills, NUL-terminated lengths,
      and unsigned comparisons. The proof checks the zero-count and normal
      returns, the length scan's initial read, and the comparison's
      exact first differing byte result. The emitted C preserves the
      original reads and writes, including overlapping forward copies.
      MSVC `/O1` and `/O2` recognized all eight positive rows.
      Four source-level near misses and eighteen machine-code mutations
      were refused. All twelve fixture reports matched their baselines
      after removing the evidence field. The original and recompiled C
      fixtures each passed 1,170 cases, with 1,044 guard-page cases
      across both sets and 7,682 ordered byte accesses checked in C.
      The ordinary-v1 sweep matched all 940 reports after removing the
      evidence field. Optimized `musl_strlen` earned the length annotation
      in both symbol modes, and its recompiled C matched the frozen native
      function on 257 cases with the terminator next to a guard page.
      [CLI verification](<D:/Aletheia-build/t04-memory-loop-recognition-20261203/verification.json>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-memory-loop-recognition-20261203/ordinary-comparison.json>) ·
      [Native `musl_strlen` replay](<D:/Aletheia-build/t04-memory-loop-recognition-20261203/musl_strlen-native-replay.json>) ·
      [C replay](<D:/Aletheia-build/t04-memory-loop-fixture-baseline-20261203/replay-results.json>) ·
      [Guard pages](<D:/Aletheia-build/t04-memory-loop-fixture-baseline-20261203/guard-pages.json>) ·
      [Access traces](<D:/Aletheia-build/t04-memory-loop-fixture-baseline-20261203/access-trace-results.json>)
  - [ ] Recompile every Win64 `ir_msvc.rs` fixture on its M3 inputs (T04-M12).
    - [x] Share the Win64 C replay ABI between the MSVC fixtures and corpus scorer.
      `runtime/aletheia_rt.h` defines the fixed-width types and hook declarations
      without system headers or macro definitions. The two runners also share
      the volatile scalar memory hooks and the scorer uses the checked-in
      divide-error stub. Fixture-specific hooks still trace call and memory
      effects where the input plan requires them.
    - [x] Replay all six `ast_memory_loops.c` exports through the shared runtime.
      The `/O1` and `/O2` source DLLs and their `/Od` and `/O2` C rebuilds
      agree on 3,904 paired cases, including 1,044 with guard pages.
      The cases verify exact returns, destination bytes, forward-copy
      overlap order, and the last permitted read at the guard page.
      All 103 Win64 fixture tests passed. The corpus scorer also validated
      2,000 input cases over 20 division and aggregate rows across the
      default and matching-PDB runs.
      [Native replay](<D:/Aletheia-build/t04-shared-c-runtime-20261203/01-msvc-recompile.log>) ·
      [Win64 suite](<D:/Aletheia-build/t04-shared-c-runtime-20261203/02-msvc-full.log>) ·
      [Corpus scorer](<D:/Aletheia-build/t04-shared-c-runtime-20261203/05-score-native.log>)
    - [x] Replay `ir_integer.c` through the shared runtime at both build levels.
      Register `BTC` emits a width-masked XOR when its flags are dead. The
      register write preserves the untouched lanes for a 16-bit destination
      and clears the high dword for a 32-bit destination. The renderer keeps
      Evidence when the flags are live or the operand is in memory.
      The `/Od` and `/O2` source builds and both C rebuild levels passed all
      106 M3 inputs, matching the return and three output words in each of
      424 comparisons. Dedicated MASM fixtures added 5,640 comparisons of
      wrapped indices, partial writes, and a register serving as both
      destination and index. Replacing XOR with OR changed both the return
      and the final output word on the existing signed-minimum input.
      All 940 ordinary-v1 CLI reports matched their baselines across the two
      symbol modes.
      [Integer replay](<D:/Aletheia-build/t04-integer-replay-20261203/02-integer-attempt.log>) ·
      [Bit-complement replay](<D:/Aletheia-build/t04-integer-replay-20261203/03-bit-complement-native.log>) ·
      [Mutation check](<D:/Aletheia-build/t04-integer-replay-20261203/08-integer-mutation.json>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-integer-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the Win64 switch fixtures on their M3 inputs.
      The C renderer proves nested table setup jointly when a setup register
      is used only by another projected dispatch. It requires dead setup
      outputs on every case edge and requires every table in the joint proof
      to appear in the emitted C. Remapped cases retain their recovered order
      and fallthrough. The simple, nested, remapped,
      and loop fixtures matched native returns and output words where present
      in 1,336 comparisons across `/Od` and `/O2` rebuilds. The two nested
      controls kept both tables in IR and fell back to Evidence when a case
      consumed the table base or a flag set by dispatch. All 940 ordinary-v1
      reports matched their baselines. The previous and current CLI both add
      repeated Evidence mappings for one epilogue in the generated `/Od`
      remapped DLL.
      [Switch replay](<D:/Aletheia-build/t04-switch-replay-20261203/08-switch-replay.log>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-switch-replay-20261203/ordinary-comparison.json>) ·
      [Epilogue mapping observation](<D:/Aletheia-build/t04-switch-replay-20261203/04-switch-replay-final.log>)
    - [x] Replay the short-circuit and loop-control fixtures on their M3 inputs.
      For joined branch flags, the C renderer proves a supported integer
      comparison reaches the branch on every path and captures its result at
      the comparison. The capture survives register changes and supplies
      `posttest_controls`' loop condition on both paths to the latch.
      The three loop-control and three short-circuit exports matched native
      returns in 2,124 comparisons across `/Od` and `/O2` C rebuilds, including
      null inputs on short-circuited memory reads. Another 1,128 comparisons
      covered joins with different operand widths and a later register write.
      A path with flags from an arithmetic update retained Evidence. All 940
      ordinary-v1 CLI reports matched their baselines.
      [Loop replay](<D:/Aletheia-build/t04-loop-replay-20261203/01-loop-attempt.log>) ·
      [Short-circuit replay](<D:/Aletheia-build/t04-loop-replay-20261203/02-short-circuit.log>) ·
      [Joined comparisons](<D:/Aletheia-build/t04-loop-replay-20261203/03-joined-comparisons.log>) ·
      [Ordinary corpus](<D:/Aletheia-build/t04-loop-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the multi-hop and mixed-width Win64 call fixtures.
      The multi-hop replay links the emitted entry, middle function, and
      five-argument leaf. The stack-call replay links both emitted bodies,
      including the 64-bit sixth argument and return. On 70 multi-hop and
      72 stack-call inputs, the traced native builds matched the original
      untraced returns. The C rebuilds matched those returns and the ordered
      call identities and arguments in 568 comparisons across `/Od` and
      `/O2` source and replay builds. A control that truncated only the
      recorded sixth argument changed the trace while preserving the return.
      The production CLI's SHA-256 matched the binary from the loop replay.
      [Multi-hop replay](<D:/Aletheia-build/t04-call-chain-replay-20261203/02-call-chain-trace.log>) ·
      [Stack-call replay](<D:/Aletheia-build/t04-call-chain-replay-20261203/03-stack-call-trace.log>) ·
      [Trace truncation control](<D:/Aletheia-build/t04-call-chain-replay-20261203/07-wide-trace-mutation.json>)
    - [x] Extend native C replay to the signed and unsigned division fixtures.
      All eight 8-, 16-, 32-, and 64-bit exports emit C and replay at
      `/Od` and `/O2`. The 1,948 existing normal cases and 20 new fault cases
      matched for 3,936 comparisons. The replay compares the full exported
      quotient, the stored remainder, the Windows exception class, and
      memory written before the fault. The narrow assembly exports
      explicitly extend their quotients to EAX to establish the result
      width without debug information. The unsigned 128-by-64-bit path
      uses the shared Win64 division runtime. All 940 frozen ordinary
      reports were identical as JSON across the two symbol modes.
      [Native division replay](<D:/Aletheia-build/t04-division-replay-20261203/01-division-native.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-division-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the eight wide multiply exports with live carry and overflow.
      The 576 existing native input pairs matched both `/Od` and `/O2` C
      rebuilds for 1,152 comparisons of the low product and full 24-byte
      output buffer, including the high half, carry, and overflow. The
      narrow assembly exports explicitly zero-extend their low product
      into EAX. C derives the shared carry and overflow value from the
      captured halves and requires a product definition on every reaching
      path. Native SETcc and CMOV controls added 1,072 comparisons,
      including a join of signed and unsigned products.
      All 940 frozen ordinary reports were identical as JSON.
      [Native multiplication replay](<D:/Aletheia-build/t04-wide-multiply-replay-20261203/01-multiply-native.log>) ·
      [Flag controls](<D:/Aletheia-build/t04-wide-multiply-replay-20261203/06-flag-controls.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-wide-multiply-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the seven Win64 bit-scan-forward exports.
      The 476 native inputs matched both `/Od` and `/O2` C rebuilds in
      952 comparisons. C reads the operand once, captures ZF, and uses
      ordinary fixed-width integer operations to recover the lowest set
      bit index. The zero-input proof follows the known flag through the
      CFG and requires every undefined destination lane to stay unobserved
      until overwritten. The three memory widths matched 408 boundary reads
      and six access faults at the first inaccessible byte. All 940 frozen
      ordinary reports were identical as JSON.
      [Native bit-scan replay](<D:/Aletheia-build/t04-bit-scan-replay-20261203/01-bit-scan-native.log>) ·
      [Protected-page controls](<D:/Aletheia-build/t04-bit-scan-replay-20261203/06-guard-controls.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-bit-scan-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the 16 legacy packed-dword and XMM byte-shift exports.
      The 1,024 original inputs matched both C rebuild levels in 2,048
      comparisons of the full 256-bit result. C tracks which vector bytes
      are defined and retains the original upper lanes on legacy XMM
      writes. The runtime issues one native 128-bit or 256-bit access at
      each memory operand, with the original alignment rule. Another 192
      guard-page, unaligned, and overlap comparisons matched, including
      88 access faults.
      The frozen C inventory gained `XXH32_copyState` and `XXH64_reset`
      in both symbol modes. Both passed the native scorer on 40 frozen
      inputs per mode. The other 936 reports matched the baseline.
      [Packed-dword replay](<D:/Aletheia-build/t04-packed-vector-replay-20261203/01-packed-native.log>) ·
      [Memory controls](<D:/Aletheia-build/t04-packed-vector-replay-20261203/06-packed-controls.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-packed-vector-replay-20261203/ordinary-comparison.json>) ·
      [Native score](<D:/Aletheia-build/t04-packed-vector-replay-20261203/05-packed-score.log>)
    - [x] Replay the six legacy packed memory copies and the 12 VEX packed
      move forms. The complete output buffers matched in another 240
      comparisons at `/Od` and `/O2`, including the upper-half clearing
      of VEX 128-bit loads and copies.
      [Win64 fixture suite](<D:/Aletheia-build/t04-packed-vector-replay-20261203/02-fixtures-final.log>)
    - [x] Replay `avx_zero_upper` and `avx_zero_all` with private XMM saves.
      The proof tracks full 16-byte save slots across fixed stack adjustments
      and intersects the saved and restored facts at every join. Each return
      must preserve XMM6 through XMM15. Both exports and three controls matched
      their complete output buffers in 160 native comparisons across `/Od`
      and `/O2`. The controls cover an aligned save across a nested stack
      adjustment, a branch that bypasses the save and restore, and the upper
      lane clearing of a VEX restore. The native caller seeded all ten
      nonvolatile registers and caught a deliberately omitted XMM15 restore.
      All five functions passed the scorer's C grammar and runtime contract.
      All 940 frozen ordinary reports matched the preceding projection.
      [Compiled C replay](<D:/Aletheia-build/t04-avx-nonvolatile-replay-20261203/06-frame-controls.log>) ·
      [Native ABI control](<D:/Aletheia-build/t04-avx-nonvolatile-replay-20261203/00-abi-control.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-avx-nonvolatile-replay-20261203/07-contract-check.log>) ·
      [Win64 fixture suite](<D:/Aletheia-build/t04-avx-nonvolatile-replay-20261203/02-fixtures-native.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-avx-nonvolatile-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the 56 AVX packed arithmetic and square-root exports.
      The native runtime preserves lane order, the 128-bit forms' cleared
      upper lanes, and MXCSR controls and status. Each memory source is read
      once at the original width. Both rebuild levels matched all 10,752
      original cases, including NaN payloads, denormals, rounding modes and
      EFLAGS observations. The constant flags from `cmp reg, reg` matched
      native execution for all 16 SETcc conditions at both rebuild levels.
      Another 32 comparisons checked aliasing, guard
      pages and FP exceptions, including 20 matching faults and access-fault
      precedence over an unmasked divide. All 56 emitted units passed the
      scorer's C grammar and hook checks. All 940 frozen ordinary reports
      matched the preceding projection.
      [Win64 replay](<D:/Aletheia-build/t04-avx-packed-float-replay-20261203/01-focused.log>) ·
      [Constant flag controls](<D:/Aletheia-build/t04-avx-packed-float-replay-20261203/06-constant-flags.log>) ·
      [Fault and overlap controls](<D:/Aletheia-build/t04-avx-packed-float-replay-20261203/02-fp-fault-controls-final.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-avx-packed-float-replay-20261203/07-contract-check.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-avx-packed-float-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the 28 AVX scalar arithmetic and square-root exports, two
      AVX scalar-move exports, and a legacy scalar load followed by an XMM
      store. The proof follows the exact scalar and merge lanes through
      register aliases and clears the VEX upper lanes. The 4,688 comparisons
      at `/Od` and `/O2` matched the complete native records. The memory
      arithmetic forms also matched the XMM0 return bits. A separate caller
      checked 36 raw `float` and `double` returns directly in XMM0, including
      signaling NaNs. The 52 guard-page, aliasing and exception comparisons
      included 28 matching faults. All 31 units passed the scorer's C grammar
      and hook checks. `XXH64_copyState` gained C in both frozen symbol modes
      and validated all 18 cases in each. The other 938 reports matched.
      [Win64 replay](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/02-fixtures.log>) ·
      [Raw XMM returns](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/02-scalar-return.log>) ·
      [Memory and FP fault controls](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/02-fp-fault-controls.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/07-contract-check-final.log>) ·
      [Frozen replay](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/08-frozen-score-final.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-avx-scalar-replay-20261203/ordinary-comparison.json>)
    - [x] Replay all 448 legacy SSE and AVX floating-point comparison-mask
      exports. Each helper uses the original immediate predicate, and the C
      projection preserves legacy upper lanes, AVX scalar merge lanes and
      AVX upper-lane clearing. All 64,512 comparisons at `/Od` and `/O2`
      matched the native result, integer flags and MXCSR records. The 144
      additional checks covered legacy alignment, exact scalar and packed
      reads, aliasing and FP exceptions, including 84 matching faults.
      All 448 emitted units passed the scorer's C grammar and hook checks.
      All 940 frozen ordinary reports matched the preceding projection.
      [Win64 replay](<D:/Aletheia-build/t04-float-mask-replay-20261203/01-focused.log>) ·
      [Alignment and FP fault controls](<D:/Aletheia-build/t04-float-mask-replay-20261203/02-mask-fault-controls.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-float-mask-replay-20261203/07-contract-check.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-float-mask-replay-20261203/ordinary-comparison.json>)
    - [x] Replay all 20 SSE and AVX reciprocal and reciprocal-square-root
      estimate exports. The C runtime executes the matching native estimate
      opcode and keeps the original memory width and alignment. It preserves
      legacy destination lanes, keeps the VEX scalar merge, and clears VEX
      upper lanes. Both rebuild levels matched all 57,680 native vector,
      flags, and MXCSR records. The 120 fault and aliasing checks included
      44 matching faults. Six lane tests verified where C can observe the
      result and where unknown source or merge lanes require Evidence.
      All 20 emitted units passed the scorer's C grammar and hook checks.
      All 940 frozen ordinary reports matched the preceding projection.
      [Win64 replay](<D:/Aletheia-build/t04-float-estimate-replay-20261203/01-focused-final.log>) ·
      [Memory and lane controls](<D:/Aletheia-build/t04-float-estimate-replay-20261203/02-guards.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-float-estimate-replay-20261203/07-contract-check.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-float-estimate-replay-20261203/ordinary-comparison.json>)
    - [x] Inventory C projection across the Win64 fixture DLLs listed in the
      AST integration log. Across 178 distinct fixture identities, 996
      named export rows emit C and 500 emit Evidence, including deliberate
      refusal controls. The inventory records each binary hash, export RVA,
      IR operation counts and diagnostics. The packed conversion, F16C and
      FMA3 families account for 48, 36 and 192 Evidence rows respectively.
      Recompilation and native validation remain tracked by fixture input plan.
      [Fixture projection inventory](<D:/Aletheia-build/t04-float-estimate-replay-20261203/win64-fixture-projection.json>)
    - [x] Replay all 48 SSE2 and AVX packed conversion exports. The C runtime
      uses the matching native conversion and reads each memory operand at
      its original 8-, 16-, or 32-byte width. The lane proof checks the exact
      register input width and accounts for narrowed results, legacy upper
      lanes, and VEX zeroing. Both rebuild levels matched 49,152 native
      vector, flags, and MXCSR records. The 420 boundary, aliasing and
      exception checks included 240 matching faults. Seven lane controls
      checked partial inputs, preserved lanes, and a register alias.
      All 48 emitted units passed the scorer's C grammar and hook checks.
      The fixture inventory rose to 1,044 C rows of 1,496, with all 1,448
      other rows unchanged. All 940 frozen ordinary reports matched.
      [Win64 replay](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/01-focused.log>) ·
      [Memory, exceptions and lane controls](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/02-guards.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/ordinary-comparison.json>)
    - [x] Replay all 36 F16C register and memory exports. Both rebuild
      levels matched 143,360 native result, destination, flags, and MXCSR
      records, including every binary16 bit pattern at both widening widths.
      The 8- and 16-byte `vcvtps2ph` stores use the native memory form at
      the mapped destination. The 384 relocated-address comparisons
      included 276 matching faults and checked access-fault precedence
      over invalid-operation and inexact exceptions. Eight lane controls
      checked the exact widening input, upper-lane zeroing, and preservation
      of the source across narrowing stores. All 36 emitted units passed
      the scorer's C grammar and hook checks. The fixture inventory rose
      to 1,080 C rows of 1,496, with all 1,460 other rows unchanged.
      All 940 frozen ordinary reports matched the preceding build.
      [Win64 replay](<D:/Aletheia-build/t04-f16c-replay-20261203/01-focused.log>) ·
      [Mapped memory, exceptions and lane controls](<D:/Aletheia-build/t04-f16c-replay-20261203/02-guards.log>) ·
      [F16C store ordering controls](<D:/Aletheia-build/t04-packed-conversion-replay-20261203/f16c-native-store-order.json>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-f16c-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-f16c-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-f16c-replay-20261203/ordinary-comparison.json>)
    - [x] Replay all 192 FMA3 exports with the encoded operand order.
      Three scalar encodings and their swapped-multiplicand controls agreed
      on the finite input. Swapping the multiplicands changed the selected
      NaN in all four multiple-NaN inputs. The emitted C keeps those operand
      roles, the original memory read width, and scalar merge lanes.
      Both rebuild levels matched 49,152 native vector, flags, and MXCSR
      records. Another 1,536 relocated memory and exception comparisons
      included 768 matching faults. The six register-alias forms matched
      384 records, and nine lane controls checked exact input requirements.
      All 192 emitted units passed the scorer's C grammar and hook checks.
      The fixture inventory rose to 1,272 C rows of 1,496, with all 1,304
      other rows unchanged. All 940 frozen ordinary reports matched.
      [Win64 replay](<D:/Aletheia-build/t04-fma3-replay-20261203/01-focused.log>) ·
      [Relocated memory and lane controls](<D:/Aletheia-build/t04-fma3-replay-20261203/02-guards.log>) ·
      [Register alias replay](<D:/Aletheia-build/t04-fma3-replay-20261203/06-register-alias.log>) ·
      [Native FMA operand-order controls](<D:/Aletheia-build/t04-f16c-replay-20261203/fma-operand-order.json>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-fma3-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-fma3-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-fma3-replay-20261203/ordinary-comparison.json>)
    - [x] Replay the 42 named scalar exports in the move, arithmetic,
      comparison, conversion, and selection fixtures. Both rebuild levels
      matched 7,736 native records on the original input plans, including
      scalar returns, exact memory widths, MXCSR, branches and SETcc.
      Another 196 relocated-memory comparisons covered all 16 conditions
      and matched 86 faults. The 36 raw ABI comparisons retained exact
      NaN payloads, including signaling NaNs. The scalar comparison join
      matched 32 additional native records, and a join mixing integer and
      scalar flag definitions retained Evidence. The scorer accepted all
      42 emitted units. The fixture inventory rose to 1,314 C rows of
      1,496, with the other 1,454 rows unchanged. All 940 frozen ordinary
      reports matched the preceding build.
      [Win64 replay](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/01-focused.log>) ·
      [Relocated memory and condition controls](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/02-guards.log>) ·
      [Raw scalar ABI](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/06-scalar-abi.log>) ·
      [Flag join controls](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/10-flags-join.log>) ·
      [Scorer contract check](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-legacy-scalar-replay-20261203/ordinary-comparison.json>)
    - [ ] Replay the 56 unsigned scalar conversion exports. All 56 now
      emit C and build with the shared runtime at `/Od` and `/O2`.
      Decoding the original exports and all 44 runtime helpers verified
      the integer and scalar widths, embedded rounding, and SAE. The
      reference checks matched 45,440 cases, including 4,010 modeled
      traps. Native replay of the original and both C rebuilds still
      requires an AVX-512F host.
      The projection map rose to 1,370 C rows of 1,496. The other 1,440
      export rows and all 940 ordinary-v1 reports matched their baselines.
      All 56 emitted functions passed the scorer's C and runtime contract.
      [Fixture build and reference cases](<D:/Aletheia-build/t04-unsigned-scalar-replay-20261203/01-unsigned.log>) ·
      [Runtime encoding audit](<D:/Aletheia-build/t04-unsigned-scalar-replay-20261203/encoding-audit.json>) ·
      [Scorer contract](<D:/Aletheia-build/t04-unsigned-scalar-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-unsigned-scalar-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-unsigned-scalar-replay-20261203/ordinary-comparison.json>)
    - [x] Replay Win64 narrow register shifts, rotates, and standalone
      dividend sign extensions. The C renderer masks CL, saturates narrow
      arithmetic right shifts, and reduces rotate counts for the result while
      IR retains the count used to determine which flags are defined.
      Branches can reuse comparisons across a rotate when all their flags
      survive it, including at a join. The carry and undefined-overflow
      controls retain Evidence. Standalone CBW, CWD, CDQ, and CQO preserve
      the register lanes specified by each instruction.
      Return recovery follows the lanes preserved by partial accumulator
      writes on every return path. Matching PDBs can still give the function
      its declared narrower result when the required lanes are proved.
      The 29 exports matched 315,096 native comparisons at `/Od` and `/O2`,
      including every CL byte. The rotate flag probe matched 576 records.
      Coverage rose from 1,370 to 1,376 of 1,496 existing fixture rows.
      The stripped ordinary corpus gained `checked_mul_u32` and retained its
      previous C rows. Its 81 frozen cases matched returns and output bytes
      at both rebuild levels in both symbol modes. The same replay checked
      263 image-backed inputs for `word_result` in each configuration.
      Of 940 ordinary reports, 937 matched exactly. In addition to the new
      projection, two `quicksort_i32` reports cite the next unsupported
      instruction and retain the same Evidence text.
      [Register fixture replay](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/01-shifts.log>) ·
      [Native rotate flags](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/rotate-flags-native.json>) ·
      [Return-width replay](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/return-width-native-replay.json>) ·
      [Scorer contract](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-narrow-shift-replay-20261203/ordinary-comparison.json>)
    - [x] Replay Win64 memory shifts and rotates. Each external memory
      operand goes through one native read-modify-write instruction.
      Private stack locals use width-bounded C expressions. A masked-zero
      immediate retains the reaching flags and can still fault as a write.
      The recompiled fixtures matched 153,120 native comparisons at
      `/Od` and `/O2`, including 1,728 matching write faults. The matrix
      covered all five operations at all four widths, every CL byte,
      immediate zero and overshift cases, and the original `shl_memory`
      export. A separate replay matched 2,560 comparisons of returns and
      memory bytes in a relocated image. Coverage rose to 1,377 of 1,496
      fixture exports. The other 1,495 rows and all 940 ordinary reports
      matched the previous build.
      [Native fixture replay](<D:/Aletheia-build/t04-memory-shift-replay-20261203/02-memory-shifts.log>) ·
      [Helper encoding audit](<D:/Aletheia-build/t04-memory-shift-replay-20261203/helper-encodings.json>) ·
      [Relocated image replay](<D:/Aletheia-build/t04-memory-shift-replay-20261203/image-replay.json>) ·
      [Scorer contract](<D:/Aletheia-build/t04-memory-shift-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-memory-shift-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-memory-shift-replay-20261203/ordinary-comparison.json>)
    - [x] Lift and replay the Win64 BMI2 shifts SHLX, SHRX and SARX.
      The IR represents a separate source and count, and preserves the
      flags that reach later instructions. C projection covers 32- and
      64-bit register and memory source forms, including a local stack
      operand and a destination that aliases its count. Recompiled C
      matched 167,476 native comparisons at /Od and /O2 across 11
      exports. Another 43,764 comparisons covered all six memory forms
      and a dead-result load, including 252 matching read faults.
      The pinned fixture inventory gained SHLX in the original
      `ast_variable_shifts` DLL, for 1,378 of 1,496 exports. The other 1,495
      rows and all 940 ordinary-v1 reports matched the prior build.
      [BMI2 fixture replay](<D:/Aletheia-build/t04-bmi2-shift-replay-20261203/native-replay.log>) ·
      [Protected-page replay](<D:/Aletheia-build/t04-bmi2-shift-replay-20261203/guard-replay.log>) ·
      [Scorer contract](<D:/Aletheia-build/t04-bmi2-shift-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-bmi2-shift-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-bmi2-shift-replay-20261203/ordinary-comparison.json>)
    - [x] Lift Win64 SHLD and SHRD and replay count-proved forms. The IR
      models the result and defined flags for all three operand widths.
      C requires a proven effective count at most 16 for variable
      16-bit forms. An immediate masked to zero keeps the reaching
      flags. A nonzero immediate can feed an adjacent zero test.
      A masked-zero memory count still executes one native
      read-modify-write. Recompiled C matched 112,136 register
      comparisons and 43,764 memory comparisons at /Od and /O2,
      including 504 matching write faults. Another 10,240 comparisons
      matched returns and writes to relocated image data. The pinned
      fixture inventory gained SHLD for 1,379 of 1,496 exports, and
      all 940 frozen ordinary reports matched the prior build. Native
      probes verified 38,880 register and flag cases and 414 guarded memory cases.
      [Fixture replay](<D:/Aletheia-build/t04-double-shift-replay-20261203/native-focused.log>) ·
      [Relocated image replay](<D:/Aletheia-build/t04-double-shift-replay-20261203/image-replay.json>) ·
      [Scorer contract](<D:/Aletheia-build/t04-double-shift-replay-20261203/07-contract-check.log>) ·
      [Fixture projection delta](<D:/Aletheia-build/t04-double-shift-replay-20261203/fixture-projection-delta.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-double-shift-replay-20261203/ordinary-comparison.json>) ·
      [Register probe](<D:/Aletheia-build/t04-double-shift-semantics-20261203/native-results.json>) ·
      [Memory probe](<D:/Aletheia-build/t04-double-shift-semantics-20261203/native-memory-results.json>)
    - [x] Project additional live-flag consumers of SHLD and SHRD.
      At a known nonzero effective count, C can use CF, SF, ZF, and PF in
      branches, SETcc, and CMOVcc. It can also use OF when the count is one, and
      forward CF to a rotate through carry. The memory helper returns flags
      from the same read-modify-write. Undefined overflow and unproved
      variable counts retain Evidence output.
      Recompiled C matched 922,240 native comparisons across all 440
      nonzero, defined immediate-count combinations of direction, width,
      and operand form at `/Od` and `/O2`. The targeted register and
      memory fixtures matched another 67,896 comparisons, including
      48 protected-page write faults. All 1,496 prior fixture projections
      and 940 frozen ordinary reports matched the previous build exactly.
      [All defined immediate counts](<D:/Aletheia-build/t04-double-shift-flags-20261203/all-flags-replay.json>) ·
      [Targeted native replay](<D:/Aletheia-build/t04-double-shift-flags-20261203/focused.log>) ·
      [Scorer runtime contract](<D:/Aletheia-build/t04-double-shift-flags-20261203/scorer-contract.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-double-shift-flags-20261203/ordinary-comparison.json>)
    - [x] Lift and replay RCL and RCR, with CLC, STC and CMC. C uses
      the reaching carry from supported comparisons, bit tests, control
      instructions and rotates. It can use outgoing carry in another
      rotate or a carry predicate. Evidence covers unsupported incoming
      carry and live overflow. Memory hooks preserve write access when
      the effective distance is zero. Recompiled C matched 212,904
      register comparisons, 62,520 guarded memory comparisons including
      720 write faults, and 10,240 comparisons on relocated image data.
      The new fixture projects 25 of its 27 exports to C. The pinned
      1,496 fixture rows and 940 frozen ordinary reports all matched
      the prior build.
      [Fixture replay](<D:/Aletheia-build/t04-carry-rotate-replay-20261203/focused.log>) ·
      [Relocated image replay](<D:/Aletheia-build/t04-carry-rotate-replay-20261203/image-replay.json>) ·
      [Scorer contract](<D:/Aletheia-build/t04-carry-rotate-replay-20261203/07-contract-check.log>) ·
      [Fixture projections](<D:/Aletheia-build/t04-carry-rotate-replay-20261203/carry-fixture-projection.json>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-carry-rotate-replay-20261203/ordinary-comparison.json>) ·
      [Carry-rotate register probe](<D:/Aletheia-build/t04-carry-rotate-semantics-20261203/native-results.json>) ·
      [Carry-rotate memory probe](<D:/Aletheia-build/t04-carry-rotate-semantics-20261203/native-memory-results.json>)
    - [x] Lift and replay BMI2 RORX through IR evaluation and C preview.
      The native probe checked 6,144 results and flag states. Recompiled C
      matched 16,944 native comparisons at `/Od` and `/O2` across every
      immediate, both operand widths, and register and memory sources.
      The memory fixtures covered 16 read faults on protected pages,
      including masked-zero counts and unused results. The 1,496 pinned
      fixture projections and 940 frozen ordinary reports matched the
      prior build exactly.
      [All encoded counts](<D:/Aletheia-build/t04-rorx-replay-20261203/all-encoding-replay.json>) ·
      [Native fixture replay](<D:/Aletheia-build/t04-rorx-replay-20261203/focused.log>) ·
      [Frozen report comparison](<D:/Aletheia-build/t04-rorx-replay-20261203/ordinary-comparison.json>) ·
      [Native RORX probe](<D:/Aletheia-build/t04-rorx-semantics-20261203/native-results.json>)
- [x] Accept the `ordinary-v1` Win64 corpus freeze for decompiler qualification.
  The accepted record pins 19 programs, 38 variants, and 470 exact identity
  rows, with 235 at each optimization level. Both rows for each of the two
  identities without an oracle plan stay in the denominators. Independent
  clean regeneration and artifact checks matched the locked baseline.
  The independently reviewed WP8 round-8 headline score validated 57 of
  235 `/Od` and 88 of 235 `/O2` functions, for 145 of 470 at
  `refs/aletheia/pins/wp8-r8`. Both optimization levels are below the 80%
  acceptance threshold. The supplemental matching-PDB score validated 61
  and 89 functions, for 150 of 470. The two runs in each mode produced
  byte-identical scorecards.
  The later pinned pre-test-latch replay validated 59 of 235 `/Od`
  and 90 of 235 `/O2` without PDBs, for 149 of 470. With matching
  PDBs it validated 64 of 235 `/Od` and 92 of 235 `/O2`, for 156 of
  470. Each mode's two scorecards were byte-identical. All 470 rows
  and all 38 matching PDB identities were checked. This score predates
  the scorer's support for emitted `continue;`.
  The pinned CRT and loop-scorer replay validated 62 of 235 /Od
  and 94 of 235 /O2 functions without PDBs, for 156 of 470.
  With matching PDBs it validated 67 of 235 /Od and 96 of 235
  /O2 functions, for 163 of 470. Both runs in each mode were
  byte-identical. Each mode gained the same seven validated rows
  and retained every previously validated row.
  The joined coverage map pairs the projection inventory with both native
  scorecards by variant, export, and RVA. It retains all 470 rows and
  records matching source paths for both replay builds. Without PDBs,
  125 rows first stop at a call, 106 at C projection, 46 at frame recovery,
  19 at another instruction, and 11 at returns or other transfers.
  Of the 106 projection rows, 105 already have a complete frame scan.
  [Per-function coverage and native replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/coverage-with-native-replay.json>) ·
  [Projection and frame inventory](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/frame-projection-inventory.json>) ·
  [CRT and loop-scorer replay](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/full-native-score/verification.json>) ·
  [Validated row delta](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/crt-tail-catalog/full-native-score/delta-from-pretest.json>) ·
  [Later no-PDB scorecard](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/full-native-score/run1.scorecard.json>) ·
  [Later supplemental scorecard](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/full-native-score/pdb1.scorecard.json>) ·
  [Replay verification](<D:/Aletheia-build/irreducible-ast-baseline-20261129/structure-comparator/pretest-shared-latch/full-native-score/verification.json>) ·
  [Accepted round-8 headline scorecard](<D:/Aletheia-build/claude-evidence/WP8/round8/full/run1.scorecard.json>) ·
  [Round-8 matching-PDB scorecard](<D:/Aletheia-build/claude-evidence/WP8/round8/full/pdb1.scorecard.json>) ·
  [Accepted round-5 scorecard](<D:/Aletheia-build/claude-evidence/WP8/round5/full/run1.scorecard.json>) ·
  [Freeze record and acceptance evidence](../test-corpus/frozen/EVIDENCE.md)
- [x] Add the shared program model and loaders (T13-P3). PE, ELF,
  Mach-O, raw, and recovered artifacts share one static address map.
  File-backed ranges borrow the pinned input and report original file
  offsets. The map distinguishes zero-fill, uncaptured memory, and
  unmapped addresses. Raw inputs require a caller-supplied entry for
  entry-based traversal. AArch64 ELF preserves the image data byte order
  and decodes instruction words in either data mode.
  The fixtures checked exact entry addresses and instruction bytes for
  ELF64 x86-64 and AArch64, a selected Mach-O ARM64 slice, raw x86-32,
  x86-64 and AArch64, and an `.alrec` capture. The PE32 and PE32+
  adapter tests matched the existing executable ranges and entry walks.
  The core suite passed 381 tests with the in-flight T09 symbolic tests
  filtered out. All-target core Clippy passed with warnings denied.
  IR2 lifting and CLI wiring are tracked under T13-M7.
  [Loader tests](<D:/Aletheia-build/program-loaders-20261126/program-tests.log>) ·
  [Core tests](<D:/Aletheia-build/program-loaders-20261126/core-landed-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/program-loaders-20261126/clippy.log>)
- [x] Read portable function symbols and starts (T13-P4). The reader
  preserves ELF `STT_FUNC` records from both section-based symbol tables,
  including aliases and extended section indices. Mach-O preserves
  section symbols and distinguishes code-symbol hints from encoded
  `LC_FUNCTION_STARTS` evidence. Universal-file offsets refer to the
  original container, and reads stay within the selected slice.
  Seven tests covered ELF32, ELF64 in both byte orders, Mach-O provenance,
  capped prefixes, cancellation, malformed deltas, and 2,048 mutations.
  The unfiltered core suite passed 405 tests, including both symbolic
  rewrite tests that previously failed during T09-P1 development.
  All-target core Clippy passed with warnings denied. Additional
  linkage and unwind metadata are tracked under T13-M8.
  [Symbol tests](<D:/Aletheia-build/portable-symbols-20261126/symbols-tests.log>) ·
  [Full core tests](<D:/Aletheia-build/portable-symbols-20261126/core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/portable-symbols-20261126/clippy.log>)
- [x] Trace instruction-level x86 and x64 stack effects (T07-P1). The
  trace retains entry-relative and aligned positions, frame-base restores,
  return purges, and conflicting predecessor addresses. An x64 probe
  allocation requires an identified callee or matching unwind evidence.
  Six focused tests included differential checks against the current
  Win64 frame pass. The MSVC gate at `/Od` and `/O2` checked 10 functions,
  six unwind records, and 92 stack accesses. The unfiltered core suite
  passed 411 tests, and all-target core Clippy passed with warnings denied.
  CLI reporting is tracked under T07-M1.
  [Focused tests](<D:/Aletheia-build/abi-sp-20261126/01-focused.log>) ·
  [MSVC comparison](<D:/Aletheia-build/abi-sp-20261126/02-msvc.log>) ·
  [Core Clippy](<D:/Aletheia-build/abi-sp-20261126/03-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/abi-sp-20261126/04-core.log>)
- [x] Read chained and v2 Win64 unwind data (T07-P3). The extended reader
  follows up to 32 runtime-function records, requires an exact recorded parent,
  and retains epilog spans alongside prologue actions. Six synthetic tests
  checked chain resolution, cycles, depth, truncation, malformed epilog records,
  and v1 `win64_frame` JSON compatibility. The unfiltered core suite passed
  478 tests. All-target Clippy passed with four lint allowances for
  in-progress trace and symbolic rewrite changes. Cold-chunk integration
  is tracked under T07-M4.
  [Focused tests](<D:/Aletheia-build/unwind-chain-20261126/01-focused.log>) ·
  [Full core tests](<D:/Aletheia-build/unwind-chain-20261126/03-core.log>) ·
  [Core Clippy](<D:/Aletheia-build/unwind-chain-20261126/04-clippy-shared-warnings-allowed.log>) ·
  [Windows unwind format](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64) ·
  [LLVM v2 encoding](https://llvm.org/docs/doxygen/MCWin64EH_8cpp_source.html)
- [x] Establish a Win64 ABI baseline against PDB signatures (T07-P5).
  MSVC 14.44.35207 built 21 C and C++ functions at `/Od` and `/O2`.
  Callee analysis recovered 66 and 65 of 68 declared locations, respectively,
  and matched 66 and 51 widths. Caller analysis recovered 42 and 59 of 62
  declared locations across directly called fixture functions. The test checks
  those baselines and includes PDB evidence for variadic functions, vectorcall,
  aggregate passing, `this`, and hidden return pointers.
  [PDB baseline gate](<D:/Aletheia-build/abi-ground-truth-20261126/01-baseline.log>)

**Acceptance** — The desktop decompiles a benign integer function containing
arguments, a stack local, a branch, and a loop. Supported behavior agrees with
the fixture across inputs. Pseudocode lines link back to the analyzed bytes.

## 4. Recovered-code workflow

- [x] Load existing recovered bytes into an immutable analysis snapshot with
  their own identity and mapped address ranges.
- [x] Preserve parent sample hash, capture event, observed entry, memory
  mappings, and available imports. Distinguish partial mappings and imports.
- [x] Open backed executable or data bytes from recovered mappings in the
  workbench. The CLI verified the fixture SHA-256 and payload start at
  file offset `0x250`. The running Windows workbench paged the 130-byte
  data capture from `0x256` to `0x2d6`, showed the final bytes `80 81`, and
  disabled further paging. The missing region offered no preview. Native
  tests rejected header reads and windows that cross mappings. An attached
  project's previously pinned bytes survived replacement of the artifact on
  disk. All 173 core, 30 desktop, six AppContainer, and 86 frontend tests
  passed. The walkthrough used the debug executable with its frontend
  served on loopback. The Windows test manifest temporarily built only the
  `rlib` and was restored byte for byte.
  Logs and fixture are in `E:/Aletheia-build/recovered-byte-evidence/`.
  [Recovered artifact workflow](native-analysis.md#recovered-byte-snapshots)
- [ ] Validate the existing unpacker in an isolated guest using the documented
  benign UPX and write-then-execute canaries. Check detector misses, partial
  captures, and guard-page and breakpoint interactions.
  - [x] Measure why the single-step loop times out on the UPX canary before
    the loop changes (T01-P6). Every run now reports `UnpackResult.steps`
    and a step profile, and the timeout and step-budget reasons name the
    step count. The Windows Sandbox measurement is manual until T08-M8. The
    2026-11-26 run gave the verdict step count: the stub needs 2,853,081
    single steps to reach the original entry, and the loop takes 3,696 to
    3,812 per second. See **Step profile** below.
- [x] Attach existing recovered artifacts to their original PE projects.
  Verify parent and artifact identities, save links, and reopen their
  disassembly, pseudocode, and capture evidence.
- [x] Implement bounded native entry-region capture and user-controlled
  `.alrec` export. Record the observed entry, mapped ranges, available bytes,
  and provenance. Preserve inspectable partial captures.
- [x] Reconstruct declared import slots in existing `.alrec` artifacts from
  the captured slot and PE export bytes. Preserve unresolved evidence and link
  decoded uses to the evidence in the desktop and CLI.
  - [x] Link reconstructed slots, export entries, and names to their backing
    artifact bytes. The CLI fixture reassembled an 8-byte pointer from 3-
    and 5-byte spans stored in reverse file order, and independently matched
    the 4-byte export entry and 13-byte NUL-terminated name. The core tests
    verified missing slots and ordinal-only exports expose the applicable
    spans. The frontend tests opened slot evidence from **Reconstructed import
    slots** and all three evidence types from **References**. All 173 core,
    30 desktop, six AppContainer, and 87 frontend tests passed. The Windows
    test build used a temporary `rlib`-only manifest that was restored byte
    for byte. Logs and fixture are in
    `E:/Aletheia-build/recovered-import-source-evidence/`.
- [x] Collect import slot ranges, module ranges, and available export bytes in
  native canary captures. Verify the reconstructed inventory in the guest.
  - [x] Capture the declared IAT or derive `FirstThunk` ranges from bounded
    import descriptors. Record loaded image ranges and available export
    directory bytes for observed slot targets. Fixture tests verified exact
    byte provenance, an unreadable slot, a directory outside the image, and
    descriptor fallback. The Windows host test resolved 148 of 168 slots in
    the test process's own images.
  - [x] Verify both known-source canaries in a network-disabled Windows
    Sandbox. The native capture recorded 90 slot candidates and 78 exact
    exports from the raw canary. The UPX canary used descriptor fallback
    and resolved 10 of 12 slot candidates. Both captures referenced five
    loaded images. The CLI reopened both artifacts and independently
    checked the parent hashes, observed entry addresses, pointer bytes,
    export RVAs, and captured names. The raw fixture timed out at 30 seconds
    and succeeded with a 60-second limit. The direct core probe ran through
    the Sandbox CLI's system context. The complete standard-account desktop
    canary workflow remains a separate gate. Evidence is in
    `E:/Aletheia-build/native-capture-imports-20261126-82e11ac5/`.
- [x] Compare selected original and recovered functions in a project. Link
  changed pseudocode to each snapshot's addresses and decoded bytes.
- [ ] Add TLS-stage capture, multi-stage timeline, executed-block overlays, and
  child-process capture evidence. Validate each expansion in isolation.
  - [x] Import binary DynamoRIO coverage and link exact block matches to
    decoded Windows PE addresses and file bytes through the native CLI.
    The parser handles CRLF, legacy module offsets, current segment offsets,
    and the unknown-module sentinel. The overlay records the selected module,
    both input hashes, and diagnostics for interior starts and size changes.
    DynamoRIO 11.91.20756 recorded two known-source MASM branch fixtures
    at relocated x86 and x64 addresses. The CLI matched the two executed
    blocks out of three in each fixture and linked their exact bytes.
    The synthetic case also verified duplicate records, a mismatched module,
    unknown coverage, and truncated input. All 307 workspace tests passed.
    Workspace Clippy passed with warnings denied.
    [CLI usage](native-analysis.md#overlay-recorded-block-coverage) ·
    [Native verification](<D:/Aletheia-build/drcov-overlay-20261126/live-verification.json>) ·
    [Workspace tests](<D:/Aletheia-build/drcov-overlay-20261126/workspace.log>) ·
    [Workspace Clippy](<D:/Aletheia-build/drcov-overlay-20261126/clippy.log>)
  - [x] Render imported block coverage in the desktop assembly, CFG, and
    pseudocode views. The broker sends the picked log and pinned PE bytes to
    the AppContainer worker. The workbench checks exact current block ranges
    and rejects a changed log across function loads. The packaged x64
    walkthrough matched two CFG nodes, four assembly instructions, and four
    linked pseudocode lines to the independently verified DynamoRIO fixture.
    Selecting the wrong module produced a PE size mismatch and cleared the
    marks. Clear removed the overlay. All 88 frontend and 307 workspace
    tests passed, including six AppContainer tests. The same six tests also
    passed against the packaged worker. Clippy and frontend lint passed.
    [Desktop verification](<D:/Aletheia-build/desktop-coverage-20261126/desktop-verification.json>) ·
    [Frontend tests](<D:/Aletheia-build/desktop-coverage-20261126/frontend-tests.log>) ·
    [Packaged worker tests](<D:/Aletheia-build/desktop-coverage-20261126/packaged-worker.log>)
- [ ] Evaluate additional debugger instrumentation against benign fixtures
  with explicit reporting of effects on capture fidelity.

An existing payload and manifest can be packaged as a static `.alrec`
snapshot in the native CLI. The artifact hash covers both inputs. Tests
reject overlapping address and payload ranges, invalid provenance, and
truncated payloads. A pinned desktop session retains its original bytes
after an on-disk replacement or deletion. In the packaged workbench,
a synthetic artifact displayed its parent hash, observed entry, missing bytes,
and partial import inventory. Selecting the executable range at
`0x720000001000` opened matching assembly and pseudocode, far from the
original analysis entry at `0x600000001000`. The CLI verified both hashes,
absolute source addresses, and no-clobber publication. All ten workbench
checks and five packaged worker tests passed.

The standard-user workbench ran the two exact kit fixtures in fresh Windows
Sandbox. Static analysis of the raw canary showed 98 instructions across 40
blocks. The native confirmation showed the correct path and focused **Cancel**
by default. Cancel returned control without a result. The subsequent runs
produced the following results. A temporary display-only zoom exposed the
dynamic result pane clipped by the older workbench build.

| Fixture | Guest result | Validation |
| --- | --- | --- |
| Raw `f1e295a89b1acdacba72886cb34bf61144fd25f3da4e8640051a878ed3fe4208` | 15,000 ms timeout, with no observed entry or exit code | No capture was available. The private-region acceptance case remains open. |
| UPX `501900feef7c963e99590bac797545a65f1908b79f5d36ff972a3cf971edb94c` | In-image hit at `0x7ff680720071` with one backed 4,096-byte mapping and unavailable imports | The hit is a false positive for the unpacked entry. Its RVA `0x20071` is one byte after the packed entry `0x20070` in the UPX stub. The first four captured instructions match the stub there. The raw PE entry RVA is `0x125cc`. |

Canceling the export dialog preserved the UPX capture. The next export wrote
`aletheia_canary_upx-recovered.alrec` (SHA-256
`3df2b1102dd05a8e4d49e0839eeb6ed4396107b56181e243c7c4cd48ddc43f5e`). The
desktop attached it to the original sample, saved the project, switched to the
raw fixture, then reopened the project and its attachment. The reopened
view showed the same address, backing range, provenance, and pseudocode. The
project and artifact matched their guest-recorded hashes after transfer. A
static CLI read of the exported artifact independently confirmed the parent
hash, map, captured instruction bytes, and unavailable imports. Windows
Sandbox was closed after transfer. The raw timeout, UPX detector accuracy,
partial captures, and interactions with guard pages and breakpoints remain
open. See [Static-input hardening and release
checks](#2-static-input-hardening-and-release-checks) for guest startup details.

The workbench now labels a detector hit **Entry candidate observed** and
identifies the detector's reason. For a pinned EXE it displays the static PE
entry alongside the runtime candidate's RVA and section. The regression uses
the guest's `0x20070` and `0x20071` addresses in `UPX1`. It also covers
addresses below and above the image, preserving the runtime address without
assigning a PE RVA. All 85 frontend tests, lint, and the production frontend
build passed. The guest results above apply to the earlier kit executable.

The native detector now requires an executable page for an in-image hit.
For a file-backed writable executable section, it also requires a changed
byte in the current instruction compared with a bounded snapshot taken at
the restored entry breakpoint. The regression replay matched all 15 archived
bytes at RVA `0x20071` to the original packed file. It rejected that address
even after changing the following instruction, accepted it after changing
the current instruction, and accepted the known original RVA `0x125cc` in
the reserved-empty UPX0 section when its page was executable. Unit tests
cover incomplete reads, cross-page instructions, snapshot bounds, and
malformed section headers. All 296 workspace tests and Clippy with warnings
denied passed.
[Archive identity](E:/Aletheia-build/unpack-target-evidence-20261126/fixture-identity.json) · [Detector replay](E:/Aletheia-build/unpack-target-evidence-20261126/replay.log) · [Workspace tests](E:/Aletheia-build/unpack-target-evidence-20261126/workspace.log) · [Clippy](E:/Aletheia-build/unpack-target-evidence-20261126/clippy.log)

The rebuilt native detector ran both exact fixtures under a standard account
in fresh Windows Sandbox. The command channel staged the hash-verified test
bundle and app-local Microsoft runtime without mapping a host input folder.
The guest reported only its local C: drive, zero active network adapters, and
no visible staging mappings. Evidence transfer began after both fixtures and
the probe exited. The raw canary produced a complete 4,096-byte private
executable capture in 26.2 seconds. The CLI reopened it and decoded the known
`xor rax, rax` and `ret` bytes at the recorded entry. The UPX canary reached
the 90-second limit without an entry candidate. The standard-account desktop
workflow, UPX original-entry detection, and instrumented comparison remain
open. This run used the native probe with API hooks, guard pages, and debugger
concealment disabled.
[Isolated guest results](E:/Aletheia-build/unpack-target-evidence-20261126/isolated-results/verified-guest-results.json) · [Recovered raw CLI report](E:/Aletheia-build/unpack-target-evidence-20261126/isolated-results/raw-cli.json)

**Step profile (T01-P6).** `UnpackResult.profile` counts single steps by the
region class of `RIP` (`image_target`, `image_other`, `module`, `private`,
`other`), `rep` iterations (a step that leaves `RIP` unchanged on a
`rep`-prefixed string instruction), debug events by code, and wait timeouts.
It times reading `RIP`, the region query, packer-target matching, setting the
trap flag, and continuing and waiting on the target. Pure tests replay
scripted steps, including a `rep movsb` run. As a wiring check only, a host
run of `cmd.exe /c exit 7` in the debug test build stopped at its 2,000-step
budget in 106 ms, with the classes summing to 2,000 and 133 `rep` steps.
Its 33 `other` steps ran in ntdll's CFG dispatch code just past ntdll's
`SizeOfImage`. The table below is the Windows Sandbox measurement of
2026-11-26: three runs of each fixture with the handoff defaults.

| Fixture | Steps per second; microseconds per step by phase | `steps` at stop | `rep_steps` share | Verdict |
| --- | --- | --- | --- | --- |
| Raw `f1e295a89b1acdacba72886cb34bf61144fd25f3da4e8640051a878ed3fe4208` | 3,462 to 4,181 steps per second. `read_rip` 59 to 62, `region_query` 0.2, `target_match` 0.04, `set_trap` 108 to 115, `wait_continue` 71 to 111 | 94,631 to 95,379, detected at the private region in 22.6 to 27.6 s | 2.7% to 3.7% | Detected in all three runs. 97.2% of its steps are in system modules. |
| UPX `501900feef7c963e99590bac797545a65f1908b79f5d36ff972a3cf971edb94c` | 3,696 to 3,812 steps per second. `read_rip` 61 to 64, `region_query` 0.2, `target_match` 4.7 to 4.9, `set_trap` 108 to 114, `wait_continue` 88 to 89 | 332,638 to 343,048 at the 90,000 ms timeout, all in UPX1 | 0% | Step count. The stub needs 2,853,081 steps to reach the original entry. |

The verdict names one cause: throughput, step count, `rep`, or stall. It sets
the T01-M14 fix list or withdraws that row.

**Verdict: step count.** The UPX stub executes 2,853,081 instructions before
the original entry. That is 3.6 times the 800,000-step budget and above the
desktop cap of 2,000,000. At the measured 3,696 to 3,812 steps per second it
needs 749 to 772 seconds against the 90-second limit, so the timeout fires
first, after 12% of the path. The three runs ended at RVA `0x200a6`,
`0x200b9`, and `0x200de`, inside the stub's decompression loop. The cause is
not `rep` and not a stall: no UPX run had a `rep` step before the timeout,
and no run had a wait timeout, a foreign single step, or a passed exception.

The step count comes from one further UPX run with `--max-steps 20000000
--timeout-ms 2400000`. It reached RVA `0x125cc` in the reserved-empty UPX0
section after 2,853,081 steps and 839.8 seconds, at 3,397 steps per second.
Of those steps, 2,338,237 were in UPX1, 514,826 in system modules, and
15,510 (0.54%) were `rep` steps. A static count over the packed stream, which
executes nothing, gives 1,543,497 instructions for the NRV2B loop and 789,085
for the call-and-jump unfilter loop. Their sum, 2,332,582, is within 5,655 of
the measured UPX1 steps. The decoded bytes match the pack header's Adler-32
and the raw canary's `.text`.

Per step, `read_rip` and `set_trap` together cost 167 to 177 microseconds,
60% to 70% of the loop. `wait_continue` costs 71 to 113. Packer-target
matching costs under 5 microseconds (1.8%), so it is not the cost. With every
phase except `wait_continue` removed, 2,853,081 steps still take 203 to 322
seconds, over the 120-second desktop cap. T01-M14's fallback condition is
met: the stub needs more than 2,000,000 steps. The guest ran as
`NT AUTHORITY\SYSTEM` through the Sandbox CLI with networking disabled, a
read-only input folder, and a writable results folder. The handoff run used a
standard account. Other builds were running on the host (25% mean CPU).
[Sandbox results](<D:/Aletheia-build/claude-evidence/T01-P6-measure/results/>) ·
[Per-run summary](<D:/Aletheia-build/claude-evidence/T01-P6-measure/summary.json>) ·
[Commands](<D:/Aletheia-build/claude-evidence/T01-P6-measure/README.md>) ·
[Static stub count](<D:/Aletheia-build/claude-evidence/T01-P6-measure/static/stub-instruction-model.txt>)

To repeat the measurement, build the example on the host from `rust/`:

```powershell
cargo build -p aletheia-core --release --locked --offline --example unpack_profile
```

Stage `target/release/examples/unpack_profile.exe`, the app-local Microsoft
runtime, and both fixtures in a fresh `test-corpus/qualification.wsb` guest.
Then run, once per fixture:

```powershell
.\unpack_profile.exe --allow-host-execution <fixture.exe> --json <fixture>-profile.json
```

The defaults repeat the handoff run: 800,000 steps, 90,000 ms, and API hooks,
guard pages, and debugger concealment off. Record the printed steps per
second, microseconds per step for each phase, `steps`, and `rep_steps`. In a
guest with the Rust toolchain, the ignored test runs both fixtures with the
same options and the same release build:

```powershell
$env:ALETHEIA_TEST_RAW_CANARY = "<raw.exe>"; $env:ALETHEIA_TEST_UPX_CANARY = "<upx.exe>"
cargo test -p aletheia-core --release --locked --offline --lib windows_step_profile_accounts_for_every_step_on_the_local_canaries -- --ignored --nocapture
```

[Unit tests](<D:/Aletheia-build/claude-evidence/T01-P6/unpack-tests.log>) ·
[Host wiring run](<D:/Aletheia-build/claude-evidence/T01-P6/cmd-profile.log>)

The packaged desktop attached a synthetic artifact to its original PE, saved
the project, and restored the link after a restart. It asked for artifact read
access when the link was selected. The reopened view showed the captured
mappings and pseudocode and returned to the selected original function. Both
recorded SHA-256 values matched the fixture files. The project regression also
covers a mismatched parent, changed artifact bytes, duplicate links, and
declined access. The cache regression covers preserving the original PE when
both snapshots fit and rejecting the pair when they exceed the byte budget.
All ten offline workbench checks passed, including the five packaged worker
tests.

The packaged desktop compared original function `0x180001008` to recovered
function `0x600000001000`. The original XOR row opened bytes `35170a0000`
at `0x180001002`. The recovered MOV row opened bytes `b82a000000` at
`0x600000001006`. Changing the recovered address to `0x720000001000` opened
its `c3` return byte and cleared the previous instruction selection. The
columns kept separate hashes and the capture warning remained visible. The
comparison pairs analyst-selected addresses and aligns rendered text. See
[Comparison, detection, and integration](#7-comparison-detection-and-integration)
for the two-project workflow.

The native detection path assembles the latest entry capture while handling
the debug event. The workbench retains the exact artifact in native memory
and exports it only after a destination is selected. Offline tests cover
missing entry bytes, gaps and cross-page instructions, the Windows memory
reader against its own test process, and a no-overwrite export and reopen.
The export also passed on exFAT. All ten offline workbench checks passed.
The guest kit contains a packaged Windows candidate, a raw canary rebuilt
from source, its UPX variant, and three verified SHA-256 records. Decompressing
the packed fixture reproduced the raw canary byte for byte.

An offline `.alrec` built from mapped sections of the known-source MSVC
`ir_stack_calls.dll` fixture resolved `mix_stack` at `0x720000001040` and
linked it to the call at `0x600000001000`. The target, ordinal, and pointer
bytes agreed with the Python export parser and fixture. The packaged desktop
expanded that call's pointer bytes and export address entry, and a separate
call to `0x720000001041` showed no exact export. Core regressions also cover
ordinal-only exports, forwarded strings, aliases, split slots, missing
export pages, and x86 pointer width. The sandboxed worker test verifies that
slot evidence survives the worker protocol. All ten offline workbench
checks passed.

**Acceptance** — Capture a known-source canary in the guest, open the recovered
function and inspect its imports, then reopen the project with its artifact and
capture evidence intact.

## 5. Devirtualization and deobfuscation

- [x] Implement one purpose-built bytecode VM fixture with arithmetic, branches,
  loops, and observable return or memory results.
- [x] Lift its supported bytecode to the shared IR with bytecode-offset
  provenance and diagnostics for unsupported operations and unresolved edges.
- [x] Compare recovered behavior against the fixture VM across known inputs.
- [x] Open `.alvm` fixtures through the desktop and CLI with linked pseudocode,
  raw bytecode, and decoded branch references.
- [x] Simplify proved branch conditions in Windows x64 PE functions with
  per-branch evidence, source links, and an original view.
- [x] Recover proved hops around Windows x64 register-state comparison
  dispatchers with per-hop evidence, source links, and an original view.
- [x] Extend dispatcher recovery to proved guarded tables and fixed indirect
  register or pointer-slot hops with per-hop evidence.
- [x] Implement mixed Boolean-arithmetic simplification with per-change
  evidence and an original view.
- [x] Validate the native passes on known-source compiled assembly fixtures.
- [x] Measure native pass coverage on benign fixtures from a pinned
  open-source LLVM IR obfuscator.
- [x] Prove the measured signed-remainder opaque gates and preserve the
  compiler's reachable calls.
- [x] Recover the measured stack-backed dispatch state with an implicit default.
- [x] Recover strings assembled on the stack or decoded from read-only PE
  bytes on the modeled path to the first call.
- [x] Extend modeled string recovery to separately called decoder helpers and
  additional call sites with verified effects.
- [x] Add the baseline native IR differential validator (T03-P2a).
  Input plans combine boundary values, comparison immediates, and seeded inputs.
  The validator can replay a counterexample and plugs into the IR pass manager.
  The independent review recorded 14 new passing tests. The follow-up covers
  external call events and rejects cases where only the rewritten side stops.
  [Review record](suite-plan/README.md#ownership)
- [x] Compare ordered external calls in the differential validator (T03-P2b).
  - [x] Verify the shared Win64 evaluator hooks. Strict runs can start at an
    interior instruction, observe each executed instruction, and stop before
    a selected address or unresolved indirect transfer. The external-call
    model records ordered targets and Win64 register and stack arguments,
    then resumes with seeded volatile results. The core suite passed 720
    tests with 69 ignored, including all 43 focused evaluator tests. Strict
    all-target Clippy and workspace formatting passed on the checkpoint-based
    copy with the differential module placeholder.
    [Focused tests](<D:/Aletheia-build/evaluator-hooks-20261126/focused.log>) ·
    [Core tests](<D:/Aletheia-build/evaluator-hooks-20261126/core-test.log>) ·
    [Core Clippy](<D:/Aletheia-build/evaluator-hooks-20261126/clippy.log>)
  - [x] Connect the differential validator. Swapping targets or argument
    values produces a counterexample at the first differing call. An
    equivalent call moved to a different address passes. The validator
    compares defined integer register and stack bytes, including narrow
    stack arguments. The independent review recorded 27 differential
    tests and caught all ten deliberate mutations.
    [Validator tests](<D:/Aletheia-build/claude-evidence/T03-P2b-validator/repair/ir-evaluate-tests.log>) ·
    [Mutation results](<D:/Aletheia-build/claude-evidence/T03-P2b-validator/repair/mutations.json>)
- [x] Compare floating-point and vector arguments in ordered external calls.
  - [x] Capture XMM0–XMM3 and their defined-bit masks before the modeled
    call changes volatile state. Capture preserves fully known and partial
    values, clears unknown bits, and leaves the integer and stack fields
    intact. All 71 evaluator tests passed on checkpoint `219b8b7` with
    the capture change and its corresponding test fixture. Strict Clippy
    passed for the library and tests on that copy. The library check
    passed on the shared checkout.
    [Evaluator tests](<D:/Aletheia-build/evaluator-xmm-call-20261127/capture-gate.log>) ·
    [Clippy](<D:/Aletheia-build/evaluator-xmm-call-20261127/capture-clippy.log>) ·
    [Shared library check](<D:/Aletheia-build/evaluator-xmm-call-20261127/check.log>)
  - [x] Compare the captured bits. The candidate must define and match
    every XMM0–XMM3 bit the original call defined. A disagreement reports
    the first differing call and register as `call_xmm_argument`. Integer
    and stack offsets stay stable. Four regressions cover changes in XMM0
    and XMM3, missing defined bits, and extra bits defined by the candidate.
    All four passed in the 1,083-test shared core run. The independent
    review passed, and the tests detected all six deliberate mutations.
    [Shared core tests](<D:/Aletheia-build/ast-guarded-tables-20261127/core.log>) ·
    [Focused validator tests](<D:/Aletheia-build/claude-evidence/T03-P2b-xmm/test-differential-1.log>) ·
    [Mutation results](<D:/Aletheia-build/claude-evidence/T03-P2b-xmm/mutations.json>)

The fixture interpreter, lifted IR model, and high-level reference agreed on
the return value, all four memory slots, and step count for 512 inputs. Cases
exercise zero iterations, arithmetic wraparound, and a 1,000-iteration loop.
Negative tests cover invalid operations, unresolved edges, undefined branch
conditions, and bounded stepping. The CLI emitted all 12 bytecode records,
their IR, and offset-linked pseudocode. The packaged desktop selected bytes
`12000100` at offset `0x14` from the addition line and showed the `0x24` to
`0x14` loop edge in References. A malformed fixture reported opcode `0xff`
at offset zero and an unresolved jump from `0xc` to `0x13` in both the
desktop and the CLI. All ten offline workbench checks passed, including the
sandboxed worker's bytecode and pseudocode round trip.

The branch proof pass matched 526 native comparisons across two known-source
MASM functions. In the packaged desktop, the constant branch at `0x18000100e`
reported two omitted instructions, linked back to the original branch, and
restored both paths through **Show original**. The signed-multiplication
fixture kept its input-dependent branch. The CLI reports the same proof and
retains the original IR for inspection. All ten offline workbench checks
passed.

Three known-source MASM dispatcher fixtures matched 789 native returns. The
original and simplified IR also agreed on the registers used by the fixtures
and the final flags. The complete chain simplified three hops and pruned four
instructions. The partial chain kept its input-dependent entry and simplified
one constant hop. The carry-dependent case preserved its dispatcher. In the
packaged desktop, the proof opened the original comparison at `0x18000100a`
and **Show original** restored both dispatcher comparisons. The CLI recorded
the two matched cases and the default path and preserved the original IR.
All ten offline workbench checks passed, including the sandboxed worker
round trip.

Five additional known-source MASM functions matched 1,315 native returns
and the corresponding modeled registers and flags. The full relative table
recovered two cases and a default, the remapped table recovered one constant
hop while preserving its input-dependent entry, and a case that used the
dispatcher's scratch registers kept the original dispatch. The register and
pointer-slot fixtures each recovered one fixed target. Tests also rejected
missing or changed table, remap, and pointer data at the simplified hops.
The desktop proof linked to the remapped indirect jump at `0x180001077`,
showed three overwritten registers and remap slot zero, and restored the
original switch on demand. The CLI reported three full-table shortcuts,
one remapped shortcut, no shortcut for the live-register case, and one
shortcut for each fixed indirect form. All ten offline workbench checks
passed.

The mixed Boolean-arithmetic pass recognized all ten identities on MASM
fixtures and matched 3,432 native results across 13 functions. Tests covered
8-, 16-, 32-, and 64-bit arithmetic, and kept mixed-width and different-origin
expressions intact. The compiled simplified pseudocode for the carry-sensitive
case matched the MASM fixture on all 264 input pairs. The case where both inputs
are `0x80000000` distinguishes the original `CF` from the carry of ordinary
addition. The value proof tests exhaustively checked each identity on all
two-input 8-bit pairs. In the packaged desktop, the carry fixture linked to
its original AND at `0x18000107d` and **Show original** restored the original
addition. The CLI produced the expected proofs for the carry and `lea` cases,
kept both negative cases intact, and retained the original input IR. All ten
offline workbench checks passed.

The external compiler measurement used Clang and LLD 18.1.8 with the
LLVM IR obfuscator at revision `622620e3405750ffd6fe046f06d330824f0c38b9`.
The four plain compiler fixtures and their separate substitution, bogus-flow,
and flattening variants matched 4,288 native results. Aletheia proved seven
arithmetic rewrites in the substitution variant. The bogus-flow variant used
`cdq` and `idiv` and introduced a stack-probe call on its alternate path.
The flattened branch used a stack state slot and an indirect table without an
explicit range guard. The two shapes produced zero branch or dispatcher proofs.
[Open-source tool revision](https://github.com/RootVandal/llvm-obfuscator/tree/622620e3405750ffd6fe046f06d330824f0c38b9)

On the same opaque-flow DLL, signed-division support proved ten branches
across the four functions and omitted 50 instructions. The original IR
and PE bytes matched the baseline. The CLI retained all nine reachable
stack-probe calls. In the packaged desktop, the proof navigated to the branch
at `0x18000102b` and **Show original** restored its alternate block. The
interpreter matched 1,412 native signed quotient and remainder pairs across
8-, 16-, 32-, and 64-bit `idiv`. Tests covered division by zero and quotient
overflow in the model. All 21 MSVC integration tests and ten offline
workbench checks passed.

On the pinned flattened branch at RVA `0x10c0`, Aletheia recovered all seven
case targets and linked each case to the selector load at RVA `0x10d4` and
its read-only table slot. The recovered graph preserves the original stack
writes and indirect dispatch. The report carries no guard or default address.
The lifted IR matched 268 native returns and the expected dispatch sequence
on each input. A synthetic PE qualified sparse selectors and rejected an
unknown selector, writable table, interior instruction target, entry that
skipped the selector load, and insufficient disassembly budget.
The CLI confirmed all seven case links. All 21 MSVC integration tests
and all ten offline workbench checks passed.

The Windows x64 string fixture recovered `Aletheia`, `Wide 2`, and
`Model bytes` at the call at RVA `0x1073` after 83 modeled instructions. The
benign native consumer returned the expected checksum of 2,352. The CLI also
rejected an unwritten terminator, a byte overwritten from an unknown argument,
an input-dependent branch, and a loop that exceeded the instruction budget.
The packaged desktop followed the call at `0x180001073` and the decoded-byte
store at `0x180001051` back to their assembly rows. All twenty MSVC integration
tests and all ten offline workbench checks passed.

The nested Win64 decoder fixture recovered `Builder` at RVA `0x1013` and
`Next` at RVA `0x102b`. The native consumer returned the expected checksum of
1,126. The model recorded both strings' helper writes and stopped at an
indirect call or an unsupported return before reporting any later sites.
In the desktop, the first call link focused RVA `0x1013`. The decoder
write link opened the helper at RVA `0x1092` and selected RVA `0x10a2` in
assembly and pseudocode. The CLI returned the same visit and write evidence.
All 22 MSVC integration tests and ten offline workbench checks passed.

**Acceptance** — One supported virtualized function produces linked pseudocode
and agrees with its original behavior on the fixture corpus. Optional
simplification preserves supported behavior on its regression fixtures.

## 6. Native triage, symbols, and analyst navigation

- [x] Add bounded exports, delay-load imports, TLS, CodeView, relocations,
  load configuration, resources, overlay, manifests, and version metadata.
  - [x] Add one native parser and a metadata-only CLI report with file offsets,
    verified RVAs, per-table budgets, and malformed-input diagnostics.
  - [x] Expose the report on demand in the desktop and link each verified range
    to bytes in the pinned sample.
- [x] Add ASCII and UTF-16LE strings, sliding-window entropy, and byte/structural
  signatures. Link each result to its bytes and referencing instructions.
- [x] Recover toolchain hints, import fingerprints, and Authenticode metadata.
  Label heuristic identification and distinguish digest checks from trust checks.
- [x] Recheck the packed verdict on known-source import-free PE files. The
  MSVC switch fixture built with `/NOENTRY /NODEFAULTLIB` now scores 0%.
- [x] Add CLR metadata and method listing, with optional external IL handoff.
- [x] Add a file-backed CLR metadata view (T19-P1).
  The internal view reuses the PE metadata table layout. It reads all 45
  standard table kinds, checks coded tags and row bounds, and returns
  source spans with strings, blobs, and UTF-16 user strings. It escapes
  unpaired surrogates and rejects overlapping streams and deltas that
  require a base module. Fixtures cover narrow and wide indexes, 13
  coded-index width boundaries, malformed heaps, and 2,048 mutations.
  All 33 PE metadata tests passed on the shared checkout. The full core
  suite passed 681 tests with 69 ignored. Strict all-target Clippy and
  workspace formatting passed on the checkpoint-based verification copy.
  Managed type naming and signature integration remain in T19-M1.
  [PE metadata tests](<D:/Aletheia-build/clr-metadata-view-20261126/metadata-tests.log>) ·
  [Full core suite](<D:/Aletheia-build/clr-metadata-view-20261126/isolation-core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/clr-metadata-view-20261126/isolation-clippy.log>)
- [x] Decode managed signatures and render their types (T19-P2).
  The arena preserves method, field, property, local, TypeSpec, and
  MethodSpec signatures. C# and ILAsm renderers use a token-naming
  interface. An explicit stack bounds nesting at 32 and generic arity
  at 64. Large declared array ranks remain visible in compact form.
  Eleven tests cover every supported element kind, truncation, type
  rendering, 10,000 valid round trips, and 12,288 malformed mutations.
  Static extraction from the installed .NET core library supplied 77,111
  signature blobs, including 8,339 MemberRefs. All decoded successfully,
  including byref fields and pointers to typed references.
  The checkpoint-based core suite passed 692 tests with 69 ignored.
  Strict all-target Clippy and workspace formatting passed. Metadata
  token naming and the managed fixture integration remain in T19-M1.
  [Core tests](<D:/Aletheia-build/managed-signatures-20261126/isolation-core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/managed-signatures-20261126/isolation-clippy.log>) ·
  [.NET signature scan](<D:/Aletheia-build/managed-signatures-20261126/corelib-decode.log>) ·
  [MemberRef scan](<D:/Aletheia-build/managed-signatures-20261126/corelib-memberref-decode.log>)
- [x] Resolve types and verify managed metadata signatures (T19-M1).
  The CLR view supplies nested TypeDef and TypeRef names to both signature
  printers. C# distributes generic arguments across nested types. Valid
  VTableFixups and ExportAddressTableJumps ranges are reported with file
  spans. The `cs_metadata` fixture and `managed_truth` built with pinned
  .NET SDK 10.0.404 and a package-free restore. An independent
  `System.Reflection.Metadata` reading matched all 15 MethodDefs, 29
  MemberRefs, and two StandAloneSigs. The fixture also verified its user
  string, properties, events, P/Invoke declarations, and FieldRVA data.
  CLI JSON matched byte for byte before and after on the managed fixture,
  native switch fixture, and installed `System.Private.CoreLib.dll`.
  The full core suite passed 715 tests with 69 ignored. Strict Clippy and
  workspace formatting passed on the checkpoint-based verification copy.
  [SDK provenance](../test-corpus/managed/cs_metadata/sdk-provenance.json) ·
  [SDK-gated test](<D:/Aletheia-build/clr-metadata-integration-20261126/pinned-sdk-tests.log>) ·
  [CLI compatibility](<D:/Aletheia-build/clr-metadata-integration-20261126/reference/cli-json-compatibility.log>) ·
  [Full core tests](<D:/Aletheia-build/clr-metadata-integration-20261126/isolation-core-tests.log>)
- [x] Validate and inventory core WebAssembly modules (T19-P3).
  The reader records file spans for sections, function bodies, and their
  instructions, plus typed imports, exports, tables, memories, globals,
  elements, data, names, and producers metadata. Validation accepts
  supported SIMD and enforces function, size, depth, and stack budgets.
  A declared 1,000,001-function section returns a typed limit before
  allocating its function rows. Tests cover exact spans, truncation,
  cancellation, and 2,048 mutations. The default `wasmparser` feature
  graph enables `std`, `validate`, and `simd`, with `bitflags` as its sole
  enabled dependency. The separate Python bindings lock was regenerated
  and its locked offline build check passed. The core suite passed 711
  tests with 69 ignored, and strict Clippy and workspace formatting passed.
  [Core tests](<D:/Aletheia-build/wasm-module-20261126/isolation-core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/wasm-module-20261126/isolation-clippy.log>) ·
  [Default feature graph](<D:/Aletheia-build/wasm-module-20261126/cargo-features.log>) ·
  [Python bindings check](<D:/Aletheia-build/wasm-module-20261126/bindings-check.log>)
- [x] Read Python 3.12 marshal objects and bytecode listings (T19-P4).
  Header detection covers the stable CPython 2.7 and 3.8–3.14 magic
  values. Marshal decoding and bytecode listing are available for 3.12.
  The reader keeps file spans, resolves completed references, rejects
  forward and cyclic references, and enforces depth and object budgets.
  The listing skips inline caches and retains extended arguments.
  Six focused tests passed, including 2,048 mutations. A compile-only
  CPython 3.12.10 fixture matched `dis` across 108 instructions and five
  code objects. A second generation reproduced all four data files.
  A static scan accepted 454 local standard-library `.pyc` files and
  listed 645,709 instructions across 14,968 code objects. The core suite
  passed 698 tests with 69 ignored. Strict Clippy and formatting passed
  on the checkpoint-based copy. The opcode data carries its PSF-2.0
  provenance and notice through T16.
  [Focused tests](<D:/Aletheia-build/python-marshal-20261126/pyc-tests.log>) ·
  [CPython fixture reproducibility](<D:/Aletheia-build/python-marshal-20261126/fixture-reproducibility.log>) ·
  [Standard-library scan](<D:/Aletheia-build/python-marshal-20261126/stdlib-check.log>) ·
  [Full core suite](<D:/Aletheia-build/python-marshal-20261126/isolation-core-tests.log>) ·
  [Core Clippy](<D:/Aletheia-build/python-marshal-20261126/isolation-clippy.log>)
- [x] Read MS-OVBA streams and VBA directories (T19-P5).
  - [x] Implement the stream decompressor and `dir` reader. The decoder
    handles raw chunks, literals, overlapping copies, and changing copy
    widths. The directory reader returns project fields, module names and
    offsets, and their spans in the decompressed directory. It skips
    unknown length-delimited records. Seven tests passed, including
    2,000 seeded round trips, 4,096 mutations across both readers, broken
    copy tokens, chunk overflow, and a declared module count of 1,025.
    The core suite passed 705 tests with 69 ignored. Strict Clippy and
    workspace formatting passed on the checkpoint-based verification copy.
    [Focused tests](<D:/Aletheia-build/vba-dir-20261126/focused-tests.log>) ·
    [Full core suite](<D:/Aletheia-build/vba-dir-20261126/isolation-core-tests.log>) ·
    [Core Clippy](<D:/Aletheia-build/vba-dir-20261126/isolation-clippy.log>)
  - [x] Match the three published MS-OVBA compression examples, covering
    literals, mixed tokens, and an overlapping repeated-byte copy. All
    eight VBA tests and strict Clippy passed after adding these vectors.
    [Microsoft examples](https://learn.microsoft.com/en-us/openspecs/office_file_formats/ms-ovba/01c4e617-bdb0-4bcb-af3d-4148297d9cf2) ·
    [Source digests](<D:/Aletheia-build/vba-dir-20261126/ms-ovba/source-sha256.log>) ·
    [Example tests](<D:/Aletheia-build/vba-dir-20261126/ms-ovba/published-examples-tests.log>)
- [x] Apply public PDB symbols and typed Win32 API metadata with evidence.
  Preserve analyst overrides after reanalysis and symbol refresh.
  - [x] Apply public functions from a matching local x86 or x64 PDB. Show the
    matched identity, symbol aliases, and source locations. Keep analyst
    names and signatures authoritative across refresh and reanalysis.
  - [x] Apply Win32 metadata to exact named x86/x64 import matches and show
    the IAT slot, declaration, source version and MethodDef token. Win64
    pseudocode links symbolic register arguments to their defining instructions.
    MSVC x86 and x64 canaries matched `USER32.dll!MessageBoxW`. On x64,
    the CLI and sandboxed worker linked `MB_ICONEXCLAMATION` to the `r9d`
    write and kept the declaration for a runtime-supplied value. The runtime
    value had no enum label.
    A second catalog generation matched all three checked-in files byte for byte.
    All ten offline workbench checks passed.
  - [x] Prove Win64 stack enum arguments and constants computed through copies
    and immediate bitwise updates. The `win64_import_enums_follow_proven_stack_stores`
    test checked `/Od` and `/O2` `DrawTextW` calls, matched the defining store
    and three flag names, retained the register-based `MessageBoxW` style,
    and omitted symbolic values for runtime-supplied and path-dependent inputs.
    The native renderer regression also checked a register copy and three
    bitwise operations, a store to the wrong byte range, and an unknown input.
    The default CLI and the workbench agreed on the optimized fixture. The
    symbolic line selected `mov dword ptr [rsp+20h], 421h` at `0x180001037`
    in Assembly. All 24 MSVC integration tests, 168 core tests, 30 desktop
    tests, and six sandboxed worker tests passed.
  - [x] Render grouped `MESSAGEBOX_STYLE` values using the Win32 metadata
    masks and preserve reserved or unknown bits in hex. MSVC `/Od` and `/O2`
    fixtures rendered `0x40134` as four names linked to the `r9d` write.
    Catalog tests checked reserved fields, the zero style, and mixed known
    and unknown bits. [Microsoft MessageBoxW flag groups](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-messageboxw)
- [x] Add MSVC and Rust demangling, MSVC RTTI/vtable navigation, Go runtime
  symbol recovery, and library signatures for known compiler/runtime builds.
  - [x] Demangle MSVC C++, Rust v0, and Rust legacy names while retaining raw
    spellings. Native CLI fixtures verified matching Rust exports and public
    PDB records for both schemes, and an MSVC call-site import matched the
    declared method name. Desktop tests kept analyst overrides authoritative.
  - [x] Link relocation-backed MSVC Win64 RTTI to class records and virtual
    slot targets in Metadata. MSVC multiple-inheritance fixtures matched both
    exported vtable RVAs and the first method address for each base subobject.
    A virtual-inheritance fixture retained the vbtable displacement and entry.
    The installed x64 MSVC runtime matched all 42 distinct exported vftable
    addresses. The sandboxed worker and frontend tests followed fixture slots
    to assembly and the worker recovered both Rust symbol schemes. All ten
    offline workbench checks passed.
  - [x] Recover Win32 RTTI and virtual slot targets from relocated absolute
    pointers. The CLI matched all six exported vtables and all first-slot
    method addresses in each x86 and x64 MSVC fixture. Both retained the
    secondary-base offset and virtual-base displacement. The x86 MSVC
    runtime `msvcp140.dll` version `14.44.35211.0` matched all 42 exported
    vtable addresses in a read-only executable section. Independent
    parsing verified the pointer bytes, relocation records, and hierarchy
    fields. The reader stopped slot runs at adjacent confirmed locators.
    The `/GR-` fixture and the copy with no relocation directory returned
    empty inventories. An AppContainer probe followed Win32 vtable RVA
    `0x20b4` to the instruction at VA `0x10001120`. All 172 core, 85 frontend,
    and six AppContainer tests passed. The Windows test build used a
    temporary `rlib`-only manifest, which was restored byte for byte.
    Evidence is in `E:/Aletheia-build/x86-rtti-evidence/`.
  - [x] Recover Go function names and entry source locations from `pclntab`.
    Go 1.16.15, 1.18.10, and 1.27.4 x86 and x64 builds matched Go's
    `debug/gosym` on 19,316 function names and ranges across 12 stripped and
    unstripped fixtures. All 19,258 mapped paths and line numbers agreed.
    The sandboxed worker followed stripped x64 and x86 functions to assembly.
    Frontend tests verified the same navigation from the metadata view.
    The installed GitHub CLI declared 43,135 functions and the listing reported
    its 8,192-row limit and 34,943 omitted entries. All ten offline workbench
    checks passed.
  - [x] Identify known MSVC x64 library functions using a generated catalog of
    825 CRT, UCRT and STL fingerprints. Two independently linked `/MT` fixtures
    each produced 16 matches and 26 ambiguities. `memchr`, `memcmp`, and the
    C++ filesystem name reader moved to different RVAs while matching their
    PDB symbols and archive bytes. All 32 reported labels agreed with their
    matching PDBs. A `/MD` fixture produced no matches and a
    changed byte beyond the `memchr` prefix suppressed its label. The desktop
    exposed the matched bytes and hide filter without overriding analyst names.
    Python recognized `memchr` and `memcmp` through a normal project load,
    and the built wheel contained the same catalog as the native engine.
    Regeneration with reordered inputs reproduced the catalog byte for byte.
    The sandboxed worker resolved both CRT and STL code and rejected the
    modified body. All ten offline workbench checks passed.
- [x] Add synchronized hex/CFG views, go-to address/name, history, bookmarks,
  and configurable navigation shortcuts.
  - [x] Open original PE sections, triage findings, and mapped instructions
    in a hex view backed by the pinned sample. Follow selected bytes back to
    decoded code or reported strings.
  - [x] Graph observed basic blocks and successors. Share selection with
    assembly and pseudocode and show partial traversal status.
  - [x] Go to a virtual address, PE-relative address, file offset, or exact
    discovered name. Navigate back and forward across code and hex locations.
  - [x] Persist code and Hex bookmarks with project undo/redo. Open them
    through a searchable command palette and configure navigation shortcuts.

Frontend tests verified pinned 128-byte reads, selection from the sections
rail, and navigation among the CFG, assembly, pseudocode, hex, and reported
strings. Address mapping tests covered headers, overlays, zero-fill, section
boundaries, and ambiguous file and virtual ranges.

In the Windows desktop workbench, the installed x64 Notepad sample showed
39 decoded blocks. Selecting the block at `0x140001840` highlighted its
pseudocode and opened the instruction bytes at file offset `0x1840` in Hex.
Selecting byte `0x1849` highlighted the stack adjustment at `0x140001846`.
The DOS stub string opened at file offset `0x4d` and Hex returned to the same
finding. The Sections rail opened and highlighted `.rdata` at `0x29000`.
All ten offline workbench checks passed.

Navigation tests covered in-function jumps without a new analysis request,
a named function jump through the pinned native-session request, a mapped
data RVA opening in Hex, backward and forward synchronization, and truncating
an abandoned history branch. Resolver tests covered symbol aliases, ambiguous
names, overlay offsets, unmapped addresses, and numeric overflow.
In the Windows desktop, `Ctrl+G` opened Notepad's `.rdata` RVA `0x29000`
in Hex. `Alt+Left` restored the entry at `0x1400019c0` and `Alt+Right`
returned to the same Hex offset. Going to `func_1008` selected its entry in
assembly and highlighted the corresponding pseudocode line. All ten offline
workbench checks passed.

The Windows desktop saved Notepad's entry RVA `0x19c0` and file offset
`0x4d` in the same project on NTFS. After reopening, **Show bookmarks** in
the command palette listed both and the Hex bookmark returned to `0x4d`.
Remapping **Go to** to `Ctrl+J` worked in the desktop, and the defaults were
restored after the walkthrough. Regression tests verified relink, legacy
projects, bookmark bounds, duplicate rejection, undo/redo, shortcut collisions,
and persistence. All ten offline workbench checks passed.

The metadata-only CLI reported three exports on a DLL with no entry point
and returned diagnostics for a truncated PE. On the installed x64 and x86
Kernel32 DLLs, LLVM agreed on 3,368 exports, six delay import descriptors, Guard CF counts,
and the reported relocation records. The x86 report indicated its
8,192-slot relocation limit. Windows file version information agreed with
the fixed version resources. The Python and Rust extractors agreed on all
35 resource locations across both DLLs and Notepad. Aletheia decoded the
Notepad manifest's requested execution level as `asInvoker`. Six dedicated
metadata tests, 22 MSVC integration tests, and ten offline workbench checks passed.

The desktop opened the fixture's export address entry at file offset `0x72c`
and followed it to assembly at `0x18000105d`. After the fixture's on-disk
overlay was replaced, the byte preview still showed the original 19 bytes at
`0xa00`. On Notepad, filtering to its manifest showed `asInvoker` and paged
from file offset `0x38770` to `0x387f0` with the corresponding RVAs. Tests also
verified that an outdated byte response cannot replace a newer selection.
All ten offline workbench checks passed on the final desktop build.

The triage CLI and desktop share the same native scanner. On the installed
Notepad and x64 Kernel32 images, Python and Rust agreed on 11,799 reported
strings and 9,551 entropy windows. Kernel32 reached the string-result cap.
Native fixtures verified references to odd-offset UTF-16LE and to the middle
of a constant, rejected an AES opcode sequence in data as an instruction
hit, and rejected a changed rotation count. The Windows worker test covered
valid PE data, invalid PE input, and cancellation. Frontend tests verified
on-demand loading, pinned byte selection, and navigation to instruction and
function addresses. All ten offline workbench checks passed.

The metadata reader matched `pefile` on 23 Rich records across Notepad,
Kernel32, and the installed Microsoft-signed `msvcr100_clr0400.dll`. Independent
canonicalization agreed on the fingerprints for 315 Notepad imports and
1,276 Kernel32 imports. OpenSSL agreed with the two embedded certificates on
the signed DLL. Both the CLI and the sandboxed Windows worker matched the
original image digest, reported a mismatch after a covered-byte edit, and
matched after a checksum-only edit. The trust field reported `not_evaluated`
in all three cases.

The Rust CLI and Python agreed that the import-free `ir_switch.dll` and
`verified_record.dll` now score 0% with the decoded-import observation
retained. Both previously scored 50%. Detector tests also kept the packed
verdict for independent writable and executable section evidence. All ten
offline workbench checks passed.

The managed metadata report agreed with .NET's `System.Reflection.Metadata`
on 75 populated table layouts, 5,958 type names, 16,394 listed methods, and
14,433 IL bodies byte-for-byte across a known-source C# DLL, .NET Framework's
`mscorlib.dll`, and .NET 8's ReadyToRun `System.Private.CoreLib.dll`.
The runtime assemblies reported their complete method counts and the
8,192-method listing limit. Regression fixtures also covered reordered
MethodPtr entries, duplicate pointers, and overlapping streams. The sandboxed
Windows worker returned the fixture's ten methods and the expected fat IL
body for `CheckedMultiply`. Desktop tests covered the IL byte link and handoff
identity. All ten offline workbench checks passed.

LLVM agreed with the public-symbol reader on 2,624 Kernel32 public function
records at 2,561 addresses. MSVC's stripped x86 and x64 PDBs preserved two
folded aliases at one address and excluded an exported data symbol. A PDB
from a different build was rejected. The existing compound-type fixture
returned identical evidence through the shared identity reader. Desktop tests
kept an analyst name and signature through symbol refresh and reanalysis.
The sandboxed worker mapped the stripped fixture, rejected a mismatched
identity, and handled cancellation. All ten offline workbench checks passed.

- [x] Draw bounded, deterministic layered graphs in core (T15-P4).
  The Rust API uses DFS back-edge reversal, longest-path ranks with
  bounded network-simplex refinement, barycenter ordering, and
  Brandes–Köpf placement. It returns orthogonal routes in original edge
  direction and retains back-edge, self-loop, and parallel-edge evidence.
  The diamond, nested-loop, two-entry-loop, and 64-way switch fixtures
  matched their JSON goldens byte for byte. Tests also checked obstacle
  clearance on 96 seeded multigraphs, cancellation, and a 20,000-node
  request refused before layering. The 2,000-node, 5,997-edge DAG drew
  in 0.36 seconds in the debug test run. The full core suite passed 579
  tests, and all-target Clippy passed with warnings denied.
  [Drawing tests](<D:/Aletheia-build/graph-drawing-20261126/04-final-drawing.log>) ·
  [Algorithm tests](<D:/Aletheia-build/graph-drawing-20261126/02-algorithms.log>) ·
  [Core Clippy](<D:/Aletheia-build/graph-drawing-20261126/03-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/graph-drawing-20261126/05-core.log>)

- [x] Add bounded byte and text search to core (T15-P3).
  Search covers the whole file, file-backed image, or executable
  mappings. It accepts overlapping byte patterns with nibble masks and
  ASCII or UTF-16LE text with optional case folding. Hits retain file
  offsets, match lengths, and byte previews. Virtual addresses require
  a unique mapping that contains the full match. Ten search cases plus
  six shared fixture checks passed, including ambiguous PE mappings,
  ELF load addresses, deadlines, and cancellation. The seeded 16 MiB
  scan covered every byte in 44 ms in the debug test and stopped at the
  first hit under a one-hit budget. Case folding matched Python's
  Unicode 15 reference for the tested scalar set. The full core suite
  passed 620 tests and strict all-target Clippy passed.
  [Search tests](<D:/Aletheia-build/core-search-20261126/01-focused.log>) ·
  [Case-fold verification](<D:/Aletheia-build/core-search-20261126/04-casefold.log>) ·
  [Full core tests](<D:/Aletheia-build/core-search-20261126/03-core.log>) ·
  [Core Clippy](<D:/Aletheia-build/core-search-20261126/05-final-clippy.log>)

**Acceptance** — Results navigate to valid bytes on representative samples
and report malformed directories, missing symbols, or heuristic matches.
Native/Python fixtures cover shared analysis where applicable.

## 7. Comparison, detection, and integration

- [x] Ship project/function diff with matched identities, changed pseudocode,
  and links to both sets of source addresses.
  - Two MSVC x64 DLLs exported `Probe` at `0x180001008` and `0x180001020`.
    From the Windows desktop's File menu, their saved projects matched by the
    executable export. The pseudocode showed `0x2a` changing to `0x2b`, and
    selecting each changed line displayed its instruction bytes
    (`b82a000000` and `b82b000000`). Returning restored the active project.
  - Tests covered identical snapshot identities, moved functions, duplicate
    and conflicting identities, and retaining the base session while opening
    the comparison. The frontend tests also verified that unsaved analyst
    edits survive the comparison. Nine workspace gates passed. The workspace
    format check flagged parallel CLI edits, and the changed desktop Rust
    files passed their format check separately.
- [x] Index normalized IR and CFG fingerprints across saved projects. Show
  similarity scores and evidence, and require acceptance to apply a suggested name.
  - [x] Compare the unmatched functions in two saved projects on demand.
    Two MASM x64 DLLs exported `Alpha` and `Beta` at `0x180001008` and
    `0x180001028`. The Windows desktop found a 100% match with IR overlap of
    9/9 features and CFG overlap of 5/5. The base was unchanged until
    **Apply name** added `check_count`. Returning to the active project and
    pressing Ctrl+Z restored the saved state.
  - The sandboxed worker paired the moved function and preserved its CFG
    hash when a scalar immediate changed, while the IR hash changed.
    Frontend tests covered weighted overlap, tied candidates, and explicit acceptance.
  - [x] Search a saved-project collection for earlier occurrences of a selected
    function, with sample identity and coverage on each result. The Windows
    desktop matched `Alpha` at `0x180001008` to saved functions at
    `0x180001028` and `0x180001038` in two differently hashed DLLs. Both
    matched 100%. Opening the second result selected its exact address.
    Reopening the search reused both indexes and excluded the active project.
  - All 10 offline workbench gates passed. The 69 frontend tests covered
    batch limits, cancellation, tied occurrences, and navigation that
    preserves the active analysis when a saved project points to a different sample.
- [x] Add the native matcher for v1 fingerprints (T10-P1).
  The core matcher uses same-sample RVAs, reciprocal unique names and
  exports, full IR/CFG hashes, and weighted multiset overlap. It records
  the evidence and leaves competing anchors or close scores ambiguous.
  Occurrence search suppresses name suggestions when the score gap is
  too small or the scan stops. Pair-budget stops preserve resolved anchors
  and report incomplete coverage. Ten focused tests reproduced the six
  synchronous frontend cases and covered deterministic output, pair
  limits, cancellation, and conflicting fingerprint records. The full
  core suite passed 639 tests with 66 ignored. Strict all-target Clippy
  and workspace formatting passed.
  [Full core tests](<D:/Aletheia-build/native-matcher-20261126/core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/native-matcher-20261126/core-clippy.log>)
- [x] Extract v2 fingerprints from Windows x64 PE samples (T10-P2).
  Core collects IR, CFG, mnemonic, masked-byte, import, string, and
  constant features. It follows file-backed direct callees within the
  extraction budget and records coverage for each family. Unsupported
  instructions retain decoded evidence. Fixtures covered normal and
  delay import slots, the bounded import fallback, moved functions,
  short-branch displacements, and a leaf absent from `.pdata`. All ten
  extractor tests passed. The v1 JSON captured before the refactor
  matched the pinned regression fixture byte for byte. The full core
  suite passed 650 tests with 66 ignored. Strict Clippy and workspace
  formatting passed on a copy of checkpoint `82a4db4` with T10-P1,
  T10-P2, and the Tauri formatting fixes applied.
  [V1 baseline](<D:/Aletheia-build/function-features-20261126/v1-baseline.log>) ·
  [Full core tests](<D:/Aletheia-build/function-features-20261126/final-core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/function-features-20261126/final-clippy.log>)
- [x] Add source-grounded binary comparison fixtures (T10-P3).
  The two Windows x64 DLLs build with MSVC `/O2 /Z7`, import only
  `HeapAlloc` and `HeapFree` from `kernel32.dll`, and have empty entry
  and export tables. Both versions bound copies against their source
  and destination lengths. The release-order difference clears a local
  pointer slot. The manifest records eight pairs, one addition, one
  removal, and expected relevance rules. The MSVC test resolved the
  PDB publics, verified that all eight pairs moved, mapped 13 source
  anchors, and confirmed four equal masked hashes. It also verified the
  signed and unsigned branch families and the pointer-clear order in
  the compiled instructions. The default core suite passed 650 tests
  with 67 ignored on the checkpoint-based test copy. The ignored MSVC
  fixture passed separately, as did strict Clippy and formatting.
  [MSVC fixture test](<D:/Aletheia-build/patch-fixtures-20261126/msvc-test.log>) ·
  [Full core tests](<D:/Aletheia-build/patch-fixtures-20261126/core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/patch-fixtures-20261126/core-clippy.log>)
- [x] Add seven variant-family fixtures for batch clustering (T10-P8).
  Three sources build seven Windows x64 DLLs with MSVC `/O2 /Z7` and
  per-build preprocessor definitions. The PE catalog and direct-call
  closure recover their functions, and matching PDBs supply the names
  used to verify the manifest. The fixture shared across all seven
  builds met the prevalence filter. After filtering, all four
  within-family pairs met the shared-function and Jaccard thresholds.
  The manifest records families A1–A3 and B1–B2, singletons C and D,
  and the exact family-core names for each. The default core suite
  passed 650 tests with 68 ignored on the checkpoint-based test copy.
  The MSVC fixture passed separately, as did strict Clippy and
  formatting.
  [MSVC fixture test](<D:/Aletheia-build/variant-fixtures-20261126/msvc-test.log>) ·
  [Full core tests](<D:/Aletheia-build/variant-fixtures-20261126/core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/variant-fixtures-20261126/core-clippy.log>)
- [x] Add known-purpose functions for semantic search (T10-P9).
  The Windows x64 fixture builds with MSVC `/O2 /Z7`. Its manifest
  records 12 function purposes, 12 natural-language queries, and 28
  expected strings, imports, and direct callees. The PE catalog and
  direct-call closure found all 12 function RVAs. Matching PDB publics
  and the static reference decoder verified the names and evidence.
  A scratch import library records Winsock `send` by name so the IAT
  carries the API text used in the manifest. The default core suite
  passed 650 tests with 69 ignored on the checkpoint-based test copy.
  The MSVC fixture passed separately, as did strict Clippy and
  formatting.
  [MSVC fixture test](<D:/Aletheia-build/semantic-fixtures-20261126/msvc-test.log>) ·
  [Full core tests](<D:/Aletheia-build/semantic-fixtures-20261126/core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/semantic-fixtures-20261126/core-clippy.log>)
- [x] Add optional YARA-X and capa-format rules with source locations and matched
  evidence. Export indicators with traceable origins in STIX or MISP JSON.
  - [x] Run YARA-X rules over the pinned sample. Show each match's byte range,
    its uniquely mapped section and function when known, and rule-level hits
    that have no string match location. Verify compile diagnostics, bounded
    scanning, and source links from the desktop.
    [YARA-X Rust API](https://virustotal.github.io/yara-x/docs/api/rust/)
    - A Windows probe against upstream YARA-X 1.24.0 found the fixture's
      nine-byte code pattern at file offset `0x408`, reported a header-only
      hit with no pattern location, and rejected an include when disabled.
      With ten occurrences of a test string, the engine's match cap of three
      changed which `#pattern` rule matched. Limit reported evidence after
      evaluating the rules and verify the exact-count case in integration.
    - All six feature-enabled Windows AppContainer tests passed. The desktop
      rejected an include with a line and column diagnostic, then showed both
      rules from `known-source.yar`. The byte preview showed the nine bytes at
      `0x408` in `.text` with function RVA `0x1008`. The header-only match had
      no pattern location. Frontend tests also covered Hex and function navigation.
    - A native Windows core run matched the compiled x64 DLL at `0x408`,
      attributed the range to the function at RVA `0x1008`, retained all 70
      occurrences for an exact-count rule while displaying 64, and rejected
      an include directive.
  - [x] Evaluate capa-format function rules with their matched features,
    instruction addresses, and ATT&CK/MBC metadata. Verify that incomplete
    feature coverage is visible when reporting match results.
    [capa rule format](https://github.com/mandiant/capa-rules/blob/master/doc/format.md)
    - An upstream capa 10.0.0 probe round-tripped known-source fixture
      features through capa's freeze format. A function-scope rule matched
      at `0x180001008` and retained the evidence addresses `0x180001008`
      and `0x18000100c` in separate basic blocks.
    - The optional Python adapter matched a function-scope rule with a nested
      block on the benign PE. The CLI report preserved both instruction
      addresses, file offsets `0x408` and `0x40c`, source SHA-256, and the
      supplied ATT&CK and MBC tags. The locked Python environment passed its
      integration test, and all 71 frontend tests passed. The native core
      imported the actual report and rejected it for a sample with changed
      bytes. The Windows worker accepted the matching report and rejected a
      wrong hash and a forged offset. The desktop showed `T1204`, `E1059`, and
      one discovered function analyzed. It followed the function to assembly
      at `0x180001008` and the matched instruction to Hex at offset `0x40c`.
  - [x] Export strings, imports, available behavior events, and rule hits as
    STIX 2.1 or MISP JSON. Verify that the export preserves the sample identity
    and the address, file offset, or event behind each observation.
    [STIX 2.1 specification](https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html)
    - All 74 frontend tests passed. The export tests verify the pinned hash,
      exact file offsets and RVAs, runtime event order, optional rule hits,
      prior-session event exclusion, and whole-row truncation. Behavior
      serialization used a synthetic run record.
    - The native Windows save dialog produced `base-native-stix-evidence.json`
      and `notepad-native-stix-evidence.json`. Both passed the OASIS STIX 2.1
      validator in strict mode. The first retained the exact sample hash, all
      11 string spans, both YARA-X rules, and the capa offsets and tags. The
      second agreed with `pefile` on all 315 regular and 25 delay imports.
      Lookup offsets, name bytes, and IAT RVAs were independently checked.
    - Native unit tests rejected mismatched sample hashes and sizes and a Note
      referencing an unrelated File. The shared no-clobber publisher retained
      the original bytes when the destination already existed.
- [x] Promote static JSON analysis to a supported CLI with batch mode, stable
  schema, exit codes, budgets, and partial-output diagnostics.
  - All 11 CLI unit tests and five executable tests passed on Windows. They
    exercised the built binary and example, including recovered artifacts,
    Unicode paths, mixed input, discovery and report limits, and no-clobber
    publication. The Windows directory junction case passed. The file
    symlink case was skipped because the host lacked privilege 1314.
  - Both entry points emitted identical schema-1 metadata for the C# fixture,
    including the `mscorlib` token. A separate mixed batch retained two good
    reports and the malformed PE's stage error. It published on NTFS with
    exit 1. Invalid arguments and an existing destination returned 2.
    The original hard-link publisher returned 3 on exFAT. The
    focused Rust Clippy check and release policy check passed.
  - Windows now uses a same-directory move with replacement disabled. The
    release CLI published single-file and mixed batch reports on NTFS and
    exFAT. Files matched stdout byte for byte, including Unicode paths over
    300 characters. A separate process created the destination after batch
    output started. The reporter returned 3, preserved the competing file,
    and removed its temporary file on both volumes. All 213 core unit tests
    and five CLI process tests passed on both filesystems. The NTFS junction
    case ran. The exFAT junction and both file-symlink cases were skipped
    when Windows refused creation. All 45 MSVC and MASM fixture tests passed.
    [Release CLI verification](<E:/Aletheia-build/no-replace-publication-20261126/candidate.json>) ·
    [Prior binary](<E:/Aletheia-build/no-replace-publication-20261126/baseline.json>) ·
    [exFAT tests](<E:/Aletheia-build/no-replace-publication-20261126/core-exfat.log>) ·
    [NTFS tests](<E:/Aletheia-build/no-replace-publication-20261126/core-ntfs.log>) ·
    [NTFS CLI tests](<E:/Aletheia-build/no-replace-publication-20261126/cli-ntfs.log>) ·
    [Compiler fixtures](<E:/Aletheia-build/no-replace-publication-20261126/compiler-ntfs.log>)
  - Reuse the original Win64 lift for pseudocode, IR, and matched PDB
    evidence. Share frame analysis when those views use the same control
    flow. The two release binaries produced identical stdout, stderr, and
    exit statuses for 16 single-file cases. A batch of 192 copies of a
    known-source call-chain fixture with `--ir` went from a 60.9 ms median
    to 51.8 ms over 36 paired runs. The candidate was faster in all 36
    pairs. The control without `--ir` had medians of 51.6 ms and 51.3 ms.
    All ten offline workbench checks and 32 MSVC integration tests passed.
    [Release comparison](E:/Aletheia-build/cli-ir-reuse-20261126/verification.json) · [Workbench checks](E:/Aletheia-build/cli-ir-reuse-20261126/workbench-checks.json)
- [x] Add a scripting API and Python bindings for native snapshots and projects.
  - [x] Share the native project schema reader and sample validation between
    Rust consumers and the Windows workbench. The Rust API binds to the
    explicitly supplied snapshot by SHA-256 and checks saved addresses and
    offsets. The desktop retains its file authorization, Windows path checks,
    and restricted worker. On 2026-11-26, 170 core tests, 30 desktop unit
    tests, and six Windows AppContainer worker tests passed. The Windows test
    build used a temporary `rlib`-only manifest to fit the linker output on
    the test drive. The original manifest was restored. Logs are in
    `E:/Aletheia-build/shared-project-reader-evidence/`.
  - [x] Install the optional `aletheia-native` wheel in a clean Windows x64
    CPython 3.12.10 environment. The five installed tests verified pinned
    snapshot bytes, Unicode paths, size limits, typed errors, ELF mappings,
    and schema-1 projects. The CLI, direct Rust calls, and the wheel produced
    identical code reports for four known-source Win64 functions at budgets
    of 1 and 1,000 instructions. A separate synthetic test preserved addresses
    above `2**53`. Three desktop-saved projects matched the direct Rust reader,
    including names, comments, signatures, and bookmarks. The installed example
    printed `sample_callee` at `0x140001010` from a desktop-saved project.
    All 192 core and 30 desktop unit tests passed with the current shared
    reader. The pure-Python `aletheia-re` wheel imported in its own environment.
    [Binding guide](../bindings/python/README.md) ·
    [Qualification manifest](<E:/Aletheia-build/native-python-bindings-20261126/qualification-manifest.json>)
- [ ] Add backend-neutral interfaces, optional Ghidra headless analysis and name
  and type import, and annotation export to x64dbg and IDA.
  - [x] Import reviewed Ghidra names and supported signatures into a pinned
    native project. Ghidra 12.1.2 analyzed `base.dll` and reported `Alpha` at
    RVA `0x1008`. A second run exported `ReviewedAlpha` and `int32_t (int32_t
    input)` with user-defined provenance. Undefined and variadic signatures
    retained their original prototypes with `unsupported_signature`.
    The Windows desktop rejected an altered RVA `0x2000`, applied the matching
    name and signature as one edit, undid and redid both, and restored them
    after reopening `backend-import-verified.aletheia`.
    [Headless workflow](../tools/ghidra_export/README.md#ghidra-headless-annotation-reports)
  - [x] Export native project names and comments through the Windows desktop.
    `base-native-x64dbg.dd64` and `base-native-ida.json` both retained the
    fixture SHA-256, `ReviewedAlpha`, the exact multiline comment, and RVA
    `0x1008`. The IDA importer applied that manifest to rebased address
    `0x7ff800001008` with IDAPython test doubles.
  - [x] Verify the released x64dbg and x32dbg consumers. The 2026.05.27
    headless builds loaded Aletheia's uncompressed databases with `dbload`
    and wrote them back with `dbsave`. x64dbg resolved `ReviewedAlpha` at
    `base.dll` RVA `0x1008` and observed VA `0x7ffc0e501008`. x32dbg resolved
    `ReviewedCanaryEntry` at `CompilerCanary32.exe` RVA `0x594a0` and observed
    VA `0xa594a0`. Both round trips preserved the complete multiline comments
    and the numeric addresses. Fixture hashes matched the desktop exports.
    [x64dbg release](https://github.com/x64dbg/x64dbg/releases/tag/2026.05.27)
  - [ ] Verify the manifest against an IDA installation with IDAPython.
    The IDAPython test-double check passed. A licensed IDA Home or Pro
    installation is needed for the native consumer check.
  - [x] Add a versioned, backend-neutral pseudocode report and verify the
    opt-in Ghidra workflow. Ghidra 12.1.2 decompiled `Alpha` at RVA `0x1008`
    in the known-source x64 `base.dll`. The Windows workbench showed the
    report's origin and linked line 6 to the decoded conditional jump at
    VA `0x18000100a`. It rejected an altered entry RVA `0x100a` and an
    unmapped source RVA `0x2000`, retained the valid report, and switched
    back to the native output. Headless execution is explicit and report
    based. The single-argument annotation export produced identical JSON.
    [Pseudocode workflow](../tools/ghidra_export/README.md#ghidra-headless-pseudocode-reports)
    This build passed 30 native unit tests, six Windows AppContainer tests,
    and 77 frontend tests.
  - [x] Compare source-link coverage for an exact PE function against Ghidra.
    Ghidra 12.1.2 and the native debug CLI shared all 65 Ghidra anchor RVAs
    across `Alpha` (4), `nested_switch` (52), `call_stack` (3), and the x86
    `fixture_branch` (6). An eight-instruction nested-switch run shared three
    anchors and retained the `instruction_limit` status and the missing
    anchors. The tool rejected a different sample hash, an unbacked RVA,
    a repeated source line, and invalid measurement inputs. All 19 existing
    benchmark and exporter tests passed. One run per fixture measured 18–21
    ms for the native single-function command and 10.6–11.3 s for fresh Ghidra
    headless startup, import, whole-program analysis, and export. These are
    wall times for the two documented commands. The overlap measures links to
    instructions. See [source-link comparison](../tools/ghidra_export/README.md#compare-function-source-links).
    A warm follow-up measured 50 requests per exact Win64 function after 12
    warmups on a Ryzen 7 5800X running Windows 11. Median Aletheia release API
    and Ghidra 12.1.2 API times were 285 µs and 8.20 ms for `nested_switch`,
    39 µs and 1.40 ms for `chain_entry`, 15 µs and 1.32 ms for
    `read_nested_values`, and 9 µs and 0.77 ms for `read_pointed_values`.
    Each pair used the same fixture SHA-256 and entry RVA. Both engines
    generated pseudocode from an already loaded image. Aletheia returned
    source links in-process, and Ghidra used its native decompiler process
    with syntax tree output disabled. The timings exclude startup, import,
    and whole-program analysis. [Raw samples and percentiles](<E:/Aletheia-build/warm-decompile-20261126/summary.json>) ·
    [Reproduction commands](<E:/Aletheia-build/warm-decompile-20261126/run-notes.md>)
  - [x] Bind the legacy Python project's Ghidra export to its recorded PE
    identity and image base. The CLI rejected a changed sample before writing
    an export. Ghidra 12.1.2 with PyGhidra applied `ReviewedAlpha` and the exact
    multiline comment at rebased VA `0x180101008` in the byte-identical renamed
    DLL. A copy with a changed hash retained its original name and comments.
    Importer regressions cover missing identity, unsupported versions, and
    addresses outside the loaded image. Jython 2.7.4 passed the matching and
    mismatching cases with API test doubles. All 104 focused Python tests passed.
    [Ghidra export workflow](../tools/ghidra_export/README.md#export-an-aletheia-project-to-ghidra)
  - The interop build passed 29 native unit tests, six Windows AppContainer
    tests, 76 frontend tests, and 86 focused Python project and interop tests.

- [x] Add the read-only stdio MCP server (T14-P4) through
  `aletheia mcp --sample FILE [--project FILE]`. It supports MCP
  `2026-07-28` discovery and the `2025-11-25` initialization handshake.
  Five tools return sample identity, paged function candidates,
  disassembly, pseudocode, and annotations from an identity-matched
  project. Bound inbound frames to 1 MiB, outbound frames to 256 KiB,
  and analysis to 2,000,000 requested instructions per server process.
  Mark input-derived text with its origin and truncation state. The
  process tests verified both input files stayed byte-identical and
  stdout contained only JSON-RPC frames. The Python MCP SDK exercised
  all five tools over stdio. All 299 core tests and the MCP-specific
  Clippy check passed.
  [Core tests](<D:/Aletheia-build/mcp-stdio-20261126/core-tests.log>) ·
  [Python SDK smoke test](<D:/Aletheia-build/mcp-stdio-20261126/sdk-smoke.log>) ·
  [MCP Clippy](<D:/Aletheia-build/mcp-stdio-20261126/mcp-clippy.log>)

- [x] Export IDA annotations for workbench import (T14-P5).
  The IDAPython script emits backend annotations v1 with the database's
  input SHA-256 and PE machine, rebases function addresses to RVAs, and
  keeps unsupported signatures as prototype text. It enforces the
  65,536-entry scan, 4,096-row, and 3 MiB record limits. Twenty exporter
  tests exercised IDAPython doubles and the desktop decoder's rules,
  including x86 and x64 types, rebasing, identity, and atomic report
  writes. The full Python suite passed 617 tests with the optional capa
  test skipped. Live IDA execution remains unverified.
  [Focused tests](<D:/Aletheia-build/ida-export-20261126/01-focused.log>) ·
  [Full Python tests](<D:/Aletheia-build/ida-export-20261126/02-python.log>)

- [x] Add core annotation interop codecs (T14-P1).
  The backend annotation and pseudocode decoders match sample identity
  and return address checks for the caller's snapshot. IDA and x64dbg
  exports match the workbench encoder goldens byte for byte. The
  uncompressed x64dbg reader retains module names and RVAs as unbound
  records. The neutral v1 codec preserves per-item provenance, function
  names and comments, address comments, labels, signatures, and
  bookmarks. Nine focused tests covered byte and row limits, rebasing,
  duplicate keys, and mapped-address checks on a generated PE. The
  existing IDAPython manifest reader accepted the IDA golden. The full
  core suite passed 588 tests and strict all-target Clippy passed.
  [Focused tests](<D:/Aletheia-build/core-interop-20261126/01-focused.log>) ·
  [Core Clippy](<D:/Aletheia-build/core-interop-20261126/02-clippy.log>) ·
  [Full core tests](<D:/Aletheia-build/core-interop-20261126/03-core.log>) ·
  [IDA manifest check](<D:/Aletheia-build/core-interop-20261126/04-ida-manifest.log>)

- [x] Add bounded edit proposals and schema-1 review (T14-P2).
  The v1 sidecar binds proposals and their evidence to the sample
  SHA-256. Explicit review applies selected function names, comments,
  signatures, and bookmarks. Changed bases and project limits get
  per-proposal results. Labels, address comments, and program edits
  stay pending for the schema-2 journal. Saves take an exclusive lock,
  recheck the revision, and publish a synced temporary file atomically.
  Nine cases passed for the wire format, validation, project round trips,
  stale revisions, and concurrent writers. The full core suite passed
  629 tests with 66 ignored, and strict all-target Clippy passed.
  [Full core tests](<D:/Aletheia-build/edit-proposals-20261126/core-test.log>) ·
  [Core Clippy](<D:/Aletheia-build/edit-proposals-20261126/core-clippy.log>)

**Acceptance** — Known fixture matches, rule hits, and exported annotations retain
traceable addresses. CLI and scripting use the same engine and behave
predictably on mixed valid and malformed inputs.

- [x] Add the shared engine report envelope and capability discovery
  (T22-P1). The CLI discovery command and existing workbench engine-info
  endpoint read the same registry. Engine sections round-trip as typed
  data with stage, schema, completeness, budgets, and diagnostics.
  The CLI regression kept the engine map out of a default PE report.
  The schema-1 Java fixture report was byte-identical, and the workbench
  Rust and TypeScript checks passed.
  [CLI test](<D:/Aletheia-build/t22-engine-registry/test-final.log>) ·
  [Typed round-trip](<D:/Aletheia-build/t22-engine-registry/envelope-roundtrip.log>) ·
  [Schema comparison](<D:/Aletheia-build/t22-engine-registry/compatibility.log>) ·
  [Desktop type check](<D:/Aletheia-build/t22-engine-registry/app-check.log>)
- [x] Wire `--strings` and the first workbench engine view (T22-P2).
  Image strings compose with the selected CLI report mode and work per file
  in batch. `--strings-max-items N` bounds retained literals. A limit hit
  produces a partial section with diagnostics and a limited batch outcome.
  Unsupported input preserves the primary report and produces an engine
  error. The workbench's Image strings category reads pinned bytes through
  the static worker with a 512-item limit and links to bytes and references.
  The CLI matched all eight golden string IDs, spans, and reference
  locations. The CLI and image-string suites passed 10 and 12 tests,
  respectively. All 89 frontend and six Windows static-worker tests passed,
  along with strict core Clippy, frontend lint, and the production bundle.
  The legacy PE triage fixture and schema-1 Java report stayed byte-identical.
  [Engine stages](suite-plan/22-engine-stages.md#41-packages) ·
  [Exact CLI fixture](<D:/Aletheia-build/t22-strings-wiring/golden-exact.log>) ·
  [CLI tests](<D:/Aletheia-build/t22-strings-wiring/cli-tests.log>) ·
  [PE triage regression](<D:/Aletheia-build/t22-strings-wiring/strings-image.log>) ·
  [Workbench tests](<D:/Aletheia-build/t22-strings-wiring/app-js-tests.log>) ·
  [Windows worker tests](<D:/Aletheia-build/t22-strings-wiring/app-worker.log>)
- [x] Use the shared multi-object MSVC helper for the ordinary-code corpus
  (T17 WP4 H1). Compiler and linker flags go to their own tools, and
  typed paths resolve before the child working directory changes.
  Duplicate object names are rejected before compiling. A failed
  compile retains the completed tool logs. All 38 variants rebuilt
  three times. Every acceptance row and manifest lock entry matched the
  previous WP4 evidence, including DLL, MAP, `.text`, and build-log
  hashes. All 92 corpus tests, the separately run reproducibility test,
  and strict corpus Clippy passed. The shared toolchain suite passed
  30 test functions, with two ARM64 build probes reporting unavailable.
  Git now includes the corpus driver source directory in normal snapshots.
  [Relative paths and errors](<D:/Aletheia-build/codex-h1-msvc-20261128/relative.log>) ·
  [Reproducibility](<D:/Aletheia-build/codex-h1-msvc-20261128/reproducibility.log>) ·
  [Baseline comparison](<D:/Aletheia-build/codex-h1-msvc-20261128/baseline-comparison.log>)

## 8. Portability and optional expansions

- [x] Add ELF/Mach-O load mappings and boundary fixtures to the pinned native
  snapshot and Windows workbench.
  - GNU as/ld x86 and x64 fixtures matched `readelf -Wl` on all six load
    segments and both entry addresses. The writable segments each showed
    8 file bytes and 40 virtual bytes, with the remaining range zero-filled.
  - LLVM 20.1 and LLD x86-64 and ARM64 Mach-O fixtures matched their load
    commands and known entry bytes. The desktop opened the thin x86-64 file
    and switched both universal slices. The x86-64 slice at file offset
    `0x4000` reported entry VA `0x100000330`. The ARM64 slice at file
    offset `0x8000` reported entry VA `0x1000002f0`.
  - The desktop rejected a truncated ELF header. Seven dedicated Rust tests
    cover both ELF classes, big-endian ELF, Mach-O high-VM mapping, universal
    slices, cancellation, aliases, overlaps, zero-fill and invalid ranges.
    The same build passed 162 core unit tests, 30 desktop unit tests, six
    AppContainer tests, and 78 frontend tests.
    [Loader contract](native-analysis.md#elf-and-mach-o-load-mappings)
- [x] Add ARM64 decoding, lifting, and semantic fixtures. Expose original
  ARM64 PE code in the Windows workbench.
  - LLVM 20.1 assembled the [ARM64 canary](../rust/aletheia-core/tests/fixtures/arm64/canary.s)
    and LLD linked it at image base `0x180000000`. Capstone agreed on the
    addresses, bytes, mnemonics, and all direct targets for its 14 instructions.
    On eight inputs covering both branch paths, the lifted effects agreed
    with Unicorn on the instruction trace, result, NZCV, stack pointer,
    restored callee-saved register, and output bytes.
  - The workbench traversed four blocks from VA `0x180001000`. Selection
    followed `b.eq` at file offset `0x410` to VA `0x180001020` and offset
    `0x420`. The worker rejected misaligned RVA `0x1002`. Entering aligned
    RVA `0x1020` then returned six instructions from the correct address.
  - Three dedicated Rust tests cover source mapping, stack-pair effects,
    call boundaries, explicit unknown effects, budgets, cancellation, and
    input rejection. The same build passed 162 core tests, 30 desktop unit
    tests, six AppContainer tests, seven portable-image tests, and 79
    frontend tests. [ARM64 workflow](native-analysis.md#arm64-pe-instructions-and-integer-ir)
  - On 2026-11-26, the ARM64 Metadata view opened the compiled canary's
    `fixture` export at RVA `0x1000`. Its pinned preview showed `ff` at offset
    `0x400`. From a prior selection of VA `0x180001020`, **Open in assembly**
    returned to VA `0x180001000` and decoded `ff4300d1`. The locked offline
    Windows debug build, all 87 frontend tests, three ARM64 tests, and eight
    portable-image tests passed. Evidence is in
    `E:/Aletheia-build/arm64-metadata-qualification/`.
- [x] Expand debug-information and language-runtime metadata on representative
  compiler fixtures.
  - [x] List CLR assembly references in Metadata and the native static CLI.
    The CLI agreed with .NET 8.0.23 `System.Reflection.Metadata` on all 35
    reference records in the known-source C# assembly, `System.Text.Json.dll`,
    and `System.Private.Xml.dll`. The three samples exercised 20-, 24-, and
    28-byte rows. An independent byte check matched row, name, and blob spans
    to the original file. `System.Private.CoreLib.dll` returned an empty
    reference inventory. The generated 4,097-row fixture retained 4,096
    exact rows and the full table count, with a list-limit warning. All 169
    core unit tests and 85 frontend tests passed. The frontend regression
    reopened the exact public key token blob from the pinned sample. The
    standalone Windows workbench opened `mscorlib` version `4.0.0.0`
    and showed its nine token bytes at file offset `0x79a`. It listed all 22
    references from `System.Private.Xml.dll` and opened the 28-byte
    `System.Runtime` row at `0x608432`. Both previews matched the files.
    `ReferenceLimit.dll` showed the 4,097-row warning, listed 4,096 rows,
    and found token `0x23001000` while omitting the next token. Disk space
    prevented emitting the static library archive. The walkthrough used a
    locked offline Tauri debug build with `yara-rules` and a temporary
    `rlib`-only manifest. The manifest was restored byte for byte. The
    executable SHA-256 was
    `e77e6e827196664d4b6695d41ac7cc99fc224d460d0399785f6f1a0fc72192a9`.
    [Managed metadata](native-analysis.md#managed-metadata-and-il)
  - [x] List CLR P/Invoke declarations and their backing bytes in the CLI and
    Metadata panel. The native CLI matched .NET 8.0.23
    `System.Reflection.Metadata` on all 568 declarations across five
    assemblies, including two C# compiler fixtures and an assembly with
    no declarations. The fixtures exercised 8-, 10-, and 12-byte rows.
    Independent byte and PE section checks confirmed row offsets, name
    spans, and RVAs. A 4,097-row fixture returned the first 4,096 exact
    mappings, retained the full table count, and reported the limit.
    A Windows AppContainer probe returned all three declarations from
    the known-source canary. The frontend regression opened the exact
    pinned library-name bytes. All 171 core, 85 frontend, and six Windows
    AppContainer tests passed, and the frontend built. The Windows test
    build used a temporary `rlib`-only manifest to fit the linker output on
    the test drive. The original manifest was restored byte for byte.
    Evidence is in `E:/Aletheia-build/clr-pinvoke-evidence/`.
  - [x] List CLR manifest resources in the CLI and Metadata panel. The
    CLI matched .NET 8.0.23 on all 18 rows across a C# compiler fixture
    and three runtime assemblies. An independent byte check verified
    the row, name, provider, four-byte length, and payload offsets and
    RVAs. The compiler fixture kept its linked-file declaration with
    the file absent. A 4,097-row assembly listed the first 4,096 and
    retained the full table count. Core tests also checked an
    AssemblyRef provider, an invalid coded index, and an out-of-bounds
    payload. The Windows AppContainer probe returned the three compiler
    fixture records, and a frontend regression opened the exact payload
    from the pinned PE. All 176 core, 87 frontend, and six AppContainer
    tests passed. The Windows test build used a temporary `rlib`-only
    manifest, which was restored byte for byte. Evidence is in
    `E:/Aletheia-build/clr-resource-evidence/`.
  - [x] List CLR exception clauses and their backed IL ranges in the CLI and
    Metadata panel. The CLI matched .NET 8.0.23 on all 908 clauses within its
    retained method inventory across ILAsm, C#, and three runtime assemblies.
    Another 542 clauses in `System.Private.Xml.dll` were outside its existing
    method limit. The fixtures covered 12- and 24-byte clause records and
    catch, filter, finally, and fault. Independent checks verified clause,
    try, handler, filter, and catch-type source spans. The limit fixture kept
    4,096 clauses across three methods and marked the affected method
    partial. All 177 core, 87 frontend, and six Windows AppContainer tests
    passed. The worker returned the exact filter bytes from the ILAsm
    fixture, and a frontend regression opened that span in the pinned sample.
    The Windows verification used Cargo profiles with debug symbols disabled
    after the default debug link failed. Evidence is in
    `E:/Aletheia-build/clr-exceptions-evidence/`.
  - [x] Open full local x64 PDB argument layouts in the Windows workbench.
    The `verified_record.dll` fixture showed the 24-byte `record` layout with
    five declared members. Assembly independently confirmed four accesses
    across `flags`, `payload`, and `count`. Following the `count` write selected
    VA `0x180001011` and its linked pseudocode line. The workbench rejected a
    changed SHA-256 at the pinned PDB path and a full PDB for another build.
    The focused MSVC compiler test passed, as did 162 core, 30 desktop, six
    AppContainer, and 80 frontend tests. The type reader checks cancellation
    while enumerating symbols and TPI records.
  - [x] Read Go linker build information in the static CLI and Windows
    workbench. All 12 stripped and unstripped x86/x64 PEs from Go 1.16.15,
    1.18.10, and 1.27.4 matched `go version -m -json`. The installed GitHub
    CLI 2.97.0 matched its main module, 166 dependencies, and 15 build
    settings. Independent PE offset checks verified each record span. The
    workbench opened the eight `go1.27.4` bytes at file offset `0x17dc21`
    (RVA `0x17f021`) and the raw `-buildmode` record at `0x17dc57`. All 165
    core tests, 30 desktop unit tests, six AppContainer tests, and 80 frontend
    tests passed. [Go build metadata](native-analysis.md#go-build-metadata)
  - [x] Read compound argument and `this` layouts for x64 C++ member functions.
    MSVC and clang-cl/lld fixtures both exposed `counter::update`,
    `counter::sum`, and `counter::aggregate`. The CLI matched the instance
    receiver and explicit argument to ABI slots 1 and 2, and the static
    method's argument to slot 1. The aggregate-return fixture preserved
    both declarations with no slot or access links. `llvm-pdbutil` and
    `llvm-objdump` independently showed the type records and registers.
    The Windows workbench followed the `count` write to `0x180001041` and
    selected its pseudocode line. Both compiler-backed Rust tests and all
    281 targeted Rust, AppContainer, and frontend tests passed.
  - [x] Read C13 source paths and line records from matched x64 PDBs in the
    CLI and Windows workbench. All 21 locations across the MSVC and
    clang-cl/lld C++ fixtures agreed with `llvm-pdbutil`. PE file offsets
    and the compiler-declared SHA-256 or MD5 matched independent checks.
    The workbench opened `ir_member_record.cpp` line 29 at RVA `0x1041`
    and file offset `0x441`. Its link selected `mov [rcx], eax` at
    `0x180001041` and the corresponding pseudocode line. A malformed
    subsection in a copy of the PDB produced a source warning and preserved
    both declared argument layouts. Tests also cover column records and
    file and procedure boundaries.
  - [x] Read C13 inline sites, parent scope links, and source ranges in the
    selected x64 procedure. Optimized MSVC and clang-cl/lld PDBs matched
    `llvm-pdbutil` on all six sites and 15 ranges. Independent checks matched
    the range starts to `llvm-objdump`, the PE offsets to the file's section
    table, and the SHA-256 and MD5 to the fixture header bytes. In the Windows
    workbench, the nested `inline_outer → inline_leaf` header line 3 opened
    `add eax, r8d` at VA `0x18000103b` and selected its pseudocode line.
    The compiler-backed test preserved direct source lines when invalid or
    out-of-range inline annotations suppressed the inline report.
  - [x] Resolve global and local x64 procedure IDs through the PDB IPI stream.
    Four variants of full MSVC and clang-cl/lld PDBs replaced the selected
    procedure's type reference with its existing IPI record. The CLI
    returned the same resolved TPI type, argument evidence, direct lines,
    and inline-site ranges as the original PDBs. Tests also resolved a
    member-function ID with identical `this` and explicit argument layouts
    and rejected missing and non-function IDs. A Windows AppContainer probe
    returned IPI `0x1008`, TPI `0x1003`, eight direct locations, and three inline
    sites. The frontend regression displayed both indices. All 171 core,
    three targeted MSVC, 85 frontend, and six AppContainer tests passed.
    The Windows test build used a temporary `rlib`-only manifest to fit the
    linker output on the test drive. The original manifest was restored
    byte for byte. Evidence is in `E:/Aletheia-build/pdb-procedure-id-evidence/`.
  - The current static CLI rechecked four MSVC and clang PDB variants, twelve
    Go x86/x64 compiler fixtures, and the CLR exception-limit fixture. It
    rejected a mismatched PDB identity and reported the capped CLR exception
    inventory as partial. Evidence is in the fixture matrix under
    `E:/Aletheia-build/arm64-metadata-qualification/`.
- [ ] Scope assisted annotation separately. Keep it off by default, show
  evidence, require analyst acceptance, and support a local provider.

**Acceptance** — Each supported format and architecture advertises its tested
capabilities and reports partial analysis accurately. Assisted annotation and
the separate hypervisor experiment remain optional.

## 9. Python, JVM, and Android decompilation

- [ ] Decompile CPython 3.8–3.13 bytecode and provide listings for 2.7 and
  3.14. Use the pinned per-version compiler matrix to verify regenerated
  code objects and keep instruction origins through source recovery
  (T19-M16, T19-M22–M27).
- [ ] Read frozen Python containers and maintain the version onboarding kit
  (T19-M21, T19-M28–M29).
  [Managed and embedded milestones](suite-plan/19-managed-script-embedded-code.md#5-milestones)
- [ ] Inventory `.class`, `.jar`, `.dex`, and `.apk` files with byte-linked
  listings, then lower JVM and Dalvik methods to the shared `JavaFunction`
  representation (T21-M1–M6).
  - [x] Adopt the JVM class-file reader and `analyze --java` bytecode listing.
    Member, attribute, record-component, and local names stay in the constant
    pool until needed for the report. The decoded pool text and report each
    have a 16 MiB budget. Annotation values have their own depth limit. A
    malformed annotation body within the declared attribute span yields a
    diagnostic at that span while the class remains available.
    The JDK 21 fixture gate matched 2,032 `javap` instruction rows across
    43 classes compiled for releases 8, 17, and 21. The nested annotation
    fixture passed at all three releases. A CLI smoke test listed the
    annotated method from the Java 21 class. The isolated gate passed
    1,207 core, eight CLI, and five JVM integration tests, plus strict Clippy.
    [Tests](<D:/Aletheia-build/t21-parser-adoption/test.log>) ·
    [Strict Clippy](<D:/Aletheia-build/t21-parser-adoption/clippy.log>) ·
    [Java CLI report](<D:/Aletheia-build/t21-parser-adoption/java-cli-smoke.json>) ·
    [Shared checkout type check](<D:/Aletheia-build/t21-parser-adoption/shared-check.log>)
  - [ ] Finish T21-M1 review follow-ups on attribute placement, additional
    debug tables, bootstrap arguments, operand diagnostics, and listing
    parity for uncommon operands.
- [ ] Link output from analyst-installed Java decompilers to bytecode and
  verify generated code through recompilation (T21-M7–M9).
- [ ] Integrate Java deobfuscation fixtures, JNI and bundled libraries,
  comparison, strings, journal evidence, and desktop views (T21-M10–M15).
- [ ] Score the supported Java workflows and add native Java source
  rendering (T21-M16–M17).
  [Java and Android milestones](suite-plan/21-java-android.md#5-milestones)

## Working through the checklist

Verify each completed item in the normal CLI or desktop entry point as
applicable. Record tests, skips, supported coverage, and outstanding
limitations in the repository. Work on independent items when a later stage
needs access to an isolated guest, release credentials, or a product decision.
