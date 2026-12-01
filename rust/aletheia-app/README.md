# Aletheia desktop workbench

Tauri 2 + React/TypeScript frontend for the reusable Rust PE analysis engine.
The native engine performs static x86/x64 analysis; Windows dynamic analysis is
an explicit, separate operator action. Merely opening a file does not execute it.

## Develop

Prerequisites: Node.js 24 (native TypeScript tests require >=22.18), Python >=3.12
for cross-engine tests, and the pinned Rust MSVC toolchain plus Windows build tools.

```powershell
# From this directory
npm ci
npm test
npm run lint
npm run build
npm run tauri -- dev
```

The Tauri CLI is locally pinned. `npm run bundle` produces the application and
installers; no globally installed Tauri CLI is required. From the repository root,
`python tools/verify_workbench.py --offline-python` runs the local quality gates.

## Static analysis workflow

1. Open/drop a PE file. The backend creates an immutable byte snapshot.
2. Inspect sections/verdict and select a discovered function.
3. Assembly and pseudocode follow that selection; partial analysis is labeled.
   Use **Callers** to open an observed direct call in both views.
   Use **References** to follow outgoing calls and jumps or inspect an import
   slot, string, or data operand. Use **Blocks** to select a decoded block or
   one of its successors. Switching back to Assembly keeps the selected address.
4. Reanalyze to intentionally read changed on-disk bytes. Expired sessions produce
   an explicit error rather than silently opening a different snapshot.

The desktop remembers individual files chosen in a native picker or dropped
into the window for the current app session. The first use of a typed, recent,
or project-linked path may prompt for native file access. Approving a project
file and approving its stored sample are separate steps. Save locations come
from the native Save dialog.

The Functions rail shows candidate evidence from the entry point, exports, TLS
callbacks, Guard CF, unwind ranges, and observed direct calls. Filter by source
or select a candidate to see all of its origins. The catalog grows as you
inspect functions and shows whether their traversals were partial.

Select a function in the Functions rail to rename it or add a comment. Clear a
comment and apply the edit to remove it. The **Edit** menu and Ctrl+Z/Ctrl+Y undo
and redo annotation edits in the open project.

Choose **Set signature** to enter a return type and named parameters such as
`uint32_t count, void* buffer`. Use a supported scalar type or up to two pointer
levels. Pseudocode labels the declaration as a user signature.

Use **File → Save Project…** (Ctrl+S) to write an `.aletheia` project with names,
comments, user signatures, and observed call sites. **File → Open Project…** restores them and
checks that the PE at the saved path still has the recorded SHA-256.

If the sample moved, choose **File → Relink Sample…** in the open project, or
**File → Open Project With Sample…** if the project is closed. Choose the
original bytes at their new location, then save the project to update its path.

## Desktop project regression

From the repository root, create a fresh fixture directory in PowerShell.

```powershell
$fixture = Join-Path $env:TEMP ('aletheia-desktop-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $fixture | Out-Null
python rust/aletheia-core/tests/fixtures/pe_parity.py --desktop-smoke (Join-Path $fixture Callers.exe)
```

Run `npm.cmd run tauri -- build --debug --no-bundle -- --offline --locked`
from `rust/aletheia-app` and open `rust/target/debug/aletheia-app.exe`.
Use the desktop's static analysis controls for the fixture.

1. Analyze `Callers.exe`. Select entry `0x140001000` in **Functions**. Open
   **References** and select the call's line number in **Decompile**. The
   **Instruction** scope should show an outgoing call from `0x140001001`.
2. Follow its target `0x140001010` and reopen **References**. Select the incoming
   call at `0x140001001` and confirm **Assembly** and **Decompile** highlight it
   in the caller's traversal. The **Callers** rail also lists the observed call.
3. Select the target again. Rename it `sample_callee`, add the comment
   `Checked the direct caller`, and set return type `int32_t` with parameter
   `uint32_t count`. Save as `notes.aletheia` in the fixture directory.
4. Close and restart the workbench. Use **File → Open Project…** and choose
   `notes.aletheia`. Approve the linked `Callers.exe` when prompted. Select
   `sample_callee` and verify the comment, user signature, and caller at
   `0x140001001`.
5. Change the bytes at the saved path by appending one byte to your fixture
   copy. Attempt to open the same project again. Expect a SHA-256 mismatch and
   verify the active project's name, annotations, and caller are still present.
6. Restore `Callers.exe` by deleting the modified scratch file and rerunning the
   generator. Move the restored fixture to `Moved.exe`. Use **File → Relink
   Sample…**, select `Moved.exe`, and save. Reopen `notes.aletheia` and check
   that the new path, annotations, and caller persist.

The Rust workspace test `project_round_trip_relinks_equal_bytes_and_preserves_annotations_and_calls`
also holds the destination open without delete sharing on Windows. It verifies
that a failed replacement preserves the previous file byte for byte, removes
the temporary file, and allows a successful retry.

See [native analysis](../../docs/native-analysis.md) for schemas, limits, tests,
and the standalone static JSON CLI. See [analysis limits](../../docs/limits.md)
for decompilation and execution boundaries.
