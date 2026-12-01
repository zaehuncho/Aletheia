# Aletheia test corpus

Small binaries used to validate the analyzer end-to-end. Every artifact
here is **benign** and intentionally exercises specific behaviors so we
can prove the detectors work.

## What is here

- `canary/` -- a tiny Windows console EXE that performs the classic
  *write-then-execute* unpacker pattern: `VirtualAlloc(RWX)` -> `memcpy`
  of a 4-byte "shellcode" (`xor rax,rax; ret`) -> `jmp` into it -> return.
  Prints an ALETHEIA_TEST_CANARY banner so no one confuses it for anything
  real. Written in Rust; source is checked in, the compiled `.exe` is not.

- `pack.ps1` -- packs the built canary with UPX (if `upx` is on PATH) and
  with Lethe (if `$env:LETHE_BIN` is set) so you have multiple test targets
  to drop into the debugger/unpacker.

## Build

```powershell
cd test-corpus\canary
cargo build --release
# -> target\release\aletheia_canary.exe
```

The program prints its banner, calls the four-byte fixture, and exits 0.
Use the disposable guest below for tests that execute the fixture through
Aletheia.

## Pack it

```powershell
cd test-corpus
# Requires: upx on PATH, or $env:LETHE_BIN pointing at your Lethe launcher.
.\pack.ps1
# -> canary\target\release\aletheia_canary_upx.exe (if upx installed)
# -> canary\target\release\aletheia_canary_lethe.exe (if lethe available)
```

## Disposable Windows guest

1. Prepare a clean Windows x64 guest with a standard user account and the
   WebView2 runtime. Both kit canaries import `VCRUNTIME140.dll`, and the
   2026-11-25 standalone capture candidate also depends on the Microsoft
   Visual C++ v14 x64 runtime. Stage the signed offline redistributable if
   the runtime is absent and record the installed versions. Use a clean VM
   snapshot or a fresh Windows Sandbox instance. Stage the desktop build
   and known-source raw and UPX canaries, then verify that networking, host
   folder mounts, clipboard, and device sharing are disabled before starting
   the workbench. Record the Windows build, application hash, and both fixture
   hashes.
2. Analyze a canary with the static desktop controls. Confirm that the UI opens
   its static results without executing it. In **Dynamic Analysis**, open the
   native confirmation and choose **Cancel**. Confirm that the UI reports
   cancellation and records no execution result.
3. While still in the disposable guest, run each known-source canary through
   the dynamic route. Select a **Run timeout** and record the applied limit,
   status, capture address and predicate, available bytes, and any partial
   result. The workbench defaults to 15 seconds. The raw fixture is
   intended to exercise an executable private region. The UPX fixture can
   instead trigger an in-image transfer. Preserve any missed capture as a
   result with its input identity and settings. Compare a reported UPX target
   with the packed stub and the original fixture before counting it as the
   unpacked entry. The status badge alone can include an early hit in the stub.
4. When a capture is ready, cancel its export dialog once and verify the
   capture remains available. Export a new `.alrec`, record its SHA-256, and
   attach it to the original project. Inspect its observed entry, mapping
   coverage, and decompilation, then save and reopen the project.
5. Export the run record and hashes through a controlled transfer after the
   canaries exit. Revert the VM to its clean snapshot or close the disposable
   Windows Sandbox instance. VM identification, if present, is advisory.

The current checklist distinguishes confirmation tests from guest execution
qualification. Record which build and fixtures actually ran for each result.

The [Windows Sandbox profile](qualification.wsb) starts with networking,
clipboard, printer, audio input, video input, and vGPU disabled. It declares no
host folders. Open the profile in Windows Sandbox and use temporary transfers
only for staging and evidence collection as described above.

### Runtime preflight

For the standalone capture kit, the optional
[runtime preflight](../tools/guest_runtime_preflight.ps1) records the guest
build, account, both CRT DLL versions in `System32`, and WebView2 Evergreen
registration and executable locations. Stage the script with the kit and run
it in the same x64 PowerShell user session intended for the desktop launch.

```powershell
.\guest_runtime_preflight.ps1 -KitDirectory 'C:\AletheiaGuest\kit' |
    Set-Content -LiteralPath 'C:\AletheiaGuest\runtime-preflight.json' -Encoding UTF8
```

Omit `-KitDirectory` to collect runtime details before staging the kit. With
the kit present, the output compares its three executable hashes with their
adjacent `.sha256` files. Compare those hashes with the values recorded when
the kit was staged. If a WebView2 registration has no matching executable in
the inspected locations, check the registered runtime before attempting a
default launch. The report also records the current process's browser-folder
override. Use the isolation and standard-account launch observations above
to qualify the desktop workflow.

To check browser discovery as well, stage the x64 `WebView2Loader.dll` from
the locked `webview2-com-sys` 0.38.2 SDK and pass `-WebView2Loader` with its
path. The preflight checks the pinned SDK hash before calling the Microsoft
loader and records the HRESULT and discovered version in `webview2_discovery`.
Run in the intended account with the process browser-folder override empty
to measure ordinary discovery. [Microsoft WebView2 loader API](https://learn.microsoft.com/en-us/microsoft-edge/webview2/reference/win32/webview2-idl#getavailablecorewebview2browserversionstring)

After staging the kit locally and disconnecting sharing, run the optional
desktop startup probe from Windows PowerShell in the interactive standard-user
session. Compare the candidate hash with the release record before launching.

```powershell
$kit = 'C:\AletheiaGuest\kit'
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "$kit\guest_runtime_preflight.ps1" `
    -KitDirectory $kit -WebView2Loader "$kit\WebView2Loader.dll" `
    -ProbeDesktopStartup | Set-Content 'C:\AletheiaGuest\startup.json' -Encoding UTF8
```

The probe checks the candidate against its manifest and requires successful
default WebView2 discovery. It launches the workbench, waits for the visible
**Welcome to Aletheia** heading, and closes the window. A clean exit records
`desktop_startup.status` as `ready`. Other startup outcomes retain their
status in the JSON and return exit code 1. Continue with the static and dynamic
fixture checks separately.

For an offline guest with missing or broken Evergreen discovery, stage the
Microsoft-signed x64 Evergreen Standalone Installer during guest preparation.
Record its hash, exit code, and the resulting registration and executable
versions. Run the preflight again from the intended launch account, then
verify ordinary desktop startup after disconnecting the staging shares.
[Microsoft's offline deployment instructions](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/distribution#offline-deployment)

If Evergreen repair fails in Windows Sandbox, use a clean offline Windows VM
with a working runtime for the default-startup check. Record any
browser-folder override used during a Sandbox diagnostic launch.

The [qualification record](../docs/implementation-checklist.md#2-static-input-hardening-and-release-checks)
includes the full standard-account desktop walkthrough, offline runtime
repair, and verified staging ISO. The Sandbox run used the host's virtual
switch to stage local inputs before disabling the guest adapter. It added
the output share after the workbench and fixtures exited.

For a separate VM, attach the verified staging ISO as a virtual DVD. Copy
the kit and standalone installer to the guest's local disk, finish runtime
setup, and eject the DVD before the desktop session. Use a VM without a
network adapter or shared folders for the canary run. The Sandbox runtime
share used in qualification stayed accessible across both guest restart and
console disconnect.

## Not-corpus, do NOT add here

Real malware samples, ransomware, credential stealers, C2 stagers -- any
of that goes to a purpose-built lab environment behind an isolated network,
not into a public repo. This corpus is *positive test data* only: benign
binaries whose behaviors we WANT the analyzer to detect.
