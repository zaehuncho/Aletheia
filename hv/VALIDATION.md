# Aletheia HV validation

The `hv` tree is experimental research code. It is not part of the Aletheia desktop installers. As of 2026-11-26 it compiles and links clean (details under "Compile status"); it has not been signed, installed, loaded, or runtime-validated on any machine.

## Non-negotiable boundary

Build, sign, load, and test the driver only inside a disposable, snapshotted VM with nested virtualization enabled. Keep a kernel debugger and a rollback path available. Never load it on a development workstation or production endpoint.

## Static checks

The normal repository release pass may:

- parse `build.ps1` for PowerShell syntax;
- inspect the control-device ACL, IOCTL access bits, and privilege checks;
- review WDK compiler/linker hardening flags; and
- inventory unresolved `TODO(hv)` markers.

These checks do not establish runtime correctness.

## VM build

Install Visual Studio C++ Build Tools and a matching Windows Driver Kit in the VM, then run from `hv`:

```powershell
./build.ps1 -VmOnlyAcknowledged
```

The script enables warnings-as-errors (compiler, assembler and linker), buffer/security checks, Spectre mitigation, Control Flow Guard, ASLR, NX compatibility, integrity checks, and SHA-256 debug information. It links `wdmsec.lib` because the control device is created with `IoCreateDeviceSecure`, and `BufferOverflowFastFailK.lib` because `/GS` needs the kernel stack-cookie runtime; the image entry point is that library's `GsDriverEntry`, which initialises the cookie and calls `DriverEntry`. The driver imports `ExAllocatePool2`, so it requires Windows 10 version 2004 or later.

Test-signing is an explicit, separate VM-only choice:

```powershell
./build.ps1 -VmOnlyAcknowledged -Sign
```

## Compile status

Verified on 2026-11-26 with MSVC toolset 14.44.35207 (Visual Studio 2022 17.14.36; `cl` 19.44.35228, `ml64` and `link` 14.44.35228.0) and WDK 10.0.26100.0. The exact command lines are in `BRINGUP.md`, Phase 1.

| Check | Result |
|---|---|
| `cl /W4 /WX` (9 C files), `ml64 /W3 /WX`, `link /WX` | 0 errors, 0 warnings |
| Same, compiled `/O2` | 0 errors, 0 warnings |
| Same, compiled checked (`/DDBG=1`, no `NDEBUG`), compile only | 0 errors, 0 warnings |
| `cl /analyze`, all default rules, driver plug-ins | 0 findings in `hv` sources (17 before fixes); the remaining output is entirely inside WDK headers |
| `cl /analyze`, same, WDK/MSVC headers excluded | 0 findings |
| `cl /analyze`, `DriverRecommendedRules.ruleset` | 0 findings |

This was a compile-and-link-only check run on the development workstation by invoking `cl`, `ml64` and `link` directly. Nothing was signed, no certificate was created, nothing was copied outside `hv\build`, no service was created, and the driver was not loaded. `build.ps1` contains the same flags and parses, but has not itself been executed since those flags were edited in.

The `/analyze` runs add these options to the `cl` line (analysis only, no objects):

```
/analyze /analyze:only /analyze:stacksize1024 /WX-
/analyze:plugin "<MSVC bin>\EspXEngine.dll"
/analyze:plugin "<WDK bin>\10.0.26100.0\x64\WindowsPrefast.dll"
/analyze:plugin "<WDK bin>\10.0.26100.0\x64\drivers.dll"
```

optionally with `/external:env:INCLUDE /external:W0 /analyze:external-` to leave the kit headers out, and `/analyze:rulesetdirectory "<VS>\Team Tools\Static Analysis Tools\Rule Sets" /analyze:ruleset "<WDK>\CodeAnalysis\DriverRecommendedRules.ruleset"` for the driver rule set.

Two analyzer findings are suppressed in source, each with a single-line `#pragma warning(suppress: ...)` and a comment: C28197 in `HvAllocVcpu` (false positive) and C28159 on the `KeBugCheckEx` in `hv_vmx_failure` (intended).

Static inspection of the linked image (`dumpbin /headers /imports /loadconfig`, link map):

- PE32+, machine x64, subsystem Native 6.01, entry point `GsDriverEntry` in `INIT`.
- DLL characteristics 0x41E0: high-entropy VA, dynamic base, NX compatible, force integrity, Control Flow Guard. Load config carries the security cookie and the CFG function table.
- Sections `.text`, `.rdata`, `.data`, `.pdata`, `PAGE`, `INIT`, `.reloc`; none is both writable and executable. Every symbol from the `hv` objects is in `.text`/`.rdata`/`.data` (non-paged); `PAGE` and `INIT` hold only `wdmsec.lib` and GS-runtime code.
- One import module, `ntoskrnl.exe` (51 functions). No `hal.dll` import, no exports.
- Certificate directory empty: the image is unsigned.

Fixed-layout structures are pinned with `C_ASSERT`: every field of the VMCB control and state-save areas (AMD APM Vol 2 Appendix B), `VMCB_SEG`, the INVEPT/INVVPID descriptors, the 10-byte pseudo-descriptor, the GDT system descriptor, the IOCTL and event records, and each `GUEST_REGISTERS` / `HV_LAUNCH_CONTEXT` offset that `asm_x64.asm` hard-codes. The EPT/NPT entry unions and the EPTP are bitfields; only their size can be asserted in C, so their bit positions remain a review item.

None of this establishes runtime correctness. `BRINGUP.md` Phase 1 lists defects that are known from reading the code and are still present, including ones that stop the first VM entry from working.

## Before any load

1. Revert to a clean snapshot and disconnect or isolate networking as appropriate.
2. Confirm the generated file is an x64 native driver and inspect its imports and mitigations.
3. Confirm the test certificate and SHA-256 signature are the ones created inside the VM.
4. Attach a kernel debugger and configure Driver Verifier only for the Aletheia driver.
5. Follow `BRINGUP.md` one checkpoint at a time. Revert the snapshot after a hang, bugcheck, or failed teardown.

## Release status

Open `TODO(hv)` markers (93 at the time of the compile check) identify unverified architectural decisions and incomplete edge handling. Until the live gates are completed, the only supportable public claim is that the source builds cleanly with the toolchain above and is available for review. Do not publish a `.sys`, enable automatic driver installation, or describe the hypervisor as production-ready.
