# Aletheia HV — bring-up guide (throwaway VM only)

The `hv/` tree is a clean-room defensive VMI hypervisor built against the Intel
SDM (VT-x/EPT) and AMD APM Vol 2 (SVM/NPT). **It compiles and links clean (Phase 1,
below), and it has never been loaded, started, signed, or run on any machine.**
This document is the checklist for taking it from "builds" to "actually loads and
traps a page." Do this on a snapshotted VM you do not care about. **BSODs are
expected during bring-up** -- Phase 1 lists defects already known to cause them.

Everything below assumes a Windows 11 x64 guest with test-signing available and
the Windows Driver Kit (WDK 10) installed. On VMware Workstation Pro, tick
*"Virtualize Intel VT-x/EPT or AMD-V/RVI"* in the VM's Processors settings so
the guest sees the vendor extension we need to VMXON/VMRUN against.

---

## Phase 0 — one-time VM prep

```powershell
# In an elevated PowerShell inside the guest:
bcdedit /set testsigning on
bcdedit /set nointegritychecks on           # optional; helps early bring-up
bcdedit /debug on                            # kernel-debug transport (kdcom); windbg over the VM
Restart-Computer
```

Take a clean snapshot after the reboot named `hv-clean`. Every failed load
below should revert to it.

## Phase 1 — compile

**Status (2026-11-26): done.** The tree compiles, assembles and links with 0 errors and
0 warnings at `/W4 /WX`. Nothing below has been validated at run time: the driver has
never been loaded.

### Toolchain it was built with

| Component | Version |
|---|---|
| Visual Studio | 2022 Community 17.14.36, MSVC toolset `14.44.35207` (x64-hosted, x64 target) |
| `cl.exe` / `ml64.exe` / `link.exe` | 19.44.35228 / 14.44.35228.0 / 14.44.35228.0 |
| Windows Driver Kit | `10.0.26100.0` (km + shared + ucrt headers, `km\x64` libraries) |
| PREfast plug-ins | `EspXEngine.dll` (MSVC), `WindowsPrefast.dll` + `drivers.dll` (WDK 10.0.26100.0) |

### Command

```powershell
cd C:\path\to\Aletheia\hv
.\build.ps1 -VmOnlyAcknowledged
```

`build.ps1` runs exactly these three tools, with `INCLUDE` = MSVC `include`; WDK
`km`; `shared`; `ucrt` and `LIB` = MSVC `lib\x64`; WDK `km\x64`:

```
cl   /nologo /c /W4 /WX /GS /Gy /Zi /sdl /Qspectre /guard:cf /ZH:SHA_256 /utf-8
     /D_AMD64_ /DAMD64 /D_WIN64 /DKERNEL_MODE=1 /DPOOL_NX_OPTIN=1 /DNDEBUG /kernel
     /Fdbuild\vc140.pdb /Iinclude /Fobuild\<name>.obj src\<name>.c
     (once each for vmx vmcs ept svm vmcb npt vmexit vmi driver)
ml64 /nologo /c /W3 /WX /Fobuild\asm_x64.obj src\asm_x64.asm
link /nologo /DRIVER /WX /SUBSYSTEM:NATIVE,6.01 /MACHINE:X64 /DEBUG /OPT:REF /OPT:ICF
     /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /INTEGRITYCHECK /ENTRY:GsDriverEntry
     /NODEFAULTLIB /INCREMENTAL:NO /RELEASE /OUT:build\aletheia_hv.sys
     ntoskrnl.lib hal.lib wdmsec.lib BufferOverflowFastFailK.lib build\*.obj
```

How the 2026-11-26 result was obtained, precisely: those three command lines were run
directly (compile, assemble and link only; no signing, no certificate, no copy into
`%SystemRoot%`, no service, no load) on the development workstation, with outputs in
`hv\build\`. `build.ps1` carries the same flags and passes a PowerShell syntax check, but
the script itself has **not** been executed since those flags were edited into it; the
first run of it in the VM is still a (small) unknown.

### What the earlier text here got wrong

This section used to say the code had never been compiled and to expect 30–80 errors.
Neither was true:

- `build\` already held objects and an `aletheia_hv.sys` linked on 2026-08-31 12:15 at
  `/W3 /WX- /GS-`. Recompiling today's sources with those flags gives byte-identical
  code for eight of the nine C files and for `asm_x64.asm`. The exception is `driver.c`,
  which was changed afterwards (the hardening commit of the same day: `IoCreateDeviceSecure`,
  the SeDebugPrivilege gate, the non-`FILE_ANY_ACCESS` IOCTL codes) and had never been
  compiled in that form.
- The first build of the current tree with the current flags failed with 8 errors and
  2 warnings in three files, then 3 unresolved externals at link time.

### What it took

| Symptom | Cause | Fix |
|---|---|---|
| `driver.c`: C2088/C2172/C2440 on the SDDL string | `SDDL_DEVOBJ_SYS_ALL_ADM_ALL` is already a `const UNICODE_STRING` (`wdmsec.h`); it was wrapped in `RTL_CONSTANT_STRING` | pass `&SDDL_DEVOBJ_SYS_ALL_ADM_ALL` |
| `driver.c` x3, `vmcs.c` x1: C4996 (error under `/sdl`) | `ExAllocatePoolWithTag` is deprecated | `ExAllocatePool2(POOL_FLAG_NON_PAGED, ...)`; the driver therefore needs Windows 10 2004 or later |
| `vmi.c`: C4100 x2 (error under `/WX`) | parameters only used by `HV_LOG`, which is empty in free builds | `UNREFERENCED_PARAMETER` |
| link: LNK2001 `__security_cookie`, `__security_check_cookie`, `__report_rangecheckfailure` | `/GS` was switched on without the kernel GS runtime | link `BufferOverflowFastFailK.lib`, entry point `GsDriverEntry` |

### Warning level reached

- `cl /W4 /WX`, `ml64 /W3 /WX`, `link /WX`: clean. Also clean when compiled `/O2` (which
  enables the flow-analysis warnings `/Od` cannot produce) and when compiled checked
  (`/DDBG=1`, no `NDEBUG`), so the `HV_LOG` / `NT_ASSERT` paths at least compile.
- `cl /analyze` with the WDK driver plug-ins (see `VALIDATION.md` for the flags): 17
  findings in `hv\` sources before fixes, 0 after. Fixed: executable contiguous
  allocations (C30029/C30030), a duplicated MSR-bitmap/host-stack allocation that leaked
  and was released with the wrong allocator on the failure path, a dispatch routine that
  could reach PASSIVE_LEVEL-only code at raised IRQL (C28118), and IRQL annotations that
  were missing from the first declarations (C28301/C28251). Two findings are suppressed
  with a one-line, commented `#pragma warning(suppress: ...)` each: C28197 on the
  launch-context allocation (false positive) and C28159 on the `KeBugCheckEx` in
  `hv_vmx_failure` (intended).
- Fixed layouts are pinned with `C_ASSERT`: every field of both VMCB areas, the
  INVEPT/INVVPID descriptors, the pseudo-descriptor, and every `GUEST_REGISTERS` /
  `HV_LAUNCH_CONTEXT` offset that `asm_x64.asm` hard-codes. Doing that exposed a real
  error: the VMCB state-save area had CPL at +0x0A0 instead of +0x0CB, which put EFER,
  CR0/CR3/CR4, RIP, RSP and RAX 0x28 bytes too low. It is corrected (`svm_defs.h`).

### Known defects found by reading, NOT fixed

Compiling proves nothing about behaviour. These were found while reading the code against
the SDM/APM and are still in the tree. Do not go past Phase 3 before the first block is
dealt with.

Intel path:

1. **Guest RIP/RSP are never programmed.** `hv_virtualize_current_processor` captures the
   launch context but nothing copies it into `vcpu->guest_rip/rsp/rflags`, which
   `vmcs_setup_guest` writes to the VMCS; and nothing makes `asm_capture_context` "return"
   nonzero on the guest pass. The first VMLAUNCH enters the guest at RIP 0 / RSP 0.
2. **Unload hangs the CPU.** `hv_vmexit_finish_unload` (`vmi.c`) is a `for(;;) __halt()`
   stub in VMX root, and the unload latch in `vmexit.c` is one global that is never
   cleared, so every CPU takes that path on its next exit. STOP, driver unload and the
   partial-failure unwind all go through it. Any ring-3 `VMCALL` with the magic can
   trigger it: the hypercall handler has no CPL check.
3. **Host CR3 is the caller's.** `VMCS_HOST_CR3` is the CR3 of whichever process issued
   START; every exit runs on that page table after the process is gone.
4. **Guest XMM state is clobbered.** The exit stub saves GPRs only; the linked image calls
   `memset` (which uses XMM0) from `vmi_decode_ept_violation` on every EPT violation.
5. **Unhandled faults in root.** `__readmsr` / `__writemsr` / `_xsetbv` run with
   guest-supplied operands and no guard; an invalid MSR index is a #GP in VMX root.
6. **No exit can be resolved.** With the scaffold `vmi.c` an EPT violation on a watched
   page (or on any GPA above the 512 GB the identity map covers) is resumed unchanged and
   refaults forever; VM-entry failure and triple-fault exits loop the same way.
7. Watches are per-VCPU EPTs; CET/shadow-stack state is not switched; the asm stubs have
   no unwind data; START/STOP are not serialized.

AMD path (currently unreachable: `hv_virtualize_all_processors` only proceeds when the
Intel `vt_supported` / `ept_supported` flags are set, and `HvAllocVcpu` builds a VMCS and an
EPT regardless of vendor): the VMRUN loop runs on the stack the guest keeps using;
`vmcb_setup_guest` reads RIP/RSP/RFLAGS through a 3-field struct that does not match
`HV_LAUNCH_CONTEXT`; the SVM handlers inject events with `VMWRITE`; `asm_svm_run` does no
`VMSAVE`/`VMLOAD`; `V_INTR_MASKING` is set without an INTR intercept; the hypercall ABI
differs between `svm_handle_vmmcall` and its callers, and teardown issues `VMCALL` rather
than `VMMCALL`.

## Phase 2 — sign + install

```powershell
.\build.ps1 -Sign                            # generates a self-signed cert on first run
# copy the resulting build\aletheia_hv.sys into %SystemRoot%\System32\drivers\ (build script does this already)

# Register the service without starting it:
sc.exe create AletheiaHV type= kernel binPath= "%SystemRoot%\System32\drivers\aletheia_hv.sys" start= demand
```

## Phase 3 — vendor probe (safest first load)

Before we VMXON/VMRUN anything, wire a `HV_VMCALL_PING` from a tiny usermode
tool that just opens the driver's device, sends an IOCTL that asks the driver
to run `hv_detect_vendor` + `vmx_check_support` / `svm_check_support`, and
returns the capability struct. **The first `sc start AletheiaHV`** should do
nothing but populate `g_hv.vendor / .caps / .svm_caps` and return.

Success = load-without-BSOD. Read `HV_STATE` back via IOCTL, confirm the
vendor bit + capability flags match `Get-WmiObject Win32_Processor`.

Snapshot again: `hv-probe-clean`.

## Phase 4 — VMXON / EFER.SVME only

Extend the IOCTL to call `hv_virtualize_all_processors` but hard-stop after
`vmx_enable_on_cpu` / `svm_enable_on_cpu` (comment out the launch). We want
to see:

- Intel: `CR4.VMXE` set + `IA32_FEATURE_CONTROL` locked with the "enable
  VMX outside SMX" bit; VMXON did not raise `#UD` or `#GP`.
- AMD: `EFER.SVME` set + `MSR_VM_HSAVE_PA` reads back the address we wrote.

Then `sc stop AletheiaHV` and the mirror `svm_disable_on_cpu` /
`vmx_disable_on_cpu` must run cleanly. Load / unload 10× to prove no leak.

## Phase 5 — VMLAUNCH / VMRUN

This is where every real HV project bleeds. Add the setup back (`vmcs_setup_*`
/ `vmcb_setup_*` + `ept_build_identity` / `npt_build_identity`), and try one
launch on CPU 0 only.

If VMLAUNCH fails: read `VMCS_RO_VM_INSTRUCTION_ERROR` (Intel SDM Vol 3C
Table 31-1 gives the codes; 7 = invalid control field, 8 = invalid host-state
field are the most common). Log it via `DbgPrintEx`, revert snapshot, patch.

If VMRUN fails: read `VMCB.control.exit_code`; `SVM_EXIT_INVALID` (-1) means
entry state was rejected — dump the whole `VMCB_STATE_SAVE_AREA` for
diagnosis.

Realistic: 2–5 sessions of "launch → BSOD → windbg log → decode → patch."

## Phase 6 — one page trap

Once launch is stable, wire an IOCTL that calls `ept_watch_page` /
`npt_watch_page` on a specific GPA and returns whether the write/exec trap
fired. Verify with a tiny usermode program that just writes then reads a
mapped page.

Success = the debug ring shows `HV_EVENT_EPT_WRITE` followed by
`HV_EVENT_EPT_EXEC` when the writer + reader hit the watched page.

That's the whole point of the HV.

---

## Failure recovery

If the VM hangs or BSODs and doesn't come back:

```powershell
# From the HOST (not the guest), via vmrun:
"C:\Program Files\VMware\VMware Workstation\vmrun.exe" -T ws revertToSnapshot "C:\path\to\vm.vmx" "hv-clean"
"C:\Program Files\VMware\VMware Workstation\vmrun.exe" -T ws start "C:\path\to\vm.vmx"
```

## Ground rules

- Never turn on `bcdedit /set testsigning on` on your daily machine.
- Every load starts from a snapshot revert.
- Every source edit is small and targeted; do not rebase load-bearing changes
  across a bring-up.
- Log liberally via `DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, ...)`.
  On the host, run DebugView.exe with "Capture Kernel" ticked to see it.
