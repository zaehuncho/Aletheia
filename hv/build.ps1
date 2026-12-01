<#
    Aletheia HV -- direct WDK build script.

    Bypasses MSBuild / .vcxproj so the compile-error iteration loop is fast:
    cl.exe compiles each .c to .obj, ml64.exe assembles each .asm, link.exe
    produces aletheia_hv.sys. Signature is a separate step (signtool sign
    /a /v ...) so a failed build never wastes a signature.

    SOURCE LIST (since HV-P1a): the files to build come from the manifest
    fragments in hv.manifest.d\ (core, intel, amd, analysis, tests), read by
    tools\read_manifest.ps1. Every .c and .asm entry under src\ is built, in
    fragment order. A file that is in no fragment is not built; a fragment
    entry whose file is missing, or that has no owner or class, stops the
    build before anything is compiled. Objects are named after the path below
    src\ (src\intel\vmexit.c -> build\intel_vmexit.obj).

    WHAT THE RESULT IS (since HV-P1b): a driver that creates its control
    device, probes, and answers QUERY. START and every later IOCTL end in
    "not implemented"; the driver cannot virtualize a processor. The
    user-mode checks of the interface are tests\run_p1b_checks.ps1.

    USAGE (inside a VM with the Windows Driver Kit installed):
      # from the repo's hv\ folder, in an elevated PowerShell:
      .\build.ps1 -VmOnlyAcknowledged # compile + link (no sign)
      .\build.ps1 -VmOnlyAcknowledged -Sign # compile + link + test-sign
      .\build.ps1 -Clean              # rm build\
      .\build.ps1 -VmOnlyAcknowledged -Verbose # dump tool invocations

    REQUIRES: WDK 10 (or newer) installed under the standard location:
              C:\Program Files (x86)\Windows Kits\10
              -- specifically the km ("kernel-mode") libs + the ntddk.h/wdm.h
              headers + ml64.exe.
    First-run: the script auto-detects the newest KM lib + Include version.
#>
[CmdletBinding()]
param(
    [switch]$Sign,
    [switch]$Clean,
    [switch]$VmOnlyAcknowledged,
    [string]$OutName = "aletheia_hv"
)

$ErrorActionPreference = "Stop"
$hvRoot   = Split-Path -Parent $PSCommandPath
$buildDir = Join-Path $hvRoot "build"

if ($Clean) { Remove-Item -Recurse -Force $buildDir -ErrorAction SilentlyContinue; Write-Host "clean." -Fore Cyan; return }
if (-not $VmOnlyAcknowledged) {
    throw "Refusing to build a kernel hypervisor without -VmOnlyAcknowledged. Build, sign, load, and test this driver only inside a disposable snapshotted VM."
}
if ($OutName -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') {
    throw "OutName must be a simple file name, not a path."
}
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

# ---- Locate the WDK ----------------------------------------------------------
$wdkRoot = "C:\Program Files (x86)\Windows Kits\10"
if (-not (Test-Path $wdkRoot)) { throw "WDK not found at $wdkRoot. Install the Windows Driver Kit." }

# Newest installed KM lib version (e.g. 10.0.22621.0).
$libVers = Get-ChildItem "$wdkRoot\Lib" -Directory | Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
           Sort-Object Name -Descending
if (-not $libVers) { throw "No versioned $wdkRoot\Lib\* found." }
$libVer = $libVers[0].Name

$kmLib  = Join-Path $wdkRoot "Lib\$libVer\km\x64"
$incKm  = Join-Path $wdkRoot "Include\$libVer\km"
$incSh  = Join-Path $wdkRoot "Include\$libVer\shared"
$incUcrt= Join-Path $wdkRoot "Include\$libVer\ucrt"

foreach ($p in @($kmLib, $incKm, $incSh, $incUcrt)) {
    if (-not (Test-Path $p)) { throw "Missing WDK path: $p" }
}
Write-Host "[wdk] using version $libVer" -Fore Cyan

# ---- Locate MSVC (cl.exe / ml64.exe / link.exe) ------------------------------
# Prefer the Visual Studio Developer PowerShell environment if the user is
# already in one; else find the newest installed VC.
if ($env:VCINSTALLDIR) {
    $vcBin = Join-Path $env:VCINSTALLDIR "Tools\MSVC"
} else {
    $vsRoot = "C:\Program Files\Microsoft Visual Studio"
    if (-not (Test-Path $vsRoot)) { $vsRoot = "C:\Program Files (x86)\Microsoft Visual Studio" }
    $vcRoots = Get-ChildItem $vsRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        Get-ChildItem $_.FullName -Directory | ForEach-Object {
            $p = Join-Path $_.FullName "VC\Tools\MSVC"
            if (Test-Path $p) { $p }
        }
    }
    $vcBin = ($vcRoots | Select-Object -First 1)
}
if (-not $vcBin) { throw "Visual Studio C++ Build Tools not found; install a VS 2022 (or newer) with C++ + MSVC v143 x64." }

$msvcVers = Get-ChildItem $vcBin -Directory | Sort-Object Name -Descending
$msvcVer = $msvcVers[0].Name
$msvcBin = Join-Path (Join-Path $vcBin $msvcVer) "bin\Hostx64\x64"
$msvcLib = Join-Path (Join-Path $vcBin $msvcVer) "lib\x64"
$msvcInc = Join-Path (Join-Path $vcBin $msvcVer) "include"
$cl = Join-Path $msvcBin "cl.exe"
$ml = Join-Path $msvcBin "ml64.exe"
$link = Join-Path $msvcBin "link.exe"
foreach ($t in @($cl,$ml,$link)) {
    if (-not (Test-Path $t)) { throw "Missing MSVC tool: $t" }
}
Write-Host "[msvc] using $msvcVer" -Fore Cyan

# ---- Compile flags -----------------------------------------------------------
$env:INCLUDE = "$msvcInc;$incKm;$incSh;$incUcrt"
$env:LIB     = "$msvcLib;$kmLib"

# Kernel-mode flags per the WDK conventions.
#   /utf-8  : several sources carry UTF-8 punctuation in comments; without it the result depends
#             on the build machine's ANSI code page (C4819 becomes an error under /WX on DBCS).
#   /Fd     : keep the compiler PDB in build\ instead of dropping vc140.pdb in the current dir.
$clFlags = @(
    "/nologo", "/c",
    "/W4", "/WX", "/GS", "/Gy", "/Zi", "/sdl", "/Qspectre", "/guard:cf", "/ZH:SHA_256",
    "/utf-8",
    "/D_AMD64_", "/DAMD64", "/D_WIN64", "/DKERNEL_MODE=1",
    "/DPOOL_NX_OPTIN=1", "/DNDEBUG", "/kernel",
    "/Fd$(Join-Path $buildDir 'vc140.pdb')"
)
if ($VerbosePreference -eq "Continue") { $clFlags = @($clFlags | Where-Object { $_ -ne "/nologo" }) }

# ---- 1. Read the manifest ----------------------------------------------------
# Read-HvManifest throws on a malformed line, an entry without owner or class, a duplicate, or a
# listed file that does not exist, so a missing source is an error here and not a link error later.
. (Join-Path $hvRoot "tools\read_manifest.ps1")
$manifest = Read-HvManifest -HvRoot $hvRoot
$sources  = @($manifest | Where-Object { $_.Kind -eq 'c' -or $_.Kind -eq 'asm' })
if (-not $sources) { throw "hv.manifest.d lists no .c or .asm source under src\." }
# Include path (HV-P1b): one root, include\. Every #include names its directory ("hv/core.h",
# "x86/arch.h", "abi/aletheia_hv_abi.h", "intel/vmx_defs.h", "legacy/hv_legacy.h", ...).
$clInc = @(Get-HvIncludeDirs -HvRoot $hvRoot | ForEach-Object { "/I$_" })
# ml64 finds the shared structure offsets (asm_offsets.inc) through src\x86.
$mlInc = @(Get-HvAsmIncludeDirs -HvRoot $hvRoot | ForEach-Object { "/I$_" })

# ---- 2. Compile each .c, assemble each .asm ----------------------------------
$objs = @()
foreach ($s in $sources) {
    $obj = Join-Path $buildDir $s.Obj
    if ($s.Kind -eq 'c') {
        Write-Host "[cc] $($s.Path)" -Fore DarkGray
        & $cl @clFlags @clInc "/Fo$obj" $s.FullPath
        if ($LASTEXITCODE -ne 0) { throw "cl.exe failed on $($s.Path) (exit $LASTEXITCODE)" }
    } else {
        Write-Host "[ml] $($s.Path)" -Fore DarkGray
        & $ml /nologo /c /W3 /WX @mlInc "/Fo$obj" $s.FullPath
        if ($LASTEXITCODE -ne 0) { throw "ml64.exe failed on $($s.Path) (exit $LASTEXITCODE)" }
    }
    $objs += $obj
}

# ---- 3. Link the .sys --------------------------------------------------------
$sys = Join-Path $buildDir "$OutName.sys"
# /GS (and wdmsec.lib, which is itself built /GS) references __security_cookie,
# __security_check_cookie and __report_rangecheckfailure. With /NODEFAULTLIB those come from the
# WDK's BufferOverflowFastFailK.lib, whose GsDriverEntry initialises the stack cookie and then
# calls DriverEntry -- so GsDriverEntry, not DriverEntry, is the image entry point. (Linking with
# /ENTRY:DriverEntry and without that library fails with LNK2001 on those three symbols.)
# /WX: linker warnings are errors as well.
$linkFlags = @(
    "/nologo", "/DRIVER", "/WX",
    "/SUBSYSTEM:NATIVE,6.01",
    "/MACHINE:X64", "/DEBUG", "/OPT:REF", "/OPT:ICF",
    "/DYNAMICBASE", "/HIGHENTROPYVA", "/NXCOMPAT", "/GUARD:CF", "/INTEGRITYCHECK",
    "/ENTRY:GsDriverEntry",
    "/NODEFAULTLIB", "/INCREMENTAL:NO", "/RELEASE",
    "/OUT:$sys",
    "ntoskrnl.lib", "hal.lib", "wdmsec.lib", "BufferOverflowFastFailK.lib"
)
Write-Host "[link] $OutName.sys" -Fore DarkGray
& $link @linkFlags $objs
if ($LASTEXITCODE -ne 0) { throw "link.exe failed (exit $LASTEXITCODE)" }
Write-Host "[ok] built $sys" -Fore Green

# ---- 4. (optional) Test-sign -------------------------------------------------
if ($Sign) {
    $signtool = Get-ChildItem "$wdkRoot\bin\$libVer\x64\signtool.exe" -ErrorAction SilentlyContinue |
                Select-Object -First 1
    if (-not $signtool) { throw "signtool.exe not found under $wdkRoot\bin\$libVer\x64" }
    $certName = "AletheiaHVTest"
    $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=$certName" }
    if (-not $cert) {
        Write-Host "[sign] no test cert; creating CN=$certName" -Fore Cyan
        New-SelfSignedCertificate -Subject "CN=$certName" -Type CodeSigningCert `
            -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature `
            -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 | Out-Null
        $cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Subject -eq "CN=$certName" } | Select-Object -First 1
    }
    & $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint /tr https://timestamp.digicert.com /td SHA256 $sys
    if ($LASTEXITCODE -ne 0) { throw "signtool sign failed (exit $LASTEXITCODE)" }
    Write-Host "[sign] test-signed OK" -Fore Green
}

Write-Host ""
Write-Host "Output: $sys" -Fore Green
