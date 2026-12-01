<#
    build_interim.ps1 -- HV-P1 interim build (design\08-build-plan.md, HV-P1 step 6).

    Compile, assemble and link only. No signing, no certificate, no copy, no install, no load.
    It exists so that every package can compile the tree before HV-P2 delivers the real
    build.ps1. It differs from hv\build.ps1 in three ways: the toolchain is pinned instead of
    discovered, there is no -Sign step, and -ExtraCl lets a package try another configuration
    (for example -ExtraCl /O2, or -ExtraCl /DDBG=1 with -RemoveCl /DNDEBUG).

    The source list comes from hv.manifest.d\*.manifest through tools\read_manifest.ps1, the
    same reader build.ps1 uses. A file that is not in a fragment is not built. A fragment entry
    whose file is missing, has no owner or has no class is an error before anything is compiled.

    USAGE (inside a disposable VM that has the WDK; same rule as build.ps1):
      .\tools\build_interim.ps1 -VmOnlyAcknowledged                 # build into hv\build\
      .\tools\build_interim.ps1 -VmOnlyAcknowledged -OutDir D:\out  # build somewhere else
      .\tools\build_interim.ps1 -List                               # print the manifest, build nothing

    Compiler, assembler and linker flags are the ones in build.ps1. Keep the two in step.
    Since HV-P1b there is one C include root, include\ (tools\read_manifest.ps1,
    Get-HvIncludeDirs). The three configurations of gate SG1 are:
      free      (as written)                         or -ExtraCl /O2 for the optimised form
      checked   -ExtraCl /Od,/DDBG=1 -RemoveCl /DNDEBUG
      hooks     -ExtraCl /Od,/DDBG=1,/DHV_TEST_HOOKS -RemoveCl /DNDEBUG
#>
[CmdletBinding()]
param(
    [switch]$VmOnlyAcknowledged,
    [switch]$List,
    [string]$OutDir,
    [string]$OutName = "aletheia_hv",
    [string]$MsvcDir = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207",
    [string]$WdkRoot = "C:\Program Files (x86)\Windows Kits\10",
    [string]$WdkVersion = "10.0.26100.0",
    [string[]]$ExtraCl = @(),
    [string[]]$RemoveCl = @()
)

$ErrorActionPreference = "Stop"
$hvRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
. (Join-Path $hvRoot "tools\read_manifest.ps1")
$entries = Read-HvManifest -HvRoot $hvRoot          # throws on any malformed or missing entry

if ($List) {
    $entries | Select-Object Fragment, Owner, @{n='Class';e={$_.Class -join '+'}}, Legacy, Kind, Obj, Path | Format-Table -AutoSize
    return
}
if (-not $VmOnlyAcknowledged) {
    throw "Refusing to build a kernel hypervisor without -VmOnlyAcknowledged. Build, sign, load, and test this driver only inside a disposable snapshotted VM."
}
if ($OutName -notmatch '^[A-Za-z0-9][A-Za-z0-9_.-]*$') { throw "OutName must be a simple file name, not a path." }
if (-not $OutDir) { $OutDir = Join-Path $hvRoot "build" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$bin = Join-Path $MsvcDir "bin\Hostx64\x64"
$cl = Join-Path $bin "cl.exe"; $ml = Join-Path $bin "ml64.exe"; $link = Join-Path $bin "link.exe"
foreach ($t in @($cl, $ml, $link)) { if (-not (Test-Path $t)) { throw "Missing MSVC tool: $t" } }
$env:INCLUDE = "$MsvcDir\include;$WdkRoot\Include\$WdkVersion\km;$WdkRoot\Include\$WdkVersion\shared;$WdkRoot\Include\$WdkVersion\ucrt"
$env:LIB     = "$MsvcDir\lib\x64;$WdkRoot\Lib\$WdkVersion\km\x64"

# Same flags as build.ps1.
$clFlags = @(
    "/nologo", "/c",
    "/W4", "/WX", "/GS", "/Gy", "/Zi", "/sdl", "/Qspectre", "/guard:cf", "/ZH:SHA_256",
    "/utf-8",
    "/D_AMD64_", "/DAMD64", "/D_WIN64", "/DKERNEL_MODE=1",
    "/DPOOL_NX_OPTIN=1", "/DNDEBUG", "/kernel"
)
$clFlags = @($clFlags | Where-Object { $RemoveCl -notcontains $_ }) + $ExtraCl
$clFlags += @(Get-HvIncludeDirs -HvRoot $hvRoot | ForEach-Object { "/I$_" })
$clFlags += "/Fd$(Join-Path $OutDir 'vc140.pdb')"
$mlFlags = @("/nologo", "/c", "/W3", "/WX") + @(Get-HvAsmIncludeDirs -HvRoot $hvRoot | ForEach-Object { "/I$_" })

$objs = @()
foreach ($e in ($entries | Where-Object { $_.Kind -eq 'c' -or $_.Kind -eq 'asm' })) {
    $obj = Join-Path $OutDir $e.Obj
    if ($e.Kind -eq 'c') {
        Write-Host "[cc] $($e.Path)"
        & $cl @clFlags "/Fo$obj" $e.FullPath
        if ($LASTEXITCODE -ne 0) { throw "cl.exe failed on $($e.Path) (exit $LASTEXITCODE)" }
    } else {
        Write-Host "[ml] $($e.Path)"
        & $ml @mlFlags "/Fo$obj" $e.FullPath
        if ($LASTEXITCODE -ne 0) { throw "ml64.exe failed on $($e.Path) (exit $LASTEXITCODE)" }
    }
    $objs += $obj
}
if (-not $objs) { throw "The manifest lists no driver sources." }

$sys = Join-Path $OutDir "$OutName.sys"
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
Write-Host "[link] $OutName.sys"
& $link @linkFlags $objs
if ($LASTEXITCODE -ne 0) { throw "link.exe failed (exit $LASTEXITCODE)" }
Write-Host "[ok] built $sys (not signed)"
