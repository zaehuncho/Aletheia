<#
    run_p1b_checks.ps1 -- the user-mode checks of the HV-P1b interface drop.

    Owner: T. Ordinary user-mode PowerShell: it compiles with cl.exe (no WDK header on the
    include path, the poison headers first), links ordinary executables and runs them. It
    loads nothing, signs nothing and needs no elevation. HV-P3 replaces it with
    tests\build_tests.ps1 and tests\run_tests.ps1 (design\08-build-plan.md HV-P3).

    WHAT IT CHECKS
      1. headers alone     every header the manifest classes PURE compiles as the only include
                           of a translation unit, /W4 /WX, with tests\harness\poison first on
                           the path and no WDK directory on it (08 HV-P1 acceptance).
      2. sources alone     every .c the manifest classes PURE or HOSTABLE, and the control-plane
                           skeletons the orchestration suite will host (07 2.3), compile the
                           same way.
      3. layout            tools\gen_asm_offsets.c + the three offset sources: the --golden
                           output equals tests\data\layout.golden byte for byte; the --inc
                           output assembles with ml64.
      4. interface suite   tests\suites\p1b_interface.c linked with the skeleton sources, built
                           at /Od and /O2, each also with AddressSanitizer, and with
                           /DHV_TEST_HOOKS; each binary must exit 0.
      5. negative controls a false static assertion, a PURE file that includes <ntddk.h>, a
                           changed golden file and a wrong expectation in the suite must each
                           be reported. A check that cannot fail proves nothing.

    USAGE
      .\tests\run_p1b_checks.ps1 -OutDir D:\somewhere            # run everything
      .\tests\run_p1b_checks.ps1 -OutDir D:\somewhere -UpdateGolden   # rewrite layout.golden from the headers
    Exit code 0 when every check passes, 1 otherwise. One line per check: "ok" or "FAIL".
#>
[CmdletBinding()]
param(
    [string]$OutDir,
    [switch]$UpdateGolden,
    [string]$MsvcDir = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\14.44.35207",
    [string]$SdkRoot = "C:\Program Files (x86)\Windows Kits\10",
    [string]$SdkVersion = "10.0.26100.0"
)

$ErrorActionPreference = "Stop"
$hvRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
. (Join-Path $hvRoot "tools\read_manifest.ps1")
if (-not $OutDir) { $OutDir = Join-Path $hvRoot "build\tests" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$bin = Join-Path $MsvcDir "bin\Hostx64\x64"
$cl = Join-Path $bin "cl.exe"; $ml = Join-Path $bin "ml64.exe"
foreach ($t in @($cl, $ml)) { if (-not (Test-Path $t)) { throw "Missing MSVC tool: $t" } }
# User-mode environment: the compiler's own headers and the UCRT. No km directory.
$env:INCLUDE = "$MsvcDir\include;$SdkRoot\Include\$SdkVersion\ucrt"
$env:LIB     = "$MsvcDir\lib\x64;$SdkRoot\Lib\$SdkVersion\ucrt\x64;$SdkRoot\Lib\$SdkVersion\um\x64"

$inc    = Join-Path $hvRoot "include"
$poison = Join-Path $hvRoot "tests\harness\poison"
$common = @("/nologo", "/W4", "/WX", "/utf-8", "/I$poison", "/I$inc")

$script:fail = 0
$script:count = 0
function Report([string]$name, [bool]$ok, [string]$detail) {
    $script:count++
    if ($ok) { "ok   $name" } else { $script:fail++; "FAIL $name"; if ($detail) { ($detail -split "`n" | Select-Object -First 25) | ForEach-Object { "       $_" } } }
}
function Invoke-Tool([string]$exe, [string[]]$arguments) {
    $prev = $ErrorActionPreference; $ErrorActionPreference = "Continue"
    $out = & $exe @arguments 2>&1 | ForEach-Object { "$_" }
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    return [pscustomobject]@{ Code = $code; Text = ($out -join "`n") }
}

$entries = Read-HvManifest -HvRoot $hvRoot

# ---- 1. headers alone ---------------------------------------------------------------------------
$headers = @($entries | Where-Object { $_.Kind -eq 'header' -and $_.Path -like 'include/*' -and $_.Class -ccontains 'PURE' })
foreach ($h in $headers) {
    $rel = $h.Path.Substring('include/'.Length)
    $tu = Join-Path $OutDir "alone_h.c"
    Set-Content -LiteralPath $tu -Encoding ascii -Value "#include `"$rel`"`nint hv_alone_tu;"
    $r = Invoke-Tool $cl ($common + @("/c", "/Zs", $tu))
    Report "header alone: $($h.Path)" ($r.Code -eq 0) $r.Text
}
Report "headers alone: at least the 15 shared headers were checked" ($headers.Count -ge 15) "count=$($headers.Count)"

# ---- 2. sources alone ---------------------------------------------------------------------------
# PURE and HOSTABLE by class, plus the control-plane skeletons that 07 2.3 runs in user mode.
$hosted = @('src/core/session.c', 'src/core/probe.c', 'src/core/vcpu.c', 'src/core/launch.c', 'src/core/unload.c',
            'src/core/host_as.c', 'src/intel/vmx_ops.c', 'src/amd/svm_ops.c')
$sources = @($entries | Where-Object { $_.Kind -eq 'c' -and -not $_.Legacy -and
             ($_.Class -ccontains 'PURE' -or $_.Class -ccontains 'HOSTABLE' -or $hosted -contains $_.Path) })
foreach ($s in $sources) {
    $r = Invoke-Tool $cl ($common + @("/c", "/Zs", $s.FullPath))
    Report "source alone, no WDK: $($s.Path)" ($r.Code -eq 0) $r.Text
}

# ---- 3. layout ----------------------------------------------------------------------------------
$genExe = Join-Path $OutDir "gen_asm_offsets.exe"
$genSrc = @((Join-Path $hvRoot "tools\gen_asm_offsets.c"), (Join-Path $hvRoot "src\core\offsets_core.c"),
            (Join-Path $hvRoot "src\intel\vmx_offsets.c"), (Join-Path $hvRoot "src\amd\svm_offsets.c"))
$genDir = Join-Path $OutDir "gen"
New-Item -ItemType Directory -Force -Path $genDir | Out-Null
$r = Invoke-Tool $cl ($common + @("/Od", "/DHV_OFFSETS_BUILD", "/Fo$genDir\", "/Fe$genExe") + $genSrc)
Report "layout: gen_asm_offsets builds (/W4 /WX)" ($r.Code -eq 0) $r.Text
$goldenPath = Join-Path $hvRoot "tests\data\layout.golden"
if ($r.Code -eq 0) {
    $g = Invoke-Tool $genExe @("--golden")
    $now = ($g.Text -replace "`r", "") + "`n"
    Report "layout: gen_asm_offsets --golden runs" ($g.Code -eq 0) $g.Text
    if ($UpdateGolden) {
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $goldenPath) | Out-Null
        [IO.File]::WriteAllText($goldenPath, $now, (New-Object Text.UTF8Encoding($false)))
        "     layout.golden rewritten from the headers ($(($now -split "`n").Count - 1) lines)"
    }
    $want = if (Test-Path -LiteralPath $goldenPath) { ([IO.File]::ReadAllText($goldenPath) -replace "`r", "") } else { "" }
    $same = ($now -ceq $want)
    $detail = ""
    if (-not $same) {
        $a = $want -split "`n"; $b = $now -split "`n"
        $diff = Compare-Object $a $b | Select-Object -First 20 | ForEach-Object { "$($_.SideIndicator) $($_.InputObject)" }
        $detail = "layout.golden differs from the headers (<= golden, => headers):`n" + ($diff -join "`n")
    }
    Report "layout: output equals tests\data\layout.golden" $same $detail
    $rows = @($now -split "`n" | Where-Object { $_ -match '^\S+\s+= 0x' })
    Report "layout: golden has rows for core, intel and amd" (($now -match '(?m)^\[core\]') -and ($now -match '(?m)^\[intel\]') -and ($now -match '(?m)^\[amd\]') -and $rows.Count -gt 250) "rows=$($rows.Count)"

    $i = Invoke-Tool $genExe @("--inc")
    $incFile = Join-Path $OutDir "asm_offsets.inc"
    [IO.File]::WriteAllText($incFile, (($i.Text -replace "`r", "") + "`n"), (New-Object Text.ASCIIEncoding))
    $asm = Join-Path $OutDir "inc_check.asm"
    Set-Content -LiteralPath $asm -Encoding ascii -Value "OPTION CASEMAP:NONE`nINCLUDE asm_offsets.inc`n.code`ninc_check PROC`n    mov rax, [rcx+V_HOST_RSP]`n    mov rax, IST_MAGIC`n    sub rsp, FRAME_TOTAL`n    add rsp, FRAME_TOTAL`n    ret`ninc_check ENDP`nEND"
    $m = Invoke-Tool $ml @("/nologo", "/c", "/W3", "/WX", "/I$OutDir", "/Fo$OutDir\inc_check.obj", $asm)
    Report "layout: the generated assembly include assembles with ml64 /W3 /WX" ($i.Code -eq 0 -and $m.Code -eq 0) ($i.Text + "`n" + $m.Text)
    # The legacy hand-kept include and the generated one share some names (GR_*); a shared
    # name must have one value, or the two could never be included by the same file.
    $legacy = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $hvRoot "src\x86\asm_offsets.inc"))) {
        if ($line -match '^(\w+)\s+EQU\s+([0-9A-Fa-f]+)h') { $legacy[$Matches[1]] = [Convert]::ToInt64($Matches[2], 16) }
    }
    $clash = @()
    foreach ($line in ($i.Text -split "`n")) {
        if ($line -match '^(\w+)\s+EQU\s+([0-9A-Fa-f]+)h') {
            $n = $Matches[1]; $val = [Convert]::ToInt64($Matches[2], 16)
            if ($legacy.ContainsKey($n) -and $legacy[$n] -ne $val) { $clash += "$n legacy=$($legacy[$n]) generated=$val" }
        }
    }
    $sharedCount = @($legacy.Keys | Where-Object { $i.Text -match "(?m)^$_\s+EQU" }).Count
    Report "layout: the $sharedCount names shared with the legacy asm_offsets.inc have the same value" ($clash.Count -eq 0 -and $sharedCount -ge 16) ($clash -join "`n")
}

# ---- 4. interface suite ---------------------------------------------------------------------------
$suite = Join-Path $hvRoot "tests\suites\p1b_interface.c"
$linked = @('src\core\status.c', 'src\core\session.c', 'src\core\probe.c', 'src\core\vcpu.c', 'src\core\launch.c',
            'src\core\unload.c', 'src\core\exit_core.c', 'src\core\flight.c', 'src\core\ev_ring.c', 'src\core\host_as.c',
            'src\core\np.c', 'src\intel\vmx_ops.c', 'src\amd\svm_ops.c') | ForEach-Object { Join-Path $hvRoot $_ }
$variants = @(
    @{ Name = "Od";            Flags = @("/Od", "/Zi") },
    @{ Name = "O2";            Flags = @("/O2") },
    @{ Name = "Od-asan";       Flags = @("/Od", "/Zi", "/fsanitize=address") },
    @{ Name = "O2-asan";       Flags = @("/O2", "/Zi", "/fsanitize=address") },
    @{ Name = "O2-testhooks";  Flags = @("/O2", "/DHV_TEST_HOOKS") }
)
foreach ($v in $variants) {
    $dir = Join-Path $OutDir "suite_$($v.Name)"
    New-Item -ItemType Directory -Force -Path $dir | Out-Null
    $exe = Join-Path $dir "p1b_interface.exe"
    $r = Invoke-Tool $cl ($common + $v.Flags + @("/Fo$dir\", "/Fd$dir\vc.pdb", "/Fe$exe", $suite) + $linked)
    Report "suite [$($v.Name)]: builds (/W4 /WX)" ($r.Code -eq 0) $r.Text
    if ($r.Code -eq 0) {
        $pathBefore = $env:PATH
        $env:PATH = "$bin;$env:PATH"            # the AddressSanitizer runtime DLL lives beside cl.exe
        $x = Invoke-Tool $exe @()
        $env:PATH = $pathBefore
        Report "suite [$($v.Name)]: runs, every check passes" ($x.Code -eq 0 -and $x.Text -match '(?m)^ok - p1b_interface: \d+ checks, 0 failed') $x.Text
        ($x.Text -split "`n" | Select-Object -Last 1) | ForEach-Object { "     $_" }
    }
}

# ---- 5. negative controls ---------------------------------------------------------------------------
$neg = Join-Path $OutDir "neg"
New-Item -ItemType Directory -Force -Path $neg | Out-Null
$f = Join-Path $neg "false_assert.c"
Set-Content -LiteralPath $f -Encoding ascii -Value "#include `"hv/core.h`"`nHV_STATIC_ASSERT(sizeof(HV_EXIT_FRAME) == 0xF8);`nint x;"
$r = Invoke-Tool $cl ($common + @("/c", "/Zs", $f))
Report "negative control: a false HV_STATIC_ASSERT stops the compile" ($r.Code -ne 0 -and $r.Text -match 'C2118|negative subscript') $r.Text

$f = Join-Path $neg "false_offset.c"
Set-Content -LiteralPath $f -Encoding ascii -Value "#include `"hv/core.h`"`nHV_STATIC_ASSERT(HV_OFFSETOF(HV_VCPU, devirt) == 0x1508);`nint x;"
$r = Invoke-Tool $cl ($common + @("/c", "/Zs", $f))
Report "negative control: a wrong structure offset stops the compile" ($r.Code -ne 0 -and $r.Text -match 'C2118|negative subscript') $r.Text

$f = Join-Path $neg "uses_wdk.c"
Set-Content -LiteralPath $f -Encoding ascii -Value "#include <ntddk.h>`n#include `"hv/core.h`"`nint x;"
$r = Invoke-Tool $cl ($common + @("/c", "/Zs", $f))
Report "negative control: a file that includes <ntddk.h> hits the poison header" ($r.Code -ne 0 -and $r.Text -match 'must compile without the WDK') $r.Text

$f = Join-Path $neg "redefine_ioctl.c"
Set-Content -LiteralPath $f -Encoding ascii -Value "#include `"abi/aletheia_hv_abi.h`"`n#define IOCTL_ALETHEIA_START HV_ABI_CTL_CODE(0x800u, HV_ABI_FILE_READ_ACCESS)`nint x;"
$r = Invoke-Tool $cl ($common + @("/c", "/Zs", $f))
Report "negative control: a START code that differs from the ABI header is rejected (C4005 under /WX)" ($r.Code -ne 0 -and $r.Text -match 'C4005') $r.Text

if (Test-Path -LiteralPath $genExe) {
    $g = Invoke-Tool $genExe @("--golden")
    $now = ($g.Text -replace "`r", "") + "`n"
    $mut = $now -replace '(?m)^(V_HOST_RSP\s+= 0x)68 ', '${1}70 '
    $want = if (Test-Path -LiteralPath $goldenPath) { ([IO.File]::ReadAllText($goldenPath) -replace "`r", "") } else { "" }
    Report "negative control: a changed golden line is detected" (($mut -cne $now) -and -not ($mut -ceq $want)) "the mutation did not apply, or the comparison did not see it"
}

$f = Join-Path $neg "p1b_interface_mutant.c"
$text = [IO.File]::ReadAllText($suite)
$mutant = $text.Replace('{ 8,  0xC0000002u, "HV_ERR_NOT_IMPLEMENTED" }', '{ 8,  0xC00000BBu, "HV_ERR_NOT_IMPLEMENTED" }')
if ($mutant -ceq $text) { Report "negative control: suite mutant prepared" $false "pattern not found in the suite" }
else {
    [IO.File]::WriteAllText($f, $mutant, (New-Object Text.UTF8Encoding($false)))
    $exe = Join-Path $neg "p1b_interface_mutant.exe"
    $r = Invoke-Tool $cl ($common + @("/Od", "/Fo$neg\", "/Fe$exe", $f) + $linked)
    if ($r.Code -ne 0) { Report "negative control: suite mutant builds" $false $r.Text }
    else {
        $x = Invoke-Tool $exe @()
        Report "negative control: the suite fails when an expected NTSTATUS is wrong" ($x.Code -eq 1 -and $x.Text -match 'not ok') $x.Text
    }
}

"{0} checks, {1} failed" -f $script:count, $script:fail
if ($script:fail) { exit 1 } else { exit 0 }
