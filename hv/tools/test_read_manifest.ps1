<#
    test_read_manifest.ps1 -- self-test of tools\read_manifest.ps1 (HV-P1a; id= cases HV-P1b).

    Ordinary user-mode PowerShell. It builds nothing and touches nothing but the directory given
    as -WorkDir, in which it creates small throw-away trees with deliberately bad manifests and
    checks that Read-HvManifest refuses each one for the right reason. It then reads the real
    fragments of this tree and checks the properties the build relies on.

    USAGE:  .\tools\test_read_manifest.ps1 -WorkDir D:\somewhere\scratch
    Exit code 0 when every case passes, 1 otherwise. One line per case: "ok" or "FAIL".
#>
[CmdletBinding()]
param([Parameter(Mandatory)] [string]$WorkDir)

$ErrorActionPreference = "Stop"
$hvRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
. (Join-Path $hvRoot "tools\read_manifest.ps1")

$script:fail = 0
$script:count = 0
function Report([string]$name, [bool]$ok, [string]$detail) {
    $script:count++
    if ($ok) { "ok   $name" } else { $script:fail++; "FAIL $name  -- $detail" }
}

# Build a throw-away tree: $files = relative paths to create (empty files), $frags = name -> text.
function New-Tree([string]$name, [string[]]$files, [hashtable]$frags, [hashtable]$content = @{}) {
    $root = Join-Path $WorkDir $name
    if (Test-Path -LiteralPath $root) { Remove-Item -LiteralPath $root -Recurse -Force }
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'hv.manifest.d') | Out-Null
    foreach ($f in $files) {
        $p = Join-Path $root ($f.Replace('/', '\'))
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $p) | Out-Null
        $text = ''
        if ($content.ContainsKey($f)) { $text = $content[$f] }
        Set-Content -LiteralPath $p -Value $text -Encoding ascii
    }
    foreach ($k in $frags.Keys) {
        Set-Content -LiteralPath (Join-Path $root "hv.manifest.d\$k") -Value $frags[$k] -Encoding ascii
    }
    return $root
}

# The five fragments of a minimal valid tree; a case overrides one or more of them.
function Base-Frags {
    return @{
        'core.manifest'     = "# core`nsrc/driver.c owner=C class=PASSIVE"
        'intel.manifest'    = "src/intel/a.c owner=I class=PASSIVE legacy=1`nsrc/intel/x.asm owner=I class=ROOT"
        'amd.manifest'      = "src/amd/a.c`towner=A   class=ROOT+PURE test=suite_a"
        'analysis.manifest' = "# nothing yet`n"
        'tests.manifest'    = "build.ps1 owner=T class=TOOL"
    }
}
$baseFiles = @('src/driver.c', 'src/intel/a.c', 'src/intel/x.asm', 'src/amd/a.c', 'build.ps1')

function Expect-Throw([string]$name, [string]$root, [string]$pattern) {
    try {
        [void](Read-HvManifest -HvRoot $root)
        Report $name $false "no error was raised (expected one matching '$pattern')"
    } catch {
        $msg = $_.Exception.Message
        Report $name ($msg -match $pattern) "wrong error: $msg"
    }
}

New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null

# ---- 1. A valid synthetic tree ------------------------------------------------------------------
$root = New-Tree 'valid' $baseFiles (Base-Frags)
try {
    $e = @(Read-HvManifest -HvRoot $root)
    Report 'valid tree: five entries read' ($e.Count -eq 5) "got $($e.Count)"
    Report 'valid tree: fragment order then line order' ((($e | ForEach-Object Path) -join ' ') -eq 'src/driver.c src/intel/a.c src/intel/x.asm src/amd/a.c build.ps1') (($e | ForEach-Object Path) -join ' ')
    Report 'valid tree: kinds' ((($e | ForEach-Object Kind) -join ' ') -eq 'c c asm c other') (($e | ForEach-Object Kind) -join ' ')
    Report 'valid tree: object names carry the directory' ((($e | Where-Object Obj | ForEach-Object Obj) -join ' ') -eq 'driver.obj intel_a.obj intel_x.obj amd_a.obj') (($e | ForEach-Object Obj) -join ' ')
    $amd = $e | Where-Object { $_.Path -eq 'src/amd/a.c' }
    Report 'valid tree: class=ROOT+PURE gives two classes' (($amd.Class -join ',') -eq 'ROOT,PURE') ($amd.Class -join ',')
    Report 'valid tree: test= is kept' ($amd.Test -eq 'suite_a') "$($amd.Test)"
    Report 'valid tree: legacy=1 is kept' ((($e | Where-Object Legacy | ForEach-Object Path) -join ' ') -eq 'src/intel/a.c') (($e | Where-Object Legacy | ForEach-Object Path) -join ' ')
} catch {
    Report 'valid tree reads without error' $false $_.Exception.Message
}

# ---- 2. Deliberately bad manifests ---------------------------------------------------------------
$f = Base-Frags; $root = New-Tree 'missing-file' ($baseFiles | Where-Object { $_ -ne 'src/amd/a.c' }) $f
Expect-Throw 'listed file missing' $root 'listed file is missing'

$f = Base-Frags; $root = New-Tree 'unlisted-file' ($baseFiles + 'src/amd/extra.c') $f
Expect-Throw 'file under src\ in no fragment' $root "'src/amd/extra\.c' exists but is in no fragment"

$f = Base-Frags; $root = New-Tree 'unlisted-header' ($baseFiles + 'include/intel/new.h') $f
Expect-Throw 'file under include\ in no fragment' $root "'include/intel/new\.h' exists but is in no fragment"

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C'; $root = New-Tree 'no-class' $baseFiles $f
Expect-Throw 'entry without class' $root 'has no class='

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c class=PASSIVE'; $root = New-Tree 'no-owner' $baseFiles $f
Expect-Throw 'entry without owner' $root 'has no owner='

$f = Base-Frags; $f['intel.manifest'] = "src/intel/a.c owner=A class=PASSIVE`nsrc/intel/x.asm owner=I class=ROOT"; $root = New-Tree 'wrong-owner' $baseFiles $f
Expect-Throw 'owner that is not the fragment role' $root 'owner=A but intel\.manifest holds only owner=I'

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=KERNEL'; $root = New-Tree 'bad-class' $baseFiles $f
Expect-Throw 'unknown class' $root "unknown class 'KERNEL'"

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=TOOL'; $root = New-Tree 'tool-source' $baseFiles $f
Expect-Throw 'driver source with class TOOL' $root 'cannot have class TOOL'

$f = Base-Frags; $f['tests.manifest'] = "build.ps1 owner=T class=TOOL+PURE"; $root = New-Tree 'tool-combined' $baseFiles $f
Expect-Throw 'TOOL combined with another class' $root 'TOOL cannot be combined'

$f = Base-Frags; $f['amd.manifest'] = "src/amd/a.c owner=A class=ROOT`nsrc/amd/a.c owner=A class=ROOT"; $root = New-Tree 'dup-path' $baseFiles $f
Expect-Throw 'path listed twice' $root 'is already listed at amd\.manifest:1'

$f = Base-Frags; $f['core.manifest'] = "src/driver.c owner=C class=PASSIVE`nsrc/intel_a.c owner=C class=PASSIVE"; $root = New-Tree 'dup-obj' ($baseFiles + 'src/intel_a.c') $f
Expect-Throw 'two sources with one object name' $root 'both produce intel_a\.obj'

$f = Base-Frags; $f['core.manifest'] = 'src\driver.c owner=C class=PASSIVE'; $root = New-Tree 'backslash' $baseFiles $f
Expect-Throw 'backslash in a path' $root 'bad path'

$f = Base-Frags; $f['core.manifest'] = 'src/../src/driver.c owner=C class=PASSIVE'; $root = New-Tree 'dotdot' $baseFiles $f
Expect-Throw "'..' in a path" $root 'bad path'

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE colour=blue'; $root = New-Tree 'bad-key' $baseFiles $f
Expect-Throw 'unknown key' $root "unknown key 'colour'"

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE legacy'; $root = New-Tree 'bad-token' $baseFiles $f
Expect-Throw 'token that is not key=value' $root "bad token 'legacy'"

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE legacy=yes'; $root = New-Tree 'bad-legacy' $baseFiles $f
Expect-Throw 'legacy with a value other than 1' $root 'legacy takes only the value 1'

$f = Base-Frags; $f['docs.manifest'] = 'README.md owner=D class=TOOL'; $root = New-Tree 'extra-fragment' ($baseFiles + 'README.md') $f
Expect-Throw 'fragment that is not one of the five' $root 'unexpected fragment docs\.manifest'

$f = Base-Frags; $f.Remove('analysis.manifest'); $root = New-Tree 'missing-fragment' $baseFiles $f
Expect-Throw 'one of the five fragments missing' $root 'fragment missing'

# ---- 2b. File ids (M0-18) -----------------------------------------------------------------------
$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE id=7'
$root = New-Tree 'id-ok' $baseFiles $f @{ 'src/driver.c' = "#define HV_FILE_ID 7`n" }
try {
    $e = @(Read-HvManifest -HvRoot $root)
    Report 'id= that matches HV_FILE_ID in the file is accepted' (($e | Where-Object { $_.Path -eq 'src/driver.c' }).Id -eq 7) 'Id property is not 7'
} catch { Report 'id= that matches HV_FILE_ID in the file is accepted' $false $_.Exception.Message }

$root = New-Tree 'id-mismatch' $baseFiles $f @{ 'src/driver.c' = "#define HV_FILE_ID 8`n" }
Expect-Throw 'id= that differs from HV_FILE_ID in the file' $root 'has id=7 but the file defines HV_FILE_ID 8'

$root = New-Tree 'id-undefined' $baseFiles $f
Expect-Throw 'id= on a file that does not define HV_FILE_ID' $root 'does not define HV_FILE_ID'

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE id=7'; $f['amd.manifest'] = 'src/amd/a.c owner=A class=ROOT id=7'
$root = New-Tree 'id-dup' $baseFiles $f @{ 'src/driver.c' = "#define HV_FILE_ID 7`n"; 'src/amd/a.c' = "#define HV_FILE_ID 7`n" }
Expect-Throw 'one id used by two files' $root "has id=7, already used by 'src/driver\.c'"

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE id=0'; $root = New-Tree 'id-zero' $baseFiles $f
Expect-Throw 'id=0' $root 'id must be a decimal number from 1 to 65535'

$f = Base-Frags; $f['core.manifest'] = 'src/driver.c owner=C class=PASSIVE id=70000'; $root = New-Tree 'id-big' $baseFiles $f
Expect-Throw 'id above 65535' $root 'id must be a decimal number from 1 to 65535'

$f = Base-Frags; $f['intel.manifest'] = "src/intel/a.c owner=I class=PASSIVE legacy=1`nsrc/intel/x.asm owner=I class=ROOT id=9"; $root = New-Tree 'id-asm' $baseFiles $f
Expect-Throw 'id= on a file that is not a .c source' $root 'id= is allowed only on \.c files'

# ---- 3. The real tree ------------------------------------------------------------------------
try {
    $e = @(Read-HvManifest -HvRoot $hvRoot)
    $units = @($e | Where-Object { $_.Kind -eq 'c' -or $_.Kind -eq 'asm' })
    Report 'real tree: reads without error (every listed file exists, nothing under src\ or include\ is unlisted)' $true ''
    Report 'real tree: has driver sources' ($units.Count -gt 0) "units=$($units.Count)"
    $bad = @($e | Where-Object { ($_.Path -like 'src/intel/*' -or $_.Path -like 'include/intel/*') -and $_.Owner -ne 'I' })
    $bad += @($e | Where-Object { ($_.Path -like 'src/amd/*' -or $_.Path -like 'include/amd/*') -and $_.Owner -ne 'A' })
    $bad += @($e | Where-Object { ($_.Path -like 'src/core/*' -or $_.Path -like 'src/x86/*' -or $_.Path -like 'include/x86/*' -or $_.Path -like 'include/abi/*' -or $_.Path -like 'include/legacy/*' -or $_.Path -eq 'src/driver.c' -or $_.Path -eq 'src/ioctl.c') -and $_.Owner -ne 'C' })
    $bad += @($e | Where-Object { $_.Path -like 'include/hv/*' -and $_.Path -ne 'include/hv/analysis.h' -and $_.Owner -ne 'C' })
    $bad += @($e | Where-Object { ($_.Path -like 'tests/*' -or $_.Path -like 'tools/*') -and $_.Owner -ne 'T' })
    $bad += @($e | Where-Object { $_.Path -like 'src/analysis/*' -and $_.Owner -ne 'L' })
    Report 'real tree: owner matches the directory of 08 section 1.1' ($bad.Count -eq 0) (($bad | ForEach-Object Path) -join ' ')
    $shared = @($e | Where-Object { $_.Kind -ne 'other' } | Group-Object Path | Where-Object Count -gt 1)
    Report 'real tree: no source or header has two owners' ($shared.Count -eq 0) (($shared | ForEach-Object Name) -join ' ')
    [void](Get-HvIncludeDirs -HvRoot $hvRoot); [void](Get-HvAsmIncludeDirs -HvRoot $hvRoot)
    Report 'real tree: include directories exist' $true ''
    $inc = @(Get-HvIncludeDirs -HvRoot $hvRoot)
    Report 'real tree: one C include root (include\)' ($inc.Count -eq 1 -and $inc[0] -eq (Join-Path $hvRoot 'include')) ($inc -join ' ')
    $ranges = @{ 'C' = @(1, 63); 'I' = @(64, 95); 'A' = @(96, 127); 'L' = @(128, 159); 'T' = @(160, 191) }
    $badId = @($e | Where-Object { $null -ne $_.Id -and ($_.Id -lt $ranges[$_.Owner][0] -or $_.Id -gt $ranges[$_.Owner][1]) })
    Report 'real tree: every file id lies in the range of its owner' ($badId.Count -eq 0) (($badId | ForEach-Object { "$($_.Path)=$($_.Id)" }) -join ' ')
    $noId = @($e | Where-Object { $_.Kind -eq 'c' -and -not $_.Legacy -and $null -eq $_.Id })
    Report 'real tree: every non-legacy .c source has a file id' ($noId.Count -eq 0) (($noId | ForEach-Object Path) -join ' ')
    $core = @($e | Where-Object { $_.Path -like 'include/hv/*' -or $_.Path -like 'include/abi/*' -or $_.Path -like 'include/x86/*' })
    $notPure = @($core | Where-Object { $_.Class -cnotcontains 'PURE' })
    Report 'real tree: every header under include\hv, include\abi and include\x86 is PURE' ($core.Count -gt 0 -and $notPure.Count -eq 0) (($notPure | ForEach-Object Path) -join ' ')
    $an = @($e | Where-Object { $_.Path -eq 'include/hv/analysis.h' })
    Report 'real tree: include/hv/analysis.h belongs to role L' ($an.Count -eq 1 -and $an[0].Owner -eq 'L') (($an | ForEach-Object Owner) -join ' ')
} catch {
    Report 'real tree reads without error' $false $_.Exception.Message
}

"{0} cases, {1} failed" -f $script:count, $script:fail
if ($script:fail) { exit 1 } else { exit 0 }
