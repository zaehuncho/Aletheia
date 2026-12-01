<#
    read_manifest.ps1 -- the one reader of hv.manifest.d\*.manifest (HV-P1 interim).

    Dot-source this file, then call Read-HvManifest. It defines three functions and does nothing
    else: it compiles nothing, writes nothing and needs no elevation. hv\build.ps1 and
    hv\tools\build_interim.ps1 take their source lists from it, so a file that is not in a
    manifest fragment is not built, and a manifest entry whose file is missing stops the build.

    HV-P2 replaces this with tools\merge_manifest.py and a generated hv.manifest
    (design\08-build-plan.md 1.1 item 3). Until then the fragments are read directly.

    FRAGMENTS (design\08-build-plan.md 1.1 item 3, 1.4). One per role, each edited only by
    its owner. All five must exist; no other *.manifest file may be present.

        core.manifest      C   core and platform
        intel.manifest     I   Intel backend
        amd.manifest       A   AMD backend
        analysis.manifest  L   analysis logic
        tests.manifest     T   test harness, build, tooling

    LINE SYNTAX. Blank lines and lines starting with '#' are ignored. Every other line is

        <path>  owner=<C|I|A|L|T>  class=<CLASS>[+<CLASS>...]  [legacy=1]  [test=<suite>]  [id=<n>]

    separated by spaces or tabs.
      path    relative to hv\, forward slashes, no '..', listed once across all fragments.
      owner   must be the role of the fragment the line is in.
      class   ROOT      may execute in root; no kernel import, no /GS, no /guard:cf (03 6.5)
              PASSIVE   control plane or launch context, ordinary kernel code
              PURE      also compiles in user mode for tests\
              HOSTABLE  ROOT code that also compiles in user mode against the fake backend
              TOOL      not part of the driver or the test binary (scripts, .inf, manifests,
                        records)
              Combine with '+', for example ROOT+PURE.
      legacy  legacy=1 marks a file that still holds pre-rebuild content under the HV-P1a
              restructuring. Its class is then the flag set the file has always been built
              with, NOT a statement about where its code runs: the legacy C files contain
              code that executes in root and are exempt from the ROOT and PURE static checks
              until the owning package moves that code into the files of 08 section 1.4.
      test    name of the user-mode suite that covers a PURE or HOSTABLE file (07 2.2).
      id      the file id an assertion reports (M0-18; include\hv\assert.h): the value the
              source defines as HV_FILE_ID before its first #include. A decimal number from
              1 to 65535, unique across all fragments, allowed only on .c files under src\.
              Ranges by role: C 1-63, I 64-95, A 96-127, L 128-159, T 160-191. The reader
              checks that the number in the manifest and the number in the file agree.

    WHAT GETS BUILT. Entries under src\ ending in .c are compiled with cl, entries under src\
    ending in .asm are assembled with ml64, in fragment order (core, intel, amd, analysis,
    tests) and line order. Headers, .inc files and TOOL files are listed for ownership only.
    The object name is the path below src\ with '/' replaced by '_' (src/intel/vmexit.c ->
    intel_vmexit.obj), so two files with the same base name in different directories do not
    collide.

    BOTH DIRECTIONS ARE CHECKED. A listed file that does not exist is an error, and so is a
    file under src\ or include\ that no fragment lists. A new source therefore cannot be added
    without an owner and a class, and cannot be left out of the build by accident.
    Self-test with deliberately bad manifests: tools\test_read_manifest.ps1.

    INCLUDE PATHS. Get-HvIncludeDirs returns the directories every C file is compiled with
    (/I) and Get-HvAsmIncludeDirs the ones every .asm file is assembled with. Since HV-P1b
    there is one C include root, include\, and every #include names its directory
    ("hv/core.h", "x86/arch.h", "abi/aletheia_hv_abi.h", "intel/vmx_defs.h", ...). That a
    backend includes only hv/, x86/, abi/ and its own directory is checked by
    tools\check_layering.py (HV-P2), not by the include path.
#>

function Get-HvIncludeDirs {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$HvRoot)
    $dirs = @('include') | ForEach-Object { Join-Path $HvRoot $_ }
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw "manifest: include directory missing: $d" }
    }
    return $dirs
}

function Get-HvAsmIncludeDirs {
    [CmdletBinding()]
    param([Parameter(Mandatory)] [string]$HvRoot)
    # src\x86 holds the hand-kept asm_offsets.inc until HV-P2 generates build\asm_offsets.inc.
    $dirs = @(Join-Path $HvRoot 'src\x86')
    foreach ($d in $dirs) {
        if (-not (Test-Path -LiteralPath $d -PathType Container)) { throw "manifest: asm include directory missing: $d" }
    }
    return $dirs
}

function Read-HvManifest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string]$HvRoot,
        [switch]$AllowMissing,     # report entries whose file is absent instead of throwing
        [switch]$AllowUnlisted     # do not fail on a file under src\ or include\ that no fragment lists
    )

    $fragments = [ordered]@{
        'core.manifest'     = 'C'
        'intel.manifest'    = 'I'
        'amd.manifest'      = 'A'
        'analysis.manifest' = 'L'
        'tests.manifest'    = 'T'
    }
    $classes = @('ROOT', 'PASSIVE', 'PURE', 'HOSTABLE', 'TOOL')
    $keys    = @('owner', 'class', 'legacy', 'test', 'id')

    $dir = Join-Path $HvRoot 'hv.manifest.d'
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) { throw "manifest: directory not found: $dir" }
    foreach ($f in Get-ChildItem -LiteralPath $dir -Filter '*.manifest' -File) {
        if (-not $fragments.Contains($f.Name)) { throw "manifest: unexpected fragment $($f.Name) (allowed: $($fragments.Keys -join ', '))" }
    }

    $entries = New-Object System.Collections.Generic.List[object]
    $seenPath = @{}
    $seenObj  = @{}
    $seenId   = @{}
    foreach ($name in $fragments.Keys) {
        $file = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "manifest: fragment missing: $file" }
        $role = $fragments[$name]
        $n = 0
        foreach ($raw in [IO.File]::ReadAllLines($file)) {
            $n++
            $line = $raw.Trim()
            if ($line -eq '' -or $line.StartsWith('#')) { continue }
            $at = "${name}:$n"
            $tok = @($line -split '\s+')
            $path = $tok[0]
            if ($path -match '\\' -or $path -match '^[/~]' -or $path -match '^[A-Za-z]:' -or
                $path -match '(^|/)\.\.?(/|$)' -or $path -match '=') {
                throw "manifest: ${at}: bad path '$path' (relative to hv\, forward slashes, no '..')"
            }
            $rest = @()
            if ($tok.Count -gt 1) { $rest = @($tok[1..($tok.Count - 1)]) }
            $attr = @{}
            foreach ($t in $rest) {
                if ($t -notmatch '^([a-z]+)=(\S+)$') { throw "manifest: ${at}: bad token '$t' (expected key=value)" }
                $k = $Matches[1]; $v = $Matches[2]
                if ($keys -notcontains $k) { throw "manifest: ${at}: unknown key '$k' (allowed: $($keys -join ', '))" }
                if ($attr.ContainsKey($k)) { throw "manifest: ${at}: key '$k' given twice" }
                $attr[$k] = $v
            }
            if (-not $attr.ContainsKey('owner')) { throw "manifest: ${at}: '$path' has no owner=" }
            if (-not $attr.ContainsKey('class')) { throw "manifest: ${at}: '$path' has no class=" }
            if ($attr['owner'] -cne $role) { throw "manifest: ${at}: '$path' has owner=$($attr['owner']) but $name holds only owner=$role" }
            $cls = @($attr['class'] -split '\+')
            foreach ($c in $cls) {
                if ($classes -cnotcontains $c) { throw "manifest: ${at}: '$path' has unknown class '$c' (allowed: $($classes -join ', '))" }
            }
            if ($cls.Count -gt 1 -and $cls -ccontains 'TOOL') { throw "manifest: ${at}: '$path': TOOL cannot be combined with another class" }
            $legacy = $false
            if ($attr.ContainsKey('legacy')) {
                if ($attr['legacy'] -ne '1') { throw "manifest: ${at}: '$path': legacy takes only the value 1" }
                $legacy = $true
            }
            $lower = $path.ToLowerInvariant()
            if ($seenPath.ContainsKey($lower)) { throw "manifest: ${at}: '$path' is already listed at $($seenPath[$lower])" }
            $seenPath[$lower] = $at

            $kind = 'other'
            if     ($lower -match '^src/.+\.c$')   { $kind = 'c' }
            elseif ($lower -match '^src/.+\.asm$') { $kind = 'asm' }
            elseif ($lower -match '\.(h|inc)$')    { $kind = 'header' }
            if (($kind -eq 'c' -or $kind -eq 'asm') -and $cls -ccontains 'TOOL') {
                throw "manifest: ${at}: '$path' is a driver source and cannot have class TOOL"
            }

            $obj = $null
            if ($kind -eq 'c' -or $kind -eq 'asm') {
                $stem = $path.Substring(4)                              # drop 'src/'
                $stem = $stem.Substring(0, $stem.LastIndexOf('.'))      # drop the extension
                $obj = $stem.Replace('/', '_') + '.obj'
                $objKey = $obj.ToLowerInvariant()
                if ($seenObj.ContainsKey($objKey)) { throw "manifest: ${at}: '$path' and '$($seenObj[$objKey])' both produce $obj" }
                $seenObj[$objKey] = $path
            }

            $full = Join-Path $HvRoot ($path.Replace('/', '\'))
            $exists = Test-Path -LiteralPath $full -PathType Leaf
            if (-not $exists -and -not $AllowMissing) { throw "manifest: ${at}: listed file is missing: $full" }

            $id = $null
            if ($attr.ContainsKey('id')) {
                if ($kind -ne 'c') { throw "manifest: ${at}: '$path': id= is allowed only on .c files under src\" }
                if ($attr['id'] -notmatch '^[1-9][0-9]{0,4}$' -or [int]$attr['id'] -gt 65535) {
                    throw "manifest: ${at}: '$path': id must be a decimal number from 1 to 65535"
                }
                $id = [int]$attr['id']
                if ($seenId.ContainsKey($id)) { throw "manifest: ${at}: '$path' has id=$id, already used by '$($seenId[$id])'" }
                $seenId[$id] = $path
                if ($exists) {
                    $m = [regex]::Match([IO.File]::ReadAllText($full), '(?m)^[ \t]*#[ \t]*define[ \t]+HV_FILE_ID[ \t]+([0-9]+)[ \t]*\r?$')
                    if (-not $m.Success) { throw "manifest: ${at}: '$path' has id=$id but the file does not define HV_FILE_ID" }
                    if ([int]$m.Groups[1].Value -ne $id) { throw "manifest: ${at}: '$path' has id=$id but the file defines HV_FILE_ID $($m.Groups[1].Value)" }
                }
            }

            $entries.Add([pscustomobject]@{
                Path     = $path
                FullPath = $full
                Owner    = $attr['owner']
                Class    = $cls
                Legacy   = $legacy
                Test     = $(if ($attr.ContainsKey('test')) { $attr['test'] } else { $null })
                Id       = $id
                Kind     = $kind
                Obj      = $obj
                Exists   = $exists
                Fragment = $name
                Line     = $n
            })
        }
    }

    # The reverse check: nothing may sit under src\ or include\ without an entry, otherwise a new
    # file would be silently left out of the build (or built by nobody's rules).
    if (-not $AllowUnlisted) {
        foreach ($top in @('src', 'include')) {
            $topDir = Join-Path $HvRoot $top
            if (-not (Test-Path -LiteralPath $topDir -PathType Container)) { continue }
            $prefix = (Resolve-Path -LiteralPath $HvRoot).Path.TrimEnd('\').Length + 1
            foreach ($f in Get-ChildItem -LiteralPath $topDir -Recurse -File) {
                $rel = $f.FullName.Substring($prefix).Replace('\', '/')
                if (-not $seenPath.ContainsKey($rel.ToLowerInvariant())) {
                    throw "manifest: '$rel' exists but is in no fragment of hv.manifest.d (every file under src\ and include\ needs an owner and a class)"
                }
            }
        }
    }
    return $entries.ToArray()
}
