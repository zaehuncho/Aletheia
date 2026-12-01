param(
    [string] $KitDirectory,
    [string] $WebView2Loader,
    [switch] $ProbeDesktopStartup
)

$ErrorActionPreference = 'Stop'

if ($env:OS -ne 'Windows_NT' -or $env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
    throw 'Run this preflight in native x64 PowerShell on Windows.'
}
if ($ProbeDesktopStartup -and (-not $KitDirectory -or -not $WebView2Loader)) {
    throw 'Desktop startup probing requires -KitDirectory and -WebView2Loader.'
}

function Get-Sha256([IO.Stream] $Stream) {
    $sha256 = [System.Security.Cryptography.SHA256]::Create()
    try {
        [BitConverter]::ToString($sha256.ComputeHash($Stream)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha256.Dispose()
    }
}

function Get-KitIdentity([string] $Directory, [string] $Name) {
    $binary = Join-Path $Directory $Name
    $manifest = Join-Path $Directory ([System.IO.Path]::ChangeExtension($Name, '.sha256'))
    $actual = $null
    $expected = $null
    if (Test-Path -LiteralPath $binary -PathType Leaf) {
        $stream = [System.IO.File]::OpenRead($binary)
        try {
            $actual = Get-Sha256 $stream
        } finally {
            $stream.Dispose()
        }
    }
    if (Test-Path -LiteralPath $manifest -PathType Leaf) {
        $line = [System.IO.File]::ReadAllText($manifest).Trim()
        if ($line -cmatch ('\A([0-9a-fA-F]{64})[\t ]+' + [regex]::Escape($Name) + '\z')) {
            $expected = $Matches[1].ToLowerInvariant()
        }
    }
    [ordered] @{
        name = $Name
        sha256 = $actual
        manifest_sha256 = $expected
        matches_manifest = ($null -ne $actual -and $actual -eq $expected)
    }
}

function Get-WebView2Discovery([string] $Path) {
    $resolved = (Resolve-Path -LiteralPath $Path).ProviderPath
    $stream = [IO.File]::OpenRead($resolved)
    try {
        $hash = Get-Sha256 $stream
        # Microsoft-signed x64 SDK loader from the locked webview2-com-sys 0.38.2 crate.
        if ($hash -ne '8427b1fc58ec707813e5c0a51eb5d69397bb333250a7b891be4d3b123f1e0f1c') {
            throw 'The WebView2 loader does not match the pinned x64 SDK file.'
        }
        $class = 'AletheiaWebView2_' + [Guid]::NewGuid().ToString('N')
        $literalPath = $resolved.Replace('\', '\\').Replace('"', '\"')
        $bridge = Add-Type -PassThru -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class $class {
    [DllImport("$literalPath", CharSet = CharSet.Unicode, ExactSpelling = true)]
    static extern int GetAvailableCoreWebView2BrowserVersionString(string folder, out IntPtr version);

    public static string[] Discover() {
        IntPtr version;
        int result = GetAvailableCoreWebView2BrowserVersionString(null, out version);
        try {
            return new string[] { "0x" + result.ToString("X8"), Marshal.PtrToStringUni(version) };
        } finally {
            Marshal.FreeCoTaskMem(version);
        }
    }
}
"@
        $result = $bridge::Discover()
        [ordered]@{ loader_sha256 = $hash; hresult = $result[0]; version = $result[1] }
    } finally {
        $stream.Dispose()
    }
}

function Test-DesktopStartup([string] $Executable) {
    $result = [ordered] @{
        status = 'startup_timeout'
        window_title = $null
        workbench_heading = $null
        closed_normally = $false
        process_exit = $null
        error = $null
    }
    $appProcess = $null
    try {
        Add-Type -AssemblyName UIAutomationClient, UIAutomationTypes
        $welcome = [Windows.Automation.PropertyCondition]::new(
            [Windows.Automation.AutomationElement]::NameProperty, 'Welcome to Aletheia')
        $options = [Diagnostics.ProcessStartInfo]::new($Executable)
        $options.WorkingDirectory = Split-Path -Parent $Executable
        $options.UseShellExecute = $false
        $appProcess = [Diagnostics.Process]::Start($options)
        $timer = [Diagnostics.Stopwatch]::StartNew()
        while (-not $appProcess.HasExited -and $timer.Elapsed.TotalSeconds -lt 30) {
            $appProcess.Refresh()
            if ($appProcess.MainWindowHandle -ne [IntPtr]::Zero) {
                $result.window_title = $appProcess.MainWindowTitle
                try {
                    $window = [Windows.Automation.AutomationElement]::FromHandle($appProcess.MainWindowHandle)
                    $heading = $window.FindFirst([Windows.Automation.TreeScope]::Descendants, $welcome)
                    if ($null -ne $heading -and -not $heading.Current.IsOffscreen) {
                        $result.workbench_heading = $heading.Current.Name
                        $result.status = 'ready'
                        break
                    }
                } catch [Windows.Automation.ElementNotAvailableException] {
                    # The native window can be replaced while WebView2 starts.
                }
            }
            Start-Sleep -Milliseconds 250
        }
        if ($appProcess.HasExited) { $result.status = 'exited_before_ready' }
    } catch {
        $result.status = 'startup_probe_error'
        $result.error = $_.Exception.Message
    } finally {
        if ($null -ne $appProcess) {
            if (-not $appProcess.HasExited) {
                $result.closed_normally = $appProcess.CloseMainWindow() -and $appProcess.WaitForExit(5000)
                if (-not $result.closed_normally -and -not $appProcess.HasExited) {
                    $appProcess.Kill()
                    [void] $appProcess.WaitForExit(5000)
                }
            }
            if ($appProcess.HasExited) { $result.process_exit = $appProcess.ExitCode }
            $appProcess.Dispose()
        }
    }
    if ($result.status -eq 'ready' -and (-not $result.closed_normally -or $result.process_exit -ne 0)) {
        $result.status = 'shutdown_failed'
    }
    $result
}

$discovery = $null
if ($WebView2Loader) { $discovery = Get-WebView2Discovery $WebView2Loader }

$kit = @()
if ($KitDirectory) {
    if (-not (Test-Path -LiteralPath $KitDirectory -PathType Container)) {
        throw "Guest kit directory does not exist: $KitDirectory"
    }
    $KitDirectory = (Resolve-Path -LiteralPath $KitDirectory).ProviderPath
    $kit = @(
        Get-KitIdentity $KitDirectory 'aletheia-capture-candidate.exe'
        Get-KitIdentity $KitDirectory 'aletheia_canary.exe'
        Get-KitIdentity $KitDirectory 'aletheia_canary_upx.exe'
    )
}

$systemRuntime = foreach ($name in 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll') {
    $path = Join-Path ([Environment]::SystemDirectory) $name
    $file = Get-Item -LiteralPath $path -ErrorAction SilentlyContinue
    $fileVersion = $null
    if ($file) { $fileVersion = $file.VersionInfo.FileVersion }
    [ordered] @{
        path = $path
        file_version = $fileVersion
    }
}

$browserRoots = @(${env:ProgramFiles(x86)}, $env:ProgramFiles, $env:LOCALAPPDATA) |
    Where-Object { $_ } | Select-Object -Unique |
    ForEach-Object { Join-Path $_ 'Microsoft\EdgeWebView\Application' }
$client = '{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}'
$registrations = foreach ($key in @(
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\$client",
    "HKCU:\Software\Microsoft\EdgeUpdate\Clients\$client"
)) {
    $version = (Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue).pv
    $matchingBrowsers = @()
    if ($version -is [string] -and $version -match '\A[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\z' -and $version -ne '0.0.0.0') {
        $matchingBrowsers = @($browserRoots | ForEach-Object {
            $browser = Join-Path $_ "$version\msedgewebview2.exe"
            if (Test-Path -LiteralPath $browser -PathType Leaf) { $browser }
        })
    }
    [ordered] @{
        key = $key
        pv = $version
        matching_browsers = $matchingBrowsers
    }
}

$installedBrowsers = @($browserRoots | ForEach-Object {
    Get-ChildItem -LiteralPath $_ -Directory -ErrorAction SilentlyContinue | ForEach-Object {
        $browser = Join-Path $_.FullName 'msedgewebview2.exe'
        if (Test-Path -LiteralPath $browser -PathType Leaf) { $browser }
    }
})
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [Security.Principal.WindowsPrincipal]::new($identity)
$windows = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$report = [ordered] @{
    windows_build = "$($windows.CurrentBuildNumber).$($windows.UBR)"
    edition = $windows.EditionID
    architecture = $env:PROCESSOR_ARCHITECTURE
    account = $identity.Name
    elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    kit = $kit
    system_vc_runtime = @($systemRuntime)
    webview2_registrations = @($registrations)
    webview2_browsers = $installedBrowsers
    webview2_process_browser_folder = $env:WEBVIEW2_BROWSER_EXECUTABLE_FOLDER
    webview2_discovery = $discovery
}
if ($ProbeDesktopStartup) {
    $overrides = @(Get-ChildItem Env:WEBVIEW2_* | Where-Object Value | Select-Object -ExpandProperty Name)
    if (-not $kit[0].matches_manifest) {
        $report['desktop_startup'] = [ordered] @{ status = 'candidate_hash_mismatch' }
    } elseif ($report.elevated) {
        $report['desktop_startup'] = [ordered] @{ status = 'elevated_account' }
    } elseif ($overrides.Count -gt 0) {
        $report['desktop_startup'] = [ordered] @{
            status = 'webview2_environment_override'
            variables = $overrides
        }
    } elseif ($discovery.hresult -ne '0x00000000' -or -not $discovery.version) {
        $report['desktop_startup'] = [ordered] @{ status = 'webview2_discovery_failed' }
    } else {
        $report['desktop_startup'] = Test-DesktopStartup (Join-Path $KitDirectory $kit[0].name)
    }
}
$report | ConvertTo-Json -Depth 5
if ($ProbeDesktopStartup -and $report.desktop_startup.status -ne 'ready') { exit 1 }
