# Install and verify

Choose the unsigned Windows x64 installer `Aletheia_<version>_x64_en-US.msi`
or `Aletheia_<version>_x64-setup.exe` and download `SHA256SUMS.txt` from
the same tag. The workbench requires the x64 Microsoft Visual C++
Redistributable and the Microsoft Edge WebView2 Runtime.
[Aletheia releases](https://github.com/zaehuncho/Aletheia/releases)

In PowerShell, set `$tag` to the downloaded release tag and set `$artifact` to
the matching filename. Abort the installation if verification fails.

```powershell
$tag = 'v0.2.0'
$artifact = 'Aletheia_0.2.0_x64_en-US.msi'
$pattern = '^([0-9a-fA-F]{64})  ' + [regex]::Escape($artifact) + '$'
$matchesForArtifact = @(Select-String -LiteralPath .\SHA256SUMS.txt -Pattern $pattern)
if ($matchesForArtifact.Count -ne 1) { throw 'Expected exactly one checksum for this installer' }
$expected = $matchesForArtifact[0].Matches[0].Groups[1].Value
if ((Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash -ne $expected) {
    throw 'Installer SHA-256 mismatch'
}
```

When that tag also carries `build-provenance.sigstore.json`, download the bundle
and verify the installer with GitHub CLI using the same tag.

```powershell
gh attestation verify $artifact --repo zaehuncho/Aletheia `
  --bundle .\build-provenance.sigstore.json `
  --signer-workflow zaehuncho/Aletheia/.github/workflows/release.yml `
  --source-ref "refs/tags/$tag"
```

Run the verified installer, then open Aletheia from the Start menu. For the
native CLI, follow the [source build instructions](quickstart-cli.md).
