import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import textwrap
from zipfile import ZipFile

import pytest

from tools.release_check import workflow_pins

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "examples/ci/aletheia-scan.yml"
RESPONSE = ROOT / "tests/fixtures/ci/planned-scan.json"
STEP = re.compile(r"^      - name: ([^\n]+)\n(.*?)(?=^      - |\Z)", re.MULTILINE | re.DOTALL)


def scripts():
    template = TEMPLATE.read_text(encoding="utf-8")
    return {name: textwrap.dedent(block.split("        run: |\n", 1)[1])
            for name, block in STEP.findall(template)}


def test_ci_template_is_pinned_and_verifies_before_running(tmp_path):
    workflow_dir = tmp_path / ".github/workflows"
    workflow_dir.mkdir(parents=True)
    template = TEMPLATE.read_text(encoding="utf-8")
    local = workflow_dir / TEMPLATE.name
    local.write_text(template, encoding="utf-8")
    errors = []
    workflow_pins(tmp_path, errors)
    assert not errors
    local.write_text(re.sub(r"checkout@[a-f0-9]{40}", "checkout@v4", template), encoding="utf-8")
    workflow_pins(tmp_path, errors)
    assert any("not pinned to a commit" in error for error in errors)

    assert list(scripts()) == ["Verify release CLI", "Check verified CLI"]
    assert template.index("Get-FileHash") < template.index("gh attestation verify") < template.index("& $cli")
    assert "VERIFIED_ARCHIVE: ${{ steps.verify.outputs.archive }}" in template
    assert "--signer-workflow" in template and "--source-ref" in template


@pytest.mark.parametrize("failure", [None, "checksum", "attestation"])
def test_verify_then_smoke_check_offline(tmp_path, failure):
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if not powershell:
        pytest.skip("PowerShell is required to run the Windows workflow steps")
    cli_zip = tmp_path / "fake.zip"
    with ZipFile(cli_zip, "w") as archive:
        archive.writestr("aletheia.ps1", """
if (!(Test-Path -LiteralPath $env:ATTESTED)) { throw 'Invoked an unverified CLI' }
if ($args.Count -ne 1 -or $args[0] -ne '--help') { throw 'Unexpected smoke-test arguments' }
Get-Content -Raw -LiteralPath $env:RESPONSE
$global:LASTEXITCODE = 0
""")
    digest = hashlib.sha256(cli_zip.read_bytes()).hexdigest()
    mocked = tmp_path / "workflow.ps1"
    steps = scripts()
    mocked.write_text(
        """function gh {
  $global:LASTEXITCODE = 0
  if ($args[0] -eq 'release' -and $args[1] -eq 'download') {
    $dir = $args[[array]::IndexOf($args, '--dir') + 1]
    New-Item -ItemType Directory -Force $dir | Out-Null
    Copy-Item -LiteralPath $env:FAKE_ZIP -Destination (Join-Path $dir $env:CLI_ARCHIVE)
    "$env:FIXTURE_DIGEST  $env:CLI_ARCHIVE" | Set-Content (Join-Path $dir 'SHA256SUMS.txt')
    '{}' | Set-Content (Join-Path $dir 'build-provenance.sigstore.json')
  } elseif ($args[0] -eq 'attestation' -and $args[1] -eq 'verify') {
    if ($env:VERIFY_FAILURE -eq 'attestation') {
      $global:LASTEXITCODE = 1
    } else {
      New-Item -ItemType File -Path $env:ATTESTED | Out-Null
    }
  } else {
    throw 'Unexpected GitHub CLI call'
  }
}
"""
        + steps["Verify release CLI"]
        + "\n$env:VERIFIED_ARCHIVE = (Get-Content -LiteralPath $env:GITHUB_OUTPUT).Substring(8)\n"
        + steps["Check verified CLI"].replace("aletheia.exe", "aletheia.ps1"),
        encoding="utf-8",
    )
    attested = tmp_path / "attested"
    outputs = tmp_path / "outputs.txt"
    env = {
        **os.environ,
        "RUNNER_TEMP": str(tmp_path), "GITHUB_OUTPUT": str(outputs),
        "CLI_TAG": "v1.0.0", "CLI_ARCHIVE": "verified.zip", "FAKE_ZIP": str(cli_zip),
        "FIXTURE_DIGEST": "0" * 64 if failure == "checksum" else digest,
        "VERIFY_FAILURE": failure or "", "ATTESTED": str(attested), "RESPONSE": str(RESPONSE),
    }
    result = subprocess.run(
        [powershell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(mocked)],
        env=env, capture_output=True, text=True, timeout=30,
    )
    if failure:
        assert result.returncode != 0
        assert {"checksum": "CLI archive SHA-256 mismatch", "attestation": "CLI attestation failed"}[failure] in result.stderr
        assert not outputs.exists()
        assert not attested.exists()
        assert not (tmp_path / "aletheia-cli").exists()
    else:
        assert result.returncode == 0, result.stderr
        assert attested.is_file()
        assert json.loads(result.stdout) == json.loads(RESPONSE.read_text(encoding="utf-8"))
