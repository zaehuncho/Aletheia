import json
from pathlib import Path
import re
import subprocess
import sys

import pytest

from tools.dco_check import has_sign_off

ROOT = Path(__file__).resolve().parents[1]
FORMS = ROOT / ".github" / "ISSUE_TEMPLATE"
DCO = ROOT / "tools" / "dco_check.py"
GOOD = "Correct a file mapping\n\nSigned-off-by: Zoë Example <zoe@example.org>\n"


def test_contributor_kit_links_and_policies():
    for path in (
        "CONTRIBUTING.md", "GOVERNANCE.md", "CODE_OF_CONDUCT.md", "docs/architecture.md",
        "rust/README.md", ".github/pull_request_template.md", "tools/dco_check.py",
    ):
        assert (ROOT / path).is_file(), path
    guide = (ROOT / "CONTRIBUTING.md").read_text(encoding="utf-8")
    assert re.search(r"\b\d+\s+tests?\b", guide, re.IGNORECASE) is None
    for text in (
        "Tier A", "Tier B", "--tier-b-on-host", "hosted CI", "record the skip",
        "tools/verify_workbench.py", "ALETHEIA_UPDATE_GOLDENS", "Signed-off-by", "CHANGELOG.md",
    ):
        assert text in guide
    template = (ROOT / ".github/pull_request_template.md").read_text(encoding="utf-8")
    for text in ("Signed-off-by", "CHANGELOG.md", "Tier B", "third-party-stub", "--tier-b-on-host"):
        assert text in template


@pytest.mark.parametrize("name", ["bug_report", "analysis_result", "signature_request", "feature_request"])
def test_issue_form_fields(name):
    # JSON is a YAML subset. Keeping forms in that subset avoids a parser dependency.
    form = json.loads((FORMS / f"{name}.yml").read_text(encoding="utf-8"))
    assert form["name"].strip() and form["description"].strip()
    body = form["body"]
    assert isinstance(body, list) and body
    fields = {item["id"]: item for item in body if "id" in item}
    assert len(fields) == sum("id" in item for item in body)
    for field in ("sha256", "public_source", "version"):
        assert fields[field]["type"] == "input"
        assert fields[field]["attributes"]["label"].strip()
    guidance = [item["attributes"]["value"] for item in body if item["type"] == "markdown"]
    assert any("known-source" in note and "SHA-256" in note for note in guidance)


def test_issue_security_contact_matches_repository_policy():
    settings = json.loads((FORMS / "config.yml").read_text(encoding="utf-8"))
    assert settings["blank_issues_enabled"] is False
    policy = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    advisory = next(contact["url"] for contact in settings["contact_links"])
    assert advisory.endswith("/security/advisories/new")
    assert advisory in policy


def test_rust_readme_matches_desktop_configuration():
    config_path = ROOT / "rust/aletheia-app/src-tauri/tauri.conf.json"
    config = json.loads(config_path.read_text(encoding="utf-8"))
    window = config["app"]["windows"][0]
    expected = f"identifier {config['identifier']}, {window['width']}x{window['height']} window"
    readme = (ROOT / "rust/README.md").read_text(encoding="utf-8")
    assert expected in readme


@pytest.mark.parametrize("message", [
    GOOD,
    "Subject\r\n\r\nReviewed-by: A. Reviewer <a@example.org>\r\n"
    "Signed-off-by: Zoë Example <zoe@example.org>\r\n",
    "Subject\n\nSigned-off-by:\n  Zoë Example <zoe@example.org>\n",
])
def test_accepts_dco_trailers(message):
    assert has_sign_off(message)


@pytest.mark.parametrize("message", [
    "",
    "Subject\n\nCo-authored-by: Zoë Example <zoe@example.org>\n",
    "Subject\n\nSigned-off-by: Zoë Example <malformed>\n",
    "Subject\n\nSigned-off-by: <zoe@example.org>\n",
    "Signed-off-by: Zoë Example <zoe@example.org>\n",
    "Subject\n\nSigned-off-by: Zoë Example <zoe@example.org>\n\nQuoted message body.\n",
    "Subject\n\nA body paragraph.\nSigned-off-by: Zoë Example <zoe@example.org>\n",
])
def test_rejects_missing_or_invalid_dco_trailers(message):
    assert not has_sign_off(message)


def test_dco_checker_reads_stdin_and_commit_files(tmp_path):
    def check(*paths, message=""):
        return subprocess.run(
            [sys.executable, str(DCO), *map(str, paths)],
            input=message, encoding="utf-8", capture_output=True, check=False,
        )

    assert check(message=GOOD).returncode == 0
    unsigned = check(message="Unsigned subject\n")
    assert unsigned.returncode == 1 and "dco.missing_signoff" in unsigned.stderr

    signed_file = tmp_path / "signed.txt"
    signed_file.write_text(GOOD, encoding="utf-8-sig")
    unsigned_file = tmp_path / "unsigned.txt"
    unsigned_file.write_text("Unsigned subject\n", encoding="utf-8")
    assert check(signed_file).returncode == 0
    mixed = check(signed_file, unsigned_file)
    assert mixed.returncode == 1 and "unsigned.txt" in mixed.stderr
    missing = check(tmp_path / "missing.txt")
    assert missing.returncode == 2 and "dco.read_error" in missing.stderr
