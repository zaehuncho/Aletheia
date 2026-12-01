import hashlib
import json
from pathlib import Path
import subprocess
import sys

from tools import claims_check


def repo(tmp_path: Path, markdown: str, rows: str = "", version: str = "0.5.0") -> Path:
    (tmp_path / "docs").mkdir()
    package = tmp_path / claims_check.PACKAGE
    package.parent.mkdir(parents=True)
    package.write_text(json.dumps({"version": version}), encoding="utf-8")
    (tmp_path / "README.md").write_text(markdown, encoding="utf-8")
    (tmp_path / claims_check.LEDGER).write_text(
        'format = "aletheia-claims"\nschema_version = 1\n' + rows,
        encoding="utf-8",
    )
    return tmp_path


def claim(claim_id="bench", status="published", version="0.3.0", evidence=None):
    if evidence is None:
        evidence = f'kind = "repo", path = "docs/evidence.json", sha256 = "{hashlib.sha256(b"{}").hexdigest()}"'
    return f"""
[[claim]]
id = "{claim_id}"
text = "Fixture duration was 30 ms."
scope = "One fixture on a test environment."
command = "fixture benchmark"
measured = 2026-11-26
aletheia_version = "{version}"
status = "{status}"
evidence = {{ {evidence} }}
"""


def codes(report):
    return [finding["code"] for finding in report["findings"]]


def run_cli(root, *args):
    return subprocess.run(
        [sys.executable, str(Path(claims_check.__file__)), "--root", str(root), *args],
        check=False,
        capture_output=True,
        text=True,
    )


def test_detects_measured_figures_and_skips_addresses_dimensions_and_budget(tmp_path):
    root = repo(
        tmp_path,
        "Address 0x1008 and viewport 1400x900.\n\n"
        "20 s budget. <!-- not-a-claim: budget -->\n\n"
        "```text\n999 ms example data\n```\n\n"
        "First run 30 ms with confidence 99%.\n"
        "Next run was 12 µs and 2.5x faster.\n"
        "A third run was 3× the baseline and measured 18–21\nms.\n",
    )
    report = claims_check.check(root, strict=False)
    assert report["outcome"] == "findings"
    assert codes(report) == ["claims.unledgered"] * 6
    assert [item["line"] for item in report["findings"]] == [9, 9, 10, 10, 11, 11]
    messages = [item["message"] for item in report["findings"]]
    for figure in ("30 ms", "99%", "12 µs", "2.5x faster", "3×", "18–21 ms"):
        assert any(figure in message for message in messages)
    assert run_cli(root).returncode == 0
    result = run_cli(root, "--strict")
    assert result.returncode == 1
    assert json.loads(result.stdout)["format"] == "aletheia-claims-check"


def test_markers_resolve_within_one_paragraph_or_table_row(tmp_path):
    root = repo(
        tmp_path,
        "Run took\n30 ms.\n<!-- claim:bench -->\n\n"
        "| Field | Duration |\n|---|---|\n"
        "| known | 30 ms <!-- claim:bench --> |\n"
        "| missed | 45 ms |\n\n"
        "Next run was 32 ms. <!-- claim:missing -->\n",
        claim(),
    )
    (root / "docs/evidence.json").write_bytes(b"{}")
    report = claims_check.check(root, strict=True)
    assert codes(report) == ["claims.unledgered", "claims.unledgered"]
    assert [(item["line"], item["message"]) for item in report["findings"]] == [
        (8, "Figure '45 ms' needs a claim marker."),
        (10, "Unknown claim ID missing."),
    ]


def test_strict_verifies_repo_digest_and_only_gates_public_documents(tmp_path):
    retired = claim("retired", status="retired", version="unrecorded", evidence='kind = "local-only", path = "README.md"')
    root = repo(tmp_path, "Measured 30 ms. <!-- claim:bench -->\n", claim() + retired)
    evidence = root / "docs/evidence.json"
    evidence.write_bytes(b"{}")
    (root / "CONTRIBUTING.md").write_text("Nearby run took 13 s.\n", encoding="utf-8")
    assert claims_check.check(root, strict=True)["outcome"] == "ok"
    inventory = claims_check.check(root, strict=False)
    assert sorted(codes(inventory)) == ["claims.unledgered", "claims.unpublished_evidence"]
    evidence.write_bytes(b'{"different": true}')
    report = claims_check.check(root, strict=True)
    assert codes(report) == ["claims.unpublished_evidence"]
    assert "SHA-256 does not match" in report["findings"][0]["message"]


def test_an_unrelated_marker_cannot_cover_an_extra_figure(tmp_path):
    root = repo(tmp_path, "Run took 30ms and was 2x faster. <!-- claim:bench -->\n", claim())
    (root / "docs/evidence.json").write_bytes(b"{}")
    report = claims_check.check(root, strict=True)
    assert codes(report) == ["claims.unledgered"]
    assert report["findings"][0]["message"] == "Figure '2x faster' is absent from the marked claims."


def test_strict_checks_the_site_for_stale_or_unpublished_claims(tmp_path):
    rows = claim("old", version="0.2.9") + claim(
        "unsourced",
        status="unpublished",
        evidence='kind = "local-only", path = "README.md"',
    )
    root = repo(tmp_path, "A clean README.\n", rows)
    (root / "docs/evidence.json").write_bytes(b"{}")
    site = root / "docs/site/src"
    site.mkdir(parents=True)
    (site / "bench.md").write_text(
        "Old 30 ms. <!-- claim:old -->\n\n"
        "Unpublished 30 ms. <!-- claim:unsourced -->\n",
        encoding="utf-8",
    )
    assert codes(claims_check.check(root, strict=True)) == [
        "claims.stale", "claims.unpublished_evidence"
    ]


def test_release_asset_must_be_present_with_the_expected_digest(tmp_path):
    asset = b'{"source": "release scorecard"}\n'
    digest = hashlib.sha256(asset).hexdigest()
    row = claim(evidence=(
        'kind = "release-asset", url = "https://example.test/releases/scorecard.json", '
        f'sha256 = "{digest}"'
    ))
    root = repo(tmp_path, "Run lasted 30 ms. <!-- claim:bench -->\n", row)
    downloads = root / "downloads"
    downloads.mkdir()
    assert codes(claims_check.check(root, strict=True, evidence_dir=downloads)) == [
        "claims.unpublished_evidence"
    ]
    (downloads / digest).write_bytes(asset)
    result = run_cli(root, "--strict", "--evidence-dir", str(downloads))
    assert result.returncode == 0
    assert json.loads(result.stdout)["outcome"] == "ok"


def test_invalid_ledger_controls_reports_error(tmp_path):
    root = repo(tmp_path, "No measurements.\n", claim() + claim())
    result = run_cli(root, "--strict")
    assert result.returncode == 2
    report = json.loads(result.stdout)
    assert report["outcome"] == "error"
    assert codes(report) == ["claims.invalid"]
    assert "Duplicate claim ID bench" in report["findings"][0]["message"]


def test_scans_observe_file_and_ledger_limits(tmp_path, monkeypatch):
    root = repo(tmp_path, "This document exceeds ten bytes.\n")
    monkeypatch.setattr(claims_check, "MAX_MARKDOWN_BYTES", 10)
    report = claims_check.check(root, strict=True)
    assert report["outcome"] == "error"
    assert report["findings"][0]["path"] == "README.md"
    monkeypatch.setattr(claims_check, "MAX_LEDGER_BYTES", 10)
    report = claims_check.check(root, strict=True)
    assert report["outcome"] == "error"
    assert report["findings"][0]["path"] == claims_check.LEDGER
