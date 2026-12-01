import json
from pathlib import Path

import pytest

from tools import features_check

ROOT = Path(__file__).resolve().parents[1]


def test_repository_registry_seeds_nine_planned_features():
    features = features_check.read_registry(ROOT)
    assert set(features) == {
        "decoding-workbench", "crash-triage", "fuzzing-integration", "hook-generation",
        "memory-scanning", "llvm-ir-export", "dynamic-driver-analysis", "semantic-search",
        "hardening-vulnerable-component-report",
    }
    assert {feature.status for feature in features.values()} == {"planned"}
    assert features_check.check(ROOT)["findings"] == []


@pytest.fixture
def docs_fixture(tmp_path):
    registry = tmp_path / features_check.REGISTRY
    registry.parent.mkdir()
    registry.write_text(
        'format = "aletheia-features"\nschema_version = 1\n'
        '[[feature]]\nid = "memory-scanning"\nname = "Memory scanning"\n'
        'owner_track = "T08"\nmilestones = ["T08-M17"]\nstatus = "planned"\n',
        encoding="utf-8",
    )
    return tmp_path


def test_planned_as_available_in_site(docs_fixture):
    (docs_fixture / "README.md").write_text("# Overview\n", encoding="utf-8")
    page = docs_fixture / "docs/site/src/quickstart.md"
    page.parent.mkdir(parents=True)
    page.write_text("# Quickstart\n\nUse Memory\nscanning now.\n", encoding="utf-8")

    report = features_check.check(docs_fixture)
    assert json.loads(json.dumps(report)) == report
    assert report["findings"] == [{
        "code": "copy.planned_as_available", "path": "docs/site/src/quickstart.md", "line": 3,
        "message": "Label Memory scanning as planned or link to its roadmap.",
    }]


@pytest.mark.parametrize("body", [
    "Memory scanning is planned.",
    "See the [roadmap](docs/suite-plan/README.md) for memory scanning.",
    "```text\nMemory scanning\n```",
    "<!-- The phrase Memory scanning occurs in an internal editorial comment. -->",
])
def test_plan_link_and_status_pass(docs_fixture, body):
    (docs_fixture / "README.md").write_text(body, encoding="utf-8")
    assert features_check.check(docs_fixture)["findings"] == []


def test_unlisted_marker_reports_unknown_feature(docs_fixture):
    (docs_fixture / "README.md").write_text(
        "Planned coverage for example formats. <!-- feature:example-formats -->\n", encoding="utf-8",
    )
    report = features_check.check(docs_fixture)
    assert report["findings"][0]["code"] == "copy.feature_unlisted"


def test_link_destinations_do_not_supply_planned_copy(docs_fixture):
    (docs_fixture / "README.md").write_text(
        "Use [memory scanning](manual/planned/other-roadmap.md) now.\n", encoding="utf-8",
    )
    assert features_check.check(docs_fixture)["findings"][0]["code"] == "copy.planned_as_available"


def test_released_feature_requires_claim(docs_fixture):
    reg = docs_fixture / features_check.REGISTRY
    text = reg.read_text(encoding="utf-8").replace('status = "planned"', 'status = "in-release"')
    reg.write_text(text + 'first_release = "v1.0.0"\n', encoding="utf-8")

    report = features_check.check(docs_fixture)
    assert report["findings"][0]["code"] == "copy.feature_input"
    assert "claims-ledger id" in report["findings"][0]["message"]
