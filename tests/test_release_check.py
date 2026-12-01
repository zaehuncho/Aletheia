from pathlib import Path
import shutil

import pytest

from tools.release_check import EXPECTED_VERSION, check


ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def policy_tree(tmp_path: Path) -> Path:
    for relative in (
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "pyproject.toml",
        "uv.lock",
        "bindings/python/Cargo.toml",
        "rust/Cargo.toml",
        "rust/Cargo.lock",
        "rust/aletheia-app/package.json",
        "rust/aletheia-app/package-lock.json",
        "rust/aletheia-app/src-tauri/Cargo.toml",
        "rust/aletheia-app/src-tauri/tauri.conf.json",
        "rust/aletheia-app/src-tauri/capabilities/default.json",
        "rust/aletheia-app/src-tauri/src/lib.rs",
        "rust/aletheia-app/src-tauri/build.rs",
        "aletheia/data/msvc-library-fingerprints.json",
        "rust/aletheia-core/data/msvc-library-fingerprints.json",
        "docs/python-engine.md",
        "docs/limits.md",
        "hv/src/driver.c",
        "hv/build.ps1",
        "tools/prepare_release_assets.py",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    ):
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, path)
    (tmp_path / "README.md").write_text("Dynamic analysis is not a sandbox.\n", encoding="utf-8")
    return tmp_path


@pytest.mark.parametrize(
    ("extension", "definition"),
    [
        ("yml", "    steps:\n      - uses: example/action@v2\n"),
        ("yaml", "    steps:\n      - 'uses': \"example/action@v2\" # reference\n"),
        ("yml", "    steps: [{uses: example/action@v2}]\n"),
    ],
)
def test_checks_pins_in_every_workflow(policy_tree: Path, extension: str, definition: str) -> None:
    baseline = check(policy_tree, ["README.md"])
    workflow = policy_tree / ".github/workflows" / f"docs.{extension}"
    workflow.write_text("jobs:\n  docs:\n" + definition, encoding="utf-8")
    added = set(check(policy_tree, ["README.md"])) - set(baseline)
    assert len(added) == 1
    [error] = added
    assert f".github/workflows/docs.{extension}:" in error
    assert "GitHub Action is not pinned to a commit: example/action@v2" in error

    sha = "aBc0123456" * 4
    workflow.write_text(
        "jobs:\n  docs:\n" + definition.replace("example/action@v2", f"example/action@{sha}"),
        encoding="utf-8",
    )
    assert check(policy_tree, ["README.md"]) == baseline
    workflow.write_text(
        "jobs:\n  docs:\n"
        "    steps:\n"
        "      - run: |\n"
        "          uses: this-text-is-inside-the-script\n"
        "      - uses: \"example/action@" + sha + "\"\n",
        encoding="utf-8",
    )
    assert check(policy_tree, ["README.md"]) == baseline


@pytest.mark.parametrize(
    "link",
    [
        "E:/fixture/report.json",
        "<E:/fixture data/report.json>",
        r"E:\fixture\report.json",
        "file:///E:/fixture/report.json",
        "<FILE:///E:/fixture%20data/report.json>",
    ],
)
def test_rejects_local_file_links_except_checkpoint_evidence(policy_tree: Path, link: str) -> None:
    baseline = check(policy_tree, ["README.md"])
    title = "Dynamic analysis is not a sandbox.\n"
    entry = f"[report]({link})\n"
    readme = policy_tree / "README.md"
    readme.write_text(title + entry, encoding="utf-8")
    added = set(check(policy_tree, ["README.md"])) - set(baseline)
    assert len(added) == 1
    [error] = added
    assert error.startswith("machine-local link in README.md: ")

    readme.write_text(title, encoding="utf-8")
    checklist = "docs/implementation-checklist.md"
    (policy_tree / checklist).write_text(entry, encoding="utf-8")
    assert check(policy_tree, ["README.md", checklist]) == baseline
    mirror = "docs/implementation-checklist-copy.md"
    (policy_tree / mirror).write_text(entry, encoding="utf-8")
    assert any(f"machine-local link in {mirror}:" in row for row in check(policy_tree, [mirror]))


def test_checks_only_tracked_markdown(policy_tree: Path) -> None:
    baseline = check(policy_tree, ["README.md"])
    draft = "docs/draft é space.md"
    (policy_tree / draft).write_text("[missing](missing.md)\n", encoding="utf-8")
    assert check(policy_tree, iter(["README.md"])) == baseline
    assert check(policy_tree, iter(["README.md", draft])) == baseline + [
        f"broken local link in {draft}: missing.md"
    ]
    (policy_tree / "docs/review (phase 2).md").touch()
    (policy_tree / draft).write_text(
        "[blank]()\n[title](<review (phase 2).md> \"Title\")\n",
        encoding="utf-8",
    )
    assert check(policy_tree, ["README.md", draft]) == baseline


def test_reference_links_use_the_same_machine_local_policy(policy_tree: Path) -> None:
    baseline = check(policy_tree, ["README.md"])
    readme = policy_tree / "README.md"
    readme.write_text(
        "Dynamic analysis is not a sandbox.\n\n"
        "See the [report][local log].\n\n"
        '[local log]: <file:///E:/local%20log.txt> "Fixture output"\n',
        encoding="utf-8",
    )
    assert check(policy_tree, ["README.md"]) == baseline + [
        "machine-local link in README.md: file:///E:/local%20log.txt"
    ]


def test_checks_python_bindings_version(policy_tree: Path) -> None:
    baseline = check(policy_tree, ["README.md"])
    path = policy_tree / "bindings/python/Cargo.toml"
    content = path.read_text(encoding="utf-8")
    assert f'version = "{EXPECTED_VERSION}"' in content
    path.write_text(content.replace(f'version = "{EXPECTED_VERSION}"', 'version = "9.8.7"', 1), encoding="utf-8")
    assert set(check(policy_tree, ["README.md"])) - set(baseline) == {
        "bindings/python/Cargo.toml has version 9.8.7"
    }
    path.unlink()
    assert "missing required file: bindings/python/Cargo.toml" in check(policy_tree, ["README.md"])
