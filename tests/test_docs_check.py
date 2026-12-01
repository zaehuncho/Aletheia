import json
import sys

import pytest

from tools import docs_check


@pytest.fixture
def setup_book(tmp_path):
    root = tmp_path / "repository"
    book = root / "docs/site"
    (book / "src").mkdir(parents=True)
    (root / "switch.c").write_text("void fixture(void) {}\n", encoding="utf-8")
    (book / "fixtures.toml").write_text(
        '[fixtures.switch]\nrecipe = "msvc-x64-dll"\nsource = "switch.c"\n',
        encoding="utf-8",
    )
    script = tmp_path / "fake_cli.py"
    return root, book, script, (sys.executable, str(script))


def write_example(book, body, marker="id=switch fixture=switch"):
    (book / "src/tutorial.md").write_text(
        f"# Tutorial\n<!-- check: {marker} -->\n```text\n{body}\n```\n",
        encoding="utf-8",
    )


@pytest.fixture
def fake_fixture(monkeypatch):
    def build(recipe, root, scratch):
        assert recipe["source"] == "switch.c"
        assert (root / recipe["source"]).is_file()
        fixture = scratch / "fixture with spaces.dll"
        fixture.write_bytes(b"data for a fake CLI")
        return fixture

    monkeypatch.setattr(docs_check, "build_fixture", build)


def test_verified_commands_and_ordered_stdout(setup_book, fake_fixture):
    root, book, script, cli = setup_book
    script.write_text(
        "from pathlib import Path\n"
        "import sys\n"
        "assert len(sys.argv) == 4\n"
        "assert Path(sys.argv[1]).read_bytes() == b'data for a fake CLI'\n"
        "assert Path(sys.argv[2]) == Path.cwd() / 'trace log'\n"
        "print('fixture', sys.argv[1])\n"
        "print('extra output')\n"
        "print('duration 12.25 ms')\n"
        "print(sys.argv[3])\n",
        encoding="utf-8",
    )
    write_example(
        book,
        'PS> aletheia "<FIXTURE>" "<TMP>/trace log" first\n'
        'fixture <FIXTURE>\nduration <MS> ms\nfirst\n'
        '$ aletheia "<FIXTURE>" "<TMP>/trace log" second\nsecond',
    )

    assert docs_check.check(book, root, cli) == [docs_check.Result("switch", "passed")]


def test_output_drift_includes_missing_ordered_line(setup_book, fake_fixture):
    root, book, script, cli = setup_book
    script.write_text("print('second')\nprint('first')\n", encoding="utf-8")
    write_example(book, "PS> aletheia <FIXTURE>\nfirst\nsecond")

    assert docs_check.check(book, root, cli) == [
        docs_check.Result("switch", "failed", "output drift: missing expected line 'second'"),
    ]


def test_unavailable_toolchain_skips_fixture(setup_book, monkeypatch):
    root, book, _, cli = setup_book
    monkeypatch.setattr(docs_check, "discover_msvc", lambda: None)
    write_example(book, "PS> aletheia <FIXTURE>\nresult")

    assert docs_check.check(book, root, cli) == [
        docs_check.Result("switch", "skipped", "docs.fixture_unavailable"),
    ]


@pytest.mark.parametrize("allow_sandbox,available,expected", [
    (False, False, "skipped"),
    (False, True, "skipped"),
    (True, False, "skipped"),
    (True, True, "passed"),
])
def test_sandbox_example_requires_flag_and_host_support(setup_book, monkeypatch,
                                                        allow_sandbox, available, expected):
    root, book, script, cli = setup_book
    monkeypatch.setattr(docs_check, "sandbox_available", lambda: available)
    receipt = root / "cli-ran"
    script.write_text(
        f"from pathlib import Path\nPath({json.dumps(str(receipt))}).touch()\n",
        encoding="utf-8",
    )
    write_example(book, "PS> aletheia --fixture-only", "skip reason=needs-sandbox id=guest")

    results = docs_check.check(book, root, cli, allow_sandbox)
    detail = "docs.needs_sandbox" if expected == "skipped" else ""
    assert results == [docs_check.Result("guest", expected, detail)]
    assert receipt.exists() == (expected == "passed")


def test_ghidra_example_is_left_to_external_job(setup_book):
    root, book, _, cli = setup_book
    write_example(book, "PS> python compare.py", "skip reason=needs-ghidra id=compare")

    assert docs_check.check(book, root, cli, allow_sandbox=True) == [
        docs_check.Result("compare", "skipped", "docs.needs_ghidra"),
    ]


def test_check_cannot_select_a_different_program(setup_book):
    root, book, _, cli = setup_book
    write_example(book, "PS> python fake_cli.py")

    assert docs_check.check(book, root, cli) == [
        docs_check.Result("switch", "failed", "src/tutorial.md:2: only aletheia commands can run"),
    ]


def test_tool_exit_code_fails_example(setup_book, fake_fixture):
    root, book, script, cli = setup_book
    script.write_text("import sys\nsys.exit('invalid fixture')\n", encoding="utf-8")
    write_example(book, "PS> aletheia <FIXTURE>")

    assert docs_check.check(book, root, cli) == [
        docs_check.Result("switch", "failed", "CLI exited 1: invalid fixture"),
    ]
