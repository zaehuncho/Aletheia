import json
from pathlib import Path
import shutil
import subprocess

import pytest

from tools.unsafe_inventory import BASELINE, growth, inventory, load_baseline, main, unsafe_sites


ROOT = Path(__file__).resolve().parents[1]
PE = Path("rust/aletheia-core/src/pe.rs")
UNPACK = Path("rust/aletheia-core/src/unpack.rs")
HOST_EXECUTION = "executes on this machine, not recommended"


def test_inventory_counts_syntax_and_ignores_comments_and_literals() -> None:
    source = '''// unsafe { }
/* outer unsafe impl Trait for Type {} /* nested */ end */
const TEXT: &str = "escaped quote: \\"unsafe fn fake() {}";
const BYTES: &[u8] = br#"unsafe extern {}"#;
const RAW: &str = r##"unsafe { r#" /* "##;
const C_TEXT: &CStr = cr#"unsafe impl Trait for Type {}"#;
const QUOTE: u8 = b'\\'';
fn real<'a>() { unsafe /* ignored */ { run(); } }
unsafe
impl Trait for Type {}
pub async unsafe fn first() {}
pub unsafe extern "system" fn second() {}
unsafe extern "C" { fn ffi(); }
unsafe extern { fn default_abi(); }
'''
    assert unsafe_sites(source) == {
        "blocks": [8],
        "functions": [11, 12],
        "impls": [9],
        "externs": [13, 14],
    }


@pytest.fixture
def scratch_checkout(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> Path:
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    (tmp_path / BASELINE.parent).mkdir()
    (tmp_path / PE.parent).mkdir(parents=True)
    for relative in (PE, UNPACK):
        shutil.copyfile(ROOT / relative, tmp_path / relative)
    assert main(["--write-baseline"], root=tmp_path) == 0
    capsys.readouterr()
    return tmp_path


@pytest.mark.parametrize(
    ("relative", "added", "kind"),
    [
        (PE, "fn example() { unsafe { example_unchecked(); } }", "blocks"),
        (UNPACK, "unsafe fn example() {}", "functions"),
        (PE.parent / "new_file.rs", "unsafe impl Example for NewType {}", "impls"),
    ],
)
def test_growth_is_reported_without_rewriting_baseline(
    scratch_checkout: Path,
    capsys: pytest.CaptureFixture[str],
    relative: Path,
    added: str,
    kind: str,
) -> None:
    baseline = scratch_checkout / BASELINE
    before = baseline.read_bytes()
    with (scratch_checkout / relative).open("a", encoding="utf-8") as handle:
        handle.write(f"\n{added}\n")
    assert main([], root=scratch_checkout) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["outcome"] == "findings"
    [finding] = report["findings"]
    assert finding["code"] == "unsafe.new_site"
    assert finding["path"] == relative.as_posix()
    assert finding["line"] > 0
    assert finding["message"].startswith(f"Unsafe {kind} increased")
    assert baseline.read_bytes() == before


def test_reducing_unsafe_and_adding_safe_source_passes(
    scratch_checkout: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (scratch_checkout / UNPACK).write_text("// previous code removed\n", encoding="utf-8")
    (scratch_checkout / PE.parent / "new_file.rs").write_text("fn safe() {}\n", encoding="utf-8")
    assert main([], root=scratch_checkout) == 0
    assert json.loads(capsys.readouterr().out)["findings"] == []


def test_invalid_baseline_fails_closed(
    scratch_checkout: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (scratch_checkout / BASELINE).write_text("{}", encoding="utf-8")
    assert main([], root=scratch_checkout) == 2
    report = json.loads(capsys.readouterr().out)
    assert report["outcome"] == "error"
    assert report["findings"][0]["code"] == "unsafe.inventory_error"


def test_checkout_inventory_has_no_growth() -> None:
    findings = growth(inventory(ROOT), load_baseline(ROOT))
    assert findings == [], json.dumps(findings, indent=2)


def test_threat_model_covers_analysis_surfaces() -> None:
    model = (ROOT / "docs/threat-model.md").read_text(encoding="utf-8")
    for surface in (
        "Desktop static analysis", "CLI and Python wheel static analysis", "Region emulation",
        "Built-in disposable sandbox", "Analyst-managed VM", "This machine", "Plugins", "Network",
    ):
        assert f"| {surface} |" in model
    assert HOST_EXECUTION in model


@pytest.mark.parametrize("relative", ["SECURITY.md", "docs/responsible-use.md"])
def test_policy_lists_dynamic_execution_choices_in_order(relative: str) -> None:
    policy = (ROOT / relative).read_text(encoding="utf-8")
    choices = ("1. **Built-in disposable sandbox.", "2. **Analyst-managed VM.", "3. **This machine.")
    offsets = [policy.index(choice) for choice in choices]
    assert offsets == sorted(offsets)
    assert HOST_EXECUTION in " ".join(policy.split())


def test_policy_covers_invariants_and_private_reporting() -> None:
    use = (ROOT / "docs/responsible-use.md").read_text(encoding="utf-8")
    invariants = use.split("## Project invariants\n", 1)[1].split("\n## ", 1)[0]
    assert "1. Preserve the original sample file" in invariants
    assert "2. Require explicit analyst action for each transfer" in invariants
    assert "3. Keep binaries carrying third-party runtime stubs" in invariants

    security = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "private vulnerability reporting form" in security
    assert "90-day embargo" in security
    assert "fixed parser vulnerability\ngets a public advisory" in security
