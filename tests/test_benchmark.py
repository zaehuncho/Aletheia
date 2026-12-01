"""Tests for the packer benchmark harness (``tools/benchmark/runner.py``).

These verify the HARNESS -- that it iterates packers, records results, renders
markdown, and degrades cleanly when a real packer is missing. They do NOT
require UPX / MPRESS / any real packer to be installed: the raw baseline is
enough to exercise the static path, and the tier B host-execution tests make
two packers "available" with a ``pack`` that just copies the file.

No test executes anything: ``aletheia.unpack.run_unpack`` is replaced by a
recorder, and ``aletheia.unpack.Debugger`` by a class that refuses to start, so
even a runner that bypassed the recorder could not spawn a debuggee. No test
sets or reads environment variables: CI detection is passed in as ``ci=``, read
from an injected ``environ`` mapping, or checked to receive ``os.environ``
through a recorder that never looks inside it.

The synthetic PE is the same shape used by ``tests/test_project.py`` (three
functions at RVA 0x1000 / 0x1010 / 0x1020) so the benchmark actually has
something to count.
"""
from __future__ import annotations

import json
import os
import shutil
import struct
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("capstone")

import aletheia.unpack as unpack_mod  # noqa: E402
from tools.benchmark import packers as packers_mod  # noqa: E402
from tools.benchmark import runner as runner_mod  # noqa: E402
from tools.benchmark.runner import (  # noqa: E402
    TIER_B_HOST_WARNING,
    UNPACK_MAX_STEPS,
    UNPACK_SKIP_HOSTED_CI,
    UNPACK_SKIP_NOT_ENABLED,
    BenchmarkReport,
    PackerRun,
    benchmark,
    ci_from_environ,
    render_markdown,
    tier_b_policy,
)

# The risk the opt-in warning must name, as written in the T17-P4 package.
RISK_TEXT = "runs each packed variant on this machine; not recommended"
FAKE_OEP = 0x140001000

BASE = 0x140000000

# ---------------------------------------------------------------------------
# synthetic on-disk PE (copied from tests/test_project.py -- test modules do
# not import each other in this repo)
# ---------------------------------------------------------------------------
_TEXT = bytes.fromhex(
    "55" "4889E5" "E807000000" "5D" "C3"      # 0x1000..0x100A: entry
    "9090909090"
    "4883EC28" "E807000000" "4883C428" "C3"   # 0x1010..0x101D: middle
    "9090"
    "55" "4889E5" "5D" "C3")                  # 0x1020..0x1025: leaf


def _make_pe(text: bytes = _TEXT) -> bytes:
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64)
    opt = bytearray(240)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, BASE)
    struct.pack_into("<I", opt, 108, 16)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 240, 0x0022)
    raw0 = 512
    hdr = (b".text\x00\x00\x00" + struct.pack("<IIII", len(text), 0x1000,
           len(text), raw0) + b"\x00" * 12 + struct.pack("<I", 0x60000020))
    head = dos + b"PE\x00\x00" + coff + bytes(opt) + hdr
    return head + b"\x00" * (raw0 - len(head)) + text


@pytest.fixture()
def synth_pe(tmp_path: Path) -> Path:
    p = tmp_path / "synth.exe"
    p.write_bytes(_make_pe())
    return p


# ===========================================================================
# raw-only path: the runner works with no external packers installed
# ===========================================================================
def test_benchmark_raw_only_records_a_sensible_row(synth_pe, tmp_path):
    """The raw baseline runs, gets a verdict, counts functions, and its
    ``unpack_ok`` field is None (raw is never dynamically unpacked)."""
    out_dir = tmp_path / "bench_out"
    report = benchmark(str(synth_pe), packers=[], out_dir=str(out_dir))

    assert isinstance(report, BenchmarkReport)
    assert report.input_path == synth_pe.resolve()
    assert len(report.input_sha256) == 64                # sha-256 hex length
    assert report.generated.endswith("Z")
    # raw only -> exactly one row
    assert len(report.runs) == 1
    raw = report.runs[0]
    assert isinstance(raw, PackerRun)
    assert raw.packer_name == "raw"
    assert raw.pack_error is None
    # the synthetic PE has three functions -- from_pe must have found them
    assert raw.n_functions >= 3
    # raw is never unpacked in the harness, and is not a skipped tier B row
    assert raw.unpack_ok is None
    assert raw.unpack_oep is None
    assert raw.unpack_skipped is None
    assert raw.unpack_host_executed is False
    # pipeline actually ran
    assert raw.aletheia_seconds > 0
    # verdict string is populated (detect.analyze always returns a summary)
    assert raw.aletheia_verdict

    # summary contains the raw row (ratio is trivially ~1.0)
    assert "raw" in report.summary
    assert report.summary["raw"] == pytest.approx(1.0)

    # report files got written
    assert (out_dir / "benchmark_report.json").is_file()
    assert (out_dir / "benchmark_report.md").is_file()


# ===========================================================================
# missing packers degrade cleanly (warnings, no crash)
# ===========================================================================
def test_benchmark_skips_unavailable_packers_with_a_warning(
        synth_pe, tmp_path, monkeypatch):
    """Ask for ``upx`` on a host where UPX may or may not be installed. If it
    isn't, the row is skipped and a warning is recorded -- the benchmark still
    finishes with the raw baseline. If it IS installed we cannot assert the
    packed row's numbers, so we only check that the harness didn't crash."""
    # Force UPX to look unavailable, no matter what the host has installed.
    monkeypatch.setattr(packers_mod.UpxPacker, "available", lambda self: False)
    # Themida-demo is ALWAYS unavailable (it's the deliberately-disabled adapter).
    report = benchmark(str(synth_pe), packers=["upx", "themida-demo"],
                       out_dir=None)
    # Only the raw baseline should appear in runs; both packers get warnings.
    assert [r.packer_name for r in report.runs] == ["raw"]
    joined = " | ".join(report.warnings)
    assert "upx" in joined and "themida-demo" in joined
    assert all("skipped" in w for w in report.warnings)


# ===========================================================================
# render_markdown emits the expected columns
# ===========================================================================
def test_render_markdown_has_the_expected_columns(synth_pe):
    """The rendered table headers must contain each documented column so the
    README can reliably paste this in."""
    report = benchmark(str(synth_pe), packers=[])
    md = render_markdown(report)
    # header line
    assert "| Packer" in md and "| Verdict" in md and "| Fns" in md
    assert "| Imports" in md and "| Decomp bytes" in md
    assert "| Unpack" in md and "| Wall" in md
    # the raw baseline row is present
    assert "| raw" in md
    # recovery-ratio callout is present
    assert "Recovery ratio" in md
    # honest-limitation callout at the bottom
    assert "not a semantic score" in md


# ===========================================================================
# unknown packer name is loud, not silent
# ===========================================================================
def test_unknown_packer_name_raises(synth_pe):
    with pytest.raises(KeyError):
        benchmark(str(synth_pe), packers=["not-a-real-packer"])


# ===========================================================================
# tier B host execution: off by default, warned opt-in, ignored on CI
# ===========================================================================
class _RefuseDebugger:
    """Stands in for ``aletheia.unpack.Debugger``: starting a debuggee from a
    test is never allowed."""

    def __init__(self, *args, **kwargs):
        raise RuntimeError("test attempted to start a real debuggee")


def _copy_pack(self, input_path, output_path):
    shutil.copyfile(str(input_path), str(output_path))
    return True, ""


@pytest.fixture()
def fake_tier_b(monkeypatch, capsys):
    """Make ``upx`` and ``mpress`` available with a ``pack`` that copies the
    input, and replace ``run_unpack`` with a recorder. Returns the call log:
    one dict per call with the command, keyword arguments, and the stderr
    written before that call."""
    for cls in (packers_mod.UpxPacker, packers_mod.MpressPacker):
        monkeypatch.setattr(cls, "available", lambda self: True)
        monkeypatch.setattr(cls, "pack", _copy_pack)
    monkeypatch.setattr(unpack_mod, "Debugger", _RefuseDebugger)
    calls = []

    def _record_run_unpack(command, dump_payload=False,
                           terminate_on_detect=True, max_steps=None):
        calls.append({
            "command": command,
            "dump_payload": dump_payload,
            "terminate_on_detect": terminate_on_detect,
            "max_steps": max_steps,
            "stderr_before": capsys.readouterr().err,
        })
        return unpack_mod.UnpackResult(detected=True, oep=FAKE_OEP,
                                       main_base=BASE)

    monkeypatch.setattr(unpack_mod, "run_unpack", _record_run_unpack)
    return calls


def _packed_rows(report):
    return [r for r in report.runs if r.packer_name != "raw"]


def test_tier_b_policy_only_opt_in_off_ci_executes():
    """All four ``(opt_in, ci)`` pairs: only ``(True, False)`` runs, and only
    that decision carries the warning."""
    run = tier_b_policy(True, False)
    assert run.execute is True
    assert run.skip_reason is None
    assert run.warning == TIER_B_HOST_WARNING
    assert RISK_TEXT in run.warning

    for opt_in, ci, reason in ((False, False, UNPACK_SKIP_NOT_ENABLED),
                               (False, True, UNPACK_SKIP_NOT_ENABLED),
                               (True, True, UNPACK_SKIP_HOSTED_CI)):
        d = tier_b_policy(opt_in, ci)
        assert d.execute is False, (opt_in, ci)
        assert d.skip_reason == reason, (opt_in, ci)
        assert d.warning is None, (opt_in, ci)
    assert UNPACK_SKIP_NOT_ENABLED == "tier B host execution not enabled"
    assert UNPACK_SKIP_HOSTED_CI == "hosted CI does not execute tier B"


def test_ci_from_environ_reads_a_mapping_not_the_process_environment():
    assert ci_from_environ({}) is False
    assert ci_from_environ({"CI": "true"}) is True
    assert ci_from_environ({"CI": "True"}) is True
    assert ci_from_environ({"CI": "1"}) is True
    assert ci_from_environ({"CI": "woodpecker"}) is True   # unusual -> skip
    for not_ci in ("", "0", "false", "FALSE", " no ", "off"):
        assert ci_from_environ({"CI": not_ci}) is False, not_ci
    assert ci_from_environ({"GITHUB_ACTIONS": "true"}) is False


def test_default_run_never_executes_packed_variants(
        synth_pe, tmp_path, fake_tier_b, capsys):
    """With no opt-in, packed variants are analyzed statically only: no
    ``run_unpack`` call, and each packed row records the skip."""
    out_dir = tmp_path / "bench_default"
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       out_dir=str(out_dir))

    assert fake_tier_b == []
    assert [r.packer_name for r in report.runs] == ["raw", "mpress", "upx"]
    for r in _packed_rows(report):
        assert r.pack_error is None
        assert r.unpack_ok is None
        assert r.unpack_oep is None
        assert r.unpack_skipped == UNPACK_SKIP_NOT_ENABLED
        assert r.unpack_host_executed is False
        # still analyzed statically: same content as raw
        assert r.n_functions >= 3
        assert r.aletheia_verdict
    assert not any(RISK_TEXT in w for w in report.warnings)
    assert RISK_TEXT not in capsys.readouterr().err

    md = render_markdown(report)
    table = {line.split("|")[1].strip(): [c.strip() for c in line.split("|")]
             for line in md.splitlines() if line.startswith("| ")}
    assert table["upx"][6] == "skip" and table["mpress"][6] == "skip"
    assert table["raw"][6] == "-"
    assert f"- `upx`: {UNPACK_SKIP_NOT_ENABLED}" in md
    assert "Host execution:" not in md

    # JSON: unpack_ok is null, the skip is recorded, and the character count
    # is reported under the new key with the old key kept as an alias.
    data = json.loads((out_dir / "benchmark_report.json").read_text("utf-8"))
    rows = {row["packer_name"]: row for row in data["runs"]}
    for name in ("upx", "mpress"):
        assert "unpack_ok" in rows[name] and rows[name]["unpack_ok"] is None
        assert rows[name]["unpack_skipped"] == UNPACK_SKIP_NOT_ENABLED
        assert rows[name]["unpack_host_executed"] is False
    assert rows["raw"]["unpack_skipped"] is None
    assert rows["raw"]["n_decompiled_chars"] > 0
    for row in rows.values():
        assert row["n_decompiled_bytes"] == row["n_decompiled_chars"]


def test_opt_in_off_ci_runs_each_packed_variant_once_with_one_warning(
        synth_pe, tmp_path, fake_tier_b, capsys):
    """``tier_b_on_host=True, ci=False``: one warning naming the risk is
    printed before the first unpack, ``run_unpack`` runs once per packed
    variant (never for raw), and each row records the host execution."""
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       out_dir=str(tmp_path / "bench_opt_in"),
                       tier_b_on_host=True, ci=False)

    rows = _packed_rows(report)
    assert [r.packer_name for r in rows] == ["mpress", "upx"]
    assert [c["command"] for c in fake_tier_b] == [
        f'"{r.packed_path}"' for r in rows]
    assert str(report.runs[0].packed_path) not in " ".join(
        c["command"] for c in fake_tier_b)
    for c in fake_tier_b:
        assert c["max_steps"] == UNPACK_MAX_STEPS
        assert c["dump_payload"] is False
        assert c["terminate_on_detect"] is True

    # the warning reached stderr before the first unpack, and only once
    assert RISK_TEXT in fake_tier_b[0]["stderr_before"]
    later = "".join(c["stderr_before"] for c in fake_tier_b[1:])
    assert RISK_TEXT not in later + capsys.readouterr().err
    assert report.warnings.count(TIER_B_HOST_WARNING) == 1

    for r in rows:
        assert r.unpack_host_executed is True
        assert r.unpack_skipped is None
        assert r.unpack_ok is True
        assert r.unpack_oep == FAKE_OEP
    assert report.runs[0].unpack_host_executed is False

    md = render_markdown(report)
    assert "Host execution:** `mpress`, `upx` ran on this machine" in md
    assert RISK_TEXT in md


def test_opt_in_is_ignored_on_ci(synth_pe, fake_tier_b, capsys):
    """``tier_b_on_host=True, ci=True``: nothing runs, the skip names hosted
    CI, and no host-execution warning is printed."""
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       tier_b_on_host=True, ci=True)

    assert fake_tier_b == []
    for r in _packed_rows(report):
        assert r.unpack_ok is None
        assert r.unpack_skipped == UNPACK_SKIP_HOSTED_CI
        assert r.unpack_host_executed is False
    assert RISK_TEXT not in capsys.readouterr().err
    assert TIER_B_HOST_WARNING not in report.warnings
    assert any("ignored" in w and UNPACK_SKIP_HOSTED_CI in w
               for w in report.warnings)


def _assert_opt_in_outcome(report, calls, blocked):
    """The two packed rows either ran once each (``blocked=False``) or were
    skipped because hosted CI does not execute tier B."""
    rows = _packed_rows(report)
    assert len(calls) == (0 if blocked else 2)
    expected_skip = UNPACK_SKIP_HOSTED_CI if blocked else None
    assert [r.unpack_skipped for r in rows] == [expected_skip] * 2
    assert [r.unpack_host_executed for r in rows] == [not blocked] * 2
    assert (TIER_B_HOST_WARNING in report.warnings) is (not blocked)


# Values of ``CI`` in an injected environment, and whether they mean CI.
_CI_ENVIRONMENTS = [
    ({"CI": "true"}, True),
    ({"CI": "1"}, True),
    ({"CI": "GitHubActions"}, True),
    ({"CI": "false"}, False),
    ({"CI": "0"}, False),
    ({"CI": ""}, False),
    ({}, False),
    ({"GITHUB_ACTIONS": "true"}, False),
]


@pytest.mark.parametrize("environ, is_ci", _CI_ENVIRONMENTS)
def test_ci_none_reads_ci_from_the_injected_environment(
        synth_pe, fake_tier_b, environ, is_ci):
    """``ci=None`` reads the ``CI`` variable of the ``environ`` mapping given
    to ``benchmark`` (no process environment is set or read): a CI value
    blocks the opt-in, anything else lets each packed variant run once."""
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       decompile=False, tier_b_on_host=True,
                       environ=dict(environ))
    _assert_opt_in_outcome(report, fake_tier_b, blocked=is_ci)


def test_an_explicit_ci_overrides_the_injected_environment(
        synth_pe, fake_tier_b):
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       decompile=False, tier_b_on_host=True, ci=True,
                       environ={})
    _assert_opt_in_outcome(report, fake_tier_b, blocked=True)
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       decompile=False, tier_b_on_host=True, ci=False,
                       environ={"CI": "true"})
    _assert_opt_in_outcome(report, fake_tier_b, blocked=False)


@pytest.mark.parametrize("detected_ci", [True, False])
def test_ci_none_without_a_mapping_reads_the_process_environment(
        synth_pe, fake_tier_b, monkeypatch, detected_ci):
    """With neither ``ci`` nor ``environ``, CI detection is handed
    ``os.environ`` itself, and its answer decides. ``ci_from_environ`` is
    replaced by a recorder, so the process environment is neither read nor
    changed."""
    seen = []

    def _record(environ):
        seen.append(environ)
        return detected_ci

    monkeypatch.setattr(runner_mod, "ci_from_environ", _record)
    report = benchmark(str(synth_pe), packers=["upx", "mpress"],
                       decompile=False, tier_b_on_host=True)
    assert len(seen) == 1 and seen[0] is os.environ
    _assert_opt_in_outcome(report, fake_tier_b, blocked=detected_ci)


@pytest.mark.parametrize("environ, is_ci", _CI_ENVIRONMENTS[:2] + _CI_ENVIRONMENTS[3:5])
def test_cli_reads_ci_from_the_injected_environment(
        synth_pe, fake_tier_b, capsys, environ, is_ci):
    """``aletheia.py benchmark`` reaches ``_main``: ``--tier-b-on-host`` with
    no ``ci`` argument follows ``CI`` in the environment ``_main`` is given."""
    argv = [str(synth_pe), "--tier-b-on-host", "--packers=upx,mpress",
            "--no-decompile"]
    assert runner_mod._main(argv, environ=dict(environ)) == 0
    assert len(fake_tier_b) == (0 if is_ci else 2)
    out = capsys.readouterr().out
    assert ("`upx`: " + UNPACK_SKIP_HOSTED_CI in out) is is_ci


def test_opt_in_must_be_a_real_bool(synth_pe, fake_tier_b):
    with pytest.raises(TypeError):
        benchmark(str(synth_pe), packers=[], tier_b_on_host="false")
    with pytest.raises(TypeError):
        benchmark(str(synth_pe), packers=[], ci="true")
    with pytest.raises(TypeError):
        benchmark(str(synth_pe), packers=[], environ="CI=true")
    assert fake_tier_b == []


def test_cli_flag_maps_to_the_opt_in(monkeypatch, capsys):
    """``_main`` passes ``--tier-b-on-host`` through, leaves ``ci`` to the
    environment detector, and accepts ``--packers=`` for a raw-only run."""
    seen = []

    def _fake_benchmark(input_path, **kwargs):
        seen.append((input_path, kwargs))
        return BenchmarkReport(input_path=Path(input_path),
                               input_sha256="0" * 64,
                               generated="2026-01-01T00:00:00Z")

    monkeypatch.setattr(runner_mod, "benchmark", _fake_benchmark)

    assert runner_mod._main(["in.exe", "--packers", "upx"]) == 0
    assert runner_mod._main(["in.exe", "--tier-b-on-host", "--packers=",
                             "--out=bench"]) == 0
    assert [kw["tier_b_on_host"] for _, kw in seen] == [False, True]
    assert all("ci" not in kw for _, kw in seen)
    # no injected mapping: benchmark falls back to the process environment
    assert all(kw.get("environ") is None for _, kw in seen)
    assert seen[0][1]["packers"] == ["upx"]
    assert seen[1][1]["packers"] == []
    assert seen[1][1]["out_dir"] == "bench"

    # malformed command lines fail with usage errors, not exceptions
    assert runner_mod._main(["in.exe", "--out"]) == 2
    assert runner_mod._main(["in.exe", "--out="]) == 2
    assert runner_mod._main(["in.exe", "--tier-b-on-host=yes"]) == 2
    assert len(seen) == 2
    capsys.readouterr()
    assert runner_mod._main(["--help"]) == 2
    usage = capsys.readouterr().err
    assert "--tier-b-on-host" in usage and "not recommended" in usage
