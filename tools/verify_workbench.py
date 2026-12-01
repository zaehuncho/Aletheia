"""Run the workbench quality gates and retain exact commands, outputs, and exits.

No dependency installation, sample execution, deployment, or Git writes occur.
The existing full Python suite includes benign Windows debugger integration
tests and public-symbol-server tests; use --offline-python to omit those groups.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]


def save_report(path: Path, report: dict) -> None:
    path = path.resolve()
    pending = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}.", suffix=".tmp", delete=False,
        ) as stream:
            pending = Path(stream.name)
            json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
        pending.replace(path)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def main() -> int:
    # Windows redirected consoles may default to cp1252 while build tools emit
    # UTF-8 symbols. Diagnostic printing must not obscure an actual test failure.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / "artifacts/workbench-improvements/MODIFIED_RESULTS.json")
    parser.add_argument("--offline-python", action="store_true")
    args = parser.parse_args()
    npm = shutil.which("npm.cmd" if os.name == "nt" else "npm")
    cargo = shutil.which("cargo")
    if not npm or not cargo:
        parser.error("Node/npm and the pinned Rust toolchain must already be installed")
    pytest = [sys.executable, "-m", "pytest", "-q"]
    if args.offline_python:
        for name in ("debugger", "unpack", "antidebug", "behavior", "imports", "pdb", "procdump"):
            pytest.append(f"--ignore=tests/test_{name}.py")
    commands = [
        ("python", ROOT, pytest, 180),
        ("rust-tests", ROOT / "rust", [cargo, "test", "--workspace", "--all-targets", "--locked", "--offline"], 300),
        ("native-build", ROOT / "rust", [cargo, "build", "-p", "aletheia-app", "--locked", "--offline"], 300),
        ("rust-format", ROOT / "rust", [cargo, "fmt", "--all", "--", "--check"], 60),
        ("rust-clippy", ROOT / "rust", [cargo, "clippy", "--workspace", "--all-targets", "--locked", "--offline", "--", "-D", "warnings"], 300),
        ("frontend-tests", ROOT / "rust/aletheia-app", [npm, "test"], 60),
        ("frontend-lint", ROOT / "rust/aletheia-app", [npm, "run", "lint"], 60),
        ("frontend-build", ROOT / "rust/aletheia-app", [npm, "run", "build"], 120),
        ("release-policy", ROOT, [sys.executable, "tools/release_check.py"], 60),
        ("diff-whitespace", ROOT, ["git", "diff", "--check"], 60),
    ]
    records: list[dict] = []
    args.output.parent.mkdir(parents=True, exist_ok=True)
    started = dt.datetime.now(dt.timezone.utc).isoformat()
    for name, cwd, command, timeout in commands:
        before = time.monotonic()
        try:
            result = subprocess.run(command, cwd=cwd, capture_output=True, text=True,
                                    encoding="utf-8", errors="replace", timeout=timeout,
                                    stdin=subprocess.DEVNULL, check=False)
            output, error, code = result.stdout, result.stderr, result.returncode
        except subprocess.TimeoutExpired as exc:
            def decode(value: str | bytes | None) -> str:
                return value.decode("utf-8", "replace") if isinstance(value, bytes) else value or ""
            output = decode(exc.stdout)
            error = decode(exc.stderr) + f"\nTIMEOUT after {timeout}s"
            code = 124
        records.append({"name": name, "cwd": str(cwd), "command": command,
                        "input": "repository tests/source; no stdin", "exit_status": code,
                        "stdout": output, "stderr": error,
                        "elapsed_seconds": round(time.monotonic() - before, 3)})
        print(f"{name}: exit {code}", flush=True)
        if code:
            print((output + error)[-6000:], flush=True)
        try:
            save_report(args.output, {"started_utc": started, "checks": records})
        except OSError as exc:
            print(f"Saving workbench evidence to {args.output} failed ({exc}).", file=sys.stderr)
            return 1
    failed = sum(record["exit_status"] != 0 for record in records)
    print(f"quality gates: {len(records) - failed}/{len(records)} passed")
    print(f"evidence: {args.output.resolve()}")
    return int(failed != 0)


if __name__ == "__main__":
    raise SystemExit(main())
