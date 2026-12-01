"""Record and compare two local unsigned Windows desktop builds."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

ROOT = Path(__file__).resolve().parents[1]
RUST = ROOT / "rust"
APP = RUST / "aletheia-app"
BUILD = ["npm.cmd", "run", "tauri", "--", "build", "--no-bundle", "--", "--offline", "--locked"]


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def source_snapshot() -> dict[str, str | None]:
    paths = subprocess.check_output(
        ["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--",
         "rust", "LICENSE", "THIRD_PARTY_NOTICES.md"],
        cwd=ROOT,
    ).decode("utf-8").split("\0")
    return {
        name: sha256(ROOT / name) if (ROOT / name).is_file() else None
        for name in sorted(set(paths) - {""})
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if os.name != "nt" or platform.machine().lower() not in {"amd64", "x86_64"}:
        parser.error("the desktop build check requires Windows x64")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    provenance_path = output / "desktop-build.json"
    checksums_path = output / "SHA256SUMS.txt"
    if provenance_path.exists() or checksums_path.exists():
        parser.error("choose a directory without an existing build record")

    source = source_snapshot()
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    versions = {
        command: subprocess.check_output([command, flag], cwd=RUST, text=True).strip()
        for command, flag in (("rustc", "-vV"), ("cargo", "--version"),
                              ("node", "--version"), ("npm.cmd", "--version"))
    }
    artifacts: dict[str, str] = {}
    for name in ("first", "second"):
        target = output / name
        log_path = output / f"{name}-build.log"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target), CARGO_INCREMENTAL="0")
        print(f"Building {name} desktop executable. Log: {log_path}", flush=True)
        with log_path.open("wb") as log:
            result = subprocess.run(BUILD, cwd=APP, env=env, stdout=log, stderr=subprocess.STDOUT)
        if result.returncode:
            print(f"Build exited with {result.returncode}. See {log_path}.")
            return 1
        artifact = target / "release" / "aletheia-app.exe"
        artifacts[artifact.relative_to(output).as_posix()] = sha256(artifact)
        if source_snapshot() != source:
            print("Desktop source files changed during verification. Run again against a stable checkout.")
            return 1

    match = len(set(artifacts.values())) == 1
    provenance = {
        "schema_version": 1,
        "kind": "local unsigned build record",
        "target": "x86_64-pc-windows-msvc",
        "revision": revision,
        "source_sha256": source,
        "tools": versions,
        "command": BUILD,
        "cargo_incremental": False,
        "artifact_sha256": artifacts,
        "byte_identical": match,
    }
    provenance_path.write_text(json.dumps(provenance, indent=2) + "\n", encoding="utf-8")
    checksums_path.write_text(
        "".join(f"{digest}  {name}\n" for name, digest in artifacts.items()),
        encoding="utf-8", newline="\n",
    )
    print(f"Desktop executable hashes {'match' if match else 'differ'}. Evidence: {provenance_path}")
    return 0 if match else 1


if __name__ == "__main__":
    raise SystemExit(main())
