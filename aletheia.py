#!/usr/bin/env python3
"""Aletheia triage CLI (test-oracle build).

    python aletheia.py <pe-file> [more...]

Static triage is read-only and never runs the sample. This Python package is
now a test oracle: the shipping engines are the Rust ``aletheia-core`` library
(``rust/``) and the ``aletheia`` CLI / Tauri workbench built from it. The
former ``dump-process``, ``ghidra-export``, and ``benchmark`` subcommands were
removed with the dynamic layer and project model they depended on.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from aletheia.detect import analyze  # noqa: E402
from aletheia.pe import parse  # noqa: E402


def _triage(path: str) -> int:
    print(f"\n=== {path} ===")
    pe = parse(path)
    if not pe.ok:
        print(f"  error: {pe.error}")
        return 1
    try:
        raw = Path(path).read_bytes()
    except OSError:
        raw = None
    v = analyze(pe, raw)
    print(f"  {pe.arch} {'DLL' if pe.is_dll else 'EXE'}"
          f"{' [.NET]' if pe.is_dotnet else ''}  |{len(pe.sections)} sections"
          f"  |overall entropy {pe.overall_entropy:.2f}")
    print(f"  imports: {pe.import_func_count} function(s) from "
          f"{len(pe.import_dlls)} DLL(s)")
    for s in pe.sections:
        print(f"    {s.name:<10} {s.flags}  raw={s.raw_size:>8}  "
              f"vsize={s.vsize:>8}  entropy={s.entropy:5.2f}")
    print(f"  VERDICT: {v.summary()}")
    for sig in v.signals:
        print(f"    - {sig}")
    return 0


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        sys.stderr.write("usage: aletheia.py <pe-file> [more...]\n"
                         "(static triage only -- see rust/ for the full engine)\n")
        return 2
    rc = 0
    for path in args:
        rc = _triage(path) or rc
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
