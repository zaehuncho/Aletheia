"""Compare source links and rendered gotos at one exact function entry."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import subprocess
import tempfile
import time
from pathlib import Path

from aletheia.pe import PEHeadersInfo, parse_headers


SOURCE_TOKENS = re.compile(
    r"//[^\r\n]*|/\*[\s\S]*?(?:\*/|\Z)|"
    r'''"(?:[^"\\]|\\[\s\S])*(?:"|\\?\Z)|'''
    r"'(?:[^'\\]|\\[\s\S])*(?:'|\\?\Z)|"
    r"(?P<goto>\bgoto\b)"
)


def rendered_gotos(source: str) -> int:
    return sum(token.lastgroup == "goto" for token in SOURCE_TOKENS.finditer(source))


def read_bounded(path: Path, limit: int) -> bytes:
    if not path.is_file():
        raise ValueError(f"Expected a regular file at {path}")
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{path} exceeds the {limit}-byte limit")
    return data


def source_anchors(report: dict, address_field: str, base: int) -> set[int]:
    source = report["source"]
    if not isinstance(source, str) or not source.strip():
        raise ValueError("A decompilation report has no source")
    line_count = len(source.splitlines())
    anchors = set()
    seen_lines = set()
    for location in report["source_locations"]:
        line, address = location["line"], location[address_field]
        if (type(line) is not int or not 1 <= line <= line_count or line in seen_lines
                or type(address) is not int or not 0 < address - base <= 0xffffffff):
            raise ValueError("A decompilation report contains an invalid source location")
        seen_lines.add(line)
        anchors.add(address - base)
    return anchors


def executable_file_byte(pe: PEHeadersInfo, rva: int) -> bool:
    owners = [section for section in pe.sections if section.contains_rva(rva)]
    if len(owners) != 1:
        return False
    section = owners[0]
    delta = rva - section.vaddr
    return (section.executable and section.raw_ptr > 0 and delta < section.raw_size
            and section.raw_ptr + delta < pe.size)


def seh_source_anchors(disassembly: dict, pe: PEHeadersInfo) -> set[int]:
    anchors = set()
    for scope in (disassembly.get("seh") or {}).get("scopes", []):
        rvas = [scope["begin_rva"]]
        action = scope["action"]
        if action["kind"] == "except":
            rvas.extend((action.get("filter_rva"), action["landing_rva"]))
        elif action["kind"] == "finally":
            rvas.append(action["funclet_rva"])
        anchors.update(rva for rva in rvas if type(rva) is int and 0 < rva <= 0xffffffff
                       and executable_file_byte(pe, rva))
    return anchors


def compare(sample: Path, backend_report: Path, native_cli: Path, count: int,
            ghidra_wall_ms: float | None = None) -> dict:
    if not 1 <= count <= 10_000:
        raise ValueError("Instruction count must be between 1 and 10000")
    if ghidra_wall_ms is not None and (not math.isfinite(ghidra_wall_ms) or ghidra_wall_ms < 0):
        raise ValueError("Ghidra wall time must be finite and nonnegative")
    backend = json.loads(read_bounded(backend_report, 2 * 1024 * 1024))
    if (backend["format"], backend["schema_version"], backend["backend"]) != (
        "aletheia-backend-decompilation", 1, "ghidra",
    ):
        raise ValueError("Expected a version 1 Ghidra decompilation report")
    raw = read_bounded(sample, 128 * 1024 * 1024)
    sample_hash = hashlib.sha256(raw).hexdigest()
    pe = parse_headers(raw)
    entry_rva = backend["entry_rva"]
    if sample_hash != backend["sample_sha256"] or not pe.ok or pe.machine != backend["pe_machine"]:
        raise ValueError("The Ghidra report does not match the sample SHA-256 and PE machine")
    if pe.machine not in (0x014c, 0x8664) or type(entry_rva) is not int or not 0 < entry_rva <= 0xffffffff:
        raise ValueError("Expected an x86/x64 PE and a nonzero 32-bit function RVA")
    ghidra_anchors = source_anchors(backend, "rva", 0)
    for rva in sorted(ghidra_anchors | {entry_rva}):
        if not executable_file_byte(pe, rva):
            raise ValueError(f"Ghidra RVA {rva:#x} is outside file-backed executable code")

    native_cli = native_cli.resolve(strict=True)
    with native_cli.open("rb") as handle:
        native_cli_hash = hashlib.file_digest(handle, "sha256").hexdigest()
    with tempfile.TemporaryDirectory(prefix="aletheia-compare-") as directory:
        pinned = Path(directory, "input.bin")
        pinned.write_bytes(raw)
        output = Path(directory, "native.json")
        start = time.perf_counter()
        process = subprocess.run(
            [str(native_cli), str(pinned), "--addr", hex(pe.image_base + entry_rva),
             "--count", str(count), "--out", str(output)],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60, check=False,
        )
        native_wall_ms = (time.perf_counter() - start) * 1000
        if process.returncode:
            detail = process.stderr.decode("utf-8", errors="replace").strip()
            raise ValueError(f"Native CLI exited with status {process.returncode}. {detail}")
        native = json.loads(read_bounded(output, 32 * 1024 * 1024))
    if (native["schema_version"] != 1 or native["errors"] or native["pe"]["machine"] != pe.machine
            or native["pe"]["image_base"] != pe.image_base or native["disassembly"]["base_rva"] != entry_rva):
        raise ValueError("Native CLI did not analyze the requested PE function")
    disassembly = native["disassembly"]
    decompiled = native["decompiled"]
    native_anchors = source_anchors(decompiled, "address", pe.image_base)
    decoded = {instruction["address"] - pe.image_base for instruction in disassembly["instructions"]}
    if not native_anchors <= decoded | seh_source_anchors(disassembly, pe):
        raise ValueError("Native source locations include an address outside decoded code and SEH anchors")
    native_gotos = rendered_gotos(decompiled["source"])
    control_flow = decompiled.get("control_flow")
    if control_flow is not None:
        gotos, unresolved = control_flow["gotos"], control_flow["unresolved_transfers"]
        if (type(gotos) is not int or type(unresolved) is not int
                or gotos != native_gotos or unresolved < 0):
            raise ValueError("Native control-flow counts are invalid or disagree with rendered gotos")

    return {
        "schema_version": 1,
        "sample": {"name": sample.name, "sha256": sample_hash, "pe_machine": pe.machine},
        "entry_rva": entry_rva,
        "aletheia": {"cli_sha256": native_cli_hash, "instruction_budget": count, "wall_ms": native_wall_ms,
                     "diagnostics": disassembly["diagnostics"], "warnings": decompiled["warnings"],
                     "instructions": len(decoded), "source_anchor_rvas": sorted(native_anchors),
                     "rendered_gotos": native_gotos, "control_flow": control_flow},
        "ghidra": {"version": backend["backend_version"], "name": backend["name"], "wall_ms": ghidra_wall_ms,
                   "warnings": backend["warnings"], "source_anchor_rvas": sorted(ghidra_anchors),
                   "rendered_gotos": rendered_gotos(backend["source"])},
        "source_links": {"shared_rvas": sorted(native_anchors & ghidra_anchors),
                         "aletheia_only_rvas": sorted(native_anchors - ghidra_anchors),
                         "ghidra_only_rvas": sorted(ghidra_anchors - native_anchors),
                         "ghidra_rvas_outside_native_decode": sorted(ghidra_anchors - decoded)},
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("ghidra_report", type=Path)
    parser.add_argument("--aletheia", required=True, type=Path, help="path to the built native CLI")
    parser.add_argument("--count", type=int, default=1000, help="native instruction budget")
    parser.add_argument("--ghidra-wall-ms", type=float, help="optional time of the run that produced the report")
    args = parser.parse_args()
    try:
        report = compare(args.sample, args.ghidra_report, args.aletheia, args.count, args.ghidra_wall_ms)
    except (OSError, ValueError, TypeError, KeyError, subprocess.TimeoutExpired) as error:
        parser.exit(1, f"Comparison failed. {error}\n")
    print(json.dumps(report, indent=2, ensure_ascii=True))


if __name__ == "__main__":
    main()
