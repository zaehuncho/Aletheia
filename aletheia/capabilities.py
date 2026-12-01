"""Optional capa analysis of a pinned local Windows PE."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import TYPE_CHECKING

from .pe import PEInfo, parse_headers

if TYPE_CHECKING:
    from capa.features.freeze import Address
    from capa.render.result_document import Match

CAPA_VERSION = "10.0.0"
SCHEMA_VERSION = 1
MAX_SAMPLE_BYTES = 128 * 1024 * 1024
MAX_MAPPED_IMAGE_BYTES = 512 * 1024 * 1024
MAX_RULE_FILES = 128
MAX_RULE_BYTES = 256 * 1024
MAX_TOTAL_RULE_BYTES = 2 * 1024 * 1024
MAX_FUNCTION_MATCHES = 256
MAX_EVIDENCE_PER_MATCH = 64
MAX_MATCH_JSON_BYTES = 7 * 1024 * 1024
SCAN_TIMEOUT_SECONDS = 90


class CapabilityError(ValueError):
    """A capability scan could not be completed."""


@dataclass(frozen=True)
class _PinnedSample:
    raw: bytes

    def read_bytes(self) -> bytes:
        return self.raw


def _read_bounded(path: Path, maximum: int) -> bytes:
    with path.open("rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise CapabilityError(f"{path.name} must be a regular file of at most {maximum} bytes.")
        data = handle.read(maximum + 1)
    if len(data) > maximum:
        raise CapabilityError(f"{path.name} exceeds {maximum} bytes.")
    return data


def _file_offset(pe: PEInfo, byte_count: int, rva: int) -> int | None:
    if not 0 <= rva < pe.size_of_image:
        return None
    sections = [section for section in pe.sections if section.contains_rva(rva)]
    if rva < pe.size_of_headers:
        return rva if not sections and rva < byte_count else None
    if len(sections) != 1:
        return None
    section = sections[0]
    delta = rva - section.vaddr
    if not section.raw_ptr or delta >= section.raw_size:
        return None
    offset = section.raw_ptr + delta
    if not pe.size_of_headers <= offset < byte_count:
        return None
    if any(other is not section and other.raw_ptr <= offset < other.raw_ptr + other.raw_size
           for other in pe.sections):
        return None
    return offset


def _location(address: Address, pe: PEInfo, byte_count: int) -> dict:
    kind, value = address.type.value, address.value
    result = {"kind": kind}
    if not isinstance(value, int):
        return result
    result["address"] = f"{value:#x}"
    if kind == "file" and 0 <= value < byte_count:
        result["file_offset"] = value
    elif kind in ("absolute", "relative"):
        rva = value - pe.image_base if kind == "absolute" else value
        if (offset := _file_offset(pe, byte_count, rva)) is not None:
            result.update(rva=rva, file_offset=offset)
    return result


def _evidence(match: Match, pe: PEInfo, byte_count: int) -> tuple[list[dict], int]:
    from capa.render.result_document import FeatureNode, RangeStatement, StatementNode

    rows = []
    total = 0
    pending = [match]
    while pending:
        current = pending.pop()
        if not current.success:
            continue
        pending.extend(reversed(current.children))
        node = current.node
        if isinstance(node, FeatureNode):
            feature = node.feature.to_capa()
        elif isinstance(node, StatementNode) and isinstance(node.statement, RangeStatement):
            feature = node.statement.child.to_capa()
        else:
            continue
        addresses = sorted(current.locations, key=lambda item: (item.type.value, repr(item.value)))
        for address in addresses or [None]:
            total += 1
            if len(rows) < MAX_EVIDENCE_PER_MATCH:
                rows.append({
                    "feature": feature.get_name_str(),
                    "value": feature.get_value_str()[:256],
                    "location": _location(address, pe, byte_count) if address is not None else {"kind": "no address"},
                })
    return rows, total


def scan_capabilities(sample: Path, rule_paths: list[Path]) -> dict:
    """Evaluate selected capa YAML rules against one immutable byte snapshot."""
    if not 1 <= len(rule_paths) <= MAX_RULE_FILES:
        raise CapabilityError(f"Select between one and {MAX_RULE_FILES} capa rule files.")
    try:
        installed = version("flare-capa")
    except PackageNotFoundError as exc:
        raise CapabilityError(f"Install flare-capa=={CAPA_VERSION} for capability scans.") from exc
    if installed != CAPA_VERSION:
        raise CapabilityError(f"Capability scans require flare-capa=={CAPA_VERSION}, found {installed}.")

    from capa.capabilities.static import find_static_capabilities
    from capa.features.common import FORMAT_PE
    from capa.features.extractors.viv.extractor import VivisectFeatureExtractor
    from capa.features.freeze import Address
    from capa.render.result_document import Match
    from capa.rules import Rule, RuleSet, Scope
    from vivisect import VivWorkspace

    raw = _read_bounded(sample, MAX_SAMPLE_BYTES)
    pe = parse_headers(raw)
    if not pe.ok or pe.machine not in (0x014C, 0x8664) or pe.is_dotnet:
        raise CapabilityError("Capability analysis requires a native x86 or x64 Windows PE.")
    if max(pe.size_of_image, sum(max(s.vsize, s.raw_size) for s in pe.sections)) > MAX_MAPPED_IMAGE_BYTES:
        raise CapabilityError("PE mappings exceed the capability-analysis image limit.")
    sha256 = hashlib.sha256(raw).hexdigest()
    rules = []
    origins = {}
    remaining = MAX_TOTAL_RULE_BYTES
    for path in rule_paths:
        source = _read_bounded(path, min(MAX_RULE_BYTES, remaining))
        remaining -= len(source)
        try:
            rule = Rule.from_yaml(source.decode("utf-8-sig"))
        except (ValueError, UnicodeError) as exc:
            raise CapabilityError(f"{path.name}: {exc}") from exc
        if rule.name in origins:
            raise CapabilityError(f"Duplicate capa rule name: {rule.name}")
        if not isinstance(rule.meta.get("namespace", ""), str) or any(
            not isinstance(rule.meta.get(key, []), list)
            or not all(isinstance(tag, str) for tag in rule.meta.get(key, []))
            for key in ("att&ck", "mbc")
        ):
            raise CapabilityError(f"{path.name}: invalid capa namespace or ATT&CK/MBC tags.")
        origins[rule.name] = {"file": path.name, "sha256": hashlib.sha256(source).hexdigest()}
        rules.append(rule)
    ruleset = RuleSet(rules)
    selected = [rule for rule in rules if rule.scopes.static == Scope.FUNCTION]
    warnings = []
    if not selected:
        warnings.append("The selected rule files contain no static function-scope rules.")

    # The PE reader and capa's path-style byte reader share the same raw buffer.
    workspace = VivWorkspace()
    workspace.verbose = False
    config = workspace.config.getSubConfig("viv").getSubConfig("parsers").getSubConfig("pe")
    config["loadresources"] = True
    config["nx"] = True
    with io.BytesIO(raw) as pinned:
        workspace.loadFromFd(pinned, fmtname=FORMAT_PE)
        workspace.analyze()
        extractor = VivisectFeatureExtractor(workspace, _PinnedSample(raw), "windows")
        if extractor.get_sample_hashes().sha256 != sha256:
            raise CapabilityError("capa opened different sample bytes.")
        findings = find_static_capabilities(ruleset, extractor, disable_progress=True)

    function_count = len(findings.feature_counts.functions)
    total_matches = sum(len(findings.matches.get(rule.name, ())) for rule in selected)
    matches = []
    remaining_json = MAX_MATCH_JSON_BYTES
    for rule in sorted(selected, key=lambda item: item.name):
        for address, match in sorted(findings.matches.get(rule.name, ()), key=lambda item: int(item[0])):
            if len(matches) == MAX_FUNCTION_MATCHES:
                break
            proof = Match.from_capa(ruleset, findings.matches, match)
            evidence, evidence_count = _evidence(proof, pe, len(raw))
            record = {
                "rule": rule.name,
                "namespace": rule.meta.get("namespace", ""),
                "attack": rule.meta.get("att&ck", []),
                "mbc": rule.meta.get("mbc", []),
                "rule_source": origins[rule.name],
                "function": _location(Address.from_capa(address), pe, len(raw)),
                "evidence": evidence,
                "evidence_count": evidence_count,
            }
            remaining_json -= len(json.dumps(record, ensure_ascii=True, separators=(",", ":"))) + 1
            if remaining_json < 0:
                break
            matches.append(record)
        if len(matches) == MAX_FUNCTION_MATCHES or remaining_json < 0:
            break
    if function_count == 0:
        warnings.append("The backend recovered no functions from the pinned PE.")
    return {
        "schema_version": SCHEMA_VERSION,
        "sample": {"file": sample.name, "sha256": sha256, "byte_length": len(raw), "machine": pe.machine},
        "coverage": {
            "engine": "capa/vivisect",
            "engine_version": installed,
            "scope": "discovered_static_functions",
            "rules_supplied": len(rules),
            "function_rules": len(selected),
            "functions_analyzed": function_count,
            "static_matches": total_matches,
        },
        "matches": matches,
        "warnings": warnings,
    }


def main() -> int:
    arguments = sys.argv[1:]
    in_worker = arguments[:1] == ["--internal-evaluate"]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("--rule", action="append", type=Path, required=True, help="Local capa YAML file. Repeat for dependencies.")
    args = parser.parse_args(arguments[1:] if in_worker else arguments)
    if not in_worker:
        command = [sys.executable, "-m", "aletheia.capabilities", "--internal-evaluate", *arguments]
        try:
            return subprocess.run(command, timeout=SCAN_TIMEOUT_SECONDS, check=False).returncode
        except subprocess.TimeoutExpired:
            print(f"Capability analysis exceeded {SCAN_TIMEOUT_SECONDS} seconds.", file=sys.stderr)
            return 1
    try:
        report = scan_capabilities(args.sample, args.rule)
    except Exception as exc:
        print(str(exc), file=sys.stderr)
        return 1
    print(json.dumps(report, ensure_ascii=True, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
