"""Check explicit Rust unsafe syntax per file against a reviewed baseline.

The scan includes all cfg variants in Git-visible source and skips macro
expansion and ignored build output.
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
from tempfile import NamedTemporaryFile
from typing import Iterator

ROOT = Path(__file__).resolve().parents[1]
BASELINE = Path("tools/unsafe_baseline.json")
FORMAT = "aletheia-unsafe-inventory"
KINDS = ("blocks", "functions", "impls", "externs")
MAX_FILE_BYTES = 4 * 1024 * 1024

# Match the start of strings before identifiers and consume character
# literals before lifetimes. Literals are separate tokens, never Rust code.
IDENTIFIER = r"(?:r#)?[^\W\d]\w*"
TOKEN = re.compile(
    r"(?P<line>//)|(?P<block>/\*)|"
    r'(?P<raw>(?:br|cr|r)(?P<hashes>#{0,255})")|'
    r'(?P<string>[bc]?")|'
    r"(?P<char>b?'(?:[^'\\\r\n]|\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|[^\r\n]))')|"
    rf"(?P<lifetime>'{IDENTIFIER})|(?P<identifier>{IDENTIFIER})|(?P<symbol>\S)"
)
COMMENT_END = re.compile(r"/\*|\*/")
QUOTE_OR_ESCAPE = re.compile(r'\\[\s\S]|"')


@dataclass(frozen=True)
class Token:
    text: str
    line: int


def after_block_comment(source: str, start: int) -> int:
    depth = 1
    for boundary in COMMENT_END.finditer(source, start):
        depth += 1 if boundary[0] == "/*" else -1
        if depth == 0:
            return boundary.end()
    raise ValueError("unterminated block comment")


def after_string(source: str, start: int) -> int:
    for boundary in QUOTE_OR_ESCAPE.finditer(source, start):
        if boundary[0] == '"':
            return boundary.end()
    raise ValueError("unterminated string")


def tokens(source: str) -> Iterator[Token]:
    cursor = 0
    line = 1
    while match := TOKEN.search(source, cursor):
        line += source.count("\n", cursor, match.start())
        cursor = match.end()
        kind = match.lastgroup
        if kind == "line":
            newline = source.find("\n", cursor)
            cursor = len(source) if newline < 0 else newline
            continue
        if kind == "block":
            cursor = after_block_comment(source, cursor)
            line += source.count("\n", match.start(), cursor)
            continue
        if kind == "raw":
            delimiter = '"' + match["hashes"]
            end = source.find(delimiter, cursor)
            if end < 0:
                raise ValueError("unterminated raw string")
            cursor = end + len(delimiter)
        elif kind == "string":
            cursor = after_string(source, cursor)
        yield Token("<literal>" if kind in {"raw", "string", "char"} else match[0], line)
        line += source.count("\n", match.start(), cursor)


def unsafe_kind(after: tuple[str, ...]) -> str | None:
    if not after:
        return None
    if after[0] == "extern":
        remainder = after[2:] if len(after) > 1 and after[1] == "<literal>" else after[1:]
        if remainder[:1] == ("{",):
            return "externs"
        if remainder[:1] == ("fn",):
            return "functions"
        return None
    return {"{": "blocks", "fn": "functions", "impl": "impls"}.get(after[0])


def unsafe_sites(source: str) -> dict[str, list[int]]:
    sites: dict[str, list[int]] = {kind: [] for kind in KINDS}
    stream = tokens(source)
    window = deque()
    for _ in range(4):
        token = next(stream, None)
        if token is not None:
            window.append(token)
    while window:
        current = window.popleft()
        if current.text == "unsafe":
            kind = unsafe_kind(tuple(token.text for token in window))
            if kind is not None:
                sites[kind].append(current.line)
        token = next(stream, None)
        if token is not None:
            window.append(token)
    return sites


def rust_paths(root: Path) -> list[str]:
    result = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", "*.rs"],
        cwd=root,
        capture_output=True,
        check=True,
        timeout=30,
    )
    return sorted(set(os.fsdecode(name) for name in result.stdout.split(b"\0") if name))


def read_text(path: Path) -> str:
    if path.is_symlink():
        raise ValueError(f"source or baseline is a symbolic link: {path.name}")
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"file exceeds the {MAX_FILE_BYTES}-byte scan limit: {path.name}")
    return data.decode("utf-8-sig")


def inventory(root: Path) -> dict[str, dict[str, list[int]]]:
    root = root.resolve()
    files = {}
    for name in rust_paths(root):
        path = root / name
        if not path.exists() and not path.is_symlink():
            continue
        try:
            if not path.resolve(strict=True).is_relative_to(root):
                raise ValueError("Rust source resolves outside the checkout")
            sites = unsafe_sites(read_text(path))
        except (ValueError, OSError) as error:
            raise ValueError(f"{name}: {error}") from error
        if any(sites.values()):
            files[name] = sites
    return files


def load_baseline(root: Path) -> dict[str, dict[str, int]]:
    data = json.loads(read_text(baseline_path(root)))
    if (
        not isinstance(data, dict)
        or data.get("format") != FORMAT
        or type(data.get("schema_version")) is not int
        or data["schema_version"] != 1
        or not isinstance(data.get("files"), dict)
    ):
        raise ValueError("invalid unsafe inventory baseline schema")
    for name, counts in data["files"].items():
        path = PurePosixPath(name)
        if (
            path.is_absolute()
            or path.as_posix() != name
            or ".." in path.parts
            or "\\" in name
            or ":" in name
            or path.suffix != ".rs"
            or not isinstance(counts, dict)
            or set(counts) != set(KINDS)
            or any(type(value) is not int or value < 0 for value in counts.values())
        ):
            raise ValueError(f"invalid baseline row: {name}")
    return data["files"]


def growth(
    files: dict[str, dict[str, list[int]]],
    baseline: dict[str, dict[str, int]],
) -> list[dict]:
    findings = []
    for name, sites in files.items():
        before = baseline.get(name, {})
        for kind, lines in sites.items():
            allowed = before.get(kind, 0)
            if len(lines) > allowed:
                findings.append({
                    "code": "unsafe.new_site",
                    "path": name,
                    "line": lines[allowed],
                    "message": f"Unsafe {kind} increased from {allowed} to {len(lines)}.",
                })
    return findings


def baseline_path(root: Path) -> Path:
    root = root.resolve()
    path = root / BASELINE
    if path.is_symlink():
        raise ValueError("the baseline is a symbolic link")
    if not path.parent.resolve().is_relative_to(root):
        raise ValueError("the baseline directory resolves outside the checkout")
    return path


def write_baseline(root: Path, files: dict[str, dict[str, list[int]]]) -> None:
    dest = baseline_path(root)
    data = {
        "format": FORMAT,
        "schema_version": 1,
        "files": {name: {kind: len(lines) for kind, lines in sites.items()}
                  for name, sites in files.items()},
    }
    scratch = None
    try:
        with NamedTemporaryFile(dir=dest.parent, delete=False, mode="w", encoding="utf-8",
                                newline="\n") as handle:
            scratch = Path(handle.name)
            json.dump(data, handle, indent=2)
            handle.write("\n")
        scratch.replace(dest)
    finally:
        if scratch is not None:
            scratch.unlink(missing_ok=True)


def main(argv: list[str] | None = None, root: Path = ROOT) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write-baseline", action="store_true",
                        help="replace the baseline with counts from this checkout")
    args = parser.parse_args(argv)
    try:
        files = inventory(root)
        if args.write_baseline:
            write_baseline(root, files)
            findings = []
        else:
            findings = growth(files, load_baseline(root))
        outcome = "findings" if findings else "ok"
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError) as error:
        outcome = "error"
        findings = [{"code": "unsafe.inventory_error", "path": BASELINE.as_posix(),
                     "line": 0, "message": str(error)}]
    print(json.dumps({
        "format": "aletheia-unsafe-check",
        "schema_version": 1,
        "outcome": outcome,
        "findings": findings,
        "skipped": [],
    }, indent=2))
    return {"ok": 0, "findings": 1, "error": 2}[outcome]


if __name__ == "__main__":
    raise SystemExit(main())
