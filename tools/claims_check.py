"""Inventory measurable documentation claims and verify their recorded evidence."""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date
import hashlib
from itertools import islice
import json
from pathlib import Path, PurePosixPath
import re
import tomllib
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
LEDGER = "docs/claims.toml"
PACKAGE = "rust/aletheia-app/package.json"
INVENTORY_DOCS = ("CONTRIBUTING.md", "SECURITY.md", "docs/limits.md", "docs/native-analysis.md")
MAX_LEDGER_BYTES = 1024 * 1024
MAX_CLAIMS = 1_000
MAX_MARKDOWN_BYTES = 4 * 1024 * 1024
MAX_MARKDOWN_FILES = 2_000
CLAIM_ID = r"[a-z0-9][a-z0-9_.-]{0,63}"
CLAIM_MARKER = re.compile(rf"<!--\s*claim:\s*({CLAIM_ID})\s*-->")
EXCLUSION = re.compile(r"<!--\s*not-a-claim:\s*\S[^<>]*?-->")
FIGURE = re.compile(
    r"(?<![\w.])\d[\d.,]{0,31}(?:[ \t]?[-–—][ \t]?\d[\d.,]{0,31})?\s?(?:ms|[µμ]s|s|%|×)(?!\w)"
    r"|(?<![\w.])\d{1,32}(?:\.\d{1,32})?x\s+(?:faster|slower)\b",
    re.IGNORECASE,
)
FENCE = re.compile(r"^[ \t]*(`{3,}|~{3,})(.*)$")
BLOCK = re.compile(r"^(?:[-+*]|\d{1,9}[.)]|#{1,6})\s")
CLAIM_ROW = re.compile(r"(?m)^[ \t]*\[\[claim\]\][ \t]*(?:#.*)?$")
SHA256 = re.compile(r"[0-9a-f]{64}")
VERSION = re.compile(r"(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")


class ClaimsError(ValueError):
    def __init__(self, path: str, message: str, line: int = 1):
        super().__init__(message)
        self.path = path
        self.line = line


@dataclass(frozen=True)
class Claim:
    id: str
    line: int
    status: str
    version: tuple[int, int, int] | None
    figures: frozenset[str]
    evidence_kind: str
    evidence_location: str
    sha256: str | None


def limited_text(path: Path, limit: int, label: str) -> str:
    try:
        if not path.is_file():
            raise OSError("expected a regular file")
        with path.open("rb") as source:
            raw = source.read(limit + 1)
        if len(raw) > limit:
            raise ClaimsError(label, f"File exceeds the {limit}-byte limit.")
        return raw.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        raise ClaimsError(label, f"Cannot read file: {exc}") from exc


def repo_text(root: Path, label: str, limit: int) -> str:
    try:
        path = (root / label).resolve(strict=True)
        if not path.is_relative_to(root.resolve()):
            raise ClaimsError(label, "Input resolves outside the repository.")
    except OSError as exc:
        raise ClaimsError(label, f"Cannot resolve file: {exc}") from exc
    return limited_text(path, limit, label)


def version_number(value: object) -> tuple[int, int, int] | None:
    match = VERSION.fullmatch(value) if isinstance(value, str) else None
    if match:
        return int(match[1]), int(match[2]), int(match[3])
    return None


def read_ledger(root: Path) -> dict[str, Claim]:
    text = repo_text(root, LEDGER, MAX_LEDGER_BYTES)
    try:
        ledger = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as exc:
        raise ClaimsError(LEDGER, f"Invalid TOML: {exc}") from exc
    if ledger.get("format") != "aletheia-claims" or type(ledger.get("schema_version")) is not int or ledger["schema_version"] != 1:
        raise ClaimsError(LEDGER, "Expected aletheia-claims schema 1.")
    rows = ledger.get("claim", [])
    if not isinstance(rows, list) or len(rows) > MAX_CLAIMS:
        raise ClaimsError(LEDGER, f"Expected at most {MAX_CLAIMS} claim rows.")
    lines = [i + 1 for i, line in enumerate(text.splitlines()) if CLAIM_ROW.fullmatch(line)]
    claims = {}
    for index, row in enumerate(rows):
        line = lines[index] if index < len(lines) else 1
        claim = parse_claim(row, line)
        if claim.id in claims:
            raise ClaimsError(LEDGER, f"Duplicate claim ID {claim.id}.", line)
        claims[claim.id] = claim
    return claims


def parse_claim(row: object, line: int) -> Claim:
    def invalid(message: str) -> ClaimsError:
        return ClaimsError(LEDGER, message, line)

    if not isinstance(row, dict):
        raise invalid("Expected a claim table.")
    for field in ("id", "text", "scope", "command", "aletheia_version", "status"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            raise invalid(f"Claim requires a nonempty {field}.")
    claim_id = row["id"]
    if not re.fullmatch(CLAIM_ID, claim_id):
        raise invalid(f"Invalid claim ID {claim_id!r}.")
    if type(row.get("measured")) is not date:
        raise invalid(f"Claim {claim_id} requires a measured date.")
    status = row["status"]
    if status not in {"published", "unpublished", "retired"}:
        raise invalid(f"Invalid status for claim {claim_id}.")
    version = version_number(row["aletheia_version"])
    if version is None and (row["aletheia_version"] != "unrecorded" or status == "published"):
        raise invalid(f"Invalid Aletheia version for claim {claim_id}.")
    evidence = row.get("evidence")
    if not isinstance(evidence, dict):
        raise invalid(f"Claim {claim_id} requires an evidence table.")
    kind = evidence.get("kind")
    if kind not in ("repo", "local-only", "release-asset"):
        raise invalid(f"Invalid evidence kind for claim {claim_id}.")
    field = "url" if kind == "release-asset" else "path"
    location = evidence.get(field)
    if not isinstance(location, str) or not location.strip():
        raise invalid(f"Claim {claim_id} requires an evidence {field}.")
    if kind == "repo":
        path = PurePosixPath(location)
        if not path.parts or path.is_absolute() or ".." in path.parts or any(c in location for c in "\\:"):
            raise invalid(f"Claim {claim_id} requires a repo-relative evidence path.")
    if kind == "release-asset":
        try:
            url = urlsplit(location)
            if url.scheme != "https" or not url.hostname or url.username is not None:
                raise ValueError("expected HTTPS without credentials")
        except ValueError as exc:
            raise invalid(f"Invalid release-asset URL for claim {claim_id}: {exc}") from exc
    digest = evidence.get("sha256")
    if digest is not None and (not isinstance(digest, str) or not SHA256.fullmatch(digest)):
        raise invalid(f"Invalid evidence SHA-256 for claim {claim_id}.")
    if kind != "local-only" and digest is None:
        raise invalid(f"Claim {claim_id} requires a published evidence SHA-256.")
    figures = frozenset(figure_key(match[0]) for match in FIGURE.finditer(row["text"]))
    return Claim(claim_id, line, status, version, figures, kind, location, digest)


def figure_key(figure: str) -> str:
    return "".join(figure.split()).casefold().replace("–", "-").replace("—", "-")


def paragraphs(text: str) -> Iterator[tuple[int, str]]:
    """Yield contiguous prose, list items, and individual Markdown table rows."""
    lines = []
    start = 1
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        blank = not line.strip()
        marker = FENCE.match(line)
        if fence is not None:
            if marker and marker[1].startswith(fence) and not marker[2].strip():
                fence = None
            continue
        if blank or marker or line.lstrip().startswith("|") or BLOCK.match(line.lstrip()):
            if lines:
                yield start, "\n".join(lines)
                lines.clear()
        if marker:
            fence = marker[1]
        elif not blank:
            if not lines:
                start = number
            lines.append(line.strip())
    if lines:
        yield start, "\n".join(lines)


def finding(code: str, path: str, line: int, message: str) -> dict:
    return {"code": code, "path": path, "line": line, "message": message}


def html_comments(paragraph: str) -> Iterator[tuple[int, int]]:
    position = 0
    while (start := paragraph.find("<!--", position)) >= 0:
        end = paragraph.find("-->", start + 4)
        if end < 0:
            yield start, len(paragraph)
            return
        position = end + 3
        yield start, position


def scan_markdown(path: str, text: str, claims: dict[str, Claim]) -> tuple[list[dict], set[str]]:
    findings = []
    referenced = set()
    for line, paragraph in paragraphs(text):
        newlines = [match.start() for match in re.finditer("\n", paragraph)]
        comments = list(html_comments(paragraph))
        markers = [
            (start, marker[1])
            for start, end in comments
            if (marker := CLAIM_MARKER.fullmatch(paragraph, start, end))
        ]
        documented = set()
        for start, claim_id in markers:
            if claim_id in claims:
                referenced.add(claim_id)
                documented.add(claim_id)
            else:
                at = line + bisect_right(newlines, start)
                findings.append(finding("claims.unledgered", path, at, f"Unknown claim ID {claim_id}."))
        if markers and not documented:
            continue
        if not markers and any(EXCLUSION.fullmatch(paragraph, start, end) for start, end in comments):
            continue
        parts = []
        position = 0
        for start, end in comments:
            parts.append(paragraph[position:start])
            parts.append(re.sub(r"[^\n]", " ", paragraph[start:end]))
            position = end
        parts.append(paragraph[position:])
        visible = "".join(parts)
        approved = {figure for claim_id in documented for figure in claims[claim_id].figures}
        for match in FIGURE.finditer(visible):
            if figure_key(match[0]) in approved:
                continue
            at = line + bisect_right(newlines, match.start())
            value = " ".join(match[0].split())
            message = (
                f"Figure {value!r} is absent from the marked claims."
                if documented
                else f"Figure {value!r} needs a claim marker."
            )
            findings.append(finding("claims.unledgered", path, at, message))
    return findings, referenced


def evidence_problem(claim: Claim, root: Path, evidence_dir: Path | None) -> str | None:
    if claim.status != "published" or claim.evidence_kind == "local-only":
        return f"{claim.id} is {claim.status} with {claim.evidence_kind} evidence."
    if claim.evidence_kind == "repo":
        directory = root
        path = directory / PurePosixPath(claim.evidence_location)
    elif evidence_dir is not None:
        directory = evidence_dir
        # Match offline release downloads by digest, independent of the URL's basename.
        path = directory / str(claim.sha256)
    else:
        return f"{claim.id} needs its release asset in --evidence-dir, named by SHA-256."
    try:
        resolved = path.resolve(strict=True)
        if not resolved.is_relative_to(directory.resolve()) or not resolved.is_file():
            return f"{claim.id} evidence must be a regular file inside its evidence directory."
        with resolved.open("rb") as source:
            digest = hashlib.file_digest(source, "sha256").hexdigest()
    except (OSError, ValueError):
        return f"{claim.id} evidence is unavailable."
    if digest != claim.sha256:
        return f"{claim.id} evidence SHA-256 does not match."
    return None


def stale(version: tuple[int, int, int], current: tuple[int, int, int]) -> bool:
    return version[0] < current[0] or (version[0] == current[0] and current[1] - version[1] > 2)


def markdown_paths(root: Path, strict: bool) -> tuple[list[str], list[dict]]:
    paths = ["README.md"]
    skipped = []
    if not strict:
        for path in INVENTORY_DOCS:
            if (root / path).exists():
                paths.append(path)
            else:
                skipped.append({"id": path, "reason": "optional inventory document is absent"})
    site = root / "docs/site"
    remaining = MAX_MARKDOWN_FILES - len(paths)
    site_paths = list(islice(site.rglob("*.md"), remaining + 1))
    if len(site_paths) > remaining:
        raise ClaimsError("docs/site", f"Scan exceeds the {MAX_MARKDOWN_FILES}-file limit.")
    paths.extend(sorted(path.relative_to(root).as_posix() for path in site_paths))
    return paths, skipped


def check(root: Path, strict: bool, evidence_dir: Path | None = None) -> dict:
    report = {"format": "aletheia-claims-check", "schema_version": 1, "outcome": "ok", "findings": [], "skipped": []}
    try:
        claims = read_ledger(root)
        package_text = repo_text(root, PACKAGE, MAX_LEDGER_BYTES)
        try:
            package = json.loads(package_text)
        except (ValueError, RecursionError) as exc:
            line = exc.lineno if isinstance(exc, json.JSONDecodeError) else 1
            raise ClaimsError(PACKAGE, f"Invalid package JSON: {exc}", line) from exc
        current = version_number(package.get("version")) if isinstance(package, dict) else None
        if current is None:
            raise ClaimsError(PACKAGE, "App package has no valid version.")
        paths, report["skipped"] = markdown_paths(root, strict)
        referenced = set()
        for path in paths:
            text = repo_text(root, path, MAX_MARKDOWN_BYTES)
            findings, used = scan_markdown(path, text, claims)
            report["findings"].extend(findings)
            referenced.update(used)
        for claim_id in sorted(referenced if strict else claims):
            claim = claims[claim_id]
            if problem := evidence_problem(claim, root, evidence_dir):
                report["findings"].append(finding("claims.unpublished_evidence", LEDGER, claim.line, problem))
            if claim.version is not None and stale(claim.version, current):
                report["findings"].append(finding("claims.stale", LEDGER, claim.line, f"{claim.id} is more than two minor versions old."))
    except ClaimsError as exc:
        report["findings"].append(finding("claims.invalid", exc.path, exc.line, str(exc)))
        report["outcome"] = "error"
    else:
        if report["findings"]:
            report["outcome"] = "findings"
    report["findings"].sort(key=lambda item: (item["path"], item["line"], item["code"], item["message"]))
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT, help="repository to check")
    parser.add_argument("--strict", action="store_true", help="fail on findings in README and docs/site")
    parser.add_argument("--evidence-dir", type=Path, help="offline release downloads named by their SHA-256")
    args = parser.parse_args()
    report = check(args.root, args.strict, args.evidence_dir)
    print(json.dumps(report, indent=2))
    if report["outcome"] == "error":
        return 2
    return int(args.strict and report["outcome"] == "findings")


if __name__ == "__main__":
    raise SystemExit(main())
