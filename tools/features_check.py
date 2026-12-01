"""Check release-facing Markdown against the feature registry."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import tomllib

if __package__:
    from . import claims_check
else:
    import claims_check

REGISTRY = "docs/features.toml"
SLUG = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
TRACK = r"T(?:0[1-9]|[1-9][0-9])"
MARKER = re.compile(r"<!--\s*feature:\s*([^<>]*?)\s*-->")
STATUS = re.compile(r"\bplanned\b", re.IGNORECASE)
ROADMAP_LINK = re.compile(r"\]\(<?(?:[^\s)>]*/)?(?:roadmap\.md|suite-plan(?:/[^\s)>]*)?)(?:#[^\s)>]*)?>?\)", re.IGNORECASE)


@dataclass(frozen=True)
class Feature:
    id: str
    name: str
    owner_track: str
    milestones: tuple[str, ...]
    status: str
    first_release: str | None = None
    claim: str | None = None


def read_registry(root: Path) -> dict[str, Feature]:
    try:
        registry = tomllib.loads(claims_check.repo_text(root, REGISTRY, claims_check.MAX_LEDGER_BYTES))
    except tomllib.TOMLDecodeError as error:
        raise claims_check.ClaimsError(REGISTRY, f"Invalid TOML: {error}") from error
    if registry.get("format") != "aletheia-features" or type(registry.get("schema_version")) is not int or registry["schema_version"] != 1:
        raise claims_check.ClaimsError(REGISTRY, "Expected aletheia-features schema 1.")
    rows = registry.get("feature")
    if not isinstance(rows, list) or not 1 <= len(rows) <= 1000:
        raise claims_check.ClaimsError(REGISTRY, "Expected between 1 and 1000 feature entries.")
    features = {}
    names = set()
    ledger = None
    for row in rows:
        if not isinstance(row, dict):
            raise claims_check.ClaimsError(REGISTRY, "Expected a feature table.")
        feature_id = row.get("id")
        name = row.get("name")
        owner = row.get("owner_track")
        milestones = row.get("milestones")
        status = row.get("status")
        first_release = row.get("first_release")
        claim = row.get("claim")
        if not isinstance(feature_id, str) or not SLUG.fullmatch(feature_id) or feature_id in features:
            raise claims_check.ClaimsError(REGISTRY, f"Invalid or duplicate feature id {feature_id!r}.")
        if not isinstance(name, str) or not name.strip() or name.casefold() in names:
            raise claims_check.ClaimsError(REGISTRY, f"Invalid or duplicate name for {feature_id}.")
        if not isinstance(owner, str) or not re.fullmatch(rf"(?:{TRACK}|unassigned)", owner):
            raise claims_check.ClaimsError(REGISTRY, f"Invalid owner track for {feature_id}.")
        if not isinstance(milestones, list) or any(not isinstance(m, str) or not re.fullmatch(rf"{TRACK}-M[1-9][0-9]*", m) for m in milestones):
            raise claims_check.ClaimsError(REGISTRY, f"Invalid milestones for {feature_id}.")
        if status not in ("planned", "in-release", "retired"):
            raise claims_check.ClaimsError(REGISTRY, f"Invalid status for {feature_id}.")
        if status == "in-release":
            if not isinstance(first_release, str) or not first_release.startswith("v") or not claims_check.version_number(first_release[1:]):
                raise claims_check.ClaimsError(REGISTRY, f"{feature_id} needs a first release tag.")
            if not isinstance(claim, str) or not re.fullmatch(claims_check.CLAIM_ID, claim):
                raise claims_check.ClaimsError(REGISTRY, f"{feature_id} needs a claims-ledger id.")
            if ledger is None:
                ledger = claims_check.read_ledger(root)
            if claim not in ledger:
                raise claims_check.ClaimsError(REGISTRY, f"Unknown claims-ledger id {claim!r} for {feature_id}.")
        features[feature_id] = Feature(feature_id, name, owner, tuple(milestones), status, first_release, claim)
        names.add(name.casefold())
    return features


def scan(path: str, text: str, features: dict[str, Feature]) -> list[dict]:
    findings = []
    names = {feature.id: re.compile(r"(?<!\w)" + re.escape(feature.name) + r"(?!\w)", re.IGNORECASE)
             for feature in features.values()}
    for line, paragraph in claims_check.paragraphs(text):
        marked = {match[1] for match in MARKER.finditer(paragraph)}
        for feature_id in sorted(marked - features.keys()):
            findings.append(claims_check.finding("copy.feature_unlisted", path, line,
                                                f"Unlisted feature {feature_id!r}."))
        prose = re.sub(r"<!--.*?(?:-->|\Z)", " ", paragraph, flags=re.DOTALL)
        visible_text = re.sub(r"\]\([^)]*\)", "]", prose)
        if STATUS.search(visible_text) or ROADMAP_LINK.search(prose):
            continue
        visible_text = " ".join(visible_text.split())
        for feature in features.values():
            if feature.status == "planned" and (feature.id in marked or names[feature.id].search(visible_text)):
                findings.append(claims_check.finding("copy.planned_as_available", path, line,
                                                    f"Label {feature.name} as planned or link to its roadmap."))
    return findings


def check(root: Path) -> dict:
    findings = []
    features = {}
    try:
        features = read_registry(root)
        paths, _ = claims_check.markdown_paths(root, strict=True)
        for path in paths:
            text = claims_check.repo_text(root, path, claims_check.MAX_MARKDOWN_BYTES)
            findings.extend(scan(path, text, features))
    except claims_check.ClaimsError as error:
        findings.append(claims_check.finding("copy.feature_input", error.path, error.line, str(error)))
    return {"format": "aletheia-features-check", "schema_version": 1,
            "feature_count": len(features), "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=claims_check.ROOT)
    report = check(parser.parse_args().root)
    print(json.dumps(report, indent=2))
    return int(bool(report["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
