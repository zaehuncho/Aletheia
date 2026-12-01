"""Fail CI when public-release invariants drift."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tomllib
from collections.abc import Iterable
from pathlib import Path
from urllib.parse import unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
EXPECTED_VERSION = "0.2.0"
LOCAL_EVIDENCE_MARKDOWN = "docs/implementation-checklist.md"
WORKFLOW_USES = re.compile(r"""^\s*(?:-\s+)?(?:uses|'uses'|"uses")\s*:\s*(.*)$""")
FLOW_USES = re.compile(
    r"""[{,]\s*(?:uses|'uses'|"uses")\s*:\s*('[^']*'|"[^"]*"|[^,}\]#\s]+)"""
)
WORKFLOW_PIN = re.compile(r"[^@\s]+@[0-9a-fA-F]{40}")
INLINE_MARKDOWN_LINK = re.compile(r"!?\[[^\]\n]*\]\([ \t]*(?:<([^>\n]*)>|([^\s)]+))")
REFERENCE_MARKDOWN_LINK = re.compile(
    r"^[ \t]{0,3}\[(?!\^)[^\]\n]+\]:[ \t]*(?:<([^>\n]*)>|(\S+))",
    re.MULTILINE,
)


def require(condition: bool, message: str, errors: list[str]) -> None:
    if not condition:
        errors.append(message)


def workflow_pins(root: Path, errors: list[str]) -> None:
    found_action = False
    workflow_dir = root / ".github/workflows"
    for path in sorted(workflow_dir.iterdir()):
        if path.suffix not in {".yml", ".yaml"} or not path.is_file():
            continue
        block_scalar_indent: int | None = None
        for line_number, line in enumerate(path.read_text(encoding="utf-8-sig").splitlines(), 1):
            layout = line.lstrip(" \t")
            if not layout or layout.startswith("#"):
                continue
            indent = len(line) - len(layout)
            if block_scalar_indent is not None and indent > block_scalar_indent:
                continue
            block_scalar_indent = None
            match = WORKFLOW_USES.match(line)
            if match:
                raw = match[1]
                if raw.startswith(("'", '"')):
                    quote = raw[0]
                    value, closed, rest = raw[1:].partition(quote)
                    actions = [value if closed and (not rest.strip() or rest.lstrip().startswith("#")) else raw]
                else:
                    actions = [re.split(r"\s+#", raw, maxsplit=1)[0].strip()]
            elif re.match(r"""(?:-\s*)?\{|(?:["']?(?:jobs|steps)["']?)\s*:\s*[\[{]""", layout):
                actions = [action.strip("\"'") for action in FLOW_USES.findall(layout)]
            else:
                actions = []
            for action in actions:
                found_action = True
                require(
                    WORKFLOW_PIN.fullmatch(action) is not None,
                    f"{path.relative_to(root).as_posix()}:{line_number}: "
                    f"GitHub Action is not pinned to a commit: {action}",
                    errors,
                )
            scalar = re.match(r"""(?:-\s+)?[^:#]+:\s*[|>][0-9+-]{0,2}\s*(?:#.*)?$""", layout)
            if scalar:
                key = re.match(r"-\s+", layout)
                block_scalar_indent = indent + (key.end() if key else 0)
    require(found_action, "no GitHub Actions found", errors)


def local_path_link(link: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:[\\/]", link) or link.lower().startswith("file:"))


def markdown_links(root: Path, tracked_files: Iterable[str], errors: list[str]) -> None:
    for path in sorted(path for path in tracked_files if path.lower().endswith(".md")):
        markdown = root / path
        if not markdown.is_file():
            errors.append(f"missing tracked Markdown file: {path}")
            continue
        body = markdown.read_text(encoding="utf-8-sig")
        destinations = INLINE_MARKDOWN_LINK.findall(body) + REFERENCE_MARKDOWN_LINK.findall(body)
        for angle, bare in destinations:
            link = angle or bare
            if not link or link.startswith("#"):
                continue
            if local_path_link(unquote(link)):
                require(
                    path == LOCAL_EVIDENCE_MARKDOWN,
                    f"machine-local link in {path}: {link}",
                    errors,
                )
                continue
            try:
                parsed = urlsplit(link)
            except ValueError:
                errors.append(f"malformed link in {path}: {link}")
                continue
            if parsed.scheme or parsed.netloc:
                continue
            require(
                (markdown.parent / unquote(parsed.path)).exists(),
                f"broken local link in {path}: {link}",
                errors,
            )


UPSTREAM_RECORD = "UPSTREAM.json"
UPSTREAM_FORMAT = "aletheia.upstream"
MAX_UPSTREAM_RECORD_BYTES = 1024 * 1024
MAX_VENDORED_FILES = 4096
MAX_VENDORED_FILE_BYTES = 64 * 1024 * 1024
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
VENDORED_PATH = re.compile(r"[A-Za-z0-9_.+-]+(?:/[A-Za-z0-9_.+-]+)*")


def vendored_upstream(root: Path, errors: list[str]) -> None:
    """Every file vendored under test-corpus/vendor/<id>/ must match its UPSTREAM.json.

    Vendored upstream sources live outside test-corpus/programs/, so the corpus loader
    (which requires a program.json in every programs/<id>/) never sees intake-only
    directories; a program manifest refers to them once its build recipe exists.

    A program directory with an UPSTREAM.json or an upstream/ directory is checked:
    each listed source and licence file must be a regular file whose SHA-256 equals
    the recorded one, and upstream/ must hold no file the record does not list.
    """
    programs = root / "test-corpus/vendor"
    if not programs.is_dir():
        return
    for program in sorted(programs.iterdir()):
        if not program.is_dir() or program.is_symlink():
            continue
        record_path = program / UPSTREAM_RECORD
        vendored_dir = program / "upstream"
        if not record_path.exists() and not vendored_dir.exists():
            continue
        base = program.relative_to(root).as_posix()
        where = f"{base}/{UPSTREAM_RECORD}"
        if record_path.is_symlink() or not record_path.is_file():
            errors.append(f"{where}: missing upstream record for vendored files")
            continue
        if record_path.stat().st_size > MAX_UPSTREAM_RECORD_BYTES:
            errors.append(f"{where}: upstream record exceeds {MAX_UPSTREAM_RECORD_BYTES} bytes")
            continue
        try:
            record = json.loads(record_path.read_bytes().decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as error:
            errors.append(f"{where}: invalid upstream record: {error}")
            continue
        except RecursionError:
            # Deep nesting under the size cap: report it, do not crash the check.
            errors.append(f"{where}: invalid upstream record: RecursionError")
            continue
        version = record.get("version") if isinstance(record, dict) else None
        if (
            not isinstance(record, dict)
            or record.get("format") != UPSTREAM_FORMAT
            or type(version) is not int  # True and 1.0 compare equal to 1
            or version != 1
        ):
            errors.append(f"{where}: not an {UPSTREAM_FORMAT} version 1 record")
            continue
        if record.get("program") != program.name:
            errors.append(f"{where}: program {record.get('program')!r} does not match directory {program.name!r}")
        sources = record.get("files")
        licenses = record.get("license_files")
        if not isinstance(sources, list) or not sources or not isinstance(licenses, list) or not licenses:
            errors.append(f"{where}: files and license_files must be non-empty lists")
            continue
        if len(sources) + len(licenses) > MAX_VENDORED_FILES:
            errors.append(f"{where}: more than {MAX_VENDORED_FILES} vendored files")
            continue
        program_dir = program.resolve()
        listed: set[str] = set()
        for kind, entries in (("files", sources), ("license_files", licenses)):
            for entry in entries:
                name = entry.get("file") if isinstance(entry, dict) else None
                digest = entry.get("sha256") if isinstance(entry, dict) else None
                if not isinstance(name, str) or VENDORED_PATH.fullmatch(name) is None or any(
                    part in {".", ".."} for part in name.split("/")
                ):
                    errors.append(f"{where}: invalid {kind} path: {name!r}")
                    continue
                if (kind == "files") != name.startswith("upstream/") or (kind == "license_files" and "/" in name):
                    errors.append(f"{where}: {kind} entry outside its place: {name}")
                    continue
                if name in listed:
                    errors.append(f"{where}: {name} listed twice")
                    continue
                listed.add(name)
                if not isinstance(digest, str) or SHA256_HEX.fullmatch(digest) is None:
                    errors.append(f"{where}: {name} has no lowercase SHA-256")
                    continue
                path = program / name
                if path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(program_dir):
                    errors.append(f"{base}/{name}: vendored file is missing or not a regular file")
                    continue
                if path.stat().st_size > MAX_VENDORED_FILE_BYTES:
                    errors.append(f"{base}/{name}: vendored file exceeds {MAX_VENDORED_FILE_BYTES} bytes")
                    continue
                if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                    errors.append(f"{base}/{name}: SHA-256 differs from {UPSTREAM_RECORD}")
        if not vendored_dir.is_dir() or vendored_dir.is_symlink():
            errors.append(f"{base}/upstream: missing vendored directory")
            continue
        found: list[Path] = []
        for path in vendored_dir.rglob("*"):
            if len(found) >= MAX_VENDORED_FILES:
                errors.append(f"{base}/upstream: more than {MAX_VENDORED_FILES} entries")
                break
            found.append(path)
        for path in sorted(found):
            name = path.relative_to(program).as_posix()
            if path.is_symlink():
                errors.append(f"{base}/{name}: link in vendored directory")
            elif path.is_file() and name not in listed:
                errors.append(f"{base}/{name}: vendored file not listed in {UPSTREAM_RECORD}")


def check(root: Path, tracked_files: Iterable[str]) -> list[str]:
    """Check release policy using repository-relative paths from the Git index."""
    def read(path: str) -> str:
        return (root / path).read_text(encoding="utf-8-sig")

    errors: list[str] = []
    tracked = tuple(tracked_files)

    required = (
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "README.md",
        "SECURITY.md",
        "CHANGELOG.md",
        "pyproject.toml",
        "bindings/python/Cargo.toml",
        "rust/Cargo.toml",
        "uv.lock",
        "rust/Cargo.lock",
        "rust/aletheia-app/package.json",
        "rust/aletheia-app/package-lock.json",
        "rust/aletheia-app/src-tauri/Cargo.toml",
        "rust/aletheia-app/src-tauri/tauri.conf.json",
        "rust/aletheia-app/src-tauri/capabilities/default.json",
        "rust/aletheia-app/src-tauri/src/lib.rs",
        "rust/aletheia-app/src-tauri/build.rs",
        "hv/src/driver.c",
        "hv/build.ps1",
        "aletheia/data/msvc-library-fingerprints.json",
        "rust/aletheia-core/data/msvc-library-fingerprints.json",
        "docs/python-engine.md",
        "docs/limits.md",
        "tools/prepare_release_assets.py",
        ".github/workflows/ci.yml",
        ".github/workflows/release.yml",
    )
    for path in required:
        require((root / path).is_file(), f"missing required file: {path}", errors)
    if errors:
        return errors

    python_catalog = root / "aletheia/data/msvc-library-fingerprints.json"
    native_catalog = root / "rust/aletheia-core/data/msvc-library-fingerprints.json"
    if python_catalog.is_file() and native_catalog.is_file():
        require(python_catalog.read_bytes() == native_catalog.read_bytes(),
                "Bundled MSVC fingerprint catalogs differ between engines", errors)

    pyproject = tomllib.loads(read("pyproject.toml"))
    workspace = tomllib.loads(read("rust/Cargo.toml"))
    app_cargo = tomllib.loads(read("rust/aletheia-app/src-tauri/Cargo.toml"))
    bindings_cargo = tomllib.loads(read("bindings/python/Cargo.toml"))
    package = json.loads(read("rust/aletheia-app/package.json"))
    tauri = json.loads(read("rust/aletheia-app/src-tauri/tauri.conf.json"))
    versions = {
        "pyproject.toml": pyproject["project"]["version"],
        "rust/Cargo.toml": workspace["workspace"]["package"]["version"],
        "src-tauri/Cargo.toml": app_cargo["package"]["version"],
        "bindings/python/Cargo.toml": bindings_cargo["package"]["version"],
        "package.json": package["version"],
        "tauri.conf.json": tauri["version"],
    }
    for path, version in versions.items():
        require(version == EXPECTED_VERSION, f"{path} has version {version}", errors)

    require(package["devDependencies"].get("@tauri-apps/cli") == "2.11.4",
            "Tauri CLI must remain exactly pinned", errors)
    csp = tauri.get("app", {}).get("security", {}).get("csp")
    directives = [directive.split() for directive in csp.split(";") if directive.strip()] if isinstance(csp, str) else []
    csp_policy = {directive[0]: set(directive[1:]) for directive in directives}
    required_csp = {
        "default-src": {"'self'"}, "script-src": {"'self'"},
        "connect-src": {"ipc:", "http://ipc.localhost"}, "object-src": {"'none'"},
        "frame-src": {"'none'"}, "frame-ancestors": {"'none'"},
        "form-action": {"'none'"}, "base-uri": {"'none'"},
    }
    require(len(directives) == len(csp_policy) and all(
        csp_policy.get(name) == values for name, values in required_csp.items()
    ), "Tauri CSP must restrict scripts, connections, frames, forms, and embeds", errors)
    capabilities = json.loads(read("rust/aletheia-app/src-tauri/capabilities/default.json"))
    require(capabilities.get("windows") == ["main"] and not capabilities.get("remote"),
            "Tauri capability must be limited to the local main window", errors)
    expected_permissions = {
        "core:event:allow-listen", "core:event:allow-unlisten", "core:window:allow-close",
        "core:window:allow-destroy", "core:window:allow-is-maximized", "core:window:allow-minimize",
        "core:window:allow-set-title", "core:window:allow-toggle-maximize", "core:window:allow-start-dragging",
        "allow-pick-input", "allow-parse-pe", "allow-cancel-static", "allow-analyze", "allow-open-project",
        "allow-open-recovered-attachment",
        "allow-save-project", "allow-disasm-at", "allow-arm64-at", "allow-decompile-at",
        "allow-pe-metadata-at", "allow-pe-triage-at", "allow-pdb-symbols-at", "allow-pdb-types-at", "allow-library-functions-at",
        "allow-yara-rules-at", "allow-capa-report-at", "allow-export-stix-evidence",
        "allow-backend-annotations-at",
        "allow-backend-decompilation-at",
        "allow-drcov-at",
        "allow-export-project-annotations",
        "allow-function-fingerprints-at",
        "allow-sample-bytes", "allow-run-unpack",
        "allow-export-recovered-capture", "allow-engine-info",
        "allow-image-strings-at",
    }
    require(set(capabilities["permissions"]) == expected_permissions,
            "Tauri capability must expose only the named workbench routes and window controls", errors)
    backend = read("rust/aletheia-app/src-tauri/src/lib.rs")
    build_script = read("rust/aletheia-app/src-tauri/build.rs")
    handler_list = re.search(r"tauri::generate_handler!\[([^\]]+)\]", backend)
    manifest_list = re.search(r"AppManifest::new\(\)\.commands\(&\[([^\]]+)\]", build_script)
    handlers = set(re.findall(r"^\s*(\w+),\s*$", handler_list[1], re.MULTILINE)) if handler_list else set()
    manifest = set(re.findall(r'"(\w+)"', manifest_list[1])) if manifest_list else set()
    grants = {permission for permission in capabilities["permissions"] if permission.startswith("allow-")}
    require(bool(handlers) and handlers == manifest and
            {"allow-" + name.replace("_", "-") for name in handlers} == grants,
            "Tauri handlers, the command manifest, and local command grants must agree", errors)

    workflow_pins(root, errors)

    driver = read("hv/src/driver.c")
    sensitive_codes = re.findall(r"#define\s+IOCTL_ALETHEIA_(?:START|STOP|READ_GPA)[^\n]+", driver)
    require(len(sensitive_codes) == 3, "missing sensitive HV IOCTL definitions", errors)
    require(all("FILE_ANY_ACCESS" not in line for line in sensitive_codes),
            "sensitive HV IOCTL uses FILE_ANY_ACCESS", errors)
    require("IoCreateDeviceSecure" in driver and "SDDL_DEVOBJ_SYS_ALL_ADM_ALL" in driver,
            "HV device must use an administrator-only secure ACL", errors)
    require("SeDebugPrivilege" in driver, "HV control plane lacks a privilege gate", errors)
    require("VmOnlyAcknowledged" in read("hv/build.ps1"),
            "HV build must retain its explicit VM-only gate", errors)

    require("private vulnerability reporting form" in read("SECURITY.md"),
            "SECURITY.md must use private reporting", errors)
    require("not a sandbox" in read("README.md").lower(),
            "README lacks the dynamic-analysis sandbox warning", errors)

    markdown_links(root, tracked, errors)
    vendored_upstream(root, errors)

    metadata = read("rust/Cargo.toml") + read("rust/aletheia-app/src-tauri/Cargo.toml")
    require(not re.search(r"[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}", metadata),
            "public package metadata contains a personal email address", errors)

    forbidden = (".exe", ".dll", ".sys", ".msi", ".pdb", ".pfx", ".p12", ".pem", ".key")
    bad_artifacts = [path for path in tracked if path.lower().endswith(forbidden)]
    require(not bad_artifacts, f"tracked binary/key artifacts: {bad_artifacts}", errors)

    return errors


def main() -> int:
    listing = subprocess.run(
        ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
    ).stdout
    tracked = (os.fsdecode(path) for path in listing.split(b"\0") if path)
    errors = check(ROOT, tracked)
    if errors:
        for error in errors:
            print(f"ERROR: {error}")
        return 1
    print(f"release policy OK: Aletheia {EXPECTED_VERSION}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
