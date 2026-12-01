"""Run the CLI examples marked for verification in the documentation book."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BOOK = ROOT / "docs/site"
MARKER = re.compile(r"<!-- check:\s*(.*?)\s*-->")
FENCE = re.compile(r" {0,3}(`{3,}|~{3,})(.*)")
COMMAND = re.compile(r"(?:PS>|\$)\s+(.+)")
ID = re.compile(r"[a-z0-9][a-z0-9_-]*")
TIMEOUT = 60


@dataclass(frozen=True)
class Example:
    location: str
    name: str
    fixture: str | None
    skip: str | None
    lines: list[str]


@dataclass(frozen=True)
class Result:
    name: str
    status: str
    detail: str = ""


def examples(book: Path) -> list[Example]:
    found = []
    names = set()
    for path in sorted((book / "src").rglob("*.md")):
        lines = iter(enumerate(path.read_text(encoding="utf-8").splitlines(), 1))
        pending = None
        for number, line in lines:
            if line.strip().startswith("<!-- check:"):
                location = f"{path.relative_to(book).as_posix()}:{number}"
                marker = MARKER.fullmatch(line.strip())
                if pending or not marker:
                    raise ValueError(f"{location}: malformed or unattached check marker")
                pending = location, marker[1]
                continue
            fence = FENCE.fullmatch(line)
            if not fence:
                if pending and line.strip():
                    raise ValueError(f"{pending[0]}: expected a fenced example")
                continue
            closing = re.compile(r" {0,3}" + re.escape(fence[1][0]) + rf"{{{len(fence[1])},}}\s*")
            body = []
            for _, body_line in lines:
                if closing.fullmatch(body_line):
                    break
                body.append(body_line)
            else:
                if pending:
                    raise ValueError(f"{pending[0]}: unclosed example fence")
            if pending:
                location, content = pending
                tokens = content.split()
                skip = tokens[:1] == ["skip"]
                fields = {}
                for token in tokens[int(skip):]:
                    key, equals, value = token.partition("=")
                    if not equals or key in fields or not ID.fullmatch(value):
                        raise ValueError(f"{location}: invalid check field {token!r}")
                    fields[key] = value
                allowed = {"id", "fixture", "reason"} if skip else {"id", "fixture"}
                reason = fields.get("reason")
                if set(fields) - allowed or (skip and reason not in {"needs-ghidra", "needs-sandbox"}):
                    raise ValueError(f"{location}: unsupported check fields or skip reason")
                name = fields.get("id", location)
                fixture = fields.get("fixture")
                if (not skip and (name == location or not fixture)) or name in names:
                    raise ValueError(f"{location}: check requires a unique id and a fixture")
                names.add(name)
                found.append(Example(location, name, fixture, reason, body))
                pending = None
        if pending:
            raise ValueError(f"{pending[0]}: expected a fenced example")
    if not found:
        raise ValueError(f"no checked examples in {book}")
    return found


def discover_msvc() -> Path | None:
    if os.name != "nt":
        return None
    override = os.environ.get("ALETHEIA_TEST_CL")
    if override:
        compiler = Path(override).resolve()
        return compiler if compiler.is_file() else None
    program_files = os.environ.get("ProgramFiles(x86)")
    if not program_files:
        return None
    vswhere = Path(program_files) / "Microsoft Visual Studio/Installer/vswhere.exe"
    if not vswhere.is_file():
        return None
    result = subprocess.run(
        [vswhere, "-utf8", "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-find",
         "VC/Tools/MSVC/**/bin/Hostx64/x64/cl.exe"],
        capture_output=True, encoding="utf-8", errors="replace", timeout=TIMEOUT,
    )
    if result.returncode:
        return None
    return next((path for line in result.stdout.splitlines() if line.strip()
                 and (path := Path(line.strip())).is_file()), None)


def sandbox_available() -> bool:
    windows = os.environ.get("SystemRoot")
    return bool(os.name == "nt" and windows and (Path(windows) / "System32/WindowsSandbox.exe").is_file())


def build_fixture(recipe: dict, root: Path, scratch: Path) -> Path | None:
    if recipe.get("recipe") != "msvc-x64-dll" or not isinstance(recipe.get("source"), str):
        raise ValueError("expected an msvc-x64-dll recipe with a C source path")
    source = (root / recipe["source"]).resolve()
    if not source.is_relative_to(root) or source.suffix != ".c" or not source.is_file():
        raise ValueError(f"invalid in-repository C source: {recipe['source']}")
    compiler = discover_msvc()
    if compiler is None or not compiler.with_name("link.exe").is_file():
        return None
    env = {name: value for name, value in os.environ.items()
           if name.upper() not in {"CL", "_CL_", "LINK", "_LINK_"}}
    commands = [
        [compiler, "/nologo", "/c", "/O2", "/GS-", "/Zl", "/Fofixture.obj", source],
        [compiler.with_name("link.exe"), "/NOLOGO", "/DLL", "/NOENTRY", "/NODEFAULTLIB",
         "/MACHINE:X64", "/INCREMENTAL:NO", "/NOIMPLIB", "/OUT:fixture.dll", "fixture.obj"],
    ]
    for args in commands:
        result = subprocess.run(args, cwd=scratch, env=env, capture_output=True,
                                text=True, errors="replace", timeout=TIMEOUT)
        if result.returncode:
            raise ValueError(f"fixture build exited {result.returncode}: {result.stdout}{result.stderr}")
    return scratch / "fixture.dll"


def commands(example: Example) -> list[tuple[list[str], list[str]]]:
    parsed = []
    for line in example.lines:
        line = line.strip()
        if not line:
            continue
        command = COMMAND.fullmatch(line)
        if command:
            lexer = shlex.shlex(command[1], posix=True)
            lexer.whitespace_split = True
            lexer.commenters = ""
            lexer.escape = ""
            tokens = list(lexer)
            if not tokens or tokens[0] not in {"aletheia", "aletheia.exe"}:
                raise ValueError(f"{example.location}: only aletheia commands can run")
            parsed.append((tokens[1:], []))
        elif parsed:
            parsed[-1][1].append(line)
        else:
            raise ValueError(f"{example.location}: expected a PS> or $ command")
    if not parsed:
        raise ValueError(f"{example.location}: missing aletheia command")
    return parsed


def check_example(example: Example, recipes: dict, root: Path, cli: tuple[str, ...],
                  allow_sandbox: bool) -> Result:
    if example.skip == "needs-ghidra":
        return Result(example.name, "skipped", "docs.needs_ghidra")
    if example.skip == "needs-sandbox" and not (allow_sandbox and sandbox_available()):
        return Result(example.name, "skipped", "docs.needs_sandbox")
    if example.fixture and not isinstance(recipes.get(example.fixture), dict):
        raise ValueError(f"{example.location}: unknown fixture {example.fixture!r}")
    parsed = commands(example)
    with tempfile.TemporaryDirectory(prefix="aletheia-docs-") as temp:
        scratch = Path(temp)
        fixture = None
        if example.fixture:
            fixture = build_fixture(recipes[example.fixture], root, scratch)
            if fixture is None:
                return Result(example.name, "skipped", "docs.fixture_unavailable")
        paths = {"<TMP>": str(scratch)}
        if fixture is not None:
            paths["<FIXTURE>"] = str(fixture)
        substitutions = re.compile(r"<FIXTURE>|<TMP>")

        def substitute(line: str) -> str:
            return substitutions.sub(lambda match: paths[match[0]], line)

        for args, expected in parsed:
            result = subprocess.run(
                [*cli, *(substitute(arg) for arg in args)], cwd=scratch,
                capture_output=True, encoding="utf-8", errors="replace", timeout=TIMEOUT,
            )
            if result.returncode:
                return Result(example.name, "failed", f"CLI exited {result.returncode}: {result.stderr.strip()}")
            observed = iter(result.stdout.splitlines())
            for line in expected:
                pattern = re.compile(re.escape(substitute(line)).replace("<MS>", r"\d+(?:\.\d+)?"))
                if not any(pattern.fullmatch(actual.strip()) for actual in observed):
                    return Result(example.name, "failed", f"output drift: missing expected line {line!r}")
    return Result(example.name, "passed")


def check(book: Path, root: Path, cli: tuple[str, ...], allow_sandbox: bool = False) -> list[Result]:
    with (book / "fixtures.toml").open("rb") as source:
        recipes = tomllib.load(source).get("fixtures", {})
    if not isinstance(recipes, dict):
        raise ValueError("fixtures.toml must contain a [fixtures] table")
    results = []
    for example in examples(book):
        try:
            results.append(check_example(example, recipes, root.resolve(), cli, allow_sandbox))
        except (OSError, ValueError, KeyError, subprocess.TimeoutExpired) as error:
            results.append(Result(example.name, "failed", str(error)))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cli", required=True, type=Path, help="Path to the built Aletheia CLI")
    parser.add_argument("--allow-sandbox", action="store_true", help="Enable examples needing Windows Sandbox")
    args = parser.parse_args()
    cli = args.cli.resolve()
    if not cli.is_file() or cli.suffix.lower() in {".bat", ".cmd"}:
        parser.error("--cli must be an existing executable file")
    try:
        results = check(BOOK, ROOT, (str(cli),), args.allow_sandbox)
    except (OSError, ValueError) as error:
        parser.exit(1, f"docs check failed: {error}\n")
    for result in results:
        detail = f": {result.detail}" if result.detail else ""
        print(f"{result.name}: {result.status}{detail}")
    return int(any(result.status == "failed" for result in results))


if __name__ == "__main__":
    raise SystemExit(main())
