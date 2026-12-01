"""Check DCO sign-offs in commit-message files or in one message on stdin."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys

TRAILER = re.compile(r"([A-Za-z0-9-]+)[ \t]*:[ \t]*(.*)")
SIGN_OFF = re.compile(r"([^<>\x00-\x1f\x7f]+)[ \t]+<([^<>\s@]+@[^<>\s@]+)>")


def has_sign_off(message: str) -> bool:
    """Recognize a name and email in the commit's final trailer paragraph."""
    lines = message.rstrip().splitlines()
    start = len(lines)
    while start and lines[start - 1].strip():
        start -= 1
    if start == 0 or not any(line.strip() for line in lines[:start]):
        return False

    trailers: list[tuple[str, str]] = []
    for line in lines[start:]:
        if line.startswith((" ", "\t")) and trailers:
            key, value = trailers[-1]
            trailers[-1] = (key, f"{value} {line.strip()}".strip())
            continue
        match = TRAILER.fullmatch(line)
        if match is None:
            return False
        key, value = match.groups()
        trailers.append((key.lower(), value.strip()))

    for key, value in trailers:
        if key == "signed-off-by":
            match = SIGN_OFF.fullmatch(value)
            if match is not None and match.group(1).strip():
                return True
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", type=Path, help="one UTF-8 message per file")
    args = parser.parse_args(argv)
    status = 0
    for path in args.files or [None]:
        source = str(path) if path is not None else "stdin"
        try:
            message = (
                path.read_text(encoding="utf-8-sig")
                if path is not None
                else sys.stdin.buffer.read().decode("utf-8-sig")
            )
        except (OSError, UnicodeError) as error:
            print(f"{source}: dco.read_error: {error}", file=sys.stderr)
            status = 2
            continue
        if not has_sign_off(message):
            print(f"{source}: dco.missing_signoff: add a Signed-off-by trailer", file=sys.stderr)
            status = max(status, 1)
    return status


if __name__ == "__main__":
    raise SystemExit(main())
