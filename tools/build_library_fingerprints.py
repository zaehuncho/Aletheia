"""Generate a hash-only catalog from locally installed MSVC x64 archives."""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_BODY = 4096
HEAD_BYTES = 32
MAX_LINKER_NAME = 512
X64 = 0x8664
# Microsoft COFF flags for code, COMDAT, execute, and extended relocations.
CODE_COMDAT = 0x20001020
RELOC_OVERFLOW = 0x01000000


def archive_members(data: bytes):
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("input is not a COFF archive")
    contents = memoryview(data)
    offset = 8
    while offset < len(data):
        header = contents[offset:offset + 60].tobytes()
        if len(header) != 60 or header[58:] != b"`\n":
            raise ValueError("invalid COFF archive member header")
        size = int(header[48:58].decode("ascii").strip())
        start = offset + 60
        end = start + size
        if size < 0 or end > len(data):
            raise ValueError("COFF archive member extends beyond the file")
        if not header[:16].rstrip().startswith(b"#1/"):
            yield start, contents[start:end]
        offset = end + (size & 1)


def linker_name(record: memoryview, strings: memoryview) -> str | None:
    if record[:4] == b"\0\0\0\0":
        offset = struct.unpack_from("<I", record, 4)[0]
        if not 4 <= offset < len(strings):
            return None
        raw = strings[offset:offset + MAX_LINKER_NAME + 1].tobytes()
        name, end, _ = raw.partition(b"\0")
        if not end:
            return None
    else:
        name = record[:8].tobytes().split(b"\0", 1)[0]
    if not name or any(byte < 0x21 or byte > 0x7e for byte in name):
        return None
    return name.decode("ascii")


def object_fingerprints(data: memoryview):
    if len(data) < 20 or struct.unpack_from("<H", data)[0] != X64:
        return
    _, section_count, _, symbol_offset, symbol_count, optional_size, _ = struct.unpack_from("<HHIIIHH", data)
    sections_end = 20 + section_count * 40
    strings_at = symbol_offset + symbol_count * 18
    if optional_size or not sections_end <= symbol_offset <= strings_at <= len(data) - 4:
        return
    string_size = struct.unpack_from("<I", data, strings_at)[0]
    if not 4 <= string_size <= len(data) - strings_at:
        return
    strings = data[strings_at:strings_at + string_size]
    candidates: dict[int, tuple[int, memoryview]] = {}
    for index in range(section_count):
        offset = 20 + index * 40
        _, _, size, raw, _, _, relocations, _, flags = struct.unpack_from("<IIIIIIHHI", data, offset + 8)
        if (flags & CODE_COMDAT == CODE_COMDAT and not flags & RELOC_OVERFLOW and not relocations
                and HEAD_BYTES <= size <= MAX_BODY and sections_end <= raw <= symbol_offset - size):
            candidates[index + 1] = raw, data[raw:raw + size]

    names: dict[int, list[str | None]] = {}
    index = 0
    while index < symbol_count:
        offset = symbol_offset + index * 18
        record = data[offset:offset + 18]
        value, section, kind, storage, auxiliaries = struct.unpack_from("<IhHBB", record, 8)
        index += 1 + auxiliaries
        if index > symbol_count:
            return
        if section in candidates and (kind & 0x30) == 0x20:
            valid = value == 0 and storage == 2
            names.setdefault(section, []).append(linker_name(record, strings) if valid else None)

    for section, (raw, code) in candidates.items():
        aliases = names.get(section, [])
        if not aliases or None in aliases or len(set(code)) < 12:
            continue
        head = hashlib.sha256(code[:HEAD_BYTES]).hexdigest()[:16]
        digest = hashlib.sha256(code).hexdigest()
        for name in sorted(set(aliases)):
            yield head, len(code), digest, name, raw


def generate(paths: list[Path], toolset: str, sdk: str) -> dict:
    libraries = []
    rows = set()
    for number, path in enumerate(sorted(paths, key=lambda item: item.name.lower())):
        with path.open("rb") as archive:
            data = archive.read(MAX_ARCHIVE + 1)
        if len(data) > MAX_ARCHIVE:
            raise ValueError(f"archive exceeds limit: {path.name}")
        libraries.append({"name": path.name, "sha256": hashlib.sha256(data).hexdigest()})
        for member, blob in archive_members(data):
            for head, length, digest, name, raw in object_fingerprints(blob):
                rows.add((head, length, digest, name, number, member + raw))
    return {"schema": 1, "machine": X64, "toolset": toolset, "sdk": sdk,
            "libraries": libraries, "records": sorted(rows)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--toolset", required=True)
    parser.add_argument("--sdk", required=True)
    parser.add_argument("--mirror", type=Path, help="write the same catalog for the other engine")
    parser.add_argument("archives", nargs="+", type=Path)
    args = parser.parse_args()
    if len({path.name.lower() for path in args.archives}) != len(args.archives):
        parser.error("archive basenames must be unique")
    document = generate(args.archives, args.toolset, args.sdk)
    if not document["records"]:
        parser.error("no relocation-free x64 COMDAT functions were found")
    encoded = (json.dumps(document, ensure_ascii=True, separators=(",", ":")) + "\n").encode("ascii")
    for path in (args.output, args.mirror):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(encoded)
    print(f"{len(document['records'])} fingerprints from {len(document['libraries'])} archives")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
