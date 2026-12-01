"""Deterministic PE fixtures and live Python parity oracle; never executes PEs.

Rust launches this script once, consumes identical bytes and compares serialized
parser fields plus detector verdicts. No machine-local executable or network is
needed. Kept dependency-free so the Rust CI job only needs Python installed.
"""
from __future__ import annotations

import json
import random
import struct
import sys
from collections.abc import Iterator
from dataclasses import asdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(ROOT))

from aletheia.detect import analyze  # noqa: E402
from aletheia.pe import parse_bytes  # noqa: E402


def make_pe(*, plus=True, machine=None, imports=True) -> bytearray:
    """Two sections; raw .text is deliberately larger than VirtualSize."""
    out = bytearray(0x800)
    out[:2] = b"MZ"
    struct.pack_into("<I", out, 0x3C, 0x80)
    out[0x80:0x84] = b"PE\0\0"
    opt_size = 240 if plus else 224
    struct.pack_into("<HHIIIHH", out, 0x84,
                     machine or (0x8664 if plus else 0x14C), 2, 0, 0, 0,
                     opt_size, 0x22)
    opt = 0x98
    struct.pack_into("<H", out, opt, 0x20B if plus else 0x10B)
    struct.pack_into("<I", out, opt + 16, 0x11F0)
    struct.pack_into("<Q" if plus else "<I", out,
                     opt + (24 if plus else 28), 0x140000000 if plus else 0x400000)
    struct.pack_into("<II", out, opt + 56, 0x3000, 0x400)
    dd = opt + (112 if plus else 96)
    struct.pack_into("<I", out, dd - 4, 16)
    sec = opt + opt_size
    for i, (name, vsize, rva, raw, flags) in enumerate([
            (b".text", 0x180, 0x1000, 0x400, 0x60000020),
            (b".idata", 0x300, 0x2000, 0x600, 0x40000040)]):
        at = sec + i * 40
        out[at:at + 8] = name.ljust(8, b"\0")
        struct.pack_into("<IIII", out, at + 8, vsize, rva, 0x200, raw)
        struct.pack_into("<I", out, at + 36, flags)
    out[0x400:0x600] = b"\x90" * 511 + b"\xc3"
    if imports:
        struct.pack_into("<II", out, dd + 8, 0x2000, 40)
        struct.pack_into("<IIIII", out, 0x600, 0x2080, 0, 0, 0x2040, 0x2080)
        out[0x640:0x64D] = b"KERNEL32.dll\0"
        struct.pack_into("<QQQ" if plus else "<III", out, 0x680,
                         (1 << (63 if plus else 31)) | 7, 0x20C0, 0)
    return out


def fixtures() -> list[tuple[str, bytes, bool]]:
    cases = []

    def add(name, out, valid=True):
        cases.append((name, bytes(out), valid))

    add("x64-imports-raw-tail-entry", make_pe())
    add("x86-imports", make_pe(plus=False))
    add("arm64", make_pe(machine=0xAA64))
    add("ia64", make_pe(machine=0x0200))
    add("unknown-machine", make_pe(machine=0x01C4))
    out = make_pe(imports=False)
    out[0x188:0x190] = b"UPX1\0\0\0\0"
    struct.pack_into("<I", out, 0x188 + 36, 0xE0000020)
    out[0x400:0x600] = bytes(range(256)) * 2
    add("packed-upx-entropy-rwx", out)
    out = make_pe(imports=False)
    out[0x188:0x190] = b"\0" * 8
    out[0x1B0:0x1B8] = b".\xff\0\0\0\0\0\0"
    out[0x640:0x648] = b"LETHE01\0"
    add("empty-latin1-names-lethe", out)
    out = make_pe(imports=False)
    struct.pack_into("<II", out, 0x108 + 14 * 8, 0x2100, 72)
    add("managed", out)
    out = make_pe()
    struct.pack_into("<II", out, 0x110, 0x2200, 40)
    out.extend(b"\x41" * 0x100)
    add("virtual-zero-fill-not-file-backed", out)
    out = make_pe()
    struct.pack_into("<I", out, 0x114, 20)
    struct.pack_into("<IIIII", out, 0x614, 0x2080, 0, 0, 0x2040, 0x2080)
    add("descriptor-size-bound", out)
    out = make_pe()
    struct.pack_into("<I", out, 0x600, 0x21F8)
    struct.pack_into("<Q", out, 0x7F8, 0x8000000000000001)
    out.extend(b"\x41" * 0x100)
    add("thunk-cannot-read-overlay", out)
    out = make_pe()
    struct.pack_into("<I", out, 0x60C, 0x21FC)
    out[0x7FC:0x800] = b"TAIL"
    out.extend(b"OVERLAY\0")
    add("name-cannot-read-overlay", out)
    out = make_pe(imports=False)
    struct.pack_into("<II", out, 0x110, 0x280, 40)
    struct.pack_into("<IIIII", out, 0x280, 0x300, 0, 0, 0x320, 0x300)
    struct.pack_into("<QQ", out, 0x300, 0x8000000000000001, 0)
    out[0x320:0x329] = b"test.dll\0"
    add("header-backed-imports", out)
    out = make_pe()
    struct.pack_into("<IIIII", out, 0x600, 0, 1, 0, 0, 0)
    struct.pack_into("<IIIII", out, 0x614, 0x2080, 0, 0, 0x2040, 0x2080)
    struct.pack_into("<I", out, 0x114, 60)
    add("all-five-fields-null-terminator", out)
    out = make_pe()
    struct.pack_into("<Q", out, 0x98 + 24, 0xAB00000000000001)
    struct.pack_into("<H", out, 0x96, 0x2022)
    add("dll-large-integer-image-base", out)
    out = make_pe(imports=False)
    out[0x400:0x800] = bytes(range(256)) * 4
    add("equal-entropy-witness-order", out)
    for plus, size in ((True, 112), (False, 96)):
        out = make_pe(plus=plus, imports=False)
        old_size = 240 if plus else 224
        struct.pack_into("<H", out, 0x94, size)
        struct.pack_into("<I", out, 0x98 + size - 4, 0)
        out[0x98 + size:0x98 + size + 80] = out[0x98 + old_size:0x98 + old_size + 80]
        add(f"minimum-optional-header-pe{64 if plus else 32}", out)
    for name, offset, fmt, value in [
            ("short-declared-optional-header", 0x94, "H", 2),
            ("bad-optional-magic", 0x98, "H", 0x777),
            ("directories-beyond-declared-header", 0x104, "I", 17),
            ("zero-sections", 0x86, "H", 0),
            ("excessive-sections", 0x86, "H", 97),
            ("raw-body-outside-file", 0x188 + 20, "I", 0xFFFFFFFF),
            ("virtual-range-overflow", 0x188 + 12, "I", 0xFFFFFFF0),
            ("headers-outside-file", 0x98 + 60, "I", 0x900),
            ("headers-outside-image", 0x98 + 56, "I", 0x300),
            ("section-table-outside-headers", 0x98 + 60, "I", 0x1C0),
            ("section-outside-image", 0x98 + 56, "I", 0x2100)]:
        out = make_pe()
        struct.pack_into("<" + fmt, out, offset, value)
        add(name, out, valid=False)
    add("truncated-section-table", make_pe()[:0x1B1], valid=False)
    add("truncated-optional-header", make_pe()[:0x9A], valid=False)
    add("empty", b"", valid=False)
    add("not-mz", b"x" * 128, valid=False)
    return cases


def reference(data: bytes) -> dict:
    info = parse_bytes(data)
    if not info.ok:
        return {"pe": {"ok": False, "error": info.error}, "verdict": None}
    pe = asdict(info)
    del pe["size"]
    pe["error"] = None
    pe["entry_section"] = pe["entry_section"] or None
    pe["n_sections"] = len(info.sections)
    return {"pe": pe, "verdict": asdict(analyze(info, data))}


def desktop_smoke_sample() -> bytes:
    """Stripped x64 sample with a direct call from RVA 0x1001 to 0x1010."""
    out = make_pe(imports=False)
    struct.pack_into("<I", out, 0x98 + 16, 0x1000)
    out[0x400:0x407] = b"\x90\xe8\x0a\x00\x00\x00\xc3"
    out[0x410] = 0xC3
    return bytes(out)


def fuzz_fixtures() -> Iterator[tuple[str, bytes]]:
    """Deterministic mutations centered on parsed fields and import data."""
    rng = random.Random(0xA1E7)
    seeds = {name: data for name, data, _ in fixtures()}
    for name, dd, section in (
            ("x64-imports-raw-tail-entry", 0x108, 0x188),
            ("x86-imports", 0xF8, 0x178),
            ("header-backed-imports", 0x108, 0x188),
            ("thunk-cannot-read-overlay", 0x108, 0x188)):
        seed = seeds[name]
        spans = ((0x3C, 0x40), (0x84, 0x98), (0x98, dd), (dd, dd + 0x80),
                 (section, section + 80), (0x280, 0x330), (0x600, 0x700),
                 (0x7F0, 0x800))
        for index in range(192):
            data = bytearray(seed)
            start, end = spans[index % len(spans)]
            width = rng.choice((1, 2, 4, 8) if end - start >= 8 else (1, 2, 4))
            at = rng.randrange(start, end - width + 1)
            mask = (1 << (8 * width)) - 1
            old = int.from_bytes(data[at:at + width], "little")
            value = rng.choice((0, mask, (old - 1) & mask, (old + 1) & mask,
                                old ^ (1 << rng.randrange(8 * width)), rng.getrandbits(8 * width)))
            data[at:at + width] = (old ^ 1 if value == old else value).to_bytes(width, "little")
            if index % 13 == 0:
                del data[rng.randrange(len(data)):]
            yield f"{name}-mutation-{index}-at-{at:x}", bytes(data)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--desktop-smoke":
        with Path(sys.argv[2]).open("xb") as sample:
            sample.write(desktop_smoke_sample())
    elif len(sys.argv) == 1:
        print(json.dumps([{"name": name, "hex": data.hex(), "valid": valid,
                           **reference(data)}
                          for name, data, valid in fixtures()], ensure_ascii=True))
    elif sys.argv[1:] == ["--fuzz"]:
        for name, data in fuzz_fixtures():
            print(json.dumps({"name": name, "hex": data.hex(), **reference(data)},
                             ensure_ascii=True))
    else:
        sys.exit("Usage: pe_parity.py [--desktop-smoke OUTPUT | --fuzz]")
