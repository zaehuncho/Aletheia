"""Dependency-free PE reader for Aletheia's static triage.

Parses just enough of an x86/x64 PE to reason about *how it's protected*:
sections (with Shannon entropy + R/W/X), the entry point and which section holds
it, and the import table (which DLLs, how many functions). Pure `struct` — no
`lief`, no third-party deps — so it stays small and portable and never chokes on
a hostile file (it fails closed to `PEInfo(ok=False, ...)`).
"""
from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field
from typing import List, Optional, cast

_SCN_EXEC = 0x20000000
_SCN_READ = 0x40000000
_SCN_WRITE = 0x80000000
_FILE_DLL = 0x2000
_MACHINE = {0x8664: "x64", 0x014C: "x86", 0xAA64: "arm64", 0x0200: "ia64"}
_MAX_SECTIONS = 96
_MAX_IMPORT_DLLS = 4096
# A global budget, not a per-DLL budget: repeated descriptors must not multiply
# the allowed work by _MAX_IMPORT_DLLS.
_MAX_THUNKS = 100000


def shannon_entropy(data: bytes) -> float:
    """Shannon entropy in bits/byte, 0.0 (uniform) .. 8.0 (random)."""
    if not data:
        return 0.0
    n = len(data)
    ent = 0.0
    for c in Counter(data).values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


@dataclass
class Section:
    name: str
    vaddr: int          # RVA
    vsize: int
    raw_ptr: int
    raw_size: int
    entropy: float
    readable: bool
    writable: bool
    executable: bool

    @property
    def flags(self) -> str:
        return (("R" if self.readable else "-")
                + ("W" if self.writable else "-")
                + ("X" if self.executable else "-"))

    def contains_rva(self, rva: int) -> bool:
        span = max(self.vsize, self.raw_size)
        return self.vaddr <= rva < min(self.vaddr + span, 1 << 32)


@dataclass
class PEInfo:
    ok: bool
    error: str = ""
    is_dll: bool = False
    is_dotnet: bool = False
    machine: int = 0
    arch: str = "?"
    image_base: int = 0
    size_of_image: int = 0
    size_of_headers: int = 0
    entry_rva: int = 0
    entry_section: str = ""
    sections: List[Section] = field(default_factory=list)
    import_dlls: List[str] = field(default_factory=list)
    import_func_count: int = 0
    overall_entropy: float = 0.0
    size: int = 0

    @property
    def headers_only(self) -> bool:
        """False for file-layout parsing, whether successful or failed."""
        return False


@dataclass
class PEHeadersInfo(PEInfo):
    """Header declarations only: raw contents/imports/entropy are unmeasured.

    ``size`` is the supplied header-buffer length, not the complete file size.
    Entropy/count fields retain zero placeholders and must not be interpreted as
    measured zero entropy or proof that the image has no imports. This distinct
    result type is never a replacement for strict on-disk ``parse_bytes``.
    """

    @property
    def headers_only(self) -> bool:
        return True


def _rva_to_off(sections: List[Section], rva: int) -> Optional[int]:
    """Translate only file-backed section bytes (not virtual zero-fill)."""
    for s in sections:
        if s.raw_ptr and s.raw_size and s.contains_rva(rva):
            off = rva - s.vaddr
            if off < s.raw_size:
                return s.raw_ptr + off
    return None


def _rva_range(data: bytes, info: PEInfo, rva: int,
               size: int = 1) -> Optional[tuple[int, int]]:
    """Return (offset, backing-end) only when the whole range is backed.

    The end permits bounded strings/arrays without bleeding into an unrelated
    section or the file overlay. Header RVAs require a declared header size.
    """
    if rva <= 0 or rva + size > 1 << 32:
        return None
    if rva < info.size_of_headers:
        end = min(info.size_of_headers, len(data))
        return (rva, end) if rva + size <= end else None
    for s in info.sections:
        if s.raw_ptr and s.contains_rva(rva):
            delta = rva - s.vaddr
            if delta + size > s.raw_size:
                continue
            off = s.raw_ptr + delta
            end = min(s.raw_ptr + s.raw_size, len(data))
            if off + size <= end:
                return off, end
    return None


def _cstr(data: bytes, off: Optional[int], limit: int = 256) -> str:
    if off is None or off < 0 or off >= len(data):
        return ""
    end = data.find(b"\x00", off, off + limit)
    if end < 0:
        end = min(off + limit, len(data))
    return data[off:end].decode("latin-1", "replace")


def parse(path: str) -> PEInfo:
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError as exc:
        return PEInfo(ok=False, error=f"cannot read: {exc}")
    return parse_bytes(data)


def parse_bytes(data: bytes) -> PEInfo:
    """Parse a complete on-disk PE; all declared section raw bytes must exist."""
    return _parse_pe(data, headers_only=False)


def parse_headers(data: bytes) -> PEHeadersInfo:
    """Parse complete declared headers from a mapped image/header-only buffer.

    Validates DOS/COFF/optional headers, directory declarations, section table,
    declared header extent, and virtual ranges. It deliberately neither follows
    raw file offsets nor walks imports nor computes content entropy: a mapped
    image does not have file layout. Callers receive ``headers_only=True`` even
    for failed parses. Supply at least the declared SizeOfHeaders bytes.
    """
    return cast(PEHeadersInfo, _parse_pe(data, headers_only=True))


def _parse_pe(data: bytes, *, headers_only: bool) -> PEInfo:
    info = (PEHeadersInfo if headers_only else PEInfo)(ok=False, size=len(data))
    if len(data) < 64:
        info.error = "input too short for MZ header"
        return info
    if data[:2] != b"MZ":
        info.error = "no MZ signature at offset 0"
        return info
    try:
        (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
        if e_lfanew + 24 > len(data):
            raise ValueError(f"e_lfanew {e_lfanew:#x} is implausible")
        if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError(f"no PE signature at e_lfanew ({e_lfanew:#x})")
        coff = e_lfanew + 4
        machine, num_sections, _ts, _psym, _nsym, opt_size, characteristics = \
            struct.unpack_from("<HHIIIHH", data, coff)
        opt = coff + 20
        opt_end = opt + opt_size
        if opt_size < 2 or opt_end > len(data):
            raise ValueError("truncated declared optional header")
        (opt_magic,) = struct.unpack_from("<H", data, opt)
        if opt_magic not in (0x10B, 0x20B):
            raise ValueError(f"optional-header magic {opt_magic:#x} is neither PE32 nor PE32+")
        is_plus = opt_magic == 0x20B
        dd_start = 112 if is_plus else 96
        if opt_size < dd_start:
            raise ValueError("truncated declared optional header")
        (entry_rva,) = struct.unpack_from("<I", data, opt + 16)
        (image_base,) = struct.unpack_from("<Q" if is_plus else "<I", data,
                                         opt + (24 if is_plus else 28))
        size_of_image, size_of_headers = struct.unpack_from("<II", data, opt + 56)
        if size_of_headers > len(data):
            raise ValueError("declared headers run past EOF")
        if size_of_image and size_of_headers > size_of_image:
            raise ValueError("declared headers exceed image size")
        (num_dd,) = struct.unpack_from("<I", data, opt + dd_start - 4)
        if num_dd > (opt_size - dd_start) // 8:
            raise ValueError("data directories exceed declared optional header")
        dd_off = opt + dd_start
        import_rva = import_size = 0
        if num_dd > 1:
            import_rva, import_size = struct.unpack_from("<II", data, dd_off + 8)
        is_dotnet = False
        if num_dd > 14:
            clr_rva, clr_size = struct.unpack_from("<II", data, dd_off + 8 * 14)
            is_dotnet = bool(clr_rva and clr_size)
        if not (0 < num_sections <= _MAX_SECTIONS):
            raise ValueError(f"implausible section count: {num_sections}")
        sec_table = opt_end
        sec_end = sec_table + num_sections * 40
        if sec_end > len(data):
            raise ValueError("section table runs past EOF")
        if size_of_headers and sec_end > size_of_headers:
            raise ValueError("section table exceeds declared headers")
        sections = []
        for i in range(num_sections):
            off = sec_table + i * 40
            raw_name = data[off:off + 8].split(b"\x00", 1)[0]
            name = raw_name.decode("latin-1") or f"sect{i}"
            vsize, vaddr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, off + 8)
            (chars,) = struct.unpack_from("<I", data, off + 36)
            if not headers_only and raw_size and (not raw_ptr or raw_ptr + raw_size > len(data)):
                raise ValueError(f"section {i} raw data runs past EOF")
            if vaddr + max(vsize, raw_size) > 1 << 32:
                raise ValueError(f"section {i} virtual range overflows RVA space")
            if size_of_image and vaddr + vsize > size_of_image:
                raise ValueError(f"section {i} exceeds declared image size")
            entropy = (shannon_entropy(data[raw_ptr:raw_ptr + raw_size])
                       if raw_size and not headers_only else 0.0)
            sections.append(Section(
                name=name, vaddr=vaddr, vsize=vsize, raw_ptr=raw_ptr,
                raw_size=raw_size, entropy=entropy,
                readable=bool(chars & _SCN_READ), writable=bool(chars & _SCN_WRITE),
                executable=bool(chars & _SCN_EXEC)))
    except (struct.error, ValueError) as exc:
        info.error = str(exc)
        return info

    # Publish parsed fields only after structural validation. Failed parses do
    # not expose a half-populated section table to downstream analysis.
    info.machine = machine
    info.arch = _MACHINE.get(machine, f"machine_{machine:04x}")
    info.image_base = image_base
    info.size_of_image = size_of_image
    info.size_of_headers = size_of_headers
    info.entry_rva = entry_rva
    info.is_dll = bool(characteristics & _FILE_DLL)
    info.is_dotnet = is_dotnet
    info.sections = sections
    for s in sections:
        if s.contains_rva(entry_rva):
            info.entry_section = s.name
            break
    info.overall_entropy = 0.0 if headers_only else shannon_entropy(data)
    if import_rva and import_size and not headers_only:
        _parse_imports(data, info, import_rva, import_size, is_plus)
    info.ok = True
    return info


def _parse_imports(data: bytes, info: PEInfo, import_rva: int,
                   import_size: int, is_plus: bool) -> None:
    thunk_size = 8 if is_plus else 4
    scanned_thunks = 0
    for i in range(min(_MAX_IMPORT_DLLS, import_size // 20)):
        mapped = _rva_range(data, info, import_rva + i * 20, 20)
        if mapped is None:
            break
        desc, _ = mapped
        oft, ts, fwd, name_rva, ft = struct.unpack_from("<IIIII", data, desc)
        if not any((oft, ts, fwd, name_rva, ft)):
            break
        name_range = _rva_range(data, info, name_rva)
        if name_range is not None:
            off, end = name_range
            name = _cstr(data, off, min(256, end - off))
            if name:
                info.import_dlls.append(name)
        # Bound work globally, including terminators and repeated descriptors.
        thunk_rva = oft or ft
        while scanned_thunks < _MAX_THUNKS:
            mapped = _rva_range(data, info, thunk_rva, thunk_size)
            if mapped is None:
                break
            pos, _ = mapped
            scanned_thunks += 1
            val = int.from_bytes(data[pos:pos + thunk_size], "little")
            if val == 0:
                break
            info.import_func_count += 1
            thunk_rva += thunk_size
