"""Parser boundary regressions; fixtures are shared with the live Rust oracle."""
import importlib.util
import struct
from dataclasses import asdict
from pathlib import Path

import pytest

from aletheia import pe

SCRIPT = (Path(__file__).resolve().parents[1] / "rust" / "aletheia-core"
          / "tests" / "fixtures" / "pe_parity.py")
SPEC = importlib.util.spec_from_file_location("pe_parity_fixtures", SCRIPT)
FIXTURES = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FIXTURES)
CASES = {name: data for name, data, _ in FIXTURES.fixtures()}
VALID = [name for name, _, valid in FIXTURES.fixtures() if valid]
INVALID = [name for name, _, valid in FIXTURES.fixtures() if not valid]


@pytest.mark.parametrize("name", VALID)
def test_valid_shared_fixtures(name):
    info = pe.parse_bytes(CASES[name])
    assert info.ok, (name, info.error)
    assert len(info.sections) == 2
    assert info.size_of_image == 0x3000
    assert info.size_of_headers == 0x400


@pytest.mark.parametrize("name", INVALID)
def test_malformed_shared_fixtures_fail_closed(name):
    info = pe.parse_bytes(CASES[name])
    assert not info.ok, name
    assert info.error
    assert not info.sections, "no partial parse should escape to downstream analysis"


def test_every_prefix_is_rejected_without_exception():
    full = bytes(FIXTURES.make_pe())
    assert pe.parse_bytes(full).ok
    for length in range(len(full)):
        assert not pe.parse_bytes(full[:length]).ok, length


def test_file_backing_not_virtual_section_membership():
    info = pe.parse_bytes(CASES["x64-imports-raw-tail-entry"])
    assert info.entry_section == ".text"
    assert pe._rva_to_off(info.sections, 0x11F0) == 0x5F0
    assert info.sections[1].contains_rva(0x2200)
    assert pe._rva_to_off(info.sections, 0x2200) is None
    assert pe.parse_bytes(CASES["virtual-zero-fill-not-file-backed"]).import_func_count == 0


@pytest.mark.parametrize("name,count,dlls", [
    ("x64-imports-raw-tail-entry", 2, ["KERNEL32.dll"]),
    ("x86-imports", 2, ["KERNEL32.dll"]),
    ("descriptor-size-bound", 2, ["KERNEL32.dll"]),
    ("thunk-cannot-read-overlay", 1, ["KERNEL32.dll"]),
    ("name-cannot-read-overlay", 2, ["TAIL"]),
    ("header-backed-imports", 1, ["test.dll"]),
    ("all-five-fields-null-terminator", 2, ["KERNEL32.dll"]),
])
def test_import_ranges_are_bounded(name, count, dlls):
    info = pe.parse_bytes(CASES[name])
    assert info.import_func_count == count
    assert info.import_dlls == dlls


def test_thunk_scan_budget_is_global(monkeypatch):
    data = FIXTURES.make_pe()
    struct.pack_into("<IIIII", data, 0x614, 0x2080, 0, 0, 0x2040, 0x2080)
    monkeypatch.setattr(pe, "_MAX_THUNKS", 3)
    assert pe.parse_bytes(data).import_func_count == 2


def test_descriptor_budget_is_bounded(monkeypatch):
    data = FIXTURES.make_pe()
    struct.pack_into("<IIIII", data, 0x614, 0x2080, 0, 0, 0x2040, 0x2080)
    monkeypatch.setattr(pe, "_MAX_IMPORT_DLLS", 1)
    info = pe.parse_bytes(data)
    assert info.import_func_count == 2
    assert info.import_dlls == ["KERNEL32.dll"]


def test_minimum_optional_headers_without_directories_are_supported():
    for plus, size in ((True, 112), (False, 96)):
        data = FIXTURES.make_pe(plus=plus, imports=False)
        old_size = 240 if plus else 224
        struct.pack_into("<H", data, 0x94, size)
        struct.pack_into("<I", data, 0x98 + size - 4, 0)
        data[0x98 + size:0x98 + size + 80] = data[0x98 + old_size:0x98 + old_size + 80]
        info = pe.parse_bytes(data)
        assert info.ok, info.error
        assert len(info.sections) == 2


def test_mapped_header_api_preserves_structure_without_claiming_file_analysis():
    full_bytes = CASES["x64-imports-raw-tail-entry"]
    full = pe.parse_bytes(full_bytes)
    headers = pe.parse_headers(full_bytes[:full.size_of_headers])
    assert full.ok and not full.headers_only
    assert headers.ok and headers.headers_only
    assert isinstance(headers, pe.PEHeadersInfo)
    assert not pe.parse_bytes(full_bytes[:full.size_of_headers]).ok
    for field in ("machine", "arch", "image_base", "size_of_image", "size_of_headers",
                  "entry_rva", "entry_section", "is_dll", "is_dotnet"):
        assert getattr(headers, field) == getattr(full, field)
    assert headers.size == full.size_of_headers
    assert headers.import_func_count == 0 and headers.import_dlls == []
    assert headers.overall_entropy == 0.0
    assert all(section.entropy == 0.0 for section in headers.sections)
    assert full.import_func_count == 2 and full.overall_entropy > 0
    # Full-file JSON fields remain compatible with the actual Rust parity
    # oracle; the explicit header-only API returns a distinct marked type.
    assert "headers_only" not in asdict(full)


def test_header_api_never_walks_imports_or_measures_entropy(monkeypatch):
    def unexpected_analysis(*args):
        pytest.fail("header-only parsing must not analyze file contents")

    monkeypatch.setattr(pe, "_parse_imports", unexpected_analysis)
    monkeypatch.setattr(pe, "shannon_entropy", unexpected_analysis)
    assert pe.parse_headers(CASES["header-backed-imports"]).ok


def test_header_api_requires_complete_declared_headers():
    data = CASES["x64-imports-raw-tail-entry"][:0x400]
    assert pe.parse_headers(data).ok
    for length in range(len(data)):
        parsed = pe.parse_headers(data[:length])
        assert not parsed.ok, length
        assert parsed.headers_only
        assert parsed.sections == []


@pytest.mark.parametrize("name", [name for name in INVALID if name != "raw-body-outside-file"])
def test_malformed_header_declarations_fail_closed(name):
    info = pe.parse_headers(CASES[name])
    assert not info.ok, name
    assert info.error and info.headers_only
    assert info.sections == []


def test_header_api_does_not_interpret_raw_offsets_as_mapped_offsets():
    data = CASES["raw-body-outside-file"][:0x400]
    info = pe.parse_headers(data)
    assert info.ok and info.headers_only
    assert info.sections[0].raw_ptr == 0xFFFFFFFF
    assert info.sections[0].entropy == 0.0
    assert not pe.parse_bytes(data).ok
