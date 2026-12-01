import json
import re
import sys
from dataclasses import dataclass
from types import SimpleNamespace

import pytest

from tools.ida_export import export_aletheia_annotations as exporter


BASE = 0x7FF800000000
DIGEST = bytes(range(32))
X64, X86 = 0x8664, 0x014C
CDECL, FASTCALL, VARARGS = 0x30, 0x70, 0x40


@dataclass(frozen=True)
class Type:
    spelling: str
    size: int
    kind: str = "opaque"
    pointed: object = None
    shifted: bool = False

    def dstr(self):
        return self.spelling

    def get_size(self):
        return self.size

    def is_ptr(self):
        return self.kind == "pointer"

    def is_shifted_ptr(self):
        return self.shifted

    def get_pointed_object(self):
        return self.pointed

    def is_void(self):
        return self.kind == "void"

    def is_bool(self):
        return self.kind == "bool"

    def is_floating(self):
        return self.kind == "float"

    def is_integral(self):
        return self.kind in ("signed", "unsigned")

    def is_signed(self):
        return self.kind == "signed"

    def is_unsigned(self):
        return self.kind == "unsigned"


VOID = Type("void", 0, "void")
INT64 = Type("__int64", 8)
DWORD = Type("_DWORD", 4)
INT = Type("int", 4, "signed")


def pointer(value, width=8, *, shifted=False):
    return Type(value.spelling + " *", width, "pointer", value, shifted)


def arg(name, value, flags=0):
    return SimpleNamespace(name=name, type=value, flags=flags)


@dataclass(frozen=True)
class Prototype:
    text: str
    result: Type = VOID
    arguments: tuple = ()
    convention: int = CDECL


class TypeInfo:
    def is_func(self):
        return self.prototype is not None

    def dstr(self):
        return self.prototype.text

    def get_cc(self):
        return self.prototype.convention

    def get_func_details(self, details):
        details.rettype = self.prototype.result
        details.extend(self.prototype.arguments)
        return True


class FunctionDetails(list):
    pass


def install_ida(
    monkeypatch,
    entries,
    *,
    names=None,
    prototypes=None,
    nonexecutable=(),
    unbacked=(),
    machine=X64,
    digest=DIGEST,
    header=None,
    is_pe=True,
    printed=True,
):
    names = names or {}
    prototypes = prototypes or {}

    def get_tinfo(tinfo, ea):
        tinfo.prototype = prototypes.get(ea)
        return tinfo.prototype is not None

    def pe_header():
        assert is_pe
        value = header if header is not None else b"PE\0\0" + machine.to_bytes(2, "little")
        return SimpleNamespace(header=lambda: value)

    modules = {
        "ida_bytes": SimpleNamespace(
            get_full_flags=lambda ea: ea, has_user_name=lambda flags: flags in names,
        ),
        "ida_ida": SimpleNamespace(f_PE=11, inf_get_filetype=lambda: 11 if is_pe else 18),
        "ida_kernwin": SimpleNamespace(get_kernel_version=lambda: "9.1"),
        "ida_loader": SimpleNamespace(
            get_fileregion_offset=lambda ea: -1 if ea in unbacked else max(0, ea - BASE),
        ),
        "ida_name": SimpleNamespace(get_name=names.get),
        "ida_nalt": SimpleNamespace(
            retrieve_input_file_sha256=lambda: digest, get_imagebase=lambda: BASE, get_tinfo=get_tinfo,
        ),
        "ida_segment": SimpleNamespace(
            getseg=lambda ea: SimpleNamespace(perm=4 if ea not in nonexecutable else 0),
            SEGPERM_EXEC=4,
        ),
        "ida_typeinf": SimpleNamespace(
            CM_CC_UNKNOWN=0x10, CM_CC_VOIDARG=0x20, CM_CC_CDECL=CDECL, CM_CC_FASTCALL=FASTCALL,
            FAI_HIDDEN=1, FAI_RETPTR=2, FAI_STRUCT=4, FAI_ARRAY=8,
            tinfo_t=TypeInfo, func_type_data_t=FunctionDetails,
        ),
        "idautils": SimpleNamespace(Functions=lambda: iter(entries), peutils_t=pe_header),
        "idc": SimpleNamespace(
            get_type=lambda ea: prototypes[ea].text if printed and ea in prototypes else None,
        ),
    }
    for module, api in modules.items():
        monkeypatch.setitem(sys.modules, module, api)


def decode_as_workbench(payload, machine=X64):
    """Mirror backend_annotations::Report::decode and the project signature rules."""
    def label(value, limit):
        return (
            isinstance(value, str) and value.strip()
            and len(value.encode("utf-8")) <= limit
            and not re.search(r"[\x00-\x1f\x7f-\x9f]", value)
        )

    def ty(value, allow_void):
        base = value.rstrip("*")
        pointers = len(value) - len(base)
        assert pointers <= 2
        if base == "void":
            assert allow_void or pointers != 0
        else:
            assert re.fullmatch(r"bool|char|u?int(?:8|16|32|64)_t|size_t|uintptr_t|float|double", base)

    assert len(payload) <= 4 * 1024 * 1024
    report = json.loads(payload)
    assert report.keys() == {
        "format", "schema_version", "backend", "backend_version", "sample_sha256",
        "pe_machine", "coverage", "functions",
    }
    assert report["format"] == "aletheia-backend-annotations"
    assert type(report["schema_version"]) is int and report["schema_version"] == 1
    assert report["sample_sha256"] == DIGEST.hex() and report["pe_machine"] == machine
    assert label(report["backend"], 64) and label(report["backend_version"], 64)
    coverage, rows = report["coverage"], report["functions"]
    assert coverage.keys() == {
        "functions_scanned", "functions_reported", "analysis_timed_out", "limit_reached",
    }
    assert coverage["functions_scanned"] >= coverage["functions_reported"] == len(rows) <= 4096
    assert type(coverage["analysis_timed_out"]) is bool
    assert coverage["limit_reached"] is None or label(coverage["limit_reached"], 64)
    addresses = set()
    for row in rows:
        assert row.keys() == {
            "rva", "name", "name_source", "signature", "type_source", "prototype", "signature_issue",
        }
        rva = row["rva"]
        assert type(rva) is int and 0 < rva <= 0xFFFFFFFF and rva not in addresses
        addresses.add(rva)
        name = row["name"]
        prototype = row["prototype"]
        signature = row["signature"]
        assert any(value is not None for value in (name, prototype, signature))
        assert (name is not None) == (row["name_source"] is not None)
        assert (prototype is not None or signature is not None) == (row["type_source"] is not None)
        assert row["signature_issue"] is None or (signature is None and prototype is not None)
        assert name is None or re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,127}", name)
        assert prototype is None or label(prototype, 2048)
        for key in ("name_source", "type_source", "signature_issue"):
            assert row[key] is None or label(row[key], 64)
        if signature is not None:
            assert signature.keys() == {"return_type", "parameters"}
            ty(signature["return_type"], True)
            parameters = signature["parameters"]
            assert len(parameters) <= 16
            names = set()
            for parameter in parameters:
                assert parameter.keys() == {"name", "ty"}
                name = parameter["name"]
                assert name not in names and re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]{0,31}", name)
                names.add(name)
                ty(parameter["ty"], False)
    return report


def test_rebased_export_matches_workbench_schema_and_uses_original_identity(tmp_path, monkeypatch):
    valid, name_only, invalid_name, outside, unbacked = (BASE + i for i in range(0x1000, 0x1005))
    description = "__int64 __fastcall Decode(_DWORD flags, const char **output)"
    char = Type("const char", 1)
    install_ida(
        monkeypatch,
        [name_only, valid, valid, invalid_name, BASE, BASE - 4, BASE + 2**32, outside, unbacked],
        names={valid: "Decode", name_only: "Helper", invalid_name: "decorated::Name",
               outside: "OutsideCode", unbacked: "VirtualOnly"},
        prototypes={valid: Prototype(description, INT64, (arg("flags", DWORD),
                     arg("output", pointer(pointer(char)))), FASTCALL)},
        nonexecutable={outside},
        unbacked={unbacked},
    )
    destination = tmp_path / "annotations.json"
    report = exporter.export_file(destination)
    assert report == decode_as_workbench(destination.read_bytes())
    assert report["backend"] == "ida" and report["backend_version"] == "9.1"
    assert report["coverage"] == {
        "functions_scanned": 9, "functions_reported": 2, "analysis_timed_out": False,
        "limit_reached": None,
    }
    first, second = report["functions"]
    assert first["rva"] == 0x1000 and first["name"] == "Decode"
    assert first["prototype"] == description
    assert first["signature"] == {"return_type": "int64_t", "parameters": [
        {"name": "flags", "ty": "uint32_t"}, {"name": "output", "ty": "char**"},
    ]}
    assert second["rva"] == 0x1001 and second["name"] == "Helper"
    assert second["signature"] is None and second["type_source"] is None
    assert list(tmp_path.iterdir()) == [destination]


@pytest.mark.parametrize(
    ("parameters", "convention"),
    [
        ((arg("item", pointer(pointer(pointer(INT, 4), 4), 4)),), CDECL),
        ((arg("empty", VOID),), CDECL),
        ((arg("structure", Type("struct ITEM", 4)),), CDECL),
        ((arg("flags", Type("_DWORD", 8)),), CDECL),
        ((arg("flags", DWORD), arg("flags", DWORD)), CDECL),
        ((arg("this", pointer(INT, 4), flags=1),), CDECL),
        ((arg("shifted", pointer(INT, 4, shifted=True)),), CDECL),
        ((arg("flags", DWORD),), VARARGS),
        ((arg("flags", DWORD),), FASTCALL),
    ],
)
def test_unsupported_signatures_preserve_prototype_text(monkeypatch, parameters, convention):
    ea = BASE + 0x1000
    text = "_DWORD Function(legacy_type argument)"
    install_ida(
        monkeypatch, [ea], machine=X86, printed=False,
        prototypes={ea: Prototype(text, DWORD, parameters, convention)},
    )
    document = exporter.collect_annotations()
    row, = decode_as_workbench(json.dumps(document).encode(), machine=X86)["functions"]
    assert row["name"] is None and row["signature"] is None
    assert row["prototype"] == text and row["signature_issue"] == "unsupported_signature"


def test_x86_void_pointer_parameter_and_void_result_are_representable(monkeypatch):
    ea = BASE + 0x1020
    install_ida(
        monkeypatch, [ea], machine=X86,
        prototypes={ea: Prototype("void Visit(void *value)", VOID, (arg("value", pointer(VOID, 4)),))},
    )
    row, = exporter.collect_annotations()["functions"]
    assert row["signature"] == {"return_type": "void", "parameters": [{"name": "value", "ty": "void*"}]}


@pytest.mark.parametrize(
    ("options", "problem"),
    [
        ({"digest": b"incorrect"}, "SHA-256"),
        ({"digest": None}, "SHA-256"),
        ({"machine": 0xAA64}, "Unsupported PE machine"),
        ({"header": b"PE\0\0"}, "header is missing or invalid"),
        ({"is_pe": False}, "must contain a PE image"),
    ],
)
def test_rejects_missing_identity_or_unsupported_image(monkeypatch, options, problem):
    install_ida(monkeypatch, [], **options)
    with pytest.raises(ValueError, match=problem):
        exporter.collect_annotations()


def test_row_limit_matches_the_backend_report_limit(tmp_path, monkeypatch):
    entries = range(BASE + 0x1000, BASE + 0x1000 + 4097)
    install_ida(monkeypatch, entries, names={ea: f"Function_{i}" for i, ea in enumerate(entries)})
    destination = tmp_path / "annotations.json"
    exporter.export_file(destination)
    report = decode_as_workbench(destination.read_bytes())
    assert report["coverage"]["limit_reached"] == "function_report_limit"
    assert report["coverage"]["functions_scanned"] == len(report["functions"]) == 4096


def test_scan_limit_counts_entries_even_when_they_supply_no_annotations(monkeypatch):
    install_ida(monkeypatch, [BASE] * 65_537)
    report = exporter.collect_annotations()
    assert report["coverage"] == {
        "functions_scanned": 65_536, "functions_reported": 0, "analysis_timed_out": False,
        "limit_reached": "function_scan_limit",
    }


def test_utf8_record_budget_limits_long_prototypes(tmp_path, monkeypatch):
    entries = range(BASE + 0x1000, BASE + 0x1000 + 4097)
    proto = Prototype("λ" + "🚀" * 600, convention=VARARGS)
    install_ida(monkeypatch, entries, prototypes=dict.fromkeys(entries, proto))
    destination = tmp_path / "annotations.json"
    exporter.export_file(destination)
    report = decode_as_workbench(destination.read_bytes())
    coverage = report["coverage"]
    assert coverage["limit_reached"] == "report_byte_limit"
    assert 0 < coverage["functions_reported"] < 4096
    rows = report["functions"]
    assert rows[0]["prototype"] == "λ" + "🚀" * 510 + "…"
    size = sum(len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode()) + 1 for row in rows)
    assert size <= 3 * 1024 * 1024 < size + len(json.dumps(rows[-1], ensure_ascii=False).encode())


def test_failed_publish_preserves_destination_and_removes_tempfile(tmp_path, monkeypatch):
    ea = BASE + 0x1000
    install_ida(monkeypatch, [ea], names={ea: "Function"})
    destination = tmp_path / "annotations.json"
    destination.write_text("previous report", encoding="utf-8")

    def fail_replace(_source, _destination):
        raise PermissionError("file in use")

    monkeypatch.setattr(exporter.os, "replace", fail_replace)
    with pytest.raises(PermissionError, match="file in use"):
        exporter.export_file(destination)
    assert destination.read_text(encoding="utf-8") == "previous report"
    assert list(tmp_path.iterdir()) == [destination]
