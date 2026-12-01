"""Export names and prototypes from the current IDA PE database to Aletheia."""

import json
import os
import re
import tempfile
import unicodedata
from pathlib import Path


_MAX_SCANNED = 65_536
_MAX_ROWS = 4_096
_MAX_RECORD_BYTES = 3 * 1024 * 1024
_MAX_PARAMETERS = 16
_POINTER_WIDTH = {0x014C: 4, 0x8664: 8}
_FUNCTION_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,127}")
_PARAMETER_NAME = re.compile(r"[A-Za-z_][A-Za-z_0-9]{0,31}")
_IDA_SCALARS = {
    "_BYTE": (1, "uint8_t"),
    "_WORD": (2, "uint16_t"),
    "_DWORD": (4, "uint32_t"),
    "_QWORD": (8, "uint64_t"),
    "__int64": (8, "int64_t"),
    "signed __int64": (8, "int64_t"),
    "unsigned __int64": (8, "uint64_t"),
}


def _machine(idautils, ida_ida):
    if ida_ida.inf_get_filetype() != ida_ida.f_PE:
        raise ValueError("The current IDA database must contain a PE image.")
    # peutils_t returns the loader's $ PE header value, beginning with the
    # PE signature and the COFF Machine field.
    header = idautils.peutils_t().header()
    if not isinstance(header, (bytes, bytearray, memoryview)):
        raise ValueError("IDA did not provide a PE header.")
    header = bytes(header[:6])
    if len(header) != 6 or header[:4] != b"PE\0\0":
        raise ValueError("IDA's PE header is missing or invalid.")
    machine = int.from_bytes(header[4:], "little")
    if machine not in _POINTER_WIDTH:
        raise ValueError(f"Unsupported PE machine {machine:#06x}.")
    return machine


def _label(value, limit):
    return (
        isinstance(value, str)
        and bool(value.strip())
        and not any(unicodedata.category(c) in {"Cc", "Cs"} for c in value)
        and len(value.encode("utf-8")) <= limit
    )


def _prototype(text):
    if not isinstance(text, str):
        return None
    text = text.strip().translate({ord("\r"): " ", ord("\n"): " ", ord("\t"): " "})
    if len(text) > 512:
        text = text[:511] + "…"
    return text if _label(text, 2048) else None


def _type(value, pointer_width, depth=0):
    if value.is_ptr():
        if depth == 2 or value.get_size() != pointer_width or value.is_shifted_ptr():
            return None
        pointed = _type(value.get_pointed_object(), pointer_width, depth + 1)
        return pointed + "*" if pointed else None
    if value.is_void():
        return "void"
    size = value.get_size()
    spelling = " ".join(
        word for word in value.dstr().split() if word not in {"const", "volatile", "restrict"}
    )
    if spelling in _IDA_SCALARS:
        expected, normalized = _IDA_SCALARS[spelling]
        return normalized if size == expected else None
    if value.is_bool():
        return "bool" if size == 1 else None
    if spelling == "char":
        return "char" if size == 1 else None
    if value.is_floating():
        return {4: "float", 8: "double"}.get(size)
    if value.is_integral() and size in {1, 2, 4, 8}:
        if value.is_signed():
            return f"int{size * 8}_t"
        if value.is_unsigned():
            return f"uint{size * 8}_t"
    return None


def _signature(tinfo, pointer_width, ida_typeinf):
    conventions = {ida_typeinf.CM_CC_UNKNOWN, ida_typeinf.CM_CC_VOIDARG, ida_typeinf.CM_CC_CDECL}
    if pointer_width == 8:
        conventions.add(ida_typeinf.CM_CC_FASTCALL)
    if tinfo.get_cc() not in conventions:
        return None
    details = ida_typeinf.func_type_data_t()
    if not tinfo.get_func_details(details) or len(details) > _MAX_PARAMETERS:
        return None
    return_type = _type(details.rettype, pointer_width)
    if return_type is None:
        return None
    adapted = (
        ida_typeinf.FAI_HIDDEN | ida_typeinf.FAI_RETPTR | ida_typeinf.FAI_STRUCT | ida_typeinf.FAI_ARRAY
    )
    parameters = []
    names = set()
    for parameter in details:
        if parameter.flags & adapted or not _PARAMETER_NAME.fullmatch(parameter.name or ""):
            return None
        ty = _type(parameter.type, pointer_width)
        if ty in (None, "void") or parameter.name in names:
            return None
        names.add(parameter.name)
        parameters.append({"name": parameter.name, "ty": ty})
    return {"return_type": return_type, "parameters": parameters}


def _entry(ea, rva, pointer_width):
    import ida_bytes
    import ida_name
    import ida_nalt
    import ida_typeinf
    import idc

    name = ida_name.get_name(ea) if ida_bytes.has_user_name(ida_bytes.get_full_flags(ea)) else None
    if not name or not _FUNCTION_NAME.fullmatch(name):
        name = None
    tinfo = ida_typeinf.tinfo_t()
    signature = None
    prototype = None
    if ida_nalt.get_tinfo(tinfo, ea) and tinfo.is_func():
        prototype = _prototype(idc.get_type(ea)) or _prototype(tinfo.dstr())
        signature = _signature(tinfo, pointer_width, ida_typeinf)
    if name is None and signature is None and prototype is None:
        return None
    return {
        "rva": rva,
        "name": name,
        "name_source": "ida_name" if name else None,
        "signature": signature,
        "type_source": "ida_type" if signature is not None or prototype else None,
        "prototype": prototype,
        "signature_issue": "unsupported_signature" if signature is None and prototype else None,
    }


def _encoded(document):
    return json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def collect_annotations():
    """Return the versioned report for the current IDA database."""
    import ida_ida
    import ida_kernwin
    import ida_loader
    import ida_nalt
    import ida_segment
    import idautils

    machine = _machine(idautils, ida_ida)
    version = ida_kernwin.get_kernel_version()
    if not _label(version, 64):
        raise ValueError("IDA did not provide a valid kernel version.")
    digest = ida_nalt.retrieve_input_file_sha256()
    if not isinstance(digest, (bytes, bytearray, memoryview)) or len(digest) != 32:
        raise ValueError("IDA did not provide the input file SHA-256.")
    base = ida_nalt.get_imagebase()
    width = _POINTER_WIDTH[machine]
    rows = []
    seen = set()
    scanned = 0
    remaining = _MAX_RECORD_BYTES
    limit = None
    for ea in idautils.Functions():
        if scanned == _MAX_SCANNED or len(rows) == _MAX_ROWS:
            limit = "function_scan_limit" if scanned == _MAX_SCANNED else "function_report_limit"
            break
        scanned += 1
        rva = ea - base
        if not 0 < rva <= 0xFFFFFFFF or rva in seen:
            continue
        seen.add(rva)
        segment = ida_segment.getseg(ea)
        if not segment or not (segment.perm & ida_segment.SEGPERM_EXEC):
            continue
        if ida_loader.get_fileregion_offset(ea) < 0:
            continue
        row = _entry(ea, rva, width)
        if row is None:
            continue
        size = len(_encoded(row)) + 1
        if size > remaining:
            limit = "report_byte_limit"
            break
        remaining -= size
        rows.append(row)
    rows.sort(key=lambda row: row["rva"])
    return {
        "format": "aletheia-backend-annotations",
        "schema_version": 1,
        "backend": "ida",
        "backend_version": version,
        "sample_sha256": bytes(digest).hex(),
        "pe_machine": machine,
        "coverage": {
            "functions_scanned": scanned,
            "functions_reported": len(rows),
            "analysis_timed_out": False,
            "limit_reached": limit,
        },
        "functions": rows,
    }


def export_file(destination):
    report = collect_annotations()
    destination = Path(destination)
    staging = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=destination.parent, prefix=".aletheia-ida-", suffix=".tmp", delete=False
        ) as stream:
            staging = Path(stream.name)
            stream.write(_encoded(report) + b"\n")
        os.replace(staging, destination)
        staging = None
    finally:
        if staging is not None:
            staging.unlink(missing_ok=True)
    return report


def main():
    import ida_kernwin

    destination = ida_kernwin.ask_file(True, "*.json", "Export Aletheia annotations")
    if not destination:
        return
    try:
        report = export_file(destination)
    except (ValueError, OSError) as error:
        ida_kernwin.warning(f"Aletheia annotation export: {error}")
        return
    count = report["coverage"]["functions_reported"]
    limit = report["coverage"]["limit_reached"]
    summary = f"Exported {count} function annotations."
    if limit is not None:
        summary += f" Stopped at the {limit.replace('_', ' ')}."
    ida_kernwin.info(summary)


if __name__ == "__main__":
    main()
