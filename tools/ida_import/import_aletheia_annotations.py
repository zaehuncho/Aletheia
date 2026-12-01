"""Apply an Aletheia annotation manifest to the current IDA database."""

import json
import re
from pathlib import Path


_MAX_BYTES = 2 * 1024 * 1024
_MAX_ROWS = 4352


def _load(path):
    with Path(path).open("rb") as source:
        payload = source.read(_MAX_BYTES + 1)
    if len(payload) > _MAX_BYTES:
        raise ValueError("Annotation files are limited to 2 MiB.")
    try:
        document = json.loads(payload)
    except RecursionError as error:
        raise ValueError("The annotation document is nested too deeply.") from error
    if (
        not isinstance(document, dict)
        or document.get("format") != "aletheia-ida-annotations"
        or type(document.get("schema_version")) is not int
        or document["schema_version"] != 1
        or not isinstance(document.get("sample_sha256"), str)
        or not re.fullmatch(r"[0-9a-f]{64}", document["sample_sha256"])
        or not isinstance(document.get("functions"), list)
        or len(document["functions"]) > _MAX_ROWS
    ):
        raise ValueError("Unsupported Aletheia annotation manifest.")

    addresses = set()
    for row in document["functions"]:
        if not isinstance(row, dict) or not row.keys() <= {"rva", "name", "comment"}:
            raise ValueError("Invalid function annotation.")
        rva = row.get("rva")
        name, comment = row.get("name"), row.get("comment")
        if type(rva) is not int or not 0 < rva <= 0xFFFFFFFF or rva in addresses:
            raise ValueError("Invalid or repeated function RVA.")
        if name is None and comment is None:
            raise ValueError(f"Empty function annotation at RVA {rva:#x}.")
        if name is not None and (
            not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,127}", name)
        ):
            raise ValueError(f"Invalid function name at RVA {rva:#x}.")
        if comment is not None and (
            not isinstance(comment, str)
            or not comment.strip()
            or len(comment.encode("utf-8")) > 1024
            or any((ord(c) < 32 and c not in "\r\n\t") or 127 <= ord(c) <= 159 for c in comment)
        ):
            raise ValueError(f"Invalid function comment at RVA {rva:#x}.")
        addresses.add(rva)
    return document


def apply_file(path):
    import ida_bytes
    import ida_funcs
    import ida_name
    import ida_nalt

    document = _load(path)
    digest = ida_nalt.retrieve_input_file_sha256()
    if not digest or bytes(digest).hex() != document["sample_sha256"]:
        raise ValueError("The report SHA-256 differs from IDA's loaded input file.")

    base = ida_nalt.get_imagebase()
    result = {"names": 0, "comments": 0, "missing_functions": 0, "existing_annotations": 0, "rejected_annotations": 0}
    for row in document["functions"]:
        ea = base + row["rva"]
        function = ida_funcs.get_func(ea)
        if function is None or function.start_ea != ea:
            result["missing_functions"] += 1
            continue
        if name := row.get("name"):
            if ida_bytes.has_user_name(ida_bytes.get_full_flags(ea)):
                result["existing_annotations"] += 1
            elif ida_name.set_name(ea, name, ida_name.SN_CHECK | ida_name.SN_NOWARN):
                result["names"] += 1
            else:
                result["rejected_annotations"] += 1
        if comment := row.get("comment"):
            if ida_funcs.get_func_cmt(function, False):
                result["existing_annotations"] += 1
            elif ida_funcs.set_func_cmt(function, comment, False):
                result["comments"] += 1
            else:
                result["rejected_annotations"] += 1
    return result


def main():
    import ida_kernwin

    path = ida_kernwin.ask_file(False, "*.json", "Open Aletheia annotations")
    if not path:
        return
    try:
        result = apply_file(path)
    except (OSError, ValueError) as error:
        ida_kernwin.warning(f"Aletheia annotation import: {error}")
        return
    summary = ", ".join(f"{count} {label.replace('_', ' ')}" for label, count in result.items())
    ida_kernwin.info(f"Aletheia annotation import: {summary}.")


if __name__ == "__main__":
    main()
