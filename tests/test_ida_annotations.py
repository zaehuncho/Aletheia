import json
import sys
from types import SimpleNamespace

import pytest

from tools.ida_import.import_aletheia_annotations import apply_file


def test_import_checks_identity_and_rebases_exact_function_entries(tmp_path, monkeypatch):
    base = 0x7FF800000000
    digest = bytes(range(32))
    start = base + 0x1008
    protected = base + 0x1010
    functions = {ea: SimpleNamespace(start_ea=ea) for ea in (start, protected)}
    names, comments = {}, {}

    def set_name(ea, name, flags):
        assert flags == 3
        names[ea] = name
        return True

    def set_comment(function, comment, repeatable):
        assert not repeatable
        comments[function.start_ea] = comment
        return True

    monkeypatch.setitem(sys.modules, "ida_nalt", SimpleNamespace(
        retrieve_input_file_sha256=lambda: digest, get_imagebase=lambda: base,
    ))
    monkeypatch.setitem(sys.modules, "ida_bytes", SimpleNamespace(
        get_full_flags=lambda ea: ea, has_user_name=lambda flags: flags == protected,
    ))
    monkeypatch.setitem(sys.modules, "ida_name", SimpleNamespace(
        set_name=set_name, SN_CHECK=1, SN_NOWARN=2,
    ))
    monkeypatch.setitem(sys.modules, "ida_funcs", SimpleNamespace(
        get_func=lambda ea: functions.get(ea) or (functions[start] if ea == start + 1 else None),
        get_func_cmt=lambda function, repeatable: "Existing" if function.start_ea == protected else None,
        set_func_cmt=set_comment,
    ))

    path = tmp_path / "annotations.json"
    document = {
        "format": "aletheia-ida-annotations", "schema_version": 1, "sample_sha256": "0" * 64,
        "functions": [
            {"rva": 0x1008, "name": "ReviewedAlpha", "comment": "First line\nsecond line é"},
            {"rva": 0x1009, "name": "InsideFunction"},
            {"rva": 0x1010, "name": "KeepOriginal", "comment": "Keep existing comment"},
        ],
    }
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="SHA-256"):
        apply_file(path)
    assert names == comments == {}

    document["sample_sha256"] = digest.hex()
    document["functions"].append(document["functions"][0])
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ValueError, match="repeated function RVA"):
        apply_file(path)
    assert names == comments == {}

    document["functions"].pop()
    path.write_text(json.dumps(document), encoding="utf-8")
    assert apply_file(path) == {
        "names": 1, "comments": 1, "missing_functions": 1, "existing_annotations": 2,
        "rejected_annotations": 0,
    }
    assert names == {start: "ReviewedAlpha"}
    assert comments == {start: "First line\nsecond line é"}
