"""Integration with the optional official capa backend."""

import hashlib
import runpy
import struct
from pathlib import Path

import pytest

from aletheia import capabilities


def test_capability_rule_retains_file_offsets_and_declared_tags(tmp_path, monkeypatch):
    pytest.importorskip("capa")
    fixtures = runpy.run_path(str(Path(__file__).resolve().parents[1]
        / "rust/aletheia-core/tests/fixtures/pe_parity.py"))
    raw = fixtures["make_pe"](imports=False)
    struct.pack_into("<I", raw, 0xA8, 0x1000)
    struct.pack_into("<II", raw, 0xB8, 0x1000, 0x200)
    code = bytes.fromhex("85C97406B82A000000C333C0C3")
    raw[0x400:0x400 + len(code)] = code
    sample = tmp_path / "fixture.exe"
    sample.write_bytes(raw)
    rule = tmp_path / "constant.yml"
    rule.write_text("""\
rule:
  meta:
    name: fixture constant check
    namespace: fixture/test
    scopes:
      static: function
      dynamic: unsupported
    att&ck:
      - 'Execution::User Execution [T1204]'
    mbc:
      - 'Execution::Command and Scripting Interpreter [E1059]'
  features:
    - and:
      - mnemonic: test
      - basic block:
        - and:
          - mnemonic: mov
          - number: 0x2A
""", encoding="utf-8")

    report = capabilities.scan_capabilities(sample, [rule])
    assert report["sample"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert report["coverage"]["scope"] == "discovered_static_functions"
    assert report["coverage"]["functions_analyzed"] == 1
    [hit] = report["matches"]
    assert hit["function"]["rva"] == 0x1000
    assert hit["rule_source"]["sha256"] == hashlib.sha256(rule.read_bytes()).hexdigest()
    assert hit["attack"][0].endswith("[T1204]")
    assert hit["mbc"][0].endswith("[E1059]")
    assert {(item["feature"], item["location"]["file_offset"]) for item in hit["evidence"]} == {
        ("mnemonic", 0x400), ("mnemonic", 0x404), ("number", 0x404),
    }

    monkeypatch.setattr(capabilities, "MAX_EVIDENCE_PER_MATCH", 1)
    [limited] = capabilities.scan_capabilities(sample, [rule])["matches"]
    assert len(limited["evidence"]) == 1
    assert limited["evidence_count"] == 3

    with pytest.raises(capabilities.CapabilityError, match="Duplicate capa rule name"):
        capabilities.scan_capabilities(sample, [rule, rule])
