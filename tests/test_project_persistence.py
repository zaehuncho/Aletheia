"""Transactional project metadata and identity tests; no sample execution."""
import hashlib
import io
import json
import os
import stat
from pathlib import Path
from types import SimpleNamespace

import pytest

from aletheia import project as project_mod
from aletheia.pe import PEInfo
from aletheia.project import Project
from aletheia.unpack import UnpackResult


@pytest.fixture()
def analyzed(tmp_path, monkeypatch):
    """Isolate persistence from optional analysis dependencies and file format."""
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"initial analyzed bytes")
    monkeypatch.setattr(project_mod.pe, "parse_bytes", lambda raw: PEInfo(ok=True))
    monkeypatch.setattr(project_mod.detect, "analyze", lambda info, raw: object())
    monkeypatch.setattr(project_mod.extract, "extract_all", lambda path: SimpleNamespace(strings=[], resources=[]))
    monkeypatch.setattr(project_mod.signatures, "scan_pe", lambda path: [])
    monkeypatch.setattr(project_mod.disasm, "disasm_pe", lambda path: None)
    monkeypatch.setattr(project_mod.signatures, "identify_known_libraries", lambda raw, info, dis: {})
    return sample, Project.from_pe(str(sample))


def document(**fields):
    return json.dumps({"schema_version": 1, **fields})


def test_atomic_save_replaces_a_complete_same_directory_file(analyzed, tmp_path, monkeypatch):
    _, project = analyzed
    destination = tmp_path / "existing.aletheia.json"
    destination.write_text("old project", encoding="utf-8")
    replace = os.replace
    observed = []

    def checked_replace(source, target):
        source, target = Path(source), Path(target)
        assert source.parent == destination.parent
        assert target == destination
        assert json.loads(source.read_text(encoding="utf-8"))["schema_version"] == 1
        assert destination.read_text(encoding="utf-8") == "old project"
        observed.append(source)
        replace(source, target)

    monkeypatch.setattr(project_mod.os, "replace", checked_replace)
    project.save(destination)
    assert len(observed) == 1
    assert not observed[0].exists()
    assert Project.load(destination).binary_matches is True
    assert not list(tmp_path.glob(".existing.aletheia.json.*.tmp"))


def test_replace_failure_preserves_existing_project_and_cleans_temp(analyzed, tmp_path, monkeypatch):
    _, project = analyzed
    destination = tmp_path / "existing.json"
    destination.write_bytes(b"preserve exactly")

    def failed_replace(source, target):
        assert Path(source).is_file()
        raise PermissionError("synthetic replacement failure")

    monkeypatch.setattr(project_mod.os, "replace", failed_replace)
    with pytest.raises(PermissionError, match="synthetic replacement failure"):
        project.save(destination)
    assert destination.read_bytes() == b"preserve exactly"
    assert not list(tmp_path.glob(".existing.json.*.tmp"))


def test_fsync_failure_preserves_existing_project_and_cleans_temp(analyzed, tmp_path, monkeypatch):
    _, project = analyzed
    destination = tmp_path / "existing.json"
    destination.write_bytes(b"previous contents")

    def failed_fsync(descriptor):
        raise OSError("synthetic flush failure")

    monkeypatch.setattr(project_mod.os, "fsync", failed_fsync)
    with pytest.raises(OSError, match="synthetic flush failure"):
        project.save(destination)
    assert destination.read_bytes() == b"previous contents"
    assert not list(tmp_path.glob(".existing.json.*.tmp"))


def test_serialization_failure_never_truncates_destination(analyzed, tmp_path):
    _, project = analyzed
    destination = tmp_path / "existing.json"
    destination.write_bytes(b"previous contents")
    project.comment(0x1000, object())
    with pytest.raises(TypeError):
        project.save(destination)
    assert destination.read_bytes() == b"previous contents"
    assert not list(tmp_path.glob(".existing.json.*.tmp"))


def test_from_pe_hashes_initial_analyzed_bytes(analyzed):
    sample, project = analyzed
    assert project.binary_sha256 == hashlib.sha256(sample.read_bytes()).hexdigest()
    assert project.binary_matches is True
    assert not project.errors


def test_changed_sample_does_not_relabel_existing_results_on_save(analyzed, tmp_path):
    sample, project = analyzed
    original = project.binary_sha256
    project.comment(0x1000, "annotation for the original sample")
    sample.write_bytes(b"replacement bytes")
    destination = tmp_path / "analysis.json"
    project.save(destination)
    assert json.loads(destination.read_text(encoding="utf-8"))["binary_sha256"] == original
    assert project.binary_sha256 == original
    assert project.binary_matches is False
    assert "differs from the analyzed bytes" in project.errors["binary"]
    loaded = Project.load(destination)
    assert loaded.binary_matches is False
    assert loaded.comments[0x1000].text == "annotation for the original sample"
    assert json.loads(loaded.to_json())["binary_sha256"] == original


def test_deleted_sample_keeps_the_recorded_identity(analyzed):
    sample, project = analyzed
    original = project.binary_sha256
    sample.unlink()
    assert json.loads(project.to_json())["binary_sha256"] == original
    assert project.binary_matches is False
    assert "missing/unreadable" in project.errors["binary"]


def test_unknown_loaded_identity_is_not_adopted_on_resave(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"current bytes")
    project = Project.from_json(document(path=str(sample), binary_sha256=None))
    assert project.binary_matches is False
    assert json.loads(project.to_json())["binary_sha256"] is None
    with pytest.raises(ValueError, match="no recorded binary identity"):
        project.refresh_pe()


def test_manual_project_captures_identity_only_once(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"original")
    project = Project(str(sample))
    original = json.loads(project.to_json())["binary_sha256"]
    sample.write_bytes(b"new bytes")
    assert json.loads(project.to_json())["binary_sha256"] == original
    assert project.binary_matches is False


def test_mid_analysis_change_is_reported_and_survives_restore(analyzed, monkeypatch):
    sample, _ = analyzed
    initial = sample.read_bytes()

    def mutating_analyzer(path):
        Path(path).write_bytes(b"different analyzer input")
        return []

    monkeypatch.setattr(project_mod.signatures, "scan_pe", mutating_analyzer)
    project = Project.from_pe(str(sample))
    assert project.binary_sha256 == hashlib.sha256(initial).hexdigest()
    assert project.binary_matches is False
    assert "partial or inconsistent" in project.errors["analysis_identity"]
    sample.write_bytes(initial)
    serialized = project.to_json()
    assert project.binary_matches is True
    assert "analysis_identity" in project.errors
    assert "analysis_identity" in Project.from_json(serialized).errors


def test_refresh_rejects_changed_binary_without_replacing_analysis(analyzed):
    sample, project = analyzed
    initial_pe, initial_verdict, original_hash = project.pe, project.verdict, project.binary_sha256
    sample.write_bytes(b"changed")
    with pytest.raises(ValueError, match="differs from the analyzed bytes"):
        project.refresh_pe()
    assert project.pe is initial_pe
    assert project.verdict is initial_verdict
    assert project.binary_sha256 == original_hash


def test_refresh_parses_and_detects_the_same_checked_buffer(analyzed, monkeypatch):
    sample, project = analyzed
    original_bytes = sample.read_bytes()
    observed = []
    info = PEInfo(ok=True)

    def parse_checked(raw):
        observed.append(raw)
        sample.write_bytes(b"changed after refresh read")
        return info

    def detect_checked(parsed, raw):
        assert parsed is info
        observed.append(raw)
        return "new verdict"

    monkeypatch.setattr(project_mod.pe, "parse_bytes", parse_checked)
    monkeypatch.setattr(project_mod.detect, "analyze", detect_checked)
    project.refresh_pe()
    assert observed == [original_bytes, original_bytes]
    assert project.pe is info and project.verdict == "new verdict"
    assert project.binary_matches is False


def test_schema1_omitted_optional_fields_and_extensions_remain_compatible():
    project = Project.from_json(document(functions=[{"start": 1, "end": 4, "name": "legacy"}],
                                         viewer_extension={"anything": True}))
    assert project.functions[1].name == "legacy"
    assert project.functions[1].basic_blocks == []
    assert project.functions[1].source == "disasm"
    assert not project.comments and not project.labels
    assert not project.imports and project.unpack is None


def test_schema1_error_map_roundtrips_without_hiding_analyzer_errors():
    project = Project.from_json(document(errors={"disasm": "optional dependency unavailable",
                                                 "analysis_identity": "partial results"}))
    loaded = Project.from_json(project.to_json())
    assert loaded.errors["disasm"] == "optional dependency unavailable"
    assert loaded.errors["analysis_identity"] == "partial results"


@pytest.mark.parametrize("version", [None, 0, 2, "1", True, 1.0, [], {}])
def test_invalid_or_future_schema_is_rejected(version):
    with pytest.raises(ValueError, match="invalid project schema_version"):
        Project.from_json(json.dumps({"schema_version": version}))


def test_missing_schema_is_rejected():
    with pytest.raises(ValueError, match="schema_version"):
        Project.from_json("{}")


@pytest.mark.parametrize("value,location", [
    ("[]", "root"),
    ("null", "root"),
    (document(path=7), "path"),
    (document(path="bad\x00path"), "path"),
    (document(binary_sha256="not a digest"), "binary_sha256"),
    (document(functions={}), "functions"),
    (document(functions=[[]]), "functions[0]"),
    (document(functions=[{"start": 1, "end": 4}]), "functions[0]"),
    (document(functions=[{"start": True, "end": 4, "name": "wrong"}]), "functions[0].start"),
    (document(functions=[{"start": 1, "end": 4, "name": "bad", "xrefs_to": ["4"]}]), "functions[0].xrefs_to[0]"),
    (document(comments=[{"addr": 1, "text": []}]), "comments[0].text"),
    (document(labels=[{"addr": "1", "name": "wrong"}]), "labels[0].addr"),
    (document(strings=[{"offset": 0, "encoding": "ascii", "text": None}]), "strings[0].text"),
    (document(behavior=[{"seq": 0, "tid": 1, "module": "x", "func": "x", "category": "x", "args": {"x": 7}}]), "behavior[0].args"),
    (document(signatures=[{"rule_name": "x", "tags": "not an array"}]), "signatures[0].tags"),
    (document(signatures=[{"rule_name": "x", "strings": [["$x", 1]]}]), "signatures[0].strings[0]"),
    (document(signatures=[{"rule_name": "x", "strings": [["$x", 1, "!!!!"]]}]), "signatures[0].strings[0][2]"),
    (document(unpack=[]), "unpack"),
    (document(unpack={"detected": 1}), "unpack.detected"),
    (document(errors={"binary": 7}), "errors"),
])
def test_malformed_shapes_raise_contextual_value_error(value, location):
    with pytest.raises(ValueError) as caught:
        Project.from_json(value)
    assert f"invalid project {location}" in str(caught.value)


@pytest.mark.parametrize("serialized", ["{", '{"schema_version":1,"extension":NaN}', "[" * 2000])
def test_malformed_json_is_a_contextual_value_error(serialized):
    with pytest.raises(ValueError, match="invalid project JSON"):
        Project.from_json(serialized)


def test_load_rejects_invalid_utf8_with_file_context(tmp_path):
    destination = tmp_path / "broken.json"
    destination.write_bytes(b"\xff")
    with pytest.raises(ValueError, match="broken.json"):
        Project.load(destination)


def test_json_size_limit_is_enforced_before_parsing(monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_PROJECT_BYTES", 16)
    with pytest.raises(ValueError, match="exceeds 16 bytes"):
        Project.from_json(" " * 17)


def test_json_size_limit_counts_utf8_bytes(monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_PROJECT_BYTES", 10)
    with pytest.raises(ValueError, match="exceeds 10 bytes"):
        Project.from_json("é" * 6)


def test_load_reads_only_limit_plus_one_byte(tmp_path, monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_PROJECT_BYTES", 32)
    destination = tmp_path / "oversize.json"
    observed = []

    class BoundedRead(io.BytesIO):
        def read(self, size=-1):
            observed.append(size)
            assert size == 33, "load must not read the complete oversized file"
            return super().read(size)

    monkeypatch.setattr(project_mod, "open", lambda path, mode: BoundedRead(b" " * 1000), raising=False)
    with pytest.raises(ValueError, match="exceeds 32 bytes"):
        Project.load(destination)
    assert observed == [33]


def test_oversized_save_leaves_destination_intact(analyzed, tmp_path, monkeypatch):
    _, project = analyzed
    monkeypatch.setattr(project_mod, "MAX_PROJECT_BYTES", 32)
    destination = tmp_path / "existing.json"
    destination.write_bytes(b"original")
    with pytest.raises(ValueError, match="exceeds 32 bytes"):
        project.save(destination)
    assert destination.read_bytes() == b"original"
    assert not list(tmp_path.glob(".existing.json.*.tmp"))


def test_collection_limit_is_enforced(monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_PROJECT_RECORDS", 1)
    with pytest.raises(ValueError, match="comments: exceeds 1 records"):
        Project.from_json(document(comments=[{"addr": 1, "text": "x"}, {"addr": 2, "text": "y"}]))


def test_dump_size_survives_repeated_load_save_without_dump_bytes(tmp_path):
    project = Project.from_json(document(unpack={
        "detected": True, "oep": 4096, "main_base": 0, "dump_size": 1234,
    }))
    assert project.unpack.dump is None
    destination = tmp_path / "project.json"
    for _ in range(3):
        project.save(destination)
        assert json.loads(destination.read_text(encoding="utf-8"))["unpack"]["dump_size"] == 1234
        project = Project.load(destination)
        assert project.unpack.dump is None


def test_attaching_new_unpack_result_replaces_referenced_dump_size():
    project = Project.from_json(document(unpack={"detected": True, "dump_size": 1234}))
    project.attach_unpack(UnpackResult(False, None, 0, dump=None))
    assert json.loads(project.to_json())["unpack"]["dump_size"] == 0
    project.attach_unpack(UnpackResult(True, 4096, 0, dump=b"new dump"))
    loaded = Project.from_json(project.to_json())
    assert loaded.unpack.dump is None
    assert json.loads(loaded.to_json())["unpack"]["dump_size"] == 8


@pytest.mark.parametrize("collection,row,message", [
    ("functions", {"start": 1, "end": 4, "name": "f"}, "duplicate function start"),
    ("comments", {"addr": 1, "text": "first"}, "duplicate comment address"),
    ("labels", {"addr": 1, "name": "first"}, "duplicate label address"),
])
def test_duplicate_identities_are_contextual_errors(collection, row, message):
    with pytest.raises(ValueError, match=message) as caught:
        Project.from_json(document(**{collection: [row, dict(row)]}))
    assert f"invalid project {collection}[1]" in str(caught.value)


@pytest.mark.parametrize("collection,row,field", [
    ("functions", {"start": -1, "end": 4, "name": "f"}, "start"),
    ("functions", {"start": 10, "end": 5, "name": "f"}, "end"),
    ("functions", {"start": 1, "end": 4, "name": "f", "size": -3}, "size"),
    ("functions", {"start": 1, "end": 4, "name": "f", "size": 2}, "size"),
    ("functions", {"start": 1, "end": 4, "name": "f", "basic_blocks": [-1]}, "basic_blocks[0]"),
    ("functions", {"start": 1, "end": 4, "name": "f", "xrefs_to": [-1]}, "xrefs_to[0]"),
    ("comments", {"addr": -1, "text": "x"}, "addr"),
    ("labels", {"addr": -1, "name": "x"}, "addr"),
])
def test_invalid_address_ranges_are_contextual_errors(collection, row, field):
    with pytest.raises(ValueError) as caught:
        Project.from_json(document(**{collection: [row]}))
    assert f"invalid project {collection}[0].{field}" in str(caught.value)


def test_legacy_omitted_function_size_is_derived():
    project = Project.from_json(document(functions=[{"start": 1, "end": 4, "name": "legacy"}]))
    assert project.functions[1].size == 3
    assert Project.from_json(project.to_json()).functions[1].size == 3


def test_negative_dump_size_is_rejected():
    with pytest.raises(ValueError, match="unpack.dump_size"):
        Project.from_json(document(unpack={"detected": True, "dump_size": -1}))


def test_unknown_identity_never_opens_the_binary_on_load_save_or_refresh(monkeypatch):
    def unexpected_hash(path):
        pytest.fail("null identity must not hash its path")

    def unexpected_read(path):
        pytest.fail("null identity must not read its path")

    monkeypatch.setattr(project_mod, "_sha256_file", unexpected_hash)
    monkeypatch.setattr(project_mod, "_read_binary_bytes", unexpected_read)
    project = Project.from_json(document(path="unopened.fixture", binary_sha256=None))
    assert project.binary_matches is False
    assert json.loads(project.to_json())["binary_sha256"] is None
    with pytest.raises(ValueError, match="no recorded binary identity"):
        project.refresh_pe()


def fake_binary_io(monkeypatch, *, body=b"bytes", declared_size=None,
                   initial_mode=stat.S_IFREG, opened_mode=stat.S_IFREG):
    """A regular-file/device race fixture; no real devices or network I/O."""
    operations = []
    initial = SimpleNamespace(st_mode=initial_mode,
                              st_size=len(body) if declared_size is None else declared_size)
    opened = SimpleNamespace(st_mode=opened_mode, st_size=initial.st_size)

    class Reader(io.BytesIO):
        def fileno(self):
            return 42

        def read(self, size=-1):
            operations.append(("read", size))
            assert size >= 0, "binary reads must always specify a limit"
            return super().read(size)

    def fake_open(path, mode):
        operations.append(("open", path))
        return Reader(body)

    # Replace this module's os reference, not the global stdlib functions used
    # by pytest, temporary-directory cleanup, and other test infrastructure.
    monkeypatch.setattr(project_mod, "os", SimpleNamespace(
        stat=lambda path: initial, fstat=lambda descriptor: opened,
    ))
    monkeypatch.setattr(project_mod, "open", fake_open, raising=False)
    return operations


@pytest.mark.parametrize("initial_mode,declared_size", [(stat.S_IFIFO, 0), (stat.S_IFREG, 17)])
def test_identity_checks_defer_nonregular_and_oversized_files_before_open(
        monkeypatch, initial_mode, declared_size):
    monkeypatch.setattr(project_mod, "MAX_BINARY_BYTES", 16)
    operations = fake_binary_io(monkeypatch, initial_mode=initial_mode, declared_size=declared_size)
    project = Project.from_json(document(path="fixture", binary_sha256="a" * 64))
    assert project.binary_matches is None
    assert "deferred" in project.errors["binary"]
    assert json.loads(project.to_json())["binary_sha256"] == "a" * 64
    old = project.pe = PEInfo(ok=True)
    with pytest.raises(ValueError, match="deferred"):
        project.refresh_pe()
    assert project.pe is old
    assert operations == []


def test_opened_handle_is_rechecked_before_any_binary_read(monkeypatch):
    operations = fake_binary_io(monkeypatch, opened_mode=stat.S_IFIFO)
    project = Project.from_json(document(path="fixture", binary_sha256="a" * 64))
    assert project.binary_matches is None
    assert operations == [("open", "fixture")]


@pytest.mark.parametrize("operation", ["hash", "refresh"])
def test_growth_during_binary_read_stops_at_limit_plus_one(monkeypatch, operation):
    monkeypatch.setattr(project_mod, "MAX_BINARY_BYTES", 16)
    project = Project("fixture")
    project.binary_sha256 = "a" * 64
    project._identity_captured = True
    operations = fake_binary_io(monkeypatch, body=b"x" * 1000, declared_size=8)
    if operation == "hash":
        project.to_json()
    else:
        with pytest.raises(ValueError, match="deferred"):
            project.refresh_pe()
    assert project.binary_matches is None
    assert [size for op, size in operations if op == "read"] == [17]


def test_exact_binary_limit_can_be_hashed(monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_BINARY_BYTES", 16)
    body = b"x" * 16
    operations = fake_binary_io(monkeypatch, body=body)
    digest = hashlib.sha256(body).hexdigest()
    project = Project.from_json(document(path="fixture", binary_sha256=digest))
    assert project.binary_matches is True
    assert [size for op, size in operations if op == "read"] == [17, 1]


def test_from_pe_rejects_oversized_initial_input_before_path_analyzers(monkeypatch):
    monkeypatch.setattr(project_mod, "MAX_BINARY_BYTES", 16)
    operations = fake_binary_io(monkeypatch, declared_size=17)

    def unexpected_analyzer(path):
        pytest.fail("oversized initial input must not reach path-only analyzers")

    monkeypatch.setattr(project_mod.extract, "extract_all", unexpected_analyzer)
    project = Project.from_pe("fixture")
    assert "limit" in project.errors["read"]
    assert project.binary_matches is None
    assert operations == []
