"""Tests for the release rule that vendored corpus sources match UPSTREAM.json."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from pathlib import Path

import pytest

from tools.release_check import check, vendored_upstream


ROOT = Path(__file__).resolve().parents[1]
PROGRAMS = ROOT / "test-corpus/vendor"
SAMPLE = "ord_rxi_vec"


def vendored(root: Path) -> list[str]:
    errors: list[str] = []
    vendored_upstream(root, errors)
    return errors


@pytest.fixture
def corpus(tmp_path: Path) -> Path:
    """A tree holding one real vendored program, copied byte for byte."""
    shutil.copytree(PROGRAMS / SAMPLE, tmp_path / "test-corpus/vendor" / SAMPLE)
    return tmp_path


def program(root: Path) -> Path:
    return root / "test-corpus/vendor" / SAMPLE


def flip_byte(path: Path, offset: int = 0) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0x01
    path.write_bytes(bytes(data))


def rewrite_record(root: Path, edit) -> None:
    path = program(root) / "UPSTREAM.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    edit(record)
    path.write_text(json.dumps(record), encoding="utf-8")


def test_checked_in_vendored_files_match_their_records() -> None:
    records = sorted(PROGRAMS.glob("*/UPSTREAM.json"))
    assert len(records) >= 12
    for record_path in records:
        record = json.loads(record_path.read_text(encoding="utf-8"))
        assert record["program"] == record_path.parent.name
        # The rule is not vacuous: every record lists sources and licence texts.
        assert record["files"] and record["license_files"]
    assert vendored(ROOT) == []


# Reviewed intake values, independent of the records: for each program the
# pinned upstream revision, the number of vendored files (sources plus licence
# texts), and the SHA-256 of the sorted lines "<file> <sha256>\n". Each file
# hash was checked against the design's SHA256SUMS.txt or, for musl, against
# the members of musl-1.2.5.tar.gz. Regenerating a record for changed bytes
# changes its line, so it fails here even when the bytes and record agree.
PINNED = {
    "ord_inih": ("611ab51f8dd7ec583543815b0de693495045fbf8", 3, "3e2288edfd2f5337a5a0127fe881d512cbb38d4fe334aff135dda4061e0779e7"),
    "ord_jsmn": ("25647e692c7906b96ffd2b05ca54c097948e879c", 2, "889f703f37b60b0e72c326aa39514acf9d0cd76ebbadceb47085bff58f85f9c1"),
    "ord_musl_ctype": ("0784374d561435f7c787a555aeab8ede699ed298", 17, "df8a6488c2d8eed63af1b8095e12b47dde6eebffc683713f1610bc0d6295af13"),
    "ord_musl_prng": ("0784374d561435f7c787a555aeab8ede699ed298", 13, "768c015366a6bf641904f10ebd7a13a43286f5444cf6822a1292d53cf30945b6"),
    "ord_musl_search": ("0784374d561435f7c787a555aeab8ede699ed298", 10, "818d7d75674c9da2285ea09a91cc9913d16d47850702d338170d7152b5fcf524"),
    "ord_musl_stdlib": ("0784374d561435f7c787a555aeab8ede699ed298", 15, "4af6a2b1540e680b598ef44ac627984b93d8e43440509e52588a172c05ab5e06"),
    "ord_musl_string": ("0784374d561435f7c787a555aeab8ede699ed298", 47, "cae368414aa25a40ff8e1e3c729876813d2733ad890e8d6ec68a29f4aafd095d"),
    "ord_rxi_map": ("d6c355fcfb35e5bf71905c0c28ccee34694b4a95", 3, "b5c93eb06bf950f840bcb129e3010ceeff234219324a68280b2e69cf3c67b501"),
    "ord_rxi_vec": ("20e84224ceb29a8f76d2b9d0ccfc547258a14ec5", 3, "44176ad75f34b60f848ce10bd21f4bb7af27ef613ecc4a3723f3e9f8ed702f1d"),
    "ord_siphash": ("32d067603b93b47828700880649198e0bfbbcffa", 6, "c3dce028eae62dfaf438a15b961cb7d8a1487eca690cd8b910c4aedbda4d6df3"),
    "ord_xxhash": ("e626a72bc2321cd320e953a0ccf1584cad60f363", 2, "dd57be05d742fa74632da4499e7120b885da0cab27284bef688a67882cccc3b4"),
    "ord_zlib_inflate": ("51b7f2abdade71cd9bb0e7a373ef2610ec6f9daf", 16, "c650ea5b6eec574188081c31bdfa7b652ff904acd6dc17118f2df49c02d1ddad"),
}


def test_records_match_the_reviewed_intake() -> None:
    found = {}
    for record_path in sorted(PROGRAMS.glob("*/UPSTREAM.json")):
        record = json.loads(record_path.read_text(encoding="utf-8"))
        entries = record["license_files"] + record["files"]
        lines = sorted(f"{entry['file']} {entry['sha256']}\n" for entry in entries)
        aggregate = hashlib.sha256("".join(lines).encode("utf-8")).hexdigest()
        found[record["program"]] = (record["revision"], len(entries), aggregate)
    assert found == PINNED


def test_deeply_nested_record_is_reported_not_raised(corpus: Path) -> None:
    (program(corpus) / "UPSTREAM.json").write_text("[" * 200_000, encoding="utf-8")
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/UPSTREAM.json: invalid upstream record: RecursionError"
    ]


@pytest.mark.parametrize("version", [True, 1.0, "1", 2, None])
def test_version_must_be_the_integer_one(corpus: Path, version) -> None:
    rewrite_record(corpus, lambda r: r.update(version=version))
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/UPSTREAM.json: not an aletheia.upstream version 1 record"
    ]


def test_intact_copy_passes_and_a_tampered_byte_fails(corpus: Path) -> None:
    assert vendored(corpus) == []
    source = program(corpus) / "upstream/vec.c"
    flip_byte(source, len(source.read_bytes()) // 2)
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/upstream/vec.c: SHA-256 differs from UPSTREAM.json"
    ]
    flip_byte(source, len(source.read_bytes()) // 2)
    assert vendored(corpus) == []


def test_tampered_licence_text_fails(corpus: Path) -> None:
    flip_byte(program(corpus) / "LICENSE", 0)
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/LICENSE: SHA-256 differs from UPSTREAM.json"
    ]


def test_line_ending_conversion_fails(corpus: Path) -> None:
    header = program(corpus) / "upstream/vec.h"
    header.write_bytes(header.read_bytes().replace(b"\n", b"\r\n", 1))
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/upstream/vec.h: SHA-256 differs from UPSTREAM.json"
    ]


def test_missing_and_unlisted_files_fail(corpus: Path) -> None:
    (program(corpus) / "upstream/vec.h").unlink()
    (program(corpus) / "upstream/extra.c").write_bytes(b"int extra(void) { return 0; }\n")
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/upstream/vec.h: vendored file is missing or not a regular file",
        f"test-corpus/vendor/{SAMPLE}/upstream/extra.c: vendored file not listed in UPSTREAM.json",
    ]


def test_vendored_directory_without_record_fails(corpus: Path) -> None:
    (program(corpus) / "UPSTREAM.json").unlink()
    assert vendored(corpus) == [
        f"test-corpus/vendor/{SAMPLE}/UPSTREAM.json: missing upstream record for vendored files"
    ]


@pytest.mark.parametrize(
    ("edit", "message"),
    [
        (lambda r: r["files"][0].update(file="upstream/../LICENSE"), "invalid files path"),
        (lambda r: r["files"][0].update(file="vec.c"), "files entry outside its place: vec.c"),
        (lambda r: r["license_files"][0].update(file="upstream/vec.c"), "license_files entry outside its place"),
        (lambda r: r["files"][0].update(sha256=r["files"][0]["sha256"].upper()), "has no lowercase SHA-256"),
        (lambda r: r["files"].append(dict(r["files"][0])), "listed twice"),
        (lambda r: r.update(program="ord_other"), "does not match directory"),
        (lambda r: r.update(files=[]), "files and license_files must be non-empty lists"),
        (lambda r: r.update(format="aletheia.program"), "not an aletheia.upstream version 1 record"),
    ],
)
def test_malformed_records_fail(corpus: Path, edit, message: str) -> None:
    rewrite_record(corpus, edit)
    errors = vendored(corpus)
    assert errors, message
    assert any(message in error for error in errors), errors


def test_record_hash_must_equal_the_file(corpus: Path) -> None:
    other = hashlib.sha256(b"not the vendored bytes").hexdigest()
    rewrite_record(corpus, lambda r: r["files"][1].update(sha256=other))
    [error] = vendored(corpus)
    assert error.endswith("SHA-256 differs from UPSTREAM.json")


def test_programs_without_vendored_files_are_not_checked(tmp_path: Path) -> None:
    (tmp_path / "test-corpus/vendor/in_repo/src").mkdir(parents=True)
    (tmp_path / "test-corpus/vendor/in_repo/program.json").write_text("{}", encoding="utf-8")
    assert vendored(tmp_path) == []
    assert vendored(tmp_path / "absent") == []


def test_release_check_reports_a_tampered_vendored_file(tmp_path: Path) -> None:
    # Copy exactly the files check() requires, as named by its own errors.
    missing = check(tmp_path, [])
    for error in missing:
        relative = re.fullmatch(r"missing required file: (.+)", error)
        assert relative, error
        target = tmp_path / relative[1]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative[1], target)
    baseline = check(tmp_path, [])
    shutil.copytree(PROGRAMS / SAMPLE, tmp_path / "test-corpus/vendor" / SAMPLE)
    assert check(tmp_path, []) == baseline
    flip_byte(tmp_path / "test-corpus/vendor" / SAMPLE / "upstream/vec.c")
    assert set(check(tmp_path, [])) - set(baseline) == {
        f"test-corpus/vendor/{SAMPLE}/upstream/vec.c: SHA-256 differs from UPSTREAM.json"
    }
