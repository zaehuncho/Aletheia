"""Exercise the installed extension without importing the repository's Python package."""

from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import unittest

from aletheia_native import (
    AddressError,
    InvalidImageError,
    Project,
    ProjectError,
    Snapshot,
    UnsupportedImageError,
)


IMAGE_BASE = 0x20_0000_0040_0000
ENTRY_RVA = 0x1000
CODE = bytes.fromhex("e80b00000083c002c3")  # call callee; add eax, 2; ret
CALLEE = bytes.fromhex("b82a000000c3")  # mov eax, 42; ret


def pe_fixture(machine=0x8664):
    raw = bytearray(0x600)
    raw[:2] = b"MZ"
    struct.pack_into("<I", raw, 0x3C, 0x80)
    struct.pack_into("<4sHHIIIHH", raw, 0x80, b"PE\0\0", machine, 1, 0, 0, 0, 240, 2)
    optional = 0x98
    struct.pack_into("<H", raw, optional, 0x20B)
    struct.pack_into("<I", raw, optional + 16, ENTRY_RVA)
    struct.pack_into("<QII", raw, optional + 24, IMAGE_BASE, 0x1000, 0x200)
    struct.pack_into("<II", raw, optional + 56, 0x3000, 0x400)
    struct.pack_into("<I", raw, optional + 108, 16)
    struct.pack_into(
        "<8sIIIIIIHHI", raw, optional + 240, b".text", 0x200, ENTRY_RVA,
        0x200, 0x400, 0, 0, 0, 0, 0x60000020,
    )
    raw[0x400:0x400 + len(CODE)] = CODE
    raw[0x410:0x410 + len(CALLEE)] = CALLEE
    return bytes(raw)


def elf_fixture():
    raw = bytearray(0x210)
    raw[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into("<HHIQQQIHHHHHH", raw, 16, 2, 62, 1, 0x401000, 64, 0, 0, 64, 56, 1, 0, 0, 0)
    struct.pack_into("<IIQQQQQQ", raw, 64, 1, 5, 0x200, 0x401000, 0, 0x10, 0x20, 0x100)
    raw[0x200:0x200 + len(CALLEE)] = CALLEE
    return bytes(raw)


class InstalledBindingTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="aletheia-wheel-")
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.raw = pe_fixture()
        self.sample = self.directory / "sample-é.exe"
        self.sample.write_bytes(self.raw)

    def test_snapshot_pins_bytes_after_replacement(self):
        snapshot = Snapshot.open(self.sample)
        from_bytes = Snapshot.from_bytes(self.raw)
        self.assertEqual(snapshot.sha256, sha256(self.raw).hexdigest())
        self.assertEqual(snapshot.sha256, from_bytes.sha256)
        self.assertEqual(snapshot.byte_len, len(self.raw))
        self.assertEqual(snapshot.format, "pe")
        self.assertEqual(snapshot.pe_info()["machine"], 0x8664)
        self.assertEqual(snapshot.pe_info()["image_base"], IMAGE_BASE)
        self.assertEqual(snapshot.pe_metadata(), from_bytes.pe_metadata())

        before = snapshot.disassemble()
        self.sample.write_bytes(pe_fixture(0xAA64))
        self.assertNotEqual(Snapshot.open(self.sample).sha256, snapshot.sha256)
        self.sample.unlink()
        self.assertEqual(snapshot.disassemble(), before)
        self.assertEqual(snapshot.disassemble(IMAGE_BASE + ENTRY_RVA), before)

    def test_input_errors_preserve_stage_categories(self):
        with self.assertRaises(FileNotFoundError):
            Snapshot.open(self.directory / "missing.exe")
        with self.assertRaises((ValueError, OSError)):
            Snapshot.open(self.directory)
        with self.assertRaisesRegex(ValueError, "128 MiB"):
            Snapshot.from_bytes(bytes(128 * 1024 * 1024 + 1))
        with self.sample.open("wb") as stream:
            stream.truncate(128 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ValueError, "134217728"):
            Snapshot.open(self.sample)

        broken = Snapshot.from_bytes(b"MZ")
        self.assertEqual(broken.format, "pe")
        self.assertFalse(broken.pe_info()["ok"])
        self.assertTrue(broken.pe_metadata()["warnings"])
        with self.assertRaises(InvalidImageError):
            broken.disassemble()
        with self.assertRaises(UnsupportedImageError):
            Snapshot.from_bytes(pe_fixture(0xAA64)).analyze_ir()

        snapshot = Snapshot.from_bytes(self.raw)
        with self.assertRaises(AddressError):
            snapshot.decompile(IMAGE_BASE + 0x2000)
        for count in (0, 10001):
            for method in (snapshot.disassemble, snapshot.decompile, snapshot.analyze_ir):
                with self.assertRaisesRegex(ValueError, "instruction count"):
                    method(count=count)
        with self.assertRaises(OverflowError):
            snapshot.disassemble(1 << 64)

    def test_portable_load_mappings(self):
        snapshot = Snapshot.from_bytes(elf_fixture())
        self.assertEqual(snapshot.format, "elf")
        image, = snapshot.portable_images()["images"]
        self.assertEqual(image["architecture"], "x86_64")
        self.assertEqual(image["entry"], 0x401000)
        self.assertEqual(snapshot.portable_bytes_at(0, 0x401000, len(CALLEE)), CALLEE)
        self.assertIsNone(snapshot.portable_bytes_at(0, 0x401010, 1))
        self.assertIsNone(snapshot.portable_bytes_at(1, 0x401000, 1))
        self.assertIsNone(Snapshot.from_bytes(self.raw).portable_images())
        with self.assertRaises(InvalidImageError):
            Snapshot.from_bytes(b"\x7fELF").portable_images()

    def test_code_results_match_the_native_cli(self):
        cli = os.environ.get("ALETHEIA_NATIVE_CLI")
        if not cli:
            self.skipTest("set ALETHEIA_NATIVE_CLI to the built native aletheia executable")
        snapshot = Snapshot.open(self.sample)
        va = IMAGE_BASE + ENTRY_RVA
        for count in (1, 1000):
            with self.subTest(count=count):
                run = subprocess.run(
                    [cli, self.sample, "--addr", hex(va), "--count", str(count), "--ir"],
                    capture_output=True,
                    check=True,
                )
                report = json.loads(run.stdout)
                view = snapshot.disassemble(va, count, follow_calls=True)
                self.assertEqual(view, report["disassembly"])
                self.assertEqual(snapshot.decompile(va, count), report["decompiled"])
                ir = snapshot.analyze_ir(va, count)
                self.assertEqual(ir["ir"], report["ir"])
                self.assertEqual(ir["frame"], report["win64_frame"])
                self.assertEqual(view["base_rva"], ENTRY_RVA)
                self.assertIn(va, [instruction["address"] for instruction in view["instructions"]])
                if count == 1:
                    self.assertEqual(view["diagnostics"]["stop_reason"], "instruction_limit")
        caller = snapshot.disassemble()["instructions"]
        traversal = snapshot.disassemble(follow_calls=True)["instructions"]
        self.assertEqual(len(caller), 3)
        self.assertGreater(len(traversal), len(caller))

    def test_project_records_and_explicit_binding(self):
        document = {
            "format": "aletheia-native-project",
            "schema_version": 1,
            "sample_path": str(self.directory / "unavailable" / "old.exe"),
            "sample_sha256": sha256(self.raw).hexdigest(),
            "function_names": [{"rva": ENTRY_RVA, "name": "ReviewedFunction"}],
            "function_comments": [{"rva": ENTRY_RVA, "text": "first line\nsecond line"}],
            "function_signatures": [{"rva": ENTRY_RVA, "return_type": "int32_t", "parameters": []}],
            "bookmarks": [{"kind": "code", "entry_rva": ENTRY_RVA}, {"kind": "hex", "file_offset": 0x400}],
        }
        path = self.directory / "annotations-é.aletheia"

        def open_project():
            path.write_text(json.dumps(document), encoding="utf-8")
            return Project.open(path)

        project = open_project()
        self.assertEqual(project.sample_path, document["sample_path"])
        self.assertEqual(project.sample_sha256, document["sample_sha256"])
        for key in ("function_names", "function_comments", "function_signatures", "bookmarks"):
            self.assertEqual(project.to_dict()[key], document[key])
        project.to_dict()["function_names"].clear()
        self.assertEqual(project.to_dict()["function_names"], document["function_names"])

        moved = self.sample.rename(self.directory / "moved.exe")
        self.assertIsNone(project.bind(Snapshot.open(moved)))
        moved.write_bytes(self.raw + b"changed")
        with self.assertRaisesRegex(ProjectError, "SHA-256"):
            project.bind(Snapshot.open(moved))

        document.pop("bookmarks")
        self.assertEqual(open_project().to_dict().get("bookmarks", []), [])
        document["function_names"][0]["rva"] = 0x2000
        with self.assertRaises(ProjectError):
            open_project().bind(Snapshot.from_bytes(self.raw))
        document["schema_version"] = 2
        with self.assertRaises(ProjectError):
            open_project()
        with path.open("wb") as stream:
            stream.truncate(3 * 1024 * 1024 + 1)
        with self.assertRaisesRegex(ProjectError, "3 MiB"):
            Project.open(path)


if __name__ == "__main__":
    unittest.main()
