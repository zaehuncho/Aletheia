"""Generate the fixture and opcode metadata with CPython 3.12.10 under -I."""

from pathlib import Path
from types import CodeType
import dis
import hashlib
import importlib.util
import json
import opcode
import struct
import sys
import marshal


def listings(code):
    yield {
        "name": code.co_qualname,
        "instructions": [
            {"offset": row.offset, "opcode": row.opcode, "name": row.opname, "arg": row.arg}
            for row in dis.get_instructions(code, show_caches=False)
        ],
    }
    for item in code.co_consts:
        if isinstance(item, CodeType):
            yield from listings(item)


def main():
    if sys.implementation.name != "cpython" or sys.version_info[:3] != (3, 12, 10):
        raise SystemExit("Run the generator with CPython 3.12.10 and -I")
    if not sys.flags.isolated:
        raise SystemExit("Run the generator with -I")
    fixture = Path(__file__).resolve().parent
    data = fixture.parents[3] / "data/pyc"
    data.mkdir(parents=True, exist_ok=True)
    source = (fixture / "py_basic.py").read_bytes().replace(b"\r\n", b"\n")
    compiled = compile(source, "py_basic.py", "exec", dont_inherit=True, optimize=0)
    header = importlib.util.MAGIC_NUMBER + struct.pack("<I", 3) + importlib.util.source_hash(source)
    pyc = header + marshal.dumps(compiled, marshal.version)
    package_version = sys.version.split()[0]
    (fixture / "py_basic.cpython-312.pyc.hex").write_text(
        "\n".join(pyc[at:at + 32].hex() for at in range(0, len(pyc), 32)) + "\n",
        encoding="utf-8", newline="\n",
    )
    (fixture / "py_basic.cpython-312.dis.json").write_text(
        json.dumps({"cpython": package_version, "code_objects": list(listings(compiled))}, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )
    rows = ["opcode\tname\thas_arg\tinline_cache_entries"]
    for name, value in sorted(opcode.opmap.items(), key=lambda row: row[1]):
        if value < 256:
            rows.append(f"{value}\t{name}\t{int(value in opcode.hasarg)}\t{opcode._inline_cache_entries[value]}")
    table = "\n".join(rows) + "\n"
    (data / "opcodes-3.12.tsv").write_text(table, encoding="utf-8", newline="\n")
    (data / "provenance.json").write_text(
        json.dumps({
            "interpreter": f"CPython {package_version}",
            "tag": "v3.12.10",
            "source_module": "Lib/opcode.py",
            "upstream_license": "PSF-2.0",
            "generation": "python -I tests/fixtures/embedded/pyc/gen_pyc.py",
            "pyc_magic": importlib.util.MAGIC_NUMBER.hex(),
            "marshal_format": marshal.version,
            "opcode_table_sha256": hashlib.sha256(table.encode("utf-8")).hexdigest(),
        }, indent=2) + "\n", encoding="utf-8", newline="\n",
    )


if __name__ == "__main__":
    main()
