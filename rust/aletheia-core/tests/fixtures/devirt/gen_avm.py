"""Bytecode assembler and truth writer for the rung 1a register VM (avm_r).

Suite plan T12-P3. The rung 1a fixture `avm_r.c` is a benign central-switch
register VM; this script owns its instruction set and its one program.

    gen_avm.py assemble --out-dir DIR
        Writes DIR/avm_r_isa.inc (opcode values and limits as #defines) and
        DIR/avm_r_code.inc (the program bytes as a C initializer list). The C
        source includes both, so the opcode map has one definition: the table
        below.

    gen_avm.py truth --map FILE --source FILE --out FILE
        Reassembles the program, resolves the interpreter, the plain twin,
        the bytecode array, and every handler function through the link /MAP
        file, and writes the rung truth in the fields of T17's `truth.vm`
        section (master plan D24): entry, dispatcher, roles, opcode map,
        handlers, bytecode listing, virtual CFG, and source function.

Generated files go to the calling test's scratch directory and are never
committed. The script uses only the standard library, runs under `python -I`,
and reads at most MAX_MAP_BYTES of map text. Any malformed input or failed
check prints `gen_avm.py: error: ...` and exits with status 2.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

TRUTH_FORMAT = "aletheia.truth"
TRUTH_VERSION = 1
VARIANT = "avm_r@msvc-x64-o2"
RUNG = "1a"

RECORD_BYTES = 4
REGISTERS = 8
MAX_STEPS = 4096
MAX_RECORDS = 256
FAULT = 0xFFFFFFFF
SHR_AMOUNT = 5

MAX_MAP_BYTES = 8 * 1024 * 1024
MAX_MAP_LINES = 200_000
MAX_SOURCE_BYTES = 1024 * 1024

INTERPRETER = "avm_r_run"
PLAIN_TWIN = "avm_r_plain"
BYTECODE = "avm_r_bytecode"

# mnemonic -> (opcode, operand format, handler class)
#   r     a = register
#   rr    a, b = registers
#   rrr   a, b, c = registers
#   rri8  a, b = registers, c = 8-bit immediate
#   ri16  a = register, b | c << 8 = 16-bit immediate
#   rt16  a = register, b | c << 8 = 16-bit record index
#   rrt8  a, b = registers, c = 8-bit record index
#   t16   b | c << 8 = 16-bit record index (a = 0)
# Opcode values are permuted on purpose so that the opcode map is not the
# identity, and dense (0x10..0x1d) so MSVC emits one jump table.
OPCODES = {
    "ldi": (0x10, "ri16", "vconst"),
    "or": (0x11, "rrr", "vor"),
    "add": (0x12, "rrr", "vadd"),
    "addi": (0x13, "rri8", "vadd_imm"),
    "xor": (0x14, "rrr", "vxor"),
    "jltu": (0x15, "rrt8", "vjcc"),
    "mul": (0x16, "rrr", "vmul"),
    "mov": (0x17, "rr", "vmov"),
    "jnz": (0x18, "rt16", "vjcc"),
    "sub": (0x19, "rrr", "vsub"),
    "shr": (0x1A, "rr", "vshr"),
    "and": (0x1B, "rrr", "vand"),
    "jmp": (0x1C, "t16", "vjmp"),
    "halt": (0x1D, "r", "vexit"),
}

# The one program. Inputs: r0 = x, r1 = y. Output: the register named by
# `halt`. The plain twin `avm_r_plain` in avm_r.c is the same computation
# written directly in C:
#
#   acc = 5381
#   repeat 8 times:
#       acc = acc * 33; acc += x ^ y; acc ^= acc >> 5; x += 59
#       if y & 1: y += acc  else: y = (y | acc) - x
#   if not acc < y: acc ^= y
#   return acc
PROGRAM = [
    ("ldi", "r2", 5381),
    ("ldi", "r3", 8),
    ("ldi", "r4", 33),
    ("ldi", "r7", 1),
    "loop:",
    ("mul", "r2", "r2", "r4"),
    ("xor", "r5", "r0", "r1"),
    ("add", "r2", "r2", "r5"),
    ("shr", "r6", "r2"),
    ("xor", "r2", "r2", "r6"),
    ("addi", "r0", "r0", 59),
    ("and", "r5", "r1", "r7"),
    ("jnz", "r5", "odd"),
    ("or", "r6", "r1", "r2"),
    ("sub", "r1", "r6", "r0"),
    ("jmp", "next"),
    "odd:",
    ("add", "r1", "r1", "r2"),
    "next:",
    ("sub", "r3", "r3", "r7"),
    ("jnz", "r3", "loop"),
    ("mov", "r6", "r2"),
    ("jltu", "r6", "r1", "done"),
    ("xor", "r2", "r2", "r1"),
    "done:",
    ("halt", "r2"),
]

OPERAND_COUNTS = {"r": 1, "rr": 2, "rrr": 3, "rri8": 3, "ri16": 2, "rt16": 2, "rrt8": 3, "t16": 1}


class GenError(Exception):
    pass


def handler_label(mnemonic):
    return f"avm_r_h_{mnemonic}"


def parse_register(text):
    match = re.fullmatch(r"r([0-9])", text) if isinstance(text, str) else None
    if match is None or int(match.group(1)) >= REGISTERS:
        raise GenError(f"bad register {text!r}")
    return int(match.group(1))


def parse_immediate(value, bits):
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < (1 << bits):
        raise GenError(f"immediate {value!r} does not fit in {bits} bits")
    return value


def collect_labels(program):
    labels = {}
    index = 0
    for item in program:
        if isinstance(item, str):
            if not re.fullmatch(r"[a-z_][a-z0-9_]*:", item):
                raise GenError(f"bad label {item!r}")
            name = item[:-1]
            if name in labels:
                raise GenError(f"label {name!r} defined twice")
            labels[name] = index
        else:
            index += 1
    if index == 0 or index > MAX_RECORDS:
        raise GenError(f"program has {index} records; expected 1..={MAX_RECORDS}")
    return labels, index


def assemble(program=PROGRAM):
    """Returns the listing: one dict per record, in program order."""
    opcodes = [entry[0] for entry in OPCODES.values()]
    if len(set(opcodes)) != len(opcodes) or not all(0 <= value < 256 for value in opcodes):
        raise GenError("opcode values must be distinct bytes")
    labels, count = collect_labels(program)

    def target(name, bits):
        if name not in labels:
            raise GenError(f"undefined label {name!r}")
        index = labels[name]
        if index >= count or index >= (1 << bits):
            raise GenError(f"label {name!r} at record {index} is out of range")
        return index

    listing = []
    for item in program:
        if isinstance(item, str):
            continue
        mnemonic, *args = item
        if mnemonic not in OPCODES:
            raise GenError(f"unknown mnemonic {mnemonic!r}")
        opcode, form, klass = OPCODES[mnemonic]
        if len(args) != OPERAND_COUNTS[form]:
            raise GenError(f"{mnemonic} takes {OPERAND_COUNTS[form]} operands, got {len(args)}")
        a = b = c = 0
        operands = []
        if form == "r":
            a = parse_register(args[0])
            operands = [("reg", a)]
        elif form == "rr":
            a, b = parse_register(args[0]), parse_register(args[1])
            operands = [("reg", a), ("reg", b)]
        elif form == "rrr":
            a, b, c = (parse_register(arg) for arg in args)
            operands = [("reg", a), ("reg", b), ("reg", c)]
        elif form == "rri8":
            a, b = parse_register(args[0]), parse_register(args[1])
            c = parse_immediate(args[2], 8)
            operands = [("reg", a), ("reg", b), ("imm", c)]
        elif form == "ri16":
            a = parse_register(args[0])
            value = parse_immediate(args[1], 16)
            b, c = value & 0xFF, value >> 8
            operands = [("reg", a), ("imm", value)]
        elif form == "rt16":
            a = parse_register(args[0])
            value = target(args[1], 16)
            b, c = value & 0xFF, value >> 8
            operands = [("reg", a), ("target", value)]
        elif form == "rrt8":
            a, b = parse_register(args[0]), parse_register(args[1])
            c = target(args[2], 8)
            operands = [("reg", a), ("reg", b), ("target", c)]
        elif form == "t16":
            value = target(args[0], 16)
            b, c = value & 0xFF, value >> 8
            operands = [("target", value)]
        else:
            raise GenError(f"unknown operand form {form!r}")
        index = len(listing)
        record = bytes([opcode, a, b, c])
        text = mnemonic + (" " if operands else "") + ", ".join(
            f"r{value}" if kind == "reg" else (f"@{value}" if kind == "target" else f"{value:#x}")
            for kind, value in operands
        )
        listing.append(
            {
                "index": index,
                "offset": index * RECORD_BYTES,
                "length": RECORD_BYTES,
                "bytes": record.hex(),
                "opcode": opcode,
                "mnemonic": mnemonic,
                "class": klass,
                "operands": [{"kind": kind, "value": value} for kind, value in operands],
                "text": text,
            }
        )
    if listing[-1]["mnemonic"] not in ("halt", "jmp"):
        raise GenError("the last record must not fall through")
    return listing


def successors(record, count):
    """(kind, target index) pairs for one record; `halt` has none."""
    index, mnemonic = record["index"], record["mnemonic"]
    operands = record["operands"]
    if mnemonic == "halt":
        return []
    if mnemonic == "jmp":
        return [("jump", operands[0]["value"])]
    edges = []
    if mnemonic in ("jnz", "jltu"):
        edges.append(("taken", operands[-1]["value"]))
    if index + 1 >= count:
        raise GenError(f"record {index} falls through past the end")
    edges.append(("fallthrough", index + 1))
    return edges


def virtual_cfg(listing):
    count = len(listing)
    leaders = {0}
    for record in listing:
        edges = successors(record, count)
        if record["mnemonic"] in ("jmp", "jnz", "jltu", "halt"):
            leaders.update(target for _, target in edges)
            if record["index"] + 1 < count:
                leaders.add(record["index"] + 1)
    starts = sorted(leaders)
    blocks = []
    edges = []
    for number, start in enumerate(starts):
        end = starts[number + 1] if number + 1 < len(starts) else count
        last = listing[end - 1]
        block_edges = successors(last, count)
        blocks.append(
            {
                "start": start * RECORD_BYTES,
                "end": end * RECORD_BYTES,
                "records": end - start,
                "exit": last["mnemonic"] == "halt",
            }
        )
        for kind, target in block_edges:
            edges.append({"from": start * RECORD_BYTES, "to": target * RECORD_BYTES, "kind": kind})
    return {"entry": 0, "blocks": blocks, "edges": edges}


def isa_include(listing):
    lines = [
        "/* Generated by gen_avm.py assemble; do not edit or commit. */",
        f"#define AVM_R_RECORD_BYTES {RECORD_BYTES}",
        f"#define AVM_R_RECORDS {len(listing)}",
        f"#define AVM_R_CODE_BYTES {len(listing) * RECORD_BYTES}",
        f"#define AVM_R_REGISTERS {REGISTERS}",
        f"#define AVM_R_REGISTER_MASK {REGISTERS - 1}",
        f"#define AVM_R_MAX_STEPS {MAX_STEPS}",
        f"#define AVM_R_SHR_AMOUNT {SHR_AMOUNT}",
        f"#define AVM_R_FAULT {FAULT:#010x}u",
    ]
    for mnemonic, (opcode, _, _) in OPCODES.items():
        lines.append(f"#define AVM_R_OP_{mnemonic.upper()} {opcode:#04x}")
    return "\n".join(lines) + "\n"


def code_include(listing):
    lines = ["/* Generated by gen_avm.py assemble; do not edit or commit. */"]
    for record in listing:
        data = bytes.fromhex(record["bytes"])
        values = ", ".join(f"{byte:#04x}" for byte in data)
        lines.append(f"    {values}, /* {record['offset']:3d}: {record['text']} */")
    return "\n".join(lines) + "\n"


SECTION_LINE = re.compile(r"^\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+([0-9A-Fa-f]{8})H\s+(\S+)\s+(\S+)\s*$")
SYMBOL_LINE = re.compile(r"^\s*([0-9A-Fa-f]{4}):([0-9A-Fa-f]{8})\s+(\S+)\s+([0-9A-Fa-f]{8,16})\s+(.*)$")
BASE_LINE = re.compile(r"^\s*Preferred load address is ([0-9A-Fa-f]{8,16})\s*$")


def read_map(path):
    """Parses the publics and statics of an MSVC link /MAP file."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_MAP_BYTES + 1)
    except OSError as error:
        raise GenError(f"cannot read map {path}: {error}") from error
    if len(raw) > MAX_MAP_BYTES:
        raise GenError(f"map {path} is larger than {MAX_MAP_BYTES} bytes")
    lines = raw.decode("utf-8", errors="replace").splitlines()
    if len(lines) > MAX_MAP_LINES:
        raise GenError(f"map {path} has more than {MAX_MAP_LINES} lines")
    base = None
    groups = []
    symbols = {}
    in_symbols = False
    for line in lines:
        match = BASE_LINE.match(line)
        if match:
            if base is not None:
                raise GenError("map names two preferred load addresses")
            base = int(match.group(1), 16)
            continue
        if "Publics by Value" in line or line.strip() == "Static symbols":
            in_symbols = True
            continue
        if line.strip().startswith("entry point at"):
            in_symbols = False
            continue
        if not in_symbols:
            match = SECTION_LINE.match(line)
            if match:
                groups.append(
                    {
                        "section": int(match.group(1), 16),
                        "start": int(match.group(2), 16),
                        "length": int(match.group(3), 16),
                        "name": match.group(4),
                        "class": match.group(5),
                    }
                )
            continue
        match = SYMBOL_LINE.match(line)
        if not match:
            continue
        section, offset = int(match.group(1), 16), int(match.group(2), 16)
        name, va = match.group(3), int(match.group(4), 16)
        previous = symbols.get(name)
        if previous is not None and previous["va"] != va:
            raise GenError(f"map defines {name!r} twice at different addresses")
        symbols[name] = {"section": section, "offset": offset, "va": va}
    if base is None:
        raise GenError("map has no preferred load address")
    if not groups:
        raise GenError("map has no section table")
    return base, groups, symbols


def resolve(base, groups, symbols, name, expected_class):
    symbol = symbols.get(name)
    if symbol is None:
        raise GenError(f"map does not define {name!r}")
    if symbol["va"] < base or symbol["va"] - base > 0xFFFFFFFF:
        raise GenError(f"{name!r} at {symbol['va']:#x} is outside the image")
    group = next(
        (
            group
            for group in groups
            if group["section"] == symbol["section"]
            and group["start"] <= symbol["offset"] < group["start"] + group["length"]
        ),
        None,
    )
    if group is None:
        raise GenError(f"{name!r} lies in no section group of the map")
    if group["class"] != expected_class:
        raise GenError(f"{name!r} is in {group['name']} ({group['class']}), expected {expected_class}")
    return {"symbol": name, "rva": symbol["va"] - base, "va": symbol["va"], "group": group["name"]}


def truth(map_path, source_path):
    listing = assemble()
    base, groups, symbols = read_map(map_path)
    try:
        with open(source_path, "rb") as handle:
            source = handle.read(MAX_SOURCE_BYTES + 1)
    except OSError as error:
        raise GenError(f"cannot read source {source_path}: {error}") from error
    if len(source) > MAX_SOURCE_BYTES:
        raise GenError(f"source {source_path} is larger than {MAX_SOURCE_BYTES} bytes")
    interpreter = resolve(base, groups, symbols, INTERPRETER, "CODE")
    plain = resolve(base, groups, symbols, PLAIN_TWIN, "CODE")
    bytecode = resolve(base, groups, symbols, BYTECODE, "DATA")
    code = b"".join(bytes.fromhex(record["bytes"]) for record in listing)
    handlers = []
    opcode_map = []
    for mnemonic, (opcode, form, klass) in sorted(OPCODES.items(), key=lambda item: item[1][0]):
        label = handler_label(mnemonic)
        handler = resolve(base, groups, symbols, label, "CODE")
        handlers.append(
            {
                "label": label,
                "rva": handler["rva"],
                "va": handler["va"],
                "class": klass,
                "opcodes": [opcode],
                "source": "map",
            }
        )
        opcode_map.append(
            {"opcode": opcode, "mnemonic": mnemonic, "form": form, "class": klass, "handler": label}
        )
    return {
        "format": TRUTH_FORMAT,
        "version": TRUTH_VERSION,
        "variant": VARIANT,
        "source": "generator",
        "vm": {
            "rung": RUNG,
            "form": "central_switch",
            "confidence": "exact",
            "image_base": base,
            "entry": {"symbol": INTERPRETER, "rva": interpreter["rva"], "va": interpreter["va"]},
            # The switch's indirect jump lies inside the interpreter function;
            # the map names only the function, so the site is not claimed.
            "dispatcher": {
                "function": INTERPRETER,
                "rva": interpreter["rva"],
                "va": interpreter["va"],
                "site": None,
                "confidence": "approximate",
            },
            "roles": {
                "vip": {"name": "vip", "unit": "record", "record_bytes": RECORD_BYTES},
                "vsp": None,
                "context": {"name": "reg", "slots": REGISTERS, "slot_bytes": 4},
                "keys": [],
            },
            "bytecode": {
                "symbol": BYTECODE,
                "rva": bytecode["rva"],
                "va": bytecode["va"],
                "size": len(code),
                "record_bytes": RECORD_BYTES,
                "records": len(listing),
                "sha256": hashlib.sha256(code).hexdigest(),
            },
            "opcode_map": opcode_map,
            "handlers": handlers,
            "listing": listing,
            "vcfg": virtual_cfg(listing),
            "source_function": {
                "file": "tests/fixtures/devirt/avm_r.c",
                "sha256": hashlib.sha256(source).hexdigest(),
                "interpreter": {"symbol": INTERPRETER, "rva": interpreter["rva"], "va": interpreter["va"]},
                "plain_twin": {"symbol": PLAIN_TWIN, "rva": plain["rva"], "va": plain["va"]},
                "inputs": ["x", "y"],
                "max_steps": MAX_STEPS,
                "fault": FAULT,
            },
        },
    }


def write_text(path, text):
    try:
        Path(path).write_text(text, encoding="utf-8", newline="\n")
    except OSError as error:
        raise GenError(f"cannot write {path}: {error}") from error


def main(argv):
    parser = argparse.ArgumentParser(prog="gen_avm.py", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("assemble", help="write the generated C includes")
    build.add_argument("--out-dir", required=True)
    record = commands.add_parser("truth", help="write the rung truth JSON")
    record.add_argument("--map", required=True)
    record.add_argument("--source", required=True)
    record.add_argument("--out", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "assemble":
            listing = assemble()
            out = Path(args.out_dir)
            if not out.is_dir():
                raise GenError(f"{out} is not a directory")
            write_text(out / "avm_r_isa.inc", isa_include(listing))
            write_text(out / "avm_r_code.inc", code_include(listing))
        else:
            document = truth(args.map, args.source)
            write_text(args.out, json.dumps(document, indent=2, sort_keys=False) + "\n")
    except GenError as error:
        print(f"gen_avm.py: error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
