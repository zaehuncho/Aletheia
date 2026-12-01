#!/usr/bin/env python3
"""Compile the Java fixtures and emit javap truth as JSON.

This is the T21-M1 fixture generator. It compiles known-source Java files with
the installed JDK at each requested --release level, runs

    javap -c -p -v <class file>

on every produced class, and parses that output into the shape the Rust test
compares against. The raw javap text is never rewritten: the JSON keeps the
offset, mnemonic, operand, and comment tokens javap printed.

Usage:

    python -I gen_class.py \
        --source java_basic.java \
        --source java_modern.java:17 \
        --out truth.json \
        --work <scratch dir>

A source may carry a minimum release as `path:RELEASE`. Sources are compiled
only at releases at or above their minimum, because javac rejects records and
sealed types at --release 8.

The script uses only the standard library. It exits non-zero when a compile or
javap run fails, so a broken fixture is never reported as a pass.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

CLASS_HEADER = re.compile(r"^  this_class: #\d+\s+//\s*(.+?)\s*$")
SUPER_HEADER = re.compile(r"^  super_class: #\d+(?:\s+//\s*(.+?))?\s*$")
MAJOR_HEADER = re.compile(r"^  major version: (\d+)$")
DESCRIPTOR_LINE = re.compile(r"^descriptor: (.+)$")
FLAGS_LINE = re.compile(r"^flags: \(0x([0-9a-fA-F]+)\)")
STACK_LINE = re.compile(r"^stack=(\d+), locals=(\d+), args_size=(\d+)$")
INSTRUCTION_LINE = re.compile(r"^\s+(\d+): (\S+)\s*(.*)$")
LINE_ENTRY = re.compile(r"^\s*line (\d+): (\d+)$")
STACK_MAP_COUNT = re.compile(r"number_of_entries = (\d+)")


def run(command):
    return subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def unquote(text):
    text = text.strip()
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        return text[1:-1]
    return text


def indent_of(line):
    return len(line) - len(line.lstrip())


def normalize(text):
    return re.sub(r"\s+", " ", text).strip()


def method_name(header, class_name):
    text = header.strip()
    simple = class_name.split("/")[-1]
    short = simple.split("$")[-1]
    if text.startswith("static {") or "static {}" in text:
        return "<clinit>"
    before = text.split("(", 1)[0]
    tokens = before.replace("{", " ").split()
    if not tokens:
        return "<unknown>"
    name = tokens[-1].rstrip(";")
    if name in (simple, short):
        return "<init>"
    return name


def parse_switch(block, index, offset, mnemonic, rest):
    """Parse a tableswitch or lookupswitch block starting at the opcode line."""
    low = high = None
    default = None
    targets = []
    match = re.search(r"//\s*(-?\d+) to (-?\d+)", rest)
    if match:
        low = int(match.group(1))
        high = int(match.group(2))
    if "}" in rest:
        cursor = index
    else:
        cursor = index + 1
        while cursor < len(block) and "}" not in block[cursor]:
            entry = block[cursor].strip()
            if entry:
                pair = re.match(r"^(-?\d+): (-?\d+)$", entry)
                fallback = re.match(r"^default: (-?\d+)$", entry)
                if pair:
                    targets.append([int(pair.group(1)), int(pair.group(2))])
                elif fallback:
                    default = int(fallback.group(1))
            cursor += 1
    table = {"default": default, "targets": targets}
    if low is not None:
        table["low"] = low
        table["high"] = high
    return (
        {
            "offset": offset,
            "mnemonic": mnemonic,
            "operand": "",
            "comment": None,
            "switch": table,
        },
        cursor,
    )


def parse_code(block, start, method):
    index = start
    while index < len(block):
        line = block[index]
        stripped = line.strip()
        if not stripped:
            index += 1
            continue
        if indent_of(line) == 6:
            if stripped.startswith("LineNumberTable:"):
                index += 1
                while index < len(block):
                    entry = LINE_ENTRY.match(block[index])
                    if not entry:
                        break
                    method["lines"].append([int(entry.group(2)), int(entry.group(1))])
                    index += 1
                continue
            if stripped.startswith("LocalVariableTable:"):
                index += 1
                if index < len(block) and block[index].strip().startswith("Start"):
                    index += 1
                while index < len(block):
                    row = block[index].strip()
                    parts = row.split()
                    if len(parts) == 5 and parts[0].isdigit() and parts[1].isdigit():
                        method["locals"].append(
                            {
                                "start_pc": int(parts[0]),
                                "length": int(parts[1]),
                                "slot": int(parts[2]),
                                "name": parts[3],
                                "descriptor": parts[4],
                            }
                        )
                        index += 1
                    else:
                        break
                continue
            if stripped.startswith("StackMapTable:"):
                match = STACK_MAP_COUNT.search(stripped)
                if match:
                    method["stack_map_entries"] = int(match.group(1))
                index += 1
                while index < len(block) and indent_of(block[index]) > 6:
                    index += 1
                continue
            if stripped.startswith("Exception table:"):
                index += 1
                if index < len(block) and block[index].strip().startswith("from"):
                    index += 1
                while index < len(block):
                    parts = block[index].strip().split()
                    if len(parts) >= 4 and parts[0].isdigit():
                        catch = " ".join(parts[3:])
                        if catch == "any":
                            catch = None
                        elif catch.startswith("Class "):
                            catch = catch[len("Class "):]
                        method["exceptions"].append(
                            {
                                "start_pc": int(parts[0]),
                                "end_pc": int(parts[1]),
                                "handler_pc": int(parts[2]),
                                "catch_type": catch,
                            }
                        )
                        index += 1
                    else:
                        break
                continue
            # An attribute this parser does not read: skip its body.
            index += 1
            while index < len(block) and indent_of(block[index]) > 6:
                index += 1
            continue
        match = INSTRUCTION_LINE.match(line)
        if not match:
            index += 1
            continue
        offset = int(match.group(1))
        mnemonic = match.group(2)
        rest = match.group(3)
        if mnemonic in ("tableswitch", "lookupswitch"):
            instruction, index = parse_switch(block, index, offset, mnemonic, rest)
            method["code"].append(instruction)
            index += 1
            continue
        text, _, comment = rest.partition("//")
        # javap separates the comment with one space; the rest of the line is
        # the comment verbatim, trailing spaces included (String constants can
        # end in a space, and javap does not quote them away).
        if comment.startswith(" "):
            comment = comment[1:]
        method["code"].append(
            {
                "offset": offset,
                "mnemonic": mnemonic,
                "operand": text.strip(),
                "comment": comment or None,
            }
        )
        index += 1


def parse_member(block, class_name):
    header = block[0].strip()
    descriptor = None
    for line in block:
        match = DESCRIPTOR_LINE.match(line.strip())
        if match:
            descriptor = match.group(1).strip()
            break
    if "(" not in header and not header.startswith("static {"):
        return {
            "kind": "field",
            "name": header.rstrip(";").split()[-1],
            "descriptor": descriptor,
        }
    method = {
        "name": method_name(header, class_name),
        "descriptor": descriptor,
        "access": 0,
        "max_stack": 0,
        "max_locals": 0,
        "code": [],
        "lines": [],
        "locals": [],
        "exceptions": [],
        "stack_map_entries": None,
    }
    for line in block:
        match = FLAGS_LINE.match(line.strip())
        if match:
            method["access"] = int(match.group(1), 16)
            break
    code_index = None
    for index, line in enumerate(block):
        if line.strip() == "Code:":
            code_index = index
            break
    if code_index is None:
        return {"kind": "method", **method}
    match = STACK_LINE.match(block[code_index + 1].strip())
    if not match:
        raise ValueError(f"{class_name}.{method['name']}: no stack line after Code:")
    method["max_stack"] = int(match.group(1))
    method["max_locals"] = int(match.group(2))
    parse_code(block, code_index + 2, method)
    return {"kind": "method", **method}


def parse_javap(text, sha256):
    lines = text.splitlines()
    class_name = None
    super_name = None
    major = None
    for line in lines:
        match = CLASS_HEADER.match(line)
        if match:
            class_name = unquote(match.group(1))
        match = SUPER_HEADER.match(line)
        if match:
            super_name = unquote(match.group(1)) if match.group(1) else None
        match = MAJOR_HEADER.match(line)
        if match:
            major = int(match.group(1))
    if class_name is None or major is None:
        raise ValueError("javap output has no this_class or major version")

    body_start = None
    for index, line in enumerate(lines):
        if line == "{":
            body_start = index
            break
    if body_start is None:
        raise ValueError(f"{class_name}: javap output has no class body")

    blocks = []
    current = None
    for line in lines[body_start + 1:]:
        if line == "}":
            if current:
                blocks.append(current)
            break
        if (
            line.startswith("  ")
            and not line.startswith("   ")
            and line.rstrip().endswith(";")
        ):
            if current:
                blocks.append(current)
            current = [line]
        elif current is not None:
            current.append(line)

    fields = []
    methods = []
    for block in blocks:
        member = parse_member(block, class_name)
        if member["kind"] == "field":
            fields.append(
                {"name": member["name"], "descriptor": member["descriptor"]}
            )
        else:
            member.pop("kind")
            methods.append(member)
    return {
        "name": class_name,
        "super_name": super_name,
        "major": major,
        "sha256": sha256,
        "fields": fields,
        "methods": methods,
    }


def class_files(root):
    found = []
    for directory, _subdirectories, names in os.walk(root):
        for name in names:
            if name.endswith(".class"):
                found.append(os.path.join(directory, name))
    return sorted(found)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--releases", default="8,17,21")
    parser.add_argument(
        "--hex-dir",
        default=None,
        help="also write each class file as hex text with its SHA-256",
    )
    args = parser.parse_args()

    sources = []
    for entry in args.source:
        path, _, minimum = entry.partition(":")
        sources.append((os.path.abspath(path), int(minimum) if minimum else 0))
    releases = [int(value) for value in args.releases.split(",") if value]
    javac = "javac"
    javap = "javap"

    document = {"schema_version": 1, "releases": []}
    for release in releases:
        selected = [path for path, minimum in sources if minimum <= release]
        out_dir = os.path.join(args.work, f"release-{release}")
        os.makedirs(out_dir, exist_ok=True)
        command = [
            javac,
            "-g",
            "-encoding",
            "UTF-8",
            "--release",
            str(release),
            "-d",
            out_dir,
        ] + selected
        compiled = run(command)
        if compiled.returncode != 0:
            sys.stderr.write(compiled.stdout)
            sys.stderr.write(compiled.stderr)
            raise SystemExit(f"javac failed at --release {release}")
        classes = []
        for path in class_files(out_dir):
            with open(path, "rb") as handle:
                raw = handle.read()
            digest = hashlib.sha256(raw).hexdigest()
            if args.hex_dir:
                os.makedirs(args.hex_dir, exist_ok=True)
                hex_path = os.path.join(
                    args.hex_dir, os.path.basename(path) + ".hex"
                )
                with open(hex_path, "w", encoding="ascii") as handle:
                    handle.write(raw.hex() + "\n")
            dumped = run([javap, "-c", "-p", "-v", path])
            if dumped.returncode != 0:
                sys.stderr.write(dumped.stderr)
                raise SystemExit(f"javap failed on {path}")
            classes.append(parse_javap(dumped.stdout, digest))
        document["releases"].append({"release": release, "classes": classes})

    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=False)
        handle.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
