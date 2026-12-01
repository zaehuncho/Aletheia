"""Hand-assemble the drcov fixtures for src/drcov.rs (T08-P2).

Every byte is written out here, independently of the Rust reader. Header and
module lines use the print formats of DynamoRIO's drcovlib (ext/drcovlib,
drcovlib.c and modules.c): "%3u" ids, "0x%016x" pointers, bare "%016x" segment
offsets, "0x%08x" checksums and timestamps, and two spaces before the path.
Binary block entries are bb_entry_t {uint32 start, uint16 size, uint16 mod_id},
little-endian. The Rust tests in src/drcov.rs pin the values these files hold.

Run from this directory:  python -I make_fixtures.py
"""

import pathlib
import struct

HERE = pathlib.Path(__file__).resolve().parent

WINDOWS_COLUMNS = (
    "Columns: id, containing_id, start, end, entry, offset, preferred_base, "
    "checksum, timestamp, path"
)

# id, containing_id, start, end, entry, offset, preferred_base, checksum,
# timestamp, path. The first path holds a comma: a path is the rest of its line.
WINDOWS_MODULES = [
    (0, 0, 0x00007FF6B9D10000, 0x00007FF6B9D17000, 0x00007FF6B9D11234, 0,
     0x0000000140000000, 0x0000C1A5, 0x6543210F, r"C:\work\sample, with comma.exe"),
    (1, 1, 0x00007FFD2A5D0000, 0x00007FFD2A7E8000, 0, 0,
     0x0000000180000000, 0x0021B6F3, 0x1E6C4D2A, r"C:\Windows\SYSTEM32\ntdll.dll"),
    (2, 2, 0x00007FFD29010000, 0x00007FFD290CD000, 0x00007FFD29027C50, 0,
     0x0000000180000000, 0x000C5E2B, 0x9F2B1C0D, r"C:\Windows\System32\KERNEL32.DLL"),
]

# start, size, mod_id. The first start's low byte is 0x0A, a newline, so a
# reader that skips every CR and LF after "BB Table:" misreads it. The third
# entry repeats the second (drcov does not de-duplicate). 0xFFFF is
# UNKNOWN_MODULE_ID with a truncated absolute start.
WINDOWS_BLOCKS = [
    (0x0000100A, 5, 0),
    (0x00001010, 12, 0),
    (0x00001010, 12, 0),
    (0x00002000, 3, 2),
    (0x0009F2C0, 7, 1),
    (0x29027C50, 9, 0xFFFF),
]


def windows_module_line(module):
    (ident, containing, start, end, entry, offset, preferred, checksum,
     timestamp, path) = module
    return (
        f"{ident:3d}, {containing:3d}, 0x{start:016x}, 0x{end:016x}, "
        f"0x{entry:016x}, {offset:016x}, 0x{preferred:016x}, "
        f"0x{checksum:08x}, 0x{timestamp:08x},  {path}"
    )


def blocks(entries):
    return b"".join(struct.pack("<IHH", *entry) for entry in entries)


def text(lines, eol="\n"):
    return "".join(line + eol for line in lines).encode("utf-8")


def windows_header(modules, count=None, eol="\n"):
    count = len(modules) if count is None else count
    lines = [
        "DRCOV VERSION: 3",
        "DRCOV FLAVOR: drcov",
        f"Module Table: version 5, count {count}",
        WINDOWS_COLUMNS,
    ]
    lines += [windows_module_line(module) for module in modules]
    return text(lines, eol)


def bb_header(count, eol="\n"):
    return f"BB Table: {count} bbs{eol}".encode("ascii")


def windows_v3(eol="\n"):
    return (
        windows_header(WINDOWS_MODULES, eol=eol)
        + bb_header(len(WINDOWS_BLOCKS), eol)
        + blocks(WINDOWS_BLOCKS)
    )


def linux_segments_v3():
    # Module 0 has two segments (entries 0 and 1); entry 1's blocks are
    # offsets from its own start (version 3). The last path holds a tab.
    lines = [
        "DRCOV VERSION: 3",
        "DRCOV FLAVOR: drcov-64",
        "Module Table: version 4, count 3",
        "Columns: id, containing_id, start, end, entry, offset, path",
        "  0,   0, 0x0000555555554000, 0x0000555555556000, 0x0000555555555060, "
        "0000000000000000,  /opt/app/bin/app",
        "  1,   0, 0x0000555555556000, 0x0000555555558000, 0x0000555555555060, "
        "0000000000002000,  /opt/app/bin/app",
        "  2,   2, 0x00007ffff7fc3000, 0x00007ffff7fc5000, 0x00007ffff7fe3290, "
        "0000000000000000,  /opt/app/lib/lib\ttab.so",
    ]
    entries = [(0x60, 4, 0), (0x10, 8, 1), (0x1FF8, 8, 2)]
    return text(lines) + bb_header(len(entries)) + blocks(entries)


def windows_v2():
    # Version 2: offsets from the whole module base; module table version 2
    # names the start column "base". The second block ends at the module end.
    lines = [
        "DRCOV VERSION: 2",
        "DRCOV FLAVOR: drcov",
        "Module Table: version 2, count 2",
        "Columns: id, base, end, entry, checksum, timestamp, path",
        "  0, 0x0000000000400000, 0x0000000000405000, 0x0000000000401000, "
        "0x00000000, 0x4ce7979d,  C:\\old\\app.exe",
        "  1, 0x0000000077000000, 0x0000000077100000, 0x0000000000000000, "
        "0x00123456, 0x4ce7979e,  C:\\Windows\\system32\\ntdll.dll",
    ]
    entries = [(0x1000, 6, 0), (0x4FFA, 6, 0), (0x123, 2, 1)]
    return text(lines) + bb_header(len(entries)) + blocks(entries)


def truncated_module_table():
    # The table says three modules and holds two.
    return (
        windows_header(WINDOWS_MODULES[:2], count=3)
        + bb_header(len(WINDOWS_BLOCKS))
        + blocks(WINDOWS_BLOCKS)
    )


def module_count_beyond_data():
    # The table says 60,000 modules; the file ends after three.
    return windows_header(WINDOWS_MODULES, count=60000)


def truncated_block_table():
    # Six entries promised; five and three bytes of the sixth follow.
    data = blocks(WINDOWS_BLOCKS)
    return windows_header(WINDOWS_MODULES) + bb_header(6) + data[: 5 * 8 + 3]


def block_count_beyond_data():
    return (
        windows_header(WINDOWS_MODULES)
        + bb_header(1000)
        + blocks(WINDOWS_BLOCKS[:2])
    )


def block_bad_module_id():
    entries = list(WINDOWS_BLOCKS)
    entries[2] = (0x1010, 12, 3)  # three modules: ids 0..2
    return (
        windows_header(WINDOWS_MODULES)
        + bb_header(len(entries))
        + blocks(entries)
    )


def duplicate_module_id():
    modules = list(WINDOWS_MODULES)
    modules[2] = (1, 1) + modules[2][2:]
    return windows_header(modules) + bb_header(0)


def module_id_gap():
    modules = [WINDOWS_MODULES[0], (2, 2) + WINDOWS_MODULES[2][2:]]
    return windows_header(modules) + bb_header(0)


def text_block_table():
    # drcov -dump_text.
    return windows_header(WINDOWS_MODULES) + text([
        "BB Table: 2 bbs",
        "module id, start, size:",
        "module[  0]: 0x000000000000100a,   5",
        "module[  0]: 0x0000000000001010,  12",
    ])


FIXTURES = {
    "windows_x64_v3.drcov": windows_v3(),
    "windows_x64_v3_crlf.drcov": windows_v3("\r\n"),
    "linux_x64_segments_v3.drcov": linux_segments_v3(),
    "windows_v2.drcov": windows_v2(),
    "truncated_module_table.drcov": truncated_module_table(),
    "module_count_beyond_data.drcov": module_count_beyond_data(),
    "truncated_block_table.drcov": truncated_block_table(),
    "block_count_beyond_data.drcov": block_count_beyond_data(),
    "block_bad_module_id.drcov": block_bad_module_id(),
    "duplicate_module_id.drcov": duplicate_module_id(),
    "module_id_gap.drcov": module_id_gap(),
    "text_block_table.drcov": text_block_table(),
}


def main():
    for name, data in FIXTURES.items():
        (HERE / name).write_bytes(data)
        print(f"{name}: {len(data)} bytes")


if __name__ == "__main__":
    main()
