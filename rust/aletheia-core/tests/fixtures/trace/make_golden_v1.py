"""Hand-assemble golden_v1.altrace, the .altrace v1 golden (T08-P1).

Every byte is written out here, independently of the Rust writer: JSON lines
are literal text, binary records are packed field by field, the chunk CRC is
zlib's CRC-32 and the END digest is hashlib's SHA-256. The Rust tests in
src/trace.rs assemble the same bytes again, check that the reader returns the
expected records and that the writer reproduces this file byte for byte.

Run from this directory:  python -I make_golden_v1.py
"""

import hashlib
import pathlib
import struct
import zlib

SUBJECT = "0123456789abcdef" * 4
HEADER_SHA = "fedcba9876543210" * 4
INT3_ORIGINAL = hashlib.sha256(b"\x48").hexdigest()
BLOB = b"golden blob\x00\x01\x02"

HEADER = (
    '{"schema":{"major":1,"minor":0},'
    '"producer":{"name":"aletheia-golden","version":"1.0.0","backend":"debug-api"},'
    '"subject":{"sha256":"' + SUBJECT + '","name":"golden.exe","size":4096,"machine":"x64"},'
    '"environment":{"windows_build":"26100","provider":"manual","isolation":"analyst-vm"},'
    '"budgets":{"steps":200000,"events":1000000,"wall_clock_ms":30000},'
    '"cloak":"basic"}'
)

MODS = (
    '{"index":0,"base":"0x140000000","size":4096,"path":"C:\\\\golden\\\\golden.exe",'
    '"timestamp":1700000000,"size_of_image":4096,"checksum":0,'
    '"header_sha256":"' + HEADER_SHA + '","file_sha256":"' + SUBJECT + '",'
    '"evidence":["header_sha256","file_sha256"]}\n'
)

THRD = '{"tid":4242,"start":{"va":"0x140001000","module":0,"rva":4096},"teb":"0x3a0000","created_seq":1}\n'

EVNT = (
    '{"seq":1,"tid":4242,"kind":"ProcessStart","pid":4240,"module":0,'
    '"entry":{"va":"0x140001000","module":0,"rva":4096}}\n'
    '{"seq":2,"tid":4242,"kind":"ModuleLoad","module":0}\n'
    '{"seq":3,"tid":4242,"kind":"ApiCall","call_id":1,'
    '"api":{"library":"kernel32.dll","symbol":"VirtualAlloc"},"args":['
    '{"name":"lpAddress","ty":"LPVOID","raw":"0x0"},'
    '{"name":"dwSize","ty":"SIZE_T","raw":"0x1000"},'
    '{"name":"flAllocationType","ty":"VIRTUAL_ALLOCATION_TYPE","raw":"0x3000","decoded":"MEM_COMMIT|MEM_RESERVE"},'
    '{"name":"flProtect","ty":"PAGE_PROTECTION_FLAGS","raw":"0x40","decoded":"PAGE_EXECUTE_READWRITE"}],'
    '"caller":{"va":"0x140001010","module":0,"rva":4112}}\n'
    '{"seq":4,"tid":4242,"kind":"ApiReturn","call_id":1,"ret":"0x2a0000","out_args":[]}\n'
    '{"seq":5,"tid":4242,"kind":"MemoryAccess","va":"0x2a0000","size":4,"rw":"write",'
    '"pc":{"va":"0x140001020","module":0,"rva":4128}}\n'
    '{"seq":6,"tid":4242,"kind":"Stop","reason":"exited","exit_code":0}\n'
)

# module u16 | rva u32 | size u16 | hits u32
COVR = struct.pack("<HIHI", 0, 0x1000, 16, 1) + struct.pack("<HIHI", 0, 0x1010, 32, 3)

# body_len u16 | seq u64 | tid u32 | va u64 | insn_len u8 | insn
# | reg_count u8 | {reg u16, width u8, value} | mem_count u8 | {addr u64, rw u8, size u8, value}
STEP_BODY = (
    struct.pack("<QIQ", 5, 4242, 0x140001020)
    + bytes([6]) + bytes.fromhex("c70078563412")
    + bytes([1]) + struct.pack("<HB", 16, 8) + struct.pack("<Q", 0x140001026)
    + bytes([1]) + struct.pack("<QBB", 0x2A0000, 1, 4) + bytes.fromhex("78563412")
)
STEP = struct.pack("<H", len(STEP_BODY)) + STEP_BODY

# sha256 [32] | len u32 | bytes
BLOB_RECORD = hashlib.sha256(BLOB).digest() + struct.pack("<I", len(BLOB)) + BLOB

INST = (
    '{"seq":1,"tid":4242,"kind":"Int3","va":{"va":"0x140001000","module":0,"rva":4096},'
    '"set":true,"original_sha256":"' + INT3_ORIGINAL + '"}\n'
    '{"seq":1,"kind":"PebField","field":"BeingDebugged","offset":2,"old":"0x1","new":"0x0"}\n'
)

DIAG = '{"kind":"Note","code":"golden.note","message":"hand-assembled golden"}\n'

TOTALS = (
    '{"modules":1,"threads":1,"events":6,"coverage":2,"steps":1,"blobs":1,'
    '"instrumentation":2,"diagnostics":1}'
)
STATEMENT = (
    '{"event_kinds":["ApiCall","ApiReturn","MemoryAccess"],"all_threads":true,"threads":[],'
    '"modules":[0],"drops":[],"budget_stops":[],"notes":["direct syscalls bypass API hooks"]}'
)

CRITICAL = 1


def chunk(tag, flags, payload):
    head = tag + struct.pack("<II", flags, len(payload))
    return head + struct.pack("<I", zlib.crc32(head + payload)) + payload


def main():
    out = bytearray(b"ALTT\x01\r\n\x00")
    header = HEADER.encode()
    out += struct.pack("<I", len(header)) + header
    for tag, flags, payload in [
        (b"MODS", CRITICAL, MODS.encode()),
        (b"THRD", CRITICAL, THRD.encode()),
        (b"EVNT", CRITICAL, EVNT.encode()),
        (b"COVR", CRITICAL, COVR),
        (b"STEP", 0, STEP),
        (b"BLOB", 0, BLOB_RECORD),
        (b"INST", 0, INST.encode()),
        (b"DIAG", 0, DIAG.encode()),
    ]:
        out += chunk(tag, flags, payload)
    digest = hashlib.sha256(out).hexdigest()
    end = '{"totals":' + TOTALS + ',"statement":' + STATEMENT + ',"sha256":"' + digest + '"}'
    out += chunk(b"END ", CRITICAL, end.encode())
    path = pathlib.Path(__file__).with_name("golden_v1.altrace")
    path.write_bytes(bytes(out))
    print(f"{path.name}: {len(out)} bytes, sha256 {hashlib.sha256(out).hexdigest()}")


if __name__ == "__main__":
    main()
