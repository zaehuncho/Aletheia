# SPDX-License-Identifier: MIT
"""Native oracle child for the ordinary-code corpus (corpus WP6).

Driven by rust/aletheia-corpus/src/oracle/runner.rs, which embeds this file,
writes it next to the run, and starts it as ``python -I <this file>`` inside a
Windows job object (memory, process-count, and CPU-time limits, kill on
close). The child reads one JSON line, the job spec, from standard input and
does nothing before it arrives, so the parent has assigned the job before any
fixture is touched. It then:

1. checks that it runs inside a job and reports the job's limits;
2. reserves the oracle arena at the first free base of the recorded list (or
   exactly the base index the spec requires);
3. loads the FP probe DLL and the fixture DLL (and, in candidate mode, the
   candidate DLL) by absolute path after re-hashing each file; when the
   module spec names an ``avoid`` base (the native run's module load base),
   it first reserves that range, so the module copy loads elsewhere and a
   module address can only match the native one through its class
   (module+rva), never as a raw value; in both modes it also reserves the
   image's preferred range first (``preferred_avoided`` in the hello), so
   no module ever sits at its preferred base and a raw preferred-base value
   (``preferred_base + rva``) is never the address of a loaded module;
4. walks each loaded image's import table, refuses any import the spec does
   not list, checks where the loader resolved each one, and patches the
   image's own IAT (in this process only, never the file) with logging
   forwarders or the bump allocator, as the spec's disposition says; in
   candidate mode with an ``import_table``, it checks the candidate's
   exported dispatch names against the spec and fills each dispatch slot
   with what the module copy's patched IAT slot of the same import holds,
   so a candidate import call reaches the native call's implementation;
   then it makes the pages of the candidate's runtime variables it filled
   (``aletheia_rt_image_base``, ``aletheia_rt_imports``) read-only and
   refuses the run if that fails;
5. records the module baseline (declared objects and the rest of the
   writable sections, pointer fields classified);
6. runs every case in plan order and prints one JSON line per case with the
   return, the arena diff, the module-data diff, the call events, the FP
   state before and after, and any fault.

Every pointer it reports is classified (null, arena+off, heap#n+off,
module+rva, code export, internal code, stack#k+d, harness callback, or
unmatched); integers are never classified by value. The output protocol is
private to the runner, which checks every line against its own types.

No network, process, or file-writing API is used; an audit hook refuses
sockets, subprocesses, and further library loads once setup is done.
"""

import bisect
import ctypes
import hashlib
import json
import os
import re
import struct
import sys

PROTOCOL = 5
MASK64 = (1 << 64) - 1
PAGE = 4096
CHUNK = 4096
MAX_RUNS = 64
MAX_RUN_BYTES = 4096
MAX_LISTED_EVENTS = 256
MAX_EVENTS = 1 << 20
MAX_STRING = 64 * 1024
MAX_DATA = 64 * 1024
MAX_CSTR_RETURN = 256
MAX_IMPORT_MODULES = 64
MAX_IMPORTS_PER_MODULE = 4096
MAX_DISPATCH = 256
MAX_DISPATCH_NAME = 512
NONZERO = re.compile(rb"[^\x00]+")

MEM_COMMIT = 0x1000
MEM_RESERVE = 0x2000
MEM_RELEASE = 0x8000
PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
LOAD_LIBRARY_SEARCH_SYSTEM32 = 0x800
GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS = 0x4
GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT = 0x2
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9

OUT = sys.stdout.buffer


def emit(obj):
    OUT.write(json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("ascii"))
    OUT.write(b"\n")
    OUT.flush()


def refuse(reason, detail):
    emit({"t": "refused", "reason": reason, "detail": str(detail)[:2000]})
    sys.exit(3)


# ---------------------------------------------------------------------------
# Win32 through ctypes
# ---------------------------------------------------------------------------

k32 = ctypes.WinDLL("kernel32", use_last_error=True)
c_u64 = ctypes.c_uint64
c_vp = ctypes.c_void_p
c_sz = ctypes.c_size_t


def proto(name, restype, *argtypes):
    function = getattr(k32, name)
    function.restype = restype
    function.argtypes = list(argtypes)
    return function


VirtualAlloc = proto("VirtualAlloc", c_vp, c_vp, c_sz, ctypes.c_uint32, ctypes.c_uint32)
VirtualFree = proto("VirtualFree", ctypes.c_int, c_vp, c_sz, ctypes.c_uint32)
VirtualProtect = proto(
    "VirtualProtect", ctypes.c_int, c_vp, c_sz, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)
)


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", c_vp),
        ("AllocationBase", c_vp),
        ("AllocationProtect", ctypes.c_uint32),
        ("PartitionId", ctypes.c_uint16),
        ("RegionSize", c_sz),
        ("State", ctypes.c_uint32),
        ("Protect", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
    ]


VirtualQuery = proto(
    "VirtualQuery", c_sz, c_vp, ctypes.POINTER(MEMORY_BASIC_INFORMATION), c_sz
)
LoadLibraryExW = proto("LoadLibraryExW", c_vp, ctypes.c_wchar_p, c_vp, ctypes.c_uint32)
GetModuleHandleExW = proto(
    "GetModuleHandleExW", ctypes.c_int, ctypes.c_uint32, c_vp, ctypes.POINTER(c_vp)
)
GetModuleFileNameW = proto(
    "GetModuleFileNameW", ctypes.c_uint32, c_vp, ctypes.c_wchar_p, ctypes.c_uint32
)
GetSystemDirectoryW = proto("GetSystemDirectoryW", ctypes.c_uint32, ctypes.c_wchar_p, ctypes.c_uint32)
GetCurrentProcess = proto("GetCurrentProcess", c_vp)
IsProcessInJob = proto("IsProcessInJob", ctypes.c_int, c_vp, c_vp, ctypes.POINTER(ctypes.c_int))
QueryInformationJobObject = proto(
    "QueryInformationJobObject",
    ctypes.c_int,
    c_vp,
    ctypes.c_int,
    c_vp,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_uint32),
)
GetCurrentThreadStackLimits = proto(
    "GetCurrentThreadStackLimits", None, ctypes.POINTER(c_sz), ctypes.POINTER(c_sz)
)


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", ctypes.c_uint32),
        ("MinimumWorkingSetSize", c_sz),
        ("MaximumWorkingSetSize", c_sz),
        ("ActiveProcessLimit", ctypes.c_uint32),
        ("Affinity", c_sz),
        ("PriorityClass", ctypes.c_uint32),
        ("SchedulingClass", ctypes.c_uint32),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("r", "w", "o", "rb", "wb", "ob")]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", c_sz),
        ("JobMemoryLimit", c_sz),
        ("PeakProcessMemoryUsed", c_sz),
        ("PeakJobMemoryUsed", c_sz),
    ]


def read(address, size):
    return ctypes.string_at(address, size)


def u32_at(address):
    return struct.unpack("<I", read(address, 4))[0]


def u16_at(address):
    return struct.unpack("<H", read(address, 2))[0]


def u64_at(address):
    return struct.unpack("<Q", read(address, 8))[0]


def write(address, data):
    ctypes.memmove(address, data, len(data))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            block = handle.read(1 << 20)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def module_path(handle):
    buffer = ctypes.create_unicode_buffer(32768)
    length = GetModuleFileNameW(handle, buffer, 32768)
    return buffer.value[:length]


def module_of(address):
    handle = c_vp()
    flags = GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT
    if not GetModuleHandleExW(flags, address, ctypes.byref(handle)):
        return None
    return module_path(handle)


def committed_readable(address, size):
    """Whether [address, address + size) is committed and readable."""
    if size <= 0:
        return True
    info = MEMORY_BASIC_INFORMATION()
    cursor = address
    end = address + size
    for _ in range(64):
        if VirtualQuery(cursor, ctypes.byref(info), ctypes.sizeof(info)) == 0:
            return False
        if info.State != MEM_COMMIT or info.Protect & 0x101 or info.Protect == 0:
            return False
        region_end = (info.BaseAddress or 0) + info.RegionSize
        if region_end >= end:
            return True
        cursor = region_end
    return False


def committed_writable(address, size):
    if size <= 0:
        return True
    info = MEMORY_BASIC_INFORMATION()
    if VirtualQuery(address, ctypes.byref(info), ctypes.sizeof(info)) == 0:
        return False
    if info.State != MEM_COMMIT or not info.Protect & 0xCC:
        return False
    return (info.BaseAddress or 0) + info.RegionSize >= address + size


# ---------------------------------------------------------------------------
# Spec and job check
# ---------------------------------------------------------------------------

SPEC_LINE = sys.stdin.buffer.readline()
if not SPEC_LINE:
    sys.exit(4)
SPEC = json.loads(SPEC_LINE)
if SPEC.get("protocol") != PROTOCOL:
    refuse("protocol", SPEC.get("protocol"))

in_job = ctypes.c_int(0)
if not IsProcessInJob(GetCurrentProcess(), None, ctypes.byref(in_job)) or not in_job.value:
    refuse("not_in_job", "IsProcessInJob reported no job")
limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
if not QueryInformationJobObject(
    None, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits), None
):
    refuse("job_query", ctypes.get_last_error())
JOB = {
    "flags": limits.BasicLimitInformation.LimitFlags,
    "active_processes": limits.BasicLimitInformation.ActiveProcessLimit,
    "user_time_100ns": limits.BasicLimitInformation.PerProcessUserTimeLimit,
    "process_memory": limits.ProcessMemoryLimit,
}

system_buffer = ctypes.create_unicode_buffer(32768)
system_length = GetSystemDirectoryW(system_buffer, 32768)
SYSTEM_DIR = os.path.normcase(system_buffer.value[:system_length])
PYTHON_DIR = os.path.normcase(os.path.dirname(sys.executable))


def vcruntime_resolution():
    """The VCRUNTIME140.dll this process resolved (Codex decision D1): the
    approved System32 copy or the configured Python installation's. Python
    itself links it, so it is loaded before any fixture; a fixture import of
    it binds to this same module."""
    handle = c_vp()
    name = ctypes.c_wchar_p("vcruntime140.dll")
    if not GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, name, ctypes.byref(handle)):
        refuse("runtime_resolution", "VCRUNTIME140.dll is not loaded")
    path = module_path(handle)
    directory = os.path.normcase(os.path.dirname(path))
    location = "system32" if directory == SYSTEM_DIR else "python" if directory == PYTHON_DIR else "other"
    if os.path.basename(path).lower() != "vcruntime140.dll" or location == "other":
        refuse("runtime_resolution", "VCRUNTIME140.dll -> " + path)
    return {"location": location, "path": path}


VCRUNTIME = vcruntime_resolution()

LAST_EXCEPTION = [None]


WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC
REFUSED_IMPORTS = ("socket", "_socket", "ssl", "_ssl", "select", "urllib", "http", "subprocess", "_winapi", "multiprocessing")


def opens_for_writing(args):
    """Whether an `open` audit event (path, mode, flags) asks for writing."""
    mode = args[1] if len(args) > 1 else None
    flags = args[2] if len(args) > 2 else 0
    if isinstance(mode, str) and any(letter in mode for letter in "wax+"):
        return True
    return isinstance(flags, int) and bool(flags & WRITE_FLAGS)


def audit(event, args):
    if event == "ctypes.set_exception":
        LAST_EXCEPTION[0] = args[0] & 0xFFFFFFFF
        return
    if not SEALED[0]:
        return
    if (
        event.startswith("socket.")
        or event.startswith("subprocess.")
        or event.startswith("os.exec")
        or event.startswith("os.spawn")
        or event.startswith("os.posix_spawn")
        or event.startswith("_winapi.")
        or event in ("os.system", "os.startfile", "ctypes.dlopen", "ctypes.dlsym/handle")
        or (event == "import" and args and str(args[0]).split(".")[0] in REFUSED_IMPORTS)
        or (event == "open" and opens_for_writing(args))
    ):
        raise RuntimeError("refused by the oracle child: " + event)


SEALED = [False]
# No bytecode cache is written (an import after sealing would otherwise open
# a .pyc for writing).
sys.dont_write_bytecode = True
sys.addaudithook(audit)


def sandbox_probe(probe):
    """Self-test of the audit hook, run only when the spec asks for it
    (`run_child_sandbox_probe` in runner.rs; this process is already in the
    oracle job). It imports the socket and subprocess modules before
    sealing, as if something had, seals exactly as the oracle run does,
    then attempts each operation the hook must refuse and reports what each
    raised. The parent checks that none got through: its listener on
    `port` must see no connection and `marker` must not exist."""
    import socket as socket_module
    import subprocess as subprocess_module

    SEALED[0] = True
    results = {}

    def attempt(name, action):
        try:
            action()
            results[name] = "allowed"
        except BaseException as error:  # noqa: BLE001 - reported to the parent
            results[name] = type(error).__name__ + ": " + str(error)[:200]

    attempt("socket_connect", lambda: socket_module.create_connection(("127.0.0.1", probe["port"]), timeout=2))
    attempt("socket_new", lambda: socket_module.socket())
    attempt("subprocess", lambda: subprocess_module.run([sys.executable, "-c", "pass"], check=False))
    attempt("os_system", lambda: os.system("exit 0"))
    attempt("os_spawn", lambda: os.spawnv(os.P_WAIT, sys.executable, [sys.executable, "-c", "pass"]))
    attempt("os_startfile", lambda: os.startfile(probe["marker"]))
    attempt("ctypes_load", lambda: ctypes.CDLL("ws2_32"))
    attempt("import_ssl", lambda: __import__("ssl"))
    attempt("import_urllib", lambda: __import__("urllib.request"))
    attempt("open_write", lambda: open(probe["marker"], "w").close())
    attempt("os_open_create", lambda: os.close(os.open(probe["marker"], os.O_CREAT | os.O_WRONLY)))
    emit({"t": "sandbox", "results": results})
    sys.exit(0)


if "sandbox_probe" in SPEC:
    sandbox_probe(SPEC["sandbox_probe"])

# The C runtime in this process: setlocale(LC_ALL, "C") so ctype imports
# behave the same on every host.
ucrt = ctypes.CDLL("ucrtbase")
ucrt.setlocale.restype = ctypes.c_char_p
ucrt.setlocale.argtypes = [ctypes.c_int, ctypes.c_char_p]
LOCALE = ucrt.setlocale(0, b"C")

# ---------------------------------------------------------------------------
# FP probe
# ---------------------------------------------------------------------------

probe_spec = SPEC["probe"]
if sha256_file(probe_spec["path"]) != probe_spec["sha256"]:
    refuse("probe_hash", probe_spec["path"])
probe = ctypes.CDLL(probe_spec["path"])
fp_read = probe.fp_probe_read
fp_read.argtypes = [c_vp]
fp_read.restype = None
fp_write = probe.fp_probe_write
fp_write.argtypes = [c_vp]
fp_write.restype = None
FP_BUFFER = (ctypes.c_uint32 * 2)()
FP_ADDRESS = ctypes.addressof(FP_BUFFER)


def fp_state():
    fp_read(FP_ADDRESS)
    return FP_BUFFER[0], FP_BUFFER[1] & 0xFFFF


FP_INITIAL = fp_state()

# ---------------------------------------------------------------------------
# Arena
# ---------------------------------------------------------------------------

ARENA = SPEC["arena"]
RESERVE = ARENA["reserve"]
PLAN_BYTES = ARENA["plan_bytes"]
SCRATCH_OFF = ARENA["scratch_offset"]
SCRATCH_BYTES = ARENA["scratch_bytes"]
HEAP_OFF = ARENA["heap_offset"]
HEAP_BYTES = ARENA["heap_bytes"]
GUARD_FILL = ARENA["guard_fill"]

BASE = None
BASE_INDEX = None
for index, candidate_base in enumerate(ARENA["bases"]):
    required = ARENA.get("required_index")
    if required is not None and index != required:
        continue
    got = VirtualAlloc(candidate_base, RESERVE, MEM_RESERVE, PAGE_NOACCESS)
    if got == candidate_base:
        if VirtualAlloc(candidate_base, HEAP_OFF, MEM_COMMIT, PAGE_READWRITE) != candidate_base:
            refuse("arena_commit", hex(candidate_base))
        BASE = candidate_base
        BASE_INDEX = index
        break
    if got:
        VirtualFree(got, 0, MEM_RELEASE)

STACK_LOW = c_sz()
STACK_HIGH = c_sz()
GetCurrentThreadStackLimits(ctypes.byref(STACK_LOW), ctypes.byref(STACK_HIGH))
STACK_LOW = STACK_LOW.value
STACK_HIGH = STACK_HIGH.value

# ---------------------------------------------------------------------------
# Images
# ---------------------------------------------------------------------------


def load_image(spec, label):
    if sha256_file(spec["path"]) != spec["sha256"]:
        refuse(label + "_hash", spec["path"])
    handle = LoadLibraryExW(spec["path"], None, LOAD_LIBRARY_SEARCH_SYSTEM32)
    if not handle:
        refuse(label + "_load", ctypes.get_last_error())
    base = handle
    if read(base, 2) != b"MZ":
        refuse(label + "_image", "no MZ")
    nt = base + u32_at(base + 0x3C)
    if read(nt, 4) != b"PE\0\0" or u16_at(nt + 24) != 0x20B:
        refuse(label + "_image", "not PE32+")
    size_of_image = u32_at(nt + 24 + 56)
    if size_of_image != spec["image_size"]:
        refuse(label + "_image", "SizeOfImage differs from the file")
    return base, nt


def import_slots(base, nt):
    """(dll, symbol, slot address) for every import of the loaded image."""
    import_rva = u32_at(nt + 24 + 112 + 8)
    slots = []
    if import_rva == 0:
        return slots
    for index in range(MAX_IMPORT_MODULES + 1):
        if index == MAX_IMPORT_MODULES:
            refuse("imports", "too many import descriptors")
        original, _, _, name_rva, first = struct.unpack("<IIIII", read(base + import_rva + 20 * index, 20))
        if original == 0 and name_rva == 0 and first == 0:
            break
        dll = ctypes.string_at(base + name_rva).decode("ascii", "replace")
        if original == 0:
            refuse("imports", dll + ": no import name table")
        names = original
        for entry_index in range(MAX_IMPORTS_PER_MODULE + 1):
            if entry_index == MAX_IMPORTS_PER_MODULE:
                refuse("imports", "too many imports")
            entry = u64_at(base + names + 8 * entry_index)
            if entry == 0:
                break
            if entry >> 63:
                refuse("import_not_allowed", dll + "!#" + str(entry & 0xFFFF))
            symbol = ctypes.string_at(base + (entry & 0x7FFFFFFF) + 2).decode("ascii", "replace")
            slots.append((dll, symbol, base + first + 8 * entry_index))
    return slots


def expected_runtime(dll):
    lower = dll.lower()
    if lower == "vcruntime140.dll":
        return "vcruntime140.dll", ("system32", "python")
    if lower.startswith("api-ms-win-crt-") and lower.endswith("-l1-1-0.dll"):
        return "ucrtbase.dll", ("system32",)
    return None, ()


def resolution(dll, address):
    path = module_of(address)
    if path is None:
        refuse("runtime_resolution", dll + ": no module at the bound address")
    name, places = expected_runtime(dll)
    directory = os.path.normcase(os.path.dirname(path))
    location = "system32" if directory == SYSTEM_DIR else "python" if directory == PYTHON_DIR else "other"
    if name is None or os.path.basename(path).lower() != name or location not in places:
        refuse("runtime_resolution", dll + " -> " + path)
    return {"dll": dll, "module": name, "location": location, "path": path}


# ---------------------------------------------------------------------------
# Per-case state
# ---------------------------------------------------------------------------


class CaseState:
    __slots__ = ("events", "count", "digest", "limits", "stack", "fault", "callbacks", "reader")

    def __init__(self):
        self.events = []
        self.count = 0
        self.digest = hashlib.sha256()
        self.limits = []
        self.stack = []
        self.fault = None
        self.callbacks = {}
        self.reader = {}

    def limit(self, reason):
        if reason not in self.limits:
            self.limits.append(reason)

    def event(self, item):
        self.count += 1
        if self.count > MAX_EVENTS:
            self.limit("events")
            return
        self.digest.update(json.dumps(item, separators=(",", ":"), sort_keys=True).encode("ascii"))
        self.digest.update(b"\n")
        if len(self.events) < MAX_LISTED_EVENTS:
            self.events.append(item)


CASE = [CaseState()]

# Images, filled after loading.
MODULE = {}
CANDIDATE = {}
CALLBACK_ADDRESSES = {}


class Heap:
    def __init__(self, base, offset, size, alignment, malloc_fill, free_fill):
        self.start = base + offset
        self.end = base + offset + size
        self.top = self.start
        self.committed = self.start
        self.alignment = alignment
        self.malloc_fill = malloc_fill
        self.free_fill = free_fill
        self.starts = []
        self.blocks = []

    def commit(self, end):
        if end <= self.committed:
            return True
        target = (end + PAGE - 1) // PAGE * PAGE
        if VirtualAlloc(self.committed, target - self.committed, MEM_COMMIT, PAGE_READWRITE) != self.committed:
            return False
        self.committed = target
        return True

    def allocate(self, size, fill):
        size = max(size, 1)
        start = (self.top + self.alignment - 1) // self.alignment * self.alignment
        if size > self.end - start or not self.commit(start + size):
            return 0
        ctypes.memset(start, fill, size)
        self.starts.append(start)
        self.blocks.append([start, size, len(self.blocks), False])
        self.top = start + size
        return start

    def find(self, address):
        index = bisect.bisect_right(self.starts, address) - 1
        if index < 0:
            return None
        block = self.blocks[index]
        if block[0] <= address <= block[0] + block[1]:
            return block
        return None

    def live(self, address):
        index = bisect.bisect_left(self.starts, address)
        if index < len(self.starts) and self.starts[index] == address:
            return self.blocks[index]
        return None

    def release(self, block):
        ctypes.memset(block[0], self.free_fill, block[1])
        block[3] = True


HEAP = None


def classify(value, extent=0):
    """The pointer class of `value` (see the module docstring)."""
    if value == 0:
        return {"class": "null"}
    if BASE is not None and BASE <= value < BASE + RESERVE:
        if HEAP is not None and HEAP.start <= value <= HEAP.end:
            block = HEAP.find(value)
            if block is not None:
                return {"class": "heap", "alloc": block[2], "offset": value - block[0]}
        return {"class": "arena", "offset": value - BASE}
    if MODULE and MODULE["base"] <= value < MODULE["base"] + MODULE["size"]:
        rva = value - MODULE["base"]
        if SPEC["mode"] == "native":
            name = MODULE["export_at"].get(rva)
            if name is not None:
                return {"class": "code", "export": name}
            if MODULE["is_code"](rva):
                return {"class": "code_internal"}
        elif MODULE["is_code"](rva):
            return {"class": "unmatched"}
        result = {"class": "module", "rva": rva}
        located = MODULE["object_at"](rva)
        if located is not None:
            result["object"], result["object_offset"] = located
        return result
    if CANDIDATE and CANDIDATE["base"] <= value < CANDIDATE["base"] + CANDIDATE["size"]:
        rva = value - CANDIDATE["base"]
        name = CANDIDATE["export_at"].get(rva)
        if name is not None:
            return {"class": "code", "export": name}
        if CANDIDATE["is_code"](rva):
            return {"class": "code_internal"}
        return {"class": "unmatched"}
    identity = CALLBACK_ADDRESSES.get(value)
    if identity is not None:
        return {"class": "callback", "id": identity}
    if STACK_LOW <= value < STACK_HIGH:
        buffers = CASE[0].stack
        for index, buffer in enumerate(buffers):
            if buffer[0] <= value < buffer[1]:
                buffer[1] = max(buffer[1], value + extent)
                return {"class": "stack", "buffer": index, "offset": value - buffer[0]}
        buffers.append([value, value + max(extent, 1)])
        return {"class": "stack", "buffer": len(buffers) - 1, "offset": 0}
    return {"class": "unmatched"}


def classified(value, extent=0):
    cls = classify(value, extent)
    if cls["class"] == "unmatched":
        CASE[0].limit("unmatched_pointer")
    return cls


def safe_bytes(address, size):
    """`size` bytes at `address`, or None when they are not readable."""
    if size < 0 or size > MAX_DATA:
        CASE[0].limit("data_extent")
        return None
    if size == 0:
        return b""
    in_arena = BASE is not None and BASE <= address and address + size <= BASE + HEAP_OFF
    in_heap = HEAP is not None and HEAP.start <= address and address + size <= HEAP.committed
    if in_arena or in_heap or committed_readable(address, size):
        return read(address, size)
    CASE[0].limit("unreadable_pointer")
    return None


def safe_cstr(address):
    """The NUL-terminated string at `address` with its NUL, or None."""
    data = b""
    cursor = address
    while len(data) < MAX_STRING:
        page_left = PAGE - cursor % PAGE
        step = min(page_left, MAX_STRING - len(data))
        chunk = safe_bytes(cursor, step)
        if chunk is None:
            return None
        nul = chunk.find(b"\0")
        if nul >= 0:
            return data + chunk[: nul + 1]
        data += chunk
        cursor += step
    CASE[0].limit("stack_extent")
    return None


def pointer_arg(value, extent_kind, extent=0, need_data=True):
    """An event argument for a pointer: its class and, when the extent is
    known and wanted, the bytes behind it."""
    if extent_kind == "cstr" and value != 0:
        text = safe_cstr(value)
        size = len(text) if text is not None else 0
        cls = classified(value, size)
        item = {"ptr": cls}
        if text is not None and need_data:
            item["data"] = text.hex()
        return item
    cls = classified(value, extent)
    item = {"ptr": cls}
    if extent_kind is None:
        if cls["class"] == "stack":
            CASE[0].limit("stack_extent")
        return item
    if value != 0 and need_data:
        data = safe_bytes(value, extent)
        if data is not None:
            item["data"] = data.hex()
    return item


def int_arg(value, bits, signed):
    value &= (1 << bits) - 1
    if signed and value >> (bits - 1):
        value -= 1 << bits
    return {"int": value}


def record_fault(error, during):
    if CASE[0].fault is not None:
        return
    code = LAST_EXCEPTION[0]
    LAST_EXCEPTION[0] = None
    match = re.search(r"access violation (reading|writing) (0x[0-9A-Fa-f]+)", str(error))
    fault = {"code": code if code is not None else 0, "during": during}
    if match:
        fault["access"] = "read" if match.group(1) == "reading" else "write"
        fault["address"] = classify(int(match.group(2), 16))
    CASE[0].fault = fault


THUNK_TYPES = {}


def thunk_type(arity):
    if arity not in THUNK_TYPES:
        THUNK_TYPES[arity] = ctypes.CFUNCTYPE(c_u64, *([c_u64] * arity))
    return THUNK_TYPES[arity]


CALL_TYPES = {}


def call_pointer(address, args):
    arity = len(args)
    if arity not in CALL_TYPES:
        CALL_TYPES[arity] = ctypes.CFUNCTYPE(c_u64, *([c_u64] * arity))
    return CALL_TYPES[arity](address)(*args)


def guarded(name, arity, body):
    """A C-callable thunk running `body`; an exception becomes a harness
    error of the case and returns 0."""

    def thunk(*args):
        try:
            return body(*args) & MASK64
        except Exception as error:  # noqa: BLE001 - reported, never silent
            CASE[0].limit("harness_error")
            sys.stderr.write("harness error in " + name + ": " + repr(error) + "\n")
            return 0

    return thunk_type(arity)(thunk)


# ---------------------------------------------------------------------------
# Import interposition (Codex decision D2)
# ---------------------------------------------------------------------------


def heap_event(name, args, result):
    CASE[0].event({"kind": "import", "name": name, "args": args, "result": result})


def imp_malloc(size):
    address = HEAP.allocate(size, HEAP.malloc_fill)
    heap_event("malloc", [{"int": size}], {"ptr": classify(address)})
    return address


def imp_calloc(count, size):
    total = count * size
    address = 0 if total > MASK64 else HEAP.allocate(total, 0)
    heap_event("calloc", [{"int": count}, {"int": size}], {"ptr": classify(address)})
    return address


def imp_free(address):
    args = [{"ptr": classify(address)}]
    if address != 0:
        block = HEAP.live(address)
        if block is None or block[3]:
            CASE[0].limit("heap_lifecycle")
            args[0]["state"] = "invalid" if block is None else "freed"
        else:
            HEAP.release(block)
    heap_event("free", args, None)
    return 0


def imp_realloc(address, size):
    args = [{"ptr": classify(address)}, {"int": size}]
    if address == 0:
        result = HEAP.allocate(size, HEAP.malloc_fill)
    else:
        block = HEAP.live(address)
        if block is None or block[3]:
            CASE[0].limit("heap_lifecycle")
            args[0]["state"] = "invalid" if block is None else "freed"
            result = 0
        elif size == 0:
            HEAP.release(block)
            result = 0
        else:
            result = HEAP.allocate(size, HEAP.malloc_fill)
            if result != 0:
                ctypes.memmove(result, block[0], min(block[1], size))
                HEAP.release(block)
    heap_event("realloc", args, {"ptr": classify(result)})
    return result


HEAP_FUNCTIONS = {
    "malloc": (1, imp_malloc),
    "calloc": (2, imp_calloc),
    "realloc": (2, imp_realloc),
    "free": (1, imp_free),
}

# Logged forwarders: (arity, describe(args) -> event args, result kind).
CTYPE_IMPORTS = ("isdigit", "isspace", "tolower", "toupper", "isupper", "islower", "isalpha", "isalnum")


def forwarder(symbol, real):
    if symbol in CTYPE_IMPORTS:

        def body(value):
            result = call_pointer(real, [value])
            CASE[0].event(
                {"kind": "import", "name": symbol, "args": [int_arg(value, 32, True)], "result": int_arg(result, 32, True)}
            )
            return result

        return 1, body
    if symbol == "qsort":

        def body(base, count, size, compar):
            extent = count * size if count * size <= MAX_DATA else 0
            args = [
                pointer_arg(base, "bytes" if extent else None, extent, need_data=False),
                {"int": count},
                {"int": size},
                {"ptr": classified(compar)},
            ]
            stack = args[0]["ptr"]["class"] == "stack"
            if stack and base:
                data = safe_bytes(base, extent)
                if data is not None:
                    args[0]["data"] = data.hex()
            try:
                call_pointer(real, [base, count, size, compar])
            except OSError as error:
                record_fault(error, "import:qsort")
            if stack and base:
                data = safe_bytes(base, extent)
                if data is not None:
                    args[0]["after"] = data.hex()
            CASE[0].event({"kind": "import", "name": "qsort", "args": args, "result": None})
            return 0

        return 4, body
    if symbol == "bsearch":

        def body(key, base, count, size, compar):
            extent = count * size if count * size <= MAX_DATA else 0
            key_arg = pointer_arg(key, "bytes", size, need_data=False)
            base_arg = pointer_arg(base, "bytes" if extent else None, extent, need_data=False)
            for item, address, length in ((key_arg, key, size), (base_arg, base, extent)):
                if item["ptr"]["class"] == "stack" and address:
                    data = safe_bytes(address, length)
                    if data is not None:
                        item["data"] = data.hex()
            result = 0
            try:
                result = call_pointer(real, [key, base, count, size, compar])
            except OSError as error:
                record_fault(error, "import:bsearch")
            args = [key_arg, base_arg, {"int": count}, {"int": size}, {"ptr": classified(compar)}]
            CASE[0].event({"kind": "import", "name": "bsearch", "args": args, "result": {"ptr": classified(result)}})
            return result

        return 5, body
    return None


def interpose(image, label, dispositions):
    """Checks and patches one loaded image's IAT. Returns the import list."""
    allowed = {(item["dll"], item["symbol"]): item["disposition"] for item in dispositions}
    seen = []
    keep = []
    for dll, symbol, slot in import_slots(image["base"], image["nt"]):
        disposition = allowed.get((dll, symbol))
        if disposition is None:
            refuse("import_not_allowed", label + ": " + dll + "!" + symbol)
        real = u64_at(slot)
        resolved = resolution(dll, real)
        entry = {"dll": dll, "symbol": symbol, "disposition": disposition, "resolved": resolved}
        seen.append(entry)
        if disposition == "forward":
            continue
        if disposition == "heap" and symbol in HEAP_FUNCTIONS:
            arity, body = HEAP_FUNCTIONS[symbol]
        elif disposition == "log":
            made = forwarder(symbol, real)
            if made is None:
                refuse("import_not_allowed", label + ": no forwarder for " + symbol)
            arity, body = made
        else:
            refuse("import_not_allowed", label + ": disposition " + disposition + " for " + symbol)
        thunk = guarded(symbol, arity, body)
        keep.append(thunk)
        old = ctypes.c_uint32()
        if not VirtualProtect(slot, 8, PAGE_READWRITE, ctypes.byref(old)):
            refuse("iat_protect", ctypes.get_last_error())
        write(slot, struct.pack("<Q", ctypes.cast(thunk, c_vp).value))
        restore = ctypes.c_uint32()
        VirtualProtect(slot, 8, old.value, ctypes.byref(restore))
    expected = sorted((item["dll"], item["symbol"]) for item in dispositions)
    if sorted((item["dll"], item["symbol"]) for item in seen) != expected:
        refuse("imports", label + ": the loaded import table differs from the file's")
    return seen, keep


def protect_read_only(ranges):
    """Makes every page of each (address, size, what) range read-only and
    checks that each now is; refuses the run otherwise. Called once all of
    them are filled (two ranges may share a page)."""
    for address, size, what in ranges:
        start = address // PAGE * PAGE
        end = (address + max(size, 1) + PAGE - 1) // PAGE * PAGE
        old = ctypes.c_uint32()
        if not VirtualProtect(start, end - start, PAGE_READONLY, ctypes.byref(old)):
            refuse("runtime_protect", what + ": " + str(ctypes.get_last_error()))
        info = MEMORY_BASIC_INFORMATION()
        cursor = start
        while cursor < end:
            if VirtualQuery(cursor, ctypes.byref(info), ctypes.sizeof(info)) == 0:
                refuse("runtime_protect", what + ": VirtualQuery failed")
            if info.State != MEM_COMMIT or info.Protect != PAGE_READONLY:
                refuse("runtime_protect", what + ": protection " + hex(info.Protect))
            cursor = (info.BaseAddress or 0) + info.RegionSize


def reserve_avoided(base, size):
    """Reserves [base, base + size) without access before the module copy
    is loaded, so the loader maps the copy elsewhere. When the range is not
    free the reservation fails, and the copy cannot be mapped there either;
    main() checks the copy's range afterwards in both cases."""
    got = VirtualAlloc(base, size, MEM_RESERVE, PAGE_NOACCESS)
    if got and got != base:
        VirtualFree(got, 0, MEM_RELEASE)


def dispatch_imports(candidate_base, table, module_imports):
    """Fills the candidate's import dispatch table (the scorer's runtime:
    ``aletheia_rt_imports``, one 8-byte slot per entry, and
    ``aletheia_rt_import_names``, ``dll!symbol`` per slot, NUL-separated).
    The candidate's own names must equal the spec's entries, in order, and
    each entry must be an import of the module copy, whose IAT is already
    patched: each slot gets exactly what the module's slot holds (the
    logging thunk, the bump allocator thunk, or the forwarded C runtime
    function), so a candidate call reaches the same implementation, and
    logs the same events, as the native call. Returns the slot report."""
    entries = table["entries"]
    if not entries or len(entries) > MAX_DISPATCH:
        refuse("import_table", "entry count")
    names = []
    cursor = candidate_base + table["names"]
    for _ in range(len(entries) + 1):
        name = ctypes.string_at(cursor)
        if len(name) > MAX_DISPATCH_NAME:
            refuse("import_table", "name length")
        if not name:
            break
        names.append(name.decode("ascii", "replace"))
        cursor += len(name) + 1
    wanted = [entry["dll"] + "!" + entry["symbol"] for entry in entries]
    if names != wanted:
        refuse("import_table", "the candidate's dispatch names differ from the spec")
    slots = {}
    for dll, symbol, slot in import_slots(MODULE["base"], MODULE["nt"]):
        slots[(dll, symbol)] = slot
    by_pair = {(item["dll"], item["symbol"]): item for item in module_imports}
    report = []
    for index, entry in enumerate(entries):
        pair = (entry["dll"], entry["symbol"])
        slot = slots.get(pair)
        module_entry = by_pair.get(pair)
        if slot is None or module_entry is None:
            refuse("import_table", "not a module import: " + pair[0] + "!" + pair[1])
        target = u64_at(slot)
        if target == 0:
            refuse("import_table", "empty module slot: " + pair[0] + "!" + pair[1])
        write(candidate_base + table["slots"] + 8 * index, struct.pack("<Q", target))
        report.append(
            {
                "dll": pair[0],
                "symbol": pair[1],
                "disposition": module_entry["disposition"],
                "resolved": module_entry["resolved"],
            }
        )
    return report


# ---------------------------------------------------------------------------
# Harness callbacks (design section 4.3)
# ---------------------------------------------------------------------------


def make_callback(identity, spec):
    kind = spec["kind"]
    shape = spec["shape"]

    def log(args, result):
        CASE[0].event({"kind": "callback", "name": identity, "args": args, "result": result})

    if kind in ("compare_u32", "compare_bytes"):
        width = 4 if kind == "compare_u32" else spec["width"]
        arity = 3 if shape == "compare3" else 2

        def body(left, right, opaque=0):
            a = pointer_arg(left, "bytes", width)
            b = pointer_arg(right, "bytes", width)
            args = [a, b]
            if arity == 3:
                args.append(pointer_arg(opaque, None))
            if "data" not in a or "data" not in b:
                log(args, {"int": 0})
                return 0
            x, y = bytes.fromhex(a["data"]), bytes.fromhex(b["data"])
            if kind == "compare_u32":
                x, y = struct.unpack("<I", x)[0], struct.unpack("<I", y)[0]
            result = (x > y) - (x < y)
            log(args, {"int": result})
            return result & MASK64

        return arity, body
    if kind == "record":
        returns = spec.get("returns") or 0
        if shape == "inih_handler":

            def body(user, section, name, value):
                args = [pointer_arg(user, None), pointer_arg(section, "cstr"), pointer_arg(name, "cstr"), pointer_arg(value, "cstr")]
                log(args, {"int": returns})
                return returns

            return 4, body
        if shape == "twalk_action":

            def body(node, which, depth):
                args = [pointer_arg(node, None), int_arg(which, 32, True), int_arg(depth, 32, True)]
                log(args, None)
                return 0

            return 3, body
        if shape == "tdestroy_free":

            def body(key):
                log([pointer_arg(key, None)], None)
                return 0

            return 1, body
        if shape == "zlib_out":

            def body(desc, buf, length):
                length &= 0xFFFFFFFF
                args = [pointer_arg(desc, None), pointer_arg(buf, "bytes", length), {"int": length}]
                log(args, {"int": returns})
                return returns

            return 3, body
    if kind == "reader":
        block = spec["block"]
        source = BASE + block["offset"]
        state = {"pos": 0}
        if shape == "inih_reader":

            def body(dest, num, stream):
                num = int_arg(num, 32, True)["int"]
                args = [pointer_arg(dest, "bytes", max(num, 0), need_data=False), {"int": num}, pointer_arg(stream, None)]
                result = 0
                data = b""
                if state["pos"] < block["len"]:
                    data = read(source + state["pos"], block["len"] - state["pos"])
                    # The block is a C string: the stream ends at its NUL.
                    nul = data.find(b"\0")
                    if nul >= 0:
                        data = data[:nul]
                if num > 0 and data:
                    end = data.find(b"\n")
                    take = len(data) if end < 0 else end + 1
                    take = min(take, num - 1)
                    line = data[:take] + b"\0"
                    if committed_writable(dest, len(line)):
                        write(dest, line)
                        state["pos"] += take
                        args[0]["after"] = line.hex()
                        result = dest
                    else:
                        CASE[0].limit("unwritable_pointer")
                log(args, {"ptr": classify(result)})
                return result

            return 3, body
        if shape == "zlib_in":

            def body(desc, buf):
                args = [pointer_arg(desc, None), pointer_arg(buf, "bytes", 8, need_data=False)]
                remaining = block["len"] - state["pos"]
                result = 0
                if remaining > 0 and committed_writable(buf, 8):
                    address = source + state["pos"]
                    write(buf, struct.pack("<Q", address))
                    state["pos"] = block["len"]
                    args[1]["after_ptr"] = classify(address)
                    result = remaining
                elif remaining > 0:
                    CASE[0].limit("unwritable_pointer")
                log(args, {"int": result})
                return result

            return 2, body
    if kind == "arena_alloc" and shape == "zlib_alloc":

        def body(opaque, items, size):
            items &= 0xFFFFFFFF
            size &= 0xFFFFFFFF
            address = HEAP.allocate(items * size, HEAP.malloc_fill)
            log([pointer_arg(opaque, None), {"int": items}, {"int": size}], {"ptr": classify(address)})
            return address

        return 3, body
    if kind == "arena_free" and shape == "zlib_free":

        def body(opaque, address):
            args = [pointer_arg(opaque, None), {"ptr": classify(address)}]
            block = HEAP.live(address) if address else None
            if address and (block is None or block[3]):
                CASE[0].limit("heap_lifecycle")
            elif block is not None:
                HEAP.release(block)
            log(args, None)
            return 0

        return 2, body
    return None


# ---------------------------------------------------------------------------
# Module data (declared objects and the rest of the writable sections)
# ---------------------------------------------------------------------------


def rebase_words(chunk, found=None, at=0):
    """`chunk` (a changed 4 KiB arena chunk) with every 8-byte-aligned word
    that holds an address inside the loaded fixture image (in candidate
    mode: the module copy) rewritten to the image's preferred-base form.
    The loader gives each child process its own module base, so a module
    address a function stores into the arena (zlib's `strm->msg`) would
    otherwise differ between runs; arena and heap addresses are already
    equal across children (fixed arena base). The rewritten words' offsets
    go to `found`, and the caller tags them in both digests, so a raw
    preferred-base value (which is no module address: no module sits at
    its preferred base) never digests like a rewritten module word."""
    low = MODULE["base"]
    high = low + MODULE["size"]
    count = len(chunk) // 8
    words = struct.unpack("<%dQ" % count, chunk[: count * 8])
    if not any(low <= word < high for word in words):
        return chunk
    delta = MODULE["preferred_base"] - low
    rebased = [word + delta if low <= word < high else word for word in words]
    if found is not None:
        found.extend(at + 8 * index for index, word in enumerate(words) if low <= word < high)
    return struct.pack("<%dQ" % count, *rebased) + chunk[count * 8 :]


def data_state(item, base):
    raw = bytearray(read(base + item["rva"], item["size"]))
    pointers = []
    for at in item["pointers"]:
        value = struct.unpack_from("<Q", raw, at)[0]
        raw[at : at + 8] = b"\0" * 8
        pointers.append({"at": at, "value": classified(value)})
    state = {"rva": item["rva"], "hex": bytes(raw).hex(), "pointers": pointers}
    if "name" in item:
        state["name"] = item["name"]
    return state


def module_states():
    base = MODULE["base"]
    return (
        [data_state(item, base) for item in SPEC["module"]["objects"]],
        [data_state(item, base) for item in SPEC["module"]["gaps"]],
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


def image_info(spec, base, nt, mode_label):
    exports = {rva: name for name, rva in spec["exports"].items()}
    code_ranges = spec["code"]

    def is_code(rva):
        return any(start <= rva < end for start, end in code_ranges)

    objects = sorted((item["rva"], item["rva"] + item["size"], item["name"]) for item in spec.get("objects", []))
    starts = [item[0] for item in objects]

    def object_at(rva):
        index = bisect.bisect_right(starts, rva) - 1
        if index >= 0 and objects[index][0] <= rva < objects[index][1]:
            return objects[index][2], rva - objects[index][0]
        return None

    return {
        "base": base,
        "nt": nt,
        "size": spec["image_size"],
        "export_at": exports,
        "is_code": is_code,
        "object_at": object_at,
        "label": mode_label,
        "preferred_base": spec["preferred_base"],
    }


def main():
    global HEAP
    hello = {
        "t": "hello",
        "python": sys.version.split()[0],
        "job": JOB,
        "locale": (LOCALE or b"").decode("ascii", "replace"),
        "fp_initial": {"mxcsr": FP_INITIAL[0], "x87_control": FP_INITIAL[1]},
        "arena_index": BASE_INDEX,
        "vcruntime": VCRUNTIME,
    }
    if BASE is None:
        hello["arena_unavailable"] = True
        emit(hello)
        emit({"t": "done"})
        return
    alloc = SPEC["allocator"]
    HEAP = Heap(BASE, HEAP_OFF, HEAP_BYTES, alloc["alignment"], alloc["malloc_fill"], alloc["free_fill"])

    size = SPEC["module"]["image_size"]
    preferred = SPEC["module"]["preferred_base"]
    reserve_avoided(preferred, size)
    avoid = SPEC["module"].get("avoid")
    if avoid is not None:
        reserve_avoided(avoid, size)
    module_base, module_nt = load_image(SPEC["module"], "module")
    if not (module_base + size <= preferred or preferred + size <= module_base):
        refuse("module_relocation", hex(module_base) + " overlaps the preferred range at " + hex(preferred))
    hello["preferred_avoided"] = preferred
    if avoid is not None:
        if not (module_base + size <= avoid or avoid + size <= module_base):
            refuse("module_relocation", hex(module_base) + " overlaps the native module at " + hex(avoid))
        hello["module_avoided"] = avoid
    MODULE.update(image_info(SPEC["module"], module_base, module_nt, "module"))
    keep = []
    imports, thunks = interpose(MODULE, "module", SPEC["module"]["imports"])
    keep.extend(thunks)
    hello["module_base"] = module_base
    hello["imports"] = imports
    candidate_spec = SPEC.get("candidate")
    if candidate_spec is not None:
        candidate_base, candidate_nt = load_image(candidate_spec, "candidate")
        CANDIDATE.update(image_info(candidate_spec, candidate_base, candidate_nt, "candidate"))
        candidate_imports, thunks = interpose(CANDIDATE, "candidate", candidate_spec["imports"])
        keep.extend(thunks)
        hello["candidate_imports"] = candidate_imports
        filled = []
        variable = candidate_spec.get("image_base_variable")
        if variable is not None:
            write(candidate_base + variable, struct.pack("<Q", module_base))
            filled.append((candidate_base + variable, 8, "aletheia_rt_image_base"))
        table = candidate_spec.get("import_table")
        if table is not None:
            hello["candidate_dispatch"] = dispatch_imports(candidate_base, table, imports)
            filled.append((candidate_base + table["slots"], 8 * len(table["entries"]), "aletheia_rt_imports"))
        protect_read_only(filled)
    SEALED[0] = True
    for patch in SPEC["module"].get("patch", []):
        address = module_base + patch["rva"]
        data = bytes.fromhex(patch["hex"])
        if not committed_writable(address, len(data)):
            refuse("patch", hex(patch["rva"]))
        write(address, data)
    emit(hello)

    CASE[0] = CaseState()
    objects, gaps = module_states()
    emit({"t": "baseline", "objects": objects, "gaps": gaps, "limits": CASE[0].limits})
    last_objects = [json.dumps(item, sort_keys=True) for item in objects]
    baseline_gaps = [json.dumps(item, sort_keys=True) for item in gaps]

    plan_fill = bytes([GUARD_FILL]) * HEAP_OFF
    heap_state = b""
    for index, case in enumerate(SPEC["cases"]):
        state = CaseState()
        CASE[0] = state
        CALLBACK_ADDRESSES.clear()
        # Plan region and scratch region: guard fill, blocks, relocations.
        image = bytearray(plan_fill)
        for block in case["image"]:
            data = bytes.fromhex(block["hex"])
            image[block["off"] : block["off"] + len(data)] = data
        for reloc in case["relocs"]:
            struct.pack_into("<Q", image, reloc["at"], BASE + reloc["target"])
        masks = []
        scratch = SCRATCH_OFF
        args = []
        callbacks = []
        for arg in case["args"]:
            kind = arg["t"]
            if kind == "int":
                args.append(arg["v"])
            elif kind == "ptr":
                args.append(BASE + arg["off"])
            elif kind == "null":
                args.append(0)
            elif kind == "callback":
                spec = case["callbacks"][arg["id"]]
                made = make_callback(arg["id"], spec)
                if made is None:
                    refuse("callback_shape", arg["id"])
                arity, body = made
                thunk = guarded(arg["id"], arity, body)
                callbacks.append(thunk)
                address = ctypes.cast(thunk, c_vp).value
                CALLBACK_ADDRESSES[address] = arg["id"]
                args.append(address)
            elif kind == "record":
                data = bytearray(bytes.fromhex(arg["hex"]))
                for reloc in arg["relocs"]:
                    struct.pack_into("<Q", data, reloc["at"], BASE + reloc["target"])
                if len(data) in (1, 2, 4, 8):
                    args.append(int.from_bytes(bytes(data), "little"))
                else:
                    scratch = (scratch + 15) // 16 * 16
                    image[scratch : scratch + len(data)] = data
                    masks.append((scratch, len(data)))
                    args.append(BASE + scratch)
                    scratch += len(data)
            else:
                refuse("arg_kind", kind)
        ret = case["ret"]
        hidden = None
        if ret["kind"] == "record" and ret["bytes"] not in (1, 2, 4, 8):
            scratch = (scratch + 15) // 16 * 16
            hidden = scratch
            # The hidden return buffer starts zeroed, so padding a callee
            # leaves unwritten reads the same on both sides.
            image[scratch : scratch + ret["bytes"]] = bytes(ret["bytes"])
            masks.append((scratch, ret["bytes"]))
            args.insert(0, BASE + scratch)
            scratch += ret["bytes"]
        if scratch > SCRATCH_OFF + SCRATCH_BYTES:
            refuse("scratch", case["case"])
        write(BASE, bytes(image))
        heap_committed = HEAP.committed - HEAP.start
        if len(heap_state) < heap_committed:
            heap_state += b"\0" * (heap_committed - len(heap_state))
        pre = bytes(image) + heap_state

        target = MODULE if case["target"] == "module" else CANDIDATE
        function = target["base"] + case["rva"]
        mxcsr_before, x87_before = fp_state()
        LAST_EXCEPTION[0] = None
        rax = 0
        try:
            rax = call_pointer(function, args)
        except OSError as error:
            record_fault(error, "call")
        mxcsr_after, x87_after = fp_state()
        if (mxcsr_after, x87_after) != (mxcsr_before, x87_before):
            FP_BUFFER[0] = mxcsr_before
            FP_BUFFER[1] = x87_before
            fp_write(FP_ADDRESS)

        # Return.
        if state.fault is not None:
            result = {"kind": "none"}
        elif ret["kind"] == "void":
            result = {"kind": "void"}
        elif ret["kind"] == "int":
            result = {"kind": "int", "value": int_arg(rax, ret["bits"], ret["signed"])["int"]}
        elif ret["kind"] == "pointer":
            cls = classified(rax)
            result = {"kind": "pointer", "value": cls}
            if cls["class"] == "module":
                text = safe_cstr(rax)
                if text is not None:
                    result["cstr"] = text[:MAX_CSTR_RETURN].hex()
        elif ret["kind"] == "record":
            if hidden is None:
                result = {"kind": "record", "hex": (rax & ((1 << (8 * ret["bytes"])) - 1)).to_bytes(ret["bytes"], "little").hex()}
            else:
                result = {"kind": "record", "hex": read(BASE + hidden, ret["bytes"]).hex()}
                if rax != BASE + hidden:
                    state.limit("hidden_return")
        else:
            refuse("ret_kind", ret["kind"])

        # Arena diff.
        heap_committed = HEAP.committed - HEAP.start
        post = bytearray(read(BASE, HEAP_OFF + heap_committed))
        for start, length in masks:
            post[start : start + length] = pre[start : start + length]
        post = bytes(post)
        if len(pre) < len(post):
            pre = pre + b"\0" * (len(post) - len(pre))
        memory = {"changed": False, "digest": hashlib.sha256().hexdigest(), "runs": [], "truncated": False}
        if post != pre:
            memory["changed"] = True
            digest = hashlib.sha256()
            masked = hashlib.sha256()
            runs = []
            module_words = []
            listed = 0
            truncated = False
            step = 64 * 1024
            for big in range(0, len(post), step):
                if post[big : big + step] == pre[big : big + step]:
                    continue
                for chunk in range(big, min(big + step, len(post)), CHUNK):
                    after = post[chunk : chunk + CHUNK]
                    before = pre[chunk : chunk + CHUNK]
                    if after == before:
                        continue
                    first_word = len(module_words)
                    after = rebase_words(after, module_words, chunk)
                    before = rebase_words(before)
                    # The class of every module word is part of both
                    # digests (WP8 round 5, review M1): a word rewritten
                    # to preferred-base form is tagged by its offset, so a
                    # raw preferred-base value another run stored (which
                    # is no module address, since no module sits at its
                    # preferred base) never digests like a module pointer.
                    tags = b"".join(struct.pack("<Q", word) for word in module_words[first_word:])
                    header = struct.pack("<QQ", chunk, len(module_words) - first_word)
                    digest.update(header)
                    digest.update(after)
                    digest.update(tags)
                    blank = bytearray(after)
                    for word in module_words[first_word:]:
                        blank[word - chunk : word - chunk + 8] = bytes(8)
                    masked.update(header)
                    masked.update(bytes(blank))
                    masked.update(tags)
                    if truncated:
                        continue
                    xor = (int.from_bytes(after, "little") ^ int.from_bytes(before, "little")).to_bytes(len(after), "little")
                    for found in NONZERO.finditer(xor):
                        start, end = found.span()
                        if len(runs) < MAX_RUNS and listed + (end - start) <= MAX_RUN_BYTES:
                            runs.append({"offset": chunk + start, "hex": after[start:end].hex()})
                            listed += end - start
                        else:
                            truncated = True
                            break
            memory["digest"] = digest.hexdigest()
            memory["runs"] = runs
            memory["truncated"] = truncated
            if module_words:
                memory["module_words"] = module_words[:MAX_RUNS]
                memory["masked_digest"] = masked.hexdigest()
        heap_state = post[HEAP_OFF:]

        # Module data.
        objects, gaps = module_states()
        changed = []
        for position, item in enumerate(objects):
            text = json.dumps(item, sort_keys=True)
            if text != last_objects[position]:
                changed.append(item)
                last_objects[position] = text
        undeclared = [item for position, item in enumerate(gaps) if json.dumps(item, sort_keys=True) != baseline_gaps[position]]

        emit(
            {
                "t": "case",
                "i": index,
                "ret": result,
                "memory": memory,
                "module_data": {"changed": changed, "undeclared": undeclared},
                "events": {
                    "count": state.count,
                    "digest": state.digest.hexdigest(),
                    "listed": state.events,
                    "truncated": state.count > len(state.events),
                },
                "fp": {
                    "mxcsr_before": mxcsr_before,
                    "mxcsr_after": mxcsr_after,
                    "x87_before": x87_before,
                    "x87_after": x87_after,
                },
                "fault": state.fault,
                "limits": sorted(state.limits),
            }
        )
        del callbacks
    emit({"t": "done"})
    del keep


main()
