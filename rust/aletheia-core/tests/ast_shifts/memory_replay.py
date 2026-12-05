"""Compare native and recompiled shifts on writable and protected pages."""

import ctypes
import json
import mmap
import sys


def replay(native, candidate, forms, mode):
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.VirtualAlloc.argtypes = (
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32,
    )
    kernel.VirtualAlloc.restype = ctypes.c_void_p
    kernel.VirtualProtect.argtypes = (
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    )
    kernel.VirtualProtect.restype = ctypes.c_int
    kernel.VirtualFree.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32)
    kernel.VirtualFree.restype = ctypes.c_int
    no_access, read_only, writable = 1, 2, 4
    base = kernel.VirtualAlloc(None, 2 * mmap.PAGESIZE, 0x3000, writable)
    if not base:
        raise ctypes.WinError(ctypes.get_last_error())
    boundary = base + mmap.PAGESIZE
    window = boundary - 16
    previous = ctypes.c_uint32()

    def protect(page):
        if not kernel.VirtualProtect(boundary, mmap.PAGESIZE, page, ctypes.byref(previous)):
            raise ctypes.WinError(ctypes.get_last_error())

    def observe(call, address, operands, page, seed):
        ctypes.memmove(window, seed, len(seed))
        protect(page)
        outcome = None
        fault = None
        try:
            outcome = call(address, *operands)
        except OSError as exception:
            fault = str(exception)
        finally:
            protect(writable)
        return outcome, fault, ctypes.string_at(window, len(seed))

    native = ctypes.WinDLL(native)
    candidate = ctypes.WinDLL(candidate)
    seeds = (
        bytes(32),
        bytes([0xff] * 32),
        bytes([0x80] * 32),
        bytes((index * 37 + 11) & 255 for index in range(32)),
    )
    compared = 0
    faults = 0
    double_shift = mode == "double"
    double_flags = mode == "double_flags"
    carry_rotate = mode == "carry"
    read_operand = mode == "read"
    try:
        for name, width in forms:
            original, rebuilt = (getattr(dll, name) for dll in (native, candidate))
            for call in (original, rebuilt):
                if double_shift:
                    call.argtypes = (ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32)
                elif double_flags:
                    call.argtypes = (ctypes.c_void_p, ctypes.c_uint64)
                elif carry_rotate:
                    call.argtypes = (ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
                elif read_operand:
                    call.argtypes = (ctypes.c_void_p,)
                else:
                    call.argtypes = (ctypes.c_void_p, ctypes.c_uint32)
                call.restype = ctypes.c_uint64

            def compare(displacement, count, page, seed, should_fault):
                address = boundary + displacement
                if double_shift:
                    operands = (int.from_bytes(seed[:8], "little"), count)
                elif double_flags:
                    operands = (int.from_bytes(seed[:8], "little"),)
                elif carry_rotate:
                    operands = (count, seed[-1] & 1)
                elif read_operand:
                    operands = ()
                else:
                    operands = (count,)
                expected = observe(original, address, operands, page, seed)
                actual = observe(rebuilt, address, operands, page, seed)
                assert actual == expected, (name, displacement, count, page, expected, actual)
                _, fault, contents = expected
                if should_fault:
                    access = "reading" if read_operand else "writing"
                    assert fault and f"access violation {access}" in fault, (
                        name, displacement, count, page, fault,
                    )
                else:
                    assert fault is None, (name, displacement, count, page, fault)
                if should_fault or read_operand:
                    assert contents == seed, (name, displacement, count, page)

            for seed in seeds:
                for displacement in (-16, -13, -1):
                    for count in range(1 if read_operand or double_flags else 256):
                        compare(displacement, count, writable, seed, False)
                        compared += 1
            for page in (read_only, no_access):
                for displacement in sorted({-width, 1 - width, 1}):
                    should_fault = displacement + width > 0 and (not read_operand or page == no_access)
                    counts = (0,) if read_operand or double_flags else (0, 1, 8, 16, 31, 32, 63, 64, 255)
                    for count in counts:
                        compare(displacement, count, page, seeds[-1], should_fault)
                        compared += 1
                        faults += int(should_fault)
    finally:
        if not kernel.VirtualFree(base, 0, 0x8000):
            raise ctypes.WinError(ctypes.get_last_error())
    if mode == "stack":
        original, rebuilt = (dll.stack_sar32 for dll in (native, candidate))
        for call in (original, rebuilt):
            call.argtypes = (ctypes.c_uint32, ctypes.c_uint32)
            call.restype = ctypes.c_uint64
        for value in (0, 1, 0x7fffffff, 0x80000000, 0x80000001, 0xffffffff):
            for count in range(256):
                assert original(value, count) == rebuilt(value, count), (value, count)
                compared += 1
    access = "read" if read_operand else "write"
    print(f"{compared} native comparisons including {faults} matching {access} faults")


if __name__ == "__main__":
    replay(sys.argv[1], sys.argv[2], json.loads(sys.argv[3]), sys.argv[4])
