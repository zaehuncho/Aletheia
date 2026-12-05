"""Check the checked-in scalar memory fixture and its emitted C on equal inputs."""

import ctypes as ct
import json
import mmap
import random
import sys


def bind(dll, name, result, *args):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = args
    return function


def signed(byte):
    return byte if byte < 128 else byte - 256


def guarded_checks(copy, fill, compare, length):
    page = mmap.PAGESIZE
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    protect = bind(kernel, "VirtualProtect", ct.c_int, ct.c_void_p, ct.c_size_t,
                   ct.c_uint32, ct.POINTER(ct.c_uint32))
    with mmap.mmap(-1, 2 * page) as read, mmap.mmap(-1, 2 * page) as write:
        src_end = ct.addressof(ct.c_char.from_buffer(read)) + page
        dst_end = ct.addressof(ct.c_char.from_buffer(write)) + page
        old = ct.c_uint32()
        for end in (src_end, dst_end):
            if not protect(end, page, 0x01, ct.byref(old)):  # PAGE_NOACCESS
                raise ct.WinError(ct.get_last_error())
        checks = 0
        for size in range(65):
            src, dst = src_end - size, dst_end - size
            content = bytes((i * 17 + 3) % 256 for i in range(size))
            if size:
                ct.memmove(src, content, size)
                ct.memset(dst, 0xdd, size)
            assert copy(dst, src, size) == dst and ct.string_at(dst, size) == content
            assert compare(dst, src, size) == 0
            assert fill(dst, 0xfeed, size) == dst and ct.string_at(dst, size) == b"\xed" * size
            start = src_end - size - 1
            ct.memmove(start, b"\xa7" * size + b"\0", size + 1)
            assert length(start) == size
            checks += 4
        ct.memset(src_end - 1, 1, 1)
        ct.memset(dst_end - 1, 255, 1)
        assert compare(src_end - 1, dst_end - 1, 8) == -254
        return checks + 1


def check(path):
    dll = ct.WinDLL(path)
    ptr, u64 = ct.c_void_p, ct.c_uint64
    copy = bind(dll, "copy_bytes", ptr, ptr, ptr, u64)
    fill = bind(dll, "fill_bytes", ptr, ptr, ct.c_uint, u64)
    compare = bind(dll, "compare_bytes", ct.c_int, ptr, ptr, u64)
    compare_signed = bind(dll, "compare_signed", ct.c_int, ptr, ptr, u64)
    length = bind(dll, "string_length", u64, ptr)
    length_twice = bind(dll, "string_length_twice", u64, ptr)
    buf, addr = ct.create_string_buffer, ct.addressof
    rng = random.Random(20261203)
    checks = 0
    for size in range(65):
        data = rng.randbytes(96)
        original = buf(data, 96)
        target = buf(b"\xab" * 96, 96)
        dest = addr(target) + 8
        assert copy(dest, addr(original) + 8, size) == dest
        assert target.raw == b"\xab" * 8 + data[8:8 + size] + b"\xab" * (88 - size)
        assert original.raw == data
        checks += 1

        for shift in (1, 3, 7):
            target = buf(data, 96)
            expected = bytearray(data)
            for index in range(size):
                expected[shift + index] = expected[index]
            assert copy(addr(target) + shift, addr(target), size) == addr(target) + shift
            assert target.raw == expected
            checks += 1

        target = buf(data, 96)
        value = (size << 8) | (255 - size)
        dest = addr(target) + 8
        assert fill(dest, value, size) == dest
        assert target.raw == data[:8] + bytes([value & 255]) * size + data[8 + size:]
        checks += 1

        other = bytearray(data)
        index = max(0, size - 1)
        other[index] ^= 128
        expected = data[index] - other[index] if size else 0
        expected_signed = signed(data[index]) - signed(other[index]) if size else 0
        assert compare(original, buf(bytes(other)), size) == expected
        assert compare_signed(original, buf(bytes(other)), size) == expected_signed
        assert compare(original, original, size) == 0
        assert compare_signed(original, original, size) == 0
        checks += 4

        plain = bytes((x or 255) for x in data[:size]) + b"\0"
        strided = b"\x01\0" * size + b"\0\x01"
        assert length(buf(plain)) == size
        assert length_twice(buf(strided)) == 2 * size
        checks += 2
    return checks, guarded_checks(copy, fill, compare, length)


if __name__ == "__main__":
    native, replay = map(check, sys.argv[1:])
    assert native == replay
    print(json.dumps(native))
