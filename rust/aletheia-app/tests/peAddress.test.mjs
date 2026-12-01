import assert from "node:assert/strict"
import test from "node:test"
import { fileOffsetForRva, parseUnsignedAddress, rawSection, rvaForFileOffset } from "../src/peAddress.ts"

const first = { vaddr: 0x1000, vsize: 0x400, raw_ptr: 0x400, raw_size: 0x200, executable: true }
const ordinary = { sections: [first], headerBytes: 0x400, fileBytes: 0xa00 }

test("PE navigation maps only uniquely backed bytes and complete ranges", () => {
    assert.equal(fileOffsetForRva(ordinary, 0x1004, 8), 0x404)
    assert.equal(rvaForFileOffset(ordinary, 0x404), 0x1004)
    assert.equal(rawSection(ordinary, 0x404), first)
    assert.equal(rvaForFileOffset(ordinary, 0x80), 0x80)
    assert.equal(fileOffsetForRva(ordinary, 0x11fe, 4), undefined)
    assert.equal(fileOffsetForRva(ordinary, 0x1200), undefined)
    assert.equal(rvaForFileOffset(ordinary, 0x800), undefined)
    assert.equal(rvaForFileOffset({ ...ordinary, fileBytes: 0x500 }, 0x500), undefined)

    const virtualOverlap = { ...ordinary, sections: [first, { ...first, vaddr: 0x1100, raw_ptr: 0x600 }] }
    assert.equal(fileOffsetForRva(virtualOverlap, 0x10fe, 4), undefined)
    assert.equal(rvaForFileOffset(virtualOverlap, 0x500), undefined)

    const rawOverlap = { ...ordinary, sections: [first, { ...first, vaddr: 0x2000, raw_ptr: 0x500 }] }
    assert.equal(rawSection(rawOverlap, 0x500), undefined)
    assert.equal(fileOffsetForRva(rawOverlap, 0x10fe, 4), undefined)
    assert.equal(rvaForFileOffset(rawOverlap, 0x500), undefined)

    const headerOverlap = { ...ordinary, sections: [{ ...first, raw_ptr: 0x200 }] }
    assert.equal(fileOffsetForRva(headerOverlap, 0x1fe, 4), undefined)
    assert.equal(rvaForFileOffset(headerOverlap, 0x200), undefined)
})

test("unsigned address input accepts only safe decimal and prefixed hexadecimal integers", () => {
    assert.equal(parseUnsignedAddress(" 0X140001004 "), 0x140001004)
    assert.equal(parseUnsignedAddress("0010"), 10)
    assert.equal(parseUnsignedAddress("9007199254740991"), Number.MAX_SAFE_INTEGER)
    for (const input of ["", "-1", "1e4", "0040h", "0x", "0x20000000000000", "1.2"]) {
        assert.equal(parseUnsignedAddress(input), undefined)
    }
})
