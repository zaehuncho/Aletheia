import assert from "node:assert/strict"
import test from "node:test"
import { compareFunctions, MAX_COMPARISON_LINES, parseFunctionAddress } from "../src/comparisonRows.ts"

const fn = (source, source_locations = [], instructions = []) => ({ source, source_locations, instructions, warnings: [] })

test("pseudocode alignment preserves line order through repeated anchors, inserts, and deletions", () => {
    const left = ["start", "old", "repeat", "repeat", "end"]
    const right = ["start", "new", "extra", "repeat", "end", "tail"]
    const { rows } = compareFunctions(fn(left.join("\n") + "\n"), fn(right.join("\r\n")))
    assert.deepEqual(rows.flatMap(({ original }) => original ? [original.text] : []), left)
    assert.deepEqual(rows.flatMap(({ recovered }) => recovered ? [recovered.text] : []), right)
    assert.deepEqual(rows.filter(row => row.equal).map(row => row.original.text), ["start", "repeat", "end"])
    assert.equal(rows.at(-1).original, undefined)
})

test("line evidence requires a decoded instruction at the exact address in its own snapshot", () => {
    const original = fn("return 1;", [{ line: 1, address: 0x1000 }], [{ address: 0x1000, bytes: "c3" }])
    const recovered = fn("return 2;", [{ line: 1, address: 0x1000 }], [{ address: 0x1001, bytes: "cc" }])
    const { rows } = compareFunctions(original, recovered)
    assert.equal(rows[0].original.instruction.bytes, "c3")
    assert.equal(rows[0].recovered.address, 0x1000)
    assert.equal(rows[0].recovered.instruction, undefined)
})

test("comparison limits report truncation and reject unrepresentable address input", () => {
    const source = Array.from({ length: MAX_COMPARISON_LINES + 1 }, () => "line").join("\n")
    const { rows, truncated } = compareFunctions(fn(source), fn(""))
    assert.equal(truncated, true)
    assert.equal(rows.length, MAX_COMPARISON_LINES)
    assert.equal(parseFunctionAddress("0x1fffffffffffff"), Number.MAX_SAFE_INTEGER)
    assert.equal(parseFunctionAddress("   600000001000   "), 0x600000001000)
    assert.equal(parseFunctionAddress("0"), 0)
    for (const value of ["0x", "0x20000000000000", "-ff", "123xyz"]) assert.equal(parseFunctionAddress(value), null)
})
