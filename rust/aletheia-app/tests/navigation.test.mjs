import assert from "node:assert/strict"
import test from "node:test"
import { emptyNavigationHistory, recordLocation, resolveLocation } from "../src/navigation.ts"

const code = (entry, instruction) => instruction === undefined ? { kind: "code", entry } : { kind: "code", entry, instruction }
const base = 0x140000000
const context = {
    base, peCode: true, selected: base + 0x1000, instructions: new Set([base + 0x1000, base + 0x1004]),
    names: new Map([[base + 0x1000, "analyst_name"]]),
    candidates: [
        { address: base + 0x1000, publicPdb: { symbols: [{ name: "shared" }, { name: "unique_alias" }] } },
        { address: base + 0x1010, library: { name: "shared" } },
    ],
    map: { fileBytes: 0x900, headerBytes: 0x400, sections: [
        { vaddr: 0x1000, vsize: 0x200, raw_ptr: 0x400, raw_size: 0x100, executable: true },
        { vaddr: 0x2000, vsize: 0x100, raw_ptr: 0x600, raw_size: 0x100, executable: false },
    ] },
}

test("go-to resolves exact code, data, file offsets, and named aliases", () => {
    const resolve = query => resolveLocation(query, context)
    assert.deepEqual(resolve("rva:0x1004").locations, [code(base + 0x1000, base + 0x1004)])
    assert.deepEqual(resolve("va:0x140001010").locations, [code(base + 0x1010)])
    assert.deepEqual(resolve("5368717312").locations, [{ kind: "hex", offset: 0x600 }])
    assert.deepEqual(resolve("file:0").locations, [{ kind: "hex", offset: 0 }])
    assert.deepEqual(resolve("file:0x800").locations, [{ kind: "hex", offset: 0x800 }])
    for (const query of ["unique_alias", "analyst_name", "func_1000"]) {
        assert.deepEqual(resolve(query).locations, [code(base + 0x1000)])
    }
    assert.deepEqual(resolve("shared").locations, [code(base + 0x1000), code(base + 0x1010)])
    for (const query of ["rva:0x1100", "rva:0x9000", "file:0x900", "0x20000000000000", "missing"]) {
        assert.ok(resolve(query).error, query)
    }
})

test("history preserves selected instruction, discards abandoned branches, and stays bounded", () => {
    const initial = code(base)
    const instruction = code(base, base + 4)
    const after = recordLocation(emptyNavigationHistory, initial, instruction)
    assert.deepEqual(after.entries, [initial, instruction])
    assert.equal(recordLocation(after, initial, instruction), after)
    const hex = { kind: "hex", offset: 0x800 }
    const branched = recordLocation({ ...after, index: 0 }, initial, hex)
    assert.deepEqual(branched.entries, [initial, hex])
    let history = branched
    for (let offset = 0; offset < 140; offset++) {
        history = recordLocation(history, initial, { kind: "hex", offset })
    }
    assert.equal(history.index, 127)
    assert.equal(history.entries[0].offset, 12)
    assert.equal(history.entries.at(-1).offset, 139)
})
