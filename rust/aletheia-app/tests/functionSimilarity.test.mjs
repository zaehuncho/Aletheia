import assert from "node:assert/strict"
import test from "node:test"
import { findFunctionOccurrences, indexSavedProject, similarFunctions } from "../src/functionSimilarity.ts"

const fingerprint = (rva, overrides = {}) => ({ rva, ir_sha256: "ir", cfg_sha256: "cfg",
    ir_features: ["a", "a", "b", "c", "d", "e"], cfg_features: ["n", "o"], operations: 4, blocks: 2, edges: 1, ...overrides })
const index = (...fingerprints) => ({ schema_version: 1, fingerprints, skipped: [], omitted_by_limit: 0 })

test("similarity reports exact matches and counts repeated features", () => {
    const [exact] = similarFunctions(index(fingerprint(0x1000)), index(fingerprint(0x3000)))
    assert.equal(exact.score, 1)
    assert.deepEqual(exact.ir, { shared: 6, total: 6 })
    const [changed] = similarFunctions(index(fingerprint(0x1000)),
        index(fingerprint(0x3000, { ir_sha256: "different", ir_features: ["a", "b", "c", "d", "e"] })))
    assert.equal(changed.exactIr, false)
    assert.deepEqual(changed.ir, { shared: 5, total: 6 })
    assert.ok(changed.score > 0.80 && changed.score < 1)
})

test("ties, dissimilar code, short functions, and incompatible schemas produce no suggestions", () => {
    const source = index(fingerprint(1))
    assert.deepEqual(similarFunctions(source, index(fingerprint(2), fingerprint(3))), [])
    assert.deepEqual(similarFunctions(index(fingerprint(1), fingerprint(2)), index(fingerprint(3))), [])
    assert.deepEqual(similarFunctions(source, index(fingerprint(2, { ir_sha256: "changed", ir_features: ["q"] }))), [])
    assert.deepEqual(similarFunctions(source, index(fingerprint(2, { operations: 1 }))), [])
    assert.deepEqual(similarFunctions(source, { ...index(fingerprint(2)), schema_version: 2 }), [])
})

test("an occurrence lookup exposes tied addresses and suppresses ambiguous name offers", () => {
    const query = fingerprint(1)
    const [first, second] = findFunctionOccurrences(query, index(fingerprint(3), fingerprint(2)))
    assert.equal(first.comparison.rva, 2)
    assert.equal(second.comparison.rva, 3)
    assert.equal(first.score, 1)
    assert.equal(first.maySuggestName, false)
    assert.equal(second.maySuggestName, false)
    const [strong] = findFunctionOccurrences(query, index(fingerprint(4, { ir_sha256: "different", ir_features: ["x"] }), fingerprint(8)))
    assert.equal(strong.comparison.rva, 8)
    assert.equal(strong.maySuggestName, true)
})

test("saved-project indexing orders and limits batches and honors cancellation between requests", async () => {
    const candidate = rva => ({ rva, address: 0x140000000 + rva, exports: [], name: rva === 3 ? "saved_name" : undefined })
    const side = { projectPath: "saved.aletheia", path: "original.exe", sessionId: "snapshot", sha256: "abc", machine: 0x8664,
        candidates: [candidate(3), ...Array.from({ length: 514 }, (_, i) => candidate(514 - i))] }
    const batches = []
    const load = async (source, rvas) => {
        assert.equal(source.sessionId, "snapshot")
        batches.push(rvas)
        return { ...index(...rvas.filter(rva => rva !== 3).map(rva => fingerprint(rva))),
            skipped: rvas.includes(3) ? [{ rva: 3, reason: "partial_traversal" }] : [] }
    }
    const result = await indexSavedProject(side, 0x140000000, load, new AbortController().signal)
    assert.deepEqual(batches.map(batch => batch.length), Array(8).fill(64))
    assert.deepEqual(batches.flat(), Array.from({ length: 512 }, (_, i) => i + 1))
    assert.equal(result.candidateCount, 514)
    assert.equal(result.index.omitted_by_limit, 2)
    assert.deepEqual(result.index.skipped, [{ rva: 3, reason: "partial_traversal" }])
    assert.equal(result.names.get(3), "saved_name")
    assert.equal(result.sha256, "abc")

    const abort = new AbortController()
    await assert.rejects(indexSavedProject(side, 0x140000000, async (...args) => {
        const batch = await load(...args)
        abort.abort()
        return batch
    }, abort.signal), { name: "AbortError" })
    assert.equal(batches.length, 9)
})
