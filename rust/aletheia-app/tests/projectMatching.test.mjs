import assert from "node:assert/strict"
import test from "node:test"
import { matchProjects, projectCandidates } from "../src/projectMatching.ts"

const base = 0x140000000
const build = (hash, names, exports = []) => ({
    sha256: hash, candidates: projectCandidates(base, [], new Map(names.map(([rva, name]) => [base + rva, name])), {
        entries: exports.map(([target_rva, name, kind = "code"]) => ({
            kind, target_rva, names: [{ text: name }], target: { rva: target_rva },
        })),
    }),
})

test("identical snapshot identity takes precedence over renamed and conflicting labels", () => {
    const before = build("same", [[0x1000, "old"], [0x2000, "other"]])
    const after = build("same", [[0x1000, "new"], [0x2000, "old"]])
    const result = matchProjects(before, after)
    assert.deepEqual(result.pairs.map(pair => [pair.base.rva, pair.comparison.rva, pair.evidence[0].kind]),
        [[0x1000, 0x1000, "snapshot"], [0x2000, 0x2000, "snapshot"]])
})

test("different builds retain reciprocal unique name and export evidence across moved code", () => {
    const before = build("first", [[0x1000, "entry"]], [[0x1000, "Exported"], [0x1000, "Exported"], [0x2000, "OnlyData", "data"]])
    const after = build("second", [[0x3000, "entry"]], [[0x3000, "Exported"], [0x4000, "OnlyData", "forwarder"]])
    const result = matchProjects(before, after)
    assert.equal(before.candidates.length, 1)
    assert.equal(after.candidates.length, 1)
    assert.equal(result.pairs[0].comparison.rva, 0x3000)
    assert.deepEqual(result.pairs[0].evidence, [{ kind: "export", label: "Exported" }, { kind: "name", label: "entry" }])
})

test("competing matches, duplicate names and overlapping addresses alone stay unmatched", () => {
    const before = build("first", [[0x1000, "analyst"], [0x2000, "duplicate"], [0x3000, "duplicate"], [0x4000, "only_first"]],
        [[0x1000, "Exported"]])
    const after = build("second", [[0x2000, "analyst"], [0x3000, "duplicate"], [0x4000, "only_second"]], [[0x5000, "Exported"]])
    const result = matchProjects(before, after)
    assert.equal(result.pairs.length, 0)
    assert.equal(result.unmatchedBase.length, 4)
    assert.equal(result.unmatchedComparison.length, 4)
})
