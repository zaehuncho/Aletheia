import assert from "node:assert/strict"
import test from "node:test"
import { incomingReferences, recordReferenceVisit } from "../src/referenceIndex.ts"

const edge = (source, target, kind = "jump", code_target = true) => ({ source, target, kind, code_target })

test("incoming code references prefer current evidence and include validated saved calls", () => {
    let visits = recordReferenceVisit([], 100, [edge(104, 301), edge(104, 301), edge(105, 301, "data", false)])
    visits = recordReferenceVisit(visits, 200, [edge(204, 301, "call"), edge(104, 301)])
    const calls = [{ address: 204, context: 190 }, { address: 410, context: 400 }]
    assert.deepEqual(incomingReferences(301, 300, [edge(104, 301), edge(302, 300)], visits, calls), [
        { source: 104, context: 300, kind: "jump" },
        { source: 204, context: 200, kind: "call" },
        { source: 410, context: 400, kind: "call" },
    ])
    visits = recordReferenceVisit(visits, 200, [])
    assert.deepEqual(incomingReferences(301, 300, [], visits, calls), [
        { source: 104, context: 100, kind: "jump" },
        { source: 204, context: 190, kind: "call" },
        { source: 410, context: 400, kind: "call" },
    ])
})

test("the reference history bounds the number of traversals and retained code edges", () => {
    let visits = []
    for (let i = 0; i < 130; i++) visits = recordReferenceVisit(visits, i, [edge(i, 999)])
    assert.equal(visits.length, 128)
    assert.equal(visits.at(-1).context, 2)
    const many = Array.from({ length: 16_500 }, (_, i) => edge(i, 999))
    visits = recordReferenceVisit(visits, 700, many)
    assert.equal(visits.length, 1)
    assert.equal(visits[0].edges.length, 16_384)
})
