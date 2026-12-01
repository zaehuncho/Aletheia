import assert from "node:assert/strict"
import test from "node:test"
import { mergeFunctionCandidates, projectCallReferences, projectFunctionVisits } from "../src/functionCatalog.ts"

const base = 0x140000000
const entry = base + 0x1000, callee = base + 0x2000
const call = (address, target) => ({ address, target, is_call: true, is_direct_near_call: true })

test("entry and call targets share absolute VA addressing", () => {
    const functions = mergeFunctionCandidates(null, {
        context: entry,
        instructions: [call(entry + 4, entry), call(entry + 12, callee)],
    }, entry)
    assert.deepEqual(functions, [
        { address: entry, isEntry: true, references: [{ address: entry + 4, context: entry }] },
        { address: callee, isEntry: false, references: [{ address: entry + 12, context: entry }] },
    ])
})

test("backend function entries exclude unmapped external call targets", () => {
    const functions = mergeFunctionCandidates(null, {
        context: entry,
        function_entries: [entry, callee],
        instructions: [call(entry + 4, callee), call(entry + 12, base + 0x9999)],
    }, entry)
    assert.deepEqual(functions.map(f => f.address), [entry, callee])
})

test("function navigation retains the catalog and deduplicates observed call sites", () => {
    const firstView = { context: entry, function_entries: [entry, callee], instructions: [call(entry + 4, callee)] }
    const first = mergeFunctionCandidates(null, firstView, entry)
    const second = mergeFunctionCandidates(first, {
        context: callee, function_entries: [callee], instructions: [call(callee + 4, entry)],
    }, entry)
    const repeated = mergeFunctionCandidates(second, { ...firstView, context: callee }, entry)
    assert.deepEqual(repeated, [
        { address: entry, isEntry: true, references: [{ address: callee + 4, context: callee }] },
        { address: callee, isEntry: false, references: [{ address: entry + 4, context: entry }] },
    ])
    assert.deepEqual(first[0].references, [], "previous state stays immutable")
})

test("unwind candidates remain navigable without an image entry point", () => {
    const initial = mergeFunctionCandidates(null, {
        instructions: [], unwind_ranges: [{ address: callee, end: callee + 12 }],
    }, null)
    const merged = mergeFunctionCandidates(initial, {
        context: entry,
        function_entries: [callee, entry], instructions: [call(entry + 2, callee)],
    }, null)
    assert.deepEqual(merged, [
        { address: entry, references: [], isEntry: false },
        { address: callee, references: [{ address: entry + 2, context: entry }], isEntry: false, unwindEnd: callee + 12 },
    ])
})

test("restored calls seed both ends and retain their exact RVA on save", () => {
    const third = callee + 0x1000
    const functions = mergeFunctionCandidates(null, {
        context: entry, saved_calls: [{ site: { address: callee + 4, context: callee }, target: third }],
        instructions: [{ ...call(entry + 9, third), is_direct_near_call: false }, call(entry + 8, null)],
    }, entry)
    assert.deepEqual(functions.map(fn => fn.address), [entry, callee, third])
    assert.deepEqual(projectCallReferences(functions, base), {
        references: [{ site_rva: 0x2004, context_rva: 0x2000, target_rva: 0x3000 }], omitted: 0,
    })
})

test("metadata sources merge and visits retain evidence of partial analysis", () => {
    const initial = mergeFunctionCandidates(null, {
        metadata: [{ address: callee, sources: ["export", "tls_callback", "guard_cf"] },
            { address: callee, sources: ["export", "exception_range"] }],
        saved_visits: [{ address: callee, partial: true }],
        instructions: [],
    }, entry)
    assert.deepEqual(initial.find(fn => fn.address === callee), {
        address: callee, isEntry: false, references: [],
        sources: ["export", "tls_callback", "guard_cf", "exception_range"], visitPartial: true,
    })
    const updated = mergeFunctionCandidates(initial, {
        context: entry, instructions: [call(entry, callee)], function_entries: [entry, callee],
        diagnostics: { complete: true }, warnings: ["Unresolved edge."],
    }, entry)
    assert.deepEqual(projectFunctionVisits(updated, base), {
        visits: [{ rva: 0x1000, partial: true }, { rva: 0x2000, partial: true }], omitted: 0,
    })
    assert.equal(initial[0].visitPartial, undefined)
})
