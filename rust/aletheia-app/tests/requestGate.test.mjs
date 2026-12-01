import assert from "node:assert/strict"
import test from "node:test"
import { createRequestGate, runLatestRequest } from "../src/requestGate.ts"

function deferred() {
    let resolve, reject
    const promise = new Promise((yes, no) => { resolve = yes; reject = no })
    return { promise, resolve, reject }
}

function harness() {
    const gate = createRequestGate()
    const state = { busy: false, result: null, error: null, settled: 0 }
    const run = (key, pending) => runLatestRequest(gate, key, () => pending.promise, {
        started: () => { state.busy = true; state.result = null; state.error = null },
        success: result => { state.result = result },
        error: error => { state.error = String(error) },
        settled: () => { state.busy = false; state.settled++ },
    })
    return { gate, state, run }
}

test("an older success cannot replace the newest file or clear its busy state", async () => {
    const { state, run } = harness()
    const old = deferred(), latest = deferred()
    const first = run("old.exe", old), second = run("new.exe", latest)
    old.resolve("old analysis")
    await first
    assert.deepEqual(state, { busy: true, result: null, error: null, settled: 0 })
    latest.resolve("new analysis")
    await second
    assert.deepEqual(state, { busy: false, result: "new analysis", error: null, settled: 1 })
})

test("an older error after newest success cannot replace the result or emit an error", async () => {
    const { state, run } = harness()
    const old = deferred(), latest = deferred()
    const first = run("old.exe", old), second = run("new.exe", latest)
    latest.resolve("new analysis")
    await second
    old.reject(new Error("stale failure"))
    await first
    assert.deepEqual(state, { busy: false, result: "new analysis", error: null, settled: 1 })
})

test("same-path reanalysis has a distinct generation", async () => {
    const { state, run } = harness()
    const old = deferred(), latest = deferred()
    const first = run("same.exe", old), second = run("same.exe", latest)
    latest.resolve("updated bytes")
    await second
    old.resolve("old bytes")
    await first
    assert.equal(state.result, "updated bytes")
    assert.equal(state.settled, 1)
})

test("editing the selected path invalidates pending dialog selection", () => {
    const gate = createRequestGate()
    const dialog = gate.begin("file picker")
    gate.invalidate()
    assert.equal(gate.isCurrent(dialog), false)
    const dropped = gate.begin("dropped.exe")
    assert.equal(gate.isCurrent(dialog), false)
    assert.equal(gate.isCurrent(dropped), true)
})

test("invalidation on unmount prevents dynamic result and finally callbacks", async () => {
    const { gate, state, run } = harness()
    const pending = deferred()
    const task = run("sample.exe", pending)
    gate.invalidate()
    pending.resolve("dynamic result for old file")
    await task
    assert.deepEqual(state, { busy: true, result: null, error: null, settled: 0 })
})

test("nested disassembly commits are ignored after another analysis starts", async () => {
    const gate = createRequestGate()
    const nested = deferred(), latest = deferred()
    const changes = []
    const first = runLatestRequest(gate, "old.exe", async request => {
        request.commit(() => changes.push("old metadata"))
        await nested.promise
        request.commit(() => changes.push("old disassembly"))
    }, { settled: () => changes.push("old finally") })
    const second = runLatestRequest(gate, "new.exe", () => latest.promise, {
        success: () => changes.push("new result"), settled: () => changes.push("new finally"),
    })
    nested.resolve()
    await first
    assert.deepEqual(changes, ["old metadata"])
    latest.resolve()
    await second
    assert.deepEqual(changes, ["old metadata", "new result", "new finally"])
})

test("current errors are surfaced and clear only their own busy state", async () => {
    const { state, run } = harness()
    const pending = deferred()
    const task = run("invalid.exe", pending)
    pending.reject(new Error("parse failed"))
    await task
    assert.deepEqual(state, { busy: false, result: null, error: "Error: parse failed", settled: 1 })
})

test("synchronous task throws follow the current error and settled path", async () => {
    const errors = []
    let settled = false
    await runLatestRequest(createRequestGate(), "sample", () => { throw new Error("invoke failed") }, {
        error: error => errors.push(String(error)), settled: () => { settled = true },
    })
    assert.deepEqual(errors, ["Error: invoke failed"])
    assert.equal(settled, true)
})
