import assert from "node:assert/strict"
import test from "node:test"
import { createStaticRequestScheduler, SupersededRequestError } from "../src/staticRequestScheduler.ts"
import { createRequestGate, runLatestRequest } from "../src/requestGate.ts"

function deferred() {
    let resolve, reject
    const promise = new Promise((yes, no) => { resolve = yes; reject = no })
    return { promise, resolve, reject }
}

const flush = () => new Promise(resolve => setImmediate(resolve))

test("static IPC is serialized across categories", async () => {
    const scheduler = createStaticRequestScheduler()
    const pending = [deferred(), deferred(), deferred()]
    const started = []
    let running = 0, maximum = 0
    const tasks = ["analyze", "function", "decompile"].map((category, index) => scheduler.enqueue(category, async () => {
        started.push(category)
        maximum = Math.max(maximum, ++running)
        try { return await pending[index].promise } finally { running-- }
    }))
    assert.deepEqual(started, ["analyze"])
    assert.deepEqual(scheduler.status(), { active: true, queued: ["function", "decompile"] })
    pending[0].resolve("metadata")
    await tasks[0]
    assert.deepEqual(started, ["analyze", "function"])
    pending[1].resolve("instructions")
    await tasks[1]
    assert.deepEqual(started, ["analyze", "function", "decompile"])
    pending[2].resolve("pseudocode")
    assert.deepEqual(await Promise.all(tasks), ["metadata", "instructions", "pseudocode"])
    assert.equal(maximum, 1)
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})

test("rapid queued selections are bounded and only the latest of each category executes", async () => {
    const scheduler = createStaticRequestScheduler()
    const blocker = deferred()
    const active = scheduler.enqueue("analyze", () => blocker.promise)
    const observed = [], outcomes = []
    for (let iteration = 0; iteration < 25; iteration++) {
        for (const category of ["analyze", "function", "decompile"]) {
            outcomes.push(scheduler.enqueue(category, async () => {
                observed.push(`${category}:${iteration}`)
                return iteration
            }).catch(error => error))
        }
        assert.equal(scheduler.status().queued.length, 3)
    }
    blocker.resolve()
    await active
    const results = await Promise.all(outcomes)
    assert.deepEqual(observed, ["analyze:24", "function:24", "decompile:24"])
    assert.equal(results.filter(result => result instanceof SupersededRequestError).length, 72)
    assert.equal(results.filter(result => result === 24).length, 3)
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})

test("failed and synchronously throwing tasks release the slot and drain the queue", async () => {
    const scheduler = createStaticRequestScheduler()
    const blocker = deferred()
    const first = scheduler.enqueue("analyze", () => blocker.promise).catch(error => error)
    const second = scheduler.enqueue("function", () => { throw new Error("sync invoke failure") }).catch(error => error)
    const third = scheduler.enqueue("decompile", async () => "recovered")
    blocker.reject(new Error("asynchronous failure"))
    assert.match(String(await first), /asynchronous failure/)
    assert.match(String(await second), /sync invoke failure/)
    assert.equal(await third, "recovered")
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})

test("queued cancellation releases promises without interrupting active IPC", async () => {
    const scheduler = createStaticRequestScheduler()
    const blocker = deferred()
    const first = scheduler.enqueue("analyze", () => blocker.promise)
    let executed = false
    const second = scheduler.enqueue("decompile", async () => { executed = true }).catch(error => error)
    scheduler.cancel("decompile")
    assert.ok(await second instanceof SupersededRequestError)
    assert.deepEqual(scheduler.status(), { active: true, queued: [] })
    blocker.resolve("completed")
    assert.equal(await first, "completed")
    assert.equal(executed, false)
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})

test("queued supersession and old in-flight completion do not strand current busy state", async () => {
    const scheduler = createStaticRequestScheduler(), gate = createRequestGate()
    const old = deferred(), latest = deferred()
    const state = { busy: false, result: null, errors: [], settled: 0 }
    const run = (label, pending) => runLatestRequest(gate, label, () => scheduler.enqueue("function", () => pending.promise), {
        started: () => { state.busy = true },
        success: value => { state.result = value },
        error: error => { state.errors.push(String(error)) },
        settled: () => { state.busy = false; state.settled++ },
    })
    const first = run("old", old)
    const superseded = run("middle", deferred())
    const newest = run("latest", latest)
    await superseded
    assert.deepEqual(state, { busy: true, result: null, errors: [], settled: 0 })
    old.resolve("stale instructions")
    await first
    assert.deepEqual(state, { busy: true, result: null, errors: [], settled: 0 })
    latest.resolve("latest instructions")
    await newest
    assert.deepEqual(state, { busy: false, result: "latest instructions", errors: [], settled: 1 })
    await flush()
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})

test("single-IPC tasks allow analysis orchestration to enqueue its follow-up without deadlock", async () => {
    const scheduler = createStaticRequestScheduler()
    const commands = []
    const metadata = await scheduler.enqueue("analyze", async () => { commands.push("analyze"); return "session" })
    const instructions = await scheduler.enqueue("function", async () => { commands.push("disasm"); return metadata })
    const pseudocode = await scheduler.enqueue("decompile", async () => { commands.push("decompile"); return instructions })
    assert.equal(pseudocode, "session")
    assert.deepEqual(commands, ["analyze", "disasm", "decompile"])
    assert.deepEqual(scheduler.status(), { active: false, queued: [] })
})
