const staticRequestCategories = ["analyze", "function", "arm64", "decompile", "comparison", "projectDiff", "fingerprints", "metadata", "triage", "imageStrings", "rules", "symbols", "pdbTypes", "libraries", "bytes", "hex", "evidenceExport", "backendAnnotations", "backendDecompilation", "drcov"] as const
export type StaticRequestCategory = typeof staticRequestCategories[number]

export class SupersededRequestError extends Error {
    constructor() {
        super("Static request was superseded")
        this.name = "SupersededRequestError"
    }
}

type PendingRequest = {
    execute: (signal: AbortSignal) => Promise<unknown>
    resolve: (result: unknown) => void
    reject: (error: unknown) => void
}

/** One IPC at a time, with at most one waiting request per fixed category.
 * Tasks must wrap one invoke, not await another request in this scheduler.
 * A replacement signals the active request, then waits for it to settle.
 */
export function createStaticRequestScheduler() {
    const pending = new Map<StaticRequestCategory, PendingRequest>()
    let active: { category: StaticRequestCategory; controller: AbortController } | null = null

    function drain() {
        if (active) return
        const next = pending.entries().next().value
        if (!next) return
        const [category, request] = next
        pending.delete(category)
        const controller = new AbortController()
        active = { category, controller }
        void (async () => {
            try {
                request.resolve(await request.execute(controller.signal))
            } catch (error) {
                request.reject(error)
            } finally {
                active = null
                drain()
            }
        })()
    }

    return {
        enqueue<T>(category: StaticRequestCategory, execute: (signal: AbortSignal) => Promise<T>): Promise<T> {
            if (!staticRequestCategories.includes(category)) {
                throw new TypeError("Unknown static request category")
            }
            return new Promise<T>((resolve, reject) => {
                pending.get(category)?.reject(new SupersededRequestError())
                pending.set(category, { execute, resolve: result => resolve(result as T), reject })
                if (active?.category === category) active.controller.abort()
                drain()
            })
        },
        cancel(category?: StaticRequestCategory) {
            const categories = category ? [category] : [...pending.keys()]
            for (const key of categories) {
                pending.get(key)?.reject(new SupersededRequestError())
                pending.delete(key)
            }
            if (active && (!category || active.category === category)) active.controller.abort()
        },
        status() { return { active: active !== null, queued: [...pending.keys()] } },
    }
}

// One workbench window shares admission across App and its decompiler pane.
export const staticRequests = createStaticRequestScheduler()
