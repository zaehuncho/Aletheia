export type RequestTicket = Readonly<{ id: number; key: string }>

/** Arbitration only: invalidation ignores old results, not backend execution. */
export function createRequestGate() {
    let generation = 0
    let current: RequestTicket | null = null
    return {
        begin(key: string): RequestTicket {
            current = Object.freeze({ id: ++generation, key })
            return current
        },
        invalidate() { current = null },
        isCurrent(ticket: RequestTicket) { return current === ticket },
    }
}

export type RequestGate = ReturnType<typeof createRequestGate>
export type RequestContext = {
    ticket: RequestTicket
    isCurrent: () => boolean
    commit: (update: () => void) => void
}

/** Guard all outcomes, including finally, with the same immutable ticket. */
export async function runLatestRequest<T>(
    gate: RequestGate,
    key: string,
    task: (request: RequestContext) => Promise<T>,
    callbacks: {
        started?: (ticket: RequestTicket) => void
        success?: (value: T) => void
        error?: (error: unknown) => void
        settled?: () => void
    },
): Promise<void> {
    const ticket = gate.begin(key)
    const request: RequestContext = {
        ticket,
        isCurrent: () => gate.isCurrent(ticket),
        commit: update => { if (gate.isCurrent(ticket)) update() },
    }
    callbacks.started?.(ticket)
    try {
        const result = await task(request)
        request.commit(() => callbacks.success?.(result))
    } catch (error) {
        request.commit(() => callbacks.error?.(error))
    } finally {
        request.commit(() => callbacks.settled?.())
    }
}
