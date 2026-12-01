import { useEffect, useState } from "react"
import { invoke } from "@tauri-apps/api/core"
import { staticRequests, SupersededRequestError } from "./staticRequestScheduler"

type Result = { key: string } & ({ value: number[]; error?: never } | { value?: never; error: string })

export function usePinnedBytes(path: string, sessionId: string, offset: number, count: number, category: "bytes" | "hex") {
    const key = JSON.stringify([path, sessionId, offset, count])
    const [result, setResult] = useState<Result | null>(null)
    const [retry, setRetry] = useState(0)
    const current = result?.key === key ? result : null
    useEffect(() => {
        let relevant = true
        staticRequests.enqueue(category, signal => {
            if (signal.aborted) throw new SupersededRequestError()
            return invoke<number[]>("sample_bytes", { path, sessionId, offset, count })
        }).then(value => {
            if (relevant) setResult(value.length === count ? { key, value } : { key, error: "The returned byte window had an unexpected length." })
        }).catch(error => {
            if (relevant && !(error instanceof SupersededRequestError)) setResult({ key, error: String(error) })
        })
        return () => {
            relevant = false
            staticRequests.cancel(category)
        }
    }, [key, path, sessionId, offset, count, retry, category])
    return { current, retry: () => { setResult(null); setRetry(value => value + 1) } }
}
