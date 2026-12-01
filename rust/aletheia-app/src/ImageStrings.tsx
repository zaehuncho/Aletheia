import { useEffect, useState } from "react"
import { EngineReportSummary } from "./EngineReport"
import type { EngineSection } from "./EngineReport"
import type { Span } from "./PeMetadata"
import { staticRequests, SupersededRequestError } from "./staticRequestScheduler"

type ImageString = {
    id: string
    text: string
    encoding: string | { code_page: number }
    truncated?: boolean
    bytes?: Span[]
    references: { reference_count: number; references?: { instruction: Span }[] }
}
export type ImageStringsSection = EngineSection<{ items: ImageString[] }>
export type ImageStringsLoader =
    (path: string, sessionId: string, signal: AbortSignal) => Promise<ImageStringsSection>

type Result = { section: ImageStringsSection } | { error: string }
const pageSize = 50
const control = "rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-2 py-1 disabled:opacity-50"
const link = "text-[var(--color-al-accent)] hover:underline"
const hex = (value: number) => "0x" + value.toString(16)

export function ImageStrings({ load, path, sessionId, onCode, onHex }: {
    load: ImageStringsLoader
    path: string
    sessionId: string
    onCode: (rva: number) => void
    onHex?: (span: Span) => void
}) {
    const [result, setResult] = useState<Result | null>(null)
    const [retry, setRetry] = useState(0)
    const [query, setQuery] = useState("")
    const [page, setPage] = useState(0)

    useEffect(() => {
        let relevant = true
        void staticRequests.enqueue("imageStrings", signal => load(path, sessionId, signal))
            .then(section => { if (relevant) setResult({ section }) })
            .catch(error => {
                if (relevant && !(error instanceof SupersededRequestError)) {
                    setResult({ error: String(error) })
                }
            })
        return () => {
            relevant = false
            staticRequests.cancel("imageStrings")
        }
    }, [load, path, sessionId, retry])

    if (!result) return <p role="status" className="p-2">Scanning image strings…</p>
    if ("error" in result) return <div className="space-y-2 p-2">
        <p role="alert">{result.error}</p>
        <button type="button" className={control} onClick={() => {
            setResult(null)
            setRetry(value => value + 1)
        }}>Retry</button>
    </div>

    const { section } = result
    const items = section.value?.items ?? []
    const needle = query.trim().toLowerCase()
    const matches = items.filter(item => item.text.toLowerCase().includes(needle))
    const start = page * pageSize
    return <section aria-label="Image strings" className="flex min-h-0 flex-1 flex-col overflow-auto">
        <EngineReportSummary section={section} />
        {section.value && <>
            <div className="flex flex-wrap items-center gap-2 p-2">
                <input aria-label="Filter image strings" placeholder="Filter strings…" className={control}
                    value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} />
                <span>{matches.length.toLocaleString()} of {items.length.toLocaleString()} strings</span>
                {matches.length > pageSize && <>
                    <button type="button" className={control} disabled={page === 0}
                        onClick={() => setPage(value => value - 1)}>Previous</button>
                    <button type="button" className={control} disabled={start + pageSize >= matches.length}
                        onClick={() => setPage(value => value + 1)}>Next</button>
                </>}
            </div>
            <ul className="min-h-0 flex-1 overflow-auto">
                {matches.slice(start, start + pageSize).map(item => {
                    const span = item.bytes?.[0]
                    const code = item.references.references?.find(ref => ref.instruction.rva != null)?.instruction.rva
                    return <li key={item.id} className="space-y-1 border-b border-[var(--color-al-border)] p-2">
                        <pre className="whitespace-pre-wrap break-words font-mono">{item.text}{item.truncated ? "…" : ""}</pre>
                        <div className="flex flex-wrap gap-2 text-[var(--color-al-text-mute)]">
                            <span>{typeof item.encoding === "string" ? item.encoding.replaceAll("_", "-").toUpperCase()
                                : "Code page " + item.encoding.code_page}</span>
                            {span && <span>File {hex(span.file_offset)}</span>}
                            {span?.rva != null && <span>RVA {hex(span.rva)}</span>}
                            <span>{item.references.reference_count} reference{item.references.reference_count === 1 ? "" : "s"}</span>
                            {onHex && span && <button type="button" className={link} onClick={() => onHex(span)}>Open in Hex</button>}
                            {code != null && <button type="button" className={link} onClick={() => onCode(code)}>Open reference</button>}
                        </div>
                    </li>
                })}
            </ul>
        </>}
    </section>
}
