import { useMemo, useState } from "react"
import { formatParameters } from "./signature"
import type { FunctionSignature, Signature } from "./signature"

type NamedFunction = { rva: number; name: string }
export type AnnotationSelection = { names: NamedFunction[]; signatures: FunctionSignature[] }
export type BackendAnnotationReport = {
    backend: string; backend_version: string; sample_sha256: string
    coverage: { functions_scanned: number; functions_reported: number; analysis_timed_out: boolean; limit_reached?: string | null }
    functions: { rva: number; name?: string | null; name_source?: string | null; signature?: Signature | null
        type_source?: string | null; prototype?: string | null; signature_issue?: string | null }[]
}

const control = "rounded border border-[var(--color-al-border)] px-2 py-1 hover:bg-[var(--color-al-surface-2)] disabled:opacity-50"
const muted = "text-[var(--color-al-text-mute)]"
const pageSize = 50
const key = (rva: number, field: "name" | "signature") => `${rva}:${field}`

export function BackendAnnotations({ report, filename, current, onApply, onClose }: {
    report: BackendAnnotationReport; filename: string; current: AnnotationSelection
    onApply: (selection: AnnotationSelection) => void; onClose: () => void
}) {
    const [query, setQuery] = useState("")
    const [page, setPage] = useState(0)
    const [checked, setChecked] = useState<ReadonlySet<string>>(new Set())
    const names = useMemo(() => new Map(current.names.map(item => [item.rva, item.name])), [current.names])
    const signatures = useMemo(() => new Map(current.signatures.map(item => [item.rva, item])), [current.signatures])
    const selection = useMemo(() => {
        const items: AnnotationSelection = { names: [], signatures: [] }
        for (const { rva, name, signature } of report.functions) {
            if (name && !names.has(rva) && checked.has(key(rva, "name"))) items.names.push({ rva, name })
            if (signature && !signatures.has(rva) && checked.has(key(rva, "signature"))) items.signatures.push({ rva, ...signature })
        }
        return items
    }, [checked, names, signatures, report.functions])
    const needle = query.trim().toLowerCase()
    const visible = useMemo(() => report.functions.filter(row => !needle ||
        [`0x${row.rva.toString(16)}`, row.name, row.prototype].some(value => value?.toLowerCase().includes(needle))), [report.functions, needle])
    const change = (rva: number, field: "name" | "signature", selected: boolean) => setChecked(previous => {
        const next = new Set(previous)
        if (selected) next.add(key(rva, field))
        else next.delete(key(rva, field))
        return next
    })
    const { coverage } = report
    const start = page * pageSize

    return <section aria-label="Review backend annotations" className="flex min-h-0 flex-1 flex-col text-xs">
        <div className="flex flex-wrap items-start justify-between gap-2 border-b border-[var(--color-al-border)] p-3">
            <div className="min-w-0 space-y-1">
                <h1 className="font-semibold">Review backend annotations</h1>
                <p className="break-all">{filename} · {report.backend} {report.backend_version}</p>
                <p className={`break-all mono ${muted}`}>SHA-256 {report.sample_sha256}</p>
                <p className={muted}>{coverage.functions_reported.toLocaleString()} entries from {coverage.functions_scanned.toLocaleString()} scanned functions</p>
                {coverage.analysis_timed_out && <p role="status">Backend analysis timed out.</p>}
                {coverage.limit_reached && <p role="status">Export stopped at {coverage.limit_reached.replaceAll("_", " ")}.</p>}
            </div>
            <button type="button" onClick={onClose} className={control}>Close review</button>
        </div>
        <div className="flex items-center gap-2 border-b border-[var(--color-al-border)] p-2">
            <input className={`${control} min-w-0 flex-1`} aria-label="Filter backend annotations" placeholder="Filter by RVA, name, or prototype"
                value={query} onChange={event => { setQuery(event.target.value); setPage(0) }} />
            <button type="button" className={control} disabled={page === 0} onClick={() => setPage(p => p - 1)}>Previous</button>
            <span className={muted}>{visible.length ? start + 1 : 0}–{Math.min(start + pageSize, visible.length)} of {visible.length}</span>
            <button type="button" className={control} disabled={start + pageSize >= visible.length} onClick={() => setPage(p => p + 1)}>Next</button>
        </div>
        <ul className="min-h-0 flex-1 divide-y divide-[var(--color-al-border)] overflow-auto">
            {visible.slice(start, start + pageSize).map(row => {
                const rva = `0x${row.rva.toString(16)}`
                const existingName = names.get(row.rva)
                const existingSignature = signatures.get(row.rva)
                return <li key={row.rva} className="grid gap-1 break-words px-3 py-2">
                    <span className="mono font-semibold">RVA {rva}</span>
                    {row.name && <label className="flex gap-2">
                        <input type="checkbox" aria-label={`Import name at RVA ${rva}`} disabled={existingName !== undefined}
                            checked={existingName === undefined && checked.has(key(row.rva, "name"))} onChange={event => change(row.rva, "name", event.target.checked)} />
                        <span>Name <span className="mono">{row.name}</span> · {row.name_source}{existingName && <span className={muted}> · Project name {existingName}</span>}</span>
                    </label>}
                    {row.signature && <label className="flex gap-2">
                        <input type="checkbox" aria-label={`Import signature at RVA ${rva}`} disabled={existingSignature !== undefined}
                            checked={existingSignature === undefined && checked.has(key(row.rva, "signature"))} onChange={event => change(row.rva, "signature", event.target.checked)} />
                        <span>Signature <span className="mono">{row.signature.return_type} ({formatParameters(row.signature) || "void"})</span> · {row.type_source}
                            {existingSignature && <span className={muted}> · Project signature {existingSignature.return_type} ({formatParameters(existingSignature) || "void"})</span>}</span>
                    </label>}
                    {row.prototype && <p className={`mono ${muted}`}>{row.prototype}{!row.signature && row.type_source ? ` · ${row.type_source}` : ""}</p>}
                    {row.signature_issue && <p className={muted}>{row.signature_issue.replaceAll("_", " ")}</p>}
                </li>
            })}
        </ul>
        <div className="flex items-center justify-between gap-2 border-t border-[var(--color-al-border)] p-2">
            <span role="status">{selection.names.length} names · {selection.signatures.length} signatures selected</span>
            <button type="button" className={control} disabled={!selection.names.length && !selection.signatures.length} onClick={() => onApply(selection)}>Apply selected annotations</button>
        </div>
    </section>
}
