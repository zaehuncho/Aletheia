import { useEffect, useMemo, useRef, useState } from "react"
import { BytePreview } from "./PeMetadata"
import { ImageStrings } from "./ImageStrings"
import type { ImageStringsLoader } from "./ImageStrings"
import type { Preview, Span } from "./PeMetadata"
import { staticRequests, SupersededRequestError } from "./staticRequestScheduler"
import type { TriageEvidence } from "./evidenceExport"

type Reference = {
    instruction: Span; function_rva?: number; target_rva: number; target_file_offset: number
    kind: "data" | "control_flow"
}
type Finding = { span: Span; reference_count: number; references?: Reference[] }
type EntropyWindow = Finding & { entropy: number }
type Signature = Finding & { id: string; label: string; kind: string; function_rva?: number; instructions?: Span[] }
export type PeTriageReport = {
    strings: (Finding & { encoding: "ascii" | "utf16_le"; text: string; preview_truncated?: boolean })[]
    entropy: { window_bytes: number; step_bytes: number; windows: EntropyWindow[] }
    signatures: Signature[]
    reference_scan: { candidate_roots: number; admitted_roots: number; decoded_instructions: number }
    warnings: string[]
}

export type YaraReport = Pick<PeTriageReport, "reference_scan" | "warnings"> & {
    rule_source_sha256: string; matching_rule_count: number
    rules: { identifier: string; tags: string[]; pattern_match_count: number
        matches: { pattern: string; span: Span; section?: string; function_rva?: number }[] }[]
}
type CapaLocation = { kind: string; address?: string; rva?: number; file_offset?: number }
export type CapaReport = {
    sample: { file: string; sha256: string }; warnings: string[]
    coverage: { engine_version: string; function_rules: number; rules_supplied: number; functions_analyzed: number; static_matches: number }
    matches: { rule: string; namespace: string; attack: string[]; mbc: string[]; rule_source: { file: string; sha256: string }
        function: CapaLocation; evidence: { feature: string; value: string; location: CapaLocation }[]; evidence_count: number }[]
}
type PickedReport<T> = { name: string; report: T }
type PickedLoader<T> = (path: string, sessionId: string, signal: AbortSignal) => Promise<PickedReport<T> | undefined>

const categories = ["Strings", "Image strings", "Entropy", "Signatures", "YARA-X", "capa"] as const
type Category = typeof categories[number]
type Row = Finding & { label: string; detail: string; signature?: Signature }
type Result = { value: PeTriageReport; error?: never } | { value?: never; error: string }

const rowsPerPage = 50
const muted = "text-[var(--color-al-text-mute)]"
const control = "border border-[var(--color-al-border)] bg-[var(--color-al-surface)] rounded px-2 py-1 text-xs"
const link = "text-[var(--color-al-accent)] hover:underline disabled:opacity-40 disabled:no-underline"
const hex = (value: number) => `0x${value.toString(16)}`

function triageRows(report: PeTriageReport, category: Category): Row[] {
    switch (category) {
        case "Strings":
            return report.strings.map(found => ({
                ...found, label: found.text + (found.preview_truncated ? "…" : ""),
                detail: found.encoding === "ascii" ? "ASCII" : "UTF-16LE",
            }))
        case "Entropy":
            return report.entropy.windows.map(window => ({
                ...window, label: `${window.entropy.toFixed(2)} bits/byte`,
                detail: `through ${hex(window.span.file_offset + window.span.size - 1)}`,
            }))
        case "Signatures":
            return report.signatures.map(signature => ({
                ...signature, label: signature.label, detail: signature.kind.replace("_", " "), signature,
            }))
        case "Image strings":
        case "YARA-X":
        case "capa":
            return []
    }
}

function EntropyChart({ windows, onSelect }: { windows: EntropyWindow[]; onSelect: (index: number) => void }) {
    const peaks = useMemo(() => {
        const peaks: number[] = []
        const binWidth = Math.max(1, Math.ceil(windows.length / 80))
        for (let i = 0; i < windows.length; i += binWidth) {
            let peak = i
            for (let next = i + 1; next < Math.min(i + binWidth, windows.length); next++) {
                if (windows[next].entropy > windows[peak].entropy) peak = next
            }
            peaks.push(peak)
        }
        return peaks
    }, [windows])
    return <div className="shrink-0 border-b border-[var(--color-al-border)] px-2 py-1.5">
        <div className={`flex justify-between ${muted}`}><span>Peak entropy by file offset</span><span>0–8 bits/byte</span></div>
        <div role="group" aria-label="Entropy peaks" className="mt-1 flex h-10 gap-px">
            {peaks.map(index => {
                const window = windows[index]
                const label = `${hex(window.span.file_offset)} · ${window.entropy.toFixed(2)} bits/byte`
                return <button key={index} type="button" tabIndex={-1} title={label} aria-label={label}
                    onClick={() => onSelect(index)} className="flex min-w-0 flex-1 items-end bg-[var(--color-al-surface)] hover:brightness-125">
                    <span className="w-full bg-[var(--color-al-accent)]" style={{ height: `${Math.max(3, 100 * window.entropy / 8)}%` }} />
                </button>
            })}
        </div>
    </div>
}

function usePickedReport<T>(path: string, sessionId: string, load: PickedLoader<T> | undefined, resetPreview: () => void) {
    const [value, setValue] = useState<PickedReport<T> | null>(null)
    const [error, setError] = useState<string>()
    const [pending, setPending] = useState(false)
    const request = useRef<AbortController | null>(null)
    useEffect(() => () => request.current?.abort(), [])

    const choose = async () => {
        if (!load || request.current) return
        const controller = new AbortController()
        request.current = controller
        setPending(true); setError(undefined)
        try {
            const result = await load(path, sessionId, controller.signal)
            if (result && !controller.signal.aborted) { setValue(result); resetPreview() }
        } catch (error) {
            if (!controller.signal.aborted) { setValue(null); resetPreview(); setError(String(error)) }
        } finally {
            request.current = null
            if (!controller.signal.aborted) setPending(false)
        }
    }
    return { value, error, pending, choose }
}

export function PeTriage({ active, path, sessionId, load, onCode, onHex, findString, findRef, loadYara, loadCapa, loadImageStrings, exportEvidence }: {
    active: boolean; path: string; sessionId: string
    load: (path: string, sessionId: string, signal: AbortSignal) => Promise<PeTriageReport>
    onCode: (rva: number) => void
    onHex?: (span: Span) => void
    findString?: { offset: number } | null
    findRef?: React.Ref<HTMLInputElement>
    loadYara?: PickedLoader<YaraReport>
    loadCapa?: PickedLoader<CapaReport>
    loadImageStrings?: ImageStringsLoader
    exportEvidence?: (reports: TriageEvidence, signal: AbortSignal) => Promise<string | null>
}) {
    const [report, setReport] = useState<Result | null>(null)
    const [category, setCategory] = useState<Category>("Strings")
    const [query, setQuery] = useState("")
    const [page, setPage] = useState(0)
    const [preview, setPreview] = useState<Preview | null>(null)
    const [stringSearch, setStringSearch] = useState<{ offset: number; matchedOffset?: number } | null>(null)
    const [lastStringRequest, setLastStringRequest] = useState<typeof findString>(null)
    const matchedString = useRef<HTMLLIElement>(null)
    const yara = usePickedReport(path, sessionId, loadYara, () => setPreview(null))
    const capa = usePickedReport(path, sessionId, loadCapa, () => setPreview(null))
    const exportRequest = useRef<AbortController | null>(null)
    const [exportStatus, setExportStatus] = useState<{ pending?: boolean; saved?: string; error?: string }>({})
    useEffect(() => () => exportRequest.current?.abort(), [])

    async function saveEvidence() {
        if (!exportEvidence || !report?.value || exportRequest.current) return
        const controller = new AbortController()
        exportRequest.current = controller
        setExportStatus({ pending: true })
        try {
            const saved = await exportEvidence({ triage: report.value, yara: yara.value?.report, capa: capa.value?.report }, controller.signal)
            if (!controller.signal.aborted) setExportStatus(saved ? { saved } : {})
        } catch (error) {
            if (!controller.signal.aborted) setExportStatus({ error: String(error) })
        } finally {
            exportRequest.current = null
        }
    }

    useEffect(() => {
        if (!active || report) return
        let relevant = true
        staticRequests.enqueue("triage", signal => load(path, sessionId, signal))
            .then(value => { if (relevant) setReport({ value }) })
            .catch(error => {
                if (relevant && !(error instanceof SupersededRequestError)) setReport({ error: String(error) })
            })
        return () => {
            relevant = false
            staticRequests.cancel("triage")
        }
    }, [active, report, load, path, sessionId])

    if (findString && report?.value && findString !== lastStringRequest) {
        setLastStringRequest(findString)
        const { offset } = findString
        const index = report.value.strings.findIndex(({ span }) =>
            offset >= span.file_offset && offset < span.file_offset + span.size)
        setCategory("Strings")
        setQuery("")
        setPreview(null)
        setPage(index < 0 ? 0 : Math.floor(index / rowsPerPage))
        setStringSearch({ offset, matchedOffset: report.value.strings[index]?.span.file_offset })
    }
    useEffect(() => { matchedString.current?.scrollIntoView({ block: "nearest" }) }, [stringSearch])

    const allRows = useMemo(() => report?.value ? triageRows(report.value, category) : [], [report, category])
    const wanted = query.trim().toLowerCase()
    const rows = useMemo(() => wanted ? allRows.filter(row => {
        const { file_offset, rva } = row.span
        return `${row.label} ${row.detail} ${hex(file_offset)} ${rva === undefined ? "" : hex(rva)}`.toLowerCase().includes(wanted)
    }) : allRows, [allRows, wanted])
    const openBytes = (label: string, span: Span) => setPreview({ evidence: { label, span }, page: 0 })
    const openCode = (rva?: number) => { if (rva !== undefined) onCode(rva) }
    const from = page * rowsPerPage
    const last = Math.min(from + rowsPerPage, rows.length)

    if (!active) return null
    if (!report) return <p role="status" className={`p-3 text-xs ${muted}`}>Scanning PE triage evidence…</p>
    if (!report.value) return <div className="space-y-2 p-3 text-xs">
        <p role="alert">{report.error}</p><button type="button" className={control} onClick={() => setReport(null)}>Retry</button>
    </div>

    const categorySelector = <select aria-label="PE triage category" className={control} value={category}
        onChange={event => { setCategory(event.target.value as Category); setPage(0); setPreview(null); setStringSearch(null) }}>
        {categories.filter(item =>
            (item !== "Image strings" || loadImageStrings) &&
            (item !== "YARA-X" || loadYara) && (item !== "capa" || loadCapa))
            .map(item => <option key={item}>{item}</option>)}
    </select>
    if (category === "Image strings" && loadImageStrings) return <div className="flex h-full min-h-0 flex-col text-xs">
        <div className="border-b border-[var(--color-al-border)] p-2">{categorySelector}</div>
        <ImageStrings key={sessionId} load={loadImageStrings} path={path} sessionId={sessionId}
            onCode={onCode} onHex={onHex} />
    </div>

    const { entropy } = report.value
    const diagnostics = category === "capa" ? undefined : category === "YARA-X" ? yara.value?.report : report.value
    const scan = diagnostics?.reference_scan
    const warnings = diagnostics?.warnings ?? []
    return <div className="flex h-full min-h-0 flex-col text-xs">
        <div className="flex flex-wrap items-center gap-2 border-b border-[var(--color-al-border)] p-2">
            {categorySelector}
            <input ref={findRef} aria-label="Filter PE triage" placeholder="Filter findings…" value={query} className={`${control} min-w-24 flex-1`}
                onChange={event => { setQuery(event.target.value); setPage(0); setPreview(null); setStringSearch(null) }} />
            {exportEvidence && <button type="button" className={`${control} disabled:opacity-50`}
                disabled={exportStatus.pending || yara.pending || capa.pending} onClick={() => void saveEvidence()}>
                {exportStatus.pending ? "Preparing STIX…" : "Export STIX…"}
            </button>}
            {scan && <details className="relative shrink-0">
                <summary className={`cursor-pointer ${warnings.length ? "text-[var(--color-al-warn)]" : muted}`}>Scan coverage</summary>
                <div className="absolute right-0 z-10 mt-1 max-h-48 w-64 overflow-auto rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] p-2">
                    <p>{scan.admitted_roots.toLocaleString()} of {scan.candidate_roots.toLocaleString()} code seeds · {scan.decoded_instructions.toLocaleString()} decoded instructions</p>
                    {warnings.length > 0 && <ul className="mt-1">{warnings.map((warning, index) => <li key={index} className="py-1">{warning}</li>)}</ul>}
                </div>
            </details>}
        </div>
        {exportStatus.saved && <p role="status" className={`break-all px-2 py-1 ${muted}`}>Saved {exportStatus.saved}</p>}
        {exportStatus.error && <p role="alert" className="break-words px-2 py-1 text-[var(--color-al-warn)]">{exportStatus.error}</p>}
        {category === "Entropy" && !wanted && entropy.windows.length > 0 &&
            <EntropyChart windows={entropy.windows} onSelect={index => {
                setPage(Math.floor(index / rowsPerPage))
                openBytes(rows[index].label, rows[index].span)
            }} />}
        <div className="flex min-h-0 flex-1 flex-wrap overflow-auto">
            {category === "YARA-X" ? <section aria-label="YARA-X rule results" className="min-w-40 flex-[2_0_0] overflow-auto p-2">
                <button type="button" className={control} disabled={yara.pending || capa.pending} onClick={() => void yara.choose()}>Choose rule file…</button>
                {yara.pending && <p role="status" className={`mt-2 ${muted}`}>Waiting for YARA-X scan…</p>}
                {yara.error && <pre role="alert" className="mt-2 whitespace-pre-wrap">{yara.error}</pre>}
                {yara.value && <YaraFindings result={yara.value} query={wanted} onBytes={openBytes} onHex={onHex} onCode={openCode} />}
            </section> : category === "capa" ? <section aria-label="capa capability results" className="min-w-40 flex-[2_0_0] overflow-auto p-2">
                <button type="button" className={control} disabled={capa.pending || yara.pending} onClick={() => void capa.choose()}>Import capa report…</button>
                {capa.pending && <p role="status" className={`mt-2 ${muted}`}>Checking the capa report…</p>}
                {capa.error && <pre role="alert" className="mt-2 whitespace-pre-wrap">{capa.error}</pre>}
                {capa.value && <CapaFindings result={capa.value} query={wanted} onBytes={openBytes} onHex={onHex} onCode={openCode} />}
            </section> :
            <div className="flex min-w-40 flex-[2_0_0] flex-col overflow-auto">
                {rows.length === 0 && <p className={`p-3 ${muted}`}>{wanted ? "No matching findings." : "No findings in this category."}</p>}
                {stringSearch && stringSearch.matchedOffset === undefined &&
                    <p role="status" className={`p-2 ${muted}`}>No reported string contains file offset {hex(stringSearch.offset)}.</p>}
                <ul className="divide-y divide-[var(--color-al-border)]">
                    {rows.slice(from, last).map((row, index) => <li key={`${category}:${wanted}:${from + index}`}
                        ref={stringSearch?.matchedOffset === row.span.file_offset ? matchedString : undefined}
                        aria-current={stringSearch?.matchedOffset === row.span.file_offset || undefined}
                        className={`space-y-1 break-words p-2 ${stringSearch?.matchedOffset === row.span.file_offset ? "bg-[var(--color-al-surface-2)]" : ""}`}>
                        <div className="selectable-text font-semibold" dir="auto">{row.label}</div>
                        <div className={`mono ${muted}`}>{row.detail} · {hex(row.span.file_offset)} · {row.span.size.toLocaleString()} bytes</div>
                        <div className="flex flex-wrap gap-x-3 gap-y-1">
                            <button type="button" className={link} onClick={() => openBytes(row.label, row.span)}>View bytes</button>
                            {onHex && <button type="button" className={link} onClick={() => onHex(row.span)}>Open in Hex</button>}
                            {row.signature?.instructions?.[0]?.rva !== undefined &&
                                <button type="button" className={link}
                                    onClick={() => openCode(row.signature?.instructions?.[0]?.rva)}>Open signature in assembly</button>}
                            {row.signature?.function_rva !== undefined && row.signature.function_rva !== row.span.rva &&
                                <button type="button" className={link}
                                    onClick={() => openCode(row.signature?.function_rva)}>Function {hex(row.signature.function_rva)}</button>}
                        </div>
                        {row.reference_count > 0 && <details>
                            <summary className={`cursor-pointer ${link}`}>{row.reference_count.toLocaleString()} instruction {row.reference_count === 1 ? "reference" : "references"}</summary>
                            <ul className="mt-1 space-y-1">{row.references?.map(reference => <li
                                key={`${reference.instruction.file_offset}:${reference.target_file_offset}:${reference.kind}`} className="flex flex-wrap gap-x-3">
                                {reference.instruction.rva !== undefined &&
                                    <button type="button" className={`mono ${link}`}
                                        onClick={() => openCode(reference.instruction.rva)}>
                                        Assembly {hex(reference.instruction.rva)}
                                    </button>}
                                {reference.function_rva !== undefined && reference.function_rva !== reference.instruction.rva &&
                                    <button type="button" className={`mono ${link}`} onClick={() => openCode(reference.function_rva)}>
                                        Function {hex(reference.function_rva)}
                                    </button>}
                                <button type="button" className={link} onClick={() => openBytes("Referencing instruction", reference.instruction)}>Instruction bytes</button>
                                <span className={muted}>{reference.kind === "data" ? "Data" : "Branch or call"} to {hex(reference.target_rva)}</span>
                            </li>)}</ul>
                            {row.reference_count > (row.references?.length ?? 0) && <p className={muted}>Showing {row.references?.length ?? 0} of {row.reference_count} references.</p>}
                        </details>}
                    </li>)}
                </ul>
                {rows.length > rowsPerPage && <div className={`flex items-center gap-2 p-2 ${muted}`}>
                    <button type="button" className={link} disabled={page === 0} onClick={() => setPage(page - 1)}>Previous findings</button>
                    <span>{from + 1}–{last} of {rows.length.toLocaleString()}</span>
                    <button type="button" className={link} disabled={last === rows.length} onClick={() => setPage(page + 1)}>Next findings</button>
                </div>}
            </div>}
            {preview && <BytePreview path={path} sessionId={sessionId} preview={preview} onChange={setPreview} />}
        </div>
    </div>
}

function YaraFindings({ result, query, onBytes, onHex, onCode }: {
    result: PickedReport<YaraReport>; query: string
    onBytes: (label: string, span: Span) => void; onHex?: (span: Span) => void; onCode: (rva: number) => void
}) {
    const { name, report } = result
    const rows = report.rules.filter(rule => !query || [rule.identifier, ...rule.tags,
        ...rule.matches.map(match => `${match.pattern} ${match.section ?? ""} ${hex(match.span.file_offset)}`)]
        .some(value => value.toLowerCase().includes(query)))
    return <div className="mt-2 space-y-2">
        <p className="break-all"><strong>{name}</strong> · {report.matching_rule_count} matching rules</p>
        <p className={`break-all mono ${muted}`}>Rules SHA-256 {report.rule_source_sha256}</p>
        {report.rules.length < report.matching_rule_count && <p className={muted}>Showing {report.rules.length} rule hits.</p>}
        {query && rows.length === 0 && <p className={muted}>No reported rules match this filter.</p>}
        <ul className="divide-y divide-[var(--color-al-border)]">{rows.map(rule => <li key={rule.identifier} className="space-y-1 py-2">
            <strong>{rule.identifier}</strong>
            {rule.tags.length > 0 && <span className={`ml-2 ${muted}`}>{rule.tags.join(", ")}</span>}
            {rule.pattern_match_count === 0 ? <p className={muted}>Rule condition matched without a pattern location.</p>
                : <details open={rule.matches.length === 1}>
                    <summary>{rule.matches.length} of {rule.pattern_match_count} pattern locations</summary>
                    <ul className="space-y-2 pt-1">{rule.matches.map(({ pattern, span, section, function_rva }, i) => <li key={i}>
                        <p className={`mono ${muted}`}>{pattern} · file offset {hex(span.file_offset)} · {span.size} bytes
                            {section && ` · ${section}`}{span.rva !== undefined && ` · RVA ${hex(span.rva)}`}</p>
                        <div className="flex flex-wrap gap-3">
                            {span.size > 0 && <button type="button" className={link} onClick={() => onBytes(`${rule.identifier} ${pattern}`, span)}>View bytes</button>}
                            {span.size > 0 && onHex && <button type="button" className={link} onClick={() => onHex(span)}>Open in Hex</button>}
                            {function_rva !== undefined && <button type="button" className={link} onClick={() => onCode(function_rva)}>
                                Function {hex(function_rva)}</button>}
                        </div>
                    </li>)}</ul>
                </details>}
        </li>)}</ul>
    </div>
}

function CapaFindings({ result, query, onBytes, onHex, onCode }: {
    result: PickedReport<CapaReport>; query: string
    onBytes: (label: string, span: Span) => void; onHex?: (span: Span) => void; onCode: (rva?: number) => void
}) {
    const { name, report } = result
    const { coverage } = report
    const rows = report.matches.filter(row => !query || [row.rule, row.namespace, ...row.attack, ...row.mbc,
        ...row.evidence.map(item => `${item.feature} ${item.value}`)].some(value => value.toLowerCase().includes(query)))
    return <div className="mt-2 space-y-2">
        <p className="break-all"><strong>{name}</strong> · capa {coverage.engine_version} · {coverage.static_matches} function matches</p>
        <p className={`break-all mono ${muted}`} title={report.sample.file}>Sample SHA-256 {report.sample.sha256}</p>
        <p className={muted}>{coverage.function_rules} function rules of {coverage.rules_supplied} selected · {coverage.functions_analyzed} discovered functions analyzed</p>
        {report.matches.length < coverage.static_matches && <p className={muted}>Showing {report.matches.length} function matches.</p>}
        {report.warnings.map((warning, index) => <p className={muted} key={index}>{warning}</p>)}
        {query && rows.length === 0 && <p className={muted}>No reported capabilities match this filter.</p>}
        <ul className="divide-y divide-[var(--color-al-border)]">{rows.map((row, index) => <li key={index} className="space-y-1 break-words py-2">
            <strong>{row.rule}</strong>{row.namespace && <span className={`ml-2 ${muted}`}>{row.namespace}</span>}
            {row.attack.length > 0 && <p>ATT&amp;CK · {row.attack.join(" · ")}</p>}
            {row.mbc.length > 0 && <p>MBC · {row.mbc.join(" · ")}</p>}
            <p className={muted} title={row.rule_source.sha256}>{row.rule_source.file}</p>
            {row.function.rva !== undefined ? <button type="button" className={link} onClick={() => onCode(row.function.rva)}>
                Open function {row.function.address}</button> : row.function.address && <p className={muted}>{row.function.address}</p>}
            <details open={rows.length === 1}>
                <summary>{row.evidence.length} of {row.evidence_count} matched feature observations</summary>
                <ul className="space-y-2 pt-1">{row.evidence.map((item, i) => {
                    const span = item.location.file_offset === undefined ? null : { file_offset: item.location.file_offset, rva: item.location.rva, size: 1 }
                    return <li key={i}>
                        <p className="mono">{item.feature} · {item.value}{item.location.address && ` · ${item.location.address}`}
                            {span && ` · file offset ${hex(span.file_offset)}`}</p>
                        {span && <div className="flex flex-wrap gap-3">
                            <button type="button" className={link} onClick={() => onBytes(`${item.feature} evidence`, span)}>View byte</button>
                            {onHex && <button type="button" className={link} onClick={() => onHex(span)}>Open in Hex</button>}
                        </div>}
                    </li>
                })}</ul>
            </details>
        </li>)}</ul>
    </div>
}
