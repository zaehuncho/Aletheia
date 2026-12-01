import { useEffect, useState } from "react"
import type { FormEvent } from "react"
import { PeMetadata } from "./PeMetadata"
import type { PeMetadataReport } from "./PeMetadata"

type Row = {
    address: string; file_offset: string; bytes: string
    mnemonic: string; operands: string; target: string | null; effect: string
}
export type Arm64Report = { entry: string; rows: Row[]; warnings: string[]; block_count: number }

export function Arm64View({ path, sessionId, initialAddress, imageBase, sampleSha256, load, loadMetadata }: {
    path: string; sessionId: string; initialAddress: string; imageBase: number; sampleSha256?: string
    load: (path: string, sessionId: string, address: string, signal: AbortSignal) => Promise<Arm64Report>
    loadMetadata: (path: string, sessionId: string, signal: AbortSignal) => Promise<PeMetadataReport>
}) {
    const [showMetadata, setShowMetadata] = useState(false)
    const [draft, setDraft] = useState(initialAddress)
    const [request, setRequest] = useState({ address: initialAddress })
    const [result, setResult] = useState<{ request: typeof request; report?: Arm64Report; error?: string }>()
    const [selection, select] = useState<{ request: typeof request; address: string }>()
    const [invalid, setInvalid] = useState(false)
    useEffect(() => {
        const controller = new AbortController()
        load(path, sessionId, request.address, controller.signal)
            .then(report => { if (!controller.signal.aborted) setResult({ request, report }) })
            .catch(error => { if (!controller.signal.aborted) setResult({ request, error: String(error) }) })
        return () => controller.abort()
    }, [load, path, request, sessionId])

    const openAddress = (address: string) => {
        setInvalid(false)
        setRequest({ address })
        setShowMetadata(false)
    }
    const openMetadataCode = (rva: number) => {
        const address = `0x${(imageBase + rva).toString(16)}`
        setDraft(address)
        openAddress(address)
    }
    const submit = (event: FormEvent) => {
        event.preventDefault()
        const address = draft.trim().toLowerCase()
        if (!/^0x[0-9a-f]{1,16}$/.test(address)) {
            setInvalid(true)
            return
        }
        openAddress(address)
    }
    const current = result?.request === request ? result : undefined
    const report = current?.report
    const activeAddress = selection?.request === request ? selection.address : report?.entry
    const active = report?.rows.find(row => row.address === activeAddress)
    const linkedTarget = active?.target && report?.rows.find(row => row.address === active.target)
    return (
        <main className="flex min-h-0 flex-1 flex-col overflow-hidden px-5 py-3" aria-label="ARM64 PE analysis">
            <nav aria-label="ARM64 views" className="flex gap-4 border-b border-[var(--color-al-border)] pb-2 text-xs">
                <button type="button" aria-pressed={!showMetadata} onClick={() => setShowMetadata(false)}
                        className="hover:underline aria-pressed:text-[var(--color-al-accent)]">Assembly</button>
                <button type="button" aria-pressed={showMetadata} onClick={() => setShowMetadata(true)}
                        className="hover:underline aria-pressed:text-[var(--color-al-accent)]">Metadata</button>
            </nav>
            <section aria-label="ARM64 PE metadata" className="min-h-0 flex-1" hidden={!showMetadata}>
                <PeMetadata active={showMetadata} path={path} sessionId={sessionId} sampleSha256={sampleSha256}
                            load={loadMetadata} onCode={openMetadataCode} />
            </section>
            <div className={showMetadata ? "hidden" : "contents"}>
                <div className="flex flex-wrap items-center gap-4 border-b border-[var(--color-al-border)] pb-3">
                    <h1 className="text-sm font-semibold">ARM64 assembly</h1>
                    <form className="flex items-center gap-2 text-xs" onSubmit={submit}>
                        <label htmlFor="arm64-address">VA or RVA</label>
                        <input id="arm64-address" value={draft} onChange={event => { setDraft(event.target.value); setInvalid(false) }}
                               aria-invalid={invalid} maxLength={18} spellCheck={false}
                               className="mono rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-2 py-1" />
                        <button className="text-[var(--color-al-accent)] hover:underline" type="submit">Go</button>
                    </form>
                    {report && <span className="text-xs text-[var(--color-al-text-mute)]">
                        {report.rows.length} instructions · {report.block_count} blocks
                    </span>}
                </div>
                {invalid && <p role="alert" className="py-2 text-xs text-[var(--color-al-warn)]">Enter a hexadecimal VA or RVA such as 0x1000.</p>}
                {!current && <p role="status" className="py-2 text-xs">Analyzing ARM64 instructions…</p>}
                {current?.error && <p role="alert" className="py-2 text-xs text-[var(--color-al-warn)]">{current.error}</p>}
                {report && <>
                    {report.warnings.length > 0 && <ul className="space-y-1 py-2 text-xs text-[var(--color-al-warn)]">
                        {report.warnings.map(warning => <li key={warning}>{warning}</li>)}
                    </ul>}
                    <div className="grid min-h-0 flex-1 grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
                        <div className="min-h-0 overflow-auto">
                            <table className="mono w-full whitespace-nowrap text-left text-xs">
                                <thead className="sticky top-0 bg-[var(--color-al-surface)]">
                                    <tr>{["Address", "Bytes", "Instruction"].map(heading =>
                                        <th key={heading} scope="col" className="px-2 py-2">{heading}</th>)}</tr>
                                </thead>
                                <tbody>
                                    {report.rows.map(row => (
                                        <tr key={row.address} className="border-b border-[var(--color-al-border)]">
                                            <td className="px-2 py-1">
                                                <button type="button" aria-pressed={activeAddress === row.address}
                                                        onClick={() => select({ request, address: row.address })}
                                                        className="text-[var(--color-al-accent)] hover:underline aria-pressed:font-bold">
                                                    {row.address}
                                                </button>
                                            </td>
                                            <td className="px-2 py-1 text-[var(--color-al-text-mute)]">{row.bytes}</td>
                                            <td className="px-2 py-1">{row.mnemonic} {row.operands}</td>
                                        </tr>
                                    ))}
                                </tbody>
                            </table>
                        </div>
                        <section aria-label="Integer IR" className="overflow-auto border-l border-[var(--color-al-border)] p-3 text-xs">
                            <h2 className="font-semibold">Integer IR</h2>
                            {active && <>
                                <p className="mono py-2 text-[var(--color-al-text-mute)]">
                                    {active.address} · file {active.file_offset}
                                </p>
                                {linkedTarget && <button type="button" onClick={() => select({ request, address: linkedTarget.address })}
                                    className="text-[var(--color-al-accent)] hover:underline">Select target {linkedTarget.address}</button>}
                                <pre className="mono select-text leading-relaxed">{active.effect}</pre>
                            </>}
                        </section>
                    </div>
                </>}
            </div>
        </main>
    )
}
