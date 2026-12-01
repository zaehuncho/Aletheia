import { useState } from "react"
import { usePinnedBytes } from "./usePinnedBytes"
import type { Span } from "./PeMetadata"
import { parseUnsignedAddress, rvaForFileOffset } from "./peAddress"
import type { PeAddressMap } from "./peAddress"

const PAGE_BYTES = 128
const ROW_BYTES = 16
const link = "text-[var(--color-al-accent)] hover:underline disabled:opacity-40 disabled:no-underline"
const muted = "text-[var(--color-al-text-mute)]"
const hex = (value: number) => `0x${value.toString(16)}`

export function HexView({ path, sessionId, map, selection, onSelect, onAssembly, onString }: {
    path: string; sessionId: string; map: PeAddressMap; selection: Span
    onSelect: (offset: number) => void; onAssembly?: () => void; onString: (offset: number) => void
}) {
    const anchor = selection.file_offset
    const [manual, setManual] = useState<{ anchor: number; offset: number } | null>(null)
    const [draft, setDraft] = useState<{ anchor: number; text: string } | null>(null)
    const [error, setError] = useState("")
    const offset = manual?.anchor === anchor ? manual.offset : Math.floor(anchor / PAGE_BYTES) * PAGE_BYTES
    const count = Math.min(PAGE_BYTES, map.fileBytes - offset)
    const { current, retry } = usePinnedBytes(path, sessionId, offset, count, "hex")
    const rva = rvaForFileOffset(map, anchor)
    const pick = (at: number) => {
        setError("")
        setDraft(null)
        setManual({ anchor: at, offset })
        onSelect(at)
    }

    return <section aria-label="Hex view" className="space-y-2 p-2 text-xs">
        <form className="flex flex-wrap items-center gap-2" onSubmit={event => {
            event.preventDefault()
            const target = parseUnsignedAddress(draft?.anchor === anchor ? draft.text : hex(anchor))
            if (target === undefined || target >= map.fileBytes) {
                setError("Enter a file offset within the pinned sample.")
                return
            }
            setManual(null)
            setError("")
            setDraft(null)
            onSelect(target)
        }}>
            <label className="flex items-center gap-2">File offset
                <input aria-label="Hex file offset" className="w-24 border border-[var(--color-al-border)] bg-[var(--color-al-bg)] px-1 mono"
                       value={draft?.anchor === anchor ? draft.text : hex(anchor)}
                       onChange={event => { setDraft({ anchor, text: event.target.value }); setError("") }} />
            </label>
            <button type="submit" className={link}>Go</button>
            <button type="button" className={link} disabled={offset === 0}
                    onClick={() => setManual({ anchor, offset: offset - PAGE_BYTES })}>Previous bytes</button>
            <button type="button" className={link} disabled={offset + count === map.fileBytes}
                    onClick={() => setManual({ anchor, offset: offset + PAGE_BYTES })}>Next bytes</button>
        </form>
        {error && <p role="alert">{error}</p>}
        <div className={`flex flex-wrap items-center gap-x-3 gap-y-1 ${muted}`}>
            <span className="mono">{hex(offset)}–{hex(offset + count - 1)} · {map.fileBytes.toLocaleString()} file bytes</span>
            <span className="mono">{rva === undefined ? "Selected offset has no unique RVA" : `Selected RVA ${hex(rva)}`}</span>
            {onAssembly && <button type="button" className={link} onClick={onAssembly}>Open in assembly</button>}
            <button type="button" className={link} onClick={() => onString(anchor)}>Find string at offset</button>
        </div>
        {!current && <p role="status" className={muted}>Reading pinned bytes…</p>}
        {current?.error && <div className="space-y-1"><p role="alert">{current.error}</p>
            <button type="button" className={link} onClick={retry}>Retry</button></div>}
        {current?.value && <div className="overflow-auto"><div className="inline-block mono text-[11px] selectable-text">
            {Array.from({ length: Math.ceil(current.value.length / ROW_BYTES) }, (_, row) => {
                const start = row * ROW_BYTES
                const values = current.value.slice(start, start + ROW_BYTES)
                return <div key={row} className="flex items-center gap-2 py-0.5">
                    <span className={`w-[5.5rem] shrink-0 ${muted}`}>{(offset + start).toString(16).padStart(8, "0")}</span>
                    <div className="grid w-80 grid-cols-16">
                        {values.map((byte, index) => {
                            const at = offset + start + index
                            const selected = at >= anchor && at < anchor + selection.size
                            return <button type="button" key={at} aria-label={`Select byte at file offset ${hex(at)}`}
                                           aria-current={at === anchor || undefined} onClick={() => pick(at)}
                                           className={`rounded text-center hover:underline ${selected ? "bg-[var(--color-al-accent)] text-[var(--color-al-bg)]" : ""}`}>
                                {byte.toString(16).padStart(2, "0")}
                            </button>
                        })}
                    </div>
                    <span className={`whitespace-pre ${muted}`}>{values.map(byte => byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".").join("")}</span>
                </div>
            })}
        </div></div>}
    </section>
}
