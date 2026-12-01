import { useEffect, useId, useMemo, useState } from "react"
import type { FormEvent } from "react"
import { compareFunctions, MAX_COMPARISON_LINES, parseFunctionAddress } from "./comparisonRows"
import type { ComparisonFunction, ComparisonInstruction, ComparisonLine } from "./comparisonRows"

export type ComparisonInput = {
    path: string; sessionId: string; sha256: string; address: number
    projectName?: string
    candidates?: { address: number; name?: string }[]
}
export type LoadFunction = (path: string, sessionId: string, address: number, signal: AbortSignal) => Promise<ComparisonFunction>
type Side = "Original" | "Recovered"
type Pair = { original: number; recovered: number }
type Outcome = { pair: Pair; original: ComparisonFunction; recovered: ComparisonFunction }
    | { pair: Pair; error: string }

const hex = (address: number) => `0x${address.toString(16)}`
const maxAddressSuggestions = 512

async function loadSide(side: string, load: LoadFunction, path: string, sessionId: string, address: number, signal: AbortSignal) {
    try {
        return await load(path, sessionId, address, signal)
    } catch (error) {
        throw new Error(`${side} function at ${hex(address)}: ${String(error)}`)
    }
}

export function FunctionComparison({ original, recovered, load, onBack, projectMode = false }: {
    original: ComparisonInput; recovered: ComparisonInput; load: LoadFunction; onBack: () => void
    projectMode?: boolean
}) {
    const [pair, setPair] = useState<Pair>(() => ({ original: original.address, recovered: recovered.address }))
    const [originalDraft, setOriginalDraft] = useState(() => hex(original.address))
    const [recoveredDraft, setRecoveredDraft] = useState(() => hex(recovered.address))
    const [invalid, setInvalid] = useState<string | null>(null)
    const [outcome, setOutcome] = useState<Outcome | null>(null)
    const [evidence, setEvidence] = useState<{ pair: Pair; side: Side; instruction: ComparisonInstruction } | null>(null)
    const originalPath = original.path, originalSession = original.sessionId
    const recoveredPath = recovered.path, recoveredSession = recovered.sessionId
    const leftLabel = projectMode ? "Base" : "Original"
    const rightLabel = projectMode ? "Comparison" : "Recovered"

    useEffect(() => {
        const controller = new AbortController()
        const signal = controller.signal
        void (async () => {
            try {
                const left = await loadSide(leftLabel, load, originalPath, originalSession, pair.original, signal)
                if (signal.aborted) return
                const right = await loadSide(rightLabel, load, recoveredPath, recoveredSession, pair.recovered, signal)
                if (!signal.aborted) setOutcome({ pair, original: left, recovered: right })
            } catch (error) {
                if (!signal.aborted) setOutcome({ pair, error: error instanceof Error ? error.message : String(error) })
            }
        })()
        return () => controller.abort()
    }, [load, originalPath, originalSession, recoveredPath, recoveredSession, pair, leftLabel, rightLabel])

    const result = outcome?.pair === pair && "original" in outcome ? outcome : null
    const diff = useMemo(() => result ? compareFunctions(result.original, result.recovered) : null, [result])
    const detail = result && evidence?.pair === pair ? evidence : null
    const error = outcome?.pair === pair && "error" in outcome ? outcome.error : null
    function submit(event: FormEvent<HTMLFormElement>) {
        event.preventDefault()
        const left = parseFunctionAddress(originalDraft), right = parseFunctionAddress(recoveredDraft)
        if (left === null || right === null) {
            setInvalid("Enter a valid hexadecimal virtual address for each function.")
            return
        }
        setInvalid(null)
        setPair({ original: left, recovered: right })
    }

    return <section aria-label={projectMode ? "Saved project function comparison" : "Original and recovered function comparison"}
                    className="flex min-h-0 flex-1 flex-col text-xs">
        <form onSubmit={submit} className="flex flex-wrap items-end gap-x-4 gap-y-2 border-b border-[var(--color-al-border)] px-3 py-2">
            <AddressField side={leftLabel} input={original} value={originalDraft} onChange={setOriginalDraft} />
            <AddressField side={rightLabel} input={recovered} value={recoveredDraft} onChange={setRecoveredDraft} />
            <button type="submit" className="rounded border border-[var(--color-al-accent)] px-2 py-1 text-[var(--color-al-accent)] hover:underline">Compare</button>
            <button type="button" onClick={onBack} className="px-2 py-1 text-[var(--color-al-accent)] hover:underline">
                {projectMode ? "Back to function matches" : "Back to recovered assembly"}
            </button>
            {invalid && <p role="alert" className="w-full text-[var(--color-al-warn)]">{invalid}</p>}
        </form>
        {error && <p role="alert" className="p-3 text-[var(--color-al-warn)]">{error}</p>}
        {!diff && !error && <p role="status" className="p-3 text-[var(--color-al-text-mute)]">Comparing the selected functions…</p>}
        {result && diff && <>
            <div className="flex min-h-0 flex-1 flex-col">
                <div className="grid grid-cols-2 border-b border-[var(--color-al-border)] bg-[var(--color-al-surface)]">
                    <SourceHeading side={leftLabel} input={original} address={pair.original} />
                    <SourceHeading side={rightLabel} input={recovered} address={pair.recovered} />
                </div>
                <div aria-label="Pseudocode differences" className="min-h-0 flex-1 overflow-auto mono">
                    {diff.rows.map((row, index) => <div key={index} className="grid grid-cols-2">
                        <CodeLine side={leftLabel} original line={row.original} changed={!row.equal}
                            active={detail?.side === "Original" ? detail.instruction.address : undefined}
                            onSelect={instruction => setEvidence({ pair, side: "Original", instruction })} />
                        <CodeLine side={rightLabel} line={row.recovered} changed={!row.equal}
                            active={detail?.side === "Recovered" ? detail.instruction.address : undefined}
                            onSelect={instruction => setEvidence({ pair, side: "Recovered", instruction })} />
                    </div>)}
                </div>
                {projectMode && !diff.truncated && !diff.rows.some(row => !row.equal) &&
                    <p role="status" className="px-3 py-1 text-[var(--color-al-text-mute)]">Rendered pseudocode is identical.</p>}
                {diff.truncated && <p role="status" className="px-3 py-1 text-[var(--color-al-warn)]">Comparison is limited to the first {MAX_COMPARISON_LINES} lines on each side.</p>}
                {[{ side: leftLabel, warnings: result.original.warnings }, { side: rightLabel, warnings: result.recovered.warnings }]
                    .filter(item => item.warnings.length > 0).map(({ side, warnings }) =>
                        <details key={side} className="max-h-28 overflow-auto border-t border-[var(--color-al-border)] px-3 py-1 text-[var(--color-al-warn)]">
                            <summary>{side} analysis warnings ({warnings.length})</summary>
                            <ul className="my-1 list-disc pl-4">{warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
                        </details>)}
            </div>
            {detail && <div role="region" aria-label="Instruction evidence" className="flex flex-wrap gap-x-3 gap-y-1 border-t border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-3 py-2 mono">
                <strong>{`${detail.side === "Original" ? leftLabel : rightLabel} instruction`}</strong>
                <span>{hex(detail.instruction.address)}</span>
                <code aria-label="Instruction bytes" className="text-[var(--color-al-accent)]">{detail.instruction.bytes}</code>
                <code>{detail.instruction.mnemonic} {detail.instruction.op_str}</code>
            </div>}
        </>}
    </section>
}

function AddressField({ side, input, value, onChange }: {
    side: string; input: ComparisonInput; value: string; onChange: (text: string) => void
}) {
    const options = useId()
    return <label className="grid gap-0.5">
        <span>{side} function VA</span>
        <input value={value} onChange={event => onChange(event.target.value)} list={options} spellCheck={false} maxLength={24}
            className="w-44 rounded border border-[var(--color-al-border)] bg-[var(--color-al-bg)] px-2 py-1 mono" />
        <datalist id={options}>
            {input.candidates?.slice(0, maxAddressSuggestions).map(({ address, name }) =>
                <option key={address} value={hex(address)} label={name} />)}
        </datalist>
    </label>
}

function SourceHeading({ side, input, address }: { side: string; input: ComparisonInput; address: number }) {
    const file = input.path.split(/[\\/]/).pop() || input.path
    return <div className="min-w-0 border-r border-[var(--color-al-border)] px-3 py-2">
        <div className="truncate" title={input.path}><strong>{side}</strong> {input.projectName ?? file} <span className="mono">{hex(address)}</span></div>
        <div title={input.sha256} className="truncate mono text-[var(--color-al-text-mute)]">SHA-256 {input.sha256}</div>
    </div>
}

function CodeLine({ side, original, line, changed, active, onSelect }: {
    side: string; original?: boolean; line?: ComparisonLine; changed: boolean; active?: number; onSelect: (instruction: ComparisonInstruction) => void
}) {
    const color = changed && line ? original ? "bg-red-500/10" : "bg-emerald-500/10" : ""
    const instruction = line?.instruction
    return <div className={`flex min-w-0 gap-2 border-r border-[var(--color-al-border)] px-2 leading-5 ${color}`}>
        <span className="w-3 shrink-0 text-[var(--color-al-text-mute)]" aria-label={changed && line ? original ? "Removed" : "Added" : undefined}>
            {changed && line ? original ? "−" : "+" : ""}
        </span>
        <span className="w-9 shrink-0 text-right text-[var(--color-al-text-mute)]">
            {instruction ? <button type="button" aria-pressed={active === instruction.address}
                onClick={() => onSelect(instruction)} aria-label={`${side} line ${line.line}, show instruction at ${hex(instruction.address)}`}
                className="text-[var(--color-al-accent)] hover:underline">{line.line}</button>
                : <span title={line?.address === undefined ? undefined : `Source at ${hex(line.address)} lacks a decoded instruction in this view.`}>{line?.line}</span>}
        </span>
        <code className="min-w-0 whitespace-pre-wrap [overflow-wrap:anywhere]">{line?.text}</code>
    </div>
}
