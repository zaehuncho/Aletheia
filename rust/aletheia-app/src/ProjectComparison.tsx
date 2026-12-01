import { useEffect, useMemo, useState } from "react"
import { FunctionComparison } from "./FunctionComparison"
import type { LoadFunction } from "./FunctionComparison"
import { matchProjects } from "./projectMatching"
import type { ProjectCandidate, ProjectSide } from "./projectMatching"
import { fingerprintScanLimit, similarFunctions } from "./functionSimilarity"
import type { FingerprintIndex, FingerprintLoader } from "./functionSimilarity"

type Group = "matched" | "base" | "comparison" | "similar"
type Pair = { base: number; comparison: number }
type Scan = { attempt: number } & ({ base: FingerprintIndex; comparison: FingerprintIndex } | { error: string })
const pageSize = 80
const action = "text-[var(--color-al-accent)] hover:underline disabled:opacity-50"
const muted = "text-[var(--color-al-text-mute)]"
const hex = (value: number) => `0x${value.toString(16)}`
const name = (path: string) => path.split(/[\\/]/).pop() ?? path
const candidateName = (item: ProjectCandidate) => item.name || item.exports[0]
const candidateText = (item: ProjectCandidate) => [candidateName(item), hex(item.address)].filter(Boolean).join(" · ")

export function ProjectComparison({ base, comparison, warnings, load, loadFingerprints, activeNames, onAcceptName, onClose }: {
    base: ProjectSide; comparison: ProjectSide; warnings: string[]; load: LoadFunction; onClose: () => void
    loadFingerprints: FingerprintLoader; activeNames: ReadonlyMap<number, string>
    onAcceptName: (address: number, name: string) => void
}) {
    const index = useMemo(() => matchProjects(base, comparison), [base, comparison])
    const [group, setGroup] = useState<Group>("matched")
    const [query, setQuery] = useState("")
    const [page, setPage] = useState(0)
    const [pair, setPair] = useState<Pair | null>(null)
    const [attempt, setAttempt] = useState(0)
    const [scan, setScan] = useState<Scan | null>(null)
    const supportsSimilarity = base.machine === 0x8664 && comparison.machine === 0x8664
    const current = scan?.attempt === attempt ? scan : null
    const candidateMaps = useMemo(() => ({
        base: new Map(index.unmatchedBase.map(item => [item.rva, item])),
        comparison: new Map(index.unmatchedComparison.map(item => [item.rva, item])),
    }), [index])
    const similar = useMemo(() => current && "base" in current ? similarFunctions(current.base, current.comparison) : [], [current])
    useEffect(() => {
        if (attempt === 0 || !supportsSimilarity || !index.unmatchedBase.length || !index.unmatchedComparison.length) return
        const controller = new AbortController()
        const run = async () => {
            try {
                const baseIndex = await loadFingerprints(base, index.unmatchedBase.slice(0, fingerprintScanLimit).map(item => item.rva), controller.signal)
                if (controller.signal.aborted) return
                const comparisonIndex = await loadFingerprints(comparison,
                    index.unmatchedComparison.slice(0, fingerprintScanLimit).map(item => item.rva), controller.signal)
                if (controller.signal.aborted) return
                if (baseIndex.schema_version !== 1 || comparisonIndex.schema_version !== 1) {
                    throw new Error("The function fingerprint schema is unsupported.")
                }
                setScan({ attempt, base: baseIndex, comparison: comparisonIndex })
            } catch (error) {
                if (!controller.signal.aborted) setScan({ attempt, error: String(error) })
            }
        }
        void run()
        return () => controller.abort()
    }, [attempt, base, comparison, index, loadFingerprints, supportsSimilarity])

    const needle = query.trim().toLowerCase()
    const contains = (item: ProjectCandidate) => [item.name, ...item.exports, hex(item.address), hex(item.rva)]
        .some(value => value?.toLowerCase().includes(needle))
    const paired = group === "matched" ? index.pairs.filter(item => !needle || contains(item.base) || contains(item.comparison)) : []
    const unpaired = group === "matched" || group === "similar" ? [] : (group === "base" ? index.unmatchedBase : index.unmatchedComparison)
        .filter(item => !needle || contains(item))
    const total = group === "matched" ? paired.length : unpaired.length
    const start = page * pageSize
    const firstBase = base.candidates[0]?.address
    const firstComparison = comparison.candidates[0]?.address
    const openPair = (left?: number, right?: number) => {
        if (left !== undefined && right !== undefined) setPair({ base: left, comparison: right })
    }
    const input = (side: ProjectSide, address: number) => ({
        path: side.path, sha256: side.sha256, sessionId: side.sessionId, address, projectName: name(side.projectPath),
        candidates: side.candidates.map(item => ({ address: item.address, name: candidateName(item) })),
    })

    return <section aria-label="Project comparison" className="flex min-h-0 flex-1 flex-col text-xs">
        <div className="shrink-0 space-y-2 border-b border-[var(--color-al-border)] px-3 py-2">
            <div className="flex flex-wrap items-center gap-3">
                <h2 className="font-semibold">Compare projects</h2>
                <button type="button" className={action} onClick={onClose}>Return to active project</button>
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
                {[{ title: "Base", side: base }, { title: "Comparison", side: comparison }].map(({ title, side }) =>
                    <div className="min-w-0" key={title}>
                        <p className="truncate" title={side.projectPath}><strong>{title}</strong> {name(side.projectPath)}</p>
                        <p className={`truncate mono ${muted}`} title={side.path}>{name(side.path)} · SHA-256 {side.sha256}</p>
                    </div>)}
            </div>
            {warnings.length > 0 && <details className="text-[var(--color-al-warn)]">
                <summary>Matching warnings ({warnings.length})</summary>
                <ul className="max-h-28 overflow-auto">{warnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul>
            </details>}
        </div>
        {pair ? <FunctionComparison projectMode original={input(base, pair.base)} recovered={input(comparison, pair.comparison)}
                        load={load} onBack={() => setPair(null)} />
            : <>
                <div className="flex flex-wrap items-center gap-3 border-b border-[var(--color-al-border)] px-3 py-2">
                    {([
                        ["matched", "Matched", index.pairs.length],
                        ["base", "Unmatched in base", index.unmatchedBase.length],
                        ["comparison", "Unmatched in comparison", index.unmatchedComparison.length],
                    ] as const).map(([id, label, count]) => <button type="button" key={id} aria-pressed={group === id}
                        onClick={() => { setGroup(id); setPage(0) }} className={group === id ? action : muted}>
                        {label} ({count.toLocaleString()})
                    </button>)}
                    {supportsSimilarity && <button type="button" aria-pressed={group === "similar"} className={group === "similar" ? action : muted}
                        onClick={() => { setGroup("similar"); if (attempt === 0) setAttempt(1) }}>
                        {attempt ? "Similar functions" : "Find similar functions"}
                    </button>}
                    {group !== "similar" && <input aria-label="Filter comparison candidates" placeholder="Filter by name or address…" value={query}
                        onChange={event => { setQuery(event.target.value); setPage(0) }}
                        className="min-w-36 rounded border border-[var(--color-al-border)] bg-[var(--color-al-bg)] px-2 py-1" />}
                    <button type="button" className={action} disabled={firstBase === undefined || firstComparison === undefined}
                        onClick={() => openPair(firstBase, firstComparison)}>Compare addresses</button>
                </div>
                {group === "similar" ? <div className="min-h-0 flex-1 overflow-auto">
                    {!index.unmatchedBase.length || !index.unmatchedComparison.length
                        ? <p className={`p-3 ${muted}`}>Each project needs an unmatched function to compare fingerprints.</p>
                        : !current ? <p role="status" className={`p-3 ${muted}`}>Indexing unmatched functions from both snapshots…</p>
                        : "error" in current ? <div className="p-3">
                            <p role="alert">{current.error}</p>
                            <button type="button" className={action} onClick={() => setAttempt(value => value + 1)}>Retry</button>
                        </div> : <>
                            <div className={`space-y-1 p-3 ${muted}`}>
                                <p>Indexed {current.base.fingerprints.length} of {index.unmatchedBase.length.toLocaleString()} base candidates
                                    {" · "}{current.comparison.fingerprints.length} of {index.unmatchedComparison.length.toLocaleString()} comparison candidates</p>
                                {[{ label: "Base", report: current.base }, { label: "Comparison", report: current.comparison }].map(({ label, report }) =>
                                    report.skipped.length > 0 && <details key={label}>
                                        <summary>{label} skipped {report.skipped.length} function{report.skipped.length === 1 ? "" : "s"}</summary>
                                        <ul>{report.skipped.map(item => <li className="mono" key={item.rva}>
                                            RVA {hex(item.rva)} · {item.reason.replaceAll("_", " ")}
                                        </li>)}</ul>
                                    </details>)}
                                {Math.max(index.unmatchedBase.length, index.unmatchedComparison.length) > fingerprintScanLimit &&
                                    <p>The scan considered the first {fingerprintScanLimit} unmatched candidates per project in RVA order.</p>}
                                {similar.length === 0 && <p>No unambiguous suggestions met the similarity threshold.</p>}
                            </div>
                            <ul className="divide-y divide-[var(--color-al-border)]">
                                {similar.map(match => {
                                    const left = candidateMaps.base.get(match.base.rva)
                                    const right = candidateMaps.comparison.get(match.comparison.rva)
                                    if (!left || !right) return null
                                    const proposed = right.name
                                    return <li key={left.rva} className="flex flex-wrap items-center gap-x-5 gap-y-1 px-3 py-2">
                                        <span className="font-semibold">{Math.round(match.score * 100)}% similar</span>
                                        <span className="mono">{candidateText(left)} → {candidateText(right)}</span>
                                        <button type="button" className={action} onClick={() => openPair(left.address, right.address)}>Compare functions</button>
                                        {proposed && !activeNames.has(left.address) &&
                                            <button type="button" className={action} onClick={() => onAcceptName(left.address, proposed)}>
                                                Apply name <code>{proposed}</code> to base
                                            </button>}
                                        {proposed && activeNames.get(left.address) === proposed && <span role="status">Name applied to base</span>}
                                        <p className={`w-full ${muted}`}>
                                            IR {match.ir.shared}/{match.ir.total} shared features{match.exactIr ? " · equal normalized IR" : ""}
                                            {" · "}CFG {match.cfg.shared}/{match.cfg.total} shared features{match.exactCfg ? " · equal normalized CFG" : ""}
                                        </p>
                                    </li>
                                })}
                            </ul>
                        </>}
                </div> : <div className="min-h-0 flex-1 overflow-auto">
                    {total === 0 && <p className={`p-3 ${muted}`}>{needle ? "No functions match this filter."
                        : group === "matched" ? "No unambiguous function matches in the discovered catalogs." : "No unmatched functions in this catalog."}</p>}
                    <ul className="divide-y divide-[var(--color-al-border)]">
                        {paired.slice(start, start + pageSize).map(item => <li key={item.base.address}>
                            <button type="button" onClick={() => openPair(item.base.address, item.comparison.address)}
                                className="grid w-full gap-2 px-3 py-2 text-left hover:bg-[var(--color-al-surface-2)] sm:grid-cols-[1fr_1fr_1fr]">
                                <span className="break-words mono">{candidateText(item.base)}</span>
                                <span className="break-words mono">{candidateText(item.comparison)}</span>
                                <span className={`break-words ${muted}`}>{item.evidence.map(({ kind, label }) =>
                                    kind === "snapshot" ? label : kind === "name" ? `Saved name ${label}` : `PE export ${label}`).join(" · ")}</span>
                            </button>
                        </li>)}
                        {unpaired.slice(start, start + pageSize).map(item => <li key={item.address} className="px-3 py-2 mono">
                            {candidateText(item)}
                        </li>)}
                    </ul>
                </div>}
                {total > pageSize && <div className="flex gap-3 border-t border-[var(--color-al-border)] px-3 py-2">
                    <button type="button" className={action} disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</button>
                    <span className={muted}>{start + 1}–{Math.min(start + pageSize, total)} of {total.toLocaleString()}</span>
                    <button type="button" className={action} disabled={start + pageSize >= total} onClick={() => setPage(page + 1)}>Next</button>
                </div>}
            </>}
    </section>
}
