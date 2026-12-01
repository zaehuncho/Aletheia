import { useEffect, useMemo, useRef, useState } from "react"
import { findFunctionOccurrences, indexedProjectKey, maxIndexedProjects } from "./functionSimilarity"
import type { FingerprintLoader, FingerprintSource, FunctionFingerprint, IndexedProject } from "./functionSimilarity"

const action = "text-[var(--color-al-accent)] hover:underline disabled:opacity-50"
const muted = "text-[var(--color-al-text-mute)]"
const hex = (value: number) => `0x${value.toString(16)}`
const basename = (path: string) => path.split(/[\\/]/).pop() ?? path

type QueryState = { fingerprint: FunctionFingerprint } | { error: string }
export type OccurrenceQuery = FingerprintSource & { address: number; rva: number; projectPath: string | null }

export function ProjectOccurrences({ query, functionName, canName, projects, load, loadProject, onIndex, onRemove, onAcceptName, onOpen, onClose }: {
    query: OccurrenceQuery; functionName?: string; canName: boolean; projects: IndexedProject[]; load: FingerprintLoader
    loadProject: (query: OccurrenceQuery, signal: AbortSignal, path?: string) => Promise<IndexedProject | undefined>
    onIndex: (project: IndexedProject) => void; onRemove: (path: string) => void; onAcceptName: (name: string) => void
    onOpen: (project: IndexedProject, rva: number) => void; onClose: () => void
}) {
    const [queryState, setQueryState] = useState<QueryState | null>(null)
    const [adding, setAdding] = useState(false)
    const [addError, setAddError] = useState<string>()
    const addition = useRef<AbortController | null>(null)
    const { path, sessionId, rva } = query
    useEffect(() => {
        const controller = new AbortController()
        const run = async () => {
            try {
                const index = await load({ path, sessionId }, [rva], controller.signal)
                if (controller.signal.aborted) return
                if (index.schema_version !== 1) throw new Error("The function fingerprint schema is unsupported.")
                const fingerprint = index.fingerprints.find(item => item.rva === rva)
                setQueryState(fingerprint && fingerprint.operations >= 2 ? { fingerprint } : {
                    error: `No usable fingerprint for ${hex(rva)}${index.skipped[0] ? ` (${index.skipped[0].reason.replaceAll("_", " ")})` : ""}.`,
                })
            } catch (error) {
                if (!controller.signal.aborted) setQueryState({ error: String(error) })
            }
        }
        void run()
        return () => { controller.abort(); addition.current?.abort() }
    }, [load, path, sessionId, rva])

    const currentProject = query.projectPath ? indexedProjectKey(query.projectPath) : null
    const results = useMemo(() => projects.map(project => {
        const self = indexedProjectKey(project.projectPath) === currentProject
        return { project, self, matches: !self && queryState && "fingerprint" in queryState
            ? findFunctionOccurrences(queryState.fingerprint, project.index) : [] }
    }), [projects, queryState, currentProject])

    const add = async (existingPath?: string) => {
        if (addition.current || (!existingPath && projects.length >= maxIndexedProjects)) return
        const controller = new AbortController()
        addition.current = controller
        setAdding(true)
        setAddError(undefined)
        try {
            const indexed = await loadProject(query, controller.signal, existingPath)
            if (indexed && !controller.signal.aborted) onIndex(indexed)
        } catch (error) {
            if (!controller.signal.aborted) setAddError(String(error))
        } finally {
            if (addition.current === controller) {
                addition.current = null
                if (!controller.signal.aborted) setAdding(false)
            }
        }
    }

    return <section aria-label="Find function in saved projects" className="flex min-h-0 flex-1 flex-col text-xs">
        <div className="shrink-0 space-y-2 border-b border-[var(--color-al-border)] px-3 py-2">
            <div className="flex flex-wrap items-center gap-3">
                <h2 className="font-semibold">Find function in saved projects</h2>
                <button type="button" className={action} onClick={onClose}>Return to active analysis</button>
            </div>
            <p><code>{[functionName, hex(query.address)].filter(Boolean).join(" · ")}</code></p>
            <button type="button" className={action} disabled={adding || !queryState || projects.length >= maxIndexedProjects}
                onClick={() => void add()}>Add saved project…</button>
            <span className={`ml-3 ${muted}`}>{projects.length} of {maxIndexedProjects} projects indexed for this session</span>
            {!queryState && <p role="status" className={muted}>Fingerprinting the selected function…</p>}
            {adding && <p role="status" className={muted}>Opening and indexing saved project…</p>}
            {queryState && "error" in queryState && <p role="alert">{queryState.error}</p>}
            {addError && <p role="alert">{addError}</p>}
        </div>
        <div className="min-h-0 flex-1 overflow-auto">
            {results.map(({ project, self, matches }) => <article key={project.projectPath} className="space-y-2 border-b border-[var(--color-al-border)] px-3 py-3">
                <div className="flex flex-wrap items-center gap-3">
                    <h3 className="font-semibold" title={project.projectPath}>{basename(project.projectPath)}</h3>
                    <button type="button" className={action} disabled={adding || !queryState} onClick={() => void add(project.projectPath)}>Refresh index</button>
                    <button type="button" className={action} disabled={adding} onClick={() => onRemove(project.projectPath)}>Remove project</button>
                </div>
                <p className={`break-all mono ${muted}`} title={project.path}>{basename(project.path)} · SHA-256 {project.sha256}</p>
                <p className={muted}>Indexed {project.index.fingerprints.length} of {project.candidateCount} discovered candidates
                    {project.index.skipped.length > 0 && ` · ${project.index.skipped.length} unsupported or incomplete`}
                    {project.index.omitted_by_limit > 0 && ` · ${project.index.omitted_by_limit} omitted by limits`}</p>
                {project.warnings.length > 0 && <details><summary>Candidate discovery warnings</summary>
                    <ul>{project.warnings.map((warning, i) => <li key={i}>{warning}</li>)}</ul>
                </details>}
                {self ? <p className={muted}>This is the active project.</p>
                    : queryState && "fingerprint" in queryState && matches.length === 0 && <p className={muted}>No occurrences met the similarity threshold.</p>}
                {matches.length > 0 && <details open={matches.length <= 5}>
                    <summary>{matches.length} {matches.length === 1 ? "occurrence" : "occurrences"}</summary>
                    <ul className="max-h-64 space-y-2 overflow-auto pt-2">{matches.map(match => {
                        const name = project.names.get(match.comparison.rva)
                        return <li key={match.comparison.rva}>
                            <div className="flex flex-wrap items-center gap-3">
                                <strong>{Math.round(match.score * 100)}% similar</strong>
                                <code>{[name, hex(project.imageBase + match.comparison.rva)].filter(Boolean).join(" · ")}</code>
                                <button type="button" className={action} disabled={adding}
                                    onClick={() => onOpen(project, match.comparison.rva)}>Open project at function</button>
                                {name && canName && match.maySuggestName && <button type="button" className={action}
                                    onClick={() => onAcceptName(name)}>Apply name {name} to active function</button>}
                            </div>
                            <p className={muted}>IR {match.ir.shared}/{match.ir.total} shared features{match.exactIr && " · equal normalized IR"}
                                {" · "}CFG {match.cfg.shared}/{match.cfg.total} shared features{match.exactCfg && " · equal normalized CFG"}</p>
                        </li>
                    })}</ul>
                </details>}
            </article>)}
        </div>
    </section>
}
