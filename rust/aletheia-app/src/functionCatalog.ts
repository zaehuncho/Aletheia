import type { Span } from "./PeMetadata"

export type CallSite = { address: number; context: number }
export type CallReference = { site_rva: number; target_rva: number; context_rva: number }
export type PeFunctionSource = "entry" | "export" | "tls_callback" | "guard_cf" | "exception_range"
export type FunctionVisit = { rva: number; partial: boolean }
export type DemangledName = { scheme: "msvc" | "rust_v0" | "rust_legacy"; display: string }
export type PublicSymbol = { name: string; demangled?: DemangledName; record_offset: number; pdb_section: number; pdb_offset: number }
export type PublicFunction = { rva: number; file_offset: number; symbols: PublicSymbol[] }
export type PublicSymbols = {
    identity: { name: string; guid: string; age: number }
    pdb_sha256: string; pdb_linker_age: number; functions: PublicFunction[]; warnings: string[]
}
export type LibraryFunction = {
    name: string; demangled?: DemangledName; body: Span; body_sha256: string
    archive: { name: string; sha256: string }; archive_file_offset: number
    sources?: PeFunctionSource[]; call_site?: Span
}
export type LibraryFunctions = {
    toolset: string; sdk: string; tested_candidates: number; ambiguous_candidates: number
    omitted_matches: number; matches: LibraryFunction[]; warnings: string[]
}
export type FunctionCandidate = {
    address: number; references: CallSite[]; isEntry: boolean; unwindEnd?: number
    sources?: PeFunctionSource[]; visitPartial?: boolean
    publicPdb?: PublicFunction
    library?: LibraryFunction
}
type DiscoveryView = {
    function_entries?: number[]
    unwind_ranges?: { address: number; end: number }[]
    instructions: { address: number; is_call: boolean; is_direct_near_call?: boolean; target: number | null }[]
    context?: number
    saved_calls?: { site: CallSite; target: number }[]
    metadata?: { address: number; sources: PeFunctionSource[] }[]
    saved_visits?: { address: number; partial: boolean }[]
    diagnostics?: { complete: boolean }
    warnings?: string[]
}
type CollectedCandidate = Omit<FunctionCandidate, "references"> & { references: Map<number, CallSite> }

/** Keep discovered functions when navigation replaces the visible instruction window. */
export function mergeFunctionCandidates(
    previous: FunctionCandidate[] | null,
    view: DiscoveryView,
    entry: number | null,
): FunctionCandidate[] {
    const entries = view.function_entries ?? view.instructions
        .filter(i => i.is_call && i.target != null)
        .map(i => i.target as number)
    const candidates = new Map<number, CollectedCandidate>((previous ?? []).map(f => [f.address, {
        ...f, references: new Map(f.references.map(site => [site.address, site])),
    }]))
    const ensure = (address: number) => {
        const existing = candidates.get(address)
        if (existing) return existing
        const candidate: CollectedCandidate = {
            address, references: new Map<number, CallSite>(), isEntry: address === entry,
        }
        candidates.set(address, candidate)
        return candidate
    }
    const savedCalls = view.saved_calls ?? []
    for (const address of [entry, ...entries, ...savedCalls.flatMap(call => [call.site.context, call.target])]) {
        if (address !== null) ensure(address)
    }
    for (const { address, end } of view.unwind_ranges ?? []) {
        const candidate = ensure(address)
        candidate.unwindEnd = Math.max(candidate.unwindEnd ?? end, end)
    }
    for (const { address, sources } of view.metadata ?? []) {
        const candidate = ensure(address)
        candidate.sources = Array.from(new Set([...(candidate.sources ?? []), ...sources]))
    }
    for (const { address, partial } of view.saved_visits ?? []) {
        ensure(address).visitPartial = partial
    }
    for (const { site, target } of savedCalls) {
        candidates.get(target)?.references.set(site.address, site)
    }
    const context = view.context
    if (context !== undefined && view.diagnostics && view.instructions.some(instruction => instruction.address === context)) {
        ensure(context).visitPartial = !view.diagnostics.complete || (view.warnings?.length ?? 0) !== 0
    }
    for (const instruction of view.instructions) {
        if (context !== undefined && instruction.is_call && instruction.is_direct_near_call !== false && instruction.target != null) {
            const references = candidates.get(instruction.target)?.references
            if (references && !references.has(instruction.address)) {
                references.set(instruction.address, { address: instruction.address, context })
            }
        }
    }
    return [...candidates.values()]
        .map(f => ({ ...f, references: [...f.references.values()].sort((a, b) => a.address - b.address) }))
        .sort((a, b) => a.address - b.address)
}

export function withPublicSymbols(candidates: FunctionCandidate[] | null, report: PublicSymbols | undefined, base: number) {
    if (!report?.functions.length) return candidates
    const merged = new Map((candidates ?? []).map(candidate => [candidate.address, candidate]))
    for (const publicPdb of report.functions) {
        const address = base + publicPdb.rva
        if (!Number.isSafeInteger(address)) continue
        const existing = merged.get(address)
        merged.set(address, { ...(existing ?? { address, references: [], isEntry: false }), publicPdb })
    }
    return Array.from(merged.values()).sort((a, b) => a.address - b.address)
}

export function withLibraryFunctions(candidates: FunctionCandidate[] | null, report: LibraryFunctions | undefined, base: number) {
    if (!report?.matches.length) return candidates
    const merged = new Map((candidates ?? []).map(candidate => [candidate.address, candidate]))
    for (const library of report.matches) {
        if (library.body.rva === undefined) continue
        const address = base + library.body.rva
        if (!Number.isSafeInteger(address)) continue
        const existing = merged.get(address)
        merged.set(address, { ...(existing ?? { address, references: [], isEntry: false, sources: library.sources }), library })
    }
    return Array.from(merged.values()).sort((a, b) => a.address - b.address)
}

export function projectFunctionVisits(functions: FunctionCandidate[] | null, imageBase: number) {
    const maxVisits = 4096
    const visits: FunctionVisit[] = []
    let omitted = 0
    for (const fn of functions ?? []) {
        if (fn.visitPartial === undefined) continue
        if (visits.length === maxVisits) omitted++
        else visits.push({ rva: fn.address - imageBase, partial: fn.visitPartial })
    }
    return { visits, omitted }
}

export function projectCallReferences(functions: FunctionCandidate[] | null, imageBase: number) {
    // Keep the project file bounded without blocking saves of analyst names.
    const maxReferences = 8192
    const references: CallReference[] = []
    let omitted = 0
    for (const fn of functions ?? []) {
        for (const site of fn.references) {
            if (references.length === maxReferences) {
                omitted++
            } else {
                references.push({ site_rva: site.address - imageBase, target_rva: fn.address - imageBase,
                    context_rva: site.context - imageBase })
            }
        }
    }
    return { references, omitted }
}
