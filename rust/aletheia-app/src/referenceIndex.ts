import type { CallSite } from "./functionCatalog"

type ReferenceKind = "call" | "jump" | "data" | "exception"
type ObservedEdge = { source: number; target: number; kind: ReferenceKind; code_target: boolean }
export type IncomingReference = { source: number; context: number; kind: ReferenceKind }
type CodeEdge = Pick<ObservedEdge, "source" | "target" | "kind">
export type ReferenceVisit = { context: number; edges: CodeEdge[] }

const MAX_VISITS = 128
const MAX_EDGES = 16_384

/** Retain code navigation evidence from recent traversals of the pinned sample. */
export function recordReferenceVisit(previous: ReferenceVisit[], context: number, references: readonly ObservedEdge[]) {
    const edges: CodeEdge[] = []
    const seen = new Set<string>()
    for (const { source, target, kind, code_target } of references) {
        if (!code_target) continue
        const key = `${source}:${target}:${kind}`
        if (!seen.has(key)) {
            seen.add(key)
            edges.push({ source, target, kind })
            if (edges.length === MAX_EDGES) break
        }
    }
    const recent: ReferenceVisit[] = edges.length ? [{ context, edges }] : []
    let count = edges.length
    for (const visit of previous) {
        if (visit.context === context) continue
        count += visit.edges.length
        if (recent.length === MAX_VISITS || count > MAX_EDGES) break
        recent.push(visit)
    }
    return recent
}

export function incomingReferences(target: number, context: number, current: readonly ObservedEdge[],
    visits: readonly ReferenceVisit[], calls: readonly CallSite[]): IncomingReference[] {
    const incoming = new Map<string, IncomingReference>()
    const add = (source: number, context: number, kind: ReferenceKind) => {
        const key = `${source}:${kind}`
        if (!incoming.has(key)) incoming.set(key, { source, context, kind })
    }
    for (const edge of current) {
        if (edge.code_target && edge.target === target) add(edge.source, context, edge.kind)
    }
    for (const visit of visits) {
        if (visit.context === context) continue
        for (const edge of visit.edges) {
            if (edge.target === target) add(edge.source, visit.context, edge.kind)
        }
    }
    for (const site of calls) add(site.address, site.context, "call")
    return [...incoming.values()].sort((a, b) => a.source - b.source || a.kind.localeCompare(b.kind))
}
