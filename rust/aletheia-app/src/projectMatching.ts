import type { PeMetadataReport } from "./PeMetadata"

export type ProjectCandidate = { address: number; rva: number; name?: string; exports: string[] }
export type ProjectSide = {
    projectPath: string; path: string; sessionId: string; sha256: string
    machine: number; candidates: ProjectCandidate[]
}
export type ProjectMatch = {
    base: ProjectCandidate; comparison: ProjectCandidate
    evidence: { kind: "snapshot" | "name" | "export"; label: string }[]
}

export function projectCandidates(imageBase: number, knownAddresses: Iterable<number>, names: ReadonlyMap<number, string>,
                                  exports?: PeMetadataReport["exports"]): ProjectCandidate[] {
    const byAddress = new Map<number, ProjectCandidate>()
    const ensure = (address: number) => {
        const rva = address - imageBase
        if (!Number.isSafeInteger(address) || !Number.isInteger(rva) || rva <= 0 || rva > 0xffffffff) return
        let item = byAddress.get(address)
        if (!item) {
            item = { address, rva, name: names.get(address), exports: [] }
            byAddress.set(address, item)
        }
        return item
    }
    for (const address of knownAddresses) ensure(address)
    for (const address of names.keys()) ensure(address)
    for (const entry of exports?.entries ?? []) {
        if (entry.kind !== "code" || entry.target?.rva !== entry.target_rva) continue
        const candidate = ensure(imageBase + entry.target_rva)
        if (candidate) for (const name of entry.names) candidate.exports.push(name.text)
    }
    for (const item of byAddress.values()) item.exports = [...new Set(item.exports)].sort()
    return [...byAddress.values()].sort((a, b) => a.address - b.address)
}

function identityIndex(candidates: ProjectCandidate[]) {
    const byKey = new Map<string, ProjectCandidate | null>()
    for (const item of candidates) {
        const keys = item.exports.map(name => `export:${name}`)
        if (item.name) keys.push(`name:${item.name}`)
        for (const key of keys) {
            byKey.set(key, byKey.has(key) ? null : item)
        }
    }
    return byKey
}

export function matchProjects(base: ProjectSide, comparison: ProjectSide) {
    const pairs: ProjectMatch[] = []
    if (base.sha256 === comparison.sha256) {
        const byRva = new Map(comparison.candidates.map(candidate => [candidate.rva, candidate]))
        for (const candidate of base.candidates) {
            const other = byRva.get(candidate.rva)
            if (other) pairs.push({ base: candidate, comparison: other, evidence: [{ kind: "snapshot", label: "Same SHA-256 and RVA" }] })
        }
    } else {
        const rightIdentities = identityIndex(comparison.candidates)
        const leftChoices = new Map<number, Map<number, ProjectMatch>>()
        const rightChoices = new Map<number, Set<number>>()
        for (const [key, left] of identityIndex(base.candidates)) {
            const right = rightIdentities.get(key)
            if (!left || !right) continue
            const possibles = leftChoices.get(left.address) ?? new Map<number, ProjectMatch>()
            const pair = possibles.get(right.address) ?? { base: left, comparison: right, evidence: [] }
            pair.evidence.push({ kind: key.startsWith("name:") ? "name" : "export", label: key.slice(key.indexOf(":") + 1) })
            possibles.set(right.address, pair)
            leftChoices.set(left.address, possibles)
            const origins = rightChoices.get(right.address) ?? new Set()
            origins.add(left.address)
            rightChoices.set(right.address, origins)
        }
        for (const choices of leftChoices.values()) {
            if (choices.size !== 1) continue
            for (const [address, pair] of choices) {
                if (rightChoices.get(address)?.size === 1) pairs.push(pair)
            }
        }
    }
    pairs.sort((left, right) => left.base.address - right.base.address)
    const matchedLeft = new Set(pairs.map(pair => pair.base.address))
    const matchedRight = new Set(pairs.map(pair => pair.comparison.address))
    return { pairs, unmatchedBase: base.candidates.filter(candidate => !matchedLeft.has(candidate.address)),
        unmatchedComparison: comparison.candidates.filter(candidate => !matchedRight.has(candidate.address)) }
}
