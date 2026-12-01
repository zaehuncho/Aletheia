import type { ProjectSide } from "./projectMatching"

export type FunctionFingerprint = {
    rva: number; ir_sha256: string; cfg_sha256: string
    ir_features: string[]; cfg_features: string[]
    operations: number; blocks: number; edges: number
}

export type FingerprintIndex = {
    schema_version: number; fingerprints: FunctionFingerprint[]
    skipped: { rva: number; reason: string }[]; omitted_by_limit: number
}

type Overlap = { shared: number; total: number }
type Similarity = {
    base: FunctionFingerprint; comparison: FunctionFingerprint; score: number
    ir: Overlap; cfg: Overlap; exactIr: boolean; exactCfg: boolean
}

export const fingerprintScanLimit = 64
export const maxIndexedProjects = 8
export const maxIndexedFunctionsPerProject = 512
const scoreFloor = 0.80
const leadRequired = 0.05

export type FingerprintSource = Pick<ProjectSide, "path" | "sessionId">
export type FingerprintLoader = (side: FingerprintSource, rvas: number[], signal: AbortSignal) => Promise<FingerprintIndex>
export type IndexedProject = Pick<ProjectSide, "projectPath" | "path" | "sha256"> & {
    imageBase: number; names: ReadonlyMap<number, string>; candidateCount: number; index: FingerprintIndex; warnings: string[]
}

export function indexedProjectKey(path: string) {
    return path.replaceAll("\\", "/").replace(/^\/\/\?\//, "").toLowerCase()
}

function overlap(left: string[], right: string[]): Overlap {
    let i = 0, j = 0, shared = 0
    while (i < left.length && j < right.length) {
        if (left[i] === right[j]) { shared++; i++; j++ }
        else if (left[i] < right[j]) i++
        else j++
    }
    return { shared, total: left.length + right.length - shared }
}

function ratio(value: Overlap) {
    return value.total === 0 ? 0 : value.shared / value.total
}

function fingerprintSimilarity(base: FunctionFingerprint, comparison: FunctionFingerprint): Similarity | null {
    if (base.operations < 2 || comparison.operations < 2) return null
    const ir = overlap(base.ir_features, comparison.ir_features)
    const cfg = overlap(base.cfg_features, comparison.cfg_features)
    const exactIr = base.ir_sha256 === comparison.ir_sha256
    const exactCfg = base.cfg_sha256 === comparison.cfg_sha256
    // Reserve a perfect score for equal full fingerprints, including order.
    const score = exactIr && exactCfg ? 1 : Math.min(0.99, 0.7 * ratio(ir) + 0.3 * ratio(cfg))
    return { base, comparison, score, ir, cfg, exactIr, exactCfg }
}

type Best = { top: Similarity; runnerUp: number }
function recordBest(index: Map<number, Best>, rva: number, candidate: Similarity) {
    const previous = index.get(rva)
    if (!previous || candidate.score > previous.top.score) {
        index.set(rva, { top: candidate, runnerUp: previous?.top.score ?? 0 })
    } else {
        previous.runnerUp = Math.max(previous.runnerUp, candidate.score)
    }
}

export function similarFunctions(base: FingerprintIndex, comparison: FingerprintIndex): Similarity[] {
    if (base.schema_version !== 1 || comparison.schema_version !== 1) return []
    const byBase = new Map<number, Best>(), byComparison = new Map<number, Best>()
    for (const left of base.fingerprints) {
        for (const right of comparison.fingerprints) {
            const result = fingerprintSimilarity(left, right)
            if (!result) continue
            recordBest(byBase, left.rva, result)
            recordBest(byComparison, right.rva, result)
        }
    }
    const matches: Similarity[] = []
    for (const left of byBase.values()) {
        const pair = left.top
        const right = byComparison.get(pair.comparison.rva)
        if (pair.score >= scoreFloor && right?.top === pair
            && pair.score - left.runnerUp >= leadRequired && pair.score - right.runnerUp >= leadRequired) matches.push(pair)
    }
    return matches.sort((a, b) => b.score - a.score || a.base.rva - b.base.rva)
}
export async function indexSavedProject(side: ProjectSide, imageBase: number, load: FingerprintLoader,
                                       signal: AbortSignal, warnings: string[] = []): Promise<IndexedProject> {
    signal.throwIfAborted()
    const rvas = [...new Set(side.candidates.map(candidate => candidate.rva))].sort((a, b) => a - b)
    const selected = rvas.slice(0, maxIndexedFunctionsPerProject)
    const index: FingerprintIndex = { schema_version: 1, fingerprints: [], skipped: [], omitted_by_limit: rvas.length - selected.length }
    for (let offset = 0; offset < selected.length; offset += fingerprintScanLimit) {
        signal.throwIfAborted()
        const batch = await load(side, selected.slice(offset, offset + fingerprintScanLimit), signal)
        signal.throwIfAborted()
        if (batch.schema_version !== index.schema_version) throw new Error("The function fingerprint schema is unsupported.")
        index.fingerprints.push(...batch.fingerprints)
        index.skipped.push(...batch.skipped)
        index.omitted_by_limit += batch.omitted_by_limit
    }
    const names = new Map(side.candidates.flatMap(({ rva, name }) => name ? [[rva, name]] : []))
    return { projectPath: side.projectPath, path: side.path, sha256: side.sha256, imageBase, names, candidateCount: rvas.length, index, warnings }
}

export function findFunctionOccurrences(query: FunctionFingerprint, index: FingerprintIndex) {
    if (index.schema_version !== 1) return []
    const scores = index.fingerprints.flatMap(candidate => fingerprintSimilarity(query, candidate) ?? [])
        .sort((a, b) => b.score - a.score || a.comparison.rva - b.comparison.rva)
    const maySuggestName = (scores[0]?.score ?? 0) - (scores[1]?.score ?? 0) >= leadRequired
    return scores.filter(item => item.score >= scoreFloor).map((item, i) => ({ ...item, maySuggestName: i === 0 && maySuggestName }))
}
