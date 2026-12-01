import type { FunctionCandidate } from "./functionCatalog"
import { fileOffsetForRva, parseUnsignedAddress, rawSection } from "./peAddress.ts"
import type { PeAddressMap } from "./peAddress"

export type Location = { kind: "code"; entry: number; instruction?: number } | { kind: "hex"; offset: number }
export type Bookmark = { kind: "code"; entry_rva: number; instruction_rva?: number } | { kind: "hex"; file_offset: number }
export const maxBookmarks = 128
export type NavigationHistory = { entries: Location[]; index: number }
export const emptyNavigationHistory: NavigationHistory = { entries: [], index: -1 }
const historyLimit = 128

export function sameLocation(a: Location | undefined, b: Location) {
    if (a?.kind === "hex" && b.kind === "hex") return a.offset === b.offset
    return a?.kind === "code" && b.kind === "code" && a.entry === b.entry
        && (a.instruction ?? a.entry) === (b.instruction ?? b.entry)
}

export function recordLocation(history: NavigationHistory, initial: Location | undefined, target: Location): NavigationHistory {
    const current = history.entries[history.index] ?? initial
    if (sameLocation(current, target)) return history
    const prefix = history.index < 0 ? (initial ? [initial] : []) : history.entries.slice(0, history.index + 1)
    const entries = [...prefix, target].slice(-historyLimit)
    return { entries, index: entries.length - 1 }
}

export function locationLabel(location: Location) {
    const address = location.kind === "hex" ? location.offset : location.instruction ?? location.entry
    return `${location.kind === "hex" ? "File " : ""}0x${address.toString(16)}`
}

export function bookmarkKey(bookmark: Bookmark) {
    return bookmark.kind === "hex" ? `hex:${bookmark.file_offset}`
        : `code:${bookmark.entry_rva}:${bookmark.instruction_rva ?? bookmark.entry_rva}`
}

export function bookmarkLocation(bookmark: Bookmark, base: number): Location {
    return bookmark.kind === "hex" ? { kind: "hex", offset: bookmark.file_offset }
        : { kind: "code", entry: base + bookmark.entry_rva,
            instruction: bookmark.instruction_rva === undefined ? undefined : base + bookmark.instruction_rva }
}

export function bookmarkForLocation(location: Location, map: PeAddressMap, base: number): Bookmark | undefined {
    if (location.kind === "hex") {
        return Number.isSafeInteger(location.offset) && location.offset >= 0 && location.offset < map.fileBytes
            ? { kind: "hex", file_offset: location.offset } : undefined
    }
    const entry = location.entry - base
    const instruction = (location.instruction ?? location.entry) - base
    if (!executableRva(map, entry) || (entry !== instruction && !executableRva(map, instruction))) return undefined
    return entry === instruction ? { kind: "code", entry_rva: entry }
        : { kind: "code", entry_rva: entry, instruction_rva: instruction }
}

function executableRva(map: PeAddressMap, rva: number) {
    const offset = fileOffsetForRva(map, rva)
    return offset !== undefined && rawSection(map, offset)?.executable === true
}

type ResolveResult = { locations: Location[]; error?: never } | { locations?: never; error: string }
type NavigationContext = {
    base: number; map?: PeAddressMap; candidates: FunctionCandidate[] | null
    names: ReadonlyMap<number, string>; selected: number | null; instructions: ReadonlySet<number>
    peCode: boolean
}

export function resolveLocation(input: string, { base, map, candidates, names, selected, instructions, peCode }: NavigationContext): ResolveResult {
    const text = input.trim()
    if (!text) return { error: "Enter an address or function name." }
    const prefix = /^(va:|rva:|file:)/i.exec(text)?.[0]
    const numeric = prefix ? text.slice(prefix.length) : text
    const value = parseUnsignedAddress(numeric)
    if (prefix || value !== undefined || /^(?:0x[0-9a-f]*|[0-9]+)$/i.test(text)) {
        if (value === undefined) return { error: "Enter a decimal or 0x-prefixed address within the supported integer range." }
        if (prefix?.toLowerCase() === "file:") {
            return map && value < map.fileBytes ? { locations: [{ kind: "hex", offset: value }] }
                : { error: "The file offset is outside the pinned PE." }
        }
        const rvaInput = prefix?.toLowerCase() === "rva:"
        if (rvaInput && !map) return { error: "RVA navigation requires an original PE." }
        const address = rvaInput ? base + value : value
        if (Number.isSafeInteger(address)) {
            if (selected !== null && instructions.has(address)) {
                return { locations: [{ kind: "code", entry: selected, instruction: address }] }
            }
            const offset = map ? fileOffsetForRva(map, address - base) : undefined
            if (map && offset !== undefined) {
                return { locations: [peCode && rawSection(map, offset)?.executable
                    ? { kind: "code", entry: address } : { kind: "hex", offset }] }
            }
            if (!map && candidates?.some(candidate => candidate.address === address)) {
                return { locations: [{ kind: "code", entry: address }] }
            }
        }
        return { error: "The address has no unambiguous mapping in this sample." }
    }

    const locations: Location[] = []
    for (const candidate of candidates ?? []) {
        const { address, publicPdb, library } = candidate
        const fallback = `func_${(address - base).toString(16)}`
        if (text === names.get(address) || text === fallback || text === library?.name || text === library?.demangled?.display
            || publicPdb?.symbols.some(symbol => text === symbol.name || text === symbol.demangled?.display)) {
            locations.push({ kind: "code", entry: address })
        }
    }
    return locations.length ? { locations } : { error: "No discovered function matches that name." }
}
