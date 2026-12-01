import type { PeMetadataReport } from "./PeMetadata"
import type { CapaReport, PeTriageReport, YaraReport } from "./PeTriage"

export type RunEvent =
    | { kind: "Alloc"; addr: number; size: number; protect: number }
    | { kind: "ProtectFlipToX"; addr: number; size: number; old_protect: number; new_protect: number; dumped: string }
    | { kind: "ThreadFromNonImage"; start: number }
    | { kind: "Wrote"; page: number }

export type BehaviorEvidence = {
    sessionId: string
    main_base: number
    oep: number | null
    detected: boolean
    gave_up: boolean
    exit_code: number | null
    events: RunEvent[]
}

type Sample = { sessionId: string; name: string; sha256: string; size: number }
export type TriageEvidence = { triage: PeTriageReport; yara?: YaraReport; capa?: CapaReport }

const encoder = new TextEncoder()
const noteRecordBudget = 160 * 1024
const hexAddress = (value: number | null) => value !== null && Number.isSafeInteger(value) && value >= 0
    ? `0x${value.toString(16)}` : null

function stixId(type: string, bytes: Uint8Array, version: 4 | 5) {
    bytes[6] = (bytes[6] & 0x0f) | (version << 4)
    bytes[8] = (bytes[8] & 0x3f) | 0x80
    const hex = Array.from(bytes, byte => byte.toString(16).padStart(2, "0")).join("")
    return `${type}--${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`
}

const randomId = (type: string) => stixId(type, crypto.getRandomValues(new Uint8Array(16)), 4)

async function fileId(name: string, hashes: { "SHA-256": string }) {
    if (!crypto.subtle) return randomId("file")
    const namespace = Uint8Array.of(0x00, 0xab, 0xed, 0xb4, 0xaa, 0x42, 0x46, 0x6c,
        0x9c, 0x01, 0xfe, 0xd2, 0x33, 0x15, 0xa9, 0xb7)
    // STIX File ID properties in RFC 8785 key order. Only these two are set.
    const identity = encoder.encode(JSON.stringify({ hashes, name }))
    const input = new Uint8Array(namespace.length + identity.length)
    input.set(namespace)
    input.set(identity, namespace.length)
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-1", input))
    return stixId("file", digest.subarray(0, 16), 5)
}

function behaviorRecord(event: RunEvent, index: number) {
    switch (event.kind) {
        case "Alloc": return { index, kind: event.kind, va: hexAddress(event.addr), size: event.size, protect: event.protect }
        case "ProtectFlipToX": return { index, kind: event.kind, va: hexAddress(event.addr), size: event.size,
            old_protect: event.old_protect, new_protect: event.new_protect }
        case "ThreadFromNonImage": return { index, kind: event.kind, start_va: hexAddress(event.start) }
        case "Wrote": return { index, kind: event.kind, page_va: hexAddress(event.page) }
    }
}

function notePayload<T>(kind: string, records: T[], coverage: object, project: (record: T, index: number) => unknown) {
    let available = noteRecordBudget
    const included: unknown[] = []
    for (const [index, record] of records.entries()) {
        const row = project(record, index)
        const bytes = encoder.encode(JSON.stringify(row)).length + 1
        if (bytes > available) break
        included.push(row)
        available -= bytes
    }
    return JSON.stringify({ schema: "aletheia-evidence", schema_version: 1, kind, coverage,
        reported: included.length, omitted_by_export: records.length - included.length, records: included })
}

export async function buildStixBundle(sample: Sample, metadata: PeMetadataReport,
    { triage, yara, capa }: TriageEvidence, candidateBehavior?: BehaviorEvidence) {
    const behavior = candidateBehavior?.sessionId === sample.sessionId ? candidateBehavior : undefined
    const now = new Date().toISOString()
    const hashes = { "SHA-256": sample.sha256 }
    const file = { type: "file", spec_version: "2.1", id: await fileId(sample.name, hashes),
        name: sample.name, size: sample.size, hashes }
    const note = <T>(kind: string, records: T[], coverage: object, project: (record: T, index: number) => unknown = record => record) => ({
        type: "note", spec_version: "2.1", id: randomId("note"), created: now, modified: now,
        abstract: `Aletheia ${kind} evidence`, content: notePayload(kind, records, coverage, project), object_refs: [file.id],
    })
    const fingerprint = metadata.import_fingerprint
    const modules = fingerprint?.modules ?? []
    const regular = modules.flatMap(module => [
        { kind: "library", library: module.library, descriptor: module.descriptor, source: module.name, entry_count: module.entry_count },
        ...(module.entries ?? []).map(entry => ({ kind: "symbol", library: module.library, ...entry })),
    ])
    const delayed = (metadata.delay_imports ?? []).flatMap(module => [
        { kind: "library", library: module.library, descriptor: module.descriptor, source: module.library_name,
            entry_count: module.entries.length },
        ...module.entries.map(entry => ({ kind: "symbol", library: module.library, ...entry })),
    ])
    const objects = [file,
        note("strings", triage.strings, { reference_scan: triage.reference_scan, warnings: triage.warnings }),
        note("regular_imports", regular, { directory: metadata.directories.find(item => item.index === 1),
            indexed_symbol_count: fingerprint?.entry_count, evidence_symbol_count: regular.length - modules.length,
            warnings: metadata.warnings.filter(warning => /import/i.test(warning)) }),
        note("delay_imports", delayed, { directory: metadata.directories.find(item => item.index === 13),
            warnings: metadata.warnings.filter(warning => /delay import/i.test(warning)) }),
        note("built_in_signatures", triage.signatures, { reference_scan: triage.reference_scan, warnings: triage.warnings }),
        note("yara_x", yara?.rules ?? [], yara ? { available: true, rule_source_sha256: yara.rule_source_sha256,
            matching_rule_count: yara.matching_rule_count, reference_scan: yara.reference_scan, warnings: yara.warnings } : { available: false }),
        note("capa", capa?.matches ?? [], capa ? { available: true, ...capa.coverage, warnings: capa.warnings } : { available: false }),
        note("behavior", behavior?.events ?? [], behavior ? { available: true, source: "desktop_unpack_result",
            address_space: "runtime_va", main_base: hexAddress(behavior.main_base), oep: hexAddress(behavior.oep),
            detected: behavior.detected, gave_up: behavior.gave_up, exit_code: behavior.exit_code } : { available: false }, behaviorRecord),
    ]
    return { type: "bundle", id: randomId("bundle"), objects }
}
