import assert from "node:assert/strict"
import test from "node:test"
import { buildStixBundle } from "../src/evidenceExport.ts"

const sample = { sessionId: "snapshot-1", name: "fixture.dll", sha256: "a".repeat(64), size: 0x1000 }
const span = { file_offset: 0x408, rva: 0x1008, size: 9 }
const scan = { candidate_roots: 1, admitted_roots: 1, decoded_instructions: 6 }
const finding = { span, reference_count: 0 }
const metadata = { directories: [], warnings: [], import_fingerprint: { entry_count: 1, modules: [{
    library: "kernel32.dll", descriptor: span, name: span, entry_count: 1,
    entries: [{ lookup: span, slot_rva: 0x2018, symbol: { kind: "ordinal", ordinal: 9 } }],
}] }, delay_imports: [{ library: "fixture.dll", library_name: span, descriptor: span,
    entries: [{ lookup: span, symbol: { kind: "name", text: "Fixture", hint: 0, source: span } }] }] }
const reports = { triage: { warnings: [], reference_scan: scan,
    strings: [{ ...finding, encoding: "ascii", text: "fixture string" }],
    signatures: [{ ...finding, id: "fixture:sig", label: "Fixture", kind: "bytes", function_rva: 0x1008 }],
}, yara: { rule_source_sha256: "b".repeat(64), matching_rule_count: 2, reference_scan: scan, warnings: [], rules: [
    { identifier: "fixture_pattern", tags: [], pattern_match_count: 1, matches: [{ pattern: "$x", span, function_rva: 0x1008 }] },
    { identifier: "fixture_condition", tags: [], pattern_match_count: 0, matches: [] },
] }, capa: { coverage: { static_matches: 1 }, warnings: [], matches: [{ rule: "fixture capability", attack: ["T1204"],
    function: { kind: "absolute", rva: 0x1008, file_offset: 0x408 },
    evidence: [{ feature: "mnemonic", value: "test", location: { kind: "absolute", rva: 0x1008, file_offset: 0x408 } }],
}] } }

function readNotes(bundle) {
    const [file, ...notes] = JSON.parse(JSON.stringify(bundle)).objects
    return { file, payloads: Object.fromEntries(notes.map(note => {
        assert.deepEqual(note.object_refs, [file.id])
        assert.equal(note.spec_version, "2.1")
        const payload = JSON.parse(note.content)
        assert.equal(payload.schema_version, 1)
        return [payload.kind, payload]
    })) }
}

test("STIX references the pinned sample and retains exact observation provenance", async () => {
    const run = { sessionId: sample.sessionId, main_base: 0x180000000, oep: 0x180001008,
        events: [{ kind: "ProtectFlipToX", addr: 0x120000, size: 4096, old_protect: 4, new_protect: 32, dumped: "C:\\private" }] }
    const bundle = await buildStixBundle(sample, metadata, reports, run)
    const { file, payloads } = readNotes(bundle)
    assert.equal(bundle.type, "bundle")
    assert.equal(file.hashes["SHA-256"], sample.sha256)
    assert.equal(file.size, sample.size)
    assert.equal(new Set([bundle.id, ...bundle.objects.map(object => object.id)]).size, 9)
    assert.deepEqual(payloads.strings.records[0].span, span)
    assert.deepEqual(payloads.regular_imports.records[1].lookup, span)
    assert.equal(payloads.regular_imports.records[1].slot_rva, 0x2018)
    assert.deepEqual(payloads.delay_imports.records[1].symbol.source, span)
    assert.deepEqual(payloads.built_in_signatures.records[0].span, span)
    assert.deepEqual(payloads.yara_x.records[0].matches[0].span, span)
    assert.equal(payloads.yara_x.records[1].pattern_match_count, 0)
    assert.equal(payloads.capa.records[0].evidence[0].location.file_offset, 0x408)
    assert.equal(payloads.behavior.records[0].va, "0x120000")
    assert.equal(payloads.behavior.records[0].index, 0)
    assert.equal(payloads.behavior.coverage.main_base, "0x180000000")
    assert.equal(JSON.stringify(bundle).includes("private"), false)

    const subsequent = readNotes(await buildStixBundle(sample, metadata, reports, { ...run, sessionId: "old" }))
    assert.equal(subsequent.file.id, file.id)
    assert.match(file.id, /^file--[a-f0-9]{8}-[a-f0-9]{4}-5[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)
    const stale = subsequent.payloads.behavior
    assert.equal(stale.coverage.available, false)
    assert.deepEqual(stale.records, [])
})

test("STIX caps complete rows per note and reports the number omitted", async () => {
    const strings = Array.from({ length: 8000 }, (_, index) => ({ ...finding, text: `名前 ${index} `.repeat(20) }))
    const bundle = await buildStixBundle(sample, metadata, { triage: { ...reports.triage, strings } })
    const { payloads } = readNotes(bundle)
    assert.ok(payloads.strings.omitted_by_export > 0)
    assert.equal(payloads.strings.reported, payloads.strings.records.length)
    assert.equal(payloads.strings.reported + payloads.strings.omitted_by_export, strings.length)
    assert.deepEqual(payloads.regular_imports.records[1].lookup, span)
    assert.equal(payloads.yara_x.coverage.available, false)
    assert.equal(payloads.capa.coverage.available, false)
})
