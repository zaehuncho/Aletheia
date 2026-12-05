import { Fragment, forwardRef, useCallback, useEffect, useMemo, useRef, useState } from "react"
import { Channel, invoke } from "@tauri-apps/api/core"
import { getCurrentWindow } from "@tauri-apps/api/window"
import { createRequestGate, runLatestRequest } from "./requestGate"
import { mergeFunctionCandidates, projectCallReferences, projectFunctionVisits, withLibraryFunctions, withPublicSymbols } from "./functionCatalog"
import type { CallReference, DemangledName, FunctionCandidate, FunctionVisit, LibraryFunction, LibraryFunctions, PeFunctionSource, PublicSymbols } from "./functionCatalog"
import { incomingReferences, recordReferenceVisit } from "./referenceIndex"
import type { IncomingReference, ReferenceVisit } from "./referenceIndex"
import { staticRequests, SupersededRequestError } from "./staticRequestScheduler"
import { annotateDeclaration, formatParameters, parseSignature } from "./signature"
import type { FunctionSignature, Signature } from "./signature"
import { FunctionComparison } from "./FunctionComparison"
import type { ComparisonInput } from "./FunctionComparison"
import type { ComparisonFunction } from "./comparisonRows"
import { ProjectComparison } from "./ProjectComparison"
import { ProjectOccurrences } from "./ProjectOccurrences"
import type { OccurrenceQuery } from "./ProjectOccurrences"
import { projectCandidates } from "./projectMatching"
import type { ProjectSide } from "./projectMatching"
import { indexedProjectKey, indexSavedProject, maxIndexedProjects } from "./functionSimilarity"
import type { FingerprintIndex, FingerprintSource, IndexedProject } from "./functionSimilarity"
import { BytePreview, PeMetadata } from "./PeMetadata"
import type { PeMetadataReport, Preview, Span } from "./PeMetadata"
import { PeTriage } from "./PeTriage"
import type { ImageStringsSection } from "./ImageStrings"
import { EngineReportSummary } from "./EngineReport"
import type { EngineSection } from "./EngineReport"
import type { CapaReport, PeTriageReport, YaraReport } from "./PeTriage"
import { buildStixBundle } from "./evidenceExport"
import type { BehaviorEvidence, RunEvent, TriageEvidence } from "./evidenceExport"
import { BackendAnnotations } from "./BackendAnnotations"
import type { AnnotationSelection, BackendAnnotationReport } from "./BackendAnnotations"
import { HexView } from "./HexView"
import { ControlFlowGraph } from "./ControlFlowGraph"
import { fileOffsetForRva, rawSection, rvaForFileOffset } from "./peAddress"
import type { PeAddressMap } from "./peAddress"
import { NavigationBar } from "./NavigationBar"
import { PortableImageView } from "./PortableImageView"
import type { PortableMetadata } from "./PortableImageView"
import { Arm64View } from "./Arm64View"
import type { Arm64Report } from "./Arm64View"
import { PdbTypes } from "./PdbTypes"
import type { PdbTypeReport, PinnedPdb } from "./PdbTypes"
import { bookmarkForLocation, bookmarkKey, bookmarkLocation, emptyNavigationHistory, maxBookmarks, recordLocation, resolveLocation } from "./navigation"
import type { Bookmark, Location as AnalystLocation } from "./navigation"

const portableFormatName = (format: PortableMetadata["format"]) =>
    ({ elf: "ELF", mach_o: "Mach-O", mach_o_universal: "Universal Mach-O" })[format]

async function invokeStatic<T>(command: string, input: Record<string, unknown>, signal: AbortSignal): Promise<T> {
    if (signal.aborted) throw new SupersededRequestError()
    let requestId: number | undefined
    let cancellationSent = false
    const cancelIfStarted = () => {
        if (requestId === undefined || !signal.aborted || cancellationSent) return
        cancellationSent = true
        void invoke("cancel_static", { requestId }).catch(() => {})
    }
    const onStarted = new Channel<number>(id => {
        requestId = id
        cancelIfStarted()
    })
    signal.addEventListener("abort", cancelIfStarted, { once: true })
    try {
        const result = await invoke<T>(command, { ...input, onStarted })
        if (!signal.aborted) return result
    } catch (error) {
        if (!signal.aborted) throw error
    } finally {
        onStarted.onmessage = () => {}
        signal.removeEventListener("abort", cancelIfStarted)
    }
    throw new SupersededRequestError()
}

function loadPeMetadata(path: string, sessionId: string, signal: AbortSignal) {
    return invokeStatic<PeMetadataReport>("pe_metadata_at", { path, sessionId }, signal)
}

function loadPeTriage(path: string, sessionId: string, signal: AbortSignal) {
    return invokeStatic<PeTriageReport>("pe_triage_at", { path, sessionId }, signal)
}

function loadImageStrings(path: string, sessionId: string, signal: AbortSignal) {
    return invokeStatic<ImageStringsSection>("image_strings_at", { path, sessionId }, signal)
}

function loadArm64(path: string, sessionId: string, address: string, signal: AbortSignal): Promise<Arm64Report> {
    return staticRequests.enqueue("arm64", queued => invokeStatic<Arm64Report>("arm64_at", { path, sessionId, address },
        AbortSignal.any([signal, queued])))
}

const pickFullPdb = () => invoke<string | null>("pick_input", { kind: "pdb" })

function loadPdbTypes(input: { path: string; sessionId: string; addr: number; pdbPath: string; pdbSha256?: string }, signal: AbortSignal) {
    return staticRequests.enqueue("pdbTypes", queued => invokeStatic<PdbTypeReport>("pdb_types_at", input, AbortSignal.any([signal, queued])))
}

async function loadYaraRules(path: string, sessionId: string, signal: AbortSignal) {
    const rulePath = await invoke<string | null>("pick_input", { kind: "yara_rules" })
    signal.throwIfAborted()
    if (!rulePath) return
    const report = await staticRequests.enqueue("rules", queued => invokeStatic<YaraReport>("yara_rules_at",
        { path, sessionId, rulePath }, AbortSignal.any([signal, queued])))
    return { name: basename(rulePath), report }
}

async function loadCapaReport(path: string, sessionId: string, signal: AbortSignal) {
    const reportPath = await invoke<string | null>("pick_input", { kind: "capa_report" })
    signal.throwIfAborted()
    if (!reportPath) return
    const report = await staticRequests.enqueue("rules", queued => invokeStatic<CapaReport>("capa_report_at",
        { path, sessionId, reportPath }, AbortSignal.any([signal, queued])))
    return { name: basename(reportPath), report }
}

// ==========================================================================
// Types (mirror aletheia-core serde shapes)
// ==========================================================================
type Section = {
    name: string; vaddr: number; vsize: number; raw_ptr: number; raw_size: number
    entropy: number; readable: boolean; writable: boolean; executable: boolean
}
type PeInfo = {
    ok: boolean; error: string | null; arch: string; is_dll: boolean; is_dotnet: boolean
    entry_rva: number; image_base: number; machine: number; n_sections: number
    size_of_headers?: number; size_of_image?: number
    sections: Section[]; entry_section: string | null
    import_dlls: string[]; import_func_count: number; overall_entropy: number
}
type Verdict = { packed: boolean; confidence: number; likely_packer: string | null; signals: string[] }
const recoveredImportStatus = {
    missing_slot_bytes: "Slot bytes missing", null: "Null pointer", outside_reported_modules: "Outside reported modules",
    export_evidence_unavailable: "Export evidence unavailable", no_exact_export: "No exact export at target",
    ambiguous_export: "Ambiguous export at target", exact_export: "Exact captured export",
}
type LibraryScan = { report?: LibraryFunctions; busy: boolean; run: () => void }
type RecoveredImport = {
    slot_va: number; status: keyof typeof recoveredImportStatus
    pointer_bytes?: number[]; observed_target?: string; module?: string; symbol?: string; export_address_entry?: string
    slot_source?: Span[]; export_entry_source?: Span[]; export_name_source?: Span[]
}
type RecoveredPreview = Preview & { owner: string }
type Recovered = {
    sha256: string; payload_bytes: number; payload_file_offset?: number; partial_mappings: boolean
    reconstructed_imports?: RecoveredImport[]
    manifest: {
        machine: "x86" | "x64"; entry_va: number
        mappings: { base_va: number; memory_size: number; readable: boolean; writable: boolean; executable: boolean;
            payload?: { offset: number; byte_len: number } }[]
        capture?: { parent_sha256?: string; event?: string; observed_entry_va?: number }
        imports: { coverage: "unavailable" | "partial" | "complete";
            entries: { slot_va: number; library: string; symbol: string; target_va?: number }[] }
    }
}
type Analysis = {
    yara_rules_available?: boolean
    pe: PeInfo; verdict: Verdict; session_id?: string; canonical_path?: string
    sample_sha256?: string
    sample_byte_count?: number
    recovered?: Recovered
    portable?: PortableMetadata
    fixture_vm?: { format_version: number; instruction_count: number; code_bytes: number }
    x64_function_table?: { ranges: { start_rva: number; end_rva: number }[]; warnings: string[] }
    function_catalog?: { candidates: { rva: number; sources: PeFunctionSource[] }[]; warnings: string[] }
}
type FunctionName = { rva: number; name: string }
type FunctionComment = { rva: number; text: string }
type RecoveredArtifact = { path: string; sha256: string }
type OpenedProject = {
    analysis: Analysis; function_names: FunctionName[]; function_comments?: FunctionComment[]; call_references?: CallReference[]
    function_signatures?: FunctionSignature[]; saved_sample_path?: string
    function_visits?: FunctionVisit[]
    recovered_artifacts?: RecoveredArtifact[]
    bookmarks?: Bookmark[]
}
type ProjectComparisonState = { base: ProjectSide; comparison: ProjectSide; warnings: string[] }
type AnnotationField = "name" | "comment"
type AnnotationExportFormat = "x64dbg" | "ida"
type AnnotationExportResult = { destination: string; names: number; comments: number; omitted_comments: number }
type Annotations = { names: FunctionName[]; comments: FunctionComment[]; signatures: FunctionSignature[]; bookmarks: Bookmark[] }
type ProjectState = {
    destination: string | null; savedSamplePath: string | null
    annotations: Annotations; saved: Annotations; undo: Annotations[]; redo: Annotations[]
    artifacts: RecoveredArtifact[]; savedArtifacts: RecoveredArtifact[]
}
const emptyAnnotations: Annotations = { names: [], comments: [], signatures: [], bookmarks: [] }
const emptyProject: ProjectState = { destination: null, savedSamplePath: null,
    annotations: emptyAnnotations, saved: emptyAnnotations, undo: [], redo: [], artifacts: [], savedArtifacts: [] }
const MAX_RECOVERED_ARTIFACTS = 16
const MAX_FUNCTION_COMMENTS = 256
const MAX_FUNCTION_NAMES = 4096
const MAX_COMMENT_BYTES = 1024
const MAX_ANNOTATION_HISTORY = 100
const MAX_FUNCTION_SIGNATURES = 256

function initialCatalog(a: Analysis, annotations: Pick<Annotations, "names" | "comments" | "signatures">,
                        opened: OpenedProject | null, previous: FunctionCandidate[] | null) {
    const base = a.pe.image_base
    const entry = a.fixture_vm ? 0 : a.recovered?.manifest.entry_va ?? (a.pe.entry_rva ? base + a.pe.entry_rva : null)
    const catalog = mergeFunctionCandidates(previous, {
        instructions: [],
        unwind_ranges: a.x64_function_table?.ranges.map(range => ({ address: base + range.start_rva, end: base + range.end_rva })),
        metadata: a.function_catalog?.candidates.map(candidate => ({ address: base + candidate.rva, sources: candidate.sources })),
        function_entries: [...annotations.names, ...annotations.comments, ...annotations.signatures].map(annotation => base + annotation.rva),
        saved_calls: opened?.call_references?.map(reference => ({
            site: { address: base + reference.site_rva, context: base + reference.context_rva },
            target: base + reference.target_rva,
        })),
        saved_visits: opened?.function_visits?.map(visit => ({ address: base + visit.rva, partial: visit.partial })),
    }, entry)
    return { entry, catalog }
}

function sameAnnotations(a: Annotations, b: Annotations) {
    return a === b || (a.names.length === b.names.length && a.comments.length === b.comments.length
        && a.signatures.length === b.signatures.length && a.bookmarks.length === b.bookmarks.length
        && a.names.every((name, i) => name.rva === b.names[i].rva && name.name === b.names[i].name)
        && a.comments.every((comment, i) => comment.rva === b.comments[i].rva && comment.text === b.comments[i].text)
        && a.bookmarks.every((bookmark, i) => bookmarkKey(bookmark) === bookmarkKey(b.bookmarks[i]))
        && a.signatures.every((signature, i) => signature === b.signatures[i] ||
            (signature.rva === b.signatures[i].rva && signature.return_type === b.signatures[i].return_type
                && formatParameters(signature) === formatParameters(b.signatures[i]))))
}

function replaceAnnotation<T extends { rva: number }>(entries: T[], rva: number, replacement: T | null): T[] {
    const next = entries.filter(entry => entry.rva !== rva)
    if (replacement) next.push(replacement)
    return next.sort((a, b) => a.rva - b.rva)
}

function recordAnnotationEdit(current: ProjectState, annotations: Annotations): ProjectState {
    if (sameAnnotations(current.annotations, annotations)) return current
    return { ...current, annotations, undo: [...current.undo, current.annotations].slice(-MAX_ANNOTATION_HISTORY), redo: [] }
}
type UnpackResult = { detected: boolean; oep: number | null; main_base: number; exit_code: number | null; gave_up: boolean; reason: string; events: RunEvent[];
    capture?: { id: string; entry_va: number; payload_bytes: number; partial: boolean }; capture_error?: string }
export type Instruction = {
    address: number; size: number; mnemonic: string; op_str: string; bytes: string
    target: number | null; is_call: boolean; is_ret: boolean; is_jmp: boolean; is_cond_jmp: boolean
    is_direct_near_call?: boolean
}
export type BasicBlock = { start: number; end: number; instructions: number[]; succs: number[] }
type Win32Prototype = {
    return_type: string
    parameters: { name: string; ty: string }[]
    calling_convention: string
    variadic: boolean
    method_token?: number
    metadata: { package: string; version: string } & (
        { winmd_sha256: string; module_mvid: string } | { header: string; header_sha256: string }
    )
}
type ReferenceDetail = { kind: "import"; library: string; symbol: string; prototype?: Win32Prototype; demangled?: DemangledName }
    | { kind: "recovered_import"; observation: RecoveredImport }
    | { kind: "string"; encoding: string; text: string }
    | { kind: "bytes"; bytes: number[] }
    | { kind: "switch_case"; index: number; entry_rva: number; bytes: number[];
        remap?: { slot: number; entry_rva: number; bytes: number[] };
        stack_state?: { load_va: number; rsp_displacement: number; capture_va: number } }
    | { kind: "indirect_target"; definitions: { va: number }[];
        pointer_slots: { rva: number; bytes: number[] }[] }
    | { kind: "exception_scope"; role: "filter" | "landing" | "cleanup";
        end_rva: number; record_rva: number; bytes: number[] }
    | { kind: "cpp_exception"; role: "catch" | "cleanup"; end_rva: number;
        state: number; state_record_rva: number; target_record_rva: number }
type CrossReference = {
    source: number; target: number; kind: "call" | "jump" | "data" | "exception"; code_target: boolean; detail?: ReferenceDetail
}
type DisasmView = {
    base_rva: number; entry_va?: number; instructions: Instruction[]; blocks: BasicBlock[]
    function_entries?: number[]; warnings?: string[]
    diagnostics?: { complete: boolean; stop_reason?: string | null }
    references?: CrossReference[]
}
type EngineInfo = {
    engine: string; version: string; target_arch: string; target_os: string
    capabilities?: { engines?: { id: string; workbench: boolean; availability: { status: string } }[] }
}
type Toast = { id: number; kind: "error" | "info" | "ok"; text: string }
const RECENT_KEY = "aletheia.recent"

function loadRecent(): string[] {
    try {
        const value = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]")
        return Array.isArray(value)
            ? value.filter((item): item is string => typeof item === "string").slice(0, 8)
            : []
    } catch {
        return []
    }
}

// ==========================================================================
// Small helpers
// ==========================================================================
const hex = (n: number) => "0x" + n.toString(16)
const addr = (n: number) => "0x" + n.toString(16).padStart(8, "0")
const pct = (n: number) => `${Math.round(n * 100)}%`
const basename = (p: string) => (p.split(/[\\/]/).pop() || p)
const displayLocalPath = (p: string) => p.replace(/^\\\\\?\\(?=[a-z]:\\)/i, "")
const flags = (s: Section) =>
    (s.readable ? "R" : "-") + (s.writable ? "W" : "-") + (s.executable ? "X" : "-")
const entropyClass = (e: number) =>
    e >= 7.2 ? "text-[var(--color-al-warn)]"
    : e >= 6.5 ? "text-[var(--color-al-text)]"
    : "text-[var(--color-al-text-mute)]"
const insnClass = (i: Instruction) =>
    i.is_ret ? "text-[var(--color-al-warn)]"
    : i.is_call ? "text-[var(--color-al-accent)]"
    : (i.is_jmp || i.is_cond_jmp) ? "text-[var(--color-al-accent-hi)]"
    : "text-[var(--color-al-text)]"

// ==========================================================================
// Icons (inline SVG -- one component keeps stroke width + colors consistent)
// ==========================================================================
type IconName =
    | "file" | "folder" | "analyze" | "close" | "minimize" | "maximize" | "restore"
    | "cpu" | "layers" | "target" | "package" | "warning" | "check" | "x"
    | "chevron-down" | "chevron-right" | "search" | "sparkle" | "external"
    | "github" | "info" | "lock" | "unlock" | "zap"

function Icon({ name, className = "w-4 h-4" }: { name: IconName; className?: string }) {
    const p = ICON_PATHS[name] ?? ICON_PATHS.file
    return (
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none"
             stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round"
             className={className} aria-hidden="true">
            <g dangerouslySetInnerHTML={{ __html: p }} />
        </svg>
    )
}
const ICON_PATHS: Record<IconName, string> = {
    file:        '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>',
    folder:      '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v9a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    analyze:     '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    close:       '<path d="M18 6 6 18M6 6l12 12"/>',
    minimize:    '<path d="M5 12h14"/>',
    maximize:    '<rect x="4" y="4" width="16" height="16" rx="1"/>',
    restore:     '<rect x="8" y="8" width="12" height="12" rx="1"/><path d="M16 8V4H4v12h4"/>',
    cpu:         '<rect x="4" y="4" width="16" height="16" rx="2"/><rect x="9" y="9" width="6" height="6"/><path d="M9 2v2M15 2v2M9 20v2M15 20v2M2 9h2M2 15h2M20 9h2M20 15h2"/>',
    layers:      '<path d="m12 2 10 5-10 5L2 7z"/><path d="m2 17 10 5 10-5"/><path d="m2 12 10 5 10-5"/>',
    target:      '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
    package:     '<path d="M16.5 9.4 7.5 4.2"/><path d="M21 16V8a2 2 0 0 0-1-1.7l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.7l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z"/><path d="M3.3 7 12 12l8.7-5"/><path d="M12 22V12"/>',
    warning:     '<path d="M10.3 3.6 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.6a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/>',
    check:       '<path d="m5 12 5 5L20 7"/>',
    x:           '<path d="M18 6 6 18M6 6l12 12"/>',
    "chevron-down":  '<path d="m6 9 6 6 6-6"/>',
    "chevron-right": '<path d="m9 6 6 6-6 6"/>',
    search:      '<circle cx="11" cy="11" r="7"/><path d="M21 21l-4.3-4.3"/>',
    sparkle:     '<path d="M12 3v4M12 17v4M3 12h4M17 12h4M5.6 5.6l2.8 2.8M15.6 15.6l2.8 2.8M5.6 18.4l2.8-2.8M15.6 8.4l2.8-2.8"/>',
    external:    '<path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
    github:      '<path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.9a3.4 3.4 0 0 0-.9-2.6c3-.3 6.1-1.5 6.1-6.6 0-1.3-.5-2.5-1.4-3.5.3-.9.3-1.9 0-2.9 0 0-1.1-.3-3.6 1.4a12.5 12.5 0 0 0-6.4 0C4.7 1.7 3.6 2 3.6 2c-.3 1-.3 2 0 2.9A5 5 0 0 0 2.2 8.4c0 5.1 3.1 6.3 6.1 6.6a3.4 3.4 0 0 0-1 2.6V22"/>',
    info:        '<circle cx="12" cy="12" r="9"/><path d="M12 8h.01M11 12h1v4h1"/>',
    lock:        '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 1 1 8 0v4"/>',
    unlock:      '<rect x="4" y="11" width="16" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0"/>',
    zap:         '<path d="M13 2 3 14h8l-1 8 10-12h-8z"/>',
}

// ==========================================================================
// Root App
// ==========================================================================
export default function App() {
    const [path, setPath] = useState<string>("")
    const [analysis, setAnalysis] = useState<Analysis | null>(null)
    const [loadedPath, setLoadedPath] = useState<string | null>(null)
    const [disasm, setDisasm] = useState<DisasmView | null>(null)
    const [referenceVisits, setReferenceVisits] = useState<ReferenceVisit[]>([])
    const [functions, setFunctions] = useState<FunctionCandidate[] | null>(null)
    const [functionBusy, setFunctionBusy] = useState(false)
    const [disasmError, setDisasmError] = useState<string | null>(null)
    const [analysisEpoch, setAnalysisEpoch] = useState(0)
    const [selectionEpoch, setSelectionEpoch] = useState(0)
    const [selectedFn, setSelectedFn] = useState<number | null>(null)
    const [focusedCallSite, setFocusedCallSite] = useState<number | null>(null)
    const [busy, setBusy] = useState(false)
    const [phase, setPhase] = useState<string>("")
    const [engine, setEngine] = useState<EngineInfo | null>(null)
    const [toasts, setToasts] = useState<Toast[]>([])
    const [recent, setRecent] = useState<string[]>(loadRecent)
    const [dropActive, setDropActive] = useState(false)
    const [project, setProject] = useState<ProjectState>(emptyProject)
    const [inspection, setInspection] = useState<Analysis | null>(null)
    const [projectComparison, setProjectComparison] = useState<ProjectComparisonState | null>(null)
    const [functionOccurrenceQuery, setFunctionOccurrenceQuery] = useState<OccurrenceQuery | null>(null)
    const [backendReview, setBackendReview] = useState<{ sessionId: string; filename: string; report: BackendAnnotationReport } | null>(null)
    const [backendBusy, setBackendBusy] = useState(false)
    const [indexedProjects, setIndexedProjects] = useState<IndexedProject[]>([])
    const [openingComparison, setOpeningComparison] = useState(false)
    const [openingArtifact, setOpeningArtifact] = useState(false)
    const [savingProject, setSavingProject] = useState(false)
    const [exportingAnnotations, setExportingAnnotations] = useState(false)
    const [pdbReport, setPdbReport] = useState<{ sampleHash: string; report: PublicSymbols } | null>(null)
    const [pdbBusy, setPdbBusy] = useState(false)
    const [libraryReport, setLibraryReport] = useState<{ sampleHash: string; report: LibraryFunctions } | null>(null)
    const [libraryBusy, setLibraryBusy] = useState(false)
    const savePending = useRef(false)
    const annotationDirty = useMemo(() => !sameAnnotations(project.annotations, project.saved), [project.annotations, project.saved])
    const artifactDirty = project.artifacts.length !== project.savedArtifacts.length
        || project.artifacts.some((item, index) => item !== project.savedArtifacts[index])
    const projectDirty = annotationDirty || artifactDirty
        || (project.savedSamplePath !== null && loadedPath !== project.savedSamplePath)
    const analystNames = useMemo(() => {
        const base = analysis?.pe.image_base ?? 0
        return new Map(project.annotations.names.map(({ rva, name }) => [base + rva, name]))
    }, [analysis?.pe.image_base, project.annotations.names])
    const publicSymbols = analysis?.sample_sha256 === pdbReport?.sampleHash ? pdbReport?.report : undefined
    const libraryFunctions = analysis?.sample_sha256 === libraryReport?.sampleHash ? libraryReport?.report : undefined
    const imageBase = analysis?.pe.image_base ?? 0
    const displayedFunctions = useMemo(() => {
        const known = new Set(functions?.map(item => item.address))
        const added = [...project.annotations.names, ...project.annotations.signatures]
            .map(item => imageBase + item.rva).filter(address => !known.has(address))
        const annotated = added.length ? mergeFunctionCandidates(functions, { function_entries: added, instructions: [] }, null) : functions
        return withLibraryFunctions(withPublicSymbols(annotated, publicSymbols, imageBase), libraryFunctions, imageBase)
    }, [functions, publicSymbols, libraryFunctions, imageBase, project.annotations.names, project.annotations.signatures])
    const functionNames = useMemo(() => {
        if (!publicSymbols?.functions.length && !libraryFunctions?.matches.length) return analystNames
        const names = new Map<number, string>()
        for (const match of libraryFunctions?.matches ?? []) {
            if (match.body.rva !== undefined && Number.isSafeInteger(imageBase + match.body.rva)) {
                names.set(imageBase + match.body.rva, match.demangled?.display ?? match.name)
            }
        }
        for (const { rva, symbols } of publicSymbols?.functions ?? []) {
            const address = imageBase + rva
            if (symbols.length === 1 && Number.isSafeInteger(address)) {
                names.set(address, symbols[0].demangled?.display ?? symbols[0].name)
            } else {
                names.delete(address)
            }
        }
        for (const [address, name] of analystNames) names.set(address, name)
        return names
    }, [analystNames, publicSymbols, libraryFunctions, imageBase])
    const functionComments = useMemo(() => {
        const base = analysis?.pe.image_base ?? 0
        return new Map(project.annotations.comments.map(({ rva, text }) => [base + rva, text]))
    }, [analysis?.pe.image_base, project.annotations.comments])
    const confirmDiscard = useCallback(() => !savePending.current
        && (!projectDirty || window.confirm("Discard unsaved Aletheia project changes?")), [projectDirty])
    const toastId = useRef(0)
    const analysisRequests = useMemo(() => createRequestGate(), [])
    const functionRequests = useMemo(() => createRequestGate(), [])
    const selectionRequests = useMemo(() => createRequestGate(), [])
    const comparisonRequests = useMemo(() => createRequestGate(), [])
    const pdbRequests = useMemo(() => createRequestGate(), [])
    const libraryRequests = useMemo(() => createRequestGate(), [])
    const backendRequests = useMemo(() => createRequestGate(), [])

    useEffect(() => () => {
        analysisRequests.invalidate(); functionRequests.invalidate(); selectionRequests.invalidate(); pdbRequests.invalidate()
        libraryRequests.invalidate(); comparisonRequests.invalidate(); backendRequests.invalidate()
        staticRequests.cancel()
    }, [analysisRequests, functionRequests, selectionRequests, pdbRequests, libraryRequests, comparisonRequests, backendRequests])

    // Engine info + recent files (per-viewer localStorage; not shared)
    useEffect(() => {
        invoke<EngineInfo>("engine_info").then(setEngine).catch(() => setEngine(null))
    }, [])

    const toast = useCallback((kind: Toast["kind"], text: string, ttl_ms = 4200) => {
        const id = ++toastId.current
        setToasts(t => [...t, { id, kind, text }])
        setTimeout(() => setToasts(t => t.filter(x => x.id !== id)), ttl_ms)
    }, [])

    const pushRecent = useCallback((p: string) => {
        setRecent(prev => {
            const next = [p, ...prev.filter(x => x !== p)].slice(0, 8)
            try { localStorage.setItem(RECENT_KEY, JSON.stringify(next)) } catch { /* empty */ }
            return next
        })
    }, [])

    const runAnalyze = useCallback(async (overridePath?: string, sampleOverride?: string,
        occurrence?: { sha256: string; rva: number; fromSessionId: string }) => {
        const p = overridePath ?? path
        if (!p.trim()) { toast("info", "No file selected."); return }
        const openingProject = /\.aletheia$/i.test(p)
        const hasProject = project.destination !== null || projectDirty
        const preserveAnalysis = hasProject || occurrence !== undefined
        const refreshingProject = overridePath === undefined && hasProject
        if (savePending.current || (!refreshingProject && !confirmDiscard())) return
        setInspection(null); setOpeningArtifact(false)
        comparisonRequests.invalidate(); setProjectComparison(null); setOpeningComparison(false)
        setFunctionOccurrenceQuery(null)
        backendRequests.invalidate(); setBackendReview(null); setBackendBusy(false)
        staticRequests.cancel("backendAnnotations")
        staticRequests.cancel("projectDiff"); staticRequests.cancel("fingerprints")
        selectionRequests.invalidate(); functionRequests.invalidate(); pdbRequests.invalidate(); setPdbBusy(false)
        libraryRequests.invalidate(); setLibraryBusy(false)
        staticRequests.cancel("function"); staticRequests.cancel("decompile")
        staticRequests.cancel("symbols")
        staticRequests.cancel("libraries")
        await runLatestRequest(analysisRequests, p, async request => {
            const opened = openingProject
                ? await staticRequests.enqueue("analyze", signal => invokeStatic<OpenedProject>("open_project", {
                    path: p, sampleOverride, comparisonBaseSessionId: occurrence?.fromSessionId,
                }, signal))
                : null
            const a = opened?.analysis ?? await staticRequests.enqueue("analyze", signal => invokeStatic<Analysis>("analyze", {
                path: sampleOverride ?? (refreshingProject ? (loadedPath ?? p) : p),
                expectedSha256: refreshingProject ? analysis?.sample_sha256 : undefined,
            }, signal))
            if (!request.isCurrent()) return
            if (occurrence && a.sample_sha256 !== occurrence.sha256) {
                throw new Error("This project now points to different sample bytes. Refresh its function index before opening the result.")
            }
            if (hasProject && !a.pe.ok) throw new Error(a.pe.error ?? "Could not analyze PE.")
            const canonicalPath = a.canonical_path ?? p
            const annotations = opened ? { names: opened.function_names, comments: opened.function_comments ?? [],
                signatures: opened.function_signatures ?? [], bookmarks: opened.bookmarks ?? [] }
                : refreshingProject ? project.annotations : emptyAnnotations
            const displayPath = opened || sampleOverride ? displayLocalPath(canonicalPath) : p
            request.commit(() => {
                setPath(displayPath); setAnalysisEpoch(request.ticket.id); setSelectionEpoch(0)
                setDisasm(null); setReferenceVisits([]); setSelectedFn(null); setFunctions(null); setDisasmError(null); setFocusedCallSite(null)
                setAnalysis(a); setLoadedPath(canonicalPath); setPhase("disassembling")
                if (opened) {
                    const artifacts = opened.recovered_artifacts ?? []
                    setProject({ ...emptyProject, destination: p, annotations, saved: annotations,
                        artifacts, savedArtifacts: artifacts, savedSamplePath: opened.saved_sample_path ?? canonicalPath })
                }
                else if (!refreshingProject) setProject(emptyProject)
                pushRecent(opened ? p : displayPath)
                void getCurrentWindow().setTitle(`${basename(displayPath)}  -  Aletheia`).catch(() => {})
            })
            if (a.pe.ok || a.recovered || a.fixture_vm) {
                const { entry, catalog } = initialCatalog(a, annotations, opened, refreshingProject ? functions : null)
                const first = occurrence ? a.pe.image_base + occurrence.rva : entry ?? catalog[0]?.address ?? null
                request.commit(() => { setFunctions(catalog); setSelectedFn(first) })
                if (first !== null && (!a.pe.ok || a.pe.machine !== 0xaa64)) {
                    try {
                        const d = await staticRequests.enqueue("function", signal => invokeStatic<DisasmView>("disasm_at", {
                            path: canonicalPath, addr: first, count: 400, sessionId: a.session_id, functionScope: true,
                        }, signal))
                        request.commit(() => {
                            setDisasm(d); setFunctions(mergeFunctionCandidates(catalog, { ...d, context: first }, entry))
                            setReferenceVisits(recordReferenceVisit([], first, d.references ?? []))
                        })
                    } catch (e) {
                        request.commit(() => { setDisasmError(String(e)); toast("info", `disasm: ${String(e)}`) })
                    }
                }
            }
            request.commit(() => {
                if (a.fixture_vm) {
                    toast("ok", "Fixture bytecode opened")
                } else if (a.recovered) {
                    toast("ok", "Recovered bytes opened")
                } else if (a.portable) {
                    const format = portableFormatName(a.portable.format)
                    if (a.portable.error) toast("error", `${format}: ${a.portable.error}`)
                    else toast("ok", `${format} opened`)
                } else if (a.pe.ok) {
                    toast("ok",
                        a.verdict.packed
                            ? `PACKED ${pct(a.verdict.confidence)}${a.verdict.likely_packer ? " - " + a.verdict.likely_packer : ""}`
                            : `Clean (${pct(1 - a.verdict.confidence)})`)
                } else {
                    toast("error", `parse failed: ${a.pe.error}`)
                }
            })
        }, {
            started: ticket => {
                setBusy(true); setPhase(openingProject ? "opening project" : "running detect"); setFunctionBusy(false)
                if (!preserveAnalysis) {
                    setPath(p); setAnalysisEpoch(ticket.id); setSelectionEpoch(0)
                    setLoadedPath(null); setAnalysis(null); setDisasm(null); setReferenceVisits([]); setSelectedFn(null)
                    setFunctions(null); setDisasmError(null)
                }
            },
            error: error => toast("error", String(error)),
            settled: () => { setBusy(false); setPhase("") },
        })
    }, [path, loadedPath, project, projectDirty, functions, analysis?.sample_sha256, confirmDiscard, pushRecent, toast,
        analysisRequests, functionRequests, selectionRequests, pdbRequests, libraryRequests, comparisonRequests, backendRequests])

    const changePath = useCallback((p: string) => {
        if (!confirmDiscard()) return
        selectionRequests.invalidate(); analysisRequests.invalidate(); functionRequests.invalidate(); pdbRequests.invalidate()
        libraryRequests.invalidate(); comparisonRequests.invalidate()
        staticRequests.cancel()
        setPath(p); setAnalysis(null); setLoadedPath(null); setDisasm(null); setReferenceVisits([]); setSelectedFn(null)
        setFocusedCallSite(null)
        setFunctions(null); setBusy(false); setPhase(""); setFunctionBusy(false); setDisasmError(null)
        setProject(emptyProject); setPdbBusy(false)
        setLibraryBusy(false)
        setInspection(null); setOpeningArtifact(false)
        setProjectComparison(null); setOpeningComparison(false)
        setFunctionOccurrenceQuery(null)
        backendRequests.invalidate(); setBackendReview(null); setBackendBusy(false)
    }, [analysisRequests, functionRequests, selectionRequests, pdbRequests, libraryRequests, comparisonRequests, backendRequests, confirmDiscard])

    const loadPdb = useCallback(async () => {
        const sessionId = analysis?.session_id
        const sampleHash = analysis?.sample_sha256
        if (!analysis?.pe.ok || !loadedPath || !sessionId || !sampleHash || busy || pdbBusy) return
        await runLatestRequest(pdbRequests, sessionId, async request => {
            const pdbPath = await invoke<string | null>("pick_input", { kind: "pdb" })
            if (!pdbPath || !request.isCurrent()) return
            return staticRequests.enqueue("symbols", signal => invokeStatic<PublicSymbols>("pdb_symbols_at", {
                path: loadedPath, sessionId, pdbPath,
            }, signal))
        }, {
            started: () => setPdbBusy(true),
            success: report => {
                if (!report) return
                setPdbReport({ sampleHash, report })
                toast("ok", `Loaded public PDB evidence for ${report.functions.length.toLocaleString()} function addresses.`)
            },
            error: error => toast("error", String(error)),
            settled: () => setPdbBusy(false),
        })
    }, [analysis, loadedPath, busy, pdbBusy, pdbRequests, toast])

    const identifyLibraries = useCallback(async () => {
        const sessionId = analysis?.session_id
        const sampleHash = analysis?.sample_sha256
        if (!analysis?.pe.ok || analysis.pe.machine !== 0x8664 || !loadedPath || !sessionId || !sampleHash || busy || libraryBusy) return
        await runLatestRequest(libraryRequests, sessionId, () => staticRequests.enqueue("libraries", signal =>
            invokeStatic<LibraryFunctions>("library_functions_at", { path: loadedPath, sessionId }, signal)), {
            started: () => setLibraryBusy(true),
            success: report => setLibraryReport({ sampleHash, report }),
            error: error => toast("error", String(error)),
            settled: () => setLibraryBusy(false),
        })
    }, [analysis, loadedPath, busy, libraryBusy, libraryRequests, toast])

    const editFunction = useCallback((address: number, field: AnnotationField, value: string) => {
        if (!analysis?.pe.ok || busy || savePending.current) return
        const rva = address - analysis.pe.image_base
        if (field === "comment" && value.trim() && project.annotations.comments.length >= MAX_FUNCTION_COMMENTS
            && !project.annotations.comments.some(comment => comment.rva === rva)) {
            toast("error", `A project supports up to ${MAX_FUNCTION_COMMENTS} function comments.`)
            return
        }
        setProject(current => {
            const next = field === "name"
                ? { ...current.annotations, names: replaceAnnotation(current.annotations.names, rva, value ? { rva, name: value } : null) }
                : { ...current.annotations, comments: replaceAnnotation(current.annotations.comments, rva, value.trim() ? { rva, text: value } : null) }
            return recordAnnotationEdit(current, next)
        })
    }, [analysis, busy, project.annotations.comments, toast])

    const editSignature = useCallback((address: number, signature: Signature | null) => {
        if (!analysis?.pe.ok || busy || savePending.current) return
        const rva = address - analysis.pe.image_base
        const signatures = project.annotations.signatures
        if (signature && signatures.length >= MAX_FUNCTION_SIGNATURES && !signatures.some(item => item.rva === rva)) {
            toast("error", `A project supports up to ${MAX_FUNCTION_SIGNATURES} user signatures.`)
            return
        }
        setProject(current => recordAnnotationEdit(current, { ...current.annotations,
            signatures: replaceAnnotation(current.annotations.signatures, rva, signature ? { rva, ...signature } : null),
        }))
    }, [analysis, busy, project.annotations.signatures, toast])

    const stepHistory = useCallback((direction: "undo" | "redo") => {
        if (busy || savePending.current || projectComparison) return
        setProject(current => {
            const stack = current[direction]
            const annotations = stack.at(-1)
            if (!annotations) return current
            const reversed = direction === "undo" ? "redo" : "undo"
            return {
                ...current, annotations,
                [direction]: stack.slice(0, -1), [reversed]: [...current[reversed], current.annotations],
            }
        })
    }, [busy, projectComparison])

    const saveProject = useCallback(async () => {
        if (savePending.current || busy || openingArtifact || projectComparison || backendBusy || backendReview || !loadedPath
            || !analysis?.pe.ok || !analysis.session_id || !analysis.sample_sha256) return
        const annotations = project.annotations
        const artifacts = project.artifacts
        const calls = projectCallReferences(functions, analysis.pe.image_base)
        const visits = projectFunctionVisits(functions, analysis.pe.image_base)
        savePending.current = true
        setSavingProject(true)
        try {
            const destination = await invoke<string | null>("save_project", {
                path: loadedPath, sessionId: analysis.session_id,
                functionNames: annotations.names, functionComments: annotations.comments,
                functionSignatures: annotations.signatures, bookmarks: annotations.bookmarks,
                callReferences: calls.references, functionVisits: visits.visits, previousDestination: project.destination,
                recoveredArtifacts: artifacts,
            })
            if (destination) {
                setProject(current => ({ ...current, destination, saved: annotations, savedArtifacts: artifacts, savedSamplePath: loadedPath }))
                toast("ok", `Saved ${basename(destination)}`)
                if (calls.omitted) toast("info", `The project limit left out ${calls.omitted} observed call sites.`)
                if (visits.omitted) toast("info", `The project limit left out ${visits.omitted} recorded function visits.`)
            }
        } catch (error) {
            toast("error", String(error))
        } finally {
            savePending.current = false
            setSavingProject(false)
        }
    }, [analysis, busy, openingArtifact, projectComparison, backendBusy, backendReview, loadedPath, project, functions, toast])

    const toggleBookmark = (bookmark: Bookmark) => {
        if (busy || !analysis?.pe.ok || !analysis.session_id || ![0x8664, 0x014c].includes(analysis.pe.machine)) return
        setProject(current => {
            const bookmarks = current.annotations.bookmarks
            const key = bookmarkKey(bookmark)
            const remaining = bookmarks.filter(item => bookmarkKey(item) !== key)
            if (remaining.length === bookmarks.length) {
                if (bookmarks.length >= maxBookmarks) return current
                remaining.push(bookmark)
            }
            return recordAnnotationEdit(current, { ...current.annotations, bookmarks: remaining })
        })
    }

    const compareProjects = async () => {
        const projectPath = project.destination
        const sessionId = analysis?.session_id
        const sha256 = analysis?.sample_sha256
        if (!projectPath || !analysis?.pe.ok || !loadedPath || !sessionId || !sha256
            || busy || openingComparison || openingArtifact || savePending.current || inspection || projectComparison) return
        await runLatestRequest(comparisonRequests, sessionId, async request => {
            const otherPath = await invoke<string | null>("pick_input", { kind: "project" })
            if (!otherPath || !request.isCurrent()) return
            const opened = await staticRequests.enqueue("projectDiff", signal => invokeStatic<OpenedProject>("open_project", {
                path: otherPath, comparisonBaseSessionId: sessionId,
            }, signal))
            if (!request.isCurrent()) return
            const other = opened.analysis
            if (!other.pe.ok || !other.canonical_path || !other.session_id || !other.sample_sha256) {
                throw new Error("The selected project has no usable PE analysis.")
            }
            const { catalog } = initialCatalog(other, { names: opened.function_names, comments: opened.function_comments ?? [],
                signatures: opened.function_signatures ?? [] }, opened, null)
            const warnings: string[] = []
            const loadSide = async (label: string, source: Analysis, path: string, id: string, addresses: number[], names: FunctionName[]) => {
                for (const warning of source.function_catalog?.warnings ?? []) warnings.push(`${label}: ${warning}`)
                let exports: PeMetadataReport["exports"]
                try {
                    const metadata = await staticRequests.enqueue("projectDiff", signal => loadPeMetadata(path, id, signal))
                    exports = metadata.exports
                    for (const warning of metadata.warnings ?? []) {
                        if (/export/i.test(warning)) warnings.push(`${label}: ${warning}`)
                    }
                } catch (error) {
                    if (!request.isCurrent()) throw error
                    warnings.push(`${label} export identities could not be read: ${String(error)}`)
                }
                const base = source.pe.image_base
                return projectCandidates(base, addresses, new Map(names.map(item => [base + item.rva, item.name])), exports)
            }
            const baseCandidates = await loadSide("Base", analysis, loadedPath, sessionId,
                functions?.map(item => item.address) ?? [], project.saved.names)
            if (!request.isCurrent()) return
            const comparisonCandidates = await loadSide("Comparison", other, other.canonical_path, other.session_id,
                catalog.map(item => item.address), opened.function_names)
            return {
                base: { projectPath, path: loadedPath, sessionId, sha256, machine: analysis.pe.machine, candidates: baseCandidates },
                comparison: { projectPath: otherPath, path: other.canonical_path, sessionId: other.session_id,
                    sha256: other.sample_sha256, machine: other.pe.machine, candidates: comparisonCandidates },
                warnings,
            }
        }, {
            started: () => setOpeningComparison(true),
            success: result => { if (result) setProjectComparison(result) },
            error: error => toast("error", String(error)),
            settled: () => setOpeningComparison(false),
        })
    }

    const selectedRva = selectedFn === null ? 0 : selectedFn - imageBase
    const selectedOccurrenceQuery: OccurrenceQuery | null = analysis?.pe.ok && analysis.pe.machine === 0x8664
        && selectedFn !== null && Number.isSafeInteger(selectedFn) && Number.isInteger(selectedRva) && selectedRva > 0 && selectedRva <= 0xffffffff
        && analysis.session_id && loadedPath ? {
            path: loadedPath, sessionId: analysis.session_id, address: selectedFn, rva: selectedRva, projectPath: project.destination,
        } : null
    const extensionPanel = projectComparison !== null || functionOccurrenceQuery !== null || backendReview !== null || backendBusy
    const canImportAnnotations = !busy && !savingProject && !exportingAnnotations && !openingArtifact && !inspection && !openingComparison
        && !extensionPanel && analysis?.pe.ok && (analysis.pe.machine === 0x8664 || analysis.pe.machine === 0x014c)
        && Boolean(analysis.session_id && loadedPath)
    const importAnnotations = async () => {
        const sessionId = analysis?.session_id
        if (!canImportAnnotations || !sessionId || !loadedPath || savePending.current) return
        await runLatestRequest(backendRequests, sessionId, async request => {
            const reportPath = await invoke<string | null>("pick_input", { kind: "backend_annotations" })
            if (!reportPath || !request.isCurrent()) return
            const report = await staticRequests.enqueue("backendAnnotations", signal => invokeStatic<BackendAnnotationReport>(
                "backend_annotations_at", { path: loadedPath, sessionId, reportPath }, signal))
            return { sessionId, filename: basename(reportPath), report }
        }, {
            started: () => setBackendBusy(true),
            success: review => { if (review) setBackendReview(review) },
            error: error => toast("error", String(error)),
            settled: () => setBackendBusy(false),
        })
    }
    const applyBackendAnnotations = (selection: AnnotationSelection) => {
        if (!backendReview || backendReview.sessionId !== analysis?.session_id || busy || savePending.current) return
        const { names, signatures } = project.annotations
        const existingNames = new Set(names.map(item => item.rva))
        const existingSignatures = new Set(signatures.map(item => item.rva))
        const newNames = selection.names.filter(item => !existingNames.has(item.rva))
        const newSignatures = selection.signatures.filter(item => !existingSignatures.has(item.rva))
        if (!newNames.length && !newSignatures.length) return
        if (names.length + newNames.length > MAX_FUNCTION_NAMES || signatures.length + newSignatures.length > MAX_FUNCTION_SIGNATURES) {
            toast("error", `Select fewer entries. Projects support up to ${MAX_FUNCTION_NAMES} names and ${MAX_FUNCTION_SIGNATURES} signatures.`)
            return
        }
        setProject(current => recordAnnotationEdit(current, { ...current.annotations,
            names: [...names, ...newNames].sort((a, b) => a.rva - b.rva),
            signatures: [...signatures, ...newSignatures].sort((a, b) => a.rva - b.rva),
        }))
        setBackendReview(null)
        toast("ok", `Imported ${newNames.length} names and ${newSignatures.length} signatures.`)
    }
    const exportAnnotations = async (format: AnnotationExportFormat) => {
        const sessionId = analysis?.session_id
        if (!canImportAnnotations || !sessionId || !loadedPath || savePending.current) return
        savePending.current = true
        setExportingAnnotations(true)
        try {
            const result = await invoke<AnnotationExportResult | null>("export_project_annotations", {
                path: loadedPath, sessionId, format, functionNames: project.annotations.names,
                functionComments: project.annotations.comments,
            })
            if (result) {
                toast("ok", `Saved ${basename(result.destination)} with ${result.names} names and ${result.comments} comments.`)
                if (result.omitted_comments) toast("info", `${result.omitted_comments} comments exceeded x64dbg’s 510-byte limit.`)
            }
        } catch (error) {
            toast("error", String(error))
        } finally {
            savePending.current = false
            setExportingAnnotations(false)
        }
    }
    const acceptSuggestedName = (sessionId: string, address: number, name: string) => {
        if (sessionId === analysis?.session_id && !analystNames.has(address) && /^[a-z_][a-z0-9_]{0,127}$/i.test(name)) {
            editFunction(address, "name", name)
        }
    }

    const openAttachment = useCallback(async (known?: RecoveredArtifact) => {
        if (busy || openingArtifact || savePending.current || !analysis?.pe.ok || !analysis.session_id || !loadedPath) return
        if (!known && project.artifacts.length >= MAX_RECOVERED_ARTIFACTS) {
            toast("error", `A project supports up to ${MAX_RECOVERED_ARTIFACTS} recovered artifacts.`)
            return
        }
        const ticket = selectionRequests.begin("recovered artifact")
        setOpeningArtifact(true)
        try {
            const path = known?.path ?? await invoke<string | null>("pick_input", { kind: "recovered" })
            if (!path || !selectionRequests.isCurrent(ticket)) return
            const artifact = await staticRequests.enqueue("analyze", signal => invokeStatic<Analysis>("open_recovered_attachment", {
                path, parentPath: loadedPath, parentSessionId: analysis.session_id,
                expectedSha256: known?.sha256,
            }, signal))
            if (!selectionRequests.isCurrent(ticket)) return
            const sha256 = artifact.recovered?.sha256
            if (!sha256 || !artifact.canonical_path) throw new Error("Recovered artifact has no verified identity.")
            const linked = { path: artifact.canonical_path, sha256 }
            if (!known && project.artifacts.some(item => item.path === linked.path && item.sha256 !== sha256)) {
                throw new Error("This artifact path is already linked with a different SHA-256. Unlink it before attaching the changed file.")
            }
            if (!known) setProject(current => current.artifacts.some(item => item.sha256 === sha256)
                ? current : { ...current, artifacts: [...current.artifacts, linked] })
            setInspection(artifact)
        } catch (error) {
            if (selectionRequests.isCurrent(ticket)) toast("error", String(error))
        } finally {
            if (selectionRequests.isCurrent(ticket)) setOpeningArtifact(false)
        }
    }, [analysis, busy, loadedPath, openingArtifact, project.artifacts, selectionRequests, toast])

    const selectFunction = useCallback(async (address: number | null, callSite?: number) => {
        if (address == null || !loadedPath || !analysis || busy) return
        staticRequests.cancel("decompile")
        await runLatestRequest(functionRequests, `${analysisEpoch}:${address}`, () => staticRequests.enqueue("function", signal => invokeStatic<DisasmView>("disasm_at", {
            path: loadedPath, addr: address, count: 400, sessionId: analysis.session_id, functionScope: true,
        }, signal)), {
            started: () => {
                setSelectedFn(address); setSelectionEpoch(epoch => epoch + 1)
                setFocusedCallSite(null)
                setDisasm(null); setDisasmError(null); setFunctionBusy(true)
            },
            success: view => {
                setDisasm(view)
                setReferenceVisits(previous => recordReferenceVisit(previous, address, view.references ?? []))
                const { entry_rva, image_base } = analysis.pe
                setFunctions(previous => mergeFunctionCandidates(previous, { ...view, context: address },
                    entry_rva ? image_base + entry_rva : null))
                if (callSite !== undefined) {
                    if (view.instructions.some(instruction => instruction.address === callSite)) setFocusedCallSite(callSite)
                    else toast("info", `Address ${hex(callSite)} is outside the decoded traversal.`)
                }
            },
            error: error => { setDisasmError(String(error)); toast("info", `disasm: ${String(error)}`) },
            settled: () => setFunctionBusy(false),
        })
    }, [loadedPath, analysis, analysisEpoch, busy, functionRequests, toast])

    const pickAndAnalyze = useCallback(async (kind: "sample" | "project") => {
        if (savePending.current) return
        const ticket = selectionRequests.begin("file picker")
        try {
            const p = await invoke<string | null>("pick_input", { kind })
            if (selectionRequests.isCurrent(ticket) && typeof p === "string") await runAnalyze(p)
        } catch (e) { if (selectionRequests.isCurrent(ticket)) toast("error", String(e)) }
    }, [runAnalyze, selectionRequests, toast])
    const openAndAnalyze = useCallback(() => pickAndAnalyze("sample"), [pickAndAnalyze])
    const openProject = useCallback(() => pickAndAnalyze("project"), [pickAndAnalyze])
    const pickProjectSample = useCallback(async (relinkCurrent: boolean) => {
        if (savePending.current) return
        const ticket = selectionRequests.begin("project sample picker")
        try {
            let projectPath: string | undefined
            if (!relinkCurrent) {
                const chosen = await invoke<string | null>("pick_input", { kind: "project" })
                if (!selectionRequests.isCurrent(ticket) || typeof chosen !== "string") return
                projectPath = chosen
            }
            const samplePath = await invoke<string | null>("pick_input", { kind: "relink" })
            if (selectionRequests.isCurrent(ticket) && typeof samplePath === "string") await runAnalyze(projectPath, samplePath)
        } catch (error) {
            if (selectionRequests.isCurrent(ticket)) toast("error", String(error))
        }
    }, [runAnalyze, selectionRequests, toast])

    useEffect(() => {
        const unsubscribe = getCurrentWindow().onCloseRequested(event => {
            if (!confirmDiscard()) event.preventDefault()
        }).catch(() => undefined)
        return () => { void unsubscribe.then(remove => remove?.()) }
    }, [confirmDiscard])

    // Drag-and-drop a file onto the window (Tauri v2 drag-drop event)
    useEffect(() => {
        const w = getCurrentWindow()
        const un = w.onDragDropEvent(e => {
            if (e.payload.type === "enter" || e.payload.type === "over") setDropActive(true)
            else if (e.payload.type === "leave") setDropActive(false)
            else if (e.payload.type === "drop") {
                setDropActive(false)
                const paths = e.payload.paths as string[]
                if (paths && paths.length > 0) void runAnalyze(paths[0])
            }
        })
        return () => { un.then(f => f()) }
    }, [runAnalyze])

    // Keyboard shortcuts
    useEffect(() => {
        const onKey = (e: KeyboardEvent) => {
            if (e.ctrlKey && (e.key === "o" || e.key === "O")) { e.preventDefault(); openAndAnalyze() }
            else if (e.ctrlKey && (e.key === "s" || e.key === "S")) { e.preventDefault(); void saveProject() }
            else if (e.ctrlKey && !e.altKey && ["z", "y"].includes(e.key.toLowerCase())
                && !(e.target instanceof Element && e.target.closest("input, textarea, [contenteditable='true']"))) {
                e.preventDefault()
                stepHistory(e.key.toLowerCase() === "y" || e.shiftKey ? "redo" : "undo")
            }
            else if ((e.ctrlKey && (e.key === "r" || e.key === "R")) || e.key === "F5") { e.preventDefault(); runAnalyze() }
            else if (e.key === "Escape") { setToasts([]) }
        }
        window.addEventListener("keydown", onKey)
        return () => window.removeEventListener("keydown", onKey)
    }, [openAndAnalyze, runAnalyze, saveProject, stepHistory])

    return (
        <div className={"h-screen flex flex-col bg-[var(--color-al-bg)] text-[var(--color-al-text)] " + (dropActive ? "drop-active" : "")}
             style={dropActive ? { borderRadius: "6px", border: "2px solid var(--color-al-accent)" } : undefined}>
            <TitleBar onOpen={openAndAnalyze} onAnalyze={() => runAnalyze()} engine={engine}
                      onImportAnnotations={canImportAnnotations ? importAnnotations : undefined}
                      onExportAnnotations={canImportAnnotations && (project.annotations.names.length || project.annotations.comments.length)
                        ? exportAnnotations : undefined}
                      onOpenProject={openProject} onSaveProject={!busy && !savingProject && !openingArtifact && !extensionPanel && analysis?.pe.ok
                        && (analysis.pe.machine === 0x8664 || analysis.pe.machine === 0x014c) ? saveProject : undefined}
                      onOpenProjectWithSample={() => pickProjectSample(false)}
                      onCompareProjects={!busy && !savingProject && !openingArtifact && !inspection && !openingComparison && !extensionPanel
                        && project.destination && analysis?.pe.ok && analysis.session_id ? compareProjects : undefined}
                      onFindOccurrences={!busy && !savingProject && !openingArtifact && !inspection && !openingComparison && !extensionPanel
                        && selectedOccurrenceQuery ? () => setFunctionOccurrenceQuery(selectedOccurrenceQuery) : undefined}
                      onRelinkSample={!busy && !savingProject && project.destination && analysis?.sample_sha256
                        ? () => pickProjectSample(true) : undefined}
                      projectLabel={savingProject ? "Saving project…" : exportingAnnotations ? "Exporting annotations…" : projectDirty ? "Unsaved project changes"
                        : project.destination ? basename(project.destination) : undefined}
                      onUndo={!busy && !savingProject && !projectComparison && project.undo.length ? () => stepHistory("undo") : undefined}
                      onRedo={!busy && !savingProject && !projectComparison && project.redo.length ? () => stepHistory("redo") : undefined}
                      confirmDiscard={confirmDiscard}
                      recent={recent} onPickRecent={(p) => { void runAnalyze(p) }} />
            <CommandBar path={path} setPath={changePath}
                        onPick={openAndAnalyze} onAnalyze={() => runAnalyze()}
                        busy={busy} />
            <Breadcrumb path={inspection?.canonical_path ?? path} analysis={inspection ?? analysis} />
            {openingComparison && <p role="status" className="px-3 py-1 text-xs">Opening the comparison project…</p>}
            {backendBusy && <p role="status" className="px-3 py-1 text-xs">Opening the backend annotation report…</p>}
            {analysis?.pe.ok && !extensionPanel && <ArtifactControls artifacts={project.artifacts} started={openingArtifact}
                disabled={busy || savingProject || openingArtifact || openingComparison} active={inspection?.recovered?.sha256}
                onAttach={() => { void openAttachment() }} onOpen={item => { void openAttachment(item) }}
                onBack={() => setInspection(null)}
                onRemove={sha256 => setProject(current => ({ ...current, artifacts: current.artifacts.filter(item => item.sha256 !== sha256) }))} />}
            <div className={extensionPanel ? "hidden" : "contents"} inert={extensionPanel}>
            {inspection?.recovered
                ? <AttachmentView key={inspection.session_id} analysis={inspection} recovered={inspection.recovered}
                    original={analysis?.session_id && analysis.sample_sha256 && loadedPath && selectedFn !== null ? {
                        path: loadedPath, sessionId: analysis.session_id, sha256: analysis.sample_sha256, address: selectedFn,
                        candidates: displayedFunctions?.map(fn => ({ address: fn.address, name: functionNames.get(fn.address) })),
                    } : undefined} />
                : analysis === null && !busy
                ? <Welcome onOpen={openAndAnalyze} recent={recent}
                           onPickRecent={(p) => { void runAnalyze(p) }} />
                : analysis?.portable
                ? <PortableImageView key={analysisEpoch} name={portableFormatName(analysis.portable.format)} report={analysis.portable} busy={busy} />
                : analysis?.pe.ok && analysis.pe.machine === 0xaa64 && analysis.session_id && loadedPath
                ? <Arm64View key={analysisEpoch} path={loadedPath} sessionId={analysis.session_id}
                    initialAddress={selectedFn === null ? "0x0" : hex(selectedFn)} imageBase={analysis.pe.image_base}
                    sampleSha256={analysis.sample_sha256} load={loadArm64} loadMetadata={loadPeMetadata} />
                : <Workbench key={analysisEpoch} analysis={analysis} disasm={disasm} busy={busy}
                             functions={displayedFunctions} referenceVisits={referenceVisits} functionBusy={functionBusy} disasmError={disasmError}
                             selectionEpoch={selectionEpoch}
                             selectedFn={selectedFn} setSelectedFn={selectFunction}
                             focusedCallSite={focusedCallSite}
                             functionNames={functionNames}
                             analystName={selectedFn === null ? undefined : analystNames.get(selectedFn)}
                             publicSymbols={publicSymbols} pdbBusy={pdbBusy} onLoadPdb={loadPdb}
                             libraryScan={{ report: libraryFunctions, busy: libraryBusy, run: identifyLibraries }}
                             functionComment={selectedFn === null ? undefined : functionComments.get(selectedFn)}
                             onRename={(address, name) => editFunction(address, "name", name)}
                             onComment={(address, text) => editFunction(address, "comment", text)}
                             functionSignature={selectedFn === null || !analysis ? undefined
                                : project.annotations.signatures.find(signature => signature.rva === selectedFn - analysis.pe.image_base)}
                             onSignature={editSignature}
                             bookmarks={project.annotations.bookmarks} onToggleBookmark={toggleBookmark}
                             active={!extensionPanel}
                             canShowImageStrings={engine?.capabilities?.engines?.some(capability =>
                                 capability.id === "strings" && capability.workbench &&
                                 capability.availability.status === "available")}
                             loadedPath={loadedPath} />}
            </div>
            {backendReview && <BackendAnnotations key={backendReview.sessionId} {...backendReview} current={project.annotations}
                onApply={applyBackendAnnotations} onClose={() => setBackendReview(null)} />}
            {projectComparison && <ProjectComparison {...projectComparison} load={loadComparisonFunction}
                loadFingerprints={loadProjectFingerprints} activeNames={analystNames}
                onAcceptName={(address, name) => acceptSuggestedName(projectComparison.base.sessionId, address, name)}
                onClose={() => setProjectComparison(null)} />}
            {functionOccurrenceQuery && <ProjectOccurrences query={functionOccurrenceQuery}
                functionName={functionNames.get(functionOccurrenceQuery.address)} canName={!analystNames.has(functionOccurrenceQuery.address)}
                projects={indexedProjects} load={loadProjectFingerprints} loadProject={loadIndexProject}
                onIndex={indexed => setIndexedProjects(current => {
                    const key = indexedProjectKey(indexed.projectPath)
                    const exists = current.some(item => indexedProjectKey(item.projectPath) === key)
                    return exists ? current.map(item => indexedProjectKey(item.projectPath) === key ? indexed : item)
                        : [...current, indexed].slice(0, maxIndexedProjects)
                })}
                onRemove={path => setIndexedProjects(current => current.filter(item => item.projectPath !== path))}
                onAcceptName={name => acceptSuggestedName(functionOccurrenceQuery.sessionId, functionOccurrenceQuery.address, name)}
                onOpen={(indexed, rva) => void runAnalyze(indexed.projectPath, undefined, {
                    sha256: indexed.sha256, rva, fromSessionId: functionOccurrenceQuery.sessionId,
                })}
                onClose={() => setFunctionOccurrenceQuery(null)} />}
            <StatusBar analysis={inspection ?? analysis} disasm={inspection || extensionPanel ? null : disasm}
                engine={engine} path={inspection?.canonical_path ?? path} busy={busy} phase={phase} />
            <ToastStack toasts={toasts} onDismiss={(id) => setToasts(t => t.filter(x => x.id !== id))} />
        </div>
    )
}

function ArtifactControls({ artifacts, started, disabled, active, onAttach, onOpen, onBack, onRemove }: {
    artifacts: RecoveredArtifact[]; started: boolean; disabled: boolean; active?: string
    onAttach: () => void; onOpen: (item: RecoveredArtifact) => void; onBack: () => void; onRemove: (sha256: string) => void
}) {
    const action = "text-[var(--color-al-accent)] hover:underline disabled:opacity-50"
    return (
        <div aria-label="Project recovered artifacts" className="flex flex-wrap items-center gap-x-3 gap-y-1 border-b border-[var(--color-al-border)] px-3 py-1.5 text-xs">
            {active
                ? <button type="button" className={action} onClick={onBack}>Back to original PE</button>
                : <button type="button" className={action} disabled={disabled} onClick={onAttach}>Attach recovered artifact…</button>}
            {started && <span role="status">Opening artifact…</span>}
            {artifacts.map(item => <span key={item.sha256} className="flex items-center gap-1.5">
                <button type="button" className={action} disabled={disabled || active === item.sha256}
                    onClick={() => onOpen(item)} title={item.path}>{basename(item.path)}</button>
                <button type="button" className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)] disabled:opacity-50"
                    aria-label={`Unlink ${basename(item.path)}`} disabled={disabled || active === item.sha256}
                    onClick={() => onRemove(item.sha256)}><Icon name="x" className="w-3 h-3" /></button>
            </span>)}
        </div>
    )
}

async function loadComparisonFunction(path: string, sessionId: string, address: number, signal: AbortSignal): Promise<ComparisonFunction> {
    const input = { path, sessionId, addr: address, count: 400 }
    const disasm = await staticRequests.enqueue("comparison", queueSignal => invokeStatic<DisasmView>("disasm_at",
        { ...input, functionScope: true }, AbortSignal.any([signal, queueSignal])))
    signal.throwIfAborted()
    if (!disasm.instructions.some(instruction => instruction.address === address)) {
        throw new Error("Enter the exact virtual address of a decoded instruction in this snapshot.")
    }
    const decompiled = await staticRequests.enqueue("comparison", queueSignal => invokeStatic<Decompiled>("decompile_at",
        input, AbortSignal.any([signal, queueSignal])))
    const warnings = new Set([...(disasm.warnings ?? []), ...decompiled.warnings])
    if (disasm.diagnostics && !disasm.diagnostics.complete) {
        warnings.add(`Incomplete function traversal${disasm.diagnostics.stop_reason ? ` (${disasm.diagnostics.stop_reason})` : ""}.`)
    }
    return { source: decompiled.source, source_locations: decompiled.source_locations,
        instructions: disasm.instructions, warnings: Array.from(warnings) }
}

function loadProjectFingerprints(side: FingerprintSource, rvas: number[], signal: AbortSignal) {
    return staticRequests.enqueue("fingerprints", queueSignal => invokeStatic<FingerprintIndex>("function_fingerprints_at",
        { path: side.path, sessionId: side.sessionId, rvas }, AbortSignal.any([signal, queueSignal])))
}

async function loadIndexProject(query: OccurrenceQuery, signal: AbortSignal, existingPath?: string) {
    const path = existingPath ?? await invoke<string | null>("pick_input", { kind: "project" })
    signal.throwIfAborted()
    if (!path) return
    const opened = await staticRequests.enqueue("projectDiff", queued => invokeStatic<OpenedProject>("open_project", {
        path, comparisonBaseSessionId: query.sessionId,
    }, AbortSignal.any([signal, queued])))
    signal.throwIfAborted()
    const target = opened.analysis
    if (!target.pe.ok || target.pe.machine !== 0x8664 || !target.canonical_path || !target.session_id || !target.sample_sha256) {
        throw new Error("Function indexing requires a saved Windows x64 PE project.")
    }
    const imageBase = target.pe.image_base
    const { catalog } = initialCatalog(target, { names: opened.function_names, comments: opened.function_comments ?? [],
        signatures: opened.function_signatures ?? [] }, opened, null)
    const candidates = projectCandidates(imageBase, catalog.map(item => item.address),
        new Map(opened.function_names.map(item => [imageBase + item.rva, item.name])))
    return indexSavedProject({ projectPath: path, path: target.canonical_path, sessionId: target.session_id,
        sha256: target.sample_sha256, machine: target.pe.machine, candidates }, imageBase, loadProjectFingerprints, signal,
        target.function_catalog?.warnings)
}

function AttachmentView({ analysis, recovered, original }: { analysis: Analysis; recovered: Recovered; original?: ComparisonInput }) {
    const [view, setView] = useState<DisasmView | null>(null)
    const [selected, setSelected] = useState(recovered.manifest.entry_va)
    const [focus, setFocus] = useState<number | null>(null)
    const [busy, setBusy] = useState(true)
    const [error, setError] = useState<string | null>(null)
    const [epoch, setEpoch] = useState(0)
    const [comparing, setComparing] = useState(false)
    const requests = useMemo(() => createRequestGate(), [])
    const select = useCallback((address: number, instructionAddress?: number) => {
        staticRequests.cancel("decompile")
        void runLatestRequest(requests, address.toString(), () => staticRequests.enqueue("function", signal =>
            invokeStatic<DisasmView>("disasm_at", {
                path: analysis.canonical_path, addr: address, count: 400, sessionId: analysis.session_id, functionScope: true,
            }, signal)), {
            started: () => { setBusy(true); setError(null); setFocus(null); setSelected(address); setEpoch(value => value + 1) },
            success: result => { setView(result); setFocus(instructionAddress ?? null) },
            error: reason => setError(String(reason)),
            settled: () => setBusy(false),
        })
    }, [analysis.canonical_path, analysis.session_id, requests])
    useEffect(() => {
        select(recovered.manifest.entry_va)
        return () => { requests.invalidate(); staticRequests.cancel("function"); staticRequests.cancel("decompile") }
    }, [recovered.manifest.entry_va, requests, select])
    const recoveredPath = analysis.canonical_path, recoveredSession = analysis.session_id
    if (comparing && original && recoveredPath && recoveredSession) {
        return <FunctionComparison original={original} recovered={{
            path: recoveredPath, sessionId: recoveredSession, sha256: recovered.sha256, address: selected,
            candidates: Array.from(new Set([recovered.manifest.entry_va, ...(view?.function_entries ?? [])])).map(address => ({ address })),
        }} load={loadComparisonFunction} onBack={() => setComparing(false)} />
    }
    return (
        <div className="flex flex-1 min-h-0 flex-col">
            {original && recoveredPath && recoveredSession && <div className="border-b border-[var(--color-al-border)] px-3 py-1.5 text-xs">
                <button type="button" disabled={busy || !view || !!error}
                    onClick={() => { staticRequests.cancel("decompile"); setComparing(true) }}
                    className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50">Compare with original function</button>
            </div>}
            <div className="flex flex-1 min-h-0">
                <div className="flex-1 min-w-0 min-h-0">
                    <Center disasm={view} busy={false} functionBusy={busy} disasmError={error}
                        selectionEpoch={epoch} loadedPath={recoveredPath ?? null} sessionId={recoveredSession}
                        selectedFn={selected} focusedCallSite={focus} setSelectedFn={select} />
                </div>
                <aside className="w-[340px] flex-shrink-0 overflow-y-auto border-l border-[var(--color-al-border)] bg-[var(--color-al-surface)]">
                    <RecoveredInside recovered={recovered} path={recoveredPath} sessionId={recoveredSession} onSelect={select} />
                </aside>
            </div>
        </div>
    )
}

// ==========================================================================
// Title bar
// ==========================================================================
function TitleBar({ onOpen, onAnalyze, engine, recent, onPickRecent, onOpenProject, onSaveProject, projectLabel, confirmDiscard, onUndo, onRedo, onOpenProjectWithSample, onRelinkSample, onCompareProjects, onFindOccurrences, onImportAnnotations, onExportAnnotations }: {
    onOpen: () => void; onAnalyze: () => void; engine: EngineInfo | null
    recent: string[]; onPickRecent: (p: string) => void
    onOpenProject: () => void; onSaveProject?: () => void; projectLabel?: string; confirmDiscard: () => boolean
    onUndo?: () => void; onRedo?: () => void
    onOpenProjectWithSample: () => void; onRelinkSample?: () => void
    onCompareProjects?: () => void; onFindOccurrences?: () => void
    onImportAnnotations?: () => void
    onExportAnnotations?: (format: AnnotationExportFormat) => void
}) {
    const w = useMemo(() => getCurrentWindow(), [])
    const [menuOpen, setMenuOpen] = useState<string | null>(null)
    const [maximized, setMaximized] = useState(false)
    const menuRef = useRef<HTMLDivElement>(null)
    useEffect(() => {
        const off = (e: MouseEvent) => {
            if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(null)
        }
        window.addEventListener("mousedown", off)
        return () => window.removeEventListener("mousedown", off)
    }, [])
    useEffect(() => { w.isMaximized().then(setMaximized).catch(() => {}) }, [w])
    return (
        <div data-tauri-drag-region
             className="h-9 flex items-center gap-2 px-2 bg-[var(--color-al-surface-2)] border-b border-[var(--color-al-border)] select-none">
            <span className="text-sm font-semibold tracking-widest text-[var(--color-al-text)] ml-2 mr-3" data-tauri-drag-region>ALETHEIA</span>
            <div ref={menuRef} className="flex items-center">
                <Menu label="File" open={menuOpen === "File"} onOpen={() => setMenuOpen(menuOpen === "File" ? null : "File")}>
                    <MenuItem icon="folder" label="Open Sample..." shortcut="Ctrl+O" onClick={() => { setMenuOpen(null); onOpen() }} />
                    <MenuItem icon="folder" label="Open Project…" onClick={() => { setMenuOpen(null); onOpenProject() }} />
                    <MenuItem label="Open Project With Sample…" onClick={() => { setMenuOpen(null); onOpenProjectWithSample() }} />
                    {onCompareProjects && <MenuItem label="Compare Projects…" onClick={() => { setMenuOpen(null); onCompareProjects() }} />}
                    {onFindOccurrences && <MenuItem label="Find Function in Saved Projects…" onClick={() => { setMenuOpen(null); onFindOccurrences() }} />}
                    {onRelinkSample && <MenuItem label="Relink Sample…" onClick={() => { setMenuOpen(null); onRelinkSample() }} />}
                    {onSaveProject && <MenuItem icon="file" label="Save Project…" shortcut="Ctrl+S" onClick={() => { setMenuOpen(null); onSaveProject() }} />}
                    {onExportAnnotations && <>
                        <MenuItem label="Export Annotations for x64dbg…" onClick={() => { setMenuOpen(null); onExportAnnotations("x64dbg") }} />
                        <MenuItem label="Export Annotations for IDA…" onClick={() => { setMenuOpen(null); onExportAnnotations("ida") }} />
                    </>}
                    {recent.length > 0 && <>
                        <MenuSep />
                        <MenuLabel>Recent</MenuLabel>
                        {recent.slice(0, 5).map((p, i) => (
                            <MenuItem key={i} icon="file" label={basename(p)} hint={p}
                                      onClick={() => { setMenuOpen(null); onPickRecent(p) }} />
                        ))}
                    </>}
                    <MenuSep />
                    <MenuItem icon="close" label="Exit" onClick={() => { setMenuOpen(null); w.close() }} />
                </Menu>
                <Menu label="Edit" open={menuOpen === "Edit"} onOpen={() => setMenuOpen(menuOpen === "Edit" ? null : "Edit")}>
                    <MenuItem label="Undo annotation edit" shortcut="Ctrl+Z" disabled={!onUndo}
                              onClick={() => { setMenuOpen(null); onUndo?.() }} />
                    <MenuItem label="Redo annotation edit" shortcut="Ctrl+Y" disabled={!onRedo}
                              onClick={() => { setMenuOpen(null); onRedo?.() }} />
                </Menu>
                <Menu label="Analysis" open={menuOpen === "Analysis"} onOpen={() => setMenuOpen(menuOpen === "Analysis" ? null : "Analysis")}>
                    <MenuItem icon="analyze" label="Analyze" shortcut="Ctrl+R" onClick={() => { setMenuOpen(null); onAnalyze() }} />
                    {onImportAnnotations && <MenuItem label="Import Backend Annotations…" onClick={() => { setMenuOpen(null); onImportAnnotations() }} />}
                </Menu>
                <Menu label="View" open={menuOpen === "View"} onOpen={() => setMenuOpen(menuOpen === "View" ? null : "View")}>
                    <MenuItem icon="sparkle" label="Reload UI" shortcut="Ctrl+Shift+R" onClick={() => { if (confirmDiscard()) location.reload() }} />
                </Menu>
                <Menu label="Help" open={menuOpen === "Help"} onOpen={() => setMenuOpen(menuOpen === "Help" ? null : "Help")}>
                    <MenuItem icon="github" label="GitHub" onClick={() => window.open("https://github.com/zaehuncho/Aletheia", "_blank")} />
                    <MenuItem icon="info" label="About" onClick={() => alert(`Aletheia\nengine: ${engine?.engine ?? "?"} ${engine?.version ?? ""}\ntarget: ${engine?.target_arch ?? "?"} ${engine?.target_os ?? ""}`)} />
                </Menu>
            </div>
            <div className="ml-auto flex items-center h-full">
                {projectLabel && <span role="status" className="text-[11px] text-[var(--color-al-text-mute)] truncate max-w-48 px-2">{projectLabel}</span>}
                <TitleBtn onClick={() => w.minimize()} title="Minimize"><Icon name="minimize" className="w-3.5 h-3.5" /></TitleBtn>
                <TitleBtn onClick={() => w.toggleMaximize().then(() => w.isMaximized().then(setMaximized))} title="Maximize">
                    <Icon name={maximized ? "restore" : "maximize"} className="w-3 h-3" />
                </TitleBtn>
                <TitleBtn danger onClick={() => w.close()} title="Close">
                    <Icon name="close" className="w-3.5 h-3.5" />
                </TitleBtn>
            </div>
        </div>
    )
}
function Menu({ label, open, onOpen, children }: {
    label: string; open: boolean; onOpen: () => void; children: React.ReactNode
}) {
    return (
        <div className="relative">
            <button onMouseDown={(e) => { e.preventDefault(); onOpen() }}
                className={"px-3 h-7 text-xs " + (open
                    ? "bg-[var(--color-al-surface)] text-[var(--color-al-text)]"
                    : "text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)]")}>
                {label}
            </button>
            {open && (
                <div className="absolute top-8 left-0 min-w-56 bg-[var(--color-al-surface)] border border-[var(--color-al-border)] shadow-xl z-50 py-1 fade-in">
                    {children}
                </div>
            )}
        </div>
    )
}
function MenuItem({ icon, label, shortcut, hint, onClick, disabled }:
    { icon?: IconName; label: string; shortcut?: string; hint?: string; onClick: () => void; disabled?: boolean }) {
    return (
        <button onClick={onClick} disabled={disabled}
            className="w-full text-left px-3 py-1.5 text-xs enabled:hover:bg-[var(--color-al-surface-2)] disabled:opacity-50 flex items-center gap-2"
            title={hint}>
            {icon && <span className="text-[var(--color-al-text-mute)]"><Icon name={icon} className="w-3.5 h-3.5" /></span>}
            <span className="truncate">{label}</span>
            {shortcut && <span className="ml-auto text-[var(--color-al-text-mute)] mono text-[10px]">{shortcut}</span>}
        </button>
    )
}
function MenuLabel({ children }: { children: React.ReactNode }) {
    return <div className="px-3 py-0.5 text-[10px] uppercase tracking-widest text-[var(--color-al-text-mute)]">{children}</div>
}
function MenuSep() {
    return <div className="my-1 border-t border-[var(--color-al-border)]" />
}
function TitleBtn({ children, onClick, danger, title }: {
    children: React.ReactNode; onClick: () => void; danger?: boolean; title?: string
}) {
    return (
        <button onClick={onClick} title={title}
            className={"h-full w-10 flex items-center justify-center text-[var(--color-al-text-mute)] " +
                (danger ? "hover:bg-[var(--color-al-danger)] hover:text-white"
                        : "hover:bg-[var(--color-al-surface)] hover:text-[var(--color-al-text)]")}>
            {children}
        </button>
    )
}

// ==========================================================================
// Command bar
// ==========================================================================

function Breadcrumb({ path, analysis }: { path: string; analysis: Analysis | null }) {
    if (!path) return null
    const parts = displayLocalPath(path).split(/[\\/]/).filter(Boolean)
    const last = parts.pop() || ""
    return (
        <div className="h-7 px-3 flex items-center gap-2 bg-[var(--color-al-surface)] border-b border-[var(--color-al-border)] mono text-[11px] text-[var(--color-al-text-mute)] overflow-hidden">
            <Icon name="folder" className="w-3 h-3 flex-shrink-0" />
            <span className="truncate">
                {parts.map((p, i) => (
                    <span key={i}>{p}<span className="text-[var(--color-al-text-dim)] mx-1">/</span></span>
                ))}
                <span className="text-[var(--color-al-accent)]">{last}</span>
            </span>
            {analysis?.fixture_vm ? (
                <span className="ml-auto flex-shrink-0 text-[var(--color-al-accent)]">Fixture bytecode</span>
            ) : analysis?.recovered ? (
                <span className="ml-auto flex-shrink-0 text-[var(--color-al-accent)]">
                    {analysis.recovered.manifest.machine} · Recovered bytes
                </span>
            ) : analysis?.portable ? (
                <span className="ml-auto flex-shrink-0 text-[var(--color-al-accent)]">{portableFormatName(analysis.portable.format)}</span>
            ) : analysis && (
                <span className="ml-auto flex items-center gap-2 flex-shrink-0">
                    <span className="text-[var(--color-al-text)]">{analysis.pe.arch}</span>
                    <span className="text-[var(--color-al-text-dim)]">.</span>
                    <span className="text-[var(--color-al-text)]">{analysis.pe.is_dll ? "DLL" : "EXE"}</span>
                    <span className="text-[var(--color-al-text-dim)]">.</span>
                    <span className={analysis.verdict.packed ? "text-[var(--color-al-warn)]" : "text-[var(--color-al-ok)]"}>
                        {analysis.verdict.packed ? "PACKED" : "CLEAN"}
                    </span>
                </span>
            )}
        </div>
    )
}

function CommandBar({ path, setPath, onPick, onAnalyze, busy }: {
    path: string; setPath: (s: string) => void; onPick: () => void
    onAnalyze: () => void; busy: boolean
}) {
    return (
        <div className="flex items-center gap-2 px-3 py-2 border-b border-[var(--color-al-border)] bg-[var(--color-al-surface-2)]">
            <div className="flex-1 flex items-center bg-[var(--color-al-bg)] border border-[var(--color-al-border)] focus-within:border-[var(--color-al-accent)] h-8 px-2 gap-2">
                <Icon name="file" className="w-4 h-4 text-[var(--color-al-text-mute)]" />
                <input
                    value={path}
                    onChange={(e) => setPath(e.target.value)}
                    onKeyDown={(e) => { if (e.key === "Enter" && !busy) onAnalyze() }}
                    spellCheck={false}
                    className="flex-1 mono text-xs bg-transparent border-none focus:outline-none selectable-text"
                    placeholder="Absolute path to a PE, recovered artifact, or VM fixture"
                />
                {path && (
                    <button onClick={() => setPath("")} className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)]" title="Clear">
                        <Icon name="x" className="w-3.5 h-3.5" />
                    </button>
                )}
            </div>
            <button onClick={onPick} className="h-8 px-3 mono text-xs border border-[var(--color-al-border)] hover:border-[var(--color-al-accent-hi)] text-[var(--color-al-text-mute)] hover:text-[var(--color-al-accent-hi)] flex items-center gap-1.5">
                <Icon name="folder" className="w-3.5 h-3.5" /><span>Browse</span>
            </button>
            <button onClick={onAnalyze} disabled={busy || !path}
                className="h-8 px-4 mono text-xs bg-[var(--color-al-accent)] text-[var(--color-al-bg)] font-semibold hover:bg-[var(--color-al-accent-hi)] disabled:opacity-40 flex items-center gap-1.5">
                {busy ? <><Spinner /><span>Analyzing</span></>
                      : <><Icon name="analyze" className="w-3.5 h-3.5" /><span>Analyze</span></>}
            </button>
        </div>
    )
}
function Spinner() {
    return (
        <span className="inline-block w-3.5 h-3.5 border-2 border-current border-t-transparent rounded-full"
              style={{ animation: "spin 0.7s linear infinite" }} />
    )
}

// ==========================================================================
// Welcome screen (no analysis loaded yet)
// ==========================================================================
function Welcome({ onOpen, recent, onPickRecent }: {
    onOpen: () => void; recent: string[]; onPickRecent: (p: string) => void
}) {
    const bgRef = useRef<HTMLDivElement>(null)
    // Cursor tracking: sets --mx / --my on the background div; CSS radial-
    // gradient centered on that point paints the accent glow.
    function onMouseMove(e: React.MouseEvent<HTMLDivElement>) {
        const el = bgRef.current; if (!el) return
        const r = el.getBoundingClientRect()
        el.style.setProperty("--mx", `${e.clientX - r.left}px`)
        el.style.setProperty("--my", `${e.clientY - r.top}px`)
    }
    return (
        <div ref={bgRef} onMouseMove={onMouseMove}
             className="relative flex-1 min-h-0 flex items-center justify-center px-8 grid-bg overflow-hidden">
            <div className="absolute inset-0 pointer-events-none"
                 style={{
                     background: "radial-gradient(600px circle at var(--mx, 50%) var(--my, 50%), rgba(62,224,208,0.10), transparent 60%)",
                 }} />
            <div className="absolute inset-0 pointer-events-none constellation" />
            <div className="max-w-2xl w-full text-center">
                <img src="/logo.png" alt="" className="h-20 w-20 mx-auto mb-6 opacity-90" />
                <h2 className="text-2xl font-semibold tracking-wider mb-2">Welcome to Aletheia</h2>
                <p className="text-sm text-[var(--color-al-text-mute)] mb-8 max-w-md mx-auto">
                    Defensive reverse-engineering workbench. Drop a Windows PE, recovered artifact (.alrec), or VM fixture (.alvm)
                    onto the window, or open one from disk to get started.
                </p>
                <div className="grid grid-cols-1 md:grid-cols-2 gap-3 mb-6">
                    <ActionCard icon="folder" title="Open Sample" desc="Pick a PE, recovered artifact, or VM fixture" shortcut="Ctrl+O" onClick={onOpen} accent />
                    <ActionCard icon="sparkle" title="Try Sample"
                        desc="Analyze C:\Windows\System32\notepad.exe"
                        onClick={() => onPickRecent(String.raw`C:\Windows\System32\notepad.exe`)} />
                </div>
                {recent.length > 0 && (
                    <div className="text-left">
                        <h3 className="text-[10px] uppercase tracking-widest text-[var(--color-al-text-mute)] mb-2 flex items-center gap-1.5">
                            <Icon name="file" className="w-3 h-3" /> Recent
                        </h3>
                        <ul className="border border-[var(--color-al-border)]">
                            {recent.slice(0, 6).map((p, i) => (
                                <li key={i}>
                                    <button onClick={() => onPickRecent(p)}
                                        className="w-full flex items-center gap-3 px-3 py-2 text-left hover:bg-[var(--color-al-surface)] group">
                                        <Icon name="file" className="w-4 h-4 text-[var(--color-al-text-mute)] group-hover:text-[var(--color-al-accent)]" />
                                        <span className="text-sm truncate">{basename(p)}</span>
                                        <span className="mono text-[10px] text-[var(--color-al-text-mute)] truncate ml-auto max-w-[280px]">{p}</span>
                                    </button>
                                </li>
                            ))}
                        </ul>
                    </div>
                )}
            </div>
        </div>
    )
}
function ActionCard({ icon, title, desc, shortcut, onClick, accent }: {
    icon: IconName; title: string; desc: string; shortcut?: string; onClick: () => void; accent?: boolean
}) {
    return (
        <button onClick={onClick}
            className={"clickable rise-on-hover text-left p-4 border flex gap-3 items-start " + (accent
                ? "border-[var(--color-al-accent)] bg-[var(--color-al-surface)] hover:bg-[var(--color-al-surface-2)]"
                : "border-[var(--color-al-border)] bg-[var(--color-al-surface)] hover:border-[var(--color-al-accent-hi)]")}>
            <span className={accent ? "text-[var(--color-al-accent)]" : "text-[var(--color-al-text-mute)]"}>
                <Icon name={icon} className="w-5 h-5" />
            </span>
            <div className="flex-1">
                <div className={"text-sm font-medium mb-0.5 " + (accent ? "text-[var(--color-al-accent)]" : "")}>{title}</div>
                <div className="text-xs text-[var(--color-al-text-mute)]">{desc}</div>
            </div>
            {shortcut && <span className="mono text-[10px] text-[var(--color-al-text-mute)] border border-[var(--color-al-border)] px-1.5 py-0.5">{shortcut}</span>}
        </button>
    )
}

// ==========================================================================
// Workbench + panes
// ==========================================================================
function Workbench({ analysis, disasm, functions, referenceVisits, functionBusy, disasmError, selectionEpoch, selectedFn, setSelectedFn, busy, loadedPath, functionNames, analystName, publicSymbols, pdbBusy, onLoadPdb, libraryScan, onRename, focusedCallSite, functionComment, onComment, functionSignature, onSignature, bookmarks, onToggleBookmark, canShowImageStrings, active = true }: {
    analysis: Analysis | null; disasm: DisasmView | null; busy: boolean
    functions: FunctionCandidate[] | null; functionBusy: boolean; disasmError: string | null
    referenceVisits: ReferenceVisit[]
    selectionEpoch: number
    selectedFn: number | null; setSelectedFn: (n: number | null, callSite?: number) => void
    focusedCallSite: number | null
    loadedPath: string | null
    functionNames: ReadonlyMap<number, string>; onRename: (address: number, name: string) => void
    analystName?: string; publicSymbols?: PublicSymbols; pdbBusy: boolean; onLoadPdb: () => void
    libraryScan: LibraryScan
    functionComment?: string; onComment: (address: number, text: string) => void
    functionSignature?: Signature; onSignature: (address: number, signature: Signature | null) => void
    bookmarks: Bookmark[]; onToggleBookmark: (bookmark: Bookmark) => void
    canShowImageStrings?: boolean
    active?: boolean
}) {
    // Rail widths persist per-viewer via localStorage. Wrapped in a try so a
    // sandboxed / cleared / cross-origin environment falls back to defaults
    // instead of throwing on mount.
    const [leftW,  setLeftW ] = useState(() => persistedNumber("al.leftW",  280, 200, 500))
    const [rightW, setRightW] = useState(() => persistedNumber("al.rightW", 340, 260, 560))
    const [hexRequest, setHexRequest] = useState<{ span: Span; selectionEpoch: number } | null>(null)
    const [assemblyRequest, setAssemblyRequest] = useState<{ address: number; selectionEpoch: number } | null>(null)
    const [hexSelectedOffset, setHexSelectedOffset] = useState<number | null>(null)
    const [navigation, setNavigation] = useState(emptyNavigationHistory)
    const [behavior, setBehavior] = useState<BehaviorEvidence>()
    const exportEvidence = async (reports: TriageEvidence, signal: AbortSignal) => {
        if (!analysis || !loadedPath) return null
        const { session_id: sessionId, sample_sha256: sha256, sample_byte_count: size } = analysis
        if (!sessionId || !sha256 || size === undefined) throw new Error("The sample has no pinned identity.")
        const metadata = await staticRequests.enqueue("evidenceExport", queued =>
            loadPeMetadata(loadedPath, sessionId, AbortSignal.any([signal, queued])))
        signal.throwIfAborted()
        const bundle = await buildStixBundle({ sessionId, name: basename(loadedPath), sha256, size }, metadata, reports, behavior)
        signal.throwIfAborted()
        const saved = await invoke<string | null>("export_stix_evidence", { path: loadedPath, sessionId, bundle })
        return saved ? basename(saved) : null
    }
    const addressMap = useMemo<PeAddressMap | undefined>(() => {
        if (!analysis?.pe.ok || analysis.recovered || analysis.fixture_vm || !analysis.sample_byte_count) return undefined
        return { sections: analysis.pe.sections, headerBytes: analysis.pe.size_of_headers ?? 0, fileBytes: analysis.sample_byte_count }
    }, [analysis])
    const decoded = useMemo(() => new Set(disasm?.instructions.map(instruction => instruction.address)), [disasm])
    const initialLocation: AnalystLocation | undefined = selectedFn === null ? undefined
        : { kind: "code", entry: selectedFn, instruction: focusedCallSite ?? undefined }
    const currentLocation = navigation.entries[navigation.index] ?? initialLocation
    const peCode = analysis?.pe.machine === 0x8664 || analysis?.pe.machine === 0x014c
    const supportsBookmarks = peCode && addressMap !== undefined && Boolean(analysis?.session_id)
    const currentBookmark = supportsBookmarks && analysis && currentLocation
        && (currentLocation.kind === "hex" || (!functionBusy && currentLocation.entry === selectedFn
            && decoded.has(currentLocation.instruction ?? currentLocation.entry)))
        ? bookmarkForLocation(currentLocation, addressMap, analysis.pe.image_base) : undefined
    const record = (location: AnalystLocation) => setNavigation(history => recordLocation(history, initialLocation, location))
    const recordInstruction = (instruction: number) => {
        if (selectedFn !== null) record({ kind: "code", entry: selectedFn, instruction })
    }
    const recordOffset = (offset: number) => record({ kind: "hex", offset })
    const openSection = (span: Span) => {
        if (addressMap && span.file_offset < addressMap.fileBytes) {
            recordOffset(span.file_offset)
            setHexRequest({ span, selectionEpoch })
        }
    }
    const openLocation = (location: AnalystLocation) => {
        if (location.kind === "hex") {
            setHexRequest({ span: { file_offset: location.offset, size: 1 }, selectionEpoch })
            return
        }
        const instruction = location.instruction ?? location.entry
        if (!functionBusy && location.entry === selectedFn && decoded.has(instruction)) {
            setAssemblyRequest({ address: instruction, selectionEpoch })
        } else {
            setSelectedFn(location.entry, instruction)
        }
    }
    const navigate = (location: AnalystLocation) => {
        if (!busy) { record(location); openLocation(location) }
    }
    const selectFunction = (entry: number | null, instruction?: number) => {
        if (entry !== null) navigate({ kind: "code", entry, instruction })
    }
    const stepNavigation = (delta: number) => {
        const index = navigation.index + delta
        const location = navigation.entries[index]
        if (busy || !location) return
        setNavigation({ ...navigation, index })
        openLocation(location)
    }
    const activeHexSection = addressMap && hexSelectedOffset !== null ? rawSection(addressMap, hexSelectedOffset) : undefined
    useEffect(() => { try { localStorage.setItem("al.leftW",  String(leftW))  } catch {} }, [leftW])
    useEffect(() => { try { localStorage.setItem("al.rightW", String(rightW)) } catch {} }, [rightW])

    return (
        <div className="flex-1 min-h-0 flex fade-in">
            <div style={{ width: leftW, flexShrink: 0 }} className="min-h-0">
                <LeftRail analysis={analysis} functions={functions} busy={busy}
                          selectedFn={selectedFn} setSelectedFn={selectFunction} functionNames={functionNames} onRename={onRename}
                          analystName={analystName} publicSymbols={publicSymbols} pdbBusy={pdbBusy} onLoadPdb={onLoadPdb}
                          loadedPath={loadedPath} libraryScan={libraryScan}
                          onSectionHex={addressMap ? openSection : undefined}
                          activeSectionOffset={activeHexSection?.raw_ptr}
                          functionComment={functionComment} onComment={onComment}
                          functionSignature={functionSignature} onSignature={onSignature} />
            </div>
            <Splitter direction="col" onDrag={d => setLeftW(w => clamp(w + d, 200, 500))} />
            <div className="flex flex-1 min-w-0 min-h-0 flex-col">
                {(analysis?.pe.ok || analysis?.recovered || analysis?.fixture_vm) &&
                    <NavigationBar disabled={busy || !active} previous={navigation.entries[navigation.index - 1]}
                                   next={navigation.index < 0 ? undefined : navigation.entries[navigation.index + 1]}
                                   resolve={query => resolveLocation(query, { base: analysis.pe.image_base, map: addressMap,
                                       candidates: functions, names: functionNames, selected: selectedFn, instructions: decoded,
                                       peCode })}
                                   onNavigate={navigate} onBack={() => stepNavigation(-1)} onForward={() => stepNavigation(1)}
                                   bookmarks={supportsBookmarks ? {
                                       items: bookmarks, current: currentBookmark, onToggle: onToggleBookmark,
                                       locate: bookmark => bookmarkLocation(bookmark, analysis.pe.image_base),
                                       name: bookmark => bookmark.kind === "code"
                                           ? functionNames.get(analysis.pe.image_base + bookmark.entry_rva) : undefined,
                                   } : undefined} />}
                <div className="min-h-0 flex-1"><Center disasm={disasm} busy={busy} functionBusy={functionBusy} disasmError={disasmError}
                        shortcutsEnabled={active}
                        selectionEpoch={selectionEpoch}
                        loadedPath={loadedPath} sessionId={analysis?.session_id} selectedFn={selectedFn}
                        functions={functions} referenceVisits={referenceVisits}
                        focusedCallSite={focusedCallSite}
                        functionSignature={functionSignature}
                        nativeWin64={analysis?.pe.ok && analysis.pe.machine === 0x8664}
                        canShowPdbTypes={analysis?.pe.ok && analysis.pe.machine === 0x8664 && !analysis.recovered && !analysis.fixture_vm}
                        canImportBackend={analysis?.pe.machine === 0x8664 || analysis?.pe.machine === 0x014c}
                        canScanYara={analysis?.yara_rules_available}
                        canShowImageStrings={canShowImageStrings}
                        metadataImageBase={analysis?.pe.ok && !analysis.recovered && !analysis.fixture_vm ? analysis.pe.image_base : undefined}
                        sampleSha256={analysis?.sample_sha256}
                        exportEvidence={analysis?.pe.ok && analysis.session_id && loadedPath ? exportEvidence : undefined}
                        addressMap={addressMap} hexRequest={hexRequest} onHexSelection={setHexSelectedOffset}
                        assemblyRequest={assemblyRequest} onCodeLocation={recordInstruction} onHexLocation={recordOffset}
                        setSelectedFn={selectFunction}
                        functionName={selectedFn === null ? undefined : functionNames.get(selectedFn)} /></div>
            </div>
            <Splitter direction="col" onDrag={d => setRightW(w => clamp(w - d, 260, 560))} />
            <div style={{ width: rightW, flexShrink: 0 }} className="flex min-h-0 flex-col">
                <RightRail analysis={analysis} busy={busy} loadedPath={loadedPath} onSelect={selectFunction} onBehavior={setBehavior} />
            </div>
        </div>
    )
}

// ---------------------------------------------------------------------------
// Splitter — pane divider you drag to resize the rails / center split.
// direction="col" = vertical bar between horizontally-arranged panes (drag
//                   left/right); direction="row" = horizontal bar between
//                   vertically-stacked panes (drag up/down).
// The bar itself is 1px wide; the hit-target is 5px (using padding+negative
// margin so the layout stays exact-pixel).
// ---------------------------------------------------------------------------
function Splitter({ direction, onDrag }: { direction: "col" | "row"; onDrag: (delta: number) => void }) {
    // Pointer events + setPointerCapture bind the drag stream to the splitter
    // element itself. That's the fix for two related bugs from the old
    // window-listener implementation: (a) mouse-wheel on a scroll container
    // *under* the pointer during drag could steal focus / interrupt the
    // stream, and (b) letting up over a different iframe / element sometimes
    // never delivered mouseup at all.
    const last = useRef(0)
    const captured = useRef(false)
    const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
        e.preventDefault()
        e.stopPropagation()
        e.currentTarget.setPointerCapture(e.pointerId)
        captured.current = true
        last.current = direction === "col" ? e.clientX : e.clientY
        document.body.style.cursor = direction === "col" ? "col-resize" : "row-resize"
        document.body.style.userSelect = "none"
    }
    const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
        if (!captured.current) return
        const now = direction === "col" ? e.clientX : e.clientY
        const delta = now - last.current
        last.current = now
        if (delta !== 0) onDrag(delta)
    }
    const onPointerUp = (e: React.PointerEvent<HTMLDivElement>) => {
        if (!captured.current) return
        captured.current = false
        try { e.currentTarget.releasePointerCapture(e.pointerId) } catch {}
        document.body.style.cursor = ""
        document.body.style.userSelect = ""
    }
    // 4px visible bar with hover/active accent + wider 8px hit target via
    // negative-inset overlay. `touch-none` prevents mobile-style pan-scroll
    // from intercepting the drag on hybrid devices.
    const cls = direction === "col"
        ? "w-1 shrink-0 bg-[var(--color-al-surface-3)] hover:bg-[var(--color-al-accent)] transition-colors relative cursor-col-resize touch-none"
        : "h-1 shrink-0 bg-[var(--color-al-surface-3)] hover:bg-[var(--color-al-accent)] transition-colors relative cursor-row-resize touch-none"
    const hitCls = direction === "col"
        ? "absolute inset-y-0 -left-1 -right-1"
        : "absolute inset-x-0 -top-1 -bottom-1"
    return (
        <div
            className={cls}
            onPointerDown={onPointerDown}
            onPointerMove={onPointerMove}
            onPointerUp={onPointerUp}
            onPointerCancel={onPointerUp}
            title={direction === "col" ? "Drag to resize the rails" : "Drag to resize the split — up shrinks the top pane, down grows it"}
        >
            <div className={hitCls} />
        </div>
    )
}
function clamp(v: number, lo: number, hi: number) { return Math.max(lo, Math.min(hi, v)) }
function persistedNumber(key: string, fallback: number, lo: number, hi: number): number {
    try {
        const v = localStorage.getItem(key)
        if (v == null) return fallback
        const n = Number(v)
        return Number.isFinite(n) ? clamp(n, lo, hi) : fallback
    } catch {
        return fallback
    }
}

function LeftRail({ analysis, functions, busy, selectedFn, setSelectedFn, functionNames, analystName, publicSymbols, pdbBusy, onLoadPdb, loadedPath, libraryScan, onSectionHex, activeSectionOffset, onRename, functionComment, onComment, functionSignature, onSignature }: {
    analysis: Analysis | null; functions: FunctionCandidate[] | null; busy: boolean
    selectedFn: number | null; setSelectedFn: (n: number | null, callSite?: number) => void
    functionNames: ReadonlyMap<number, string>; onRename: (address: number, name: string) => void
    analystName?: string; publicSymbols?: PublicSymbols; pdbBusy: boolean; onLoadPdb: () => void
    loadedPath: string | null; libraryScan: LibraryScan
    onSectionHex?: (span: Span) => void; activeSectionOffset?: number
    functionComment?: string; onComment: (address: number, text: string) => void
    functionSignature?: Signature; onSignature: (address: number, signature: Signature | null) => void
}) {
    const [tab, setTab] = useState<"functions" | "sections" | "callers">("functions")
    const [query, setQuery] = useState("")
    const [hideLibraries, setHideLibraries] = useState(false)
    const selected = functions?.find(fn => fn.address === selectedFn)
    const selectedEvidence = selected ? describeFunctionEvidence(selected) : []
    const libraryReport = libraryScan?.report
    const switchTab = (next: typeof tab) => { setTab(next); setQuery("") }
    return (
        <div className="border-r border-[var(--color-al-border)] bg-[var(--color-al-surface)] flex flex-col min-h-0">
            <div className="flex flex-wrap items-center border-b border-[var(--color-al-border)]">
                <RailTab icon="target" label="Functions" active={tab === "functions"} onClick={() => switchTab("functions")} />
                <RailTab icon="external" label="Callers" active={tab === "callers"} onClick={() => switchTab("callers")} />
                {!analysis?.recovered && !analysis?.fixture_vm && <RailTab icon="layers" label="Sections" active={tab === "sections"} onClick={() => switchTab("sections")} />}
            </div>
            {!busy && tab === "functions" && analysis?.pe.ok && analysis.session_id &&
                (analysis.pe.machine === 0x8664 || analysis.pe.machine === 0x014c) &&
                <div className="flex flex-wrap items-center gap-x-3 px-3 py-1 text-[11px]">
                    <button type="button" disabled={pdbBusy} className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50" onClick={onLoadPdb}>
                        {pdbBusy ? "Loading PDB…" : publicSymbols ? "Refresh public PDB" : "Load public PDB"}
                    </button>
                    {publicSymbols && <span className="truncate text-[var(--color-al-text-mute)]" title={publicSymbols.identity.name}>
                        {publicSymbols.functions.length.toLocaleString()} named addresses
                    </span>}
                    {analysis.pe.machine === 0x8664 && libraryScan &&
                        <button type="button" disabled={libraryScan.busy} className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50" onClick={libraryScan.run}>
                            {libraryScan.busy ? "Matching libraries…" : libraryReport ? "Rescan libraries" : "Identify library functions"}
                        </button>}
                    {libraryReport && <span role="status" className="text-[var(--color-al-text-mute)]">
                        {libraryReport.matches.length.toLocaleString()} library matches
                        {libraryReport.ambiguous_candidates > 0 && ` · ${libraryReport.ambiguous_candidates.toLocaleString()} ambiguous`}
                        {libraryReport.omitted_matches > 0 && ` · ${libraryReport.omitted_matches.toLocaleString()} omitted`}
                    </span>}
                    {!!libraryReport?.matches.length && <label className="flex items-center gap-1">
                        <input type="checkbox" checked={hideLibraries} onChange={event => setHideLibraries(event.target.checked)} />
                        Hide library matches
                    </label>}
                </div>}
            <div className="px-2 pt-2 pb-1">
                <div className="flex items-center bg-[var(--color-al-bg)] border border-[var(--color-al-border)] focus-within:border-[var(--color-al-accent)] h-7 px-2 gap-1.5">
                    <Icon name="search" className="w-3 h-3 text-[var(--color-al-text-mute)]" />
                    <input value={query} onChange={(e) => setQuery(e.target.value)} spellCheck={false}
                        placeholder={`filter ${tab}...`}
                        className="flex-1 bg-transparent mono text-[11px] focus:outline-none selectable-text" />
                </div>
            </div>
            {!busy && tab === "functions" && selectedEvidence.length > 0 && (
                <div aria-label="Function discovery evidence" className="px-3 pt-1 text-[11px] text-[var(--color-al-text-mute)]">
                    {selectedEvidence.join(" · ")}
                </div>
            )}
            {!busy && tab === "functions" && selected && selectedFn !== null
                && (analysis?.pe.machine === 0x8664 || analysis?.pe.machine === 0x014c) && (
                    <FunctionAnnotations key={selectedFn} name={analystName} comment={functionComment}
                                         signature={functionSignature} onSignature={signature => onSignature(selectedFn, signature)}
                                         defaultName={`func_${(selectedFn - analysis.pe.image_base).toString(16)}`}
                                         onEdit={(field, text) => field === "name" ? onRename(selectedFn, text) : onComment(selectedFn, text)} />
            )}
            {!busy && tab === "functions" && selected?.publicPdb && publicSymbols &&
                <details aria-label="Public PDB evidence" className="px-3 py-1 text-[11px]">
                    <summary className="cursor-pointer text-[var(--color-al-accent)]">Public PDB evidence</summary>
                    <div className="selectable-text break-all text-[var(--color-al-text-mute)]">
                        <div>{publicSymbols.identity.name} · {publicSymbols.identity.guid} · Age {publicSymbols.pdb_linker_age}</div>
                        <div>SHA-256 {publicSymbols.pdb_sha256}</div>
                        <div>PE RVA {hex(selected.publicPdb.rva)} · File offset {hex(selected.publicPdb.file_offset)}</div>
                        <ul className="max-h-28 overflow-auto mono">
                            {selected.publicPdb.symbols.map(symbol => <li key={symbol.record_offset}>
                                {symbol.demangled?.display && <div>{symbol.demangled.display}</div>}
                                {symbol.name} · PDB {symbol.pdb_section}:{hex(symbol.pdb_offset)} · Record {hex(symbol.record_offset)}
                            </li>)}
                        </ul>
                    </div>
                </details>}
            {!busy && tab === "functions" && selected?.library && libraryReport && loadedPath && analysis?.session_id &&
                <LibraryDetails key={`${analysis.session_id}:${selected.address}`} match={selected.library}
                                path={loadedPath} sessionId={analysis.session_id} toolset={libraryReport.toolset} sdk={libraryReport.sdk} />}
            <div className="flex-1 min-h-0 overflow-y-auto">
                {busy && <SkeletonList rows={12} />}
                {!busy && tab === "functions" &&
                    <>
                        {(analysis?.function_catalog?.warnings ?? analysis?.x64_function_table?.warnings)?.map(warning => (
                            <div key={warning} role="status" className="px-3 py-1 text-[11px] text-[var(--color-al-warn)]">{warning}</div>
                        ))}
                        {publicSymbols?.warnings.map(warning => <div key={warning} role="status" className="px-3 py-1 text-[11px] text-[var(--color-al-warn)]">{warning}</div>)}
                        {libraryReport?.warnings.map(warning => <div key={warning} role="status" className="px-3 py-1 text-[11px] text-[var(--color-al-warn)]">{warning}</div>)}
                        <FunctionsList key={`${query}:${hideLibraries && !!libraryReport}`} functions={functions} hideLibraries={hideLibraries && !!libraryReport}
                                       query={query} selected={selectedFn} onSelect={setSelectedFn} functionNames={functionNames} />
                    </>}
                {!busy && tab === "sections" &&
                    <SectionsList sections={analysis?.pe.sections ?? []}
                                  entrySection={analysis?.pe.entry_section ?? null} query={query}
                                  onHex={onSectionHex} activeOffset={activeSectionOffset} />}
                {!busy && tab === "callers" &&
                    <CallersList key={`${selectedFn}:${query}`} selected={selected} functionNames={functionNames}
                                 query={query} onSelect={setSelectedFn} />}
            </div>
        </div>
    )
}

function LibraryDetails({ match, path, sessionId, toolset, sdk }: {
    match: LibraryFunction; path: string; sessionId: string; toolset: string; sdk: string
}) {
    const [preview, setPreview] = useState<Preview | null>(null)
    return (
        <details aria-label="Library fingerprint evidence" className="px-3 py-1 text-[11px]">
            <summary className="cursor-pointer text-[var(--color-al-accent)]">Library fingerprint evidence</summary>
            <div className="selectable-text break-all text-[var(--color-al-text-mute)]">
                {match.demangled && <div>{match.demangled.display}</div>}
                <div>{match.name} · {match.archive.name} · MSVC {toolset} · SDK {sdk}</div>
                <div>Archive offset {hex(match.archive_file_offset)} · SHA-256 {match.archive.sha256}</div>
                <div>Matched {match.body.size} bytes · Sample offset {hex(match.body.file_offset)}</div>
                <div>Body SHA-256 {match.body_sha256}</div>
                <button type="button" className="text-[var(--color-al-accent)] hover:underline"
                        onClick={() => setPreview({ evidence: { label: "Matched library body", span: match.body }, page: 0 })}>
                    Matched bytes
                </button>
                {match.call_site && <> · <button type="button" className="text-[var(--color-al-accent)] hover:underline"
                        onClick={() => {
                            const span = match.call_site
                            if (span) setPreview({ evidence: { label: "Observed call bytes", span }, page: 0 })
                        }}>Observed call bytes</button></>}
            </div>
            {preview && <BytePreview path={path} sessionId={sessionId} preview={preview} onChange={setPreview} />}
        </details>
    )
}

const discoveryLabels: Record<PeFunctionSource, string> = {
    entry: "Entry point", export: "Export", tls_callback: "TLS callback", guard_cf: "Guard CF", exception_range: "Unwind range",
}

function describeFunctionEvidence(candidate: FunctionCandidate) {
    const sources = candidate.sources ?? []
    const labels = sources.map(source => discoveryLabels[source])
    if (candidate.isEntry && !sources.includes("entry")) labels.unshift(discoveryLabels.entry)
    if (candidate.unwindEnd !== undefined && !sources.includes("exception_range")) labels.push(discoveryLabels.exception_range)
    if (candidate.references.length) labels.push("Observed direct call")
    if (candidate.visitPartial !== undefined) labels.push(candidate.visitPartial ? "Partial traversal" : "Analyzed")
    if (candidate.publicPdb) labels.push("Public PDB")
    if (candidate.library) labels.push("Library fingerprint")
    return labels
}

function CallersList({ selected, functionNames, query, onSelect }: {
    selected?: FunctionCandidate; functionNames: ReadonlyMap<number, string>; query: string
    onSelect: (context: number, site: number) => void
}) {
    const [visible, setVisible] = useState(100)
    if (!selected) return <EmptyPane icon="target" msg="Select a function to see its callers." />
    if (!selected.references.length) return <EmptyPane icon="external" msg="No direct calls observed." />
    const needle = query.trim().toLowerCase()
    const matches = selected.references.filter(site => addr(site.address).includes(needle)
        || addr(site.context).includes(needle) || functionNames.get(site.context)?.toLowerCase().includes(needle))
    if (!matches.length) return <EmptyPane icon="search" msg="No callers match." />
    return (
        <div className="py-1">
            <div className="px-3 py-1 text-[11px] text-[var(--color-al-text-mute)]">
                {selected.references.length} observed call {selected.references.length === 1 ? "site" : "sites"} to{" "}
                <span className="mono">{functionNames.get(selected.address) ?? addr(selected.address)}</span>
            </div>
            <ul>
                {matches.slice(0, visible).map(site => (
                    <li key={site.address}>
                        <button type="button" onClick={() => onSelect(site.context, site.address)}
                                className="w-full text-left flex flex-wrap justify-between gap-x-3 px-3 py-1 mono text-xs hover:bg-[var(--color-al-surface-2)]"
                                title={`Open call at ${addr(site.address)} in analysis of ${addr(site.context)}`}>
                            <span className="text-[var(--color-al-accent)]">{addr(site.address)}</span>
                            <span className="truncate text-[var(--color-al-text-mute)]">{functionNames.get(site.context) ?? addr(site.context)}</span>
                        </button>
                    </li>
                ))}
            </ul>
            {visible < matches.length && (
                <button type="button" className="px-3 py-1 text-xs text-[var(--color-al-accent)] hover:underline"
                        onClick={() => setVisible(count => count + 100)}>Show more calls</button>
            )}
        </div>
    )
}

function FunctionAnnotations({ name, defaultName, comment, onEdit, signature, onSignature }: {
    name?: string; defaultName: string; comment?: string; onEdit: (field: AnnotationField, value: string) => void
    signature?: Signature; onSignature: (signature: Signature | null) => void
}) {
    const [draft, setDraft] = useState<{ field: AnnotationField; value: string } | null>(null)
    const [editingSignature, setEditingSignature] = useState(false)
    const buttonClass = "text-[11px] hover:underline text-[var(--color-al-accent)] shrink-0"
    const fieldClass = "min-w-24 flex-1 bg-[var(--color-al-bg)] px-1 py-0.5 mono text-xs border border-[var(--color-al-border)]"
    if (editingSignature) return (
        <SignatureEditor signature={signature} onApply={value => { onSignature(value); setEditingSignature(false) }}
                         onCancel={() => setEditingSignature(false)} />
    )
    if (draft === null) return (
        <div className="px-3 py-1 space-y-1">
            <div className="flex flex-wrap gap-x-3">
                <button type="button" className={buttonClass} onClick={() => setDraft({ field: "name", value: name ?? "" })}>Rename selected function</button>
                <button type="button" className={buttonClass} onClick={() => setDraft({ field: "comment", value: comment ?? "" })}>
                    {comment ? "Edit comment" : "Add comment"}
                </button>
                <button type="button" className={buttonClass} onClick={() => setEditingSignature(true)}>
                    {signature ? "Edit signature" : "Set signature"}
                </button>
            </div>
            {comment && <p className="max-h-24 overflow-y-auto whitespace-pre-wrap break-words selectable-text text-xs text-[var(--color-al-text-mute)]">{comment}</p>}
        </div>
    )
    const commentTooLong = draft.field === "comment" && new TextEncoder().encode(draft.value).length > MAX_COMMENT_BYTES
    const setValue = (value: string) => setDraft({ field: draft.field, value })
    return (
        <form className="flex flex-wrap items-center gap-2 px-3 py-1" onSubmit={event => {
            event.preventDefault()
            if (commentTooLong) return
            onEdit(draft.field, draft.value)
            setDraft(null)
        }} onKeyDown={event => { if (event.key === "Escape") setDraft(null) }}>
            {draft.field === "name" ? (
                <input autoFocus aria-label="Function name" title="Use a C-style identifier. Clear the name to restore the default."
                       pattern="[A-Za-z_][A-Za-z0-9_]{0,127}" maxLength={128} value={draft.value}
                       placeholder={defaultName} onChange={event => setValue(event.target.value)} className={fieldClass} />
            ) : (
                <textarea autoFocus aria-label="Function comment" rows={3} maxLength={MAX_COMMENT_BYTES} value={draft.value}
                          onChange={event => setValue(event.target.value)} className={fieldClass + " basis-full resize-y"} />
            )}
            {commentTooLong && <span role="alert" className="text-xs text-[var(--color-al-warn)]">Comments must fit in {MAX_COMMENT_BYTES} UTF-8 bytes.</span>}
            <button type="submit" className={buttonClass + " disabled:opacity-50"} disabled={commentTooLong}>Apply</button>
            <button type="button" className={buttonClass} onClick={() => setDraft(null)}>Cancel</button>
        </form>
    )
}

function SignatureEditor({ signature, onApply, onCancel }: {
    signature?: Signature; onApply: (signature: Signature | null) => void; onCancel: () => void
}) {
    const [returnType, setReturnType] = useState(signature?.return_type ?? "void")
    const [parameters, setParameters] = useState(signature ? formatParameters(signature) : "")
    const [error, setError] = useState<string | null>(null)
    const fieldClass = "w-full bg-[var(--color-al-bg)] p-1 mono text-xs border border-[var(--color-al-border)]"
    const buttonClass = "text-[11px] hover:underline text-[var(--color-al-accent)]"
    return (
        <form className="px-3 py-2 space-y-2" onSubmit={event => {
            event.preventDefault()
            const result = parseSignature(returnType, parameters)
            if (typeof result === "string") setError(result)
            else onApply(result)
        }} onKeyDown={event => { if (event.key === "Escape") onCancel() }}>
            <label className="block text-xs">Return type
                <input autoFocus className={fieldClass} value={returnType} maxLength={32}
                       onChange={event => { setReturnType(event.target.value); setError(null) }} />
            </label>
            <label className="block text-xs">Parameters
                <textarea className={fieldClass} value={parameters} rows={2} maxLength={1024}
                          placeholder="uint32_t count, void* buffer"
                          onChange={event => { setParameters(event.target.value); setError(null) }} />
            </label>
            <p className="text-[11px] text-[var(--color-al-text-mute)]">
                Use scalar types such as uint32_t, size_t, or double, and up to two pointer levels.
            </p>
            {error && <p role="alert" className="text-xs text-[var(--color-al-warn)]">{error}</p>}
            <div className="flex gap-3">
                <button type="submit" className={buttonClass}>Apply</button>
                {signature && <button type="button" className={buttonClass} onClick={() => onApply(null)}>Clear</button>}
                <button type="button" className={buttonClass} onClick={onCancel}>Cancel</button>
            </div>
        </form>
    )
}
function RailTab({ icon, label, active, onClick }: { icon: IconName; label: string; active: boolean; onClick: () => void }) {
    return (
        <button type="button" aria-pressed={active} onClick={onClick}
            className={"px-2 h-9 text-[11px] font-medium uppercase flex items-center gap-1.5 " + (active
                ? "text-[var(--color-al-accent)] border-b-2 border-[var(--color-al-accent)]"
                : "text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)]")}>
            <Icon name={icon} className="w-3.5 h-3.5" />
            {label}
        </button>
    )
}
function SkeletonList({ rows }: { rows: number }) {
    return (
        <div className="py-1 px-3 space-y-1.5">
            {Array.from({ length: rows }).map((_, i) => (
                <div key={i} className="skeleton h-4" style={{ width: `${45 + ((i * 37) % 50)}%` }} />
            ))}
        </div>
    )
}

function FunctionsList({ functions, query, selected, onSelect, functionNames, hideLibraries = false }: {
    functions: FunctionCandidate[] | null; query: string
    selected: number | null; onSelect: (n: number) => void
    functionNames: ReadonlyMap<number, string>
    hideLibraries?: boolean
}) {
    const pageSize = 200
    const [offset, setOffset] = useState(0)
    const funcs = useMemo(() => {
        const q = query.toLowerCase()
        return (functions ?? [])
            .filter(f => !hideLibraries || !f.library || f.address === selected)
            .filter(f => !q || f.address.toString(16).includes(q) || (f.isEntry && "entry".includes(q))
                || functionNames.get(f.address)?.toLowerCase().includes(q)
                || f.publicPdb?.symbols.some(symbol => symbol.name.toLowerCase().includes(q)
                    || symbol.demangled?.display.toLowerCase().includes(q))
                || f.library?.name.toLowerCase().includes(q)
                || f.library?.demangled?.display.toLowerCase().includes(q)
                || describeFunctionEvidence(f).some(label => label.toLowerCase().includes(q)))
    }, [functions, query, functionNames, hideLibraries, selected])
    if (!functions) return <EmptyPane icon="target" msg="Analyze a binary to populate." />
    if (funcs.length === 0) return <EmptyPane icon="search" msg="No functions match." />
    const start = Math.min(offset, Math.floor((funcs.length - 1) / pageSize) * pageSize)
    const end = Math.min(start + pageSize, funcs.length)
    return (
        <>
        {funcs.length > pageSize && (
            <div className="flex items-center justify-between gap-2 px-3 py-1 text-[11px] text-[var(--color-al-text-mute)]">
                <button type="button" disabled={start === 0} onClick={() => setOffset(start - pageSize)}>Previous</button>
                <span>{start + 1}–{end} of {funcs.length}</span>
                <button type="button" disabled={end === funcs.length} onClick={() => setOffset(end)}>Next</button>
            </div>
        )}
        <ul className="py-1">
            {funcs.slice(start, end).map(f => (
                <li key={f.address}>
                    <button onClick={() => onSelect(f.address)}
                        className={"clickable w-full text-left flex items-center gap-2 mono text-xs px-3 py-1 " + (selected === f.address
                            ? "bg-[var(--color-al-surface-2)] text-[var(--color-al-accent)] border-l-2 border-[var(--color-al-accent)]"
                            : "text-[var(--color-al-text)] hover:bg-[var(--color-al-surface-2)] border-l-2 border-transparent")}>
                        <Icon name="target" className="w-3 h-3 text-[var(--color-al-text-mute)] flex-shrink-0" />
                        <span className="flex-1 truncate" title={[addr(f.address), ...describeFunctionEvidence(f)].join(" · ")}>
                            {functionNames.get(f.address) ?? addr(f.address)}
                        </span>
                        {f.sources?.includes("export") && <Pill color="mute">export</Pill>}
                        {f.sources?.includes("tls_callback") && !f.sources.includes("export") && <Pill color="mute">TLS</Pill>}
                        {f.sources?.includes("guard_cf") && !f.sources.includes("tls_callback") && !f.sources.includes("export")
                            && <Pill color="mute">CFG</Pill>}
                        {f.isEntry && <Pill color="warn">entry</Pill>}
                        {f.unwindEnd !== undefined && <span title={`PE unwind range ${hex(f.address)}–${hex(f.unwindEnd)} (exclusive)`}><Pill color="mute">unwind</Pill></span>}
                        {f.references.length > 0 && <Pill color="mute">{f.references.length}x</Pill>}
                    </button>
                </li>
            ))}
        </ul>
        </>
    )
}

function SectionsList({ sections, entrySection, query, onHex, activeOffset }: {
    sections: Section[]; entrySection: string | null; query: string
    onHex?: (span: Span) => void; activeOffset?: number
}) {
    const filtered = useMemo(() => {
        const q = query.toLowerCase()
        return sections.filter(s => !q || s.name.toLowerCase().includes(q))
    }, [sections, query])
    if (sections.length === 0) return <EmptyPane icon="layers" msg="Analyze a binary to populate." />
    if (filtered.length === 0) return <EmptyPane icon="search" msg="No sections match." />
    return (
        <ul className="py-1">
            {filtered.map((s, i) => (
                <li key={i} aria-current={activeOffset === s.raw_ptr || undefined}
                    className={`mono text-xs px-3 py-1.5 ${activeOffset === s.raw_ptr ? "bg-[var(--color-al-surface-2)]" : "hover:bg-[var(--color-al-surface-2)]"}`}>
                    <div className="flex items-center gap-2 mb-1">
                        <Icon name="layers" className="w-3 h-3 text-[var(--color-al-text-mute)] flex-shrink-0" />
                        <span className="text-[var(--color-al-accent)] flex-1 truncate">{s.name}</span>
                        <span className="text-[var(--color-al-text-mute)] text-[10px]">{flags(s)}</span>
                        {s.name === entrySection && <Pill color="warn">entry</Pill>}
                    </div>
                    <EntropyBar entropy={s.entropy} />
                    {onHex && s.raw_ptr > 0 && s.raw_size > 0 &&
                        <button type="button" className="mt-1 text-[11px] text-[var(--color-al-accent)] hover:underline"
                                aria-label={`Open ${s.name} in Hex`} onClick={() => onHex({ file_offset: s.raw_ptr, size: s.raw_size })}>
                            Open in Hex
                        </button>}
                </li>
            ))}
        </ul>
    )
}
function EntropyBar({ entropy }: { entropy: number }) {
    const pct = Math.min(100, Math.max(0, (entropy / 8) * 100))
    const color = entropy >= 7.2 ? "var(--color-al-warn)"
                : entropy >= 6.5 ? "var(--color-al-accent-hi)"
                : "var(--color-al-text-mute)"
    return (
        <div className="flex items-center gap-2">
            <div className="flex-1 h-1 bg-[var(--color-al-bg)] border border-[var(--color-al-border)]">
                <div className="h-full" style={{ width: `${pct}%`, background: color }} />
            </div>
            <span className={"text-[10px] " + entropyClass(entropy)}>{entropy.toFixed(2)}</span>
        </div>
    )
}

type CodeView = "assembly" | "references" | "blocks" | "cfg" | "hex" | "metadata" | "triage" | "types"
type ReferenceScope = "instruction" | "function"
type CoverageSelection = { sessionId: string; logPath: string; moduleId: number }
type CoverageReport = {
    sample_sha256: string
    coverage_sha256: string
    module_id: number
    reported_module_path: string
    recorded_image_base: string
    unmatched_record_count: number
    executed_blocks: { start_va: number; end_va: number }[]
}

function Center({ disasm, busy, functionBusy, disasmError, selectionEpoch, loadedPath, sessionId, selectedFn, functionName, focusedCallSite, functionSignature, setSelectedFn, nativeWin64, canShowPdbTypes, canScanYara, canShowImageStrings, canImportBackend, metadataImageBase, sampleSha256, addressMap, hexRequest, onHexSelection, assemblyRequest, onCodeLocation, onHexLocation, exportEvidence, functions, referenceVisits, shortcutsEnabled = true }: {
    disasm: DisasmView | null; busy: boolean; loadedPath: string | null; selectedFn: number | null; functionName?: string
    functionBusy: boolean; disasmError: string | null; sessionId?: string
    functions?: FunctionCandidate[] | null; referenceVisits?: ReferenceVisit[]
    selectionEpoch: number; focusedCallSite?: number | null
    functionSignature?: Signature
    nativeWin64?: boolean
    canShowPdbTypes?: boolean
    canScanYara?: boolean
    canShowImageStrings?: boolean
    canImportBackend?: boolean
    metadataImageBase?: number
    sampleSha256?: string
    exportEvidence?: (reports: TriageEvidence, signal: AbortSignal) => Promise<string | null>
    addressMap?: PeAddressMap
    hexRequest?: { span: Span; selectionEpoch: number } | null
    onHexSelection?: (offset: number | null) => void
    assemblyRequest?: { address: number; selectionEpoch: number } | null
    onCodeLocation?: (address: number) => void
    onHexLocation?: (offset: number) => void
    shortcutsEnabled?: boolean
    setSelectedFn?: (address: number, instructionAddress?: number) => void
}) {
    const [simplified, setSimplified] = useState(false)
    const [previewC, setPreviewC] = useState(false)
    const [pdbSelection, setPdbSelection] = useState<{ sessionId: string; pdb: PinnedPdb } | null>(null)
    const onPdbChanged = useCallback((pdb: PinnedPdb | null) => {
        if (!sessionId) return
        setPdbSelection(current => {
            if (!pdb) return current?.sessionId === sessionId ? null : current
            if (current?.sessionId === sessionId && current.pdb.path === pdb.path && current.pdb.sha256 === pdb.sha256) return current
            return { sessionId, pdb }
        })
    }, [sessionId])
    const decompilePdb = canShowPdbTypes && pdbSelection?.sessionId === sessionId ? pdbSelection?.pdb : undefined
    // Top-pane height in pixels; bottom takes the remaining space. Persisted
    // so the layout the analyst set up carries across sessions.
    const [topH, setTopH] = useState(() => persistedNumber("al.centerTopH", 460, 160, 2000))
    useEffect(() => { try { localStorage.setItem("al.centerTopH", String(topH)) } catch {} }, [topH])
    // Which pane is on top. Drag either header onto the other to flip.
    const [decompileOnTop, setDecompileOnTop] = useState(
        () => persistedBool("al.decompileOnTop", false))
    useEffect(() => { try { localStorage.setItem("al.decompileOnTop", String(decompileOnTop)) } catch {} }, [decompileOnTop])
    const flip = () => setDecompileOnTop(v => !v)

    // Per-pane search queries + refs so Ctrl+F focuses the visible top pane.
    const [disasmQ, setDisasmQ]     = useState("")
    const [decompileQ, setDecompileQ] = useState("")
    const disasmFindRef    = useRef<HTMLInputElement>(null)
    const metadataFindRef  = useRef<HTMLInputElement>(null)
    const triageFindRef    = useRef<HTMLInputElement>(null)
    const decompileFindRef = useRef<HTMLInputElement>(null)
    // Match-navigation state per pane.
    const disasmCount = countDisasmMatches(disasm, disasmQ)
    const disasmNav = useMatchNav(disasmQ, disasmCount)
    const [decompileCount, setDecompileCount] = useState(0)
    const decompileNav = useMatchNav(decompileQ, decompileCount)
    const [assemblyFocus, setAssemblyFocus] = useState<{ address: number; view: DisasmView | null } | null>(null)
    const [codeView, setCodeView] = useState<{ view: CodeView; selectionEpoch: number } | null>(null)
    const [referenceScope, setReferenceScope] = useState<ReferenceScope>("instruction")
    const [hexSelection, setHexSelection] = useState<{ span: Span; selectionEpoch: number } | null>(null)
    const [findString, setFindString] = useState<{ offset: number; sessionId: string } | null>(null)
    const [lastHexRequest, setLastHexRequest] = useState(hexRequest)
    const [lastAssemblyRequest, setLastAssemblyRequest] = useState(assemblyRequest)
    const assemblyAddresses = useMemo(() => new Set(disasm?.instructions.map(i => i.address)), [disasm])
    const callFocus = useMemo(() => focusedCallSite == null ? null : { address: focusedCallSite }, [focusedCallSite])
    const focus = assemblyFocus?.view === disasm ? assemblyFocus : callFocus
    const activeBlock = disasm?.blocks.find(block => block.instructions.includes(focus?.address ?? selectedFn ?? -1))
    const canShowPeViews = metadataImageBase !== undefined && Boolean(loadedPath && sessionId)
    const decompileAddress = selectedFn ?? disasm?.entry_va ?? disasm?.base_rva ?? null
    const canShowCoverage = Boolean(canImportBackend && canShowPeViews && sampleSha256)
    const [coverageDraft, setCoverageDraft] = useState<{ sessionId: string; logPath: string; module: string } | null>(null)
    const [coverageSelection, setCoverageSelection] = useState<CoverageSelection | null>(null)
    const [coverageResult, setCoverageResult] = useState<{
        view: DisasmView; address: number; selection: CoverageSelection; report?: CoverageReport; error?: string
    } | null>(null)
    const [coveragePickError, setCoveragePickError] = useState<{ sessionId: string; message: string } | null>(null)
    const coveragePicker = useMemo(() => createRequestGate(), [])
    const coverageHash = useRef<{ selection: CoverageSelection; hash: string } | null>(null)
    const draft = coverageDraft?.sessionId === sessionId ? coverageDraft : null
    const source = coverageSelection?.sessionId === sessionId ? coverageSelection : null
    const currentCoverage = coverageResult?.view === disasm && coverageResult?.address === decompileAddress
        && coverageResult?.selection === source ? coverageResult : null
    const coverageReport = currentCoverage?.report
    useEffect(() => () => coveragePicker.invalidate(), [sessionId, coveragePicker])
    const pickCoverage = async () => {
        if (!canShowCoverage || !sessionId) return
        await runLatestRequest(coveragePicker, sessionId, () => invoke<string | null>("pick_input", { kind: "drcov" }), {
            started: () => setCoveragePickError(null),
            success: logPath => { if (logPath) setCoverageDraft({ sessionId, logPath, module: "" }) },
            error: error => setCoveragePickError({ sessionId, message: String(error) }),
        })
    }
    useEffect(() => {
        if (!canShowCoverage || !loadedPath || !sessionId || !source || !disasm
            || decompileAddress === null || busy || functionBusy || disasmError) return
        const controller = new AbortController()
        const identity = { view: disasm, address: decompileAddress, selection: source }
        void staticRequests.enqueue("drcov", signal =>
            invokeStatic<CoverageReport>("drcov_at", {
                path: loadedPath, sessionId,
                coverage: { addr: decompileAddress, logPath: source.logPath, moduleId: source.moduleId },
            }, AbortSignal.any([signal, controller.signal])))
            .then(report => {
                if (controller.signal.aborted) return
                if (report.sample_sha256 !== sampleSha256 || report.module_id !== source.moduleId) {
                    throw new Error("Coverage report does not match the selected sample and module.")
                }
                if (coverageHash.current?.selection === source && coverageHash.current.hash !== report.coverage_sha256) {
                    throw new Error("The coverage log changed. Apply coverage again to use the new bytes.")
                }
                coverageHash.current = { selection: source, hash: report.coverage_sha256 }
                setCoverageResult({ ...identity, report })
            })
            .catch(error => {
                if (!controller.signal.aborted && !(error instanceof SupersededRequestError)) {
                    setCoverageResult({ ...identity, error: String(error) })
                }
            })
        return () => controller.abort()
    }, [canShowCoverage, loadedPath, sessionId, source, disasm, decompileAddress, busy, functionBusy, disasmError, sampleSha256])
    const covered = useMemo(() => {
        if (!coverageReport || !disasm) return null
        const ranges = new Map(coverageReport.executed_blocks.map(block => [block.start_va, block.end_va]))
        const blocks = new Set<number>()
        const instructions = new Set<number>()
        for (const block of disasm.blocks) {
            if (!Number.isSafeInteger(block.start) || !Number.isSafeInteger(block.end) || ranges.get(block.start) !== block.end) continue
            blocks.add(block.start)
            for (const address of block.instructions) instructions.add(address)
        }
        return { blocks, instructions }
    }, [coverageReport, disasm])
    const recordedBlocks = covered?.blocks.size ?? 0
    const moduleId = draft && /^\d+$/.test(draft.module) ? Number(draft.module) : -1
    const validModule = Number.isInteger(moduleId) && moduleId >= 0 && moduleId < 65535
    const entryRva = decompileAddress !== null && metadataImageBase !== undefined ? decompileAddress - metadataImageBase : 0
    const backendKey = canImportBackend && canShowPeViews && Number.isSafeInteger(entryRva)
        && entryRva > 0 && entryRva <= 0xffffffff ? JSON.stringify([sessionId, decompileAddress, selectionEpoch]) : null
    const [imported, setImported] = useState<{ key: string; source: ImportedPseudocode; active: boolean } | null>(null)
    const [importStatus, setImportStatus] = useState<{ key: string; pending: boolean; error?: string } | null>(null)
    const backendRequest = useRef<{ key: string; controller: AbortController } | null>(null)
    const backend = imported?.key === backendKey ? imported : null
    const status = importStatus?.key === backendKey ? importStatus : null
    useEffect(() => () => {
        if (backendRequest.current?.key === backendKey) {
            backendRequest.current.controller.abort()
            backendRequest.current = null
        }
    }, [backendKey])
    const importPseudocode = async () => {
        if (!backendKey || !loadedPath || !sessionId || decompileAddress === null || metadataImageBase === undefined
            || backendRequest.current?.key === backendKey) return
        backendRequest.current?.controller.abort()
        const controller = new AbortController()
        backendRequest.current = { key: backendKey, controller }
        setImportStatus({ key: backendKey, pending: true })
        try {
            const reportPath = await invoke<string | null>("pick_input", { kind: "backend_decompilation" })
            if (!reportPath || controller.signal.aborted) return
            const report = await staticRequests.enqueue("backendDecompilation", signal =>
                invokeStatic<BackendDecompilation>("backend_decompilation_at", {
                    path: loadedPath, sessionId, addr: decompileAddress, reportPath,
                }, AbortSignal.any([signal, controller.signal])))
            if (controller.signal.aborted) return
            const { backend, backend_version, source_locations, ...pseudocode } = report
            setImported({
                key: backendKey, active: true, source: {
                    backend, version: backend_version, filename: basename(reportPath),
                    data: {
                        ...pseudocode,
                        source_locations: source_locations.map(({ line, rva }) => ({ line, address: metadataImageBase + rva }))
                            .filter(({ address }) => Number.isSafeInteger(address)),
                    },
                },
            })
        } catch (error) {
            if (!controller.signal.aborted && !(error instanceof SupersededRequestError)) {
                setImportStatus({ key: backendKey, pending: false, error: String(error) })
            }
        } finally {
            if (backendRequest.current?.controller === controller) backendRequest.current = null
            if (!controller.signal.aborted) {
                setImportStatus(previous => previous?.key === backendKey && previous.pending ? null : previous)
            }
        }
    }
    const canShowHex = canShowPeViews && addressMap !== undefined
    const selectedView = codeView?.selectionEpoch === selectionEpoch ? codeView.view : "assembly"
    const activeView = ((selectedView === "metadata" || selectedView === "triage") && !canShowPeViews
        || selectedView === "types" && !canShowPdbTypes
        || selectedView === "hex" && !canShowHex) ? "assembly" : selectedView
    const referenceAddress = (referenceScope === "instruction" ? focus?.address : undefined) ?? decompileAddress
    const incoming = useMemo(() => {
        if (activeView !== "references" || !disasm || referenceAddress === null || decompileAddress === null) return []
        const calls = functions?.find(candidate => candidate.address === referenceAddress)?.references ?? []
        return incomingReferences(referenceAddress, decompileAddress, disasm.references ?? [], referenceVisits ?? [], calls)
    }, [activeView, disasm, referenceAddress, decompileAddress, functions, referenceVisits])
    const isPeView = activeView === "metadata" || activeView === "triage" || activeView === "hex" || activeView === "types"
    const views: CodeView[] = ["assembly", "references", "blocks", "cfg"]
    if (canShowHex) views.push("hex")
    if (canShowPeViews) views.push("metadata", "triage")
    if (canShowPeViews && canShowPdbTypes) views.push("types")
    const instructionSpans = useMemo(() => {
        if (!addressMap || metadataImageBase === undefined || !disasm) return []
        return disasm.instructions.flatMap(({ address, size }) => {
            const rva = address - metadataImageBase
            const offset = fileOffsetForRva(addressMap, rva, size)
            return offset === undefined ? [] : [{ address, span: { file_offset: offset, size, rva } }]
        })
    }, [addressMap, disasm, metadataImageBase])
    const instructionAtOffset = (offset: number) => {
        let match: typeof instructionSpans[number] | undefined
        for (const item of instructionSpans) {
            if (offset < item.span.file_offset || offset >= item.span.file_offset + item.span.size) continue
            if (match) return undefined
            match = item
        }
        return match
    }
    const focusedSpan = instructionSpans.find(item => item.address === (focus?.address ?? selectedFn))?.span
    const explicitHex = hexSelection?.selectionEpoch === selectionEpoch ? hexSelection.span : undefined
    const hexSpan = explicitHex ?? focusedSpan ?? { file_offset: 0, size: 1 }
    if (hexRequest !== lastHexRequest) {
        setLastHexRequest(hexRequest)
        if (hexRequest?.selectionEpoch === selectionEpoch && addressMap
            && hexRequest.span.file_offset >= 0 && hexRequest.span.file_offset < addressMap.fileBytes) {
            const { span } = hexRequest
            setHexSelection({ selectionEpoch, span: { ...span, size: Math.min(span.size, addressMap.fileBytes - span.file_offset) } })
            setCodeView({ view: "hex", selectionEpoch })
        }
    }
    if (assemblyRequest !== lastAssemblyRequest) {
        setLastAssemblyRequest(assemblyRequest)
        if (assemblyRequest?.selectionEpoch === selectionEpoch && assemblyAddresses.has(assemblyRequest.address)) {
            setAssemblyFocus({ address: assemblyRequest.address, view: disasm })
            setHexSelection(null)
            setCodeView({ view: "assembly", selectionEpoch })
        }
    }
    const sectionSelection = canShowHex && (explicitHex || focusedSpan || activeView === "hex") ? hexSpan.file_offset : null
    useEffect(() => { onHexSelection?.(sectionSelection) }, [onHexSelection, sectionSelection])
    const showView = (view: CodeView) => setCodeView({ view, selectionEpoch })
    const selectAddress = (address: number) => {
        setAssemblyFocus({ address, view: disasm })
        setHexSelection(null)
        onCodeLocation?.(address)
    }
    const showAddress = (address: number) => { selectAddress(address); showView("assembly") }
    const selectPseudocodeAddress = (address: number) => {
        if (activeView === "references") {
            setReferenceScope("instruction")
            selectAddress(address)
        } else {
            showAddress(address)
        }
    }
    const followCode = (address: number) => {
        if (assemblyAddresses.has(address)) showAddress(address)
        else setSelectedFn?.(address, address)
    }
    const selectHex = (span: Span) => {
        if (!addressMap || !Number.isSafeInteger(span.file_offset) || span.file_offset < 0
            || span.file_offset >= addressMap.fileBytes || !Number.isSafeInteger(span.size)
            || span.size < 1 || span.size > addressMap.fileBytes - span.file_offset) return false
        setHexSelection({ span, selectionEpoch })
        const instruction = instructionAtOffset(span.file_offset)
        if (instruction) setAssemblyFocus({ address: instruction.address, view: disasm })
        onHexLocation?.(span.file_offset)
        return true
    }
    const openHex = (span: Span) => { if (selectHex(span)) showView("hex") }
    const hexRva = addressMap ? rvaForFileOffset(addressMap, hexSpan.file_offset) : undefined
    const executableHex = addressMap && rawSection(addressMap, hexSpan.file_offset)?.executable
    const hexCodeAddress = instructionAtOffset(hexSpan.file_offset)?.address
        ?? (executableHex && hexRva !== undefined && metadataImageBase !== undefined && Number.isSafeInteger(metadataImageBase + hexRva)
            ? metadataImageBase + hexRva : undefined)

    // Ctrl+F focuses the top pane's search input (whichever is on top after
    // any drag-swap). Wrapping this at the Center level means it works no
    // matter which pane is focused, without stealing Ctrl+F from platform
    // shortcuts elsewhere.
    useEffect(() => {
        if (!shortcutsEnabled) return
        const on = (e: KeyboardEvent) => {
            if ((e.ctrlKey || e.metaKey) && e.key === "f") {
                e.preventDefault()
                const target = decompileOnTop ? decompileFindRef.current
                    : activeView === "metadata" ? metadataFindRef.current
                    : activeView === "triage" ? triageFindRef.current : disasmFindRef.current
                target?.focus()
                target?.select()
            }
        }
        window.addEventListener("keydown", on)
        return () => window.removeEventListener("keydown", on)
    }, [decompileOnTop, activeView, shortcutsEnabled])

    // Track the container's real pixel height so we can clamp topH against
    // "container - MIN_BOTTOM" and prevent the bottom pane from disappearing
    // when the user drags below the visible area (the previous 160..2000
    // clamp was wall-clock, not window-relative — small windows would let
    // the user push the decompile off-screen).
    const containerRef = useRef<HTMLDivElement>(null)
    const [containerH, setContainerH] = useState(0)
    useEffect(() => {
        const el = containerRef.current
        if (!el) return
        const ro = new ResizeObserver(entries => {
            for (const e of entries) setContainerH(e.contentRect.height)
        })
        ro.observe(el)
        return () => ro.disconnect()
    }, [])
    const MIN_TOP = 120
    const MIN_BOTTOM = 120
    const SPLITTER_H = 4
    const maxTopH = Math.max(MIN_TOP, containerH - MIN_BOTTOM - SPLITTER_H)
    // Clamp for rendering so a window resize cannot strand the bottom pane.
    const renderedTopH = containerH > 0 ? clamp(topH, MIN_TOP, maxTopH) : topH

    const disasmRight = (
        <div className="flex items-center gap-3 ml-auto">
            {disasm && (
                <span className="mono text-[10px] text-[var(--color-al-text-mute)]">
                    {disasm.instructions.length} insn | {disasm.blocks.length} blocks | from {hex(disasm.entry_va ?? disasm.base_rva)}
                </span>
            )}
            {activeView === "assembly" && <FindInput ref={disasmFindRef} value={disasmQ} onChange={setDisasmQ} placeholder="find instr"
                       matchCount={disasmQ ? disasmCount : undefined} matchIdx={disasmNav.idx}
                       onNext={disasmNav.next} onPrev={disasmNav.prev} />}
        </div>
    )
    const decompileRight = (
        <div className="flex items-center gap-2 ml-auto">
            {backendKey && <button type="button" disabled={busy || functionBusy || status?.pending}
                aria-label="Import backend pseudocode" title="Import backend pseudocode" onClick={() => void importPseudocode()}
                className="shrink-0 text-[11px] text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                {status?.pending ? "Opening…" : "Backend…"}
            </button>}
            {backend && <button type="button" onClick={() => setImported({ ...backend, active: !backend.active })}
                className="shrink-0 text-[11px] text-[var(--color-al-accent)] hover:underline">
                {backend.active ? "Show native" : "Show backend"}
            </button>}
            {!backend?.active && nativeWin64 && <button type="button" disabled={busy || functionBusy || selectedFn === null}
                aria-pressed={previewC} onClick={() => setPreviewC(value => !value)}
                className="shrink-0 text-[11px] text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                C preview
            </button>}
            {!backend?.active && nativeWin64 && <button type="button" disabled={busy || functionBusy || selectedFn === null}
                aria-pressed={simplified} onClick={() => setSimplified(value => !value)}
                className="shrink-0 text-[11px] text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                {simplified ? "Show original" : "Simplify code"}
            </button>}
            {!backend?.active && functionSignature && <span className="text-[11px] text-[var(--color-al-text-mute)]">User signature</span>}
            {!backend?.active && functionName && <span className="mono text-[11px] text-[var(--color-al-accent)] truncate max-w-44" title={functionName}>{functionName}</span>}
            <FindInput ref={decompileFindRef} value={decompileQ} onChange={setDecompileQ} placeholder="find text"
                       matchCount={decompileQ ? decompileCount : undefined} matchIdx={decompileNav.idx}
                       onNext={decompileNav.next} onPrev={decompileNav.prev} />
        </div>
    )

    const disasmNode = (
        <Pane icon="cpu" title={activeView === "metadata" ? "PE Metadata" : activeView === "triage" ? "PE Triage" : activeView === "hex" ? "Hex" : activeView === "types" ? "PDB Types" : "Disassembly"} right={isPeView ? undefined : disasmRight}
              dragKey="disasm" onSwap={flip}>
            <div className="h-full min-h-0 flex flex-col">
                {(disasm || canShowPeViews) &&
                        <div role="group" aria-label="Code view" className="flex flex-wrap gap-1 px-2 border-b border-[var(--color-al-border)] shrink-0">
                            {views.map(view => (
                                <button key={view} type="button" aria-pressed={activeView === view} onClick={() => {
                                            showView(view)
                                            if (view === "hex") onHexLocation?.(hexSpan.file_offset)
                                            if (view === "assembly") {
                                                const address = focus?.address ?? selectedFn
                                                if (address !== null) onCodeLocation?.(address)
                                            }
                                        }}
                                        className={"px-2 py-1 text-[11px] capitalize " + (activeView === view
                                            ? "text-[var(--color-al-accent)]" : "text-[var(--color-al-text-mute)] hover:underline")}>
                                    {view === "cfg" ? "CFG" : view === "types" ? "PDB Types" : view}
                                </button>
                            ))}
                            {canShowCoverage && <button type="button" onClick={pickCoverage}
                                className="px-2 py-1 text-[11px] text-[var(--color-al-accent)] hover:underline">Choose coverage log…</button>}
                        </div>}
                {canShowCoverage && (draft || source || coveragePickError?.sessionId === sessionId) &&
                    <div aria-label="Recorded coverage" className="shrink-0 space-y-1 border-b border-[var(--color-al-border)] px-3 py-2 text-[11px]">
                        {draft && <div className="flex flex-wrap items-center gap-2">
                            <span className="max-w-48 truncate" title={draft.logPath}>{basename(draft.logPath)}</span>
                            <label className="flex items-center gap-1" title="Containing module ID from the log header">
                                Module ID
                                <input inputMode="numeric" value={draft.module} maxLength={5}
                                    onChange={event => setCoverageDraft({ ...draft, module: event.target.value })}
                                    className="w-14 rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-1 mono" />
                            </label>
                            <button type="button" disabled={!validModule} onClick={() => {
                                setCoverageResult(null)
                                setCoverageSelection({ sessionId: draft.sessionId, logPath: draft.logPath, moduleId })
                            }} className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50">Apply coverage</button>
                            <button type="button" onClick={() => {
                                setCoverageDraft(null)
                                setCoverageSelection(null)
                                setCoverageResult(null)
                            }} className="text-[var(--color-al-text-mute)] hover:underline">Clear coverage</button>
                        </div>}
                        {coveragePickError && coveragePickError.sessionId === sessionId && <span role="alert">{coveragePickError.message}</span>}
                        {currentCoverage?.error && <span role="alert" className="text-[var(--color-al-warn)]">{currentCoverage.error}</span>}
                        {source && !currentCoverage && !busy && !functionBusy && !disasmError && <span role="status">Mapping recorded coverage…</span>}
                        {coverageReport && <div role="status" className="text-[var(--color-al-text-mute)]"
                            title={coverageReport.reported_module_path + " @ " + coverageReport.recorded_image_base + " · " + coverageReport.coverage_sha256}>
                            <span className="text-[var(--color-al-ok)]">{recordedBlocks} recorded {recordedBlocks === 1 ? "block" : "blocks"}</span>
                            {" · "}{basename(source?.logPath ?? "")} · module {coverageReport.module_id}
                            {coverageReport.unmatched_record_count > 0 && <> · {coverageReport.unmatched_record_count} unmatched {coverageReport.unmatched_record_count === 1 ? "record" : "records"}</>}
                        </div>}
                    </div>}
                <div className="min-h-0 flex-1 overflow-auto">
                    {loadedPath && sessionId && metadataImageBase !== undefined && <>
                        <PeMetadata key={sessionId + ":metadata"} active={activeView === "metadata"} path={loadedPath} sessionId={sessionId}
                                    sampleSha256={sampleSha256} load={loadPeMetadata} findRef={metadataFindRef}
                                    onCode={rva => followCode(metadataImageBase + rva)} />
                        <PeTriage key={sessionId + ":triage"} active={activeView === "triage"} path={loadedPath} sessionId={sessionId}
                                  load={loadPeTriage} loadYara={canScanYara ? loadYaraRules : undefined} loadCapa={loadCapaReport} findRef={triageFindRef}
                                  exportEvidence={exportEvidence}
                                  loadImageStrings={canShowImageStrings ? loadImageStrings : undefined}
                                  onHex={canShowHex ? openHex : undefined} findString={findString?.sessionId === sessionId ? findString : null}
                                  onCode={rva => followCode(metadataImageBase + rva)} />
                        {canShowPdbTypes && <PdbTypes key={sessionId + ":types"} active={activeView === "types"}
                                    path={loadedPath} sessionId={sessionId} address={decompileAddress} imageBase={metadataImageBase}
                                    pick={pickFullPdb} load={loadPdbTypes} assemblyAddresses={assemblyAddresses}
                                    onAssembly={showAddress} onPdbChanged={onPdbChanged} />}
                    </>}
                    {activeView === "hex" && loadedPath && sessionId && addressMap &&
                        <HexView path={loadedPath} sessionId={sessionId} map={addressMap} selection={hexSpan}
                                 onSelect={offset => selectHex({ file_offset: offset, size: 1 })}
                                 onAssembly={hexCodeAddress === undefined ? undefined : () => followCode(hexCodeAddress)}
                                 onString={offset => { setFindString({ offset, sessionId }); showView("triage") }} />}
                    {!isPeView && (busy || functionBusy ? <SkeletonRows rows={16} /> : disasmError
                        ? <div role="alert" className="p-3 text-xs text-[var(--color-al-warn)] selectable-text">{disasmError}</div>
                        : !disasm ? <Disasm disasm={null} /> : <>
                            {activeView === "assembly" && <Disasm disasm={disasm} query={disasmQ} matchIdx={disasmNav.idx}
                                focus={focus} onSelectAddress={selectAddress} selectedBlock={activeBlock?.start} covered={covered?.instructions} />}
                            {activeView === "references" && <ReferencesList key={sessionId} references={(disasm.references ?? []).filter(reference =>
                                referenceScope === "function" || reference.source === referenceAddress)}
                                path={loadedPath ?? undefined} sessionId={sessionId}
                                anchor={referenceAddress} incoming={incoming} scope={referenceScope} onScope={setReferenceScope}
                                focus={focus?.address} onSource={showAddress} onTarget={followCode} onInspect={selectAddress}
                                onIncoming={({ source, context }) => {
                                    if (assemblyAddresses.has(source)) showAddress(source)
                                    else setSelectedFn?.(context, source)
                                }} />}
                            {activeView === "blocks" && <BlocksList blocks={disasm.blocks} selected={activeBlock?.start}
                                onSelect={selectAddress} />}
                            {activeView === "cfg" && <ControlFlowGraph blocks={disasm.blocks} instructions={disasm.instructions}
                                entry={selectedFn ?? disasm.entry_va} selected={activeBlock?.start}
                                covered={covered?.blocks}
                                partial={disasm.diagnostics?.complete === false} onSelect={selectAddress} onAssembly={showAddress} />}
                        </>)}
                </div>
            </div>
        </Pane>
    )
    const decompileNode = (
        <Pane icon="sparkle" title="Decompile" right={decompileRight}
              dragKey="decompile" onSwap={flip}>
            <div className="flex h-full min-h-0 flex-col">
                {status?.error && <div role="alert" className="flex shrink-0 items-start gap-2 border-b border-[var(--color-al-border)] p-2 text-xs text-[var(--color-al-warn)]">
                    <span className="min-w-0 break-words">{status.error}</span>
                    <button type="button" onClick={() => setImportStatus(null)} aria-label="Dismiss backend import error"
                            className="ml-auto shrink-0 underline">Dismiss</button>
                </div>}
                <div className="min-h-0 flex-1">{busy || functionBusy ? <SkeletonRows rows={6} /> : (
                <DecompilePane path={loadedPath} sessionId={sessionId} rva={decompileAddress} pdb={decompilePdb}
                               refreshKey={selectionEpoch}
                               backend={backend?.active ? backend.source : undefined}
                               functionName={functionName}
                               functionSignature={functionSignature}
                               simplifyPredicates={nativeWin64 && simplified}
                               cPreview={nativeWin64 && previewC}
                               focusedAddress={focus?.address}
                               addressView={activeView === "references" ? "references" : "assembly"}
                               covered={covered?.instructions}
                               assemblyAddresses={assemblyAddresses} onAssembly={selectPseudocodeAddress}
                               onStringSource={(address, functionEntry) => {
                                   if (functionEntry !== undefined && !assemblyAddresses.has(address)) setSelectedFn?.(functionEntry, address)
                                   else showAddress(address)
                               }}
                               query={decompileQ} matchIdx={decompileNav.idx} onCount={setDecompileCount} />
                )}</div>
            </div>
        </Pane>
    )

    // NOTE: the intermediate wrapper divs MUST carry `flex flex-col` so the
    // inner Pane's `flex-1 min-h-0` correctly consumes the wrapper's height.
    // Without it, Pane doesn't fill the wrapper and its overflow container
    // sizes wrong — scrollbars disappear and the drag feels non-linear.
    return (
        <div ref={containerRef} className="flex flex-col min-h-0 h-full">
            <div style={{ height: renderedTopH, flexShrink: 0 }} className="min-h-0 flex flex-col">
                {decompileOnTop ? decompileNode : disasmNode}
            </div>
            <Splitter direction="row" onDrag={d => setTopH(h => clamp(h + d, MIN_TOP, maxTopH))} />
            <div className="flex-1 min-h-0 flex flex-col">
                {decompileOnTop ? disasmNode : decompileNode}
            </div>
        </div>
    )
}

type VtableWrite = {
    store: { va: number }; address_load: { va: number }; class_name: string
    object_offset: number; table_rva: number
}
type VirtualCall = {
    call: { va: number }; vptr_load: { va: number }; slot_load: { va: number }
    receiver_argument: number; object_offset: number; slot_index: number
    nullable_base_cast?: { va: number }
    declaring_type: string; method: string; declared_table_rva: number; declared_target_rva: number
}

type ResolvedVirtualCall = {
    call: { va: number }; vptr_load: { va: number }; slot_load: { va: number }
    vptr_store: { va: number }; address_load: { va: number }
    slot_index: number; table_rva: number; target_rva: number
}

type HashConstant = { value_hex: string; va: number }

type HashLoop = {
    algorithm: "fnv1" | "fnv1a" | "djb2"
    width: "w32" | "w64"
    seed: HashConstant
    multiplier: HashConstant
    byte_load_va: number
    mix_va: number
    multiply_va: number
    back_edge_va: number
}

type CrcLoop = {
    kind: "ieee" | "castagnoli"
    seed: HashConstant
    polynomial_hex: string
    polynomial_sites: number[]
    byte_load_va: number
    byte_mix_va: number
    bit_loop?: { iterations: HashConstant; back_edge_va: number }
    back_edge_va: number
    final_invert_va: number
}

type MurmurLoop = {
    seed: HashConstant
    constants: HashConstant[]
    block_load_sites: number[]
    block_back_edge_va: number
    tail_selector_va: number
    tail_load_sites: number[]
    finalizer_va: number
}

type MemoryAccess = { va: number; kind: "read" | "write" }
type MemoryLoop = {
    kind: "forward_byte_copy" | "byte_fill" | "nul_length" | "unsigned_byte_compare"
    guard_va: number
    back_edge_va: number
    mismatch_va?: number
    entry_accesses: MemoryAccess[]
    iteration_accesses: MemoryAccess[]
}

type Decompiled = {
    vtable_writes?: VtableWrite[]
    virtual_calls?: VirtualCall[]
    resolved_virtual_calls?: ResolvedVirtualCall[]
    hash_loops?: HashLoop[]
    crc_loops?: CrcLoop[]
    murmur_loops?: MurmurLoop[]
    memory_loops?: MemoryLoop[]
    name: string; source: string; warnings: string[]
    source_locations?: { line: number; address: number }[]
    control_flow?: { gotos: number; unresolved_transfers: number }
    irreducible_flow?: IrreducibleFlow
    predicate_reduction?: PredicateReport
    dispatcher_reduction?: DispatcherReport
    mba_reduction?: MbaReport
    string_recovery?: StringRecovery
    engines?: { decompiler?: EngineSection<{
        dialect: "c" | "evidence" | null
        refusal?: { code: string; address?: number; reason?: string }
    }> }
}

type IrreducibleFlow = {
    regions: { start_address: number; instruction_count: number
        entries: { address: number; predecessors: number[]; function_entry: boolean }[] }[]
    scan_limited: boolean
}

type BackendDecompilation = {
    backend: string; backend_version: string; name: string; source: string; warnings: string[]
    source_locations: { line: number; rva: number }[]
}

type ImportedPseudocode = { backend: string; version: string; filename: string; data: Decompiled }

type PredicateReport = {
    skipped?: string; pruned: { va: number }[]
    changes: { branch: { va: number }; producer: { va: number }; taken: boolean; kept_target: number; removed_target: number
        rule: keyof typeof predicateRuleLabels; definitions: { va: number }[] }[]
}

type DispatcherReport = {
    skipped?: string; pruned: { va: number }[]
    changes: { jump: { va: number }; dispatcher: { va: number }; state: string; matched_case: boolean
        target: { va: number }; definitions: { va: number }[]; flags_overwritten_at?: { va: number }
        register_overwrites?: { register: string; at: { va: number } }[]
        table?: { dispatch: { va: number }; case: { index: number; entry_va: number; remap?: { slot: number; entry_va: number } } | null }
        indirect?: { pointer_slots?: { va: number }[] } }[]
}

const mbaRuleLabels = {
    not_plus_one: "~x + 1 → −x",
    xor_plus_double_and: "(x ^ y) + 2 × (x & y) → x + y",
    or_plus_and: "(x | y) + (x & y) → x + y",
    double_or_minus_xor: "2 × (x | y) − (x ^ y) → x + y",
    xor_plus_and: "(x ^ y) + (x & y) → x | y",
    or_minus_and: "(x | y) − (x & y) → x ^ y",
    or_minus_xor: "(x | y) − (x ^ y) → x & y",
    opposite_masks: "(x & ~y) | (~x & y) → x ^ y",
    or_and_not_and: "(x | y) & ~(x & y) → x ^ y",
    xor_minus_double_not_and: "(x ^ y) − 2 × (~x & y) → x − y",
}

type MbaReport = {
    skipped?: string
    changes: { source: { va: number }; width: "w8" | "w16" | "w32" | "w64"; rule: keyof typeof mbaRuleLabels
        contributors: { va: number }[]; original_flag_effects: string | null }[]
}

type ModeledString = { text: string; encoding: "ascii" | "utf16_le"; argument: number; offset_from_entry_rsp: number
    byte_len: number; writes: { va: number }[]; helper_writes?: Record<number, number> }
type StringRecovery = {
    call?: { va: number }; strings: ModeledString[]
    additional_calls?: { call: { va: number }; function_va: number; strings: ModeledString[] }[]
    stopped?: string
}

const predicateRuleLabels = {
    constant_operands: "Constant operands", constant_signed_division: "Constant signed division",
    constant_unsigned_division: "Constant unsigned division",
    identical_register_operands: "Identical register operands", zero_and_operand: "AND with zero",
}

/// Split `text` into React nodes with every case-insensitive occurrence of
/// `needle` wrapped in a `<mark>`. The `currentIdx`-th match gets a stronger
/// accent + a ref-attached wrapper for scroll-into-view. Preserves format
/// since it renders into a <pre>.
function renderHighlighted(
    text: string,
    needle: string,
    currentIdx: number,
): React.ReactNode {
    if (!needle) return text
    const nodes: React.ReactNode[] = []
    const lower = text.toLowerCase()
    const q = needle.toLowerCase()
    let i = 0
    let matchNo = 0
    let key = 0
    while (i < text.length) {
        const idx = lower.indexOf(q, i)
        if (idx < 0) {
            nodes.push(text.slice(i))
            break
        }
        if (idx > i) nodes.push(text.slice(i, idx))
        const isCurrent = matchNo === currentIdx
        nodes.push(
            <mark
                key={key++}
                data-current-match={isCurrent ? "true" : undefined}
                className={
                    isCurrent
                        ? "bg-[var(--color-al-accent)] text-[var(--color-al-surface)] rounded-sm outline outline-1 outline-[var(--color-al-accent-hi)]"
                        : "bg-[color-mix(in_srgb,var(--color-al-accent)_35%,transparent)] text-[var(--color-al-text)] rounded-sm"
                }
            >
                {text.slice(idx, idx + needle.length)}
            </mark>
        )
        matchNo++
        i = idx + needle.length
    }
    return <>{nodes}</>
}

/// Count case-insensitive occurrences of `needle` in `text`.
function countOccurrences(text: string, needle: string): number {
    if (!needle) return 0
    const t = text.toLowerCase()
    const n = needle.toLowerCase()
    let count = 0, i = 0
    while (true) {
        const idx = t.indexOf(n, i)
        if (idx < 0) break
        count++
        i = idx + n.length
    }
    return count
}

function DecompilePane({ path, sessionId, rva, refreshKey, query, matchIdx, onCount, assemblyAddresses, onAssembly, onStringSource, functionName, focusedAddress, functionSignature, addressView = "assembly", simplifyPredicates = false, cPreview = false, backend, covered, pdb }: {
    path: string | null; rva: number | null; query?: string
    matchIdx?: number; onCount?: (n: number) => void; sessionId?: string
    refreshKey: number; assemblyAddresses: ReadonlySet<number>; onAssembly: (address: number) => void
    covered?: ReadonlySet<number>
    addressView?: "assembly" | "references"
    onStringSource: (address: number, functionEntry?: number) => void
    functionName?: string; focusedAddress?: number
    functionSignature?: Signature
    simplifyPredicates?: boolean
    cPreview?: boolean
    backend?: ImportedPseudocode
    pdb?: PinnedPdb
}) {
    const pdbPath = pdb?.path
    const pdbSha256 = pdb?.sha256
    const requestKey = path && rva != null ? JSON.stringify([path, sessionId, rva, refreshKey, simplifyPredicates, cPreview, pdbPath, pdbSha256]) : null
    const [result, setResult] = useState<{
        key: string; data?: Decompiled; error?: string
    } | null>(null)
    const outputRef = useRef<HTMLDivElement | null>(null)

    // Auto-fetch whenever the loaded file or selected function changes.
    useEffect(() => {
        if (!requestKey || !path || rva == null) return
        const controller = new AbortController()
        staticRequests.enqueue("decompile", signal => invokeStatic<Decompiled>("decompile_at", {
            path, addr: rva, count: 400, sessionId, ...(simplifyPredicates ? { simplifyPredicates } : {}),
            ...(cPreview ? { cPreview } : {}),
            ...(sessionId && pdbPath && pdbSha256 ? { pdb: { path: pdbPath, sha256: pdbSha256 } } : {}),
        }, AbortSignal.any([signal, controller.signal])))
            .then(data => { if (!controller.signal.aborted) setResult({ key: requestKey, data }) })
            .catch(error => {
                if (!controller.signal.aborted && !(error instanceof SupersededRequestError)) setResult({ key: requestKey, error: String(error) })
            })
        return () => controller.abort()
    }, [path, requestKey, rva, sessionId, simplifyPredicates, cPreview, pdbPath, pdbSha256])

    const currentResult = result?.key === requestKey ? result : null
    const d = backend?.data ?? currentResult?.data ?? null
    const err = currentResult?.error ?? null
    const busy = requestKey !== null && currentResult === null

    // Compute + report match count whenever source or query changes.
    const identifier = functionName && /^[A-Za-z_][A-Za-z0-9_]*$/.test(functionName) ? functionName : undefined
    const src = backend?.data.source ?? (d ? annotateDeclaration(d.source, d.name, identifier, functionSignature) : "")
    const q = (query || "").trim()
    const total = countOccurrences(src, q)
    useEffect(() => { onCount?.(total) }, [total, onCount])

    // Scroll current match into view when matchIdx changes.
    useEffect(() => {
        outputRef.current?.querySelector<HTMLElement>('[data-current-match="true"]')
            ?.scrollIntoView({ block: "nearest", behavior: "smooth" })
    }, [matchIdx, total])
    useEffect(() => {
        if (d && focusedAddress != null) {
            outputRef.current?.querySelector<HTMLElement>('[data-focused-address="true"]')
                ?.scrollIntoView({ block: "center", inline: "nearest", behavior: "smooth" })
        }
    }, [d, focusedAddress])

    if (!path || rva == null) {
        return <EmptyPane icon="sparkle" msg="Open a file and select a function." />
    }
    if (!backend && busy) return <SkeletonRows rows={8} />
    if (!backend && err) {
        return (
            <div className="p-3 text-xs text-[var(--color-al-warn)] whitespace-pre-wrap font-mono">
                {err}
            </div>
        )
    }
    if (!d) return <EmptyPane icon="sparkle" msg="No decompile output." />

    const locations = new Map(d.source_locations?.map(({ line, address }) => [line, address]))
    let remainingMatches = (matchIdx ?? 0) % Math.max(1, total)
    const sourceLines = src.split("\n")
    const highlightedLines: React.ReactNode[] = []
    for (const line of sourceLines) {
        highlightedLines.push(q ? renderHighlighted(line, q, remainingMatches) : line)
        remainingMatches -= countOccurrences(line, q)
    }
    const stringReport = d.string_recovery
    const stringCount = (stringReport?.strings.length ?? 0) + (stringReport?.additional_calls?.reduce((total, call) => total + call.strings.length, 0) ?? 0)
    const preview = d.engines?.decompiler
    const dialect = preview?.value?.dialect
    const refusalAddress = preview?.value?.refusal?.address
    return (
        <div ref={outputRef} className="h-full overflow-auto">
            {backend && <p className={proofPanelClass}>
                {backend.backend} {backend.version} · <span dir="auto">{backend.filename}</span>
            </p>}
            {preview && <EngineReportSummary section={preview} budgetLabel="Lift budget"
                label={dialect === "c" ? "C" : dialect === "evidence" ? "Evidence" : "Legacy pseudocode"} />}
            {refusalAddress !== undefined && Number.isSafeInteger(refusalAddress) && assemblyAddresses.has(refusalAddress) &&
                <p className={proofPanelClass}>
                    <button type="button" className={proofAddressClass} onClick={() => onAssembly(refusalAddress)}>
                        Show instruction at {hex(refusalAddress)}
                    </button>
                </p>}
            {d.control_flow && <p className={proofPanelClass}>
                {d.control_flow.gotos} {d.control_flow.gotos === 1 ? "goto" : "gotos"} · {d.control_flow.unresolved_transfers} unresolved {d.control_flow.unresolved_transfers === 1 ? "transfer" : "transfers"}
            </p>}
            {!!(d.vtable_writes?.length || d.virtual_calls?.length || d.resolved_virtual_calls?.length) &&
                <CppVtableEvidence report={d} assemblyAddresses={assemblyAddresses} onAssembly={onAssembly} />}
            {!!(d.hash_loops?.length || d.crc_loops?.length || d.murmur_loops?.length) &&
                <HashLoopEvidence loops={d.hash_loops} checksums={d.crc_loops} murmur={d.murmur_loops}
                    assemblyAddresses={assemblyAddresses} onAssembly={onAssembly} />}
            {!!d.memory_loops?.length && <MemoryLoopEvidence loops={d.memory_loops}
                assemblyAddresses={assemblyAddresses} onAssembly={onAssembly} />}
            {d.irreducible_flow && <IrreducibleFlowEvidence report={d.irreducible_flow} assemblyAddresses={assemblyAddresses} onAssembly={onAssembly} />}
            {d.dispatcher_reduction && (d.dispatcher_reduction.changes.length > 0 || !d.predicate_reduction) &&
                <DispatcherEvidence report={d.dispatcher_reduction} onAssembly={onAssembly} />}
            {d.predicate_reduction && (d.predicate_reduction.changes.length > 0 ||
                (!d.dispatcher_reduction?.changes.length && !d.mba_reduction?.changes.length && !stringCount)) &&
                <PredicateEvidence report={d.predicate_reduction} onAssembly={onAssembly} combined={Boolean(d.dispatcher_reduction || d.mba_reduction)} />}
            {d.mba_reduction && (d.mba_reduction.changes.length > 0 || (!d.predicate_reduction && !d.dispatcher_reduction)) &&
                <MbaEvidence report={d.mba_reduction} onAssembly={onAssembly} />}
            {stringReport && stringCount > 0 && <StringEvidence report={stringReport} count={stringCount} onSource={onStringSource} />}
            <pre className="py-3 pr-3 pl-12 text-[12px] leading-snug mono text-[var(--color-al-text)] whitespace-pre">
                {highlightedLines.map((line, index) => {
                    const address = locations.get(index + 1)
                    const observed = address !== undefined && covered?.has(address)
                    const currentAddress = address !== undefined && address === focusedAddress
                        && (!backend || assemblyAddresses.has(address))
                    return (
                        <span key={index} data-focused-address={currentAddress || undefined} aria-current={currentAddress || undefined}
                              data-covered={observed || undefined}
                              className={currentAddress ? "relative bg-[color-mix(in_srgb,var(--color-al-accent)_25%,transparent)] outline outline-1 outline-[var(--color-al-accent)]" : "relative"}>
                            {address !== undefined && assemblyAddresses.has(address) && (
                                <button type="button" onClick={() => onAssembly(address)}
                                        title={`Show ${addressView} at ${hex(address)}${observed ? " (recorded coverage)" : ""}`}
                                        aria-label={`Show ${addressView} at ${hex(address)}${observed ? " (recorded coverage)" : ""}`}
                                        className={"absolute right-full mr-2 w-8 text-right select-none hover:underline "
                                            + (observed ? "text-[var(--color-al-ok)]" : "text-[var(--color-al-accent)]")}>
                                    {observed ? <><span aria-hidden="true">● </span>{index + 1}</> : index + 1}
                                </button>
                            )}
                            {line}{index + 1 < sourceLines.length ? "\n" : ""}
                        </span>
                    )
                })}
            </pre>
            {d.warnings.length > 0 && (
                <div className="px-3 pb-3 space-y-1">
                    {d.warnings.map((w, i) => (
                        <div key={i} className="text-[10px] text-[var(--color-al-text-mute)] leading-relaxed border-l-2 border-[var(--color-al-border)] pl-2">
                            {w}
                        </div>
                    ))}
                </div>
            )}
        </div>
    )
}

const proofPanelClass = "border-b border-[var(--color-al-border)] px-3 py-2 text-[11px] text-[var(--color-al-text-mute)]"
const proofAddressClass = "mono text-[var(--color-al-accent)] hover:underline"

function MemoryLoopEvidence({ loops, assemblyAddresses, onAssembly }: {
    loops: MemoryLoop[]; assemblyAddresses: ReadonlySet<number>; onAssembly: (address: number) => void
}) {
    const names: Record<MemoryLoop["kind"], string> = {
        forward_byte_copy: "Forward byte copy",
        byte_fill: "Byte fill",
        nul_length: "NUL-terminated length",
        unsigned_byte_compare: "Unsigned byte comparison",
    }
    const address = (va: number) => assemblyAddresses.has(va)
        ? <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
        : <span className="mono">{hex(va)}</span>
    const trace = (sites: MemoryAccess[]) => sites.map((site, i) =>
        <Fragment key={`${site.kind}:${site.va}`}>
            {i > 0 && " → "}{site.kind === "read" ? "Read at " : "Write at "}{address(site.va)}
        </Fragment>)
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">Memory loops</summary>
        <ul className="mt-2 space-y-2">
            {loops.map(loop => <li key={loop.back_edge_va}>
                {names[loop.kind]}
                {loop.entry_accesses.length > 0 && <div>Before the loop · {trace(loop.entry_accesses)}</div>}
                <div>Each iteration · {trace(loop.iteration_accesses)}</div>
                <div>Guard at {address(loop.guard_va)} · back edge at {address(loop.back_edge_va)}
                    {loop.mismatch_va !== undefined && <> · mismatch exit at {address(loop.mismatch_va)}</>}</div>
            </li>)}
        </ul>
    </details>
}

function HashLoopEvidence({ loops, checksums, murmur, assemblyAddresses, onAssembly }: {
    loops?: HashLoop[]; checksums?: CrcLoop[]; murmur?: MurmurLoop[]
    assemblyAddresses: ReadonlySet<number>; onAssembly: (address: number) => void
}) {
    const names = { fnv1: "FNV-1", fnv1a: "FNV-1a", djb2: "djb2" }
    const address = (va: number) => assemblyAddresses.has(va)
        ? <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
        : <span className="mono">{hex(va)}</span>
    const locations = (sites: number[]) => sites.map((va, i) =>
        <Fragment key={va}>{i > 0 && ", "}{address(va)}</Fragment>)
    const hashes = loops?.length || murmur?.length
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">
            {checksums?.length ? (hashes ? "Hash and checksum loops" : "Checksum loops") : "Hash loops"}
        </summary>
        <ul className="mt-2 space-y-2">
            {loops?.map(loop => <li key={loop.back_edge_va}>
                {names[loop.algorithm]} · {loop.width === "w32" ? 32 : 64} bits
                <div>Seed {loop.seed.value_hex} at {address(loop.seed.va)} · multiplier {loop.multiplier.value_hex} at {address(loop.multiplier.va)}</div>
                <div>Byte load at {address(loop.byte_load_va)} · mix at {address(loop.mix_va)} · multiply at {address(loop.multiply_va)} · back edge at {address(loop.back_edge_va)}</div>
            </li>)}
            {checksums?.map(loop => <li key={loop.back_edge_va}>
                {loop.kind === "ieee" ? "CRC-32 (IEEE)" : "CRC-32C (Castagnoli)"} · seed {loop.seed.value_hex} at {address(loop.seed.va)}
                <div>Reflected polynomial {loop.polynomial_hex} at {locations(loop.polynomial_sites)}</div>
                {loop.bit_loop
                    ? <div>Eight bit steps per byte · count set at {address(loop.bit_loop.iterations.va)} · bit back edge at {address(loop.bit_loop.back_edge_va)}</div>
                    : <div>Eight unrolled bit steps per byte</div>}
                <div>Byte load at {address(loop.byte_load_va)} · mix at {address(loop.byte_mix_va)} · byte back edge at {address(loop.back_edge_va)} · final complement at {address(loop.final_invert_va)}</div>
            </li>)}
            {murmur?.map(loop => <li key={loop.block_back_edge_va}>
                MurmurHash3 x86-32 · seed {loop.seed.value_hex} at {address(loop.seed.va)}
                <div>Block loads at {locations(loop.block_load_sites)} · back edge at {address(loop.block_back_edge_va)}</div>
                <div>Tail selector at {address(loop.tail_selector_va)} · tail loads at {locations(loop.tail_load_sites)} · finalizer at {address(loop.finalizer_va)}</div>
                <div>Constants {loop.constants.map((constant, i) =>
                    <Fragment key={`${constant.va}:${constant.value_hex}`}>
                        {i > 0 && ", "}{constant.value_hex} at {address(constant.va)}
                    </Fragment>)}</div>
            </li>)}
        </ul>
    </details>
}

function CppVtableEvidence({ report, assemblyAddresses, onAssembly }: {
    report: Pick<Decompiled, "vtable_writes" | "virtual_calls" | "resolved_virtual_calls">
    assemblyAddresses: ReadonlySet<number>
    onAssembly: (address: number) => void
}) {
    const address = (va: number) => assemblyAddresses.has(va)
        ? <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
        : <span className="mono">{hex(va)}</span>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">C++ vtable evidence</summary>
        <ul className="mt-2 space-y-2">
            {report.vtable_writes?.map(write => <li key={write.store.va}>
                {write.class_name} vtable store at {address(write.store.va)} · this + {hex(write.object_offset)}
                <div>Table RVA {hex(write.table_rva)} · address loaded at {address(write.address_load.va)}</div>
            </li>)}
            {report.virtual_calls?.map(call => <li key={call.call.va}>
                {call.declaring_type}::{call.method} at {address(call.call.va)} · slot {call.slot_index}
                <div>arg{call.receiver_argument} + {hex(call.object_offset)} · vptr loaded at {address(call.vptr_load.va)}
                    {call.slot_load.va !== call.call.va && <> · slot loaded at {address(call.slot_load.va)}</>}</div>
                {call.nullable_base_cast && <div>Null-preserving base cast at {address(call.nullable_base_cast.va)}</div>}
                <div>Declared table RVA {hex(call.declared_table_rva)} · declared target RVA {hex(call.declared_target_rva)}</div>
            </li>)}
            {report.resolved_virtual_calls?.map(call => <li key={call.call.va}>
                Call at {address(call.call.va)} · slot {call.slot_index} · resolved target RVA {hex(call.target_rva)}
                <div>Table RVA {hex(call.table_rva)} · address loaded at {address(call.address_load.va)} · vptr stored at {address(call.vptr_store.va)}</div>
                <div>vptr loaded at {address(call.vptr_load.va)}
                    {call.slot_load.va !== call.call.va && <> · slot loaded at {address(call.slot_load.va)}</>}</div>
            </li>)}
        </ul>
    </details>
}

function IrreducibleFlowEvidence({ report, assemblyAddresses, onAssembly }: {
    report: IrreducibleFlow; assemblyAddresses: ReadonlySet<number>; onAssembly: (address: number) => void
}) {
    const address = (va: number) => assemblyAddresses.has(va)
        ? <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
        : <span className="mono">{hex(va)}</span>
    if (!report.regions.length) return <p className={proofPanelClass}>Cycle analysis work limit reached</p>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">{report.regions.length} {report.regions.length === 1 ? "multiple-entry loop" : "multiple-entry loops"}
            {report.scan_limited && " · cycle analysis work limit reached"}</summary>
        <ul className="mt-2 space-y-2">
            {report.regions.map(region => <li key={region.start_address}>
                {region.instruction_count} instructions · {region.entries.length} entries
                <ul className="pl-3">
                    {region.entries.map(entry => <li key={entry.address}>
                        {address(entry.address)}{entry.function_entry && " · function entry"}
                        {entry.predecessors.length > 0 && <> ← {entry.predecessors.map((va, i) =>
                            <Fragment key={va}>{i > 0 && ", "}{address(va)}</Fragment>)}</>}
                    </li>)}
                </ul>
            </li>)}
        </ul>
    </details>
}

function PredicateEvidence({ report, onAssembly, combined }: { report: PredicateReport; onAssembly: (address: number) => void; combined: boolean }) {
    if (!report.changes.length) return <p role="status" className={proofPanelClass}>
        {report.skipped ?? (combined ? "No simplification was proved." : "No branch outcome was proved.")}
    </p>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">{report.changes.length} {report.changes.length === 1 ? "branch" : "branches"} simplified
            {report.pruned.length > 0 && ` · ${report.pruned.length} unreachable instructions omitted`}</summary>
        <ul className="mt-2 space-y-2">
            {report.changes.map(change => <li key={change.branch.va}>
                <button type="button" className={proofAddressClass} onClick={() => onAssembly(change.branch.va)}>{hex(change.branch.va)}</button>
                {` ${change.taken ? "always taken" : "always falls through"} · keeps ${hex(change.kept_target)} · omits edge to ${hex(change.removed_target)}`}
                <div>{predicateRuleLabels[change.rule]} at {" "}
                    <button type="button" className={proofAddressClass} onClick={() => onAssembly(change.producer.va)}>{hex(change.producer.va)}</button>
                    {change.definitions.length > 0 && <span> · definitions {change.definitions.map(source => hex(source.va)).join(", ")}</span>}
                </div>
            </li>)}
        </ul>
    </details>
}

function MbaEvidence({ report, onAssembly }: { report: MbaReport; onAssembly: (address: number) => void }) {
    if (!report.changes.length) return <p role="status" className={proofPanelClass}>{report.skipped ?? "No expression was simplified."}</p>
    const address = (va: number) => <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">{report.changes.length} {report.changes.length === 1 ? "expression" : "expressions"} simplified</summary>
        <ul className="mt-2 space-y-2">
            {report.changes.map(change => <li key={change.source.va}>
                {address(change.source.va)} · {change.width.slice(1)}-bit · {mbaRuleLabels[change.rule]}
                {change.original_flag_effects && " · original flags retained"}
                <div>Contributors{change.contributors.filter(source => source.va !== change.source.va).map(source =>
                    <span key={source.va}> {address(source.va)}</span>)}</div>
            </li>)}
        </ul>
    </details>
}

function StringEvidence({ report, count, onSource }: {
    report: StringRecovery; count: number; onSource: (address: number, functionEntry?: number) => void
}) {
    const calls = [
        ...(report.call ? [{ call: report.call, strings: report.strings, function_va: undefined }] : []),
        ...(report.additional_calls ?? []),
    ].filter(call => call.strings.length > 0)
    const address = (va: number, entry?: number) => <button type="button" className={proofAddressClass} onClick={() => onSource(va, entry)}>{hex(va)}</button>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">{count} modeled {count === 1 ? "string" : "strings"} at {calls.length === 1 ? "call" : `${calls.length} call visits`}</summary>
        {calls.map(({ call, function_va, strings }, index) => <div key={`${call.va}:${index}`} className="mt-2">
            Call {address(call.va, function_va)}
            <ul className="mt-1 space-y-2">
                {strings.map(string => <li key={string.argument}>
                    <code dir="auto" className="text-[var(--color-al-text)] break-all">{string.text}</code>
                    <div>Argument {string.argument} · {string.encoding === "ascii" ? "ASCII" : "UTF-16LE"} · entry RSP − {hex(Math.abs(string.offset_from_entry_rsp))} · {string.byte_len} bytes</div>
                    <div>Writes{string.writes.map(source => <span key={source.va}> {address(source.va, string.helper_writes?.[source.va])}</span>)}</div>
                </li>)}
            </ul>
        </div>)}
        {report.stopped && <p className="mt-2">{report.stopped}</p>}
    </details>
}

function DispatcherEvidence({ report, onAssembly }: { report: DispatcherReport; onAssembly: (address: number) => void }) {
    if (!report.changes.length) return <p role="status" className={proofPanelClass}>{report.skipped ?? "No dispatcher hop was proved."}</p>
    const address = (va: number) => <button type="button" className={proofAddressClass} onClick={() => onAssembly(va)}>{hex(va)}</button>
    return <details className={proofPanelClass}>
        <summary className="cursor-pointer">{report.changes.length} dispatcher {report.changes.length === 1 ? "hop" : "hops"} simplified
            {report.pruned.length > 0 && ` · ${report.pruned.length} unreachable instructions omitted`}</summary>
        <ul className="mt-2 space-y-2">
            {report.changes.map(change => <li key={change.jump.va}>
                {address(change.jump.va)} skips dispatcher {address(change.dispatcher.va)} and jumps to {address(change.target.va)}
                <div>{change.indirect ? "Verified indirect target" : `State ${change.state} · ${change.matched_case ? "matching case" : "default path"}`}
                    {change.flags_overwritten_at && <> · flags overwritten at {address(change.flags_overwritten_at.va)}</>}
                    {change.indirect?.pointer_slots?.map(slot => <span key={slot.va}> · pointer slot {hex(slot.va)}</span>)}
                    {change.definitions.length > 0 && <span> · definitions {change.definitions.map(source => hex(source.va)).join(", ")}</span>}
                </div>
                {change.table && <div>Indirect jump {address(change.table.dispatch.va)}
                    {change.table.case && <span> · case {change.table.case.index} · table entry {hex(change.table.case.entry_va)}
                        {change.table.case.remap && ` · remap entry ${hex(change.table.case.remap.entry_va)} selects slot ${change.table.case.remap.slot}`}
                    </span>}
                </div>}
                {change.register_overwrites?.length ? <div>Registers overwritten
                    {change.register_overwrites.map(item => <span key={item.register}> · {item.register} at {address(item.at.va)}</span>)}
                </div> : null}
            </li>)}
        </ul>
    </details>
}

function SkeletonRows({ rows }: { rows: number }) {
    return (
        <div className="px-3 py-3 space-y-2">
            {Array.from({ length: rows }).map((_, i) => (
                <div key={i} className="flex gap-3">
                    <div className="skeleton h-3" style={{ width: 60 }} />
                    <div className="skeleton h-3" style={{ width: 140 }} />
                    <div className="skeleton h-3 flex-1" style={{ maxWidth: `${180 + ((i * 41) % 240)}px` }} />
                </div>
            ))}
        </div>
    )
}

type RightPaneKey = "verdict" | "pe" | "imports" | "dynamic"
const RIGHT_DEFAULT: RightPaneKey[] = ["verdict", "pe", "imports", "dynamic"]

function persistedOrder(key: string, fallback: RightPaneKey[]): RightPaneKey[] {
    try {
        const raw = localStorage.getItem(key)
        if (!raw) return fallback
        const arr = JSON.parse(raw) as RightPaneKey[]
        if (!Array.isArray(arr)) return fallback
        // Validate — same set as default, no dups. Fall back on any drift.
        const valid = new Set(RIGHT_DEFAULT)
        if (arr.length !== RIGHT_DEFAULT.length || !arr.every(k => valid.has(k)) || new Set(arr).size !== arr.length) {
            return fallback
        }
        return arr
    } catch {
        return fallback
    }
}

function RightRail({ analysis, busy, loadedPath, onSelect, onBehavior }: {
    analysis: Analysis | null; busy: boolean; loadedPath: string | null; onSelect: (address: number) => void
    onBehavior?: (result: BehaviorEvidence | undefined) => void
}) {
    const [order, setOrder] = useState<RightPaneKey[]>(() => persistedOrder("al.rightOrder", RIGHT_DEFAULT))
    useEffect(() => { try { localStorage.setItem("al.rightOrder", JSON.stringify(order)) } catch {} }, [order])
    const move = (src: RightPaneKey, dst: RightPaneKey) => setOrder(o => {
        if (src === dst) return o
        const s = o.indexOf(src), d = o.indexOf(dst)
        if (s < 0 || d < 0) return o
        const next = o.slice()
        const [it] = next.splice(s, 1)
        next.splice(d, 0, it)
        return next
    })
    return (
        <div className="border-l border-[var(--color-al-border)] bg-[var(--color-al-surface)] flex flex-1 flex-col min-h-0 overflow-y-auto">
            {busy ? (
                <div className="p-4 space-y-4">
                    <div className="skeleton h-16" />
                    <div className="skeleton h-32" />
                    <div className="skeleton h-32" />
                </div>
            ) : !analysis ? <EmptyPane icon="package" msg="No file loaded." /> : analysis.fixture_vm ? (
                <section aria-label="Fixture bytecode" className="space-y-2 p-4 text-xs">
                    <h2 className="font-semibold">Fixture bytecode</h2>
                    <dl className="grid grid-cols-2 gap-1 mono">
                        <dt>Format version</dt><dd>{analysis.fixture_vm.format_version}</dd>
                        <dt>Entry offset</dt><dd>0x0</dd>
                        <dt>Instructions</dt><dd>{analysis.fixture_vm.instruction_count}</dd>
                        <dt>Code bytes</dt><dd>{analysis.fixture_vm.code_bytes}</dd>
                    </dl>
                    <p className="text-[var(--color-al-text-mute)]">Code locations are offsets from the start of the bytecode.</p>
                    <p className="text-[var(--color-al-text-mute)]">Pseudocode uses eax, ecx, edx, and r8d for fixture registers r0 through r3.</p>
                </section>
            ) : analysis.recovered ? (
                <RecoveredInside key={analysis.session_id} recovered={analysis.recovered}
                                 path={analysis.canonical_path ?? loadedPath ?? undefined} sessionId={analysis.session_id}
                                 onSelect={onSelect} />
            ) : (
                <>
                    {order.map(k => (
                        <RightSection key={k} paneKey={k} onMove={move}
                            icon={rightSectionIcon(k)} title={rightSectionTitle(k, analysis)}>
                            {k === "verdict"  && <VerdictInside v={analysis.verdict} />}
                            {k === "pe"       && <PeHeaderInside pe={analysis.pe} />}
                            {k === "imports"  && <ImportsInside pe={analysis.pe} />}
                            {k === "dynamic"  && <DynamicInside path={loadedPath} sessionId={analysis.session_id} isDll={analysis.pe.is_dll}
                                originalPe={analysis.pe.ok && analysis.session_id && !analysis.pe.is_dll ? analysis.pe : undefined}
                                onBehavior={onBehavior} />}
                        </RightSection>
                    ))}
                </>
            )}
        </div>
    )
}

function RecoveredInside({ recovered, path, sessionId, onSelect }: {
    recovered: Recovered; path?: string; sessionId?: string; onSelect: (address: number) => void
}) {
    const [preview, setPreview] = useState<RecoveredPreview | null>(null)
    const openBytes = (owner: string, label: string, span: Span) =>
        setPreview({ owner, page: 0, evidence: { label, span } })
    const { manifest } = recovered
    const { capture, imports } = manifest
    const row = "flex justify-between gap-3"
    const muted = "text-[var(--color-al-text-mute)]"
    return (
        <div className="space-y-4 p-4 text-xs">
            <section aria-label="Recovered artifact" className="space-y-2">
                <h2 className="font-semibold">Recovered artifact</h2>
                <dl className="space-y-1">
                    <div className={row}><dt className={muted}>Analysis entry</dt><dd className="mono">{hex(manifest.entry_va)}</dd></div>
                    {capture?.observed_entry_va !== undefined && <div className={row}>
                        <dt className={muted}>Reported capture address</dt><dd className="mono">{hex(capture.observed_entry_va)}</dd>
                    </div>}
                    {capture?.event && <div className={row}><dt className={muted}>Capture event</dt><dd className="break-all">{capture.event}</dd></div>}
                    <div><dt className={muted}>Artifact SHA-256</dt><dd className="mono break-all selectable-text">{recovered.sha256}</dd></div>
                    {capture?.parent_sha256 && <div><dt className={muted}>Reported parent SHA-256</dt>
                        <dd className="mono break-all selectable-text">{capture.parent_sha256}</dd></div>}
                </dl>
            </section>
            <section aria-label="Memory mappings" className="space-y-2">
                <h2 className="font-semibold">Memory mappings</h2>
                <p className={muted}>{recovered.partial_mappings ? "Partial capture" : "All listed ranges backed"} · {manifest.mappings.length} regions</p>
                <ul className="divide-y divide-[var(--color-al-border)]">
                    {manifest.mappings.map(mapping => {
                        const payload = mapping.payload
                        const fileOffset = payload && recovered.payload_file_offset
                            ? recovered.payload_file_offset + payload.offset : undefined
                        const owner = `mapping:${mapping.base_va}`
                        const selected = preview?.owner === owner ? preview : null
                        return <li key={mapping.base_va} className="py-1.5 mono">
                            <div>
                                {mapping.executable && payload
                                    ? <button type="button" className="text-[var(--color-al-accent)] hover:underline"
                                              aria-label={`Inspect executable mapping at ${hex(mapping.base_va)}`}
                                              onClick={() => onSelect(mapping.base_va)}>{hex(mapping.base_va)}</button>
                                    : hex(mapping.base_va)}
                                –{hex(mapping.base_va + mapping.memory_size)}
                            </div>
                            <div className={muted}>
                                {mapping.readable ? "R" : "-"}{mapping.writable ? "W" : "-"}{mapping.executable ? "X" : "-"}
                                {" · "}{payload?.byte_len ?? 0} / {mapping.memory_size} bytes captured
                            </div>
                            {path && sessionId && fileOffset !== undefined && payload && (
                                selected ? <BytePreview path={path} sessionId={sessionId} preview={selected}
                                    onChange={next => setPreview(next && { ...next, owner })} />
                                    : <button type="button" className="text-[var(--color-al-accent)] hover:underline"
                                              aria-label={`View captured bytes at ${hex(mapping.base_va)}`}
                                              onClick={() => openBytes(owner, `Captured bytes at ${hex(mapping.base_va)}`,
                                                  { file_offset: fileOffset, size: payload.byte_len })}>View captured bytes</button>
                            )}
                        </li>
                    })}
                </ul>
            </section>
            <section aria-label="Capture imports" className="space-y-2">
                <h2 className="font-semibold">Capture imports</h2>
                <p className={muted}>{imports.coverage === "complete" ? "Reported complete" : imports.coverage === "partial" ? "Partial inventory" : "Unavailable"}</p>
                <ul className="divide-y divide-[var(--color-al-border)]">
                    {imports.entries.map(item => <li key={item.slot_va} className="py-1.5 mono break-all">
                        {hex(item.slot_va)} {item.library}!{item.symbol}
                        {item.target_va !== undefined && <> → {hex(item.target_va)}</>}
                    </li>)}
                </ul>
            </section>
            {!!recovered.reconstructed_imports?.length && <section aria-label="Reconstructed import slots" className="space-y-2">
                <h2 className="font-semibold">Reconstructed import slots</h2>
                <ul className="divide-y divide-[var(--color-al-border)]">
                    {recovered.reconstructed_imports.map(item => {
                        const owner = `import:${item.slot_va}`
                        return <li key={item.slot_va} className="py-1.5">
                            <div className="mono break-all">{hex(item.slot_va)} {item.symbol && `${item.module}!${item.symbol}`}</div>
                            <RecoveredImportEvidence item={item} onPreview={path && sessionId
                                ? (label, span) => openBytes(owner, label, span) : undefined} />
                            {path && sessionId && preview?.owner === owner &&
                                <BytePreview path={path} sessionId={sessionId} preview={preview}
                                             onChange={next => setPreview(next && { ...next, owner })} />}
                        </li>
                    })}
                </ul>
            </section>}
        </div>
    )
}

function RecoveredImportEvidence({ item, onPreview }: {
    item: RecoveredImport; onPreview?: (label: string, span: Span) => void
}) {
    const evidence = [
        ["Slot bytes", item.slot_source],
        ["Export entry bytes", item.export_entry_source],
        ["Export name bytes", item.export_name_source],
    ] as const
    return <div className="space-y-0.5 text-[var(--color-al-text-mute)]">
        <div>{recoveredImportStatus[item.status]}</div>
        {item.module && <div className="break-all">Reported module {item.module}</div>}
        {item.observed_target && <div className="mono selectable-text break-all">Observed pointer {item.observed_target}</div>}
        {item.export_address_entry && <div className="mono selectable-text break-all">Export address entry {item.export_address_entry}</div>}
        {!!item.pointer_bytes?.length && <code className="mono selectable-text break-words">
            {item.pointer_bytes.map(byte => byte.toString(16).padStart(2, "0")).join(" ")}
        </code>}
        {onPreview && <div className="flex flex-wrap gap-x-2">
            {evidence.flatMap(([label, parts = []]) => parts.map((span, index) => {
                const caption = parts.length > 1 ? `${label} (part ${index + 1})` : label
                return <button key={caption} type="button" className="text-[var(--color-al-accent)] hover:underline"
                               onClick={() => onPreview(caption, span)}>{caption}</button>
            }))}
        </div>}
    </div>
}

function rightSectionIcon(k: RightPaneKey): IconName {
    switch (k) {
        case "verdict":  return "target"
        case "pe":       return "cpu"
        case "imports":  return "package"
        case "dynamic":  return "zap"
    }
}
function rightSectionTitle(k: RightPaneKey, a: Analysis): string {
    switch (k) {
        case "verdict":  return "Verdict"
        case "pe":       return "PE Header"
        case "imports":  return `Imports (${a.pe.import_func_count} / ${a.pe.import_dlls.length} DLLs)`
        case "dynamic":  return "Dynamic Analysis"
    }
}

function Pane({ icon, title, right, children, dragKey, onSwap }: {
    icon: IconName; title: string; right?: React.ReactNode; children: React.ReactNode
    /// Optional key identifying this pane for drag-and-drop reorder. When
    /// provided, the title-row becomes draggable and a drop-target: dropping
    /// another pane's key here calls `onSwap`.
    dragKey?: string
    onSwap?: () => void
}) {
    const [dragOver, setDragOver] = useState(false)
    const dragProps = dragKey ? {
        draggable: true,
        onDragStart: (e: React.DragEvent) => {
            e.dataTransfer.setData("application/x-aletheia-pane", dragKey)
            e.dataTransfer.effectAllowed = "move"
        },
        onDragOver: (e: React.DragEvent) => {
            if (e.dataTransfer.types.includes("application/x-aletheia-pane")) {
                e.preventDefault(); e.dataTransfer.dropEffect = "move"
                if (!dragOver) setDragOver(true)
            }
        },
        onDragLeave: () => setDragOver(false),
        onDrop: (e: React.DragEvent) => {
            e.preventDefault(); setDragOver(false)
            const src = e.dataTransfer.getData("application/x-aletheia-pane")
            if (src && src !== dragKey && onSwap) onSwap()
        },
    } : {}
    const headerCls = "h-8 px-3 flex items-center border-b border-[var(--color-al-border)] gap-2 panel-depth transition-colors "
        + (dragOver ? "bg-[color-mix(in_srgb,var(--color-al-accent)_18%,var(--color-al-surface-2))]" : "bg-[var(--color-al-surface-2)]")
        + (dragKey ? " cursor-grab active:cursor-grabbing" : "")
    return (
        <div className="flex flex-col flex-1 min-h-0 border-b border-[var(--color-al-border)] last:border-b-0">
            <div className={headerCls} {...dragProps}>
                <Icon name={icon} className="w-3.5 h-3.5 text-[var(--color-al-text-mute)] shrink-0" />
                <span className="text-xs font-semibold uppercase tracking-wider text-[var(--color-al-text-mute)] shrink-0">{title}</span>
                {/* Right slot renders as a div (not a span) so flex children */}
                {/* line up correctly and the FindInput match-counter doesn't */}
                {/* cause the header title to shift when it appears. */}
                <div className="ml-auto flex items-center min-w-0">{right}</div>
            </div>
            <div className="flex-1 min-h-0 overflow-hidden">{children}</div>
        </div>
    )
}

function persistedBool(key: string, fallback: boolean): boolean {
    try {
        const v = localStorage.getItem(key)
        if (v == null) return fallback
        return v === "true"
    } catch {
        return fallback
    }
}


// Break an operand string like "qword ptr [rip + 0x1234], rax" into colored
// tokens: registers, immediates, memory bracket regions, punctuation.
const _REGISTERS = new Set([
    "rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","rip",
    "r8","r9","r10","r11","r12","r13","r14","r15",
    "eax","ebx","ecx","edx","esi","edi","ebp","esp","eip",
    "r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
    "ax","bx","cx","dx","si","di","bp","sp",
    "r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w",
    "al","bl","cl","dl","ah","bh","ch","dh","sil","dil","bpl","spl",
    "r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b",
    "cs","ds","es","fs","gs","ss",
])
function OpTokens({ text }: { text: string }) {
    if (!text) return null
    const nodes: React.ReactNode[] = []
    // The final alternative preserves any punctuation or unfamiliar syntax.
    const re = /0x[0-9a-f]+|[0-9][0-9a-f]*h\b|[0-9]+|[a-z_][a-z_0-9]*|\s+|./giu
    let m: RegExpExecArray | null
    let key = 0
    let inMem = 0
    while ((m = re.exec(text)) !== null) {
        const t = m[0]
        if (t === "[") { inMem++; nodes.push(<span key={key++} style={{ color: "var(--color-al-op-punct)" }}>[</span>); continue }
        if (t === "]") { inMem = Math.max(0, inMem - 1); nodes.push(<span key={key++} style={{ color: "var(--color-al-op-punct)" }}>]</span>); continue }
        if (/^(?:0x[0-9a-f]+|[0-9][0-9a-f]*h|[0-9]+)$/i.test(t)) {
            nodes.push(<span key={key++} style={{ color: inMem ? "var(--color-al-op-mem)" : "var(--color-al-op-imm)" }}>{t}</span>)
        } else if (/^[a-zA-Z_][a-zA-Z_0-9]*$/.test(t)) {
            const low = t.toLowerCase()
            if (_REGISTERS.has(low)) {
                nodes.push(<span key={key++} style={{ color: "var(--color-al-op-reg)" }}>{t}</span>)
            } else if (low === "ptr" || low === "qword" || low === "dword" || low === "word" || low === "byte" || low === "xmmword" || low === "ymmword") {
                nodes.push(<span key={key++} className="text-[var(--color-al-text-mute)]">{t}</span>)
            } else {
                nodes.push(<span key={key++}>{t}</span>)
            }
        } else if (/^\s+$/.test(t)) {
            nodes.push(t)
        } else {
            nodes.push(<span key={key++} style={{ color: "var(--color-al-op-punct)" }}>{t}</span>)
        }
    }
    return <>{nodes}</>
}

function Win32ImportPrototype({ symbol, prototype }: { symbol: string; prototype: Win32Prototype }) {
    const parameters = prototype.parameters.map(parameter => `${parameter.ty} ${parameter.name}`)
    if (prototype.variadic) parameters.push("...")
    const metadata = prototype.metadata
    const [source, fingerprint] = "winmd_sha256" in metadata
        ? [`Win32 metadata ${metadata.version}`, `WinMD SHA-256 ${metadata.winmd_sha256}`]
        : [`${metadata.header} ${metadata.version}`, `Header SHA-256 ${metadata.header_sha256}`]
    return (
        <div className="mt-1 selectable-text">
            <code className="mono break-words">{prototype.return_type} {symbol}({parameters.join(", ") || "void"})</code>
            <div className="text-[var(--color-al-text-mute)]" title={fingerprint}>
                {source} · {prototype.calling_convention}
                {prototype.method_token !== undefined && ` · MethodDef ${hex(prototype.method_token)}`}
            </div>
        </div>
    )
}

function ReferencesList({ references, path, sessionId, anchor, incoming, scope, onScope, focus, onIncoming, onSource, onTarget, onInspect }: {
    references: CrossReference[]; focus?: number
    path?: string; sessionId?: string
    anchor: number | null; incoming: IncomingReference[]; scope: ReferenceScope; onScope: (scope: ReferenceScope) => void
    onIncoming: (reference: IncomingReference) => void
    onSource: (address: number) => void; onTarget: (address: number) => void; onInspect: (address: number) => void
}) {
    const [preview, setPreview] = useState<RecoveredPreview | null>(null)
    const addressClass = "mono text-[var(--color-al-accent)] hover:underline"
    const heading = "border-y border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-3 py-1.5 font-semibold"
    const incomingLabels = { call: "Call", jump: "Jump", data: "Data", exception: "Potential exception transfer" }
    return (
        <div className="text-xs">
            <div role="group" aria-label="Reference scope" className="flex flex-wrap items-center gap-2 px-3 py-2">
                {(["instruction", "function"] as const).map(value => (
                    <button key={value} type="button" aria-pressed={scope === value} onClick={() => onScope(value)}
                            className={"border border-[var(--color-al-border)] px-2 py-1 capitalize "
                                + (scope === value ? "bg-[var(--color-al-surface-2)] text-[var(--color-al-accent)]" : "hover:underline")}>
                        {value}
                    </button>
                ))}
            </div>
            <h3 className={heading}>Incoming{anchor !== null && <> to <span className="mono">{addr(anchor)}</span></>}</h3>
            {incoming.length ? <ul className="divide-y divide-[var(--color-al-border)]">
                {incoming.map(reference => (
                    <li key={`${reference.source}:${reference.kind}`} className="flex flex-wrap items-baseline gap-x-2 gap-y-1 px-3 py-1.5">
                        <button type="button" className={addressClass} onClick={() => onIncoming(reference)}
                                aria-label={`Show incoming ${reference.kind} at ${hex(reference.source)}`}>{addr(reference.source)}</button>
                        <span className="text-[var(--color-al-text-mute)]">{incomingLabels[reference.kind]}</span>
                        {reference.context !== reference.source && <span className="text-[var(--color-al-text-mute)]">in <span className="mono">{addr(reference.context)}</span></span>}
                    </li>
                ))}
            </ul> : <p className="px-3 py-2 text-[var(--color-al-text-mute)]">No incoming references observed.</p>}
            <h3 className={heading}>Outgoing{anchor !== null && <> from {scope === "function" && "function "}<span className="mono">{addr(anchor)}</span></>}</h3>
            {references.length === 0 && <p className="px-3 py-2 text-[var(--color-al-text-mute)]">No outgoing references observed.</p>}
            <ul className="divide-y divide-[var(--color-al-border)]">
                {references.map(reference => {
                    const detail = reference.detail
                    const stackSelector = detail?.kind === "switch_case" ? detail.stack_state : undefined
                    const label = detail?.kind === "import" ? "Import" : detail?.kind === "string" ? "String"
                        : detail?.kind === "recovered_import" ? "Recovered import slot"
                        : detail?.kind === "switch_case" ? `Case ${detail.index}`
                        : detail?.kind === "indirect_target" ? (reference.kind === "call" ? "Indirect call" : "Indirect jump")
                        : detail?.kind === "exception_scope" ? (
                            { filter: "Exception filter", landing: "Exception landing", cleanup: "Unwind cleanup" }[detail.role]
                        )
                        : detail?.kind === "cpp_exception" ? (detail.role === "catch" ? "C++ catch" : "C++ cleanup")
                        : reference.kind === "call" ? "Call" : reference.kind === "jump" ? "Jump" : "Data"
                    const location = detail?.kind === "switch_case" ? detail.index
                        : detail?.kind === "exception_scope" ? `${detail.record_rva}:${detail.role}`
                        : detail?.kind === "cpp_exception" ? `${detail.state_record_rva}:${detail.target_record_rva}:${detail.role}` : ""
                    const owner = `${reference.source}:${reference.kind}:${reference.target}:${location}`
                    return (
                        <li key={owner}
                            className={"flex flex-wrap items-baseline gap-x-2 gap-y-1 px-3 py-1.5 "
                                + (focus === reference.source ? "bg-[var(--color-al-surface-2)]" : "")}>
                            <button type="button" className={addressClass} onClick={() => onSource(reference.source)}
                                    aria-label={`Show reference at ${hex(reference.source)}`}>{addr(reference.source)}</button>
                            <span className="text-[var(--color-al-text-mute)]">{label}</span>
                            {reference.code_target ? (
                                <button type="button" className={addressClass} onClick={() => onTarget(reference.target)}
                                        aria-label={`Follow ${reference.kind} to ${hex(reference.target)}`}>{addr(reference.target)}</button>
                            ) : detail ? (
                                <details className="min-w-0">
                                    <summary className={addressClass + " cursor-pointer break-all"} onClick={() => onInspect(reference.source)}>
                                        {addr(reference.target)}
                                        {detail.kind === "import" && ` ${detail.library}!${detail.demangled?.display ?? detail.symbol}`}
                                        {detail.kind === "recovered_import" && detail.observation.symbol
                                            && ` ${detail.observation.module}!${detail.observation.symbol}`}
                                    </summary>
                                    {detail.kind === "string" && (
                                        <div className="mt-1">
                                            <div className="text-[var(--color-al-text-mute)]">{detail.encoding}</div>
                                            <pre className="mono selectable-text whitespace-pre-wrap break-words">{detail.text}</pre>
                                        </div>
                                    )}
                                    {detail.kind === "bytes" && (
                                        <div className="mono mt-1 selectable-text break-words">
                                            {detail.bytes.map(byte => byte.toString(16).padStart(2, "0")).join(" ")}
                                        </div>
                                    )}
                                    {detail.kind === "import" && (
                                        <div className="mt-1">
                                            <div className="mono selectable-text break-all">IAT slot {addr(reference.target)}</div>
                                            {detail.demangled && <div className="mono selectable-text break-all">{detail.symbol}</div>}
                                            {detail.prototype && <Win32ImportPrototype symbol={detail.symbol} prototype={detail.prototype} />}
                                        </div>
                                    )}
                                    {detail.kind === "recovered_import" && <>
                                        <RecoveredImportEvidence item={detail.observation} onPreview={path && sessionId
                                            ? (label, span) => setPreview({ owner, page: 0, evidence: { label, span } }) : undefined} />
                                        {path && sessionId && preview?.owner === owner &&
                                            <BytePreview path={path} sessionId={sessionId} preview={preview}
                                                         onChange={next => setPreview(next && { ...next, owner })} />}
                                    </>}
                                </details>
                            ) : <span className="mono text-[var(--color-al-text-mute)]">{addr(reference.target)}</span>}
                            {detail?.kind === "switch_case" && <>
                                {stackSelector && (
                                    <button type="button" className={addressClass} onClick={() => onSource(stackSelector.load_va)}>
                                        Selector load [rsp{stackSelector.rsp_displacement < 0 ? "-" : "+"}{hex(Math.abs(stackSelector.rsp_displacement))}] · {addr(stackSelector.load_va)}
                                    </button>
                                )}
                                {detail.remap && (
                                    <span className="mono text-[var(--color-al-text-mute)]">
                                        Selector RVA {hex(detail.remap.entry_rva)} · {detail.remap.bytes.map(byte => byte.toString(16).padStart(2, "0")).join(" ")} → slot {detail.remap.slot}
                                    </span>
                                )}
                                <span className="mono text-[var(--color-al-text-mute)]">
                                    Entry RVA {hex(detail.entry_rva)} · {detail.bytes.map(byte => byte.toString(16).padStart(2, "0")).join(" ")}
                                </span>
                            </>}
                            {detail?.kind === "indirect_target" && <>
                                {detail.definitions.map(definition => (
                                    <button key={definition.va} type="button" className={addressClass}
                                            onClick={() => onSource(definition.va)}>Definition {addr(definition.va)}</button>
                                ))}
                                {detail.pointer_slots.map(slot => (
                                    <span key={slot.rva} className="mono text-[var(--color-al-text-mute)]">
                                        Pointer RVA {hex(slot.rva)} · {slot.bytes.map(byte => byte.toString(16).padStart(2, "0")).join(" ")}
                                    </span>
                                ))}
                            </>}
                            {detail?.kind === "exception_scope" && (
                                <span className="mono text-[var(--color-al-text-mute)]">
                                    End RVA {hex(detail.end_rva)} (exclusive) · Record RVA {hex(detail.record_rva)}
                                </span>
                            )}
                            {detail?.kind === "cpp_exception" && (
                                <span className="mono text-[var(--color-al-text-mute)]">
                                    State {detail.state} · End RVA {hex(detail.end_rva)} · Record RVA {hex(detail.target_record_rva)}
                                </span>
                            )}
                        </li>
                    )
                })}
            </ul>
        </div>
    )
}

function BlocksList({ blocks, selected, onSelect }: {
    blocks: BasicBlock[]; selected?: number; onSelect: (address: number) => void
}) {
    if (!blocks.length) return <EmptyPane icon="layers" msg="No decoded blocks in this view." />
    const addresses = new Set(blocks.map(block => block.start))
    const linkClass = "mono text-[var(--color-al-accent)] hover:underline"
    return (
        <ul className="divide-y divide-[var(--color-al-border)] text-xs">
            {blocks.map(block => (
                <li key={block.start} className={"flex flex-wrap items-baseline gap-x-3 gap-y-1 px-3 py-1.5 "
                    + (selected === block.start ? "bg-[var(--color-al-surface-2)]" : "")}>
                    <button type="button" className={linkClass} aria-current={selected === block.start || undefined}
                            onClick={() => onSelect(block.start)} aria-label={`Select block at ${hex(block.start)}`}>{addr(block.start)}</button>
                    <span className="text-[var(--color-al-text-mute)]">{block.instructions.length} insn</span>
                    {block.succs.length > 0 && <span aria-label="Successors" className="flex flex-wrap gap-x-2">
                        <span aria-hidden="true">→</span>
                        {block.succs.map(successor => addresses.has(successor)
                            ? <button key={successor} type="button" className={linkClass} onClick={() => onSelect(successor)}
                                      aria-label={`Select successor at ${hex(successor)}`}>{addr(successor)}</button>
                            : <span key={successor} className="mono text-[var(--color-al-text-mute)]">{addr(successor)}</span>)}
                    </span>}
                </li>
            ))}
        </ul>
    )
}

function Disasm({ disasm, query, matchIdx, focus, onSelectAddress, selectedBlock, covered }: {
    disasm: DisasmView | null; query?: string; matchIdx?: number; focus?: { address: number } | null
    onSelectAddress?: (address: number) => void; selectedBlock?: number
    covered?: ReadonlySet<number>
}) {
    const rowRefs = useRef<Array<HTMLDivElement | null>>([])
    const blockStarts = new Set(disasm?.blocks.map(b => b.start) ?? [])
    const q = (query || "").trim().toLowerCase()
    // Index list of matching instruction positions (into disasm.instructions).
    // Kept — even in highlight-all mode — so the parent knows how many hits
    // exist and can drive jump-to-match navigation via matchIdx.
    const matches: number[] = []
    if (q) {
        disasm?.instructions.forEach((i, idx) => {
            if (addr(i.address).toLowerCase().includes(q)
                || i.bytes.toLowerCase().includes(q)
                || i.mnemonic.toLowerCase().includes(q)
                || i.op_str.toLowerCase().includes(q)) {
                matches.push(idx)
            }
        })
    }
    // On matchIdx change, scroll the corresponding row into view.
    const currentAbs = (q && matchIdx != null && matches.length) ? matches[matchIdx % matches.length] : -1
    const focusedIndex = focus ? disasm?.instructions.findIndex(i => i.address === focus.address) ?? -1 : -1
    useEffect(() => {
        if (currentAbs < 0) return
        const el = rowRefs.current[currentAbs]
        if (el) el.scrollIntoView({ block: "nearest", behavior: "smooth" })
    }, [currentAbs])
    useEffect(() => {
        if (focusedIndex >= 0) rowRefs.current[focusedIndex]?.scrollIntoView({ block: "center", behavior: "smooth" })
    }, [focus, focusedIndex])
    if (!disasm) return <EmptyPane icon="cpu" msg="Analyze a binary to populate." />
    const matchSet = new Set(matches)
    return (
        <div className="mono text-xs overflow-auto h-full selectable-text zebra">
            {disasm.diagnostics?.complete === false && (
                <div role="status" className="px-3 py-2 text-[11px] text-[var(--color-al-warn)] border-b border-[var(--color-al-border)]">
                    Partial analysis: {disasm.diagnostics.stop_reason || "analysis budget reached"}. More code may remain undiscovered.
                </div>
            )}
            {disasm.warnings?.map((warning, index) => (
                <div key={index} role="status" className="px-3 py-1 text-[11px] text-[var(--color-al-warn)]">{warning}</div>
            ))}
            {matches.length === 0 && q && (
                <div className="p-3 text-[var(--color-al-text-mute)] text-[11px]">No instructions match "{q}".</div>
            )}
            {disasm.instructions.map((i, idx) => {
                const isMatch = matchSet.has(idx)
                const isCurrent = idx === currentAbs || idx === focusedIndex
                const observed = covered?.has(i.address)
                const rowCls = "flex gap-3 px-3 py-0.5 whitespace-nowrap "
                    + (isCurrent
                        ? "bg-[color-mix(in_srgb,var(--color-al-accent)_25%,transparent)] outline outline-1 outline-[var(--color-al-accent)]"
                        : isMatch
                        ? "bg-[color-mix(in_srgb,var(--color-al-accent)_10%,transparent)]"
                        : "hover:bg-[var(--color-al-surface)]")
                return (
                    <div key={idx} ref={el => { rowRefs.current[idx] = el }} className={rowCls} data-covered={observed || undefined}>
                        <span aria-hidden="true" className={"w-3 text-center " + (observed ? "text-[var(--color-al-ok)]"
                            : selectedBlock === i.address ? "text-[var(--color-al-accent)] font-bold" : "text-[var(--color-al-accent-hi)]")}>
                            {observed ? "●" : blockStarts.has(i.address) ? "|" : ""}
                        </span>
                        <button type="button" onClick={() => onSelectAddress?.(i.address)}
                                className="text-left text-[var(--color-al-text-mute)] shrink-0 min-w-24 hover:underline"
                                aria-label={`Select instruction at ${hex(i.address)}${observed ? " (recorded coverage)" : ""}`}
                                aria-current={idx === focusedIndex || undefined}>{addr(i.address)}</button>
                        <span className="text-[var(--color-al-text-mute)] w-40 truncate">{i.bytes}</span>
                        <span className={"w-16 " + insnClass(i)}>{i.mnemonic}</span>
                        <span className={insnClass(i)}><OpTokens text={i.op_str} /></span>
                        {i.target != null && <span className="text-[var(--color-al-text-mute)] ml-auto">{"->"} {hex(i.target)}</span>}
                    </div>
                )
            })}
        </div>
    )
}

// Small hook: given a query and a live count, return a bounded match index +
// navigation callbacks. The exposed index is always bounded by the live count.
function useMatchNav(query: string, count: number) {
    const [idx, setIdx] = useState(0)
    const boundedIdx = query && count ? idx % count : 0
    const next = useCallback(() => setIdx(i => count ? (i + 1) % count : 0), [count])
    const prev = useCallback(() => setIdx(i => count ? (i - 1 + count) % count : 0), [count])
    return { idx: boundedIdx, next, prev }
}

// Compute the count of Disasm matches for a query, cheap linear scan matching
// Disasm's own predicate. Shared so Center can wire the FindInput without
// duplicating the search predicate.
function countDisasmMatches(disasm: DisasmView | null, q: string): number {
    if (!disasm || !q) return 0
    const l = q.toLowerCase()
    let n = 0
    for (const i of disasm.instructions) {
        if (addr(i.address).toLowerCase().includes(l)
            || i.bytes.toLowerCase().includes(l)
            || i.mnemonic.toLowerCase().includes(l)
            || i.op_str.toLowerCase().includes(l)) n++
    }
    return n
}

// Compact search input rendered inside a pane header. Supports jump-to-match
// navigation via callbacks: Enter -> onNext, Shift+Enter -> onPrev. Shows
// "N of M" when a match count is supplied.
const FindInput = forwardRef<HTMLInputElement, {
    value: string; onChange: (v: string) => void; placeholder?: string
    matchCount?: number; matchIdx?: number
    onNext?: () => void; onPrev?: () => void
}>(function FindInput({ value, onChange, placeholder, matchCount, matchIdx, onNext, onPrev }, ref) {
    return (
        <div className="ml-2 flex items-center gap-1.5 h-6 px-2 rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] focus-within:border-[var(--color-al-accent)] transition-colors">
            <Icon name="search" className="w-3 h-3 text-[var(--color-al-text-mute)]" />
            <input
                ref={ref}
                value={value}
                onChange={e => onChange(e.target.value)}
                onKeyDown={e => {
                    if (e.key === "Escape") { onChange(""); e.currentTarget.blur() }
                    else if (e.key === "Enter") {
                        e.preventDefault()
                        if (e.shiftKey) onPrev?.(); else onNext?.()
                    }
                }}
                placeholder={placeholder ?? "find"}
                className="bg-transparent outline-none text-[10px] mono w-32 text-[var(--color-al-text)] placeholder:text-[var(--color-al-text-mute)]"
            />
            {value && matchCount != null && (
                <span className="text-[10px] mono text-[var(--color-al-text-mute)] tabular-nums text-right inline-block" style={{ minWidth: "3.5rem" }}>
                    {matchCount === 0 ? "0/0" : `${(matchIdx ?? 0) + 1}/${matchCount}`}
                </span>
            )}
            {value && onPrev && onNext && (
                <>
                    <button onClick={onPrev} className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)] text-[10px] px-0.5" title="Prev (Shift+Enter)">↑</button>
                    <button onClick={onNext} className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)] text-[10px] px-0.5" title="Next (Enter)">↓</button>
                </>
            )}
            {value && (
                <button
                    onClick={() => onChange("")}
                    className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)] text-[10px]"
                    title="Clear (Esc)"
                >×</button>
            )}
        </div>
    )
})

function VerdictInside({ v }: { v: Verdict }) {
    const color = v.packed && v.likely_packer ? "danger"
                : v.packed ? "warn"
                : "ok"
    const colorVar = color === "danger" ? "var(--color-al-danger)"
                   : color === "warn"   ? "var(--color-al-warn)"
                   : "var(--color-al-ok)"
    const confidence = v.packed ? v.confidence : 1 - v.confidence
    return (
        <div className="fade-in">
            <div className="relative px-4 py-3 border-l-2" style={{ borderLeftColor: colorVar }}>
                <div className="flex items-baseline justify-between gap-3">
                    <div>
                        <div className="text-[10px] uppercase tracking-widest text-[var(--color-al-text-mute)] mb-1">Verdict</div>
                        <div className="text-lg font-semibold" style={{ color: colorVar }}>
                            {v.packed ? "PACKED" : "LIKELY CLEAN"}
                        </div>
                        {v.likely_packer && (
                            <div className="mt-0.5 mono text-xs" style={{ color: colorVar }}>
                                {v.likely_packer}
                            </div>
                        )}
                    </div>
                    <div className="text-right">
                        <div className="text-[10px] uppercase tracking-widest text-[var(--color-al-text-mute)] mb-1">Confidence</div>
                        <div className="text-2xl font-semibold mono tabular-nums" style={{ color: colorVar }}>
                            {Math.round(confidence * 100)}<span className="text-sm text-[var(--color-al-text-mute)]">%</span>
                        </div>
                    </div>
                </div>
                <div className="mt-2 h-1 bg-[var(--color-al-bg)] border border-[var(--color-al-border)]">
                    <div className="h-full transition-all" style={{ width: `${Math.round(confidence * 100)}%`, background: colorVar }} />
                </div>
            </div>
            {v.signals.length > 0 && (
                <div className="border-t border-[var(--color-al-border)] px-4 py-2">
                    <div className="text-[10px] uppercase tracking-widest text-[var(--color-al-text-mute)] mb-1">
                        Signals ({v.signals.length})
                    </div>
                    <ul className="mono text-[10px] text-[var(--color-al-text-mute)] space-y-1 selectable-text">
                        {v.signals.map((s, i) => (
                            <li key={i} className="flex items-start gap-2">
                                <span className="mt-0.5" style={{ color: colorVar }}>-</span>
                                <span className="text-[var(--color-al-text)]">{s}</span>
                            </li>
                        ))}
                    </ul>
                </div>
            )}
        </div>
    )
}

function PeHeaderInside({ pe }: { pe: PeInfo }) {
    return (
        <table className="w-full mono text-xs fade-in">
            <tbody className="selectable-text">
                <KV k="arch"       v={pe.arch} />
                <KV k="kind"       v={(pe.is_dll ? "DLL" : "EXE") + (pe.is_dotnet ? " (.NET)" : "")} />
                <KV k="machine"    v={hex(pe.machine)} />
                <KV k="entry"      v={hex(pe.entry_rva)} />
                <KV k="entry sect" v={pe.entry_section ?? "(none)"} />
                <KV k="image base" v={hex(pe.image_base)} />
                <KV k="sections"   v={String(pe.n_sections)} />
                <KV k="entropy"    v={pe.overall_entropy.toFixed(2) + " b/B"} />
            </tbody>
        </table>
    )
}
function KV({ k, v }: { k: string; v: string }) {
    return (
        <tr className="hover:bg-[var(--color-al-surface-2)]">
            <td className="text-[var(--color-al-text-mute)] py-0.5 pl-4 pr-4 w-24">{k}</td>
            <td className="text-[var(--color-al-text)] pr-4">{v}</td>
        </tr>
    )
}

function ImportsInside({ pe }: { pe: PeInfo }) {
    if (pe.import_dlls.length === 0)
        return (
            <div className="px-4 py-3 mono text-xs text-[var(--color-al-warn)] flex items-center gap-2 fade-in">
                <Icon name="warning" className="w-3.5 h-3.5" /> no import table
            </div>
        )
    return (
        <ul className="mono text-[11px] text-[var(--color-al-text)] py-2 selectable-text fade-in">
            {pe.import_dlls.slice(0, 80).map((d, i) => (
                <li key={i} className="px-4 py-0.5 hover:bg-[var(--color-al-surface-2)] flex items-center gap-2">
                    <Icon name="package" className="w-3 h-3 text-[var(--color-al-text-mute)]" />
                    <span className="truncate">{d}</span>
                </li>
            ))}
            {pe.import_dlls.length > 80 && (
                <li className="px-4 py-1 text-[var(--color-al-text-mute)]">... {pe.import_dlls.length - 80} more</li>
            )}
        </ul>
    )
}

function RightSection({ icon, title, children, paneKey, onMove }: {
    icon: IconName; title: string; children: React.ReactNode
    paneKey?: RightPaneKey; onMove?: (src: RightPaneKey, dst: RightPaneKey) => void
}) {
    const [dragOver, setDragOver] = useState(false)
    const dragProps = (paneKey && onMove) ? {
        draggable: true,
        onDragStart: (e: React.DragEvent) => {
            e.dataTransfer.setData("application/x-aletheia-right", paneKey)
            e.dataTransfer.effectAllowed = "move"
        },
        onDragOver: (e: React.DragEvent) => {
            if (e.dataTransfer.types.includes("application/x-aletheia-right")) {
                e.preventDefault(); e.dataTransfer.dropEffect = "move"
                if (!dragOver) setDragOver(true)
            }
        },
        onDragLeave: () => setDragOver(false),
        onDrop: (e: React.DragEvent) => {
            e.preventDefault(); setDragOver(false)
            const src = e.dataTransfer.getData("application/x-aletheia-right") as RightPaneKey
            if (src && src !== paneKey) onMove(src, paneKey)
        },
    } : {}
    const headerCls = "h-8 px-4 flex items-center gap-2 border-b border-[var(--color-al-border)] panel-depth transition-colors "
        + (dragOver ? "bg-[color-mix(in_srgb,var(--color-al-accent)_18%,var(--color-al-surface-2))]" : "bg-[var(--color-al-surface-2)]")
        + (paneKey ? " cursor-grab active:cursor-grabbing" : "")
    return (
        <section className="border-b border-[var(--color-al-border)] flex flex-col shrink-0">
            <div className={headerCls} {...dragProps}>
                <span className="w-1 h-1 rounded-full bg-[var(--color-al-accent)]" />
                <Icon name={icon} className="w-3 h-3 text-[var(--color-al-text-mute)]" />
                <span className="text-[10px] font-semibold uppercase tracking-widest text-[var(--color-al-text-mute)]">{title}</span>
            </div>
            {/* Each right-rail section caps its own height and scrolls
                independently, so a huge Imports list can't push Verdict / PE /
                Dynamic Analysis off the top of the rail. max-h-80 (320px)
                fits ~40 rows at the current row density. */}
            <div className="max-h-80 overflow-y-auto">
                {children}
            </div>
        </section>
    )
}

function EmptyPane({ icon, msg }: { icon: IconName; msg: string }) {
    return (
        <div className="h-full flex flex-col items-center justify-center gap-2 text-xs text-[var(--color-al-text-mute)] px-4 text-center">
            <Icon name={icon} className="w-8 h-8 opacity-40" />
            {msg}
        </div>
    )
}

// ==========================================================================
// Pills, Toasts, Status
// ==========================================================================
function Pill({ children, color = "mute" }: {
    children: React.ReactNode; color?: "warn" | "danger" | "ok" | "accent" | "mute"
}) {
    const cls = {
        warn:   "border-[var(--color-al-warn)] text-[var(--color-al-warn)]",
        danger: "border-[var(--color-al-danger)] text-[var(--color-al-danger)]",
        ok:     "border-[var(--color-al-ok)] text-[var(--color-al-ok)]",
        accent: "border-[var(--color-al-accent)] text-[var(--color-al-accent)]",
        mute:   "border-[var(--color-al-border)] text-[var(--color-al-text-mute)]",
    }[color]
    return <span className={"mono text-[9px] px-1.5 py-0.5 border uppercase tracking-wider " + cls}>{children}</span>
}

function ToastStack({ toasts, onDismiss }: { toasts: Toast[]; onDismiss: (id: number) => void }) {
    return (
        <div className="fixed right-4 bottom-8 z-[100] flex flex-col gap-2 pointer-events-none">
            {toasts.map(t => {
                const icon: IconName = t.kind === "error" ? "warning" : t.kind === "ok" ? "check" : "info"
                const cls = t.kind === "error"
                    ? "border-[var(--color-al-danger)] text-[var(--color-al-danger)]"
                    : t.kind === "ok"
                        ? "border-[var(--color-al-ok)] text-[var(--color-al-ok)]"
                        : "border-[var(--color-al-accent)] text-[var(--color-al-accent)]"
                return (
                    <div key={t.id} className={"toast pointer-events-auto flex items-start gap-2 px-3 py-2 bg-[var(--color-al-surface)] border shadow-xl max-w-md " + cls}>
                        <Icon name={icon} className="w-4 h-4 flex-shrink-0 mt-0.5" />
                        <span className="text-xs text-[var(--color-al-text)] flex-1 selectable-text">{t.text}</span>
                        <button onClick={() => onDismiss(t.id)}
                            className="text-[var(--color-al-text-mute)] hover:text-[var(--color-al-text)]">
                            <Icon name="close" className="w-3.5 h-3.5" />
                        </button>
                    </div>
                )
            })}
        </div>
    )
}

function StatusBar({ analysis, disasm, engine, path, busy, phase }: {
    analysis: Analysis | null; disasm: DisasmView | null
    engine: EngineInfo | null; path: string; busy: boolean; phase: string
}) {
    return (
        <div className="h-6 px-3 flex items-center gap-3 bg-[var(--color-al-surface-2)] border-t border-[var(--color-al-border)] mono text-[10px] text-[var(--color-al-text-mute)]">
            {busy && <><Spinner /><span className="text-[var(--color-al-accent)]">{phase || "working"}</span><StatusSep /></>}
            <span className="text-[var(--color-al-accent)] truncate max-w-[280px]">{basename(path) || "(no file)"}</span>
            {analysis?.fixture_vm ? <><StatusSep /><StatusPill>Fixture VM</StatusPill></>
                : analysis?.recovered ? <><StatusSep /><StatusPill>{analysis.recovered.manifest.machine}</StatusPill><StatusPill>Recovered</StatusPill></>
                : analysis?.portable ? <><StatusSep /><StatusPill>{portableFormatName(analysis.portable.format)}</StatusPill></>
                : analysis && <><StatusSep /><StatusPill>{analysis.pe.arch}</StatusPill><StatusPill>{analysis.pe.is_dll ? "DLL" : "EXE"}</StatusPill><StatusPill>{analysis.pe.n_sections} sect</StatusPill><StatusPill>{analysis.pe.import_func_count} imp</StatusPill></>}
            {disasm && <><StatusSep /><StatusPill>{disasm.instructions.length} insn / {disasm.blocks.length} blk</StatusPill></>}
            <span className="ml-auto flex items-center gap-1.5">
                <span className={engine ? "w-1.5 h-1.5 rounded-full bg-[var(--color-al-ok)]" : "w-1.5 h-1.5 rounded-full bg-[var(--color-al-danger)]"}></span>
                {engine ? `${engine.engine} ${engine.version} / ${engine.target_arch} ${engine.target_os}` : "engine offline"}
            </span>
        </div>
    )
}
function StatusSep() { return <span className="text-[var(--color-al-border-hi)] mx-1">|</span> }
function StatusPill({ children }: { children: React.ReactNode }) {
    return <span className="px-1.5 py-0.5 border border-[var(--color-al-border)] text-[var(--color-al-text)]">{children}</span>
}

function dynamicOutcome(result: UnpackResult) {
    if (result.detected) return "Entry candidate observed"
    if (result.gave_up) return "Step limit reached"
    if (result.exit_code == null) return "Process exit unobserved"
    return result.exit_code === 0 ? "Process exited" : "Nonzero exit"
}

const dynamicTimeouts = [15, 30, 60, 90, 120]

function DynamicInside({ path, sessionId, isDll, originalPe, onBehavior }: {
    path: string | null; sessionId?: string; isDll: boolean
    originalPe?: Pick<PeInfo, "entry_rva" | "entry_section" | "size_of_image" | "sections">
    onBehavior?: (result: BehaviorEvidence | undefined) => void
}) {
    const requestKey = path ? JSON.stringify([path, sessionId]) : null
    const requests = useMemo(() => createRequestGate(), [])
    const [timeoutSeconds, setTimeoutSeconds] = useState(dynamicTimeouts[0])
    const [state, setState] = useState<{
        key: string | null; busy: boolean; result: UnpackResult | null; error: string | null
        timeoutSeconds?: number
        exporting?: boolean; exported?: string | null; exportError?: string | null
    }>({ key: null, busy: false, result: null, error: null })
    const current = state.key === requestKey ? state : null
    const busy = current?.busy ?? false
    const result = current?.result ?? null
    const resultExited = result?.detected === false && !result.gave_up && result.exit_code === 0
    const err = current?.error ?? null
    const exporting = current?.exporting ?? false

    const imageSize = originalPe?.size_of_image ?? 0
    const baseOffset = result?.oep != null && result.main_base > 0 ? result.oep - result.main_base : undefined
    const candidateRva = baseOffset !== undefined && baseOffset >= 0 && baseOffset < imageSize ? baseOffset : undefined
    const candidateSections = candidateRva !== undefined ? originalPe?.sections.filter(section =>
        candidateRva >= section.vaddr && candidateRva < section.vaddr + Math.max(section.vsize, section.raw_size)) : undefined

    // A different file (or unmounted analysis generation) must not inherit
    // a previous run's result. Backend execution remains bounded separately.
    useEffect(() => () => requests.invalidate(), [path, sessionId, requests])

    async function run() {
        if (!path || !requestKey) return
        await runLatestRequest(requests, requestKey, () => invoke<UnpackResult>("run_unpack", {
            path, sessionId, timeoutMs: timeoutSeconds * 1000, maxSteps: 200000,
        }), {
            started: () => {
                onBehavior?.(undefined)
                setState({ key: requestKey, busy: true, result: null, error: null, timeoutSeconds })
            },
            success: result => {
                setState(previous => ({ ...previous, result }))
                if (sessionId) onBehavior?.({ ...result, sessionId })
            },
            error: error => setState(previous => ({ ...previous, error: String(error) })),
            settled: () => setState(previous => ({ ...previous, busy: false })),
        })
    }

    async function exportCapture() {
        const captureId = result?.capture?.id
        if (!requestKey || !path || !captureId || exporting) return
        await runLatestRequest(requests, requestKey, () => invoke<string | null>("export_recovered_capture", {
            path, sessionId, captureId,
        }), {
            started: () => setState(previous => ({ ...previous, exporting: true, exported: null, exportError: null })),
            success: destination => setState(previous => ({ ...previous, exported: destination })),
            error: error => setState(previous => ({ ...previous, exportError: String(error) })),
            settled: () => setState(previous => ({ ...previous, exporting: false })),
        })
    }

    const hex = (n: number | null | undefined) =>
        n == null ? "-" : "0x" + n.toString(16).padStart(12, "0")

    return (
        <div className="p-3 text-xs space-y-3">
            <div className="text-[var(--color-al-text-mute)] leading-relaxed">
                <span className="block mb-2 text-[var(--color-al-warn)] font-semibold">
                    This executes the selected file on this machine. Use a disposable VM.
                </span>
                <span className="block mb-2">
                    This runs the current on-disk file, not the cached snapshot. {sessionId
                        ? "Preflight compares its bytes with the analyzed snapshot before execution preparation."
                        : "No analyzed snapshot is attached for identity comparison."}
                    {" "}A file can still change after preflight; the filesystem/CreateProcess race remains.
                </span>
                The debugger watches for entry candidates and can retain up to 64 KiB of executable bytes for export.
                {isDll && (
                    <span className="block mt-1 text-[var(--color-al-accent)]">
                        DLL detected &mdash; will host via
                        <span className="mono"> rundll32.exe &lt;path&gt;,#1</span>
                        &nbsp;so <span className="mono">DllMain</span> runs.
                    </span>
                )}
            </div>
            <label className="flex items-center justify-between gap-2 text-[var(--color-al-text-mute)]">
                Run timeout
                <select value={timeoutSeconds} onChange={event => setTimeoutSeconds(Number(event.target.value))}
                    disabled={busy || exporting || !path}
                    className="rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface-2)] px-2 py-1 text-[var(--color-al-text)] disabled:opacity-50">
                    {dynamicTimeouts.map(seconds => <option key={seconds} value={seconds}>{seconds} seconds</option>)}
                </select>
            </label>
            <button
                onClick={run}
                disabled={busy || exporting || !path}
                title={!path ? "Open a file first (Ctrl+O)" : (isDll ? "Host the DLL via rundll32 and watch DllMain for a write-then-execute jump" : "Spawn the loaded EXE under the debugger and watch for a write-then-execute jump")}
                className="w-full h-8 rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface-2)] hover:bg-[var(--color-al-surface-3)] disabled:opacity-50 disabled:cursor-not-allowed text-xs font-semibold uppercase tracking-wider transition"
            >
                {busy ? "Request pending…" : (isDll ? "Run dynamic unpack (via rundll32)" : "Run dynamic unpack")}
            </button>
            {!path && (
                <div className="rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface-2)] p-2 text-[var(--color-al-text-mute)] text-[11px] leading-relaxed">
                    Open a file first (<span className="mono">Ctrl+O</span>) — this button spawns the loaded
                    binary as a child process under our debugger, so we need something loaded to run.
                </div>
            )}
            {err && (
                <div role="status" className="rounded border border-[var(--color-al-warn)] bg-[color-mix(in_srgb,var(--color-al-warn)_10%,transparent)] p-2 text-[var(--color-al-warn)]">
                    {err}
                </div>
            )}
            {result && (
                <div className="rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface-2)] overflow-hidden">
                    <div className={"px-3 py-2 border-b border-[var(--color-al-border)] flex items-center gap-2 " + (resultExited ? "bg-[color-mix(in_srgb,var(--color-al-ok)_10%,transparent)]" : "bg-[color-mix(in_srgb,var(--color-al-warn)_18%,transparent)]")}>
                        <span className={"text-[11px] font-bold uppercase tracking-wider " + (resultExited ? "text-[var(--color-al-ok)]" : "text-[var(--color-al-warn)]")}>
                            {dynamicOutcome(result)}
                        </span>
                    </div>
                    <div className="p-3 space-y-1 mono text-[11px] text-[var(--color-al-text-mute)]">
                        <div>Run timeout: {current?.timeoutSeconds} seconds</div>
                        <div><span className="text-[var(--color-al-text-dim)]">Process image base:</span> <span className="text-[var(--color-al-text)]">{hex(result.main_base || null)}</span></div>
                        <div><span className="text-[var(--color-al-text-dim)]">Process exit code:</span> <span className="text-[var(--color-al-text)]">{result.exit_code ?? "-"}</span></div>
                        {result.oep != null && <>
                            <div><span className="text-[var(--color-al-text-dim)]">Candidate address:</span> <span className="text-[var(--color-al-text)]">{hex(result.oep)}</span></div>
                            {originalPe && <div>Original PE entry RVA: {hex(originalPe.entry_rva)}
                                {originalPe.entry_section && <> ({originalPe.entry_section})</>}
                            </div>}
                            {candidateRva !== undefined && <div>Candidate RVA: {hex(candidateRva)}
                                {candidateSections?.length === 1 && <> ({candidateSections[0].name})</>}
                            </div>}
                            {imageSize > 0 && baseOffset !== undefined && candidateRva === undefined && <div>Candidate is outside the original PE image range.</div>}
                        </>}
                        <div className="pt-1 text-[var(--color-al-text-mute)] leading-relaxed">
                            {result.detected && <span className="text-[var(--color-al-text-dim)]">Detector reason: </span>}{result.reason}
                        </div>
                    </div>
                    {(result.capture || result.capture_error) && <section aria-label="Recovered capture" className="space-y-1 border-t border-[var(--color-al-border)] p-3">
                        {result.capture && <>
                            <div className="text-[var(--color-al-text-mute)]">{result.capture.payload_bytes} executable bytes at candidate {hex(result.capture.entry_va)}
                                {result.capture.partial ? " · partial mapping" : ""}</div>
                            <button type="button" disabled={exporting} onClick={exportCapture}
                                className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                                {exporting ? "Exporting…" : "Export recovered capture…"}
                            </button>
                            {current?.exported && <p role="status" className="break-all">Saved {basename(current.exported)}</p>}
                            {current?.exportError && <p role="alert" className="text-[var(--color-al-warn)]">{current.exportError}</p>}
                        </>}
                        {result.capture_error && <p className="text-[var(--color-al-warn)]">{result.capture_error}</p>}
                    </section>}
                    {result.events && result.events.length > 0 && (
                        <div className="border-t border-[var(--color-al-border)] p-3 mono text-[10px] leading-relaxed">
                            <div className="text-[var(--color-al-text-mute)] uppercase tracking-widest mb-1.5 text-[9px]">
                                Events ({result.events.length})
                            </div>
                            <div className="space-y-1 max-h-40 overflow-y-auto">
                                {result.events.map((e: RunEvent, i: number) => (
                                    <div key={i} className="text-[var(--color-al-text)]">
                                        {e.kind === "Alloc"
                                          ? <><span className="text-[var(--color-al-accent)]">Alloc</span>{"  "}size={hex(e.size)} protect={hex(e.protect)}</>
                                          : e.kind === "ProtectFlipToX"
                                          ? <><span className="text-[var(--color-al-warn)]">ProtectFlipToX</span>{"  "}addr={hex(e.addr)} size={hex(e.size)}</>
                                          : e.kind === "ThreadFromNonImage"
                                          ? <><span className="text-[var(--color-al-warn)]">ThreadCreate</span>{"  "}start={hex(e.start)}</>
                                          : /* Wrote */
                                            <><span className="text-[var(--color-al-text-mute)]">Wrote</span>{"  "}page={hex(e.page)}</>
                                        }
                                    </div>
                                ))}
                            </div>
                        </div>
                    )}
                </div>
            )}
        </div>
    )
}
