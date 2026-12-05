// Execute actual App/Center/DecompilePane logic with controlled hooks and IPC.
// This checks state transitions, not browser layout or native Tauri integration.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import test from "node:test"
import vm from "node:vm"
import ts from "typescript"
import * as gates from "../src/requestGate.ts"
import * as catalog from "../src/functionCatalog.ts"
import * as referenceIndex from "../src/referenceIndex.ts"
import * as signatures from "../src/signature.ts"
import * as comparisonRows from "../src/comparisonRows.ts"
import * as peAddress from "../src/peAddress.ts"
import * as navigation from "../src/navigation.ts"
import * as navigationKeymap from "../src/navigationKeymap.ts"
import * as projectMatching from "../src/projectMatching.ts"
import * as functionSimilarity from "../src/functionSimilarity.ts"
import * as evidenceExport from "../src/evidenceExport.ts"
import { createStaticRequestScheduler, SupersededRequestError } from "../src/staticRequestScheduler.ts"

const compile = file => ts.transpileModule(readFileSync(new URL(file, import.meta.url), "utf8"), {
    compilerOptions: { target: ts.ScriptTarget.ES2023, module: ts.ModuleKind.CommonJS, jsx: ts.JsxEmit.ReactJSX },
}).outputText
const compiled = compile("../src/App.tsx") + "\nexports.Center = Center; exports.DecompilePane = DecompilePane; exports.DynamicInside = DynamicInside; exports.RightRail = RightRail; exports.CallersList = CallersList; exports.ReferencesList = ReferencesList; exports.BlocksList = BlocksList; exports.Disasm = Disasm; exports.OpTokens = OpTokens;"
    + "\nexports.LeftRail = LeftRail; exports.FunctionsList = FunctionsList; exports.LibraryDetails = LibraryDetails; exports.Workbench = Workbench; exports.SectionsList = SectionsList;"
const compiledComparison = compile("../src/FunctionComparison.tsx")
const compiledProjectComparison = compile("../src/ProjectComparison.tsx")
const compiledProjectOccurrences = compile("../src/ProjectOccurrences.tsx")
const compiledBackendAnnotations = compile("../src/BackendAnnotations.tsx")
const compiledMetadata = compile("../src/PeMetadata.tsx")
const compiledTriage = compile("../src/PeTriage.tsx")
const compiledEngineReport = compile("../src/EngineReport.tsx")
const compiledImageStrings = compile("../src/ImageStrings.tsx")
const compiledHex = compile("../src/HexView.tsx")
const compiledGraph = compile("../src/ControlFlowGraph.tsx")
const compiledPinnedBytes = compile("../src/usePinnedBytes.ts")
const compiledNavigationBar = compile("../src/NavigationBar.tsx")
const compiledPortableImages = compile("../src/PortableImageView.tsx")
const compiledArm64 = compile("../src/Arm64View.tsx")
const compiledPdbTypes = compile("../src/PdbTypes.tsx")
const flush = () => new Promise(resolve => setImmediate(resolve))
const deferred = () => {
    let resolve, reject
    const promise = new Promise((yes, no) => { resolve = yes; reject = no })
    return { promise, resolve, reject }
}

function fixture() {
    let rendering = null, dragListener = null, nextId = 0
    const calls = [], dialogs = [], exported = {}, scheduler = createStaticRequestScheduler()
    const storage = new Map(), keyListeners = new Set()
    const same = (first, second) => first?.length === second?.length && first.every((item, index) => Object.is(item, second[index]))
    const hooks = {
        useState(initial) {
            const owner = rendering, index = owner.index++
            owner.slots[index] ??= { value: typeof initial === "function" ? initial() : initial }
            return [owner.slots[index].value, update => {
                const slot = owner.slots[index]
                slot.value = typeof update === "function" ? update(slot.value) : update
            }]
        },
        useMemo(factory, dependencies) {
            const owner = rendering, index = owner.index++
            if (!same(owner.slots[index]?.dependencies, dependencies)) owner.slots[index] = { value: factory(), dependencies }
            return owner.slots[index].value
        },
        useCallback(callback, dependencies) { return hooks.useMemo(() => callback, dependencies) },
        useRef(initial) { return hooks.useMemo(() => ({ current: initial }), []) },
        useId() { return hooks.useMemo(() => `id-${++nextId}`, []) },
        useEffect(effect, dependencies) {
            const owner = rendering, index = owner.index++
            const previous = owner.slots[index]
            if (!same(previous?.dependencies, dependencies)) {
                const slot = { dependencies, cleanup: previous?.cleanup }
                owner.slots[index] = slot
                owner.effects.push(() => { slot.cleanup?.(); slot.cleanup = effect() })
            }
        },
        forwardRef: component => component,
    }
    const currentWindow = {
        setTitle: async () => {},
        onCloseRequested: async () => () => {},
        onDragDropEvent: async listener => {
            dragListener = listener
            return () => { if (dragListener === listener) dragListener = null }
        },
    }
    const modules = {
        react: hooks,
        "react/jsx-runtime": {
            jsx: (type, props, key) => ({ type, props, key }),
            jsxs: (type, props, key) => ({ type, props, key }), Fragment: Symbol("Fragment"),
        },
        "@tauri-apps/api/core": { Channel: class {
            constructor(onmessage) { this.onmessage = onmessage }
        }, invoke: (command, input) => {
            if (command === "engine_info") return Promise.resolve(null)
            const pending = deferred()
            if (command === "pick_input") {
                dialogs.push({ kind: input.kind, ...pending })
                return pending.promise
            }
            calls.push({ command, input, ...pending })
            return pending.promise
        } },
        "@tauri-apps/api/window": { getCurrentWindow: () => currentWindow },
        "./requestGate": gates, "./functionCatalog": catalog, "./signature": signatures,
        "./referenceIndex": referenceIndex,
        "./staticRequestScheduler": { staticRequests: scheduler, SupersededRequestError },
        "./comparisonRows": comparisonRows, "./FunctionComparison": {}, "./ProjectComparison": {}, "./ProjectOccurrences": {},
        "./BackendAnnotations": {},
        "./projectMatching": projectMatching,
        "./functionSimilarity": functionSimilarity,
        "./evidenceExport": evidenceExport,
        "./PeMetadata": {}, "./PeTriage": {}, "./EngineReport": {}, "./ImageStrings": {},
        "./peAddress": peAddress, "./HexView": {}, "./ControlFlowGraph": {},
        "./usePinnedBytes": {}, "./NavigationBar": {}, "./PortableImageView": {}, "./Arm64View": {}, "./PdbTypes": {},
        "./navigation": navigation, "./navigationKeymap": navigationKeymap,
    }
    const environment = {
        require: name => { assert.ok(name in modules, `unexpected module ${name}`); return modules[name] },
        window: {
            addEventListener(event, callback) { if (event === "keydown") keyListeners.add(callback) },
            removeEventListener(event, callback) { if (event === "keydown") keyListeners.delete(callback) },
            confirm: () => true,
        },
        localStorage: { getItem: key => storage.get(key) ?? null, setItem: (key, value) => storage.set(key, value) },
        Element: class {},
        setTimeout: () => 0,
        AbortController, AbortSignal,
    }
    vm.runInNewContext(compiledComparison, { ...environment, exports: modules["./FunctionComparison"] })
    vm.runInNewContext(compiledProjectComparison, { ...environment, exports: modules["./ProjectComparison"] })
    vm.runInNewContext(compiledProjectOccurrences, { ...environment, exports: modules["./ProjectOccurrences"] })
    vm.runInNewContext(compiledBackendAnnotations, { ...environment, exports: modules["./BackendAnnotations"] })
    vm.runInNewContext(compiledPinnedBytes, { ...environment, exports: modules["./usePinnedBytes"] })
    vm.runInNewContext(compiledNavigationBar, { ...environment, exports: modules["./NavigationBar"] })
    vm.runInNewContext(compiledPortableImages, { ...environment, exports: modules["./PortableImageView"] })
    vm.runInNewContext(compiledArm64, { ...environment, exports: modules["./Arm64View"] })
    vm.runInNewContext(compiledPdbTypes, { ...environment, exports: modules["./PdbTypes"] })
    vm.runInNewContext(compiledMetadata, { ...environment, exports: modules["./PeMetadata"] })
    vm.runInNewContext(compiledEngineReport, { ...environment, exports: modules["./EngineReport"] })
    vm.runInNewContext(compiledImageStrings, { ...environment, exports: modules["./ImageStrings"] })
    vm.runInNewContext(compiledTriage, { ...environment, exports: modules["./PeTriage"] })
    vm.runInNewContext(compiledHex, { ...environment, exports: modules["./HexView"] })
    vm.runInNewContext(compiledGraph, { ...environment, exports: modules["./ControlFlowGraph"] })
    vm.runInNewContext(compiled, { ...environment, exports: exported })
    function renderer(component) {
        const state = { slots: [], effects: [], index: 0 }
        return {
            render(props = {}) {
                rendering = state; state.index = 0; state.effects = []
                const tree = component(props)
                rendering = null
                for (const commit of state.effects) commit()
                return tree
            },
            unmount() { for (const slot of state.slots) slot?.cleanup?.() },
        }
    }
    return {
        calls, dialogs, exported, scheduler, renderer,
        createNavigationBar: () => renderer(modules["./NavigationBar"].NavigationBar),
        createImageStrings: () => renderer(modules["./ImageStrings"].ImageStrings),
        pressKey(overrides) {
            const event = { key: "", ctrlKey: false, altKey: false, shiftKey: false, metaKey: false, defaultPrevented: false,
                getModifierState: () => false, preventDefault() { this.defaultPrevented = true }, ...overrides }
            for (const callback of [...keyListeners]) callback(event)
            return event.defaultPrevented
        },
        app: renderer(exported.default), drop: path => dragListener({ payload: { type: "drop", paths: [path] } }),
    }
}

function find(tree, name, predicate = () => true) {
    if (!tree || typeof tree !== "object") return null
    if (Array.isArray(tree)) return tree.map(node => find(node, name, predicate)).find(Boolean) ?? null
    if ((tree.type?.name === name || tree.type === name) && predicate(tree.props)) return tree
    return find(tree.props?.children, name, predicate)
}

function renderedText(tree, separator = " ") {
    if (tree == null || typeof tree === "boolean") return ""
    if (typeof tree !== "object") return String(tree)
    if (Array.isArray(tree)) return tree.map(node => renderedText(node, separator)).join(separator)
    return renderedText(tree.props?.children, separator)
}

test("image strings show partial coverage and open pinned file offsets", async () => {
    const harness = fixture()
    const panel = harness.createImageStrings()
    const span = { file_offset: 1537, size: 15 }
    const pending = deferred()
    const requests = []
    const hex = []
    const code = []
    const load = (path, sessionId, signal) => {
        requests.push({ path, sessionId, signal })
        return pending.promise
    }
    const props = { load, path: "fixture.exe", sessionId: "pinned", onHex: value => hex.push(value), onCode: value => code.push(value) }
    assert.match(renderedText(panel.render(props)), /Scanning image strings/)
    assert.equal(requests[0].sessionId, "pinned")

    pending.resolve({
        stage: 1, value_schema: 1, completeness: "partial",
        budget_used: [{ metric: "items", used: 1, limit: 1, unit: "items" }],
        diagnostics: [{ code: "strings.limit.items", message: "Item limit reached." }],
        value: { items: [{ id: "1", text: "fixture literal", encoding: "ascii", bytes: [span],
            references: { reference_count: 1, references: [{ instruction: { file_offset: 512, rva: 4096, size: 7 } }] } }] },
    })
    await flush()
    const view = panel.render(props)
    assert.match(renderedText(view), /fixture literal/)
    const summary = find(view, "EngineReportSummary")
    const summaryTree = harness.renderer(summary.type).render(summary.props)
    assert.match(renderedText(summaryTree).replace(/\s+/g, " "), /Partial.*Item limit reached.*1 \/ 1 items/s)
    find(view, "button", props => props.children === "Open in Hex").props.onClick()
    find(view, "button", props => props.children === "Open reference").props.onClick()
    assert.deepEqual(hex, [span])
    assert.deepEqual(code, [4096])
    panel.unmount()
})

test("assembly token highlighting preserves the complete decoded operand", () => {
    const harness = fixture()
    const renderer = harness.renderer(harness.exported.OpTokens)
    for (const text of ["[rsp+8],ecx", "eax,1Fh", "short 0000000180001017h", "fs:[rax-0x18],ah", "zmm0{k1}{z},zmm3"]) {
        assert.equal(renderedText(renderer.render({ text }), ""), text)
    }
})

const base = 0x140000000, entry = base + 0x1000
const metadata = path => ({
    pe: { ok: true, machine: 0x8664, entry_rva: 0x1000, image_base: base, sections: [], import_dlls: [], import_func_count: 0, is_dll: false },
    verdict: { packed: false, confidence: 0, likely_packer: null },
    session_id: `session:${path}`, canonical_path: `canonical:${path}`, sample_sha256: "a".repeat(64),
})
const view = () => ({ base_rva: 0x1000, function_entries: [entry], instructions: [], blocks: [], warnings: [], diagnostics: { complete: true } })
const centerProps = workbench => ({ ...workbench.props, sessionId: workbench.props.analysis?.session_id })

async function loadedFixture(initialView = view(), sampleMetadata = metadata("sample.exe")) {
    const harness = fixture()
    const initial = harness.app.render()
    find(initial, "TitleBar").props.onPickRecent("sample.exe")
    harness.app.render()
    harness.calls[0].resolve(sampleMetadata)
    await flush()
    harness.calls[1].resolve(initialView)
    await flush()
    return harness
}

test("backend annotation review applies names and signatures as one saveable edit", async () => {
    const harness = await loadedFixture()
    const workbench = () => find(harness.app.render(), "Workbench")
    const title = () => find(harness.app.render(), "TitleBar")
    workbench().props.onRename(entry, "AnalystName")

    const request = title().props.onImportAnnotations()
    assert.equal(harness.dialogs[0].kind, "backend_annotations")
    harness.dialogs[0].resolve("C:\\reports\\backend.json")
    await flush()
    const pending = harness.calls[2]
    assert.equal(pending.command, "backend_annotations_at")
    assert.equal(pending.input.sessionId, "session:sample.exe")
    assert.equal(pending.input.reportPath, "C:\\reports\\backend.json")
    const signature = { return_type: "int32_t", parameters: [{ name: "input", ty: "int32_t" }] }
    pending.resolve({ backend: "ghidra", backend_version: "12.1.2", sample_sha256: "a".repeat(64),
        coverage: { functions_scanned: 2, functions_reported: 2, analysis_timed_out: false }, functions: [
            { rva: 0x1000, name: "OlderName", name_source: "imported" },
            { rva: 0x1010, name: "ReviewedAlpha", name_source: "user_defined", signature, type_source: "user_defined" },
        ] })
    await request
    const panel = () => find(harness.app.render(), "BackendAnnotations")
    const review = harness.renderer(panel().type)
    const render = () => review.render(panel().props)
    const checkbox = name => find(render(), "input", props => props["aria-label"] === name)
    assert.equal(checkbox("Import name at RVA 0x1000").props.disabled, true)
    const apply = () => find(render(), "button", props => props.children === "Apply selected annotations")
    assert.equal(apply().props.disabled, true)
    checkbox("Import name at RVA 0x1010").props.onChange({ target: { checked: true } })
    checkbox("Import signature at RVA 0x1010").props.onChange({ target: { checked: true } })
    apply().props.onClick()
    assert.equal(panel(), null)
    assert.equal(workbench().props.functionNames.get(entry), "AnalystName")
    assert.equal(workbench().props.functionNames.get(base + 0x1010), "ReviewedAlpha")
    assert.ok(workbench().props.functions.some(candidate => candidate.address === base + 0x1010))
    title().props.onUndo()
    assert.equal(workbench().props.functionNames.get(base + 0x1010), undefined)
    assert.equal(workbench().props.functions.some(candidate => candidate.address === base + 0x1010), false)
    title().props.onRedo()
    const save = title().props.onSaveProject()
    const stored = harness.calls[3]
    assert.equal(stored.command, "save_project")
    assert.deepEqual(JSON.parse(JSON.stringify(stored.input.functionNames)), [
        { rva: 0x1000, name: "AnalystName" }, { rva: 0x1010, name: "ReviewedAlpha" }])
    assert.deepEqual(JSON.parse(JSON.stringify(stored.input.functionSignatures)), [{ rva: 0x1010, ...signature }])
    stored.resolve("C:\\reports\\saved.aletheia")
    await save
    review.unmount()
    harness.app.unmount()
})

test("annotation export carries current analyst edits to both formats without saving the project", async () => {
    const harness = await loadedFixture()
    const workbench = () => find(harness.app.render(), "Workbench")
    const title = () => find(harness.app.render(), "TitleBar")
    assert.equal(title().props.onExportAnnotations, undefined)
    workbench().props.onRename(entry, "ReviewedAlpha")
    workbench().props.onComment(entry, "First line\nSecond line")
    for (const [index, format, extension] of [[2, "x64dbg", "dd64"], [3, "ida", "json"]]) {
        const pending = title().props.onExportAnnotations(format)
        const call = harness.calls[index]
        assert.equal(call.command, "export_project_annotations")
        assert.equal(call.input.sessionId, "session:sample.exe")
        assert.equal(call.input.format, format)
        assert.deepEqual(JSON.parse(JSON.stringify(call.input.functionNames)), [{ rva: 0x1000, name: "ReviewedAlpha" }])
        assert.deepEqual(JSON.parse(JSON.stringify(call.input.functionComments)), [{ rva: 0x1000, text: "First line\nSecond line" }])
        assert.equal(title().props.onExportAnnotations, undefined)
        call.resolve({ destination: `C:\\reports\\annotations.${extension}`, names: 1, comments: 1, omitted_comments: 0 })
        await pending
        assert.equal(title().props.projectLabel, "Unsaved project changes")
    }
    harness.app.unmount()
})

test("go-to and history share one route through decoded code, functions, and pinned file offsets", async () => {
    const nextFn = entry + 0x100
    const metadataWithSections = metadata("sample.exe")
    metadataWithSections.sample_byte_count = 0xa00
    metadataWithSections.pe.size_of_headers = 0x400
    metadataWithSections.pe.sections = [
        { vaddr: 0x1000, vsize: 0x400, raw_ptr: 0x400, raw_size: 0x400, executable: true },
        { vaddr: 0x2000, vsize: 0x200, raw_ptr: 0x800, raw_size: 0x200, executable: false },
    ]
    const instruction = address => ({ address, size: 4, mnemonic: "nop", op_str: "", bytes: "00000000", target: null })
    const startView = { ...view(), function_entries: [entry, nextFn], instructions: [instruction(entry), instruction(entry + 4)] }
    const harness = await loadedFixture(startView, metadataWithSections)
    const workbench = harness.renderer(harness.exported.Workbench)
    const center = harness.renderer(harness.exported.Center)
    const work = name => find(workbench.render(find(harness.app.render(), "Workbench").props), name)
    const bar = harness.renderer(work("NavigationBar").type)
    const barView = () => bar.render(work("NavigationBar").props)
    const centerView = () => center.render(work("Center").props)
    const click = label => find(barView(), "button", props => props.children === label).props.onClick()
    const go = query => {
        click("Go to")
        find(barView(), "input").props.onChange({ target: { value: query } })
        find(barView(), "form").props.onSubmit({ preventDefault() {} })
        centerView()
    }
    centerView()
    go("rva:0x1004")
    assert.equal(find(centerView(), "Disasm").props.focus.address, entry + 4)
    assert.equal(harness.calls.length, 2)

    go("rva:0x2010")
    assert.equal(find(centerView(), "HexView").props.selection.file_offset, 0x810)
    click("Back")
    centerView()
    assert.equal(find(centerView(), "Disasm").props.focus.address, entry + 4)
    click("Forward")
    centerView()
    assert.equal(find(centerView(), "HexView").props.selection.file_offset, 0x810)
    click("Back")
    centerView()
    go("func_1100")
    assert.equal(harness.calls[2].input.addr, nextFn)
    assert.equal(harness.calls[2].input.sessionId, "session:sample.exe")
    harness.calls[2].resolve({ ...startView, instructions: [instruction(nextFn)] })
    await flush()
    assert.equal(find(centerView(), "Disasm").props.focus.address, nextFn)
    assert.equal(find(barView(), "button", props => props.children === "Forward").props.disabled, true)
    go("file:0xb00")
    assert.match(renderedText(find(barView(), "p", props => props.role === "alert")), /outside the pinned PE/)
    assert.equal(harness.calls.length, 3)
    bar.unmount(); center.unmount(); workbench.unmount(); harness.app.unmount()
})

test("project bookmarks save and reopen exact instruction and file locations", async () => {
    const metadataWithSections = metadata("sample.exe")
    metadataWithSections.sample_byte_count = 0xa00
    metadataWithSections.pe.size_of_headers = 0x400
    metadataWithSections.pe.sections = [{ vaddr: 0x1000, vsize: 0x400, raw_ptr: 0x400, raw_size: 0x400, executable: true }]
    const instruction = address => ({ address, size: 4, mnemonic: "nop", op_str: "", bytes: "00000000", target: null })
    const startView = { ...view(), instructions: [instruction(entry), instruction(entry + 4)] }
    const harness = await loadedFixture(startView, metadataWithSections)
    let workbench = harness.renderer(harness.exported.Workbench)
    let center = harness.renderer(harness.exported.Center)
    const work = name => find(workbench.render(find(harness.app.render(), "Workbench").props), name)
    let bar = harness.renderer(work("NavigationBar").type)
    const barView = () => bar.render(work("NavigationBar").props)
    const centerView = () => center.render(work("Center").props)
    const click = text => find(barView(), "button", props => props.children === text).props.onClick()
    const title = () => find(harness.app.render(), "TitleBar").props
    find(centerView(), "Disasm").props.onSelectAddress(entry + 4)
    click("Bookmark")
    assert.equal(title().projectLabel, "Unsaved project changes")
    click("Go to")
    find(barView(), "input").props.onChange({ target: { value: "file:0x900" } })
    find(barView(), "form").props.onSubmit({ preventDefault() {} })
    click("Bookmark")
    title().onUndo()
    assert.equal(work("NavigationBar").props.bookmarks.items.length, 1)
    title().onRedo()
    assert.equal(work("NavigationBar").props.bookmarks.items.length, 2)
    const saving = title().onSaveProject()
    const saved = harness.calls[2]
    assert.equal(saved.command, "save_project")
    const bookmarks = JSON.parse(JSON.stringify(saved.input.bookmarks))
    assert.deepEqual(bookmarks, [{ kind: "code", entry_rva: 0x1000, instruction_rva: 0x1004 },
        { kind: "hex", file_offset: 0x900 }])
    saved.resolve("notes.aletheia")
    await saving
    assert.equal(title().projectLabel, "notes.aletheia")

    title().onPickRecent("notes.aletheia")
    harness.calls[3].resolve({ analysis: metadataWithSections, function_names: [], bookmarks })
    await flush()
    harness.calls[4].resolve(startView)
    await flush()
    bar.unmount(); center.unmount(); workbench.unmount()
    workbench = harness.renderer(harness.exported.Workbench)
    center = harness.renderer(harness.exported.Center)
    bar = harness.renderer(work("NavigationBar").type)
    centerView()
    click("Bookmarks")
    find(barView(), "button", props => renderedText(props.children).trim() === "File 0x900").props.onClick()
    centerView()
    assert.equal(find(centerView(), "HexView").props.selection.file_offset, 0x900)
    click("Bookmarks")
    find(barView(), "button", props => renderedText(props.children).trim() === "0x140001004").props.onClick()
    centerView()
    assert.equal(find(centerView(), "Disasm").props.focus.address, entry + 4)
    bar.unmount(); center.unmount(); workbench.unmount(); harness.app.unmount()
})

test("the palette runs a filtered command and persists remapped shortcuts", () => {
    const harness = fixture()
    const args = { disabled: false, resolve: () => ({ error: "missing" }), onNavigate() {}, onBack() {}, onForward() {} }
    let bar = harness.createNavigationBar()
    const show = () => bar.render(args)
    const submit = () => find(show(), "form").props.onSubmit({ preventDefault() {} })
    show()
    assert.equal(harness.pressKey({ ctrlKey: true, key: "k" }), true)
    find(show(), "input", props => props["aria-label"] === "Search commands").props.onChange({ target: { value: "configure" } })
    submit()
    const change = () => find(show(), "button", props => props["aria-label"] === "Change shortcut for Go to address or name")
    change().props.onClick()
    const capture = key => change().props.onKeyDown({
        ctrlKey: true, key, preventDefault() {}, stopPropagation() {}, getModifierState: () => false,
    })
    capture("k")
    assert.match(renderedText(find(show(), "p", props => props.role === "alert")), /assigned to Open command palette/)
    capture("j")
    assert.equal(change().props.children, "Ctrl+J")
    bar.unmount()
    bar = harness.createNavigationBar()
    show()
    assert.equal(harness.pressKey({ ctrlKey: true, key: "g" }), false)
    assert.equal(harness.pressKey({ ctrlKey: true, key: "j" }), true)
    assert.ok(find(show(), "input", props => props["aria-label"] === "Address or function name"))
    bar.unmount()
})

test("coverage highlights only matching blocks, instructions, and pseudocode for the pinned view", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const second = entry + 4
    const instructions = [entry, second].map(address => ({
        address, size: 4, mnemonic: "nop", op_str: "", bytes: "90909090",
    }))
    const disasm = { ...view(), instructions, blocks: [
        { start: entry, end: second, instructions: [entry], succs: [second] },
        { start: second, end: second + 4, instructions: [second], succs: [] },
    ] }
    const sampleSha256 = "a".repeat(64)
    const props = {
        disasm, busy: false, functionBusy: false, disasmError: null, selectionEpoch: 1,
        selectedFn: entry, loadedPath: "sample.exe", sessionId: "sample",
        canImportBackend: true, metadataImageBase: base, sampleSha256,
    }
    const show = () => center.render(props)
    const button = name => find(show(), "button", value => value.children === name)
    const take = command => harness.calls.findLast(call => call.command === command)
    const pick = button("Choose coverage log…").props.onClick()
    assert.equal(harness.dialogs.at(-1).kind, "drcov")
    harness.dialogs.at(-1).resolve("D:\\trace\\sample.log")
    await pick
    assert.equal(button("Apply coverage").props.disabled, true)
    find(show(), "input", value => value.inputMode === "numeric").props.onChange({ target: { value: "3" } })
    button("Apply coverage").props.onClick()
    show()
    const first = take("drcov_at")
    assert.deepEqual({ ...first.input.coverage }, { addr: entry, logPath: "D:\\trace\\sample.log", moduleId: 3 })
    const report = {
        sample_sha256: sampleSha256, coverage_sha256: "b".repeat(64), module_id: 3,
        reported_module_path: "X:\\recorded.exe", recorded_image_base: "0x180000000",
        unmatched_record_count: 1,
        executed_blocks: [{ start_va: entry, end_va: second }, { start_va: second, end_va: second + 3 }],
    }
    first.resolve(report)
    await flush()
    assert.match(renderedText(show()), /1\s+recorded\s+block.*module\s+3.*1\s+unmatched\s+record/)
    const assemblyNode = find(show(), "Disasm")
    const assembly = harness.renderer(assemblyNode.type)
    assert.equal(Array.from(assemblyNode.props.covered).join(), String(entry))
    assert.ok(find(assembly.render(assemblyNode.props), "button", value =>
        value["aria-label"] === "Select instruction at 0x140001000 (recorded coverage)"))

    const sourceNode = find(show(), "DecompilePane")
    const source = harness.renderer(sourceNode.type)
    source.render(sourceNode.props)
    take("decompile_at").resolve({
        name: "branch", source: "int branch() {\n    first();\n    second();\n}", warnings: [],
        source_locations: [{ line: 2, address: entry }, { line: 3, address: second }],
    })
    await flush()
    const pseudocode = source.render(find(show(), "DecompilePane").props)
    assert.ok(find(pseudocode, "button", value => value["aria-label"] === "Show assembly at 0x140001000 (recorded coverage)"))
    assert.ok(find(pseudocode, "button", value => value["aria-label"] === "Show assembly at 0x140001004"))

    button("CFG").props.onClick()
    const graphNode = find(show(), "ControlFlowGraph")
    const graph = harness.renderer(graphNode.type)
    assert.ok(find(graph.render(graphNode.props), "button", value =>
        value["aria-label"] === "Select graph block at 0x140001000 (recorded coverage)"))
    props.selectedFn = second
    props.disasm = { ...disasm }
    props.selectionEpoch++
    assert.equal(find(show(), "DecompilePane").props.covered, undefined)
    const newer = take("drcov_at")
    assert.equal(newer.input.coverage.addr, second)
    newer.resolve({ ...report, coverage_sha256: "c".repeat(64) })
    await flush()
    assert.match(renderedText(show()), /coverage log changed/)
    button("Clear coverage").props.onClick()
    assert.equal(find(show(), "DecompilePane").props.covered, undefined)
    props.sessionId = "different"
    assert.doesNotMatch(renderedText(show()), /sample.log|unmatched records/)
    graph.unmount(); source.unmount(); assembly.unmount(); center.unmount()
})

test("CFG, pseudocode, assembly, and pinned hex share code selection", async () => {
    const instruction = (address, mnemonic) => ({ address, size: 4, mnemonic, op_str: "", bytes: "00000000",
        target: null, is_call: false, is_ret: false, is_jmp: false, is_cond_jmp: false })
    const second = entry + 4
    const blocks = [
        { start: entry, end: second, instructions: [entry], succs: [second] },
        { start: second, end: second + 4, instructions: [second], succs: [second + 8] },
    ]
    const harness = await loadedFixture({ ...view(), blocks, instructions: [instruction(entry, "nop"), instruction(second, "ret")],
        diagnostics: { complete: false } })
    const workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    const selectedOffsets = []
    const args = { ...centerProps(workbench), metadataImageBase: base, addressMap: {
        fileBytes: 0x900, headerBytes: 0x400,
        sections: [{ vaddr: 0x1000, vsize: 0x400, raw_ptr: 0x400, raw_size: 0x400, executable: true }],
    }, onHexSelection: offset => selectedOffsets.push(offset) }
    const show = () => center.render(args)
    const tab = name => find(show(), "button", props => props.children === name).props.onClick()
    tab("CFG")
    const graphNode = () => find(show(), "ControlFlowGraph")
    const graph = harness.renderer(graphNode().type)
    const graphView = () => graph.render(graphNode().props)
    assert.match(renderedText(graphView()), /Partial traversal/)
    find(graphView(), "button", props => props["aria-label"] === "Select graph block at 0x140001004").props.onClick()
    assert.equal(find(show(), "DecompilePane").props.focusedAddress, second)
    assert.equal(graphNode().props.selected, second)
    assert.match(renderedText(graphView()), /0x14000100c\s+\(outside graph\)/)
    find(graphView(), "button", props => props.children === "Open block in assembly").props.onClick()
    assert.equal(find(show(), "Disasm").props.focus.address, second)

    tab("hex")
    const hexNode = () => find(show(), "HexView")
    assert.equal(hexNode().props.selection.file_offset, 0x404)
    assert.equal(hexNode().props.selection.size, 4)
    const hex = harness.renderer(hexNode().type)
    const hexView = () => hex.render(hexNode().props)
    assert.match(renderedText(hexView()), /Reading pinned bytes/)
    assert.equal(harness.calls[2].command, "sample_bytes")
    assert.deepEqual({ ...harness.calls[2].input }, { path: "canonical:sample.exe", sessionId: "session:sample.exe", offset: 0x400, count: 128 })
    harness.calls[2].resolve(Array(128).fill(0x41))
    await flush()
    find(hexView(), "button", props => props["aria-label"] === "Select byte at file offset 0x401").props.onClick()
    assert.equal(selectedOffsets.at(-1), 0x404)
    assert.equal(hexNode().props.selection.file_offset, 0x401)
    assert.equal(selectedOffsets.at(-1), 0x401)
    assert.equal(find(show(), "DecompilePane").props.focusedAddress, entry)
    find(hexView(), "button", props => props.children === "Open in assembly").props.onClick()
    assert.equal(find(show(), "Disasm").props.focus.address, entry)

    args.hexRequest = { span: { file_offset: 0x800, size: 0x200 }, selectionEpoch: args.selectionEpoch }
    show()
    assert.equal(hexNode().props.selection.file_offset, 0x800)
    assert.equal(hexNode().props.selection.size, 0x100)
    assert.equal(hexNode().props.onAssembly, undefined)
    find(hexView(), "button", props => props.children === "Find string at offset").props.onClick()
    assert.equal(find(show(), "PeTriage").props.findString.offset, 0x800)
    hex.unmount(); graph.unmount(); center.unmount(); harness.app.unmount()
})

test("a file-backed section opens Hex and follows byte selection", async () => {
    const harness = await loadedFixture()
    const saved = find(harness.app.render(), "Workbench").props
    const section = { name: ".rdata", vaddr: 0x2000, vsize: 0x100, raw_ptr: 0x800, raw_size: 0x100,
        executable: false, readable: true, writable: false, entropy: 1 }
    const args = { ...saved, analysis: { ...saved.analysis, sample_byte_count: 0xa00,
        pe: { ...saved.analysis.pe, size_of_headers: 0x400, sections: [section] } } }
    const workbench = harness.renderer(harness.exported.Workbench)
    const rail = harness.renderer(harness.exported.LeftRail)
    const sectionList = harness.renderer(harness.exported.SectionsList)
    const center = harness.renderer(harness.exported.Center)
    const pane = name => find(workbench.render(args), name)
    const railView = () => rail.render(pane("LeftRail").props)
    find(railView(), "RailTab", props => props.label === "Sections").props.onClick()
    const sections = () => sectionList.render(find(railView(), "SectionsList").props)
    const centerView = () => center.render(pane("Center").props)
    centerView()
    find(sections(), "button", props => props["aria-label"] === "Open .rdata in Hex").props.onClick()
    centerView()
    const hex = () => find(centerView(), "HexView")
    assert.equal(hex().props.selection.file_offset, 0x800)
    assert.equal(hex().props.selection.size, 0x100)
    assert.ok(find(sections(), "li", props => props["aria-current"]))
    hex().props.onSelect(0x900)
    assert.equal(hex().props.selection.file_offset, 0x900)
    assert.equal(find(sections(), "li", props => props["aria-current"]), null)
    center.unmount(); sectionList.unmount(); rail.unmount(); workbench.unmount(); harness.app.unmount()
})

test("metadata opens on demand and pages the verified range of the pinned sample", async () => {
    const harness = await loadedFixture()
    const workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    const selections = []
    const centerArgs = { ...centerProps(workbench), metadataImageBase: base, disasm: null, selectedFn: null,
        setSelectedFn: (...selection) => selections.push(selection),
        sampleSha256: "f".repeat(64) }
    const panel = () => find(center.render(centerArgs), "PeMetadata")
    const metadataPane = harness.renderer(panel().type)
    const show = () => metadataPane.render(panel().props)
    assert.equal(show(), null)
    assert.equal(harness.calls.length, 2)
    const pickMetadata = find(center.render(centerArgs), "button", props => props.children === "metadata")
    pickMetadata.props.onClick()
    assert.match(renderedText(show()), /Reading PE metadata/)
    assert.equal(harness.calls[2].command, "pe_metadata_at")
    assert.equal(harness.calls[2].input.sessionId, "session:sample.exe")
    const at = (rva, size = 8) => ({ file_offset: rva - 0x2000 + 0x200, rva, size })
    const ty = (text, name) => ({ raw: `.?AV${text}@evidence@@`, demangled: { scheme: "msvc", display: `evidence::${text}` },
        descriptor: at(name - 16, 32), name: at(name, 16) })
    harness.calls[2].resolve({
        directories: [{ index: 0, name: "Export", address: 0x2000, size: 132, uses_file_offset: false,
            span: { file_offset: 0x200, rva: 0x2000, size: 132 } },
        { index: 2, name: "Resource", address: 0x3000, size: 10, uses_file_offset: false }],
        overlay: { span: { file_offset: 0x600, size: 4 }, entropy: 2 },
        go_build_info: { header: at(0x2150, 32), encoding: "inline",
            version: { text: "go1.27.4", source: at(0x2171, 8) }, module_data: at(0x2190, 180),
            package: { text: "example.test/fixture/cmd", source: at(0x2190, 29) },
            main_module: { path: "example.test/fixture", version: "(devel)", source: at(0x21ae, 31) },
            dependencies: [{ path: "example.test/dep", version: "v1.2.3", source: at(0x21ce, 27),
                replacement: { path: "example.test/fork", version: "v1.4.0", checksum: "h1:sum", source: at(0x21ea, 33) } }],
            settings: [{ key: "GOOS", value: "windows", source: at(0x220c, 18) }], skipped_records: 0 },
        go_symbols: { layout: "go_1_20", header: at(0x2140, 72), function_table: at(0x2300, 12),
            text_rva: 0x1000, text_anchor: at(0x2800), module_data: at(0x2750, 192), declared_functions: 1,
            declared_files: 1, invalid_functions: 0, omitted_functions: 0,
            functions: [{ name: "main.foldValue", name_source: at(0x21a0, 15), entry_rva: 0x1030, end_rva: 0x1040,
                target: { file_offset: 0x430, rva: 0x1030, size: 1 }, table_entry: at(0x2300), record: at(0x2310, 36),
                source: { path: "./canary_logic.go", path_source: at(0x2250, 18), file_pc_data: at(0x2260, 2),
                    compilation_unit_entry: at(0x2210, 4), line: 4, line_pc_data: at(0x2270, 2) } }] },
        msvc_rtti: [{ rva: 0x2448, object_offset: 8, constructor_displacement: 0, locator: at(0x2500, 24),
            locator_pointer: at(0x2440), locator_relocation: at(0x2620, 2), hierarchy: at(0x2540, 16),
            hierarchy_attributes: 0, slot_budget_reached: false,
            bases: [{ ty: ty("Derived", 0x26c0), descriptor: at(0x2580, 24), array_entry: at(0x2560, 4) },
                { ty: ty("Base", 0x2700), descriptor: at(0x25a0, 24), array_entry: at(0x2564, 4), parent: 0,
                    member_displacement: 8, vbtable_displacement: -1, vbtable_entry: 0, attributes: 0 }],
            slots: [{ pointer: at(0x2448), relocation: at(0x2622, 2), target: { file_offset: 0x420, rva: 0x1020, size: 1 } }] }],
        toolchain: { linker: { major: 14, minor: 41, source: { file_offset: 0x9a, size: 2 } },
            rich: { xor_key: 0x1234, checksum_matches: true, source: { file_offset: 0x80, size: 32 },
                entries: [{ product_id: 240, build: 30742, count: 5, source: { file_offset: 0x90, size: 8 } }] } },
        import_fingerprint: { scheme: "aletheia-import-set-v1", sha256: "a".repeat(64), entry_count: 1,
            source: { file_offset: 0x300, rva: 0x2100, size: 40 },
            modules: [{ library: "kernel32.dll", entry_count: 1, descriptor: { file_offset: 0x300, size: 20 },
                name: { file_offset: 0x350, size: 13 } }] },
        authenticode: { table: { file_offset: 0x800, size: 16 }, trust: "not_evaluated",
            records: [{ source: { file_offset: 0x800, size: 16 }, revision: 0x200, certificate_type: 2,
                digest: { algorithm: "SHA-256", expected: "b".repeat(64), computed: "b".repeat(64), status: "match" },
                signers: [{ index: 0, certificate_index: 0, embedded_issuer_path: [0, 1] }],
                certificates: [{ subject: "Fixture Publisher", issuer: "Fixture Issuer", sha256: "c".repeat(64), self_issued: false },
                    { subject: "Fixture Issuer", issuer: "Fixture Issuer", sha256: "d".repeat(64), self_issued: true }] }] },
        clr: { header: { source: { file_offset: 0x200, size: 72 }, runtime_version: [2, 5], flags: 1,
            entry: { kind: "metadata_token", token: 0x06000001 }, metadata_rva: 0x2200, metadata_size: 100 },
            metadata: { source: { file_offset: 0x390, size: 100 }, root: { file_offset: 0x390, size: 28 }, version: "v4.0.30319",
                assembly_references: [{ token: 0x23000001, source: { file_offset: 0x450, size: 20 }, version: [4, 2, 0, 1], flags: 0,
                    name: { text: "Fixture.Dependency", source: { file_offset: 0x468, size: 19 } },
                    public_key_or_token: { file_offset: 0x480, size: 9 }, public_key_token: "0011223344556677" }],
                pinvoke_imports: [{ token: 0x1c000001, source: { file_offset: 0x490, size: 8 }, flags: 0x141,
                    method: { token: 0x06000002, source: { file_offset: 0x498, size: 14 },
                        name: { text: "NativeCount", source: { file_offset: 0x4a6, size: 12 } } },
                    module: { token: 0x1a000001, source: { file_offset: 0x4b2, size: 2 },
                        name: { text: "canary.dll", source: { file_offset: 0x4c0, size: 11 } } },
                    import_name: { text: "native_count", source: { file_offset: 0x4d0, size: 13 } } }],
                manifest_resources: [
                    { token: 0x28000001, source: { file_offset: 0x530, size: 12 }, flags: 1, offset: 0,
                        name: { text: "Fixture.Data", source: { file_offset: 0x55a, size: 13 } },
                        storage: { kind: "embedded", declared_bytes: 3, length_prefix: { file_offset: 0x570, size: 4 },
                            payload: { file_offset: 0x574, size: 3 } } },
                    { token: 0x28000002, source: { file_offset: 0x53c, size: 12 }, flags: 2, offset: 0,
                        name: { text: "Fixture.Linked", source: { file_offset: 0x550, size: 15 } },
                        storage: { kind: "external", token: 0x26000001, source: { file_offset: 0x510, size: 8 },
                            name: { text: "linked.bin", source: { file_offset: 0x560, size: 11 } } } },
                ],
                streams: [], types: [{ token: 0x02000001, qualified_name: "Example.Inner", flags: 1, source: { file_offset: 0x3c0, size: 14 } }],
                methods: [{ token: 0x06000001, source: { file_offset: 0x3d0, size: 14 }, rva: 0x1000, flags: 6,
                    implementation_flags: 0, kind: "il", declaring_type: 0x02000001, name: { text: "Count", source: { file_offset: 0x3f0, size: 6 } },
                    il: { header: { file_offset: 0x410, size: 1 }, code: { file_offset: 0x411, size: 2 }, code_size: 2, max_stack: 8 } },
                { token: 0x06000002, source: { file_offset: 0x3e0, size: 14 }, rva: 0x1034, flags: 6,
                    implementation_flags: 0, kind: "il", declaring_type: 0x02000001, name: { text: "WithFilter", source: { file_offset: 0x3f6, size: 11 } },
                    il: { header: { file_offset: 0x434, size: 12 }, code: { file_offset: 0x440, rva: 0x1040, size: 16 }, code_size: 16, max_stack: 2,
                        more_sections: true, exception_sections_complete: false, exception_clauses: [{ kind: "filter",
                            source: { file_offset: 0x454, rva: 0x1054, size: 12 }, try_block: { file_offset: 0x440, rva: 0x1040, size: 4 },
                            handler: { file_offset: 0x448, rva: 0x1048, size: 8 }, filter: { file_offset: 0x444, rva: 0x1044, size: 4 } }] } }] } },
        warnings: ["Resource directory has invalid bounds."],
    })
    await flush()
    assert.match(renderedText(show()), /Unbacked or ambiguous/)
    assert.match(renderedText(show()), /Warnings/)
    find(show(), "button", props => props.children === "Directory bytes").props.onClick()
    const byteNode = () => find(show(), "BytePreview")
    const bytes = harness.renderer(byteNode().type)
    const byteView = () => bytes.render(byteNode().props)
    assert.match(renderedText(byteView()), /Reading pinned bytes/)
    const { command, input } = harness.calls[3]
    assert.equal(command, "sample_bytes")
    assert.equal(input.sessionId, "session:sample.exe")
    assert.equal(input.offset, 0x200)
    assert.equal(input.count, 128)
    harness.calls[3].resolve([0x4d, 0x5a, ...Array(126).fill(0)])
    await flush()
    assert.match(renderedText(byteView()), /00000200  4d 5a/)
    find(byteView(), "button", props => props.children === "Next bytes").props.onClick()
    assert.doesNotMatch(renderedText(byteView()), /4d 5a/)
    assert.equal(harness.calls[4].input.offset, 0x280)
    assert.equal(harness.calls[4].input.count, 4)
    find(show(), "button", props => props.children === "Overlay bytes").props.onClick()
    byteView()
    harness.calls[4].resolve([0xaa, 0xaa, 0xaa, 0xaa])
    await flush()
    assert.equal(harness.calls[5].input.offset, 0x600)
    assert.doesNotMatch(renderedText(byteView()), /aa aa/)
    harness.calls[5].resolve([0x44, 0x41, 0x54, 0x41])
    await flush()
    assert.match(renderedText(byteView()), /00000600  44 41 54 41.*DATA/)
    assert.doesNotMatch(renderedText(byteView()), /· RVA/)
    bytes.unmount()
    const select = value => find(show(), "select").props.onChange({ target: { value } })
    select("Toolchain")
    assert.match(renderedText(show()), /Checksum matches/)
    assert.match(renderedText(show()), /Recorded count 5/)
    select("Import fingerprint")
    assert.match(renderedText(show()), /Clustering heuristic/)
    assert.match(renderedText(show()), /kernel32.dll/)
    select("Authenticode")
    const auth = renderedText(show())
    assert.match(auth, /Trust not evaluated/)
    assert.match(auth, /SHA-256 image digest · Match/)
    assert.match(auth, /Fixture Publisher → Fixture Issuer/)
    select("MSVC RTTI")
    const rtti = renderedText(show())
    assert.match(rtti, /evidence::Derived → evidence::Base/)
    assert.match(rtti, /Object offset 0x8/)
    assert.match(rtti, /Pointer RVA 0x2448 · Code RVA 0x1020/)
    find(show(), "button", props => props.children === "Open in assembly").props.onClick()
    assert.equal(selections.at(-1)[0], base + 0x1020)
    select("Go functions")
    const go = renderedText(show())
    assert.match(go, /main\.foldValue/)
    assert.match(go, /canary_logic\.go:4/)
    assert.match(go, /Runtime module data/)
    find(show(), "button", props => props.children === "Open in assembly").props.onClick()
    assert.equal(selections.at(-1)[0], base + 0x1030)
    select("CLR")
    assert.match(renderedText(show()), /Entry token 0x06000001/)
    assert.match(renderedText(show()), /Example.Inner/)
    select("Managed methods")
    const methods = renderedText(show())
    assert.match(methods, /Example.Inner::Count/)
    assert.match(methods, /External IL reference/)
    assert.match(methods, new RegExp("f".repeat(64)))
    find(show(), "button", props => props.children === "IL bytes").props.onClick()
    const ilPreview = harness.renderer(byteNode().type)
    assert.match(renderedText(ilPreview.render(byteNode().props)), /Reading pinned bytes/)
    assert.equal(harness.calls[6].input.offset, 0x411)
    assert.equal(harness.calls[6].input.count, 2)
    harness.calls[6].resolve([0x16, 0x2a])
    await flush()
    assert.match(renderedText(ilPreview.render(byteNode().props)), /00000411  16 2a/)
    ilPreview.unmount()
    select("Go build info")
    const build = renderedText(show())
    assert.match(build, /go1\.27\.4/)
    assert.match(build, /Main package.*example\.test\/fixture\/cmd/)
    assert.match(build, /GOOS.*"windows"/)
    assert.match(build, /example\.test\/dep.*→ example\.test\/fork v1\.4\.0 h1:sum/)
    find(show(), "button", props => props.children === "Toolchain version bytes").props.onClick()
    const versionPreview = harness.renderer(byteNode().type)
    assert.match(renderedText(versionPreview.render(byteNode().props)), /Reading pinned bytes/)
    assert.equal(harness.calls[7].input.sessionId, "session:sample.exe")
    assert.equal(harness.calls[7].input.offset, 0x371)
    assert.equal(harness.calls[7].input.count, 8)
    harness.calls[7].resolve([...Buffer.from("go1.27.4")])
    await flush()
    assert.match(renderedText(versionPreview.render(byteNode().props)), /00000371  67 6f 31 2e 32 37 2e 34.*go1\.27\.4/)
    versionPreview.unmount()
    select("Managed references")
    assert.match(renderedText(show()), /Fixture\.Dependency.*0x23000001.*Version 4\.2\.0\.1.*Public key token 0011223344556677/)
    find(show(), "button", props => props.children === "Public key token blob").props.onClick()
    const tokenPreview = harness.renderer(byteNode().type)
    tokenPreview.render(byteNode().props)
    const tokenRead = harness.calls.at(-1)
    assert.equal(tokenRead.command, "sample_bytes")
    assert.equal(tokenRead.input.sessionId, "session:sample.exe")
    assert.equal(tokenRead.input.offset, 0x480)
    assert.equal(tokenRead.input.count, 9)
    tokenRead.resolve([8, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77])
    await flush()
    const tokenBytes = renderedText(tokenPreview.render(byteNode().props))
    assert.match(tokenBytes, /00000480  08 00 11 22 33 44 55 66/)
    assert.match(tokenBytes, /00000488  77/)
    tokenPreview.unmount()
    select("Managed imports")
    assert.match(renderedText(show()), /canary\.dll!native_count.*0x1C000001.*Flags 0x141.*0x06000002.*NativeCount/i)
    find(show(), "button", props => props.children === "Library name").props.onClick()
    const libraryPreview = harness.renderer(byteNode().type)
    libraryPreview.render(byteNode().props)
    const libraryRead = harness.calls.at(-1)
    assert.equal(libraryRead.command, "sample_bytes")
    assert.equal(libraryRead.input.sessionId, "session:sample.exe")
    assert.equal(libraryRead.input.offset, 0x4c0)
    assert.equal(libraryRead.input.count, 11)
    libraryRead.resolve([...Buffer.from("canary.dll\0")])
    await flush()
    const libraryBytes = renderedText(libraryPreview.render(byteNode().props))
    assert.match(libraryBytes, /000004c0  63 61 6e 61 72 79 2e 64/)
    assert.match(libraryBytes, /000004c8  6c 6c 00/)
    libraryPreview.unmount()
    select("Managed resources")
    assert.match(renderedText(show()), /Fixture\.Data.*Embedded · 3 bytes/)
    assert.match(renderedText(show()), /Fixture\.Linked.*External · linked\.bin/)
    find(show(), "button", props => props.children === "Resource payload").props.onClick()
    const resourcePreview = harness.renderer(byteNode().type)
    resourcePreview.render(byteNode().props)
    const resourceRead = harness.calls.at(-1)
    assert.equal(resourceRead.command, "sample_bytes")
    assert.equal(resourceRead.input.sessionId, "session:sample.exe")
    assert.equal(resourceRead.input.offset, 0x574)
    assert.equal(resourceRead.input.count, 3)
    resourceRead.resolve([0x61, 0x62, 0x63])
    await flush()
    assert.match(renderedText(resourcePreview.render(byteNode().props)), /00000574  61 62 63/)
    resourcePreview.unmount()
    select("Managed exception regions")
    assert.match(renderedText(show()), /Example\.Inner::WithFilter · Filter/)
    assert.match(renderedText(show()), /Try RVA 0x1040 · Handler RVA 0x1048/)
    find(show(), "button", props => props.children === "Filter bytes").props.onClick()
    const filterPreview = harness.renderer(byteNode().type)
    filterPreview.render(byteNode().props)
    const filterRead = harness.calls.at(-1)
    assert.equal(filterRead.command, "sample_bytes")
    assert.equal(filterRead.input.sessionId, "session:sample.exe")
    assert.equal(filterRead.input.offset, 0x444)
    assert.equal(filterRead.input.count, 4)
    filterRead.resolve([0x26, 0x17, 0xfe, 0x11])
    await flush()
    assert.match(renderedText(filterPreview.render(byteNode().props)), /00000444  26 17 fe 11/)
    filterPreview.unmount()
    select("Managed methods")
    assert.match(renderedText(show()), /Partial exception regions/)
    metadataPane.unmount(); center.unmount()
})

test("public PDB refresh and reanalysis preserve analyst overrides and replace derived candidates", async () => {
    const harness = await loadedFixture()
    const workbench = () => find(harness.app.render(), "Workbench").props
    const proof = (rva, ...names) => ({ rva, file_offset: rva - 0x1000 + 0x400,
        symbols: names.map((name, index) => ({ name, record_offset: index * 24, pdb_section: 1, pdb_offset: rva - 0x1000 })) })
    const response = functions => ({ identity: { name: "fixture.pdb", guid: "fixture-guid", age: 1 },
        pdb_sha256: "f".repeat(64), pdb_linker_age: 1, functions, warnings: [] })
    const load = async report => {
        const result = workbench().onLoadPdb()
        assert.equal(harness.dialogs.at(-1).kind, "pdb")
        harness.dialogs.at(-1).resolve("picked.pdb")
        await flush()
        const call = harness.calls.at(-1)
        assert.equal(call.command, "pdb_symbols_at")
        assert.equal(call.input.path, "canonical:sample.exe")
        assert.equal(call.input.sessionId, "session:sample.exe")
        assert.equal(call.input.pdbPath, "picked.pdb")
        call.resolve(report)
        await result
    }
    const signature = { return_type: "uint32_t", parameters: [{ ty: "uint32_t", name: "value" }] }
    workbench().onRename(entry, "analyst_name")
    workbench().onSignature(entry, signature)
    const leaf = proof(0x1040, "?leaf@Model@@QEAAHXZ")
    leaf.symbols[0].demangled = { scheme: "msvc", display: "int Model::leaf(void)" }
    await load(response([proof(0x1000, "PublicEntry"), leaf, proof(0x1050, "Alias1", "Alias2")]))
    assert.equal(workbench().functionNames.get(entry), "analyst_name")
    assert.equal(workbench().functionNames.get(base + 0x1040), "int Model::leaf(void)")
    assert.equal(workbench().functions.find(f => f.address === base + 0x1040).publicPdb.symbols[0].name, "?leaf@Model@@QEAAHXZ")
    assert.equal(workbench().functionNames.get(base + 0x1050), undefined)
    assert.deepEqual(Array.from(workbench().functions.find(f => f.address === base + 0x1050).publicPdb.symbols, s => s.name), ["Alias1", "Alias2"])
    assert.equal(workbench().functionSignature?.return_type, signature.return_type)
    assert.equal(workbench().functionSignature?.parameters[0].name, "value")
    await load(response([proof(0x1000, "RefreshedEntry")]))
    assert.equal(workbench().functionNames.get(entry), "analyst_name")
    assert.ok(!workbench().functions.some(f => f.address === base + 0x1040))
    assert.equal(workbench().functionSignature?.return_type, signature.return_type)

    const refresh = find(harness.app.render(), "TitleBar").props.onAnalyze()
    const analyze = harness.calls.at(-1)
    assert.equal(analyze.command, "analyze")
    analyze.resolve({ ...metadata("sample.exe"), session_id: "refreshed-session" })
    await flush()
    const disassemble = harness.calls.at(-1)
    assert.equal(disassemble.command, "disasm_at")
    disassemble.resolve(view())
    await refresh
    assert.equal(workbench().functionNames.get(entry), "analyst_name")
    assert.equal(workbench().functionSignature?.parameters[0].name, "value")
    assert.equal(workbench().functions.find(f => f.address === entry).publicPdb.symbols[0].name, "RefreshedEntry")
})

test("library matching uses pinned bytes and analyst names take precedence", async () => {
    const harness = await loadedFixture()
    const workbench = () => find(harness.app.render(), "Workbench").props
    workbench().onRename(entry, "my_entry")
    const match = (name, rva) => ({ name, body: { rva, file_offset: rva - 0x1000 + 0x400, size: 144 },
        body_sha256: "b".repeat(64), archive: { name: "libvcruntime.lib", sha256: "c".repeat(64) },
        archive_file_offset: 0x196, call_site: { rva: 0x1010, file_offset: 0x410, size: 5 } })
    const scanned = workbench().libraryScan.run()
    const request = harness.calls.at(-1)
    assert.equal(request.command, "library_functions_at")
    assert.equal(request.input.sessionId, "session:sample.exe")
    assert.equal(request.input.path, "canonical:sample.exe")
    request.resolve({ toolset: "14.44.35207", sdk: "10.0.26100.0", tested_candidates: 3, ambiguous_candidates: 1,
        omitted_matches: 0, matches: [match("memcmp", 0x1000), match("memchr", 0x1040)], warnings: [] })
    await scanned
    assert.equal(workbench().functionNames.get(entry), "my_entry")
    assert.equal(workbench().functionNames.get(base + 0x1040), "memchr")

    const rail = harness.renderer(harness.exported.LeftRail)
    const renderRail = () => rail.render(workbench())
    assert.match(renderedText(renderRail()), /2\s+library matches.*1 ambiguous/)
    const list = harness.renderer(harness.exported.FunctionsList)
    const renderList = () => list.render(find(renderRail(), "FunctionsList").props)
    assert.match(renderedText(renderList()), /memchr/)
    find(renderRail(), "input", props => props.type === "checkbox").props.onChange({ target: { checked: true } })
    assert.doesNotMatch(renderedText(renderList()), /memchr/)
    assert.match(renderedText(renderList()), /my_entry/)

    const details = harness.renderer(harness.exported.LibraryDetails)
    const renderDetails = () => details.render(find(renderRail(), "LibraryDetails").props)
    assert.match(renderedText(renderDetails()), /libvcruntime\.lib.*14\.44\.35207/)
    find(renderDetails(), "button", props => props.children === "Matched bytes").props.onClick()
    const byteNode = find(renderDetails(), "BytePreview")
    assert.equal(byteNode.props.sessionId, "session:sample.exe")
    assert.equal(byteNode.props.preview.evidence.span.file_offset, 0x400)
    assert.equal(byteNode.props.preview.evidence.span.size, 144)
    details.unmount(); list.unmount(); rail.unmount(); harness.app.unmount()
})

test("triage loads the pinned PE on demand and follows byte and function evidence", async () => {
    const harness = await loadedFixture()
    const workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    const selections = []
    const centerArgs = { ...centerProps(workbench), metadataImageBase: base, disasm: null, selectedFn: null,
        addressMap: { fileBytes: 0x900, headerBytes: 0x200, sections: [] },
        setSelectedFn: (...selection) => selections.push(selection) }
    const panel = () => find(center.render(centerArgs), "PeTriage")
    const triage = harness.renderer(panel().type)
    const show = () => triage.render(panel().props)
    assert.equal(show(), null)
    assert.equal(harness.calls.length, 2)
    find(center.render(centerArgs), "button", props => props.children === "triage").props.onClick()
    assert.match(renderedText(show()), /Scanning PE triage/)
    assert.equal(harness.calls[2].command, "pe_triage_at")
    assert.equal(harness.calls[2].input.path, "canonical:sample.exe")
    assert.equal(harness.calls[2].input.sessionId, "session:sample.exe")
    const span = { file_offset: 0x400, rva: 0x2000, size: 4 }
    const instruction = { file_offset: 0x220, rva: 0x1020, size: 7 }
    const reference = { instruction, function_rva: 0x1010, target_rva: 0x2000, target_file_offset: 0x400, kind: "data" }
    harness.calls[2].resolve({
        strings: [{ span, text: "DATA", encoding: "ascii", reference_count: 1, references: [reference] }],
        entropy: { window_bytes: 256, step_bytes: 128, windows: [{ span, entropy: 2, reference_count: 1, references: [reference] }] },
        signatures: [{ id: "aes_instruction", label: "AESENC instruction", kind: "instruction", function_rva: 0x1010,
            span: instruction, instructions: [instruction], reference_count: 0 }],
        reference_scan: { candidate_roots: 2, admitted_roots: 1, decoded_instructions: 3 },
        warnings: [],
    })
    await flush()
    assert.match(renderedText(show()), /DATA.*ASCII/)
    find(show(), "button", props => props.children === "View bytes").props.onClick()
    const byteNode = () => find(show(), "BytePreview")
    const bytes = harness.renderer(byteNode().type)
    const byteView = () => bytes.render(byteNode().props)
    assert.match(renderedText(byteView()), /Reading pinned bytes/)
    assert.equal(harness.calls[3].command, "sample_bytes")
    assert.deepEqual({ ...harness.calls[3].input }, { path: "canonical:sample.exe", sessionId: "session:sample.exe", offset: 0x400, count: 4 })
    harness.calls[3].resolve([0x44, 0x41, 0x54, 0x41])
    await flush()
    assert.match(renderedText(byteView()), /00000400  44 41 54 41.*DATA/)
    const button = find(show(), "button", props => /Assembly\s+0x1020/.test(renderedText(props.children)))
    button.props.onClick()
    assert.deepEqual(selections, [[base + 0x1020, base + 0x1020]])
    find(show(), "button", props => /Function\s+0x1010/.test(renderedText(props.children))).props.onClick()
    assert.deepEqual(selections[1], [base + 0x1010, base + 0x1010])
    bytes.unmount()

    const select = value => find(show(), "select").props.onChange({ target: { value } })
    select("Entropy")
    assert.match(renderedText(show()), /2.00 bits\/byte/)
    assert.ok(find(show(), "EntropyChart"))
    select("Signatures")
    assert.match(renderedText(show()), /AESENC instruction/)
    find(show(), "button", props => props.children === "Open signature in assembly").props.onClick()
    assert.deepEqual(selections[2], [base + 0x1020, base + 0x1020])
    select("Strings")
    find(show(), "button", props => props.children === "Open in Hex").props.onClick()
    const hex = find(center.render(centerArgs), "HexView")
    assert.deepEqual({ ...hex.props.selection }, span)
    hex.props.onString(0x402)
    show()
    const found = find(show(), "li", props => props["aria-current"])
    assert.match(renderedText(found), /DATA/)
    triage.unmount(); center.unmount()
})

test("STIX export uses the same pinned session for metadata and native publication", async () => {
    const harness = await loadedFixture()
    const workbench = harness.renderer(harness.exported.Workbench)
    const props = find(harness.app.render(), "Workbench").props
    const tree = workbench.render({ ...props, analysis: { ...props.analysis, sample_byte_count: 0x900, sample_sha256: "a".repeat(64) } })
    const center = harness.renderer(harness.exported.Center)
    const centerProps = find(tree, "Center").props
    find(center.render(centerProps), "button", p => p.children === "triage").props.onClick()
    const panel = () => find(center.render(centerProps), "PeTriage")
    const triage = harness.renderer(panel().type)
    const show = () => triage.render(panel().props)
    show()
    const span = { file_offset: 0x408, rva: 0x1008, size: 3 }
    harness.calls[2].resolve({ strings: [{ text: "ABC", encoding: "ascii", span, reference_count: 0 }], signatures: [],
        entropy: { windows: [] }, reference_scan: { candidate_roots: 0, admitted_roots: 0, decoded_instructions: 0 }, warnings: [] })
    await flush()
    find(show(), "button", p => p.children === "Export STIX…").props.onClick()
    assert.equal(harness.calls[3].command, "pe_metadata_at")
    assert.equal(harness.calls[3].input.sessionId, "session:sample.exe")
    harness.calls[3].resolve({ directories: [], warnings: [] })
    for (let attempt = 0; !harness.calls[4] && attempt < 100; attempt++) {
        await new Promise(resolve => setTimeout(resolve, 5))
    }
    assert.ok(harness.calls[4], "expected a native STIX save request")
    const { command, input } = harness.calls[4]
    assert.equal(command, "export_stix_evidence")
    assert.equal(input.sessionId, "session:sample.exe")
    assert.equal(input.path, "canonical:sample.exe")
    assert.equal(input.bundle.objects[0].hashes["SHA-256"], "a".repeat(64))
    assert.deepEqual(JSON.parse(input.bundle.objects[1].content).records[0].span, span)
    harness.calls[4].resolve("C:\\reports\\evidence.json")
    await flush()
    assert.match(renderedText(show()), /Saved\s+evidence.json/)
    triage.unmount(); center.unmount(); workbench.unmount(); harness.app.unmount()
})

test("YARA-X uses picked rules and connects reported locations to the pinned sample", async () => {
    const harness = await loadedFixture()
    const workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    const selections = []
    const centerArgs = { ...centerProps(workbench), metadataImageBase: base, canScanYara: true,
        addressMap: { fileBytes: 0x900, headerBytes: 0x200, sections: [] },
        setSelectedFn: (...selection) => selections.push(selection) }
    const panel = () => find(center.render(centerArgs), "PeTriage")
    const triage = harness.renderer(panel().type)
    const show = () => triage.render(panel().props)
    find(center.render(centerArgs), "button", props => props.children === "triage").props.onClick()
    show()
    const reference_scan = { candidate_roots: 1, admitted_roots: 1, decoded_instructions: 1 }
    harness.calls[2].resolve({ strings: [], entropy: { windows: [] }, signatures: [], reference_scan, warnings: [] })
    await flush()
    find(show(), "select").props.onChange({ target: { value: "YARA-X" } })
    assert.equal(harness.calls.length, 3)
    find(show(), "button", props => props.children === "Choose rule file…").props.onClick()
    assert.equal(harness.dialogs[0].kind, "yara_rules")
    harness.dialogs[0].resolve("C:\\fixtures\\source.yar")
    await flush()
    assert.equal(harness.calls[3].command, "yara_rules_at")
    assert.equal(harness.calls[3].input.sessionId, "session:sample.exe")
    assert.equal(harness.calls[3].input.rulePath, "C:\\fixtures\\source.yar")
    const span = { file_offset: 0x208, rva: 0x1008, size: 3 }
    harness.calls[3].resolve({ rule_source_sha256: "1".repeat(64), matching_rule_count: 2, reference_scan, warnings: [], rules: [
        { identifier: "header_only", tags: [], pattern_match_count: 0, matches: [] },
        { identifier: "fixture_code", tags: ["test"], pattern_match_count: 70,
            matches: [{ pattern: "$code", span, section: ".text", function_rva: 0x1000 }] },
    ] })
    await flush()
    const report = () => find(show(), "YaraFindings")
    const findings = harness.renderer(report().type)
    const rows = () => findings.render(report().props)
    assert.match(renderedText(rows()), /header_only.*without a pattern location.*fixture_code.*1\s+of\s+70\s+pattern locations/)
    assert.match(renderedText(rows()), /file offset\s+0x208.*\.text.*RVA 0x1008/)
    find(rows(), "button", props => props.children === "View bytes").props.onClick()
    assert.deepEqual({ ...find(show(), "BytePreview").props.preview.evidence.span }, span)
    find(rows(), "button", props => /Function\s+0x1000/.test(renderedText(props.children))).props.onClick()
    assert.deepEqual(selections, [[base + 0x1000, base + 0x1000]])
    find(center.render(centerArgs), "button", props => props.children === "triage").props.onClick()
    find(rows(), "button", props => props.children === "Open in Hex").props.onClick()
    assert.deepEqual({ ...find(center.render(centerArgs), "HexView").props.selection }, span)
    triage.unmount(); findings.unmount(); center.unmount(); harness.app.unmount()
})

test("capa reports display coverage, tags, and verified sample links", async () => {
    const harness = await loadedFixture()
    const center = harness.renderer(harness.exported.Center)
    const selections = []
    const centerArgs = { ...centerProps(find(harness.app.render(), "Workbench")), metadataImageBase: base,
        addressMap: { fileBytes: 0x900, headerBytes: 0x200, sections: [] },
        setSelectedFn: (...selection) => selections.push(selection) }
    const panel = () => find(center.render(centerArgs), "PeTriage")
    const triage = harness.renderer(panel().type)
    const show = () => triage.render(panel().props)
    find(center.render(centerArgs), "button", props => props.children === "triage").props.onClick()
    show()
    harness.calls[2].resolve({ strings: [], entropy: { windows: [] }, signatures: [],
        reference_scan: { candidate_roots: 1, admitted_roots: 1, decoded_instructions: 1 }, warnings: [] })
    await flush()
    find(show(), "select").props.onChange({ target: { value: "capa" } })
    find(show(), "button", props => props.children === "Import capa report…").props.onClick()
    assert.equal(harness.dialogs[0].kind, "capa_report")
    harness.dialogs[0].resolve("C:\\fixtures\\source.capa.json")
    await flush()
    assert.equal(harness.calls[3].command, "capa_report_at")
    assert.equal(harness.calls[3].input.sessionId, "session:sample.exe")
    assert.equal(harness.calls[3].input.reportPath, "C:\\fixtures\\source.capa.json")
    const location = { kind: "absolute", rva: 0x1004, file_offset: 0x204, address: "0x140001004" }
    harness.calls[3].resolve({ sample: { file: "sample.exe", sha256: "a".repeat(64) },
        coverage: { engine_version: "10.0.0", function_rules: 1, rules_supplied: 2, functions_analyzed: 1, static_matches: 1 }, warnings: [],
        matches: [{ rule: "fixture match", namespace: "fixture", attack: ["T1204"], mbc: ["E1059"],
            rule_source: { file: "source.yml", sha256: "1".repeat(64) },
            function: { ...location, rva: 0x1000, address: "0x140001000" },
            evidence: [{ feature: "number", value: "0x2A", location }], evidence_count: 2 }],
    })
    await flush()
    const report = () => find(show(), "CapaFindings")
    const findings = harness.renderer(report().type)
    const rows = () => findings.render(report().props)
    assert.match(renderedText(rows()), /discovered functions analyzed.*fixture match.*T1204.*E1059/)
    assert.match(renderedText(rows()), /1\s+of\s+2\s+matched feature observations/)
    find(rows(), "button", props => renderedText(props.children).includes("Open function")).props.onClick()
    assert.deepEqual(selections, [[base + 0x1000, base + 0x1000]])
    find(center.render(centerArgs), "button", props => props.children === "triage").props.onClick()
    find(rows(), "button", props => props.children === "Open in Hex").props.onClick()
    assert.deepEqual({ ...find(center.render(centerArgs), "HexView").props.selection }, { rva: 0x1004, file_offset: 0x204, size: 1 })
    triage.unmount(); findings.unmount(); center.unmount(); harness.app.unmount()
})

test("opening a fixture VM disassembles offset zero and exposes only static actions", async () => {
    const harness = fixture()
    let tree = harness.app.render()
    find(tree, "TitleBar").props.onPickRecent("fixture.alvm")
    harness.calls[0].resolve({ ...metadata("fixture.alvm"), pe: { ok: false, image_base: 0 },
        fixture_vm: { format_version: 1, instruction_count: 12, code_bytes: 48 } })
    await flush()
    assert.equal(harness.calls[1].command, "disasm_at")
    assert.equal(harness.calls[1].input.addr, 0)
    harness.calls[1].resolve({ ...view(), entry_va: 0, function_entries: [0] })
    await flush()
    tree = harness.app.render()
    const workbench = find(tree, "Workbench")
    assert.equal(workbench.props.selectedFn, 0)
    assert.equal(find(tree, "TitleBar").props.onSaveProject, undefined)
    const rail = harness.renderer(harness.exported.RightRail).render(workbench.props)
    assert.ok(find(rail, "section", props => props["aria-label"] === "Fixture bytecode"))
    assert.equal(find(rail, "DynamicInside"), null)
})

test("portable images open in a static mapping view and switch universal slices", async () => {
    const harness = fixture()
    const tree = () => harness.app.render()
    const name = "fixture.macho"
    const first = { architecture: "x86_64", machine: 0x0100_0007, machine_subtype: 3,
        kind: "executable", address_bits: 64, byte_order: "little", entry: "0x1000000200",
        file_offset: "0x1000", file_size: "0x400", segments: [
            { index: 0, name: "__TEXT", address: "0x1000000000", memory_size: "0x1000",
                backed_address: "0x1000000000", file_offset: "0x1000", file_size: "0x300", permissions: "r-x" },
        ],
    }
    const second = { ...first, architecture: "arm64", machine: 0x0100_000c, machine_subtype: 0,
        entry: "0xf100000000000200", file_offset: "0x2000", segments: [
            { ...first.segments[0], file_offset: "0x2000", address: "0xf100000000000000" },
        ],
    }
    find(tree(), "TitleBar").props.onPickRecent(name)
    harness.calls[0].resolve({ ...metadata(name), pe: { ok: false, image_base: 0 },
        portable: { format: "mach_o_universal", images: [first, second], error: null } })
    await flush()
    const loaded = tree()
    assert.equal(harness.calls.length, 1)
    assert.equal(find(loaded, "Workbench"), null)
    assert.equal(find(loaded, "TitleBar").props.onSaveProject, undefined)
    const chosen = find(loaded, "PortableImageView")
    const view = harness.renderer(chosen.type)
    assert.match(renderedText(view.render(chosen.props)), /0x1000000200/)
    find(view.render(chosen.props), "select").props.onChange({ target: { value: "1" } })
    const content = renderedText(view.render(chosen.props))
    assert.match(content, /0xf100000000000200/)
    assert.doesNotMatch(content, /0x1000000200/)
    find(tree(), "TitleBar").props.onPickRecent("truncated.elf")
    harness.calls[1].resolve({ ...metadata("truncated.elf"), pe: { ok: false, image_base: 0 },
        portable: { format: "elf", images: [], error: "Invalid ELF header size" } })
    await flush()
    const malformed = harness.renderer(chosen.type).render(find(tree(), "PortableImageView").props)
    assert.match(renderedText(find(malformed, "p", p => p.role === "alert")), /Invalid ELF header size/)
    assert.equal(find(malformed, "table"), null)
    view.unmount()
    harness.app.unmount()
})

test("ARM64 PE shares pinned assembly, metadata, and byte evidence", async () => {
    const harness = fixture()
    const name = "arm64-canary.exe"
    const loaded = metadata(name)
    find(harness.app.render(), "TitleBar").props.onPickRecent(name)
    harness.calls[0].resolve({ ...loaded, pe: { ...loaded.pe, machine: 0xaa64, arch: "arm64" } })
    await flush()
    const tree = harness.app.render()
    assert.equal(find(tree, "Workbench"), null)
    assert.equal(harness.calls.length, 1)
    const pane = find(tree, "Arm64View")
    const view = harness.renderer(pane.type)
    view.render(pane.props)
    const request = harness.calls[1]
    assert.equal(request.command, "arm64_at")
    assert.equal(request.input.sessionId, pane.props.sessionId)
    assert.equal(request.input.address, pane.props.initialAddress)
    const first = pane.props.initialAddress
    const second = "0x1fffffffffff0004"
    request.resolve({ entry: first, rows: [
        { address: first, file_offset: "0x200", bytes: "80000054", mnemonic: "b.eq", operands: second, target: second, effect: "branch effect" },
        { address: second, file_offset: "0x204", bytes: "c0035fd6", mnemonic: "ret", operands: "", target: null, effect: "return effect" },
    ], block_count: 2, warnings: [] })
    await flush()
    const rendered = () => view.render(pane.props)
    assert.match(renderedText(rendered()), /branch effect/)
    find(rendered(), "button", p => renderedText(p.children, "") === `Select target ${second}`).props.onClick()
    assert.match(renderedText(rendered()), /return effect/)
    assert.match(renderedText(rendered()), /0x204/)
    find(rendered(), "input").props.onChange({ target: { value: "099" } })
    find(rendered(), "form").props.onSubmit({ preventDefault() {} })
    assert.match(renderedText(find(rendered(), "p", p => p.role === "alert")), /hexadecimal/)
    find(rendered(), "input").props.onChange({ target: { value: "0x1004" } })
    find(rendered(), "form").props.onSubmit({ preventDefault() {} })
    rendered()
    assert.equal(harness.calls[2].input.address, "0x1004")
    harness.calls[2].resolve({ entry: "0x1004", rows: [], block_count: 0, warnings: ["Partial ARM64 traversal"] })
    await flush()
    assert.match(renderedText(rendered()), /Partial ARM64 traversal/)

    const metadataButton = () => find(rendered(), "button", p => p.children === "Metadata")
    metadataButton().props.onClick()
    const meta = () => find(rendered(), "PeMetadata")
    const metadataPane = harness.renderer(meta().type)
    const showMetadata = () => metadataPane.render(meta().props)
    assert.match(renderedText(showMetadata()), /Reading PE metadata/)
    const inventory = harness.calls[3]
    assert.equal(inventory.command, "pe_metadata_at")
    assert.equal(inventory.input.path, pane.props.path)
    assert.equal(inventory.input.sessionId, pane.props.sessionId)
    inventory.resolve({ directories: [], warnings: [], exports: { header: { file_offset: 0x300, size: 40 }, entries: [
        { ordinal: 1, target_rva: 0x1020, kind: "code", names: [{ text: "FixtureEntry" }],
            address_entry: { file_offset: 0x328, size: 4 }, target: { file_offset: 0x220, rva: 0x1020, size: 1 } },
    ] } })
    await flush()
    find(showMetadata(), "select").props.onChange({ target: { value: "Exports" } })
    assert.match(renderedText(showMetadata()), /FixtureEntry/)
    find(showMetadata(), "button", p => p.children === "Target bytes").props.onClick()
    const preview = () => find(showMetadata(), "BytePreview")
    const bytePane = harness.renderer(preview().type)
    bytePane.render(preview().props)
    const previewRead = harness.calls[4]
    assert.equal(previewRead.command, "sample_bytes")
    assert.equal(previewRead.input.sessionId, pane.props.sessionId)
    assert.equal(previewRead.input.offset, 0x220)
    assert.equal(previewRead.input.count, 1)
    previewRead.resolve([0xc0])
    await flush()
    assert.match(renderedText(bytePane.render(preview().props)), /00000220  c0/)
    bytePane.unmount()

    find(showMetadata(), "button", p => p.children === "Open in assembly").props.onClick()
    assert.equal(meta().props.active, false)
    const linked = harness.calls[5]
    assert.equal(linked.command, "arm64_at")
    assert.equal(linked.input.sessionId, pane.props.sessionId)
    const exportAddress = `0x${(loaded.pe.image_base + 0x1020).toString(16)}`
    assert.equal(linked.input.address, exportAddress)
    assert.equal(find(rendered(), "input", p => p.id === "arm64-address").props.value, exportAddress)
    linked.resolve({ entry: exportAddress, rows: [], block_count: 0, warnings: [] })
    await flush()
    metadataButton().props.onClick()
    assert.match(renderedText(showMetadata()), /FixtureEntry/)
    assert.equal(harness.calls.length, 6)
    metadataPane.unmount()
    view.unmount()
    harness.app.unmount()
})

test("PDB Types binds the picked PDB to the sample and selected function", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const props = { disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 4 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one", selectionEpoch: 0,
        metadataImageBase: entry - 0x1000, canShowPdbTypes: true }
    const tab = tree => find(tree, "button", p => p.children === "PDB Types")
    tab(center.render(props)).props.onClick()
    const component = find(center.render(props), "PdbTypes")
    const types = harness.renderer(component.type)
    const show = input => types.render(find(center.render(input ?? props), "PdbTypes").props)
    const choose = tree => find(tree, "button", p => p.children === "Open full PDB…")
    choose(show()).props.onClick()
    assert.equal(harness.dialogs[0].kind, "pdb")
    harness.dialogs[0].resolve("C:/fixtures/sample.pdb")
    await flush()
    show()
    const command = harness.calls[0]
    assert.equal(command.command, "pdb_types_at")
    assert.equal(command.input.path, "sample.dll")
    assert.equal(command.input.sessionId, "one")
    assert.equal(command.input.addr, entry)
    assert.equal(command.input.pdbPath, "C:/fixtures/sample.pdb")
    assert.equal(command.input.pdbSha256, undefined)
    command.resolve({ pdb_sha256: "ab".repeat(32), types: {
        identity: { name: "sample.pdb", guid: "fixture", age: 1 },
        procedure_name: "update_record", procedure_rva: 0x1000, procedure_size: 12, procedure_type: 0x1007, procedure_id: 0x100a, warnings: [],
        source_lines: { skipped: 0, truncated: false, locations: [
            { path: "C:/fixtures/record.cpp", line_start: 29, line_end: 29, column_start: 8, rva: 0x1004,
                file_offset: 0x404, statement: true },
            { path: "C:/fixtures/record.cpp", line_start: 30, line_end: 30, rva: 0x1005,
                file_offset: 0x405, statement: true },
        ], inline_sites: [
            { symbol_index: 0x30, inlinee_id: 0x1000, name: "inline_outer", locations: [
                { path: "C:/fixtures/helpers.h", line_start: 12, line_end: 12, rva: 0x1000, end_rva: 0x1008,
                    file_offset: 0x400, statement: true },
            ] },
            { symbol_index: 0x60, inlinee_id: 0x1001, name: "inline_leaf", parent_site: 0x30, locations: [
                { path: "C:/fixtures/helpers.h", line_start: 3, line_end: 3, rva: 0x1004, end_rva: 0x1008,
                    file_offset: 0x404, statement: true },
            ] },
        ] },
        enumerations: [{ name: "wide_flags", type_index: 0x1020, underlying_type_index: 0x77, byte_size: 8, signed: false,
            declared_count: 65, status: "truncated", enumerators: [
                { name: "edge", value: "9007199254740993" },
                { name: "all", value: "18446744073709551615" },
            ] }],
        arguments: [{ position: 0, abi_position: 1, by_pointer: true, declared_type_index: 0x1005, type_index: 0x1006, name: "record",
            kind: "struct", byte_size: "72", complete: true, omitted_fields: 0,
            base_classes: [
                { name: "logging_base", type_index: 0x100c, offset: "0x18", object_byte_size: "8" },
                { name: "state_base", type_index: 0x100d, offset: "0x20", object_byte_size: "4" },
            ],
            bitfield_storage: [{ offset: "0x14", byte_size: "4", accesses: [{ source: { va: entry + 4 }, kind: "read" }] }],
            fields: [
                { name: "counter", offset: "0x10", type_index: 0x75, byte_size: "4", observed_accesses: [
                    { source: { va: entry + 4 }, kind: "read" }, { source: { va: entry + 5 }, kind: "write" },
                ] },
                { name: "values", offset: "0x0", type_index: 0x1008, byte_size: "16", observed_accesses: [],
                    array: { element_type_index: 0x75, element_byte_size: "4", count: "4", indexed_accesses: [
                        { source: { va: entry }, kind: "read", index: { source: { va: entry }, register: "rdx", stride: 4 } },
                    ] } },
                { name: "enabled", offset: "0x14", type_index: 0x1009, byte_size: "4", observed_accesses: [],
                    bitfield: { storage_type_index: 0x75, bit_offset: 0, bit_size: 1 } },
                { name: "quality", offset: "0x14", type_index: 0x100b, byte_size: "4", observed_accesses: [],
                    bitfield: { storage_type_index: 0x75, bit_offset: 1, bit_size: 3 } },
                { name: "flags", offset: "0x28", type_index: 0x1020, byte_size: "8", observed_accesses: [],
                    enum_type_index: 0x1020 },
                { name: "header", offset: "0x30", type_index: 0x1030, byte_size: "24", observed_accesses: [],
                    embedded: { name: "header_record", type_index: 0x1030, kind: "struct", byte_size: "24",
                        complete: true, omitted_fields: 0, fields: [
                            { name: "blocked", offset: "0x0", type_index: 0x1031, byte_size: "4",
                                observed_accesses: [], embedded_stop: "depth_limit" },
                            { name: "nested_value", offset: "0x4", type_index: 0x75, byte_size: "4",
                                observed_accesses: [{ source: { va: entry + 4 }, kind: "read" }] },
                            { name: "nested_samples", offset: "0x8", type_index: 0x1032, byte_size: "16",
                                observed_accesses: [], array: { element_type_index: 0x75,
                                    element_byte_size: "4", count: "4", indexed_accesses: [
                                        { source: { va: entry }, kind: "read",
                                            index: { source: { va: entry }, register: "rdx", stride: 4 } },
                                    ] } },
                        ] } },
            ] }, { position: 1, abi_position: 2, by_pointer: true, declared_type_index: 0x1010, type_index: 0x1011,
                name: "input", kind: "struct", byte_size: "8", complete: true, omitted_fields: 0, fields: [] }],
    } })
    await flush()
    const loaded = show()
    assert.match(renderedText(loaded), /update_record/)
    assert.match(renderedText(loaded), /TPI\s+0x1007\s+· IPI 0x100a/)
    const receiver = find(loaded, "details", p => renderedText(p.children).includes("This pointer"))
    const explicit = find(loaded, "details", p => renderedText(p.children).includes("Argument 1"))
    assert.match(renderedText(receiver, ""), /This pointer · struct record\*.*ABI slot 1/)
    const bases = find(receiver, "ul", p => p["aria-label"] === "Declared base classes")
    assert.match(renderedText(bases, ""), /Base logging_base at 0x18 · TPI 0x100c · 8-byte complete type/)
    assert.match(renderedText(bases, ""), /Base state_base at 0x20 · TPI 0x100d · 4-byte complete type/)
    assert.equal(find(explicit, "ul", p => p["aria-label"] === "Declared base classes"), null)
    const embedded = find(receiver, "details", p => renderedText(p.children, "").startsWith("header · struct header_record"))
    assert.match(renderedText(embedded, ""), /header · struct header_record · TPI 0x1030.*Relative offset/)
    assert.match(renderedText(embedded, ""), /Embedded type depth limit reached.*0x4nested_value/)
    find(embedded, "button", p => renderedText(p.children, "") === `Read 0x${(entry + 4).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    assert.match(renderedText(embedded, ""), /0x8nested_samples\[4\].*4 per element/)
    find(embedded, "button", p => renderedText(p.children, "") === `Indexed read 0x${entry.toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    assert.match(renderedText(receiver, ""), /flagsenum wide_flags/)
    const enumNode = find(loaded, "PdbEnumeration")
    const enumPane = harness.renderer(enumNode.type)
    const collapsedEnum = enumPane.render(enumNode.props)
    assert.match(renderedText(collapsedEnum, ""), /wide_flags · unsigned 64-bit · TPI 0x1020/)
    assert.doesNotMatch(renderedText(collapsedEnum, ""), /18446744073709551615/)
    collapsedEnum.props.onToggle({ currentTarget: { open: true } })
    const expandedEnum = renderedText(enumPane.render(enumNode.props), "")
    assert.match(expandedEnum, /Showing 2 of 65 declared values/)
    assert.match(expandedEnum, /edge9007199254740993all18446744073709551615/)
    enumPane.unmount()
    assert.match(renderedText(explicit, ""), /Argument 1 · struct input\*.*ABI slot 2/)
    const sourceLines = find(loaded, "PdbSourceLines")
    const sourcePane = harness.renderer(sourceLines.type)
    const sourceView = sourcePane.render(sourceLines.props)
    assert.match(renderedText(sourceView), /record\.cpp:29:8/)
    assert.match(renderedText(sourceView), /0x1005.*0x405/)
    assert.equal(find(sourceView, "button", p => p["aria-label"] === "Source line 30, open assembly at RVA 0x1005"), null)
    find(sourceView, "button", p => p["aria-label"] === "Source line 29, open assembly at RVA 0x1004").props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    const inlines = find(sourceView, "details", p => renderedText(p.children).includes("Inline sites"))
    assert.match(renderedText(inlines, ""), /inline_outer → inline_leaf.*helpers\.h:3.*0x1004–0x1008/)
    find(inlines, "button", p => p["aria-label"] === "Source line 12, open assembly at RVA 0x1000").props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    sourcePane.unmount()
    assert.match(renderedText(loaded), /counter/)
    const decoded = renderedText(find(loaded, "td", p => renderedText(p.children).includes("Read")))
    assert.match(decoded, /Read/)
    const link = find(loaded, "button", p => renderedText(p.children, "") === `Read 0x${(entry + 4).toString(16)}`)
    assert.ok(link)
    assert.equal(find(loaded, "button", p => renderedText(p.children).includes("Write")), null)
    link.props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    assert.match(renderedText(loaded, ""), /values\[4\].*4 per element/)
    find(loaded, "button", p => renderedText(p.children, "") === `Indexed read 0x${entry.toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    assert.match(renderedText(loaded, ""), /enabledBit 0.*qualityBits 1–3.*Bitfield storage at 0x14/)
    find(loaded, "button", p => renderedText(p.children, "") === `Storage read 0x${(entry + 4).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    const next = { ...props, selectedFn: entry + 0x10, selectionEpoch: 1, disasm: view() }
    tab(center.render(next)).props.onClick()
    assert.doesNotMatch(renderedText(show(next)), /update_record/)
    assert.equal(harness.calls[1].input.addr, next.selectedFn)
    assert.equal(harness.calls[1].input.pdbSha256, "ab".repeat(32))
    harness.calls[1].reject("The selected PDB's SHA-256 changed.")
    await flush()
    assert.match(renderedText(find(show(next), "p", p => p.role === "alert")), /SHA-256 changed/)
    types.unmount()
    center.unmount()
})

test("hash loop evidence preserves 64-bit constants and links decoded instructions", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = {
        disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 4 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one",
        selectionEpoch: 0, metadataImageBase: entry - 0x1000, nativeWin64: true,
    }
    const showCode = () => decompiler.render(find(center.render(props), "DecompilePane").props)
    showCode()
    await flush()
    harness.calls.find(call => call.command === "decompile_at").resolve({
        name: "f", source: "uint64_t f(void) {\nreturn 0;\n}", warnings: [],
        hash_loops: [{
            algorithm: "fnv1a", width: "w64",
            seed: { value_hex: "0xcbf29ce484222325", va: entry },
            multiplier: { value_hex: "0x100000001b3", va: entry + 6 },
            byte_load_va: entry + 4, mix_va: entry + 5, multiply_va: entry + 6, back_edge_va: entry + 8,
        }],
    })
    await flush()
    const evidence = find(showCode(), "HashLoopEvidence")
    const renderer = harness.renderer(evidence.type)
    const details = renderer.render(evidence.props)
    const text = renderedText(details, "")
    assert.match(text, /FNV-1a · 64 bits/)
    assert.match(text, /0xcbf29ce484222325.*0x100000001b3/)
    assert.equal(find(details, "button", p => p.children === `0x${(entry + 6).toString(16)}`), null)
    find(details, "button", p => p.children === `0x${(entry + 4).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    renderer.unmount()
    decompiler.unmount()
    center.unmount()
})

test("checksum evidence shows the exact polynomial and opens its decoded instruction", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = {
        disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 4 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one",
        selectionEpoch: 0, metadataImageBase: entry - 0x1000, nativeWin64: true,
    }
    const showCode = () => decompiler.render(find(center.render(props), "DecompilePane").props)
    showCode()
    await flush()
    harness.calls.find(call => call.command === "decompile_at").resolve({
        name: "crc", source: "uint32_t crc(void) {\nreturn 0;\n}", warnings: [],
        crc_loops: [{
            kind: "castagnoli", seed: { value_hex: "0xffffffff", va: entry },
            polynomial_hex: "0x82f63b78", polynomial_sites: [entry + 4],
            byte_load_va: entry + 1, byte_mix_va: entry + 2,
            bit_loop: { iterations: { value_hex: "0x8", va: entry + 3 }, back_edge_va: entry + 5 },
            back_edge_va: entry + 6, final_invert_va: entry + 7,
        }],
    })
    await flush()
    const evidence = find(showCode(), "HashLoopEvidence")
    const renderer = harness.renderer(evidence.type)
    const details = renderer.render(evidence.props)
    const text = renderedText(details, "")
    assert.match(text, /Checksum loops.*CRC-32C \(Castagnoli\).*0x82f63b78/)
    assert.match(text, /Eight bit steps per byte/)
    assert.equal(find(details, "button", p => p.children === `0x${(entry + 5).toString(16)}`), null)
    find(details, "button", p => p.children === `0x${(entry + 4).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 4)
    renderer.unmount()
    decompiler.unmount()
    center.unmount()
})

test("MurmurHash3 evidence links the tail selector and finalizer", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = {
        disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 8 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one",
        selectionEpoch: 0, metadataImageBase: entry - 0x1000, nativeWin64: true,
    }
    const showCode = () => decompiler.render(find(center.render(props), "DecompilePane").props)
    showCode()
    await flush()
    harness.calls.find(call => call.command === "decompile_at").resolve({
        name: "hash", source: "uint32_t hash(void) {\nreturn 0;\n}", warnings: [],
        murmur_loops: [{
            seed: { value_hex: "0x0", va: entry },
            constants: [{ value_hex: "0x85ebca6b", va: entry + 10 }],
            block_load_sites: [entry + 1], block_back_edge_va: entry + 4,
            tail_selector_va: entry + 5, tail_load_sites: [entry + 6], finalizer_va: entry + 8,
        }],
    })
    await flush()
    const evidence = find(showCode(), "HashLoopEvidence")
    const renderer = harness.renderer(evidence.type)
    const details = renderer.render(evidence.props)
    const text = renderedText(details, "")
    assert.match(text, /MurmurHash3 x86-32.*Tail selector.*finalizer.*0x85ebca6b/)
    assert.equal(find(details, "button", p => p.children === `0x${(entry + 5).toString(16)}`), null)
    find(details, "button", p => p.children === `0x${(entry + 8).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 8)
    renderer.unmount()
    decompiler.unmount()
    center.unmount()
})

test("memory loop evidence keeps read-write order and opens the store", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = {
        disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 4 }, { address: entry + 8 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one",
        selectionEpoch: 0, metadataImageBase: entry - 0x1000, nativeWin64: true,
    }
    const showCode = () => decompiler.render(find(center.render(props), "DecompilePane").props)
    showCode()
    await flush()
    harness.calls.find(call => call.command === "decompile_at").resolve({
        name: "copy", source: "uint64_t copy(void) {\nreturn 0;\n}", warnings: [],
        memory_loops: [{
            kind: "forward_byte_copy", guard_va: entry, back_edge_va: entry + 12,
            entry_accesses: [], iteration_accesses: [
                { kind: "read", va: entry + 4 }, { kind: "write", va: entry + 8 },
            ],
        }],
    })
    await flush()
    const evidence = find(showCode(), "MemoryLoopEvidence")
    const renderer = harness.renderer(evidence.type)
    const details = renderer.render(evidence.props)
    assert.match(renderedText(details, ""), /Forward byte copy.*Read at .* → Write at/)
    assert.equal(find(details, "button", p => p.children === `0x${(entry + 12).toString(16)}`), null)
    find(details, "button", p => p.children === `0x${(entry + 8).toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry + 8)
    renderer.unmount()
    decompiler.unmount()
    center.unmount()
})

test("decompilation uses only the verified PDB for its current sample", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = { disasm: { ...view(), instructions: [{ address: entry }, { address: entry + 4 }] },
        selectedFn: entry, loadedPath: "sample.dll", sessionId: "one",
        selectionEpoch: 0, metadataImageBase: entry - 0x1000, canShowPdbTypes: true, nativeWin64: true }
    const centerTree = (input = props) => center.render(input)
    const tab = () => find(centerTree(), "button", p => p.children === "PDB Types")
    tab().props.onClick()
    const instantiated = find(centerTree(), "PdbTypes")
    const types = harness.renderer(instantiated.type)
    const showTypes = () => types.render(find(centerTree(), "PdbTypes").props)
    const showCode = (input = props) => decompiler.render(find(centerTree(input), "DecompilePane").props)
    const pick = async path => {
        find(showTypes(), "button", p => p.children === "Open full PDB…").props.onClick()
        harness.dialogs.at(-1).resolve(path)
        await flush()
        showTypes()
        return harness.calls.filter(call => call.command === "pdb_types_at").at(-1)
    }
    const codeCalls = () => harness.calls.filter(call => call.command === "decompile_at")
    const answer = (source, warnings = []) => ({ name: "f", source, warnings })
    const report = hash => ({ pdb_sha256: hash, types: {
        identity: { name: "sample.pdb", guid: "fixture", age: 1 },
        procedure_name: "update", procedure_rva: 0x1000, procedure_size: 8, procedure_type: 0x1001,
        arguments: [], warnings: [],
    } })

    const first = await pick("C:/fixtures/sample.pdb")
    showCode()
    assert.equal(find(centerTree(), "DecompilePane").props.pdb, undefined)
    first.resolve(report("ab".repeat(32)))
    await flush()
    const generic = codeCalls()[0]
    assert.equal(generic.input.pdb, undefined)
    showTypes()
    showCode()
    generic.resolve(answer("void f(void) { /* stale response */\nreturn;\n}"))
    await flush()
    const selected = codeCalls().at(-1)
    assert.equal(selected.input.pdb.path, "C:/fixtures/sample.pdb")
    assert.equal(selected.input.pdb.sha256, "ab".repeat(32))
    assert.equal(selected.input.sessionId, props.sessionId)
    selected.resolve({
        ...answer("void f(void) { /* PDB receiver */\nreturn;\n}"),
        virtual_calls: [{ call: { va: entry + 4 }, vptr_load: { va: entry }, slot_load: { va: entry + 4 },
            declaring_type: "mask_base", method: "apply", receiver_argument: 1, object_offset: 16,
            nullable_base_cast: { va: entry + 2 },
            slot_index: 0, declared_table_rva: 0x2050, declared_target_rva: 0x1160 }],
    })
    await flush()
    const pane = showCode()
    assert.match(renderedText(pane), /PDB receiver/)
    assert.doesNotMatch(renderedText(pane), /stale response/)
    const evidence = find(pane, "CppVtableEvidence")
    const evidenceRenderer = harness.renderer(evidence.type)
    const detail = evidenceRenderer.render(evidence.props)
    assert.match(renderedText(detail, ""), /mask_base::apply.*arg1 \+ 0x10.*declared target RVA 0x1160/)
    assert.match(renderedText(detail, ""), /Null-preserving base cast at/)
    find(detail, "button", p => p.children === `0x${(entry + 4).toString(16)}`).props.onClick()
    assert.equal(find(centerTree(), "Disasm").props.focus.address, entry + 4)
    evidenceRenderer.unmount()

    tab().props.onClick()
    find(showTypes(), "button", p => p.children === "Remove PDB").props.onClick()
    showTypes()
    showCode()
    await flush()
    const cleared = codeCalls().at(-1)
    assert.equal(cleared.input.sessionId, "one")
    assert.equal(cleared.input.pdb, undefined)
    cleared.resolve({
        ...answer("void f(void) {\nreturn;\n}"),
        resolved_virtual_calls: [{
            call: { va: entry + 4 }, vptr_load: { va: entry + 2 }, slot_load: { va: entry + 4 },
            vptr_store: { va: entry + 1 }, address_load: { va: entry },
            slot_index: 1, table_rva: 0x2050, target_rva: 0x1150,
        }],
    })
    await flush()
    const resolved = find(showCode(), "CppVtableEvidence")
    const resolvedPane = harness.renderer(resolved.type)
    assert.match(renderedText(resolvedPane.render(resolved.props), ""), /slot 1 · resolved target RVA 0x1150/)
    resolvedPane.unmount()

    const replacement = await pick("C:/fixtures/wrong.pdb")
    showCode()
    assert.equal(find(centerTree(), "DecompilePane").props.pdb, undefined)
    replacement.reject("PDB GUID or linker age differs")
    await flush()
    assert.equal(codeCalls().at(-1).input.pdb, undefined)
    codeCalls().at(-1).resolve(answer("void f(void) {\nreturn;\n}"))
    await flush()
    assert.match(renderedText(showTypes()), /PDB GUID or linker age differs/)

    const second = await pick("C:/fixtures/sample.pdb")
    second.resolve(report("cd".repeat(32)))
    await flush()
    showTypes()
    showCode()
    await flush()
    const repinned = codeCalls().at(-1)
    assert.equal(repinned.input.pdb.sha256, "cd".repeat(32))
    repinned.resolve(answer("void f(void) { /* second pin */\nreturn;\n}"))
    await flush()

    const other = { ...props, loadedPath: "other.dll", sessionId: "two", selectionEpoch: 1 }
    showCode(other)
    await flush()
    assert.equal(codeCalls().at(-1).input.sessionId, "two")
    assert.equal(codeCalls().at(-1).input.pdb, undefined)
    codeCalls().at(-1).resolve(answer("void f(void) {\nreturn;\n}"))
    await flush()

    decompiler.unmount()
    types.unmount()
    center.unmount()
})

test("saved-project comparison pairs moved functions and keeps the two snapshots independent", async () => {
    const harness = fixture()
    const render = () => harness.app.render()
    const file = () => find(render(), "TitleBar").props
    const left = metadata("old.exe")
    const right = { ...metadata("new.exe"), sample_sha256: "b".repeat(64) }
    const target = entry + 0x100
    const unnamed = entry + 0x10
    const sampleView = { ...view(), function_entries: [entry, unnamed], instructions: [] }
    file().onPickRecent("old.aletheia")
    harness.calls[0].resolve({ analysis: left, function_names: [{ rva: 0x1000, name: "saved_name" }] })
    await flush()
    harness.calls[1].resolve(sampleView)
    await flush()
    find(render(), "Workbench").props.onRename(entry, "unsaved_name")
    const comparing = file().onCompareProjects()
    assert.equal(harness.dialogs[0].kind, "project")
    harness.dialogs[0].resolve("new.aletheia")
    await flush()
    assert.equal(harness.calls[2].command, "open_project")
    assert.equal(harness.calls[2].input.comparisonBaseSessionId, "session:old.exe")
    harness.calls[2].resolve({ analysis: right, function_names: [{ rva: 0x1100, name: "saved_name" }, { rva: 0x1200, name: "from_comparison" }] })
    await flush()
    assert.equal(harness.calls[3].input.sessionId, "session:old.exe")
    assert.equal(harness.calls[3].command, "pe_metadata_at")
    const exportsAt = rva => ({ warnings: [], exports: { entries: [{ kind: "code", target_rva: rva, target: { rva },
        names: [{ text: "Probe" }] }] } })
    harness.calls[3].resolve(exportsAt(0x1000))
    await flush()
    assert.equal(harness.calls[4].input.sessionId, "session:new.exe")
    harness.calls[4].resolve(exportsAt(0x1100))
    await comparing

    const project = () => find(render(), "ProjectComparison")
    const panel = harness.renderer(project().type)
    const show = () => panel.render(project().props)
    assert.match(renderedText(show()), /Saved name saved_name/)
    assert.equal(find(render(), "Workbench").props.active, false)
    const pair = find(show(), "button", props => renderedText(props.children).includes("PE export Probe"))
    pair.props.onClick()
    const comparison = () => find(show(), "FunctionComparison")
    const diff = harness.renderer(comparison().type)
    const showDiff = () => diff.render(comparison().props)
    assert.equal(comparison().props.original.address, entry)
    assert.equal(comparison().props.recovered.address, target)
    assert.match(renderedText(showDiff()), /Comparing the selected functions/)
    for (const [index, side, address, value] of [
        [5, "old.exe", entry, 42], [7, "new.exe", target, 43],
    ]) {
        const expectedSession = `session:${side}`
        assert.equal(harness.calls[index].command, "disasm_at")
        assert.equal(harness.calls[index].input.addr, address)
        assert.equal(harness.calls[index].input.sessionId, expectedSession)
        harness.calls[index].resolve({ instructions: [{ address, bytes: value === 42 ? "b82a000000" : "b82b000000", mnemonic: "mov", op_str: `eax,${value}` }] })
        await flush()
        assert.equal(harness.calls[index + 1].command, "decompile_at")
        assert.equal(harness.calls[index + 1].input.sessionId, expectedSession)
        harness.calls[index + 1].resolve({ source: `return ${value};`, warnings: [], source_locations: [{ line: 1, address }] })
        await flush()
    }
    for (const [label, address, bytes, value] of [["Base", entry, "b82a000000", 42], ["Comparison", target, "b82b000000", 43]]) {
        const line = find(showDiff(), "CodeLine", props => props.side === label && props.changed)
        assert.equal(line.props.line.text, `return ${value};`)
        const code = harness.renderer(line.type).render(line.props)
        find(code, "button", props => props["aria-label"] === `${label} line 1, show instruction at 0x${address.toString(16)}`).props.onClick()
        assert.equal(find(showDiff(), "code", props => props["aria-label"] === "Instruction bytes").props.children, bytes)
    }
    find(showDiff(), "button", props => props.children === "Back to function matches").props.onClick()
    diff.unmount()
    find(show(), "button", props => props.children === "Find similar functions").props.onClick()
    assert.match(renderedText(show()), /Indexing unmatched functions/)
    const report = rva => ({ schema_version: 1, skipped: [], omitted_by_limit: 0,
        fingerprints: [{ rva, operations: 2, blocks: 1, edges: 0, ir_sha256: "ir", cfg_sha256: "cfg",
            ir_features: ["a", "b", "c"], cfg_features: ["d"] }] })
    assert.equal(harness.calls[9].command, "function_fingerprints_at")
    assert.equal(harness.calls[9].input.sessionId, "session:old.exe")
    assert.deepEqual(Array.from(harness.calls[9].input.rvas), [0x1010])
    harness.calls[9].resolve(report(0x1010))
    await flush()
    assert.equal(harness.calls[10].input.sessionId, "session:new.exe")
    assert.deepEqual(Array.from(harness.calls[10].input.rvas), [0x1000, 0x1200])
    harness.calls[10].resolve(report(0x1200))
    await flush()
    assert.match(renderedText(show()), /100 % similar/)
    assert.equal(find(render(), "Workbench").props.functionNames.has(unnamed), false)
    find(show(), "button", props => /Apply name\s+from_comparison/.test(renderedText(props.children))).props.onClick()
    assert.equal(find(render(), "Workbench").props.functionNames.get(unnamed), "from_comparison")
    assert.match(renderedText(show()), /Name applied to base/)
    project().props.onClose()
    assert.equal(find(render(), "ProjectComparison"), null)
    assert.equal(file().projectLabel, "Unsaved project changes")
    assert.equal(find(render(), "Workbench").props.analystName, "unsaved_name")
    panel.unmount(); harness.app.unmount()
})

test("function occurrences retain independently indexed projects and verify identity before navigating", async () => {
    const harness = await loadedFixture()
    const render = () => harness.app.render()
    const title = () => find(render(), "TitleBar").props
    const panel = () => find(render(), "ProjectOccurrences")
    const report = rva => ({ schema_version: 1, skipped: [], omitted_by_limit: 0,
        fingerprints: [{ rva, operations: 2, blocks: 1, edges: 0, ir_sha256: "ir", cfg_sha256: "cfg",
            ir_features: ["a", "b"], cfg_features: ["d"] }] })
    title().onFindOccurrences()
    const occurrenceView = harness.renderer(panel().type)
    const show = () => occurrenceView.render(panel().props)
    assert.match(renderedText(show()), /Fingerprinting the selected function/)
    assert.equal(harness.calls[2].input.sessionId, "session:sample.exe")
    assert.deepEqual(Array.from(harness.calls[2].input.rvas), [0x1000])
    harness.calls[2].resolve(report(0x1000))
    await flush()

    for (const [i, name, rva, byte] of [[0, "first", 0x1100, "b"], [1, "second", 0x1200, "c"]]) {
        find(show(), "button", props => props.children === "Add saved project…").props.onClick()
        harness.dialogs[i].resolve(`${name}.aletheia`)
        await flush()
        const opened = harness.calls[3 + i * 2]
        assert.equal(opened.command, "open_project")
        assert.equal(opened.input.comparisonBaseSessionId, "session:sample.exe")
        const source = { ...metadata(`${name}.exe`), sample_sha256: byte.repeat(64) }
        source.pe.entry_rva = rva
        opened.resolve({ analysis: source, function_names: [{ rva, name: `${name}_name` }] })
        await flush()
        const scanned = harness.calls[4 + i * 2]
        assert.equal(scanned.command, "function_fingerprints_at")
        assert.equal(scanned.input.sessionId, `session:${name}.exe`)
        assert.deepEqual(Array.from(scanned.input.rvas), [rva])
        scanned.resolve(report(rva))
        await flush()
    }
    assert.match(renderedText(show()), /first\.aletheia[\s\S]*100 % similar[\s\S]*second\.aletheia[\s\S]*100 % similar/)
    assert.equal(find(render(), "Workbench").props.functionNames.has(entry), false)
    find(show(), "button", props => /Apply name\s+second_name/.test(renderedText(props.children))).props.onClick()
    assert.equal(find(render(), "Workbench").props.functionNames.get(entry), "second_name")
    harness.pressKey({ key: "z", ctrlKey: true })
    assert.equal(find(render(), "Workbench").props.functionNames.has(entry), false)

    panel().props.onClose(); occurrenceView.unmount()
    title().onFindOccurrences()
    const reused = harness.renderer(panel().type)
    let screen = reused.render(panel().props)
    harness.calls[7].resolve(report(0x1000))
    await flush()
    screen = reused.render(panel().props)
    const project = find(screen, "article", props => renderedText(props.children).includes("second.aletheia"))
    find(project, "button", props => props.children === "Open project at function").props.onClick()
    harness.calls[8].resolve({ analysis: metadata("second.exe"), function_names: [] })
    await flush()
    assert.equal(harness.calls.length, 9)
    assert.equal(find(render(), "Workbench").props.selectedFn, entry)
    assert.equal(find(render(), "Workbench").props.analysis.session_id, "session:sample.exe")
    assert.match(JSON.stringify(render()), /now points to different sample bytes/)
    reused.unmount()

    title().onFindOccurrences()
    const verified = harness.renderer(panel().type)
    verified.render(panel().props)
    harness.calls[9].resolve(report(0x1000))
    await flush()
    const firstProject = find(verified.render(panel().props), "article", props => renderedText(props.children).includes("first.aletheia"))
    find(firstProject, "button", props => props.children === "Open project at function").props.onClick()
    const restored = { ...metadata("first.exe"), sample_sha256: "b".repeat(64) }
    harness.calls[10].resolve({ analysis: restored, function_names: [{ rva: 0x1100, name: "first_name" }] })
    await flush()
    assert.equal(harness.calls[11].command, "disasm_at")
    assert.equal(harness.calls[11].input.addr, base + 0x1100)
    harness.calls[11].resolve(view())
    await flush()
    assert.equal(find(render(), "Workbench").props.selectedFn, base + 0x1100)
    assert.equal(find(render(), "Workbench").props.analysis.session_id, "session:first.exe")
    verified.unmount(); harness.app.unmount()
})

test("recovered data previews page only the backed bytes of the pinned artifact", async () => {
    const address = 0x600000001000
    const artifact = {
        ...metadata("evidence.alrec"), pe: { ...metadata("evidence.alrec").pe, ok: false },
        recovered: {
            sha256: "a".repeat(64), payload_file_offset: 0x400, payload_bytes: 146, partial_mappings: true,
            reconstructed_imports: [{ slot_va: address + 0x1000, status: "outside_reported_modules",
                slot_source: [{ file_offset: 0x410, size: 8 }] }],
            manifest: { machine: "x64", entry_va: address, imports: { coverage: "unavailable", entries: [] },
                mappings: [
                    { base_va: address, memory_size: 16, readable: true, executable: true, payload: { offset: 0, byte_len: 16 } },
                    { base_va: address + 0x1000, memory_size: 256, readable: true, writable: true, payload: { offset: 16, byte_len: 130 } },
                    { base_va: address + 0x2000, memory_size: 128, readable: true },
                ] },
        },
    }
    const harness = await loadedFixture(view(), artifact)
    const workbench = find(harness.app.render(), "Workbench")
    const main = harness.renderer(workbench.type)
    const rail = find(main.render(workbench.props), "RightRail")
    const railView = harness.renderer(rail.type)
    const details = find(railView.render(rail.props), "RecoveredInside")
    const panel = harness.renderer(details.type)
    const show = () => panel.render(details.props)
    const previewButton = va => find(show(), "button", props => props["aria-label"] === `View captured bytes at 0x${va.toString(16)}`)
    assert.ok(previewButton(address))
    assert.equal(previewButton(address + 0x2000), null)
    previewButton(address + 0x1000).props.onClick()
    const byteNode = () => find(show(), "BytePreview")
    const bytes = harness.renderer(byteNode().type)
    const byteView = () => bytes.render(byteNode().props)
    byteView()
    const first = harness.calls.at(-1)
    assert.equal(first.command, "sample_bytes")
    assert.deepEqual({ ...first.input }, {
        path: "canonical:evidence.alrec", sessionId: "session:evidence.alrec", offset: 0x410, count: 128,
    })
    first.resolve(Array(128).fill(0x41))
    await flush()
    assert.match(renderedText(byteView()), /00000410  41 41 41 41 41 41 41 41/)
    find(byteView(), "button", props => props.children === "Next bytes").props.onClick()
    byteView()
    const last = harness.calls.at(-1)
    assert.equal(last.input.offset, 0x490)
    assert.equal(last.input.count, 2)
    last.resolve([0x42, 0x43])
    await flush()
    assert.match(renderedText(byteView()), /00000490  42 43/)
    assert.equal(find(byteView(), "button", props => props.children === "Next bytes").props.disabled, true)
    const evidence = find(show(), "RecoveredImportEvidence")
    const importView = harness.renderer(evidence.type)
    find(importView.render(evidence.props), "button", props => props.children === "Slot bytes").props.onClick()
    assert.equal(byteNode().props.preview.evidence.label, "Slot bytes")
    assert.equal(byteNode().props.preview.evidence.span.file_offset, 0x410)
    assert.equal(byteNode().props.preview.evidence.span.size, 8)
    importView.unmount(); bytes.unmount(); panel.unmount(); railView.unmount(); main.unmount(); harness.app.unmount()
})

test("recovered references open individual slot and export evidence spans", async () => {
    const harness = fixture()
    const references = harness.renderer(harness.exported.ReferencesList)
    const source = 0x600000001000, target = source + 0x2000
    const props = {
        references: [{ source, target, kind: "data", detail: { kind: "recovered_import", observation: {
            slot_va: target, status: "exact_export",
            slot_source: [{ file_offset: 0x340, size: 3 }, { file_offset: 0x390, size: 5 }],
            export_entry_source: [{ file_offset: 0x490, size: 4 }],
            export_name_source: [{ file_offset: 0x510, size: 5 }],
        } } }],
        path: "canonical:recovered.alrec", sessionId: "session:recovered.alrec",
        incoming: [], anchor: source, scope: "instruction",
    }
    const show = () => references.render(props)
    const evidence = find(show(), "RecoveredImportEvidence")
    const details = harness.renderer(evidence.type)
    const buttons = details.render(evidence.props)
    const assertPreview = (label, fileOffset, size) => {
        find(buttons, "button", button => button.children === label).props.onClick()
        const preview = find(show(), "BytePreview")
        assert.equal(preview.props.path, props.path)
        assert.equal(preview.props.sessionId, props.sessionId)
        assert.equal(preview.props.preview.evidence.span.file_offset, fileOffset)
        assert.equal(preview.props.preview.evidence.span.size, size)
    }
    assertPreview("Slot bytes (part 1)", 0x340, 3)
    assertPreview("Slot bytes (part 2)", 0x390, 5)
    assertPreview("Export entry bytes", 0x490, 4)
    assertPreview("Export name bytes", 0x510, 5)
    details.unmount(); references.unmount(); harness.app.unmount()
})

test("attached comparison uses the two pinned snapshots and renders side-specific instruction evidence", async () => {
    const harness = await loadedFixture()
    const recoveredAddress = 0x600000001000
    const artifactPath = "capture.alrec"
    const artifact = { ...metadata(artifactPath), pe: { ok: false }, sample_sha256: "b".repeat(64), recovered: {
        sha256: "b".repeat(64), manifest: { entry_va: recoveredAddress },
    } }
    find(harness.app.render(), "ArtifactControls").props.onAttach()
    harness.dialogs[0].resolve(artifactPath)
    await flush()
    assert.equal(harness.calls[2].command, "open_recovered_attachment")
    harness.calls[2].resolve(artifact)
    await flush()
    const node = find(harness.app.render(), "AttachmentView")
    assert.equal(node.props.original.address, entry)
    const attachment = harness.renderer(node.type)
    attachment.render(node.props)
    harness.calls[3].resolve({ ...view(), function_entries: [recoveredAddress] })
    await flush()
    const compare = find(attachment.render(node.props), "button", props => props.children === "Compare with original function")
    const captured = find(attachment.render(node.props), "RecoveredInside")
    assert.equal(captured.props.path, "canonical:capture.alrec")
    assert.equal(captured.props.sessionId, "session:capture.alrec")
    assert.equal(compare.props.disabled, false)
    compare.props.onClick()
    const comparison = find(attachment.render(node.props), "FunctionComparison")
    const panel = harness.renderer(comparison.type)
    panel.render(comparison.props)

    const originalInstruction = { address: entry, bytes: "b801000000", mnemonic: "mov", op_str: "eax,1" }
    const recoveredInstruction = { address: recoveredAddress, bytes: "b802000000", mnemonic: "mov", op_str: "eax,2" }
    function resolveDisasm(index, path, instruction) {
        const call = harness.calls[index]
        assert.equal(call.command, "disasm_at")
        assert.equal(call.input.addr, instruction.address)
        assert.equal(call.input.sessionId, `session:${path}`)
        assert.equal(call.input.functionScope, true)
        call.resolve({ ...view(), instructions: [instruction] })
    }
    function resolveCode(index, path, address, value) {
        const call = harness.calls[index]
        assert.equal(call.command, "decompile_at")
        assert.equal(call.input.addr, address)
        assert.equal(call.input.sessionId, `session:${path}`)
        call.resolve({ source: `void fn(void) {\n    eax = ${value};\n}`, source_locations: [{ line: 2, address }], warnings: [] })
    }
    resolveDisasm(4, "sample.exe", originalInstruction)
    await flush()
    resolveCode(5, "sample.exe", entry, 1)
    await flush()
    resolveDisasm(6, artifactPath, recoveredInstruction)
    await flush()
    resolveCode(7, artifactPath, recoveredAddress, 2)
    await flush()
    let tree = panel.render(comparison.props)
    const line = find(tree, "CodeLine", props => props.side === "Recovered" && props.changed && props.line?.line === 2)
    const lineTree = harness.renderer(line.type).render(line.props)
    find(lineTree, "button").props.onClick()
    tree = panel.render(comparison.props)
    let evidence = renderedText(find(tree, "div", props => props["aria-label"] === "Instruction evidence"))
    assert.match(evidence, /Recovered instruction 0x600000001000 b802000000/)
    const originalLine = find(tree, "CodeLine", props => props.side === "Original" && props.changed && props.line?.line === 2)
    find(harness.renderer(originalLine.type).render(originalLine.props), "button").props.onClick()
    evidence = renderedText(find(panel.render(comparison.props), "div", props => props["aria-label"] === "Instruction evidence"))
    assert.match(evidence, /Original instruction 0x140001000 b801000000/)

    tree = panel.render(comparison.props)
    find(tree, "AddressField", props => props.side === "Original").props.onChange("0x1000")
    tree = panel.render(comparison.props)
    find(tree, "form").props.onSubmit({ preventDefault() {} })
    tree = panel.render(comparison.props)
    assert.equal(find(tree, "div", props => props["aria-label"] === "Instruction evidence"), null)
    assert.equal(harness.calls[8].input.addr, 0x1000)
    harness.calls[8].resolve({ ...view(), instructions: [originalInstruction] })
    await flush()
    assert.match(renderedText(panel.render(comparison.props)), /exact virtual address/)
    assert.equal(harness.calls.length, 9, "an RVA alias must not start a decompilation")
    panel.unmount()
    attachment.unmount()
})

test("actual App ignores superseded metadata and nested disassembly outcomes", async () => {
    const harness = fixture()
    let tree = harness.app.render()
    find(tree, "TitleBar").props.onPickRecent("old.exe")
    tree = harness.app.render()
    find(tree, "TitleBar").props.onPickRecent("new.exe")
    tree = harness.app.render()
    assert.equal(harness.calls.length, 1, "new analysis waits behind old IPC")
    harness.calls[0].resolve(metadata("old.exe"))
    await flush()
    assert.equal(harness.calls[1].input.path, "new.exe")
    harness.calls[1].resolve(metadata("new.exe"))
    await flush()
    assert.equal(harness.calls[2].command, "disasm_at")
    assert.equal(harness.calls[2].input.path, "canonical:new.exe")
    assert.equal(harness.calls[2].input.sessionId, "session:new.exe")
    tree = harness.app.render()
    assert.equal(find(tree, "Workbench").props.busy, true)
    find(tree, "CommandBar").props.setPath("edited.exe")
    harness.calls[2].resolve(view())
    await flush()
    tree = harness.app.render()
    assert.equal(find(tree, "CommandBar").props.path, "edited.exe")
    assert.equal(find(tree, "Workbench"), null)
    assert.ok(find(tree, "Welcome"))
    assert.equal(find(tree, "TitleBar").props.recent.includes("old.exe"), false)
    harness.app.unmount()
})

test("actual App prevents an older file dialog from overriding a newer drop", async () => {
    const harness = fixture()
    let tree = harness.app.render()
    const dialog = find(tree, "TitleBar").props.onOpen()
    harness.drop("dropped.exe")
    tree = harness.app.render()
    harness.dialogs[0].resolve("old-dialog.exe")
    await dialog
    assert.equal(find(tree, "CommandBar").props.path, "dropped.exe")
    assert.equal(harness.calls.length, 1)
    assert.equal(harness.calls[0].input.path, "dropped.exe")
    harness.calls[0].resolve(metadata("dropped.exe"))
    await flush()
    harness.calls[1].resolve(view())
    await flush()
    harness.app.unmount()
})

test("a replacement cancels an active native request even if its start message arrives late", async () => {
    const harness = fixture()
    const pick = path => find(harness.app.render(), "TitleBar").props.onPickRecent(path)
    pick("old.exe")
    pick("new.exe")
    const first = harness.calls[0]
    assert.equal(harness.calls.length, 1, "replacement waits for active IPC")
    first.input.onStarted.onmessage(17)
    first.input.onStarted.onmessage(17)
    assert.equal(harness.calls.length, 2)
    assert.equal(harness.calls[1].command, "cancel_static")
    assert.equal(harness.calls[1].input.requestId, 17)
    harness.calls[1].resolve()
    first.reject("Static analysis was canceled.")
    await flush()
    assert.equal(harness.calls[2].input.path, "new.exe")
    harness.calls[2].resolve(metadata("new.exe"))
    await flush()
    harness.calls[3].resolve(view())
    await flush()
    assert.equal(find(harness.app.render(), "Workbench").props.loadedPath, "canonical:new.exe")
    assert.equal(harness.scheduler.status().active, false)
    harness.app.unmount()
})

test("actual selection lifecycle waits for disassembly and retries same-address decompilation", async () => {
    const harness = await loadedFixture()
    let workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    let pane = find(center.render(centerProps(workbench)), "DecompilePane")
    const firstKey = pane.props.refreshKey
    let decompiler = harness.renderer(harness.exported.DecompilePane)
    decompiler.render(pane.props)
    assert.equal(harness.calls[2].command, "decompile_at")
    assert.equal(harness.calls[2].input.sessionId, "session:sample.exe")
    harness.calls[2].reject(new Error("previous decompile failure"))
    await flush()
    assert.match(decompiler.render(pane.props).props.children, /previous decompile failure/)

    const retry = workbench.props.setSelectedFn(entry)
    workbench = find(harness.app.render(), "Workbench")
    assert.equal(workbench.props.selectedFn, entry)
    assert.equal(workbench.props.functionBusy, true)
    assert.equal(find(center.render(centerProps(workbench)), "DecompilePane"), null)
    decompiler.unmount()
    assert.equal(harness.calls[3].command, "disasm_at")
    harness.calls[3].resolve(view())
    await retry
    workbench = find(harness.app.render(), "Workbench")
    pane = find(center.render(centerProps(workbench)), "DecompilePane")
    assert.ok(pane.props.refreshKey > firstKey)
    decompiler = harness.renderer(harness.exported.DecompilePane)
    decompiler.render(pane.props)
    assert.equal(harness.calls[4].command, "decompile_at")
    harness.calls[4].resolve({ name: "entry", source: "return;", warnings: ["Instruction analysis is partial: InstructionLimit."] })
    await flush()
    assert.match(renderedText(decompiler.render(pane.props)), /Instruction analysis is partial/)
    assert.deepEqual(harness.scheduler.status(), { active: false, queued: [] })
    decompiler.unmount(); center.unmount(); harness.app.unmount()
})

test("actual App saves RVA names and restores them against a hash-checked project", async () => {
    const harness = await loadedFixture()
    let tree = harness.app.render()
    const selected = find(tree, "Workbench")
    selected.props.onRename(entry, "sample_start")
    tree = harness.app.render()
    assert.equal(find(tree, "Workbench").props.functionNames.get(entry), "sample_start")
    assert.equal(find(tree, "TitleBar").props.projectLabel, "Unsaved project changes")
    const save = find(tree, "TitleBar").props.onSaveProject()
    const write = harness.calls[2]
    assert.equal(write.command, "save_project")
    assert.equal(write.input.sessionId, "session:sample.exe")
    assert.equal(JSON.stringify(write.input.functionNames), '[{"rva":4096,"name":"sample_start"}]')
    write.resolve("notes.aletheia")
    await save
    tree = harness.app.render()
    assert.equal(find(tree, "TitleBar").props.projectLabel, "notes.aletheia")
    const refresh = find(tree, "TitleBar").props.onAnalyze()
    assert.equal(harness.calls[3].input.expectedSha256, "a".repeat(64))
    harness.calls[3].reject(new Error("The sample's SHA-256 has changed"))
    await refresh
    tree = harness.app.render()
    assert.equal(find(tree, "Workbench").props.functionNames.get(entry), "sample_start")

    const open = find(tree, "TitleBar").props.onOpenProject()
    harness.dialogs[0].resolve("notes.aletheia")
    await flush()
    assert.equal(harness.calls[4].command, "open_project")
    harness.calls[4].resolve({
        analysis: metadata("sample.exe"), function_names: [{ rva: 0x1010, name: "reopened_name" }],
        call_references: [{ site_rva: 0x1026, context_rva: 0x1020, target_rva: 0x1010 }],
        function_visits: [{ rva: 0x1030, partial: true }],
    })
    await flush()
    harness.calls[5].resolve(view())
    await open
    tree = harness.app.render()
    assert.equal(find(tree, "Workbench").props.functionNames.get(entry + 0x10), "reopened_name")
    const catalog = find(tree, "Workbench").props.functions
    assert.equal(catalog.find(f => f.address === entry + 0x10).references[0].address, entry + 0x26)
    assert.ok(catalog.some(f => f.address === entry + 0x20))
    assert.equal(catalog.find(f => f.address === entry + 0x30).visitPartial, true)
    assert.equal(find(tree, "TitleBar").props.projectLabel, "notes.aletheia")
    harness.app.unmount()
})

test("a failed project replacement preserves edits and can be retried", async () => {
    const harness = await loadedFixture()
    const bar = () => find(harness.app.render(), "TitleBar").props
    const workbench = () => find(harness.app.render(), "Workbench").props

    workbench().onRename(entry, "saved_name")
    let save = bar().onSaveProject()
    harness.calls.at(-1).resolve("notes.aletheia")
    await save

    workbench().onRename(entry, "pending_name")
    save = bar().onSaveProject()
    const interrupted = harness.calls.at(-1)
    assert.equal(interrupted.input.previousDestination, "notes.aletheia")
    interrupted.reject("Could not save project: sharing violation")
    await save
    assert.equal(workbench().functionNames.get(entry), "pending_name")
    assert.equal(bar().projectLabel, "Unsaved project changes")

    save = bar().onSaveProject()
    const retry = harness.calls.at(-1)
    assert.notEqual(retry, interrupted)
    assert.equal(retry.input.previousDestination, "notes.aletheia")
    assert.equal(retry.input.functionNames[0].name, "pending_name")
    retry.resolve("notes.aletheia")
    await save
    assert.equal(bar().projectLabel, "notes.aletheia")
    harness.app.unmount()
})

test("retrying after a static worker exits preserves unsaved notes", async () => {
    const harness = await loadedFixture()
    const bar = () => find(harness.app.render(), "TitleBar").props
    const workbench = () => find(harness.app.render(), "Workbench").props
    workbench().onComment(entry, "unsaved analysis note")

    const failing = bar().onAnalyze()
    harness.calls.at(-1).reject("static analysis worker failed: unexpected end of file")
    await failing
    assert.equal(workbench().functionComment, "unsaved analysis note")
    assert.equal(bar().projectLabel, "Unsaved project changes")

    const retry = bar().onAnalyze()
    const requested = harness.calls.at(-1)
    assert.equal(requested.input.expectedSha256, "a".repeat(64))
    requested.resolve(metadata("sample.exe"))
    await flush()
    assert.equal(harness.calls.at(-1).command, "disasm_at")
    harness.calls.at(-1).resolve(view())
    await retry
    assert.equal(workbench().functionComment, "unsaved analysis note")
    assert.equal(bar().projectLabel, "Unsaved project changes")
    harness.app.unmount()
})

test("opening analysis seeds metadata candidates before visiting their code", async () => {
    const harness = fixture()
    const tree = harness.app.render()
    find(tree, "TitleBar").props.onPickRecent("sample.exe")
    const analysis = metadata("sample.exe")
    analysis.function_catalog = { candidates: [
        { rva: 0x1010, sources: ["tls_callback", "guard_cf"] },
        { rva: 0x1020, sources: ["export"] },
    ], warnings: ["Partial export directory."] }
    harness.calls[0].resolve(analysis)
    await flush()
    harness.calls[1].resolve({ ...view(), instructions: [{ address: entry }], warnings: ["Unresolved edge."] })
    await flush()
    const workbench = find(harness.app.render(), "Workbench").props
    assert.equal(workbench.functions.find(fn => fn.address === entry + 0x10).sources.join(","), "tls_callback,guard_cf")
    assert.equal(workbench.functions.find(fn => fn.address === entry + 0x20).sources[0], "export")
    const save = find(harness.app.render(), "TitleBar").props.onSaveProject()
    assert.equal(JSON.stringify(harness.calls[2].input.functionVisits), '[{"rva":4096,"partial":true}]')
    harness.calls[2].resolve("notes.aletheia")
    await save
    harness.app.unmount()
})

test("clicking an incoming call opens its traversal and focuses the call in both panes", async () => {
    const callee = entry + 0x80, site = entry + 5
    const callerView = { ...view(), function_entries: [entry, callee],
        instructions: [{ address: site, is_call: true, is_direct_near_call: true, target: callee }] }
    const harness = await loadedFixture(callerView)
    let workbench = find(harness.app.render(), "Workbench")
    const select = workbench.props.setSelectedFn(callee)
    assert.equal(harness.calls[2].input.functionScope, true)
    harness.calls[2].resolve({ ...view(), base_rva: 0x1080, function_entries: [callee] })
    await select
    workbench = find(harness.app.render(), "Workbench")
    const callers = harness.renderer(harness.exported.CallersList)
    const list = callers.render({ selected: workbench.props.functions.find(f => f.address === callee),
        functionNames: workbench.props.functionNames, query: "", onSelect: workbench.props.setSelectedFn })
    const callButton = find(list, "button", props => props.title?.startsWith("Open call"))
    assert.ok(callButton)
    const jump = callButton.props.onClick()
    assert.equal(harness.calls[3].input.addr, entry)
    harness.calls[3].resolve(callerView)
    await jump
    workbench = find(harness.app.render(), "Workbench")
    assert.equal(workbench.props.focusedCallSite, site)
    const center = harness.renderer(harness.exported.Center)
    const centerTree = center.render(centerProps(workbench))
    assert.equal(find(centerTree, "Disasm").props.focus.address, site)
    const pane = find(centerTree, "DecompilePane")
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    decompiler.render(pane.props)
    harness.calls[4].resolve({ name: "caller", source: "void caller(void) {\n    call(callee);\n}\n", warnings: [],
        source_locations: [{ line: 2, address: site }] })
    await flush()
    assert.match(renderedText(find(decompiler.render(pane.props), "span", p => p["data-focused-address"])), /call\(callee\)/)

    const save = find(harness.app.render(), "TitleBar").props.onSaveProject()
    assert.equal(JSON.stringify(harness.calls[5].input.callReferences), '[{"site_rva":4101,"target_rva":4224,"context_rva":4096}]')
    harness.calls[5].resolve("notes.aletheia")
    await save
    callers.unmount(); decompiler.unmount(); center.unmount(); harness.app.unmount()
})

test("outgoing references and blocks share the instruction selection across code views", () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const block = entry + 4
    const outside = entry + 0x80
    const disasm = { ...view(), instructions: [{ address: entry }, { address: block }],
        blocks: [{ start: entry, instructions: [entry], succs: [block] }, { start: block, instructions: [block], succs: [] }],
        references: [
            { source: entry, target: outside, kind: "call", code_target: true },
            { source: entry, target: block, kind: "jump", code_target: true,
                detail: { kind: "switch_case", index: 0, entry_rva: 0x2000, bytes: [4, 16, 0, 0] } },
            { source: entry, target: block, kind: "jump", code_target: true,
                detail: { kind: "switch_case", index: 1, entry_rva: 0x2004, bytes: [4, 16, 0, 0],
                    remap: { slot: 1, entry_rva: 0x2031, bytes: [1] } } },
            { source: block, target: entry + 0x400, kind: "data", code_target: false,
                detail: { kind: "import", library: "demo.dll", symbol: "Read" } },
            { source: block, target: entry + 0x440, kind: "data", code_target: false,
                detail: { kind: "string", encoding: "ASCII", text: "read me" } },
        ],
    }
    let followed
    const props = { disasm, loadedPath: "sample.exe", selectedFn: entry, selectionEpoch: 0,
        setSelectedFn: (...values) => { followed = values } }
    const render = () => center.render(props)
    const tab = label => find(render(), "button", p => p.children === label)
    tab("references").props.onClick()
    const list = harness.renderer(harness.exported.ReferencesList)
    const refs = () => list.render(find(render(), "ReferencesList").props)
    assert.doesNotMatch(renderedText(refs()), /demo\.dll!Read|read me/)
    find(refs(), "button", p => p.children === "function").props.onClick()
    assert.match(renderedText(refs()), /demo\.dll!Read/)
    assert.match(renderedText(refs()), /read me/)
    assert.match(renderedText(refs()), /Case 0.*Entry RVA\s+0x2000.*04 10 00 00/)
    assert.match(renderedText(refs()), /Case 1.*Selector RVA\s+0x2031.*01\s+→ slot\s+1.*Entry RVA\s+0x2004.*04 10 00 00/)
    find(refs(), "summary", p => renderedText(p.children).includes("demo.dll")).props.onClick()
    assert.equal(find(render(), "DecompilePane").props.focusedAddress, block)
    find(refs(), "button", p => p["aria-label"]?.startsWith("Follow call")).props.onClick()
    assert.deepEqual(followed, [outside, outside])
    assert.equal(find(render(), "DecompilePane").props.addressView, "references")
    find(render(), "DecompilePane").props.onAssembly(block)
    assert.equal(find(render(), "ReferencesList").props.scope, "instruction")
    assert.equal(find(render(), "ReferencesList").props.anchor, block)
    assert.match(renderedText(refs()), /demo\.dll!Read.*read me/)
    assert.doesNotMatch(renderedText(refs()), /Case 0|Case 1/)
    const incoming = find(refs(), "button", p => p["aria-label"] === `Show incoming jump at 0x${entry.toString(16)}`)
    assert.ok(incoming)
    incoming.props.onClick()
    assert.equal(find(render(), "Disasm").props.focus.address, entry)
    tab("references").props.onClick()
    find(refs(), "button", p => p["aria-label"]?.startsWith("Follow jump")).props.onClick()
    assert.equal(find(render(), "Disasm").props.focus.address, block)
    tab("blocks").props.onClick()
    const blocks = harness.renderer(harness.exported.BlocksList)
    const blockView = () => blocks.render(find(render(), "BlocksList").props)
    assert.equal(find(render(), "BlocksList").props.selected, block)
    find(blockView(), "button", p => p["aria-label"] === `Select block at 0x${entry.toString(16)}`).props.onClick()
    assert.equal(find(render(), "DecompilePane").props.focusedAddress, entry)
    tab("assembly").props.onClick()
    assert.equal(find(render(), "Disasm").props.focus.address, entry)
    assert.equal(find(render(), "Disasm").props.selectedBlock, entry)
    list.unmount(); blocks.unmount(); center.unmount(); harness.app.unmount()
})

test("instruction references follow a previously visited source inside its correct traversal", async () => {
    const target = entry + 0x80, insideTarget = target + 4, source = entry + 5
    const earlier = { ...view(), function_entries: [entry, target], instructions: [{ address: entry }, { address: source }],
        references: [{ source, target: insideTarget, kind: "jump", code_target: true }] }
    const harness = await loadedFixture(earlier)
    const workbench = () => find(harness.app.render(), "Workbench")
    const callee = { ...view(), base_rva: 0x1080, entry_va: target, function_entries: [target],
        instructions: [{ address: target }, { address: insideTarget }] }
    const select = workbench().props.setSelectedFn(target)
    harness.calls[2].resolve(callee)
    await select
    const ws = harness.renderer(harness.exported.Workbench)
    const center = harness.renderer(harness.exported.Center)
    const render = () => center.render(find(ws.render(workbench().props), "Center").props)
    find(render(), "button", p => p.children === "references").props.onClick()
    assert.equal(find(render(), "ReferencesList").props.incoming.length, 0)
    find(render(), "DecompilePane").props.onAssembly(insideTarget)
    const references = find(render(), "ReferencesList").props
    assert.equal(references.incoming.length, 1)
    const incoming = references.incoming[0]
    assert.equal(incoming.source, source)
    assert.equal(incoming.context, entry)
    references.onIncoming(incoming)
    assert.equal(harness.calls[3].input.addr, entry)
    harness.calls[3].resolve(earlier)
    await flush()
    assert.equal(find(render(), "Disasm").props.focus.address, source)

    find(harness.app.render(), "TitleBar").props.onPickRecent("other.exe")
    harness.calls[4].resolve(metadata("other.exe"))
    await flush()
    harness.calls[5].resolve(view())
    await flush()
    assert.equal(workbench().props.referenceVisits.length, 0)
    center.unmount(); ws.unmount(); harness.app.unmount()
})

test("annotation history returns to the clean state and a saved comment reopens", async () => {
    const harness = await loadedFixture()
    const render = () => harness.app.render()
    const bar = () => find(render(), "TitleBar").props
    const workbench = () => find(render(), "Workbench").props
    const comment = "Initialize state\n  then call worker"
    const signature = { return_type: "int32_t", parameters: [{ ty: "void*", name: "context" }] }
    workbench().onRename(entry, "setup")
    workbench().onComment(entry, comment)
    assert.equal(workbench().functionComment, comment)
    bar().onUndo()
    assert.equal(workbench().functionComment, undefined)
    assert.equal(workbench().functionNames.get(entry), "setup")
    bar().onUndo()
    assert.equal(bar().projectLabel, undefined)
    bar().onRedo()
    bar().onRedo()
    workbench().onSignature(entry, signature)
    assert.equal(workbench().functionSignature.return_type, "int32_t")
    bar().onUndo()
    assert.equal(workbench().functionSignature, undefined)
    bar().onRedo()
    const save = bar().onSaveProject()
    assert.equal(JSON.stringify(harness.calls[2].input.functionComments), JSON.stringify([{ rva: 0x1000, text: comment }]))
    assert.equal(JSON.stringify(harness.calls[2].input.functionSignatures), JSON.stringify([{ rva: 0x1000, ...signature }]))
    harness.calls[2].resolve("notes.aletheia")
    await save
    assert.equal(bar().projectLabel, "notes.aletheia")
    workbench().onComment(entry, "")
    assert.equal(workbench().functionComment, undefined)
    assert.equal(bar().projectLabel, "Unsaved project changes")
    bar().onUndo()
    assert.equal(bar().projectLabel, "notes.aletheia")
    assert.equal(workbench().functionComment, comment)

    const open = bar().onOpenProject()
    harness.dialogs[0].resolve("notes.aletheia")
    await flush()
    harness.calls[3].resolve({
        analysis: metadata("sample.exe"), function_names: [], function_comments: [{ rva: 0x1000, text: comment }],
        function_signatures: [{ rva: 0x1000, ...signature }],
    })
    await flush()
    harness.calls[4].resolve(view())
    await open
    assert.equal(workbench().functionComment, comment)
    assert.equal(workbench().functionSignature.parameters[0].name, "context")
    assert.equal(bar().onUndo, undefined)
    assert.equal(bar().onRedo, undefined)
    harness.app.unmount()
})

test("relinking the active project pins the hash and saves the new path with existing edits", async () => {
    const harness = await loadedFixture()
    const render = () => harness.app.render()
    const bar = () => find(render(), "TitleBar").props
    const workbench = () => find(render(), "Workbench").props
    const firstSave = bar().onSaveProject()
    harness.calls[2].resolve("notes.aletheia")
    await firstSave
    workbench().onComment(entry, "keep this edit")
    const wrong = bar().onRelinkSample()
    harness.dialogs[0].resolve("wrong.exe")
    await flush()
    assert.equal(harness.calls[3].command, "analyze")
    assert.equal(harness.calls[3].input.expectedSha256, "a".repeat(64))
    harness.calls[3].reject("The sample's SHA-256 has changed.")
    await wrong
    assert.equal(workbench().loadedPath, "canonical:sample.exe")
    assert.equal(workbench().functionComment, "keep this edit")
    const right = bar().onRelinkSample()
    harness.dialogs[1].resolve("moved.exe")
    await flush()
    assert.equal(harness.calls[4].input.path, "moved.exe")
    harness.calls[4].resolve(metadata("moved.exe"))
    await flush()
    harness.calls[5].resolve(view())
    await right
    assert.equal(workbench().loadedPath, "canonical:moved.exe")
    assert.equal(workbench().functionComment, "keep this edit")
    bar().onUndo()
    assert.equal(workbench().functionComment, undefined)
    assert.equal(bar().projectLabel, "Unsaved project changes")
    const save = bar().onSaveProject()
    assert.equal(harness.calls[6].input.path, "canonical:moved.exe")
    assert.equal(harness.calls[6].input.previousDestination, "notes.aletheia")
    harness.calls[6].resolve("notes.aletheia")
    await save
    assert.equal(bar().projectLabel, "notes.aletheia")
    harness.app.unmount()
})

test("opening a project with a moved sample sends both choices and marks the path dirty", async () => {
    const harness = fixture()
    const bar = () => find(harness.app.render(), "TitleBar").props
    const open = bar().onOpenProjectWithSample()
    harness.dialogs[0].resolve("notes.aletheia")
    await flush()
    harness.dialogs[1].resolve("moved.exe")
    await flush()
    assert.equal(harness.calls[0].command, "open_project")
    assert.equal(harness.calls[0].input.path, "notes.aletheia")
    assert.equal(harness.calls[0].input.sampleOverride, "moved.exe")
    harness.calls[0].resolve({ analysis: metadata("moved.exe"), function_names: [],
        saved_sample_path: "canonical:old.exe" })
    await flush()
    harness.calls[1].resolve(view())
    await open
    assert.equal(bar().projectLabel, "Unsaved project changes")
    harness.app.unmount()
})

test("pseudocode links focus matching assembly and do not survive a different view", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const props = { disasm: { ...view(), instructions: [{ address: entry }] }, selectedFn: entry, functionName: "sample_start",
        loadedPath: "sample.exe", sessionId: "one", selectionEpoch: 0 }
    const pane = find(center.render(props), "DecompilePane")
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    decompiler.render(pane.props)
    harness.calls[0].resolve({ name: "f", source: "void f(void) {\nreturn;\ngoto external;\n}\n", warnings: [],
        source_locations: [{ line: 2, address: entry }, { line: 3, address: entry + 1 }] })
    await flush()
    const output = decompiler.render(pane.props)
    const link = find(output, "button", p => p["aria-label"] === `Show assembly at 0x${entry.toString(16)}`)
    assert.ok(link)
    assert.match(renderedText(output), /void sample_start\(void\)/)
    const annotated = decompiler.render({ ...pane.props, functionSignature: {
        return_type: "int32_t", parameters: [{ ty: "void*", name: "buffer" }],
    } })
    assert.match(renderedText(annotated), /int32_t sample_start\(void\* buffer\)/)
    assert.equal(link.props.children, 2)
    assert.equal(find(output, "button", p => p.children === 3), null)
    link.props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    assert.equal(find(center.render({ ...props, disasm: view() }), "Disasm").props.focus, null)
    decompiler.unmount(); center.unmount()
})

test("backend pseudocode stays with its selected function and links decoded assembly only", async () => {
    const harness = fixture()
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const base = entry - 0x1000
    const props = { disasm: { ...view(), instructions: [{ address: entry }] }, selectedFn: entry, functionName: "analyst_name",
        loadedPath: "sample.exe", sessionId: "one", selectionEpoch: 0, metadataImageBase: base, canImportBackend: true }
    const pane = (input = props) => find(center.render(input), "Pane", p => p.title === "Decompile")
    const show = () => decompiler.render(find(pane(), "DecompilePane").props)
    const toggle = label => find(pane().props.right, "button", p => p.children === label)
    const importButton = () => find(pane().props.right, "button", p => p["aria-label"] === "Import backend pseudocode")
    const report = { backend: "ghidra", backend_version: "12.1.2", name: "Alpha",
        source: "int Alpha(void) {\nreturn 42;\n}", warnings: [],
        source_locations: [{ line: 1, rva: 0x1001 }, { line: 2, rva: 0x1000 }] }
    show()
    harness.calls[0].resolve({ name: "f", source: "void f(void) {\nreturn;\n}", warnings: [] })
    await flush()
    assert.match(renderedText(show()), /void analyst_name\(void\)/)
    importButton().props.onClick()
    assert.equal(harness.dialogs[0].kind, "backend_decompilation")
    harness.dialogs[0].resolve("C:/reports/base.json")
    await flush()
    const request = harness.calls[1]
    assert.equal(request.command, "backend_decompilation_at")
    assert.equal(request.input.path, props.loadedPath)
    assert.equal(request.input.sessionId, props.sessionId)
    assert.equal(request.input.addr, entry)
    assert.equal(request.input.reportPath, "C:/reports/base.json")
    request.resolve(report)
    await flush()
    const output = show()
    assert.match(renderedText(output), /ghidra\s+12\.1\.2\s+·\s+base\.json/)
    assert.match(renderedText(output), /int Alpha\(void\)/)
    const link = find(output, "button", p => p["aria-label"] === `Show assembly at 0x${entry.toString(16)}`)
    assert.equal(link.props.children, 2)
    assert.equal(find(output, "button", p => p.children === 1), null)
    link.props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    toggle("Show native").props.onClick()
    assert.match(renderedText(show()), /void analyst_name\(void\)/)
    toggle("Show backend").props.onClick()
    importButton().props.onClick()
    harness.dialogs[1].resolve("changed.json")
    await flush()
    harness.calls[2].reject(new Error("Report is for another function."))
    await flush()
    assert.match(renderedText(find(pane(), "div", p => p.role === "alert")), /another function/)
    assert.match(renderedText(show()), /return 42;/)
    importButton().props.onClick()
    harness.dialogs[2].resolve("stale.json")
    await flush()
    harness.calls[3].input.onStarted.onmessage(19)
    const next = { ...props, selectedFn: entry + 0x10, selectionEpoch: 1 }
    assert.equal(find(pane(next), "DecompilePane").props.backend, undefined)
    assert.equal(harness.calls[4].command, "cancel_static")
    assert.equal(harness.calls[4].input.requestId, 19)
    harness.calls[4].resolve()
    harness.calls[3].resolve({ ...report, source: "stale" })
    await flush()
    assert.equal(find(pane(next), "DecompilePane").props.backend, undefined)
    assert.equal(find(pane(next), "div", p => p.role === "alert"), null)
    decompiler.unmount(); center.unmount()
})

test("C preview follows the pinned function and shows the typed Evidence fallback", async () => {
    const harness = await loadedFixture()
    const workbench = find(harness.app.render(), "Workbench")
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const props = { ...centerProps(workbench), nativeWin64: true,
        disasm: { ...view(), instructions: [{ address: entry }] } }
    const pane = () => find(center.render(props), "Pane", p => p.title === "Decompile")
    const show = () => decompiler.render(find(pane(), "DecompilePane").props)
    const toggle = () => find(pane().props.right, "button", p => p.children === "C preview")
    const source = { name: "f", source: "void f(void) {\nreturn;\n}", warnings: [] }

    show()
    assert.equal(toggle().props["aria-pressed"], false)
    assert.equal(harness.calls[2].input.cPreview, undefined)
    harness.calls[2].resolve(source)
    await flush()
    assert.equal(find(show(), "EngineReportSummary"), null)

    toggle().props.onClick()
    show()
    assert.equal(toggle().props["aria-pressed"], true)
    const request = harness.calls[3]
    assert.equal(request.command, "decompile_at")
    assert.equal(request.input.cPreview, true)
    assert.equal(request.input.sessionId, props.sessionId)
    assert.equal(request.input.addr, entry)
    request.resolve({ ...source, engines: { decompiler: {
        stage: 1, value_schema: 1, completeness: "partial",
        budget_used: [{ metric: "lifted_instructions", used: 4, limit: 400, unit: "instructions" }],
        diagnostics: [{ code: "decompiler.c.incomplete", message: "The predicate depends on parity." }],
        value: { dialect: "evidence", refusal: { code: "set_condition", address: entry, reason: "parity" } },
    } } })
    await flush()
    const output = show()
    const summary = find(output, "EngineReportSummary")
    const details = harness.renderer(summary.type).render(summary.props)
    assert.match(renderedText(details).replace(/\s+/g, " "), /Evidence · Partial.*depends on parity.*Lift budget.*4 \/ 400 instructions/s)
    const refusalLink = find(output, "button", p => renderedText(p.children).startsWith("Show instruction at "))
    refusalLink.props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)

    toggle().props.onClick()
    assert.equal(find(show(), "EngineReportSummary"), null)
    assert.equal(harness.calls[4].input.cPreview, undefined)
    harness.calls[4].resolve(source)
    await flush()
    assert.match(renderedText(show()), /return;/)
    decompiler.unmount(); center.unmount()
})

test("pseudocode simplification is opt-in and toggles back to the original source", async () => {
    const harness = await loadedFixture()
    const workbench = find(harness.app.render(), "Workbench")
    const helperEntry = entry + 0x100
    const helperWrite = helperEntry + 8
    const navigation = []
    const props = { ...centerProps(workbench), nativeWin64: true, setSelectedFn: (...args) => navigation.push(args) }
    const center = harness.renderer(harness.exported.Center)
    const decompiler = harness.renderer(harness.exported.DecompilePane)
    const pane = () => find(center.render(props), "Pane", p => p.title === "Decompile")
    const show = () => decompiler.render(find(pane(), "DecompilePane").props)
    const button = label => find(pane().props.right, "button", p => p.children === label)
    show()
    assert.equal(harness.calls[2].input.simplifyPredicates, undefined)
    const original = { name: "f", source: "void f(void) {\nif (same) goto branch;\n}", warnings: [] }
    harness.calls[2].resolve(original)
    await flush()
    assert.match(renderedText(show()), /if \(same\)/)
    button("Simplify code").props.onClick()
    show()
    assert.equal(harness.calls[3].input.simplifyPredicates, true)
    harness.calls[3].resolve({ ...original, source: "void f(void) {\ngoto proven;\n}", predicate_reduction: {
        changes: [{ branch: { va: entry }, producer: { va: entry - 2 }, taken: true, kept_target: entry + 3,
            removed_target: entry + 1, rule: "identical_register_operands", definitions: [] }], pruned: [],
    }, dispatcher_reduction: {
        changes: [{ jump: { va: entry }, dispatcher: { va: entry + 2 }, state: "0xffffffffffffffff", matched_case: false,
            target: { va: entry + 4 }, definitions: [{ va: entry - 5 }], flags_overwritten_at: { va: entry + 4 },
            table: { dispatch: { va: entry + 3 }, case: null }, register_overwrites: [{ register: "r10", at: { va: entry + 4 } }] }], pruned: [],
    }, mba_reduction: { changes: [{ source: { va: entry }, width: "w32", rule: "xor_plus_double_and",
        contributors: [{ va: entry - 4 }, { va: entry }], original_flag_effects: "arithmetic" }] },
    string_recovery: { call: { va: entry }, strings: [{ text: "Model bytes", encoding: "ascii", argument: 3,
        offset_from_entry_rsp: -40, byte_len: 11, writes: [{ va: entry - 4 }] }],
    additional_calls: [{ call: { va: entry + 4 }, function_va: entry, strings: [{ text: "Built by helper",
        encoding: "ascii", argument: 1, offset_from_entry_rsp: -56, byte_len: 15,
        writes: [{ va: helperWrite }], helper_writes: { [helperWrite]: helperEntry } }] }] } })
    await flush()
    const report = find(show(), "PredicateEvidence")
    assert.ok(report)
    assert.match(renderedText(harness.renderer(report.type).render(report.props)), /always taken/)
    const dispatcher = find(show(), "DispatcherEvidence")
    assert.ok(dispatcher)
    const details = harness.renderer(dispatcher.type).render(dispatcher.props)
    assert.match(renderedText(details), /0xffffffffffffffff · default path/)
    assert.match(renderedText(details), /Indirect jump/)
    assert.match(renderedText(details), /r10\s+at/)
    const expression = find(show(), "MbaEvidence")
    assert.ok(expression)
    assert.match(renderedText(harness.renderer(expression.type).render(expression.props)), /original flags retained/)
    const strings = find(show(), "StringEvidence")
    assert.ok(strings)
    const recovered = harness.renderer(strings.type).render(strings.props)
    assert.match(renderedText(recovered), /Model bytes/)
    assert.match(renderedText(recovered), /Built by helper/)
    assert.match(renderedText(recovered), /Argument\s+3/)
    find(recovered, "button", p => p.children === `0x${entry.toString(16)}`).props.onClick()
    find(recovered, "button", p => p.children === `0x${helperWrite.toString(16)}`).props.onClick()
    assert.deepEqual(navigation, [[helperEntry, helperWrite]])
    find(details, "button", p => p.children === `0x${entry.toString(16)}`).props.onClick()
    assert.equal(find(center.render(props), "Disasm").props.focus.address, entry)
    assert.match(renderedText(show()), /goto proven/)
    button("Show original").props.onClick()
    show()
    assert.equal(harness.calls[4].input.simplifyPredicates, undefined)
    harness.calls[4].resolve(original)
    await flush()
    assert.equal(find(show(), "PredicateEvidence"), null)
    assert.equal(find(show(), "DispatcherEvidence"), null)
    assert.equal(find(show(), "MbaEvidence"), null)
    assert.equal(find(show(), "StringEvidence"), null)
    assert.match(renderedText(show()), /if \(same\)/)
    decompiler.unmount(); center.unmount()
})

test("actual dynamic component ignores a previous file's pending result after path change", async () => {
    const harness = fixture()
    const dynamic = harness.renderer(harness.exported.DynamicInside)
    let tree = dynamic.render({ path: "old.exe", sessionId: "old-session", isDll: false })
    const run = tree.props.children.find(child => child?.type === "button").props.onClick()
    assert.equal(harness.calls[0].input.sessionId, "old-session")
    tree = dynamic.render({ path: "old.exe", sessionId: "old-session", isDll: false })
    assert.equal(tree.props.children.find(child => child?.type === "button").props.disabled, true)
    tree = dynamic.render({ path: "new.exe", sessionId: "new-session", isDll: false })
    assert.equal(tree.props.children.find(child => child?.type === "button").props.disabled, false)
    harness.calls[0].resolve({ detected: false, gave_up: false, oep: null, main_base: 0, exit_code: 0, reason: "old file result", events: [] })
    await run
    tree = dynamic.render({ path: "new.exe", sessionId: "new-session", isDll: false })
    assert.doesNotMatch(renderedText(tree), /old file result|Process exited/)
    assert.equal(tree.props.children.find(child => child?.type === "button").props.disabled, false)
    dynamic.unmount()
})

test("dynamic identity flows through RightRail and same-path reanalysis invalidates a pending result", async () => {
    const harness = fixture()
    const rail = harness.renderer(harness.exported.RightRail)
    const railTree = rail.render({ analysis: metadata("sample.exe"), busy: false, loadedPath: "canonical:sample.exe" })
    const pane = find(railTree, "DynamicInside")
    assert.equal(pane.props.sessionId, "session:sample.exe")
    const dynamic = harness.renderer(harness.exported.DynamicInside)
    let tree = dynamic.render(pane.props)
    const run = tree.props.children.find(child => child?.type === "button").props.onClick()
    assert.equal(harness.calls[0].command, "run_unpack")
    assert.equal(harness.calls[0].input.sessionId, "session:sample.exe")
    const updated = { ...pane.props, sessionId: "replacement-session" }
    tree = dynamic.render(updated)
    assert.equal(tree.props.children.find(child => child?.type === "button").props.disabled, false)
    harness.calls[0].resolve({ detected: false, gave_up: false, oep: null, main_base: 0, exit_code: 0, reason: "superseded session result", events: [] })
    await run
    assert.doesNotMatch(renderedText(dynamic.render(updated)), /superseded session result|Process exited/)
    dynamic.unmount(); rail.unmount()
})

test("dynamic capture exports only by its run and analysis identity", async () => {
    const harness = fixture()
    const dynamic = harness.renderer(harness.exported.DynamicInside)
    const props = { path: "sample.exe", sessionId: "snapshot-1", isDll: false }
    let tree = dynamic.render(props)
    const run = find(tree, "button").props.onClick()
    harness.calls[0].resolve({ detected: true, oep: entry, main_base: base, reason: "fixture", events: [],
        capture: { id: "c".repeat(64), entry_va: entry, payload_bytes: 32, partial: true } })
    await run
    tree = dynamic.render(props)
    assert.match(renderedText(tree), /partial mapping/)
    const exportButton = () => find(dynamic.render(props), "button", p => p.children === "Export recovered capture…")
    let save = exportButton().props.onClick()
    const request = harness.calls[1]
    assert.equal(request.command, "export_recovered_capture")
    assert.equal(request.input.captureId, "c".repeat(64))
    assert.equal(request.input.path, props.path)
    assert.equal(request.input.sessionId, props.sessionId)
    request.resolve(null)
    await save
    assert.doesNotMatch(renderedText(dynamic.render(props)), /Saved |Failed/)
    save = exportButton().props.onClick()
    harness.calls[2].resolve("D:\\captures\\output.alrec")
    await save
    assert.match(renderedText(dynamic.render(props)), /Saved  output\.alrec|Saved output\.alrec/)
    assert.equal(find(dynamic.render({ ...props, sessionId: "snapshot-2" }), "section", p => p["aria-label"] === "Recovered capture"), null)
    dynamic.unmount()
})

test("dynamic analysis distinguishes a pending request, cancellation, and process outcomes", async () => {
    const harness = fixture()
    const dynamic = harness.renderer(harness.exported.DynamicInside)
    const props = { path: "canary.exe", sessionId: "canary", isDll: false }
    const show = () => dynamic.render(props)
    const run = () => find(show(), "button", p => p.children === "Run dynamic unpack").props.onClick()
    const timeout = () => find(show(), "select")

    assert.equal(timeout().props.value, 15)
    assert.deepEqual(Array.from(timeout().props.children, option => option.props.value), [15, 30, 60, 90, 120])
    timeout().props.onChange({ target: { value: "60" } })
    let request = run()
    const pending = find(show(), "button")
    assert.equal(pending.props.children, "Request pending…")
    assert.equal(pending.props.disabled, true)
    assert.equal(timeout().props.disabled, true)
    assert.equal(harness.calls[0].input.timeoutMs, 60_000)
    harness.calls[0].reject("Dynamic analysis was canceled.")
    await request
    assert.match(renderedText(find(show(), "div", p => p.role === "status")), /Dynamic analysis was canceled/)
    assert.doesNotMatch(renderedText(show()), /Process exit code|Export recovered capture/)

    for (const [exit_code, gave_up, reason, label] of [
        [null, false, "timeout after 60000 ms", "Process exit unobserved"],
        [null, true, "step budget exhausted", "Step limit reached"],
        [7, false, "process exited without triggering detection", "Nonzero exit"],
        [0, false, "process exited without triggering detection", "Process exited"],
    ]) {
        request = run()
        harness.calls.at(-1).resolve({ detected: false, oep: null, main_base: base, exit_code, gave_up, reason, events: [] })
        await request
        const summary = find(show(), "span", p => p.children === label)
        assert.ok(summary)
        assert.match(summary.props.className, exit_code === 0 ? /--color-al-ok/ : /--color-al-warn/)
        assert.ok(renderedText(show()).includes(reason))
        assert.match(renderedText(show()), /Run timeout:\s+60\s+seconds/)
    }
    timeout().props.onChange({ target: { value: "90" } })
    assert.match(renderedText(show()), /Run timeout:\s+60\s+seconds/)
    dynamic.unmount()
})

test("dynamic entry candidates distinguish observed addresses from PE entry points", async () => {
    const harness = fixture()
    const rail = harness.renderer(harness.exported.RightRail)
    const sample = metadata("aletheia_canary_upx.exe")
    Object.assign(sample.pe, { entry_rva: 0x20070, entry_section: "UPX1", size_of_image: 0x22000,
        sections: [{ name: "UPX1", vaddr: 0x13000, vsize: 0xe000, raw_size: 0xe000 }] })
    const loadedPath = "canonical:aletheia_canary_upx.exe"
    const pane = () => find(rail.render({ analysis: sample, busy: false, loadedPath }), "DynamicInside")
    const dynamic = harness.renderer(harness.exported.DynamicInside)
    const show = () => dynamic.render(pane().props)
    const runtimeBase = 0x7ff680700000
    const runAt = async oep => {
        const run = find(show(), "button", p => p.children === "Run dynamic unpack").props.onClick()
        harness.calls.at(-1).resolve({ detected: true, oep, main_base: runtimeBase, exit_code: null, gave_up: false,
            reason: "fixture detector observation", events: [],
            capture: { id: "c".repeat(64), entry_va: oep, payload_bytes: 4096, partial: false } })
        await run
        return renderedText(show())
    }

    const inImage = await runAt(runtimeBase + 0x20071)
    assert.match(inImage, /Entry candidate observed/)
    assert.match(inImage, /Candidate address:\s+0x7ff680720071/)
    assert.match(inImage, /Original PE entry RVA:\s+0x0*20070\s+\(\s*UPX1\s*\)/)
    assert.match(inImage, /Candidate RVA:\s+0x0*20071\s+\(\s*UPX1\s*\)/)
    assert.match(inImage, /Detector reason:\s+fixture detector observation/)
    assert.match(inImage, /4096\s+executable bytes at candidate/)
    assert.doesNotMatch(inImage, /Unpack detected|outside the original PE image range/)

    for (const address of [runtimeBase - 0x1000, runtimeBase + sample.pe.size_of_image]) {
        const outside = await runAt(address)
        assert.match(outside, /outside the original PE image range/)
        assert.doesNotMatch(outside, /Candidate RVA:|0x0*-/)
    }

    const dll = { ...sample, pe: { ...sample.pe, is_dll: true } }
    const detached = { ...sample, session_id: undefined }
    for (const analysis of [dll, detached]) {
        assert.equal(find(rail.render({ analysis, busy: false, loadedPath }), "DynamicInside").props.originalPe, undefined)
    }
    dynamic.unmount(); rail.unmount()
})
