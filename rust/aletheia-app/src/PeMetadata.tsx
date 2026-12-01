import { useEffect, useMemo, useState } from "react"
import { staticRequests, SupersededRequestError } from "./staticRequestScheduler"
import type { DemangledName } from "./functionCatalog"
import { usePinnedBytes } from "./usePinnedBytes"

export type Span = { file_offset: number; rva?: number; size: number }
type ImportSymbol = { kind: "ordinal"; ordinal: number } |
    { kind: "name"; hint: number; text: string; source: Span; demangled?: DemangledName }
type ExportName = { text: string; source: Span; demangled?: DemangledName }
type MsvcTypeName = { raw: string; demangled?: DemangledName; descriptor: Span; name: Span }
type MsvcVtable = {
    rva: number; object_offset: number; constructor_displacement: number
    locator: Span; locator_pointer: Span; locator_relocation: Span; hierarchy: Span; hierarchy_attributes: number
    bases: { ty: MsvcTypeName; descriptor: Span; array_entry: Span; parent?: number; member_displacement: number
        vbtable_displacement: number; vbtable_entry: number; attributes: number }[]
    slots: { pointer: Span; relocation: Span; target: Span }[]
    slot_budget_reached: boolean
}
type GoSymbols = {
    layout: "go_1_16" | "go_1_18" | "go_1_20"
    header: Span; function_table: Span; text_rva: number; text_anchor: Span; module_data?: Span
    declared_functions: number; declared_files: number; invalid_functions: number; omitted_functions: number
    functions: { name: string; name_source: Span; entry_rva: number; end_rva: number; target: Span; table_entry: Span; record: Span
        source?: { path: string; path_source: Span; file_pc_data: Span; compilation_unit_entry: Span; line?: number; line_pc_data?: Span } }[]
}
type GoBuildText = { text: string; source: Span }
type GoModuleIdentity = { path: string; version: string; checksum?: string; source: Span }
type GoModule = GoModuleIdentity & { replacement?: GoModuleIdentity }
type GoBuildInfo = {
    header: Span; encoding: "pointer" | "inline"; version: GoBuildText
    module_data?: Span; package?: GoBuildText; main_module?: GoModule
    dependencies: GoModule[]; settings: { key: string; value: string; source: Span }[]; skipped_records: number
}
type ClrName = { text: string; source: Span }
type ClrPInvokeTarget = { token: number; source: Span; name?: ClrName }
type ClrResourceStorage = { kind: "embedded"; length_prefix?: Span; declared_bytes?: number; payload?: Span }
    | { kind: "external"; token: number; source: Span; name?: ClrName }
    | { kind: "invalid"; coded_index: number }
type IlExceptionClause = { source: Span; try_block: Span; handler: Span } & (
    { kind: "catch"; type_token: number; type_source: Span } | { kind: "filter"; filter: Span }
    | { kind: "finally" | "fault" })
type ClrReport = {
    header: { source: Span; runtime_version: number[]; flags: number; metadata_rva: number; metadata_size: number
        entry: { kind: "none" } | { kind: "metadata_token"; token: number } | { kind: "native_rva"; rva: number }
        resources?: Span; strong_name_signature?: Span; managed_native_header?: Span }
    metadata?: { source: Span; root: Span; version: string
        streams: { name: string; header: Span; size: number; source?: Span }[]
        tables?: { id: number; name: string; rows: number; row_bytes: number; source?: Span }[]
        module?: { source: Span; name?: ClrName; mvid?: string; mvid_source?: Span }
        assembly?: { source: Span; version: number[]; flags: number; name?: ClrName; culture?: ClrName }
        assembly_references?: { token: number; source: Span; version: number[]; flags: number; name?: ClrName; culture?: ClrName
            public_key_or_token?: Span; public_key_token?: string; hash_value?: Span }[]
        pinvoke_imports?: { token: number; source: Span; flags: number; method?: ClrPInvokeTarget; module?: ClrPInvokeTarget
            import_name?: ClrName }[]
        manifest_resources?: { token: number; source: Span; flags: number; offset: number; name?: ClrName; storage: ClrResourceStorage }[]
        types?: { token: number; source: Span; flags: number; name?: ClrName; namespace?: ClrName; qualified_name?: string; enclosing_type?: number }[]
        methods?: { token: number; source: Span; rva: number; flags: number; implementation_flags: number; name?: ClrName
            kind: "il" | "native" | "optimized_il" | "runtime"; declaring_type?: number; signature?: Span
            il?: { header: Span; code?: Span; code_size: number; max_stack: number; more_sections: boolean
                exception_clauses?: IlExceptionClause[]; exception_sections_complete?: boolean } }[]
    }
}
type Resource = {
    path: (number | string)[]; entry: Span; data_entry: Span; data_rva: number; size: number; code_page: number
    payload?: Span
    manifest?: { text: string; encoding: string; requested_execution?: { level: string; ui_access?: boolean } }
    version?: { source: Span; fixed?: { source: Span; file_version: number[]; product_version: number[] }
        strings: { language: number; code_page: number; key: string; value: string; source: Span }[]
        translations: { language: number; code_page: number; source: Span }[] }
}

export type PeMetadataReport = {
    directories: { index: number; name: string; address: number; size: number; uses_file_offset: boolean; span?: Span }[]
    exports?: { header: Span; library?: ExportName; entries: {
        ordinal: number; names: ExportName[]; address_entry: Span; target_rva: number
        kind: "code" | "data" | "forwarder" | "unbacked"; target?: Span; forwarder?: string
    }[] }
    delay_imports?: { library: string; library_name: Span; descriptor: Span; lookup_rva: number; iat_rva: number
        entries: { lookup: Span; slot?: Span; symbol: ImportSymbol }[] }[]
    tls?: { header: Span; template?: Span; index_rva?: number; zero_fill: number; characteristics: number
        callbacks: { slot: Span; target: Span }[] }
    codeview?: { guid: string; age: number; name: string; record_rva?: number; file_offset: number; record_size: number; timestamp: number }
    toolchain?: {
        linker: { major: number; minor: number; source: Span }
        rich?: { source: Span; xor_key: number; checksum_matches: boolean
            entries: { product_id: number; build: number; count: number; source: Span }[] }
    }
    import_fingerprint?: { scheme: string; sha256: string; entry_count: number; source: Span
        modules: { library: string; descriptor: Span; name: Span; entry_count: number
            entries?: { lookup: Span; slot_rva?: number; symbol: ImportSymbol }[] }[] }
    authenticode?: { table: Span; trust: "not_evaluated"; records: {
        source: Span; payload?: Span; revision: number; certificate_type: number
        digest?: { algorithm: string; expected: string; computed?: string
            status: "match" | "mismatch" | "unsupported_algorithm" | "unsupported_layout" | "unavailable" }
        signers?: { index: number; certificate_index?: number; embedded_issuer_path?: number[] }[]
        certificates?: { subject: string; issuer: string; sha256: string; self_issued: boolean; issuer_candidates?: number[] }[]
    }[] }
    load_config?: { source: Span; declared_size: number; version: number[]; timestamp: number; guard_flags?: number
        guard_function_count?: number; guard_function_table?: Span; security_cookie_rva?: number }
    relocations?: { source: Span; target_rva: number; type_id: number; target?: Span; adjustment?: number }[]
    msvc_rtti?: MsvcVtable[]
    go_build_info?: GoBuildInfo
    go_symbols?: GoSymbols
    resources?: Resource[]
    clr?: ClrReport
    overlay?: { span: Span; entropy: number }
    warnings: string[]
}

const categories = ["Directories", "Exports", "Delay imports", "Import fingerprint", "TLS", "CodeView", "Toolchain", "Authenticode", "Load configuration", "Relocations", "MSVC RTTI", "Go build info", "Go functions", "Resources", "CLR", "Managed references", "Managed imports", "Managed methods", "Managed exception regions", "Managed resources"] as const
type Category = typeof categories[number]
type Evidence = { label: string; span?: Span }
type Row = { label: string; detail?: string; evidence: Evidence[]; codeRva?: number; decoded?: string; methodToken?: number }
type Result<T> = { key: string } & ({ value: T; error?: never } | { value?: never; error: string })
export type Preview = { evidence: Evidence & { span: Span }; page: number }

const ROWS_PER_PAGE = 50
const BYTES_PER_PAGE = 128
const muted = "text-[var(--color-al-text-mute)]"
const control = "border border-[var(--color-al-border)] bg-[var(--color-al-surface)] rounded px-2 py-1 text-xs"
const link = "text-[var(--color-al-accent)] hover:underline disabled:opacity-40 disabled:no-underline"
const hex = (value: number) => `0x${value.toString(16)}`
const token = (value: number) => `0x${value.toString(16).padStart(8, "0")}`
const optionalRva = (rva: number | undefined) => rva === undefined ? "—" : hex(rva)
const countLabel = (value: number | undefined) => value === undefined ? "—" : Number.isSafeInteger(value) ? value.toLocaleString() : "Beyond display range"

function metadataRows(report: PeMetadataReport, category: Category): Row[] {
    switch (category) {
        case "Directories": {
            const records = report.directories.map(dir => ({
                label: dir.name,
                detail: `${dir.uses_file_offset ? "File offset" : "RVA"} ${hex(dir.address)} · ${dir.size.toLocaleString()} declared bytes${dir.span ? "" : " · Unbacked or ambiguous"}`,
                evidence: [{ label: "Directory bytes", span: dir.span }],
            }))
            if (report.overlay) records.push({
                label: "Overlay",
                detail: `${report.overlay.span.size.toLocaleString()} bytes · ${report.overlay.entropy.toFixed(2)} bits/byte`,
                evidence: [{ label: "Overlay bytes", span: report.overlay.span }],
            })
            return records
        }
        case "Exports": {
            const table = report.exports
            if (!table) return []
            return [{
                label: table.library?.text ?? "Export table",
                evidence: [{ label: "Header", span: table.header }, { label: "Library name", span: table.library?.source }],
            }, ...table.entries.flatMap(entry => {
                const [first, ...aliases] = entry.names
                const label = first ? `${first.demangled?.display ?? first.text} · #${entry.ordinal}` : `Ordinal #${entry.ordinal}`
                return [{
                    label,
                    detail: `${entry.kind} · RVA ${hex(entry.target_rva)}${entry.forwarder ? ` → ${entry.forwarder}` : ""}${first?.demangled ? ` · ${first.text}` : ""}`,
                    evidence: [{ label: "Address entry", span: entry.address_entry }, { label: "Name", span: first?.source },
                        { label: entry.kind === "forwarder" ? "Forwarder" : "Target bytes", span: entry.target }],
                    codeRva: entry.kind === "code" ? entry.target?.rva : undefined,
                }, ...aliases.map(alias => ({
                    label: `${alias.demangled?.display ?? alias.text} · alias of #${entry.ordinal}`,
                    detail: alias.demangled && alias.text, evidence: [{ label: "Alias name", span: alias.source }],
                }))]
            })]
        }
        case "Delay imports":
            return (report.delay_imports ?? []).flatMap(module => [{
                label: module.library,
                detail: `INT ${hex(module.lookup_rva)} · IAT ${hex(module.iat_rva)}`,
                evidence: [{ label: "Descriptor", span: module.descriptor }, { label: "Library name", span: module.library_name }],
            }, ...module.entries.map(entry => ({
                label: `${module.library}!${entry.symbol.kind === "name" ? entry.symbol.demangled?.display ?? entry.symbol.text : `#${entry.symbol.ordinal}`}`,
                detail: entry.symbol.kind === "name" && entry.symbol.demangled ? entry.symbol.text : undefined,
                evidence: [{ label: "Lookup entry", span: entry.lookup }, { label: "Address slot", span: entry.slot },
                    { label: "Hint and name", span: entry.symbol.kind === "name" ? entry.symbol.source : undefined }],
            }))])
        case "TLS": {
            const tls = report.tls
            if (!tls) return []
            return [{
                label: "TLS directory", detail: `Index RVA ${optionalRva(tls.index_rva)} · ${tls.zero_fill} zero-fill bytes · ${hex(tls.characteristics)} characteristics`,
                evidence: [{ label: "Header", span: tls.header }, { label: "Template", span: tls.template }],
            }, ...tls.callbacks.map(callback => ({
                label: `Callback ${optionalRva(callback.target.rva)}`, codeRva: callback.target.rva,
                evidence: [{ label: "Callback slot", span: callback.slot }, { label: "Target bytes", span: callback.target }],
            }))]
        }
        case "CodeView": {
            const codeview = report.codeview
            return codeview ? [{
                label: codeview.name || "RSDS",
                detail: `${codeview.guid} · Age ${codeview.age} · Timestamp ${hex(codeview.timestamp)}`,
                evidence: [{ label: "RSDS record", span: { file_offset: codeview.file_offset, rva: codeview.record_rva, size: codeview.record_size } }],
            }] : []
        }
        case "Toolchain": {
            const toolchain = report.toolchain
            if (!toolchain) return []
            const { linker, rich } = toolchain
            const rows: Row[] = [{
                label: `Reported linker version ${linker.major}.${String(linker.minor).padStart(2, "0")}`,
                detail: "Optional-header toolchain hint",
                evidence: [{ label: "Version bytes", span: linker.source }],
            }]
            if (rich) {
                rows.push({
                    label: "Microsoft-style Rich header",
                    detail: `Toolchain hint · XOR key ${hex(rich.xor_key)} · Checksum ${rich.checksum_matches ? "matches" : "mismatch"}`,
                    evidence: [{ label: "Rich header bytes", span: rich.source }],
                }, ...rich.entries.map(entry => ({
                    label: `Product ${entry.product_id} · Build ${entry.build}`,
                    detail: `Recorded count ${entry.count.toLocaleString()}`,
                    evidence: [{ label: "Encoded record", span: entry.source }],
                })))
            }
            return rows
        }
        case "Import fingerprint": {
            const fingerprint = report.import_fingerprint
            if (!fingerprint) return []
            return [{
                label: fingerprint.sha256,
                detail: `Clustering heuristic · ${fingerprint.scheme} · ${fingerprint.entry_count.toLocaleString()} imports`,
                evidence: [{ label: "Import directory bytes", span: fingerprint.source }],
            }, ...fingerprint.modules.map(module => ({
                label: module.library,
                detail: `${module.entry_count.toLocaleString()} imports`,
                evidence: [{ label: "Descriptor bytes", span: module.descriptor }, { label: "Library name bytes", span: module.name }],
            }))]
        }
        case "Authenticode": {
            const auth = report.authenticode
            if (!auth) return []
            const rows: Row[] = [{
                label: "Embedded certificate table",
                detail: "Trust not evaluated",
                evidence: [{ label: "Certificate table bytes", span: auth.table }],
            }]
            for (const record of auth.records) {
                const certificates = record.certificates ?? []
                rows.push({
                    label: record.certificate_type === 2 ? "PKCS signed data" : `Certificate type ${hex(record.certificate_type)}`,
                    detail: `Revision ${hex(record.revision)}`,
                    evidence: [{ label: "Record bytes", span: record.source }, { label: "Payload bytes", span: record.payload }],
                })
                const digest = record.digest
                if (digest) {
                    const status = {
                        match: "Match", mismatch: "Mismatch", unsupported_algorithm: "Unsupported algorithm",
                        unsupported_layout: "Unsupported file layout", unavailable: "Unavailable",
                    }[digest.status]
                    rows.push({
                        label: `${digest.algorithm} image digest · ${status}`,
                        detail: `Embedded ${digest.expected}${digest.computed ? ` · Computed ${digest.computed}` : ""}`,
                        evidence: [],
                    })
                }
                for (const signer of record.signers ?? []) {
                    const subject = signer.certificate_index === undefined ? undefined : certificates[signer.certificate_index]?.subject
                    const path = signer.embedded_issuer_path?.map(index => certificates[index]?.subject).filter(Boolean)
                    rows.push({
                        label: `Signer ${signer.index + 1} · ${subject || "Certificate unavailable"}`,
                        detail: path && path.length > 1 ? `Embedded issuer names ${path.join(" → ")}` : undefined,
                        evidence: [],
                    })
                }
                rows.push(...certificates.map(cert => ({
                    label: cert.subject || "Embedded certificate",
                    detail: `Issuer ${cert.issuer || "unavailable"} · SHA-256 ${cert.sha256}`,
                    evidence: [],
                })))
            }
            return rows
        }
        case "Load configuration": {
            const config = report.load_config
            return config ? [{
                label: `Load configuration ${config.version.join(".")}`,
                detail: `${config.declared_size} declared bytes · Timestamp ${hex(config.timestamp)} · Cookie RVA ${optionalRva(config.security_cookie_rva)}`,
                evidence: [{ label: "Load configuration bytes", span: config.source }],
            }, ...(config.guard_flags === undefined && config.guard_function_count === undefined ? [] : [{
                label: "Guard CF",
                detail: `Flags ${optionalRva(config.guard_flags)} · Function count ${countLabel(config.guard_function_count)}`,
                evidence: [{ label: "Function table", span: config.guard_function_table }],
            }])] : []
        }
        case "Relocations":
            return (report.relocations ?? []).map(record => ({
                label: `RVA ${hex(record.target_rva)} · Type ${record.type_id}`,
                detail: record.adjustment === undefined ? undefined : `Adjustment ${record.adjustment}`,
                evidence: [{ label: "Relocation record", span: record.source }, { label: "Target bytes", span: record.target }],
            }))
        case "Resources":
            return (report.resources ?? []).flatMap(resourceRows)
        case "MSVC RTTI":
            return (report.msvc_rtti ?? []).flatMap(vtableRows)
        case "Go build info":
            return report.go_build_info ? goBuildRows(report.go_build_info) : []
        case "Go functions":
            return report.go_symbols ? goFunctionRows(report.go_symbols) : []
        case "CLR":
            return report.clr ? clrRows(report.clr) : []
        case "Managed references":
            return (report.clr?.metadata?.assembly_references ?? []).map(reference => ({
                label: reference.name?.text ?? "AssemblyRef",
                detail: [token(reference.token), `Version ${reference.version.join(".")}`, `Flags ${hex(reference.flags)}`,
                    reference.culture?.text, reference.public_key_token && `Public key token ${reference.public_key_token}`]
                    .filter(Boolean).join(" · "),
                evidence: [{ label: "AssemblyRef row", span: reference.source }, { label: "Reference name", span: reference.name?.source },
                    { label: "Reference culture", span: reference.culture?.source },
                    { label: reference.flags & 1 ? "Public key blob" : "Public key token blob", span: reference.public_key_or_token },
                    { label: "Reference hash blob", span: reference.hash_value }],
            }))
        case "Managed methods":
            return report.clr?.metadata ? managedMethodRows(report.clr.metadata) : []
        case "Managed exception regions":
            return report.clr?.metadata ? managedExceptionRows(report.clr.metadata) : []
        case "Managed resources":
            return (report.clr?.metadata?.manifest_resources ?? []).map(resource => {
                const storage = resource.storage
                const evidence: Row["evidence"] = [
                    { label: "ManifestResource row", span: resource.source }, { label: "Resource name", span: resource.name?.source },
                ]
                let location: string
                switch (storage.kind) {
                    case "embedded":
                        location = storage.payload || storage.declared_bytes === 0
                            ? `Embedded · ${storage.declared_bytes} bytes`
                            : "Embedded · Unbacked payload"
                        evidence.push({ label: "Length prefix", span: storage.length_prefix }, { label: "Resource payload", span: storage.payload })
                        break
                    case "external":
                        location = `External · ${storage.name?.text ?? token(storage.token)}`
                        evidence.push({ label: "Provider row", span: storage.source }, { label: "Provider name", span: storage.name?.source })
                        break
                    case "invalid":
                        location = `Invalid provider ${hex(storage.coded_index)}`
                        break
                }
                return {
                    label: resource.name?.text ?? "ManifestResource",
                    detail: `${token(resource.token)} · ${location} · Offset ${hex(resource.offset)} · Flags ${hex(resource.flags)}`,
                    evidence,
                }
            })
        case "Managed imports":
            return (report.clr?.metadata?.pinvoke_imports ?? []).map(entry => ({
                label: `${entry.module?.name?.text ?? "Unresolved library"}!${entry.import_name?.text ?? "Unresolved entry point"}`,
                detail: [token(entry.token), `Flags ${hex(entry.flags)}`, entry.method && token(entry.method.token),
                    entry.method?.name?.text].filter(Boolean).join(" · "),
                evidence: [{ label: "ImplMap row", span: entry.source }, { label: "Import name", span: entry.import_name?.source },
                    { label: "ModuleRef row", span: entry.module?.source }, { label: "Library name", span: entry.module?.name?.source },
                    { label: "MethodDef row", span: entry.method?.source }, { label: "Managed method name", span: entry.method?.name?.source }],
            }))
    }
}

function goBuildRows(info: GoBuildInfo): Row[] {
    const moduleLabel = (module: GoModuleIdentity) => [module.path, module.version, module.checksum].filter(Boolean).join(" ")
    const moduleRow = (kind: string, module: GoModule): Row => ({
        label: `${kind} · ${module.path}`,
        detail: [module.version, module.checksum, module.replacement && `→ ${moduleLabel(module.replacement)}`].filter(Boolean).join(" · "),
        evidence: [{ label: "Module record", span: module.source }, { label: "Replacement record", span: module.replacement?.source }],
    })
    const rows: Row[] = [{
        label: info.version.text,
        detail: `${info.encoding === "inline" ? "Inline strings" : "Pointer-based strings"} · ${info.dependencies.length.toLocaleString()} dependencies · ${info.settings.length.toLocaleString()} build settings${info.skipped_records ? ` · ${info.skipped_records.toLocaleString()} skipped records` : ""}`,
        evidence: [{ label: "Build info header", span: info.header }, { label: "Toolchain version bytes", span: info.version.source },
            { label: "Module records", span: info.module_data }],
    }]
    if (info.package) rows.push({
        label: "Main package", detail: info.package.text, evidence: [{ label: "Package record", span: info.package.source }],
    })
    if (info.main_module) rows.push(moduleRow("Main module", info.main_module))
    rows.push(...info.settings.map(setting => ({
        label: `Build setting · ${setting.key}`, detail: JSON.stringify(setting.value),
        evidence: [{ label: "Build setting record", span: setting.source }],
    })), ...info.dependencies.map(module => moduleRow("Dependency", module)))
    return rows
}

function goFunctionRows(table: GoSymbols): Row[] {
    const layout = { go_1_16: "1.16–1.17", go_1_18: "1.18–1.19", go_1_20: "1.20+" }[table.layout]
    const counts = [`${table.functions.length.toLocaleString()} of ${table.declared_functions.toLocaleString()} functions`,
        `${table.declared_files.toLocaleString()} declared files`, `Text RVA ${hex(table.text_rva)}`]
    if (table.invalid_functions) counts.push(`${table.invalid_functions.toLocaleString()} invalid function records`)
    if (table.omitted_functions) counts.push(`${table.omitted_functions.toLocaleString()} omitted by report limits`)
    return [{
        label: `Go ${layout} PC/line layout`, detail: counts.join(" · "),
        evidence: [{ label: "PC/line header", span: table.header }, { label: "Function table", span: table.function_table },
            { label: "Text address field", span: table.text_anchor }, { label: "Runtime module data", span: table.module_data }],
    }, ...table.functions.map(function_ => {
        const source = function_.source
        const location = source ? ` · ${source.path}${source.line === undefined ? "" : `:${source.line}`}` : ""
        return {
            label: function_.name,
            detail: `RVA ${hex(function_.entry_rva)}–${hex(function_.end_rva)}${location}`,
            codeRva: function_.target.rva,
            evidence: [{ label: "Function table entry", span: function_.table_entry },
                { label: "Function record", span: function_.record }, { label: "Function name", span: function_.name_source },
                { label: "Entry bytes", span: function_.target }, { label: "Source path", span: source?.path_source },
                { label: "File PC data", span: source?.file_pc_data }, { label: "Compilation unit entry", span: source?.compilation_unit_entry },
                { label: "Line PC data", span: source?.line_pc_data }],
        }
    })]
}

function vtableRows(table: MsvcVtable): Row[] {
    const typeLabel = (type: MsvcTypeName) => type.demangled?.display.replace(/ `RTTI Type Descriptor Name'$/, "") ?? type.raw
    const root = table.bases[0]?.ty
    const name = root ? typeLabel(root) : `Vtable ${hex(table.rva)}`
    const rows: Row[] = [{
        label: name,
        detail: `Vtable RVA ${hex(table.rva)} · Object offset ${hex(table.object_offset)} · Constructor displacement ${hex(table.constructor_displacement)} · ${table.slots.length} observed slots${table.slot_budget_reached ? " · Slot limit reached" : ""}${root?.demangled ? ` · ${root.raw}` : ""}`,
        evidence: [{ label: "Locator pointer", span: table.locator_pointer }, { label: "Locator relocation", span: table.locator_relocation },
            { label: "Complete object locator", span: table.locator }, { label: "Class hierarchy", span: table.hierarchy },
            { label: "Type descriptor", span: root?.descriptor }, { label: "Decorated type name", span: root?.name }],
    }]
    for (const base of table.bases.slice(1)) {
        const parent = base.parent === undefined ? undefined : table.bases[base.parent]?.ty
        const relationship = parent ? `${typeLabel(parent)} → ${typeLabel(base.ty)}` : typeLabel(base.ty)
        rows.push({
            label: relationship,
            detail: `Member displacement ${base.member_displacement} · VBTable displacement ${base.vbtable_displacement} · VBTable entry ${base.vbtable_entry} · Attributes ${hex(base.attributes)}${base.ty.demangled ? ` · ${base.ty.raw}` : ""}`,
            evidence: [{ label: "Base array entry", span: base.array_entry }, { label: "Base descriptor", span: base.descriptor },
                { label: "Base type name", span: base.ty.name }],
        })
    }
    for (const [index, slot] of table.slots.entries()) {
        rows.push({
            label: `${name} · Slot ${index}`,
            detail: `Pointer RVA ${optionalRva(slot.pointer.rva)} · Code RVA ${optionalRva(slot.target.rva)}`,
            evidence: [{ label: "Slot pointer", span: slot.pointer }, { label: "Slot relocation", span: slot.relocation },
                { label: "Target bytes", span: slot.target }],
            codeRva: slot.target.rva,
        })
    }
    return rows
}

function clrRows({ header, metadata }: ClrReport): Row[] {
    const entry = header.entry.kind === "metadata_token" ? `Entry token ${token(header.entry.token)}`
        : header.entry.kind === "native_rva" ? `Native entry RVA ${hex(header.entry.rva)}` : "No CLR entry point"
    const rows: Row[] = [{
        label: `CLR header ${header.runtime_version.join(".")}`,
        detail: `${entry} · Flags ${hex(header.flags)} · Metadata RVA ${hex(header.metadata_rva)} · ${header.metadata_size.toLocaleString()} bytes`,
        evidence: [{ label: "Header bytes", span: header.source }, { label: "Metadata bytes", span: metadata?.source },
            { label: "Managed resources", span: header.resources }, { label: "Strong-name signature bytes", span: header.strong_name_signature },
            { label: "Managed native header bytes", span: header.managed_native_header }],
    }]
    if (!metadata) return rows
    rows.push({ label: `Metadata ${metadata.version}`, evidence: [{ label: "Metadata root bytes", span: metadata.root }] })
    if (metadata.module) {
        const module = metadata.module
        rows.push({ label: module.name?.text ?? "Module", detail: module.mvid ? `MVID ${module.mvid}` : undefined,
            evidence: [{ label: "Module row", span: module.source }, { label: "Module name", span: module.name?.source },
                { label: "MVID bytes", span: module.mvid_source }] })
    }
    if (metadata.assembly) {
        const assembly = metadata.assembly
        rows.push({ label: assembly.name?.text ?? "Assembly", detail: `Assembly version ${assembly.version.join(".")}${assembly.culture ? ` · ${assembly.culture.text}` : ""}`,
            evidence: [{ label: "Assembly row", span: assembly.source }, { label: "Assembly name", span: assembly.name?.source },
                { label: "Culture bytes", span: assembly.culture?.source }] })
    }
    for (const stream of metadata.streams) rows.push({
        label: stream.name, detail: `${stream.size.toLocaleString()} stream bytes`,
        evidence: [{ label: "Stream header", span: stream.header }, { label: "Stream data", span: stream.source }],
    })
    for (const table of metadata.tables ?? []) rows.push({
        label: table.name, detail: `Table ${hex(table.id)} · ${table.rows.toLocaleString()} rows · ${table.row_bytes} bytes/row`,
        evidence: [{ label: "Table rows", span: table.source }],
    })
    for (const type of metadata.types ?? []) rows.push({
        label: type.qualified_name ?? type.name?.text ?? "TypeDef",
        detail: `TypeDef ${token(type.token)} · Flags ${hex(type.flags)}${type.enclosing_type === undefined ? "" : ` · Enclosing ${token(type.enclosing_type)}`}`,
        evidence: [{ label: "TypeDef row", span: type.source }, { label: "Type name", span: type.name?.source },
            { label: "Namespace bytes", span: type.namespace?.source }],
    })
    return rows
}

function managedMethodRows(metadata: NonNullable<ClrReport["metadata"]>): Row[] {
    const methodLabel = managedMethodLabeler(metadata)
    const kinds = { il: "IL", native: "Native", optimized_il: "Optimized IL", runtime: "Runtime" }
    return (metadata.methods ?? []).map(method => {
        const location = method.rva === 0 ? "No body RVA" : `RVA ${hex(method.rva)}`
        const body = method.il ? ` · ${method.il.code_size.toLocaleString()} IL bytes · Max stack ${method.il.max_stack}` : ""
        const exceptions = method.il?.exception_sections_complete === false ? " · Partial exception regions" : ""
        return {
            label: methodLabel(method),
            detail: `${token(method.token)} · ${kinds[method.kind]} · ${location}${body}${exceptions}`,
            evidence: [{ label: "MethodDef row", span: method.source }, { label: "Method name", span: method.name?.source },
                { label: "Signature blob", span: method.signature }, { label: "IL header", span: method.il?.header },
                { label: "IL bytes", span: method.il?.code }],
            methodToken: method.token,
        }
    })
}

function managedMethodLabeler(metadata: NonNullable<ClrReport["metadata"]>) {
    const owners = new Map((metadata.types ?? []).map(type => [type.token, type.qualified_name ?? type.name?.text]))
    return (method: NonNullable<typeof metadata.methods>[number]) => {
        const owner = method.declaring_type === undefined ? undefined : owners.get(method.declaring_type) ?? token(method.declaring_type)
        const name = method.name?.text ?? "MethodDef"
        return owner ? `${owner}::${name}` : name
    }
}

function managedExceptionRows(metadata: NonNullable<ClrReport["metadata"]>): Row[] {
    const methodLabel = managedMethodLabeler(metadata)
    const kinds = { catch: "Catch", filter: "Filter", finally: "Finally", fault: "Fault" }
    return (metadata.methods ?? []).flatMap(method => (method.il?.exception_clauses ?? []).map(clause => ({
        label: `${methodLabel(method)} · ${kinds[clause.kind]}`,
        detail: [token(method.token), `Try RVA ${optionalRva(clause.try_block.rva)}`,
            `Handler RVA ${optionalRva(clause.handler.rva)}`, clause.kind === "catch" && `Type ${token(clause.type_token)}`]
            .filter(Boolean).join(" · "),
        evidence: [{ label: "Exception clause", span: clause.source }, { label: "Try bytes", span: clause.try_block },
            { label: "Handler bytes", span: clause.handler },
            { label: "Filter bytes", span: clause.kind === "filter" ? clause.filter : undefined },
            { label: "Catch type row", span: clause.kind === "catch" ? clause.type_source : undefined }],
        methodToken: method.token,
    })))
}

function resourceRows(resource: Resource): Row[] {
    const label = resource.path.map((key, index) => index === 0 && key === 16 ? "Version" :
        index === 0 && key === 24 ? "Manifest" : typeof key === "number" ? `#${key}` : key).join(" / ")
    const execution = resource.manifest?.requested_execution
    const manifest = resource.manifest
    const version = resource.version
    const location = `${resource.size.toLocaleString()} bytes · RVA ${hex(resource.data_rva)}${resource.payload || !resource.size ? "" : " · Unbacked or ambiguous"}`
    const rows: Row[] = [{
        label,
        detail: execution ? `${location} · ${execution.level}${execution.ui_access === undefined ? "" : ` · UI access ${execution.ui_access}`}` : location,
        evidence: [{ label: "Directory entry", span: resource.entry }, { label: "Data entry", span: resource.data_entry },
            { label: "Payload", span: resource.payload }],
        decoded: manifest?.text,
    }]
    if (!version) return rows
    rows.push({
        label: `${label} · Version information`,
        detail: version.fixed && `File ${version.fixed.file_version.join(".")} · Product ${version.fixed.product_version.join(".")}`,
        evidence: [{ label: "Version block", span: version.source }, { label: "Fixed information", span: version.fixed?.source }],
    })
    for (const string of version.strings) {
        rows.push({
            label: `${label} · ${string.key}`, detail: `${string.value} · Language ${hex(string.language)} · Code page ${string.code_page}`,
            evidence: [{ label: "String record", span: string.source }],
        })
    }
    for (const translation of version.translations) rows.push({
        label: `${label} · Translation`, detail: `Language ${hex(translation.language)} · Code page ${translation.code_page}`,
        evidence: [{ label: "Translation record", span: translation.source }],
    })
    return rows
}

export function PeMetadata({ active, path, sessionId, sampleSha256, load, onCode, findRef }: {
    active: boolean; path: string; sessionId: string; sampleSha256?: string
    load: (path: string, sessionId: string, signal: AbortSignal) => Promise<PeMetadataReport>
    onCode: (rva: number) => void; findRef?: React.Ref<HTMLInputElement>
}) {
    const key = JSON.stringify([path, sessionId])
    const [report, setReport] = useState<Result<PeMetadataReport> | null>(null)
    const [category, setCategory] = useState<Category>("Directories")
    const [query, setQuery] = useState("")
    const [page, setPage] = useState(0)
    const [preview, setPreview] = useState<Preview | null>(null)
    const current = report?.key === key ? report : null

    useEffect(() => {
        if (!active || current) return
        let relevant = true
        staticRequests.enqueue("metadata", signal => load(path, sessionId, signal))
            .then(value => { if (relevant) setReport({ key, value }) })
            .catch(error => {
                if (relevant && !(error instanceof SupersededRequestError)) setReport({ key, error: String(error) })
            })
        return () => {
            relevant = false
            staticRequests.cancel("metadata")
        }
    }, [active, current, key, load, path, sessionId])

    const allRows = useMemo(() => current?.value ? metadataRows(current.value, category) : [], [current, category])
    const wanted = query.trim().toLowerCase()
    const rows = useMemo(() => wanted ? allRows.filter(row => `${row.label} ${row.detail ?? ""}`.toLowerCase().includes(wanted)) : allRows, [allRows, wanted])
    const from = page * ROWS_PER_PAGE
    const last = Math.min(from + ROWS_PER_PAGE, rows.length)
    if (!active) return null
    if (!current) return <p role="status" className={`p-3 text-xs ${muted}`}>Reading PE metadata…</p>
    if (!current.value) return <div className="space-y-2 p-3 text-xs">
        <p role="alert">{current.error}</p><button type="button" className={control} onClick={() => setReport(null)}>Retry</button>
    </div>

    return <div className="flex h-full min-h-0 flex-col text-xs">
        <div className="flex flex-wrap items-center gap-2 border-b border-[var(--color-al-border)] p-2">
            <select aria-label="PE metadata category" className={control} value={category}
                    onChange={event => { setCategory(event.target.value as Category); setPage(0) }}>
                {categories.map(item => <option key={item}>{item}</option>)}
            </select>
            <input ref={findRef} aria-label="Filter PE metadata" placeholder="Filter metadata…" value={query} className={`${control} min-w-24 flex-1`}
                   onChange={event => { setQuery(event.target.value); setPage(0) }} />
            {current.value.warnings.length > 0 && <details className="relative shrink-0">
                <summary className="cursor-pointer text-[var(--color-al-warn)]">Warnings ({current.value.warnings.length})</summary>
                <ul className="absolute right-0 z-10 mt-1 max-h-48 w-64 overflow-auto rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] p-2">
                    {current.value.warnings.map((warning, index) => <li key={index} className="py-1">{warning}</li>)}
                </ul>
            </details>}
        </div>
        <div className="flex min-h-0 flex-1 flex-wrap overflow-auto">
            <div className="flex min-w-40 flex-[2_0_0] flex-col overflow-auto">
                {rows.length === 0 && <p className={`p-3 ${muted}`}>{wanted ? "No matching records." : "No records in this category."}</p>}
                <ul className="divide-y divide-[var(--color-al-border)]">
                    {rows.slice(from, last).map(({ codeRva, ...row }, index) => <li key={`${category}:${wanted}:${from + index}`} className="space-y-1 break-words p-2">
                        <div className="font-semibold" dir="auto">{row.label}</div>
                        {row.detail && <div className={muted} dir="auto">{row.detail}</div>}
                        <div className="flex flex-wrap gap-x-3 gap-y-1">
                            {row.evidence.map(({ label, span }) => span &&
                                <button key={label} type="button" className={link} title={`File offset ${hex(span.file_offset)} · ${span.size} bytes`}
                                        onClick={() => setPreview({ evidence: { label: `${row.label} · ${label}`, span }, page: 0 })}>{label}</button>)}
                            {codeRva !== undefined &&
                                <button type="button" className={link} onClick={() => onCode(codeRva)}>Open in assembly</button>}
                        </div>
                        {row.decoded && <details><summary className={`cursor-pointer ${link}`}>Manifest text</summary>
                            <pre className="selectable-text mt-1 max-h-36 overflow-auto whitespace-pre-wrap wrap-anywhere mono">{row.decoded}</pre>
                        </details>}
                        {row.methodToken !== undefined && <details>
                            <summary className={`cursor-pointer ${link}`}>External IL reference</summary>
                            <dl className="selectable-text mt-1 break-all mono">
                                <dt className={muted}>Assembly path</dt><dd>{path}</dd>
                                {sampleSha256 && <><dt className={muted}>Pinned SHA-256</dt><dd>{sampleSha256}</dd></>}
                                <dt className={muted}>Method token</dt><dd>{token(row.methodToken)}</dd>
                            </dl>
                        </details>}
                    </li>)}
                </ul>
                {rows.length > ROWS_PER_PAGE && <div className={`flex items-center gap-2 p-2 ${muted}`}>
                    <button type="button" className={link} disabled={page === 0} onClick={() => setPage(page - 1)}>Previous records</button>
                    <span>{from + 1}–{last} of {rows.length.toLocaleString()}</span>
                    <button type="button" className={link} disabled={last === rows.length} onClick={() => setPage(page + 1)}>Next records</button>
                </div>}
            </div>
            {preview && <BytePreview path={path} sessionId={sessionId} preview={preview} onChange={setPreview} />}
        </div>
    </div>
}

export function BytePreview({ path, sessionId, preview, onChange }: {
    path: string; sessionId: string; preview: Preview; onChange: (preview: Preview | null) => void
}) {
    const { span, label } = preview.evidence
    const delta = preview.page * BYTES_PER_PAGE
    const offset = span.file_offset + delta
    const count = Math.min(BYTES_PER_PAGE, span.size - delta)
    const { current, retry } = usePinnedBytes(path, sessionId, offset, count, "bytes")

    return <section aria-label="Pinned sample bytes" className="min-w-[min(18rem,100%)] flex-[1_0_0] overflow-auto border-l border-[var(--color-al-border)] p-2">
        <div className="flex items-start justify-between gap-2">
            <h3 className="font-semibold wrap-anywhere" dir="auto">{label}</h3>
            <button type="button" className={`shrink-0 ${link}`} onClick={() => onChange(null)}>Close bytes</button>
        </div>
        <div className={`mt-1 mono ${muted}`}>File offset {hex(offset)}{span.rva === undefined ? "" : ` · RVA ${hex(span.rva + delta)}`}</div>
        <div className={muted}>{delta + 1}–{delta + count} of {span.size.toLocaleString()} bytes</div>
        {span.size > BYTES_PER_PAGE && <div className="my-1 flex gap-3">
            <button type="button" className={link} disabled={preview.page === 0}
                    onClick={() => onChange({ ...preview, page: preview.page - 1 })}>Previous bytes</button>
            <button type="button" className={link} disabled={delta + count === span.size}
                    onClick={() => onChange({ ...preview, page: preview.page + 1 })}>Next bytes</button>
        </div>}
        {!current && <p role="status" className={muted}>Reading pinned bytes…</p>}
        {current?.error && <div className="space-y-1"><p role="alert">{current.error}</p>
            <button type="button" className={link} onClick={retry}>Retry</button></div>}
        {current?.value && <pre className="selectable-text mt-2 overflow-auto mono text-[11px]">{formatBytes(current.value, offset)}</pre>}
    </section>
}

function formatBytes(bytes: number[], offset: number): string {
    const lines: string[] = []
    for (let index = 0; index < bytes.length; index += 8) {
        const row = bytes.slice(index, index + 8)
        const encoded = row.map(byte => byte.toString(16).padStart(2, "0")).join(" ").padEnd(23)
        const ascii = row.map(byte => byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : ".").join("")
        lines.push(`${(offset + index).toString(16).padStart(8, "0")}  ${encoded}  ${ascii}`)
    }
    return lines.join("\n")
}
