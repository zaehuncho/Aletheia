import { type ReactElement, useEffect, useMemo, useRef, useState } from "react"
import { createRequestGate, runLatestRequest } from "./requestGate"

type FieldAccess = { source: { va: number }; kind: "read" | "write" | "read_write" | "address" }
type IndexedAccess = FieldAccess & { index: { source: { va: number }; register: string; stride: number } }
type ArrayLayout = { element_type_index: number; element_byte_size: string; count: string; indexed_accesses: IndexedAccess[] }
type BitfieldLayout = { storage_type_index: number; bit_offset: number; bit_size: number }
type BitfieldStorage = { offset: string; byte_size: string; accesses: FieldAccess[] }
type BaseClass = { name: string; type_index: number; offset: string; object_byte_size?: string }
type Enumeration = {
    type_index: number; name: string; underlying_type_index: number; byte_size: number; signed: boolean
    declared_count: number; status: "complete" | "truncated" | "unavailable"
    enumerators: { name: string; value: string }[]
}
type EmbeddedStop = "depth_limit" | "member_limit" | "recursive_type" | "unavailable"
type Field = {
    name: string; offset: string; type_index: number; byte_size: string | null; observed_accesses: FieldAccess[]
    array?: ArrayLayout; bitfield?: BitfieldLayout; enum_type_index?: number
    embedded?: DisplayLayout; embedded_stop?: EmbeddedStop
}
type DisplayLayout = {
    type_index: number
    name: string; kind: "class" | "struct" | "union"; byte_size: string; complete: boolean
    omitted_fields: number; fields: Field[]
    omitted_base_classes?: number; base_classes?: BaseClass[]
    bitfield_storage?: BitfieldStorage[]
}
type Argument = DisplayLayout & {
    position: number; abi_position?: number; by_pointer: boolean; declared_type_index: number
}
type SourceLine = {
    path: string; line_start: number; line_end: number; column_start?: number; column_end?: number
    rva: number; file_offset: number; statement: boolean; checksum?: { algorithm: string; digest: string }
    end_rva?: number
}
type InlineSite = {
    symbol_index: number; inlinee_id: number; name?: string; parent_site?: number
    locations: SourceLine[]
}
type SourceLines = {
    locations: SourceLine[]; inline_sites?: InlineSite[]
    skipped: number; truncated: boolean; warning?: string
}
export type PdbTypeReport = {
    pdb_sha256: string
    types: {
        identity: { name: string; guid: string; age: number }
        procedure_name: string; procedure_rva: number; procedure_size: number; procedure_type: number; procedure_id?: number
        arguments: Argument[]; source_lines?: SourceLines; warnings: string[]
        enumerations?: Enumeration[]; omitted_enumerations?: number
    }
}

type PdbSource = { path: string }
export type PinnedPdb = { path: string; sha256: string }
type Target = { path: string; sessionId: string; addr: number; pdbPath: string; pdbSha256?: string }
const hex = (value: number) => `0x${value.toString(16)}`
const accessLabels = { read: "Read", write: "Write", read_write: "Read/write", address: "Address" }

function accessLinks(accesses: (FieldAccess | IndexedAccess)[], addresses: ReadonlySet<number>, onAssembly: (address: number) => void, storage = false) {
    return accesses.map((access, index) => {
        const label = accessLabels[access.kind]
        const prefix = storage ? "Storage" : "index" in access ? "Indexed" : undefined
        const text = `${prefix ? `${prefix} ${label.toLowerCase()}` : label} ${hex(access.source.va)}`
        return <span key={index} className="mr-2">
            {addresses.has(access.source.va)
                ? <button type="button" onClick={() => onAssembly(access.source.va)}
                          className="text-[var(--color-al-accent)] hover:underline">{text}</button>
                : text}
        </span>
    })
}

export function PdbTypes({ active, path, sessionId, address, imageBase, pick, load, assemblyAddresses, onAssembly, onPdbChanged }: {
    active: boolean; path: string; sessionId: string; address: number | null; imageBase: number
    pick: () => Promise<string | null>
    load: (target: Target, signal: AbortSignal) => Promise<PdbTypeReport>
    assemblyAddresses: ReadonlySet<number>
    onAssembly: (address: number) => void
    onPdbChanged?: (pdb: PinnedPdb | null) => void
}) {
    const [source, setSource] = useState<PdbSource>()
    const [picking, setPicking] = useState(false)
    const [pickError, setPickError] = useState<string>()
    const [result, setResult] = useState<{ source: PdbSource; address: number; report?: PdbTypeReport; error?: string }>()
    const pinnedPdb = useRef<{ source: PdbSource; hash: string } | null>(null)
    const pickRequests = useMemo(() => createRequestGate(), [])
    useEffect(() => () => pickRequests.invalidate(), [pickRequests])
    const changeSource = (path?: string) => {
        pinnedPdb.current = null
        setResult(undefined)
        setSource(path ? { path } : undefined)
        onPdbChanged?.(null)
    }
    const choose = () => runLatestRequest(pickRequests, sessionId, pick, {
        started: () => { setPicking(true); setPickError(undefined) },
        success: picked => { if (picked) changeSource(picked) },
        error: error => setPickError(String(error)),
        settled: () => setPicking(false),
    })

    useEffect(() => {
        if (!active || address === null || !source) return
        const controller = new AbortController()
        const pdbSha256 = pinnedPdb.current?.source === source ? pinnedPdb.current.hash : undefined
        load({ path, sessionId, addr: address, pdbPath: source.path, pdbSha256 }, controller.signal)
            .then(report => {
                if (controller.signal.aborted) return
                pinnedPdb.current = { source, hash: report.pdb_sha256 }
                onPdbChanged?.({ path: source.path, sha256: report.pdb_sha256 })
                setResult({ source, address, report })
            })
            .catch(error => {
                if (!controller.signal.aborted) setResult({ source, address, error: String(error) })
            })
        return () => controller.abort()
    }, [active, address, load, onPdbChanged, path, sessionId, source])

    if (!active) return null
    const current = result?.source === source && result?.address === address ? result : undefined
    const report = current?.report
    const enumNames = new Map(report?.types.enumerations?.map(item => [item.type_index, item.name]))
    return (
        <section aria-label="PDB types" className="p-3 text-xs space-y-3">
            <div className="flex items-center gap-3">
                <button type="button" disabled={address === null || picking} onClick={() => void choose()}
                        className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                    {picking ? "Choosing PDB…" : "Open full PDB…"}
                </button>
                {source && <span className="text-[var(--color-al-text-mute)] truncate" title={source.path}>
                    {source.path.split(/[\\/]/).pop()}
                </span>}
                {source && <button type="button" disabled={picking} onClick={() => changeSource()}
                                   className="text-[var(--color-al-accent)] hover:underline disabled:opacity-50">
                    Remove PDB
                </button>}
            </div>
            {pickError && <p role="alert" className="text-[var(--color-al-warn)]">{pickError}</p>}
            {address === null && <p>Select a function to inspect its declared types.</p>}
            {source && address !== null && !current && <p role="status">Reading PDB types…</p>}
            {current?.error && <p role="alert" className="text-[var(--color-al-warn)]">{current.error}</p>}
            {report && <>
                <div className="space-y-1">
                    <h2 className="text-sm font-semibold">{report.types.procedure_name}</h2>
                    <div className="mono text-[var(--color-al-text-mute)]">
                        RVA {hex(report.types.procedure_rva)} · {report.types.procedure_size} bytes · TPI {hex(report.types.procedure_type)}
                        {report.types.procedure_id !== undefined && ` · IPI ${hex(report.types.procedure_id)}`}
                    </div>
                    <details className="text-[var(--color-al-text-mute)]">
                        <summary className="cursor-pointer">PDB identity</summary>
                        <div className="mono break-all mt-1">{report.types.identity.name} · {report.types.identity.guid} · Age {report.types.identity.age}</div>
                        <div className="mono break-all">SHA-256 {report.pdb_sha256}</div>
                    </details>
                </div>
                {report.types.warnings.map(warning => <p key={warning} role="status" className="text-[var(--color-al-warn)]">{warning}</p>)}
                {report.types.source_lines && <PdbSourceLines source={report.types.source_lines} imageBase={imageBase}
                                                              assemblyAddresses={assemblyAddresses} onAssembly={onAssembly} />}
                {report.types.arguments.length === 0 && <p>This procedure has no supported compound argument layouts.</p>}
                {report.types.arguments.map(argument => (
                    <details key={argument.position} open={argument.position === report.types.arguments[0]?.position}
                             className="border border-[var(--color-al-border)]">
                        <summary className="cursor-pointer px-2 py-2">
                            {argument.position === 0 ? "This pointer" : `Argument ${argument.position}`} · {argument.kind} <span className="mono">{argument.name}{argument.by_pointer ? "*" : ""}</span>
                            { ` · ${argument.byte_size} bytes` }
                        </summary>
                        <p className="px-2 pb-2 text-[var(--color-al-text-mute)]">
                            Declared TPI {hex(argument.declared_type_index)} · Layout TPI {hex(argument.type_index)}
                            {argument.abi_position !== undefined && ` · ABI slot ${argument.abi_position}`}
                            {!argument.complete && " · Incomplete layout"}
                            {argument.omitted_fields > 0 && ` · ${argument.omitted_fields} fields omitted by display limit`}
                            {argument.omitted_base_classes !== undefined && ` · ${argument.omitted_base_classes} bases omitted by display limit`}
                        </p>
                        {renderMembers(argument, { enumNames, assemblyAddresses, onAssembly })}
                    </details>
                ))}
                {report.types.enumerations?.length ? <section aria-label="Declared enumerations" className="space-y-1">
                    <h3 className="font-semibold">Declared enumerations</h3>
                    {report.types.omitted_enumerations !== undefined &&
                        <p>{report.types.omitted_enumerations} enum declarations omitted by report limit.</p>}
                    {report.types.enumerations.map(enumeration =>
                        <PdbEnumeration key={enumeration.type_index} enumeration={enumeration} />)}
                </section> : null}
            </>}
        </section>
    )
}

type MemberNavigation = {
    enumNames: ReadonlyMap<number, string>
    assemblyAddresses: ReadonlySet<number>
    onAssembly: (address: number) => void
}
const embeddedStops: Record<EmbeddedStop, string> = {
    depth_limit: "Embedded type depth limit reached",
    member_limit: "Embedded member report limit reached",
    recursive_type: "Recursive embedded type",
    unavailable: "Embedded type layout unavailable",
}

function renderMembers(layout: DisplayLayout, navigation: MemberNavigation, relative = false): ReactElement {
    const { enumNames, assemblyAddresses, onAssembly } = navigation
    const columnNames = [relative ? "Relative offset" : "Offset", "Member", "Bytes", "TPI type", "Decoded access"]
    return <>
        {layout.base_classes?.length ? <ul aria-label="Declared base classes" className="mono px-2 pb-2">
            {layout.base_classes.map((base, index) => <li key={index}>
                Base {base.name} at {base.offset} · TPI {hex(base.type_index)}
                {base.object_byte_size !== undefined && ` · ${base.object_byte_size}-byte complete type`}
            </li>)}
        </ul> : null}
        <div className="overflow-x-auto">
            <table className="w-full text-left whitespace-nowrap">
                <thead className="bg-[var(--color-al-surface)]">
                    <tr>{columnNames.map(label => <th key={label} scope="col" className="px-2 py-1">{label}</th>)}</tr>
                </thead>
                <tbody className="mono">
                    {layout.fields.flatMap((field, index) => {
                        const nested = field.embedded
                        const accesses = [...field.observed_accesses, ...(field.array?.indexed_accesses ?? [])]
                        const enumName = field.enum_type_index === undefined ? undefined : enumNames.get(field.enum_type_index)
                        const main = <tr key={index} className="border-t border-[var(--color-al-border)]">
                            <td className="px-2 py-1">{field.offset}</td>
                            <td className="px-2 py-1">
                                {field.name}{field.array && `[${field.array.count}]`}
                                {enumName && <small className="block text-[var(--color-al-text-mute)]">enum {enumName}</small>}
                                {field.embedded_stop && <small className="block text-[var(--color-al-warn)]">
                                    {embeddedStops[field.embedded_stop]}</small>}
                                {field.bitfield && <small className="block text-[var(--color-al-text-mute)]"
                                    title={`Storage TPI ${hex(field.bitfield.storage_type_index)}`}>
                                    {field.bitfield.bit_size === 1 ? `Bit ${field.bitfield.bit_offset}`
                                        : `Bits ${field.bitfield.bit_offset}–${field.bitfield.bit_offset + field.bitfield.bit_size - 1}`}
                                </small>}
                            </td>
                            <td className="px-2 py-1">
                                {field.byte_size ?? "Unknown"}
                                {field.array && <small className="block text-[var(--color-al-text-mute)]"
                                    title={`Element TPI ${hex(field.array.element_type_index)}`}>
                                    {field.array.element_byte_size} per element
                                </small>}
                            </td>
                            <td className="px-2 py-1">{hex(field.type_index)}</td>
                            <td className="px-2 py-1">
                                {accesses.length ? accessLinks(accesses, assemblyAddresses, onAssembly) : "—"}
                            </td>
                        </tr>
                        if (!nested) return [main]
                        return [main, <tr key={`embedded-${index}`}><td colSpan={5} className="pl-4 pr-2 pb-2">
                            <details className="border border-[var(--color-al-border)]">
                                <summary className="cursor-pointer px-2 py-1">
                                    {field.name} · {nested.kind} {nested.name} · TPI {hex(nested.type_index)}
                                    {!nested.complete && " · Incomplete layout"}
                                    {nested.omitted_fields > 0 && ` · ${nested.omitted_fields} fields omitted by display limit`}
                                    {nested.omitted_base_classes !== undefined && ` · ${nested.omitted_base_classes} bases omitted by display limit`}
                                </summary>
                                {renderMembers(nested, navigation, true)}
                            </details>
                        </td></tr>]
                    })}
                </tbody>
            </table>
        </div>
        {layout.bitfield_storage?.length ? <ul aria-label="Bitfield storage" className="px-2 py-2 mono">
            {layout.bitfield_storage.map(unit => <li key={unit.offset}>
                <span className="mr-3 text-[var(--color-al-text-mute)]">Bitfield storage at {unit.offset} · {unit.byte_size} bytes</span>
                {accessLinks(unit.accesses, assemblyAddresses, onAssembly, true)}
            </li>)}
        </ul> : null}
    </>
}

function PdbEnumeration({ enumeration }: { enumeration: Enumeration }) {
    const [expanded, setExpanded] = useState(false)
    return <details className="border border-[var(--color-al-border)]"
                    onToggle={event => setExpanded(event.currentTarget.open)}>
        <summary className="cursor-pointer px-2 py-2 break-all">
            <span className="mono">{enumeration.name}</span>
            {` · ${enumeration.signed ? "signed" : "unsigned"} ${enumeration.byte_size * 8}-bit · TPI ${hex(enumeration.type_index)}`}
        </summary>
        {expanded && <div className="px-2 pb-2">
            <p className="text-[var(--color-al-text-mute)]">Underlying TPI {hex(enumeration.underlying_type_index)}</p>
            {enumeration.status === "unavailable" && <p>Enumerator values unavailable.</p>}
            {enumeration.status === "truncated" &&
                <p>Showing {enumeration.enumerators.length} of {enumeration.declared_count} declared values.</p>}
            <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 mono">
                {enumeration.enumerators.map((item, index) => <div key={index} className="contents">
                    <dt className="break-all">{item.name}</dt><dd>{item.value}</dd>
                </div>)}
            </dl>
        </div>}
    </details>
}

type SourceNavigation = {
    imageBase: number; assemblyAddresses: ReadonlySet<number>; onAssembly: (address: number) => void
}

function PdbSourceLines({ source, ...navigation }: { source: SourceLines } & SourceNavigation) {
    const diagnostics = [source.warning, source.truncated && "Source line limit reached.",
        source.skipped > 0 && `${source.skipped.toLocaleString()} source records skipped.`].filter(Boolean)
    const sites = source.inline_sites ?? []
    const siteLabel = (site: InlineSite) => site.name || `Inlinee ${hex(site.inlinee_id)}`
    const labels = new Map(sites.map(site => [site.symbol_index, siteLabel(site)]))
    return <>
        {diagnostics.length > 0 && <p role="status" className="text-[var(--color-al-warn)]">{diagnostics.join(" ")}</p>}
        {source.locations.length > 0 && <details className="border border-[var(--color-al-border)]">
            <summary className="cursor-pointer px-2 py-2">Source lines · {source.locations.length.toLocaleString()}</summary>
            {renderLineTable(source.locations, navigation)}
        </details>}
        {sites.length > 0 && <details className="border border-[var(--color-al-border)]">
            <summary className="cursor-pointer px-2 py-2">Inline sites · {sites.length.toLocaleString()}</summary>
            {sites.map(site => {
                const parent = site.parent_site === undefined ? undefined : labels.get(site.parent_site)
                return <section key={site.symbol_index} className="border-t border-[var(--color-al-border)]">
                    <h4 className="px-2 py-2 break-all font-semibold" title={`PDB symbol ${hex(site.symbol_index)}`}>
                        {parent && <span className="text-[var(--color-al-muted)]">{parent} → </span>}
                        {siteLabel(site)}
                    </h4>
                    {renderLineTable(site.locations, navigation)}
                </section>
            })}
        </details>}
    </>
}

function renderLineTable(lines: SourceLine[], { imageBase, assemblyAddresses, onAssembly }: SourceNavigation) {
    if (lines.length === 0) return <p className="px-2 pb-2">No source ranges recorded.</p>
    return <table className="w-full text-left">
        <thead className="bg-[var(--color-al-surface)]"><tr>
            <th scope="col" className="px-2 py-1">Source location</th>
            <th scope="col" className="px-2 py-1">Code RVA</th>
            <th scope="col" className="px-2 py-1">File offset</th>
        </tr></thead>
        <tbody className="mono">
            {lines.map((line, index) => {
                const address = imageBase + line.rva
                const location = `${line.path}:${line.line_start}${line.column_start === undefined ? "" : `:${line.column_start}`}`
                const checksum = line.checksum && `${line.checksum.algorithm.toUpperCase()} ${line.checksum.digest}`
                const rva = hex(line.rva)
                return <tr key={index} className="border-t border-[var(--color-al-border)]">
                    <td className="px-2 py-1 break-all" title={checksum}>{location}</td>
                    <td className="px-2 py-1 whitespace-nowrap">{Number.isSafeInteger(address) && assemblyAddresses.has(address)
                        ? <button type="button" className="text-[var(--color-al-accent)] hover:underline"
                                  aria-label={`Source line ${line.line_start}, open assembly at RVA ${rva}`}
                                  onClick={() => onAssembly(address)}>{rva}</button>
                        : rva}
                        {line.end_rva !== undefined && <span title="Exclusive end">–{hex(line.end_rva)}</span>}
                    </td>
                    <td className="px-2 py-1 whitespace-nowrap">{hex(line.file_offset)}</td>
                </tr>
            })}
        </tbody>
    </table>
}
