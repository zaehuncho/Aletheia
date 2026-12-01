import { useState } from "react"

type Architecture = "x86" | "x86_64" | "arm" | "arm64" | "risc_v" | "power_pc" | "other"
const architectureNames: Record<Architecture, string> = {
    x86: "x86", x86_64: "x86-64", arm: "ARM", arm64: "ARM64", risc_v: "RISC-V", power_pc: "PowerPC", other: "Other",
}

type Segment = {
    index: number; name: string | null
    address: string; memory_size: string; backed_address: string
    file_offset: string; file_size: string; permissions: string
}
type Image = {
    architecture: Architecture; machine: number; machine_subtype: number | null
    kind: "executable" | "shared_object" | "bundle"; address_bits: number; byte_order: "little" | "big"
    entry: string | null; file_offset: string; file_size: string; segments: Segment[]
}
export type PortableMetadata = { format: "elf" | "mach_o" | "mach_o_universal"; images: Image[]; error: string | null }

const imageKinds: Record<Image["kind"], string> = {
    executable: "Executable", shared_object: "Shared object", bundle: "Bundle",
}

export function PortableImageView({ name, report, busy }: { name: string; report: PortableMetadata; busy: boolean }) {
    const [selected, select] = useState(0)
    const image = report.images[selected]
    return (
        <main className="flex-1 min-h-0 overflow-auto selectable-text" aria-label="Image mappings" aria-busy={busy}>
            <div className="mx-auto max-w-6xl p-5 space-y-4">
                <div className="flex flex-wrap items-center gap-3">
                    <h1 className="text-base font-semibold">{name}</h1>
                    {report.images.length > 1 && <label className="flex items-center gap-2 text-xs">
                        Slice
                        <select value={selected} onChange={event => select(Number(event.target.value))}
                                className="rounded border border-[var(--color-al-border)] bg-[var(--color-al-surface)] p-1">
                            {report.images.map((candidate, index) => (
                                <option key={candidate.file_offset} value={index}>
                                    {architectureNames[candidate.architecture]} · file {candidate.file_offset}
                                </option>
                            ))}
                        </select>
                    </label>}
                </div>
                {report.error && <p role="alert" className="text-xs text-[var(--color-al-warn)]">{report.error}</p>}
                {image && <>
                    <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-xs">
                        <dt>Architecture</dt><dd>{architectureNames[image.architecture]} · {image.address_bits}-bit · {image.byte_order}-endian</dd>
                        <dt>Image type</dt><dd>{imageKinds[image.kind]}</dd>
                        <dt>Machine</dt><dd className="mono">0x{image.machine.toString(16)}
                            {image.machine_subtype !== null && ` · subtype 0x${image.machine_subtype.toString(16)}`}</dd>
                        <dt>Entry VA</dt><dd className="mono">{image.entry ?? "Unavailable"}</dd>
                        <dt>Image file range</dt><dd className="mono">{image.file_offset} + {image.file_size} bytes</dd>
                    </dl>
                    <div className="overflow-x-auto rounded border border-[var(--color-al-border)]">
                        <table className="w-full whitespace-nowrap text-left text-xs">
                            <caption className="px-3 py-2 text-left font-semibold">Load segments</caption>
                            <thead className="bg-[var(--color-al-surface)]">
                                <tr>{["Segment", "Access", "Virtual start", "Memory size", "Backed start", "File offset", "File size"]
                                    .map(label => <th key={label} scope="col" className="px-3 py-2">{label}</th>)}</tr>
                            </thead>
                            <tbody className="mono">
                                {image.segments.map(segment => <tr key={segment.index} className="border-t border-[var(--color-al-border)]">
                                    {[segment.name || `PT_LOAD ${segment.index}`, segment.permissions, segment.address, segment.memory_size,
                                        ...(segment.file_size === "0x0" ? ["—", "—"] : [segment.backed_address, segment.file_offset]), segment.file_size]
                                        .map((value, column) => <td key={column} className="px-3 py-1.5">{value}</td>)}
                                </tr>)}
                            </tbody>
                        </table>
                    </div>
                    <p className="text-xs text-[var(--color-al-text-mute)]">This format currently supports load mapping inspection.</p>
                </>}
            </div>
        </main>
    )
}
