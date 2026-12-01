type SectionMapping = { vaddr: number; vsize: number; raw_ptr: number; raw_size: number; executable: boolean }
export type PeAddressMap = { sections: SectionMapping[]; headerBytes: number; fileBytes: number }

function validWindow(offset: number, size: number, limit: number) {
    return Number.isSafeInteger(offset) && Number.isSafeInteger(size) && offset >= 0
        && size > 0 && offset + size <= limit
}

export function fileOffsetForRva(map: PeAddressMap, rva: number, size = 1): number | undefined {
    if (!validWindow(rva, size, 0x100000000) || rva === 0) return undefined
    const end = rva + size
    const sections = map.sections.filter(section =>
        section.vaddr < end && rva < section.vaddr + Math.max(section.vsize, section.raw_size))
    if (rva < map.headerBytes) {
        const overlapsRawSection = map.sections.some(section => section.raw_ptr && section.raw_size
            && section.raw_ptr < end && rva < section.raw_ptr + section.raw_size)
        return sections.length === 0 && !overlapsRawSection && end <= Math.min(map.headerBytes, map.fileBytes) ? rva : undefined
    }
    if (sections.length !== 1) return undefined
    const section = sections[0]
    const delta = rva - section.vaddr
    const offset = section.raw_ptr + delta
    if (!section.raw_ptr || !validWindow(delta, size, section.raw_size) || !validWindow(offset, size, map.fileBytes)) return undefined
    if (rawSection(map, offset, size) !== section) return undefined
    return offset
}

export function rawSection(map: PeAddressMap, offset: number, size = 1): SectionMapping | undefined {
    if (!validWindow(offset, size, map.fileBytes) || offset < map.headerBytes) return undefined
    const sections = map.sections.filter(section => section.raw_ptr && section.raw_size
        && section.raw_ptr < offset + size && offset < section.raw_ptr + section.raw_size)
    if (sections.length !== 1) return undefined
    const section = sections[0]
    return validWindow(offset - section.raw_ptr, size, section.raw_size) ? section : undefined
}

export function rvaForFileOffset(map: PeAddressMap, offset: number): number | undefined {
    if (!validWindow(offset, 1, map.fileBytes)) return undefined
    if (offset < map.headerBytes && fileOffsetForRva(map, offset) === offset) return offset
    const section = rawSection(map, offset)
    if (!section) return undefined
    const rva = section.vaddr + offset - section.raw_ptr
    return fileOffsetForRva(map, rva) === offset ? rva : undefined
}

export function parseUnsignedAddress(input: string): number | undefined {
    const text = input.trim()
    if (!/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(text)) return undefined
    const value = Number(text)
    return Number.isSafeInteger(value) ? value : undefined
}
