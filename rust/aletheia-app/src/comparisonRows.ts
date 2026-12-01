export const MAX_COMPARISON_LINES = 1200

export type ComparisonInstruction = { address: number; bytes: string; mnemonic: string; op_str: string }
export type ComparisonFunction = {
    source: string
    source_locations?: { line: number; address: number }[]
    instructions: ComparisonInstruction[]
    warnings: string[]
}

export type ComparisonLine = { line: number; text: string; address?: number; instruction?: ComparisonInstruction }
export type ComparisonRow = { original?: ComparisonLine; recovered?: ComparisonLine; equal: boolean }

export function parseFunctionAddress(text: string): number | null {
    const value = text.trim()
    if (!/^(?:0x)?[0-9a-f]{1,14}$/i.test(value)) return null
    const address = Number.parseInt(value.replace(/^0x/i, ""), 16)
    return Number.isSafeInteger(address) ? address : null
}

function sourceLines(fn: ComparisonFunction) {
    const source = fn.source.replace(/\r?\n$/, "")
    const text = source ? source.split(/\r?\n/, MAX_COMPARISON_LINES + 1) : []
    const locations = new Map(fn.source_locations?.map(({ line, address }) => [line, address]))
    const instructions = new Map(fn.instructions.map(instruction => [instruction.address, instruction]))
    const lines: ComparisonLine[] = text.slice(0, MAX_COMPARISON_LINES).map((content, index) => {
        const line = index + 1
        const address = locations.get(line)
        return { line, text: content, address, instruction: address === undefined ? undefined : instructions.get(address) }
    })
    return { lines, truncated: text.length > MAX_COMPARISON_LINES }
}

export function compareFunctions(original: ComparisonFunction, recovered: ComparisonFunction) {
    const left = sourceLines(original)
    const right = sourceLines(recovered)
    const n = left.lines.length, m = right.lines.length, stride = m + 1
    // Bound the longest-common-subsequence table by the displayed line limit.
    const common = new Uint16Array((n + 1) * stride)
    for (let i = n - 1; i >= 0; i--) {
        for (let j = m - 1; j >= 0; j--) {
            const cell = i * stride + j
            common[cell] = left.lines[i].text === right.lines[j].text
                ? common[cell + stride + 1] + 1
                : Math.max(common[cell + stride], common[cell + 1])
        }
    }

    const rows: ComparisonRow[] = []
    let i = 0, j = 0
    while (i < n || j < m) {
        const startI = i, startJ = j
        // Align the unchanged anchors. Group intervening removals and additions into one hunk.
        while (i < n && j < m && left.lines[i].text !== right.lines[j].text) {
            const cell = i * stride + j
            if (common[cell + stride] >= common[cell + 1]) i++
            else j++
        }
        if (i === n) j = m
        if (j === m) i = n
        for (let offset = 0; offset < Math.max(i - startI, j - startJ); offset++) {
            rows.push({
                original: startI + offset < i ? left.lines[startI + offset] : undefined,
                recovered: startJ + offset < j ? right.lines[startJ + offset] : undefined,
                equal: false,
            })
        }
        if (i < n && j < m) rows.push({ original: left.lines[i++], recovered: right.lines[j++], equal: true })
    }
    return { rows, truncated: left.truncated || right.truncated }
}
