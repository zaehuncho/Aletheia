import { useEffect, useMemo, useRef, useState } from "react"
import type { BasicBlock, Instruction } from "./App"

const PAGE_NODES = 24
const COLUMNS = 3
const NODE_WIDTH = 174
const NODE_HEIGHT = 54
const PITCH_X = 216
const PITCH_Y = 108
const PAD = 20
const hex = (value: number) => `0x${value.toString(16)}`
const link = "text-[var(--color-al-accent)] hover:underline disabled:opacity-40 disabled:no-underline"

type RankedBlock = { block: BasicBlock; rank: number }
type GraphNode = { block: BasicBlock; x: number; y: number }

function rankBlocks(blocks: BasicBlock[], entry: number | undefined) {
    const byAddress = new Map(blocks.map(block => [block.start, block]))
    const seeds = [...(entry === undefined ? [] : [entry]), ...byAddress.keys()]
    const seen = new Set<number>()
    const result: RankedBlock[] = []
    let nextRank = 0
    for (const seed of seeds) {
        const root = byAddress.get(seed)
        if (!root || seen.has(seed)) continue
        const queue: RankedBlock[] = [{ block: root, rank: nextRank }]
        seen.add(seed)
        for (const node of queue) {
            result.push(node)
            nextRank = node.rank + 1
            for (const address of node.block.succs) {
                const child = byAddress.get(address)
                if (child && !seen.has(address)) {
                    seen.add(address)
                    queue.push({ block: child, rank: node.rank + 1 })
                }
            }
        }
    }
    return { result, byAddress }
}

function placeBlocks(blocks: RankedBlock[]) {
    let row = -1, column = 0, rank = -1
    const nodes = blocks.map(item => {
        if (item.rank !== rank || column === COLUMNS) {
            rank = item.rank
            column = 0
            row += 1
        }
        return { block: item.block, x: PAD + PITCH_X * column++, y: PAD + PITCH_Y * row }
    })
    return { nodes, width: Math.max(0, ...nodes.map(node => node.x + NODE_WIDTH)) + 64,
        height: PAD * 2 + NODE_HEIGHT + PITCH_Y * Math.max(0, row) }
}

function Edges({ nodes, width, height, selected }: {
    nodes: GraphNode[]; width: number; height: number; selected?: number
}) {
    const canvas = useRef<HTMLCanvasElement>(null)
    useEffect(() => {
        const surface = canvas.current
        const ctx = surface?.getContext("2d")
        if (!surface || !ctx) return
        const density = Math.min(window.devicePixelRatio || 1, 2)
        surface.width = Math.ceil(width * density)
        surface.height = Math.ceil(height * density)
        ctx.scale(density, density)
        const style = getComputedStyle(surface)
        const accent = style.getPropertyValue("--color-al-accent").trim() || "#7dd3fc"
        const muted = style.getPropertyValue("--color-al-text-mute").trim() || "#8493a5"
        const lookup = new Map(nodes.map(node => [node.block.start, node]))
        let backLane = 0
        for (const from of nodes) {
            for (const target of new Set(from.block.succs)) {
                const to = lookup.get(target)
                if (!to) continue
                ctx.strokeStyle = ctx.fillStyle = from.block.start === selected || target === selected ? accent : muted
                ctx.globalAlpha = from.block.start === selected || target === selected ? 1 : 0.55
                ctx.lineWidth = 1.5
                ctx.beginPath()
                const downward = to.y > from.y
                let x, y
                if (downward) {
                    const startX = from.x + NODE_WIDTH / 2
                    const startY = from.y + NODE_HEIGHT
                    x = to.x + NODE_WIDTH / 2
                    y = to.y
                    const mid = startY + Math.min(32, (y - startY) / 2)
                    ctx.moveTo(startX, startY)
                    ctx.bezierCurveTo(startX, mid, x, y - 12, x, y)
                } else {
                    x = to.x + NODE_WIDTH
                    y = to.y + NODE_HEIGHT / 2
                    const lane = width - 14 - (backLane++ % 6) * 7
                    ctx.moveTo(from.x + NODE_WIDTH, from.y + NODE_HEIGHT / 2 + 8)
                    ctx.bezierCurveTo(lane, from.y + NODE_HEIGHT / 2 + 8, lane, y, x, y)
                }
                ctx.stroke()
                ctx.beginPath()
                ctx.moveTo(x, y)
                ctx.lineTo(downward ? x - 4 : x + 7, downward ? y - 7 : y - 4)
                ctx.lineTo(downward ? x + 4 : x + 7, downward ? y - 7 : y + 4)
                ctx.closePath()
                ctx.fill()
            }
        }
    }, [nodes, width, height, selected])
    return <canvas ref={canvas} aria-hidden="true" className="pointer-events-none absolute inset-0" style={{ width, height }} />
}

export function ControlFlowGraph({ blocks, instructions, entry, selected, partial, onSelect, onAssembly, covered }: {
    blocks: BasicBlock[]; instructions: Instruction[]; entry?: number; selected?: number; partial: boolean
    onSelect: (address: number) => void; onAssembly: (address: number) => void
    covered?: ReadonlySet<number>
}) {
    const { result, byAddress } = useMemo(() => rankBlocks(blocks, entry), [blocks, entry])
    const [manual, setManual] = useState<{ selected?: number; page: number } | null>(null)
    const selectedIndex = selected === undefined ? -1 : result.findIndex(node => node.block.start === selected)
    const pageCount = Math.ceil(result.length / PAGE_NODES)
    const activePage = Math.floor(Math.max(0, selectedIndex) / PAGE_NODES)
    const page = Math.min(pageCount - 1, manual?.selected === selected ? (manual?.page ?? activePage) : activePage)
    const start = page * PAGE_NODES
    const { nodes, width, height } = useMemo(() => placeBlocks(result.slice(start, start + PAGE_NODES)), [result, start])
    const instructionByAddress = useMemo(() => new Map(instructions.map(instruction => [instruction.address, instruction])), [instructions])
    const focus = selected === undefined ? undefined : byAddress.get(selected)
    const choose = (address: number) => { setManual(null); onSelect(address) }
    if (!result.length) return <p className="p-3 text-xs text-[var(--color-al-text-mute)]">No analyzed blocks to graph.</p>
    return <section aria-label="Control flow graph" className="space-y-2 p-2 text-xs">
        <div className="flex flex-wrap items-center gap-3 text-[var(--color-al-text-mute)]">
            {pageCount > 1 && <>
                <button type="button" className={link} disabled={page === 0} onClick={() => setManual({ selected, page: page - 1 })}>Previous blocks</button>
                <button type="button" className={link} disabled={page + 1 === pageCount} onClick={() => setManual({ selected, page: page + 1 })}>Next blocks</button>
            </>}
            <span>{start + 1}–{Math.min(start + PAGE_NODES, result.length)} of {result.length} blocks</span>
            {partial && <span role="status">Partial traversal</span>}
            {focus && <button type="button" className={link} onClick={() => onAssembly(focus.start)}>Open block in assembly</button>}
        </div>
        {focus && <div className="flex flex-wrap gap-x-3 gap-y-1" aria-label="Selected block successors">
            <span className="text-[var(--color-al-text-mute)]">Successors</span>
            {focus.succs.length === 0 && <span className="text-[var(--color-al-text-mute)]">None observed</span>}
            {Array.from(new Set(focus.succs)).map(address => byAddress.has(address)
                ? <button type="button" key={address} className={`mono ${link}`} onClick={() => choose(address)}>{hex(address)}</button>
                : <span key={address} className="mono text-[var(--color-al-text-mute)]">{hex(address)} (outside graph)</span>)}
        </div>}
        <div className="overflow-auto rounded border border-[var(--color-al-border)] bg-[var(--color-al-bg)]">
            <div className="relative" style={{ width, height }}>
                <Edges nodes={nodes} width={width} height={height} selected={selected} />
                {nodes.map(({ block, x, y }) => {
                    const first = instructionByAddress.get(block.start)
                    const observed = covered?.has(block.start)
                    return <button type="button" key={block.start} aria-pressed={selected === block.start}
                                   aria-label={`Select graph block at ${hex(block.start)}${observed ? " (recorded coverage)" : ""}`}
                                   data-covered={observed || undefined} onClick={() => choose(block.start)}
                                   style={{ left: x, top: y, width: NODE_WIDTH, height: NODE_HEIGHT }}
                                   className={`absolute rounded border px-2 text-left mono ${selected === block.start
                                       ? "border-[var(--color-al-accent)] bg-[var(--color-al-surface-2)]"
                                       : "border-[var(--color-al-border)] bg-[var(--color-al-surface)] hover:border-[var(--color-al-accent)]"}`}>
                        <span className="block font-semibold">
                            {observed && <span aria-hidden="true" className="mr-1 text-[var(--color-al-ok)]">●</span>}
                            {hex(block.start)} · {block.instructions.length} insn
                        </span>
                        {first && <span className="block truncate text-[var(--color-al-text-mute)]">{first.mnemonic} {first.op_str}</span>}
                    </button>
                })}
            </div>
        </div>
    </section>
}
