import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import { bookmarkKey, locationLabel, maxBookmarks } from "./navigation"
import type { Bookmark, Location, resolveLocation } from "./navigation"
import { defaultNavigationKeymap, keyChord, keyLabel, navigationActionIds, navigationActions, readNavigationKeymap } from "./navigationKeymap"
import type { NavigationAction, NavigationKeymap } from "./navigationKeymap"

const button = "rounded px-2 py-1 hover:bg-[var(--color-al-surface-2)] hover:text-[var(--color-al-accent)] disabled:opacity-40"
const inputStyle = "mono min-w-48 flex-1 rounded border border-[var(--color-al-border)] bg-[var(--color-al-bg)] px-2 py-1"
const keymapStorage = "al.navigationKeymap"
type Panel = "goTo" | "bookmarks" | "palette" | "shortcuts"
type BookmarkControls = {
    items: Bookmark[]; current?: Bookmark; onToggle: (bookmark: Bookmark) => void
    locate: (bookmark: Bookmark) => Location; name: (bookmark: Bookmark) => string | undefined
}

export function NavigationBar({ disabled, previous, next, resolve, onNavigate, onBack, onForward, bookmarks }: {
    disabled: boolean; previous?: Location; next?: Location
    resolve: (query: string) => ReturnType<typeof resolveLocation>
    onNavigate: (location: Location) => void; onBack: () => void; onForward: () => void
    bookmarks?: BookmarkControls
}) {
    const [panel, setPanel] = useState<Panel | null>(null)
    const [query, setQuery] = useState("")
    const [error, setError] = useState("")
    const [matches, setMatches] = useState<Location[]>([])
    const [commandQuery, setCommandQuery] = useState("")
    const [commandIndex, setCommandIndex] = useState(0)
    const [keymap, setKeymap] = useState<NavigationKeymap>(() => {
        try { return readNavigationKeymap(localStorage.getItem(keymapStorage)) } catch { return defaultNavigationKeymap }
    })
    const [capture, setCapture] = useState<NavigationAction | null>(null)
    const [shortcutError, setShortcutError] = useState("")
    const input = useRef<HTMLInputElement>(null)
    const goButton = useRef<HTMLButtonElement>(null)
    const commandButton = useRef<HTMLButtonElement>(null)
    const bookmarkButton = useRef<HTMLButtonElement>(null)
    const panelBody = useRef<HTMLDivElement>(null)
    const open = useCallback((nextPanel: Panel) => {
        setPanel(nextPanel)
        setMatches([])
        setError("")
        setCommandQuery("")
        setCommandIndex(0)
        setCapture(null)
        setShortcutError("")
    }, [])
    const close = () => {
        setPanel(null)
        setMatches([])
        setError("")
        setCapture(null)
        if (panel === "goTo") goButton.current?.focus()
        else if (panel === "bookmarks") bookmarkButton.current?.focus()
        else commandButton.current?.focus()
    }
    const choose = (location: Location) => { onNavigate(location); close() }
    const bookmark = bookmarks?.current
    const alreadyBookmarked = bookmark !== undefined && bookmarks?.items.some(item => bookmarkKey(item) === bookmarkKey(bookmark))
    const canToggle = bookmark !== undefined && (alreadyBookmarked || (bookmarks?.items.length ?? 0) < maxBookmarks)
    const actions = useMemo<Record<NavigationAction, (() => void) | undefined>>(() => ({
        goTo: () => open("goTo"),
        back: previous ? onBack : undefined,
        forward: next ? onForward : undefined,
        toggleBookmark: bookmarks && bookmark && canToggle ? () => bookmarks.onToggle(bookmark) : undefined,
        bookmarks: bookmarks ? () => open("bookmarks") : undefined,
        palette: () => open("palette"),
    }), [open, previous, onBack, next, onForward, bookmarks, bookmark, canToggle])
    const commands = [
        ...navigationActionIds.filter(action => action !== "palette").map(action => ({
            id: action, label: action === "toggleBookmark" && alreadyBookmarked ? "Remove bookmark at current location" : navigationActions[action],
            action: actions[action], shortcut: keymap[action],
        })),
        { id: "shortcuts", label: "Configure navigation shortcuts", action: () => open("shortcuts"), shortcut: null },
    ].filter(command => command.action && command.label.toLowerCase().includes(commandQuery.trim().toLowerCase()))
    const cursor = Math.min(commandIndex, commands.length - 1)

    const updateShortcut = (action: NavigationAction, shortcut: string | null) => {
        const conflict = shortcut === null ? undefined : navigationActionIds.find(id => id !== action && keymap[id] === shortcut)
        if (conflict) {
            setShortcutError(`${keyLabel(shortcut)} is assigned to ${navigationActions[conflict]}.`)
            return
        }
        setKeymap(previous => ({ ...previous, [action]: shortcut }))
        setCapture(null)
        setShortcutError("")
    }

    useEffect(() => {
        if (panel === "goTo" || panel === "palette") { input.current?.focus(); input.current?.select() }
        else if (panel) panelBody.current?.focus()
    }, [panel])
    useEffect(() => { try { localStorage.setItem(keymapStorage, JSON.stringify(keymap)) } catch {} }, [keymap])
    useEffect(() => {
        const onKey = (event: KeyboardEvent) => {
            if (disabled || capture || event.defaultPrevented || event.isComposing || event.repeat || event.getModifierState("AltGraph")) return
            const shortcut = keyChord(event)
            const action = shortcut === undefined ? undefined : navigationActionIds.find(id => keymap[id] === shortcut)
            if (!action || !actions[action]) return
            const editing = event.target instanceof Element && event.target.closest("input, textarea, select, [contenteditable='true']")
            if (editing && action !== "goTo" && action !== "palette") return
            event.preventDefault()
            if (action === panel && (panel === "goTo" || panel === "palette")) {
                input.current?.focus()
                input.current?.select()
                return
            }
            actions[action]()
        }
        window.addEventListener("keydown", onKey)
        return () => window.removeEventListener("keydown", onKey)
    }, [disabled, capture, keymap, actions, panel])

    const submitCommand = (index: number) => {
        const command = commands[index]
        if (!command || disabled) return
        if (command.id === "back" || command.id === "forward" || command.id === "toggleBookmark") close()
        command.action?.()
    }
    return <nav aria-label="Analyst navigation" className="shrink-0 border-b border-[var(--color-al-border)] bg-[var(--color-al-surface)] px-2 py-0.5 text-[11px]"
                onKeyDown={event => {
                    if (panel && event.key === "Escape") { event.stopPropagation(); close() }
                }}>
        <div className="flex flex-wrap items-center gap-1">
            <button type="button" className={button} title={previous ? `Back to ${locationLabel(previous)}` : "Back"}
                    aria-keyshortcuts={keymap.back ?? undefined} disabled={disabled || !previous} onClick={onBack}>Back</button>
            <button type="button" className={button} title={next ? `Forward to ${locationLabel(next)}` : "Forward"}
                    aria-keyshortcuts={keymap.forward ?? undefined} disabled={disabled || !next} onClick={onForward}>Forward</button>
            <button type="button" ref={goButton} className={button} aria-expanded={panel === "goTo"} aria-keyshortcuts={keymap.goTo ?? undefined}
                    disabled={disabled} onClick={() => panel === "goTo" ? close() : open("goTo")}>Go to</button>
            {bookmarks && <>
                <button type="button" className={button} aria-pressed={Boolean(alreadyBookmarked)} aria-keyshortcuts={keymap.toggleBookmark ?? undefined}
                        title={bookmarks.items.length >= maxBookmarks && !alreadyBookmarked ? `Project limit is ${maxBookmarks} bookmarks` : undefined}
                        disabled={disabled || !canToggle} onClick={actions.toggleBookmark}>Bookmark</button>
                <button type="button" ref={bookmarkButton} className={button} aria-expanded={panel === "bookmarks"}
                        aria-keyshortcuts={keymap.bookmarks ?? undefined} disabled={disabled}
                        onClick={() => panel === "bookmarks" ? close() : open("bookmarks")}>Bookmarks</button>
            </>}
            <button type="button" ref={commandButton} className={button} aria-label="Command palette" aria-expanded={panel === "palette"}
                    aria-keyshortcuts={keymap.palette ?? undefined} disabled={disabled}
                    onClick={() => panel === "palette" ? close() : open("palette")}>Commands</button>
        </div>
        {panel === "goTo" && <form aria-label="Go to address or function name" className="gap-2 px-2 pb-2 pt-1" onSubmit={event => {
            event.preventDefault()
            if (disabled) return
            const result = resolve(query)
            setError(result.error ?? "")
            if (result.locations?.length === 1) choose(result.locations[0])
            else setMatches(result.locations ?? [])
        }}>
            <div className="flex flex-wrap items-center gap-2">
                <input ref={input} aria-label="Address or function name" spellCheck={false} value={query}
                       placeholder="VA, rva:0x1000, file:0x400, or function name"
                       className={inputStyle}
                       onChange={event => { setQuery(event.target.value); setMatches([]); setError("") }} />
                <button type="submit" className={button} disabled={disabled}>Go</button>
            </div>
            {error && <p role="alert" className="mt-1 text-[var(--color-al-warn)]">{error}</p>}
            {matches.length > 1 && <div className="mt-1 max-h-28 overflow-auto">
                <p className="text-[var(--color-al-text-mute)]">Multiple functions match. Choose an address.</p>
                <ul className="flex flex-wrap gap-1">
                    {matches.map(location => <li key={locationLabel(location)}>
                        <button type="button" className={`mono ${button}`} disabled={disabled}
                                onClick={() => choose(location)}>{locationLabel(location)}</button>
                    </li>)}
                </ul>
            </div>}
        </form>}
        {panel === "bookmarks" && bookmarks && <div ref={panelBody} tabIndex={-1} aria-label="Project bookmarks"
                className="max-h-40 overflow-auto px-2 pb-2 pt-1">
            {!bookmarks.items.length && <p className="text-[var(--color-al-text-mute)]">No bookmarks in this project.</p>}
            <ul>
                {bookmarks.items.map(item => {
                    const location = bookmarks.locate(item)
                    const label = locationLabel(location)
                    const name = bookmarks.name(item)
                    return <li key={bookmarkKey(item)} className="flex items-center gap-1">
                        <button type="button" disabled={disabled} className={`mono ${button}`}
                                onClick={() => choose(location)}>{label}{name ? ` · ${name}` : ""}</button>
                        <button type="button" disabled={disabled} className={button} aria-label={`Remove bookmark at ${label}`}
                                onClick={() => bookmarks.onToggle(item)}>Remove</button>
                    </li>
                })}
            </ul>
        </div>}
        {panel === "palette" && <form aria-label="Command palette" className="px-2 pb-2 pt-1" onSubmit={event => {
            event.preventDefault(); submitCommand(cursor)
        }}>
            <input ref={input} aria-label="Search commands" placeholder="Search commands…" className={`${inputStyle} w-full`}
                   value={commandQuery} onChange={event => { setCommandQuery(event.target.value); setCommandIndex(0) }}
                   onKeyDown={event => {
                       if (!commands.length || !["ArrowUp", "ArrowDown"].includes(event.key)) return
                       event.preventDefault()
                       const direction = event.key === "ArrowUp" ? -1 : 1
                       setCommandIndex((cursor + direction + commands.length) % commands.length)
                   }} />
            {!commands.length && <p className="py-1 text-[var(--color-al-text-mute)]">No matching commands.</p>}
            <ul className="mt-1 max-h-40 overflow-auto">
                {commands.map((command, index) => <li key={command.id}>
                    <button type="button" disabled={disabled} aria-current={index === cursor || undefined}
                            className={`${button} flex w-full justify-between gap-2 text-left ${index === cursor ? "bg-[var(--color-al-surface-2)]" : ""}`}
                            onClick={() => submitCommand(index)}>
                        <span>{command.label}</span>
                        {command.shortcut && <kbd className="mono text-[var(--color-al-text-mute)]">{keyLabel(command.shortcut)}</kbd>}
                    </button>
                </li>)}
            </ul>
        </form>}
        {panel === "shortcuts" && <div ref={panelBody} tabIndex={-1} aria-label="Navigation shortcuts"
                className="max-h-52 overflow-auto px-2 pb-2 pt-1">
            <ul>
                {navigationActionIds.map(action => <li key={action} className="flex flex-wrap items-center gap-1">
                    <span className="min-w-52">{navigationActions[action]}</span>
                    <button type="button" className={`mono ${button}`}
                            aria-label={`Change shortcut for ${navigationActions[action]}`}
                            onClick={() => { setCapture(action); setShortcutError("") }}
                            onBlur={() => { if (capture === action) setCapture(null) }}
                            onKeyDown={event => {
                                if (capture !== action || event.key === "Tab") return
                                event.preventDefault()
                                event.stopPropagation()
                                if (event.key === "Escape") { setCapture(null); setShortcutError(""); return }
                                if (["Control", "Alt", "Shift", "Meta"].includes(event.key)) return
                                const shortcut = event.getModifierState("AltGraph") ? undefined : keyChord(event)
                                if (shortcut) updateShortcut(action, shortcut)
                                else setShortcutError("Use Ctrl or Alt with a letter, digit, or arrow key. Choose an unreserved shortcut.")
                            }}>{capture === action ? "Press shortcut…" : keyLabel(keymap[action])}</button>
                    <button type="button" className={button} disabled={keymap[action] === null}
                            aria-label={`Disable shortcut for ${navigationActions[action]}`}
                            onClick={() => updateShortcut(action, null)}>Disable</button>
                </li>)}
            </ul>
            {shortcutError && <p role="alert" className="py-1 text-[var(--color-al-warn)]">{shortcutError}</p>}
            <button type="button" className={button} onClick={() => { setKeymap(defaultNavigationKeymap); setCapture(null); setShortcutError("") }}>
                Reset navigation shortcuts
            </button>
        </div>}
    </nav>
}
