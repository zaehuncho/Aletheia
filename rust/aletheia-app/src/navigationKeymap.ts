export const navigationActions = {
    goTo: "Go to address or name",
    back: "Go back",
    forward: "Go forward",
    toggleBookmark: "Toggle bookmark at current location",
    bookmarks: "Show bookmarks",
    palette: "Open command palette",
} as const

export type NavigationAction = keyof typeof navigationActions
export type NavigationKeymap = Record<NavigationAction, string | null>
export const navigationActionIds = Object.keys(navigationActions) as NavigationAction[]
export const defaultNavigationKeymap: NavigationKeymap = {
    goTo: "Control+G",
    back: "Alt+ArrowLeft",
    forward: "Alt+ArrowRight",
    toggleBookmark: "Control+Shift+B",
    bookmarks: null,
    palette: "Control+K",
}

function validNavigationShortcut(shortcut: string) {
    if (!/^(?:Control(?:\+Alt)?|Alt)(?:\+Shift)?\+(?:[A-Z0-9]|Arrow(?:Left|Right|Up|Down))$/.test(shortcut)) return false
    return !shortcut.startsWith("Control+") || !/[+][ACFORSVXYZ]$/.test(shortcut)
}

export function keyChord(event: Pick<KeyboardEvent, "key" | "ctrlKey" | "altKey" | "shiftKey" | "metaKey">) {
    if (event.metaKey || (!event.ctrlKey && !event.altKey)) return undefined
    const key = event.key.length === 1 ? event.key.toUpperCase() : event.key
    const chord = [event.ctrlKey && "Control", event.altKey && "Alt", event.shiftKey && "Shift", key].filter(Boolean).join("+")
    return validNavigationShortcut(chord) ? chord : undefined
}

export function readNavigationKeymap(serialized: string | null): NavigationKeymap {
    try {
        const stored = serialized === null ? null : JSON.parse(serialized)
        if (!stored || typeof stored !== "object") return defaultNavigationKeymap
        const used = new Set<string>()
        const result = { ...defaultNavigationKeymap }
        for (const action of navigationActionIds) {
            const value: unknown = Object.prototype.hasOwnProperty.call(stored, action) ? stored[action] : result[action]
            if (value === null) { result[action] = null; continue }
            if (typeof value !== "string" || !validNavigationShortcut(value) || used.has(value)) return defaultNavigationKeymap
            used.add(value)
            result[action] = value
        }
        return result
    } catch {
        return defaultNavigationKeymap
    }
}

export function keyLabel(value: string | null) {
    return value?.replace("Control", "Ctrl").replace("Arrow", "") ?? "Unassigned"
}
