export type EngineSection<T> = {
    stage: number
    value_schema: number
    completeness: "complete" | "partial" | "unsupported" | "failed"
    budget_used: { metric: string; used: number; unit: string; limit?: number }[]
    diagnostics: { code: string; message: string }[]
    value: T | null
}

const outcome: Record<EngineSection<unknown>["completeness"], string> = {
    complete: "Complete",
    partial: "Partial",
    unsupported: "Unsupported input",
    failed: "Analysis failed",
}

export function EngineReportSummary({ section, label, budgetLabel = "Scan budgets" }: {
    section: EngineSection<unknown>
    label?: string
    budgetLabel?: string
}) {
    return <div className="space-y-2 border-b border-[var(--color-al-border)] p-2">
        <p role="status" className={section.completeness === "complete"
            ? "text-[var(--color-al-text-mute)]"
            : "text-[var(--color-al-warn)]"}>
            {label ? label + " · " : ""}{outcome[section.completeness]}
        </p>
        {section.diagnostics.length > 0 && <ul className="space-y-1">
            {section.diagnostics.map(({ code, message }, index) =>
                <li key={code + index} className="break-words">{message}</li>)}
        </ul>}
        {section.budget_used.length > 0 && <details>
            <summary className="cursor-pointer">{budgetLabel}</summary>
            <dl className="grid gap-x-3 pt-1 sm:grid-cols-[auto_1fr]">
                {section.budget_used.map(({ metric, used, unit, limit }) =>
                    <div key={metric} className="contents">
                        <dt>{metric.replaceAll("_", " ")}</dt>
                        <dd>{used.toLocaleString()}{limit === undefined ? "" : " / " + limit.toLocaleString()} {unit}</dd>
                    </div>)}
            </dl>
        </details>}
    </div>
}
