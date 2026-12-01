export type SignatureParameter = { name: string; ty: string }
export type Signature = { return_type: string; parameters: SignatureParameter[] }
export type FunctionSignature = Signature & { rva: number }

const scalarTypes = new Set([
    "void", "bool", "char", "int8_t", "uint8_t", "int16_t", "uint16_t", "int32_t", "uint32_t",
    "int64_t", "uint64_t", "size_t", "uintptr_t", "float", "double",
])

function normalizeType(value: string, allowVoid: boolean) {
    const ty = value.trim().replace(/\s*\*\s*/g, "*")
    const base = ty.replace(/\*+$/, "")
    return scalarTypes.has(base) && ty.length - base.length <= 2 && (allowVoid || ty !== "void") ? ty : null
}

export function parseSignature(returnType: string, parameterList: string): Signature | string {
    const result = normalizeType(returnType, true)
    if (!result) return "Enter a supported return type."
    const list = parameterList.trim()
    const entries = list && list !== "void" ? list.split(",") : []
    if (entries.length > 16) return "A signature can have up to 16 parameters."
    const parameters: SignatureParameter[] = []
    const names = new Set<string>()
    for (const [index, entry] of entries.entries()) {
        const declaration = /^(.+?(?:\s+|\*))([A-Za-z_][A-Za-z0-9_]{0,31})$/.exec(entry.trim())
        const ty = declaration && normalizeType(declaration[1], false)
        if (!declaration || !ty) return `Parameter ${index + 1} needs a supported type and a name.`
        const name = declaration[2]
        if (names.has(name)) return `Parameter name ${name} is already used.`
        names.add(name)
        parameters.push({ ty, name })
    }
    return { return_type: result, parameters }
}

export function formatParameters(signature: Signature) {
    return signature.parameters.map(parameter => `${parameter.ty} ${parameter.name}`).join(", ")
}

export function annotateDeclaration(source: string, engineName: string, name?: string, signature?: Signature) {
    if (!name && !signature) return source
    const lineBreak = source.indexOf("\n")
    const declaration = lineBreak === -1 ? source : source.slice(0, lineBreak)
    const marker = ` ${engineName}(`
    const nameOffset = declaration.indexOf(marker)
    const brace = declaration.lastIndexOf(") {")
    if (nameOffset < 1 || brace < nameOffset + marker.length) return source
    const annotation = declaration.slice(brace + 3)
    if (annotation && !(annotation.startsWith(" /* ") && annotation.endsWith(" */"))) return source
    const returnType = signature?.return_type ?? declaration.slice(0, nameOffset)
    const parameters = signature ? formatParameters(signature) || "void" : declaration.slice(nameOffset + marker.length, brace)
    const body = lineBreak === -1 ? "" : source.slice(lineBreak)
    return `${returnType} ${name ?? engineName}(${parameters}) {${annotation}${body}`
}
