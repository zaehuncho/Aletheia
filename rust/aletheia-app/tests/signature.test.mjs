import assert from "node:assert/strict"
import test from "node:test"
import { annotateDeclaration, formatParameters, parseSignature } from "../src/signature.ts"

test("renames and annotates inferred declarations while retaining mapped lines", () => {
    const source = "uint32_t func_1000(uint32_t arg1) {\n    return eax;\n}\n"
    assert.equal(annotateDeclaration(source, "func_1000", "counter"),
        "uint32_t counter(uint32_t arg1) {\n    return eax;\n}\n")
    assert.equal(annotateDeclaration(source, "func_1000", undefined, { return_type: "int32_t", parameters: [] }),
        "int32_t func_1000(void) {\n    return eax;\n}\n")

    const layoutBody = "\n    struct arg1_layout *arg1_view = (struct arg1_layout *)rcx;\n    return arg1_view->field_08;\n}\n"
    assert.equal(annotateDeclaration(`uint32_t func_1000(struct arg1_layout *arg1) {${layoutBody}`,
        "func_1000", "read_record", { return_type: "uint32_t", parameters: [{ ty: "void*", name: "record" }] }),
    `uint32_t read_record(void* record) {${layoutBody}`)
})

test("preserves the PDB destructor annotation when applying an analyst name", () => {
    const source = "void func_1000(struct counter *this) { /* counter::~counter */\n    return;\n}\n"
    assert.equal(annotateDeclaration(source, "func_1000", "destroy_counter"),
        "void destroy_counter(struct counter *this) { /* counter::~counter */\n    return;\n}\n")
})

test("parses typed parameters and canonicalizes pointer spacing", () => {
    const signature = parseSignature("void * ", "uint32_t count, void **buffer, int64_t * values")
    assert.deepEqual(signature, {
        return_type: "void*",
        parameters: [
            { ty: "uint32_t", name: "count" },
            { ty: "void**", name: "buffer" },
            { ty: "int64_t*", name: "values" },
        ],
    })
    assert.equal(formatParameters(signature), "uint32_t count, void** buffer, int64_t* values")
    assert.deepEqual(parseSignature("void", "void"), { return_type: "void", parameters: [] })
})

test("rejects malformed or unsupported signatures", () => {
    for (const [ret, args] of [
        ["char***", ""], ["struct buffer", ""], ["void", "void value"], ["void", "int32_t"],
        ["void", "int32_t value, uint32_t value"], ["void", "uint32_t value,"], ["void", "void* bad-name"],
        ["void", Array.from({ length: 17 }, (_, i) => `uint32_t arg${i}`).join(", ")],
    ]) assert.equal(typeof parseSignature(ret, args), "string", `${ret} (${args})`)
})
