//! The harness runtime the emitted C is linked with (design section 5,
//! outcome 4): the memory hooks, the direct-call forwarders, the export
//! table of the candidate DLL, and `aletheia_rt_image_base`.
//!
//! - `load_uN` / `store_uN` access the address as given, except an address
//!   inside the original image's preferred-base range, which is translated
//!   into the module copy the oracle child loads (it stores the copy's
//!   load address in `aletheia_rt_image_base`). Every access is one
//!   `volatile` access of exactly N bits.
//! - `aletheia_call_<rva>` forwards to the recompiled C of the identity at
//!   that RVA in the same batch (direct calls keyed by image and function
//!   identity), casting each recovered argument to the callee's parameter
//!   type. A hook without such a callee is a stub that fails fast; rows that
//!   use one are refused before execution, so a stub is never called.
//! - `aletheia_import_<module>__<symbol>` calls, through the pinned
//!   prototype, the function in slot `k` of the exported dispatch table
//!   `aletheia_rt_imports`. The candidate has no import table: the oracle
//!   child fills the table before the first case with what the frozen DLL's
//!   own interposed IAT slot of the same `dll!symbol` holds (the logging
//!   thunk, the bump allocator, or the forwarded C runtime function), after
//!   checking that the exported `aletheia_rt_import_names` (`dll!symbol`
//!   per slot, NUL-separated) equals the runner's list. A zero slot fails
//!   fast. An import hook the scorer refused is a stub.
//! - `aletheia_image_address(rva)` returns the module copy's address of
//!   `rva` (`aletheia_rt_image_base + rva`), the same image data the native
//!   function's RIP-relative `lea` reaches in the frozen DLL. It never
//!   yields a code pointer or an address outside the image: an RVA at or
//!   past `SizeOfImage`, an RVA inside an executable section (rounded up to
//!   its page), or an unset image base executes `ud2`, an illegal
//!   instruction the oracle child records as the case's fault
//!   (`0xc000001d`), so the comparison sees it as a divergence.
//! - Each identity in the batch is exported by name from its `func_<rva>`
//!   definition (`/EXPORT:name=func_<rva>`), so the emitted source is
//!   compiled unchanged. A non-identity callee's C (round 6, a static
//!   function an identity calls, [`super::score`]) is linked into the same
//!   DLL and declared here so a direct-call hook can forward to it, but it
//!   is never exported: it is no row.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::contract::Prototype;
use crate::oracle::runner::{IMPORT_NAMES, IMPORT_SLOTS};

/// One function of the batch: identity name and emitted definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchFunction {
    pub identity: String,
    pub definition: Prototype,
}

/// A hook the batch needs a definition for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDefinition {
    /// Forward to the batch function at this RVA.
    Forward { hook: Prototype, callee: Prototype },
    /// Never called: fail fast.
    Stub { hook: Prototype },
    /// Call slot `index` of the dispatch table with the pinned prototype
    /// `hook` ([`super::imports::Resolved::prototype`]).
    Import { hook: Prototype, index: usize },
}

/// Why a direct-call hook cannot forward to `callee`, if it cannot.
pub fn forward_issue(hook: &Prototype, callee: &Prototype) -> Option<&'static str> {
    if callee.parameters.len() > hook.parameters.len() {
        return Some("direct_call:arity");
    }
    if hook.result != "void" && callee.result == "void" {
        return Some("direct_call:result");
    }
    None
}

fn cast(value: &str, from: &str, to: &str) -> String {
    let pointer = |ty: &str| ty.ends_with('*');
    match (pointer(from), pointer(to)) {
        (false, true) => format!("({to})(uintptr_t)({value})"),
        (true, false) => format!("({to})(uintptr_t)({value})"),
        _ => format!("({to})({value})"),
    }
}

fn parameter_list(types: &[String]) -> String {
    if types.is_empty() {
        "void".to_owned()
    } else {
        types
            .iter()
            .enumerate()
            .map(|(index, ty)| format!("{ty} a{index}"))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn declaration(prototype: &Prototype) -> String {
    let parameters = if prototype.parameters.is_empty() {
        "void".to_owned()
    } else {
        prototype.parameters.join(", ")
    };
    format!(
        "extern {} {}({parameters});",
        prototype.result, prototype.name
    )
}

/// The C string literal of the dispatch names: `dll!symbol` per slot, each
/// followed by a NUL written `\000` (a full octal escape, so a following
/// digit is never part of it); the literal's own NUL ends the list.
fn names_literal(imports: &[(String, String)]) -> String {
    let mut literal = String::from("\"");
    for (dll, symbol) in imports {
        let _ = write!(literal, "{dll}!{symbol}\\000");
    }
    literal.push('"');
    literal
}

/// The page-rounded `[start, end)` RVA range of every executable section
/// of the frozen DLL (code and execute characteristics; the end is the
/// larger of the virtual and raw sizes, rounded up to 4 KiB, since the rest
/// of the last page is mapped executable too).
pub fn executable_ranges(sections: &[crate::identity::image::SectionInfo]) -> Vec<(u64, u64)> {
    sections
        .iter()
        .filter(|section| section.is_executable())
        .map(|section| {
            let start = u64::from(section.virtual_address);
            let size = u64::from(section.virtual_size.max(section.raw_size));
            (start, (start + size).next_multiple_of(0x1000))
        })
        .collect()
}

/// The image-address hook of the runtime ([`source`]).
fn image_address_hook(executable: &[(u64, u64)]) -> String {
    let mut text = String::from(
        "uint64_t aletheia_image_address(uint32_t rva)\n{\n\
         \x20   if (aletheia_rt_image_base == 0 || (uint64_t)rva >= ALETHEIA_RT_IMAGE_SIZE) {\n\
         \x20       __ud2();\n\
         \x20   }\n",
    );
    for (start, end) in executable {
        let _ = writeln!(
            text,
            "    if (rva >= {start:#x}u && rva < {end:#x}u) {{\n        __ud2();\n    }}"
        );
    }
    text.push_str("    return aletheia_rt_image_base + rva;\n}\n\n");
    text
}

/// The runtime C of one batch. `executable` are the frozen DLL's executable
/// RVA ranges ([`executable_ranges`]). `imports` are the dispatch table
/// entries `(dll, symbol)` in slot order; each [`HookDefinition::Import`]
/// index is a position in it.
pub fn source(
    preferred_base: u64,
    image_size: u64,
    executable: &[(u64, u64)],
    functions: &[BatchFunction],
    locals: &[Prototype],
    hooks: &BTreeMap<String, HookDefinition>,
    imports: &[(String, String)],
) -> String {
    let mut text = String::new();
    text.push_str(
        "/* Aletheia ordinary-code scorer harness runtime (corpus WP8). Generated. */\n\
         #include <stdint.h>\n\
         #include <intrin.h>\n\n\
         __declspec(dllexport) uint64_t aletheia_rt_image_base;\n\n",
    );
    if !imports.is_empty() {
        let _ = writeln!(
            text,
            "__declspec(dllexport) uint64_t {IMPORT_SLOTS}[{}];\n__declspec(dllexport) const char {IMPORT_NAMES}[] = {};\n",
            imports.len(),
            names_literal(imports)
        );
    }
    let _ = writeln!(
        text,
        "#define ALETHEIA_RT_PREFERRED_BASE {preferred_base:#x}ULL\n#define ALETHEIA_RT_IMAGE_SIZE {image_size:#x}ULL\n"
    );
    text.push_str(
        "static uintptr_t aletheia_rt_address(uint64_t address)\n{\n\
         \x20   uint64_t offset = address - ALETHEIA_RT_PREFERRED_BASE;\n\
         \x20   if (offset < ALETHEIA_RT_IMAGE_SIZE) {\n\
         \x20       return (uintptr_t)(aletheia_rt_image_base + offset);\n\
         \x20   }\n\
         \x20   return (uintptr_t)address;\n}\n\n",
    );
    text.push_str(&image_address_hook(executable));
    for bits in [8, 16, 32, 64] {
        let _ = writeln!(
            text,
            "uint{bits}_t load_u{bits}(uint64_t address)\n{{\n    return *(volatile uint{bits}_t *)aletheia_rt_address(address);\n}}\n\n\
             void store_u{bits}(uint64_t address, uint{bits}_t value)\n{{\n    *(volatile uint{bits}_t *)aletheia_rt_address(address) = value;\n}}\n"
        );
    }
    for function in functions {
        let _ = writeln!(text, "{}", declaration(&function.definition));
    }
    for local in locals {
        let _ = writeln!(text, "{}", declaration(local));
    }
    text.push('\n');
    for definition in hooks.values() {
        match definition {
            HookDefinition::Forward { hook, callee } => {
                let arguments: Vec<String> = callee
                    .parameters
                    .iter()
                    .enumerate()
                    .map(|(index, ty)| cast(&format!("a{index}"), &hook.parameters[index], ty))
                    .collect();
                let call = format!("{}({})", callee.name, arguments.join(", "));
                let body = if hook.result == "void" {
                    format!("    {call};")
                } else {
                    format!("    return {};", cast(&call, &callee.result, &hook.result))
                };
                let _ = writeln!(
                    text,
                    "{} {}({})\n{{\n{body}\n}}\n",
                    hook.result,
                    hook.name,
                    parameter_list(&hook.parameters)
                );
            }
            HookDefinition::Import { hook, index } => {
                let types = if hook.parameters.is_empty() {
                    "void".to_owned()
                } else {
                    hook.parameters.join(", ")
                };
                let arguments: Vec<String> = (0..hook.parameters.len())
                    .map(|position| format!("a{position}"))
                    .collect();
                let call = format!(
                    "(({} (*)({types}))(uintptr_t)target)({})",
                    hook.result,
                    arguments.join(", ")
                );
                let body = if hook.result == "void" {
                    format!("    {call};")
                } else {
                    format!("    return {call};")
                };
                let _ = writeln!(
                    text,
                    "{} {}({})\n{{\n    uint64_t target = {IMPORT_SLOTS}[{index}];\n    if (target == 0) {{\n        __fastfail(7);\n    }}\n{body}\n}}\n",
                    hook.result,
                    hook.name,
                    parameter_list(&hook.parameters)
                );
            }
            HookDefinition::Stub { hook } => {
                let tail = if hook.result == "void" {
                    ""
                } else {
                    "\n    return 0;"
                };
                let _ = writeln!(
                    text,
                    "{} {}({})\n{{\n    __fastfail(7);{tail}\n}}\n",
                    hook.result,
                    hook.name,
                    parameter_list(&hook.parameters)
                );
            }
        }
    }
    for function in functions {
        let _ = writeln!(
            text,
            "#pragma comment(linker, \"/EXPORT:{}={}\")",
            function.identity, function.definition.name
        );
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::contract::prototype;

    #[test]
    fn forwarders_cast_arguments_and_results() {
        let hook = prototype("uint32_t aletheia_call_1070(uint32_t, uint64_t)").unwrap();
        let callee = prototype("uint64_t func_1070(void *arg1)").unwrap();
        assert_eq!(forward_issue(&hook, &callee), None);
        let mut hooks = BTreeMap::new();
        hooks.insert(
            hook.name.clone(),
            HookDefinition::Forward {
                hook: hook.clone(),
                callee: callee.clone(),
            },
        );
        let functions = [BatchFunction {
            identity: "isalpha".into(),
            definition: callee.clone(),
        }];
        let text = source(0x1_8000_0000, 0x9000, &[], &functions, &[], &hooks, &[]);
        assert!(!text.contains(IMPORT_SLOTS), "{text}");
        assert!(text.contains(
            "uint32_t aletheia_call_1070(uint32_t a0, uint64_t a1)\n{\n    return (uint32_t)(func_1070((void *)(uintptr_t)(a0)));\n}"
        ), "{text}");
        assert!(text.contains("extern uint64_t func_1070(void *);"));
        assert!(text.contains("/EXPORT:isalpha=func_1070"));
        assert!(text.contains("#define ALETHEIA_RT_IMAGE_SIZE 0x9000ULL"));
        // A local callee (round 6) is declared and forwarded to, never
        // exported.
        let local = prototype("uint32_t func_1170(uint32_t arg1, void *arg2)").unwrap();
        let hook = prototype("uint32_t aletheia_call_1170(uint32_t, void *)").unwrap();
        let mut hooks = BTreeMap::new();
        hooks.insert(
            hook.name.clone(),
            HookDefinition::Forward {
                hook: hook.clone(),
                callee: local.clone(),
            },
        );
        let text = source(
            0x1_8000_0000,
            0x9000,
            &[],
            &functions,
            std::slice::from_ref(&local),
            &hooks,
            &[],
        );
        assert!(
            text.contains("extern uint32_t func_1170(uint32_t, void *);"),
            "{text}"
        );
        assert!(text.contains(
            "uint32_t aletheia_call_1170(uint32_t a0, void * a1)\n{\n    return (uint32_t)(func_1170((uint32_t)(a0), (void *)(a1)));\n}"
        ), "{text}");
        assert!(!text.contains("=func_1170"), "{text}");
        let wide = prototype("uint32_t func_1(uint32_t a, uint32_t b)").unwrap();
        let narrow = prototype("uint32_t aletheia_call_1(uint32_t)").unwrap();
        assert_eq!(forward_issue(&narrow, &wide), Some("direct_call:arity"));
        let void = prototype("void func_1(uint32_t a)").unwrap();
        assert_eq!(forward_issue(&narrow, &void), Some("direct_call:result"));
    }

    #[test]
    fn import_hooks_call_their_dispatch_slot() {
        let free = prototype(
            "void aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__free(uint64_t)",
        )
        .unwrap();
        let memset = prototype(
            "uint64_t aletheia_import_vcruntime140__memset(uint64_t, uint32_t, uint64_t)",
        )
        .unwrap();
        let mut hooks = BTreeMap::new();
        hooks.insert(
            free.name.clone(),
            HookDefinition::Import {
                hook: free.clone(),
                index: 0,
            },
        );
        hooks.insert(
            memset.name.clone(),
            HookDefinition::Import {
                hook: memset.clone(),
                index: 1,
            },
        );
        let imports = [
            (
                "api-ms-win-crt-heap-l1-1-0.dll".to_owned(),
                "free".to_owned(),
            ),
            ("VCRUNTIME140.dll".to_owned(), "memset".to_owned()),
        ];
        let text = source(0x1_8000_0000, 0x9000, &[], &[], &[], &hooks, &imports);
        assert!(
            text.contains("__declspec(dllexport) uint64_t aletheia_rt_imports[2];"),
            "{text}"
        );
        assert!(text.contains(
            "__declspec(dllexport) const char aletheia_rt_import_names[] = \"api-ms-win-crt-heap-l1-1-0.dll!free\\000VCRUNTIME140.dll!memset\\000\";"
        ), "{text}");
        assert!(text.contains(
            "void aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__free(uint64_t a0)\n{\n    uint64_t target = aletheia_rt_imports[0];\n    if (target == 0) {\n        __fastfail(7);\n    }\n    ((void (*)(uint64_t))(uintptr_t)target)(a0);\n}"
        ), "{text}");
        assert!(text.contains(
            "uint64_t aletheia_import_vcruntime140__memset(uint64_t a0, uint32_t a1, uint64_t a2)\n{\n    uint64_t target = aletheia_rt_imports[1];\n    if (target == 0) {\n        __fastfail(7);\n    }\n    return ((uint64_t (*)(uint64_t, uint32_t, uint64_t))(uintptr_t)target)(a0, a1, a2);\n}"
        ), "{text}");
    }

    /// The image-address hook returns the module copy's address and faults
    /// (`ud2`) on an RVA outside the image, inside an executable section, or
    /// before the child set the image base.
    #[test]
    fn the_image_address_hook_checks_its_rva() {
        let text = source(
            0x1_8000_0000,
            0x9000,
            &[(0x1000, 0x3000)],
            &[],
            &[],
            &BTreeMap::new(),
            &[],
        );
        assert!(text.contains(
            "uint64_t aletheia_image_address(uint32_t rva)\n{\n    if (aletheia_rt_image_base == 0 || (uint64_t)rva >= ALETHEIA_RT_IMAGE_SIZE) {\n        __ud2();\n    }\n    if (rva >= 0x1000u && rva < 0x3000u) {\n        __ud2();\n    }\n    return aletheia_rt_image_base + rva;\n}"
        ), "{text}");
        let section = |name: &str, virtual_address, virtual_size, raw_size, characteristics| {
            crate::identity::image::SectionInfo {
                index: 1,
                name: name.to_owned(),
                virtual_address,
                virtual_size,
                raw_offset: 0x400,
                raw_size,
                characteristics,
            }
        };
        let sections = [
            section(".text", 0x1000, 0x1234, 0x1400, 0x6000_0020),
            section(".rdata", 0x3000, 0x800, 0xa00, 0x4000_0040),
            section(".data", 0x4000, 0x200, 0x200, 0xc000_0040),
            section(".xtext", 0x5000, 0x10, 0x200, 0x2000_0000),
        ];
        assert_eq!(
            executable_ranges(&sections),
            [(0x1000, 0x3000), (0x5000, 0x6000)]
        );
    }
}
