//! The emitted-C contract the scorer relies on, read from the C itself.
//!
//! No public document states the C renderer's hook contract yet (CODEX-
//! REVIEW.md: "exact emitted symbols and wire schema follow those
//! slices"), so this module writes down what the current renderer emits
//! (`decompile/render/c.rs`, `render/c/calls.rs`, `render/c/imports.rs`) and
//! refuses everything else:
//!
//! - the function is one definition `<ret> func_<rva hex>(<params>) {`,
//!   with `uintN_t`, `intN_t`, or `void *` types and no `#include` (the
//!   harness supplies `<stdint.h>`); stage 3 holds the whole source to the
//!   positive C subset of [`super::subset`] (round 6), and this module reads
//!   the definition and every extern declaration from the same tokens
//!   (after line splices, wherever a declaration stands on its line);
//! - memory goes through block-scope declarations of
//!   `extern uintN_t load_uN(uint64_t address);` and
//!   `extern void store_uN(uint64_t address, uintN_t value);`, N in 8, 16,
//!   32, 64;
//! - image data is addressed by absolute preferred-base virtual addresses
//!   (`0x1800030a0ULL`), so the harness translates any hook address inside
//!   `[preferred base, preferred base + size of image)` into the module copy;
//!   an image address the C uses as a value (returned, stored, compared)
//!   cannot be translated and the row is refused (`image_address_value`);
//! - a direct call is `extern <ret> aletheia_call_<target rva hex>(<types>);`,
//!   keyed by the target RVA in the same image, with the recovered register
//!   signature (`uintN_t`, `void *`);
//! - an image address the C uses as a value is the image-address hook
//!   (bus #626/#628): block-scope `extern uint64_t
//!   aletheia_image_address(uint32_t rva);`, called only with a constant
//!   `(uint32_t)0x<rva>ULL`; it denotes the loaded image base plus that RVA
//!   (the runtime returns the module copy's address and faults on an RVA
//!   outside the image or inside an executable section, [`super::runtime`]);
//!   any other declaration is refused (`hook:image_address:signature`) and
//!   any other call form is not the contract's shape (`hook:shape`);
//! - an import call is `extern <uintN_t|void> aletheia_import_<encoded
//!   module>__<symbol>(<uintN_t>...);` (bus #612 and #620): accepted only
//!   when [`super::imports::resolve`] maps it to an allowlisted, interposed
//!   import of the frozen DLL and the declaration is the pinned prototype
//!   ([`super::imports::check_prototype`]); refused otherwise with a typed
//!   `hook:import:<kind>:<detail>` reason. Any other extern (an indirect
//!   call, an unknown runtime name) is refused (`hook:unknown`).

use std::collections::BTreeSet;

use super::imports;
use super::subset::{self, Token};

pub use super::subset::Construct;

/// One C function prototype: return type, name, parameter types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prototype {
    pub result: String,
    pub name: String,
    pub parameters: Vec<String>,
}

/// The hook families of CODEX-REVIEW.md (WP8), as the current C emits them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Family {
    /// `load_uN` / `store_uN` (raw pointers and image data by address).
    Memory,
    /// Exact-width native shifts and rotates on a mapped memory address.
    MemoryShift,
    /// Exact-width memory operations through a bounded local vector buffer.
    VectorMemory,
    /// Native AVX arithmetic on local vectors and exact MXCSR accesses.
    VectorFloat,
    /// `aletheia_call_<rva>`: a direct call keyed by image and target RVA.
    DirectCall,
    /// `aletheia_import_<module>__<symbol>`.
    Import,
    /// `aletheia_image_address`: image data by RVA.
    ImageAddress,
    /// A native Win64 divide exception with the specified cause.
    DivideError,
    /// A quotient or remainder from the Win64 double-width unsigned divide.
    UnsignedWideDivide,
    /// Anything else (indirect calls have no emitted symbol yet).
    Unknown,
}

/// A hook the C declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hook {
    pub family: Family,
    pub prototype: Prototype,
    /// For [`Family::DirectCall`]: the target RVA.
    pub target_rva: Option<u64>,
}

/// What the contract reads from one emitted function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Contract {
    pub definition: Prototype,
    pub hooks: Vec<Hook>,
    /// Image virtual addresses the C uses other than as a memory hook's
    /// address operand.
    pub image_values: Vec<u64>,
    /// The RVA of every `aletheia_image_address` call, in source order.
    pub image_rvas: Vec<u64>,
}

/// The image-address hook's name; its one accepted prototype is
/// `uint64_t aletheia_image_address(uint32_t)`.
pub const IMAGE_ADDRESS: &str = "aletheia_image_address";
pub const DIVIDE_ERROR: &str = "aletheia_x64_divide_error";
pub const UDIV128: &str = "aletheia_x64_udiv128";

fn image_address_prototype() -> Prototype {
    Prototype {
        result: "uint64_t".to_owned(),
        name: IMAGE_ADDRESS.to_owned(),
        parameters: vec!["uint32_t".to_owned()],
    }
}

/// Why the harness cannot run this C (an `oracle_unavailable` reason), or
/// `None`. `module_imports` are the `(dll, symbol)` imports of the frozen
/// DLL the C was decompiled from (an import hook must name one of them).
pub fn harness_refusal(
    contract: &Contract,
    module_imports: &BTreeSet<(String, String)>,
) -> Option<String> {
    if let Some(hook) = contract
        .hooks
        .iter()
        .find(|hook| hook.family == Family::Unknown)
    {
        return Some(format!("hook:unknown:{}", hook.prototype.name));
    }
    for hook in contract
        .hooks
        .iter()
        .filter(|hook| hook.family == Family::Import)
    {
        let checked = imports::resolve(&hook.prototype.name, module_imports)
            .and_then(|resolved| imports::check_prototype(&hook.prototype, &resolved));
        if let Err(reason) = checked {
            return Some(reason);
        }
    }
    if contract.hooks.iter().any(|hook| {
        hook.family == Family::ImageAddress && hook.prototype != image_address_prototype()
    }) {
        return Some("hook:image_address:signature".to_owned());
    }
    if contract.hooks.iter().any(|hook| {
        hook.family == Family::DivideError
            && (hook.prototype.result != "void" || hook.prototype.parameters != ["uint32_t"])
    }) {
        return Some("hook:divide_error:signature".to_owned());
    }
    if contract.hooks.iter().any(|hook| {
        hook.family == Family::UnsignedWideDivide
            && (hook.prototype.result != "uint64_t"
                || hook.prototype.parameters != ["uint64_t", "uint64_t", "uint64_t", "uint32_t"])
    }) {
        return Some("hook:unsigned_wide_divide:signature".to_owned());
    }
    if let Some(hook) = contract
        .hooks
        .iter()
        .find(|hook| hook.family == Family::Memory && !memory_prototype_ok(&hook.prototype))
    {
        return Some(format!("hook:memory_signature:{}", hook.prototype.name));
    }
    if let Some(hook) = contract.hooks.iter().find(|hook| {
        hook.family == Family::MemoryShift
            && !memory_shift_signature(&hook.prototype.name).is_some_and(|(result, expected)| {
                hook.prototype.result == result
                    && hook
                        .prototype
                        .parameters
                        .iter()
                        .map(String::as_str)
                        .eq(expected.iter().copied())
            })
    }) {
        return Some(format!(
            "hook:memory_shift_signature:{}",
            hook.prototype.name
        ));
    }
    if let Some(hook) = contract.hooks.iter().find(|hook| {
        hook.family == Family::VectorMemory
            && (hook.prototype.result != "void"
                || hook.prototype.parameters != ["uint64_t", "void *", "uint32_t"])
    }) {
        return Some(format!(
            "hook:vector_memory_signature:{}",
            hook.prototype.name
        ));
    }
    if let Some(hook) = contract.hooks.iter().find(|hook| {
        hook.family == Family::VectorFloat && !vector_float_prototype_ok(&hook.prototype)
    }) {
        return Some(format!(
            "hook:vector_float_signature:{}",
            hook.prototype.name
        ));
    }
    if !contract.image_values.is_empty() {
        return Some("image_address_value".to_owned());
    }
    None
}

/// Reads the contract of `source`, whose image spans
/// `[preferred_base, preferred_base + image_size)`. `Err` when the source
/// does not have the expected shape (refused as `hook:shape`). The
/// definition and every extern declaration are read from the tokens of
/// [`subset::lex`] (round 6), so an extern after other code on its line,
/// indented by a tab, or split by a line splice is read like any other.
pub fn read(source: &str, preferred_base: u64, image_size: u64) -> Result<Contract, String> {
    let tokens = subset::lex(source);
    let definition = definition_tokens(&tokens)?;
    if !definition.name.starts_with("func_") {
        return Err(format!("unexpected function name {}", definition.name));
    }
    let hooks = extern_prototypes(&tokens)?
        .into_iter()
        .map(|prototype| {
            let (family, target_rva) = family(&prototype.name);
            Hook {
                family,
                prototype,
                target_rva,
            }
        })
        .collect::<Vec<_>>();
    let image_values = image_values(source, preferred_base, image_size);
    let image_rvas = image_address_calls(source)?;
    if !image_rvas.is_empty() && !hooks.iter().any(|hook| hook.family == Family::ImageAddress) {
        return Err(format!("{IMAGE_ADDRESS} is called without its declaration"));
    }
    Ok(Contract {
        definition,
        hooks,
        image_values,
        image_rvas,
    })
}

/// The constant RVA of every call of the image-address hook: each use of
/// the name that is not its declaration (the name after a type) must be
/// exactly `aletheia_image_address((uint32_t)<literal>)` with a literal
/// that fits 32 bits.
pub fn image_address_calls(source: &str) -> Result<Vec<u64>, String> {
    let tokens = subset::lex(source);
    let mut rvas = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token, Token::Identifier(name) if name == IMAGE_ADDRESS) {
            continue;
        }
        if index > 0 && matches!(tokens[index - 1], Token::Identifier(_)) {
            continue;
        }
        match tokens.get(index + 1..index + 7) {
            Some(
                [
                    Token::Punct("("),
                    Token::Punct("("),
                    Token::Identifier(ty),
                    Token::Punct(")"),
                    Token::Number(Some(rva)),
                    Token::Punct(")"),
                ],
            ) if ty == "uint32_t" && *rva <= u64::from(u32::MAX) => rvas.push(*rva),
            _ => {
                return Err(format!(
                    "{IMAGE_ADDRESS} is not called with a constant (uint32_t) RVA"
                ));
            }
        }
    }
    Ok(rvas)
}

/// The hook family of an extern name, and a direct call's target RVA.
pub fn family(name: &str) -> (Family, Option<u64>) {
    if vector_hook_lanes(name).is_some() {
        return (Family::VectorMemory, None);
    }
    if matches!(
        name,
        "aletheia_load_mxcsr"
            | "aletheia_store_mxcsr"
            | "aletheia_f32_from_bits"
            | "aletheia_f64_from_bits"
    ) || float_buffer_arguments(name).is_some()
        || float_mask_predicates(name).is_some()
        || f16_narrow_store(name).is_some()
        || scalar_float_hook(name).is_some()
    {
        return (Family::VectorFloat, None);
    }
    if memory_hook_width(name).is_some() {
        return (Family::Memory, None);
    }
    if memory_shift_signature(name).is_some() {
        return (Family::MemoryShift, None);
    }
    if let Some(hex) = name.strip_prefix("aletheia_call_")
        && !hex.is_empty()
        && hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
        && let Ok(rva) = u64::from_str_radix(hex, 16)
    {
        return (Family::DirectCall, Some(rva));
    }
    if name.starts_with("aletheia_import_") {
        return (Family::Import, None);
    }
    if name == IMAGE_ADDRESS {
        return (Family::ImageAddress, None);
    }
    if name == DIVIDE_ERROR {
        return (Family::DivideError, None);
    }
    if name == UDIV128 {
        return (Family::UnsignedWideDivide, None);
    }
    (Family::Unknown, None)
}

fn memory_shift_signature(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    match name.strip_prefix("aletheia_mem_")?.split_once("_u")? {
        ("inc" | "dec", "8" | "16" | "32" | "64") => Some(("void", &["uint64_t"])),
        ("shl" | "shr" | "sar" | "rol" | "ror", "8" | "16" | "32" | "64") => {
            Some(("void", &["uint64_t", "uint32_t"]))
        }
        ("shld" | "shrd", "16" | "32" | "64") => {
            Some(("void", &["uint64_t", "uint64_t", "uint32_t"]))
        }
        ("adc" | "sbb", "8" | "16" | "32" | "64")
        | ("shld_flags" | "shrd_flags", "16" | "32" | "64") => {
            Some(("uint32_t", &["uint64_t", "uint64_t", "uint32_t"]))
        }
        ("rcl" | "rcr", "8" | "16" | "32" | "64") => {
            Some(("uint32_t", &["uint64_t", "uint32_t", "uint32_t"]))
        }
        _ => None,
    }
}

/// The number of dwords accessed by a vector memory hook.
pub(super) fn vector_hook_lanes(name: &str) -> Option<u64> {
    match name {
        "load_v128" | "store_v128" => Some(4),
        "load_v256" | "store_v256" => Some(8),
        _ => None,
    }
}

/// The number of local scratch arrays a native float hook takes without an immediate.
pub(super) fn float_buffer_arguments(name: &str) -> Option<usize> {
    match name {
        "aletheia_rcp_ss" | "aletheia_rsqrt_ss" => return Some(3),
        "aletheia_rcp_ps128" | "aletheia_rsqrt_ps128" => return Some(2),
        "aletheia_vcvtph2ps128" | "aletheia_vcvtph2ps256" => return Some(2),
        "aletheia_cvtss2sd" | "aletheia_cvtsd2ss" | "aletheia_vcvtss2sd" | "aletheia_vcvtsd2ss" => {
            return Some(3);
        }
        _ => {}
    }
    let name = name.strip_prefix("aletheia_")?;
    if let Some((operation, shape)) = name
        .strip_prefix("sse_")
        .and_then(|name| name.split_once('_'))
    {
        return (matches!(shape, "ss" | "sd")
            && matches!(
                operation,
                "add" | "sub" | "mul" | "div" | "min" | "max" | "sqrt"
            ))
        .then_some(3);
    }
    if is_fused_float_hook(name) {
        return Some(3);
    }
    let conversion = if let Some(vex) = name.strip_prefix('v') {
        vex.strip_suffix("128")
            .or_else(|| vex.strip_suffix("256"))
            .unwrap_or_default()
    } else {
        name
    };
    if matches!(
        conversion,
        "cvtdq2ps"
            | "cvtdq2pd"
            | "cvtps2pd"
            | "cvtpd2ps"
            | "cvtps2dq"
            | "cvttps2dq"
            | "cvtpd2dq"
            | "cvttpd2dq"
    ) {
        return Some(2);
    }
    let (operation, shape) = name.strip_prefix("avx_")?.split_once('_')?;
    let scalar = matches!(shape, "ss" | "sd");
    if !scalar && !matches!(shape, "ps128" | "pd128" | "ps256" | "pd256") {
        return None;
    }
    match operation {
        "add" | "sub" | "mul" | "div" | "min" | "max" => Some(3),
        "sqrt" => Some(if scalar { 3 } else { 2 }),
        "rcp" | "rsqrt" => match shape {
            "ss" => Some(3),
            "ps128" | "ps256" => Some(2),
            _ => None,
        },
        _ => None,
    }
}

fn is_fused_float_hook(name: &str) -> bool {
    let Some(order_at) = name.find(|ch: char| ch.is_ascii_digit()) else {
        return false;
    };
    let (operation, suffix) = name.split_at(order_at);
    let Some(shape) = suffix
        .strip_prefix("132")
        .or_else(|| suffix.strip_prefix("213"))
        .or_else(|| suffix.strip_prefix("231"))
    else {
        return false;
    };
    let packed = matches!(shape, "ps128" | "pd128" | "ps256" | "pd256");
    match operation {
        "vfmadd" | "vfmsub" | "vfnmadd" | "vfnmsub" => packed || matches!(shape, "ss" | "sd"),
        "vfmaddsub" | "vfmsubadd" => packed,
        _ => false,
    }
}

/// The number of predicate encodings supported by this comparison helper.
pub(super) fn float_mask_predicates(name: &str) -> Option<u64> {
    match name {
        "aletheia_cmp_mask_ss"
        | "aletheia_cmp_mask_sd"
        | "aletheia_cmp_mask_ps128"
        | "aletheia_cmp_mask_pd128" => Some(8),
        "aletheia_vcmp_mask_ss"
        | "aletheia_vcmp_mask_sd"
        | "aletheia_vcmp_mask_ps128"
        | "aletheia_vcmp_mask_pd128"
        | "aletheia_vcmp_mask_ps256"
        | "aletheia_vcmp_mask_pd256" => Some(32),
        _ => None,
    }
}

/// Whether a narrowing conversion takes a mapped destination address.
pub(super) fn f16_narrow_store(name: &str) -> Option<bool> {
    match name {
        "aletheia_vcvtps2ph128" | "aletheia_vcvtps2ph256" => Some(false),
        "aletheia_store_f16_128" | "aletheia_store_f16_256" => Some(true),
        _ => None,
    }
}

pub(super) enum ScalarFloatHook {
    SignedToScalar(&'static str),
    UnsignedToScalar(&'static str),
    ScalarToInteger(&'static str),
    RawBits {
        input: &'static str,
        output: &'static str,
    },
    Compare,
}

pub(super) fn scalar_float_hook(name: &str) -> Option<ScalarFloatHook> {
    use ScalarFloatHook::*;
    match name {
        "aletheia_f32_to_bits" => Some(RawBits {
            input: "float",
            output: "uint32_t",
        }),
        "aletheia_f64_to_bits" => Some(RawBits {
            input: "double",
            output: "uint64_t",
        }),
        "aletheia_cvtsi32ss" | "aletheia_cvtsi32sd" => Some(SignedToScalar("uint32_t")),
        "aletheia_cvtsi64ss" | "aletheia_cvtsi64sd" => Some(SignedToScalar("uint64_t")),
        "aletheia_cvtss2si32"
        | "aletheia_cvttss2si32"
        | "aletheia_cvtsd2si32"
        | "aletheia_cvttsd2si32" => Some(ScalarToInteger("uint32_t")),
        "aletheia_cvtss2si64"
        | "aletheia_cvttss2si64"
        | "aletheia_cvtsd2si64"
        | "aletheia_cvttsd2si64" => Some(ScalarToInteger("uint64_t")),
        "aletheia_comiss" | "aletheia_ucomiss" | "aletheia_comisd" | "aletheia_ucomisd" => {
            Some(Compare)
        }
        _ => unsigned_scalar_hook(name),
    }
}

fn unsigned_scalar_hook(name: &str) -> Option<ScalarFloatHook> {
    use ScalarFloatHook::{ScalarToInteger, UnsignedToScalar};
    let (operation, integer) = name.strip_prefix("aletheia_")?.split_once("_u")?;
    let (bits, suffix) = integer.split_at_checked(2)?;
    let integer = match bits {
        "32" => "uint32_t",
        "64" => "uint64_t",
        _ => return None,
    };
    let rounded = matches!(suffix, "" | "_rn" | "_rd" | "_ru" | "_rz");
    match operation {
        "vcvtusi2ss" if rounded => Some(UnsignedToScalar(integer)),
        "vcvtusi2sd" if rounded && (bits == "64" || suffix.is_empty()) => {
            Some(UnsignedToScalar(integer))
        }
        "vcvtss2usi" | "vcvtsd2usi" if rounded => Some(ScalarToInteger(integer)),
        "vcvttss2usi" | "vcvttsd2usi" if matches!(suffix, "" | "_sae") => {
            Some(ScalarToInteger(integer))
        }
        _ => None,
    }
}

fn vector_float_prototype_ok(prototype: &Prototype) -> bool {
    if let Some(hook) = scalar_float_hook(&prototype.name) {
        return match hook {
            ScalarFloatHook::SignedToScalar(input) => {
                prototype.result == "void" && prototype.parameters == ["void *", input]
            }
            ScalarFloatHook::UnsignedToScalar(input) => {
                prototype.result == "void" && prototype.parameters == ["void *", "void *", input]
            }
            ScalarFloatHook::ScalarToInteger(output) => {
                prototype.result == output && prototype.parameters == ["void *"]
            }
            ScalarFloatHook::RawBits { input, output } => {
                prototype.result == output && prototype.parameters == [input]
            }
            ScalarFloatHook::Compare => {
                prototype.result == "uint32_t" && prototype.parameters == ["void *", "void *"]
            }
        };
    }
    if let Some(store) = f16_narrow_store(&prototype.name) {
        let destination = if store { "uint64_t" } else { "void *" };
        return prototype.result == "void"
            && prototype.parameters == [destination, "void *", "uint32_t"];
    }
    match prototype.name.as_str() {
        "aletheia_f32_from_bits" => {
            prototype.result == "float" && prototype.parameters == ["uint32_t"]
        }
        "aletheia_f64_from_bits" => {
            prototype.result == "double" && prototype.parameters == ["uint64_t"]
        }
        name if float_mask_predicates(name).is_some() => {
            prototype.result == "void"
                && prototype.parameters == ["void *", "void *", "void *", "uint32_t"]
        }
        name => {
            prototype.result == "void"
                && match float_buffer_arguments(name) {
                    Some(count) => {
                        prototype.parameters.len() == count
                            && prototype.parameters.iter().all(|ty| ty == "void *")
                    }
                    None => prototype.parameters == ["uint64_t"],
                }
        }
    }
}

fn memory_hook_width(name: &str) -> Option<(bool, u32)> {
    let (store, bits) = if let Some(bits) = name.strip_prefix("load_u") {
        (false, bits)
    } else {
        (true, name.strip_prefix("store_u")?)
    };
    let bits = match bits {
        "8" => 8,
        "16" => 16,
        "32" => 32,
        "64" => 64,
        _ => return None,
    };
    Some((store, bits))
}

fn memory_prototype_ok(prototype: &Prototype) -> bool {
    let Some((store, bits)) = memory_hook_width(&prototype.name) else {
        return false;
    };
    let value = format!("uint{bits}_t");
    if store {
        prototype.result == "void" && prototype.parameters == ["uint64_t".to_owned(), value]
    } else {
        prototype.result == value && prototype.parameters == ["uint64_t".to_owned()]
    }
}

/// The C types the contract accepts.
fn known_type(ty: &str) -> bool {
    matches!(
        ty,
        "void"
            | "void *"
            | "float"
            | "double"
            | "uint8_t"
            | "uint16_t"
            | "uint32_t"
            | "uint64_t"
            | "int8_t"
            | "int16_t"
            | "int32_t"
            | "int64_t"
    )
}

/// Parses `<type> <name>(<params>)` where each parameter is a type or a
/// type and a name. Returns `None` for anything else.
pub fn prototype(text: &str) -> Option<Prototype> {
    let open = text.find('(')?;
    let close = text.rfind(')')?;
    if close != text.len() - 1 || close < open {
        return None;
    }
    let head = text[..open].trim_end();
    let split = head.rfind([' ', '*'])?;
    let name = head[split + 1..].to_owned();
    let result = normalize_type(&head[..=split]);
    if !identifier(&name) || !known_type(&result) {
        return None;
    }
    let inner = text[open + 1..close].trim();
    let mut parameters = Vec::new();
    if inner != "void" && !inner.is_empty() {
        for part in inner.split(',') {
            let part = part.trim();
            let ty = if known_type(&normalize_type(part)) {
                normalize_type(part)
            } else {
                let split = part.rfind([' ', '*'])?;
                let name = &part[split + 1..];
                if !identifier(name) {
                    return None;
                }
                normalize_type(&part[..=split])
            };
            if !known_type(&ty) || ty == "void" {
                return None;
            }
            parameters.push(ty);
        }
    }
    Some(Prototype {
        result,
        name,
        parameters,
    })
}

fn normalize_type(text: &str) -> String {
    let text = text.trim();
    match text.strip_suffix('*') {
        Some(base) => format!("{} *", base.trim()),
        None => text.to_owned(),
    }
}

fn identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

const NOT_CALLS: &[&str] = &[
    "if", "while", "for", "switch", "return", "sizeof", "do", "else", "case",
];

/// The first construct of `source` the scorer refuses ([`Construct`]), with
/// a detail, or `None`: the positive rule of [`subset::check`] (WP8 round
/// 6, review finding 1), which replaced round 5's blacklist.
pub fn forbidden_construct(source: &str) -> Option<(Construct, String)> {
    subset::check(source).err()
}

/// The text of `tokens` joined by spaces, when every token is an
/// identifier, a readable number, or a punctuator.
fn joined(tokens: &[Token]) -> Option<String> {
    let mut text = String::new();
    for token in tokens {
        if !text.is_empty() {
            text.push(' ');
        }
        match token {
            Token::Identifier(name) => text.push_str(name),
            Token::Punct(punct) => text.push_str(punct),
            Token::Number(Some(value)) => text.push_str(&value.to_string()),
            Token::Number(None) | Token::Refused(..) => return None,
        }
    }
    Some(text)
}

/// The definition: the tokens before the first `{`, read as a prototype.
fn definition_tokens(tokens: &[Token]) -> Result<Prototype, String> {
    let open = tokens
        .iter()
        .position(|token| *token == Token::Punct("{"))
        .ok_or_else(|| "the source holds no definition".to_owned())?;
    joined(&tokens[..open])
        .as_deref()
        .and_then(prototype)
        .ok_or_else(|| "unreadable definition".to_owned())
}

/// Every extern declaration of the tokens, wherever it stands (after other
/// code on its line, indented by a tab, split by a line splice), read from
/// `extern` to its `;`, once per name (the first).
fn extern_prototypes(tokens: &[Token]) -> Result<Vec<Prototype>, String> {
    let mut found: Vec<Prototype> = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        if !matches!(token, Token::Identifier(word) if word == "extern") {
            continue;
        }
        let rest = &tokens[index + 1..];
        let end = rest
            .iter()
            .position(|token| matches!(token, Token::Punct(";" | "{" | "}")))
            .filter(|&end| rest[end] == Token::Punct(";"))
            .ok_or_else(|| format!("an unterminated extern at token {index}"))?;
        let text =
            joined(&rest[..end]).ok_or_else(|| format!("an unreadable extern at token {index}"))?;
        let hook = prototype(&text).ok_or_else(|| format!("unreadable extern {text:?}"))?;
        // One prototype per hook name in the whole source (round 7): a
        // second declaration with another prototype, in a sibling block
        // too, is not the contract's shape.
        match found.iter().find(|known| known.name == hook.name) {
            Some(known) if *known != hook => {
                return Err(format!("{} is declared with two prototypes", hook.name));
            }
            Some(_) => {}
            None => found.push(hook),
        }
    }
    Ok(found)
}

/// Every image virtual address literal that is not inside the address
/// operand of a `load_uN` or `store_uN` call. An unreadable literal counts
/// as one and is reported as [`UNREADABLE_LITERAL`]; a readable literal is
/// one only when it lies inside the image (so `0xffffffffffffffffULL` is a
/// constant like any other).
pub fn image_values(source: &str, preferred_base: u64, image_size: u64) -> Vec<u64> {
    let tokens = subset::lex(source);
    let mut found = Vec::new();
    for (index, token) in tokens.iter().enumerate() {
        let Token::Number(value) = *token else {
            continue;
        };
        let inside = match value {
            None => true,
            Some(value) => value
                .checked_sub(preferred_base)
                .is_some_and(|offset| offset < image_size),
        };
        if inside && !in_hook_address(&tokens, index) {
            found.push(value.unwrap_or(UNREADABLE_LITERAL));
        }
    }
    found
}

/// How [`image_values`] reports an unreadable literal (a report only; the
/// lexer never uses it as a value).
pub const UNREADABLE_LITERAL: u64 = u64::MAX;

/// Whether the token at `index` is inside the first (address) argument of
/// the innermost enclosing call, and that call is a memory hook.
fn in_hook_address(tokens: &[Token], index: usize) -> bool {
    let mut depth = 0usize;
    let mut comma = false;
    for at in (0..index).rev() {
        match &tokens[at] {
            Token::Punct(")" | "]") => depth += 1,
            Token::Punct("(" | "[") if depth > 0 => depth -= 1,
            Token::Punct("[") => return false,
            Token::Punct("(") => {
                let callee = match at.checked_sub(1).map(|before| &tokens[before]) {
                    Some(Token::Identifier(name)) if !NOT_CALLS.contains(&name.as_str()) => name,
                    // A grouping or cast parenthesis: keep looking outward.
                    _ => continue,
                };
                return (memory_hook_width(callee).is_some()
                    || vector_hook_lanes(callee).is_some()
                    || memory_shift_signature(callee).is_some())
                    && !comma;
            }
            Token::Punct(",") if depth == 0 => comma = true,
            Token::Punct(";" | "{" | "}") => return false,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_shift_accepts_only_the_runtime_names_and_signature() {
        let source = "uint32_t func_1000(uint32_t count) {\n\
            extern void aletheia_mem_sar_u16(uint64_t address, uint32_t count);\n\
            aletheia_mem_sar_u16(0x180006010ULL, count); return count;\n}";
        let refusal = |source: &str| {
            let contract = read(source, 0x180000000, 0x10000).unwrap();
            harness_refusal(&contract, &BTreeSet::new())
        };
        assert_eq!(refusal(source), None);
        assert_eq!(family("aletheia_mem_rol_u8"), (Family::MemoryShift, None));
        assert_eq!(family("aletheia_mem_shrd_u16"), (Family::MemoryShift, None));
        assert_eq!(family("aletheia_mem_shrd_u8"), (Family::Unknown, None));
        assert_eq!(family("aletheia_mem_shl_u128"), (Family::Unknown, None));
        assert_eq!(family("aletheia_mem_inc_u64"), (Family::MemoryShift, None));
        assert_eq!(family("aletheia_mem_dec_u8"), (Family::MemoryShift, None));
        assert_eq!(family("aletheia_mem_inc_u128"), (Family::Unknown, None));
        assert_eq!(
            memory_shift_signature("aletheia_mem_inc_u16"),
            Some(("void", &["uint64_t"][..]))
        );
        assert_eq!(
            refusal(&source.replace("uint64_t address", "void *address")).as_deref(),
            Some("hook:memory_shift_signature:aletheia_mem_sar_u16")
        );
        assert_eq!(
            refusal(&source.replace("0x180006010ULL, count", "0, 0x180006010ULL")).as_deref(),
            Some("image_address_value")
        );
        let double = source
            .replace("sar_u16", "shrd_u16")
            .replace("uint64_t address,", "uint64_t address, uint64_t source,")
            .replace("0x180006010ULL, count", "0x180006010ULL, 1ULL, count");
        assert_eq!(refusal(&double), None);
        let double_flags = double
            .replace("shrd_u16", "shrd_flags_u16")
            .replace("extern void", "extern uint32_t");
        assert_eq!(refusal(&double_flags), None);
        let carry = double_flags.replace("shrd_flags_u16", "adc_u16");
        assert_eq!(refusal(&carry), None);
        assert_eq!(
            refusal(&carry.replace("uint32_t count", "uint64_t count")).as_deref(),
            Some("hook:memory_shift_signature:aletheia_mem_adc_u16")
        );
        assert_eq!(family("aletheia_mem_sbb_u64"), (Family::MemoryShift, None));
        assert_eq!(family("aletheia_mem_adc_u128"), (Family::Unknown, None));
        assert_eq!(
            refusal(&double.replace("shrd_u16", "shrd_flags_u16")).as_deref(),
            Some("hook:memory_shift_signature:aletheia_mem_shrd_flags_u16")
        );
        assert_eq!(
            family("aletheia_mem_shrd_flags_u8"),
            (Family::Unknown, None)
        );
        assert_eq!(
            refusal(&source.replace("sar_u16", "shrd_u16")).as_deref(),
            Some("hook:memory_shift_signature:aletheia_mem_shrd_u16")
        );
        assert_eq!(
            refusal(&double.replace("0x180006010ULL, 1ULL", "0ULL, 0x180006010ULL")).as_deref(),
            Some("image_address_value")
        );
        let carry_rotate = source
            .replace("void aletheia_mem_sar_u16", "uint32_t aletheia_mem_rcr_u16")
            .replace("aletheia_mem_sar_u16", "aletheia_mem_rcr_u16")
            .replace("uint32_t count);", "uint32_t count, uint32_t carry);")
            .replace("0x180006010ULL, count)", "0x180006010ULL, count, 1U)");
        assert_eq!(refusal(&carry_rotate), None);
        assert_eq!(
            refusal(
                &carry_rotate.replace("uint32_t aletheia_mem_rcr_u16", "void aletheia_mem_rcr_u16")
            )
            .as_deref(),
            Some("hook:memory_shift_signature:aletheia_mem_rcr_u16")
        );
    }

    const BASE: u64 = 0x1_8000_0000;
    const SIZE: u64 = 0xd000;

    #[test]
    fn divide_error_accepts_only_the_runtime_prototype() {
        let source = "uint32_t func_1000(uint32_t arg1) {
            extern void aletheia_x64_divide_error(uint32_t overflow);
            (arg1 == 0 ? aletheia_x64_divide_error(0u) : (void)0);
            return arg1;
        }";
        let contract = read(source, 0, 0).unwrap();
        assert_eq!(contract.hooks[0].family, Family::DivideError);
        assert_eq!(harness_refusal(&contract, &BTreeSet::new()), None);
        let wrong = read(
            &source.replace("uint32_t overflow", "int32_t overflow"),
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            harness_refusal(&wrong, &BTreeSet::new()).as_deref(),
            Some("hook:divide_error:signature")
        );
    }

    #[test]
    fn unsigned_wide_divide_accepts_only_the_runtime_prototype() {
        let source = "uint64_t func_1000(uint64_t arg1, uint64_t arg2, uint64_t arg3) {
            extern uint64_t aletheia_x64_udiv128(uint64_t low, uint64_t high, uint64_t divisor, uint32_t remainder);
            return aletheia_x64_udiv128(arg1, arg2, arg3, 1u);
        }";
        let contract = read(source, 0, 0).unwrap();
        assert_eq!(contract.hooks[0].family, Family::UnsignedWideDivide);
        assert_eq!(harness_refusal(&contract, &BTreeSet::new()), None);
        let wrong = read(
            &source.replace("uint32_t remainder", "int32_t remainder"),
            0,
            0,
        )
        .unwrap();
        assert_eq!(
            harness_refusal(&wrong, &BTreeSet::new()).as_deref(),
            Some("hook:unsigned_wide_divide:signature")
        );
    }

    #[test]
    fn prototypes_read_the_renderer_forms() {
        assert_eq!(
            prototype("uint64_t func_13f0(void *arg1)").unwrap(),
            Prototype {
                result: "uint64_t".into(),
                name: "func_13f0".into(),
                parameters: vec!["void *".into()],
            }
        );
        assert_eq!(
            prototype("uint32_t aletheia_call_1070(uint32_t)")
                .unwrap()
                .parameters,
            ["uint32_t"]
        );
        assert_eq!(
            prototype("void store_u16(uint64_t address, uint16_t value)")
                .unwrap()
                .parameters,
            ["uint64_t", "uint16_t"]
        );
        assert_eq!(
            prototype("uint64_t func_1220(void)").unwrap().parameters,
            Vec::<String>::new()
        );
        assert!(prototype("struct s func_1(void)").is_none());
        assert_eq!(
            prototype("uint32_t f(double x)").unwrap().parameters,
            ["double"]
        );
        assert!(prototype("uint32_t f(double *x)").is_none());
        assert!(prototype("uint32_t f(uint32_t").is_none());
    }

    #[test]
    fn image_addresses_are_allowed_only_as_hook_addresses() {
        let load = "v2 = (uint64_t)(load_u64((uint64_t)(uint64_t)((uint64_t)0x1800030a0ULL)));";
        assert!(image_values(load, BASE, SIZE).is_empty());
        let store =
            "store_u64((uint64_t)(uint64_t)((uint64_t)0x1800030a0ULL), (uint64_t)((uint64_t)v5));";
        assert!(image_values(store, BASE, SIZE).is_empty());
        let indexed = "v1 = load_u8((uint64_t)0x180002000ULL + (uint64_t)v3);";
        assert!(image_values(indexed, BASE, SIZE).is_empty());
        let value = "v1 = (uint64_t)((uint64_t)(uint64_t)((uint64_t)0x180006010ULL));";
        assert_eq!(image_values(value, BASE, SIZE), [0x1_8000_6010]);
        let stored = "store_u64((uint64_t)v1, (uint64_t)0x180006010ULL);";
        assert_eq!(image_values(stored, BASE, SIZE), [0x1_8000_6010]);
        let compared = "if ((uint64_t)v1 == (uint64_t)0x180006010ULL) { return 1; }";
        assert_eq!(image_values(compared, BASE, SIZE), [0x1_8000_6010]);
        // Outside the image, and in a comment: not image values.
        let other = "v1 = (uint64_t)0x5851f42d4c957f2dULL; /* 0x180006010 */ v2 = 0x18000d000ULL;";
        assert!(image_values(other, BASE, SIZE).is_empty());
    }

    /// UINT64_MAX is an ordinary constant (crc32_combine_op at /O2), never
    /// the unreadable-literal marker; a literal that does not parse is
    /// still refused wherever it is a value.
    #[test]
    fn all_ones_is_a_constant_and_malformed_literals_are_refused() {
        for text in [
            "v1 = (uint64_t)v2 ^ 0xffffffffffffffffULL;",
            "v1 = (uint64_t)v2 & 18446744073709551615ULL;",
            "if ((uint64_t)v1 == 0xFFFFFFFFFFFFFFFFull) { return 0; }",
        ] {
            assert!(image_values(text, BASE, SIZE).is_empty(), "{text}");
        }
        // Too large for 64 bits, a bad hex digit, a bad octal digit, an
        // empty hex literal: unreadable, so refused.
        for text in [
            "v1 = (uint64_t)v2 ^ 0x1ffffffffffffffffULL;",
            "v1 = 18446744073709551616ULL;",
            "v1 = 0xfgULL;",
            "v1 = 09;",
            "v1 = 0x;",
        ] {
            assert_eq!(
                image_values(text, BASE, SIZE),
                [UNREADABLE_LITERAL],
                "{text}"
            );
        }
        // Octal is read as C reads it: 060000000014 is 0x18000000c (and
        // 60000000014 decimal is outside the image).
        assert_eq!(
            image_values("v1 = 060000000014;", BASE, SIZE),
            [0x1_8000_000c]
        );
        assert!(image_values("v1 = 60000000014;", BASE, SIZE).is_empty());
        // A malformed literal in a hook's address operand is not a value.
        assert!(image_values("v1 = load_u8(0xfgULL);", BASE, SIZE).is_empty());
    }

    #[test]
    fn hooks_are_classified_and_unknown_families_refused() {
        let source = "uint32_t func_1000(uint32_t arg1) {\n    extern uint32_t aletheia_call_1070(uint32_t);\n    extern uint32_t load_u32(uint64_t address);\n    return 0;\n}\n";
        let contract = read(source, BASE, SIZE).unwrap();
        assert_eq!(contract.hooks.len(), 2);
        assert_eq!(contract.hooks[0].family, Family::DirectCall);
        assert_eq!(contract.hooks[0].target_rva, Some(0x1070));
        assert_eq!(contract.hooks[1].family, Family::Memory);
        let none = BTreeSet::new();
        assert_eq!(harness_refusal(&contract, &none), None);
        // An import hook: refused when the frozen DLL does not import it,
        // or when the declaration is not the pinned prototype, accepted
        // otherwise.
        let memset = BTreeSet::from([("VCRUNTIME140.dll".to_owned(), "memset".to_owned())]);
        let import = source.replace("aletheia_call_1070", "aletheia_import_vcruntime140__memset");
        let read_import = read(&import, BASE, SIZE).unwrap();
        assert_eq!(read_import.hooks[0].family, Family::Import);
        assert_eq!(
            harness_refusal(&read_import, &none).as_deref(),
            Some("hook:import:not_imported:vcruntime140!memset")
        );
        assert_eq!(
            harness_refusal(&read_import, &memset).as_deref(),
            Some("hook:import:arity:VCRUNTIME140.dll!memset")
        );
        let pinned = source.replace(
            "uint32_t aletheia_call_1070(uint32_t)",
            "uint64_t aletheia_import_vcruntime140__memset(uint64_t, uint32_t, uint64_t)",
        );
        assert_eq!(
            harness_refusal(&read(&pinned, BASE, SIZE).unwrap(), &memset),
            None
        );
        // The image-address hook (round 4): its one prototype is accepted.
        let image = source.replace(
            "uint32_t aletheia_call_1070(uint32_t)",
            "uint64_t aletheia_image_address(uint32_t rva)",
        );
        let read_image = read(&image, BASE, SIZE).unwrap();
        assert_eq!(read_image.hooks[0].family, Family::ImageAddress);
        assert_eq!(harness_refusal(&read_image, &none), None);
        for wrong in [
            "uint32_t aletheia_image_address(uint32_t rva)",
            "uint64_t aletheia_image_address(uint64_t rva)",
            "uint64_t aletheia_image_address(uint32_t rva, uint32_t extra)",
        ] {
            let text = source.replace("uint32_t aletheia_call_1070(uint32_t)", wrong);
            assert_eq!(
                harness_refusal(&read(&text, BASE, SIZE).unwrap(), &none).as_deref(),
                Some("hook:image_address:signature"),
                "{wrong}"
            );
        }
        let unknown = source.replace("aletheia_call_1070", "aletheia_indirect_9");
        assert_eq!(
            harness_refusal(&read(&unknown, BASE, SIZE).unwrap(), &none).as_deref(),
            Some("hook:unknown:aletheia_indirect_9")
        );
        let wrong = source.replace(
            "uint32_t load_u32(uint64_t address)",
            "uint64_t load_u32(uint64_t address)",
        );
        assert_eq!(
            harness_refusal(&read(&wrong, BASE, SIZE).unwrap(), &none).as_deref(),
            Some("hook:memory_signature:load_u32")
        );
        assert!(read("int main(void)\n", BASE, SIZE).is_err());
    }

    /// WP8 round 5, review L1, kept under the round-6 positive rule: each
    /// construct is refused with its typed kind; the renderer's forms (casts
    /// of parenthesized values, hook calls, control statements) are not.
    #[test]
    fn forbidden_constructs_are_refused() {
        let wrap = |body: &str| {
            format!(
                "uint64_t func_1000(uint64_t arg1, uint64_t v2, uint64_t v3) {{
    uint64_t v1;
{body}
    return v1;
}}
"
            )
        };
        let kind = |body: &str| forbidden_construct(&wrap(body)).map(|(kind, _)| kind);
        for (text, expected) in [
            (
                "v1 = ((uint64_t (*)(uint64_t))v2)(v3);",
                Construct::FunctionPointer,
            ),
            ("uint32_t (*fp)(uint32_t) = 0;", Construct::FunctionPointer),
            ("v1 = (*v2)(v3);", Construct::RawMemory),
            ("v1 = ((uint64_t)v2)(v3);", Construct::CallThroughValue),
            ("v1 = (v2)(v3);", Construct::CallThroughValue),
            ("v1 = (v2 + 8)(v3);", Construct::CallThroughValue),
            ("v1 = v2(v3);", Construct::Callee),
            ("__asm { int 3 }", Construct::InlineAsm),
            ("asm(\"int3\");", Construct::InlineAsm),
            ("__asm__(\"int3\");", Construct::InlineAsm),
            (
                "#include <windows.h>
",
                Construct::Include,
            ),
            (
                "  #  include \"x.h\"
",
                Construct::Include,
            ),
            (
                "#define load_u8 evil
",
                Construct::Define,
            ),
            (
                "#pragma comment(lib, \"x\")
",
                Construct::Preprocessor,
            ),
            ("_Pragma(\"x\") v1 = 0;", Construct::Preprocessor),
            ("__pragma(warning(disable: 4013))", Construct::Preprocessor),
            (
                "__declspec(dllimport) uint32_t f(void);",
                Construct::Declspec,
            ),
            ("typedef uint32_t fn(uint32_t);", Construct::Typedef),
        ] {
            assert_eq!(kind(text), Some(expected), "{text}");
        }
        for text in [
            "    extern uint32_t load_u32(uint64_t address);
    v1 = (uint64_t)(uint32_t)(load_u32((uint64_t)(uint64_t)v2));",
            "v1 = (uint64_t)(v2 + 1) * (uint8_t)(v3);",
            "v1 = (uint64_t)(void *)(uint64_t)(v2);",
            "if ((uint32_t)v1 == 0u) v1 = 0;",
            "while (v1 != 0) v1 = v1 - 1;",
            "extern uint32_t aletheia_call_1070(uint32_t, uint32_t);
v1 = aletheia_call_1070((uint32_t)(v2), (uint32_t)(v3));",
            "extern uint64_t aletheia_image_address(uint32_t rva);
v1 = aletheia_image_address((uint32_t)0x6010ULL);",
            "v1 = v2 * (v3);",
            "v1 = (v2) * (v3); /* (*fp)(x) #include */",
        ] {
            assert_eq!(forbidden_construct(&wrap(text)), None, "{text}");
        }
    }

    /// Round 6: an extern declaration after other code on its line, indented
    /// by a tab, or split by a line splice is read from the tokens like any
    /// other, so its hook family is checked.
    #[test]
    fn externs_are_read_wherever_they_stand() {
        let source = "uint64_t func_1000(uint64_t arg1) {
    uint64_t v1; extern uint64_t aletheia_indirect_1(uint64_t);
	extern uint8_t load_u8(uint64_t address);
    ext\
ern uint64_t load_u64(uint64_t address);
    v1 = load_u8(arg1);
    return v1;
}
";
        let contract = read(source, BASE, SIZE).unwrap();
        let names: Vec<&str> = contract
            .hooks
            .iter()
            .map(|hook| hook.prototype.name.as_str())
            .collect();
        assert_eq!(names, ["aletheia_indirect_1", "load_u8", "load_u64"]);
        assert_eq!(
            harness_refusal(&contract, &BTreeSet::new()).as_deref(),
            Some("hook:unknown:aletheia_indirect_1")
        );
        // Round 7, review Low (evade/e03_sibling_protos.c): one hook
        // declared in sibling blocks with two prototypes is not the
        // contract's shape (and the subset refuses it as redeclared).
        let siblings = "uint64_t func_1000(uint64_t arg1) {\n    {\n        extern uint64_t load_u64(uint64_t address);\n        arg1 = load_u64(arg1);\n    }\n    {\n        extern uint64_t load_u64(uint64_t address, uint64_t extra);\n        arg1 = load_u64(arg1, arg1);\n    }\n    return arg1;\n}\n";
        assert!(read(siblings, BASE, SIZE).is_err());
        assert_eq!(
            forbidden_construct(siblings).map(|(kind, _)| kind),
            Some(Construct::Redeclared)
        );
        let same = siblings
            .replace(", uint64_t extra", "")
            .replace("(arg1, arg1)", "(arg1)");
        assert_eq!(read(&same, BASE, SIZE).unwrap().hooks.len(), 1);
        assert_eq!(forbidden_construct(&same), None);
        // An extern object is no prototype: not the contract's shape.
        let object = "uint64_t func_1000(uint64_t arg1) {
    v1 = 0; extern uint64_t aletheia_rt_image_base;
    return arg1;
}
";
        assert!(read(object, BASE, SIZE).is_err());
    }

    /// The image-address hook's calls: constant `(uint32_t)` RVAs only, in
    /// source order; an RVA is never an image value (it is below the base).
    #[test]
    fn image_address_calls_take_constant_rvas() {
        let source = "uint64_t func_16c0(void) {\n    extern uint64_t aletheia_image_address(uint32_t rva);\n    uint64_t v1;\n    v1 = (uint64_t)(aletheia_image_address((uint32_t)0x6010ULL));\n    v1 = v1 + (uint64_t)(aletheia_image_address((uint32_t)0x30b0ULL));\n    return (uint64_t)v1;\n}\n";
        let contract = read(source, BASE, SIZE).unwrap();
        assert_eq!(contract.image_rvas, [0x6010, 0x30b0]);
        assert!(contract.image_values.is_empty());
        assert_eq!(harness_refusal(&contract, &BTreeSet::new()), None);
        for call in [
            "aletheia_image_address(v1)",
            "aletheia_image_address((uint64_t)0x6010ULL)",
            "aletheia_image_address((uint32_t)0x6010ULL + 1u)",
            "aletheia_image_address((uint32_t)0x1ffffffffULL)",
            "aletheia_image_address((uint32_t)0xfgULL)",
        ] {
            let text = source.replace("aletheia_image_address((uint32_t)0x6010ULL)", call);
            assert!(read(&text, BASE, SIZE).is_err(), "{call}");
        }
        // A call without the declaration is not the contract's shape.
        let undeclared = source.replace(
            "    extern uint64_t aletheia_image_address(uint32_t rva);\n",
            "",
        );
        assert!(read(&undeclared, BASE, SIZE).is_err());
    }
}
