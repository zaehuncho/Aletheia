//! The import hook family (CODEX-REVIEW.md, bus #612 and #620): how the
//! scorer reads an emitted `aletheia_import_<module>__<symbol>` hook and
//! resolves it to the import the frozen DLL makes, so the candidate's call
//! reaches exactly the implementation the native run's call reaches.
//!
//! - The name is decoded canonically ([`decode`]): `<module>` is the
//!   ASCII-lowercased DLL name without `.dll`, letters and digits as they
//!   are, and each `_`, `.`, `-` written as `_` plus two lowercase hex
//!   digits; `<symbol>` is the exact-case C identifier. Any other spelling
//!   (an uppercase letter, another escape, a missing separator, an empty or
//!   non-identifier symbol, an ordinal) is refused, and [`encode`] of a
//!   decoded name gives the name back byte for byte.
//! - [`resolve`] accepts a hook only when the decoded module and symbol are
//!   on the D1 allowlist ([`UCRT_IMPORT_ALLOWLIST`], module compared
//!   ASCII-case-insensitively after `.dll` is stripped, symbol exactly), the
//!   symbol has a frozen D2 interposition ([`import_disposition`]), a
//!   pinned prototype ([`PINNED`]), and the frozen DLL itself imports it
//!   (so the oracle child has an interposed IAT slot to share; see
//!   `tools/corpus_oracle/oracle_child.py`, `dispatch_imports`).
//! - [`check_prototype`] then requires the declared prototype to be exactly
//!   the pinned one: the same parameter count, each parameter the pinned
//!   unsigned fixed-width type (pointers are `uint64_t`), and the pinned
//!   result (`void` only for `free` and `qsort`).
//!
//! Every refusal is a typed `hook:import:<kind>:<detail>` reason; the row
//! is then `oracle_unavailable` and never runs.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use crate::build::msvc::UCRT_IMPORT_ALLOWLIST;
use crate::oracle::record::Disposition;
use crate::oracle::sites::import_disposition;

use super::contract::Prototype;

/// The hook name prefix.
pub const PREFIX: &str = "aletheia_import_";

const VCRUNTIME: &str = "VCRUNTIME140.dll";
const HEAP: &str = "api-ms-win-crt-heap-l1-1-0.dll";
const STRING: &str = "api-ms-win-crt-string-l1-1-0.dll";
const UTILITY: &str = "api-ms-win-crt-utility-l1-1-0.dll";

/// The pinned Win64 prototype of every allowlisted import, as hook widths:
/// `(dll, symbol, result bits or None for void, parameter bits)`. From the
/// declarations in the toolchain's headers (MSVC 14.44.35207
/// `vcruntime_string.h`; Windows SDK 10.0.26100.0 UCRT `corecrt_malloc.h`,
/// `ctype.h`, `string.h`, `stdlib.h`, `search.h`): `int` and `unsigned
/// long` are 32 bits, `size_t` and every pointer 64 bits.
pub const PINNED: &[(&str, &str, Option<u8>, &[u8])] = &[
    // int memcmp(const void *, const void *, size_t)
    (VCRUNTIME, "memcmp", Some(32), &[64, 64, 64]),
    // void *memcpy(void *, const void *, size_t)
    (VCRUNTIME, "memcpy", Some(64), &[64, 64, 64]),
    // void *memmove(void *, const void *, size_t)
    (VCRUNTIME, "memmove", Some(64), &[64, 64, 64]),
    // void *memset(void *, int, size_t)
    (VCRUNTIME, "memset", Some(64), &[64, 32, 64]),
    // char *strchr(const char *, int)
    (VCRUNTIME, "strchr", Some(64), &[64, 32]),
    // void *calloc(size_t, size_t)
    (HEAP, "calloc", Some(64), &[64, 64]),
    // void free(void *)
    (HEAP, "free", None, &[64]),
    // void *malloc(size_t)
    (HEAP, "malloc", Some(64), &[64]),
    // void *realloc(void *, size_t)
    (HEAP, "realloc", Some(64), &[64, 64]),
    // int isdigit(int), isspace(int), tolower(int), toupper(int)
    (STRING, "isdigit", Some(32), &[32]),
    (STRING, "isspace", Some(32), &[32]),
    // int strcmp(const char *, const char *)
    (STRING, "strcmp", Some(32), &[64, 64]),
    // size_t strlen(const char *)
    (STRING, "strlen", Some(64), &[64]),
    (STRING, "tolower", Some(32), &[32]),
    (STRING, "toupper", Some(32), &[32]),
    // unsigned __int64 _byteswap_uint64(unsigned __int64)
    (UTILITY, "_byteswap_uint64", Some(64), &[64]),
    // unsigned long _byteswap_ulong(unsigned long)
    (UTILITY, "_byteswap_ulong", Some(32), &[32]),
    // unsigned int _rotl(unsigned int, int)
    (UTILITY, "_rotl", Some(32), &[32, 32]),
    // unsigned __int64 _rotl64(unsigned __int64, int)
    (UTILITY, "_rotl64", Some(64), &[64, 32]),
    // int abs(int)
    (UTILITY, "abs", Some(32), &[32]),
    // void *bsearch(const void *, const void *, size_t, size_t, int (*)(...))
    (UTILITY, "bsearch", Some(64), &[64, 64, 64, 64, 64]),
    // void qsort(void *, size_t, size_t, int (*)(...))
    (UTILITY, "qsort", None, &[64, 64, 64, 64]),
];

/// A decoded hook name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookName {
    /// The DLL name, ASCII-lowercased, without `.dll`.
    pub module: String,
    /// The exact-case symbol.
    pub symbol: String,
}

/// An import hook resolved against the allowlist and the frozen DLL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The allowlist's (and the frozen DLL's) spelling, `VCRUNTIME140.dll`.
    pub dll: String,
    pub symbol: String,
    pub disposition: Disposition,
    /// The pinned prototype under the hook's own name.
    pub prototype: Prototype,
}

fn refusal(kind: &str, detail: &str) -> String {
    format!("hook:import:{kind}:{detail}")
}

fn identifier(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Decodes `name` (`hook:import:name:<why>` when it is not canonical).
pub fn decode(name: &str) -> Result<HookName, String> {
    let rest = name
        .strip_prefix(PREFIX)
        .ok_or_else(|| refusal("name", "prefix"))?;
    let (encoded, symbol) = rest
        .split_once("__")
        .ok_or_else(|| refusal("name", "separator"))?;
    if encoded.is_empty() {
        return Err(refusal("name", "module"));
    }
    if symbol.is_empty() {
        return Err(refusal("name", "symbol"));
    }
    // An ordinal has no name: a number (or `#n`) where the symbol goes.
    if symbol.as_bytes()[0].is_ascii_digit() || symbol.starts_with('#') {
        return Err(refusal("name", "ordinal"));
    }
    if !identifier(symbol) {
        return Err(refusal("name", "symbol"));
    }
    let bytes = encoded.as_bytes();
    let mut module = String::with_capacity(encoded.len());
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            module.push(char::from(byte));
            at += 1;
            continue;
        }
        if byte != b'_' {
            return Err(refusal("name", "encoding"));
        }
        let hex = encoded
            .get(at + 1..at + 3)
            .filter(|hex| {
                hex.bytes()
                    .all(|digit| digit.is_ascii_digit() || (b'a'..=b'f').contains(&digit))
            })
            .ok_or_else(|| refusal("name", "encoding"))?;
        let decoded = u8::from_str_radix(hex, 16).map_err(|_| refusal("name", "encoding"))?;
        if !matches!(decoded, b'_' | b'.' | b'-') {
            return Err(refusal("name", "encoding"));
        }
        module.push(char::from(decoded));
        at += 3;
    }
    Ok(HookName {
        module,
        symbol: symbol.to_owned(),
    })
}

/// The hook name of `module` (a DLL name, any case, with or without
/// `.dll`) and `symbol`, or `None` when the pair has no hook name.
pub fn encode(module: &str, symbol: &str) -> Option<String> {
    let lower = module.to_ascii_lowercase();
    let stem = lower.strip_suffix(".dll").unwrap_or(&lower);
    if stem.is_empty()
        || !identifier(symbol)
        || symbol.as_bytes()[0].is_ascii_digit()
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return None;
    }
    let mut name = String::from(PREFIX);
    for byte in stem.bytes() {
        if byte.is_ascii_alphanumeric() {
            name.push(char::from(byte));
        } else {
            let _ = write!(name, "_{byte:02x}");
        }
    }
    let _ = write!(name, "__{symbol}");
    Some(name)
}

fn c_type(bits: u8) -> String {
    format!("uint{bits}_t")
}

/// The allowlisted DLL whose `.dll`-less, lowercased name is `module`.
fn allowlisted(module: &str) -> Option<(&'static str, &'static [&'static str])> {
    UCRT_IMPORT_ALLOWLIST.iter().copied().find(|(dll, _)| {
        let lower = dll.to_ascii_lowercase();
        lower.strip_suffix(".dll").unwrap_or(&lower) == module
    })
}

/// Resolves the hook `name` against the allowlist, the D2 interposition,
/// the pinned prototypes, and `module_imports`, the `(dll, symbol)` imports
/// of the frozen DLL. The declared prototype is checked apart
/// ([`check_prototype`]).
pub fn resolve(
    name: &str,
    module_imports: &BTreeSet<(String, String)>,
) -> Result<Resolved, String> {
    let hook = decode(name)?;
    let pair = format!("{}!{}", hook.module, hook.symbol);
    let (dll, symbols) = allowlisted(&hook.module).ok_or_else(|| refusal("not_allowed", &pair))?;
    if !symbols.contains(&hook.symbol.as_str()) {
        return Err(refusal("not_allowed", &pair));
    }
    let disposition =
        import_disposition(dll, &hook.symbol).ok_or_else(|| refusal("no_interposition", &pair))?;
    let (result, parameters) = PINNED
        .iter()
        .find(|(pinned_dll, symbol, _, _)| *pinned_dll == dll && *symbol == hook.symbol)
        .map(|(_, _, result, parameters)| (*result, *parameters))
        .ok_or_else(|| refusal("no_prototype", &pair))?;
    if !module_imports.contains(&(dll.to_owned(), hook.symbol.clone())) {
        return Err(refusal("not_imported", &pair));
    }
    Ok(Resolved {
        dll: dll.to_owned(),
        symbol: hook.symbol,
        disposition,
        prototype: Prototype {
            result: result.map_or_else(|| "void".to_owned(), c_type),
            name: name.to_owned(),
            parameters: parameters.iter().copied().map(c_type).collect(),
        },
    })
}

/// Why `declared` (the hook's prototype as the C declares it) is not the
/// pinned prototype of `resolved`, if it is not.
pub fn check_prototype(declared: &Prototype, resolved: &Resolved) -> Result<(), String> {
    let pair = format!("{}!{}", resolved.dll, resolved.symbol);
    let pinned = &resolved.prototype;
    if declared.parameters.len() != pinned.parameters.len() {
        return Err(refusal("arity", &pair));
    }
    if declared.parameters != pinned.parameters {
        return Err(refusal("parameter", &pair));
    }
    if declared.result != pinned.result {
        return Err(refusal("result", &pair));
    }
    Ok(())
}

/// The `(dll, symbol)` imports of a PE image (an ordinal is never one).
pub fn image_imports(bytes: &[u8]) -> Result<BTreeSet<(String, String)>, String> {
    let image = crate::build::pe::Image::parse(bytes).map_err(|error| error.to_string())?;
    let imports = image.imports().map_err(|error| error.to_string())?;
    let mut set = BTreeSet::new();
    for module in &imports {
        for symbol in &module.symbols {
            if let crate::build::pe::ImportedSymbol::Name(name) = symbol {
                set.insert((module.dll.clone(), name.clone()));
            }
        }
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::score::contract::prototype;

    const FREE: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__free";
    const ISSPACE: &str = "aletheia_import_api_2dms_2dwin_2dcrt_2dstring_2dl1_2d1_2d0__isspace";

    fn imports(pairs: &[(&str, &str)]) -> BTreeSet<(String, String)> {
        pairs
            .iter()
            .map(|(dll, symbol)| ((*dll).to_owned(), (*symbol).to_owned()))
            .collect()
    }

    /// Every allowlisted import of the frozen corpus as a module import.
    fn all() -> BTreeSet<(String, String)> {
        UCRT_IMPORT_ALLOWLIST
            .iter()
            .flat_map(|(dll, symbols)| {
                symbols
                    .iter()
                    .map(|symbol| ((*dll).to_owned(), (*symbol).to_owned()))
            })
            .collect()
    }

    #[test]
    fn names_round_trip_and_match_the_bus_612_example() {
        assert_eq!(
            encode("api-ms-win-crt-string-l1-1-0.dll", "isspace").as_deref(),
            Some(ISSPACE)
        );
        assert_eq!(
            decode(ISSPACE).unwrap(),
            HookName {
                module: "api-ms-win-crt-string-l1-1-0".to_owned(),
                symbol: "isspace".to_owned(),
            }
        );
        assert_eq!(
            encode("VCRUNTIME140.dll", "memset").as_deref(),
            Some("aletheia_import_vcruntime140__memset")
        );
        // Every allowlisted import, and module names with every escape.
        let mut names: Vec<(String, String)> = all().into_iter().collect();
        names.push(("my_lib.v2-x.DLL".to_owned(), "__Leading_Under".to_owned()));
        names.push(("a_".to_owned(), "_sym".to_owned()));
        names.push(("kernel32.dll".to_owned(), "Sleep".to_owned()));
        for (dll, symbol) in names {
            let name = encode(&dll, &symbol).unwrap();
            let decoded = decode(&name).unwrap();
            let lower = dll.to_ascii_lowercase();
            assert_eq!(
                decoded.module,
                lower.strip_suffix(".dll").unwrap_or(&lower),
                "{name}"
            );
            assert_eq!(decoded.symbol, symbol, "{name}");
            assert_eq!(
                encode(&decoded.module, &decoded.symbol).as_deref(),
                Some(name.as_str())
            );
        }
        assert_eq!(
            decode("aletheia_import_a_5f___sym").unwrap(),
            HookName {
                module: "a_".to_owned(),
                symbol: "_sym".to_owned()
            }
        );
    }

    #[test]
    fn malformed_names_and_ordinals_are_refused() {
        let cases = [
            ("aletheia_call_1000", "hook:import:name:prefix"),
            (
                "aletheia_import_kernel32_Sleep",
                "hook:import:name:separator",
            ),
            ("aletheia_import___free", "hook:import:name:module"),
            ("aletheia_import_kernel32__", "hook:import:name:symbol"),
            ("aletheia_import_ws2_5f32__3", "hook:import:name:ordinal"),
            (
                "aletheia_import_ws2_5f32__12abc",
                "hook:import:name:ordinal",
            ),
            ("aletheia_import_ws2_5f32__#3", "hook:import:name:ordinal"),
            (
                "aletheia_import_kernel32__Sle-ep",
                "hook:import:name:symbol",
            ),
            // Uppercase module letters, a raw dot, unknown or uppercase
            // escapes, an escape of a letter, a truncated escape.
            (
                "aletheia_import_KERNEL32__Sleep",
                "hook:import:name:encoding",
            ),
            (
                "aletheia_import_vcruntime140.dll__memset",
                "hook:import:name:encoding",
            ),
            ("aletheia_import_api_2Dms__x", "hook:import:name:encoding"),
            ("aletheia_import_api_41ms__x", "hook:import:name:encoding"),
            ("aletheia_import_api_2__x", "hook:import:name:encoding"),
            ("aletheia_import_api_zz__x", "hook:import:name:encoding"),
        ];
        for (name, expected) in cases {
            assert_eq!(decode(name).unwrap_err(), expected, "{name}");
            assert_eq!(resolve(name, &all()).unwrap_err(), expected, "{name}");
        }
        assert_eq!(encode("", "x"), None);
        assert_eq!(encode("kernel32", "3"), None);
        assert_eq!(encode("ker nel", "x"), None);
    }

    #[test]
    fn dispatch_resolves_allowlisted_imports_of_the_frozen_dll() {
        let module = imports(&[(HEAP, "free"), (HEAP, "malloc"), (STRING, "isspace")]);
        let free = resolve(FREE, &module).unwrap();
        assert_eq!(free.dll, HEAP);
        assert_eq!(free.symbol, "free");
        assert_eq!(free.disposition, Disposition::Heap);
        assert_eq!(free.prototype.result, "void");
        assert_eq!(free.prototype.parameters, ["uint64_t"]);
        assert_eq!(free.prototype.name, FREE);
        let isspace = resolve(ISSPACE, &module).unwrap();
        assert_eq!(
            (isspace.dll.as_str(), isspace.symbol.as_str()),
            (STRING, "isspace")
        );
        assert_eq!(isspace.disposition, Disposition::Log);
        assert_eq!(isspace.prototype.result, "uint32_t");
        let memset = resolve(
            "aletheia_import_vcruntime140__memset",
            &imports(&[(VCRUNTIME, "memset")]),
        )
        .unwrap();
        assert_eq!(memset.dll, VCRUNTIME);
        assert_eq!(memset.disposition, Disposition::Forward);
        assert_eq!(
            memset.prototype.parameters,
            ["uint64_t", "uint32_t", "uint64_t"]
        );
    }

    #[test]
    fn every_refusal_is_typed() {
        let module = imports(&[(HEAP, "free"), (STRING, "isspace")]);
        let cases = [
            // Not on the D1 allowlist: another DLL, another symbol of an
            // allowlisted DLL, an exact-case symbol mismatch, ucrtbase.
            (
                "aletheia_import_kernel32__Sleep",
                "hook:import:not_allowed:kernel32!Sleep",
            ),
            (
                "aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__HeapAlloc",
                "hook:import:not_allowed:api-ms-win-crt-heap-l1-1-0!HeapAlloc",
            ),
            (
                "aletheia_import_api_2dms_2dwin_2dcrt_2dheap_2dl1_2d1_2d0__Free",
                "hook:import:not_allowed:api-ms-win-crt-heap-l1-1-0!Free",
            ),
            (
                "aletheia_import_ucrtbase__free",
                "hook:import:not_allowed:ucrtbase!free",
            ),
            // Allowlisted, but this frozen DLL does not import it.
            (
                "aletheia_import_vcruntime140__memset",
                "hook:import:not_imported:vcruntime140!memset",
            ),
        ];
        for (name, expected) in cases {
            assert_eq!(resolve(name, &module).unwrap_err(), expected, "{name}");
        }
        // The declared prototype must be the pinned one.
        let free = resolve(FREE, &module).unwrap();
        let declared = |text: &str| prototype(&text.replace("NAME", FREE)).unwrap();
        assert_eq!(
            check_prototype(&declared("void NAME(uint64_t)"), &free),
            Ok(())
        );
        let pair = "api-ms-win-crt-heap-l1-1-0.dll!free";
        for (text, kind) in [
            ("void NAME(void)", "arity"),
            ("void NAME(uint64_t, uint64_t)", "arity"),
            ("void NAME(uint32_t)", "parameter"),
            ("void NAME(void *)", "parameter"),
            ("void NAME(int64_t)", "parameter"),
            ("uint64_t NAME(uint64_t)", "result"),
        ] {
            assert_eq!(
                check_prototype(&declared(text), &free),
                Err(format!("hook:import:{kind}:{pair}")),
                "{text}"
            );
        }
        let isspace = resolve(ISSPACE, &module).unwrap();
        let declared = |text: &str| prototype(&text.replace("NAME", ISSPACE)).unwrap();
        assert_eq!(
            check_prototype(&declared("uint32_t NAME(uint32_t)"), &isspace),
            Ok(())
        );
        assert!(check_prototype(&declared("uint8_t NAME(uint32_t)"), &isspace).is_err());
        assert!(check_prototype(&declared("void NAME(uint32_t)"), &isspace).is_err());
        assert!(check_prototype(&declared("uint32_t NAME(uint64_t)"), &isspace).is_err());
        assert!(check_prototype(&declared("uint32_t NAME(uint8_t)"), &isspace).is_err());
    }

    /// The pinned table is exactly the allowlist, and every pinned import
    /// has a D2 interposition.
    #[test]
    fn every_allowlisted_import_is_pinned_once() {
        let pinned: BTreeSet<(String, String)> = PINNED
            .iter()
            .map(|(dll, symbol, _, _)| ((*dll).to_owned(), (*symbol).to_owned()))
            .collect();
        assert_eq!(pinned.len(), PINNED.len());
        assert_eq!(pinned, all());
        for (dll, symbol, result, parameters) in PINNED {
            assert!(import_disposition(dll, symbol).is_some(), "{dll}!{symbol}");
            assert!(result.is_none_or(|bits| bits == 32 || bits == 64));
            assert!(parameters.iter().all(|bits| *bits == 32 || *bits == 64));
            let name = encode(dll, symbol).unwrap();
            assert_eq!(resolve(&name, &all()).unwrap().symbol, *symbol);
        }
        // Void only where the header says void.
        let void: Vec<&str> = PINNED
            .iter()
            .filter(|item| item.2.is_none())
            .map(|item| item.1)
            .collect();
        assert_eq!(void, ["free", "qsort"]);
    }
}
