//! PE import matches against the bundled Microsoft Win32 metadata catalog.
//!
//! A lookup first tries the exact `library\tsymbol` key. Imports through an
//! API-set contract (`api-ms-*`, `ext-ms-*`) or through `kernelbase` often name
//! a library the catalog does not list for that symbol, so those fall back to
//! every catalog row with the same symbol, accepted only when all applicable
//! variants agree on one signature.

use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::sync::OnceLock;

const IMPORTS: &[u8] = include_bytes!("../data/win32/imports.tsv");
const ENUMS: &[u8] = include_bytes!("../data/win32/enums.tsv");

mod crt;
pub(crate) use crt::rotate_width;

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum MetadataSource {
    Winmd {
        package: String,
        version: String,
        winmd_sha256: String,
        module_mvid: String,
    },
    Header {
        package: String,
        version: String,
        header: String,
        header_sha256: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Prototype {
    pub return_type: String,
    pub parameters: Vec<Parameter>,
    pub calling_convention: String,
    pub variadic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method_token: Option<u32>,
    pub metadata: MetadataSource,
    /// Catalog library whose row supplied this prototype when the imported
    /// library has no row of its own (API-set or host-module fallback).
    /// `None` for an exact key match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog_library: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct Parameter {
    pub name: String,
    pub ty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enum_key: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct ImportCall {
    pub source: crate::ir::Source,
    pub slot_va: u64,
    /// The exact file-backed jump reached by a direct call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thunk: Option<crate::ir::Source>,
    pub library: String,
    pub symbol: String,
    pub prototype: Prototype,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub symbolic_arguments: Vec<SymbolicArgument>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct SymbolicArgument {
    /// One-based parameter position in the imported signature.
    pub position: usize,
    pub name: String,
    /// Hexadecimal representation preserves all 64 bits through JSON consumers.
    pub bits: String,
    pub names: Vec<String>,
    pub definition: crate::ir::Source,
}

pub(crate) fn is_vcruntime_copy(library: &str, symbol: &str, prototype: &Prototype) -> bool {
    matches!(symbol, "memcpy" | "memmove")
        && vcruntime_pointer_result(library, prototype)
        && prototype
            .parameters
            .iter()
            .map(|parameter| parameter.ty.as_str())
            .eq(["void*", "const void*", "uint64_t"])
}

pub(crate) fn is_vcruntime_fill(library: &str, symbol: &str, prototype: &Prototype) -> bool {
    symbol == "memset"
        && vcruntime_pointer_result(library, prototype)
        && prototype
            .parameters
            .iter()
            .map(|parameter| parameter.ty.as_str())
            .eq(["void*", "int32_t", "uint64_t"])
}

fn vcruntime_pointer_result(library: &str, prototype: &Prototype) -> bool {
    let library = library.to_ascii_lowercase();
    library.strip_suffix(".dll").unwrap_or(&library) == "vcruntime140"
        && matches!(prototype.metadata, MetadataSource::Header { .. })
        && prototype.calling_convention == "cdecl"
        && !prototype.variadic
        && prototype.return_type == "void*"
}

impl Prototype {
    pub(crate) fn declaration(&self, symbol: &str) -> String {
        let mut parameters: Vec<_> = self
            .parameters
            .iter()
            .map(|parameter| format!("{} {}", parameter.ty, parameter.name))
            .collect();
        if self.variadic {
            parameters.push("...".into());
        } else if parameters.is_empty() {
            parameters.push("void".into());
        }
        format!("{} {symbol}({})", self.return_type, parameters.join(", "))
    }
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(untagged)]
enum CatalogParameter {
    Enum(String, String, String),
    Plain(String, String),
}

#[derive(Deserialize)]
struct CatalogMethod(u8, u32, String, String, Vec<CatalogParameter>, bool);

fn architecture(machine: u16) -> Option<u8> {
    match machine {
        0x14c => Some(1),
        0x8664 => Some(2),
        _ => None,
    }
}

/// These APIs operate on kernel handles or live heap allocations under their
/// documented contracts. None can receive the caller's active stack as an
/// output buffer. Callers must separately establish the exact import binding.
///
/// See Microsoft's SetEvent, ReleaseMutex, GetProcessHeap, and HeapFree API documentation.
pub(crate) fn confines_private_win64_frame(
    library: &str,
    symbol: &str,
    candidate: &Prototype,
) -> bool {
    (library.eq_ignore_ascii_case("kernel32") || library.eq_ignore_ascii_case("kernel32.dll"))
        && matches!(
            symbol,
            "SetEvent" | "ReleaseMutex" | "GetProcessHeap" | "HeapFree"
        )
        && prototype(0x8664, "kernel32", symbol).as_ref() == Some(candidate)
}

pub fn prototype(machine: u16, library: &str, symbol: &str) -> Option<Prototype> {
    let arch = architecture(machine)?;
    if symbol.starts_with('#') || symbol.contains(['\t', '\n', '\r']) {
        return None;
    }
    let library = library.to_ascii_lowercase();
    let library = library.strip_suffix(".dll").unwrap_or(&library);
    if library.contains(['\t', '\n', '\r']) {
        return None;
    }
    let key = format!("{library}\t{symbol}");
    let (method, catalog_library) = match entry(IMPORTS, key.as_bytes()) {
        Some(row) => (agreed([(library, row)], arch)?.0, None),
        None => {
            if arch == 2
                && let Some(prototype) = crt::prototype(library, symbol)
            {
                return Some(prototype);
            }
            if !is_forwarding_library(library) {
                return None;
            }
            let (method, matched) = agreed(symbol_rows(symbol.as_bytes()), arch)?;
            (method, Some(matched.to_owned()))
        }
    };
    let CatalogMethod(_, token, convention, return_type, parameters, variadic) = method;
    static METADATA: OnceLock<Option<MetadataSource>> = OnceLock::new();
    let metadata = METADATA
        .get_or_init(|| serde_json::from_str(include_str!("../data/win32/provenance.json")).ok());
    Some(Prototype {
        return_type,
        parameters: parameters
            .into_iter()
            .map(|parameter| match parameter {
                CatalogParameter::Enum(name, ty, key) => Parameter {
                    name,
                    ty,
                    enum_key: Some(key),
                },
                CatalogParameter::Plain(name, ty) => Parameter {
                    name,
                    ty,
                    enum_key: None,
                },
            })
            .collect(),
        calling_convention: convention,
        variadic,
        method_token: Some(token),
        metadata: metadata.as_ref()?.clone(),
        catalog_library,
    })
}

/// Libraries whose imports may resolve to a catalog row under another name:
/// API-set contracts and `kernelbase`, which hosts many `kernel32` exports
/// (the catalog lists `VirtualAlloc` only under `kernel32`).
fn is_forwarding_library(library: &str) -> bool {
    library.starts_with("api-ms-") || library.starts_with("ext-ms-") || library == "kernelbase"
}

/// Folds the variants of every row that apply to `arch` into one method. Any
/// difference in convention, return type, parameters, or variadic flag makes
/// the lookup ambiguous. The lowest method token wins, and the reported library
/// is the first row (in input order) that held an applicable variant.
fn agreed<'a>(
    rows: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    arch: u8,
) -> Option<(CatalogMethod, &'a str)> {
    let mut result: Option<(CatalogMethod, &str)> = None;
    for (library, row) in rows {
        let variants: Vec<CatalogMethod> = serde_json::from_slice(row).ok()?;
        for method in variants.into_iter().filter(|method| (method.0 & arch) != 0) {
            let Some((first, _)) = &mut result else {
                result = Some((method, library));
                continue;
            };
            if (method.2.as_str(), method.3.as_str(), &method.4, method.5)
                != (first.2.as_str(), first.3.as_str(), &first.4, first.5)
            {
                return None;
            }
            first.1 = first.1.min(method.1);
        }
    }
    result
}

/// Catalog rows for one symbol across all libraries.
fn symbol_rows(symbol: &[u8]) -> impl Iterator<Item = (&'static str, &'static [u8])> {
    static INDEX: OnceLock<Vec<u32>> = OnceLock::new();
    let index = INDEX.get_or_init(|| symbol_index(IMPORTS));
    rows_with_symbol(IMPORTS, index, symbol)
}

/// The `(library, variants)` rows of `data` whose symbol is `symbol`, in
/// ascending library order, found by binary search over `index`.
fn rows_with_symbol<'a>(
    data: &'a [u8],
    index: &'a [u32],
    symbol: &[u8],
) -> impl Iterator<Item = (&'a str, &'a [u8])> {
    let start = index.partition_point(|&at| split_row(data, at).is_some_and(|row| row.1 < symbol));
    index[start..]
        .iter()
        .map_while(move |&at| split_row(data, at).filter(|row| row.1 == symbol))
        .filter_map(|(library, _, value)| Some((std::str::from_utf8(library).ok()?, value)))
}

// Row start offsets into `data`, sorted by (symbol, library): 4 bytes per
// catalog row, built once per process on the first fallback lookup. Rows that
// do not split into a library, a symbol, and a value are left out.
fn symbol_index(data: &[u8]) -> Vec<u32> {
    let mut index = Vec::new();
    let mut at = 0;
    while at < data.len() {
        let end = memchr::memchr(b'\n', &data[at..]).map_or(data.len(), |offset| at + offset);
        if let Ok(start) = u32::try_from(at)
            && split_row(data, start).is_some()
        {
            index.push(start);
        }
        at = end + 1;
    }
    index.sort_by(|&a, &b| {
        let key = |at| split_row(data, at).map(|(library, symbol, _)| (symbol, library));
        key(a).cmp(&key(b))
    });
    index
}

// Splits the row that starts at `at` into (library, symbol, value).
fn split_row(data: &[u8], at: u32) -> Option<(&[u8], &[u8], &[u8])> {
    let rest = data.get(usize::try_from(at).ok()?..)?;
    let row = &rest[..memchr::memchr(b'\n', rest).unwrap_or(rest.len())];
    let library_end = memchr::memchr(b'\t', row)?;
    let symbol_end = library_end + 1 + memchr::memchr(b'\t', &row[library_end + 1..])?;
    let value = &row[symbol_end + 1..];
    (library_end > 0 && symbol_end > library_end + 1 && !value.contains(&b'\t')).then_some((
        &row[..library_end],
        &row[library_end + 1..symbol_end],
        value,
    ))
}

#[derive(Deserialize, PartialEq, Eq)]
struct EnumVariant(u8, u8, bool, Vec<(String, u64)>);

pub(crate) struct CatalogEnum {
    pub(crate) width: u8,
    flags: bool,
    members: Vec<(String, u64)>,
    group_masks: &'static [&'static str],
}

pub(crate) fn associated_enum(machine: u16, key: &str) -> Option<CatalogEnum> {
    let arch = architecture(machine)?;
    let variants: Vec<EnumVariant> = serde_json::from_slice(entry(ENUMS, key.as_bytes())?).ok()?;
    let mut applicable = variants.into_iter().filter(|item| (item.0 & arch) != 0);
    let result = applicable.next()?;
    if !applicable.all(|item| (item.1, item.2, &item.3) == (result.1, result.2, &result.3)) {
        return None;
    }
    let group_masks: &[_] = match key {
        // MessageBox defines separate button, icon, default-button and modality fields.
        "Windows.Win32.UI.WindowsAndMessaging.MESSAGEBOX_STYLE" => {
            &["MB_TYPEMASK", "MB_ICONMASK", "MB_DEFMASK", "MB_MODEMASK"]
        }
        _ => &[],
    };
    Some(CatalogEnum {
        width: result.1,
        flags: result.2,
        members: result.3,
        group_masks,
    })
}

impl CatalogEnum {
    pub(crate) fn names(&self, bits: u64) -> Vec<String> {
        if self.flags && !self.group_masks.is_empty() && bits != 0 {
            return self.grouped_names(bits);
        }
        if let Some(name) = self.exact_name(bits) {
            return vec![name.to_owned()];
        }
        // Several Win32 enums group mutually exclusive values inside a flags word.
        // Without a documented grouping, require independent bits for decomposition.
        if !self.flags
            || self
                .members
                .iter()
                .any(|(_, value)| *value != 0 && !value.is_power_of_two())
        {
            return Vec::new();
        }
        let mut names = Vec::new();
        self.append_flags(&mut names, bits, 0);
        names
    }

    fn exact_name(&self, bits: u64) -> Option<&str> {
        self.members
            .iter()
            .find_map(|(name, value)| (*value == bits).then_some(name.as_str()))
    }

    fn grouped_names(&self, bits: u64) -> Vec<String> {
        let mut names = Vec::new();
        let mut remaining = bits;
        let mut group_bits = 0;
        for &mask_name in self.group_masks {
            let Some((_, mask)) = self.members.iter().find(|(name, _)| name == mask_name) else {
                return Vec::new();
            };
            if *mask == 0 || group_bits & mask != 0 {
                return Vec::new();
            }
            group_bits |= mask;
            let value = bits & mask;
            if value != 0
                && value != *mask
                && let Some(name) = self.exact_name(value)
            {
                names.push(name.to_owned());
                remaining &= !mask;
            }
        }
        self.append_flags(&mut names, remaining, group_bits);
        names
    }

    fn append_flags(&self, names: &mut Vec<String>, mut remaining: u64, group_bits: u64) {
        for (name, value) in &self.members {
            if value.is_power_of_two() && value & group_bits == 0 && remaining & value != 0 {
                names.push(name.clone());
                remaining &= !value;
            }
        }
        if !names.is_empty() && remaining != 0 {
            names.push(format!("0x{remaining:x}"));
        }
    }
}

// Both generated files are LF-terminated and sorted by the ordinal key. Compare
// only the selected row, so one worker request need not deserialize the catalog.
fn entry<'a>(data: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let (mut lo, mut hi) = (0, data.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let start = memchr::memrchr(b'\n', &data[lo..mid]).map_or(lo, |at| lo + at + 1);
        let end = memchr::memchr(b'\n', &data[mid..hi]).map_or(hi, |at| mid + at);
        let row = &data[start..end];
        let separator = memchr::memrchr(b'\t', row)?;
        match row[..separator].cmp(key) {
            Ordering::Less => lo = end + 1,
            Ordering::Greater => hi = start,
            Ordering::Equal => return Some(&row[separator + 1..]),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lookup_handles_endpoints_and_missing_keys() {
        let data = b"a\tfirst\nb\tsecond\nz\tlast\n";
        assert_eq!(entry(data, b"a"), Some(b"first".as_slice()));
        assert_eq!(entry(data, b"z"), Some(b"last".as_slice()));
        assert_eq!(entry(data, b""), None);
        assert_eq!(entry(data, b"ba"), None);
        assert_eq!(entry(data, b"zz"), None);
    }

    #[test]
    fn exact_module_export_and_abi_select_the_prototype() {
        let prototype = prototype(0x8664, "USER32.DLL", "MessageBoxW").unwrap();
        assert_eq!(prototype.parameters[3].name, "uType");
        let key = prototype.parameters[3].enum_key.as_ref().unwrap();
        let style = associated_enum(0x8664, key).unwrap();
        assert_eq!(style.names(48), ["MB_ICONEXCLAMATION"]);
        assert_eq!(style.names(52), ["MB_YESNO", "MB_ICONEXCLAMATION"]);
        assert!(super::prototype(0x14c, "user32", "MessageBoxW").is_some());
        assert!(super::prototype(0xaa64, "user32", "MessageBoxW").is_none());
        assert!(super::prototype(0x8664, "kernel32", "MessageBoxW").is_none());
        assert!(super::prototype(0x8664, "user32", "messageboxw").is_none());
    }

    #[test]
    fn api_set_and_kernelbase_imports_fall_back_to_the_unique_catalog_row() {
        let exact = prototype(0x8664, "kernel32.dll", "VirtualAlloc").unwrap();
        assert_eq!(exact.catalog_library, None);
        assert_eq!(exact.return_type, "void*");
        assert_eq!(exact.parameters.len(), 4);
        assert_eq!(exact.parameters[2].name, "flAllocationType");
        for library in [
            "api-ms-win-core-memory-l1-1-0.dll",
            "API-MS-WIN-CORE-MEMORY-L1-1-0",
            "KERNELBASE.dll",
            "kernelbase",
        ] {
            let fallback = prototype(0x8664, library, "VirtualAlloc")
                .unwrap_or_else(|| panic!("{library}!VirtualAlloc"));
            assert_eq!(fallback.catalog_library.as_deref(), Some("kernel32"));
            assert_eq!(
                Prototype {
                    catalog_library: None,
                    ..fallback
                },
                exact,
                "{library}"
            );
        }
        let x86 = prototype(0x14c, "api-ms-win-core-memory-l1-1-0", "VirtualAlloc").unwrap();
        assert_eq!(x86.catalog_library.as_deref(), Some("kernel32"));
        assert!(prototype(0xaa64, "kernelbase", "VirtualAlloc").is_none());
    }

    #[test]
    fn fallback_is_limited_to_api_sets_and_kernelbase() {
        // A library that is neither an API set nor kernelbase keeps the exact
        // key: a wrong module name is not silently re-homed.
        assert!(prototype(0x8664, "user32", "VirtualAlloc").is_none());
        assert!(prototype(0x8664, "kernelbase32", "VirtualAlloc").is_none());
        assert!(prototype(0x8664, "kernelbase", "virtualalloc").is_none());
        assert!(prototype(0x8664, "kernelbase", "NoSuchExportInTheCatalog").is_none());
        assert!(prototype(0x8664, "kernelbase", "#42").is_none());
        let ext = prototype(0x8664, "ext-ms-win-ntuser-dialogbox-l1-1-0", "MessageBoxW").unwrap();
        assert_eq!(ext.catalog_library.as_deref(), Some("user32"));
        assert_eq!(ext.parameters[3].name, "uType");
    }

    #[test]
    fn conflicting_catalog_variants_stay_untyped() {
        // `GetDeviceID` is the one symbol two catalog libraries define with
        // different signatures (dsound: two GUID pointers; tbs: four values).
        let dsound = prototype(0x8664, "dsound", "GetDeviceID").unwrap();
        let tbs = prototype(0x8664, "tbs", "GetDeviceID").unwrap();
        assert_ne!(dsound.parameters, tbs.parameters);
        assert!(prototype(0x8664, "api-ms-win-core-misc-l1-1-0", "GetDeviceID").is_none());
        assert!(prototype(0x8664, "kernelbase.dll", "GetDeviceID").is_none());
    }

    #[test]
    fn exact_matches_keep_the_previous_json_shape() {
        let exact = prototype(0x8664, "user32", "MessageBoxW").unwrap();
        let json = serde_json::to_value(&exact).unwrap();
        assert!(json.get("catalog_library").is_none());
        let back: Prototype = serde_json::from_value(json).unwrap();
        assert_eq!(back, exact);
        let fallback = prototype(0x8664, "kernelbase", "VirtualAlloc").unwrap();
        let json = serde_json::to_value(&fallback).unwrap();
        assert_eq!(json["catalog_library"], "kernel32");
        assert_eq!(serde_json::from_value::<Prototype>(json).unwrap(), fallback);
    }

    #[test]
    fn symbol_index_groups_rows_by_symbol_and_skips_malformed_rows() {
        let data = b"a\tSame\t[1]\nb\tOther\t[2]\nc\tSame\t[3]\nbroken row\n\
            \tNoLibrary\t[4]\nd\t\t[5]\ne\tTabs\t[6]\t[7]\nf\tSame\t[8]";
        let index = symbol_index(data);
        assert_eq!(index.len(), 4);
        let rows: Vec<_> = rows_with_symbol(data, &index, b"Same").collect();
        assert_eq!(
            rows,
            [
                ("a", b"[1]".as_slice()),
                ("c", b"[3]".as_slice()),
                ("f", b"[8]".as_slice())
            ]
        );
        assert_eq!(
            rows_with_symbol(data, &index, b"Other").collect::<Vec<_>>(),
            [("b", b"[2]".as_slice())]
        );
        for missing in [b"".as_slice(), b"A", b"Sam", b"Samee", b"Tabs", b"zzz"] {
            assert_eq!(rows_with_symbol(data, &index, missing).count(), 0);
        }
        assert!(symbol_index(b"").is_empty());
        assert!(symbol_index(b"\n\n\n").is_empty());
    }

    #[test]
    fn agreement_requires_one_signature_and_keeps_the_lowest_token() {
        let same_a = br#"[[3,20,"winapi","BOOL",[["a","int"]],false]]"#.as_slice();
        let same_b = br#"[[2,10,"winapi","BOOL",[["a","int"]],false]]"#.as_slice();
        let (method, library) = agreed([("one", same_a), ("two", same_b)], 2).unwrap();
        assert_eq!((method.1, library), (10, "one"));
        // An x86-only row does not count toward an x64 lookup.
        let x86_only = br#"[[1,5,"winapi","VOID",[],false]]"#.as_slice();
        let (method, library) = agreed([("x86", x86_only), ("two", same_b)], 2).unwrap();
        assert_eq!((method.1, library), (10, "two"));
        assert!(agreed([("x86", x86_only)], 2).is_none());
        for different in [
            br#"[[3,1,"cdecl","BOOL",[["a","int"]],false]]"#.as_slice(),
            br#"[[3,1,"winapi","int",[["a","int"]],false]]"#.as_slice(),
            br#"[[3,1,"winapi","BOOL",[["b","int"]],false]]"#.as_slice(),
            br#"[[3,1,"winapi","BOOL",[["a","int"]],true]]"#.as_slice(),
        ] {
            assert!(agreed([("one", same_a), ("two", different)], 2).is_none());
        }
        assert!(agreed([("one", same_a), ("bad", b"not json".as_slice())], 2).is_none());
    }

    #[test]
    fn message_box_styles_keep_reserved_group_values_numeric() {
        let style = associated_enum(
            0x8664,
            "Windows.Win32.UI.WindowsAndMessaging.MESSAGEBOX_STYLE",
        )
        .unwrap();
        assert_eq!(style.names(0), ["MB_OK"]);
        assert_eq!(
            style.names(0x41134),
            [
                "MB_YESNO",
                "MB_ICONEXCLAMATION",
                "MB_DEFBUTTON2",
                "MB_SYSTEMMODAL",
                "MB_TOPMOST"
            ]
        );
        assert_eq!(
            style.names(0x40000f3f),
            ["MB_ICONEXCLAMATION", "0x40000f0f"]
        );
        assert_eq!(style.names(0x4fff), ["MB_HELP", "0xfff"]);
        assert!(style.names(0xfff).is_empty());
    }
}
