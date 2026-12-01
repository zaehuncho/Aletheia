//! The oracle's fixed tables: how each allowlisted import is instrumented
//! (Codex decision D2) and the C shape of each harness callback site
//! (design section 4.3; frozen README section 5).
//!
//! Both tables are default-refuse: an import or a callback site that is not
//! listed has no disposition or shape, and the runner refuses the DLL
//! ([`super::runner::OracleError::ImportNotAllowed`]) or marks the case
//! `oracle_unavailable{callback_shape}`. The shapes come from the upstream
//! sources' declared callback types, never from engine output.

use crate::build::msvc::UCRT_IMPORT_ALLOWLIST;
use crate::inputs::CallbackKind;

use super::record::Disposition;

/// Intrinsic-family imports: left bound to the C runtime and compared by
/// memory effect only, because MSVC adds or removes them when it compiles
/// emitted C (frozen README section 5).
pub const FORWARDED: &[&str] = &[
    "memcmp",
    "memcpy",
    "memmove",
    "memset",
    "strchr",
    "strcmp",
    "strlen",
    "_rotl",
    "_rotl64",
    "_byteswap_ulong",
    "_byteswap_uint64",
    "abs",
];

/// Non-intrinsic imports forwarded through a logging thunk: ordered events.
pub const LOGGED: &[&str] = &[
    "isdigit", "isspace", "tolower", "toupper", "qsort", "bsearch",
];

/// Heap imports answered by the bump allocator: ordered events.
pub const SUBSTITUTED: &[&str] = &["malloc", "calloc", "realloc", "free"];

/// The disposition of `dll!symbol`, or `None` when the import is not on the
/// C runtime allowlist ([`UCRT_IMPORT_ALLOWLIST`], compared exactly) or has
/// no disposition here. `None` means refusal.
pub fn import_disposition(dll: &str, symbol: &str) -> Option<Disposition> {
    let listed = UCRT_IMPORT_ALLOWLIST
        .iter()
        .any(|(name, symbols)| *name == dll && symbols.contains(&symbol));
    if !listed {
        return None;
    }
    if FORWARDED.contains(&symbol) {
        Some(Disposition::Forward)
    } else if LOGGED.contains(&symbol) {
        Some(Disposition::Log)
    } else if SUBSTITUTED.contains(&symbol) {
        Some(Disposition::Heap)
    } else {
        None
    }
}

/// The C shape of a harness callback, which fixes its arity, which
/// arguments are pointers, and each pointer's extent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CallbackShape {
    /// `int (*)(const void *, const void *)`: each pointer's extent is the
    /// element width (4 for `compare_u32`).
    Compare2,
    /// `int (*)(const void *, const void *, void *)` (musl `__qsort_r`); the
    /// third argument is opaque.
    Compare3,
    /// inih `ini_handler`: `int (*)(void *user, const char *section, const
    /// char *name, const char *value)`; each string through its NUL.
    InihHandler,
    /// inih `ini_reader`: `char *(*)(char *str, int num, void *stream)`,
    /// `fgets` semantics over the plan block read as a C string (the stream
    /// ends at the block's first NUL); `str`'s alias extent is `num`, and
    /// the bytes the reader wrote (through its NUL) are recorded after the
    /// call.
    InihReader,
    /// musl `twalk` action: `void (*)(const void *node, VISIT, int depth)`.
    TwalkAction,
    /// musl `tdestroy` free function: `void (*)(void *key)`.
    TdestroyFree,
    /// zlib `in_func`: `unsigned (*)(void *desc, unsigned char **buf)`;
    /// stores a pointer to the rest of the plan block in `*buf` (extent 8)
    /// and returns its length, then 0.
    ZlibIn,
    /// zlib `out_func`: `int (*)(void *desc, unsigned char *buf, unsigned
    /// len)`; `buf`'s extent is `len`.
    ZlibOut,
}

impl CallbackShape {
    /// The name the child protocol uses.
    pub fn name(self) -> &'static str {
        match self {
            Self::Compare2 => "compare2",
            Self::Compare3 => "compare3",
            Self::InihHandler => "inih_handler",
            Self::InihReader => "inih_reader",
            Self::TwalkAction => "twalk_action",
            Self::TdestroyFree => "tdestroy_free",
            Self::ZlibIn => "zlib_in",
            Self::ZlibOut => "zlib_out",
        }
    }
}

/// Every callback site of the v1 corpus: `(program, export, parameter
/// index, callback kinds allowed there, shape)`.
pub const CALLBACK_SITES: &[(&str, &str, usize, &[CallbackKind], CallbackShape)] = {
    use CallbackKind::{CompareBytes, CompareU32, Reader, Record};
    use CallbackShape::*;
    &[
        ("ord_inih", "ini_parse_stream", 0, &[Reader], InihReader),
        ("ord_inih", "ini_parse_stream", 2, &[Record], InihHandler),
        ("ord_inih", "ini_parse_string", 1, &[Record], InihHandler),
        (
            "ord_inih",
            "ini_parse_string_length",
            2,
            &[Record],
            InihHandler,
        ),
        (
            "ord_musl_search",
            "musl_tsearch",
            2,
            &[CompareU32],
            Compare2,
        ),
        ("ord_musl_search", "musl_tfind", 2, &[CompareU32], Compare2),
        (
            "ord_musl_search",
            "musl_tdelete",
            2,
            &[CompareU32],
            Compare2,
        ),
        ("ord_musl_search", "musl_twalk", 1, &[Record], TwalkAction),
        (
            "ord_musl_search",
            "musl_tdestroy",
            1,
            &[Record],
            TdestroyFree,
        ),
        (
            "ord_musl_stdlib",
            "musl_bsearch",
            4,
            &[CompareU32, CompareBytes],
            Compare2,
        ),
        (
            "ord_musl_stdlib",
            "musl_qsort",
            3,
            &[CompareU32, CompareBytes],
            Compare2,
        ),
        (
            "ord_musl_stdlib",
            "musl___qsort_r",
            3,
            &[CompareU32, CompareBytes],
            Compare3,
        ),
        ("ord_zlib_inflate", "inflateBack", 1, &[Reader], ZlibIn),
        ("ord_zlib_inflate", "inflateBack", 3, &[Record], ZlibOut),
    ]
};

/// The shape of the callback of `kind` passed as parameter `param` of
/// `program`'s `export`, or `None` when that site is not in
/// [`CALLBACK_SITES`] (default refusal).
pub fn callback_shape(
    program: &str,
    export: &str,
    param: usize,
    kind: CallbackKind,
) -> Option<CallbackShape> {
    CALLBACK_SITES
        .iter()
        .find(|(p, e, index, kinds, _)| {
            *p == program && *e == export && *index == param && kinds.contains(&kind)
        })
        .map(|site| site.4)
}
