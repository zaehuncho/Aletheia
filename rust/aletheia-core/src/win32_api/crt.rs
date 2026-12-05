//! Win64 signatures for selected named CRT exports.
//!
//! The types follow the declarations in the pinned MSVC and UCRT headers.
//! They describe the external call interface and carry header provenance.

use super::{MetadataSource, Parameter, Prototype};

enum Header {
    CType,
    String,
    Allocator,
    Stdlib,
    VcruntimeString,
}

impl Header {
    fn source(self) -> MetadataSource {
        let (header, header_sha256) = match self {
            Self::CType => (
                "ucrt/ctype.h",
                "6a10e9f0505b896d356d986d671c939b7fb0602012e463314ff7bfd0182a861f",
            ),
            Self::String => (
                "ucrt/string.h",
                "39767b2e1963b8ef679b62d5e27cb2d0ca1de6a6173b75389b79c9d575da92fc",
            ),
            Self::Allocator => (
                "ucrt/corecrt_malloc.h",
                "44bd1bb518e730ba0be045f44a4735869e08f7d54ab85c298270770812fcff80",
            ),
            Self::Stdlib => (
                "ucrt/stdlib.h",
                "1576fdb40eb225dff53489db2fd52e41c7bb24f1e621e4a95c2c7f4a7216949c",
            ),
            Self::VcruntimeString => {
                return MetadataSource::Header {
                    package: "Microsoft Visual C++".into(),
                    version: "14.44.35207".into(),
                    header: "include/vcruntime_string.h".into(),
                    header_sha256:
                        "b05204f6814d1d7b7ca729b41d4192d0e47722f162c0b1d322f994bf9650af63".into(),
                };
            }
        };
        MetadataSource::Header {
            package: "Microsoft Windows SDK UCRT".into(),
            version: "10.0.26100.0".into(),
            header: header.into(),
            header_sha256: header_sha256.into(),
        }
    }
}

pub(super) fn prototype(library: &str, symbol: &str) -> Option<Prototype> {
    use Header::*;
    const STRING: &str = "api-ms-win-crt-string-l1-1-0";
    const HEAP: &str = "api-ms-win-crt-heap-l1-1-0";
    const UTILITY: &str = "api-ms-win-crt-utility-l1-1-0";

    let (header, result, parameters): (_, _, &[(&str, &str)]) = match (library, symbol) {
        ("ucrtbase" | STRING, "isdigit" | "isspace" | "tolower" | "toupper") => {
            (CType, "int32_t", &[("character", "int32_t")])
        }
        ("ucrtbase" | STRING, "strlen") => (String, "uint64_t", &[("string", "const char*")]),
        ("ucrtbase" | STRING, "strcmp") => (
            String,
            "int32_t",
            &[("left", "const char*"), ("right", "const char*")],
        ),
        ("ucrtbase" | HEAP, "malloc") => (Allocator, "void*", &[("size", "uint64_t")]),
        ("ucrtbase" | HEAP, "calloc") => (
            Allocator,
            "void*",
            &[("count", "uint64_t"), ("size", "uint64_t")],
        ),
        ("ucrtbase" | HEAP, "realloc") => (
            Allocator,
            "void*",
            &[("memory", "void*"), ("size", "uint64_t")],
        ),
        ("ucrtbase" | HEAP, "free") => (Allocator, "void", &[("memory", "void*")]),
        ("ucrtbase" | UTILITY, "_byteswap_ulong") => (Stdlib, "uint32_t", &[("value", "uint32_t")]),
        ("ucrtbase" | UTILITY, "_byteswap_uint64") => {
            (Stdlib, "uint64_t", &[("value", "uint64_t")])
        }
        ("ucrtbase" | UTILITY, "_rotl") => (
            Stdlib,
            "uint32_t",
            &[("value", "uint32_t"), ("shift", "int32_t")],
        ),
        ("ucrtbase" | UTILITY, "_rotl64") => (
            Stdlib,
            "uint64_t",
            &[("value", "uint64_t"), ("shift", "int32_t")],
        ),
        ("vcruntime140", "memcpy" | "memmove") => (
            VcruntimeString,
            "void*",
            &[
                ("destination", "void*"),
                ("source", "const void*"),
                ("size", "uint64_t"),
            ],
        ),
        ("vcruntime140", "memset") => (
            VcruntimeString,
            "void*",
            &[
                ("destination", "void*"),
                ("value", "int32_t"),
                ("size", "uint64_t"),
            ],
        ),
        ("vcruntime140", "memcmp") => (
            VcruntimeString,
            "int32_t",
            &[
                ("left", "const void*"),
                ("right", "const void*"),
                ("size", "uint64_t"),
            ],
        ),
        ("vcruntime140", "strchr") => (
            VcruntimeString,
            "char*",
            &[("string", "const char*"), ("character", "int32_t")],
        ),
        _ => return None,
    };
    Some(Prototype {
        return_type: result.into(),
        parameters: parameters
            .iter()
            .map(|&(name, ty)| Parameter {
                name: name.into(),
                ty: ty.into(),
                enum_key: None,
            })
            .collect(),
        calling_convention: "cdecl".into(),
        variadic: false,
        method_token: None,
        metadata: header.source(),
        catalog_library: None,
    })
}

pub(crate) fn rotate_width(
    library: &str,
    symbol: &str,
    prototype: &Prototype,
) -> Option<crate::ir::Width> {
    use crate::ir::Width;

    let library = library.to_ascii_lowercase();
    let library = library.strip_suffix(".dll").unwrap_or(&library);
    if !matches!(library, "ucrtbase" | "api-ms-win-crt-utility-l1-1-0") {
        return None;
    }
    let width = match symbol {
        "_rotl" => Width::W32,
        "_rotl64" => Width::W64,
        _ => return None,
    };
    (self::prototype(library, symbol).as_ref() == Some(prototype)).then_some(width)
}
