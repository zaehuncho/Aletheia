//! Build C hook signatures from the pinned Win64 import catalog.

use crate::ir::{RegisterPart, Width};
use crate::win32_api::{ImportCall, Prototype, associated_enum};
use std::fmt::Write as _;

pub(in crate::decompile) struct Signature {
    pub(super) hook: String,
    pub(in crate::decompile) result: Option<RegisterPart>,
    pub(in crate::decompile) parameters: Vec<RegisterPart>,
}

impl Signature {
    pub(in crate::decompile) fn recover(import: &ImportCall) -> Option<Self> {
        Self::for_prototype(&import.library, &import.symbol, &import.prototype)
    }

    pub(in crate::decompile) fn for_prototype(
        library: &str,
        symbol: &str,
        prototype: &Prototype,
    ) -> Option<Self> {
        if !matches!(prototype.calling_convention.as_str(), "winapi" | "cdecl")
            || prototype.variadic
            || prototype.parameters.len() > super::calls::MAX_PARAMETERS
            || library.len() > 128
        {
            return None;
        }
        let library = library.to_ascii_lowercase();
        let stem = library.strip_suffix(".dll").unwrap_or(&library);
        let result = if prototype.return_type == "void" {
            // A void declaration alone cannot establish that control returns.
            if !matches!(
                (stem, symbol),
                ("kernel32", "Sleep") | ("ucrtbase" | "api-ms-win-crt-heap-l1-1-0", "free")
            ) {
                return None;
            }
            None
        } else {
            Some(match value_width(&prototype.return_type)? {
                Width::W64 => RegisterPart::Full64,
                Width::W32 => RegisterPart::Low32,
                _ => return None,
            })
        };
        let mut parameters = Vec::with_capacity(prototype.parameters.len());
        for parameter in &prototype.parameters {
            let width = match parameter.enum_key.as_deref() {
                Some(key) => match associated_enum(0x8664, key)?.width {
                    8 => Width::W8,
                    16 => Width::W16,
                    32 => Width::W32,
                    64 => Width::W64,
                    _ => return None,
                },
                None => value_width(&parameter.ty)?,
            };
            parameters.push(match width {
                Width::W8 => RegisterPart::Low8,
                Width::W16 => RegisterPart::Low16,
                Width::W32 => RegisterPart::Low32,
                Width::W64 => RegisterPart::Full64,
            });
        }
        Some(Self {
            hook: hook_name(stem, symbol)?,
            result,
            parameters,
        })
    }
}

fn value_width(ty: &str) -> Option<Width> {
    Some(match ty {
        "int8_t" | "uint8_t" => Width::W8,
        "int16_t" | "uint16_t" => Width::W16,
        "int32_t" | "uint32_t" | "BOOL" | "HRESULT" | "WIN32_ERROR" | "MESSAGEBOX_RESULT" => {
            Width::W32
        }
        "int64_t" | "uint64_t" | "intptr_t" | "uintptr_t" | "HANDLE" | "HWND" | "HDC"
        | "HMODULE" | "HINSTANCE" | "PSTR" | "PCSTR" | "PWSTR" | "PCWSTR" => Width::W64,
        // A pointer to a named type uses one integer position. A standalone
        // unknown name could identify a by-value aggregate or vector instead.
        _ if ty.ends_with('*') => Width::W64,
        _ => return None,
    })
}

pub(super) fn identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn hook_name(stem: &str, symbol: &str) -> Option<String> {
    if !identifier(symbol) || symbol.len() > 128 {
        return None;
    }
    if stem.is_empty()
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
    {
        return None;
    }
    let mut hook = String::from("aletheia_import_");
    for byte in stem.bytes() {
        if byte.is_ascii_alphanumeric() {
            hook.push(char::from(byte));
        } else {
            let _ = write!(hook, "_{byte:02x}");
        }
    }
    write!(hook, "__{symbol}").ok()?;
    Some(hook)
}
