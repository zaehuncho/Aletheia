//! Build C hook signatures from the pinned Win64 import catalog.

use crate::ir::{RegisterPart, Width};
use crate::win32_api::{
    ImportCall, MetadataSource, Prototype, associated_enum, is_vcruntime_copy, is_vcruntime_fill,
    rotate_width,
};
use std::fmt::Write as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum MemoryEffect {
    Opaque,
    /// The API can change externally visible state but confines caller
    /// stack writes to its ABI call frame once its binding is verified.
    FrameConfined {
        wrapper: bool,
    },
    /// The call preserves private caller storage outside its ABI home area.
    Scalar,
    ReadOnly {
        pointers: usize,
    },
    Copy,
    Fill,
}

pub(in crate::decompile) struct Signature {
    pub(super) hook: String,
    pub(super) forwarder: Option<u64>,
    pub(super) memory: MemoryEffect,
    pub(in crate::decompile) result: Option<RegisterPart>,
    pub(in crate::decompile) parameters: Vec<RegisterPart>,
}

impl Signature {
    pub(in crate::decompile) fn tail_wrapper(
        target: u64,
        wrapper: &crate::decompile::native::ImportTailWrapper,
    ) -> Self {
        Self {
            hook: format!("aletheia_call_{:x}", wrapper.rva),
            forwarder: Some(target),
            memory: if wrapper.confines_private_frame {
                MemoryEffect::FrameConfined { wrapper: true }
            } else {
                MemoryEffect::Opaque
            },
            result: Some(wrapper.result),
            parameters: wrapper.parameters.clone(),
        }
    }

    pub(in crate::decompile) fn forwarded(
        target: u64,
        forwarder: &crate::decompile::native::ImportForwarder,
    ) -> Option<Self> {
        let import = &forwarder.import;
        let mut signature =
            Self::for_prototype(&import.library, &import.symbol, import.prototype.as_ref()?)?;
        if signature
            .result
            .is_some_and(|part| part != RegisterPart::Full64)
            || signature
                .parameters
                .iter()
                .any(|&part| part != RegisterPart::Full64)
        {
            return None;
        }
        signature.hook = format!("aletheia_call_{:x}", forwarder.rva);
        signature.forwarder = Some(target);
        Some(signature)
    }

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
        // A void prototype is authoritative for the result width. Calls into
        // imports proven never to return are already terminal in the CFG via
        // `ir::Function::call_effects`, so they render as the last statement
        // of their block either way.
        let result = if prototype.return_type == "void" {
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
        let memory = if is_vcruntime_copy(stem, symbol, prototype) {
            MemoryEffect::Copy
        } else if is_vcruntime_fill(stem, symbol, prototype) {
            MemoryEffect::Fill
        } else if crate::win32_api::confines_private_win64_frame(stem, symbol, prototype) {
            MemoryEffect::FrameConfined { wrapper: false }
        } else if let Some(pointers) = read_only_parameters(stem, symbol, prototype) {
            MemoryEffect::ReadOnly { pointers }
        } else if rotate_width(stem, symbol, prototype).is_some()
            || scalar_character_import(stem, symbol, prototype)
        {
            MemoryEffect::Scalar
        } else if matches!(prototype.metadata, MetadataSource::Header { .. }) {
            match (stem, symbol) {
                (
                    "ucrtbase" | "api-ms-win-crt-utility-l1-1-0",
                    "_byteswap_ulong" | "_byteswap_uint64",
                ) => MemoryEffect::Scalar,
                _ => MemoryEffect::Opaque,
            }
        } else {
            MemoryEffect::Opaque
        };
        Some(Self {
            hook: hook_name(stem, symbol)?,
            forwarder: None,
            memory,
            result,
            parameters,
        })
    }
}

/// The frame-flow contract of an import (`ir::frame::ProvedCall`), from the
/// typed contract this renderer trusts. The caller must verify the binding.
/// `None` for an opaque import or one with stack parameters: a callee owns
/// its stack-argument slots, which the frame flow keeps for a proved call.
pub(crate) fn frame_contract(
    library: &str,
    symbol: &str,
    prototype: &Prototype,
) -> Option<crate::ir::frame::ProvedCall> {
    use crate::ir::{Gpr, Register, liveness::RegSet};
    const REGISTERS: [Gpr; 4] = [Gpr::Rcx, Gpr::Rdx, Gpr::R8, Gpr::R9];
    let signature = Signature::for_prototype(library, symbol, prototype)?;
    let writes = match signature.memory {
        MemoryEffect::Opaque => return None,
        MemoryEffect::Scalar | MemoryEffect::ReadOnly { .. } => false,
        MemoryEffect::FrameConfined { .. } | MemoryEffect::Copy | MemoryEffect::Fill => true,
    };
    if signature.parameters.len() > REGISTERS.len() {
        return None;
    }
    let reads = signature
        .parameters
        .iter()
        .zip(REGISTERS)
        .fold(RegSet::EMPTY, |reads, (&part, parent)| {
            reads.union(RegSet::register(Register { parent, part }))
        });
    Some(crate::ir::frame::ProvedCall {
        reads: Some(reads),
        stack_reads: None,
        writes,
        fill: None,
        // Trusted like the rest of the typed contract (frame model A8): the
        // declared result, including the upper bits the Win64 ABI leaves
        // undefined for a narrower one, holds no address in the caller's
        // frame. Tracking
        // RAX's low lanes apart from its upper bits would drop that
        // assumption (third frame-track review; deferred, since the frame
        // flow keeps one alias per register and a narrow read of a
        // `Callee` RAX costs rows such as strcasecmp's `tolower` results).
        returns: if signature.result.is_some() {
            RegSet::gpr(Gpr::Rax)
        } else {
            RegSet::EMPTY
        },
    })
}

fn read_only_parameters(library: &str, symbol: &str, prototype: &Prototype) -> Option<usize> {
    let pointers = match (library, symbol) {
        ("ucrtbase" | "api-ms-win-crt-string-l1-1-0", "strlen") | ("vcruntime140", "strchr") => 1,
        ("ucrtbase" | "api-ms-win-crt-string-l1-1-0", "strcmp") | ("vcruntime140", "memcmp") => 2,
        _ => return None,
    };
    (matches!(prototype.metadata, MetadataSource::Header { .. })
        && crate::win32_api::prototype(0x8664, library, symbol).as_ref() == Some(prototype))
    .then_some(pointers)
}

fn scalar_character_import(library: &str, symbol: &str, prototype: &Prototype) -> bool {
    matches!(library, "ucrtbase" | "api-ms-win-crt-string-l1-1-0")
        && matches!(symbol, "isspace" | "isdigit" | "tolower" | "toupper")
        && matches!(&prototype.metadata, MetadataSource::Header { package, header, .. }
            if package == "Microsoft Windows SDK UCRT" && header == "ucrt/ctype.h")
        && prototype.calling_convention == "cdecl"
        && prototype.return_type == "int32_t"
        && matches!(prototype.parameters.as_slice(), [argument]
            if argument.ty == "int32_t" && argument.enum_key.is_none())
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
