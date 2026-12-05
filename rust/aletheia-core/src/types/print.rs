//! C declarations for the type model. Fixed-width scalar spellings use
//! `<stdint.h>`, and one-byte booleans use `<stdbool.h>`.

use super::{CharUnit, Convention, Record, RecordKind, Sign, TypeKind, TypeRef, TypeStore};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::Write;

const MAX_DEPTH: usize = 128;
const MAX_VISITS: usize = 8192;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum PrintError {
    #[error("missing type reference {0:?}")]
    Missing(TypeRef),
    #[error("recursive declarator through {0:?}")]
    Recursive(TypeRef),
    #[error("type {0:?} has an unsupported scalar width of {1}")]
    Scalar(TypeRef, u8),
    #[error("type {0:?} has no standalone C definition")]
    Definition(TypeRef),
    #[error("type {0:?} requires a C++ definition")]
    Inheritance(TypeRef),
    #[error("invalid C declaration for type {0:?}")]
    Invalid(TypeRef),
    #[error("type declaration exceeds the printing budget")]
    Budget,
}

/// Render a named or abstract declaration without a trailing semicolon.
pub fn declaration(
    store: &TypeStore,
    ty: TypeRef,
    name: Option<&str>,
) -> Result<String, PrintError> {
    Printer::new(store).render(
        ty,
        Declarator::new(name.map_or_else(String::new, identifier)),
    )
}

/// Render a record, enum, or typedef definition, or an opaque forward declaration.
pub fn definition(store: &TypeStore, ty: TypeRef) -> Result<String, PrintError> {
    let named = store.get(ty).ok_or(PrintError::Missing(ty))?;
    let name = type_name(ty, named.name.as_deref());
    let mut printer = Printer::new(store);
    match &named.kind {
        TypeKind::Record(record) => printer.record(ty, record, &name),
        TypeKind::Typedef { target } => {
            let declared = printer.render(*target, Declarator::new(name))?;
            Ok(format!("typedef {declared};"))
        }
        TypeKind::Enum { underlying, values } => {
            // A typedef and typed constants retain the declared width in C.
            let declared = printer.render(*underlying, Declarator::new(name.clone()))?;
            let mut result = format!("typedef {declared};");
            for value in values {
                let constant = identifier(&value.name);
                let line = format!(
                    "\n#define {constant} (({name})UINT64_C(0x{:x}))",
                    value.bits
                );
                append(&mut result, &line)?;
            }
            Ok(result)
        }
        TypeKind::Opaque { bytes: None } => Ok(format!("struct {name};")),
        _ => Err(PrintError::Definition(ty)),
    }
}

struct Declarator {
    text: String,
    prefix: bool,
}

impl Declarator {
    fn new(text: String) -> Self {
        Self {
            text,
            prefix: false,
        }
    }

    fn pointer(self) -> Self {
        Self {
            text: format!("*{}", self.text),
            prefix: true,
        }
    }

    fn postfix(self, suffix: &str) -> Self {
        let text = if self.prefix {
            format!("({}){suffix}", self.text)
        } else {
            format!("{}{suffix}", self.text)
        };
        Self::new(text)
    }

    fn convention(mut self, spelling: &str) -> Self {
        if !spelling.is_empty() {
            self.text = join(spelling, &self.text);
        }
        self
    }
}

struct Printer<'a> {
    store: &'a TypeStore,
    active: BTreeSet<TypeRef>,
    visits: usize,
}

impl<'a> Printer<'a> {
    fn new(store: &'a TypeStore) -> Self {
        Self {
            store,
            active: BTreeSet::new(),
            visits: 0,
        }
    }

    fn render(&mut self, ty: TypeRef, declarator: Declarator) -> Result<String, PrintError> {
        if self.visits == MAX_VISITS
            || self.active.len() == MAX_DEPTH
            || declarator.text.len() > MAX_OUTPUT_BYTES
        {
            return Err(PrintError::Budget);
        }
        self.visits += 1;
        if !self.active.insert(ty) {
            return Err(PrintError::Recursive(ty));
        }
        let result = self.render_type(ty, declarator);
        self.active.remove(&ty);
        let result = result?;
        if result.len() > MAX_OUTPUT_BYTES {
            return Err(PrintError::Budget);
        }
        Ok(result)
    }

    fn render_type(&mut self, ty: TypeRef, decl: Declarator) -> Result<String, PrintError> {
        let named = self.store.get(ty).ok_or(PrintError::Missing(ty))?;
        let base = match &named.kind {
            TypeKind::Void {} => "void",
            TypeKind::Bool { bytes: 1 } => "bool",
            TypeKind::Bool { bytes } => integer(ty, *bytes, Sign::Unsigned)?,
            TypeKind::Int { bytes, sign } => integer(ty, *bytes, *sign)?,
            TypeKind::Char {
                unit: CharUnit::Ansi,
            } => "char",
            TypeKind::Char {
                unit: CharUnit::Utf16,
            } => "uint16_t",
            TypeKind::Float { bytes: 4 } => "float",
            TypeKind::Float { bytes: 8 } => "double",
            TypeKind::Float { bytes: 10 } => "long double",
            TypeKind::Float { bytes } => return Err(PrintError::Scalar(ty, *bytes)),
            TypeKind::Pointer { target, .. } => return self.render(*target, decl.pointer()),
            TypeKind::Array { element, count } => {
                let suffix = count.map_or_else(|| "[]".to_owned(), |count| format!("[{count}]"));
                return self.render(*element, decl.postfix(&suffix));
            }
            TypeKind::Function(function) => {
                let mut params = String::new();
                for parameter in &function.params {
                    let parameter_decl = Declarator::new(
                        parameter
                            .name
                            .as_deref()
                            .map_or_else(String::new, identifier),
                    );
                    let rendered = self.render(parameter.ty, parameter_decl)?;
                    if !params.is_empty() {
                        append(&mut params, ", ")?;
                    }
                    append(&mut params, &rendered)?;
                }
                if function.variadic {
                    if params.is_empty() {
                        return Err(PrintError::Invalid(ty));
                    }
                    append(&mut params, ", ...")?;
                } else if params.is_empty() {
                    params.push_str("void");
                }
                let decl = decl.convention(convention(function.convention));
                let suffix = if function.noreturn {
                    format!("({params}) /* noreturn */")
                } else {
                    format!("({params})")
                };
                return self.render(function.ret, decl.postfix(&suffix));
            }
            TypeKind::Record(record) => {
                let name = type_name(ty, named.name.as_deref());
                return Ok(join(
                    &format!("{} {name}", tag(record.record_kind)),
                    &decl.text,
                ));
            }
            TypeKind::Enum { .. } => {
                return Ok(join(&type_name(ty, named.name.as_deref()), &decl.text));
            }
            TypeKind::Typedef { target } => match named.name.as_deref() {
                Some(name) => return Ok(join(&identifier(name), &decl.text)),
                None => return self.render(*target, decl),
            },
            TypeKind::Opaque { bytes: None } => {
                let tag = type_name(ty, named.name.as_deref());
                return Ok(join(&format!("struct {tag}"), &decl.text));
            }
            TypeKind::Opaque { bytes: Some(bytes) } | TypeKind::Unknown { bytes } => {
                return Ok(join(
                    "unsigned char",
                    &decl.postfix(&format!("[{bytes}]")).text,
                ));
            }
        };
        Ok(join(base, &decl.text))
    }

    fn record(&mut self, ty: TypeRef, record: &Record, name: &str) -> Result<String, PrintError> {
        let tag = tag(record.record_kind);
        if !record.complete {
            return Ok(format!("{tag} {name};"));
        }
        if !record.bases.is_empty() || record.vtable.is_some() {
            return Err(PrintError::Inheritance(ty));
        }
        let mut result = String::new();
        if let Some(pack) = record.packing {
            if !matches!(pack, 1 | 2 | 4 | 8 | 16) {
                return Err(PrintError::Invalid(ty));
            }
            result.push_str(&format!("#pragma pack(push, {pack})\n"));
        }
        result.push_str(&format!("{tag} {name} {{\n"));
        if record.members.is_empty() {
            result.push_str("    unsigned char _empty;\n");
        }
        for (position, member) in record.members.iter().enumerate() {
            let name = match (&member.name, member.bitfield) {
                (Some(_), Some(bits)) if bits.width == 0 => return Err(PrintError::Invalid(ty)),
                (Some(name), _) => identifier(name),
                (None, Some(_)) => String::new(),
                (None, None) => format!("field_{position}"),
            };
            let mut line = self.render(member.ty, Declarator::new(name))?;
            if let Some(bitfield) = member.bitfield {
                let _ = write!(line, " : {}", bitfield.width);
            }
            append(&mut result, &format!("    {line};\n"))?;
        }
        append(&mut result, "};")?;
        if record.packing.is_some() {
            append(&mut result, "\n#pragma pack(pop)")?;
        }
        Ok(result)
    }
}

fn integer(ty: TypeRef, bytes: u8, sign: Sign) -> Result<&'static str, PrintError> {
    integer_spelling(bytes, sign).ok_or(PrintError::Scalar(ty, bytes))
}

pub(crate) fn integer_spelling(bytes: u8, sign: Sign) -> Option<&'static str> {
    match (bytes, sign == Sign::Signed) {
        (1, true) => Some("int8_t"),
        (2, true) => Some("int16_t"),
        (4, true) => Some("int32_t"),
        (8, true) => Some("int64_t"),
        (1, false) => Some("uint8_t"),
        (2, false) => Some("uint16_t"),
        (4, false) => Some("uint32_t"),
        (8, false) => Some("uint64_t"),
        _ => None,
    }
}

fn tag(kind: RecordKind) -> &'static str {
    match kind {
        RecordKind::Struct | RecordKind::Class => "struct",
        RecordKind::Union => "union",
    }
}

fn convention(convention: Convention) -> &'static str {
    use Convention::*;
    match convention {
        Unknown | Win64 => "",
        X86Cdecl => "__cdecl",
        X86Stdcall => "__stdcall",
        X86Fastcall => "__fastcall",
        X86Thiscall => "__thiscall",
        X86Vectorcall | X64Vectorcall => "__vectorcall",
        DelphiRegister => "/* delphi_register */",
        GccRegparm => "/* gcc_regparm */",
        SysvAmd64 => "/* sysv_amd64 */",
        Aapcs64 => "/* aapcs64 */",
        WindowsArm64 => "/* windows_arm64 */",
        AppleArm64 => "/* apple_arm64 */",
        GoAbiInternalAmd64 => "/* go_abi_internal_amd64 */",
        GoAbiInternalArm64 => "/* go_abi_internal_arm64 */",
        GoAbi0 => "/* go_abi0 */",
        Custom => "/* custom convention */",
    }
}

fn tag_id(ty: TypeRef) -> String {
    format!("type_{:04x}_{:08x}", ty.library.0, ty.id.0)
}

fn type_name(ty: TypeRef, name: Option<&str>) -> String {
    name.map_or_else(|| tag_id(ty), identifier)
}

fn identifier(name: &str) -> String {
    const KEYWORDS: &[&str] = &[
        "alignas",
        "alignof",
        "asm",
        "auto",
        "bool",
        "break",
        "case",
        "char",
        "class",
        "const",
        "constexpr",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "extern",
        "false",
        "float",
        "for",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "nullptr",
        "register",
        "restrict",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "static_assert",
        "struct",
        "switch",
        "thread_local",
        "true",
        "typedef",
        "typeof",
        "typeof_unqual",
        "union",
        "unsigned",
        "void",
        "volatile",
        "while",
    ];
    if crate::project::is_identifier(name, usize::MAX)
        && !matches!(name.as_bytes(), [b'_', b'_' | b'A'..=b'Z', ..])
        && !KEYWORDS.contains(&name)
    {
        return name.to_owned();
    }
    let hash = Sha256::digest(name.as_bytes());
    let mut result = String::from("type_");
    for byte in &hash[..8] {
        let _ = write!(result, "{byte:02x}");
    }
    result
}

fn join(specifier: &str, declarator: &str) -> String {
    if declarator.is_empty() {
        specifier.to_owned()
    } else {
        format!("{specifier} {declarator}")
    }
}

fn append(buffer: &mut String, extra: &str) -> Result<(), PrintError> {
    if extra.len() > MAX_OUTPUT_BYTES.saturating_sub(buffer.len()) {
        return Err(PrintError::Budget);
    }
    buffer.push_str(extra);
    Ok(())
}
