//! Text and constant presentation for C-flavored pseudocode.

use super::ast::{Presentation, StringEncoding as Encoding};
use crate::ir::Width;
use crate::project::is_identifier;
use std::fmt::Write;

/// Render the supplied UTF-8 bytes or UTF-16 code units as a C string literal.
/// Non-ASCII text uses numeric escapes so the source encoding cannot change it.
pub(crate) fn c_string_literal(text: &str, encoding: Encoding) -> String {
    match encoding {
        Encoding::Ascii | Encoding::Utf8 => literal(text.bytes().map(u16::from), "", 2),
        Encoding::Utf16Le => literal(text.encode_utf16(), "u", 4),
    }
}

fn literal(units: impl Iterator<Item = u16>, prefix: &str, hex_width: usize) -> String {
    let mut output = String::from(prefix);
    output.push('"');
    let mut after_hex_escape = false;
    for unit in units {
        let ascii = u8::try_from(unit).ok().filter(u8::is_ascii);
        if let Some(escaped) = ascii.and_then(|byte| escaped_ascii(byte, b'"')) {
            output.push_str(escaped);
            after_hex_escape = false;
        } else if let Some(byte) = ascii.filter(|byte| byte.is_ascii_graphic() || *byte == b' ') {
            if after_hex_escape && byte.is_ascii_hexdigit() {
                // A C hex escape consumes subsequent hex digits in the same token.
                output.push_str("\" ");
                output.push_str(prefix);
                output.push('"');
            }
            output.push(char::from(byte));
            after_hex_escape = false;
        } else {
            let _ = write!(output, "\\x{unit:0hex_width$x}");
            after_hex_escape = true;
        }
    }
    output.push('"');
    output
}

fn escaped_ascii(byte: u8, quote: u8) -> Option<&'static str> {
    Some(match byte {
        b'\n' => r"\n",
        b'\r' => r"\r",
        b'\t' => r"\t",
        b'\\' => r"\\",
        b'?' => r"\?",
        b'"' if quote == b'"' => r#"\""#,
        b'\'' if quote == b'\'' => r"\'",
        _ => return None,
    })
}

/// Render a single line of ASCII comment content. Unicode escapes keep
/// formatting and invisible characters visible in the code view.
pub(crate) fn comment_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\n' => output.push_str(r"\n"),
            '\r' => output.push_str(r"\r"),
            '\t' => output.push_str(r"\t"),
            '*' if chars.peek() == Some(&'/') => output.push_str("* "),
            '/' if chars.peek() == Some(&'*') => output.push_str("/ "),
            '?' if output.ends_with('?')
                && matches!(
                    chars.peek(),
                    Some('=' | '/' | '\'' | '(' | ')' | '!' | '<' | '>' | '-')
                ) =>
            {
                output.push_str(" ?");
            }
            ' '..='~' => output.push(ch),
            '\0'..='\u{7f}' => {
                let _ = write!(output, "\\x{:02x}", u32::from(ch));
            }
            '\u{80}'..='\u{ffff}' => {
                let _ = write!(output, "\\u{:04x}", u32::from(ch));
            }
            _ => {
                let _ = write!(output, "\\U{:08x}", u32::from(ch));
            }
        }
    }
    let without_trailing_space = output.trim_end_matches(' ');
    if let Some(before_slash) = without_trailing_space.strip_suffix('\\') {
        let end = before_slash.len();
        output.replace_range(end..end + 1, r"\x5c");
    }
    output
}

/// Sanitize one name. Callers resolve collisions between names in their scope.
pub(crate) fn identifier(text: &str) -> String {
    let mut name = if is_identifier(text, usize::MAX) {
        text.to_owned()
    } else {
        let mut name = String::new();
        if text.is_empty() || text.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            name.push('_');
        }
        name.extend(
            text.chars()
                .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' }),
        );
        name
    };
    if c_keyword(&name) {
        name.push('_');
    }
    name
}

fn c_keyword(name: &str) -> bool {
    matches!(
        name,
        "_Alignas"
            | "_Alignof"
            | "_Atomic"
            | "_BitInt"
            | "_Bool"
            | "_Complex"
            | "_Decimal32"
            | "_Decimal64"
            | "_Decimal128"
            | "_Generic"
            | "_Imaginary"
            | "_Noreturn"
            | "_Static_assert"
            | "_Thread_local"
            | "alignas"
            | "alignof"
            | "asm"
            | "auto"
            | "bool"
            | "break"
            | "case"
            | "char"
            | "class"
            | "const"
            | "constexpr"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "nullptr"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "static_assert"
            | "struct"
            | "switch"
            | "thread_local"
            | "true"
            | "typedef"
            | "typeof"
            | "typeof_unqual"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
    ) || msvc_keyword(name)
}

fn msvc_keyword(name: &str) -> bool {
    // MSVC also recognizes the single-underscore spellings of these keywords.
    // https://learn.microsoft.com/en-us/cpp/c-language/c-keywords
    let classic = name
        .strip_prefix('_')
        .map(|stem| stem.strip_prefix('_').unwrap_or(stem));
    matches!(
        classic,
        Some(
            "asm"
                | "based"
                | "cdecl"
                | "declspec"
                | "except"
                | "finally"
                | "inline"
                | "int8"
                | "int16"
                | "int32"
                | "int64"
                | "leave"
                | "stdcall"
                | "try"
        )
    ) || matches!(
        name,
        "__fastcall"
            | "__forceinline"
            | "__pragma"
            | "__ptr32"
            | "__ptr64"
            | "__restrict"
            | "__thiscall"
            | "__typeof__"
            | "__typeof_unqual__"
            | "__unaligned"
            | "__vectorcall"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConstantContext<'a> {
    Scalar,
    Mask,
    Address,
    Count,
    Signed,
    ByteComparison,
    Named(&'a str),
}

impl Presentation {
    pub(crate) fn default_for(bits: u64, width: Width, context: ConstantContext<'_>) -> Self {
        let bits = bits & width.mask();
        match context {
            ConstantContext::Named(text) => Self::Named {
                text: identifier(text),
            },
            ConstantContext::Mask | ConstantContext::Address => Self::Hex,
            ConstantContext::Signed => Self::SignedDecimal,
            ConstantContext::Count => Self::UnsignedDecimal,
            ConstantContext::ByteComparison if character_byte(bits).is_some() => Self::Character,
            ConstantContext::ByteComparison => Self::Hex,
            ConstantContext::Scalar if bits <= 32 => Self::UnsignedDecimal,
            ConstantContext::Scalar => Self::Hex,
        }
    }
}

pub(crate) fn constant_text(bits: u64, width: Width, presentation: &Presentation) -> String {
    let bits = bits & width.mask();
    match presentation {
        Presentation::Hex => format!("{bits:#x}"),
        Presentation::SignedDecimal => {
            let shift = 64 - width.bits();
            (((bits << shift) as i64) >> shift).to_string()
        }
        Presentation::UnsignedDecimal => bits.to_string(),
        Presentation::Named { text } => identifier(text),
        Presentation::Character => {
            let Some(byte) = character_byte(bits) else {
                return format!("{bits:#x}");
            };
            match byte {
                0 => r"'\0'".to_owned(),
                _ => match escaped_ascii(byte, b'\'') {
                    Some(escaped) => format!("'{escaped}'"),
                    None => format!("'{}'", char::from(byte)),
                },
            }
        }
    }
}

fn character_byte(bits: u64) -> Option<u8> {
    let byte = u8::try_from(bits).ok()?;
    matches!(byte, 0 | b'\t' | b'\n' | b'\r' | b' '..=b'~').then_some(byte)
}

#[cfg(test)]
mod tests;
