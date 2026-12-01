//! Present fixed image addresses as string evidence in C call arguments.

use super::{LiteralLink, image::Image};
use crate::decompile::ast::StringEncoding;
use crate::decompile::present::{c_string_literal, comment_text};

const MAX_UNITS: usize = 128;

pub(super) fn encoding(ty: &str) -> Option<StringEncoding> {
    match ty {
        "PSTR" | "PCSTR" => Some(StringEncoding::Ascii),
        "PWSTR" | "PCWSTR" => Some(StringEncoding::Utf16Le),
        _ => None,
    }
}

impl Image<'_> {
    pub(super) fn literal(self, va: u64, encoding: StringEncoding) -> Option<LiteralLink> {
        let bytes = self.read_only_bytes(va)?;
        let text = match encoding {
            StringEncoding::Ascii => {
                let bytes = &bytes[..bytes.len().min(MAX_UNITS)];
                let end = bytes.iter().position(|&byte| byte == 0)?;
                std::str::from_utf8(&bytes[..end]).ok()?.to_owned()
            }
            StringEncoding::Utf16Le => {
                let mut words = Vec::new();
                let mut units = bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .take(MAX_UNITS)
                    .copied()
                    .map(u16::from_le_bytes);
                loop {
                    let word = units.next()?;
                    if word == 0 {
                        break;
                    }
                    words.push(word);
                }
                String::from_utf16(&words).ok()?
            }
            StringEncoding::Utf8 => return None,
        };
        if text.chars().any(|ch| {
            encoding == StringEncoding::Ascii && !ch.is_ascii()
                || ch.is_control() && !matches!(ch, '\n' | '\r' | '\t')
        }) {
            return None;
        }
        let literal = comment_text(&c_string_literal(&text, encoding));
        Some(LiteralLink {
            va,
            comment: format!("/* {literal} @ {va:#x} */"),
        })
    }
}
