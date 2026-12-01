//! Bounded presentation of compiler-decorated names from static artifacts.

use demangler::cpp::{parse_msvc, print_msvc};
use serde::{Deserialize, Serialize};
use std::fmt::{self, Write};

const MAX_NAME_BYTES: usize = 512;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scheme {
    Msvc,
    RustV0,
    RustLegacy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemangledName {
    pub scheme: Scheme,
    pub display: String,
}

pub(crate) fn demangle(name: &str) -> Option<DemangledName> {
    if name.len() > MAX_NAME_BYTES || name.bytes().any(|byte| !byte.is_ascii_graphic()) {
        return None;
    }
    let mut output = BoundedName::default();
    let scheme = if name.starts_with('?') || name.starts_with(".?A") {
        let ast = parse_msvc(name).ok()?;
        print_msvc(&ast, &mut output).ok()?;
        Scheme::Msvc
    } else {
        let scheme = if ["_R", "R", "__R"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
        {
            Scheme::RustV0
        } else if ["_ZN", "ZN", "__ZN"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
            && has_legacy_hash(name)
        {
            Scheme::RustLegacy
        } else {
            return None;
        };
        let decoded = rustc_demangle::try_demangle(name).ok()?;
        write!(output, "{decoded:#}").ok()?;
        scheme
    };
    let display = output.0;
    if display == name
        || display.is_empty()
        || display.chars().any(char::is_control)
        || [
            "{invalid syntax}",
            "{recursion limit reached}",
            "{size limit reached}",
        ]
        .iter()
        .any(|marker| display.contains(marker))
    {
        return None;
    }
    Some(DemangledName { scheme, display })
}

// The legacy grammar overlaps Itanium C++. Compiler-generated Rust legacy
// names end in a length-prefixed, 16-digit Rust hash.
fn has_legacy_hash(name: &str) -> bool {
    name.match_indices("17h").any(|(start, _)| {
        name.as_bytes()
            .get(start + 3..start + 20)
            .is_some_and(|tail| {
                tail[..16].iter().all(u8::is_ascii_hexdigit)
                    && tail[16] == b'E'
                    && matches!(name.as_bytes().get(start + 20), None | Some(b'.'))
            })
    })
}

#[derive(Default)]
struct BoundedName(String);

impl Write for BoundedName {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if text.len() > MAX_NAME_BYTES - self.0.len() {
            return Err(fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demangles_msvc_and_both_rust_schemes() {
        let msvc = demangle("?calculate@Model@@QEAAHH@Z").unwrap();
        assert_eq!(msvc.scheme, Scheme::Msvc);
        assert!(msvc.display.contains("Model::calculate(int)"));
        assert_eq!(
            demangle("_RNvC3foo3bar"),
            Some(DemangledName {
                scheme: Scheme::RustV0,
                display: "foo::bar".into(),
            })
        );
        assert_eq!(
            demangle("_ZN3foo3bar17he07938a7bf037f05E"),
            Some(DemangledName {
                scheme: Scheme::RustLegacy,
                display: "foo::bar".into(),
            })
        );
    }

    #[test]
    fn leaves_plain_ambiguous_malformed_and_oversized_names_raw() {
        for name in ["CreateFileW", "_ZN3foo3barE", "_RNvC", "?", "?a\n@@YAXXZ"] {
            assert_eq!(demangle(name), None, "{name}");
        }
        assert_eq!(
            demangle(&format!("?{}@@YAXXZ", "a".repeat(MAX_NAME_BYTES))),
            None
        );
        let mut output = BoundedName::default();
        assert!(output.write_str(&"a".repeat(MAX_NAME_BYTES)).is_ok());
        assert!(output.write_str("more").is_err());
    }
}
