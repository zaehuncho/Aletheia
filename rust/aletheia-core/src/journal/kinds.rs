//! The compile-time table of extension kinds and the caps every kind obeys.
//!
//! Tracks add a kind by appending a [`KindSpec`] to [`KNOWN`]; there is no
//! runtime registration. Each entry names its owner track and carries a value
//! validator, a per-value byte cap, a total byte cap over every stored value of
//! the kind, and a view cap on materialized entries. A [`Family`] adds one
//! shared total over every kind whose name starts with its prefix (for
//! example 4 MiB over all `type.*` values).
//!
//! A kind this build does not list is kept *opaque*: its raw JSON round-trips
//! unchanged under [`OPAQUE_VALUE_CAP`] per value and [`OPAQUE_TOTAL_CAP`] over
//! all opaque values, and is counted in the merge report.
//!
//! Byte sizes are canonical value bytes (`journal::op_bytes` form of the value
//! alone).

use super::Target;
use crate::decompile::ast::edits::{
    CONSTANT_FORMAT_KIND, CONSTANT_FORMAT_VALUE_CAP, INSTRUCTION_COMMENT_KIND, VARIABLE_NAME_KIND,
    VARIABLE_NAME_VALUE_CAP, VARIABLE_TYPE_KIND, VARIABLE_TYPE_VALUE_CAP, validate_constant_format,
    validate_instruction_comment, validate_variable_name, validate_variable_type,
};

/// Default per-value cap for a kind, and the cap on every built-in value.
pub const DEFAULT_VALUE_CAP: usize = 4 * 1024;
/// Largest per-value cap any kind may declare.
pub const MAX_VALUE_CAP: usize = 64 * 1024;
/// Per-value cap for a kind this build does not know.
pub const OPAQUE_VALUE_CAP: usize = 64 * 1024;
/// Total cap over all values of kinds this build does not know.
pub const OPAQUE_TOTAL_CAP: usize = 1024 * 1024;
/// Longest extension kind name.
pub const MAX_KIND_BYTES: usize = 64;

/// View caps for the built-in keys. Until the broker holds the journal they
/// equal the schema-1 project caps.
pub const VIEW_CAP_FUNCTION_NAMES: usize = 4096;
pub const VIEW_CAP_FUNCTION_COMMENTS: usize = 256;
pub const VIEW_CAP_FUNCTION_SIGNATURES: usize = 256;
pub const VIEW_CAP_BOOKMARKS: usize = 128;

/// A value validator: returns a short typed reason on refusal.
pub type Validator = fn(&Target, &serde_json::Value) -> Result<(), &'static str>;

/// A shared total over every kind whose name starts with `prefix`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Family {
    pub prefix: &'static str,
    pub total_cap: usize,
}

/// One extension kind.
#[derive(Clone, Copy)]
pub struct KindSpec {
    pub kind: &'static str,
    /// Owning track, such as `"T06"`.
    pub owner: &'static str,
    pub value_cap: usize,
    pub total_cap: usize,
    pub view_cap: usize,
    pub family: Option<Family>,
    pub validate: Validator,
}

impl std::fmt::Debug for KindSpec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KindSpec")
            .field("kind", &self.kind)
            .field("owner", &self.owner)
            .field("value_cap", &self.value_cap)
            .field("total_cap", &self.total_cap)
            .field("view_cap", &self.view_cap)
            .field("family", &self.family)
            .finish_non_exhaustive()
    }
}

/// The kinds this build validates. Tracks append their entries here.
pub static KNOWN: &[KindSpec] = &[
    KindSpec {
        kind: VARIABLE_NAME_KIND,
        owner: "T04",
        value_cap: VARIABLE_NAME_VALUE_CAP,
        total_cap: super::MAX_JOURNAL_BYTES,
        view_cap: super::MAX_OPS,
        family: None,
        validate: validate_variable_name,
    },
    KindSpec {
        kind: INSTRUCTION_COMMENT_KIND,
        owner: "T04",
        value_cap: DEFAULT_VALUE_CAP,
        total_cap: super::MAX_JOURNAL_BYTES,
        view_cap: super::MAX_OPS,
        family: None,
        validate: validate_instruction_comment,
    },
    KindSpec {
        kind: VARIABLE_TYPE_KIND,
        owner: "T04",
        value_cap: VARIABLE_TYPE_VALUE_CAP,
        total_cap: super::MAX_JOURNAL_BYTES,
        view_cap: super::MAX_OPS,
        family: None,
        validate: validate_variable_type,
    },
    KindSpec {
        kind: CONSTANT_FORMAT_KIND,
        owner: "T04",
        value_cap: CONSTANT_FORMAT_VALUE_CAP,
        total_cap: super::MAX_JOURNAL_BYTES,
        view_cap: super::MAX_OPS,
        family: None,
        validate: validate_constant_format,
    },
];

/// Find a kind in a table.
pub fn lookup<'a>(table: &'a [KindSpec], kind: &str) -> Option<&'a KindSpec> {
    table.iter().find(|spec| spec.kind == kind)
}

/// A kind name is 1 to 64 bytes of dot-separated, non-empty segments of
/// lowercase ASCII letters, digits, and `_`, starting with a letter.
pub fn valid_kind_name(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_KIND_BYTES
        && bytes[0].is_ascii_lowercase()
        && kind.split('.').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        })
}

/// Check a table's own consistency: valid unique names, per-value caps within
/// [`MAX_VALUE_CAP`], totals at least one value, and one total per family
/// prefix that covers the kind's name.
pub fn check_table(table: &[KindSpec]) -> Result<(), &'static str> {
    for (index, spec) in table.iter().enumerate() {
        if !valid_kind_name(spec.kind) {
            return Err("a kind name is not valid");
        }
        if table[..index].iter().any(|other| other.kind == spec.kind) {
            return Err("a kind is listed twice");
        }
        if spec.value_cap == 0 || spec.value_cap > MAX_VALUE_CAP {
            return Err("a per-value cap must be between 1 byte and 64 KiB");
        }
        if spec.total_cap < spec.value_cap || spec.view_cap == 0 {
            return Err("a total cap must hold one value and a view cap must be positive");
        }
        if let Some(family) = spec.family {
            if family.prefix.is_empty() || !spec.kind.starts_with(family.prefix) {
                return Err("a family prefix must start the kind name");
            }
            if table[..index].iter().any(|other| {
                other
                    .family
                    .is_some_and(|f| f.prefix == family.prefix && f.total_cap != family.total_cap)
            }) {
                return Err("one family prefix has two totals");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_table_is_consistent() {
        assert_eq!(check_table(KNOWN), Ok(()));
    }

    #[test]
    fn kind_names_follow_the_grammar() {
        for good in [
            "label",
            "type.def",
            "program.unit",
            "str.mark",
            "abi.no_return2",
        ] {
            assert!(valid_kind_name(good), "{good}");
        }
        let long = "a".repeat(65);
        for bad in [
            "",
            "Type.def",
            "type..def",
            ".type",
            "type.",
            "1type",
            "type-def",
            "type def",
            long.as_str(),
        ] {
            assert!(!valid_kind_name(bad), "{bad}");
        }
    }

    fn any(_: &Target, _: &serde_json::Value) -> Result<(), &'static str> {
        Ok(())
    }

    fn spec(kind: &'static str, value_cap: usize, family: Option<Family>) -> KindSpec {
        KindSpec {
            kind,
            owner: "T11",
            value_cap,
            total_cap: value_cap * 4,
            view_cap: 4,
            family,
            validate: any,
        }
    }

    #[test]
    fn inconsistent_tables_are_refused() {
        let family = |total_cap| {
            Some(Family {
                prefix: "type.",
                total_cap,
            })
        };
        assert!(check_table(&[spec("a.b", 16, None), spec("a.b", 16, None)]).is_err());
        assert!(check_table(&[spec("a.b", MAX_VALUE_CAP + 1, None)]).is_err());
        assert!(check_table(&[spec("a.b", 0, None)]).is_err());
        assert!(check_table(&[spec("abi.x", 16, family(64))]).is_err());
        assert!(
            check_table(&[
                spec("type.a", 16, family(64)),
                spec("type.b", 16, family(65))
            ])
            .is_err()
        );
        assert!(
            check_table(&[
                spec("type.a", 16, family(64)),
                spec("type.b", 16, family(64))
            ])
            .is_ok()
        );
        let mut small_total = spec("a.b", 16, None);
        small_total.total_cap = 15;
        assert!(check_table(&[small_total]).is_err());
    }
}
