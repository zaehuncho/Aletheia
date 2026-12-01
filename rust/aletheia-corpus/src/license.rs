//! The SPDX licence allowlist for corpus programs (suite plan T17 sections
//! 4.3 and 8).
//!
//! Every corpus program declares the licence of its source as an SPDX
//! identifier, or as an `OR` expression of identifiers. The repository is
//! MIT-licensed, so only licences that are compatible with redistribution
//! under MIT are allowed. The check is deliberately conservative:
//!
//! - identifiers must be spelled exactly as on the SPDX licence list;
//! - an `OR` expression is allowed only when *every* alternative is on the
//!   allowlist, so a reviewer never has to decide which alternative applies;
//! - `AND`, `WITH`, parentheses, and `+` are refused, because none of the
//!   allowlisted licences needs them.

/// SPDX identifiers accepted for corpus program sources.
pub const ALLOWED_LICENSES: &[&str] = &[
    "0BSD",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "BSL-1.0",
    "CC0-1.0",
    "ISC",
    "MIT",
    "MIT-0",
    "Unlicense",
    "Zlib",
];

/// Longest licence expression accepted.
const MAX_EXPRESSION: usize = 128;
/// Most alternatives in one `OR` expression.
const MAX_ALTERNATIVES: usize = 4;

/// Whether `expression` is an allowlisted SPDX identifier, or an `OR`
/// expression whose alternatives are all allowlisted.
pub fn license_allowed(expression: &str) -> bool {
    if expression.is_empty() || expression.len() > MAX_EXPRESSION {
        return false;
    }
    let mut alternatives = 0usize;
    for alternative in expression.split(" OR ") {
        alternatives += 1;
        if alternatives > MAX_ALTERNATIVES || !ALLOWED_LICENSES.contains(&alternative) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_identifiers() {
        assert!(license_allowed("MIT"));
        assert!(license_allowed("Apache-2.0"));
        assert!(license_allowed("BSD-3-Clause"));
        assert!(!license_allowed("mit"));
        assert!(!license_allowed("GPL-3.0-only"));
        assert!(!license_allowed("LGPL-2.1-or-later"));
        assert!(!license_allowed(""));
        assert!(!license_allowed(" MIT"));
        assert!(!license_allowed("MIT "));
    }

    #[test]
    fn expressions() {
        assert!(license_allowed("MIT OR Apache-2.0"));
        assert!(license_allowed("Apache-2.0 OR MIT"));
        assert!(!license_allowed("MIT OR GPL-2.0-only"));
        assert!(!license_allowed("MIT AND Apache-2.0"));
        assert!(!license_allowed("(MIT OR Apache-2.0)"));
        assert!(!license_allowed("Apache-2.0 WITH LLVM-exception"));
        assert!(!license_allowed("MIT OR"));
        assert!(!license_allowed("MIT  OR Apache-2.0"));
        assert!(!license_allowed("MIT OR MIT OR MIT OR MIT OR MIT"));
        assert!(!license_allowed(&"MIT OR ".repeat(40)));
    }
}
