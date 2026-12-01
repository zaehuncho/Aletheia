//! Shared symbolic layer (T09): hash-consed terms, canonical rewrites,
//! concrete evaluation, and the DAG interchange format.
//!
//! This is the one term type for every track (master plan C3). It is
//! ISA-neutral: per-IR adapters (T09-M1 and later) translate instructions into
//! [`term::TermPool`] terms, and verdicts, the solver runner, exploration, and
//! taint build on top.
//!
//! - [`term`]: the pool, sorts, operations, variables, and their identity.
//! - [`rewrite`]: canonical rewrites inside the smart constructors, and
//!   [`term::TermPool::simplify`].
//! - [`eval`]: the semantics table and a post-order evaluator.
//! - [`dag`]: DAG JSON and [`dag::canonical_hash`].
//!
//! Limits: terms are bounded by a node budget (default 200,000, hard cap
//! 2,000,000); all traversals are iterative; floating point is not modeled
//! here (adapters use uninterpreted functions). A pool holds about 138 bytes
//! per node at 200,000 nodes and 153 at 1M or 2M (measured with a counting
//! allocator; [`term::TermPool::memory_estimate`] reports the same figure), so
//! the hard cap is about 306 MB and the 1M desktop cap about 153 MB. DAG JSON
//! is bounded while it is parsed ([`dag::DagLimits`]), and rewriting a node
//! costs time linear in its operands.

pub mod dag;
pub mod eval;
pub mod rewrite;
pub mod solver;
pub mod term;

pub use dag::{CanonicalHash, Dag, DagError, DagLimits, ImportMode, canonical_hash};
pub use eval::{Assignment, Environment, EvalError, Program, SplitMix64, Value, evaluate};
pub use rewrite::{REWRITE_VERSION, RewriteBudget, RewriteRule, RuleSet, Simplified};
pub use term::{
    BudgetResource, HavocReason, Measure, Op, Sort, TermError, TermId, TermPool, UfId, VarId,
    VarOrigin,
};

/// Version of the `sym` report and DAG schema; part of every canonical hash.
pub const SCHEMA_VERSION: u32 = 1;

/// Hex text for values that may be wider than 64 bits (section 4.13).
mod hex128 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub(super) fn format(value: u128) -> String {
        format!("{value:#x}")
    }

    /// Parses `0x` followed by 1 to 32 hex digits.
    pub(super) fn parse(text: &str) -> Option<u128> {
        let digits = text.strip_prefix("0x")?;
        if digits.is_empty()
            || digits.len() > 32
            || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }
        u128::from_str_radix(digits, 16).ok()
    }

    pub(super) fn serialize<S: Serializer>(value: &u128, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format(*value))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<u128, D::Error> {
        let text = String::deserialize(deserializer)?;
        parse(&text)
            .ok_or_else(|| serde::de::Error::custom("expected 0x followed by 1 to 32 hex digits"))
    }

    #[cfg(test)]
    mod tests {
        #[test]
        fn hex_text_is_strict() {
            assert_eq!(super::parse("0x0"), Some(0));
            assert_eq!(super::parse(&super::format(u128::MAX)), Some(u128::MAX));
            for bad in ["", "0x", "ff", "0xg", "0x+1", " 0x1", "0x1 "] {
                assert_eq!(super::parse(bad), None, "{bad:?}");
            }
            assert_eq!(super::parse(&format!("0x1{}", "0".repeat(32))), None);
        }
    }
}
