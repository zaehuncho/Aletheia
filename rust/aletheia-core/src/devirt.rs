//! General devirtualization (T12, `docs/suite-plan/12-devirtualization.md`).
//!
//! Recovers the structure of bytecode virtual machines: reusable VM
//! descriptions, a table-driven decoder for described ISAs, and in later
//! milestones VM location, role recovery, handler summaries, the virtual CFG,
//! lowering to the shared IR, and behavior comparison.
//!
//! [`crate::fixture_vm`] stays independent of this module. It is the oracle the
//! description-driven decoder and lifter are checked against.

pub mod bytecode;
pub mod compare;
pub mod description;
pub mod locate;
