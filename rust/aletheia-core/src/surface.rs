//! Attack-surface inventory for Windows user-mode PEs, kernel drivers, and
//! UEFI modules (suite plan track T20, report `aletheia-surface` v1).
//!
//! Each package of the track adds one `pub mod` line here. The inventory
//! reads existing `pub` and `pub(crate)` items of the PE, IR, and analysis
//! layers and edits none of them. Every item it reports carries one claim
//! label and the bytes or instructions behind it; no result says
//! "unreachable", "safe", or "vulnerable".

pub mod arg_stores;
pub mod exports;
pub mod kernel;
pub mod report;
pub mod rpc;
pub mod target;
