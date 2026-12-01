//! API resolution (suite plan T02): which API each call site reaches, with
//! the evidence behind the name.
//!
//! Submodules land one package at a time. [`hash`] holds the export-name hash
//! specs, the lazily built name index, and the clustered immediate matcher
//! (T02-P3). The resolution model (`ResolutionSet`, T02-M1), import thunks,
//! the system corpus (T02-P4), and the other techniques in T02 §4.2 follow.
//! Nothing here executes the sample, loads a DLL, or opens a network
//! connection.

pub mod corpus;
pub mod hash;
