//! Ground-truth corpus for Aletheia (suite plan T17).
//!
//! The corpus is a set of known-source programs (`test-corpus/programs/<id>/
//! program.json`) and the recipes that build them (`test-corpus/recipes/
//! <id>.json`). Each `program@recipe` pair is a [`manifest::Variant`]. Each
//! built variant will carry machine-readable ground truth
//! ([`truth::Truth`], format `aletheia.truth` v1) that per-track scorers
//! compare with the engine's output.
//!
//! This is the T17-P2 skeleton: the manifest and truth types, their readers,
//! and the checks every authored input passes:
//!
//! - every file is read through a size limit before it is parsed;
//! - the `format` and `version` fields are checked before anything else;
//! - unknown fields are rejected (`deny_unknown_fields`), and each class of
//!   invalid manifest maps to its own [`manifest::ManifestError`] variant;
//! - every path a manifest names is repository-relative, contains no `..`,
//!   absolute, or malformed component, passes through no link or reparse
//!   point, exists, and canonicalizes inside the repository root;
//! - program licences are SPDX identifiers on an MIT-compatible allowlist.
//!
//! Corpus WP3 adds [`inputs`], the reader for oracle input plans (format
//! `aletheia.inputs` v1), and additive manifest fields for the
//! ordinary-code corpus (`Export.source`, `Export.family`, pointer,
//! callback, and record value kinds, and `Recipe.link_flags`).
//!
//! Corpus WP4 adds [`build`]: the MSVC x64 driver for the ordinary-code
//! recipes (`msvc-od-ord`, `msvc-o2-ord`), its bounded PE reader, and lock
//! entries.
//!
//! Corpus WP5 adds [`identity`], the MAP-plus-PDB identity truth extractor
//! (with its bounded PDB and `/MAP` readers), and [`freeze`], the proposed
//! freeze record `test-corpus/frozen/ordinary-v1.json` and its source check.
//!
//! General truth extraction, scorers, oracles, and the `aletheia-corpus` binary
//! arrive in later milestones (T17-M2 onward). The JSON Schemas for external
//! consumers are in `test-corpus/schemas/`.

pub mod build;
pub mod freeze;
pub mod identity;
pub mod inputs;
pub mod manifest;
pub mod oracle;
pub mod score;
pub mod truth;

mod envelope;
mod license;
mod paths;

pub use license::{ALLOWED_LICENSES, license_allowed};
