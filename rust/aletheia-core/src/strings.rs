//! String recovery (suite plan T18): one `aletheia.strings` report over every
//! form a program stores or builds text in.
//!
//! Submodules land one package at a time. [`model`] holds the v1 report
//! types, [`encoding`] the strict code point decoders and the script table,
//! and [`scan`] the bounded region scanner. Image placement and references
//! (`strings::run`), prefixed and slice forms, resources, transforms, and
//! decoders follow in later packages. Nothing here executes or modifies the
//! sample. This module is unrelated to `ir::strings` (stack strings on IR v1)
//! and `triage::strings` (the `--pe-triage` scanner), which keep their shapes.
//! [`engine`] is the stage-1 engine facade over [`image::place`] (`EngineSection`).

pub mod encoding;
pub mod engine;
pub mod format;
pub mod image;
pub mod model;
pub mod scan;
pub mod search;
pub mod transform;

pub use engine::{Request, analyze, unsupported_input};
pub use model::{Encoding, Report, SCHEMA, SCHEMA_VERSION, StringId, StringItem};
