//! Corpus build drivers (suite plan T17 sections 4.2 and 4.3; ordinary-code
//! corpus WP4, design section 3).
//!
//! - [`msvc`] builds a `program@recipe` variant whose recipe is an MSVC x64
//!   recipe with separate `link_flags` (`msvc-od-ord`, `msvc-o2-ord`): one
//!   object per listed C source, one DLL per program, in a fixed directory
//!   name under `$ALETHEIA_CORPUS_DIR/<input digest>/`, and checks the result
//!   (machine, exports against the manifest, imports against the explicit
//!   C runtime allowlist, no TLS directory).
//! - [`pe`] is the bounded PE32+ reader those checks use. It is not
//!   aletheia-core's parser: the corpus stays independent of the engine it
//!   scores, so nothing here runs Aletheia analysis over a corpus binary.
//! - [`lock`] holds the per-variant lock entry (the source, tool, output, and
//!   build log hashes of T17 section 4.3) and the bounded input walk that
//!   feeds it.
//!
//! No function here executes a built binary.

pub mod lock;
pub mod msvc;
pub mod pe;

use std::io;
use std::path::PathBuf;

use thiserror::Error;

/// Why a build was refused or failed. Every variant names the class of
/// problem; [`BuildError::code`] gives a stable code for reports and tests.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum BuildError {
    #[error("variant {0} is not in the corpus")]
    UnknownVariant(String),
    #[error("recipe {recipe:?} is not supported by this driver: {reason}")]
    UnsupportedRecipe {
        recipe: String,
        reason: &'static str,
    },
    #[error("recipe {recipe:?}: flag {flag:?} refused: {reason}")]
    InvalidFlag {
        recipe: String,
        flag: String,
        reason: &'static str,
    },
    #[error("{path}: source refused: {reason}")]
    UnsupportedSource { path: String, reason: &'static str },
    #[error("two sources compile to the object {object:?}")]
    DuplicateObject { object: String },
    #[error("{path}: input refused: {reason}")]
    Input { path: String, reason: String },
    #[error("library {name:?} is not in the toolchain's library directories")]
    LibraryNotFound { name: String },
    #[error("MSVC toolchain: {0}")]
    Toolchain(String),
    #[error("{}: tool is missing", .0.display())]
    ToolMissing(PathBuf),
    #[error("{}: could not start: {source}", program.display())]
    ToolStart {
        program: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("build failed; log {}", log.display())]
    ToolFailed { log: PathBuf },
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("more than {limit} {what}")]
    TooMany { what: &'static str, limit: usize },
    #[error("{}: larger than {limit} bytes", path.display())]
    TooLarge { path: PathBuf, limit: u64 },
    #[error("{}: cache directory refused: {reason}", path.display())]
    CacheRoot { path: PathBuf, reason: &'static str },
    #[error("{}: {error}", path.display())]
    Image { path: PathBuf, error: pe::PeError },
    #[error("{}: {reason}", path.display())]
    WrongImage { path: PathBuf, reason: &'static str },
    #[error("exports differ from the manifest: missing {missing:?}, unexpected {unexpected:?}")]
    ExportMismatch {
        missing: Vec<String>,
        unexpected: Vec<String>,
    },
    #[error("import {dll}!{symbol} is not on the C runtime import allowlist")]
    ImportNotAllowed { dll: String, symbol: String },
}

impl BuildError {
    /// A stable code naming the variant, for diagnostics and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownVariant(_) => "unknown_variant",
            Self::UnsupportedRecipe { .. } => "unsupported_recipe",
            Self::InvalidFlag { .. } => "invalid_flag",
            Self::UnsupportedSource { .. } => "unsupported_source",
            Self::DuplicateObject { .. } => "duplicate_object",
            Self::Input { .. } => "input",
            Self::LibraryNotFound { .. } => "library_not_found",
            Self::Toolchain(_) => "toolchain",
            Self::ToolMissing(_) => "tool_missing",
            Self::ToolStart { .. } => "tool_start",
            Self::ToolFailed { .. } => "tool_failed",
            Self::Io { .. } => "io",
            Self::TooMany { .. } => "too_many",
            Self::TooLarge { .. } => "too_large",
            Self::CacheRoot { .. } => "cache_root",
            Self::Image { .. } => "image",
            Self::WrongImage { .. } => "wrong_image",
            Self::ExportMismatch { .. } => "export_mismatch",
            Self::ImportNotAllowed { .. } => "import_not_allowed",
        }
    }
}

/// Lowercase hex of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
        text.push(char::from_digit(u32::from(byte & 0xf), 16).unwrap_or('0'));
    }
    text
}

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}
