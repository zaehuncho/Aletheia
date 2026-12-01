//! Corpus manifests: programs, recipes, and the variants they make (suite
//! plan T17 sections 4.2, 4.3, 4.4, and 4.6).
//!
//! Layout under the repository root:
//!
//! ```text
//! test-corpus/programs/<id>/program.json   format "aletheia.program", version 1
//! test-corpus/recipes/<id>.json            format "aletheia.recipe",  version 1
//! ```
//!
//! A program names its sources by repository-relative path, so existing
//! fixtures such as `rust/aletheia-core/tests/fixtures/ir_switch.c` are
//! referenced in place rather than copied. Each recipe id a program lists
//! makes one [`Variant`], identified as `program@recipe` ([`VariantId`]).
//!
//! Manifests are authored inputs, so every type here rejects unknown fields
//! and [`Corpus::load`] stops at the first invalid manifest with a
//! [`ManifestError`] whose variant names the class of problem. Reading is
//! bounded: one manifest is at most [`MAX_MANIFEST_BYTES`], and the
//! directory scans and per-manifest lists have the explicit limits below.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::envelope::{self, EnvelopeError};
use crate::license::license_allowed;
use crate::paths::{self, PathProblem};

/// `format` of a program manifest.
pub const PROGRAM_FORMAT: &str = "aletheia.program";
/// `format` of a recipe.
pub const RECIPE_FORMAT: &str = "aletheia.recipe";
/// The only manifest and recipe version this reader accepts.
pub const MANIFEST_VERSION: u32 = 1;

/// Largest program manifest or recipe file, in bytes.
pub const MAX_MANIFEST_BYTES: u64 = 1024 * 1024;
/// Most entries read from `test-corpus/programs` or `test-corpus/recipes`.
pub const MAX_DIRECTORY_ENTRIES: usize = 4096;
/// Most programs in one corpus.
pub const MAX_PROGRAMS: usize = 2048;
/// Most recipes in one corpus.
pub const MAX_RECIPES: usize = 512;
/// Most sources one program lists.
pub const MAX_SOURCES: usize = 256;
/// Most exports one program lists.
pub const MAX_EXPORTS: usize = 1024;
/// Most parameters in one export signature.
pub const MAX_PARAMS: usize = 16;
/// Most recipes one program lists.
pub const MAX_PROGRAM_RECIPES: usize = 64;
/// Most declared API calls, IOCs, or reach targets in one program.
pub const MAX_DECLARATIONS: usize = 4096;
/// Most flags or arguments in one recipe toolchain or transform.
pub const MAX_FLAGS: usize = 128;
/// Largest buffer an oracle export parameter may declare, in bytes.
pub const MAX_BUFFER_BYTES: u32 = 64 * 1024;
/// Largest by-value record ([`ValueKind::Record`]) an export may take or
/// return, in bytes.
pub const MAX_RECORD_BYTES: u32 = 4096;
/// Longest id (program, recipe, or export name), in bytes.
pub const MAX_ID_BYTES: usize = 64;
/// Longest free-text field (notes, flags, versions), in bytes.
pub const MAX_TEXT_BYTES: usize = 4096;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a corpus or one of its manifests was refused. `path` is the manifest
/// file (or directory) the problem was found in; `value` is the offending
/// manifest string.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ManifestError {
    #[error("{}: corpus root is unavailable: {source}", path.display())]
    RootUnavailable {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}: manifest not found", path.display())]
    MissingManifest { path: PathBuf },
    #[error("{}: cannot read: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{}: larger than the {limit}-byte manifest limit", path.display())]
    TooLarge { path: PathBuf, limit: u64 },
    #[error("{}: invalid JSON: {message}", path.display())]
    Syntax { path: PathBuf, message: String },
    #[error("{}: the top level is not a JSON object", path.display())]
    NotAnObject { path: PathBuf },
    #[error("{}: format is {}, expected {expected:?}", path.display(), found.as_deref().unwrap_or("missing"))]
    WrongFormat {
        path: PathBuf,
        expected: &'static str,
        found: Option<String>,
    },
    #[error("{}: version is {}, expected {expected}", path.display(), found.as_deref().unwrap_or("missing"))]
    WrongVersion {
        path: PathBuf,
        expected: u32,
        found: Option<String>,
    },
    #[error("{}: unknown field {field:?}", path.display())]
    UnknownField { path: PathBuf, field: String },
    #[error("{}: {message}", path.display())]
    Invalid { path: PathBuf, message: String },
    #[error("{}: invalid id {id:?} (1-64 of a-z, 0-9, '_', '-', starting with a letter or digit)", path.display())]
    InvalidId { path: PathBuf, id: String },
    #[error("{}: id {id:?} does not match its file or directory name {expected:?}", path.display())]
    IdMismatch {
        path: PathBuf,
        id: String,
        expected: String,
    },
    #[error("{}: duplicate {what} {id:?}", path.display())]
    DuplicateId {
        path: PathBuf,
        what: &'static str,
        id: String,
    },
    #[error("{}: path {value:?} is absolute; manifest paths are repository-relative", path.display())]
    AbsolutePath { path: PathBuf, value: String },
    #[error("{}: path {value:?} contains `..`", path.display())]
    PathEscape { path: PathBuf, value: String },
    #[error("{}: path {value:?} is malformed: {reason}", path.display())]
    MalformedPath {
        path: PathBuf,
        value: String,
        reason: &'static str,
    },
    #[error("{}: source {value:?} does not exist", path.display())]
    MissingSource { path: PathBuf, value: String },
    #[error("{}: path {value:?} is not a regular file", path.display())]
    NotAFile { path: PathBuf, value: String },
    #[error("{}: path {value:?} passes through a link or reparse point", path.display())]
    LinkRefused { path: PathBuf, value: String },
    #[error("{}: path {value:?} resolves outside the repository root", path.display())]
    OutsideRoot { path: PathBuf, value: String },
    #[error("{}: cannot check path {value:?}: {source}", path.display())]
    PathIo {
        path: PathBuf,
        value: String,
        #[source]
        source: io::Error,
    },
    #[error("{}: licence {license:?} is not an allowlisted SPDX expression", path.display())]
    LicenseNotAllowed { path: PathBuf, license: String },
    #[error("{}: program lists unknown recipe {recipe:?}", path.display())]
    UnknownRecipe { path: PathBuf, recipe: String },
    #[error("{}: export {export:?} has an unsupported signature: {reason}", path.display())]
    InvalidSignature {
        path: PathBuf,
        export: String,
        reason: &'static str,
    },
    #[error("{}: IOC {value:?} is not a reserved documentation name or address (.invalid, example.*, RFC 5737)", path.display())]
    InvalidIoc { path: PathBuf, value: String },
    #[error("{}: API {api:?} is not of the form dll!name", path.display())]
    InvalidApi { path: PathBuf, api: String },
    #[error("{}: {field}: {reason}", path.display())]
    InvalidValue {
        path: PathBuf,
        field: &'static str,
        reason: &'static str,
    },
    #[error("{}: more than {limit} {what}", path.display())]
    TooMany {
        path: PathBuf,
        what: &'static str,
        limit: usize,
    },
}

impl ManifestError {
    /// A stable code naming the variant, for diagnostics and tests.
    pub fn code(&self) -> &'static str {
        match self {
            Self::RootUnavailable { .. } => "root_unavailable",
            Self::MissingManifest { .. } => "missing_manifest",
            Self::Io { .. } => "io",
            Self::TooLarge { .. } => "too_large",
            Self::Syntax { .. } => "syntax",
            Self::NotAnObject { .. } => "not_an_object",
            Self::WrongFormat { .. } => "wrong_format",
            Self::WrongVersion { .. } => "wrong_version",
            Self::UnknownField { .. } => "unknown_field",
            Self::Invalid { .. } => "invalid",
            Self::InvalidId { .. } => "invalid_id",
            Self::IdMismatch { .. } => "id_mismatch",
            Self::DuplicateId { .. } => "duplicate_id",
            Self::AbsolutePath { .. } => "absolute_path",
            Self::PathEscape { .. } => "path_escape",
            Self::MalformedPath { .. } => "malformed_path",
            Self::MissingSource { .. } => "missing_source",
            Self::NotAFile { .. } => "not_a_file",
            Self::LinkRefused { .. } => "link_refused",
            Self::OutsideRoot { .. } => "outside_root",
            Self::PathIo { .. } => "path_io",
            Self::LicenseNotAllowed { .. } => "license_not_allowed",
            Self::UnknownRecipe { .. } => "unknown_recipe",
            Self::InvalidSignature { .. } => "invalid_signature",
            Self::InvalidIoc { .. } => "invalid_ioc",
            Self::InvalidApi { .. } => "invalid_api",
            Self::InvalidValue { .. } => "invalid_value",
            Self::TooMany { .. } => "too_many",
        }
    }

    fn from_envelope(path: &Path, expected: &'static str, error: EnvelopeError) -> Self {
        let path = path.to_path_buf();
        match error {
            EnvelopeError::Io(source) => Self::Io { path, source },
            EnvelopeError::TooLarge => Self::TooLarge {
                path,
                limit: MAX_MANIFEST_BYTES,
            },
            EnvelopeError::Syntax(message) => Self::Syntax { path, message },
            EnvelopeError::NotAnObject => Self::NotAnObject { path },
            EnvelopeError::WrongFormat(found) => Self::WrongFormat {
                path,
                expected,
                found,
            },
            EnvelopeError::WrongVersion(found) => Self::WrongVersion {
                path,
                expected: MANIFEST_VERSION,
                found,
            },
            EnvelopeError::UnknownField(field) => Self::UnknownField { path, field },
            EnvelopeError::Invalid(message) => Self::Invalid { path, message },
        }
    }

    fn from_path(path: &Path, value: &str, problem: PathProblem) -> Self {
        let path = path.to_path_buf();
        let value = value.to_owned();
        match problem {
            PathProblem::Absolute => Self::AbsolutePath { path, value },
            PathProblem::Escape => Self::PathEscape { path, value },
            PathProblem::Malformed(reason) => Self::MalformedPath {
                path,
                value,
                reason,
            },
            PathProblem::Missing => Self::MissingSource { path, value },
            PathProblem::NotAFile => Self::NotAFile { path, value },
            PathProblem::Link => Self::LinkRefused { path, value },
            PathProblem::OutsideRoot => Self::OutsideRoot { path, value },
            PathProblem::Io(source) => Self::PathIo {
                path,
                value,
                source,
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Shared enums
// ---------------------------------------------------------------------------

/// Where a recipe's output may run (section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Tier {
    /// Built in this run from known source by pinned tools, no third-party
    /// runtime stub.
    #[serde(rename = "A")]
    A,
    /// Transformed by a third-party tool that adds a runtime stub; never
    /// executed by default.
    #[serde(rename = "B")]
    B,
    /// Needs a tool that is only on an analyst machine; skipped as
    /// `LocalOnly` in CI or without `--local`.
    #[serde(rename = "local")]
    Local,
}

/// How a program's code may be exercised (section 4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    /// A Tier A `/NOENTRY` DLL whose exports `NativeFixtureOracle` calls.
    Oracle,
    /// A Tier A EXE; skipped as `ExeNotApproved` until owner decision S7.
    Native,
    /// Handled exactly like Tier B: run only with the warned host opt-in.
    OptIn,
    /// Static truth only.
    None,
}

/// Binary format a recipe produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetFormat {
    Pe,
    Elf,
    Macho,
    Wasm,
    Cil,
    Pyc,
    Script,
}

/// Target architecture of a recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X64,
    X86,
    Arm64,
    Armv7,
    Riscv64,
    None,
}

/// Format and architecture of a recipe's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub format: TargetFormat,
    pub arch: Arch,
}

/// Toolchain family that builds a recipe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ToolchainKind {
    #[serde(rename = "msvc")]
    Msvc,
    #[serde(rename = "clang-cl")]
    ClangCl,
    #[serde(rename = "ml64")]
    Ml64,
    #[serde(rename = "ml")]
    Ml,
    #[serde(rename = "clang")]
    Clang,
    #[serde(rename = "gcc")]
    Gcc,
    #[serde(rename = "go")]
    Go,
    #[serde(rename = "rustc")]
    Rustc,
    #[serde(rename = "dotnet")]
    Dotnet,
    #[serde(rename = "python")]
    Python,
    #[serde(rename = "midl")]
    Midl,
    #[serde(rename = "generator")]
    Generator,
    #[serde(rename = "external")]
    External,
}

/// Source language of a program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    C,
    Cpp,
    Masm,
    Gas,
    Rust,
    Go,
    Csharp,
    Python,
    Powershell,
    Javascript,
    Lua,
    Idl,
}

// ---------------------------------------------------------------------------
// Recipe
// ---------------------------------------------------------------------------

/// The compiler or assembler a recipe runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    pub kind: ToolchainKind,
    /// Lowest tool version the recipe was written for (free text; compared by
    /// the build driver, not by this reader).
    pub min_version: String,
    pub flags: Vec<String>,
}

/// A third-party binary transform applied after the build (Tier B and local
/// recipes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Transform {
    pub tool: String,
    pub version: String,
    pub args: Vec<String>,
    /// Lowercase hex SHA-256 of the tool binary; a mismatch at build time is
    /// `ToolMissing`, never a silent rebuild.
    pub sha256_of_tool: String,
}

/// `test-corpus/recipes/<id>.json` (section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Recipe {
    pub format: String,
    pub version: u32,
    pub id: String,
    pub tier: Tier,
    pub target: Target,
    pub toolchain: Toolchain,
    /// Linker arguments (and libraries), kept apart from the compiler flags
    /// in `toolchain.flags` so a build driver hands each list only to its
    /// own tool (corpus WP3; Codex's note on hunk H1). Absent in recipes
    /// written before WP3, which describe their link line in `notes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link_flags: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transform: Option<Transform>,
    pub deterministic: bool,
    pub produces_pdb: bool,
    /// Builds only under an explicit `build --fetch` (section 4.12).
    pub needs_network: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl Recipe {
    /// Parses and checks one recipe. `origin` names the file in errors.
    pub fn from_slice(bytes: &[u8], origin: &Path) -> Result<Self, ManifestError> {
        let recipe: Self = envelope::parse(
            bytes,
            MAX_MANIFEST_BYTES,
            RECIPE_FORMAT,
            MANIFEST_VERSION.into(),
        )
        .map_err(|error| ManifestError::from_envelope(origin, RECIPE_FORMAT, error))?;
        recipe.validate(origin)?;
        Ok(recipe)
    }

    fn validate(&self, origin: &Path) -> Result<(), ManifestError> {
        check_id(origin, &self.id)?;
        check_text(origin, "toolchain.min_version", &self.toolchain.min_version)?;
        check_list(origin, "toolchain flags", &self.toolchain.flags, MAX_FLAGS)?;
        if let Some(link_flags) = &self.link_flags {
            check_list(origin, "link flags", link_flags, MAX_FLAGS)?;
        }
        if let Some(transform) = &self.transform {
            check_text(origin, "transform.tool", &transform.tool)?;
            check_text(origin, "transform.version", &transform.version)?;
            check_list(origin, "transform args", &transform.args, MAX_FLAGS)?;
            if !envelope::is_sha256_hex(&transform.sha256_of_tool) {
                return Err(ManifestError::InvalidValue {
                    path: origin.to_path_buf(),
                    field: "transform.sha256_of_tool",
                    reason: "not a lowercase hex SHA-256",
                });
            }
        }
        check_notes(origin, self.notes.as_deref())
    }
}

// ---------------------------------------------------------------------------
// Program
// ---------------------------------------------------------------------------

/// A value an oracle can pass to or receive from an export (section 4.3:
/// integer, pointer to an initialized buffer, XMM scalar; corpus WP3 adds
/// pointers, callbacks, and by-value records).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ValueKind {
    /// No value; valid only as a return.
    Void,
    /// An integer of `bits` (8, 16, 32, or 64) in a general register or
    /// stack slot.
    Int { bits: u8, signed: bool },
    /// A pointer to a caller-initialized buffer of `bytes` bytes, which the
    /// oracle compares after the call. Valid only as a parameter.
    Buffer { bytes: u32 },
    /// A scalar in an XMM register.
    Xmm { scalar: XmmScalar },
    /// A data pointer. As a parameter, the input plan sets it to an offset
    /// in one of its blocks or to null (`aletheia.inputs`); as a return, the
    /// oracle classifies it as an arena offset, a module RVA, null, or
    /// other. Written `{"kind": "pointer"}`; a struct variant with no
    /// fields, so any other field is refused.
    Pointer {},
    /// A function pointer the input plan sets to a harness callback or to
    /// null. Valid only as a parameter. Written `{"kind": "callback"}`.
    Callback {},
    /// A by-value aggregate of `bytes` bytes (1 to [`MAX_RECORD_BYTES`]).
    /// Win64 passes one of 1, 2, 4, or 8 bytes in a register and any other
    /// size by reference to a caller copy, and returns the latter through a
    /// hidden pointer; the oracle harness applies that rule.
    Record { bytes: u32 },
}

/// Scalar type carried in an XMM register.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XmmScalar {
    F32,
    F64,
}

/// An export's calling shape, as far as the native oracle needs it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Signature {
    pub params: Vec<ValueKind>,
    pub returns: ValueKind,
}

/// Where an export's definition is in its source (corpus WP3). The truth
/// extractor checks the PDB line of the function against `line`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceLocation {
    /// Repository-relative path of the file holding the definition: a listed
    /// source, or an upstream file a wrapper translation unit includes.
    pub path: String,
    /// 1-based line of the definition.
    pub line: u32,
}

/// The family an export is reported under in the ordinary-code corpus
/// (corpus design section 2, rule 6). Each selected export carries exactly
/// one, authored with the selection and never derived from engine output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    String,
    Ctype,
    ChecksumHash,
    SortSearch,
    ParseStateMachine,
    DataStructure,
    IntegerArith,
    GapSwitch,
    GapLoops,
    GapRecursion,
    GapRecords,
    GapCalls,
    GapCrt,
    GapInteger,
}

/// One exported function of a program.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Export {
    pub name: String,
    pub signature: Signature,
    /// Whether the native oracle may call this export.
    pub oracle: bool,
    /// Declared definition site (corpus WP3); absent in older manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceLocation>,
    /// Reporting family (corpus WP3); absent in older manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub family: Option<Family>,
}

/// A declared API call site, resolved to an RVA by the truth extractor
/// through the line table (section 4.3 `api_calls[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiCall {
    pub function: String,
    pub source_line: u32,
    /// `dll!name`, for example `kernel32!GetTickCount`.
    pub api: String,
}

/// Kind of a declared indicator of compromise.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IocKind {
    Domain,
    Ipv4,
    Url,
    Email,
}

/// A declared IOC. Values must use `.invalid`, `example.*`, or RFC 5737
/// documentation addresses, so no corpus program names a real host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ioc {
    pub kind: IocKind,
    pub value: String,
}

/// A source line a reach query should find a satisfying input for (T09).
/// The truth extractor turns it into a block RVA (`truth.reach[]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReachTarget {
    pub function: String,
    pub source_line: u32,
}

/// `test-corpus/programs/<id>/program.json` (section 4.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub format: String,
    pub version: u32,
    pub id: String,
    /// SPDX expression on the allowlist ([`crate::ALLOWED_LICENSES`]).
    pub license: String,
    pub language: Language,
    /// Repository-relative source paths.
    pub sources: Vec<String>,
    pub execution: Execution,
    pub exports: Vec<Export>,
    #[serde(default)]
    pub api_calls: Vec<ApiCall>,
    /// Oracle input plan, relative to the program directory. Absent until
    /// T17-M4 defines `inputs.json`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inputs: Option<String>,
    #[serde(default)]
    pub iocs: Vec<Ioc>,
    #[serde(default)]
    pub reach_targets: Vec<ReachTarget>,
    /// Recipe ids this program is built with.
    pub recipes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl Program {
    /// Parses one program manifest and checks everything that does not need
    /// the file system: ids, licence, signatures, IOCs, APIs, list sizes, and
    /// path syntax. [`Program::check_files`] checks the paths themselves.
    pub fn from_slice(bytes: &[u8], origin: &Path) -> Result<Self, ManifestError> {
        let program: Self = envelope::parse(
            bytes,
            MAX_MANIFEST_BYTES,
            PROGRAM_FORMAT,
            MANIFEST_VERSION.into(),
        )
        .map_err(|error| ManifestError::from_envelope(origin, PROGRAM_FORMAT, error))?;
        program.validate(origin)?;
        Ok(program)
    }

    /// Checks that every source (and the inputs file, when named) is a
    /// regular file inside `root`, reached without links. `root` must be
    /// canonical, as [`Corpus::load`] makes it.
    pub fn check_files(&self, root: &Path, origin: &Path) -> Result<(), ManifestError> {
        for source in &self.sources {
            paths::resolve_file(root, source)
                .map_err(|problem| ManifestError::from_path(origin, source, problem))?;
        }
        if let Some(inputs) = &self.inputs {
            let relative = format!("test-corpus/programs/{}/{inputs}", self.id);
            paths::resolve_file(root, &relative)
                .map_err(|problem| ManifestError::from_path(origin, inputs, problem))?;
        }
        for export in &self.exports {
            if let Some(source) = &export.source {
                paths::resolve_file(root, &source.path)
                    .map_err(|problem| ManifestError::from_path(origin, &source.path, problem))?;
            }
        }
        Ok(())
    }

    fn validate(&self, origin: &Path) -> Result<(), ManifestError> {
        let path = || origin.to_path_buf();
        check_id(origin, &self.id)?;
        if !license_allowed(&self.license) {
            return Err(ManifestError::LicenseNotAllowed {
                path: path(),
                license: self.license.clone(),
            });
        }
        if self.sources.is_empty() {
            return Err(ManifestError::InvalidValue {
                path: path(),
                field: "sources",
                reason: "a program needs at least one source",
            });
        }
        check_count(origin, "sources", self.sources.len(), MAX_SOURCES)?;
        let mut seen = BTreeSet::new();
        for source in &self.sources {
            paths::check_syntax(source)
                .map_err(|problem| ManifestError::from_path(origin, source, problem))?;
            if !seen.insert(source.as_str()) {
                return Err(ManifestError::DuplicateId {
                    path: path(),
                    what: "source",
                    id: source.clone(),
                });
            }
        }
        if let Some(inputs) = &self.inputs {
            paths::check_syntax(inputs)
                .map_err(|problem| ManifestError::from_path(origin, inputs, problem))?;
        }
        check_count(origin, "exports", self.exports.len(), MAX_EXPORTS)?;
        let mut names = BTreeSet::new();
        for export in &self.exports {
            check_symbol(origin, "exports[].name", &export.name)?;
            if !names.insert(export.name.as_str()) {
                return Err(ManifestError::DuplicateId {
                    path: path(),
                    what: "export",
                    id: export.name.clone(),
                });
            }
            check_signature(origin, export)?;
            if let Some(source) = &export.source {
                paths::check_syntax(&source.path)
                    .map_err(|problem| ManifestError::from_path(origin, &source.path, problem))?;
                if source.line == 0 {
                    return Err(ManifestError::InvalidValue {
                        path: path(),
                        field: "exports[].source.line",
                        reason: "lines are 1-based",
                    });
                }
            }
        }
        check_count(origin, "api_calls", self.api_calls.len(), MAX_DECLARATIONS)?;
        for call in &self.api_calls {
            check_symbol(origin, "api_calls[].function", &call.function)?;
            if !api_well_formed(&call.api) {
                return Err(ManifestError::InvalidApi {
                    path: path(),
                    api: call.api.clone(),
                });
            }
        }
        check_count(origin, "iocs", self.iocs.len(), MAX_DECLARATIONS)?;
        for ioc in &self.iocs {
            if !ioc_reserved(ioc) {
                return Err(ManifestError::InvalidIoc {
                    path: path(),
                    value: ioc.value.clone(),
                });
            }
        }
        check_count(
            origin,
            "reach_targets",
            self.reach_targets.len(),
            MAX_DECLARATIONS,
        )?;
        for target in &self.reach_targets {
            check_symbol(origin, "reach_targets[].function", &target.function)?;
        }
        if self.recipes.is_empty() {
            return Err(ManifestError::InvalidValue {
                path: path(),
                field: "recipes",
                reason: "a program needs at least one recipe",
            });
        }
        check_count(origin, "recipes", self.recipes.len(), MAX_PROGRAM_RECIPES)?;
        let mut recipes = BTreeSet::new();
        for recipe in &self.recipes {
            check_id(origin, recipe)?;
            if !recipes.insert(recipe.as_str()) {
                return Err(ManifestError::DuplicateId {
                    path: path(),
                    what: "recipe",
                    id: recipe.clone(),
                });
            }
        }
        check_notes(origin, self.notes.as_deref())
    }
}

fn check_signature(origin: &Path, export: &Export) -> Result<(), ManifestError> {
    let invalid = |reason| ManifestError::InvalidSignature {
        path: origin.to_path_buf(),
        export: export.name.clone(),
        reason,
    };
    let params = &export.signature.params;
    if params.len() > MAX_PARAMS {
        return Err(invalid("more than 16 parameters"));
    }
    for param in params {
        match *param {
            ValueKind::Void => return Err(invalid("void is valid only as a return")),
            ValueKind::Int { bits, .. } if !matches!(bits, 8 | 16 | 32 | 64) => {
                return Err(invalid("integer width must be 8, 16, 32, or 64 bits"));
            }
            ValueKind::Buffer { bytes } if bytes == 0 || bytes > MAX_BUFFER_BYTES => {
                return Err(invalid("buffer size must be 1 to 65536 bytes"));
            }
            ValueKind::Record { bytes } if bytes == 0 || bytes > MAX_RECORD_BYTES => {
                return Err(invalid("record size must be 1 to 4096 bytes"));
            }
            _ => {}
        }
    }
    match export.signature.returns {
        ValueKind::Buffer { .. } => Err(invalid("a buffer is valid only as a parameter")),
        ValueKind::Callback {} => Err(invalid("a callback is valid only as a parameter")),
        ValueKind::Int { bits, .. } if !matches!(bits, 8 | 16 | 32 | 64) => {
            Err(invalid("integer width must be 8, 16, 32, or 64 bits"))
        }
        ValueKind::Record { bytes } if bytes == 0 || bytes > MAX_RECORD_BYTES => {
            Err(invalid("record size must be 1 to 4096 bytes"))
        }
        _ => Ok(()),
    }
}

// ---------------------------------------------------------------------------
// Field checks
// ---------------------------------------------------------------------------

/// Whether `id` is a corpus id: 1-64 bytes of `a-z`, `0-9`, `_`, `-`,
/// starting with a letter or digit. Ids name directories and files, so the
/// alphabet is kept to characters that are safe on every file system.
pub fn id_well_formed(id: &str) -> bool {
    let bytes = id.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_ID_BYTES
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|&byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
        })
}

fn check_id(origin: &Path, id: &str) -> Result<(), ManifestError> {
    if id_well_formed(id) {
        Ok(())
    } else {
        Err(ManifestError::InvalidId {
            path: origin.to_path_buf(),
            id: id.to_owned(),
        })
    }
}

/// C identifiers (export and function names).
fn check_symbol(origin: &Path, field: &'static str, name: &str) -> Result<(), ManifestError> {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && bytes.len() <= 256
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|&byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if ok {
        Ok(())
    } else {
        Err(ManifestError::InvalidValue {
            path: origin.to_path_buf(),
            field,
            reason: "not a C identifier of at most 256 bytes",
        })
    }
}

fn check_text(origin: &Path, field: &'static str, text: &str) -> Result<(), ManifestError> {
    if text.is_empty() || text.len() > MAX_TEXT_BYTES || text.chars().any(char::is_control) {
        return Err(ManifestError::InvalidValue {
            path: origin.to_path_buf(),
            field,
            reason: "must be 1 to 4096 bytes with no control characters",
        });
    }
    Ok(())
}

fn check_notes(origin: &Path, notes: Option<&str>) -> Result<(), ManifestError> {
    match notes {
        Some(text) if text.len() > MAX_TEXT_BYTES => Err(ManifestError::InvalidValue {
            path: origin.to_path_buf(),
            field: "notes",
            reason: "longer than 4096 bytes",
        }),
        _ => Ok(()),
    }
}

fn check_list(
    origin: &Path,
    what: &'static str,
    items: &[String],
    limit: usize,
) -> Result<(), ManifestError> {
    check_count(origin, what, items.len(), limit)?;
    for item in items {
        check_text(origin, what, item)?;
    }
    Ok(())
}

fn check_count(
    origin: &Path,
    what: &'static str,
    count: usize,
    limit: usize,
) -> Result<(), ManifestError> {
    if count > limit {
        return Err(ManifestError::TooMany {
            path: origin.to_path_buf(),
            what,
            limit,
        });
    }
    Ok(())
}

/// `dll!name` with a non-empty module (no path separators) and name.
fn api_well_formed(api: &str) -> bool {
    let Some((module, name)) = api.split_once('!') else {
        return false;
    };
    let module_ok = !module.is_empty()
        && module.len() <= 128
        && module
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
    let name_ok = !name.is_empty()
        && name.len() <= 256
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'@' | b'?' | b'$'));
    module_ok && name_ok
}

/// Whether an IOC uses only reserved documentation names (RFC 2606, RFC
/// 6761: `.invalid`, `.example`, and `example.com`, `.net`, `.org`) or
/// RFC 5737 TEST-NET addresses.
fn ioc_reserved(ioc: &Ioc) -> bool {
    let value = ioc.value.as_str();
    if value.is_empty() || value.len() > 2048 {
        return false;
    }
    match ioc.kind {
        IocKind::Domain => domain_reserved(value),
        IocKind::Ipv4 => ipv4_reserved(value),
        IocKind::Email => match value.rsplit_once('@') {
            Some((local, domain)) => !local.is_empty() && domain_reserved(domain),
            None => false,
        },
        IocKind::Url => {
            let Some((scheme, rest)) = value.split_once("://") else {
                return false;
            };
            if scheme.is_empty() || !scheme.bytes().all(|byte| byte.is_ascii_lowercase()) {
                return false;
            }
            let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
            let host_port = authority
                .rsplit_once('@')
                .map_or(authority, |(_, host)| host);
            let host = match host_port.rsplit_once(':') {
                Some((host, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => host,
                _ => host_port,
            };
            domain_reserved(host) || ipv4_reserved(host)
        }
    }
}

fn domain_reserved(domain: &str) -> bool {
    let domain = domain.strip_suffix('.').unwrap_or(domain);
    let well_formed = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        });
    if !well_formed {
        return false;
    }
    let under = |suffix: &str| domain == suffix || domain.ends_with(&format!(".{suffix}"));
    under("invalid")
        || under("example")
        || under("example.com")
        || under("example.net")
        || under("example.org")
}

fn ipv4_reserved(text: &str) -> bool {
    let Ok(address) = text.parse::<Ipv4Addr>() else {
        return false;
    };
    matches!(
        address.octets(),
        [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _]
    )
}

// ---------------------------------------------------------------------------
// Variants and the corpus
// ---------------------------------------------------------------------------

/// `program@recipe`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VariantId {
    program: String,
    recipe: String,
}

impl VariantId {
    /// Builds an id from a program id and a recipe id; `None` unless both are
    /// well-formed corpus ids.
    pub fn new(program: &str, recipe: &str) -> Option<Self> {
        (id_well_formed(program) && id_well_formed(recipe)).then(|| Self {
            program: program.to_owned(),
            recipe: recipe.to_owned(),
        })
    }

    /// Parses `program@recipe`.
    pub fn parse(text: &str) -> Option<Self> {
        let (program, recipe) = text.split_once('@')?;
        Self::new(program, recipe)
    }

    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn recipe(&self) -> &str {
        &self.recipe
    }
}

impl fmt::Display for VariantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.program, self.recipe)
    }
}

impl TryFrom<String> for VariantId {
    type Error = String;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text).ok_or_else(|| format!("invalid variant id {text:?}"))
    }
}

impl From<VariantId> for String {
    fn from(id: VariantId) -> Self {
        id.to_string()
    }
}

/// One program built by one recipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Variant {
    pub id: VariantId,
    pub tier: Tier,
    pub target: Target,
    pub execution: Execution,
    pub deterministic: bool,
    pub produces_pdb: bool,
    pub needs_network: bool,
}

/// Selects variants; every `Some` field must match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter {
    pub program: Option<String>,
    pub recipe: Option<String>,
    pub tier: Option<Tier>,
    pub format: Option<TargetFormat>,
    pub arch: Option<Arch>,
    pub execution: Option<Execution>,
}

impl Filter {
    pub fn matches(&self, variant: &Variant) -> bool {
        self.program
            .as_deref()
            .is_none_or(|program| program == variant.id.program())
            && self
                .recipe
                .as_deref()
                .is_none_or(|recipe| recipe == variant.id.recipe())
            && self.tier.is_none_or(|tier| tier == variant.tier)
            && self
                .format
                .is_none_or(|format| format == variant.target.format)
            && self.arch.is_none_or(|arch| arch == variant.target.arch)
            && self
                .execution
                .is_none_or(|execution| execution == variant.execution)
    }
}

/// A loaded and checked corpus.
#[derive(Debug, Clone)]
pub struct Corpus {
    root: PathBuf,
    programs: Vec<Program>,
    recipes: Vec<Recipe>,
    variants: Vec<Variant>,
    manifest_sha256: String,
}

impl Corpus {
    /// Loads `test-corpus/` under the repository root `root`. Programs,
    /// recipes, and variants are sorted by id, so the result does not depend
    /// on directory order.
    pub fn load(root: impl AsRef<Path>) -> Result<Self, ManifestError> {
        let given = root.as_ref();
        let root = fs::canonicalize(given).map_err(|source| ManifestError::RootUnavailable {
            path: given.to_path_buf(),
            source,
        })?;
        let corpus_dir = root.join("test-corpus");
        require_plain_dir(&corpus_dir)?;
        let recipes_dir = corpus_dir.join("recipes");
        require_plain_dir(&recipes_dir)?;
        let programs_dir = corpus_dir.join("programs");
        require_plain_dir(&programs_dir)?;

        // The digest takes files in repository-relative path order and is fed
        // as each file is read, so only one manifest's bytes are held at a
        // time (T17-P2 review): every manifest is read into `buffer`, which
        // the next read overwrites. Every `test-corpus/programs/...` path
        // sorts before every `test-corpus/recipes/...` path, so programs are
        // read first, each list in its own path order. The peak heap use
        // of a load is measured by tests/memory.rs.
        let mut digest = ManifestDigest::new();
        let mut buffer = Vec::new();

        let mut program_dirs = list_entries(&programs_dir, true)?;
        // `list_entries` sorts by name, but the digest order is that of
        // `<name>/program.json` (`a-b/` sorts before `a/`).
        program_dirs.sort_by_cached_key(|(name, _)| format!("{name}/"));
        let mut programs = Vec::new();
        for (name, dir) in program_dirs {
            let path = dir.join("program.json");
            match fs::symlink_metadata(&path) {
                Ok(metadata) if paths::is_link(&metadata) => {
                    return Err(ManifestError::LinkRefused {
                        path: dir,
                        value: "program.json".to_owned(),
                    });
                }
                Ok(metadata) if metadata.is_file() => {}
                Ok(_) => {
                    return Err(ManifestError::NotAFile {
                        path: dir,
                        value: "program.json".to_owned(),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return Err(ManifestError::MissingManifest { path });
                }
                Err(source) => return Err(ManifestError::Io { path, source }),
            }
            read_manifest(&path, &mut buffer)?;
            let program = Program::from_slice(&buffer, &path)?;
            if program.id != name {
                return Err(ManifestError::IdMismatch {
                    path,
                    id: program.id,
                    expected: name,
                });
            }
            program.check_files(&root, &path)?;
            check_count(&programs_dir, "programs", programs.len() + 1, MAX_PROGRAMS)?;
            digest.push(
                &format!("test-corpus/programs/{name}/program.json"),
                &buffer,
            );
            programs.push(program);
        }
        programs.sort_by(|left, right| left.id.cmp(&right.id));

        let mut recipes = Vec::new();
        // Recipe paths share the `test-corpus/recipes/` prefix, so name order
        // is path order.
        for (name, path) in list_entries(&recipes_dir, false)? {
            let Some(stem) = name.strip_suffix(".json") else {
                continue;
            };
            read_manifest(&path, &mut buffer)?;
            let recipe = Recipe::from_slice(&buffer, &path)?;
            if recipe.id != stem {
                return Err(ManifestError::IdMismatch {
                    path,
                    id: recipe.id,
                    expected: stem.to_owned(),
                });
            }
            check_count(&recipes_dir, "recipes", recipes.len() + 1, MAX_RECIPES)?;
            digest.push(&format!("test-corpus/recipes/{name}"), &buffer);
            recipes.push(recipe);
        }
        recipes.sort_by(|left, right| left.id.cmp(&right.id));

        let mut variants = Vec::new();
        for program in &programs {
            let origin = programs_dir.join(&program.id).join("program.json");
            for recipe_id in &program.recipes {
                let Ok(index) = recipes.binary_search_by(|recipe| recipe.id.cmp(recipe_id)) else {
                    return Err(ManifestError::UnknownRecipe {
                        path: origin,
                        recipe: recipe_id.clone(),
                    });
                };
                let recipe = &recipes[index];
                let Some(id) = VariantId::new(&program.id, &recipe.id) else {
                    return Err(ManifestError::InvalidId {
                        path: origin,
                        id: recipe_id.clone(),
                    });
                };
                variants.push(Variant {
                    id,
                    tier: recipe.tier,
                    target: recipe.target,
                    execution: program.execution,
                    deterministic: recipe.deterministic,
                    produces_pdb: recipe.produces_pdb,
                    needs_network: recipe.needs_network,
                });
            }
        }
        variants.sort_by(|left, right| left.id.cmp(&right.id));

        Ok(Self {
            root,
            programs,
            recipes,
            variants,
            manifest_sha256: digest.finish(),
        })
    }

    /// The canonical repository root the corpus was loaded from.
    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn programs(&self) -> &[Program] {
        &self.programs
    }

    pub fn recipes(&self) -> &[Recipe] {
        &self.recipes
    }

    pub fn program(&self, id: &str) -> Option<&Program> {
        self.programs
            .binary_search_by(|program| program.id.as_str().cmp(id))
            .ok()
            .map(|index| &self.programs[index])
    }

    pub fn recipe(&self, id: &str) -> Option<&Recipe> {
        self.recipes
            .binary_search_by(|recipe| recipe.id.as_str().cmp(id))
            .ok()
            .map(|index| &self.recipes[index])
    }

    /// Variants matching `filter`, in id order.
    pub fn variants<'a>(&'a self, filter: &'a Filter) -> impl Iterator<Item = &'a Variant> + 'a {
        self.variants
            .iter()
            .filter(move |variant| filter.matches(variant))
    }

    /// Lowercase hex SHA-256 over every manifest file read, the value
    /// scorecards cite as `manifest_sha256`. See [`manifest_digest`].
    pub fn manifest_sha256(&self) -> &str {
        &self.manifest_sha256
    }
}

/// SHA-256 over manifest files, independent of directory order. Entries are
/// sorted by repository-relative path; each contributes its path length (u64
/// little-endian), its path, its content length, and its content, so no two
/// distinct sets of files share a framing.
pub fn manifest_digest(entries: &mut [(String, Vec<u8>)]) -> String {
    entries.sort_by(|left, right| left.0.cmp(&right.0));
    let mut digest = ManifestDigest::new();
    for (path, bytes) in entries.iter() {
        digest.push(path, bytes);
    }
    digest.finish()
}

/// The [`manifest_digest`] framing, fed one file at a time. The caller
/// supplies files in path order; [`Corpus::load`] does so while reading, so
/// it never holds more than one manifest.
struct ManifestDigest(Sha256);

impl ManifestDigest {
    fn new() -> Self {
        Self(Sha256::new())
    }

    fn push(&mut self, path: &str, bytes: &[u8]) {
        self.0.update((path.len() as u64).to_le_bytes());
        self.0.update(path.as_bytes());
        self.0.update((bytes.len() as u64).to_le_bytes());
        self.0.update(bytes);
    }

    fn finish(self) -> String {
        let mut text = String::with_capacity(64);
        for byte in self.0.finalize() {
            text.push(char::from_digit(u32::from(byte >> 4), 16).unwrap_or('0'));
            text.push(char::from_digit(u32::from(byte & 0xf), 16).unwrap_or('0'));
        }
        text
    }
}

/// Reads the manifest at `path` into `buffer`, replacing what it held.
fn read_manifest(path: &Path, buffer: &mut Vec<u8>) -> Result<(), ManifestError> {
    envelope::read_bounded_into(path, MAX_MANIFEST_BYTES, buffer)
        .map_err(|error| ManifestError::from_envelope(path, "", error))
}

fn require_plain_dir(path: &Path) -> Result<(), ManifestError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if paths::is_link(&metadata) => Err(ManifestError::LinkRefused {
            path: path.to_path_buf(),
            value: String::new(),
        }),
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(ManifestError::NotAFile {
            path: path.to_path_buf(),
            value: String::new(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            Err(ManifestError::MissingManifest {
                path: path.to_path_buf(),
            })
        }
        Err(source) => Err(ManifestError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Lists a corpus directory without following links. With `dirs`, returns
/// subdirectories and skips files; otherwise returns files and skips
/// directories. Any link or reparse point is refused. Names must be UTF-8.
fn list_entries(dir: &Path, dirs: bool) -> Result<Vec<(String, PathBuf)>, ManifestError> {
    let io_error = |source| ManifestError::Io {
        path: dir.to_path_buf(),
        source,
    };
    let mut entries = Vec::new();
    for (count, entry) in fs::read_dir(dir).map_err(io_error)?.enumerate() {
        if count >= MAX_DIRECTORY_ENTRIES {
            return Err(ManifestError::TooMany {
                path: dir.to_path_buf(),
                what: "directory entries",
                limit: MAX_DIRECTORY_ENTRIES,
            });
        }
        let entry = entry.map_err(io_error)?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path).map_err(|source| ManifestError::Io {
            path: path.clone(),
            source,
        })?;
        let Ok(name) = entry.file_name().into_string() else {
            return Err(ManifestError::InvalidValue {
                path,
                field: "file name",
                reason: "not valid UTF-8",
            });
        };
        if paths::is_link(&metadata) {
            return Err(ManifestError::LinkRefused { path, value: name });
        }
        if metadata.is_dir() == dirs {
            entries.push((name, path));
        }
    }
    entries.sort();
    Ok(entries)
}
