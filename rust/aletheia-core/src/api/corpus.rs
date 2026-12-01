//! System corpus: export names, ordinals, forwarders, and syscall numbers per
//! module build (suite plan T02 §4.2 and §4.5, package T02-P4).
//!
//! Hash matching (T02-M4), ordinal naming, and syscall-stub naming (T02-M8)
//! need the exports of the exact system DLLs a sample ran against. Decision
//! L1 ships no tables derived from Microsoft binaries, so analysts build them
//! from DLLs they supply:
//!
//! - [`generate`] reads one DLL through [`AnalysisSnapshot::pe_metadata`]. It
//!   parses bytes only; nothing is loaded, mapped by the OS loader, or run.
//!   Each [`Module`] lists every export entry (ordinal, names, RVA, kind,
//!   forwarder string) and, for AMD64 images, the system-service number of
//!   every `Nt*`/`Zw*` code export whose first bytes are the stub prefix
//!   `4C 8B D1 B8 imm32` (`mov r10, rcx; mov eax, imm32`). A module whose
//!   export directory declares more entries or names than the reader's cap of
//!   [`EXPORT_CAP`] is marked with a [`Truncation`].
//! - [`Provenance`] names the build: the file's SHA-256 and size, the
//!   `VS_FIXEDFILEINFO` file version and the `FileVersion` string when the
//!   file has a version resource, the source file name without its directory,
//!   and [`GENERATOR`]. Syscall numbers are valid only for that build.
//! - [`Corpus`] is the JSON file (schema [`SCHEMA_VERSION`]): modules from one
//!   or more builds. [`Corpus::load`] and [`Corpus::from_json`] treat the file
//!   as hostile and validate every field before returning it; [`Corpus::new`]
//!   and [`Corpus::to_json`] apply the same checks, so a corpus that loads is
//!   one that could have been written.
//!
//! [`Corpus::exports`] yields `(module, function)` pairs in the form
//! [`super::hash::NameSet::new`] takes, so the hash index can cover names
//! that the Win32 metadata catalog lacks.
//!
//! ## Limits (T02 §4.6)
//!
//! | Limit | Value |
//! |---|---|
//! | Corpus file | [`MAX_CORPUS_BYTES`] |
//! | Modules per corpus | [`MAX_MODULES`] |
//! | Export entries per module, and names per module | [`EXPORT_CAP`] |
//! | Names per export entry or syscall | [`MAX_NAMES_PER_ENTRY`] |
//! | Names per corpus (export and syscall names) | [`MAX_NAMES`] |
//! | Bytes per name, forwarder, or version string | [`MAX_NAME_BYTES`] |
//! | Warnings per module | [`MAX_WARNINGS`] |
//!
//! [`Corpus::from_json`] enforces the count limits in a counting pass that
//! keeps only numbers, before the typed parse builds any module, export, or
//! name, so a file under [`MAX_CORPUS_BYTES`] cannot make the reader hold
//! more than the limits allow.
//!
//! ## Schema evolution
//!
//! New fields are optional and additive; readers ignore fields they do not
//! know. A breaking change bumps [`SCHEMA_VERSION`], and this reader rejects
//! every other version.

use super::hash::{MAX_NAME_BYTES, MAX_NAMES};
use crate::{
    analysis::AnalysisSnapshot,
    cancellation::{Cancellation, Cancelled},
    pe::metadata,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{self, Read},
    path::Path,
};

/// The corpus file schema this build reads and writes.
pub const SCHEMA_VERSION: u32 = 1;
/// Recorded in every generated module's [`Provenance::generator`].
pub const GENERATOR: &str = concat!(
    "aletheia-core ",
    env!("CARGO_PKG_VERSION"),
    " api::corpus/1"
);
/// The export reader's cap (`pe::metadata` reads at most this many address
/// entries and names). A module that declares more is truncated.
pub const EXPORT_CAP: usize = 4096;
pub const MAX_CORPUS_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_MODULES: usize = 1024;
pub const MAX_NAMES_PER_ENTRY: usize = 64;
pub const MAX_WARNINGS: usize = 64;
/// `IMAGE_FILE_MACHINE_AMD64`, the only machine whose stubs are read.
pub const MACHINE_AMD64: u16 = 0x8664;
/// `mov r10, rcx; mov eax, imm32`: the start of an x64 system-service stub.
pub const SYSCALL_STUB_PREFIX: [u8; 4] = [0x4c, 0x8b, 0xd1, 0xb8];

const SHA256_HEX_LEN: usize = 64;
const MAX_WARNING_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Corpus {
    pub schema_version: u32,
    pub modules: Vec<Module>,
}

/// The exports of one module build.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Module {
    /// The export directory's `Name` (for example `ntdll.dll`), else the
    /// source file name.
    pub name: String,
    pub provenance: Provenance,
    /// `IMAGE_FILE_HEADER.Machine`.
    pub machine: u16,
    /// Present when the export directory declares more than [`EXPORT_CAP`]
    /// entries or names: the lists below are then incomplete.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub truncation: Option<Truncation>,
    /// Export address table entries in ordinal order; unused (zero) entries
    /// are left out.
    pub exports: Vec<Export>,
    /// Sorted by number. Empty for non-AMD64 modules.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syscalls: Vec<Syscall>,
    /// Export-reader warnings for this file (malformed or unmapped tables).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// Lowercase hex SHA-256 of the whole source file.
    pub sha256: String,
    pub file_size: u64,
    /// `VS_FIXEDFILEINFO` file version, as `major.minor.build.revision`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version: Option<String>,
    /// The version resource's `FileVersion` string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_version_text: Option<String>,
    /// The source file name, never a directory path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_name: Option<String>,
    pub generator: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Truncation {
    pub cap: u32,
    pub declared_addresses: u32,
    pub declared_names: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    /// Biased ordinal (`Base` + index).
    pub ordinal: u32,
    /// Names that map to this entry, in name-table order. Empty for an
    /// ordinal-only export.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<String>,
    pub rva: u32,
    pub kind: ExportKind,
    /// The forwarder string (`MODULE.Function` or `MODULE.#N`) of a
    /// readable forwarder entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forwarder: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportKind {
    Code,
    Data,
    Forwarder,
    Unbacked,
}

/// One system-service number and the exports whose stubs load it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Syscall {
    pub number: u32,
    /// Sorted, unique; each is an export name of the module.
    pub names: Vec<String>,
    /// Sorted, unique stub RVAs.
    pub rvas: Vec<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum CorpusError {
    #[error("corpus file I/O failed: {0}")]
    Io(#[from] io::Error),
    #[error("corpus is {size} bytes; the limit is {max}")]
    TooLarge { size: u64, max: u64 },
    #[error("corpus is not valid JSON for this schema: {0}")]
    Json(#[from] serde_json::Error),
    #[error("corpus schema version {0} is not supported (this build reads {SCHEMA_VERSION})")]
    UnsupportedVersion(u32),
    #[error("invalid corpus: {0}")]
    Invalid(String),
}

#[derive(Debug, thiserror::Error)]
pub enum GenerateError {
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error("not a PE image: {0}")]
    NotPe(String),
    #[error("the image has no readable export directory")]
    NoExports,
    #[error("the export directory has no valid name and no source file name was given")]
    NoName,
    #[error("generated module is invalid: {0}")]
    Invalid(String),
}

impl Corpus {
    /// A validated corpus of `modules`.
    pub fn new(modules: Vec<Module>) -> Result<Self, CorpusError> {
        let corpus = Self {
            schema_version: SCHEMA_VERSION,
            modules,
        };
        corpus.validate()?;
        Ok(corpus)
    }

    /// Read and validate a corpus file, refusing files over
    /// [`MAX_CORPUS_BYTES`] before reading them.
    pub fn load(path: &Path) -> Result<Self, CorpusError> {
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        if size > MAX_CORPUS_BYTES {
            return Err(CorpusError::TooLarge {
                size,
                max: MAX_CORPUS_BYTES,
            });
        }
        let mut bytes = Vec::with_capacity(size as usize);
        // The file can grow after the size check; never read past the cap.
        file.take(MAX_CORPUS_BYTES + 1).read_to_end(&mut bytes)?;
        Self::from_json(&bytes)
    }

    /// Parse and validate corpus JSON.
    pub fn from_json(bytes: &[u8]) -> Result<Self, CorpusError> {
        let size = bytes.len() as u64;
        if size > MAX_CORPUS_BYTES {
            return Err(CorpusError::TooLarge {
                size,
                max: MAX_CORPUS_BYTES,
            });
        }
        // Read the version first so a future schema reports its version, not
        // a field mismatch.
        #[derive(Deserialize)]
        struct Header {
            schema_version: u32,
        }
        let header: Header = serde_json::from_slice(bytes)?;
        if header.schema_version != SCHEMA_VERSION {
            return Err(CorpusError::UnsupportedVersion(header.schema_version));
        }
        // Count every capped list before any of it is kept, so a file that
        // is small enough to read cannot build millions of strings first.
        let shape: shape::Corpus = serde_json::from_slice(bytes)?;
        if let Some(violation) = shape.modules.violation {
            return Err(CorpusError::Invalid(violation));
        }
        let corpus: Self = serde_json::from_slice(bytes)?;
        corpus.validate()?;
        Ok(corpus)
    }

    /// Validated, pretty-printed JSON.
    pub fn to_json(&self) -> Result<String, CorpusError> {
        self.validate()?;
        let text = serde_json::to_string_pretty(self)?;
        if text.len() as u64 > MAX_CORPUS_BYTES {
            return Err(CorpusError::TooLarge {
                size: text.len() as u64,
                max: MAX_CORPUS_BYTES,
            });
        }
        Ok(text)
    }

    /// Check every field against the schema rules and the limits.
    pub fn validate(&self) -> Result<(), CorpusError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(CorpusError::UnsupportedVersion(self.schema_version));
        }
        if self.modules.len() > MAX_MODULES {
            return Err(CorpusError::Invalid(format!(
                "{} modules exceed the limit of {MAX_MODULES}",
                self.modules.len()
            )));
        }
        let mut names = 0usize;
        for (index, module) in self.modules.iter().enumerate() {
            let count = module
                .validate()
                .map_err(|reason| CorpusError::Invalid(format!("module {index}: {reason}")))?;
            names = names.saturating_add(count);
            if names > MAX_NAMES {
                return Err(CorpusError::Invalid(format!(
                    "more than {MAX_NAMES} names in the corpus"
                )));
            }
        }
        Ok(())
    }

    /// Modules whose name matches `name`, ignoring ASCII case and a `.dll`
    /// suffix on either side. Several builds of one module can match.
    pub fn modules_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Module> + 'a {
        let wanted = module_key(name);
        self.modules
            .iter()
            .filter(move |module| module_key(&module.name) == wanted)
    }

    /// The module generated from the file with this SHA-256 (any case).
    pub fn module_by_sha256(&self, sha256: &str) -> Option<&Module> {
        self.modules
            .iter()
            .find(|module| module.provenance.sha256.eq_ignore_ascii_case(sha256))
    }

    /// Every `(module, export name)` pair, for [`super::hash::NameSet::new`].
    pub fn exports(&self) -> impl Iterator<Item = (&str, &str)> {
        self.modules.iter().flat_map(|module| {
            module.exports.iter().flat_map(move |export| {
                export
                    .names
                    .iter()
                    .map(move |name| (module.name.as_str(), name.as_str()))
            })
        })
    }
}

impl Module {
    /// The export entry with this biased ordinal.
    pub fn export_by_ordinal(&self, ordinal: u32) -> Option<&Export> {
        // Validation keeps the list strictly ascending by ordinal.
        self.exports
            .binary_search_by_key(&ordinal, |export| export.ordinal)
            .ok()
            .map(|at| &self.exports[at])
    }

    /// The export entry that carries this exact name.
    pub fn export_by_name(&self, name: &str) -> Option<&Export> {
        self.exports
            .iter()
            .find(|export| export.names.iter().any(|known| known == name))
    }

    /// The syscall entry for this service number.
    pub fn syscall(&self, number: u32) -> Option<&Syscall> {
        self.syscalls
            .binary_search_by_key(&number, |syscall| syscall.number)
            .ok()
            .map(|at| &self.syscalls[at])
    }

    /// The service number an `Nt*`/`Zw*` export's stub loads.
    pub fn syscall_number(&self, name: &str) -> Option<u32> {
        self.syscalls
            .iter()
            .find(|syscall| syscall.names.iter().any(|known| known == name))
            .map(|syscall| syscall.number)
    }

    /// Check one module and return how many names it holds.
    fn validate(&self) -> Result<usize, String> {
        check_name("name", &self.name)?;
        if self.name.contains(['/', '\\']) {
            return Err("the module name contains a path separator".into());
        }
        self.provenance.validate()?;
        if self.exports.len() > EXPORT_CAP {
            return Err(format!(
                "{} export entries exceed the cap of {EXPORT_CAP}",
                self.exports.len()
            ));
        }
        let mut previous = None;
        let mut known = BTreeSet::new();
        for export in &self.exports {
            if previous.is_some_and(|ordinal| export.ordinal <= ordinal) {
                return Err(format!(
                    "export ordinal {} is out of order or repeated",
                    export.ordinal
                ));
            }
            previous = Some(export.ordinal);
            if export.names.len() > MAX_NAMES_PER_ENTRY {
                return Err(format!(
                    "ordinal {} has more than {MAX_NAMES_PER_ENTRY} names",
                    export.ordinal
                ));
            }
            for name in &export.names {
                check_name("export name", name)?;
                known.insert(name.as_str());
            }
            if let Some(forwarder) = &export.forwarder {
                check_name("forwarder", forwarder)?;
                if export.kind != ExportKind::Forwarder {
                    return Err(format!(
                        "ordinal {} has a forwarder string but is not a forwarder",
                        export.ordinal
                    ));
                }
            }
        }
        let export_names: usize = self.exports.iter().map(|export| export.names.len()).sum();
        if export_names > EXPORT_CAP {
            return Err(format!(
                "{export_names} export names exceed the cap of {EXPORT_CAP}"
            ));
        }
        let mut previous = None;
        let mut syscall_names = 0usize;
        for syscall in &self.syscalls {
            if previous.is_some_and(|number| syscall.number <= number) {
                return Err(format!(
                    "syscall {:#x} is out of order or repeated",
                    syscall.number
                ));
            }
            previous = Some(syscall.number);
            if syscall.names.is_empty()
                || syscall.names.len() > MAX_NAMES_PER_ENTRY
                || syscall.rvas.is_empty()
                || syscall.rvas.len() > MAX_NAMES_PER_ENTRY
            {
                return Err(format!(
                    "syscall {:#x} needs 1 to {MAX_NAMES_PER_ENTRY} names and stub RVAs",
                    syscall.number
                ));
            }
            if !syscall.names.is_sorted_by(|a, b| a < b) || !syscall.rvas.is_sorted_by(|a, b| a < b)
            {
                return Err(format!(
                    "syscall {:#x} names or RVAs are not sorted and unique",
                    syscall.number
                ));
            }
            for name in &syscall.names {
                if !known.contains(name.as_str()) {
                    return Err(format!(
                        "syscall {:#x} names a function the module does not export",
                        syscall.number
                    ));
                }
            }
            syscall_names += syscall.names.len();
        }
        if syscall_names > EXPORT_CAP {
            return Err(format!(
                "{syscall_names} syscall names exceed the cap of {EXPORT_CAP}"
            ));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(format!("more than {MAX_WARNINGS} warnings"));
        }
        for warning in &self.warnings {
            check_text("warning", warning, MAX_WARNING_BYTES)?;
        }
        Ok(export_names + syscall_names)
    }
}

impl Provenance {
    fn validate(&self) -> Result<(), String> {
        if self.sha256.len() != SHA256_HEX_LEN
            || !self
                .sha256
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("sha256 must be 64 lowercase hex digits".into());
        }
        if let Some(version) = &self.file_version {
            check_text("file_version", version, MAX_NAME_BYTES)?;
        }
        if let Some(version) = &self.file_version_text {
            check_text("file_version_text", version, MAX_NAME_BYTES)?;
        }
        if let Some(source) = &self.source_name {
            check_text("source_name", source, MAX_NAME_BYTES)?;
            if source.contains(['/', '\\', ':']) {
                return Err("source_name must be a file name, not a path".into());
            }
        }
        check_text("generator", &self.generator, MAX_NAME_BYTES)
    }
}

/// Build the corpus module for one DLL. `source_name` is the file name the
/// analyst gave; only its final path component is kept.
///
/// The image's bytes are parsed, never loaded or executed.
pub fn generate(
    snapshot: &AnalysisSnapshot,
    source_name: Option<&str>,
    cancel: Cancellation<'_>,
) -> Result<Module, GenerateError> {
    if !snapshot.pe.ok {
        return Err(GenerateError::NotPe(
            snapshot
                .pe
                .error
                .as_deref()
                .and_then(|error| clean_text(error, MAX_WARNING_BYTES))
                .unwrap_or_else(|| "unrecognized header".into()),
        ));
    }
    let report = snapshot.pe_metadata(cancel)?;
    let Some(exports) = report.exports.as_ref() else {
        return Err(GenerateError::NoExports);
    };
    let source_name = source_name
        .map(|name| name.rsplit(['/', '\\', ':']).next().unwrap_or(name))
        .and_then(|name| clean_text(name, MAX_NAME_BYTES));
    let name = exports
        .library
        .as_ref()
        .and_then(|library| clean_name(&library.text))
        .filter(|library| !library.contains(['/', '\\']))
        .or_else(|| source_name.clone())
        .ok_or(GenerateError::NoName)?;

    let mut warnings = Vec::new();
    let mut warn = |text: String| {
        if warnings.len() < MAX_WARNINGS
            && let Some(text) = clean_text(&text, MAX_WARNING_BYTES)
        {
            warnings.push(text);
        }
    };
    for warning in &report.warnings {
        if warning.to_ascii_lowercase().contains("export") {
            warn(warning.clone());
        }
    }

    let truncation = (exports.declared_address_count as usize > EXPORT_CAP
        || exports.declared_name_count as usize > EXPORT_CAP)
        .then_some(Truncation {
            cap: EXPORT_CAP as u32,
            declared_addresses: exports.declared_address_count,
            declared_names: exports.declared_name_count,
        });

    let amd64 = snapshot.pe.machine == MACHINE_AMD64;
    let mut entries = Vec::with_capacity(exports.entries.len().min(EXPORT_CAP));
    let mut syscalls = BTreeMap::<u32, (BTreeSet<String>, BTreeSet<u32>)>::new();
    let mut dropped_names = 0usize;
    let mut name_count = 0usize;
    for entry in exports.entries.iter().take(EXPORT_CAP) {
        cancel.check()?;
        let mut names = Vec::new();
        for export_name in &entry.names {
            match clean_name(&export_name.text) {
                Some(text) if names.len() < MAX_NAMES_PER_ENTRY && name_count < EXPORT_CAP => {
                    names.push(text);
                    name_count += 1;
                }
                _ => dropped_names += 1,
            }
        }
        let kind = match entry.kind {
            metadata::ExportKind::Code => ExportKind::Code,
            metadata::ExportKind::Data => ExportKind::Data,
            metadata::ExportKind::Forwarder => ExportKind::Forwarder,
            metadata::ExportKind::Unbacked => ExportKind::Unbacked,
        };
        let forwarder = entry.forwarder.as_deref().and_then(clean_name);
        if amd64 && kind == ExportKind::Code {
            let service = names
                .iter()
                .any(|name| name.starts_with("Nt") || name.starts_with("Zw"));
            if service
                && let Some(number) = entry
                    .target
                    .as_ref()
                    .and_then(|target| syscall_number(snapshot, target))
            {
                let (stub_names, rvas) = syscalls.entry(number).or_default();
                stub_names.extend(
                    names
                        .iter()
                        .filter(|name| name.starts_with("Nt") || name.starts_with("Zw"))
                        .cloned(),
                );
                rvas.insert(entry.target_rva);
            }
        }
        entries.push(Export {
            ordinal: entry.ordinal,
            names,
            rva: entry.target_rva,
            kind,
            forwarder,
        });
    }
    if dropped_names != 0 {
        warn(format!(
            "Dropped {dropped_names} export names that are invalid or over the per-entry or per-module limit."
        ));
    }
    let mut dropped_syscalls = 0usize;
    let syscalls = syscalls
        .into_iter()
        .filter_map(|(number, (names, rvas))| {
            if names.len() > MAX_NAMES_PER_ENTRY || rvas.len() > MAX_NAMES_PER_ENTRY {
                dropped_syscalls += 1;
                return None;
            }
            Some(Syscall {
                number,
                names: names.into_iter().collect(),
                rvas: rvas.into_iter().collect(),
            })
        })
        .collect();
    if dropped_syscalls != 0 {
        warn(format!(
            "Dropped {dropped_syscalls} syscall numbers shared by more than {MAX_NAMES_PER_ENTRY} stubs."
        ));
    }

    let version = report
        .resources
        .iter()
        .find_map(|resource| resource.version.as_ref());
    let file_version = version
        .and_then(|version| version.fixed.as_ref())
        .map(|fixed| {
            let [major, minor, build, revision] = fixed.file_version;
            format!("{major}.{minor}.{build}.{revision}")
        });
    let file_version_text = version.and_then(|version| {
        version
            .strings
            .iter()
            .find(|string| string.key == "FileVersion")
            .and_then(|string| clean_text(&string.value, MAX_NAME_BYTES))
    });
    let module = Module {
        name,
        provenance: Provenance {
            sha256: snapshot.sha256(cancel)?.to_ascii_lowercase(),
            file_size: snapshot.byte_len() as u64,
            file_version,
            file_version_text,
            source_name,
            generator: GENERATOR.into(),
        },
        machine: snapshot.pe.machine,
        truncation,
        exports: entries,
        syscalls,
        warnings,
    };
    module.validate().map_err(GenerateError::Invalid)?;
    Ok(module)
}

/// The service number of an x64 stub at `target`, when its first eight file
/// bytes lie in one section's raw data and start with
/// [`SYSCALL_STUB_PREFIX`].
fn syscall_number(snapshot: &AnalysisSnapshot, target: &metadata::Span) -> Option<u32> {
    let rva = target.rva?;
    let section = snapshot
        .pe
        .sections
        .iter()
        .find(|section| section.contains_rva(rva))?;
    let end = rva.checked_sub(section.vaddr)?.checked_add(8)?;
    if end > section.raw_size || (section.vsize != 0 && end > section.vsize) {
        return None;
    }
    let bytes = snapshot.file_bytes(target.file_offset..target.file_offset.checked_add(8)?)?;
    (bytes[..4] == SYSCALL_STUB_PREFIX)
        .then(|| u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]))
}

/// The counting pass [`Corpus::from_json`] makes before the typed parse. It
/// walks each list the limits cap one element at a time and keeps only
/// counts, so [`MAX_MODULES`], [`EXPORT_CAP`], [`MAX_NAMES_PER_ENTRY`],
/// [`MAX_NAMES`], and [`MAX_WARNINGS`] are enforced before any module,
/// export, or name is allocated. Fields it does not count are skipped
/// unread; the typed parse and [`Corpus::validate`] check them.
mod shape {
    use super::{EXPORT_CAP, MAX_MODULES, MAX_NAMES, MAX_NAMES_PER_ENTRY, MAX_WARNINGS};
    use serde::Deserialize;
    use serde::de::{Deserializer, IgnoredAny, SeqAccess, Visitor};
    use std::{fmt, marker::PhantomData};

    #[derive(Deserialize)]
    pub(super) struct Corpus {
        #[serde(default)]
        pub(super) modules: Modules,
    }

    /// The first limit the module list breaks, in document order.
    #[derive(Default)]
    pub(super) struct Modules {
        pub(super) violation: Option<String>,
    }

    impl<'de> Deserialize<'de> for Modules {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let list = deserializer.deserialize_seq(ListVisitor::<Module>(PhantomData))?;
            let violation = if list.len > MAX_MODULES {
                Some(format!(
                    "{} modules exceed the limit of {MAX_MODULES}",
                    list.len
                ))
            } else if let Some(violation) = list.first_violation {
                Some(violation)
            } else if list.names > MAX_NAMES {
                Some(format!("more than {MAX_NAMES} names in the corpus"))
            } else {
                None
            };
            Ok(Self { violation })
        }
    }

    /// One element of a counted list: its names, or the limit it breaks.
    trait Entry {
        fn check(&self, index: usize) -> Result<usize, String>;
    }

    /// A list's length, the names of its elements, and the first element
    /// that breaks a limit. Nothing else is kept.
    struct List {
        len: usize,
        names: usize,
        first_violation: Option<String>,
    }

    struct ListVisitor<T>(PhantomData<T>);

    impl<'de, T: Entry + Deserialize<'de>> Visitor<'de> for ListVisitor<T> {
        type Value = List;

        fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
            formatter.write_str("a list")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<List, A::Error> {
            let mut list = List {
                len: 0,
                names: 0,
                first_violation: None,
            };
            while let Some(entry) = seq.next_element::<T>()? {
                match entry.check(list.len) {
                    Ok(names) => list.names = list.names.saturating_add(names),
                    Err(violation) => {
                        list.first_violation.get_or_insert(violation);
                    }
                }
                list.len = list.len.saturating_add(1);
            }
            Ok(list)
        }
    }

    /// The length of a list whose elements are skipped unread.
    #[derive(Default)]
    struct Count(usize);

    impl<'de> Deserialize<'de> for Count {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct CountVisitor;
            impl<'de> Visitor<'de> for CountVisitor {
                type Value = Count;

                fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                    formatter.write_str("a list")
                }

                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Count, A::Error> {
                    let mut count = 0usize;
                    while seq.next_element::<IgnoredAny>()?.is_some() {
                        count = count.saturating_add(1);
                    }
                    Ok(Count(count))
                }
            }
            deserializer.deserialize_seq(CountVisitor)
        }
    }

    /// A list of [`Export`] or [`Syscall`] shapes.
    struct Entries<T>(List, PhantomData<T>);

    impl<T> Default for Entries<T> {
        fn default() -> Self {
            Self(
                List {
                    len: 0,
                    names: 0,
                    first_violation: None,
                },
                PhantomData,
            )
        }
    }

    impl<'de, T: Entry + Deserialize<'de>> Deserialize<'de> for Entries<T> {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            let list = deserializer.deserialize_seq(ListVisitor::<T>(PhantomData))?;
            Ok(Self(list, PhantomData))
        }
    }

    #[derive(Deserialize)]
    struct Module {
        #[serde(default)]
        exports: Entries<Export>,
        #[serde(default)]
        syscalls: Entries<Syscall>,
        #[serde(default)]
        warnings: Count,
    }

    impl Entry for Module {
        fn check(&self, index: usize) -> Result<usize, String> {
            let module = |reason: String| format!("module {index}: {reason}");
            let (exports, syscalls) = (&self.exports.0, &self.syscalls.0);
            if exports.len > EXPORT_CAP {
                return Err(module(format!(
                    "{} export entries exceed the cap of {EXPORT_CAP}",
                    exports.len
                )));
            }
            if let Some(violation) = &exports.first_violation {
                return Err(module(violation.clone()));
            }
            if exports.names > EXPORT_CAP {
                return Err(module(format!(
                    "{} export names exceed the cap of {EXPORT_CAP}",
                    exports.names
                )));
            }
            // Each syscall names at least one export, so no module needs
            // more of them than it has names.
            if syscalls.len > EXPORT_CAP {
                return Err(module(format!(
                    "{} syscalls exceed the cap of {EXPORT_CAP}",
                    syscalls.len
                )));
            }
            if let Some(violation) = &syscalls.first_violation {
                return Err(module(violation.clone()));
            }
            if syscalls.names > EXPORT_CAP {
                return Err(module(format!(
                    "{} syscall names exceed the cap of {EXPORT_CAP}",
                    syscalls.names
                )));
            }
            if self.warnings.0 > MAX_WARNINGS {
                return Err(module(format!("more than {MAX_WARNINGS} warnings")));
            }
            Ok(exports.names + syscalls.names)
        }
    }

    #[derive(Deserialize)]
    struct Export {
        #[serde(default)]
        names: Count,
    }

    impl Entry for Export {
        fn check(&self, index: usize) -> Result<usize, String> {
            if self.names.0 > MAX_NAMES_PER_ENTRY {
                return Err(format!(
                    "export entry {index} has more than {MAX_NAMES_PER_ENTRY} names"
                ));
            }
            Ok(self.names.0)
        }
    }

    #[derive(Deserialize)]
    struct Syscall {
        #[serde(default)]
        names: Count,
        #[serde(default)]
        rvas: Count,
    }

    impl Entry for Syscall {
        fn check(&self, index: usize) -> Result<usize, String> {
            if self.names.0 > MAX_NAMES_PER_ENTRY || self.rvas.0 > MAX_NAMES_PER_ENTRY {
                return Err(format!(
                    "syscall entry {index} has more than {MAX_NAMES_PER_ENTRY} names or stub RVAs"
                ));
            }
            Ok(self.names.0)
        }
    }
}

/// ASCII-case-folded module name without a `.dll` suffix.
fn module_key(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    match lower.strip_suffix(".dll") {
        Some(stem) => stem.to_owned(),
        None => lower,
    }
}

/// Export, forwarder, and module names: printable ASCII, 1 to
/// [`MAX_NAME_BYTES`] bytes (the hash index's name rule).
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name.bytes().all(|byte| (0x20..=0x7e).contains(&byte))
}

fn clean_name(name: &str) -> Option<String> {
    valid_name(name).then(|| name.to_owned())
}

fn check_name(field: &str, name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be 1 to {MAX_NAME_BYTES} bytes of printable ASCII"
        ))
    }
}

/// Free text: not blank, at most `max` bytes, no control characters.
fn valid_text(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

fn clean_text(text: &str, max: usize) -> Option<String> {
    valid_text(text, max).then(|| text.to_owned())
}

fn check_text(field: &str, text: &str, max: usize) -> Result<(), String> {
    if valid_text(text, max) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be 1 to {max} bytes with no control characters"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_pe_builder::{CODE, DIR_EXPORT, PeBuilder, RDATA};
    use serde_json::{Value, json};

    /// `mov r10, rcx; mov eax, n; syscall; ret`.
    fn stub(number: u32) -> Vec<u8> {
        let mut bytes = SYSCALL_STUB_PREFIX.to_vec();
        bytes.extend(number.to_le_bytes());
        bytes.extend([0x0f, 0x05, 0xc3]);
        bytes
    }

    /// An export directory at `base` (0x100 bytes), ordinal base 1: entry 0
    /// is named only `RtlFoo` and points at a stub loading 0x40; entry 1 is
    /// named both `NtBar` and `RtlBar` and points at a stub loading 0x41.
    fn mixed_directory(base: u32, code: u32) -> Vec<u8> {
        let mut data = vec![0u8; 0x100];
        let mut put = |offset: usize, value: u32| {
            data[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
        };
        put(12, base + 0xc0); // Name
        put(16, 1); // Base
        put(20, 2); // NumberOfFunctions
        put(24, 3); // NumberOfNames
        put(28, base + 0x40); // AddressOfFunctions
        put(32, base + 0x50); // AddressOfNames
        put(36, base + 0x60); // AddressOfNameOrdinals
        put(0x40, code);
        put(0x44, code + 0x10);
        put(0x50, base + 0x80);
        put(0x54, base + 0x90);
        put(0x58, base + 0xa0);
        // NtBar -> 1, RtlBar -> 1, RtlFoo -> 0.
        data[0x60..0x66].copy_from_slice(&[1, 0, 1, 0, 0, 0]);
        for (offset, text) in [
            (0x80, "NtBar"),
            (0x90, "RtlBar"),
            (0xa0, "RtlFoo"),
            (0xc0, "mixed.dll"),
        ] {
            data[offset..offset + text.len()].copy_from_slice(text.as_bytes());
        }
        data
    }

    #[test]
    fn only_nt_and_zw_names_get_a_stub_number() {
        let mut code = vec![0xcc; 0x20];
        code[..11].copy_from_slice(&stub(0x40));
        code[0x10..0x1b].copy_from_slice(&stub(0x41));
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &code, CODE);
        let table = builder.section(".exp", &[0; 0x100], RDATA);
        builder.dll();
        let code_rva = builder.section_rva(text);
        let base = builder.section_rva(table);
        let mut built = builder.build();
        built.patch(base, &mixed_directory(base, code_rva));
        let directory = built.layout.data_directories + DIR_EXPORT * 8;
        built.bytes[directory..directory + 4].copy_from_slice(&base.to_le_bytes());
        built.bytes[directory + 4..directory + 8].copy_from_slice(&0x100u32.to_le_bytes());

        let snapshot = AnalysisSnapshot::from_bytes(built.bytes);
        let module = generate(&snapshot, None, Cancellation::NEVER).unwrap();
        assert_eq!(module.name, "mixed.dll");
        let exports: Vec<(u32, Vec<&str>, u32)> = module
            .exports
            .iter()
            .map(|export| {
                assert_eq!(export.kind, ExportKind::Code);
                let names = export.names.iter().map(String::as_str).collect();
                (export.ordinal, names, export.rva)
            })
            .collect();
        assert_eq!(
            exports,
            [
                (1, vec!["RtlFoo"], code_rva),
                (2, vec!["NtBar", "RtlBar"], code_rva + 0x10),
            ]
        );
        // The stub behind RtlFoo is real, but RtlFoo is not a service name;
        // RtlBar shares a real service stub but is not listed under it.
        assert_eq!(
            module.syscalls,
            [Syscall {
                number: 0x41,
                names: vec!["NtBar".into()],
                rvas: vec![code_rva + 0x10],
            }]
        );
        assert_eq!(module.syscall(0x40), None);
        assert_eq!(module.syscall_number("RtlFoo"), None);
        assert_eq!(module.syscall_number("RtlBar"), None);
        assert_eq!(module.syscall_number("NtBar"), Some(0x41));
    }

    /// A module the typed parse rejects (no name or provenance, a negative
    /// machine) whose `field` holds `value`.
    fn broken_module(field: &str, value: Value) -> Value {
        let mut module = json!({ "machine": -1 });
        module[field] = value;
        module
    }

    fn corpus_json(modules: Vec<Value>) -> Vec<u8> {
        json!({ "schema_version": SCHEMA_VERSION, "modules": modules })
            .to_string()
            .into_bytes()
    }

    fn exports(count: usize, names_each: usize) -> Value {
        let names = vec!["n"; names_each];
        Value::Array(
            (0..count)
                .map(|ordinal| json!({ "ordinal": ordinal, "names": names, "kind": "thunk" }))
                .collect(),
        )
    }

    fn syscalls(count: usize, names: usize, rvas: usize) -> Value {
        let entry = json!({ "number": 1, "names": vec!["n"; names], "rvas": vec![1; rvas] });
        broken_module("syscalls", Value::Array(vec![entry; count]))
    }

    /// Each file breaks one count limit and is also malformed for the typed
    /// parse. The limit must win: it is checked by the counting pass before
    /// the typed tree, with its strings, is built.
    #[test]
    fn count_limits_are_enforced_before_the_typed_parse() {
        let full_module = || broken_module("exports", exports(64, 64));
        let cases: Vec<(&str, Vec<Value>)> = vec![
            ("modules over the cap", vec![json!({}); MAX_MODULES + 1]),
            (
                "names in one export entry",
                vec![broken_module(
                    "exports",
                    exports(1, MAX_NAMES_PER_ENTRY + 1),
                )],
            ),
            (
                "export entries in a module",
                vec![broken_module("exports", exports(EXPORT_CAP + 1, 0))],
            ),
            (
                "export names in a module",
                vec![broken_module("exports", exports(65, 64))],
            ),
            (
                "stub RVAs in one syscall",
                vec![syscalls(1, 1, MAX_NAMES_PER_ENTRY + 1)],
            ),
            (
                "names in one syscall",
                vec![syscalls(1, MAX_NAMES_PER_ENTRY + 1, 1)],
            ),
            ("syscalls in a module", vec![syscalls(EXPORT_CAP + 1, 0, 0)]),
            ("syscall names in a module", vec![syscalls(65, 64, 1)]),
            (
                "warnings in a module",
                vec![broken_module(
                    "warnings",
                    json!(vec!["w"; MAX_WARNINGS + 1]),
                )],
            ),
            // 17 modules of 4,096 names each: 4,096 names over MAX_NAMES.
            ("names in the corpus", vec![full_module(); 17]),
        ];
        assert_eq!(MAX_NAMES, 16 * 64 * 64);
        for (label, modules) in cases {
            let result = Corpus::from_json(&corpus_json(modules));
            assert!(
                matches!(&result, Err(CorpusError::Invalid(_))),
                "{label}: {result:?}"
            );
        }
        // At each limit the counting pass lets the file through, and the
        // typed parse reports what is wrong with it.
        let at_limits = [
            vec![json!({}); MAX_MODULES],
            vec![full_module()],
            vec![syscalls(64, 64, 64)],
            vec![full_module(); 16],
        ];
        for modules in at_limits {
            let result = Corpus::from_json(&corpus_json(modules));
            assert!(matches!(&result, Err(CorpusError::Json(_))), "{result:?}");
        }
    }

    #[test]
    fn a_name_bomb_is_refused_by_the_counting_pass() {
        // One export entry with a million one-byte names: about 4 MB of JSON
        // that the typed parse would turn into a million strings.
        let mut text = String::from(
            "{\"schema_version\":1,\"modules\":[{\"machine\":-1,\"exports\":[{\"ordinal\":1,\"kind\":\"thunk\",\"names\":[",
        );
        for index in 0..1_000_000 {
            if index != 0 {
                text.push(',');
            }
            text.push_str("\"a\"");
        }
        text.push_str("]}]}]}");
        match Corpus::from_json(text.as_bytes()) {
            Err(CorpusError::Invalid(reason)) => {
                assert!(reason.contains("more than 64 names"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }
}
