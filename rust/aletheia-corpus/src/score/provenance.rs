//! What was compiled into the scorer binary (corpus WP8 round 4, review
//! must-fix M1).
//!
//! The build-time source identity ([`super::BUILD_IDENTITY`]) hashes the
//! *sources* of this checkout when the scorer crate is built; it cannot see
//! which `libaletheia_core` rlib the linker then used. Cargo names a
//! workspace member's artifacts from its path relative to the workspace
//! root, so two worktrees sharing one target directory write the same
//! `libaletheia_core-<hash>.rlib`, and rustc's dep-info for it lists the
//! same relative paths (`aletheia-core\src\lib.rs`) whichever tree compiled
//! it. The dep-info alone therefore cannot tell the trees apart.
//!
//! What does tell them apart is the debug information the linker wrote for
//! this exact binary: rustc compiles with an absolute working directory, so
//! every CodeView `DEBUG_S_FILECHKSMS` entry names the absolute path of a
//! source file as it was compiled and its SHA-256 (`CHKSUM_TYPE_SHA_256`;
//! a compile in `D:\Aletheia-worktrees\x` names `D:\Aletheia-worktrees\x\
//! rust\aletheia-core\src\lib.rs`). [`verify_binary`] therefore:
//!
//! 1. reads the binary's CodeView `RSDS` record and opens the PDB it names
//!    (in the binary's directory or its `deps`), refusing unless the PDB's
//!    GUID and age are the binary's;
//! 2. classifies every DBI module by where its object came from, and
//!    refuses any module it cannot place (round 5, review L3; nothing is
//!    skipped silently): this target directory (members of
//!    `lib<crate>-<hash>.rlib` there, the binary's own `.rcgu.o` objects,
//!    and rustc's `deps\rustc<tmp>\symbols.o`), the build's own rustc
//!    sysroot (`<sysroot>\lib\rustlib\<target>\lib`, the standard
//!    library), a locked package's directory in the cargo registry source
//!    directory (an import library), the MSVC and Windows SDK library
//!    directories of the located toolchain (prebuilt system objects, whose
//!    checksums name Microsoft's build machine and are not checked), and
//!    the linker's own module (whose checksums are the sysroot's
//!    `lib\rustlib\etc` natvis files, each SHA-256 checked against the
//!    file on disk). Every file checksum path of the other modules is
//!    classified: the toolchain's library sources (`/rustc/<the build's
//!    rustc commit>/`); a package the standard library vendors
//!    (`/rust/deps/<package>/`, accepted only when the build's rustc commit
//!    is known, the sysroot's own objects in this binary name the same
//!    package, and any file they also name has the same SHA-256); a file of
//!    a locked package under the actual cargo registry source directory
//!    (`<CARGO_HOME>\registry\src\<index>\<name>-<version>\`, by
//!    component, never by substring), whose SHA-256 must be the file's on
//!    disk; or a file of this checkout, whose current SHA-256 must be one
//!    that was compiled (an object incremental compilation reused may carry
//!    an older checksum of the same file, counted as stale). Anything else
//!    (another worktree, another toolchain, an unlocked package, a registry
//!    file that changed) is refused;
//! 3. requires `aletheia_core` and `aletheia_corpus` to be linked (as one
//!    rlib each, or as the binary itself);
//! 4. reads the dep-info rustc wrote for each linked workspace crate
//!    (`deps/<crate>-<hash>.d`, which must name the linked rlib) and for the
//!    binary itself, and refuses unless every listed source resolves inside
//!    this checkout and inside one of the scorer's source sets
//!    ([`super::source_set::SETS`], so the build identity covers it), the
//!    dep-info is no newer than the binary, and no listed source is newer
//!    than its dep-info (cargo's own freshness rule; within one checkout it
//!    covers the files that compile to no code and so have no checksum);
//! 5. requires every checkout file the PDB names to be listed by one of
//!    those dep-info files, and records the listed files that compile to no
//!    code (no checksum in the PDB: an `include_str!` input, a module of
//!    declarations only), which only the dep-info freshness rule covers;
//! 6. records, as unverified (round 6, review Low), every registry package
//!    of `rust/Cargo.lock` that the PDB does not show: no file checksum of
//!    it was checked against the disk and no module was linked from it.
//!    These are the proc-macro crates (`serde_derive`, `thiserror-impl`:
//!    their code runs inside rustc and is never in this binary, so its PDB
//!    cannot verify them) and any locked package this target does not
//!    build. They are named, never silently absent.
//!
//! The result ([`Provenance`]) goes into the scorecard header: the dep-info
//! file set, the SHA-256 over every listed source as it is now, the counts
//! of checked checksums and classified modules, and the no-code files. It
//! holds no host path.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};

use crate::build::msvc::plain_path;
use crate::build::{hex, sha256_hex};
use crate::identity::pdb::{CHECKSUM_SHA256, MsfLimits, Pdb, PdbLimits};

/// The rustc commit the build script read from `rustc -vV`
/// (`identity_build.rs`); the toolchain library paths the PDB names must
/// carry it.
pub const BUILD_RUSTC_COMMIT: &str = env!("ALETHEIA_SCORER_RUSTC_COMMIT");

/// The sysroot of that rustc (`rustc --print sysroot`, `identity_build.rs`).
pub const BUILD_RUSTC_SYSROOT: &str = env!("ALETHEIA_SCORER_RUSTC_SYSROOT");
/// The target triple the scorer was built for.
pub const BUILD_TARGET: &str = env!("ALETHEIA_SCORER_TARGET");

/// The workspace crates a scorer binary must link.
pub const REQUIRED_CRATES: [&str; 2] = ["aletheia_core", "aletheia_corpus"];
/// Largest registry or natvis source hashed, in bytes.
const MAX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

/// Largest binary read for its CodeView record, in bytes.
const MAX_BINARY_BYTES: u64 = 512 * 1024 * 1024;
/// The container limits for the scorer's own debug PDB (a debug test
/// binary's PDB is larger than any corpus PDB and has type streams above
/// the corpus reader's 64 MiB stream limit).
const BINARY_PDB: MsfLimits = MsfLimits {
    file_bytes: 2 * 1024 * 1024 * 1024 - 1,
    stream_bytes: 1024 * 1024 * 1024,
};
/// Most file checksum entries read over the whole PDB.
const MAX_CHECKSUMS: usize = 20_000_000;
/// Largest dep-info file read, in bytes.
const MAX_DEP_INFO_BYTES: u64 = 16 * 1024 * 1024;

/// The provenance of one scorer binary (see the module documentation).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    /// The binary's file name.
    pub binary: String,
    /// The CodeView GUID (hex, file byte order) and age the binary and its
    /// PDB share, as `guid:age`.
    pub pdb: String,
    /// File checksum entries of this checkout the PDB holds, each compared
    /// with the file as it is now.
    pub checked_checksums: u32,
    /// Those of them with an older SHA-256 than the file (objects that
    /// incremental compilation reused; every such file also has an entry
    /// with its current SHA-256). Zero for a non-incremental build.
    pub stale_checksums: u32,
    /// File checksum entries of the toolchain's library sources, its
    /// vendored packages, and locked registry packages (the sum of the
    /// three counts below).
    pub dependency_checksums: u32,
    /// `/rustc/<commit>/` entries.
    #[serde(default)]
    pub toolchain_checksums: u32,
    /// `/rust/deps/` entries (vendored by the toolchain's standard library).
    #[serde(default)]
    pub vendored_checksums: u32,
    /// Registry entries, each SHA-256 equal to the file on disk.
    #[serde(default)]
    pub registry_checksums: u32,
    /// DBI modules by origin (`target`, `rustc_symbols`, `sysroot`,
    /// `registry`, `system`, `linker`).
    #[serde(default)]
    pub modules: BTreeMap<String, u32>,
    /// The linker module's natvis files, each SHA-256 equal to the file on
    /// disk.
    #[serde(default)]
    pub linker_files: u32,
    /// Checkout-relative files the dep-info lists that have no checksum in
    /// the PDB (they compile to no code), sorted.
    #[serde(default)]
    pub no_code: Vec<String>,
    /// `<name>-<version>` of every locked registry package the PDB does not
    /// verify (no checked file checksum, no linked module): the proc-macro
    /// crates and packages this target does not build, sorted.
    #[serde(default)]
    pub unverified_registry: Vec<String>,
    /// The dep-info of each linked workspace crate and of the binary, by
    /// crate name.
    pub dep_info: Vec<DepInfoDigest>,
    /// SHA-256 over the dep-info set: per entry, in order,
    /// `crate NUL file NUL linked_as NUL sources NUL sources_sha256 LF`.
    pub dep_info_sha256: String,
}

/// One dep-info file of [`Provenance::dep_info`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepInfoDigest {
    pub crate_name: String,
    /// The dep-info file name (`<crate>-<hash>.d`).
    pub file: String,
    /// `rlib` (a linked library) or `binary` (the binary's own crate).
    pub linked_as: String,
    /// Sources it lists.
    pub sources: u32,
    /// SHA-256 over the listed sources as they are now: per source in path
    /// order, `checkout-relative path NUL sha256 LF`.
    pub sources_sha256: String,
}

/// Where a file checksum path of the PDB lies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathClass {
    /// The toolchain's library sources (`/rustc/<the build's commit>/`).
    Toolchain,
    /// A package the toolchain's standard library vendors
    /// (`/rust/deps/<package>/...`): accepted only with the evidence of the
    /// sysroot's own objects ([`verify_binary`]).
    Vendored { package: String },
    /// A file of a locked package in the cargo registry source directory:
    /// its path (normalized), whose SHA-256 must be the checksum's.
    Registry { file: String },
    /// A file of this checkout, by checkout-relative path (`/`-separated).
    Checkout(String),
    /// Anything else, with the reason.
    Foreign(String),
}

/// What [`classify`] compares paths against.
#[derive(Debug, Clone)]
pub struct Context {
    /// This checkout's root (plain, `\`-separated).
    pub checkout: String,
    /// The rustc commit of the build ([`BUILD_RUSTC_COMMIT`]).
    pub rustc_commit: String,
    /// `<name>-<version>` of every registry package in `rust/Cargo.lock`.
    pub registry_packages: BTreeSet<String>,
    /// The cargo registry source directory, `<CARGO_HOME>\registry\src`
    /// (normalized), when it exists.
    pub registry_src: Option<String>,
    /// The build's rustc sysroot ([`BUILD_RUSTC_SYSROOT`], normalized).
    pub sysroot: String,
    /// The target triple ([`BUILD_TARGET`]).
    pub target: String,
    /// The located MSVC toolchain's library directories (MSVC `lib\x64`,
    /// the SDK `ucrt\x64` and `um\x64`), normalized; empty when none was
    /// located (system modules are then refused).
    pub system_libraries: Vec<String>,
}

impl Context {
    /// The context of the checkout at `root`: its `rust/Cargo.lock`
    /// registry packages, the build's rustc commit and sysroot, the cargo
    /// registry source directory (`CARGO_HOME`, else `%USERPROFILE%\.cargo`),
    /// and the located MSVC toolchain's library directories.
    pub fn of_checkout(root: &Path) -> Result<Self, String> {
        let root = plain_path(
            &fs::canonicalize(root).map_err(|error| format!("{}: {error}", root.display()))?,
        );
        let lock = root.join("rust").join("Cargo.lock");
        let text =
            fs::read_to_string(&lock).map_err(|error| format!("{}: {error}", lock.display()))?;
        let cargo_home = std::env::var_os("CARGO_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var_os("USERPROFILE").map(|home| Path::new(&home).join(".cargo"))
            });
        let registry_src = cargo_home
            .map(|home| home.join("registry").join("src"))
            .filter(|path| path.is_dir())
            .and_then(|path| fs::canonicalize(path).ok())
            .map(|path| normalize(&plain_path(&path).to_string_lossy()));
        let system_libraries = crate::build::msvc::MsvcToolchain::locate()
            .ok()
            .flatten()
            .map(|toolchain| {
                toolchain
                    .library_dirs
                    .iter()
                    .map(|dir| normalize(&plain_path(dir).to_string_lossy()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            checkout: normalize(&root.to_string_lossy()),
            rustc_commit: BUILD_RUSTC_COMMIT.to_owned(),
            registry_packages: registry_packages(&text),
            registry_src,
            sysroot: normalize(BUILD_RUSTC_SYSROOT),
            target: BUILD_TARGET.to_owned(),
            system_libraries,
        })
    }

    /// `<sysroot>\lib\rustlib\<target>\lib`.
    fn sysroot_libraries(&self) -> String {
        format!("{}\\lib\\rustlib\\{}\\lib", self.sysroot, self.target)
    }

    /// `<sysroot>\lib\rustlib\etc` (the natvis files).
    fn sysroot_etc(&self) -> String {
        format!("{}\\lib\\rustlib\\etc", self.sysroot)
    }

    /// The `<name>-<version>` of the locked package whose registry file
    /// `path` (normalized) is, when it is one ([`Self::registry_file`]).
    fn registry_package(&self, path: &str) -> Option<String> {
        self.registry_file(path).ok().flatten()?;
        let rest = inside(path, self.registry_src.as_deref()?)?;
        rest.split('/').nth(1).map(str::to_owned)
    }

    /// The registry file of `path` (normalized), when it lies in the
    /// directory of a locked package: `<registry_src>\<index>\<name>-
    /// <version>\<file...>`, compared by component. `Err` names why not.
    fn registry_file(&self, path: &str) -> Result<Option<String>, String> {
        let Some(src) = &self.registry_src else {
            return Ok(None);
        };
        let Some(rest) = inside(path, src) else {
            return Ok(None);
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if parts.len() < 3 || parts.iter().any(|part| part.is_empty()) {
            return Err(format!("{path} is not a file of a package in the registry"));
        }
        if !self.registry_packages.contains(parts[1]) {
            return Err(format!(
                "registry package {} is not in Cargo.lock",
                parts[1]
            ));
        }
        Ok(Some(path.to_owned()))
    }
}

/// `<name>-<version>` of every `[[package]]` of a `Cargo.lock` whose
/// source is a registry.
pub fn registry_packages(lock: &str) -> BTreeSet<String> {
    let mut packages = BTreeSet::new();
    for block in lock.split("[[package]]").skip(1) {
        let field = |key: &str| {
            block.lines().find_map(|line| {
                let value = line
                    .trim()
                    .strip_prefix(key)?
                    .trim_start()
                    .strip_prefix('=')?;
                Some(value.trim().trim_matches('"').to_owned())
            })
        };
        if let (Some(name), Some(version), Some(source)) =
            (field("name"), field("version"), field("source"))
            && source.starts_with("registry+")
        {
            packages.insert(format!("{name}-{version}"));
        }
    }
    packages
}

/// `text` with `/` turned into `\`, empty and `.` components dropped, and
/// `..` applied lexically (never above the first component). A leading
/// `\` is kept.
pub fn normalize(text: &str) -> String {
    let text = text.replace('/', "\\");
    let rooted = text.starts_with('\\');
    let mut parts: Vec<&str> = Vec::new();
    for part in text.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                if parts.len() > 1 || (parts.len() == 1 && !parts[0].ends_with(':')) {
                    parts.pop();
                }
            }
            other => parts.push(other),
        }
    }
    let joined = parts.join("\\");
    if rooted {
        format!("\\{joined}")
    } else {
        joined
    }
}

/// `path` relative to `root` (both normalized), compared without case, as
/// a `/`-separated path; `None` when `path` is not inside `root`.
fn inside(path: &str, root: &str) -> Option<String> {
    let lower_path = path.to_ascii_lowercase();
    let lower_root = root.to_ascii_lowercase();
    let rest = lower_path.strip_prefix(&lower_root)?.strip_prefix('\\')?;
    if rest.is_empty() {
        return None;
    }
    let start = path.len() - rest.len();
    Some(path[start..].replace('\\', "/"))
}

fn is_absolute(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with(['\\', '/'])
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// Classifies one file checksum path of the PDB.
pub fn classify(path: &str, context: &Context) -> PathClass {
    let normalized = normalize(path);
    let lower = normalized.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\rustc\\") {
        let commit = rest.split('\\').next().unwrap_or_default();
        return if !context.rustc_commit.is_empty() && commit == context.rustc_commit {
            PathClass::Toolchain
        } else {
            PathClass::Foreign(format!(
                "toolchain sources of rustc {commit}, not the build's {}",
                context.rustc_commit
            ))
        };
    }
    if lower.starts_with("\\rust\\deps\\") {
        // Vendored sources carry no commit in their path: they are the
        // build's only through its rustc commit and the sysroot's objects.
        if context.rustc_commit.is_empty() {
            return PathClass::Foreign(
                "vendored toolchain sources, but the build's rustc commit is unknown".to_owned(),
            );
        }
        let mut parts = normalized["\\rust\\deps\\".len()..].split('\\');
        let package = parts.next().unwrap_or_default();
        return if package.is_empty() || parts.next().is_none() {
            PathClass::Foreign("a vendored path without a package file".to_owned())
        } else {
            PathClass::Vendored {
                package: package.to_owned(),
            }
        };
    }
    if let Some(relative) = inside(&normalized, &context.checkout) {
        return PathClass::Checkout(relative);
    }
    match context.registry_file(&normalized) {
        Ok(Some(file)) => return PathClass::Registry { file },
        Ok(None) => {}
        Err(why) => return PathClass::Foreign(why),
    }
    PathClass::Foreign(
        "outside this checkout, the toolchain, and the cargo registry source directory".to_owned(),
    )
}

/// Where a DBI module's object came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectClass {
    /// This target directory or its `deps`.
    Target,
    /// rustc's `deps\rustc<tmp>\symbols.o`.
    RustcSymbols,
    /// The build's sysroot library directory (the standard library).
    Sysroot,
    /// A locked package's directory in the cargo registry.
    Registry,
    /// The located MSVC or Windows SDK library directories.
    System,
    /// The linker's own module (`* Linker *`, no object).
    Linker,
    /// Anything else, with the reason.
    Foreign(String),
}

/// The directory part of a normalized path (`""` when it has none).
fn parent(path: &str) -> &str {
    path.rsplit_once('\\').map_or("", |(dir, _)| dir)
}

/// Classifies one DBI module by its object path; `target` and `deps` are
/// the binary's directory and its `deps` (normalized).
pub fn classify_object(
    name: &str,
    object: &str,
    context: &Context,
    target: &str,
    deps: &str,
) -> ObjectClass {
    if object.is_empty() {
        return if name == "* Linker *" {
            ObjectClass::Linker
        } else {
            ObjectClass::Foreign(format!("module {name} has no object"))
        };
    }
    let path = normalize(object);
    let dir = parent(&path).to_ascii_lowercase();
    if dir == target.to_ascii_lowercase() || dir == deps.to_ascii_lowercase() {
        return ObjectClass::Target;
    }
    let file = path.rsplit('\\').next().unwrap_or_default();
    let above = parent(&dir);
    if (above == target.to_ascii_lowercase() || above == deps.to_ascii_lowercase())
        && dir
            .rsplit('\\')
            .next()
            .is_some_and(|tmp| tmp.starts_with("rustc") && tmp.len() > "rustc".len())
        && file.eq_ignore_ascii_case("symbols.o")
    {
        return ObjectClass::RustcSymbols;
    }
    if dir == context.sysroot_libraries().to_ascii_lowercase() {
        return ObjectClass::Sysroot;
    }
    match context.registry_file(&path) {
        Ok(Some(_)) => return ObjectClass::Registry,
        Ok(None) => {}
        Err(why) => return ObjectClass::Foreign(why),
    }
    if context
        .system_libraries
        .iter()
        .any(|library| dir == library.to_ascii_lowercase())
    {
        return ObjectClass::System;
    }
    ObjectClass::Foreign(
        "outside this target directory, the build's sysroot, the cargo registry, and the located MSVC and SDK libraries"
            .to_owned(),
    )
}

/// A parsed dep-info file: the targets of its rules with prerequisites, and
/// every prerequisite, in first-seen order without repeats.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DepInfo {
    pub targets: Vec<String>,
    pub sources: Vec<String>,
}

/// Parses rustc's Makefile-style dep-info: `target: prerequisite ...` rules
/// (a space inside a path is written `\ `), empty `path:` rules, and `#`
/// comment lines (`# env-dep:`), which are skipped.
pub fn parse_dep_info(text: &str) -> Result<DepInfo, String> {
    let mut info = DepInfo::default();
    let mut seen = BTreeSet::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        // The rule separator is a colon followed by a space or the end of
        // the line (a drive letter's colon is followed by a separator).
        let bytes = line.as_bytes();
        let separator = (0..bytes.len())
            .find(|&at| bytes[at] == b':' && (at + 1 == bytes.len() || bytes[at + 1] == b' '))
            .ok_or_else(|| format!("dep-info line without a rule: {line:?}"))?;
        let target = line[..separator].replace("\\ ", " ");
        let mut prerequisites = Vec::new();
        let mut current = String::new();
        let mut chars = line[separator + 1..].chars().peekable();
        while let Some(ch) = chars.next() {
            match ch {
                '\\' if chars.peek() == Some(&' ') => {
                    chars.next();
                    current.push(' ');
                }
                ' ' => {
                    if !current.is_empty() {
                        prerequisites.push(std::mem::take(&mut current));
                    }
                }
                other => current.push(other),
            }
        }
        if !current.is_empty() {
            prerequisites.push(current);
        }
        if prerequisites.is_empty() {
            continue;
        }
        info.targets.push(target);
        for item in prerequisites {
            if seen.insert(item.clone()) {
                info.sources.push(item);
            }
        }
    }
    if info.targets.is_empty() {
        return Err("dep-info without a rule".to_owned());
    }
    Ok(info)
}

/// Whether the checkout-relative path `relative` lies in one of the
/// scorer's source sets ([`super::source_set::SETS`]).
pub fn covered(relative: &str) -> bool {
    let lower = relative.to_ascii_lowercase();
    super::source_set::SETS.iter().any(|set| {
        let set = set.to_ascii_lowercase();
        lower == set
            || lower
                .strip_prefix(&set)
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

/// The checkout-relative path of every source `info` lists. A relative
/// source is relative to `workspace` (the directory rustc ran in, this
/// checkout's `rust`). Refuses a source outside `checkout` (another
/// worktree) or outside the scorer's source sets.
pub fn check_dep_info(
    info: &DepInfo,
    workspace: &str,
    checkout: &str,
    name: &str,
) -> Result<Vec<String>, String> {
    let mut relative = Vec::with_capacity(info.sources.len());
    for source in &info.sources {
        let absolute = if is_absolute(source) {
            normalize(source)
        } else {
            normalize(&format!("{workspace}\\{source}"))
        };
        let Some(path) = inside(&absolute, checkout) else {
            return Err(format!(
                "the dep-info {name} lists {source}, outside this checkout {checkout}"
            ));
        };
        if !covered(&path) {
            return Err(format!(
                "the dep-info {name} lists {path}, which no scorer source set covers"
            ));
        }
        relative.push(path);
    }
    Ok(relative)
}

/// The CodeView `RSDS` record of a PE image: GUID (file order), age, and
/// PDB path.
pub fn codeview(bytes: &[u8]) -> Result<([u8; 16], u32, String), String> {
    let u16_at = |at: usize| {
        bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or("truncated image")
    };
    let u32_at = |at: usize| {
        bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or("truncated image")
    };
    if u16_at(0)? != 0x5a4d {
        return Err("not an MZ image".to_owned());
    }
    let pe = u32_at(0x3c)? as usize;
    if u32_at(pe)? != 0x0000_4550 {
        return Err("no PE signature".to_owned());
    }
    let optional = pe + 24;
    if u16_at(optional)? != 0x20b {
        return Err("not PE32+".to_owned());
    }
    let directories = u32_at(optional + 108)? as usize;
    if directories <= 6 {
        return Err("no debug directory".to_owned());
    }
    let (rva, size) = (
        u32_at(optional + 112 + 6 * 8)? as usize,
        u32_at(optional + 112 + 6 * 8 + 4)? as usize,
    );
    let sections = usize::from(u16_at(pe + 6)?);
    let table = optional + usize::from(u16_at(pe + 20)?);
    let mut offset = None;
    for index in 0..sections.min(96) {
        let at = table + index * 40;
        let virtual_size = u32_at(at + 8)? as usize;
        let virtual_address = u32_at(at + 12)? as usize;
        let raw_size = u32_at(at + 16)? as usize;
        let raw = u32_at(at + 20)? as usize;
        if rva >= virtual_address && rva + size <= virtual_address + virtual_size.max(raw_size) {
            offset = Some(raw + (rva - virtual_address));
            break;
        }
    }
    let offset = offset.ok_or("the debug directory is in no section")?;
    for entry in 0..size / 28 {
        let at = offset + entry * 28;
        if u32_at(at + 12)? != 2 {
            continue;
        }
        let length = u32_at(at + 16)? as usize;
        let data = u32_at(at + 24)? as usize;
        let record = bytes
            .get(data..data + length)
            .ok_or("truncated CodeView record")?;
        if record.len() < 25 || &record[..4] != b"RSDS" {
            return Err("the CodeView record is not RSDS".to_owned());
        }
        let guid: [u8; 16] = record[4..20].try_into().map_err(|_| "GUID")?;
        let age = u32::from_le_bytes([record[20], record[21], record[22], record[23]]);
        let path = &record[24..];
        let end = path
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(path.len());
        let path = std::str::from_utf8(&path[..end]).map_err(|_| "PDB path is not UTF-8")?;
        return Ok((guid, age, path.to_owned()));
    }
    Err("no CodeView debug entry".to_owned())
}

fn modified(path: &Path) -> Result<SystemTime, String> {
    fs::metadata(path)
        .and_then(|meta| meta.modified())
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn read_bounded(path: &Path, limit: u64) -> Result<Vec<u8>, String> {
    let size = fs::metadata(path)
        .map_err(|error| format!("{}: {error}", path.display()))?
        .len();
    if size > limit {
        return Err(format!("{} is larger than {limit} bytes", path.display()));
    }
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}

/// How a DBI module reached the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Origin {
    /// A member of `lib<crate>-<hash>.rlib` in the target directory.
    Rlib { name: String, hash: String },
    /// One of the binary's own objects.
    Own,
}

/// `(crate, hash)` of `lib<crate>-<hash>.rlib`.
fn rlib_name(file: &str) -> Option<(String, String)> {
    let stem = file.strip_prefix("lib")?.strip_suffix(".rlib")?;
    let (name, hash) = stem.rsplit_once('-')?;
    (!name.is_empty() && !hash.is_empty()).then(|| (name.to_owned(), hash.to_owned()))
}

/// [`verify_binary`] of the running executable.
pub fn verify_running_binary(checkout: &Path) -> Result<Provenance, String> {
    let exe = std::env::current_exe().map_err(|error| format!("current_exe: {error}"))?;
    verify_binary(&exe, checkout)
}

/// Checks what was compiled into the binary at `exe` against the checkout
/// at `checkout` (see the module documentation) and returns its
/// provenance, or why it is refused.
pub fn verify_binary(exe: &Path, checkout: &Path) -> Result<Provenance, String> {
    let context = Context::of_checkout(checkout)?;
    let exe =
        plain_path(&fs::canonicalize(exe).map_err(|error| format!("{}: {error}", exe.display()))?);
    let exe_dir = exe
        .parent()
        .ok_or("the binary has no directory")?
        .to_path_buf();
    let exe_dir_text = normalize(&exe_dir.to_string_lossy());
    let deps_text = format!("{exe_dir_text}\\deps");
    let binary = exe
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .ok_or("the binary has no file name")?;
    let stem = exe
        .file_stem()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let exe_bytes = read_bounded(&exe, MAX_BINARY_BYTES)?;
    let exe_time = modified(&exe)?;
    let (guid, age, pdb_path) = codeview(&exe_bytes).map_err(|why| format!("{binary}: {why}"))?;
    drop(exe_bytes);
    // The PDB the record names, in the binary's directory or its deps.
    let pdb_name = normalize(&pdb_path)
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_owned();
    let in_target = |path: &str| {
        let parent = path
            .rsplit_once('\\')
            .map_or("", |(dir, _)| dir)
            .to_ascii_lowercase();
        parent == exe_dir_text.to_ascii_lowercase() || parent == deps_text.to_ascii_lowercase()
    };
    let pdb_file = [
        PathBuf::from(&pdb_path),
        exe_dir.join(&pdb_name),
        exe_dir.join("deps").join(&pdb_name),
    ]
    .into_iter()
    .find(|path| path.is_file() && in_target(&normalize(&path.to_string_lossy())))
    .ok_or_else(|| format!("{binary}: its PDB {pdb_path} is not beside it"))?;
    let pdb_bytes = read_bounded(&pdb_file, BINARY_PDB.file_bytes as u64)?;
    let limits = PdbLimits {
        file_checksums: MAX_CHECKSUMS,
        ..PdbLimits::default()
    };
    let pdb = Pdb::parse_bounded(&pdb_bytes, BINARY_PDB, limits)
        .map_err(|error| format!("{}: {error}", pdb_file.display()))?;
    let info = pdb
        .info()
        .map_err(|error| format!("{}: {error}", pdb_file.display()))?;
    if info.guid != guid || info.age != age {
        return Err(format!(
            "{}: GUID {} age {} is not the binary's GUID {} age {age}",
            pdb_file.display(),
            hex(&info.guid),
            info.age,
            hex(&guid)
        ));
    }

    // Every module linked from this target directory.
    let mut current: BTreeMap<String, String> = BTreeMap::new();
    let mut hash_of = |relative: &str| -> Result<String, String> {
        if let Some(hash) = current.get(relative) {
            return Ok(hash.clone());
        }
        let path = Path::new(&context.checkout).join(relative);
        let bytes = fs::read(&path).map_err(|error| format!("{}: {error}", path.display()))?;
        let hash = sha256_hex(&bytes);
        current.insert(relative.to_owned(), hash.clone());
        Ok(hash)
    };
    let mut crates: BTreeMap<String, BTreeSet<(String, bool)>> = BTreeMap::new();
    // Per checkout file (lowercase): its path, whether some entry has its
    // current SHA-256, and the first entry's SHA-256.
    let mut compiled: BTreeMap<String, (String, bool, String)> = BTreeMap::new();
    let (mut checked, mut stale) = (0u32, 0u32);
    let (mut toolchain, mut vendored_count, mut registry) = (0u32, 0u32, 0u32);
    let mut linker_files = 0u32;
    let mut module_counts: BTreeMap<String, u32> = BTreeMap::new();
    // The sysroot's own vendored entries (lowercase path to SHA-256) and
    // packages, and the other modules' vendored entries to check against
    // them once every module is read.
    let mut sysroot_vendored: BTreeMap<String, String> = BTreeMap::new();
    let mut sysroot_packages: BTreeSet<String> = BTreeSet::new();
    let mut vendored: Vec<(String, String, String, String)> = Vec::new();
    let mut verified: BTreeMap<String, String> = BTreeMap::new();
    // The registry packages the PDB shows: a checked file or a module.
    let mut registry_seen: BTreeSet<String> = BTreeSet::new();
    let foreign = |module: &crate::identity::pdb::Module, why: &str| {
        format!(
            "{binary} links {} ({}): {why}; refused (this checkout is {})",
            module.name, module.object, context.checkout
        )
    };
    for module in pdb.modules() {
        let object = normalize(&module.object);
        let class = classify_object(
            &module.name,
            &module.object,
            &context,
            &exe_dir_text,
            &deps_text,
        );
        let label = match &class {
            ObjectClass::Target => "target",
            ObjectClass::RustcSymbols => "rustc_symbols",
            ObjectClass::Sysroot => "sysroot",
            ObjectClass::Registry => "registry",
            ObjectClass::System => "system",
            ObjectClass::Linker => "linker",
            ObjectClass::Foreign(why) => return Err(foreign(module, why)),
        };
        *module_counts.entry(label.to_owned()).or_insert(0) += 1;
        if class == ObjectClass::Registry
            && let Some(package) = context.registry_package(&object)
        {
            registry_seen.insert(package);
        }
        let file = object.rsplit('\\').next().unwrap_or_default();
        let origin = match class {
            // Prebuilt Microsoft objects: their checksums name Microsoft's
            // build machine and are not this build's to check.
            ObjectClass::System => continue,
            ObjectClass::Target => {
                if let Some((name, hash)) = rlib_name(file) {
                    Some(Origin::Rlib { name, hash })
                } else if file.ends_with(".rcgu.o") {
                    Some(Origin::Own)
                } else {
                    return Err(foreign(
                        module,
                        "an object in the target directory that is neither a crate's rlib nor the binary's own",
                    ));
                }
            }
            _ => None,
        };
        let checksums = pdb
            .module_checksums(module)
            .map_err(|error| format!("{}: {error}", pdb_file.display()))?;
        if class == ObjectClass::Linker {
            // The natvis files the linker embedded: the sysroot's own,
            // each equal to the file on disk.
            let etc = context.sysroot_etc().to_ascii_lowercase();
            for checksum in checksums.values() {
                let path = normalize(
                    &pdb.name(checksum.name)
                        .map_err(|error| format!("{}: {error}", pdb_file.display()))?,
                );
                if parent(&path).to_ascii_lowercase() != etc {
                    return Err(foreign(
                        module,
                        &format!(
                            "the linker module names {path}, not a file of the sysroot's lib\\rustlib\\etc"
                        ),
                    ));
                }
                check_on_disk(&path, checksum.kind, &checksum.bytes, &mut verified)
                    .map_err(|why| format!("{binary} was linked with {why}; refused"))?;
                linker_files += 1;
            }
            continue;
        }
        let mut from_checkout = false;
        for checksum in checksums.values() {
            let path = pdb
                .name(checksum.name)
                .map_err(|error| format!("{}: {error}", pdb_file.display()))?;
            let path_class = classify(&path, &context);
            if class == ObjectClass::Sysroot {
                // The standard library's own objects: only the build's
                // toolchain sources and its vendored packages.
                match path_class {
                    PathClass::Toolchain => toolchain += 1,
                    PathClass::Vendored { package } => {
                        sysroot_packages.insert(package.to_ascii_lowercase());
                        sysroot_vendored
                            .insert(normalize(&path).to_ascii_lowercase(), hex(&checksum.bytes));
                        vendored_count += 1;
                    }
                    PathClass::Foreign(why) => {
                        return Err(foreign(module, &format!("compiled from {path}: {why}")));
                    }
                    _ => {
                        return Err(foreign(
                            module,
                            &format!("a sysroot object compiled from {path}"),
                        ));
                    }
                }
                continue;
            }
            match path_class {
                PathClass::Toolchain => toolchain += 1,
                PathClass::Vendored { package } => {
                    vendored.push((
                        normalize(&path).to_ascii_lowercase(),
                        package.to_ascii_lowercase(),
                        hex(&checksum.bytes),
                        module.name.clone(),
                    ));
                    vendored_count += 1;
                }
                PathClass::Registry { file } => {
                    check_on_disk(&file, checksum.kind, &checksum.bytes, &mut verified).map_err(
                        |why| {
                            format!(
                                "{binary} links {}, compiled from {why}; refused",
                                module.name
                            )
                        },
                    )?;
                    if let Some(package) = context.registry_package(&file) {
                        registry_seen.insert(package);
                    }
                    registry += 1;
                }
                PathClass::Checkout(relative) => {
                    if checksum.kind != CHECKSUM_SHA256 {
                        return Err(format!(
                            "{}: {relative} has checksum kind {}, not SHA-256",
                            module.name, checksum.kind
                        ));
                    }
                    let now = hash_of(&relative)?;
                    let entry = compiled.entry(relative.to_ascii_lowercase()).or_insert((
                        relative.clone(),
                        false,
                        hex(&checksum.bytes),
                    ));
                    if hex(&checksum.bytes) == now {
                        entry.1 = true;
                    } else {
                        stale += 1;
                    }
                    from_checkout = true;
                    checked += 1;
                }
                PathClass::Foreign(why) => {
                    return Err(format!(
                        "{binary} links {} ({}), compiled from {path}: {why}; refused (this checkout is {})",
                        module.name, module.object, context.checkout
                    ));
                }
            }
        }
        let Some(origin) = origin else {
            continue;
        };
        let (name, key) = match origin {
            Origin::Rlib { name, hash } => (name, (hash, true)),
            Origin::Own => {
                let (name, hash) = stem.rsplit_once('-').unwrap_or((stem.as_str(), ""));
                (name.replace('-', "_"), (hash.to_owned(), false))
            }
        };
        let entry = crates.entry(name).or_default();
        if from_checkout || !key.1 {
            entry.insert(key);
        }
    }
    // A vendored source is the build's only when the sysroot's own objects
    // (whose toolchain paths carry the build's commit) use the same
    // package, and name the file with the same SHA-256 when they name it.
    for (path, package, hash, module) in &vendored {
        if !sysroot_packages.contains(package) {
            return Err(format!(
                "{binary} links {module}, compiled from {path}: the build's sysroot vendors no {package}; refused"
            ));
        }
        if sysroot_vendored
            .get(path)
            .is_some_and(|known| known != hash)
        {
            return Err(format!(
                "{binary} links {module}, compiled from {path} with SHA-256 {hash}, not the sysroot's; refused"
            ));
        }
    }
    let dependencies = toolchain + vendored_count + registry;
    // An object incremental compilation reused keeps the checksum of the
    // source it was first compiled from (its spans did not move), so one
    // entry may be older than the file; but the file as it is now must have
    // been compiled into this binary.
    if let Some((relative, _, hash)) = compiled.values().find(|(_, current, _)| !current) {
        return Err(format!(
            "{binary} was compiled from {relative} with SHA-256 {hash}, never from the checkout's {} (rebuild the scorer)",
            hash_of(relative)?
        ));
    }
    for name in REQUIRED_CRATES {
        match crates.get(name).map(BTreeSet::len) {
            Some(1) => {}
            Some(0) | None => {
                return Err(format!(
                    "{binary} does not link {name} compiled from this checkout"
                ));
            }
            Some(count) => return Err(format!("{binary} links {count} builds of {name}")),
        }
    }

    // The dep-info of every crate compiled from this checkout.
    let workspace = format!("{}\\rust", context.checkout);
    let mut dep_info = Vec::new();
    let mut listed: BTreeMap<String, String> = BTreeMap::new();
    for (name, builds) in &crates {
        for (hash, rlib) in builds {
            let file = if *rlib {
                format!("{name}-{hash}.d")
            } else {
                format!("{stem}.d")
            };
            let dir = if exe_dir.join(&file).is_file() {
                exe_dir.clone()
            } else {
                exe_dir.join("deps")
            };
            let path = dir.join(&file);
            let text = String::from_utf8(read_bounded(&path, MAX_DEP_INFO_BYTES)?)
                .map_err(|_| format!("{file} is not UTF-8"))?;
            let parsed = parse_dep_info(&text).map_err(|why| format!("{file}: {why}"))?;
            if *rlib {
                let rlib_path =
                    normalize(&dir.join(format!("lib{name}-{hash}.rlib")).to_string_lossy())
                        .to_ascii_lowercase();
                if !parsed
                    .targets
                    .iter()
                    .any(|target| normalize(target).to_ascii_lowercase() == rlib_path)
                {
                    return Err(format!("{file} does not describe lib{name}-{hash}.rlib"));
                }
            }
            let sources = check_dep_info(&parsed, &workspace, &context.checkout, &file)?;
            let written = modified(&path)?;
            if written > exe_time {
                return Err(format!(
                    "{file} was written after {binary} was linked (rebuild the scorer)"
                ));
            }
            let mut manifest = Vec::new();
            let mut ordered: Vec<&String> = sources.iter().collect();
            ordered.sort();
            ordered.dedup();
            for relative in &ordered {
                let source = Path::new(&context.checkout).join(relative);
                if modified(&source)? > written {
                    return Err(format!(
                        "{relative} changed after {file} was written (rebuild the scorer)"
                    ));
                }
                let hash = hash_of(relative)?;
                manifest.extend_from_slice(relative.as_bytes());
                manifest.push(0);
                manifest.extend_from_slice(hash.as_bytes());
                manifest.push(b'\n');
                listed.insert(relative.to_ascii_lowercase(), (*relative).clone());
            }
            dep_info.push(DepInfoDigest {
                crate_name: name.clone(),
                file,
                linked_as: if *rlib { "rlib" } else { "binary" }.to_owned(),
                sources: ordered.len() as u32,
                sources_sha256: sha256_hex(&manifest),
            });
        }
    }
    if let Some(missing) = compiled.keys().find(|path| !listed.contains_key(*path)) {
        return Err(format!(
            "{missing} is compiled into {binary} but no dep-info lists it"
        ));
    }
    // The listed files with no checksum compile to no code.
    let no_code: Vec<String> = listed
        .iter()
        .filter(|(lower, _)| !compiled.contains_key(*lower))
        .map(|(_, relative)| relative.clone())
        .collect();
    let unverified_registry = unverified_registry(&context.registry_packages, &registry_seen);
    Ok(Provenance {
        binary,
        pdb: format!("{}:{age}", hex(&guid)),
        checked_checksums: checked,
        stale_checksums: stale,
        dependency_checksums: dependencies,
        toolchain_checksums: toolchain,
        vendored_checksums: vendored_count,
        registry_checksums: registry,
        modules: module_counts,
        linker_files,
        no_code,
        unverified_registry,
        dep_info_sha256: dep_info_digest(&dep_info),
        dep_info,
    })
}

/// The locked registry packages (`<name>-<version>`) that `seen` (the
/// packages the PDB verified a file of or linked a module from) does not
/// hold, sorted: [`Provenance::unverified_registry`].
pub fn unverified_registry(locked: &BTreeSet<String>, seen: &BTreeSet<String>) -> Vec<String> {
    locked
        .iter()
        .filter(|package| !seen.contains(*package))
        .cloned()
        .collect()
}

/// Refuses unless the checksum entry for `file` (of kind `kind`, digest
/// `bytes`) is a SHA-256 equal to the file on disk now. `cache` holds the
/// hashes already taken, by lowercase path.
pub fn check_on_disk(
    file: &str,
    kind: u8,
    bytes: &[u8],
    cache: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    if kind != CHECKSUM_SHA256 {
        return Err(format!(
            "{file}, whose checksum kind is {kind}, not SHA-256"
        ));
    }
    let key = file.to_ascii_lowercase();
    let now = match cache.get(&key) {
        Some(hash) => hash.clone(),
        None => {
            let hash = sha256_hex(&read_bounded(Path::new(file), MAX_SOURCE_BYTES)?);
            cache.insert(key, hash.clone());
            hash
        }
    };
    if now != hex(bytes) {
        return Err(format!(
            "{file} with SHA-256 {}, but the file on disk is {now}",
            hex(bytes)
        ));
    }
    Ok(())
}

/// The rule for a scorecard binary ([`super::score`]): a non-incremental
/// build, so no checksum the PDB holds for a checkout file may be older
/// than the file ([`Provenance::stale_checksums`] is zero). The
/// at-least-one-current rule of [`verify_binary`] stays for incremental
/// development builds (tests, `score_rows`).
pub fn require_exact(provenance: &Provenance) -> Result<(), String> {
    if provenance.stale_checksums != 0 {
        return Err(format!(
            "{} holds {} stale file checksums (objects incremental compilation reused); build the scorer with CARGO_INCREMENTAL=0 for a scorecard",
            provenance.binary, provenance.stale_checksums
        ));
    }
    Ok(())
}

/// The digest of [`Provenance::dep_info`].
pub fn dep_info_digest(entries: &[DepInfoDigest]) -> String {
    let mut manifest = Vec::new();
    for entry in entries {
        for field in [
            entry.crate_name.as_str(),
            entry.file.as_str(),
            entry.linked_as.as_str(),
            &entry.sources.to_string(),
        ] {
            manifest.extend_from_slice(field.as_bytes());
            manifest.push(0);
        }
        manifest.extend_from_slice(entry.sources_sha256.as_bytes());
        manifest.push(b'\n');
    }
    sha256_hex(&manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> Context {
        Context {
            checkout: normalize(r"C:\Users\someone\Desktop\Aletheia"),
            rustc_commit: "88d9e12ae178fab0fb5cc050a94da85685d449ea".to_owned(),
            registry_packages: BTreeSet::from([
                "serde_core-1.0.229".to_owned(),
                "windows_x86_64_msvc-0.52.6".to_owned(),
            ]),
            registry_src: Some(normalize(r"C:\Users\someone\.cargo\registry\src")),
            sysroot: normalize(
                r"C:\Users\someone\.rustup\toolchains\1.98.0-x86_64-pc-windows-msvc",
            ),
            target: "x86_64-pc-windows-msvc".to_owned(),
            system_libraries: vec![
                normalize(r"C:\VS\VC\Tools\MSVC\14.44.35207\lib\x64"),
                normalize(r"C:\Kits\10\lib\10.0.26100.0\ucrt\x64"),
            ],
        }
    }

    const CHECKOUT: &str = r"C:\Users\someone\Desktop\Aletheia";
    const WORKSPACE: &str = r"C:\Users\someone\Desktop\Aletheia\rust";

    #[test]
    fn paths_normalize_lexically() {
        assert_eq!(
            normalize(r"C:\a\rust\aletheia-corpus\src\oracle\..\..\..\..\tools\corpus_oracle\x.py"),
            r"C:\a\tools\corpus_oracle\x.py"
        );
        assert_eq!(
            normalize("/rustc/abc/library\\std\\src\\rt.rs"),
            r"\rustc\abc\library\std\src\rt.rs"
        );
        assert_eq!(normalize(r"C:\..\x"), r"C:\x");
        assert_eq!(
            inside(r"c:\users\SOMEONE\desktop\aletheia\rust\x.rs", CHECKOUT).as_deref(),
            Some("rust/x.rs")
        );
        assert_eq!(
            inside(
                r"C:\Users\someone\Desktop\Aletheia-other\rust\x.rs",
                CHECKOUT
            ),
            None
        );
        assert_eq!(inside(CHECKOUT, CHECKOUT), None);
    }

    /// The path classes of a real PDB's checksum entries; anything else is
    /// refused.
    #[test]
    fn unverified_registry_packages_are_named() {
        let context = context();
        let file = normalize(
            r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229\src\de\mod.rs",
        );
        assert_eq!(
            context.registry_package(&file).as_deref(),
            Some("serde_core-1.0.229")
        );
        assert_eq!(
            context.registry_package(&normalize(r"C:\elsewhere\serde_core-1.0.229\lib.rs")),
            None
        );
        let seen = BTreeSet::from(["serde_core-1.0.229".to_owned()]);
        assert_eq!(
            unverified_registry(&context.registry_packages, &seen),
            ["windows_x86_64_msvc-0.52.6"]
        );
        assert_eq!(
            unverified_registry(&context.registry_packages, &BTreeSet::new()),
            ["serde_core-1.0.229", "windows_x86_64_msvc-0.52.6"]
        );
    }

    #[test]
    fn checksum_paths_are_classified() {
        let context = context();
        assert_eq!(
            classify(
                "/rustc/88d9e12ae178fab0fb5cc050a94da85685d449ea/library\\std\\src\\rt.rs",
                &context
            ),
            PathClass::Toolchain
        );
        assert_eq!(
            classify("/rust/deps\\hashbrown-0.17.1/src\\lib.rs", &context),
            PathClass::Vendored {
                package: "hashbrown-0.17.1".to_owned()
            }
        );
        assert_eq!(
            classify(
                r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229\src\de\mod.rs",
                &context
            ),
            PathClass::Registry {
                file: r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229\src\de\mod.rs".to_owned()
            }
        );
        assert_eq!(
            classify(
                r"C:\Users\someone\Desktop\Aletheia\rust\aletheia-core\src\lib.rs",
                &context
            ),
            PathClass::Checkout("rust/aletheia-core/src/lib.rs".to_owned())
        );
        for foreign in [
            r"D:\Aletheia-worktrees\claude-step1\rust\aletheia-core\src\lib.rs",
            "/rustc/0000000000000000000000000000000000000000/library\\std\\src\\rt.rs",
            r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-9.9.9\src\lib.rs",
            r"C:\Users\someone\Desktop\Aletheia-copy\rust\aletheia-core\src\lib.rs",
            r"aletheia-core\src\lib.rs",
            // Review L3: a registry path is the actual registry source
            // directory's, by component, never a substring match.
            r"D:\elsewhere\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229\src\lib.rs",
            r"C:\Users\someone\.cargo\registry\src\serde_core-1.0.229\lib.rs",
            r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229",
            r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde-1.0.229\src\lib.rs",
            r"C:\Users\someone\.cargo\registry\src-other\index\serde_core-1.0.229\src\lib.rs",
            "/rust/deps",
            "/rust/deps/hashbrown-0.17.1",
        ] {
            assert!(
                matches!(classify(foreign, &context), PathClass::Foreign(_)),
                "{foreign}"
            );
        }
        // Without the build's rustc commit, neither toolchain nor vendored
        // sources are the build's.
        let mut unknown = context.clone();
        unknown.rustc_commit.clear();
        for path in [
            "/rust/deps/hashbrown-0.17.1/src/lib.rs",
            "/rustc/88d9e12ae178fab0fb5cc050a94da85685d449ea/library/core/src/lib.rs",
        ] {
            assert!(
                matches!(classify(path, &unknown), PathClass::Foreign(_)),
                "{path}"
            );
        }
        // Without a registry source directory, nothing is a registry file.
        let mut no_registry = context.clone();
        no_registry.registry_src = None;
        assert!(matches!(
            classify(
                r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\serde_core-1.0.229\src\de\mod.rs",
                &no_registry
            ),
            PathClass::Foreign(_)
        ));
    }

    /// Review L3: every DBI module is placed by its object, or refused.
    #[test]
    fn module_objects_are_classified_or_refused() {
        let context = context();
        let target = r"D:\target\debug\deps";
        let deps = r"D:\target\debug\deps\deps";
        let place =
            |name: &str, object: &str| classify_object(name, object, &context, target, deps);
        assert_eq!(
            place("x", r"D:\target\debug\deps\libaletheia_core-0123.rlib"),
            ObjectClass::Target
        );
        assert_eq!(
            place("x", r"D:\TARGET\debug\deps\deps\score-1.a.rcgu.o"),
            ObjectClass::Target
        );
        assert_eq!(
            place(
                r"D:\target\debug\deps\deps\rustcgiCM0a\symbols.o",
                r"D:\target\debug\deps\deps\rustcgiCM0a\symbols.o"
            ),
            ObjectClass::RustcSymbols
        );
        assert_eq!(
            place(
                "std.o",
                r"C:\Users\someone\.rustup\toolchains\1.98.0-x86_64-pc-windows-msvc\lib\rustlib\x86_64-pc-windows-msvc\lib\libstd-f01d16aa207effe6.rlib"
            ),
            ObjectClass::Sysroot
        );
        assert_eq!(
            place(
                "Import:ws2_32.dll",
                r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\windows_x86_64_msvc-0.52.6\lib\windows.0.52.0.lib"
            ),
            ObjectClass::Registry
        );
        assert_eq!(
            place(
                "Import:KERNEL32.dll",
                r"C:\Kits\10\lib\10.0.26100.0\ucrt\x64\ucrt.lib"
            ),
            ObjectClass::System
        );
        assert_eq!(place("* Linker *", ""), ObjectClass::Linker);
        for (name, object) in [
            ("y", ""),
            (
                "x",
                r"D:\Aletheia-worktrees\other\target\debug\deps\libaletheia_core-0123.rlib",
            ),
            ("x", r"D:\target\debug\build\cc-1\out\native.lib"),
            ("x", r"D:\target\debug\deps\deps\other\symbols.o"),
            ("x", r"D:\target\debug\deps\deps\rustc\symbols.o"),
            (
                "x",
                r"C:\Users\someone\.rustup\toolchains\nightly-x86_64-pc-windows-msvc\lib\rustlib\x86_64-pc-windows-msvc\lib\libstd-1.rlib",
            ),
            (
                "x",
                r"C:\Users\someone\.cargo\registry\src\index.crates.io-1949cf8c6b5b557f\windows_x86_64_msvc-0.48.0\lib\windows.lib",
            ),
            ("x", r"C:\VS\VC\Tools\MSVC\14.30.0\lib\x64\msvcrt.lib"),
            (
                "x",
                r"C:\VS\VC\Tools\MSVC\14.44.35207\lib\x64\sub\msvcrt.lib",
            ),
        ] {
            assert!(
                matches!(place(name, object), ObjectClass::Foreign(_)),
                "{name} {object}"
            );
        }
        // Without a located MSVC toolchain, system modules are refused.
        let mut bare = context.clone();
        bare.system_libraries.clear();
        assert!(matches!(
            classify_object(
                "x",
                r"C:\Kits\10\lib\10.0.26100.0\ucrt\x64\ucrt.lib",
                &bare,
                target,
                deps
            ),
            ObjectClass::Foreign(_)
        ));
    }

    const DEP_INFO: &str = "D:/target\\debug\\deps\\aletheia_corpus-0f3e.d: aletheia-corpus\\src\\lib.rs aletheia-corpus\\src\\build\\msvc.rs aletheia-corpus\\src\\build\\..\\..\\..\\test-support\\msvc.rs aletheia-corpus\\src\\oracle\\..\\..\\..\\..\\tools\\corpus_oracle\\oracle_child.py\n\nD:/target\\debug\\deps\\libaletheia_corpus-0f3e.rlib: aletheia-corpus\\src\\lib.rs aletheia-corpus\\src\\build\\msvc.rs aletheia-corpus\\src\\build\\..\\..\\..\\test-support\\msvc.rs aletheia-corpus\\src\\oracle\\..\\..\\..\\..\\tools\\corpus_oracle\\oracle_child.py\n\naletheia-corpus\\src\\lib.rs:\naletheia-corpus\\src\\build\\msvc.rs:\n\n# env-dep:ALETHEIA_SCORER_BUILD_IDENTITY=x\n";

    #[test]
    fn dep_info_is_parsed_and_resolved_inside_the_checkout() {
        let info = parse_dep_info(DEP_INFO).unwrap();
        assert_eq!(info.targets.len(), 2);
        assert_eq!(
            info.targets[1],
            "D:/target\\debug\\deps\\libaletheia_corpus-0f3e.rlib"
        );
        assert_eq!(info.sources.len(), 4);
        let relative = check_dep_info(&info, WORKSPACE, CHECKOUT, "x.d").unwrap();
        assert_eq!(
            relative,
            [
                "rust/aletheia-corpus/src/lib.rs",
                "rust/aletheia-corpus/src/build/msvc.rs",
                "rust/test-support/msvc.rs",
                "tools/corpus_oracle/oracle_child.py",
            ]
        );
        let spaced = parse_dep_info("t.d: a\\ b.rs c.rs\n").unwrap();
        assert_eq!(spaced.sources, ["a b.rs", "c.rs"]);
        assert!(parse_dep_info("# only a comment\n").is_err());
        assert!(parse_dep_info("no rule here\n").is_err());
    }

    /// Review M1: a dep-info naming another worktree's sources is refused,
    /// as is one that escapes the checkout through `..` or names a file no
    /// scorer source set covers.
    #[test]
    fn a_dep_info_naming_another_worktree_is_refused() {
        for (text, needle) in [
            (
                "t.d: aletheia-core\\src\\lib.rs D:/Aletheia-worktrees/claude-step1/rust/aletheia-core/src/lib.rs\n",
                "outside this checkout",
            ),
            (
                "t.d: D:\\Aletheia-worktrees\\claude-step1\\rust\\aletheia-core\\src\\decompile.rs\n",
                "outside this checkout",
            ),
            (
                "t.d: ..\\..\\Aletheia-other\\rust\\aletheia-core\\src\\lib.rs\n",
                "outside this checkout",
            ),
            (
                "t.d: aletheia-app\\src\\main.rs\n",
                "no scorer source set covers",
            ),
            (
                "t.d: ..\\docs\\native-analysis.md\n",
                "no scorer source set covers",
            ),
        ] {
            let info = parse_dep_info(text).unwrap();
            let error = check_dep_info(&info, WORKSPACE, CHECKOUT, "t.d").unwrap_err();
            assert!(error.contains(needle), "{text}: {error}");
        }
        // The same core file, relative to this checkout's workspace, passes.
        let info = parse_dep_info("t.d: aletheia-core\\src\\lib.rs\n").unwrap();
        assert_eq!(
            check_dep_info(&info, WORKSPACE, CHECKOUT, "t.d").unwrap(),
            ["rust/aletheia-core/src/lib.rs"]
        );
    }

    /// Review L3: a registry or natvis checksum must be a SHA-256 equal to
    /// the file on disk.
    #[test]
    fn registry_and_natvis_files_are_checked_on_disk() {
        let dir = std::env::temp_dir().join(format!("aletheia-on-disk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("lib.rs");
        fs::write(&file, b"pub fn f() {}\n").unwrap();
        let path = file.to_string_lossy().into_owned();
        let digest: Vec<u8> = (0..32)
            .map(|at| {
                u8::from_str_radix(&sha256_hex(b"pub fn f() {}\n")[2 * at..2 * at + 2], 16).unwrap()
            })
            .collect();
        let mut cache = BTreeMap::new();
        assert!(check_on_disk(&path, CHECKSUM_SHA256, &digest, &mut cache).is_ok());
        let mut other = digest.clone();
        other[0] ^= 1;
        let error = check_on_disk(&path, CHECKSUM_SHA256, &other, &mut cache).unwrap_err();
        assert!(error.contains("the file on disk is"), "{error}");
        let error = check_on_disk(&path, 1, &digest[..16], &mut cache).unwrap_err();
        assert!(error.contains("not SHA-256"), "{error}");
        // A file that changed after it was compiled (the cache is per run).
        fs::write(&file, b"pub fn g() {}\n").unwrap();
        assert!(check_on_disk(&path, CHECKSUM_SHA256, &digest, &mut BTreeMap::new()).is_err());
        assert!(
            check_on_disk(
                &dir.join("missing.rs").to_string_lossy(),
                CHECKSUM_SHA256,
                &digest,
                &mut BTreeMap::new()
            )
            .is_err()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    /// A scorecard binary must hold no stale checksum.
    #[test]
    fn a_scorecard_binary_must_have_no_stale_checksums() {
        let mut provenance = Provenance {
            binary: "score-0.exe".to_owned(),
            pdb: "00:1".to_owned(),
            checked_checksums: 10,
            stale_checksums: 0,
            dependency_checksums: 5,
            toolchain_checksums: 5,
            vendored_checksums: 0,
            registry_checksums: 0,
            modules: BTreeMap::new(),
            linker_files: 0,
            no_code: Vec::new(),
            unverified_registry: Vec::new(),
            dep_info: Vec::new(),
            dep_info_sha256: dep_info_digest(&[]),
        };
        assert!(require_exact(&provenance).is_ok());
        provenance.stale_checksums = 1;
        let error = require_exact(&provenance).unwrap_err();
        assert!(error.contains("1 stale file checksums"), "{error}");
        assert!(error.contains("CARGO_INCREMENTAL=0"), "{error}");
    }

    #[test]
    fn lockfile_registry_packages() {
        let lock = "version = 4\n\n[[package]]\nname = \"aletheia-core\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.229\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"x\"\n";
        assert_eq!(
            registry_packages(lock),
            BTreeSet::from(["serde-1.0.229".to_owned()])
        );
    }

    #[test]
    fn rlib_names() {
        assert_eq!(
            rlib_name("libaletheia_core-ac3469deaf6e816f.rlib"),
            Some(("aletheia_core".to_owned(), "ac3469deaf6e816f".to_owned()))
        );
        assert_eq!(rlib_name("aletheia_core.rcgu.o"), None);
        assert_eq!(rlib_name("libx.rlib"), None);
    }

    /// The running unit-test binary links aletheia-core as an rlib and is
    /// aletheia-corpus itself; both were compiled from this checkout.
    #[test]
    fn the_running_binary_was_compiled_from_this_checkout() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        if !root.join(".git").exists() {
            // A scratch copy (the mutation runs) links the checkout's core.
            eprintln!(
                "NOT RUN: the_running_binary_was_compiled_from_this_checkout needs the checkout"
            );
            return;
        }
        let provenance = verify_running_binary(&root).unwrap();
        println!("{provenance:#?}");
        let kinds: BTreeMap<&str, &str> = provenance
            .dep_info
            .iter()
            .map(|entry| (entry.crate_name.as_str(), entry.linked_as.as_str()))
            .collect();
        assert_eq!(kinds.get("aletheia_core"), Some(&"rlib"));
        assert_eq!(kinds.get("aletheia_corpus"), Some(&"binary"));
        assert!(provenance.checked_checksums > 100, "{provenance:?}");
        assert!(provenance.dep_info.iter().all(|entry| entry.sources > 0));
        // Review L3: every module was placed, registry files were checked
        // against the disk, vendored sources against the sysroot, and the
        // natvis files against the sysroot; the no-code files include the
        // oracle child (an include_str! input).
        assert!(provenance.registry_checksums > 0, "{provenance:?}");
        assert!(provenance.toolchain_checksums > 0, "{provenance:?}");
        assert!(
            provenance
                .modules
                .get("sysroot")
                .is_some_and(|count| *count > 0)
        );
        assert!(
            provenance
                .modules
                .get("system")
                .is_some_and(|count| *count > 0)
        );
        assert!(provenance.linker_files > 0, "{provenance:?}");
        assert!(
            provenance
                .no_code
                .iter()
                .any(|path| path == "tools/corpus_oracle/oracle_child.py"),
            "{:?}",
            provenance.no_code
        );
        assert_eq!(
            provenance.dependency_checksums,
            provenance.toolchain_checksums
                + provenance.vendored_checksums
                + provenance.registry_checksums
        );
        // Round 6: the proc-macro crates are named as unverified, and no
        // package the PDB verified is among them.
        let lock = fs::read_to_string(root.join("rust").join("Cargo.lock")).unwrap();
        for name in ["serde_derive-", "thiserror-impl-"] {
            assert!(
                provenance
                    .unverified_registry
                    .iter()
                    .any(|package| package.starts_with(name)),
                "{name}: {:?}",
                provenance.unverified_registry
            );
        }
        assert!(
            provenance
                .unverified_registry
                .iter()
                .all(|package| registry_packages(&lock).contains(package))
        );
        assert!(
            !provenance
                .unverified_registry
                .iter()
                .any(|package| package.starts_with("serde_core-")),
            "{:?}",
            provenance.unverified_registry
        );
        assert_eq!(
            provenance.dep_info_sha256,
            dep_info_digest(&provenance.dep_info)
        );
    }
}
