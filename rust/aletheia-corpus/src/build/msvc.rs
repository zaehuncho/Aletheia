//! MSVC x64 build driver for the ordinary-code corpus recipes (corpus design
//! section 3, WP4; suite plan T17 sections 4.2 and 4.3).
//!
//! A recipe this driver accepts is Tier A, `pe`/`x64`, toolchain `msvc`,
//! with `link_flags` (the WP3 field), so its compiler flags
//! (`toolchain.flags`) and linker flags reach their own tool apart:
//! `msvc-od-ord` and `msvc-o2-ord`. The older `msvc-od`/`msvc-o2` recipes,
//! which describe their link line in `notes`, are refused here.
//!
//! **Plan** ([`plan`], no tool runs). Every `.c` source a program lists is
//! compiled to one object, in listing order, and the objects link into one
//! `<program>.dll`. A listed `.h` source is not compiled; the directory that
//! holds it is passed to `cl` as `/I`, after the recipe flags and in order
//! of first appearance, so a program's shim headers (design section 1.4)
//! shadow system headers of the same name and the manifest names its whole
//! include path. Any other source extension is refused. Recipe flags are
//! checked against an exact allow-list per tool
//! ([`COMPILER_FLAG_ALLOWLIST`], [`LINKER_FLAG_ALLOWLIST`]: the options the
//! four MSVC recipes use, byte for byte); every other element is refused,
//! so a recipe cannot name an output, map, PDB, import library, `.def`,
//! listing, or dependency file, an include or library search path, a
//! response file, or an option that reads the environment, in any spelling.
//! The driver owns all of those. In the link flags `{stem}` (allowed only in
//! `/PDB:{stem}.pdb`) becomes the program id, and the two allowed libraries
//! are resolved in the toolchain's library directories and passed as
//! absolute paths. The system include directories (MSVC `include` and the
//! Windows SDK `ucrt`, `shared`, and `um`) become `INCLUDE`.
//!
//! **Build** ([`build`]). The build runs in the fixed directory name
//! `build` (or `build-nodebug`) under `<cache root>/<input digest>/`, where
//! the input digest is the SHA-256 of the driver version, the variant id,
//! the [`ToolchainId`], and every input file ([`lock::collect_inputs`]: the
//! program directory, `test-corpus/vendor/<program>/` when it exists, every
//! listed source and declared definition site, and the recipe). A previous
//! build in that directory is removed first. `CL`, `_CL_`, `LINK`, `_LINK_`,
//! `LIB`, `LIBPATH`, and `EXTERNAL_INCLUDE` are scrubbed from the children,
//! and `build.log` records every command line and its output. The built DLL
//! is then checked: PE32+ x64 DLL, no TLS directory, export names exactly
//! the manifest's exports, and every import on [`UCRT_IMPORT_ALLOWLIST`]
//! (Codex decision D1: an explicit, exact list of the UCRT API-set and
//! VCRUNTIME DLL names and symbols these recipes need, scoped to the Tier A
//! known-source oracle runner). A failed check is an error, never a silent
//! pass. [`BuildOptions::debug_info`] `false` drops `/Z7`, `/DEBUG*`,
//! `/PDB:`, and `/PDBALTPATH:` for the `.text` comparison of the WP4
//! acceptance; such a build is evidence only, never scored.
//!
//! **Toolchain id** ([`MsvcToolchain::identify`]): the `cl` and `link`
//! versions from their banners, the toolset and Windows SDK versions from
//! their directory names, and the SHA-256 of `cl.exe`, `c1.dll`, `c2.dll`,
//! `link.exe`, and each library the recipes name (`vcruntime.lib`,
//! `ucrt.lib`). Only names and hashes are recorded, never local paths.
//!
//! Tool discovery, SDK selection, and multi-object compilation use
//! `rust/test-support/msvc.rs` (included as `support`, T17 section 4.2).

#[path = "../../../test-support/msvc.rs"]
pub(super) mod support;

use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::lock::{self, InputFile, LockEntry};
use super::pe::{
    CHARACTERISTIC_DLL, ExportedSymbol, Image, ImportedModule, ImportedSymbol, MACHINE_AMD64,
};
use super::{BuildError, hex, sha256_hex};
use crate::envelope;
use crate::manifest::{
    Arch, Corpus, Program, Recipe, TargetFormat, Tier, ToolchainKind, VariantId,
};
use crate::paths;
use support::{ObjectsBuild, ObjectsBuildError, ToolRun};

/// Bumped whenever the driver changes what it runs or checks, so the input
/// digest (and the cache directory) changes with it.
pub const DRIVER_VERSION: u32 = 1;
/// Environment variable naming the cache root (T17 section 4.2: there is no
/// default location).
pub const CORPUS_DIR_VAR: &str = "ALETHEIA_CORPUS_DIR";
/// Largest built DLL, MAP, or tool file read, in bytes.
pub const MAX_OUTPUT_BYTES: u64 = 64 * 1024 * 1024;
/// Largest tool or library hashed for the toolchain id, in bytes.
pub const MAX_TOOL_BYTES: u64 = 256 * 1024 * 1024;
/// Largest build log kept per tool stream, in bytes.
const MAX_LOG_STREAM_BYTES: usize = 1024 * 1024;
/// Directory entries of `Windows Kits/10/Lib` examined, at most.
const MAX_SDK_ENTRIES: usize = 256;

/// The libraries the ordinary-code recipes link (design section 3).
pub const ORDINARY_LIBRARIES: [&str; 2] = ["vcruntime.lib", "ucrt.lib"];

/// Every import a Tier A ordinary-code DLL may have (Codex decision D1):
/// each DLL name with the exact symbols allowed from it, compared exactly
/// (case included). The list is the union of the imports of the 38
/// `msvc-od-ord` and `msvc-o2-ord` variants as built by MSVC 14.44.35207 /
/// Windows SDK 10.0.26100.0 (corpus WP4 evidence); `VCRUNTIME140.dll` comes
/// from `vcruntime.lib` and each `api-ms-win-crt-*` set from `ucrt.lib`,
/// whose SHA-256 the toolchain id records. Runtime resolution of these names
/// is the oracle runner's to verify (WP6). An import by ordinal is never
/// allowed.
pub const UCRT_IMPORT_ALLOWLIST: &[(&str, &[&str])] = &[
    (
        "VCRUNTIME140.dll",
        &["memcmp", "memcpy", "memmove", "memset", "strchr"],
    ),
    (
        "api-ms-win-crt-heap-l1-1-0.dll",
        &["calloc", "free", "malloc", "realloc"],
    ),
    (
        "api-ms-win-crt-string-l1-1-0.dll",
        &[
            "isdigit", "isspace", "strcmp", "strlen", "tolower", "toupper",
        ],
    ),
    (
        "api-ms-win-crt-utility-l1-1-0.dll",
        &[
            "_byteswap_uint64",
            "_byteswap_ulong",
            "_rotl",
            "_rotl64",
            "abs",
            "bsearch",
            "qsort",
        ],
    ),
];

/// Checks `imports` against [`UCRT_IMPORT_ALLOWLIST`]; the first import not
/// on it is the error.
pub fn check_imports(imports: &[ImportedModule]) -> Result<(), BuildError> {
    for module in imports {
        let allowed = UCRT_IMPORT_ALLOWLIST
            .iter()
            .find(|(dll, _)| *dll == module.dll)
            .map(|(_, symbols)| *symbols);
        for symbol in &module.symbols {
            let ok = match (allowed, symbol) {
                (Some(symbols), ImportedSymbol::Name(name)) => symbols.contains(&name.as_str()),
                _ => false,
            };
            if !ok {
                return Err(BuildError::ImportNotAllowed {
                    dll: module.dll.clone(),
                    symbol: match symbol {
                        ImportedSymbol::Name(name) => name.clone(),
                        ImportedSymbol::Ordinal(ordinal) => format!("#{ordinal}"),
                    },
                });
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Toolchain
// ---------------------------------------------------------------------------

/// The x64 MSVC tools and the Windows SDK directories one build uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MsvcToolchain {
    pub cl: PathBuf,
    pub link: PathBuf,
    pub c1: PathBuf,
    pub c2: PathBuf,
    /// `VC/Tools/MSVC/<toolset>` directory name, for example `14.44.35207`.
    pub toolset: String,
    /// Windows SDK version directory name, for example `10.0.26100.0`.
    pub windows_sdk: String,
    /// `INCLUDE` for `cl`: MSVC `include`, then the SDK `ucrt`, `shared`,
    /// and `um`.
    pub include_dirs: Vec<PathBuf>,
    /// Where bare library names resolve: MSVC `lib/x64`, then the SDK
    /// `ucrt/x64` and `um/x64`.
    pub library_dirs: Vec<PathBuf>,
}

impl MsvcToolchain {
    /// The toolchain of the x64 `cl.exe` that `rust/test-support/msvc.rs`
    /// finds (`ALETHEIA_TEST_CL` or `vswhere`) with the installed Windows
    /// SDK. `Ok(None)` when no `cl.exe` is found.
    ///
    /// # Panics
    ///
    /// As `support::msvc_x64_cl`: when `ALETHEIA_TEST_CL` is set but does
    /// not name a file (a stale override, not input).
    pub fn locate() -> Result<Option<Self>, BuildError> {
        let Some(cl) = support::msvc_x64_cl() else {
            return Ok(None);
        };
        let Some(kits) = windows_kits_10_root() else {
            return Err(BuildError::Toolchain(
                "no Windows Kits/10 under ProgramFiles(x86) or ProgramFiles".to_owned(),
            ));
        };
        Self::from_layout(&cl, &kits).map(Some)
    }

    /// The toolchain of `cl` (`VC/Tools/MSVC/<toolset>/bin/Hostx64/x64/
    /// cl.exe`) with the newest Windows SDK under `windows_kits_10` that has
    /// `Lib/<version>/ucrt/x64/ucrt.lib` and `Include/<version>/ucrt`.
    pub fn from_layout(cl: &Path, windows_kits_10: &Path) -> Result<Self, BuildError> {
        let missing = |what: &str| BuildError::Toolchain(format!("{what} not found"));
        if !cl.is_file() {
            return Err(BuildError::ToolMissing(cl.to_path_buf()));
        }
        let bin = cl.parent().ok_or_else(|| missing("cl.exe directory"))?;
        let sibling = |name: &str| {
            let path = bin.join(name);
            if path.is_file() {
                Ok(path)
            } else {
                Err(BuildError::ToolMissing(path))
            }
        };
        let (link, c1, c2) = (sibling("link.exe")?, sibling("c1.dll")?, sibling("c2.dll")?);
        let root = bin
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .ok_or_else(|| missing("MSVC toolset root"))?;
        let toolset = root
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| support::parse_sdk_version(name).is_some())
            .ok_or_else(|| missing("MSVC toolset version directory"))?
            .to_owned();
        let lib = windows_kits_10.join("Lib");
        let names: Vec<String> = fs::read_dir(&lib)
            .map_err(|source| BuildError::Io {
                path: lib.clone(),
                source,
            })?
            .take(MAX_SDK_ENTRIES)
            .filter_map(Result::ok)
            .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect();
        let include = windows_kits_10.join("Include");
        let windows_sdk = support::select_windows_sdk_version(&names, |version| {
            lib.join(version).join("ucrt/x64/ucrt.lib").is_file()
                && include.join(version).join("ucrt").is_dir()
        })
        .ok_or_else(|| missing("Windows SDK with ucrt/x64/ucrt.lib"))?;
        let include_dirs = vec![
            root.join("include"),
            include.join(&windows_sdk).join("ucrt"),
            include.join(&windows_sdk).join("shared"),
            include.join(&windows_sdk).join("um"),
        ];
        let library_dirs = vec![
            root.join("lib").join("x64"),
            lib.join(&windows_sdk).join("ucrt").join("x64"),
            lib.join(&windows_sdk).join("um").join("x64"),
        ];
        for dir in include_dirs.iter().chain(&library_dirs) {
            if !dir.is_dir() {
                return Err(BuildError::Toolchain(format!(
                    "{} is not a directory",
                    dir.display()
                )));
            }
        }
        Ok(Self {
            cl: cl.to_path_buf(),
            link,
            c1,
            c2,
            toolset,
            windows_sdk,
            include_dirs,
            library_dirs,
        })
    }

    /// The first library directory holding the file `name`, which must be a
    /// bare `<name>.lib`.
    pub fn library(&self, name: &str) -> Result<PathBuf, BuildError> {
        if !is_bare_library(name) {
            return Err(BuildError::LibraryNotFound {
                name: name.to_owned(),
            });
        }
        self.library_dirs
            .iter()
            .map(|dir| dir.join(name))
            .find(|path| path.is_file())
            .ok_or_else(|| BuildError::LibraryNotFound {
                name: name.to_owned(),
            })
    }

    /// Runs `cl` and `link` without arguments for their version banners and
    /// hashes the tools and `libraries` (bare `.lib` names).
    pub fn identify(&self, libraries: &[&str]) -> Result<ToolchainId, BuildError> {
        let cl_version = parse_tool_version(&banner(&self.cl)?)
            .ok_or_else(|| BuildError::Toolchain("no version in the cl banner".to_owned()))?;
        let link_version = parse_tool_version(&banner(&self.link)?)
            .ok_or_else(|| BuildError::Toolchain("no version in the link banner".to_owned()))?;
        let mut files = Vec::new();
        for (name, path) in [
            ("cl.exe", self.cl.clone()),
            ("c1.dll", self.c1.clone()),
            ("c2.dll", self.c2.clone()),
            ("link.exe", self.link.clone()),
        ] {
            files.push(tool_file(name, &path)?);
        }
        for library in libraries {
            files.push(tool_file(library, &self.library(library)?)?);
        }
        Ok(ToolchainId {
            cl_version,
            link_version,
            toolset: self.toolset.clone(),
            windows_sdk: self.windows_sdk.clone(),
            target: "x64".to_owned(),
            files,
        })
    }
}

/// Versions and file hashes that identify a toolchain (design section 3).
/// It holds no local path, so two machines with the same tools agree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolchainId {
    pub cl_version: String,
    pub link_version: String,
    pub toolset: String,
    pub windows_sdk: String,
    pub target: String,
    pub files: Vec<ToolFile>,
}

impl ToolchainId {
    /// Lowercase hex SHA-256 of the id's JSON serialization.
    pub fn digest(&self) -> String {
        sha256_hex(&serde_json::to_vec(self).unwrap_or_default())
    }
}

/// One file of a [`ToolchainId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

fn tool_file(name: &str, path: &Path) -> Result<ToolFile, BuildError> {
    let (bytes, sha256) = lock::sha256_file(path, MAX_TOOL_BYTES)?;
    Ok(ToolFile {
        name: name.to_owned(),
        bytes,
        sha256,
    })
}

/// stdout and stderr of `tool` run without arguments, which for `cl` and
/// `link` prints the banner and usage.
fn banner(tool: &Path) -> Result<String, BuildError> {
    let output = Command::new(tool)
        .stdin(Stdio::null())
        .env_remove("CL")
        .env_remove("_CL_")
        .env_remove("LINK")
        .env_remove("_LINK_")
        .output()
        .map_err(|source| BuildError::ToolStart {
            program: tool.to_path_buf(),
            source,
        })?;
    let head =
        |stream: &[u8]| String::from_utf8_lossy(&stream[..stream.len().min(4096)]).into_owned();
    Ok(head(&output.stdout) + &head(&output.stderr))
}

/// The dotted version after the first `Version ` in a Microsoft tool banner,
/// such as `19.44.35228` from `... Compiler Version 19.44.35228 for x64`.
pub fn parse_tool_version(banner: &str) -> Option<String> {
    let rest = &banner[banner.find("Version ")? + "Version ".len()..];
    let version: String = rest
        .chars()
        .take_while(|ch| ch.is_ascii_digit() || *ch == '.')
        .take(32)
        .collect();
    let version = version.trim_end_matches('.');
    support::parse_sdk_version(version).map(|_| version.to_owned())
}

fn windows_kits_10_root() -> Option<PathBuf> {
    ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|program_files| Path::new(&program_files).join("Windows Kits").join("10"))
        .find(|root| root.is_dir())
}

fn is_bare_library(name: &str) -> bool {
    name.len() > 4
        && name.len() <= 64
        && name.ends_with(".lib")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
}

// ---------------------------------------------------------------------------
// Plan
// ---------------------------------------------------------------------------

/// What one variant build runs, decided from the manifests alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildPlan {
    pub variant: VariantId,
    /// The DLL, MAP, and PDB file stem: the program id.
    pub stem: String,
    /// Compiled sources, canonical absolute paths, in listing order.
    pub sources: Vec<PathBuf>,
    /// `<source stem>.obj` per source.
    pub objects: Vec<String>,
    /// Recipe compiler flags, then one `/I<dir>` per header directory.
    pub compiler_flags: Vec<String>,
    /// Header directories, canonical absolute paths, in `/I` order.
    pub header_dirs: Vec<PathBuf>,
    /// Recipe link flags with `{stem}` expanded and libraries taken out.
    pub link_flags: Vec<String>,
    /// Libraries named by the recipe, in recipe order.
    pub library_names: Vec<String>,
    /// The same libraries, resolved.
    pub libraries: Vec<PathBuf>,
    /// Every input file, sorted by path.
    pub inputs: Vec<InputFile>,
}

/// Options that change a build without changing its manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildOptions {
    /// `false` drops `/Z7` from the compiler flags and `/DEBUG*`, `/PDB:`,
    /// and `/PDBALTPATH:` from the link flags (WP4 `.text` comparison only).
    pub debug_info: bool,
}

impl Default for BuildOptions {
    fn default() -> Self {
        Self { debug_info: true }
    }
}

/// Checks that `recipe` is one this driver builds.
pub fn check_recipe(recipe: &Recipe) -> Result<&[String], BuildError> {
    let unsupported = |reason| BuildError::UnsupportedRecipe {
        recipe: recipe.id.clone(),
        reason,
    };
    if recipe.toolchain.kind != ToolchainKind::Msvc {
        return Err(unsupported("toolchain is not msvc"));
    }
    if recipe.target.format != TargetFormat::Pe || recipe.target.arch != Arch::X64 {
        return Err(unsupported("target is not pe/x64"));
    }
    if recipe.tier != Tier::A {
        return Err(unsupported("tier is not A"));
    }
    if recipe.transform.is_some() {
        return Err(unsupported("recipe has a transform"));
    }
    if recipe.needs_network {
        return Err(unsupported("recipe needs the network"));
    }
    let Some(link_flags) = recipe.link_flags.as_deref() else {
        return Err(unsupported("recipe has no link_flags"));
    };
    for flag in &recipe.toolchain.flags {
        check_flag(recipe, flag, FlagList::Compiler)?;
    }
    for flag in link_flags {
        check_flag(recipe, flag, FlagList::Linker)?;
    }
    Ok(link_flags)
}

/// Every element a recipe's `toolchain.flags` may hold, compared exactly
/// (byte for byte, so case and the `/` spelling included): the compiler
/// options of `msvc-od`, `msvc-o2`, `msvc-od-ord`, and `msvc-o2-ord`. Any
/// other element is refused, whatever it does; in particular every option
/// that names an output, listing, map, PDB, precompiled header, or
/// source-dependency file (`/Fo /Fe /Fd /Fa /FA /Fm /Fp /FR /Fi
/// /sourceDependencies /showIncludes /Yc /Yu`), an include or search path
/// (`/I /X /u /AI /FU /FI /external:*`), a response file (`@file`), the
/// link stage (`/link`), or anything that reads the environment or
/// changes the tool (`/B1 /B2 /Bx /d1 /d2 /MP /experimental:*`), and every
/// other spelling of an allowed option (`-c`, `/C`, `/std:c11`, `/DNDEBUG=0`,
/// a separated value, a trailing space). Paths the build needs are added
/// by the driver, never by the recipe.
pub const COMPILER_FLAG_ALLOWLIST: &[&str] = &[
    "/nologo", "/c", "/Od", "/O2", "/GS-", "/Zl", "/Z7", "/std:c17", "/W3", "/DNDEBUG", "/Brepro",
];

/// Every element a recipe's `link_flags` may hold, compared exactly: the
/// linker options and libraries of `msvc-od-ord` and `msvc-o2-ord`, which
/// include the link line `msvc-od` and `msvc-o2` describe in their notes.
/// `/PDB:{stem}.pdb` is the only element that holds a placeholder, and the
/// only file name a recipe chooses; `/MAP` takes no file name. Anything
/// else is refused, in particular `/OUT: /MAP:<file> /PDB:<other>
/// /PDBSTRIPPED: /IMPLIB: /DEF: /ILK: /PGD: /MANIFEST* /WINMD* /TLBOUT:
/// /LIBPATH: /DEFAULTLIB: /NODEFAULTLIB:<lib> /WHOLEARCHIVE /NATVIS:
/// /SOURCELINK: /ORDER:@file /LTCG /DEBUG:FASTLINK`, `@file`, an object,
/// `.def`, or `.res` input, a library other than these two or given by a
/// path, and every other spelling of an allowed option (`-DLL`, `/dll`,
/// `/MACHINE:x64`, `/PDB:{STEM}.pdb`).
pub const LINKER_FLAG_ALLOWLIST: &[&str] = &[
    "/NOLOGO",
    "/DLL",
    "/NOENTRY",
    "/NODEFAULTLIB",
    "/MACHINE:X64",
    "/INCREMENTAL:NO",
    "/NOIMPLIB",
    "/Brepro",
    "/OPT:REF",
    "/OPT:NOICF",
    "/MAP",
    "/DEBUG:FULL",
    "/PDB:{stem}.pdb",
    "/PDBALTPATH:%_PDB%",
    "vcruntime.lib",
    "ucrt.lib",
];

/// Which tool a recipe flag list goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlagList {
    Compiler,
    Linker,
}

/// Accepts `flag` only when it is, byte for byte, on the allow-list of its
/// tool. The reason of a refusal names the first rule that `flag` breaks;
/// the refusal itself never depends on that classification.
fn check_flag(recipe: &Recipe, flag: &str, list: FlagList) -> Result<(), BuildError> {
    let allowed = match list {
        FlagList::Compiler => COMPILER_FLAG_ALLOWLIST,
        FlagList::Linker => LINKER_FLAG_ALLOWLIST,
    };
    if allowed.contains(&flag) {
        return Ok(());
    }
    let reason = if flag.trim_start().starts_with('@') {
        "response files are not allowed"
    } else if flag.contains(['{', '}']) {
        "{stem} is allowed only in /PDB:{stem}.pdb"
    } else if list == FlagList::Compiler {
        "not on the compiler flag allow-list"
    } else {
        "not on the linker flag allow-list"
    };
    Err(BuildError::InvalidFlag {
        recipe: recipe.id.clone(),
        flag: flag.to_owned(),
        reason,
    })
}

/// Plans `variant` of `corpus` with `toolchain`'s library directories. Runs
/// no tool.
pub fn plan(
    corpus: &Corpus,
    variant: &VariantId,
    toolchain: &MsvcToolchain,
) -> Result<BuildPlan, BuildError> {
    let unknown = || BuildError::UnknownVariant(variant.to_string());
    let program = corpus.program(variant.program()).ok_or_else(unknown)?;
    if !program.recipes.iter().any(|id| id == variant.recipe()) {
        return Err(unknown());
    }
    let recipe = corpus.recipe(variant.recipe()).ok_or_else(unknown)?;
    let recipe_link_flags = check_recipe(recipe)?;
    let root = corpus.root();
    let stem = program.id.clone();

    let mut sources = Vec::new();
    let mut objects: Vec<String> = Vec::new();
    let mut header_dirs: Vec<PathBuf> = Vec::new();
    for source in &program.sources {
        let refuse = |reason| BuildError::UnsupportedSource {
            path: source.clone(),
            reason,
        };
        let resolved = paths::resolve_file(root, source).map_err(|problem| BuildError::Input {
            path: source.clone(),
            reason: format!("{problem:?}"),
        })?;
        let name = source.rsplit('/').next().unwrap_or(source);
        if let Some(object_stem) = name.strip_suffix(".c") {
            let object = format!("{object_stem}.obj");
            if objects
                .iter()
                .any(|seen| seen.eq_ignore_ascii_case(&object))
            {
                return Err(BuildError::DuplicateObject { object });
            }
            objects.push(object);
            sources.push(plain_path(&resolved));
        } else if name.ends_with(".h") {
            let dir = plain_path(
                resolved
                    .parent()
                    .ok_or_else(|| refuse("header has no directory"))?,
            );
            if !header_dirs.contains(&dir) {
                header_dirs.push(dir);
            }
        } else {
            return Err(refuse("only .c sources and .h headers are built"));
        }
    }
    if sources.is_empty() {
        return Err(BuildError::UnsupportedSource {
            path: program.id.clone(),
            reason: "the program lists no .c source",
        });
    }
    let mut compiler_flags = recipe.toolchain.flags.clone();
    compiler_flags.extend(header_dirs.iter().map(|dir| format!("/I{}", dir.display())));

    let mut link_flags = Vec::new();
    let mut library_names = Vec::new();
    let mut libraries = Vec::new();
    for flag in recipe_link_flags {
        if is_bare_library(flag) {
            libraries.push(toolchain.library(flag)?);
            library_names.push(flag.clone());
        } else {
            link_flags.push(flag.replace("{stem}", &stem));
        }
    }

    let inputs = lock::collect_inputs(root, &input_dirs(program), &input_files(program, recipe))?;
    Ok(BuildPlan {
        variant: variant.clone(),
        stem,
        sources,
        objects,
        compiler_flags,
        header_dirs,
        link_flags,
        library_names,
        libraries,
        inputs,
    })
}

/// The program directory, and `test-corpus/vendor/<id>` (walked only when
/// it exists).
fn input_dirs(program: &Program) -> Vec<String> {
    vec![
        format!("test-corpus/programs/{}", program.id),
        format!("test-corpus/vendor/{}", program.id),
    ]
}

/// Every listed source and declared definition site, and the recipe file.
fn input_files(program: &Program, recipe: &Recipe) -> Vec<String> {
    let mut files: Vec<String> = program.sources.clone();
    files.extend(
        program
            .exports
            .iter()
            .filter_map(|export| export.source.as_ref())
            .map(|source| source.path.clone()),
    );
    files.push(format!("test-corpus/recipes/{}.json", recipe.id));
    files.sort();
    files.dedup();
    files
}

impl BuildPlan {
    /// The SHA-256 naming this build's cache directory.
    pub fn input_digest(&self, toolchain: &ToolchainId) -> String {
        let mut digest = Sha256::new();
        let mut push = |text: &str| {
            digest.update((text.len() as u64).to_le_bytes());
            digest.update(text.as_bytes());
        };
        push("aletheia-corpus msvc driver");
        push(&DRIVER_VERSION.to_string());
        push(&self.variant.to_string());
        push(&toolchain.digest());
        for input in &self.inputs {
            push(&input.path);
            push(&input.sha256);
        }
        hex(&digest.finalize())
    }

    /// The plan with debug information removed (see [`BuildOptions`]).
    pub fn without_debug_info(&self) -> Self {
        let mut plan = self.clone();
        plan.compiler_flags
            .retain(|flag| !flag.eq_ignore_ascii_case("/Z7"));
        plan.link_flags.retain(|flag| {
            let lower = flag.to_ascii_lowercase();
            !(lower.starts_with("/debug")
                || lower.starts_with("/pdb:")
                || lower.starts_with("/pdbaltpath:"))
        });
        plan
    }
}

// ---------------------------------------------------------------------------
// Build
// ---------------------------------------------------------------------------

/// One built and checked variant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltVariant {
    pub variant: VariantId,
    pub input_digest: String,
    pub debug_info: bool,
    pub directory: PathBuf,
    pub dll: PathBuf,
    pub pdb: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub log: PathBuf,
    pub dll_sha256: String,
    pub text_sha256: String,
    pub map_sha256: Option<String>,
    pub exports: Vec<ExportedSymbol>,
    pub imports: Vec<ImportedModule>,
    pub log_sha256: String,
}

impl BuiltVariant {
    /// SHA-256 over the sorted `name rva` lines of the export table.
    pub fn exports_sha256(&self) -> String {
        let mut lines = String::new();
        let mut exports = self.exports.clone();
        exports.sort();
        for export in &exports {
            let _ = writeln!(lines, "{} {:08x}", export.name, export.rva);
        }
        sha256_hex(lines.as_bytes())
    }

    /// The lock record of this build.
    pub fn lock_entry(&self, plan: &BuildPlan, toolchain: &ToolchainId) -> LockEntry {
        LockEntry {
            variant: self.variant.clone(),
            input_digest: self.input_digest.clone(),
            toolchain_id: toolchain.digest(),
            inputs: plan.inputs.clone(),
            dll_sha256: self.dll_sha256.clone(),
            text_sha256: self.text_sha256.clone(),
            map_sha256: self.map_sha256.clone(),
            exports_sha256: self.exports_sha256(),
            exports: self.exports.len(),
            imports: self.imports.clone(),
            build_log_sha256: self.log_sha256.clone(),
        }
    }
}

/// `$ALETHEIA_CORPUS_DIR` as a checked cache root, or `Ok(None)` when unset.
pub fn cache_root_from_env() -> Result<Option<PathBuf>, BuildError> {
    match std::env::var_os(CORPUS_DIR_VAR) {
        Some(value) if !value.is_empty() => check_cache_root(Path::new(&value)).map(Some),
        _ => Ok(None),
    }
}

/// A cache root must be an absolute path to an existing directory that is
/// not a link or reparse point.
pub fn check_cache_root(path: &Path) -> Result<PathBuf, BuildError> {
    let refuse = |reason| BuildError::CacheRoot {
        path: path.to_path_buf(),
        reason,
    };
    if !path.is_absolute() {
        return Err(refuse("not an absolute path"));
    }
    match fs::symlink_metadata(path) {
        Ok(metadata) if paths::is_link(&metadata) => Err(refuse("link or reparse point")),
        Ok(metadata) if metadata.is_dir() => Ok(path.to_path_buf()),
        Ok(_) => Err(refuse("not a directory")),
        Err(_) => Err(refuse("does not exist")),
    }
}

/// Plans and builds `variant` under `cache_root`, then checks the DLL.
pub fn build(
    corpus: &Corpus,
    variant: &VariantId,
    toolchain: &MsvcToolchain,
    toolchain_id: &ToolchainId,
    cache_root: &Path,
    options: BuildOptions,
) -> Result<(BuildPlan, BuiltVariant), BuildError> {
    let plan = plan(corpus, variant, toolchain)?;
    let built = build_plan(&plan, corpus, toolchain, toolchain_id, cache_root, options)?;
    Ok((plan, built))
}

/// Builds an already computed `plan` (see [`build`]).
pub fn build_plan(
    plan: &BuildPlan,
    corpus: &Corpus,
    toolchain: &MsvcToolchain,
    toolchain_id: &ToolchainId,
    cache_root: &Path,
    options: BuildOptions,
) -> Result<BuiltVariant, BuildError> {
    let cache_root = check_cache_root(cache_root)?;
    let digest = plan.input_digest(toolchain_id);
    let effective = if options.debug_info {
        plan.clone()
    } else {
        plan.without_debug_info()
    };
    let parent = cache_root.join(&digest);
    let directory = parent.join(if options.debug_info {
        "build"
    } else {
        "build-nodebug"
    });
    fresh_directory(&parent, &directory)?;

    let to_os = |flags: &[String]| flags.iter().map(OsString::from).collect::<Vec<_>>();
    let result = support::build_objects_fixture_for(
        support::MsvcTarget::X64,
        &toolchain.cl,
        &effective.sources,
        &directory,
        &effective.stem,
        &to_os(&effective.compiler_flags),
        &toolchain.include_dirs,
        &to_os(&effective.link_flags),
        &effective.libraries,
    );
    let log = directory.join("build.log");
    let (runs, linked) = match result {
        Ok(ObjectsBuild { runs, dll }) => (runs, Some(dll)),
        Err(ObjectsBuildError::Failed { runs }) => (runs, None),
        Err(ObjectsBuildError::Missing(path)) => return Err(BuildError::ToolMissing(path)),
        Err(ObjectsBuildError::Start { program, error }) => {
            return Err(BuildError::ToolStart {
                program,
                source: error,
            });
        }
        Err(ObjectsBuildError::Invalid(reason)) => return Err(BuildError::Toolchain(reason)),
    };
    let log_text = render_log(&runs);
    fs::write(&log, log_text.as_bytes()).map_err(|source| BuildError::Io {
        path: log.clone(),
        source,
    })?;
    let Some(dll) = linked else {
        return Err(BuildError::ToolFailed { log });
    };
    let bytes = read_output(&dll)?;
    let image = Image::parse(&bytes).map_err(|error| BuildError::Image {
        path: dll.clone(),
        error,
    })?;
    let wrong = |reason| BuildError::WrongImage {
        path: dll.clone(),
        reason,
    };
    if image.machine() != MACHINE_AMD64 {
        return Err(wrong("machine is not AMD64"));
    }
    if image.characteristics() & CHARACTERISTIC_DLL == 0 {
        return Err(wrong("not a DLL"));
    }
    if image.has_tls() {
        return Err(wrong("has a TLS directory"));
    }
    let image_error = |error| BuildError::Image {
        path: dll.clone(),
        error,
    };
    let text = image
        .section_data(".text")
        .map_err(image_error)?
        .ok_or_else(|| wrong("no .text section"))?;
    let exports = image.exports().map_err(image_error)?;
    let imports = image.imports().map_err(image_error)?;
    check_exports(corpus, &plan.variant, &exports)?;
    check_imports(&imports)?;

    let map = directory.join(format!("{}.map", effective.stem));
    let map_sha256 = if map.is_file() {
        Some(sha256_hex(&read_output(&map)?))
    } else {
        None
    };
    let pdb = directory.join(format!("{}.pdb", effective.stem));
    Ok(BuiltVariant {
        variant: plan.variant.clone(),
        input_digest: digest,
        debug_info: options.debug_info,
        directory,
        dll_sha256: sha256_hex(&bytes),
        text_sha256: sha256_hex(text),
        map_sha256,
        map: map.is_file().then_some(map),
        pdb: pdb.is_file().then_some(pdb),
        dll,
        exports,
        imports,
        log,
        log_sha256: sha256_hex(log_text.as_bytes()),
    })
}

/// The export names must be exactly the manifest's.
fn check_exports(
    corpus: &Corpus,
    variant: &VariantId,
    exports: &[ExportedSymbol],
) -> Result<(), BuildError> {
    let program = corpus
        .program(variant.program())
        .ok_or_else(|| BuildError::UnknownVariant(variant.to_string()))?;
    let mut declared: Vec<&str> = program.exports.iter().map(|e| e.name.as_str()).collect();
    let mut built: Vec<&str> = exports.iter().map(|e| e.name.as_str()).collect();
    declared.sort_unstable();
    built.sort_unstable();
    let missing: Vec<String> = declared
        .iter()
        .filter(|name| built.binary_search(name).is_err())
        .map(|name| (*name).to_owned())
        .collect();
    let unexpected: Vec<String> = built
        .iter()
        .filter(|name| declared.binary_search(name).is_err())
        .map(|name| (*name).to_owned())
        .collect();
    if missing.is_empty() && unexpected.is_empty() && declared.len() == built.len() {
        Ok(())
    } else {
        Err(BuildError::ExportMismatch {
            missing,
            unexpected,
        })
    }
}

/// Removes a previous build in `directory` (never through a link) and
/// creates it empty.
fn fresh_directory(parent: &Path, directory: &Path) -> Result<(), BuildError> {
    let io_error = |path: &Path| {
        let path = path.to_path_buf();
        move |source| BuildError::Io { path, source }
    };
    for path in [parent, directory] {
        if let Ok(metadata) = fs::symlink_metadata(path)
            && paths::is_link(&metadata)
        {
            return Err(BuildError::CacheRoot {
                path: path.to_path_buf(),
                reason: "link or reparse point",
            });
        }
    }
    if directory.exists() {
        fs::remove_dir_all(directory).map_err(io_error(directory))?;
    }
    fs::create_dir_all(directory).map_err(io_error(directory))
}

fn read_output(path: &Path) -> Result<Vec<u8>, BuildError> {
    envelope::read_bounded(path, MAX_OUTPUT_BYTES).map_err(|error| match error {
        envelope::EnvelopeError::Io(source) => BuildError::Io {
            path: path.to_path_buf(),
            source,
        },
        _ => BuildError::TooLarge {
            path: path.to_path_buf(),
            limit: MAX_OUTPUT_BYTES,
        },
    })
}

/// `path` without the Windows verbatim prefix that canonicalization adds
/// (`\\?\C:\...` becomes `C:\...`, `\\?\UNC\host\...` becomes
/// `\\host\...`). `cl` resolves `#include "../x"` by joining it to the
/// including file's directory, and under a verbatim prefix Windows does not
/// interpret `..`, so every path handed to a tool is plain.
pub fn plain_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        return PathBuf::from(format!(r"\\{rest}"));
    }
    if let Some(rest) = text.strip_prefix(r"\\?\") {
        let bytes = rest.as_bytes();
        if bytes.len() >= 3
            && bytes[0].is_ascii_alphabetic()
            && bytes[1] == b':'
            && bytes[2] == b'\\'
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

/// `build.log`: each run's command line, exit code, stdout, and stderr.
fn render_log(runs: &[ToolRun]) -> String {
    let mut log = String::new();
    for run in runs {
        let _ = write!(log, "> {}", run.program.display());
        for arg in &run.args {
            let _ = write!(log, " {}", arg.to_string_lossy());
        }
        let _ = writeln!(
            log,
            "\n# exit {}",
            run.code.map_or("none".to_owned(), |code| code.to_string())
        );
        for stream in [&run.stdout, &run.stderr] {
            let end = stream.len().min(MAX_LOG_STREAM_BYTES);
            log.push_str(&String::from_utf8_lossy(&stream[..end]));
            if !log.ends_with('\n') {
                log.push('\n');
            }
        }
    }
    log
}
