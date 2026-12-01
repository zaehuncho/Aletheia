//! Shared MSVC build helpers for toolchain-gated tests (suite plan T17-P3 and
//! T17-P6, shared test support per master plan C30 and D21).
//!
//! These are copies of `msvc_x64_cl`, `build_fixture`, `build_masm_fixture`,
//! and `new_scratch` from `aletheia-core/tests/ir_msvc.rs` that return `None`
//! instead of panicking when the toolchain is absent. Hand the `Option` to
//! `corpus::require_found` (`corpus.rs`), which prints
//! `NOT RUN: <test> needs <tool>` or, under `ALETHEIA_REQUIRE_TOOLCHAIN`,
//! fails the test. `ir_msvc.rs` keeps its own copies until T17-M14 migrates
//! it, and nobody creates `msvc_fixture.rs`.
//!
//! **Targets.** [`MsvcTarget`] selects the linker `/MACHINE`, the assembler
//! (`ml64.exe` for X64, `ml.exe` for X86, `armasm64.exe` for ARM64), and, for
//! X86/ARM64, three `/LIBPATH` directories placed before the libraries:
//! `<msvc>/lib/<target>` and `Windows Kits/10/Lib/<ver>/{um,ucrt}/<target>`,
//! where `<ver>` is the numerically newest dotted version name that has
//! `um/<target>` (other names, such as the WDK's `wdf`, are ignored). X64
//! remains `/MACHINE:X64`, `ml64.exe`, no `/LIBPATH`, and exactly the original
//! command lines; [`dll_link_args`] and [`masm_link_args`] build the `link`
//! arguments as pure functions. The original [`build_fixture`] and
//! [`build_masm_fixture`] are unchanged X64 wrappers; use
//! [`build_fixture_for`] and [`build_masm_fixture_for`] for target-aware
//! builds.
//!
//! **Absent or broken.** `None` means a tool is not installed. `link.exe` or
//! the target assembler is missing beside `cl.exe`, or the target `cl.exe` is
//! missing. X64 `build_masm_fixture` keeps its original preconditions and does
//! not require `cl.exe` to exist. Two cases still panic, because a skip would
//! hide a fault: an `ALETHEIA_TEST_CL*` override set to something that is not a
//! file (a stale override), and a tool that starts but exits nonzero (a broken
//! fixture or flag); that panic carries the tool's output.
//!
//! **Builds.** `cl /nologo /c <opt> /GS- /Zl` (plus `/Z7` with symbols),
//! `ml64 /nologo /c`, `ml /nologo /c`, `armasm64 <source> <object>`, and
//! `link /DLL /NOENTRY /NODEFAULTLIB /MACHINE:<target> /INCREMENTAL:NO
//! /NOIMPLIB` (plus `/DEBUG:FULL /PDB:` with symbols). The `CL`, `_CL_`, `ML`,
//! `LINK`, and `_LINK_` variables (and, for X86/ARM64 links, `LIB`) are removed
//! from each child's environment so a developer's settings cannot change the
//! output; the parent's environment is
//! never changed. Windows SDK location is found under `ProgramFiles`, not read
//! from `WindowsSdkDir`/`WindowsSdkVersion`. Sources are arguments rather than
//! names under one crate's `tests/fixtures`, so the file works from any crate.
//!
//! **Multi-object builds.** [`build_objects_fixture_for`] compiles several
//! sources and links one DLL with separate compiler and linker flags, a
//! fixed `INCLUDE`, and no `LIB`. Its typed errors let the corpus driver
//! record failed builds.
//!
//! **Scratch.** [`new_scratch`] makes a unique directory under the system
//! temporary directory and returns a [`ScratchDir`] that removes it on drop,
//! except when the test is panicking, when the artifacts are kept and their
//! path is printed.
//!
//! The file uses only `std`. Include it with
//! `#[path = "../../test-support/msvc.rs"] mod msvc;`, usually beside
//! `corpus.rs`. Off Windows the locator returns `None`, so tests that build
//! with it belong behind the `ir_msvc.rs` gate,
//! `cfg(all(target_os = "windows", target_arch = "x86_64", target_env = "msvc"))`.

// Each including test crate uses a different subset of this file.
#![allow(dead_code)]

use std::ffi::{OsStr, OsString};
use std::io;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::process::{self, Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{env, fs, thread};

/// How a `NOT RUN` line names the compiler [`msvc_x64_cl`] looks for.
pub const MSVC_X64_CL: &str = "the MSVC x64 C compiler (cl.exe from ALETHEIA_TEST_CL or vswhere)";
/// How a `NOT RUN` line names the linker [`build_fixture`] needs.
pub const MSVC_X64_LINK: &str = "the MSVC x64 linker (link.exe beside cl.exe)";
/// How a `NOT RUN` line names the tools [`build_masm_fixture`] needs.
pub const MSVC_X64_MASM: &str =
    "the MSVC x64 assembler and linker (ml64.exe and link.exe beside cl.exe)";
/// How a `NOT RUN` line names the x86 compiler [`msvc_x86_cl`] looks for.
pub const MSVC_X86_CL: &str =
    "the MSVC x86 C compiler (cl.exe from ALETHEIA_TEST_CL_X86 or vswhere)";
/// How a `NOT RUN` line names the linker needed for [`MsvcTarget::X86`].
pub const MSVC_X86_LINK: &str = "the MSVC x86 linker (link.exe beside cl.exe)";
/// How a `NOT RUN` line names the x86 MASM and linker.
pub const MSVC_X86_MASM: &str =
    "the MSVC x86 assembler and linker (ml.exe and link.exe beside cl.exe)";
/// How a `NOT RUN` line names the ARM64 compiler [`msvc_arm64_cl`] looks for.
pub const MSVC_ARM64_CL: &str =
    "the MSVC ARM64 C compiler (cl.exe from ALETHEIA_TEST_CL_ARM64 or vswhere)";
/// How a `NOT RUN` line names the linker needed for [`MsvcTarget::Arm64`].
pub const MSVC_ARM64_LINK: &str = "the MSVC ARM64 linker (link.exe beside cl.exe)";
/// How a `NOT RUN` line names the ARM64 assembler and linker.
pub const MSVC_ARM64_MASM: &str =
    "the MSVC ARM64 assembler and linker (armasm64.exe and link.exe beside cl.exe)";
/// Overrides the `vswhere` search with the path of an x64 `cl.exe`.
pub const TEST_CL_VAR: &str = "ALETHEIA_TEST_CL";
/// Overrides the `vswhere` search with the path of an x86 `cl.exe`.
pub const TEST_CL_X86_VAR: &str = "ALETHEIA_TEST_CL_X86";
/// Overrides the `vswhere` search with the path of an ARM64 `cl.exe`.
pub const TEST_CL_ARM64_VAR: &str = "ALETHEIA_TEST_CL_ARM64";
/// The Visual Studio component that provides the x86/x64 tools.
pub const VC_TOOLS_COMPONENT: &str = "Microsoft.VisualStudio.Component.VC.Tools.x86.x64";
/// The Visual Studio component that provides the ARM64 tools.
pub const VC_TOOLS_COMPONENT_ARM64: &str = "Microsoft.VisualStudio.Component.VC.Tools.ARM64";

/// MSVC target architecture for fixture builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MsvcTarget {
    /// `/MACHINE:X64`, `ml64.exe`, `x64`.
    #[default]
    X64,
    /// `/MACHINE:X86`, `ml.exe`, `x86`.
    X86,
    /// `/MACHINE:ARM64`, `armasm64.exe`, `arm64`.
    Arm64,
}

impl MsvcTarget {
    /// Linker `/MACHINE` argument for this target.
    pub fn machine_arg(self) -> &'static str {
        match self {
            Self::X64 => "/MACHINE:X64",
            Self::X86 => "/MACHINE:X86",
            Self::Arm64 => "/MACHINE:ARM64",
        }
    }

    /// `lib/<target>` directory name.
    pub fn lib_dir(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Arm64 => "arm64",
        }
    }

    /// Assembler executable name beside `cl.exe`.
    pub fn assembler_name(self) -> &'static str {
        match self {
            Self::X64 => "ml64.exe",
            Self::X86 => "ml.exe",
            Self::Arm64 => "armasm64.exe",
        }
    }

    /// Pure assembler argument construction. MASM uses `/nologo /c /Fo<obj>`;
    /// `armasm64` uses `<source> <object>` (no `/c`, no `/Fo`).
    pub fn masm_assembler_args(self, object: &OsStr, source: &OsStr) -> Vec<OsString> {
        match self {
            Self::Arm64 => vec![source.to_owned(), object.to_owned()],
            Self::X64 | Self::X86 => vec![
                OsString::from("/nologo"),
                OsString::from("/c"),
                OsString::from(format!("/Fo{}", object.to_string_lossy())),
                source.to_owned(),
            ],
        }
    }

    fn override_var(self) -> &'static str {
        match self {
            Self::X64 => TEST_CL_VAR,
            Self::X86 => TEST_CL_X86_VAR,
            Self::Arm64 => TEST_CL_ARM64_VAR,
        }
    }

    fn display_name(self) -> &'static str {
        match self {
            Self::X64 => "x64",
            Self::X86 => "x86",
            Self::Arm64 => "ARM64",
        }
    }
}

/// `vswhere` output lines examined, at most.
const MAX_VSWHERE_LINES: usize = 64;
/// Directory names tried by [`new_scratch`] before it gives up.
const MAX_SCRATCH_ATTEMPTS: usize = 16;
/// Removal attempts made when a [`ScratchDir`] drops.
const MAX_REMOVE_ATTEMPTS: u32 = 3;

/// The x64 `cl.exe`: `ALETHEIA_TEST_CL` when it is set and not empty,
/// otherwise the first file that `vswhere -latest -products * -requires
/// Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -find
/// VC/Tools/MSVC/**/bin/Hostx64/x64/cl.exe` lists. `None` when neither finds
/// one. The answer is computed once per process.
///
/// # Panics
///
/// When `ALETHEIA_TEST_CL` is set but does not name a file.
pub fn msvc_x64_cl() -> Option<PathBuf> {
    static CL: OnceLock<Option<PathBuf>> = OnceLock::new();
    CL.get_or_init(locate_msvc_x64_cl).clone()
}

/// The x86 `cl.exe`: `ALETHEIA_TEST_CL_X86` when it is set and not empty,
/// otherwise the first file that `vswhere -latest -products * -find
/// VC/Tools/MSVC/**/bin/Hostx64/x86/cl.exe` lists. `None` when neither finds
/// one. The answer is computed once per process.
///
/// # Panics
///
/// When `ALETHEIA_TEST_CL_X86` is set but does not name a file.
pub fn msvc_x86_cl() -> Option<PathBuf> {
    static CL: OnceLock<Option<PathBuf>> = OnceLock::new();
    CL.get_or_init(locate_msvc_x86_cl).clone()
}

/// The ARM64 `cl.exe`: `ALETHEIA_TEST_CL_ARM64` when it is set and not empty,
/// otherwise the first file that `vswhere -latest -products * -find
/// VC/Tools/MSVC/**/bin/Hostx64/arm64/cl.exe` lists. `None` when neither finds
/// one. The answer is computed once per process.
///
/// # Panics
///
/// When `ALETHEIA_TEST_CL_ARM64` is set but does not name a file.
pub fn msvc_arm64_cl() -> Option<PathBuf> {
    static CL: OnceLock<Option<PathBuf>> = OnceLock::new();
    CL.get_or_init(locate_msvc_arm64_cl).clone()
}

fn locate_msvc_x64_cl() -> Option<PathBuf> {
    match env::var_os(MsvcTarget::X64.override_var()) {
        Some(path) if !path.is_empty() => Some(override_cl(&path, MsvcTarget::X64)),
        _ => vswhere_cl(
            Some(VC_TOOLS_COMPONENT),
            "VC/Tools/MSVC/**/bin/Hostx64/x64/cl.exe",
        ),
    }
}

fn locate_msvc_x86_cl() -> Option<PathBuf> {
    match env::var_os(MsvcTarget::X86.override_var()) {
        Some(path) if !path.is_empty() => Some(override_cl(&path, MsvcTarget::X86)),
        _ => vswhere_cl(
            Some(VC_TOOLS_COMPONENT),
            "VC/Tools/MSVC/**/bin/Hostx64/x86/cl.exe",
        ),
    }
}

fn locate_msvc_arm64_cl() -> Option<PathBuf> {
    match env::var_os(MsvcTarget::Arm64.override_var()) {
        Some(path) if !path.is_empty() => Some(override_cl(&path, MsvcTarget::Arm64)),
        _ => vswhere_cl(
            Some(VC_TOOLS_COMPONENT_ARM64),
            "VC/Tools/MSVC/**/bin/Hostx64/arm64/cl.exe",
        ),
    }
}

fn override_cl(path: &OsStr, target: MsvcTarget) -> PathBuf {
    let var = target.override_var();
    let name = target.display_name();
    match fs::canonicalize(path) {
        Ok(cl) if cl.is_file() => cl,
        Ok(other) => panic!(
            "{var} must identify {name} cl.exe, but {} is not a file",
            other.display()
        ),
        Err(error) => panic!("{var} must identify {name} cl.exe, but {path:?}: {error}"),
    }
}

fn vswhere_cl(component: Option<&str>, find: &str) -> Option<PathBuf> {
    let program_files = env::var_os("ProgramFiles(x86)")?;
    let vswhere = Path::new(&program_files).join("Microsoft Visual Studio/Installer/vswhere.exe");
    if !vswhere.is_file() {
        return None;
    }
    let mut command = Command::new(vswhere);
    command.args(["-latest", "-products", "*"]);
    if let Some(component) = component {
        command.args(["-requires", component]);
    }
    let output = command
        .args(["-find", find])
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .take(MAX_VSWHERE_LINES)
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// Compiles one C or C++ `source` with `cl` and links it into
/// `<output>/<stem>.dll`, which it returns. `optimization` is a `cl` flag such
/// as `/Od` or `/O2`. `symbols` adds `/Z7` and writes `<stem>.pdb`.
/// `libraries` are passed to `link` after the object, and `compiler_flags` to
/// `cl` before `/Fo`. Relative paths resolve against the current directory.
///
/// Original X64 wrapper; signature is unchanged. Use [`build_fixture_for`] for
/// X86 or ARM64.
///
/// `None` when `cl` or the `link.exe` beside it is missing.
///
/// # Panics
///
/// When a tool exits nonzero or cannot start for a reason other than being
/// absent, or when `source` has no UTF-8 file stem.
pub fn build_fixture(
    cl: &Path,
    source: &Path,
    output: &Path,
    optimization: &str,
    symbols: bool,
    libraries: &[PathBuf],
    compiler_flags: &[&str],
) -> Option<PathBuf> {
    build_fixture_for(
        MsvcTarget::X64,
        cl,
        source,
        output,
        optimization,
        symbols,
        libraries,
        compiler_flags,
    )
}

/// Target-aware variant of [`build_fixture`]. `target` selects the linker
/// `/MACHINE` and, for X86 and ARM64, the `/LIBPATH` directories (see
/// [`target_library_dirs`]). The caller passes the `cl.exe` for that target,
/// usually from [`msvc_x64_cl`], [`msvc_x86_cl`], or [`msvc_arm64_cl`].
///
/// For X86 and ARM64 a library given as a bare file name, such as
/// `kernel32.lib`, is passed as is, so `link` finds it in those directories;
/// any other library path resolves against the current directory, as every
/// X64 library does.
#[allow(clippy::too_many_arguments)]
pub fn build_fixture_for(
    target: MsvcTarget,
    cl: &Path,
    source: &Path,
    output: &Path,
    optimization: &str,
    symbols: bool,
    libraries: &[PathBuf],
    compiler_flags: &[&str],
) -> Option<PathBuf> {
    let link = sibling_tool(cl, "link.exe")?;
    if !cl.is_file() {
        return None;
    }
    let source = absolute(source);
    let stem = file_stem(&source);
    let object = format!("{stem}.obj");
    let dll = format!("{stem}.dll");
    let pdb = format!("{stem}.pdb");
    let mut compile = Command::new(cl);
    compile
        .current_dir(output)
        .env_remove("CL")
        .env_remove("_CL_")
        .args(["/nologo", "/c", optimization, "/GS-", "/Zl"])
        .args(compiler_flags)
        .arg(format!("/Fo{object}"))
        .arg(&source);
    if symbols {
        compile.arg("/Z7");
    }
    run_tool(&mut compile)?;
    let libraries: Vec<PathBuf> = libraries
        .iter()
        .map(|library| {
            if target != MsvcTarget::X64 && is_bare_file_name(library) {
                library.clone()
            } else {
                absolute(library)
            }
        })
        .collect();
    let library_dirs = library_dirs_for(cl, target);
    let mut command = Command::new(link);
    command
        .current_dir(output)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .args(dll_link_args(
            target,
            &dll,
            &object,
            &library_dirs,
            &libraries,
            symbols.then_some(pdb.as_str()),
        ));
    clear_library_search_env(&mut command, target);
    run_tool(&mut command)?;
    Some(output.join(dll))
}

/// Assembles one MASM `source` with `ml64.exe` beside `cl` and links it into
/// `<output>/<stem>.dll` with one `/EXPORT` per name in `exports`. The source's
/// `PUBLIC` names must include them.
///
/// Original X64 wrapper; signature is unchanged and original X64 preconditions
/// are kept. Use [`build_masm_fixture_for`] for X86 or ARM64.
///
/// `None` when `ml64.exe` or `link.exe` beside `cl` is missing.
///
/// # Panics
///
/// As [`build_fixture`].
pub fn build_masm_fixture(
    cl: &Path,
    source: &Path,
    output: &Path,
    exports: &[&str],
) -> Option<PathBuf> {
    build_masm_fixture_for(MsvcTarget::X64, cl, source, output, exports)
}

/// Target-aware variant of [`build_masm_fixture`]. `target` selects the
/// assembler beside `cl` and its source syntax (MASM through `ml64.exe` for
/// X64 and `ml.exe` for X86; ARM assembly through `armasm64.exe` for ARM64),
/// the linker `/MACHINE`, and, for X86 and ARM64, the `/LIBPATH` directories.
///
/// `None` when the assembler or `link.exe` beside `cl` is missing, or, for X86
/// and ARM64, when `cl` itself is missing.
pub fn build_masm_fixture_for(
    target: MsvcTarget,
    cl: &Path,
    source: &Path,
    output: &Path,
    exports: &[&str],
) -> Option<PathBuf> {
    let assembler = sibling_tool(cl, target.assembler_name())?;
    let link = sibling_tool(cl, "link.exe")?;
    if target != MsvcTarget::X64 && !cl.is_file() {
        return None;
    }
    let source = absolute(source);
    let stem = file_stem(&source);
    let object = format!("{stem}.obj");
    let dll = format!("{stem}.dll");
    let object_os = OsString::from(object.as_str());
    let source_os = source.as_os_str().to_owned();
    let mut assemble = Command::new(assembler);
    assemble
        .current_dir(output)
        .env_remove("ML")
        .args(target.masm_assembler_args(&object_os, &source_os));
    run_tool(&mut assemble)?;
    let library_dirs = library_dirs_for(cl, target);
    let mut command = Command::new(link);
    command
        .current_dir(output)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .args(masm_link_args(
            target,
            &dll,
            &object,
            &library_dirs,
            exports,
        ));
    clear_library_search_env(&mut command, target);
    run_tool(&mut command)?;
    Some(output.join(dll))
}

/// One tool run by [`build_objects_fixture_for`]: the program, its
/// arguments, its exit code (`None` when it ended without one), and what it
/// printed.
#[derive(Debug, Clone)]
pub struct ToolRun {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// The DLL [`build_objects_fixture_for`] linked and every tool run that made
/// it, in order.
#[derive(Debug, Clone)]
pub struct ObjectsBuild {
    pub dll: PathBuf,
    pub runs: Vec<ToolRun>,
}

/// Why [`build_objects_fixture_for`] produced no DLL.
#[derive(Debug)]
pub enum ObjectsBuildError {
    /// `cl`, or the `link.exe` beside it, is not a file.
    Missing(PathBuf),
    /// No sources, an output stem that is not a plain file name, a source
    /// without a UTF-8 file stem, two sources with the same object name, or
    /// an include directory that cannot be joined into `INCLUDE`.
    Invalid(String),
    /// A tool could not start.
    Start { program: PathBuf, error: io::Error },
    /// A tool exited nonzero. `runs` holds every run so far, the failing one
    /// last.
    Failed { runs: Vec<ToolRun> },
}

/// Compiles each of `sources`, in order, with `cl` into
/// `<output>/<source stem>.obj`, and links the objects into
/// `<output>/<stem>.dll`, which it returns with the log of every tool run.
///
/// Unlike [`build_fixture_for`], every flag is the caller's: `cl` gets
/// `compiler_flags`, then `/Fo<object>` and the absolute source path; `link`
/// gets `/OUT:<stem>.dll`, the objects, the target's `/LIBPATH`s (X86 and
/// ARM64 only, as [`build_fixture_for`] adds them), `link_flags`, then
/// absolute `libraries`. A recipe's compiler and
/// linker flags reach their own tool unchanged and apart (corpus WP4).
///
/// The children's environment is fixed: `CL`, `_CL_`, and
/// `EXTERNAL_INCLUDE` are removed and `INCLUDE` is set to exactly
/// `include_dirs` (empty when none) for `cl`; `LINK`, `_LINK_`, `LIB`, and
/// `LIBPATH` are removed for `link`, so pass each library as a path. The
/// parent's environment is never changed. Relative path arguments resolve against the
/// current directory; the tools run in `output`.
///
/// It never panics and returns typed errors instead of the `None` and panic
/// of the single-source helpers, because the corpus build driver records the
/// log of a failed build as its result.
#[allow(clippy::too_many_arguments)]
pub fn build_objects_fixture_for(
    target: MsvcTarget,
    cl: &Path,
    sources: &[PathBuf],
    output: &Path,
    stem: &str,
    compiler_flags: &[OsString],
    include_dirs: &[PathBuf],
    link_flags: &[OsString],
    libraries: &[PathBuf],
) -> Result<ObjectsBuild, ObjectsBuildError> {
    let absolute = |path: &Path| {
        std::path::absolute(path)
            .map_err(|error| ObjectsBuildError::Invalid(format!("{}: {error}", path.display())))
    };
    let cl = absolute(cl)?;
    let output = absolute(output)?;
    if !cl.is_file() {
        return Err(ObjectsBuildError::Missing(cl));
    }
    let Some(link) = sibling_tool(&cl, "link.exe") else {
        return Err(ObjectsBuildError::Missing(cl.with_file_name("link.exe")));
    };
    if sources.is_empty() {
        return Err(ObjectsBuildError::Invalid("no sources".to_owned()));
    }
    let plain_stem = !stem.is_empty()
        && stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'));
    if !plain_stem {
        return Err(ObjectsBuildError::Invalid(format!(
            "output stem {stem:?} is not a plain file name"
        )));
    }
    let include_dirs = include_dirs
        .iter()
        .map(|path| absolute(path))
        .collect::<Result<Vec<_>, _>>()?;
    let include = env::join_paths(include_dirs)
        .map_err(|error| ObjectsBuildError::Invalid(format!("include directories: {error}")))?;
    let libraries = libraries
        .iter()
        .map(|path| absolute(path))
        .collect::<Result<Vec<_>, _>>()?;
    let mut units: Vec<(PathBuf, String)> = Vec::with_capacity(sources.len());
    for source in sources {
        let source = absolute(source)?;
        let Some(source_stem) = source.file_stem().and_then(OsStr::to_str) else {
            return Err(ObjectsBuildError::Invalid(format!(
                "{} has no UTF-8 file stem",
                source.display()
            )));
        };
        let object = format!("{source_stem}.obj");
        if units
            .iter()
            .any(|(_, seen)| seen.eq_ignore_ascii_case(&object))
        {
            return Err(ObjectsBuildError::Invalid(format!(
                "two sources compile to {object}"
            )));
        }
        units.push((source, object));
    }
    let mut runs = Vec::with_capacity(units.len() + 1);
    for (source, object) in &units {
        let mut args = compiler_flags.to_vec();
        args.push(OsString::from(format!("/Fo{object}")));
        args.push(source.as_os_str().to_owned());
        let mut command = Command::new(&cl);
        command
            .current_dir(&output)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("EXTERNAL_INCLUDE")
            .env("INCLUDE", &include);
        let run = run_logged(command, &cl, args)?;
        let failed = run.code != Some(0);
        runs.push(run);
        if failed {
            return Err(ObjectsBuildError::Failed { runs });
        }
    }
    let dll = format!("{stem}.dll");
    let mut args = vec![OsString::from(format!("/OUT:{dll}"))];
    args.extend(units.iter().map(|(_, object)| OsString::from(object)));
    args.extend(libpath_args(target, &library_dirs_for(&cl, target)));
    args.extend(link_flags.iter().cloned());
    args.extend(libraries.into_iter().map(PathBuf::into_os_string));
    let mut command = Command::new(&link);
    command
        .current_dir(&output)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .env_remove("LIB")
        .env_remove("LIBPATH");
    let run = run_logged(command, &link, args)?;
    let failed = run.code != Some(0);
    runs.push(run);
    if failed {
        return Err(ObjectsBuildError::Failed { runs });
    }
    Ok(ObjectsBuild {
        dll: output.join(dll),
        runs,
    })
}

/// Runs `command` with `args` to completion and records it.
fn run_logged(
    mut command: Command,
    program: &Path,
    args: Vec<OsString>,
) -> Result<ToolRun, ObjectsBuildError> {
    let output = command
        .args(&args)
        .stdin(Stdio::null())
        .output()
        .map_err(|error| ObjectsBuildError::Start {
            program: program.to_path_buf(),
            error,
        })?;
    Ok(ToolRun {
        program: program.to_path_buf(),
        args,
        code: output.status.code(),
        stdout: output.stdout,
        stderr: output.stderr,
    })
}

/// For X86 and ARM64, removes `LIB` from the child's environment so that a
/// developer prompt's library path (usually x64) cannot stand in for the
/// computed `/LIBPATH`s. X64 links keep their original environment.
fn clear_library_search_env(command: &mut Command, target: MsvcTarget) {
    if target != MsvcTarget::X64 {
        command.env_remove("LIB");
    }
}

/// The `link` options every fixture DLL shares, up to and including `/OUT`.
fn base_link_args(target: MsvcTarget, dll: &str) -> Vec<OsString> {
    [
        "/NOLOGO",
        "/DLL",
        "/NOENTRY",
        "/NODEFAULTLIB",
        target.machine_arg(),
        "/INCREMENTAL:NO",
        "/NOIMPLIB",
    ]
    .into_iter()
    .map(OsString::from)
    .chain([OsString::from(format!("/OUT:{dll}"))])
    .collect()
}

/// One `/LIBPATH:<dir>` per directory, or none for X64, whose command lines
/// never carry `/LIBPATH`.
fn libpath_args(target: MsvcTarget, library_dirs: &[PathBuf]) -> Vec<OsString> {
    if target == MsvcTarget::X64 {
        return Vec::new();
    }
    library_dirs
        .iter()
        .map(|dir| {
            let mut arg = OsString::from("/LIBPATH:");
            arg.push(dir.as_os_str());
            arg
        })
        .collect()
}

/// The `link` arguments [`build_fixture_for`] uses, without the program name:
/// the shared options, `/OUT:<dll>`, `object`, the `/LIBPATH`s (X86 and ARM64
/// only; `library_dirs` is ignored for X64), `libraries` as given, then
/// `/DEBUG:FULL /PDB:<pdb>` when `pdb` is given. For X64 this is exactly the
/// original command line.
pub fn dll_link_args(
    target: MsvcTarget,
    dll: &str,
    object: &str,
    library_dirs: &[PathBuf],
    libraries: &[PathBuf],
    pdb: Option<&str>,
) -> Vec<OsString> {
    let mut args = base_link_args(target, dll);
    args.push(OsString::from(object));
    args.extend(libpath_args(target, library_dirs));
    args.extend(
        libraries
            .iter()
            .map(|library| library.as_os_str().to_owned()),
    );
    if let Some(pdb) = pdb {
        args.push(OsString::from("/DEBUG:FULL"));
        args.push(OsString::from(format!("/PDB:{pdb}")));
    }
    args
}

/// The `link` arguments [`build_masm_fixture_for`] uses, without the program
/// name: the shared options, `/OUT:<dll>`, the `/LIBPATH`s (X86 and ARM64
/// only), one `/EXPORT:<name>` per export, then `object`. For X64 this is
/// exactly the original command line.
pub fn masm_link_args(
    target: MsvcTarget,
    dll: &str,
    object: &str,
    library_dirs: &[PathBuf],
    exports: &[&str],
) -> Vec<OsString> {
    let mut args = base_link_args(target, dll);
    args.extend(libpath_args(target, library_dirs));
    args.extend(
        exports
            .iter()
            .map(|name| OsString::from(format!("/EXPORT:{name}"))),
    );
    args.push(OsString::from(object));
    args
}

/// The `/LIBPATH` directories for `target`, in order: `<msvc>/lib/<target>`,
/// then the SDK's `um/<target>` and `ucrt/<target>`. A root that was not found
/// contributes nothing. Always empty for X64.
pub fn target_library_dirs(
    target: MsvcTarget,
    msvc_root: Option<&Path>,
    sdk_lib: Option<&Path>,
) -> Vec<PathBuf> {
    if target == MsvcTarget::X64 {
        return Vec::new();
    }
    let mut dirs = Vec::new();
    if let Some(msvc_root) = msvc_root {
        dirs.push(msvc_root.join("lib").join(target.lib_dir()));
    }
    if let Some(sdk_lib) = sdk_lib {
        dirs.push(sdk_lib.join("um").join(target.lib_dir()));
        dirs.push(sdk_lib.join("ucrt").join(target.lib_dir()));
    }
    dirs
}

/// [`target_library_dirs`] for the toolset that holds `cl` and the newest
/// installed Windows SDK that has `um/<target>`. Touches the file system only
/// for X86 and ARM64.
fn library_dirs_for(cl: &Path, target: MsvcTarget) -> Vec<PathBuf> {
    if target == MsvcTarget::X64 {
        return Vec::new();
    }
    let msvc_root = msvc_root(cl);
    let sdk_lib = windows_sdk_lib_root(target);
    target_library_dirs(target, msvc_root.as_deref(), sdk_lib.as_deref())
}

/// `VC/Tools/MSVC/<version>` from `.../bin/Host<host>/<target>/cl.exe`.
fn msvc_root(cl: &Path) -> Option<PathBuf> {
    let bin_target = cl.parent()?;
    let host = bin_target.parent()?;
    let bin = host.parent()?;
    bin.parent().map(Path::to_path_buf)
}

/// Directory entries of `Windows Kits/10/Lib` examined, at most.
const MAX_SDK_LIB_ENTRIES: usize = 256;
/// Dotted components a Windows SDK version name may have, at most.
const MAX_SDK_VERSION_PARTS: usize = 4;

/// `Windows Kits/10/Lib/<version>` for the numerically newest SDK version
/// that has `um/<target>`.
fn windows_sdk_lib_root(target: MsvcTarget) -> Option<PathBuf> {
    let lib = windows_kits_10_root()?.join("Lib");
    let names: Vec<String> = fs::read_dir(&lib)
        .ok()?
        .take(MAX_SDK_LIB_ENTRIES)
        .filter_map(Result::ok)
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_dir()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    let version = select_windows_sdk_version(&names, |version| {
        lib.join(version).join("um").join(target.lib_dir()).is_dir()
    })?;
    Some(lib.join(version))
}

fn windows_kits_10_root() -> Option<PathBuf> {
    for var in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Some(program_files) = env::var_os(var) {
            let root = Path::new(&program_files).join("Windows Kits").join("10");
            if root.is_dir() {
                return Some(root);
            }
        }
    }
    None
}

/// A Windows SDK version directory name such as `10.0.26100.0`: two to four
/// dot-separated runs of ASCII digits that each fit a `u32`. Anything else,
/// such as the WDK's `wdf`, is `None`.
pub fn parse_sdk_version(name: &str) -> Option<Vec<u32>> {
    let mut parts = Vec::with_capacity(MAX_SDK_VERSION_PARTS);
    for part in name.split('.') {
        if parts.len() == MAX_SDK_VERSION_PARTS
            || part.is_empty()
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        parts.push(part.parse().ok()?);
    }
    (parts.len() >= 2).then_some(parts)
}

/// The numerically newest of `names` that [`parse_sdk_version`] accepts and
/// for which `has_target` (does `<version>/um/<target>` exist?) holds. `None`
/// when no name qualifies. `has_target` is asked newest first, and only until
/// one answers yes.
pub fn select_windows_sdk_version(
    names: &[String],
    mut has_target: impl FnMut(&str) -> bool,
) -> Option<String> {
    let mut versions: Vec<(Vec<u32>, &str)> = names
        .iter()
        .take(MAX_SDK_LIB_ENTRIES)
        .filter_map(|name| parse_sdk_version(name).map(|version| (version, name.as_str())))
        .collect();
    versions.sort_by(|left, right| right.0.cmp(&left.0));
    versions
        .into_iter()
        .map(|(_, name)| name)
        .find(|name| has_target(name))
        .map(str::to_owned)
}

/// Whether `path` is one plain file name with no directory part.
fn is_bare_file_name(path: &Path) -> bool {
    let mut components = path.components();
    matches!(
        (components.next(), components.next()),
        (Some(std::path::Component::Normal(_)), None)
    )
}

/// A scratch directory that is removed when it drops, unless the thread is
/// panicking (the artifacts are kept and their path printed) or
/// [`ScratchDir::keep`] was called. It dereferences to its [`Path`].
#[derive(Debug)]
pub struct ScratchDir {
    path: PathBuf,
    keep: bool,
}

impl ScratchDir {
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Keeps the directory after the drop and returns its path.
    pub fn keep(mut self) -> PathBuf {
        self.keep = true;
        self.path.clone()
    }
}

impl Deref for ScratchDir {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for ScratchDir {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        if thread::panicking() {
            eprintln!("kept MSVC fixture artifacts: {}", self.path.display());
            return;
        }
        for attempt in 1..=MAX_REMOVE_ATTEMPTS {
            if fs::remove_dir_all(&self.path).is_ok() || !self.path.exists() {
                return;
            }
            // A scanner may still hold a freshly linked DLL open.
            thread::sleep(Duration::from_millis(100 * u64::from(attempt)));
        }
        eprintln!(
            "could not remove MSVC fixture artifacts: {}",
            self.path.display()
        );
    }
}

/// A new, empty, uniquely named directory under [`env::temp_dir`].
///
/// # Panics
///
/// When the directory cannot be created.
pub fn new_scratch() -> ScratchDir {
    static NEXT_SCRATCH: AtomicU64 = AtomicU64::new(0);
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let root = env::temp_dir();
    for _ in 0..MAX_SCRATCH_ATTEMPTS {
        let sequence = NEXT_SCRATCH.fetch_add(1, Ordering::Relaxed);
        let path = root.join(format!(
            "aletheia-msvc-{}-{stamp}-{sequence}",
            process::id()
        ));
        match fs::create_dir(&path) {
            Ok(()) => {
                println!("MSVC fixture artifacts: {}", path.display());
                return ScratchDir { path, keep: false };
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => panic!(
                "cannot create a scratch directory under {}: {error}",
                root.display()
            ),
        }
    }
    panic!(
        "no free scratch directory name under {} after {MAX_SCRATCH_ATTEMPTS} attempts",
        root.display()
    );
}

/// The tool `name` in `cl`'s directory, if it is a file there.
fn sibling_tool(cl: &Path, name: &str) -> Option<PathBuf> {
    let path = cl.with_file_name(name);
    path.is_file().then_some(path)
}

/// Runs `command` to completion. `None` when its program does not exist.
fn run_tool(command: &mut Command) -> Option<Output> {
    let output = match command.stdin(Stdio::null()).output() {
        Ok(output) => output,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => panic!("{command:?} could not start: {error}"),
    };
    assert!(
        output.status.success(),
        "{command:?} exited {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    Some(output)
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path)
        .unwrap_or_else(|error| panic!("cannot resolve {}: {error}", path.display()))
}

fn file_stem(source: &Path) -> String {
    source
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or_else(|| panic!("{} needs a UTF-8 file stem", source.display()))
        .to_owned()
}
