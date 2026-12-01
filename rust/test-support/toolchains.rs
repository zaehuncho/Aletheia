//! Optional, toolchain-gated build helpers for non-MSVC in-test fixtures
//! (suite plan T17-P7).
//!
//! Every builder returns `None` when its tool is absent or unusable. Tool
//! discovery uses [`corpus::require_tool`], and every later reason to skip (a
//! located tool whose version command fails or cannot start, or a `gcc` that
//! does not target ELF) goes through [`corpus::require_found`]. Each skip
//! therefore prints `NOT RUN`, and each fails the test when
//! `ALETHEIA_REQUIRE_TOOLCHAIN` is set. A located tool that runs and exits
//! nonzero during the build panics: that is a broken fixture, not a skip.
//!
//! Builders never mutate the parent process environment and never use
//! `std::env::set_var`. The `go` environment is set on the child `Command`
//! only. Every successful build records the primary tool's version output in
//! [`BuildOutput`], plus the linker's when a separate linker is pinned.
//!
//! The caller chooses where output goes: `out` names the artifact, and its
//! parent directory is created only after every needed tool has been found, so
//! a skipped build leaves nothing on disk. Intermediate files (`clang-cl`
//! objects, `go` temporary files) go into that same directory. Removing it is
//! the caller's job.
//!
//! Flags were checked against the tools' public documentation; the URLs are
//! cited on each argument builder.
//!
//! Include with `#[path = "../../test-support/toolchains.rs"] mod toolchains;`.
//! The pure `*_args`, [`go_build_env`], [`go_build_command`], [`macho_triple`],
//! [`gcc_triple_is_elf`] and [`rustc_host`] functions are testable without
//! any tool installed.

#![allow(dead_code)]

#[path = "corpus.rs"]
mod corpus;

use std::ffi::{OsStr, OsString};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// Result of a successful optional build.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOutput {
    /// Produced artifact.
    pub artifact: PathBuf,
    /// What the artifact was built for: a target triple, or `goos/goarch`
    /// for Go. For `gcc` and `rustc` it is what the tool itself reported
    /// (`gcc -dumpmachine`, the `host:` line of `rustc -vV`).
    pub target: String,
    /// Tool path and captured version output, primary tool first.
    pub tool_versions: Vec<ToolVersion>,
}

/// Captured tool version evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolVersion {
    /// Tool executable.
    pub tool: PathBuf,
    /// Combined stdout/stderr of the version command, trimmed at the end.
    pub output: String,
}

type Args = Vec<OsString>;

/// Minimum macOS version in every Mach-O triple [`macho_triple`] returns.
///
/// macOS 11.0 is the first release that runs arm64, so one value serves both
/// architectures. It is also below 13.0, the macOS version from which
/// `ld64.lld` emits chained fixups by default (`shouldEmitChainedFixups` in
/// <https://github.com/llvm/llvm-project/blob/main/lld/MachO/Driver.cpp>), so
/// the `fixup_chains` argument of [`clang_macho`] really decides the output.
pub const MACHO_MIN_MACOS: &str = "11.0";

/// Target triple of every [`clang_pe_arm64`] object.
pub const PE_ARM64_TRIPLE: &str = "aarch64-pc-windows-msvc";

/// The explicit Mach-O target triple for `arch` (`x86_64`, or `arm64` with
/// its alias `aarch64`), with [`MACHO_MIN_MACOS`] as the minimum version.
///
/// `clang -arch` alone selects Mach-O only when the target is already Darwin,
/// so a Windows or Linux host needs this triple. Returns `None` for any other
/// architecture.
pub fn macho_triple(arch: &str) -> Option<String> {
    let arch = match arch {
        "x86_64" => "x86_64",
        "arm64" | "aarch64" => "arm64",
        _ => return None,
    };
    Some(format!("{arch}-apple-macos{MACHO_MIN_MACOS}"))
}

/// Whether a `gcc -dumpmachine` triple names a target whose shared objects
/// are ELF. MinGW, Cygwin and MSYS write PE, Darwin writes Mach-O, and AIX
/// writes XCOFF; the other targets `gcc -shared` supports write ELF.
pub fn gcc_triple_is_elf(triple: &str) -> bool {
    const NON_ELF: [&str; 7] = [
        "mingw", "cygwin", "msys", "windows", "darwin", "apple", "aix",
    ];
    let triple = triple.trim().to_ascii_lowercase();
    !triple.is_empty() && !NON_ELF.iter().any(|marker| triple.contains(marker))
}

/// Pure argument construction for [`clang_elf`]:
/// `clang --target=<triple> <opt> -ffreestanding -nostdlib -shared -fPIC
/// -fuse-ld=lld --ld-path=<ld_lld> -g -o <out> -- <sources...>`.
///
/// `--ld-path=` exists only in the joined form, and `-fuse-ld=lld` next to it
/// tells clang that the pinned binary is lld (clang `ToolChain::GetLinkerPath`).
/// `--` ends option parsing, so a source path is never read as an option.
/// Sources:
/// <https://clang.llvm.org/docs/ClangCommandLineReference.html>,
/// <https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Options/Options.td>,
/// <https://github.com/llvm/llvm-project/blob/main/clang/lib/Driver/ToolChain.cpp>.
pub fn clang_elf_args(
    triple: &str,
    opt: &str,
    sources: &[PathBuf],
    out: &Path,
    ld_lld: &Path,
) -> Args {
    let mut args = Args::new();
    push_str(&mut args, format!("--target={triple}"));
    push_str(&mut args, opt);
    push_str(&mut args, "-ffreestanding");
    push_str(&mut args, "-nostdlib");
    push_str(&mut args, "-shared");
    push_str(&mut args, "-fPIC");
    push_str(&mut args, "-fuse-ld=lld");
    args.push(joined("--ld-path=", ld_lld));
    push_str(&mut args, "-g");
    push_output_then_sources(&mut args, out, sources);
    args
}

/// Builds an ELF shared object with `clang` and `ld.lld` (see
/// [`clang_elf_args`]).
///
/// Locates `clang` and `ld.lld`, records both versions, and pins the linker
/// with `--ld-path=`. Returns `None` when either tool is absent or unusable.
pub fn clang_elf(triple: &str, opt: &str, sources: &[PathBuf], out: &Path) -> Option<BuildOutput> {
    let clang = corpus::require_tool("clang")?;
    let ld_lld = corpus::require_tool("ld.lld")?;
    let clang_version = tool_version(&clang, &["--version"])?;
    let ld_version = tool_version(&ld_lld, &["--version"])?;
    create_parent(out);
    let mut command = Command::new(&clang);
    command.args(clang_elf_args(triple, opt, sources, out, &ld_lld));
    run_checked(&mut command, "clang ELF build")?;
    Some(BuildOutput {
        artifact: out.to_path_buf(),
        target: triple.to_owned(),
        tool_versions: vec![clang_version, ld_version],
    })
}

/// Pure argument construction for [`clang_macho`]:
/// `clang --target=<macho_triple(arch)> -arch <arch> -ffreestanding -nostdlib
/// -shared -fuse-ld=lld --ld-path=<ld64_lld> -g
/// (-Wl,-fixup_chains | -Wl,-no_fixup_chains) -o <out> -- <sources...>`.
///
/// `-fixup_chains` and `-no_fixup_chains` are `ld64.lld` options
/// (<https://github.com/llvm/llvm-project/blob/main/lld/MachO/Options.td>);
/// the negative one is passed explicitly when `fixup_chains` is false. Clang
/// options are cited on [`clang_elf_args`].
///
/// # Panics
///
/// When [`macho_triple`] does not know `arch`: a bug in the calling test.
pub fn clang_macho_args(
    arch: &str,
    fixup_chains: bool,
    sources: &[PathBuf],
    out: &Path,
    ld64_lld: &Path,
) -> Args {
    let triple = known_macho_triple(arch);
    let arch = triple.split('-').next().unwrap_or(arch).to_owned();
    let mut args = Args::new();
    push_str(&mut args, format!("--target={triple}"));
    push_str(&mut args, "-arch");
    push_str(&mut args, arch);
    push_str(&mut args, "-ffreestanding");
    push_str(&mut args, "-nostdlib");
    push_str(&mut args, "-shared");
    push_str(&mut args, "-fuse-ld=lld");
    args.push(joined("--ld-path=", ld64_lld));
    push_str(&mut args, "-g");
    push_str(
        &mut args,
        if fixup_chains {
            "-Wl,-fixup_chains"
        } else {
            "-Wl,-no_fixup_chains"
        },
    );
    push_output_then_sources(&mut args, out, sources);
    args
}

/// Builds a Mach-O dylib with `clang` and `ld64.lld` (see
/// [`clang_macho_args`]), with or without chained fixups.
///
/// Locates `clang` and `ld64.lld` and records both versions. Returns `None`
/// when either is absent or unusable. Panics on an architecture
/// [`macho_triple`] does not know.
pub fn clang_macho(
    arch: &str,
    fixup_chains: bool,
    sources: &[PathBuf],
    out: &Path,
) -> Option<BuildOutput> {
    let triple = known_macho_triple(arch);
    let clang = corpus::require_tool("clang")?;
    let ld64_lld = corpus::require_tool("ld64.lld")?;
    let clang_version = tool_version(&clang, &["--version"])?;
    let ld_version = tool_version(&ld64_lld, &["--version"])?;
    create_parent(out);
    let mut command = Command::new(&clang);
    command.args(clang_macho_args(
        arch,
        fixup_chains,
        sources,
        out,
        &ld64_lld,
    ));
    run_checked(&mut command, "clang Mach-O build")?;
    Some(BuildOutput {
        artifact: out.to_path_buf(),
        target: triple,
        tool_versions: vec![clang_version, ld_version],
    })
}

/// Pure `clang-cl` argument construction for one ARM64 PE object:
/// `clang-cl --target=aarch64-pc-windows-msvc /nologo /c /GS- /Zl /Fo<object>
/// -- <source>`.
///
/// `--` ends option parsing in clang-cl too, so an absolute Unix source path,
/// which starts with `/`, is never read as an option. Sources:
/// <https://clang.llvm.org/docs/UsersManual.html> (clang-cl options),
/// <https://github.com/llvm/llvm-project/blob/main/clang/include/clang/Options/Options.td>
/// (`_DASH_DASH` and `target` have `CLOption` visibility; `/nologo` is a
/// `CLIgnoredFlag`).
pub fn clang_pe_arm64_compile_args(source: &Path, object: &Path) -> Args {
    let mut args = Args::new();
    push_str(&mut args, format!("--target={PE_ARM64_TRIPLE}"));
    push_str(&mut args, "/nologo");
    push_str(&mut args, "/c");
    push_str(&mut args, "/GS-");
    push_str(&mut args, "/Zl");
    args.push(joined("/Fo", object));
    push_str(&mut args, "--");
    args.push(source.as_os_str().to_owned());
    args
}

/// Pure `lld-link` argument construction for an ARM64 PE DLL:
/// `lld-link /NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:ARM64 /OUT:<out>
/// <objects...>`.
///
/// `objects` are bare file names: [`clang_pe_arm64`] runs `lld-link` in the
/// objects' directory, so no input path can start with `/`. Source:
/// <https://github.com/llvm/llvm-project/blob/main/lld/COFF/Options.td>.
pub fn clang_pe_arm64_link_args(objects: &[PathBuf], out: &Path) -> Args {
    let mut args = Args::new();
    push_str(&mut args, "/NOLOGO");
    push_str(&mut args, "/DLL");
    push_str(&mut args, "/NOENTRY");
    push_str(&mut args, "/NODEFAULTLIB");
    push_str(&mut args, "/MACHINE:ARM64");
    args.push(joined("/OUT:", out));
    args.extend(objects.iter().map(|object| object.as_os_str().to_owned()));
    args
}

/// Builds a `/MACHINE:ARM64` PE DLL: `clang-cl` compiles each source for
/// `aarch64-pc-windows-msvc` into the directory of `out`, and `lld-link`
/// links the objects there.
///
/// Locates `clang-cl` and `lld-link` and records both versions. Returns
/// `None` when either is absent or unusable.
pub fn clang_pe_arm64(sources: &[PathBuf], out: &Path) -> Option<BuildOutput> {
    let clang_cl = corpus::require_tool("clang-cl")?;
    let lld_link = corpus::require_tool("lld-link")?;
    let clang_version = tool_version(&clang_cl, &["--version"])?;
    let link_version = tool_version(&lld_link, &["--version"])?;
    let out = absolute(out);
    create_parent(&out);
    let parent = out.parent().unwrap_or_else(|| Path::new("."));
    let stem = out
        .file_stem()
        .and_then(OsStr::to_str)
        .unwrap_or("clang-pe-arm64");

    let mut objects = Vec::with_capacity(sources.len());
    for (index, source) in sources.iter().enumerate() {
        let object = PathBuf::from(format!("{stem}-{index}.obj"));
        let mut compile = Command::new(&clang_cl);
        compile.args(clang_pe_arm64_compile_args(source, &parent.join(&object)));
        run_checked(&mut compile, "clang-cl ARM64 compile")?;
        objects.push(object);
    }

    let mut link = Command::new(&lld_link);
    link.current_dir(parent)
        .args(clang_pe_arm64_link_args(&objects, &out));
    run_checked(&mut link, "lld-link ARM64 link")?;
    Some(BuildOutput {
        artifact: out,
        target: PE_ARM64_TRIPLE.to_owned(),
        tool_versions: vec![clang_version, link_version],
    })
}

/// Pure argument construction for [`gcc_elf`]:
/// `gcc <opt> -ffreestanding -nostdlib -shared -fPIC -g <sources...> -o <out>`.
///
/// Sources: <https://gcc.gnu.org/onlinedocs/gcc/C-Dialect-Options.html>
/// (`-ffreestanding`), <https://gcc.gnu.org/onlinedocs/gcc/Link-Options.html>
/// (`-nostdlib`, `-shared`),
/// <https://gcc.gnu.org/onlinedocs/gcc/Code-Gen-Options.html> (`-fPIC`).
pub fn gcc_elf_args(opt: &str, sources: &[PathBuf], out: &Path) -> Args {
    let mut args = Args::new();
    push_str(&mut args, opt);
    push_str(&mut args, "-ffreestanding");
    push_str(&mut args, "-nostdlib");
    push_str(&mut args, "-shared");
    push_str(&mut args, "-fPIC");
    push_str(&mut args, "-g");
    args.extend(sources.iter().map(|source| source.as_os_str().to_owned()));
    push_str(&mut args, "-o");
    args.push(out.as_os_str().to_owned());
    args
}

/// Builds an ELF shared object with the `gcc` on `PATH` (see
/// [`gcc_elf_args`]).
///
/// Asks `gcc -dumpmachine` for its target
/// (<https://gcc.gnu.org/onlinedocs/gcc/Developer-Options.html>) and reports
/// `NOT RUN` when [`gcc_triple_is_elf`] rejects it, such as a MinGW `gcc`,
/// which would write PE under the `.so` name. Returns `None` when `gcc` is
/// absent, unusable, or not an ELF compiler.
pub fn gcc_elf(opt: &str, sources: &[PathBuf], out: &Path) -> Option<BuildOutput> {
    let gcc = corpus::require_tool("gcc")?;
    let gcc_version = tool_version(&gcc, &["--version"])?;
    let machine = tool_version(&gcc, &["-dumpmachine"])?;
    let triple = machine.output.trim().to_owned();
    if !gcc_triple_is_elf(&triple) {
        let wanted = format!("gcc that targets ELF (gcc -dumpmachine printed {triple:?})");
        let _ = corpus::require_found(&wanted, None);
        return None;
    }
    create_parent(out);
    let mut command = Command::new(&gcc);
    command.args(gcc_elf_args(opt, sources, out));
    run_checked(&mut command, "gcc ELF build")?;
    Some(BuildOutput {
        artifact: out.to_path_buf(),
        target: triple,
        tool_versions: vec![gcc_version],
    })
}

/// Pure argument construction for [`go_build`]: `go build -o <out> .`, run in
/// the module directory. `GOOS` and `GOARCH` come from [`go_build_env`].
pub fn go_build_args(out: &Path) -> Args {
    let mut args = Args::new();
    push_str(&mut args, "build");
    push_str(&mut args, "-o");
    args.push(out.as_os_str().to_owned());
    push_str(&mut args, ".");
    args
}

/// The child-only environment of [`go_build`]:
///
/// - `GOOS`, `GOARCH`: the build target.
/// - `GOPROXY=off`, `GOSUMDB=off`: no module download or checksum lookup.
/// - `GOTOOLCHAIN=local`: always the installed toolchain, never a download.
/// - `GOWORK=off`: a `go.work` in a parent directory cannot change the build.
/// - `CGO_ENABLED=0`: no C compiler is involved.
/// - `GOTMPDIR=<tmp>`: the go command's temporary files stay out of the
///   system temporary directory.
///
/// Sources: <https://pkg.go.dev/cmd/go> (environment variables),
/// <https://go.dev/ref/mod>, <https://go.dev/doc/toolchain>.
pub fn go_build_env(goos: &str, goarch: &str, tmp: &Path) -> Vec<(&'static str, OsString)> {
    vec![
        ("GOOS", goos.into()),
        ("GOARCH", goarch.into()),
        ("GOPROXY", "off".into()),
        ("GOSUMDB", "off".into()),
        ("GOTOOLCHAIN", "local".into()),
        ("GOWORK", "off".into()),
        ("CGO_ENABLED", "0".into()),
        ("GOTMPDIR", tmp.as_os_str().to_owned()),
    ]
}

/// The complete [`go_build`] child command, without running it: `go` with
/// [`go_build_args`], the [`go_build_env`] environment (temporary files in
/// the directory of `out`), and `dir` as its current directory, so `.` names
/// the module that `dir/go.mod` declares. `out` should be absolute, because
/// the child resolves it from `dir`.
pub fn go_build_command(go: &Path, goos: &str, goarch: &str, dir: &Path, out: &Path) -> Command {
    let tmp = out.parent().unwrap_or_else(|| Path::new("."));
    let mut command = Command::new(go);
    command
        .current_dir(dir)
        .args(go_build_args(out))
        .envs(go_build_env(goos, goarch, tmp));
    command
}

/// Builds the Go module in `dir` (which must hold a `go.mod`) for
/// `goos/goarch` (see [`go_build_command`]).
///
/// Locates `go` and records `go version`. Returns `None` when `go` is absent
/// or unusable.
pub fn go_build(goos: &str, goarch: &str, dir: &Path, out: &Path) -> Option<BuildOutput> {
    let go = corpus::require_tool("go")?;
    let go_version = tool_version(&go, &["version"])?;
    let out = absolute(out);
    create_parent(&out);
    let mut command = go_build_command(&go, goos, goarch, dir, &out);
    run_checked(&mut command, "go build")?;
    Some(BuildOutput {
        artifact: out,
        target: format!("{goos}/{goarch}"),
        tool_versions: vec![go_version],
    })
}

/// Pure argument construction for [`rustc_build`]:
/// `rustc --crate-type <crate_type> <source> -o <out>`
/// (<https://doc.rust-lang.org/rustc/command-line-arguments.html>).
pub fn rustc_build_args(crate_type: &str, source: &Path, out: &Path) -> Args {
    let mut args = Args::new();
    push_str(&mut args, "--crate-type");
    push_str(&mut args, crate_type);
    args.push(source.as_os_str().to_owned());
    push_str(&mut args, "-o");
    args.push(out.as_os_str().to_owned());
    args
}

/// The `host:` value of `rustc -vV` output, if present and not empty.
pub fn rustc_host(verbose_version: &str) -> Option<&str> {
    verbose_version
        .lines()
        .find_map(|line| line.strip_prefix("host:"))
        .map(str::trim)
        .filter(|host| !host.is_empty())
}

/// Builds `source` with the `rustc` on `PATH`, for its host (see
/// [`rustc_build_args`]).
///
/// Locates `rustc` and records `rustc -vV` (`-V` with `-v`), whose `host:`
/// line becomes [`BuildOutput::target`]. Returns `None` when `rustc` is
/// absent or unusable.
pub fn rustc_build(crate_type: &str, source: &Path, out: &Path) -> Option<BuildOutput> {
    let rustc = corpus::require_tool("rustc")?;
    let rustc_version = tool_version(&rustc, &["-vV"])?;
    let Some(host) = rustc_host(&rustc_version.output).map(str::to_owned) else {
        let _ = corpus::require_found("rustc whose `-vV` output has a host: line", None);
        return None;
    };
    create_parent(out);
    let mut command = Command::new(&rustc);
    command.args(rustc_build_args(crate_type, source, out));
    run_checked(&mut command, "rustc build")?;
    Some(BuildOutput {
        artifact: out.to_path_buf(),
        target: host,
        tool_versions: vec![rustc_version],
    })
}

fn known_macho_triple(arch: &str) -> String {
    macho_triple(arch)
        .unwrap_or_else(|| panic!("clang_macho: unsupported Mach-O architecture {arch:?}"))
}

fn push_str(args: &mut Args, value: impl AsRef<OsStr>) {
    args.push(value.as_ref().to_owned());
}

fn joined(prefix: &str, path: &Path) -> OsString {
    let mut arg = OsString::from(prefix);
    arg.push(path.as_os_str());
    arg
}

/// `-o <out> -- <sources...>`: clang's `--` ends option parsing.
fn push_output_then_sources(args: &mut Args, out: &Path, sources: &[PathBuf]) {
    push_str(args, "-o");
    args.push(out.as_os_str().to_owned());
    push_str(args, "--");
    args.extend(sources.iter().map(|source| source.as_os_str().to_owned()));
}

fn absolute(path: &Path) -> PathBuf {
    std::path::absolute(path)
        .unwrap_or_else(|error| panic!("cannot make {} absolute: {error}", path.display()))
}

/// Creates the caller's output directory. Called only after every tool has
/// been found, so a skipped build creates nothing.
fn create_parent(out: &Path) {
    if let Some(parent) = out.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        fs::create_dir_all(parent).unwrap_or_else(|error| {
            panic!(
                "cannot create output directory {}: {error}",
                parent.display()
            )
        });
    }
}

/// Runs a located tool's version command. A tool that cannot start or exits
/// nonzero (for example a broken shim on `PATH`) is reported through
/// [`corpus::require_found`]: `NOT RUN`, or a failure when the toolchain is
/// required. It never returns `None` silently.
#[track_caller]
fn tool_version(tool: &Path, version_args: &[&str]) -> Option<ToolVersion> {
    let failure = match Command::new(tool).args(version_args).output() {
        Ok(output) if output.status.success() => {
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            return Some(ToolVersion {
                tool: tool.to_path_buf(),
                output: text.trim_end().to_owned(),
            });
        }
        Ok(output) => format!("exited {}", output.status),
        Err(error) => format!("could not start: {error}"),
    };
    let wanted = format!(
        "a working {} (`{} {}` {failure})",
        tool.display(),
        tool.display(),
        version_args.join(" ")
    );
    let _ = corpus::require_found(&wanted, None);
    None
}

/// Runs a build step of a located tool. A tool that has vanished since its
/// version check is reported through [`corpus::require_found`]; any other
/// start failure, or a nonzero exit, panics with the tool's output.
#[track_caller]
fn run_checked(command: &mut Command, what: &str) -> Option<()> {
    let output = match command.output() {
        Ok(output) => output,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let wanted = format!("{what}: {command:?} (could not start: {error})");
            let _ = corpus::require_found(&wanted, None);
            return None;
        }
        Err(error) => panic!("{what}: {command:?} could not start: {error}"),
    };
    assert_tool_success(&output, what, command);
    Some(())
}

fn assert_tool_success(output: &Output, what: &str, command: &Command) {
    assert!(
        output.status.success(),
        "{what}: {command:?} exited {}\n{}\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(args: &Args) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn clang_elf_args_are_complete() {
        let args = clang_elf_args(
            "x86_64-unknown-linux-gnu",
            "-O2",
            &[PathBuf::from("tiny.c")],
            Path::new("out.so"),
            Path::new("/opt/llvm/bin/ld.lld"),
        );
        assert_eq!(
            strings(&args),
            [
                "--target=x86_64-unknown-linux-gnu",
                "-O2",
                "-ffreestanding",
                "-nostdlib",
                "-shared",
                "-fPIC",
                "-fuse-ld=lld",
                "--ld-path=/opt/llvm/bin/ld.lld",
                "-g",
                "-o",
                "out.so",
                "--",
                "tiny.c",
            ]
        );
    }

    #[test]
    fn macho_triple_is_explicit_and_rejects_unknown_arches() {
        assert_eq!(
            macho_triple("x86_64").as_deref(),
            Some("x86_64-apple-macos11.0")
        );
        assert_eq!(
            macho_triple("arm64").as_deref(),
            Some("arm64-apple-macos11.0")
        );
        assert_eq!(
            macho_triple("aarch64").as_deref(),
            Some("arm64-apple-macos11.0")
        );
        assert_eq!(macho_triple("i386"), None);
        assert_eq!(macho_triple(""), None);
    }

    #[test]
    fn clang_macho_args_are_complete_with_fixup_chains() {
        let args = clang_macho_args(
            "x86_64",
            true,
            &[PathBuf::from("tiny.c")],
            Path::new("out.dylib"),
            Path::new("/opt/llvm/bin/ld64.lld"),
        );
        assert_eq!(
            strings(&args),
            [
                "--target=x86_64-apple-macos11.0",
                "-arch",
                "x86_64",
                "-ffreestanding",
                "-nostdlib",
                "-shared",
                "-fuse-ld=lld",
                "--ld-path=/opt/llvm/bin/ld64.lld",
                "-g",
                "-Wl,-fixup_chains",
                "-o",
                "out.dylib",
                "--",
                "tiny.c",
            ]
        );
    }

    #[test]
    fn clang_macho_args_are_complete_without_fixup_chains() {
        let args = clang_macho_args(
            "aarch64",
            false,
            &[PathBuf::from("a.c"), PathBuf::from("b.c")],
            Path::new("out.dylib"),
            Path::new("/opt/llvm/bin/ld64.lld"),
        );
        assert_eq!(
            strings(&args),
            [
                "--target=arm64-apple-macos11.0",
                "-arch",
                "arm64",
                "-ffreestanding",
                "-nostdlib",
                "-shared",
                "-fuse-ld=lld",
                "--ld-path=/opt/llvm/bin/ld64.lld",
                "-g",
                "-Wl,-no_fixup_chains",
                "-o",
                "out.dylib",
                "--",
                "a.c",
                "b.c",
            ]
        );
    }

    #[test]
    #[should_panic(expected = "unsupported Mach-O architecture")]
    fn clang_macho_args_panic_on_unknown_arch() {
        let _ = clang_macho_args(
            "ppc",
            false,
            &[],
            Path::new("out.dylib"),
            Path::new("ld64.lld"),
        );
    }

    #[test]
    fn clang_pe_arm64_compile_args_are_complete() {
        let compile = strings(&clang_pe_arm64_compile_args(
            Path::new("/src/tiny.c"),
            Path::new("/out/tiny-0.obj"),
        ));
        assert_eq!(
            compile,
            [
                "--target=aarch64-pc-windows-msvc",
                "/nologo",
                "/c",
                "/GS-",
                "/Zl",
                "/Fo/out/tiny-0.obj",
                "--",
                "/src/tiny.c",
            ]
        );
    }

    #[test]
    fn clang_pe_arm64_link_args_are_complete() {
        let link = strings(&clang_pe_arm64_link_args(
            &[PathBuf::from("tiny-0.obj"), PathBuf::from("tiny-1.obj")],
            Path::new("out.dll"),
        ));
        assert_eq!(
            link,
            [
                "/NOLOGO",
                "/DLL",
                "/NOENTRY",
                "/NODEFAULTLIB",
                "/MACHINE:ARM64",
                "/OUT:out.dll",
                "tiny-0.obj",
                "tiny-1.obj",
            ]
        );
    }

    #[test]
    fn gcc_elf_args_are_complete() {
        let args = strings(&gcc_elf_args(
            "-O0",
            &[PathBuf::from("tiny.c")],
            Path::new("out.so"),
        ));
        assert_eq!(
            args,
            [
                "-O0",
                "-ffreestanding",
                "-nostdlib",
                "-shared",
                "-fPIC",
                "-g",
                "tiny.c",
                "-o",
                "out.so"
            ]
        );
    }

    #[test]
    fn gcc_triple_is_elf_rejects_pe_macho_and_xcoff_targets() {
        for elf in [
            "x86_64-linux-gnu",
            "x86_64-pc-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "riscv64-linux-gnu\n",
            "x86_64-unknown-freebsd14.0",
        ] {
            assert!(gcc_triple_is_elf(elf), "{elf:?} should be ELF");
        }
        for not_elf in [
            "x86_64-w64-mingw32",
            "i686-w64-mingw32",
            "x86_64-pc-cygwin",
            "x86_64-pc-msys",
            "x86_64-apple-darwin23.4.0",
            "aarch64-apple-darwin",
            "powerpc-ibm-aix7.2.0.0",
            "",
            "  ",
        ] {
            assert!(!gcc_triple_is_elf(not_elf), "{not_elf:?} should not be ELF");
        }
    }

    #[test]
    fn go_build_args_are_complete() {
        let args = strings(&go_build_args(Path::new("/abs/out.exe")));
        assert_eq!(args, ["build", "-o", "/abs/out.exe", "."]);
    }

    #[test]
    fn go_build_env_sets_target_and_offline_settings() {
        let env: Vec<(&str, String)> = go_build_env("windows", "arm64", Path::new("/scratch"))
            .into_iter()
            .map(|(key, value)| (key, value.to_string_lossy().into_owned()))
            .collect();
        assert_eq!(
            env,
            [
                ("GOOS", "windows".to_owned()),
                ("GOARCH", "arm64".to_owned()),
                ("GOPROXY", "off".to_owned()),
                ("GOSUMDB", "off".to_owned()),
                ("GOTOOLCHAIN", "local".to_owned()),
                ("GOWORK", "off".to_owned()),
                ("CGO_ENABLED", "0".to_owned()),
                ("GOTMPDIR", "/scratch".to_owned()),
            ]
        );
    }

    #[test]
    fn go_build_command_sets_child_env_dir_and_args() {
        let command = go_build_command(
            Path::new("go"),
            "linux",
            "amd64",
            Path::new("/fixtures/go"),
            Path::new("/scratch/go/tiny.exe"),
        );
        assert_eq!(command.get_program(), OsStr::new("go"));
        assert_eq!(command.get_current_dir(), Some(Path::new("/fixtures/go")));
        let args: Vec<String> = command
            .get_args()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args, ["build", "-o", "/scratch/go/tiny.exe", "."]);
        let env: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for (key, value) in [
            ("GOOS", "linux"),
            ("GOARCH", "amd64"),
            ("GOPROXY", "off"),
            ("GOSUMDB", "off"),
            ("GOTOOLCHAIN", "local"),
            ("GOWORK", "off"),
            ("CGO_ENABLED", "0"),
            ("GOTMPDIR", "/scratch/go"),
        ] {
            assert!(
                env.iter()
                    .any(|(k, v)| k.eq_ignore_ascii_case(key) && v.as_deref() == Some(value)),
                "child env lacks {key}={value}: {env:?}"
            );
        }
    }

    #[test]
    fn rustc_build_args_are_complete() {
        let args = strings(&rustc_build_args(
            "bin",
            Path::new("main.rs"),
            Path::new("out.exe"),
        ));
        assert_eq!(args, ["--crate-type", "bin", "main.rs", "-o", "out.exe"]);
    }

    /// Runs `f`, which reports a broken tool through `corpus::require_found`:
    /// it must return `None` normally, and panic when the run requires the
    /// toolchain, so a required run can never pass with nothing reported.
    fn assert_reported<T: std::fmt::Debug>(f: impl FnOnce() -> Option<T> + std::panic::UnwindSafe) {
        let result = std::panic::catch_unwind(f);
        if corpus::toolchain_required() {
            assert!(result.is_err(), "a required run accepted a broken tool");
        } else {
            assert!(
                matches!(result, Ok(None)),
                "a broken tool was not skipped: {result:?}"
            );
        }
    }

    fn missing_tool() -> PathBuf {
        absolute(Path::new("t17-p7-no-such-tool-0d1f.exe"))
    }

    #[test]
    fn tool_version_reports_a_tool_that_cannot_start() {
        let missing = missing_tool();
        assert!(!missing.exists());
        assert_reported(move || tool_version(&missing, &["--version"]));
    }

    #[test]
    fn tool_version_reports_a_version_command_that_fails() {
        let Some(rustc) = corpus::find_tool("rustc") else {
            return;
        };
        assert!(tool_version(&rustc, &["--version"]).is_some());
        assert_reported(move || tool_version(&rustc, &["--t17-p7-no-such-flag"]));
    }

    #[test]
    fn run_checked_reports_a_tool_that_vanished() {
        let missing = missing_tool();
        assert_reported(move || run_checked(&mut Command::new(&missing), "vanished tool"));
    }

    #[test]
    fn run_checked_panics_when_a_build_step_fails() {
        let Some(rustc) = corpus::find_tool("rustc") else {
            return;
        };
        let result = std::panic::catch_unwind(move || {
            run_checked(
                Command::new(rustc).arg("--t17-p7-no-such-flag"),
                "failing build step",
            )
        });
        let panic = result.expect_err("a failing build step did not panic");
        let message = panic
            .downcast_ref::<String>()
            .map(String::as_str)
            .unwrap_or_default();
        assert!(
            message.starts_with("failing build step: ") && message.contains(" exited "),
            "{message:?}"
        );
    }

    #[test]
    fn rustc_host_reads_the_host_line() {
        let text = "rustc 1.98.0 (88d9e12ae 2026-08-18)\nbinary: rustc\n\
                    host: x86_64-pc-windows-msvc\nrelease: 1.98.0";
        assert_eq!(rustc_host(text), Some("x86_64-pc-windows-msvc"));
        assert_eq!(rustc_host("rustc 1.98.0\nhost:   \n"), None);
        assert_eq!(rustc_host("rustc 1.98.0"), None);
    }
}
