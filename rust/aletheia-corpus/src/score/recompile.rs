//! Stage 4: compile the emitted C at MSVC `/Od` and `/O2` (one translation
//! unit per emitted function, so a compile error names its function) and
//! link each variant's functions with the harness runtime into one
//! candidate DLL per level.
//!
//! Flags are the ordinary recipes' (`msvc-od-ord`, `msvc-o2-ord`) without
//! debug information: `/nologo /c /Od|/O2 /GS- /Zl /std:c17 /W3 /DNDEBUG
//! /Brepro`, plus `/we4013` (a call to an undeclared function is an error,
//! so it can never link against a C runtime import) and `/NOLOGO /DLL /NOENTRY /NODEFAULTLIB /MACHINE:X64
//! /INCREMENTAL:NO /NOIMPLIB /Brepro /OPT:REF /OPT:NOICF`, with
//! `vcruntime.lib` and `ucrt.lib`. The harness puts its own exact
//! fixed-width typedefs ([`PRELUDE`]) before the emitted source, never a
//! system header (round 7, review must-fix: `<stdint.h>` brought in
//! `concurrencysal.h`, whose empty macro `CONCURRENCYSAL_H` the C subset read
//! as an ordinary name while `cl` deleted it, turning `x * y` into `*y`),
//! and defines `ALETHEIA_RT_LEVEL` (0 or 2); the emitted source itself is
//! compiled unchanged. Every macro the translation unit can see
//! ([`Compiler::macro_names`]: the prelude's `#define`s under `cl /E /d1PP`
//! and the `/D` flags) is a name the emitted C may not use
//! (`c_invalid{construct:macro_name}`), and [`Compiler::preprocessed_issue`]
//! checks that `cl /E` gives back exactly the tokens the subset checked.
//! `CL`, `_CL_`, `LINK`, `_LINK_`,
//! `LIB`, `LIBPATH`, and `EXTERNAL_INCLUDE` are scrubbed and `INCLUDE` is
//! the toolchain's. Each tool's log (`<stem>.cl.log`, `<stem>.link.log`)
//! starts with its command line ([`command_line`]).

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use aletheia_core::decompile::c_runtime;

use crate::build::msvc::{MsvcToolchain, ORDINARY_LIBRARIES};

use super::outcome::Level;

/// The MSVC tools of the recompile stage.
#[derive(Debug, Clone)]
pub struct Compiler {
    cl: PathBuf,
    link: PathBuf,
    include: std::ffi::OsString,
    libraries: Vec<PathBuf>,
}

/// A failed tool run: the stable diagnostic codes, and the full log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFailure {
    /// Sorted, unique `Cnnnn` / `LNKnnnn` codes, or `exit <n>`.
    pub codes: String,
    pub log: String,
}

impl Compiler {
    pub fn new(toolchain: &MsvcToolchain) -> Result<Self, String> {
        let include = std::env::join_paths(&toolchain.include_dirs)
            .map_err(|error| format!("include directories: {error}"))?;
        let libraries = ORDINARY_LIBRARIES
            .iter()
            .map(|name| toolchain.library(name).map_err(|error| error.to_string()))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            cl: toolchain.cl.clone(),
            link: toolchain.link.clone(),
            include,
            libraries,
        })
    }

    /// Runs `cl` with `args` and then `/E` and the flags of `level` on
    /// `text` written to `<dir>/<stem>.c`; its standard output.
    fn preprocess(
        &self,
        dir: &Path,
        stem: &str,
        text: &str,
        level: Level,
        args: &[&str],
    ) -> Result<String, BuildFailure> {
        let fail = |log: String| BuildFailure {
            codes: "io".to_owned(),
            log,
        };
        fs::create_dir_all(dir).map_err(|error| fail(error.to_string()))?;
        let source = dir.join(format!("{stem}.c"));
        fs::write(&source, text).map_err(|error| fail(error.to_string()))?;
        let mut command = Command::new(&self.cl);
        command
            .current_dir(dir)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("EXTERNAL_INCLUDE")
            .env("INCLUDE", &self.include)
            .args(["/nologo", "/E"])
            .args(args)
            .args(flags(level))
            .arg(format!("{stem}.c"));
        let output = command
            .stdin(Stdio::null())
            .output()
            .map_err(|error| BuildFailure {
                codes: "start".to_owned(),
                log: error.to_string(),
            })?;
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        let _ = fs::write(
            dir.join(format!("{stem}.pp.log")),
            format!("{}\n{stderr}", command_line(&command)),
        );
        if !output.status.success() {
            return Err(BuildFailure {
                codes: diagnostic_codes(&stderr),
                log: stderr,
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    /// Every macro name the translation unit of an emitted function can
    /// see at either level, which the emitted C may never use: each
    /// `#define` that `cl /E /d1PP` keeps from the exact [`PRELUDE`] under
    /// the exact flags, and each `/D` flag's name (`cl` lists neither its
    /// `/D` macros nor its predefined ones; every predefined macro begins
    /// with `_`, which the C subset refuses as reserved anyway).
    pub fn macro_names(&self, dir: &Path) -> Result<BTreeSet<String>, BuildFailure> {
        let mut names = BTreeSet::new();
        for level in Level::ALL {
            let text = self.preprocess(dir, "prelude_macros", PRELUDE, level, &["/d1PP"])?;
            names.extend(define_names(&text));
            names.extend(flags(level).iter().filter_map(|flag| {
                let name = flag.strip_prefix("/D")?;
                Some(name.split('=').next().unwrap_or(name).to_owned())
            }));
        }
        Ok(names)
    }

    /// Why `cl /E` of the translation unit of `source` at `level` is not
    /// exactly the prelude's tokens and then the source's ([`unit`]), as
    /// the C subset reads them ([`super::subset::lex`]): a macro expanded
    /// or a name vanished. `None` when they are the same tokens.
    pub fn preprocessed_issue(
        &self,
        dir: &Path,
        stem: &str,
        source: &str,
        level: Level,
    ) -> Result<Option<String>, BuildFailure> {
        let output = self.preprocess(dir, stem, &unit(source), level, &[])?;
        let compiled: String = output
            .lines()
            .filter(|line| !line.trim_start().starts_with("#line"))
            .map(|line| format!("{line}\n"))
            .collect();
        let expected = super::subset::lex(&unit(source));
        let found = super::subset::lex(&compiled);
        if expected == found {
            return Ok(None);
        }
        let at = expected
            .iter()
            .zip(&found)
            .position(|(left, right)| left != right)
            .unwrap_or(expected.len().min(found.len()));
        Ok(Some(format!(
            "cl /E {} gives other tokens than the source from token {at}: {:?} for {:?}",
            level.flag(),
            found.get(at),
            expected.get(at)
        )))
    }

    /// Compiles `text` as `<dir>/<stem>.c` at `level` into `<stem>.obj`.
    pub fn compile(
        &self,
        dir: &Path,
        stem: &str,
        text: &str,
        level: Level,
    ) -> Result<PathBuf, BuildFailure> {
        let fail = |log: String| BuildFailure {
            codes: "io".to_owned(),
            log,
        };
        fs::create_dir_all(dir).map_err(|error| fail(error.to_string()))?;
        let source = dir.join(format!("{stem}.c"));
        fs::write(&source, text).map_err(|error| fail(error.to_string()))?;
        let mut command = Command::new(&self.cl);
        command
            .current_dir(dir)
            .env_remove("CL")
            .env_remove("_CL_")
            .env_remove("EXTERNAL_INCLUDE")
            .env("INCLUDE", &self.include)
            .args(["/nologo", "/c"])
            .args(flags(level))
            .arg(format!("/Fo{stem}.obj"))
            .arg(format!("{stem}.c"));
        run(&mut command, dir, &format!("{stem}.cl.log"))?;
        Ok(dir.join(format!("{stem}.obj")))
    }

    pub(super) fn assemble_runtime(
        &self,
        dir: &Path,
        stem: &str,
        assembly: &str,
    ) -> Result<PathBuf, BuildFailure> {
        let source = format!("{stem}.asm");
        let object = format!("{stem}.obj");
        fs::write(dir.join(&source), assembly).map_err(|error| BuildFailure {
            codes: "io".to_owned(),
            log: error.to_string(),
        })?;
        let mut command = Command::new(self.cl.with_file_name("ml64.exe"));
        command
            .current_dir(dir)
            .env_remove("ML")
            .args(["/nologo", "/c"])
            .arg(format!("/Fo{object}"))
            .arg(&source);
        run(&mut command, dir, &format!("{stem}.ml64.log"))?;
        Ok(dir.join(object))
    }

    /// Links `objects` into `<dir>/<stem>.dll`.
    pub fn link(
        &self,
        dir: &Path,
        stem: &str,
        objects: &[PathBuf],
    ) -> Result<PathBuf, BuildFailure> {
        let mut command = Command::new(&self.link);
        command
            .current_dir(dir)
            .env_remove("LINK")
            .env_remove("_LINK_")
            .env_remove("LIB")
            .env_remove("LIBPATH")
            .args([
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
            ])
            .arg(format!("/OUT:{stem}.dll"))
            .args(objects)
            .args(&self.libraries);
        run(&mut command, dir, &format!("{stem}.link.log"))?;
        Ok(dir.join(format!("{stem}.dll")))
    }
}

/// The compile flags of `level` (after `/nologo /c` or `/nologo /E`):
/// the level, `/GS- /Zl /std:c17 /W3 /we4013 /we4700 /DNDEBUG /Brepro`
/// (round 8: `/we4700` makes reading an uninitialized local an error), and
/// `/DALETHEIA_RT_LEVEL=<0|2>`.
pub fn flags(level: Level) -> Vec<String> {
    let mut flags: Vec<String> = [
        level.flag(),
        "/GS-",
        "/Zl",
        "/std:c17",
        "/W3",
        "/we4013",
        "/we4700",
        "/DNDEBUG",
        "/Brepro",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    flags.push(format!("/DALETHEIA_RT_LEVEL={}", level.macro_value()));
    flags
}

/// The names of the `#define` lines of `cl /E /d1PP` output.
pub fn define_names(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix('#')?.trim_start();
            let rest = rest.strip_prefix("define")?;
            if !rest.starts_with([' ', '\t']) {
                return None;
            }
            let name: String = rest
                .trim_start()
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            (!name.is_empty()).then_some(name)
        })
        .collect()
}

/// The first line of every build log: the tool's file name and its
/// arguments, space-separated (`command: cl.exe /nologo /c /O2 ...`).
pub fn command_line(command: &Command) -> String {
    let program = Path::new(command.get_program())
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut line = format!("command: {program}");
    for arg in command.get_args() {
        line.push(' ');
        line.push_str(&arg.to_string_lossy());
    }
    line
}

fn run(command: &mut Command, dir: &Path, log_name: &str) -> Result<(), BuildFailure> {
    let mut log = command_line(command);
    log.push('\n');
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| BuildFailure {
            codes: "start".to_owned(),
            log: error.to_string(),
        })?;
    log.push_str(&String::from_utf8_lossy(&output.stdout));
    log.push_str(&String::from_utf8_lossy(&output.stderr));
    let _ = fs::write(dir.join(log_name), &log);
    if output.status.success() {
        return Ok(());
    }
    let mut codes = diagnostic_codes(&log);
    if codes.is_empty() {
        codes = format!("exit {:?}", output.status.code());
    }
    Err(BuildFailure { codes, log })
}

/// The sorted, unique error codes of an MSVC log (`C2065`, `LNK2019`):
/// stable across runs and directories, unlike the message text.
pub fn diagnostic_codes(log: &str) -> String {
    let mut codes = BTreeSet::new();
    for line in log.lines() {
        let Some(at) = line.find("error ") else {
            continue;
        };
        let code: String = line[at + 6..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect();
        let well_formed = (code.starts_with('C') || code.starts_with("LNK"))
            && code.chars().any(|c| c.is_ascii_digit());
        if well_formed {
            codes.insert(code);
        }
    }
    codes.into_iter().collect::<Vec<_>>().join(",")
}

/// The shared Win64 declarations. The compiler sees no system headers or
/// extra macros in an emitted function's translation unit.
pub const PRELUDE: &str = c_runtime::HEADER;

/// The translation unit of one emitted function: the [`PRELUDE`], then the
/// emitted source unchanged.
pub fn unit(source: &str) -> String {
    c_runtime::unit(source)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Round 7: the unit holds no preprocessor line at all (no system
    /// header), only the prelude's declarations and the source; the flags'
    /// `/D` names and `#define` lines are read as the macro set reads them.
    #[test]
    fn the_unit_has_no_system_header() {
        let text = unit("uint32_t func_1(void) {\n    return 0u;\n}\n");
        assert!(text.starts_with(PRELUDE));
        assert!(!text.contains('#'), "{text}");
        for ty in [
            "uint8_t", "uint16_t", "uint32_t", "uint64_t", "int8_t", "int16_t", "int32_t",
            "int64_t",
        ] {
            assert!(PRELUDE.contains(&format!(" {ty};")), "{ty}");
        }
        for bits in [8, 16, 32, 64] {
            assert!(PRELUDE.contains(&format!(" load_u{bits}(uint64_t address);")));
            assert!(PRELUDE.contains(&format!(
                " store_u{bits}(uint64_t address, uint{bits}_t value);"
            )));
        }
        assert_eq!(
            flags(Level::O2),
            [
                "/O2",
                "/GS-",
                "/Zl",
                "/std:c17",
                "/W3",
                "/we4013",
                "/we4700",
                "/DNDEBUG",
                "/Brepro",
                "/DALETHEIA_RT_LEVEL=2"
            ]
        );
        let names = define_names(
            "#line 1 \"x.c\"\n#define CONCURRENCYSAL_H \n  #  define INT8_C(x) (x)\n#defined X\nint x;\n",
        );
        assert_eq!(
            names,
            BTreeSet::from(["CONCURRENCYSAL_H".to_owned(), "INT8_C".to_owned()])
        );
    }

    #[test]
    fn diagnostic_codes_are_stable() {
        let log = "a.c(3): error C2065: 'x': undeclared identifier\n\
                   a.c(4): warning C4013: 'f' undefined\n\
                   a.c(9): error C2065: 'y': undeclared identifier\n\
                   b.obj : error LNK2019: unresolved external symbol f\n\
                   x.dll : fatal error LNK1120: 1 unresolved externals\n";
        assert_eq!(diagnostic_codes(log), "C2065,LNK1120,LNK2019");
        assert_eq!(diagnostic_codes("nothing here"), "");
    }
}
