mod archive;
mod coff;
mod emit;

#[cfg(all(test, target_os = "windows", target_env = "msvc"))]
#[path = "../../../../test-support/corpus.rs"]
mod corpus;

use aletheia_core::identify::catalog::Toolchain;
use emit::{Format, MaskedOptions};
use std::{
    env,
    ffi::OsString,
    fs::{self, OpenOptions},
    io::{self, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

const HELP: &str =
    "+Build a hash-only Aletheia signature catalog from local COFF libraries and objects.

Usage:
  aletheia-sigtool build --output PATH --id ID --component NAME --version VERSION
      --license LABEL [OPTIONS] INPUT...
  aletheia-sigtool build --output PATH --emit-v1 --toolset VERSION --sdk VERSION INPUT...

Schema 2 options:
  --machine x64|x86          Select one machine from mixed inputs
  --compiler NAME           Compiler label (default: coff)
  --compiler-build NUMBER   Numeric compiler build (default: 0)
  --flag VALUE               Record a compiler flag (repeatable)
  --kind NAME                Component kind (default: library)
  --recipe LABEL             Recipe reference (default: aletheia-sigtool build)

Use -- before input paths that start with a dash.";

#[derive(Default)]
struct Args {
    output: Option<PathBuf>,
    paths: Vec<PathBuf>,
    legacy: bool,
    toolset: Option<String>,
    sdk: Option<String>,
    id: Option<String>,
    component: Option<String>,
    version: Option<String>,
    license: Option<String>,
    kind: Option<String>,
    machine: Option<u16>,
    compiler: Option<String>,
    build: Option<u32>,
    flags: Vec<String>,
    recipe: Option<String>,
}

impl Args {
    fn parse(args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let mut out = Self::default();
        let mut args = args;
        while let Some(arg) = args.next() {
            let Some(option) = arg.to_str().filter(|arg| arg.starts_with('-')) else {
                out.paths.push(arg.into());
                continue;
            };
            match option {
                "--" => {
                    out.paths.extend(args.map(PathBuf::from));
                    break;
                }
                "--emit-v1" => {
                    if std::mem::replace(&mut out.legacy, true) {
                        return Err(duplicate(option));
                    }
                    continue;
                }
                "--output" | "-o" => {
                    put(
                        &mut out.output,
                        next_value(&mut args, option)?.into(),
                        option,
                    )?;
                    continue;
                }
                "--toolset" | "--sdk" | "--id" | "--component" | "--version" | "--license"
                | "--kind" | "--machine" | "--compiler" | "--compiler-build" | "--flag"
                | "--recipe" => {}
                _ => return Err(format!("unknown option {option}")),
            }
            let value = next_value(&mut args, option)?
                .into_string()
                .map_err(|_| format!("{option} requires UTF-8 text"))?;
            match option {
                "--toolset" => put(&mut out.toolset, value, option)?,
                "--sdk" => put(&mut out.sdk, value, option)?,
                "--id" => put(&mut out.id, value, option)?,
                "--component" => put(&mut out.component, value, option)?,
                "--version" => put(&mut out.version, value, option)?,
                "--license" => put(&mut out.license, value, option)?,
                "--kind" => put(&mut out.kind, value, option)?,
                "--machine" => {
                    let machine = match value.as_str() {
                        "x64" => coff::AMD64,
                        "x86" => coff::I386,
                        _ => return Err("--machine must be x64 or x86".into()),
                    };
                    put(&mut out.machine, machine, option)?;
                }
                "--compiler" => put(&mut out.compiler, value, option)?,
                "--compiler-build" => {
                    let build = value
                        .parse()
                        .map_err(|_| "--compiler-build requires an unsigned 32-bit integer")?;
                    put(&mut out.build, build, option)?;
                }
                "--flag" => out.flags.push(value),
                "--recipe" => put(&mut out.recipe, value, option)?,
                _ => unreachable!("recognized text option"),
            }
        }
        Ok(out)
    }

    fn format(&mut self) -> Result<Format, Box<dyn std::error::Error>> {
        if self.legacy {
            if self.id.is_some()
                || self.component.is_some()
                || self.version.is_some()
                || self.license.is_some()
                || self.kind.is_some()
                || self.machine.is_some()
                || self.compiler.is_some()
                || self.build.is_some()
                || !self.flags.is_empty()
                || self.recipe.is_some()
            {
                return Err("schema 2 options cannot be combined with --emit-v1".into());
            }
            return Ok(Format::Legacy {
                toolset: required(&mut self.toolset, "--toolset")?,
                sdk: required(&mut self.sdk, "--sdk")?,
            });
        }
        if self.toolset.is_some() || self.sdk.is_some() {
            return Err("--toolset and --sdk require --emit-v1".into());
        }
        Ok(Format::Masked(MaskedOptions {
            id: required(&mut self.id, "--id")?,
            component: required(&mut self.component, "--component")?,
            version: required(&mut self.version, "--version")?,
            license: required(&mut self.license, "--license")?,
            kind: self.kind.take().unwrap_or_else(|| "library".into()),
            machine: self.machine,
            toolchain: Toolchain {
                compiler: self.compiler.take().unwrap_or_else(|| "coff".into()),
                build: self.build.unwrap_or_default(),
                flags: std::mem::take(&mut self.flags),
            },
            recipe: self
                .recipe
                .take()
                .unwrap_or_else(|| "aletheia-sigtool build".into()),
            generator_sha256: emit::file_sha256(&env::current_exe()?)?,
        }))
    }
}

fn next_value(args: &mut impl Iterator<Item = OsString>, option: &str) -> Result<OsString, String> {
    args.next()
        .ok_or_else(|| format!("{option} requires a value"))
}

fn put<T>(slot: &mut Option<T>, value: T, option: &str) -> Result<(), String> {
    if slot.replace(value).is_some() {
        Err(duplicate(option))
    } else {
        Ok(())
    }
}

fn duplicate(option: &str) -> String {
    format!("{option} was specified more than once")
}

fn required<T>(slot: &mut Option<T>, option: &str) -> Result<T, String> {
    slot.take()
        .ok_or_else(|| format!("missing required option {option}"))
}

fn run(mut args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn std::error::Error>> {
    match args.next().as_deref().and_then(|arg| arg.to_str()) {
        None | Some("--help" | "-h") => {
            println!("{HELP}");
            return Ok(());
        }
        Some("build") => {}
        _ => return Err("expected the build command (see --help)".into()),
    }
    let mut args = args.peekable();
    if args
        .peek()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        println!("{HELP}");
        return Ok(());
    }
    let mut args = Args::parse(args)?;
    let output = required(&mut args.output, "--output")?;
    if args.paths.is_empty() {
        return Err("provide at least one COFF library or object".into());
    }
    if let Ok(destination) = output.canonicalize() {
        for path in &args.paths {
            if path.canonicalize()? == destination {
                return Err("output must be different from every input file".into());
            }
        }
        if env::current_exe()?.canonicalize()? == destination {
            return Err("output must be different from the generator executable".into());
        }
    }
    let format = args.format()?;
    let (bytes, stats) = emit::generate(&args.paths, &format)?;
    write_catalog(&output, &bytes)
        .map_err(|error| format!("cannot write {}: {error}", output.display()))?;
    eprintln!(
        "{} records from {} inputs ({} short imports, {} unsupported members or objects, {} malformed members, {} skipped bodies)",
        stats.rows,
        stats.inputs,
        stats.short_imports,
        stats.unsupported,
        stats.malformed,
        stats.skipped_bodies,
    );
    Ok(())
}

fn write_catalog(output: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    for attempt in 0..100 {
        let stage = parent.join(format!(
            ".aletheia-sigtool-{}-{attempt}.tmp",
            std::process::id()
        ));
        let mut file = match OpenOptions::new().write(true).create_new(true).open(&stage) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error),
        };
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        let committed = written.and_then(|()| fs::rename(&stage, output));
        if committed.is_err() {
            let _ = fs::remove_file(&stage);
        }
        return committed;
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no free staging filename",
    ))
}

fn main() -> ExitCode {
    match run(env::args_os().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("aletheia-sigtool: {error}");
            ExitCode::FAILURE
        }
    }
}
