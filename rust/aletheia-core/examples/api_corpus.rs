//! Build a T02 system corpus from DLLs the analyst supplies (suite plan
//! T02-P4), or check an existing corpus file.
//!
//! cargo run -p aletheia-core --example api_corpus -- --out corpus.json \
//!     path\to\ntdll.dll path\to\win32u.dll
//! cargo run -p aletheia-core --example api_corpus -- --check corpus.json
//!
//! Each DLL is read as bytes (at most `analysis::MAX_PE_BYTES`) and parsed;
//! nothing is loaded or run. Only the file name, never its directory, is
//! recorded. Without `--out` the JSON goes to standard output; `--out` never
//! overwrites an existing file. Decision L1: the tables this writes come from
//! the analyst's own system files and are not shipped with Aletheia.

use aletheia_core::{
    analysis::AnalysisSnapshot,
    api::corpus::{self, Corpus},
    cancellation::Cancellation,
};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

const USAGE: &str =
    "usage: api_corpus [--out corpus.json] <dll>...\n       api_corpus --check <corpus.json>";

fn main() -> ExitCode {
    match run(std::env::args_os().skip(1).map(PathBuf::from).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("api_corpus: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<PathBuf>) -> Result<(), String> {
    let mut out = None;
    let mut check = None;
    let mut inputs = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--out") => out = Some(args.next().ok_or(USAGE)?),
            Some("--check") => check = Some(args.next().ok_or(USAGE)?),
            Some("--help" | "-h") => {
                println!("{USAGE}");
                return Ok(());
            }
            _ => inputs.push(arg),
        }
    }
    if let Some(path) = check {
        if out.is_some() || !inputs.is_empty() {
            return Err(USAGE.into());
        }
        let corpus = Corpus::load(&path).map_err(|error| error.to_string())?;
        for module in &corpus.modules {
            summarize(module);
        }
        eprintln!(
            "{} modules, schema {}",
            corpus.modules.len(),
            corpus.schema_version
        );
        return Ok(());
    }
    if inputs.is_empty() {
        return Err(USAGE.into());
    }
    let mut modules = Vec::with_capacity(inputs.len());
    for input in &inputs {
        let module = generate(input).map_err(|error| format!("{}: {error}", display(input)))?;
        summarize(&module);
        modules.push(module);
    }
    let json = Corpus::new(modules)
        .and_then(|corpus| corpus.to_json())
        .map_err(|error| error.to_string())?;
    match out {
        Some(path) => {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)
                .map_err(|error| format!("{}: {error}", path.display()))?;
            file.write_all(json.as_bytes())
                .and_then(|()| file.write_all(b"\n"))
                .map_err(|error| format!("{}: {error}", path.display()))?;
        }
        None => println!("{json}"),
    }
    Ok(())
}

fn generate(path: &Path) -> Result<corpus::Module, String> {
    let file = File::open(path).map_err(|error| error.to_string())?;
    let snapshot = AnalysisSnapshot::from_file(file).map_err(|error| error.to_string())?;
    let name = path.file_name().and_then(|name| name.to_str());
    corpus::generate(&snapshot, name, Cancellation::NEVER).map_err(|error| error.to_string())
}

fn summarize(module: &corpus::Module) {
    let names: usize = module.exports.iter().map(|export| export.names.len()).sum();
    eprintln!(
        "{}: version {}, sha256 {}, {} entries, {} names, {} syscalls{}",
        module.name,
        module
            .provenance
            .file_version
            .as_deref()
            .unwrap_or("unknown"),
        module.provenance.sha256,
        module.exports.len(),
        names,
        module.syscalls.len(),
        match module.truncation {
            Some(truncation) => format!(
                ", TRUNCATED at {} (declares {} entries, {} names)",
                truncation.cap, truncation.declared_addresses, truncation.declared_names
            ),
            None => String::new(),
        }
    );
}

/// The file name only, so messages do not echo local directories.
fn display(path: &Path) -> String {
    path.file_name().map_or_else(
        || "input".into(),
        |name| name.to_string_lossy().into_owned(),
    )
}
