//! Static-only, bounded JSON analysis for the supported `aletheia` binary.
//! The `analyze_static` example calls the same entry point. Nothing here
//! launches a sample.
//!
//! Exit codes: 0 requested stages succeeded, 1 a read, analysis, or discovery
//! stage failed or a batch was truncated, 2 invalid arguments or a disallowed
//! destination, 3 JSON output or publication failed. Existing files are never
//! replaced by report publication. The project merge driver updates its
//! input working file. Reports go to stdout or `--out`; diagnostics go to stderr.
//!
//! Only [`main`] and the typed [`report`] API are public. Flag spellings and
//! output publication are details of the binary, not a library contract.

mod args;
mod batch;
mod jsonrpc;
mod mcp;
mod project;
mod publish;
pub mod report;

use std::ffi::OsString;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use args::{Arguments, parse_args, usage};
use publish::{path_identity, publish_report, read_bounded, validate_destination};

use crate::{fixture_vm, recovered};

#[derive(Debug)]
pub(crate) struct CliError {
    pub(crate) code: u8,
    pub(crate) message: String,
}

/// Run the command line of the current process. `program` is the name shown
/// in usage text.
pub fn main(program: &str) -> ExitCode {
    crate::on_analysis_stack(|| match run(program, std::env::args_os().skip(1)) {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{}", error.message);
            if error.code == 2 {
                eprintln!("{}", usage(program));
            }
            ExitCode::from(error.code)
        }
    })
}

fn run(program: &str, args: impl IntoIterator<Item = OsString>) -> Result<u8, CliError> {
    let mut args = args.into_iter().peekable();
    match args.peek().and_then(|arg| arg.to_str()) {
        Some("engines") => {
            args.next();
            return list_engines(args);
        }
        Some("mcp") => {
            args.next();
            return mcp::run(program, args);
        }
        Some("project") => {
            args.next();
            return project::run(program, args);
        }
        Some("--pack-recovered") => {
            args.next();
            return pack_recovered(args);
        }
        Some("--write-vm-fixture") => {
            args.next();
            return write_vm_fixture(args);
        }
        _ => {}
    }
    let options = match parse_args(args).map_err(|message| CliError { code: 2, message })? {
        Arguments::Help => {
            println!("{}", usage(program));
            return Ok(0);
        }
        Arguments::Batch(options) => return batch::run(&options),
        Arguments::Analyze(options) => options,
    };
    let destination = options
        .output
        .as_deref()
        .map(|output| validate_destination(&options.input, output))
        .transpose()?;
    let report = report::analyze_path_with_coverage(
        &options.input,
        &options.request,
        options.drcov.as_ref(),
    );
    let mut json = serde_json::to_vec_pretty(&report).map_err(|error| CliError {
        code: 3,
        message: format!("JSON serialization failed: {error}"),
    })?;
    json.push(b'\n');
    if let Some(destination) = destination {
        publish_report(&destination, &json).map_err(|error| CliError {
            code: 3,
            message: format!(
                "Report publication failed at '{}': {error}",
                destination.display()
            ),
        })?;
    } else {
        io::stdout()
            .lock()
            .write_all(&json)
            .map_err(|error| CliError {
                code: 3,
                message: format!("JSON stdout write failed: {error}"),
            })?;
    }
    Ok(u8::from(!report.errors.is_empty()))
}

fn list_engines(mut args: impl Iterator<Item = OsString>) -> Result<u8, CliError> {
    if args.next().is_some() {
        return Err(CliError {
            code: 2,
            message: "engines does not accept arguments".into(),
        });
    }
    let mut output = io::stdout().lock();
    serde_json::to_writer_pretty(&mut output, crate::engines::capabilities()).map_err(|error| {
        CliError {
            code: 3,
            message: format!("Engine capability output failed: {error}"),
        }
    })?;
    output.write_all(b"\n").map_err(|error| CliError {
        code: 3,
        message: format!("Engine capability output failed: {error}"),
    })?;
    Ok(0)
}

fn pack_recovered(args: impl Iterator<Item = OsString>) -> Result<u8, CliError> {
    let paths: Vec<_> = args.take(4).map(PathBuf::from).collect();
    let [manifest, payload, output] = paths.as_slice() else {
        return Err(CliError {
            code: 2,
            message: "--pack-recovered requires manifest, payload, and output paths".into(),
        });
    };
    let destination = validate_destination(manifest, output)?;
    validate_destination(payload, output)?;
    let read = |path: &Path, limit| {
        read_bounded(path, limit).map_err(|error| CliError {
            code: 1,
            message: format!("{}: {error}", path.display()),
        })
    };
    let raw_manifest = read(manifest, recovered::MAX_MANIFEST_BYTES as u64)?;
    let raw_payload = read(payload, recovered::MAX_PAYLOAD_BYTES as u64)?;
    let artifact = recovered::encode(&raw_manifest, &raw_payload).map_err(|error| CliError {
        code: 1,
        message: error.to_string(),
    })?;
    publish_report(&destination, &artifact).map_err(|error| CliError {
        code: 3,
        message: format!("Recovered artifact publication failed: {error}"),
    })?;
    Ok(0)
}

fn write_vm_fixture(mut args: impl Iterator<Item = OsString>) -> Result<u8, CliError> {
    let Some(output) = args
        .next()
        .filter(|path| !path.is_empty() && args.next().is_none())
    else {
        return Err(CliError {
            code: 2,
            message: "--write-vm-fixture requires a single output path".into(),
        });
    };
    let destination = path_identity(Path::new(&output)).map_err(|error| CliError {
        code: 3,
        message: format!("Fixture destination is invalid: {error}"),
    })?;
    publish_report(&destination, &fixture_vm::reference_fixture()).map_err(|error| CliError {
        code: 3,
        message: format!("Fixture publication failed: {error}"),
    })?;
    Ok(0)
}
