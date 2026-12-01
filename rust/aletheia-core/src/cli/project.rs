//! Inspect and merge native project journals without opening their saved paths.

use super::publish::{Publication, publish_report, read_bounded_no_follow, validate_destination};
use super::{CliError, usage};
use crate::analysis::AnalysisSnapshot;
use crate::cancellation::Cancellation;
use crate::journal::{
    self, ActorName, Conflict, Merged, Op, Rejection, SampleRanges, kinds::KNOWN,
};
use crate::project::{
    MAX_JOURNAL_PROJECT_BYTES, MAX_PROJECT_BYTES, ProjectDocument, ProjectDocumentError,
};
use serde::Serialize;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Log,
    Conflicts,
    Merge,
    MergeDriver,
}

#[derive(Default)]
struct Options {
    sample: Option<PathBuf>,
    output: Option<PathBuf>,
    schema: Option<u32>,
    drop_unsupported: bool,
    paths: Vec<PathBuf>,
}

pub(super) fn run(program: &str, mut args: impl Iterator<Item = OsString>) -> Result<u8, CliError> {
    let verb = args.next();
    let command = match verb.as_deref().and_then(|verb| verb.to_str()) {
        Some("--help" | "-h") => {
            println!("{}", usage(program));
            return Ok(0);
        }
        Some("log") => Command::Log,
        Some("conflicts") => Command::Conflicts,
        Some("merge") => Command::Merge,
        Some("merge-driver") => Command::MergeDriver,
        _ => {
            return Err(argument_error(
                "project requires log, conflicts, merge, or merge-driver",
            ));
        }
    };
    let options = parse_options(command, args)?;
    match command {
        Command::Log | Command::Conflicts => inspect(command, &options)?,
        Command::Merge => merge(&options)?,
        Command::MergeDriver => merge_driver(&options.paths)?,
    }
    Ok(0)
}

fn parse_options(
    command: Command,
    mut args: impl Iterator<Item = OsString>,
) -> Result<Options, CliError> {
    let mut options = Options::default();
    let mut flags = true;
    while let Some(arg) = args.next() {
        match arg.to_str().filter(|_| flags) {
            Some("--") => flags = false,
            Some("--sample") if command != Command::MergeDriver && options.sample.is_none() => {
                options.sample = Some(next_path(&mut args, "--sample")?);
            }
            Some("--out") if command == Command::Merge && options.output.is_none() => {
                options.output = Some(next_path(&mut args, "--out")?);
            }
            Some("--schema") if command == Command::Merge && options.schema.is_none() => {
                let value = args.next();
                options.schema = Some(match value.as_deref().and_then(|value| value.to_str()) {
                    Some("1") => 1,
                    Some("2") => 2,
                    _ => return Err(argument_error("--schema requires 1 or 2")),
                });
            }
            Some("--drop-unsupported")
                if command == Command::Merge && !options.drop_unsupported =>
            {
                options.drop_unsupported = true;
            }
            Some(arg) if arg.starts_with('-') => {
                return Err(argument_error(format!("unexpected project option {arg}")));
            }
            _ => options.paths.push(arg.into()),
        }
    }
    let count = match command {
        Command::Log | Command::Conflicts => 1,
        Command::Merge => 2,
        Command::MergeDriver => 3,
    };
    if options.paths.len() != count {
        return Err(argument_error(format!(
            "project command requires {count} project path(s)"
        )));
    }
    if options.drop_unsupported && options.schema != Some(1) {
        return Err(argument_error("--drop-unsupported requires --schema 1"));
    }
    Ok(options)
}

fn next_path(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<PathBuf, CliError> {
    args.next()
        .map(PathBuf::from)
        .ok_or_else(|| argument_error(format!("{flag} requires a path")))
}

#[derive(Serialize)]
struct Inspection<'a> {
    schema_version: u32,
    sample_sha256: &'a str,
    actors: &'a [ActorName],
    rejected: &'a [Rejection],
    #[serde(flatten)]
    report: Report<'a>,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Report<'a> {
    Log { ops: Vec<LogEntry<'a>> },
    Conflicts { conflicts: &'a [Conflict] },
}

#[derive(Serialize)]
struct LogEntry<'a> {
    #[serde(flatten)]
    op: &'a Op,
    head: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    inactive: Option<&'static str>,
}

fn inspect(command: Command, options: &Options) -> Result<(), CliError> {
    let document = open_project(&options.paths[0])?;
    let cancel = Cancellation::NEVER;
    let merged = if let Some(path) = &options.sample {
        document.bind(&open_sample(path)?, cancel)
    } else {
        document.load_journal(cancel)
    }
    .map_err(project_error)?;
    let report = if command == Command::Log {
        Report::Log {
            ops: merged
                .log()
                .into_iter()
                .map(|entry| LogEntry {
                    op: entry.op,
                    head: entry.head,
                    inactive: entry.inactive.map(|reason| reason.code()),
                })
                .collect(),
        }
    } else {
        Report::Conflicts {
            conflicts: &merged.report.conflicts,
        }
    };
    write_json(
        io::stdout().lock(),
        &Inspection {
            schema_version: document.source_version(),
            sample_sha256: document.sample_sha256(),
            actors: &merged.view.actors,
            rejected: &merged.report.rejected,
            report,
        },
    )
}

fn merge(options: &Options) -> Result<(), CliError> {
    let ours_path = &options.paths[0];
    let ours = open_project(ours_path)?;
    let theirs = open_project(&options.paths[1])?;
    same_sample(&ours, &theirs)?;
    let cancel = Cancellation::NEVER;
    let merged = if let Some(path) = &options.sample {
        let sample = open_sample(path)?;
        ours.check_sample(&sample, cancel).map_err(project_error)?;
        theirs
            .check_sample(&sample, cancel)
            .map_err(project_error)?;
        journal::merge_all_bound(
            &[ours.ops(), theirs.ops()],
            KNOWN,
            &SampleRanges::from_snapshot(&sample),
            cancel,
        )
    } else {
        journal::merge(ours.ops(), theirs.ops(), KNOWN, cancel)
    }
    .map_err(journal_error)?;
    report_rejections(&merged)?;
    let bytes = if options.schema == Some(1) {
        let (project, report) = ours
            .to_schema_1(&merged, options.drop_unsupported)
            .map_err(project_error)?;
        if !report.is_lossless() {
            write_json(io::stderr().lock(), &report)?;
        }
        let mut bytes = serde_json::to_vec_pretty(&project).map_err(output_error)?;
        bytes.push(b'\n');
        if bytes.len() as u64 > MAX_PROJECT_BYTES {
            return Err(output_error(
                "schema-1 export exceeds the project size limit",
            ));
        }
        bytes
    } else {
        ours.to_schema_2(&merged).map_err(project_error)?
    };
    if let Some(path) = &options.output {
        let path = validate_destination(ours_path, path)?;
        publish_report(&path, &bytes).map_err(output_error)
    } else {
        io::stdout().lock().write_all(&bytes).map_err(output_error)
    }
}

fn merge_driver(paths: &[PathBuf]) -> Result<(), CliError> {
    let [base_path, ours_path, theirs_path] = paths else {
        unreachable!("argument parsing checks the three driver paths")
    };
    let base = open_project(base_path)?;
    let raw_ours = read_bounded_no_follow(ours_path, MAX_JOURNAL_PROJECT_BYTES)
        .map_err(|error| input_error(ours_path, error))?;
    let ours = ProjectDocument::from_bytes(&raw_ours).map_err(project_error)?;
    let theirs = open_project(theirs_path)?;
    same_sample(&ours, &base)?;
    same_sample(&ours, &theirs)?;
    let merged = journal::merge3(
        base.ops(),
        ours.ops(),
        theirs.ops(),
        KNOWN,
        Cancellation::NEVER,
    )
    .map_err(journal_error)?;
    report_rejections(&merged)?;
    let bytes = ours.to_schema_2(&merged).map_err(project_error)?;
    let mut publication = Publication::begin(ours_path).map_err(output_error)?;
    publication.write_all(&bytes).map_err(output_error)?;
    publication
        .commit_replacing(&raw_ours)
        .map_err(output_error)
}

fn same_sample(ours: &ProjectDocument, theirs: &ProjectDocument) -> Result<(), CliError> {
    if ours.sample_sha256() == theirs.sample_sha256() {
        Ok(())
    } else {
        Err(CliError {
            code: 1,
            message: "sample_mismatch: project sample SHA-256 values differ".into(),
        })
    }
}

fn open_project(path: &Path) -> Result<ProjectDocument, CliError> {
    let file = File::open(path).map_err(|error| input_error(path, error))?;
    ProjectDocument::from_file(file).map_err(project_error)
}

fn open_sample(path: &Path) -> Result<AnalysisSnapshot, CliError> {
    let file = File::open(path).map_err(|error| input_error(path, error))?;
    AnalysisSnapshot::from_file(file).map_err(|error| input_error(path, error))
}

fn report_rejections(merged: &Merged) -> Result<(), CliError> {
    if !merged.report.rejected.is_empty() {
        write_json(io::stderr().lock(), &merged.report.rejected)?;
    }
    Ok(())
}

fn write_json(mut stream: impl Write, value: &impl Serialize) -> Result<(), CliError> {
    serde_json::to_writer(&mut stream, value).map_err(output_error)?;
    stream.write_all(b"\n").map_err(output_error)
}

fn argument_error(message: impl Into<String>) -> CliError {
    CliError {
        code: 2,
        message: message.into(),
    }
}

fn input_error(path: &Path, error: io::Error) -> CliError {
    CliError {
        code: 1,
        message: format!("{}: {error}", path.display()),
    }
}

fn output_error(error: impl std::fmt::Display) -> CliError {
    CliError {
        code: 3,
        message: format!("could not write project output: {error}"),
    }
}

fn project_error(error: ProjectDocumentError) -> CliError {
    match error {
        ProjectDocumentError::Journal(error) => journal_error(error),
        ProjectDocumentError::SampleMismatch => CliError {
            code: 1,
            message: format!("sample_mismatch: {error}"),
        },
        _ => CliError {
            code: 1,
            message: error.to_string(),
        },
    }
}

fn journal_error(error: journal::Error) -> CliError {
    CliError {
        code: 1,
        message: format!("{}: {error}", error.code()),
    }
}
