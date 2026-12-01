//! Command-line parsing for the single-file and batch commands.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::path::PathBuf;

use super::batch::{BatchOptions, Limits};
use super::report::{DEFAULT_INSTRUCTION_COUNT, DrcovInput, ReportMode, Request};
use crate::engines::{self, EngineAvailability};
use crate::ir;
use crate::strings::engine::Request as StringsRequest;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Options {
    pub(crate) input: PathBuf,
    pub(crate) output: Option<PathBuf>,
    pub(crate) request: Request,
    pub(crate) drcov: Option<DrcovInput>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Arguments {
    Help,
    Analyze(Options),
    Batch(BatchOptions),
}

pub(crate) fn usage(program: &str) -> String {
    let mut help = format!(
        "Usage: {program} <path> [--count N] [--out FILE] [--addr RVA_OR_VA] [--ir] [--ast] [--c] [--validate N] [--pdb FILE] [--drcov FILE --drcov-module ID] [--simplify-predicates] [--simplify-dispatchers] [--simplify-mba] [--recover-strings]\n\
    {program} --batch DIR [--out FILE] [--max-files N] [--max-scan-entries N] [--max-report-bytes N] [per-file options]\n\
    {program} --pack-recovered MANIFEST.json PAYLOAD.bin OUTPUT.alrec\n\
    {program} --write-vm-fixture OUTPUT.alvm\n\
    {program} mcp --sample FILE [--project FILE] [--help]\n\
    {program} project log|conflicts PROJECT [--sample FILE]\n\
    {program} project merge OURS THEIRS [--sample FILE] [--out FILE] [--schema 1|2] [--drop-unsupported]\n\
    {program} project merge-driver BASE OURS THEIRS\n\
    {program} engines\n\
    {program} <path> --pe-metadata [--out FILE]\n\
    {program} <path> --pe-triage [--out FILE]\n\
    {program} <path> --library-functions [--out FILE]\n\
    {program} analyze <path> --java [--out FILE]\n\
    {program} <path> --pdb-symbols FILE [--out FILE]\n\
    {program} analyze <path> --lift-coverage [--out FILE]\n\
    --count applies to PE and recovered code, defaults to {DEFAULT_INSTRUCTION_COUNT}, and is clamped to 1..10000.\n\
    --addr accepts decimal or 0x hexadecimal; 0 selects the recorded entry.\n\
    --ir includes integer IR and, where available, Win64 frame evidence.\n\
    --ast includes the native Win64 AST and its source tokens.\n\
    --validate N includes the AST and compares it with lifted IR on N inputs (1..={validate_max}).\n\
    --pdb uses a matching local PDB for the selected procedure's code bounds and debug metadata.\n\
    --drcov overlays a local binary DynamoRIO coverage log using the selected containing module ID.\n\
    --simplify-predicates renders proved branch reductions for a Windows x64 PE.\n\
    --simplify-dispatchers renders proved shortcuts through register-state compare chains.\n\
    --simplify-mba renders proved fixed-width mixed Boolean-arithmetic expressions.\n\
    --recover-strings reports modeled stack strings across supported local calls in a Windows x64 PE function.\n\
    --pe-metadata reports file-backed PE directory evidence without code traversal.\n\
    --pe-triage reports printable strings, overlapping entropy windows, and signatures with references.\n\
    --library-functions reports exact matches to known MSVC x64 library bodies.\n\
    --java lists a JVM .class file with fields, methods, and resolved bytecode operands.\n\
    --lift-coverage compares bounded recursive and linear lift counts for one PE.\n\
    --pdb-symbols reports public functions from an identity-matched local PDB.\n\
    --strings-max-items N sets the image strings item limit and requires --strings.\n\
    --out creates a new JSON report without replacing an existing file.\n\
    --batch analyzes the regular files directly inside DIR, one at a time in file-name order,\n\
      and emits one versioned batch report. Subdirectories, links, and reparse points are\n\
      counted and skipped. Per-file options are --count, --ir, --ast, --c, --validate, --pe-metadata, --pe-triage,\n\
      --library-functions, --lift-coverage, --simplify-*, and --recover-strings; --addr, --pdb, and\n\
      --pdb-symbols and --drcov apply to a single input only.\n\
    --max-files bounds analyzed files (default {files}, {files_min}..{files_max}).\n\
    --max-scan-entries bounds examined directory entries (default {scan}, {scan_min}..{scan_max}).\n\
    --max-report-bytes bounds the batch report (default {bytes}, {bytes_min}..{bytes_max}).\n\
    Reports are written to stdout unless --out is given; diagnostics go to stderr.\n\
    Exit codes: 0 requested stages succeeded, 1 a read, analysis, or discovery stage failed or a\n\
      batch was truncated, 2 invalid arguments or a disallowed destination, 3 report output failed.\n\
    The sample is read for static analysis only; it is never executed.",
        files = Limits::DEFAULT.max_files,
        files_min = Limits::MIN.max_files,
        files_max = Limits::MAX.max_files,
        scan = Limits::DEFAULT.max_scan_entries,
        scan_min = Limits::MIN.max_scan_entries,
        scan_max = Limits::MAX.max_scan_entries,
        bytes = Limits::DEFAULT.max_report_bytes,
        bytes_min = Limits::MIN.max_report_bytes,
        bytes_max = Limits::MAX.max_report_bytes,
        validate_max = ir::deobf::MAX_VALIDATOR_INPUTS,
    );
    help.push_str("\n\nAnalysis engines:\n");
    for capability in engines::capabilities() {
        if let Some(flag) = capability.flag {
            let _ = write!(help, "  {flag}  {}", capability.description);
            if let EngineAvailability::Unavailable { reason } = capability.availability {
                let _ = write!(help, " Unavailable: {reason}");
            }
            help.push('\n');
        }
    }
    help
}

pub(crate) fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Arguments, String> {
    let mut args = args.into_iter().peekable();
    if args.peek().is_some_and(|arg| arg == "analyze") {
        args.next();
    }
    if args
        .peek()
        .is_some_and(|arg| arg == "--help" || arg == "-h")
    {
        args.next();
        return if args.next().is_none() {
            Ok(Arguments::Help)
        } else {
            Err("--help must be used without other arguments".into())
        };
    }
    let mut input = None;
    let mut output = None;
    let mut count = None;
    let mut address = None;
    let mut ir = false;
    let mut ast = false;
    let mut c_preview = false;
    let mut validate = None;
    let mut report_mode = ReportMode::Code;
    let mut simplification = ir::simplify::Options::default();
    let mut pdb = None;
    let mut drcov_path = None;
    let mut drcov_module = None;
    let mut batch = None;
    let mut analyze_strings = false;
    let mut strings_max_items = None;
    let mut max_files = None;
    let mut max_scan_entries = None;
    let mut max_report_bytes = None;
    let mut positional_only = false;
    while let Some(arg) = args.next() {
        if !positional_only {
            match arg.to_str() {
                Some("--") => {
                    positional_only = true;
                    continue;
                }
                Some("--out") => {
                    if output.is_some() {
                        return Err("--out was supplied more than once".into());
                    }
                    output = Some(PathBuf::from(option_value(&mut args, "--out")?));
                    continue;
                }
                Some("--batch") => {
                    if batch.is_some() {
                        return Err("--batch was supplied more than once".into());
                    }
                    batch = Some(PathBuf::from(option_value(&mut args, "--batch")?));
                    continue;
                }
                Some("--max-files") => {
                    max_files = Some(limit_value(
                        &mut args,
                        "--max-files",
                        max_files.is_some(),
                        Limits::MIN.max_files.into(),
                        Limits::MAX.max_files.into(),
                    )? as u32);
                    continue;
                }
                Some("--max-scan-entries") => {
                    max_scan_entries = Some(limit_value(
                        &mut args,
                        "--max-scan-entries",
                        max_scan_entries.is_some(),
                        Limits::MIN.max_scan_entries.into(),
                        Limits::MAX.max_scan_entries.into(),
                    )? as u32);
                    continue;
                }
                Some("--max-report-bytes") => {
                    max_report_bytes = Some(limit_value(
                        &mut args,
                        "--max-report-bytes",
                        max_report_bytes.is_some(),
                        Limits::MIN.max_report_bytes,
                        Limits::MAX.max_report_bytes,
                    )?);
                    continue;
                }
                Some("--count") => {
                    if count.is_some() {
                        return Err("--count was supplied more than once".into());
                    }
                    let value = parse_integer(&option_value(&mut args, "--count")?, "--count")?;
                    count =
                        Some(u32::try_from(value).map_err(|_| "--count exceeds u32".to_owned())?);
                    continue;
                }
                Some("--addr") => {
                    if address.is_some() {
                        return Err("--addr was supplied more than once".into());
                    }
                    address = Some(parse_integer(
                        &option_value(&mut args, "--addr")?,
                        "--addr",
                    )?);
                    continue;
                }
                Some("--ir") => {
                    if ir {
                        return Err("--ir was supplied more than once".into());
                    }
                    ir = true;
                    continue;
                }
                Some("--ast") => {
                    if ast {
                        return Err("--ast was supplied more than once".into());
                    }
                    ast = true;
                    continue;
                }
                Some("--c") => {
                    if c_preview {
                        return Err("--c was supplied more than once".into());
                    }
                    c_preview = true;
                    continue;
                }
                Some("--java") => {
                    if report_mode != ReportMode::Code {
                        return Err("select one report mode".into());
                    }
                    report_mode = ReportMode::Java;
                    continue;
                }
                Some("--validate") => {
                    validate = Some(limit_value(
                        &mut args,
                        "--validate",
                        validate.is_some(),
                        1,
                        ir::deobf::MAX_VALIDATOR_INPUTS.into(),
                    )? as u32);
                    continue;
                }
                Some(
                    flag @ ("--pe-metadata"
                    | "--pe-triage"
                    | "--library-functions"
                    | "--lift-coverage"),
                ) => {
                    if report_mode != ReportMode::Code {
                        return Err("select one PE report mode".into());
                    }
                    report_mode = match flag {
                        "--pe-metadata" => ReportMode::PeMetadata,
                        "--pe-triage" => ReportMode::PeTriage,
                        "--lift-coverage" => ReportMode::LiftCoverage,
                        _ => ReportMode::LibraryFunctions,
                    };
                    continue;
                }
                Some("--pdb-symbols") => {
                    if report_mode != ReportMode::Code {
                        return Err("select one PE report mode".into());
                    }
                    report_mode = ReportMode::PdbSymbols(PathBuf::from(option_value(
                        &mut args,
                        "--pdb-symbols",
                    )?));
                    continue;
                }
                Some("--simplify-predicates") => {
                    if simplification.predicates {
                        return Err("--simplify-predicates was supplied more than once".into());
                    }
                    simplification.predicates = true;
                    continue;
                }
                Some("--simplify-dispatchers") => {
                    if simplification.dispatchers {
                        return Err("--simplify-dispatchers was supplied more than once".into());
                    }
                    simplification.dispatchers = true;
                    continue;
                }
                Some("--simplify-mba") => {
                    if simplification.mba {
                        return Err("--simplify-mba was supplied more than once".into());
                    }
                    simplification.mba = true;
                    continue;
                }
                Some("--recover-strings") => {
                    if simplification.strings {
                        return Err("--recover-strings was supplied more than once".into());
                    }
                    simplification.strings = true;
                    continue;
                }
                Some("--strings") => {
                    if analyze_strings {
                        return Err("--strings was supplied more than once".into());
                    }
                    analyze_strings = true;
                    continue;
                }
                Some("--strings-max-items") => {
                    if strings_max_items.is_some() {
                        return Err("--strings-max-items was supplied more than once".into());
                    }
                    let number = parse_integer(
                        &option_value(&mut args, "--strings-max-items")?,
                        "--strings-max-items",
                    )?;
                    let range = StringsRequest::MAX_ITEMS_RANGE;
                    strings_max_items = Some(
                        usize::try_from(number)
                            .ok()
                            .filter(|value| range.contains(value))
                            .ok_or_else(|| {
                                format!(
                                    "--strings-max-items must be in {}..={}",
                                    range.start(),
                                    range.end(),
                                )
                            })?,
                    );
                    continue;
                }
                Some("--pdb") => {
                    if pdb.is_some() {
                        return Err("--pdb was supplied more than once".into());
                    }
                    pdb = Some(PathBuf::from(option_value(&mut args, "--pdb")?));
                    continue;
                }
                Some("--drcov") => {
                    if drcov_path.is_some() {
                        return Err("--drcov was supplied more than once".into());
                    }
                    drcov_path = Some(PathBuf::from(option_value(&mut args, "--drcov")?));
                    continue;
                }
                Some("--drcov-module") => {
                    if drcov_module.is_some() {
                        return Err("--drcov-module was supplied more than once".into());
                    }
                    let value = parse_integer(
                        &option_value(&mut args, "--drcov-module")?,
                        "--drcov-module",
                    )?;
                    drcov_module = Some(
                        u16::try_from(value)
                            .ok()
                            .filter(|id| *id != u16::MAX)
                            .ok_or_else(|| {
                                "--drcov-module requires a module ID below 65535".to_string()
                            })?,
                    );
                    continue;
                }
                Some(flag) if flag.starts_with('-') => {
                    return Err(format!("unknown option: {flag}"));
                }
                _ => {}
            }
        }
        if arg.is_empty() {
            return Err("input sample path must not be empty".into());
        }
        if input.replace(PathBuf::from(arg)).is_some() {
            return Err("only one input sample path is accepted".into());
        }
    }
    let drcov = match (drcov_path, drcov_module) {
        (Some(path), Some(module_id)) => Some(DrcovInput { path, module_id }),
        (None, None) => None,
        _ => return Err("--drcov and --drcov-module must be supplied together".into()),
    };
    if report_mode != ReportMode::Code
        && (address.is_some()
            || count.is_some()
            || ir
            || ast
            || c_preview
            || validate.is_some()
            || simplification.enabled()
            || pdb.is_some()
            || drcov.is_some())
    {
        return Err("report modes do not accept code analysis options".into());
    }
    if !analyze_strings && strings_max_items.is_some() {
        return Err("--strings-max-items requires --strings".into());
    }
    let strings = analyze_strings.then(|| StringsRequest {
        max_items: strings_max_items.unwrap_or(StringsRequest::DEFAULT.max_items),
    });
    let Some(directory) = batch else {
        for (flag, supplied) in [
            ("--max-files", max_files.is_some()),
            ("--max-scan-entries", max_scan_entries.is_some()),
            ("--max-report-bytes", max_report_bytes.is_some()),
        ] {
            if supplied {
                return Err(format!("{flag} requires --batch"));
            }
        }
        return Ok(Arguments::Analyze(Options {
            input: input.ok_or_else(|| "a sample path is required".to_owned())?,
            output,
            drcov,
            request: Request {
                count: count.unwrap_or(DEFAULT_INSTRUCTION_COUNT),
                address: address.unwrap_or(0),
                ir,
                ast,
                c_preview,
                validate,
                mode: report_mode,
                simplification,
                strings,
                pdb,
            },
        }));
    };
    if input.is_some() {
        return Err("--batch takes the directory as its value and accepts no sample path".into());
    }
    if address.is_some() {
        return Err("--addr selects a function in one image and cannot be combined with --batch; each batch item starts at its recorded entry".into());
    }
    if pdb.is_some() || matches!(report_mode, ReportMode::PdbSymbols(_)) {
        return Err(
            "--pdb and --pdb-symbols match one image and cannot be combined with --batch".into(),
        );
    }
    if drcov.is_some() {
        return Err("--drcov matches one image and cannot be combined with --batch".into());
    }
    Ok(Arguments::Batch(BatchOptions {
        directory,
        output,
        request: Request {
            count: count.unwrap_or(DEFAULT_INSTRUCTION_COUNT),
            address: 0,
            ir,
            ast,
            c_preview,
            validate,
            mode: report_mode,
            simplification,
            strings,
            pdb: None,
        },
        limits: Limits {
            max_files: max_files.unwrap_or(Limits::DEFAULT.max_files),
            max_scan_entries: max_scan_entries.unwrap_or(Limits::DEFAULT.max_scan_entries),
            max_report_bytes: max_report_bytes.unwrap_or(Limits::DEFAULT.max_report_bytes),
        },
    }))
}

fn option_value(args: &mut impl Iterator<Item = OsString>, flag: &str) -> Result<OsString, String> {
    let value = args
        .next()
        .ok_or_else(|| format!("{flag} requires a value"))?;
    if value.to_str().is_some_and(|value| value.starts_with("--")) || value.is_empty() {
        return Err(format!("{flag} requires a value"));
    }
    Ok(value)
}

/// Batch limits are rejected, not clamped, when outside their accepted range.
fn limit_value(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
    repeated: bool,
    min: u64,
    max: u64,
) -> Result<u64, String> {
    if repeated {
        return Err(format!("{flag} was supplied more than once"));
    }
    let value = parse_integer(&option_value(args, flag)?, flag)?;
    if !(min..=max).contains(&value) {
        return Err(format!("{flag} accepts {min}..{max}"));
    }
    Ok(value)
}

fn parse_integer(value: &OsStr, flag: &str) -> Result<u64, String> {
    let value = value
        .to_str()
        .ok_or_else(|| format!("{flag} requires a decimal or hexadecimal integer"))?;
    let parsed = if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        value.parse::<u64>()
    };
    parsed.map_err(|_| format!("{flag} requires an unsigned decimal or 0x hexadecimal integer"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Result<Arguments, String> {
        parse_args(values.iter().map(OsString::from))
    }

    #[test]
    fn parses_defaults_and_explicit_options() {
        assert_eq!(
            args(&["sample.exe"]).unwrap(),
            Arguments::Analyze(Options {
                input: "sample.exe".into(),
                output: None,
                drcov: None,
                request: Request {
                    count: 1000,
                    address: 0,
                    ir: false,
                    ast: false,
                    c_preview: false,
                    validate: None,
                    mode: ReportMode::Code,
                    simplification: ir::simplify::Options::default(),
                    strings: None,
                    pdb: None,
                },
            })
        );
        assert_eq!(
            args(&[
                "--count",
                "0x20",
                "sample.exe",
                "--addr",
                "0X140001000",
                "--ir",
                "--ast",
                "--simplify-predicates",
                "--simplify-dispatchers",
                "--simplify-mba",
                "--recover-strings",
                "--out",
                "report.json",
                "--pdb",
                "sample.pdb"
            ])
            .unwrap(),
            Arguments::Analyze(Options {
                input: "sample.exe".into(),
                output: Some("report.json".into()),
                drcov: None,
                request: Request {
                    count: 32,
                    address: 0x140001000,
                    ir: true,
                    ast: true,
                    c_preview: false,
                    validate: None,
                    mode: ReportMode::Code,
                    simplification: ir::simplify::Options {
                        predicates: true,
                        dispatchers: true,
                        mba: true,
                        strings: true,
                    },
                    strings: None,
                    pdb: Some("sample.pdb".into()),
                },
            })
        );
        assert_eq!(args(&["--help"]).unwrap(), Arguments::Help);
        let Ok(Arguments::Analyze(options)) = args(&["analyze", "sample.exe", "--validate", "64"])
        else {
            panic!("--validate must work without --ast");
        };
        assert_eq!(options.request.validate, Some(64));
        assert!(options.request.uses_ast());
        for (flag, mode) in [
            ("--pe-metadata", ReportMode::PeMetadata),
            ("--pe-triage", ReportMode::PeTriage),
            ("--library-functions", ReportMode::LibraryFunctions),
        ] {
            let Ok(Arguments::Analyze(options)) = args(&["sample.dll", flag]) else {
                panic!("{flag} was rejected");
            };
            assert_eq!(options.request.mode, mode);
        }
        assert!(matches!(
            args(&["--", "-sample.exe"]),
            Ok(Arguments::Analyze(_))
        ));
    }

    #[test]
    fn rejects_missing_unknown_duplicate_and_invalid_arguments() {
        for invalid in [
            vec![],
            vec![""],
            vec!["sample.exe", "--unknown"],
            vec!["sample.exe", "--simplify-mba", "--simplify-mba"],
            vec!["sample.exe", "--recover-strings", "--recover-strings"],
            vec!["sample.exe", "--pe-metadata", "--ir"],
            vec!["sample.exe", "--pe-metadata", "--ast"],
            vec!["sample.exe", "--pe-metadata", "--pe-metadata"],
            vec!["sample.exe", "--pe-metadata", "--pe-triage"],
            vec!["sample.exe", "--pe-triage", "--addr", "0x1000"],
            vec![
                "sample.exe",
                "--simplify-dispatchers",
                "--simplify-dispatchers",
            ],
            vec!["sample.exe", "other.exe"],
            vec!["sample.exe", "--count"],
            vec!["sample.exe", "--out", "--addr", "1"],
            vec!["sample.exe", "--count", "-1"],
            vec!["sample.exe", "--count", "4294967296"],
            vec!["sample.exe", "--addr", "18446744073709551616"],
            vec!["sample.exe", "--addr", "0x"],
            vec!["sample.exe", "--count", "1.5"],
            vec!["sample.exe", "--count", "1", "--count", "2"],
            vec!["sample.exe", "--addr", "1", "--addr", "2"],
            vec!["sample.exe", "--out", "a", "--out", "b"],
            vec!["sample.exe", "--ir", "--ir"],
            vec!["sample.exe", "--ast", "--ast"],
            vec!["sample.exe", "--validate"],
            vec!["sample.exe", "--validate", "0"],
            vec!["sample.exe", "--validate", "513"],
            vec!["sample.exe", "--validate", "1", "--validate", "2"],
            vec!["sample.exe", "--pe-metadata", "--validate", "1"],
            vec!["--help", "sample.exe"],
        ] {
            assert!(args(&invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn parses_batch_defaults_limits_and_carried_options() {
        assert_eq!(
            args(&["--batch", "samples"]).unwrap(),
            Arguments::Batch(BatchOptions {
                directory: "samples".into(),
                output: None,
                request: Request::default(),
                limits: Limits::DEFAULT,
            })
        );
        assert_eq!(
            args(&[
                "--count",
                "64",
                "--batch",
                "samples dir",
                "--ir",
                "--simplify-mba",
                "--out",
                "batch.json",
                "--max-files",
                "2",
                "--max-scan-entries",
                "0x10",
                "--max-report-bytes",
                "16384",
            ])
            .unwrap(),
            Arguments::Batch(BatchOptions {
                directory: "samples dir".into(),
                output: Some("batch.json".into()),
                request: Request {
                    count: 64,
                    ir: true,
                    simplification: ir::simplify::Options {
                        mba: true,
                        ..Default::default()
                    },
                    ..Request::default()
                },
                limits: Limits {
                    max_files: 2,
                    max_scan_entries: 16,
                    max_report_bytes: 16384,
                },
            })
        );
        let Ok(Arguments::Batch(options)) = args(&["--batch", "samples", "--pe-triage"]) else {
            panic!("a PE report mode carries through to batch items");
        };
        assert_eq!(options.request.mode, ReportMode::PeTriage);
    }

    #[test]
    fn rejects_single_input_options_and_out_of_range_limits_in_batch_mode() {
        for invalid in [
            vec!["--batch"],
            vec!["--batch", "a", "--batch", "b"],
            vec!["--batch", "samples", "sample.exe"],
            vec!["--batch", "samples", "--addr", "0x1000"],
            vec!["--batch", "samples", "--pdb", "sample.pdb"],
            vec!["--batch", "samples", "--pdb-symbols", "sample.pdb"],
            vec!["--batch", "samples", "--pe-metadata", "--ir"],
            vec!["--batch", "samples", "--max-files", "0"],
            vec!["--batch", "samples", "--max-files", "4097"],
            vec!["--batch", "samples", "--max-files", "1", "--max-files", "2"],
            vec!["--batch", "samples", "--max-scan-entries", "0"],
            vec!["--batch", "samples", "--max-scan-entries", "65537"],
            vec!["--batch", "samples", "--max-report-bytes", "16383"],
            vec!["--batch", "samples", "--max-report-bytes", "1073741825"],
            vec!["--batch", "samples", "--max-report-bytes", "many"],
            vec!["sample.exe", "--max-files", "4"],
            vec!["sample.exe", "--max-scan-entries", "4"],
            vec!["sample.exe", "--max-report-bytes", "65536"],
        ] {
            assert!(args(&invalid).is_err(), "{invalid:?}");
        }
    }
}
