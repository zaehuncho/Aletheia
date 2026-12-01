//! Prints an `.altrace` file: header, completeness, chunks, every record and
//! the reader's diagnostics. The trace is hostile input: it is read with the
//! default limits, and every string from it is printed as JSON (control
//! characters escaped) or through an escaping `Display`.
//!
//! `cargo run -p aletheia-core --example trace_dump -- FILE [--summary]`
//!
//! Exit status: 0 complete, 3 partial (truncated or corrupt), 1 unreadable,
//! 2 usage.

use aletheia_core::cancellation::Cancellation;
use aletheia_core::trace::{
    ChunkInfo, Completeness, DiagnosticKind, EventKind, InstrumentationKind, Limits, Reader, Trace,
};
use serde::Serialize;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (path, summary) = match args.as_slice() {
        [path] => (path, false),
        [path, flag] if flag == "--summary" => (path, true),
        _ => {
            eprintln!("usage: trace_dump FILE [--summary]");
            return ExitCode::from(2);
        }
    };
    let limits = Limits::default();
    let len = match std::fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(error) => {
            eprintln!("{path:?}: {error}");
            return ExitCode::FAILURE;
        }
    };
    if len > limits.file_bytes {
        eprintln!(
            "{path:?}: {len} bytes, over the {}-byte limit",
            limits.file_bytes
        );
        return ExitCode::FAILURE;
    }
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{path:?}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let trace = match Reader::open(&bytes, limits, Cancellation::NEVER) {
        Ok(trace) => trace,
        Err(error) => {
            eprintln!("{path:?}: {error}");
            return ExitCode::FAILURE;
        }
    };
    print_summary(&trace);
    if !summary {
        print_records(&trace);
    }
    if trace.is_complete() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(3)
    }
}

fn json<T: Serialize>(value: &T) -> String {
    serde_json::to_string(value).unwrap_or_else(|error| format!("<unprintable: {error}>"))
}

fn print_summary(trace: &Trace) {
    let header = trace.header();
    println!(
        "schema {}.{}  producer {}  backend {}",
        header.schema.major,
        header.schema.minor,
        json(&(&header.producer.name, &header.producer.version)),
        header.producer.backend,
    );
    println!("header {}", json(header));
    match trace.completeness() {
        Completeness::Complete => println!("status complete"),
        Completeness::Truncated { last_good_chunk } => {
            println!("status truncated, last good chunk {last_good_chunk:?}")
        }
        Completeness::Corrupt {
            last_good_chunk,
            error,
        } => println!("status corrupt, last good chunk {last_good_chunk:?}: {error}"),
    }
    println!(
        "records: {} modules, {} threads, {} events, {} coverage, {} steps, {} blobs, {} instrumentation, {} diagnostics",
        trace.modules().len(),
        trace.threads().len(),
        trace.events().len(),
        trace.coverage_records().len(),
        trace.steps().len(),
        trace.blobs().count(),
        trace.instrumentation().len(),
        trace.recorded_diagnostics().len(),
    );
    for ChunkInfo {
        index,
        offset,
        tag,
        flags,
        len,
    } in trace.chunks()
    {
        println!("chunk {index:>5} {tag} offset {offset:#x} flags {flags:#x} len {len}");
    }
    if let Some(end) = trace.end() {
        println!("totals {}", json(&end.totals));
        println!("statement {}", json(&end.statement));
        println!("sha256 {}", end.sha256);
    }
    for diagnostic in trace.diagnostics() {
        println!("reader: {diagnostic}");
    }
}

fn print_records(trace: &Trace) {
    for module in trace.modules() {
        println!("MODS {}", json(module));
    }
    for thread in trace.threads() {
        println!("THRD {}", json(thread));
    }
    for event in trace.events() {
        match &event.kind {
            EventKind::Unknown { kind } => println!(
                "EVNT seq {} tid {:?} unknown kind \"{}\"",
                event.seq,
                event.tid,
                kind.escape_debug()
            ),
            _ => println!("EVNT {}", json(event)),
        }
    }
    for record in trace.coverage_records() {
        println!(
            "COVR module {} rva {:#x} size {} hits {}",
            record.module, record.rva, record.size, record.hits
        );
    }
    for step in trace.steps() {
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let regs: Vec<String> = step
            .reg_writes
            .iter()
            .map(|write| {
                let name = aletheia_core::trace::event::reg::name(write.reg)
                    .unwrap_or_else(|| format!("reg{}", write.reg));
                format!("{name}={}", hex(&write.value))
            })
            .collect();
        let mem: Vec<String> = step
            .mem
            .iter()
            .map(|access| format!("{} {:#x}={}", access.rw, access.addr, hex(&access.value)))
            .collect();
        println!(
            "STEP seq {} tid {} va {:#x} insn {} regs [{}] mem [{}]",
            step.seq,
            step.tid,
            step.va,
            hex(&step.insn),
            regs.join(" "),
            mem.join(" ")
        );
    }
    for (digest, bytes) in trace.blobs() {
        println!("BLOB {digest} {} bytes", bytes.len());
    }
    for record in trace.instrumentation() {
        match &record.kind {
            InstrumentationKind::Unknown { kind } => {
                println!(
                    "INST seq {} unknown kind \"{}\"",
                    record.seq,
                    kind.escape_debug()
                )
            }
            _ => println!("INST {}", json(record)),
        }
    }
    for record in trace.recorded_diagnostics() {
        match &record.kind {
            DiagnosticKind::Unknown { kind } => {
                println!("DIAG unknown kind \"{}\"", kind.escape_debug())
            }
            _ => println!("DIAG {}", json(record)),
        }
    }
}
