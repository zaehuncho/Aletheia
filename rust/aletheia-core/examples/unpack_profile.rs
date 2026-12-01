//! Profile the single-step unpack loop on one sample (T01-P6).
//!
//! Runs `run_unpack` with the configuration of the 2026-11-26 Sandbox handoff
//! run (800,000 steps, 90,000 ms; API hooks, guard pages, and PEB patches
//! off) and prints the step profile: steps per second, microseconds per step
//! for each phase, the region-class split, `rep` steps, debug events, and the
//! whole result as one JSON line.
//!
//! This executes the sample on the machine that runs the example. Run it
//! only in a disposable guest such as `test-corpus/qualification.wsb`; it
//! refuses to start without `--allow-host-execution`.
//!
//! Build on the host, then copy the executable into the guest:
//!   cargo build -p aletheia-core --release --example unpack_profile
//! Run in the guest:
//!   unpack_profile.exe --allow-host-execution <path.exe> [--max-steps N]
//!       [--timeout-ms N] [--api-hooks] [--anti-debug] [--guard-pages]
//!       [--json <new-file.json>]

use aletheia_core::unpack::{UnpackOptions, UnpackResult, run_unpack};
use std::io::Write;
use std::path::PathBuf;

const USAGE: &str = "usage: unpack_profile --allow-host-execution <path.exe> [--max-steps N] \
                     [--timeout-ms N] [--api-hooks] [--anti-debug] [--guard-pages] \
                     [--json <new-file.json>]";

struct Arguments {
    sample: PathBuf,
    options: UnpackOptions,
    json: Option<PathBuf>,
}

fn parse(mut arguments: impl Iterator<Item = String>) -> Result<Arguments, String> {
    let mut options = UnpackOptions {
        max_steps: 800_000,
        timeout_ms: 90_000,
        anti_anti_debug: false,
        guard_pages: false,
        api_hooks: false,
    };
    let mut allowed = false;
    let mut sample = None;
    let mut json = None;
    while let Some(argument) = arguments.next() {
        let mut number = |name: &str| {
            arguments
                .next()
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or(format!("{name} needs a number"))
        };
        match argument.as_str() {
            "--allow-host-execution" => allowed = true,
            "--max-steps" => options.max_steps = number("--max-steps")?,
            "--timeout-ms" => options.timeout_ms = number("--timeout-ms")?,
            "--api-hooks" => options.api_hooks = true,
            "--anti-debug" => options.anti_anti_debug = true,
            "--guard-pages" => options.guard_pages = true,
            "--json" => {
                json = Some(
                    arguments
                        .next()
                        .map(PathBuf::from)
                        .ok_or("--json needs a path")?,
                )
            }
            flag if flag.starts_with("--") => return Err(format!("unknown option {flag}")),
            path if sample.is_none() => sample = Some(PathBuf::from(path)),
            _ => return Err("only one sample path is accepted".into()),
        }
    }
    if !allowed {
        return Err(
            "this executes the sample on this machine; pass --allow-host-execution \
             only inside a disposable guest"
                .into(),
        );
    }
    Ok(Arguments {
        sample: sample.ok_or("a sample path is required")?,
        options,
        json,
    })
}

fn per_step(micros: u64, steps: u64) -> f64 {
    if steps == 0 {
        0.0
    } else {
        micros as f64 / steps as f64
    }
}

fn summarize(result: &UnpackResult) {
    println!("[profile] reason:        {}", result.reason);
    println!(
        "[profile] detected:      {} (oep {})",
        result.detected,
        result
            .oep
            .map(|oep| format!("{oep:#x}, rva {:#x}", oep.wrapping_sub(result.main_base)))
            .unwrap_or_else(|| "none".into())
    );
    println!("[profile] gave_up:       {}", result.gave_up);
    let Some(profile) = &result.profile else {
        println!("[profile] no step profile");
        return;
    };
    let steps = profile.steps;
    let seconds = profile.elapsed_ms as f64 / 1000.0;
    println!("[profile] steps:         {steps}");
    println!("[profile] elapsed_ms:    {}", profile.elapsed_ms);
    if seconds > 0.0 {
        println!("[profile] steps/s:       {:.0}", steps as f64 / seconds);
    }
    println!(
        "[profile] rep_steps:     {} ({:.2}% of steps)",
        profile.rep_steps,
        100.0 * per_step(profile.rep_steps, steps)
    );
    let classes = &profile.steps_by_class;
    println!(
        "[profile] classes:       image_target {} | image_other {} | module {} | private {} | other {}",
        classes.image_target, classes.image_other, classes.module, classes.private, classes.other
    );
    let phases = &profile.micros_by_phase;
    println!("[profile] microseconds per step by phase (total microseconds):");
    for (name, micros) in [
        ("read_rip", phases.read_rip),
        ("region_query", phases.region_query),
        ("target_match", phases.target_match),
        ("set_trap", phases.set_trap),
        ("wait_continue", phases.wait_continue),
        ("wait_idle", phases.wait_idle),
        ("rep_check", phases.rep_check),
        ("unattributed", phases.unattributed),
    ] {
        println!(
            "[profile]   {name:<14} {:>10.2} ({micros})",
            per_step(micros, steps)
        );
    }
    println!(
        "[profile] wait_timeouts: {} | foreign_single_steps: {} | debug events: {}",
        profile.wait_timeouts,
        profile.foreign_single_steps,
        profile.debug_events_by_code.total()
    );
    if let (Some(rip), Some(thread)) = (profile.last_rip, profile.last_thread) {
        println!(
            "[profile] last step:     rip {rip:#x} on thread {thread} (main_base {:#x})",
            result.main_base
        );
    }
}

fn main() {
    let arguments = match parse(std::env::args().skip(1)) {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!("[profile] {error}\n{USAGE}");
            std::process::exit(2);
        }
    };
    println!("[profile] sample:        {}", arguments.sample.display());
    let command = format!("\"{}\"", arguments.sample.display());
    let result = match run_unpack(&command, &arguments.options) {
        Ok(result) => result,
        Err(error) => {
            eprintln!("[profile] run_unpack failed: {error}");
            std::process::exit(1);
        }
    };
    summarize(&result);
    let json = serde_json::to_string(&result).expect("an unpack result serializes");
    println!("{json}");
    if let Some(path) = arguments.json {
        let written =
            std::fs::File::create_new(&path).and_then(|mut file| file.write_all(json.as_bytes()));
        if let Err(error) = written {
            eprintln!("[profile] could not write {}: {error}", path.display());
            std::process::exit(1);
        }
    }
}
