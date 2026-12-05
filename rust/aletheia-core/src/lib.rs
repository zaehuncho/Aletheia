//! Aletheia analysis engine, ported from the Python reference at ../../aletheia/.
//!
//! ## Layout mirrors the Python side so the port stays 1:1 auditable
//!
//! | Python                     | Rust                            |
//! |----------------------------|---------------------------------|
//! | `aletheia/pe.py`           | [`pe`]                          |
//! | `aletheia/detect.py`       | [`detect`]                      |
//! | `aletheia/disasm.py`       | [`disasm`]                      |
//! | static orchestration      | [`analysis`]                    |
//!
//! ## Correctness gate
//!
//! PE fields and detector verdicts are compared against Python on shared
//! generated fixtures in `tests/fixtures/pe_parity.py`. Python decompiler
//! golden files remain that engine's contract: the lightweight Rust emitter
//! is not a port of the Python SSA pipeline and does not claim golden parity.
//!
//! ## Design pillars carried over from Python
//!
//! - Fails closed on hostile input. Every parser returns `Result` with a
//!   typed error; never panics on garbage bytes.
//! - No external PE parser crates. iced-x86 supplies instruction decoding;
//!   serde and thiserror supply serialization and structured errors.
//! - Honest limits documented on the type itself.

pub mod abi;
pub mod analysis;
pub mod annotate;
pub mod api;
pub mod arch;
pub mod arm64;
pub mod boilerplate;
pub mod cancellation;
pub mod cli;
pub mod db;
pub mod debug_types;
pub mod decompile;
pub mod detect;
pub mod devirt;
pub mod disasm;
pub mod drcov;
pub mod dynamic;
pub mod edits;
pub mod embedded;
pub mod engines;
mod file_input;
#[cfg(windows)]
pub mod file_output;
pub mod fingerprints;
pub mod fixture_vm;
pub mod graph_drawing;
pub mod guid;
pub mod identify;
pub mod image;
pub mod indirect;
pub mod intel;
pub mod interop;
pub mod ir;
pub mod ir2;
pub mod journal;
pub mod jvm;
pub mod library_functions;
pub mod lift_coverage;
pub mod managed;
pub mod minidump;
pub mod native_api;
pub mod netcap;
pub mod payload;
pub mod pe;
pub mod program;
pub mod project;
pub mod recovered;
pub mod references;
pub mod search;
pub mod similarity;
pub mod strings;
pub mod surface;
pub mod switches;
pub mod sym;
pub mod symbols;
pub mod trace;
pub mod triage;
pub mod types;
pub mod unpack;
pub mod wasm;
pub mod win32_api;

#[cfg(test)]
#[path = "../../test-support/mutations.rs"]
mod test_mutations;

#[cfg(test)]
#[path = "../../test-support/pe_builder.rs"]
mod test_pe_builder;

/// Crate-wide error type. Module errors convert into this.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("PE parse error: {0}")]
    Pe(#[from] pe::PeError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

/// The stack reserved for a thread that runs analysis. The Windows main
/// thread has 1 MiB, which a debug build of the frame flow exceeds on a
/// two-function input that fits in 2 MiB (each flow state is about 5 KiB
/// and unoptimized frames keep many copies). Windows reserves the size and
/// commits pages on use.
pub const ANALYSIS_STACK_BYTES: usize = 16 << 20;

/// Runs `work` on a scoped thread with [`ANALYSIS_STACK_BYTES`] of stack and
/// returns its result, resuming any panic on the calling thread.
pub fn on_analysis_stack<T: Send>(work: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        std::thread::Builder::new()
            .name("aletheia-analysis".into())
            .stack_size(ANALYSIS_STACK_BYTES)
            .spawn_scoped(scope, work)
            .expect("the analysis thread starts")
            .join()
            .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
}

/// Convenience: parse a PE + compute its packer verdict in one call.
///
/// Reads the file so it can pass the raw bytes to `detect::analyze` (Lethe's
/// magic requires seeing the file body, not just parsed structures).
pub fn analyze_path<P: AsRef<std::path::Path>>(path: P) -> Result<(pe::PeInfo, detect::Verdict)> {
    let raw = std::fs::read(&path)?;
    let info = pe::parse_bytes(&raw);
    let verdict = detect::analyze(&info, Some(&raw));
    Ok((info, verdict))
}
