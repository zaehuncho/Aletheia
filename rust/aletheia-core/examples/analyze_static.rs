//! Compatibility entry point for the supported `aletheia` binary. Both run the
//! one implementation in `aletheia_core::cli`, so flags, reports, exit codes,
//! and no-clobber output are identical.
//!
//! cargo run -p aletheia-core --example analyze_static -- sample.exe \
//!     --count 1000 --addr 0x1000 --out report.json

fn main() -> std::process::ExitCode {
    aletheia_core::cli::main("analyze_static")
}
