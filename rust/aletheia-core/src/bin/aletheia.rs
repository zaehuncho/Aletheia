//! The supported native command-line interface: static-only, bounded JSON
//! analysis of one file or of the regular files in one directory.
//!
//! cargo run -p aletheia-core --bin aletheia -- sample.exe --count 1000
//! cargo run -p aletheia-core --bin aletheia -- --batch samples --out batch.json
//!
//! See `aletheia --help` and docs/native-analysis.md for the report and
//! exit-code contracts.

fn main() -> std::process::ExitCode {
    aletheia_core::cli::main("aletheia")
}
