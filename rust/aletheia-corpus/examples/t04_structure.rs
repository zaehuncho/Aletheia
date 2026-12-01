use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use aletheia_corpus::score::t04_structure;

fn main() -> ExitCode {
    let args: Vec<PathBuf> = std::env::args_os()
        .skip(1)
        .take(4)
        .map(Into::into)
        .collect();
    let [repo, build_cache, ghidra_reports] = args.as_slice() else {
        eprintln!("Usage: t04_structure <repo-root> <frozen-build-cache> <ghidra-report-root>");
        return ExitCode::from(2);
    };
    match t04_structure::score(repo, build_cache, ghidra_reports) {
        Ok(scorecard) => {
            let mut out = io::stdout().lock();
            let result = serde_json::to_writer_pretty(&mut out, &scorecard)
                .and_then(|()| out.write_all(b"\n").map_err(serde_json::Error::io));
            if let Err(error) = result {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}
