//! Build script: embeds the source identity this crate is built from (the
//! decompiler `rust/aletheia-core`, the scorer crate, its test helpers, the
//! oracle child, and the workspace build inputs; `src/score/source_set.rs`)
//! as the `ALETHEIA_SCORER_BUILD_IDENTITY` compile-time variable, the
//! rustc commit as `ALETHEIA_SCORER_RUSTC_COMMIT`, that rustc's sysroot as
//! `ALETHEIA_SCORER_RUSTC_SYSROOT`, and the target triple as
//! `ALETHEIA_SCORER_TARGET` (`src/score/provenance.rs`). The scorer
//! recomputes the same sets when it runs and refuses when they differ, so a
//! scorecard always names the sources its binary was built from. Git runs
//! read-only; without git the variable says `unavailable:` and the scorer
//! refuses to run.

#[path = "src/score/source_set.rs"]
#[allow(dead_code)]
mod source_set;

use std::path::PathBuf;

fn main() {
    let manifest = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").expect("cargo sets it"));
    let root = manifest.join("../..");
    for path in [
        "../aletheia-core",
        ".",
        "../test-support/msvc.rs",
        "../test-support/corpus.rs",
        "../../tools/corpus_oracle",
        "../Cargo.lock",
        "../Cargo.toml",
        "../rust-toolchain.toml",
        "../../.git/index",
    ] {
        println!("cargo:rerun-if-changed={path}");
    }
    let value = match source_set::all(&root) {
        Ok(sets) => source_set::encode(&sets),
        Err(reason) => format!("unavailable:{}", reason.replace(['\r', '\n'], " ")),
    };
    println!("cargo:rustc-env=ALETHEIA_SCORER_BUILD_IDENTITY={value}");
    // The rustc commit, which the toolchain library paths in the scorer
    // binary's PDB carry (`src/score/provenance.rs`).
    let rustc = std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into());
    let commit = std::process::Command::new(&rustc)
        .arg("-vV")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("commit-hash: ").map(str::to_owned))
        })
        .unwrap_or_default();
    println!("cargo:rustc-env=ALETHEIA_SCORER_RUSTC_COMMIT={commit}");
    // The sysroot whose standard library objects the binary links, and the
    // target they are for (an empty value refuses every sysroot module).
    let sysroot = std::process::Command::new(&rustc)
        .args(["--print", "sysroot"])
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map(|text| text.trim().to_owned())
        .unwrap_or_default();
    println!("cargo:rustc-env=ALETHEIA_SCORER_RUSTC_SYSROOT={sysroot}");
    let target = std::env::var("TARGET").unwrap_or_default();
    println!("cargo:rustc-env=ALETHEIA_SCORER_TARGET={target}");
}
