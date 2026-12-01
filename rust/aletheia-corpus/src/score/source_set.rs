//! Source-set digests for the scorer's identity, shared by the scorer and
//! its build script (`identity_build.rs` includes this file with `#[path]`,
//! so it uses only `std` and `sha2`).
//!
//! A source set is every tracked and untracked, not ignored, file under a
//! repository path (`git ls-files -z --cached --others --exclude-standard
//! -- <path>`, path-sorted and deduplicated); each file contributes
//! `path NUL sha256 LF` to a manifest, and a tracked file missing from the
//! work tree contributes `path NUL deleted LF`. The digest is the SHA-256 of
//! the manifest. This is the round-2 `decompiler_identity` method, so the
//! `rust/aletheia-core` digest is comparable with the round-2 scorecards.
//! Git runs read-only.

use std::fs;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

/// The source sets of the scorer's identity, in order. The first is the
/// decompiler; the rest are the scorer (the whole `aletheia-corpus` crate,
/// which holds the scorer, oracle, and tests), the MSVC helper it includes,
/// the corpus test helper the scorer tests include, the oracle child, and
/// the workspace build inputs.
pub const SETS: [&str; 8] = [
    "rust/aletheia-core",
    "rust/aletheia-corpus",
    "rust/test-support/msvc.rs",
    "rust/test-support/corpus.rs",
    "tools/corpus_oracle",
    "rust/Cargo.lock",
    "rust/Cargo.toml",
    "rust/rust-toolchain.toml",
];

/// The digest of one source set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceSet {
    pub path: String,
    pub files: u32,
    pub sha256: String,
}

fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(char::from(b"0123456789abcdef"[usize::from(byte >> 4)]));
        text.push(char::from(b"0123456789abcdef"[usize::from(byte & 15)]));
    }
    text
}

fn sha256(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// Runs read-only `git -C root <args>` and returns its standard output.
pub fn git(root: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|error| format!("git did not start: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

/// The digest of the source set at `path` (repository-relative) of the
/// repository at `root`. A set with no file is an error.
pub fn source_set(root: &Path, path: &str) -> Result<SourceSet, String> {
    let listed = git(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
            "--",
            path,
        ],
    )?;
    let mut paths: Vec<String> = listed
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return Err(format!("{path}: no tracked or untracked file"));
    }
    let mut manifest = Vec::new();
    for item in &paths {
        manifest.extend_from_slice(item.as_bytes());
        manifest.push(0);
        match fs::read(root.join(item)) {
            Ok(bytes) => manifest.extend_from_slice(sha256(&bytes).as_bytes()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                manifest.extend_from_slice(b"deleted")
            }
            Err(error) => return Err(format!("{item}: {error}")),
        }
        manifest.push(b'\n');
    }
    Ok(SourceSet {
        path: path.to_owned(),
        files: u32::try_from(paths.len()).map_err(|_| format!("{path}: too many files"))?,
        sha256: sha256(&manifest),
    })
}

/// Every set of [`SETS`], in order.
pub fn all(root: &Path) -> Result<Vec<SourceSet>, String> {
    SETS.iter().map(|path| source_set(root, path)).collect()
}

/// The one-line form the build script embeds: `path TAB files TAB sha256`
/// per set, joined by `;`.
pub fn encode(sets: &[SourceSet]) -> String {
    sets.iter()
        .map(|set| format!("{}\t{}\t{}", set.path, set.files, set.sha256))
        .collect::<Vec<_>>()
        .join(";")
}

/// Parses [`encode`]'s form; `Err` for anything else (the build script
/// embeds `unavailable:<reason>` when it could not compute the sets).
pub fn decode(text: &str) -> Result<Vec<SourceSet>, String> {
    if let Some(reason) = text.strip_prefix("unavailable:") {
        return Err(format!("the build had no source identity: {reason}"));
    }
    text.split(';')
        .map(|item| {
            let mut fields = item.split('\t');
            let (Some(path), Some(files), Some(sha256), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(format!("unreadable build identity entry {item:?}"));
            };
            let files = files
                .parse::<u32>()
                .map_err(|_| format!("unreadable file count in {item:?}"))?;
            if path.is_empty()
                || sha256.len() != 64
                || !sha256
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
            {
                return Err(format!("unreadable build identity entry {item:?}"));
            }
            Ok(SourceSet {
                path: path.to_owned(),
                files,
                sha256: sha256.to_owned(),
            })
        })
        .collect()
}
