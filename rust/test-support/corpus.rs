//! Explicit skips for toolchain-gated tests (suite plan T17-P3, shared test
//! support per master plan C30 and D21).
//!
//! A test that needs an external tool asks for it here instead of panicking
//! or returning early on its own. When the tool is missing, the call prints
//! `NOT RUN: <test> needs <tool>` and returns `None`, and the test returns.
//! When the run sets `ALETHEIA_REQUIRE_TOOLCHAIN` (any value except empty or
//! `0`), the same call panics instead, so a gated CI job cannot skip silently.
//!
//! [`require_tool`] looks a tool up on `PATH`. [`require_found`] takes the
//! result of a locator that searched elsewhere, such as `msvc::msvc_x64_cl`.
//! Each has a `_with` variant that takes `require` as an argument and a `_to`
//! variant that also takes the output stream, and [`report_missing`] also
//! takes the test name, so tests of this file never set environment variables
//! (`std::env::set_var` is `unsafe` in edition 2024 and races across test
//! threads) and can read the `NOT RUN` line back.
//!
//! The `NOT RUN` line goes straight to the process's standard error, on a line
//! of its own, not through `eprintln!`, which libtest captures. A skip
//! therefore shows in a plain `cargo test` run, not only under `--nocapture`.
//!
//! `PATH` lookup ignores relative entries, so a tool is never picked up from
//! the current directory. On Windows a name without an executable extension is
//! tried with each `PATHEXT` extension, as `CreateProcess` does.
//!
//! The file uses only `std`. Include it with
//! `#[path = "../../test-support/corpus.rs"] mod corpus;`. Misuse, such as a
//! tool name that contains a path separator, panics: it is a bug in the
//! calling test.

// Each including test crate uses a different subset of this file.
#![allow(dead_code)]

use std::ffi::OsStr;
use std::io::{self, Write};
use std::panic::Location;
use std::path::{Component, Path, PathBuf};
use std::{env, thread};

/// Set to any value except empty or `0` to turn every `NOT RUN` skip into a
/// test failure.
pub const REQUIRE_TOOLCHAIN_VAR: &str = "ALETHEIA_REQUIRE_TOOLCHAIN";

/// `PATH` entries searched, at most.
pub const MAX_PATH_ENTRIES: usize = 4096;
/// `PATHEXT` extensions tried, at most.
pub const MAX_EXTENSIONS: usize = 32;
/// Extensions tried on Windows when `PATHEXT` is unset or holds none.
pub const DEFAULT_WINDOWS_EXTENSIONS: [&str; 4] = [".com", ".exe", ".bat", ".cmd"];

/// Whether this run forbids skips (`ALETHEIA_REQUIRE_TOOLCHAIN`).
pub fn toolchain_required() -> bool {
    require_from_env(env::var_os(REQUIRE_TOOLCHAIN_VAR).as_deref())
}

/// The rule [`toolchain_required`] applies to the variable's value. It fails
/// closed: a value that is not empty or `0`, including one that is not UTF-8,
/// requires the toolchain.
pub fn require_from_env(value: Option<&OsStr>) -> bool {
    match value.map(OsStr::to_str) {
        None => false,
        Some(Some(text)) => !matches!(text.trim(), "" | "0"),
        Some(None) => true,
    }
}

/// Finds `name` on `PATH`, or reports it missing under the run's
/// `ALETHEIA_REQUIRE_TOOLCHAIN` setting.
#[track_caller]
pub fn require_tool(name: &str) -> Option<PathBuf> {
    require_tool_with(name, toolchain_required())
}

/// Finds `name` on `PATH`. A missing tool prints `NOT RUN` and returns `None`,
/// or panics when `require` is true.
#[track_caller]
pub fn require_tool_with(name: &str, require: bool) -> Option<PathBuf> {
    require_tool_to(name, require, &mut io::stderr())
}

/// [`require_tool_with`] writing its `NOT RUN` line to `stream` instead of
/// standard error.
#[track_caller]
pub fn require_tool_to(name: &str, require: bool, stream: &mut dyn Write) -> Option<PathBuf> {
    require_found_to(name, find_tool(name), require, stream)
}

/// Passes through a tool that another locator found, or reports `tool` (a
/// description, such as `msvc::MSVC_X64_CL`) missing under the run's
/// `ALETHEIA_REQUIRE_TOOLCHAIN` setting.
#[track_caller]
pub fn require_found(tool: &str, found: Option<PathBuf>) -> Option<PathBuf> {
    require_found_with(tool, found, toolchain_required())
}

/// [`require_found`] with `require` as an argument.
#[track_caller]
pub fn require_found_with(tool: &str, found: Option<PathBuf>, require: bool) -> Option<PathBuf> {
    require_found_to(tool, found, require, &mut io::stderr())
}

/// [`require_found_with`] writing its `NOT RUN` line to `stream` instead of
/// standard error.
#[track_caller]
pub fn require_found_to(
    tool: &str,
    found: Option<PathBuf>,
    require: bool,
    stream: &mut dyn Write,
) -> Option<PathBuf> {
    let test = current_test(Location::caller());
    // libtest may have written `test <name> ... ` without its newline, so the
    // line starts on a fresh one, in a single write: a log search for
    // `^NOT RUN:` then finds every skip. A failed write is ignored; the skip
    // still happens.
    let mut line = b"\n".to_vec();
    let found = report_missing(&test, tool, found, require, &mut line);
    if line.len() > 1 {
        let _ = stream.write_all(&line);
        let _ = stream.flush();
    }
    found
}

/// The decision itself. A found tool is returned and nothing is written. A
/// missing one panics when `require` is true, and otherwise writes one
/// [`not_run_line`] to `out` and returns `None`.
pub fn report_missing(
    test: &str,
    tool: &str,
    found: Option<PathBuf>,
    require: bool,
    out: &mut dyn Write,
) -> Option<PathBuf> {
    if found.is_some() {
        return found;
    }
    if require {
        panic!(
            "{test} needs {tool}, and {REQUIRE_TOOLCHAIN_VAR} is set, so a missing tool fails \
             the test instead of skipping it"
        );
    }
    // The skip happens even if the line cannot be written; a test has nowhere
    // better to report that failure.
    let _ = writeln!(out, "{}", not_run_line(test, tool));
    let _ = out.flush();
    None
}

/// `NOT RUN: <test> needs <tool>`, the one skip format every gated test uses.
pub fn not_run_line(test: &str, tool: &str) -> String {
    format!("NOT RUN: {test} needs {tool}")
}

/// The running test's name, which libtest gives its thread. When the test
/// runs on the main thread, the caller's source location stands in.
pub fn current_test(caller: &Location<'_>) -> String {
    match thread::current().name() {
        Some(name) if name != "main" => name.to_owned(),
        _ => format!("the test at {caller}"),
    }
}

/// Finds `name` in the absolute entries of `PATH`.
pub fn find_tool(name: &str) -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    let dirs: Vec<PathBuf> = env::split_paths(&path).take(MAX_PATH_ENTRIES).collect();
    find_tool_in(name, &dirs, &executable_extensions())
}

/// The executable extensions [`find_tool`] tries: none off Windows, and
/// `PATHEXT` (or [`DEFAULT_WINDOWS_EXTENSIONS`]) on Windows.
pub fn executable_extensions() -> Vec<String> {
    if !cfg!(windows) {
        return Vec::new();
    }
    let listed = env::var_os("PATHEXT")
        .and_then(|value| value.into_string().ok())
        .map(|value| parse_extensions(&value))
        .unwrap_or_default();
    if listed.is_empty() {
        DEFAULT_WINDOWS_EXTENSIONS.map(str::to_owned).to_vec()
    } else {
        listed
    }
}

/// Splits a `PATHEXT` value into at most [`MAX_EXTENSIONS`] lower-case
/// extensions, dropping entries that do not start with a dot.
pub fn parse_extensions(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(str::trim)
        .filter(|extension| extension.len() > 1 && extension.starts_with('.'))
        .take(MAX_EXTENSIONS)
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Finds `name` in the first of `dirs` that holds it, skipping relative
/// entries. With `extensions` empty only `name` itself is tried, and on Unix
/// it must have an execute bit. Otherwise a name that already ends in one of
/// `extensions` is tried as is, and any other name is tried with each
/// extension appended, in order.
///
/// # Panics
///
/// When `name` is not a bare file name (empty, `.`, `..`, or containing a
/// separator, a drive, or a stream suffix).
pub fn find_tool_in(name: &str, dirs: &[PathBuf], extensions: &[String]) -> Option<PathBuf> {
    assert!(
        is_bare_name(name),
        "tool name {name:?} must be a bare file name; pass a located path to require_found"
    );
    let candidates = candidate_names(name, extensions);
    dirs.iter()
        .take(MAX_PATH_ENTRIES)
        .filter(|dir| dir.is_absolute())
        .find_map(|dir| {
            candidates
                .iter()
                .map(|candidate| dir.join(candidate))
                .find(|path| is_executable_file(path))
        })
}

fn candidate_names(name: &str, extensions: &[String]) -> Vec<String> {
    if extensions.is_empty() {
        return vec![name.to_owned()];
    }
    let lower = name.to_ascii_lowercase();
    if extensions
        .iter()
        .any(|extension| lower.ends_with(&extension.to_ascii_lowercase()))
    {
        return vec![name.to_owned()];
    }
    extensions
        .iter()
        .take(MAX_EXTENSIONS)
        .map(|extension| format!("{name}{}", extension.to_ascii_lowercase()))
        .collect()
}

fn is_bare_name(name: &str) -> bool {
    let mut components = Path::new(name).components();
    matches!(
        (components.next(), components.next()),
        (Some(Component::Normal(_)), None)
    ) && !name.contains(['/', '\\', ':'])
}

#[cfg(unix)]
fn is_executable_file(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable_file(path: &Path) -> bool {
    path.is_file()
}
