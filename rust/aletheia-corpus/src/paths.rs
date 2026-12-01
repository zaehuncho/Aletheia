//! Path containment for paths named in authored manifests (suite plan T17
//! section 4.12).
//!
//! A manifest path is a repository-relative string with `/` separators.
//! [`check_syntax`] refuses absolute paths, `..`, and any component that
//! Windows would reinterpret (empty, `.`, a drive or stream colon, trailing
//! dots or spaces). [`resolve_file`] then walks the path one component at a
//! time from the canonical repository root, refusing links and reparse
//! points at every step, requires the last component to be a regular file,
//! and checks that the canonical result is still inside the root.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Longest manifest path accepted, in bytes.
pub(crate) const MAX_PATH_BYTES: usize = 512;
/// Most components in one manifest path.
pub(crate) const MAX_COMPONENTS: usize = 32;

/// Why a manifest path was refused.
#[derive(Debug)]
pub(crate) enum PathProblem {
    Absolute,
    Escape,
    Malformed(&'static str),
    Missing,
    NotAFile,
    Link,
    OutsideRoot,
    Io(io::Error),
}

/// Checks the syntax of a repository-relative manifest path.
pub(crate) fn check_syntax(value: &str) -> Result<(), PathProblem> {
    if value.is_empty() {
        return Err(PathProblem::Malformed("empty path"));
    }
    if value.len() > MAX_PATH_BYTES {
        return Err(PathProblem::Malformed("path longer than 512 bytes"));
    }
    let bytes = value.as_bytes();
    if bytes[0] == b'/' || bytes[0] == b'\\' || (bytes.len() >= 2 && bytes[1] == b':') {
        return Err(PathProblem::Absolute);
    }
    if value.contains('\\') {
        return Err(PathProblem::Malformed("backslash separator"));
    }
    if value.chars().any(char::is_control) {
        return Err(PathProblem::Malformed("control character"));
    }
    let mut components = 0usize;
    for component in value.split('/') {
        components += 1;
        if components > MAX_COMPONENTS {
            return Err(PathProblem::Malformed("more than 32 components"));
        }
        match component {
            "" => return Err(PathProblem::Malformed("empty component")),
            "." => return Err(PathProblem::Malformed("`.` component")),
            ".." => return Err(PathProblem::Escape),
            _ => {}
        }
        if component.contains(':') {
            return Err(PathProblem::Malformed("colon in component"));
        }
        if component.ends_with('.') || component.ends_with(' ') {
            return Err(PathProblem::Malformed("trailing dot or space"));
        }
    }
    Ok(())
}

/// Resolves a syntax-checked manifest path against the canonical root.
pub(crate) fn resolve_file(root: &Path, value: &str) -> Result<PathBuf, PathProblem> {
    check_syntax(value)?;
    let mut current = root.to_path_buf();
    let mut components = value.split('/').peekable();
    while let Some(component) = components.next() {
        current.push(component);
        let metadata = match fs::symlink_metadata(&current) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(PathProblem::Missing);
            }
            Err(error) => return Err(PathProblem::Io(error)),
        };
        if is_link(&metadata) {
            return Err(PathProblem::Link);
        }
        let last = components.peek().is_none();
        if last && !metadata.is_file() {
            return Err(PathProblem::NotAFile);
        }
        if !last && !metadata.is_dir() {
            return Err(PathProblem::Missing);
        }
    }
    let canonical = fs::canonicalize(&current).map_err(PathProblem::Io)?;
    if !canonical.starts_with(root) {
        return Err(PathProblem::OutsideRoot);
    }
    Ok(canonical)
}

/// Whether a directory entry is a link or reparse point. On Windows every
/// reparse point is refused, not only symbolic links and junctions.
pub(crate) fn is_link(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syntax_accepts_plain_relative_paths() {
        assert!(check_syntax("rust/aletheia-core/tests/fixtures/ir_switch.c").is_ok());
        assert!(check_syntax("a").is_ok());
        assert!(check_syntax("dir.d/file.c").is_ok());
    }

    #[test]
    fn syntax_refusals() {
        assert!(matches!(
            check_syntax("/etc/passwd"),
            Err(PathProblem::Absolute)
        ));
        assert!(matches!(
            check_syntax("\\server\\share"),
            Err(PathProblem::Absolute)
        ));
        assert!(matches!(
            check_syntax("C:/Windows"),
            Err(PathProblem::Absolute)
        ));
        assert!(matches!(check_syntax("c:x"), Err(PathProblem::Absolute)));
        assert!(matches!(check_syntax("../x"), Err(PathProblem::Escape)));
        assert!(matches!(
            check_syntax("a/../../x"),
            Err(PathProblem::Escape)
        ));
        for malformed in [
            "",
            "a\\b",
            "a//b",
            "a/",
            "./a",
            "a/./b",
            "a/b:stream",
            "a./b",
            "a /b",
            "a\u{0}b",
            "a\nb",
        ] {
            assert!(
                matches!(check_syntax(malformed), Err(PathProblem::Malformed(_))),
                "{malformed:?}"
            );
        }
        let deep = vec!["d"; 33].join("/");
        assert!(matches!(
            check_syntax(&deep),
            Err(PathProblem::Malformed(_))
        ));
        let long = "a".repeat(513);
        assert!(matches!(
            check_syntax(&long),
            Err(PathProblem::Malformed(_))
        ));
    }
}
