//! The exact tree pin of a scorecard (corpus WP8 round 5).
//!
//! The source-set digests ([`super::source_set`]) name the scored sources
//! by SHA-256, but cannot give them back once the work tree moves on. The
//! pin is a git tree object of exactly those sources: [`pin`] copies the
//! repository's index to a temporary file and, with `GIT_INDEX_FILE`
//! naming that copy (the real index is never touched), reads the tracked
//! files' modes from it, empties it, adds every file of the scorer's
//! source sets ([`super::source_set::SETS`]: tracked and untracked, not
//! ignored, as they are in the work tree) as an unfiltered blob (`git
//! hash-object -w --no-filters`, so a work-tree file with CRLF line ends is
//! pinned with exactly those bytes, as the source-set digests hashed it;
//! this only adds blob objects to the object store) through `git
//! update-index --index-info`, and runs `git write-tree`. The tree then
//! holds exactly the scored files, which `git archive <tree>` reconstructs
//! later (the repository's `eol=lf` attribute never converts on output).
//!
//! The pin is checked before it is returned: the tree's files are exactly
//! the source sets' files (`git ls-files --cached --others
//! --exclude-standard`, minus files missing from the work tree), and each
//! blob is still the file's bytes (`git hash-object --no-filters`).
//! [`super::score`] pins the tree when the run starts and refuses unless
//! the same tree is pinned when it ends.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::{Deserialize, Serialize};

use super::source_set::SETS;

/// The pinned tree of the scored sources.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TreePin {
    /// The git tree object id of exactly the scored sources.
    pub tree: String,
    /// Files in the tree.
    pub files: u32,
    /// Per source set, in [`SETS`] order: its path and its object in
    /// `tree` (a tree for a directory, a blob for a file).
    pub paths: Vec<PinnedPath>,
}

/// One source set's object in a [`TreePin`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PinnedPath {
    pub path: String,
    pub object: String,
    pub files: u32,
}

/// `git -C root <args>` with `GIT_INDEX_FILE` set to `index` when given,
/// `input` on standard input; its standard output.
fn git(root: &Path, index: Option<&Path>, args: &[&str], input: &[u8]) -> Result<Vec<u8>, String> {
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("GIT_INDEX_FILE");
    if let Some(index) = index {
        command.env("GIT_INDEX_FILE", index);
    }
    let mut child = command
        .spawn()
        .map_err(|error| format!("git did not start: {error}"))?;
    let mut stdin = child.stdin.take().ok_or("git has no standard input")?;
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        use std::io::Write as _;
        let _ = stdin.write_all(&input);
    });
    let output = child
        .wait_with_output()
        .map_err(|error| format!("git {}: {error}", args.join(" ")))?;
    let _ = writer.join();
    if !output.status.success() {
        return Err(format!(
            "git {}: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

fn text(bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|_| "git printed non-UTF-8 output".to_owned())
}

/// A temporary index path that is removed (with its lock) when dropped.
struct TempIndex(PathBuf);

impl Drop for TempIndex {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        let mut lock = self.0.clone().into_os_string();
        lock.push(".lock");
        let _ = fs::remove_file(PathBuf::from(lock));
    }
}

/// The source sets' files as they are now: every tracked and untracked,
/// not ignored, file under each set that exists in the work tree, by set.
fn listed_files(root: &Path) -> Result<Vec<(String, Vec<String>)>, String> {
    let mut out = Vec::new();
    for set in SETS {
        let listed = git(
            root,
            None,
            &[
                "ls-files",
                "-z",
                "--cached",
                "--others",
                "--exclude-standard",
                "--",
                set,
            ],
            &[],
        )?;
        let mut files: Vec<String> = listed
            .split(|byte| *byte == 0)
            .filter(|item| !item.is_empty())
            .map(|item| String::from_utf8_lossy(item).into_owned())
            .filter(|path| root.join(path).is_file())
            .collect();
        files.sort();
        files.dedup();
        out.push((set.to_owned(), files));
    }
    Ok(out)
}

/// Pins the tree of the scored sources of the repository at `root` (see
/// the module documentation).
pub fn pin(root: &Path) -> Result<TreePin, String> {
    let index = text(git(root, None, &["rev-parse", "--git-path", "index"], &[])?)?;
    let index = root.join(index.trim());
    let temporary = TempIndex(std::env::temp_dir().join(format!(
        "aletheia-tree-{}-{}.index",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or_default()
    )));
    if index.is_file() {
        fs::copy(&index, &temporary.0)
            .map_err(|error| format!("copying {}: {error}", index.display()))?;
    }
    let use_index = Some(temporary.0.as_path());
    // The modes of the tracked scored files, from the copy.
    let mut staged_args: Vec<&str> = vec!["ls-files", "-s", "-z", "--"];
    staged_args.extend(SETS);
    let staged = git(root, use_index, &staged_args, &[])?;
    let mut modes: BTreeMap<String, String> = BTreeMap::new();
    for entry in staged
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
    {
        let entry = String::from_utf8_lossy(entry);
        if let Some((meta, path)) = entry.split_once('\t')
            && let Some(mode) = meta.split(' ').next()
        {
            modes.insert(path.to_owned(), mode.to_owned());
        }
    }
    // Nothing else stays in the temporary index.
    git(
        root,
        use_index,
        &[
            "rm",
            "-r",
            "--cached",
            "--quiet",
            "--ignore-unmatch",
            "--",
            ".",
        ],
        &[],
    )?;
    // Each scored file as an unfiltered blob (no line-end conversion), so
    // the tree holds the bytes the source-set digests hashed.
    let listed = listed_files(root)?;
    let mut files: Vec<&String> = listed.iter().flat_map(|(_, files)| files).collect();
    files.sort();
    files.dedup();
    let mut input = Vec::new();
    for path in &files {
        input.extend_from_slice(path.as_bytes());
        input.push(b'\n');
    }
    let written = text(git(
        root,
        None,
        &["hash-object", "-w", "--no-filters", "--stdin-paths"],
        &input,
    )?)?;
    let written: Vec<&str> = written.lines().map(str::trim).collect();
    if written.len() != files.len() {
        return Err("git hash-object did not write every scored file".to_owned());
    }
    let mut info = Vec::new();
    for (path, id) in files.iter().zip(&written) {
        let mode = match modes.get(*path).map(String::as_str) {
            Some("100755") => "100755",
            _ => "100644",
        };
        info.extend_from_slice(format!("{mode} {id}\t{path}").as_bytes());
        info.push(0);
    }
    git(
        root,
        use_index,
        &["update-index", "-z", "--index-info"],
        &info,
    )?;
    let tree = text(git(root, use_index, &["write-tree"], &[])?)?
        .trim()
        .to_owned();
    drop(temporary);
    if tree.len() != 40 || !tree.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("git write-tree printed {tree:?}"));
    }

    // The tree's files and blobs.
    let listing = git(
        root,
        None,
        &["ls-tree", "-r", "-z", "--full-tree", &tree],
        &[],
    )?;
    let mut blobs: BTreeMap<String, String> = BTreeMap::new();
    for entry in listing
        .split(|byte| *byte == 0)
        .filter(|item| !item.is_empty())
    {
        let entry = String::from_utf8_lossy(entry);
        let (meta, path) = entry
            .split_once('\t')
            .ok_or_else(|| format!("unreadable ls-tree entry {entry:?}"))?;
        let fields: Vec<&str> = meta.split(' ').collect();
        if fields.len() != 3 || fields[1] != "blob" {
            return Err(format!("the pinned tree holds a non-file entry {entry:?}"));
        }
        blobs.insert(path.to_owned(), fields[2].to_owned());
    }
    let sets = listed_files(root)?;
    let expected: Vec<&String> = {
        let mut all: Vec<&String> = sets.iter().flat_map(|(_, files)| files).collect();
        all.sort();
        all.dedup();
        all
    };
    let pinned: Vec<&String> = blobs.keys().collect();
    if expected != pinned {
        return Err(format!(
            "the pinned tree holds {} files, the source sets {} (the tree moved while it was pinned?)",
            pinned.len(),
            expected.len()
        ));
    }
    // Byte-exact: each blob is the file's unfiltered bytes.
    let mut input = Vec::new();
    for path in &expected {
        input.extend_from_slice(path.as_bytes());
        input.push(b'\n');
    }
    let hashed = text(git(
        root,
        None,
        &["hash-object", "--no-filters", "--stdin-paths"],
        &input,
    )?)?;
    let hashed: Vec<&str> = hashed.lines().collect();
    if hashed.len() != expected.len() {
        return Err("git hash-object did not hash every scored file".to_owned());
    }
    for (path, id) in expected.iter().zip(hashed) {
        if blobs.get(*path).map(String::as_str) != Some(id.trim()) {
            return Err(format!(
                "{path}: the pinned blob is not the file's bytes (a line-end filter applied?)"
            ));
        }
    }
    let mut paths = Vec::with_capacity(sets.len());
    for (set, files) in &sets {
        let object = text(git(
            root,
            None,
            &["rev-parse", &format!("{tree}:{set}")],
            &[],
        )?)?
        .trim()
        .to_owned();
        paths.push(PinnedPath {
            path: set.clone(),
            object,
            files: u32::try_from(files.len()).map_err(|_| "too many files".to_owned())?,
        });
    }
    Ok(TreePin {
        tree,
        files: u32::try_from(blobs.len()).map_err(|_| "too many files".to_owned())?,
        paths,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The pin of this checkout: exactly the source sets' files, each a
    /// byte-exact blob, stable when pinned twice, and the real index is
    /// untouched.
    #[test]
    fn the_scored_tree_is_pinned_exactly() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        if !root.join(".git").exists() {
            eprintln!("NOT RUN: the_scored_tree_is_pinned_exactly needs the checkout");
            return;
        }
        let root = fs::canonicalize(root).unwrap();
        let index = root.join(".git").join("index");
        let before = fs::read(&index).ok();
        let first = pin(&root).unwrap();
        let second = pin(&root).unwrap();
        assert_eq!(first, second);
        assert_eq!(fs::read(&index).ok(), before, "the real index changed");
        assert_eq!(first.paths.len(), SETS.len());
        let sets = super::super::source_set::all(&root).unwrap();
        for (pinned, set) in first.paths.iter().zip(&sets) {
            assert_eq!(pinned.path, set.path);
            assert_eq!(pinned.files, set.files, "{}", set.path);
        }
        assert_eq!(
            first.files,
            first.paths.iter().map(|path| path.files).sum::<u32>()
        );
        // The tree holds nothing outside the sets.
        let top = git(&root, None, &["ls-tree", "--name-only", &first.tree], &[]).unwrap();
        let top: Vec<String> = String::from_utf8(top)
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect();
        assert_eq!(top, ["rust", "tools"], "{top:?}");
    }
}
