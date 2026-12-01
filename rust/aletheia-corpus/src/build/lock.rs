//! Lock entries for built variants (suite plan T17 section 4.3, "Manifest
//! lock"; ordinary-code corpus WP4).
//!
//! A [`LockEntry`] records, for one `program@recipe`, the SHA-256 of every
//! input file the build reads (the program directory, the program's
//! vendored upstream directory, every listed source and declared definition
//! site, and the recipe), the toolchain id, the output hashes a deterministic
//! recipe must reproduce (the DLL, its `.text` bytes, the `/MAP` file, and
//! the export table), the recorded import list, and the build log digest.
//! PDB bytes are never locked: they differ between two clean builds even
//! with `/Brepro` (design section 0).
//!
//! [`collect_inputs`] walks directories iteratively with explicit limits
//! ([`MAX_INPUT_FILES`], [`MAX_INPUT_DEPTH`], [`MAX_INPUT_FILE_BYTES`]),
//! refuses every link or reparse point, and reports repository-relative `/`
//! paths in sorted order, so the result does not depend on directory order.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::BuildError;
use super::pe::ImportedModule;
use crate::manifest::VariantId;
use crate::paths;

/// `format` of a lock document.
pub const LOCK_FORMAT: &str = "aletheia.lock";
/// The only lock version written.
pub const LOCK_VERSION: u32 = 1;
/// Most input files one variant may read.
pub const MAX_INPUT_FILES: usize = 4096;
/// Deepest directory level walked below an input directory.
pub const MAX_INPUT_DEPTH: usize = 16;
/// Largest input file hashed, in bytes.
pub const MAX_INPUT_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// One input file: its repository-relative path, size, and SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct InputFile {
    pub path: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The lock record of one built variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LockEntry {
    pub variant: VariantId,
    /// SHA-256 over the driver version, the variant id, the toolchain id,
    /// and every input; names the cache directory.
    pub input_digest: String,
    /// [`super::msvc::ToolchainId::digest`] of the toolchain that built it.
    pub toolchain_id: String,
    pub inputs: Vec<InputFile>,
    pub dll_sha256: String,
    /// SHA-256 of the initialized bytes of `.text`.
    pub text_sha256: String,
    pub map_sha256: Option<String>,
    /// SHA-256 over the sorted `name rva` lines of the export table.
    pub exports_sha256: String,
    pub exports: usize,
    pub imports: Vec<ImportedModule>,
    pub build_log_sha256: String,
}

/// A lock document: the toolchain and one entry per variant, in id order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lock<T> {
    pub format: String,
    pub version: u32,
    pub toolchain: T,
    pub entries: Vec<LockEntry>,
}

impl<T> Lock<T> {
    /// A lock over `entries`, sorted by variant id.
    pub fn new(toolchain: T, mut entries: Vec<LockEntry>) -> Self {
        entries.sort_by(|left, right| left.variant.cmp(&right.variant));
        Self {
            format: LOCK_FORMAT.to_owned(),
            version: LOCK_VERSION,
            toolchain,
            entries,
        }
    }
}

/// Hashes every regular file under each of `dirs` (skipped when absent) and
/// each of `files`, all repository-relative to the canonical `root`, and
/// returns them sorted by path with duplicates merged.
pub fn collect_inputs(
    root: &Path,
    dirs: &[String],
    files: &[String],
) -> Result<Vec<InputFile>, BuildError> {
    let mut found: BTreeMap<String, InputFile> = BTreeMap::new();
    for dir in dirs {
        walk(root, dir, &mut found)?;
    }
    for file in files {
        if !found.contains_key(file) {
            let resolved =
                paths::resolve_file(root, file).map_err(|problem| BuildError::Input {
                    path: file.clone(),
                    reason: format!("{problem:?}"),
                })?;
            let entry = hash_file(&resolved, file)?;
            insert(&mut found, entry)?;
        }
    }
    Ok(found.into_values().collect())
}

fn insert(found: &mut BTreeMap<String, InputFile>, entry: InputFile) -> Result<(), BuildError> {
    if found.len() >= MAX_INPUT_FILES && !found.contains_key(&entry.path) {
        return Err(BuildError::TooMany {
            what: "input files",
            limit: MAX_INPUT_FILES,
        });
    }
    found.insert(entry.path.clone(), entry);
    Ok(())
}

/// Iterative walk of one repository-relative directory.
fn walk(
    root: &Path,
    relative: &str,
    found: &mut BTreeMap<String, InputFile>,
) -> Result<(), BuildError> {
    paths::check_syntax(relative).map_err(|problem| BuildError::Input {
        path: relative.to_owned(),
        reason: format!("{problem:?}"),
    })?;
    let top = root.join(relative);
    match fs::symlink_metadata(&top) {
        Ok(metadata) if paths::is_link(&metadata) => {
            return Err(BuildError::Input {
                path: relative.to_owned(),
                reason: "link or reparse point".to_owned(),
            });
        }
        Ok(metadata) if metadata.is_dir() => {}
        Ok(_) => {
            return Err(BuildError::Input {
                path: relative.to_owned(),
                reason: "not a directory".to_owned(),
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(source) => return Err(BuildError::Io { path: top, source }),
    }
    let mut pending = vec![(relative.to_owned(), 0usize)];
    let mut visited = 0usize;
    while let Some((dir, depth)) = pending.pop() {
        let path = root.join(&dir);
        let entries = fs::read_dir(&path).map_err(|source| BuildError::Io {
            path: path.clone(),
            source,
        })?;
        for entry in entries {
            visited += 1;
            if visited > MAX_INPUT_FILES * 4 {
                return Err(BuildError::TooMany {
                    what: "directory entries under an input directory",
                    limit: MAX_INPUT_FILES * 4,
                });
            }
            let entry = entry.map_err(|source| BuildError::Io {
                path: path.clone(),
                source,
            })?;
            let Ok(name) = entry.file_name().into_string() else {
                return Err(BuildError::Input {
                    path: dir.clone(),
                    reason: "file name is not UTF-8".to_owned(),
                });
            };
            let child = format!("{dir}/{name}");
            paths::check_syntax(&child).map_err(|problem| BuildError::Input {
                path: child.clone(),
                reason: format!("{problem:?}"),
            })?;
            let full = entry.path();
            let metadata = fs::symlink_metadata(&full).map_err(|source| BuildError::Io {
                path: full.clone(),
                source,
            })?;
            if paths::is_link(&metadata) {
                return Err(BuildError::Input {
                    path: child,
                    reason: "link or reparse point".to_owned(),
                });
            }
            if metadata.is_dir() {
                if depth + 1 > MAX_INPUT_DEPTH {
                    return Err(BuildError::TooMany {
                        what: "directory levels under an input directory",
                        limit: MAX_INPUT_DEPTH,
                    });
                }
                pending.push((child, depth + 1));
            } else if metadata.is_file() {
                let entry = hash_file(&full, &child)?;
                insert(found, entry)?;
            } else {
                return Err(BuildError::Input {
                    path: child,
                    reason: "not a regular file or directory".to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Streams one file through SHA-256, refusing files over
/// [`MAX_INPUT_FILE_BYTES`].
fn hash_file(path: &Path, relative: &str) -> Result<InputFile, BuildError> {
    let (bytes, sha256) = sha256_file(path, MAX_INPUT_FILE_BYTES)?;
    Ok(InputFile {
        path: relative.to_owned(),
        bytes,
        sha256,
    })
}

/// Size and lowercase hex SHA-256 of the file at `path`, read in chunks; a
/// file longer than `limit` is refused.
pub fn sha256_file(path: &Path, limit: u64) -> Result<(u64, String), BuildError> {
    let io_error = |source| BuildError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = fs::File::open(path).map_err(io_error)?;
    let mut reader = file.take(limit + 1);
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer).map_err(io_error)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > limit {
            return Err(BuildError::TooLarge {
                path: path.to_path_buf(),
                limit,
            });
        }
        digest.update(&buffer[..read]);
    }
    Ok((total, super::hex(&digest.finalize())))
}
