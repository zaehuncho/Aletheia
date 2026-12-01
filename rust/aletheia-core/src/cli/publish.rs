//! Bounded input reads and atomic, no-clobber report publication.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::CliError;
use crate::file_input::read_open_file;

pub(crate) fn read_bounded(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    read_open_file(File::open(path)?, limit)
}

/// Read a directory entry without following it. An entry that became a link
/// or reparse point after discovery is refused rather than read through.
pub(crate) fn read_bounded_no_follow(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let refused = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "entry is a link or reparse point; batch analysis does not follow links",
        )
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
        // Opens the reparse point itself, so the attribute check below
        // describes the object that is read.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        if file.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(refused());
        }
        read_open_file(file, limit)
    }
    #[cfg(not(windows))]
    {
        // Without a portable no-follow open, a replacement between this check
        // and the open is not detected.
        if fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(refused());
        }
        read_bounded(path, limit)
    }
}

#[cfg(windows)]
pub(crate) const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

pub(crate) fn path_identity(path: &Path) -> io::Result<PathBuf> {
    if let Ok(canonical) = fs::canonicalize(path) {
        return Ok(canonical);
    }
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no filename"))?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(fs::canonicalize(parent)?.join(name))
}

fn same_path(left: &Path, right: &Path) -> bool {
    #[cfg(windows)]
    {
        left.as_os_str()
            .to_string_lossy()
            .eq_ignore_ascii_case(&right.as_os_str().to_string_lossy())
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

pub(crate) fn validate_destination(input: &Path, output: &Path) -> Result<PathBuf, CliError> {
    let destination = path_identity(output).map_err(|error| CliError {
        code: 3,
        message: format!("Report destination is invalid: {error}"),
    })?;
    if path_identity(input).is_ok_and(|sample| same_path(&sample, &destination)) {
        return Err(CliError {
            code: 2,
            message:
                "report output resolves to the input sample; sample bytes must remain unchanged"
                    .into(),
        });
    }
    match fs::symlink_metadata(output) {
        Ok(_) => Err(CliError {
            code: 2,
            message: "report output already exists; choose a new report path".into(),
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(destination),
        Err(error) => Err(CliError {
            code: 3,
            message: format!("Report destination inspection failed: {error}"),
        }),
    }
}

/// A same-directory temporary file is published with a no-replace move on
/// Windows and a hard link elsewhere. A destination created after validation
/// is retained. Reports can be written incrementally, and dropping an
/// uncommitted publication removes only its own temporary file.
pub(crate) struct Publication {
    destination: PathBuf,
    temporary: PathBuf,
    file: Option<File>,
}

impl Publication {
    pub(crate) fn begin(destination: &Path) -> io::Result<Self> {
        let parent = destination.parent().unwrap_or(Path::new("."));
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        for attempt in 0..32 {
            let temporary = parent.join(format!(
                ".aletheia-report-{}-{stamp}-{attempt}.tmp",
                std::process::id()
            ));
            match OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)
            {
                Ok(file) => {
                    return Ok(Self {
                        destination: destination.to_owned(),
                        temporary,
                        file: Some(file),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "temporary report name collision",
        ))
    }

    pub(crate) fn commit(mut self) -> io::Result<()> {
        let file = self.file.take().expect("publication is committed once");
        let synced = file.sync_all();
        drop(file);
        #[cfg(windows)]
        let result = synced.and_then(|()| {
            crate::file_output::move_file_no_replace(&self.temporary, &self.destination)
        });
        #[cfg(not(windows))]
        let result = synced.and_then(|()| fs::hard_link(&self.temporary, &self.destination));
        if cfg!(windows) && result.is_ok() {
            return Ok(());
        }
        let cleanup = fs::remove_file(&self.temporary);
        match (result, cleanup) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(error), Ok(())) => Err(error),
            (Ok(()), Err(error)) => Err(io::Error::new(
                error.kind(),
                format!("report published, but temporary-file cleanup failed: {error}"),
            )),
            (Err(error), Err(cleanup)) => Err(io::Error::new(
                error.kind(),
                format!("{error}; temporary-file cleanup also failed: {cleanup}"),
            )),
        }
    }

    /// Publish the merge driver result over the project Git asked us to update.
    /// Compare the destination with the bytes read at the start of the merge.
    pub(crate) fn commit_replacing(mut self, expected: &[u8]) -> io::Result<()> {
        let file = self.file.take().expect("publication is committed once");
        let synced = file.sync_all();
        drop(file);
        let result = synced.and_then(|()| {
            if read_bounded_no_follow(&self.destination, expected.len() as u64)? != expected {
                return Err(io::Error::other(
                    "project changed while the merge was running",
                ));
            }
            fs::rename(&self.temporary, &self.destination)
        });
        if result.is_err() {
            let _ = fs::remove_file(&self.temporary);
        }
        result
    }
}

impl Write for Publication {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file
            .as_mut()
            .expect("publication is open until committed")
            .write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file
            .as_mut()
            .expect("publication is open until committed")
            .flush()
    }
}

impl Drop for Publication {
    fn drop(&mut self) {
        if self.file.take().is_some() {
            let _ = fs::remove_file(&self.temporary);
        }
    }
}

pub(crate) fn publish_report(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut publication = Publication::begin(destination)?;
    publication.write_all(bytes)?;
    publication.commit()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn test_directory(label: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "aletheia-static-cli-{label}-{}-{stamp}",
            std::process::id()
        ));
        fs::create_dir(&directory).unwrap();
        directory
    }

    #[test]
    fn output_same_path_and_alias_are_rejected_without_modifying_sample() {
        let directory = test_directory("alias");
        let sample = directory.join("sample.exe");
        fs::write(&sample, b"sample-marker").unwrap();
        for output in [sample.clone(), directory.join(".").join("sample.exe")] {
            let error = validate_destination(&sample, &output).unwrap_err();
            assert_eq!(error.code, 2);
            assert!(error.message.contains("input sample"));
            assert_eq!(fs::read(&sample).unwrap(), b"sample-marker");
        }
        fs::remove_file(sample).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn atomic_publication_preserves_destination_created_after_validation() {
        let directory = test_directory("race");
        let sample = directory.join("sample.exe");
        let report = directory.join("report.json");
        fs::write(&sample, b"sample-marker").unwrap();
        let destination = validate_destination(&sample, &report).unwrap();
        fs::write(&report, b"existing-report-marker").unwrap();
        assert!(publish_report(&destination, b"replacement").is_err());
        assert_eq!(fs::read(&report).unwrap(), b"existing-report-marker");
        assert_eq!(fs::read(&sample).unwrap(), b"sample-marker");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        fs::remove_file(&report).unwrap();
        publish_report(&destination, b"complete-report").unwrap();
        assert_eq!(fs::read(&report).unwrap(), b"complete-report");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 2);
        fs::remove_file(report).unwrap();
        fs::remove_file(sample).unwrap();
        fs::remove_dir(directory).unwrap();
    }

    #[test]
    fn incremental_publication_is_invisible_until_commit_and_cleans_up_when_abandoned() {
        let directory = test_directory("stream");
        let report = directory.join("batch.json");
        let mut abandoned = Publication::begin(&report).unwrap();
        abandoned.write_all(b"partial").unwrap();
        assert!(!report.exists());
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        drop(abandoned);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 0);

        let mut publication = Publication::begin(&report).unwrap();
        publication.write_all(b"first,").unwrap();
        publication.write_all(b"second").unwrap();
        // A destination created while the report is still being written wins.
        fs::write(&report, b"concurrent-writer").unwrap();
        assert!(publication.commit().is_err());
        assert_eq!(fs::read(&report).unwrap(), b"concurrent-writer");
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_file(&report).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
