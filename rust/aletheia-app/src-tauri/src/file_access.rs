//! File authority originates in a native picker, a native drop, or a native
//! confirmation. The renderer supplies names, never filesystem grants.

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_PATH_BYTES: usize = 32 * 1024;
const MAX_APPROVED_FILES: usize = 64;

pub(crate) fn write_new(destination: &Path, bytes: &[u8]) -> io::Result<()> {
    let parent = destination
        .parent()
        .ok_or_else(|| io::Error::other("choose a destination directory"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let temporary = parent.join(format!(
        ".aletheia-export-{}-{stamp}.tmp",
        std::process::id()
    ));
    let mut file = File::create_new(&temporary)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let published = written.and_then(|()| publish_new(&temporary, destination));
    if published.is_err() || !cfg!(windows) {
        let _ = fs::remove_file(&temporary);
    }
    published
}

#[cfg(windows)]
pub(crate) use aletheia_core::file_output::move_file_no_replace as publish_new;

#[cfg(not(windows))]
pub(crate) fn publish_new(source: &Path, destination: &Path) -> io::Result<()> {
    fs::hard_link(source, destination)
}

pub(crate) fn confirmation_path(path: &Path) -> String {
    // Task dialogs can elide long unbroken paths. Break the display text
    // without removing any part of the path or changing the actual grant.
    const COLUMNS: usize = 42;
    let path = path.to_string_lossy();
    let mut wrapped = String::with_capacity(path.len());
    for (index, character) in path.chars().enumerate() {
        if index > 0 && index % COLUMNS == 0 {
            wrapped.push('\n');
        }
        wrapped.push(character);
    }
    wrapped
}

pub(crate) fn validate_local_path(path: &Path) -> Result<(), String> {
    let rendered = path
        .to_str()
        .ok_or("Choose a local file with a valid Unicode path.")?;
    if !path.is_absolute()
        || rendered.len() > MAX_PATH_BYTES
        || rendered.chars().any(char::is_control)
    {
        return Err("Choose an absolute local file path without control characters.".into());
    }
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        let mut components = path.components();
        let drive = match components.next() {
            Some(Component::Prefix(prefix)) => match prefix.kind() {
                Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => drive,
                _ => return Err("Choose a file on a local drive.".into()),
            },
            _ => return Err("Choose a file on a local drive.".into()),
        };
        for component in components {
            match component {
                Component::RootDir => {}
                Component::Normal(name) if valid_windows_component(&name.to_string_lossy()) => {}
                _ => {
                    return Err(
                        "The selected path contains an unsupported name or component.".into(),
                    )
                }
            }
        }
        let root = [u16::from(drive), b':' as u16, b'\\' as u16, 0];
        // Drive-qualified paths can still be mapped to a remote share.
        let kind = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) };
        const DRIVE_REMOTE: u32 = 4;
        if kind == DRIVE_REMOTE {
            return Err("Choose a file on a local drive.".into());
        }
    }
    Ok(())
}

#[cfg(windows)]
fn valid_windows_component(name: &str) -> bool {
    if name.ends_with([' ', '.']) || name.contains([':', '/', '\\', '*', '?', '"', '<', '>', '|']) {
        return false;
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end()
        .to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}

pub(crate) fn open_local_file(path: &Path) -> Result<(PathBuf, File), String> {
    validate_local_path(path)?;
    let file = File::open(path).map_err(|error| format!("{}: {error}", path.display()))?;
    if !file
        .metadata()
        .map_err(|error| error.to_string())?
        .is_file()
    {
        return Err("Choose a regular local file.".into());
    }
    let canonical = canonical_open_file(path, &file)?;
    validate_local_path(&canonical)?;
    Ok((canonical, file))
}

pub(crate) fn same_path(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    #[cfg(windows)]
    {
        // Windows returns verbatim drive paths for local open handles.
        let left = left.to_string_lossy();
        let right = right.to_string_lossy();
        Path::new(left.strip_prefix(r"\\?\").unwrap_or(&left))
            == Path::new(right.strip_prefix(r"\\?\").unwrap_or(&right))
    }
    #[cfg(not(windows))]
    false
}

pub(crate) fn reopen_selected_file(path: &Path) -> Result<(PathBuf, File), String> {
    let (canonical, file) = open_local_file(path)?;
    if !same_path(path, &canonical) {
        return Err("The selected path now points to a different file. Choose it again.".into());
    }
    Ok((canonical, file))
}

#[cfg(windows)]
fn canonical_open_file(path: &Path, file: &File) -> Result<PathBuf, String> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;

    let mut buffer = vec![0u16; 256];
    loop {
        // Resolve the handle we will read, never a second lookup of the path.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        if length == 0 {
            return Err(format!(
                "{}: {}",
                path.display(),
                std::io::Error::last_os_error()
            ));
        }
        if length < buffer.len() {
            return Ok(PathBuf::from(OsString::from_wide(&buffer[..length])));
        }
        if length > MAX_PATH_BYTES {
            return Err("The selected path is too long.".into());
        }
        buffer.resize(length + 1, 0);
    }
}

#[cfg(not(windows))]
fn canonical_open_file(path: &Path, _file: &File) -> Result<PathBuf, String> {
    std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))
}

#[derive(Default)]
pub(crate) struct SelectedFiles(Mutex<VecDeque<(PathBuf, PathBuf)>>);

impl SelectedFiles {
    pub(crate) fn remembered(&self, path: &Path) -> Result<Option<PathBuf>, String> {
        validate_local_path(path)?;
        let entries = self
            .0
            .lock()
            .map_err(|_| "File selection state is unavailable.")?;
        Ok(entries
            .iter()
            .rev()
            .find(|(selected, canonical)| same_path(selected, path) || same_path(canonical, path))
            .map(|(_, canonical)| canonical.clone()))
    }

    pub(crate) fn remember(&self, path: &Path) -> Result<PathBuf, String> {
        let (canonical, _) = open_local_file(path)?;
        self.record(path, &canonical)?;
        Ok(canonical)
    }

    pub(crate) fn record(&self, selected: &Path, canonical: &Path) -> Result<(), String> {
        let mut entries = self
            .0
            .lock()
            .map_err(|_| "File selection state is unavailable.")?;
        entries.retain(|(path, _)| path != selected);
        if entries.len() >= MAX_APPROVED_FILES {
            entries.pop_front();
        }
        entries.push_back((selected.to_owned(), canonical.to_owned()));
        Ok(())
    }
}

pub(crate) fn selected_save_destination(path: &Path) -> Result<PathBuf, String> {
    validate_local_path(path)?;
    let name = path.file_name().ok_or("Choose a destination filename.")?;
    let parent = path.parent().ok_or("Choose a destination directory.")?;
    let directory = std::fs::canonicalize(parent).map_err(|error| error.to_string())?;
    validate_local_path(&directory)?;
    Ok(directory.join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confirmation_keeps_every_character_of_a_long_path() {
        let path = format!("C:/fixtures/{}/検体.exe", "project-é".repeat(8));
        let displayed = confirmation_path(Path::new(&path));
        assert!(displayed.contains('\n'));
        assert!(displayed.lines().all(|line| line.chars().count() <= 42));
        assert_eq!(displayed.replace('\n', ""), path);
    }

    #[test]
    fn grants_are_exact_and_bounded() {
        let files = SelectedFiles::default();
        let root = std::env::temp_dir();
        for index in 0..=MAX_APPROVED_FILES {
            let selected = root.join(format!("file-{index}.exe"));
            let canonical = root.join(format!("real-{index}.exe"));
            files.record(&selected, &canonical).unwrap();
        }
        assert!(files
            .remembered(&root.join("file-0.exe"))
            .unwrap()
            .is_none());
        assert!(files.remembered(&root.join("other.exe")).unwrap().is_none());
        assert_eq!(
            files.remembered(&root.join("file-1.exe")).unwrap(),
            Some(root.join("real-1.exe"))
        );
    }

    #[cfg(windows)]
    #[test]
    fn rejects_remote_device_relative_and_stream_paths() {
        for invalid in [
            r"C:relative.exe",
            r"\\server\share\sample.exe",
            r"\\?\UNC\server\share\file.exe",
            r"\\.\COM1",
            r"C:\foo\NUL.txt",
            r"C:\sample.exe:secret",
            r"C:\one\..\two.exe",
            r"C:\file.exe ",
        ] {
            assert!(
                validate_local_path(Path::new(invalid)).is_err(),
                "{invalid}"
            );
        }
        assert!(validate_local_path(Path::new(r"\\?\C:\Samples\hello.exe")).is_ok());
    }
}
