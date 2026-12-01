//! Windows output publication shared by the CLI and desktop workbench.

use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use windows_sys::Win32::Storage::FileSystem::MoveFileExW;

/// Moves a completed file within the same volume without replacing an existing
/// destination. Stage in the destination directory and close the file first.
pub fn move_file_no_replace(source: &Path, destination: &Path) -> io::Result<()> {
    let source = encode_path(source)?;
    let destination = encode_path(destination)?;
    // Zero flags disallow both replacement and a cross-volume copy.
    // SAFETY: Both buffers are valid NUL-terminated UTF-16 paths.
    if unsafe { MoveFileExW(source.as_ptr(), destination.as_ptr(), 0) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn encode_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut encoded: Vec<_> = path.as_os_str().encode_wide().collect();
    if encoded.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains a NUL character",
        ));
    }
    encoded.push(0);
    Ok(encoded)
}
