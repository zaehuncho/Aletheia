use std::fs::File;
use std::io::{self, Read};

/// Check and read the same open handle, including a file that grows after the
/// metadata check.
pub(crate) fn read_open_file(file: File, limit: u64) -> io::Result<Vec<u8>> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "input is not a regular file",
        ));
    }
    if metadata.len() > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("input exceeds the {limit}-byte limit"),
        ));
    }
    let mut raw = Vec::new();
    file.take(limit + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("input grew beyond the {limit}-byte limit"),
        ));
    }
    Ok(raw)
}
