//! Latest-run capture storage and no-clobber publication to a native selection.

use aletheia_core::unpack::EntryCapture;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Debug, Serialize)]
pub(crate) struct Summary {
    pub id: String,
    pub entry_va: u64,
    pub payload_bytes: usize,
    pub partial: bool,
}

struct StoredCapture {
    id: String,
    sample_path: String,
    session_id: Option<String>,
    artifact: Arc<[u8]>,
}

#[derive(Default)]
pub(crate) struct Store(Mutex<Option<StoredCapture>>);

impl Store {
    pub fn clear(&self) -> Result<(), String> {
        *self
            .0
            .lock()
            .map_err(|_| "Capture storage is unavailable.")? = None;
        Ok(())
    }

    pub fn remember(
        &self,
        sample_path: String,
        session_id: Option<String>,
        capture: EntryCapture,
    ) -> Result<Summary, String> {
        let id = format!("{:x}", Sha256::digest(&capture.artifact));
        let summary = Summary {
            id: id.clone(),
            entry_va: capture.entry_va,
            payload_bytes: capture.payload_bytes,
            partial: capture.partial,
        };
        *self
            .0
            .lock()
            .map_err(|_| "Capture storage is unavailable.")? = Some(StoredCapture {
            id,
            sample_path,
            session_id,
            artifact: capture.artifact.into(),
        });
        Ok(summary)
    }

    pub fn artifact(
        &self,
        id: &str,
        path: &str,
        session_id: Option<&str>,
    ) -> Result<Arc<[u8]>, String> {
        let stored = self
            .0
            .lock()
            .map_err(|_| "Capture storage is unavailable.")?;
        stored
            .as_ref()
            .filter(|capture| {
                capture.id == id
                    && capture.sample_path == path
                    && capture.session_id.as_deref() == session_id
            })
            .map(|capture| capture.artifact.clone())
            .ok_or_else(|| "This capture is no longer available for the selected analysis.".into())
    }
}

pub(crate) fn save(selection: &Path, artifact: &[u8]) -> Result<PathBuf, String> {
    let mut destination = crate::file_access::selected_save_destination(selection)?;
    if destination.extension().is_none() {
        destination.set_extension("alrec");
    }
    if !destination
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| extension.eq_ignore_ascii_case("alrec"))
    {
        return Err("Choose an .alrec filename for the recovered capture.".into());
    }
    crate::file_access::write_new(&destination, artifact)
        .map_err(|error| format!("Could not save a new recovered artifact: {error}"))?;
    Ok(destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aletheia_core::cancellation::Cancellation;
    use aletheia_core::recovered;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn capture_export_is_bound_to_the_latest_run_and_never_replaces_a_file() {
        let manifest = br#"{"machine":"x64","entry_va":4096,"mappings":[{"base_va":4096,"memory_size":16,"readable":true,
            "writable":false,"executable":true,"payload":{"offset":0,"byte_len":1}}]}"#;
        let artifact = recovered::encode(manifest, &[0xc3]).unwrap();
        let store = Store::default();
        let summary = store
            .remember(
                "source.exe".into(),
                Some("snapshot-1".into()),
                EntryCapture {
                    artifact: artifact.clone(),
                    entry_va: 4096,
                    payload_bytes: 1,
                    partial: true,
                },
            )
            .unwrap();
        assert!(store
            .artifact(&summary.id, "other.exe", Some("snapshot-1"))
            .is_err());
        assert!(store
            .artifact(&summary.id, "source.exe", Some("snapshot-2"))
            .is_err());
        let bytes = store
            .artifact(&summary.id, "source.exe", Some("snapshot-1"))
            .unwrap();
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("aletheia-capture-{}-{stamp}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let destination = root.join("capture.alrec");
        fs::write(&destination, b"retained").unwrap();
        assert!(save(&destination, &bytes).is_err());
        assert_eq!(fs::read(&destination).unwrap(), b"retained");
        assert!(save(&root.join("wrong.exe"), &bytes).is_err());
        let saved = save(&root.join("new"), &bytes).unwrap();
        assert_eq!(fs::read(&saved).unwrap(), artifact);
        let reloaded =
            recovered::Snapshot::from_bytes(fs::read(saved).unwrap(), Cancellation::NEVER).unwrap();
        assert_eq!(reloaded.metadata().sha256, summary.id);
        assert_eq!(fs::read_dir(&root).unwrap().count(), 2);
        store.clear().unwrap();
        assert!(store
            .artifact(&summary.id, "source.exe", Some("snapshot-1"))
            .is_err());
        fs::remove_file(&destination).unwrap();
        fs::remove_file(root.join("new.alrec")).unwrap();
        fs::remove_dir(&root).unwrap();
    }
}
