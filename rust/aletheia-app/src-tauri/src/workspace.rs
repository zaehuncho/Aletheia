//! Immutable input snapshots and bounded desktop work admission.
//!
//! A successful `analyze` pins the bytes, PE headers, and verdict together.
//! Subsequent static commands use its opaque session ID, never re-read a
//! possibly changed file. Re-analysis is explicit. Eviction is an explicit
//! error rather than a silent fallback to different bytes.

use crate::file_access::{self, SelectedFiles};
use crate::job_cancellation::{self, JobCancellation, Registry};
use crate::snapshot::{Metadata, Snapshot};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

pub use aletheia_core::analysis::MAX_PE_BYTES;
const MAX_CACHED_BYTES: usize = MAX_PE_BYTES as usize;
const MAX_SESSIONS: usize = 4;

#[derive(Debug, Clone, Serialize)]
pub struct Analysis {
    #[serde(flatten)]
    pub metadata: Metadata,
    pub session_id: String,
    pub canonical_path: String,
    pub sample_sha256: String,
    pub sample_byte_count: usize,
}

pub struct Session {
    pub id: String,
    pub canonical_path: PathBuf,
    requested_path: String,
    pub snapshot: Snapshot,
    pub sample_sha256: String,
}

impl Session {
    fn matches_path(&self, path: &str) -> bool {
        path == self.requested_path || file_access::same_path(Path::new(path), &self.canonical_path)
    }

    fn analysis(&self) -> Analysis {
        Analysis {
            metadata: self.snapshot.metadata(),
            session_id: self.id.clone(),
            canonical_path: self.canonical_path.to_string_lossy().into_owned(),
            sample_sha256: self.sample_sha256.clone(),
            sample_byte_count: self.snapshot.byte_len(),
        }
    }
}

struct SessionCache {
    sessions: VecDeque<Arc<Session>>,
    next_id: u64,
    bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl SessionCache {
    fn new(max_entries: usize, max_bytes: usize) -> Self {
        Self {
            sessions: VecDeque::new(),
            next_id: 0,
            bytes: 0,
            max_entries,
            max_bytes,
        }
    }

    fn insert(
        &mut self,
        canonical_path: PathBuf,
        requested_path: String,
        snapshot: Snapshot,
        sample_sha256: String,
        companion_session_id: Option<&str>,
    ) -> Result<Arc<Session>, String> {
        let size = snapshot.byte_len();
        if size > self.max_bytes || self.max_entries == 0 {
            return Err("input exceeds the analysis snapshot cache budget".into());
        }
        let next_id = self
            .next_id
            .checked_add(1)
            .ok_or_else(|| "analysis session identifier exhausted; restart the app".to_string())?;
        if let Some(id) = companion_session_id {
            let companion = self
                .get(id)
                .ok_or("The active analysis expired. Reopen the original project and try again.")?;
            if self.max_entries < 2 || companion.snapshot.byte_len() > self.max_bytes - size {
                return Err("The two snapshots exceed the shared analysis cache budget.".into());
            }
            // The companion is newest, and fits even after all older entries are removed.
        }
        while self.sessions.len() >= self.max_entries || self.bytes > self.max_bytes - size {
            if let Some(oldest) = self.sessions.pop_front() {
                self.bytes -= oldest.snapshot.byte_len();
            } else {
                break;
            }
        }
        self.next_id = next_id;
        let session = Arc::new(Session {
            id: format!("snapshot-{next_id:016x}"),
            canonical_path,
            requested_path,
            snapshot,
            sample_sha256,
        });
        self.bytes += size;
        self.sessions.push_back(session.clone());
        Ok(session)
    }

    fn get(&mut self, id: &str) -> Option<Arc<Session>> {
        let index = self.sessions.iter().position(|s| s.id == id)?;
        let session = self.sessions.remove(index)?;
        self.sessions.push_back(session.clone());
        Some(session)
    }
}

pub struct Workspace {
    cache: Mutex<SessionCache>,
    pub static_jobs: JobGate,
    pub cancellations: Registry,
    pub selected_files: SelectedFiles,
    pub file_dialogs: JobGate,
    pub dynamic_jobs: JobGate,
    pub(crate) captures: crate::capture_export::Store,
    pub project_saves: JobGate,
}

impl Default for Workspace {
    fn default() -> Self {
        Self {
            cache: Mutex::new(SessionCache::new(MAX_SESSIONS, MAX_CACHED_BYTES)),
            static_jobs: JobGate::default(),
            cancellations: Registry::default(),
            selected_files: SelectedFiles::default(),
            file_dialogs: JobGate::default(),
            dynamic_jobs: JobGate::default(),
            captures: crate::capture_export::Store::default(),
            project_saves: JobGate::default(),
        }
    }
}

impl Workspace {
    pub fn analyze(
        &self,
        path: &str,
        expected_hash: Option<&str>,
        companion_session_id: Option<&str>,
        cancel: Option<&JobCancellation>,
        validate: impl FnOnce(&Snapshot) -> Result<(), String>,
    ) -> Result<Analysis, String> {
        job_cancellation::check(cancel)?;
        if expected_hash.is_some() {
            crate::project::validate_sample_path(Path::new(path))?;
        }
        let (canonical, raw) = read_bounded_file(path)?;
        if expected_hash.is_some() {
            crate::project::validate_sample_path(&canonical)?;
        }
        let sample_sha256 = format!("{:x}", Sha256::digest(&raw));
        if expected_hash.is_some_and(|hash| hash != sample_sha256) {
            return Err("The sample's SHA-256 has changed. Reopen the project with the original bytes, or open the PE as a new analysis.".into());
        }
        let snapshot = Snapshot::from_bytes(raw, cancel)?;
        // Rejected inputs must not evict usable sessions.
        validate(&snapshot)?;
        let mut cache = self
            .cache
            .lock()
            .map_err(|_| "analysis snapshot cache lock was poisoned".to_string())?;
        job_cancellation::check(cancel)?;
        let session = cache.insert(
            canonical,
            path.to_string(),
            snapshot,
            sample_sha256,
            companion_session_id,
        )?;
        Ok(session.analysis())
    }

    pub fn resolve(
        &self,
        path: &str,
        session_id: Option<&str>,
        cancel: Option<&JobCancellation>,
    ) -> Result<Arc<Session>, String> {
        job_cancellation::check(cancel)?;
        if let Some(id) = session_id {
            let session = self
                .cache
                .lock()
                .map_err(|_| "analysis snapshot cache lock was poisoned".to_string())?
                .get(id)
                .ok_or_else(|| "analysis snapshot expired; analyze the file again".to_string())?;
            if !session.matches_path(path) {
                return Err("analysis snapshot belongs to a different file".into());
            }
            return Ok(session);
        }
        // Compatibility for existing callers: without a session, analyze a
        // fresh ephemeral snapshot. Never implicitly reuse a path-only cache.
        let (canonical_path, raw) = read_bounded_file(path)?;
        Ok(Arc::new(Session {
            id: String::new(),
            canonical_path,
            requested_path: path.to_string(),
            snapshot: Snapshot::from_bytes(raw, cancel)?,
            sample_sha256: String::new(),
        }))
    }
}

pub fn read_bounded_file(path: &str) -> Result<(PathBuf, Vec<u8>), String> {
    read_file_with_limit(path, MAX_PE_BYTES)
}

pub(crate) fn read_file_with_limit(path: &str, limit: u64) -> Result<(PathBuf, Vec<u8>), String> {
    if path.trim().is_empty() {
        return Err("no file selected".into());
    }
    let (canonical, file) = file_access::reopen_selected_file(Path::new(path))?;
    let metadata = file
        .metadata()
        .map_err(|e| format!("{}: {e}", canonical.display()))?;
    if !metadata.is_file() {
        return Err(format!("{} is not a regular file", canonical.display()));
    }
    if metadata.len() > limit {
        return Err(format!(
            "{} is {} bytes; the analysis limit is {limit} bytes",
            canonical.display(),
            metadata.len(),
        ));
    }
    let mut raw = Vec::with_capacity(metadata.len() as usize);
    file.take(limit + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("{}: {e}", canonical.display()))?;
    if raw.len() as u64 > limit {
        return Err(format!(
            "{} grew beyond the analysis limit while reading",
            canonical.display()
        ));
    }
    Ok((canonical, raw))
}

/// Reject excess work before spawn_blocking can build an unbounded queue.
/// A permit spans queued/running work and is returned on error or unwind.
#[derive(Clone, Default)]
pub struct JobGate(Arc<AtomicUsize>);

pub struct JobPermit(Arc<AtomicUsize>);

impl JobGate {
    pub fn try_enter(&self, maximum: usize) -> Result<JobPermit, String> {
        self.0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |active| {
                (active < maximum).then(|| active + 1)
            })
            .map_err(|_| {
                "analysis workers are busy; retry when the current job finishes".to_string()
            })?;
        Ok(JobPermit(self.0.clone()))
    }
}

impl Drop for JobPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn insert(cache: &mut SessionCache, size: usize) -> Arc<Session> {
        cache
            .insert(
                PathBuf::from("fixture.exe"),
                "fixture.exe".into(),
                Snapshot::from_bytes(vec![0; size], None).unwrap(),
                String::new(),
                None,
            )
            .unwrap()
    }

    #[test]
    fn cache_has_byte_and_entry_budgets_and_reuses_snapshots() {
        let mut cache = SessionCache::new(2, 10);
        let first = insert(&mut cache, 4);
        assert!(Arc::ptr_eq(&first, &cache.get(&first.id).unwrap()));
        let second = insert(&mut cache, 4);
        // Touching first makes second the eviction candidate.
        cache.get(&first.id).unwrap();
        let third = insert(&mut cache, 5);
        assert!(cache.get(&second.id).is_none());
        assert!(cache.get(&first.id).is_some());
        assert!(cache.get(&third.id).is_some());
        assert_eq!(cache.bytes, 9);
        assert_eq!(second.snapshot.byte_len(), 4); // active references survive eviction
    }

    #[test]
    fn oversized_snapshot_does_not_evict_valid_sessions() {
        let mut cache = SessionCache::new(2, 10);
        let first = insert(&mut cache, 4);
        assert!(cache
            .insert(
                "x".into(),
                "x".into(),
                Snapshot::from_bytes(vec![0; 11], None).unwrap(),
                String::new(),
                None,
            )
            .is_err());
        assert!(cache.get(&first.id).is_some());
    }

    #[test]
    fn attachment_admission_preserves_the_parent_within_the_existing_cache_budget() {
        let mut cache = SessionCache::new(3, 10);
        let parent = insert(&mut cache, 5);
        let other = insert(&mut cache, 4);
        let mut attach = |size| {
            cache.insert(
                "capture.alrec".into(),
                "capture.alrec".into(),
                Snapshot::from_bytes(vec![0; size], None).unwrap(),
                String::new(),
                Some(&parent.id),
            )
        };
        assert!(attach(6).is_err());
        let artifact = attach(5).unwrap();
        assert!(cache.get(&other.id).is_none());
        assert!(cache.get(&parent.id).is_some());
        assert!(cache.get(&artifact.id).is_some());
        assert_eq!(cache.bytes, 10);
    }

    #[test]
    fn stale_session_never_falls_back_to_disk() {
        let workspace = Workspace::default();
        let error = workspace
            .resolve("missing.exe", Some("snapshot-dead"), None)
            .err()
            .unwrap();
        assert!(error.contains("expired"));
    }

    #[test]
    fn session_identity_rejects_different_paths() {
        let workspace = Workspace::default();
        let session = insert(&mut workspace.cache.lock().unwrap(), 4);
        assert!(workspace
            .resolve("another.exe", Some(&session.id), None)
            .is_err());
        let resolved = workspace
            .resolve("fixture.exe", Some(&session.id), None)
            .unwrap();
        assert!(Arc::ptr_eq(&session, &resolved));
    }

    #[test]
    fn reanalysis_refreshes_bytes_without_mutating_the_previous_snapshot() {
        let path = std::env::temp_dir().join(format!(
            "aletheia-snapshot-{}-{}.fixture",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        let rendered = path.to_string_lossy().into_owned();
        let workspace = Workspace::default();
        std::fs::write(&path, b"first").unwrap();
        let first = workspace
            .analyze(&rendered, None, None, None, |_| Ok(()))
            .unwrap();
        let cancellation = JobCancellation::new().unwrap();
        let canceled = workspace.analyze(&rendered, None, None, Some(&cancellation), |_| {
            cancellation.cancel()
        });
        assert_eq!(canceled.unwrap_err(), "Static analysis was canceled.");
        let rejected = workspace.analyze(&rendered, None, None, None, |_| {
            Err("rejected fixture".into())
        });
        assert!(rejected.is_err());
        assert_eq!(workspace.cache.lock().unwrap().sessions.len(), 1);
        std::fs::write(&path, b"second input").unwrap();
        let pinned = workspace
            .resolve(&rendered, Some(&first.session_id), None)
            .unwrap();
        assert_eq!(pinned.snapshot.byte_len(), 5);
        assert_eq!(pinned.snapshot.byte_window(1, 3).unwrap(), b"irs");
        assert!(pinned.snapshot.byte_window(0, 0).is_err());
        assert!(pinned.snapshot.byte_window(0, 129).is_err());
        assert!(pinned.snapshot.byte_window(usize::MAX, 1).is_err());
        assert!(pinned.snapshot.byte_window(4, 2).is_err());
        assert!(workspace
            .resolve("wrong.exe", Some(&first.session_id), None)
            .is_err());
        let mismatch =
            workspace.analyze(
                &rendered,
                Some(&first.sample_sha256),
                None,
                None,
                |_| Ok(()),
            );
        assert!(mismatch.unwrap_err().contains("SHA-256 has changed"));
        assert_eq!(workspace.cache.lock().unwrap().sessions.len(), 1);
        let second = workspace
            .analyze(&rendered, None, None, None, |_| Ok(()))
            .unwrap();
        assert_ne!(first.sample_sha256, second.sample_sha256);
        assert_ne!(first.session_id, second.session_id);
        let fresh = workspace
            .resolve(&rendered, Some(&second.session_id), None)
            .unwrap();
        assert_eq!(fresh.snapshot.byte_len(), 12);
        assert_eq!(fresh.snapshot.byte_window(0, 6).unwrap(), b"second");
        // Pinned snapshots continue to work after the on-disk file disappears.
        std::fs::remove_file(&path).unwrap();
        let pinned = workspace
            .resolve(&rendered, Some(&first.session_id), None)
            .unwrap();
        assert_eq!(pinned.snapshot.byte_window(0, 5).unwrap(), b"first");
    }

    #[test]
    fn recovered_sessions_pin_bytes_and_capture_identity() {
        let path = std::env::temp_dir().join(format!(
            "aletheia-recovered-{}-{}.alrec",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let rendered = path.to_string_lossy().into_owned();
        let manifest = br#"{"machine":"x64","entry_va":4096,"mappings":[
            {"base_va":4096,"memory_size":6,"readable":true,"writable":false,"executable":true,
             "payload":{"offset":0,"byte_len":6}}]}"#;
        let first = aletheia_core::recovered::encode(manifest, &[0xb8, 42, 0, 0, 0, 0xc3]).unwrap();
        let second =
            aletheia_core::recovered::encode(manifest, &[0xb8, 27, 0, 0, 0, 0xc3]).unwrap();
        std::fs::write(&path, &first).unwrap();
        let workspace = Workspace::default();
        let session = workspace
            .analyze(&rendered, None, None, None, |snapshot| {
                snapshot.validate_display()
            })
            .unwrap();
        assert_eq!(
            session.metadata.recovered.unwrap().sha256,
            session.sample_sha256
        );
        std::fs::write(&path, &second).unwrap();
        let fresh = workspace
            .analyze(&rendered, None, None, None, |_| Ok(()))
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        assert_ne!(session.sample_sha256, fresh.sample_sha256);
        let pinned = workspace
            .resolve(&rendered, Some(&session.session_id), None)
            .unwrap();
        assert!(pinned.snapshot.matches_bytes(&first));
        let view = pinned.snapshot.disassemble(0, 32, true, None).unwrap();
        assert_eq!(view.instructions[0].bytes, [0xb8, 42, 0, 0, 0]);
    }

    #[test]
    fn gate_rejects_excess_jobs_and_recovers_after_drop() {
        let gate = JobGate::default();
        let first = gate.try_enter(2).unwrap();
        let second = gate.try_enter(2).unwrap();
        assert!(gate.try_enter(2).is_err());
        drop(first);
        let third = gate.try_enter(2).unwrap();
        drop(second);
        drop(third);
        assert_eq!(gate.0.load(Ordering::Acquire), 0);
    }

    #[test]
    fn gate_releases_permit_after_worker_panic() {
        let gate = JobGate::default();
        let cloned = gate.clone();
        let worker = std::thread::spawn(move || {
            let _permit = cloned.try_enter(1).unwrap();
            panic!("synthetic worker failure");
        });
        assert!(worker.join().is_err());
        assert!(gate.try_enter(1).is_ok());
    }

    #[test]
    fn missing_and_empty_inputs_are_contextual_errors() {
        assert!(read_bounded_file("").err().unwrap().contains("selected"));
        assert!(read_bounded_file("no-such-aletheia-test-input.exe").is_err());
    }
}
