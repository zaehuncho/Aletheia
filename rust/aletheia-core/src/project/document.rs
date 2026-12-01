use super::{CallReference, FORMAT, FunctionVisit, MAX_PROJECT_BYTES, Project, RecoveredArtifact};
use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::journal::{self, DowngradeReport, Merged, Op, SampleRanges, kinds::KNOWN};
use serde::de::{self, IgnoredAny, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use std::fs::File;
use std::io::{self, Read};

pub const JOURNAL_SCHEMA_VERSION: u32 = 2;
pub const MAX_JOURNAL_PROJECT_BYTES: u64 = journal::MAX_JOURNAL_BYTES as u64;

/// A project file with its original journal ops and local observations.
/// The saved paths describe the project and are never opened by the reader.
#[derive(Debug)]
pub struct ProjectDocument {
    source_version: u32,
    local: Project,
    ops: Vec<Op>,
}

#[derive(Debug, thiserror::Error)]
pub enum ProjectDocumentError {
    #[error("project must be a regular file")]
    NotRegularFile,
    #[error("project exceeds its {limit}-byte limit")]
    Size { limit: u64 },
    #[error("unsupported Aletheia project format or version")]
    Format,
    #[error("invalid project: {0}")]
    Invalid(String),
    #[error("the selected sample SHA-256 does not match the project")]
    SampleMismatch,
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("invalid project JSON: {0}")]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Journal(#[from] journal::Error),
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
}

#[derive(Deserialize)]
struct Header {
    format: String,
    schema_version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema2 {
    format: String,
    schema_version: u32,
    sample_path: String,
    sample_sha256: String,
    #[serde(deserialize_with = "read_ops")]
    journal: Vec<Op>,
    local: Observations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Observations {
    #[serde(default)]
    call_references: Vec<CallReference>,
    #[serde(default)]
    function_visits: Vec<FunctionVisit>,
    #[serde(default)]
    recovered_artifacts: Vec<RecoveredArtifact>,
}

impl ProjectDocument {
    pub fn from_file(file: File) -> Result<Self, ProjectDocumentError> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(ProjectDocumentError::NotRegularFile);
        }
        check_size(metadata.len(), MAX_JOURNAL_PROJECT_BYTES)?;
        let mut bytes = Vec::new();
        file.take(MAX_JOURNAL_PROJECT_BYTES + 1)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ProjectDocumentError> {
        check_size(bytes.len() as u64, MAX_JOURNAL_PROJECT_BYTES)?;
        let header: Header = serde_json::from_slice(bytes)?;
        if header.format != FORMAT {
            return Err(ProjectDocumentError::Format);
        }
        match header.schema_version {
            super::SCHEMA_VERSION => {
                check_size(bytes.len() as u64, MAX_PROJECT_BYTES)?;
                let mut project =
                    Project::from_bytes(bytes).map_err(ProjectDocumentError::Invalid)?;
                let ops = journal::legacy_ops(&project.sample_sha256, (&project).into())?;
                project.function_names.clear();
                project.function_comments.clear();
                project.function_signatures.clear();
                project.bookmarks.clear();
                Ok(Self {
                    source_version: super::SCHEMA_VERSION,
                    local: project,
                    ops,
                })
            }
            JOURNAL_SCHEMA_VERSION => {
                let file: Schema2 = serde_json::from_slice(bytes)?;
                if file.format != FORMAT || file.schema_version != JOURNAL_SCHEMA_VERSION {
                    return Err(ProjectDocumentError::Format);
                }
                let mut local = Project::new(file.sample_path, file.sample_sha256);
                local.call_references = file.local.call_references;
                local.function_visits = file.local.function_visits;
                local.recovered_artifacts = file.local.recovered_artifacts;
                local.validate().map_err(ProjectDocumentError::Invalid)?;
                Ok(Self {
                    source_version: JOURNAL_SCHEMA_VERSION,
                    local,
                    ops: file.journal,
                })
            }
            _ => Err(ProjectDocumentError::Format),
        }
    }

    pub fn source_version(&self) -> u32 {
        self.source_version
    }

    pub fn sample_path(&self) -> &str {
        &self.local.sample_path
    }

    pub fn sample_sha256(&self) -> &str {
        &self.local.sample_sha256
    }

    pub fn ops(&self) -> &[Op] {
        &self.ops
    }

    /// Load the journal structurally, for inspection or merging without a sample.
    pub fn load_journal(&self, cancel: Cancellation<'_>) -> Result<Merged, ProjectDocumentError> {
        Ok(journal::load(&self.ops, KNOWN, cancel)?)
    }

    /// Match the pinned sample, check local observations, and report ops
    /// whose targets do not belong to this image.
    pub fn bind(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<Merged, ProjectDocumentError> {
        self.check_sample(snapshot, cancel)?;
        let ranges = SampleRanges::from_snapshot(snapshot);
        Ok(journal::load_bound(&self.ops, KNOWN, &ranges, cancel)?)
    }

    pub(crate) fn check_sample(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), ProjectDocumentError> {
        if self.sample_sha256() != snapshot.sha256(cancel)? {
            return Err(ProjectDocumentError::SampleMismatch);
        }
        self.local
            .sample_checks()
            .validate(snapshot, cancel)
            .map_err(ProjectDocumentError::Invalid)
    }

    /// Encode a validated journal for this sample with this document's paths
    /// and local observations. The caller supplies the accepted merge or load.
    pub fn to_schema_2(&self, journal: &Merged) -> Result<Vec<u8>, ProjectDocumentError> {
        #[derive(Serialize)]
        struct Metadata<'a> {
            format: &'a str,
            schema_version: u32,
            sample_path: &'a str,
            sample_sha256: &'a str,
        }
        #[derive(Serialize)]
        struct Local<'a> {
            call_references: &'a [CallReference],
            function_visits: &'a [FunctionVisit],
            recovered_artifacts: &'a [RecoveredArtifact],
        }

        let mut bytes = serde_json::to_vec(&Metadata {
            format: FORMAT,
            schema_version: JOURNAL_SCHEMA_VERSION,
            sample_path: self.sample_path(),
            sample_sha256: self.sample_sha256(),
        })?;
        // Extend the metadata object with the canonical, line-oriented journal.
        bytes.pop();
        let ops = journal.to_bytes()?;
        bytes.extend_from_slice(b",\"journal\":");
        bytes.extend_from_slice(ops.strip_suffix(b"\n").unwrap_or(&ops));
        bytes.extend_from_slice(b",\"local\":");
        serde_json::to_writer(
            &mut bytes,
            &Local {
                call_references: &self.local.call_references,
                function_visits: &self.local.function_visits,
                recovered_artifacts: &self.local.recovered_artifacts,
            },
        )?;
        bytes.extend_from_slice(b"}\n");
        check_size(bytes.len() as u64, MAX_JOURNAL_PROJECT_BYTES)?;
        Ok(bytes)
    }

    /// Export the materialized schema-1 annotations and local observations.
    /// The journal reports any active annotations this would discard.
    pub fn to_schema_1(
        &self,
        journal: &Merged,
        drop_unsupported: bool,
    ) -> Result<(Project, DowngradeReport), ProjectDocumentError> {
        let mut project = self.local.clone();
        let report = journal
            .view
            .write_v1_checked(&mut project, drop_unsupported)?;
        project.validate().map_err(ProjectDocumentError::Invalid)?;
        Ok((project, report))
    }
}

fn check_size(length: u64, limit: u64) -> Result<(), ProjectDocumentError> {
    if length > limit {
        Err(ProjectDocumentError::Size { limit })
    } else {
        Ok(())
    }
}

fn read_ops<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<Op>, D::Error> {
    struct Ops;
    impl<'de> Visitor<'de> for Ops {
        type Value = Vec<Op>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a bounded array of journal operations")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<Op>, A::Error> {
            let mut ops = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(4096));
            while ops.len() < journal::MAX_OPS {
                let Some(op) = seq.next_element()? else {
                    return Ok(ops);
                };
                ops.push(op);
            }
            if seq.next_element::<IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("too many journal operations"));
            }
            Ok(ops)
        }
    }
    deserializer.deserialize_seq(Ops)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_1_annotations_open_as_legacy_and_round_trip_with_observations() {
        let input = include_bytes!("../../tests/fixtures/journal/v1.aletheia");
        let legacy = Project::from_bytes(input).unwrap();
        let document = ProjectDocument::from_bytes(input).unwrap();
        assert_eq!(document.source_version(), 1);
        assert!(!document.ops().is_empty());
        assert!(
            document
                .ops()
                .iter()
                .all(|op| op.origin == journal::Origin::Legacy)
        );

        let journal = document.load_journal(Cancellation::NEVER).unwrap();
        let bytes = document.to_schema_2(&journal).unwrap();
        let reopened = ProjectDocument::from_bytes(&bytes).unwrap();
        assert_eq!(reopened.source_version(), 2);
        let journal = reopened.load_journal(Cancellation::NEVER).unwrap();
        assert_eq!(reopened.to_schema_2(&journal).unwrap(), bytes);
        let (project, report) = reopened.to_schema_1(&journal, false).unwrap();
        assert_eq!(project, legacy);
        assert!(report.is_lossless());
    }

    #[test]
    fn project_merge_envelope_preserves_canonical_journal_and_refuses_loss() {
        let base = ProjectDocument::from_bytes(include_bytes!(
            "../../tests/fixtures/journal/base.aletheia"
        ))
        .unwrap();
        let a =
            ProjectDocument::from_bytes(include_bytes!("../../tests/fixtures/journal/a.aletheia"))
                .unwrap();
        let b =
            ProjectDocument::from_bytes(include_bytes!("../../tests/fixtures/journal/b.aletheia"))
                .unwrap();
        let all =
            journal::merge3(base.ops(), a.ops(), b.ops(), KNOWN, Cancellation::NEVER).unwrap();
        let reversed =
            journal::merge3(base.ops(), b.ops(), a.ops(), KNOWN, Cancellation::NEVER).unwrap();
        assert_eq!(
            a.to_schema_2(&all).unwrap(),
            b.to_schema_2(&reversed).unwrap()
        );
        let reopened = ProjectDocument::from_bytes(&a.to_schema_2(&all).unwrap()).unwrap();
        let reloaded = reopened.load_journal(Cancellation::NEVER).unwrap();
        assert_eq!(
            reloaded.to_bytes().unwrap(),
            include_bytes!("../../tests/fixtures/journal/merged.expected.json")
        );
        assert!(matches!(
            reopened.to_schema_1(&reloaded, false),
            Err(ProjectDocumentError::Journal(
                journal::Error::DowngradeRefused(_)
            ))
        ));
        assert!(
            !reopened
                .to_schema_1(&reloaded, true)
                .unwrap()
                .1
                .is_lossless()
        );
    }
}
