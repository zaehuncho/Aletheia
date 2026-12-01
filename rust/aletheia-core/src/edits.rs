//! Bounded annotation proposals and explicit review for schema-1 projects.

use crate::analysis::AnalysisSnapshot;
use crate::cancellation::{Cancellation, Cancelled};
use crate::interop::{annotations::CommentSlot, backend::Signature};
use crate::project::{self, Bookmark, FunctionComment, FunctionName, FunctionSignature, Project};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const FORMAT: &str = "aletheia-edit-proposals";
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_BYTES: usize = 1024 * 1024;
pub const MAX_PROPOSALS: usize = 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("unsupported edit proposals format or version")]
    Schema,
    #[error("edit proposals exceed 1 MiB")]
    ByteLimit,
    #[error("a sidecar supports at most 1024 proposals")]
    ProposalLimit,
    #[error("invalid proposal {id:?}: {reason}")]
    Invalid { id: String, reason: &'static str },
    #[error("invalid sample SHA-256")]
    InvalidDigest,
    #[error("the sidecar, project and sample must have the same SHA-256")]
    SampleMismatch,
    #[error("a sidecar requires an analyzable x86 or x64 PE sample")]
    UnsupportedSample,
    #[error("invalid project: {0}")]
    Project(String),
    #[error("sidecar revision is stale (expected {expected:?}, found {actual:?})")]
    Stale {
        expected: Option<u64>,
        actual: Option<u64>,
    },
    #[error("sidecar revision is exhausted")]
    RevisionLimit,
    #[error("the sidecar lock is held")]
    Locked,
    #[error(transparent)]
    Cancelled(#[from] Cancelled),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error(transparent)]
    Io(#[from] io::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Proposer {
    Mcp { client: String },
    Plugin { plugin: String },
    Import { tool: String },
    Script { name: String },
    Assistant,
    Migration { tool: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub rva: u32,
}

pub struct Metadata {
    pub id: String,
    pub proposer: Proposer,
    pub created_unix: u64,
    pub rationale: String,
    pub evidence: Vec<Evidence>,
}

/// The optimistic base is the value the proposer saw, or `None` for absence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change<T> {
    pub base: Option<T>,
    pub value: Option<T>,
}

impl<T> Change<T> {
    fn map<U>(self, convert: impl Fn(T) -> U) -> Change<U> {
        Change {
            base: self.base.map(&convert),
            value: self.value.map(convert),
        }
    }
}

/// Program-model payload validation belongs to the schema-2 program model.
/// Version 1 stores its pending JSON objects and validates their target RVA.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Edit {
    FunctionName(u32, Change<String>),
    FunctionComment(u32, Change<String>),
    FunctionSignature(u32, Change<Signature>),
    Label(u32, Change<String>),
    Bookmark(Change<Bookmark>),
    ProgramFunction(u32, Change<Value>),
    ProgramBounds(u32, Change<Value>),
    ProgramUnit(u32, Change<Value>),
    AddressComment(u32, CommentSlot, Change<String>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    FunctionName,
    FunctionComment,
    FunctionSignature,
    Label,
    Bookmark,
    #[serde(rename = "program.function")]
    ProgramFunction,
    #[serde(rename = "program.bounds")]
    ProgramBounds,
    #[serde(rename = "program.unit")]
    ProgramUnit,
    AddressComment,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pending,
    Accepted,
    Rejected,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    id: String,
    proposer: Proposer,
    created_unix: u64,
    kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    slot: Option<CommentSlot>,
    base: Value,
    value: Value,
    rationale: String,
    evidence: Vec<Evidence>,
    status: Status,
    // Structured review attribution is reserved for a later schema.
    decision: (),
}

impl Proposal {
    pub fn new(meta: Metadata, edit: Edit) -> Result<Self, Error> {
        let (kind, rva, slot, [base, value]) = match edit {
            Edit::FunctionName(rva, change) => {
                (Kind::FunctionName, Some(rva), None, encode("name", change)?)
            }
            Edit::FunctionComment(rva, change) => (
                Kind::FunctionComment,
                Some(rva),
                None,
                encode("text", change)?,
            ),
            Edit::FunctionSignature(rva, change) => (
                Kind::FunctionSignature,
                Some(rva),
                None,
                encode("signature", change)?,
            ),
            Edit::Label(rva, change) => (Kind::Label, Some(rva), None, encode("name", change)?),
            Edit::Bookmark(change) => {
                let rva = bookmark_rva(change.base.or(change.value));
                (Kind::Bookmark, rva, None, encode("bookmark", change)?)
            }
            Edit::ProgramFunction(rva, change) => (
                Kind::ProgramFunction,
                Some(rva),
                None,
                encode_program(change),
            ),
            Edit::ProgramBounds(rva, change) => {
                (Kind::ProgramBounds, Some(rva), None, encode_program(change))
            }
            Edit::ProgramUnit(rva, change) => {
                (Kind::ProgramUnit, Some(rva), None, encode_program(change))
            }
            Edit::AddressComment(rva, slot, change) => (
                Kind::AddressComment,
                Some(rva),
                Some(slot),
                encode("text", change)?,
            ),
        };
        let proposal = Self {
            id: meta.id,
            proposer: meta.proposer,
            created_unix: meta.created_unix,
            kind,
            rva,
            slot,
            base,
            value,
            rationale: meta.rationale,
            evidence: meta.evidence,
            status: Status::Pending,
            decision: (),
        };
        proposal.validated_edit()?;
        Ok(proposal)
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn status(&self) -> Status {
        self.status
    }

    pub fn proposer(&self) -> &Proposer {
        &self.proposer
    }

    pub fn created_unix(&self) -> u64 {
        self.created_unix
    }

    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    pub fn evidence(&self) -> &[Evidence] {
        &self.evidence
    }

    pub fn edit(&self) -> Result<Edit, Error> {
        self.validated_edit()
    }

    fn invalid(&self, reason: &'static str) -> Error {
        Error::Invalid {
            id: self.id.clone(),
            reason,
        }
    }

    fn validated_edit(&self) -> Result<Edit, Error> {
        if self.id.is_empty()
            || self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return Err(self.invalid("id must be an ASCII token up to 128 bytes"));
        }
        let producer = match &self.proposer {
            Proposer::Mcp { client } => client,
            Proposer::Plugin { plugin } => plugin,
            Proposer::Import { tool } | Proposer::Migration { tool } => tool,
            Proposer::Script { name } => name,
            Proposer::Assistant => "assistant",
        };
        if producer.trim().is_empty()
            || producer.len() > 128
            || producer.chars().any(char::is_control)
        {
            return Err(self.invalid("invalid proposer name"));
        }
        if !valid_text(&self.rationale, 2048) || self.evidence.len() > 32 {
            return Err(self.invalid("invalid rationale or too many evidence addresses"));
        }
        if self.slot.is_some() != (self.kind == Kind::AddressComment) {
            return Err(self.invalid("invalid comment slot"));
        }
        if self.kind == Kind::Bookmark {
            let mut change: Change<Bookmark> = self.field("bookmark", |_| true)?;
            change.base = change.base.map(canonical_bookmark);
            change.value = change.value.map(canonical_bookmark);
            if change
                .base
                .zip(change.value)
                .is_some_and(|(base, value)| base != value)
                || self.rva != bookmark_rva(change.base.or(change.value))
            {
                return Err(self.invalid("bookmark values must refer to the same location"));
            }
            return Ok(Edit::Bookmark(change));
        }
        let rva = self.rva.ok_or_else(|| self.invalid("missing target RVA"))?;
        Ok(match self.kind {
            Kind::FunctionName => Edit::FunctionName(
                rva,
                self.field("name", |name: &String| project::is_identifier(name, 128))?,
            ),
            Kind::FunctionComment => Edit::FunctionComment(
                rva,
                self.field("text", |text: &String| project::valid_comment(text))?,
            ),
            Kind::FunctionSignature => Edit::FunctionSignature(
                rva,
                self.field("signature", |sig: &Signature| {
                    project::valid_signature(&sig.return_type, &sig.parameters)
                })?,
            ),
            Kind::Label => Edit::Label(
                rva,
                self.field("name", |name: &String| project::is_identifier(name, 128))?,
            ),
            Kind::AddressComment => Edit::AddressComment(
                rva,
                self.slot.expect("address comment slot checked above"),
                self.field("text", |text: &String| valid_text(text, 4096))?,
            ),
            Kind::ProgramFunction => Edit::ProgramFunction(rva, self.program_field()?),
            Kind::ProgramBounds => Edit::ProgramBounds(rva, self.program_field()?),
            Kind::ProgramUnit => Edit::ProgramUnit(rva, self.program_field()?),
            Kind::Bookmark => unreachable!("bookmark handled above"),
        })
    }

    fn field<T: DeserializeOwned>(
        &self,
        key: &str,
        valid: impl Fn(&T) -> bool,
    ) -> Result<Change<T>, Error> {
        let decode = |outer: &Value| {
            let inner = outer.as_object().filter(|map| map.len() == 1)?.get(key)?;
            serde_json::from_value::<Option<T>>(inner.clone()).ok()
        };
        let invalid = || self.invalid("invalid base or value");
        let base = decode(&self.base).ok_or_else(invalid)?;
        let value = decode(&self.value).ok_or_else(invalid)?;
        if (base.is_none() && value.is_none()) || base.iter().chain(&value).any(|item| !valid(item))
        {
            return Err(invalid());
        }
        Ok(Change { base, value })
    }

    fn program_field(&self) -> Result<Change<Value>, Error> {
        if (self.base.is_null() && self.value.is_null())
            || [&self.base, &self.value]
                .iter()
                .any(|value| !value.is_null() && !value.is_object())
        {
            return Err(self.invalid("program model values must be objects or null"));
        }
        Ok(Change {
            base: (!self.base.is_null()).then(|| self.base.clone()),
            value: (!self.value.is_null()).then(|| self.value.clone()),
        })
    }
}

fn valid_text(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes
        && !text.trim().is_empty()
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn encode<T: Serialize>(key: &str, change: Change<T>) -> Result<[Value; 2], Error> {
    Ok([
        json!({key: serde_json::to_value(change.base)?}),
        json!({key: serde_json::to_value(change.value)?}),
    ])
}

fn encode_program(change: Change<Value>) -> [Value; 2] {
    [
        change.base.unwrap_or(Value::Null),
        change.value.unwrap_or(Value::Null),
    ]
}

fn bookmark_rva(bookmark: Option<Bookmark>) -> Option<u32> {
    match bookmark {
        Some(Bookmark::Code { entry_rva, .. }) => Some(entry_rva),
        Some(Bookmark::Hex { .. }) | None => None,
    }
}

fn canonical_bookmark(bookmark: Bookmark) -> Bookmark {
    match bookmark {
        Bookmark::Code {
            entry_rva,
            instruction_rva: Some(rva),
        } if entry_rva == rva => Bookmark::Code {
            entry_rva,
            instruction_rva: None,
        },
        bookmark => bookmark,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sidecar {
    format: String,
    schema_version: u32,
    revision: u64,
    sample_sha256: String,
    proposals: Vec<Proposal>,
}

impl Sidecar {
    pub fn new(sample_sha256: String) -> Result<Self, Error> {
        let sidecar = Self {
            format: FORMAT.into(),
            schema_version: SCHEMA_VERSION,
            revision: 0,
            sample_sha256,
            proposals: Vec::new(),
        };
        sidecar.validate_header()?;
        Ok(sidecar)
    }

    pub fn revision(&self) -> u64 {
        self.revision
    }

    pub fn sample_sha256(&self) -> &str {
        &self.sample_sha256
    }

    pub fn proposals(&self) -> &[Proposal] {
        &self.proposals
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        check_size(bytes)?;
        let sidecar: Self = serde_json::from_slice(bytes)?;
        sidecar.validated_edits()?;
        Ok(sidecar)
    }

    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validated_edits()?;
        self.bounded_bytes()
    }

    pub fn load(path: &Path) -> Result<Self, Error> {
        let file = File::open(path)?;
        if file.metadata()?.len() > MAX_BYTES as u64 {
            return Err(Error::ByteLimit);
        }
        Self::from_bytes(&crate::file_input::read_open_file(file, MAX_BYTES as u64)?)
    }

    /// Queue a typed edit without changing the project.
    pub fn push(
        &mut self,
        proposal: Proposal,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), Error> {
        self.validate_header()?;
        self.check_snapshot(snapshot, cancel)?;
        if self.proposals.len() >= MAX_PROPOSALS {
            return Err(Error::ProposalLimit);
        }
        if proposal.status != Status::Pending {
            return Err(proposal.invalid("new proposals must be pending"));
        }
        if self.proposals.iter().any(|row| row.id == proposal.id) {
            return Err(proposal.invalid("duplicate id"));
        }
        check_addresses(&proposal, &proposal.validated_edit()?, snapshot)?;
        cancel.check()?;
        self.proposals.push(proposal);
        if let Err(error) = self.bounded_bytes() {
            self.proposals.pop();
            return Err(error);
        }
        Ok(())
    }

    pub fn validate_sample(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), Error> {
        self.check_snapshot(snapshot, cancel)?;
        self.edits_for_sample(snapshot, cancel)?;
        Ok(())
    }

    fn validate_header(&self) -> Result<(), Error> {
        if self.format != FORMAT || self.schema_version != SCHEMA_VERSION {
            return Err(Error::Schema);
        }
        if self.sample_sha256.len() != 64
            || !self
                .sample_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error::InvalidDigest);
        }
        if self.proposals.len() > MAX_PROPOSALS {
            return Err(Error::ProposalLimit);
        }
        Ok(())
    }

    fn validated_edits(&self) -> Result<Vec<Edit>, Error> {
        self.validate_header()?;
        let mut ids = HashSet::with_capacity(self.proposals.len());
        self.proposals
            .iter()
            .map(|proposal| {
                if !ids.insert(proposal.id()) {
                    return Err(proposal.invalid("duplicate id"));
                }
                proposal.validated_edit()
            })
            .collect()
    }

    fn check_snapshot(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), Error> {
        cancel.check()?;
        if self.sample_sha256 != snapshot.sha256(cancel)? {
            return Err(Error::SampleMismatch);
        }
        if !snapshot.pe.ok || !matches!(snapshot.pe.machine, 0x014c | 0x8664) {
            return Err(Error::UnsupportedSample);
        }
        Ok(())
    }

    fn edits_for_sample(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<Vec<Edit>, Error> {
        self.bounded_bytes()?;
        let edits = self.validated_edits()?;
        for (proposal, edit) in self.proposals.iter().zip(&edits) {
            cancel.check()?;
            check_addresses(proposal, edit, snapshot)?;
        }
        Ok(edits)
    }

    fn bounded_bytes(&self) -> Result<Vec<u8>, Error> {
        let bytes = serde_json::to_vec(self)?;
        check_size(&bytes)?;
        Ok(bytes)
    }

    fn check_project(&self, project: &Project) -> Result<(), Error> {
        if self.sample_sha256 != project.sample_sha256 {
            return Err(Error::SampleMismatch);
        }
        Ok(())
    }
}

fn check_size(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::ByteLimit);
    }
    Ok(())
}

fn check_addresses(
    proposal: &Proposal,
    edit: &Edit,
    snapshot: &AnalysisSnapshot,
) -> Result<(), Error> {
    let code = |rva| rva != 0 && snapshot.has_file_backed_code_at(rva);
    let section = |rva: u32| {
        rva >= snapshot.pe.size_of_headers
            && snapshot
                .pe
                .sections
                .iter()
                .filter(|section| {
                    rva.checked_sub(section.vaddr)
                        .is_some_and(|offset| offset < section.vsize.max(section.raw_size))
                })
                .take(2)
                .count()
                == 1
    };
    let bytes = snapshot
        .file_bytes(0..snapshot.byte_len())
        .expect("whole snapshot range");
    if proposal.evidence.iter().any(|item| {
        !section(item.rva)
            || crate::pe::codeview::mapped_offset(bytes, &snapshot.pe, item.rva, 1).is_none()
    }) {
        return Err(proposal.invalid("evidence RVA has no unambiguous file backing"));
    }
    let valid = match edit {
        Edit::FunctionName(rva, _)
        | Edit::FunctionComment(rva, _)
        | Edit::FunctionSignature(rva, _) => code(*rva),
        Edit::Label(rva, _)
        | Edit::AddressComment(rva, _, _)
        | Edit::ProgramFunction(rva, _)
        | Edit::ProgramBounds(rva, _)
        | Edit::ProgramUnit(rva, _) => section(*rva),
        Edit::Bookmark(change) => match change.base.or(change.value).expect("bookmark validated") {
            Bookmark::Code {
                entry_rva,
                instruction_rva,
            } => code(entry_rva) && instruction_rva.is_none_or(code),
            Bookmark::Hex { file_offset } => (file_offset as usize) < snapshot.byte_len(),
        },
    };
    if !valid {
        return Err(proposal.invalid("target is outside the required sample range"));
    }
    Ok(())
}

pub fn propose_name(
    meta: Metadata,
    project: &Project,
    rva: u32,
    name: String,
) -> Result<Proposal, Error> {
    let base = project
        .function_names
        .iter()
        .find(|row| row.rva == rva)
        .map(|row| row.name.clone());
    Proposal::new(
        meta,
        Edit::FunctionName(
            rva,
            Change {
                base,
                value: Some(name),
            },
        ),
    )
}

pub fn propose_comment(
    meta: Metadata,
    project: &Project,
    rva: u32,
    text: String,
) -> Result<Proposal, Error> {
    let base = project
        .function_comments
        .iter()
        .find(|row| row.rva == rva)
        .map(|row| row.text.clone());
    Proposal::new(
        meta,
        Edit::FunctionComment(
            rva,
            Change {
                base,
                value: Some(text),
            },
        ),
    )
}

pub fn propose_signature(
    meta: Metadata,
    project: &Project,
    rva: u32,
    signature: Signature,
) -> Result<Proposal, Error> {
    let base = project
        .function_signatures
        .iter()
        .find(|row| row.rva == rva)
        .map(|row| Signature {
            return_type: row.return_type.clone(),
            parameters: row.parameters.clone(),
        });
    Proposal::new(
        meta,
        Edit::FunctionSignature(
            rva,
            Change {
                base,
                value: Some(signature),
            },
        ),
    )
}

pub fn propose_bookmark(
    meta: Metadata,
    project: &Project,
    bookmark: Bookmark,
) -> Result<Proposal, Error> {
    let bookmark = canonical_bookmark(bookmark);
    let base = project
        .bookmarks
        .iter()
        .copied()
        .any(|row| canonical_bookmark(row) == bookmark)
        .then_some(bookmark);
    Proposal::new(
        meta,
        Edit::Bookmark(Change {
            base,
            value: Some(bookmark),
        }),
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyReport {
    pub results: Vec<ApplyResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApplyResult {
    pub id: String,
    pub outcome: Outcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Applied,
    Conflict,
    ProjectLimit,
    UnsupportedKind,
    NotPending,
    UnknownId,
}

/// Review only the selected IDs. Commit the validated in-memory state after
/// all selections have been processed. This function writes no files.
pub fn apply(
    sidecar: &mut Sidecar,
    project: &mut Project,
    ids: &[&str],
    snapshot: &AnalysisSnapshot,
    cancel: Cancellation<'_>,
) -> Result<ApplyReport, Error> {
    sidecar.check_snapshot(snapshot, cancel)?;
    sidecar.check_project(project)?;
    let edits = sidecar.edits_for_sample(snapshot, cancel)?;
    let by_id: HashMap<_, _> = sidecar
        .proposals
        .iter()
        .enumerate()
        .map(|(i, row)| (row.id(), i))
        .collect();
    let bytes = serde_json::to_vec(&project)?;
    let mut draft = Project::from_bytes(&bytes).map_err(Error::Project)?;
    let mut project_bytes = serde_json::to_vec(&draft)?.len();
    if let Err(error) = draft.sample_checks().validate(snapshot, cancel) {
        cancel.check()?;
        return Err(Error::Project(error));
    }

    let mut accepted = HashSet::new();
    let mut results = Vec::with_capacity(ids.len());
    for &id in ids {
        cancel.check()?;
        let outcome = match by_id.get(id) {
            None => Outcome::UnknownId,
            Some(&i) if sidecar.proposals[i].status != Status::Pending || accepted.contains(&i) => {
                Outcome::NotPending
            }
            Some(&i) => {
                let outcome = apply_edit(&mut draft, &mut project_bytes, edits[i].clone())?;
                if outcome == Outcome::Applied {
                    accepted.insert(i);
                }
                outcome
            }
        };
        results.push(ApplyResult {
            id: id.into(),
            outcome,
        });
    }
    if !accepted.is_empty() {
        // Accepted is one byte longer than pending in the version-1 encoding.
        if sidecar.bounded_bytes()?.len() + accepted.len() > MAX_BYTES {
            return Err(Error::ByteLimit);
        }
        draft.validate().map_err(Error::Project)?;
        debug_assert_eq!(serde_json::to_vec(&draft)?.len(), project_bytes);
        cancel.check()?;
        *project = draft;
        for i in accepted {
            sidecar.proposals[i].status = Status::Accepted;
        }
    }
    Ok(ApplyReport { results })
}

fn apply_edit(project: &mut Project, bytes: &mut usize, edit: Edit) -> Result<Outcome, Error> {
    match edit {
        Edit::FunctionName(rva, change) => apply_row(
            &mut project.function_names,
            bytes,
            None,
            4096,
            |row| row.rva == rva,
            change.map(|name| FunctionName { rva, name }),
        ),
        Edit::FunctionComment(rva, change) => apply_row(
            &mut project.function_comments,
            bytes,
            Some("function_comments"),
            256,
            |row| row.rva == rva,
            change.map(|text| FunctionComment { rva, text }),
        ),
        Edit::FunctionSignature(rva, change) => apply_row(
            &mut project.function_signatures,
            bytes,
            Some("function_signatures"),
            256,
            |row| row.rva == rva,
            change.map(|signature| FunctionSignature {
                rva,
                return_type: signature.return_type,
                parameters: signature.parameters,
            }),
        ),
        Edit::Bookmark(change) => {
            let key = change.base.or(change.value).expect("bookmark validated");
            apply_row(
                &mut project.bookmarks,
                bytes,
                Some("bookmarks"),
                128,
                |row| *row == key,
                change,
            )
        }
        Edit::Label(..)
        | Edit::AddressComment(..)
        | Edit::ProgramFunction(..)
        | Edit::ProgramBounds(..)
        | Edit::ProgramUnit(..) => Ok(Outcome::UnsupportedKind),
    }
}

fn apply_row<T: PartialEq + Serialize>(
    rows: &mut Vec<T>,
    project_bytes: &mut usize,
    omitted_when_empty: Option<&str>,
    limit: usize,
    matches: impl Fn(&T) -> bool,
    change: Change<T>,
) -> Result<Outcome, Error> {
    let existing = rows.iter().position(matches);
    if existing.map(|i| &rows[i]) != change.base.as_ref() {
        return Ok(Outcome::Conflict);
    }
    if existing.is_none() && rows.len() >= limit {
        return Ok(Outcome::ProjectLimit);
    }

    // The project omits some empty arrays. Account for the row and any field
    // punctuation without reserializing the whole project per proposal.
    let empty_field_bytes = omitted_when_empty.map_or(0, |field| field.len() + 6);
    let old_bytes = existing
        .map(|i| serde_json::to_vec(&rows[i]).map(|bytes| bytes.len()))
        .transpose()?
        .unwrap_or(0);
    let new_bytes = change
        .value
        .as_ref()
        .map(serde_json::to_vec)
        .transpose()?
        .map_or(0, |bytes| bytes.len());
    let next_bytes = match (existing, change.value) {
        (None, Some(value)) => {
            let separator = if rows.is_empty() {
                empty_field_bytes
            } else {
                1
            };
            let next = *project_bytes + new_bytes + separator;
            if next as u64 > project::MAX_PROJECT_BYTES {
                return Ok(Outcome::ProjectLimit);
            }
            rows.push(value);
            next
        }
        (Some(i), Some(value)) => {
            let next = *project_bytes - old_bytes + new_bytes;
            if next as u64 > project::MAX_PROJECT_BYTES {
                return Ok(Outcome::ProjectLimit);
            }
            rows[i] = value;
            next
        }
        (Some(i), None) => {
            rows.remove(i);
            let separator = if rows.is_empty() {
                empty_field_bytes
            } else {
                1
            };
            *project_bytes - old_bytes - separator
        }
        (None, None) => unreachable!("a validated change has a base or a value"),
    };
    *project_bytes = next_bytes;
    Ok(Outcome::Applied)
}

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct ScratchFile {
    path: PathBuf,
    file: Option<File>,
}

impl ScratchFile {
    fn create(path: PathBuf) -> io::Result<Self> {
        let file = File::create_new(&path)?;
        Ok(Self {
            path,
            file: Some(file),
        })
    }
}

impl Drop for ScratchFile {
    fn drop(&mut self) {
        drop(self.file.take());
        let _ = fs::remove_file(&self.path);
    }
}

fn append_suffix(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    name.into()
}

/// Publish the sidecar and advance its revision once. `None` creates a new
/// file. `Some(revision)` replaces only that revision of the same sample.
pub fn save(path: &Path, sidecar: &mut Sidecar, expected: Option<u64>) -> Result<(), Error> {
    let revision = sidecar.revision;
    if revision != expected.unwrap_or(0) {
        return Err(Error::Stale {
            expected,
            actual: Some(revision),
        });
    }

    let _lock = ScratchFile::create(append_suffix(path, ".lock")).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            Error::Locked
        } else {
            Error::Io(error)
        }
    })?;
    let current = match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Some(Sidecar::load(path)?),
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sidecar must be a regular file",
            )
            .into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };
    let actual = current.as_ref().map(Sidecar::revision);
    if actual != expected {
        return Err(Error::Stale { expected, actual });
    }
    if current.is_some_and(|stored| stored.sample_sha256 != sidecar.sample_sha256) {
        return Err(Error::SampleMismatch);
    }

    let next = revision.checked_add(1).ok_or(Error::RevisionLimit)?;
    sidecar.revision = next;
    let bytes = sidecar.to_bytes();
    sidecar.revision = revision;
    let bytes = bytes?;
    let mut temporary = create_temporary(path)?;
    let mut file = temporary.file.take().expect("temporary handle is open");
    file.write_all(&bytes)?;
    file.sync_all()?;
    drop(file);
    if actual.is_some() {
        fs::rename(&temporary.path, path)?;
    } else {
        publish_new(&temporary.path, path)?;
    }
    sidecar.revision = next;
    Ok(())
}

fn create_temporary(path: &Path) -> io::Result<ScratchFile> {
    for _ in 0..16 {
        let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        let temporary = append_suffix(path, &format!(".{}.{sequence}.tmp", std::process::id()));
        match ScratchFile::create(temporary) {
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            result => return result,
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "sidecar temporary filenames are occupied",
    ))
}

#[cfg(windows)]
fn publish_new(source: &Path, destination: &Path) -> io::Result<()> {
    crate::file_output::move_file_no_replace(source, destination)
}

#[cfg(not(windows))]
fn publish_new(source: &Path, destination: &Path) -> io::Result<()> {
    fs::hard_link(source, destination)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project::SignatureParameter;
    use crate::test_pe_builder::{CODE, DATA, PeBuilder};

    const ENTRY: u32 = 0x1000;
    const DATA_RVA: u32 = 0x3000;
    const NEVER: Cancellation<'_> = Cancellation::NEVER;

    fn fixture() -> (AnalysisSnapshot, Project, Sidecar) {
        let mut builder = PeBuilder::pe32_plus();
        let text = builder.section(".text", &[0xc3; 0x2000], CODE);
        builder.section_with_virtual_size(".data", &[0x41; 8], 0x1000, DATA);
        builder.entry(text, 0);
        let snapshot = AnalysisSnapshot::from_bytes(builder.build().bytes);
        let sha256 = snapshot.sha256(NEVER).unwrap().to_owned();
        let project = Project::new("/sample.exe".into(), sha256.clone());
        let sidecar = Sidecar::new(sha256).unwrap();
        (snapshot, project, sidecar)
    }

    fn meta(id: &str) -> Metadata {
        Metadata {
            id: id.into(),
            proposer: Proposer::Mcp {
                client: "fixture".into(),
            },
            created_unix: 1_795_000_000,
            rationale: "Uses the bytes at the entry.".into(),
            evidence: vec![Evidence { rva: ENTRY }],
        }
    }

    fn signature(parameter_type: &str) -> Signature {
        Signature {
            return_type: "bool".into(),
            parameters: vec![SignatureParameter {
                name: "header".into(),
                ty: parameter_type.into(),
            }],
        }
    }

    fn set<T>(value: T) -> Change<T> {
        Change {
            base: None,
            value: Some(value),
        }
    }

    #[test]
    fn documented_v1_wire_shape_round_trips() {
        let (snapshot, _, sidecar) = fixture();
        let wire = json!({
            "format": "aletheia-edit-proposals", "schema_version": 1, "revision": 7,
            "sample_sha256": sidecar.sample_sha256(),
            "proposals": [{
                "id": "p-0017", "proposer": {"kind": "mcp", "client": "fixture"},
                "created_unix": 1795000000, "kind": "function_name", "rva": 4104,
                "base": {"name": null}, "value": {"name": "parse_header"},
                "rationale": "Entry takes a header.", "evidence": [{"rva": 4104}, {"rva": 4120}],
                "status": "pending", "decision": null
            }]
        });
        let decoded = Sidecar::from_bytes(&serde_json::to_vec(&wire).unwrap()).unwrap();
        decoded.validate_sample(&snapshot, NEVER).unwrap();
        assert_eq!(decoded.revision(), 7);
        assert_eq!(
            serde_json::from_slice::<Value>(&decoded.to_bytes().unwrap()).unwrap(),
            wire
        );

        for (field, value) in [
            ("decision", json!({"reviewer": "later"})),
            ("base", json!({})),
            ("extra", json!(1)),
        ] {
            let mut bad = wire.clone();
            bad["proposals"][0][field] = value;
            assert!(
                Sidecar::from_bytes(&serde_json::to_vec(&bad).unwrap()).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn review_applies_selected_function_edits_and_bookmarks() {
        let (snapshot, mut project, mut sidecar) = fixture();
        let hex = Bookmark::Hex { file_offset: 12 };
        let code = Bookmark::Code {
            entry_rva: ENTRY,
            instruction_rva: Some(ENTRY),
        };
        for row in [
            propose_name(meta("name"), &project, ENTRY, "parse_header".into()).unwrap(),
            propose_comment(
                meta("comment"),
                &project,
                ENTRY,
                "Parses a header.\nCheck flags.".into(),
            )
            .unwrap(),
            propose_signature(meta("signature"), &project, ENTRY, signature("void*")).unwrap(),
            propose_bookmark(meta("hex"), &project, hex).unwrap(),
            propose_bookmark(meta("code"), &project, code).unwrap(),
            propose_name(meta("later"), &project, ENTRY + 1, "later".into()).unwrap(),
        ] {
            sidecar.push(row, &snapshot, NEVER).unwrap();
        }
        assert!(project.function_names.is_empty());
        let ids = [
            "signature",
            "name",
            "comment",
            "hex",
            "code",
            "name",
            "missing",
        ];
        let report = apply(&mut sidecar, &mut project, &ids, &snapshot, NEVER).unwrap();
        let outcomes: Vec<_> = report.results.iter().map(|row| row.outcome).collect();
        assert_eq!(
            outcomes,
            [
                Outcome::Applied,
                Outcome::Applied,
                Outcome::Applied,
                Outcome::Applied,
                Outcome::Applied,
                Outcome::NotPending,
                Outcome::UnknownId
            ]
        );
        assert_eq!(project.function_names[0].name, "parse_header");
        assert_eq!(
            project.function_comments[0].text,
            "Parses a header.\nCheck flags."
        );
        assert_eq!(
            project.function_signatures[0].parameters,
            signature("void*").parameters
        );
        assert_eq!(project.bookmarks, [hex, canonical_bookmark(code)]);
        assert_eq!(sidecar.proposals()[5].status(), Status::Pending);
        assert_eq!(
            Project::from_bytes(&serde_json::to_vec(&project).unwrap()).unwrap(),
            project
        );
    }

    #[test]
    fn rejects_bad_values_and_unbacked_code_or_evidence() {
        let (snapshot, project, mut sidecar) = fixture();
        assert!(propose_name(meta("name"), &project, ENTRY, "9bad".into()).is_err());
        assert!(propose_signature(meta("sig"), &project, ENTRY, signature("void")).is_err());
        assert!(
            propose_comment(
                meta("comment"),
                &project,
                ENTRY,
                format!("{}x", "é".repeat(512))
            )
            .is_err()
        );
        let unbacked =
            propose_name(meta("range"), &project, DATA_RVA + 0x800, "unbacked".into()).unwrap();
        assert!(sidecar.push(unbacked, &snapshot, NEVER).is_err());
        let mut bad_evidence = meta("evidence");
        bad_evidence.evidence[0].rva = DATA_RVA + 0x800;
        let row = propose_name(bad_evidence, &project, ENTRY, "valid_name".into()).unwrap();
        assert!(sidecar.push(row, &snapshot, NEVER).is_err());
        assert!(sidecar.proposals().is_empty());
    }

    #[test]
    fn limit_and_conflict_leave_pending_and_allow_updates_at_capacity() {
        let (snapshot, mut project, mut sidecar) = fixture();
        project.function_comments = (0..256)
            .map(|i| FunctionComment {
                rva: ENTRY + i,
                text: "original".into(),
            })
            .collect();
        for row in [
            propose_comment(meta("conflict"), &project, ENTRY, "incoming".into()).unwrap(),
            propose_comment(meta("limit"), &project, ENTRY + 256, "new".into()).unwrap(),
            propose_comment(meta("update"), &project, ENTRY + 1, "updated".into()).unwrap(),
            Proposal::new(
                meta("remove"),
                Edit::FunctionComment(
                    ENTRY + 2,
                    Change {
                        base: Some("original".into()),
                        value: None,
                    },
                ),
            )
            .unwrap(),
        ] {
            sidecar.push(row, &snapshot, NEVER).unwrap();
        }
        project.function_comments[0].text = "analyst edit".into();
        let report = apply(
            &mut sidecar,
            &mut project,
            &["conflict", "limit", "update", "remove"],
            &snapshot,
            NEVER,
        )
        .unwrap();
        let outcomes: Vec<_> = report.results.iter().map(|row| row.outcome).collect();
        assert_eq!(
            outcomes,
            [
                Outcome::Conflict,
                Outcome::ProjectLimit,
                Outcome::Applied,
                Outcome::Applied
            ]
        );
        assert_eq!(project.function_comments[0].text, "analyst edit");
        assert_eq!(project.function_comments[1].text, "updated");
        assert_eq!(project.function_comments.len(), 255);
        assert_eq!(sidecar.proposals()[0].status(), Status::Pending);
        assert_eq!(sidecar.proposals()[1].status(), Status::Pending);
    }

    #[test]
    fn keeps_schema_two_edits_pending() {
        let (snapshot, mut project, mut sidecar) = fixture();
        let edits = [
            Edit::Label(DATA_RVA, set("header_data".into())),
            Edit::AddressComment(DATA_RVA, CommentSlot::Repeatable, set("x".repeat(4096))),
            Edit::ProgramFunction(ENTRY, set(json!({"state": "defined"}))),
            Edit::ProgramBounds(
                ENTRY,
                set(json!({"chunks": [{"start_rva": ENTRY, "end_rva": ENTRY + 1}]})),
            ),
            Edit::ProgramUnit(
                DATA_RVA + 0x800,
                set(json!({"kind": "data", "ty": "u32", "count": 4})),
            ),
        ];
        let ids = ["label", "address", "start", "bounds", "data"];
        for (id, edit) in ids.into_iter().zip(edits) {
            let proposal = Proposal::new(meta(id), edit.clone()).unwrap();
            assert_eq!(proposal.edit().unwrap(), edit);
            sidecar.push(proposal, &snapshot, NEVER).unwrap();
        }
        let before = project.sample_sha256.clone();
        let report = apply(&mut sidecar, &mut project, &ids, &snapshot, NEVER).unwrap();
        assert!(
            report
                .results
                .iter()
                .all(|row| row.outcome == Outcome::UnsupportedKind)
        );
        assert!(
            sidecar
                .proposals()
                .iter()
                .all(|proposal| proposal.status() == Status::Pending)
        );
        assert_eq!(project, Project::new("/sample.exe".into(), before));
    }

    #[test]
    fn enforces_byte_row_and_metadata_bounds() {
        let (snapshot, project, mut sidecar) = fixture();
        assert!(matches!(
            Sidecar::from_bytes(&vec![b' '; MAX_BYTES + 1]),
            Err(Error::ByteLimit)
        ));
        let row = propose_name(meta("name"), &project, ENTRY, "name".into()).unwrap();
        sidecar.proposals = vec![row; MAX_PROPOSALS + 1];
        let encoded = serde_json::to_vec(&sidecar).unwrap();
        assert!(matches!(
            Sidecar::from_bytes(&encoded),
            Err(Error::ProposalLimit)
        ));
        sidecar.proposals.truncate(2);
        assert!(matches!(
            Sidecar::from_bytes(&serde_json::to_vec(&sidecar).unwrap()),
            Err(Error::Invalid {
                reason: "duplicate id",
                ..
            })
        ));

        let mut metadata = meta("long");
        metadata.rationale = "é".repeat(1025);
        assert!(propose_name(metadata, &project, ENTRY, "name".into()).is_err());
        let mut metadata = meta("evidence");
        metadata.evidence = vec![Evidence { rva: ENTRY }; 33];
        assert!(propose_name(metadata, &project, ENTRY, "name".into()).is_err());

        sidecar.proposals.clear();
        let proposal = Proposal::new(
            meta("oversize"),
            Edit::ProgramUnit(DATA_RVA, set(json!({"data": "x".repeat(MAX_BYTES)}))),
        )
        .unwrap();
        assert!(matches!(
            sidecar.push(proposal, &snapshot, NEVER),
            Err(Error::ByteLimit)
        ));
        assert!(sidecar.proposals().is_empty());
    }

    #[test]
    fn exact_identity_and_cancellation_preserve_the_review_state() {
        let (snapshot, mut project, mut sidecar) = fixture();
        let row = propose_name(meta("name"), &project, ENTRY, "name".into()).unwrap();
        sidecar.push(row, &snapshot, NEVER).unwrap();
        let other_sample = AnalysisSnapshot::from_bytes(vec![0]);
        assert!(matches!(
            apply(&mut sidecar, &mut project, &["name"], &other_sample, NEVER),
            Err(Error::SampleMismatch)
        ));
        let cancel = Cancellation::new(&|| true);
        assert!(matches!(
            apply(&mut sidecar, &mut project, &["name"], &snapshot, cancel),
            Err(Error::Cancelled(_))
        ));
        assert!(project.function_names.is_empty());
        assert_eq!(sidecar.proposals()[0].status(), Status::Pending);
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let sequence = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "aletheia-edits-{}-{sequence}-{:?}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn stale_writes_held_lock_and_identity_preserve_saved_revision() {
        let (_, _, mut sidecar) = fixture();
        let dir = TempDir::new();
        let path = dir.0.join("project.proposals.json");
        save(&path, &mut sidecar, None).unwrap();
        assert_eq!(sidecar.revision(), 1);
        let mut stale = Sidecar::load(&path).unwrap();
        save(&path, &mut sidecar, Some(1)).unwrap();
        assert_eq!(sidecar.revision(), 2);
        assert!(matches!(
            save(&path, &mut stale, Some(1)),
            Err(Error::Stale {
                expected: Some(1),
                actual: Some(2)
            })
        ));
        assert_eq!(stale.revision(), 1);
        let before = fs::read(&path).unwrap();
        let lock = append_suffix(&path, ".lock");
        fs::write(&lock, b"owner").unwrap();
        assert!(matches!(
            save(&path, &mut sidecar, Some(2)),
            Err(Error::Locked)
        ));
        assert_eq!(fs::read(&lock).unwrap(), b"owner");
        fs::remove_file(lock).unwrap();
        sidecar.sample_sha256 = "a".repeat(64);
        assert!(matches!(
            save(&path, &mut sidecar, Some(2)),
            Err(Error::SampleMismatch)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(sidecar.revision(), 2);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }

    #[test]
    fn concurrent_writers_publish_one_revision() {
        let (_, _, mut sidecar) = fixture();
        let dir = TempDir::new();
        let path = dir.0.join("project.proposals.json");
        save(&path, &mut sidecar, None).unwrap();
        let start = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let run = || {
                let mut writer = Sidecar::load(&path).unwrap();
                start.wait();
                save(&path, &mut writer, Some(1))
            };
            let one = scope.spawn(run);
            let two = scope.spawn(run);
            [one.join().unwrap(), two.join().unwrap()]
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter(|result| matches!(result, Err(Error::Locked | Error::Stale { .. })))
                .count(),
            1
        );
        assert_eq!(Sidecar::load(&path).unwrap().revision(), 2);
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
    }
}
