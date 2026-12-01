//! Schemas and static validation for native analyst projects.
//!
//! Project paths describe saved locations. The reader takes an opened file or
//! bytes and does not open any of those locations.

use crate::analysis::AnalysisSnapshot;
use crate::cancellation::Cancellation;
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;

mod document;
pub use document::{
    JOURNAL_SCHEMA_VERSION, MAX_JOURNAL_PROJECT_BYTES, ProjectDocument, ProjectDocumentError,
};

pub const FORMAT: &str = "aletheia-native-project";
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_PROJECT_BYTES: u64 = 3 * 1024 * 1024;
const MAX_FUNCTION_NAMES: usize = 4096;
const MAX_FUNCTION_COMMENTS: usize = 256;
const MAX_COMMENT_BYTES: usize = 1024;
const MAX_FUNCTION_SIGNATURES: usize = 256;
const MAX_PARAMETERS: usize = 16;
const MAX_CALL_REFERENCES: usize = 8192;
const MAX_FUNCTION_VISITS: usize = 4096;
const MAX_BOOKMARKS: usize = 128;
const MAX_RECOVERED_ARTIFACTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionName {
    pub rva: u32,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionComment {
    pub rva: u32,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureParameter {
    pub name: String,
    pub ty: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionSignature {
    pub rva: u32,
    pub return_type: String,
    pub parameters: Vec<SignatureParameter>,
}

pub fn is_identifier(name: &str, max_bytes: usize) -> bool {
    let name = name.as_bytes();
    !name.is_empty()
        && name.len() <= max_bytes
        && (name[0].is_ascii_alphabetic() || name[0] == b'_')
        && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Validate the text of a project function comment.
pub fn valid_comment(text: &str) -> bool {
    !text.trim().is_empty()
        && text.len() <= MAX_COMMENT_BYTES
        && !text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
}

fn is_signature_type(ty: &str, allow_void: bool) -> bool {
    let base = ty.trim_end_matches('*');
    let pointers = ty.len() - base.len();
    pointers <= 2
        && match base {
            "void" => allow_void || pointers > 0,
            "bool" | "char" | "int8_t" | "uint8_t" | "int16_t" | "uint16_t" | "int32_t"
            | "uint32_t" | "int64_t" | "uint64_t" | "size_t" | "uintptr_t" | "float" | "double" => {
                true
            }
            _ => false,
        }
}

pub fn valid_signature(return_type: &str, parameters: &[SignatureParameter]) -> bool {
    let mut names = std::collections::HashSet::new();
    is_signature_type(return_type, true)
        && parameters.len() <= MAX_PARAMETERS
        && parameters.iter().all(|parameter| {
            is_identifier(&parameter.name, 32)
                && is_signature_type(&parameter.ty, false)
                && names.insert(&parameter.name)
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CallReference {
    pub site_rva: u32,
    pub target_rva: u32,
    /// Entry of the traversal in which this call was observed.
    pub context_rva: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionVisit {
    pub rva: u32,
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveredArtifact {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Bookmark {
    Code {
        entry_rva: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        instruction_rva: Option<u32>,
    },
    Hex {
        file_offset: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Project {
    format: String,
    schema_version: u32,
    pub sample_path: String,
    pub sample_sha256: String,
    pub function_names: Vec<FunctionName>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_comments: Vec<FunctionComment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_signatures: Vec<FunctionSignature>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_references: Vec<CallReference>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub function_visits: Vec<FunctionVisit>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovered_artifacts: Vec<RecoveredArtifact>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bookmarks: Vec<Bookmark>,
}

impl Project {
    pub fn new(sample_path: String, sample_sha256: String) -> Self {
        Self {
            format: FORMAT.into(),
            schema_version: SCHEMA_VERSION,
            sample_path,
            sample_sha256,
            function_names: Vec::new(),
            function_comments: Vec::new(),
            function_signatures: Vec::new(),
            call_references: Vec::new(),
            function_visits: Vec::new(),
            recovered_artifacts: Vec::new(),
            bookmarks: Vec::new(),
        }
    }

    /// Parse one regular file from the handle the caller chose.
    pub fn from_file(file: File) -> Result<Self, String> {
        let metadata = file.metadata().map_err(|error| error.to_string())?;
        if !metadata.is_file() || metadata.len() > MAX_PROJECT_BYTES {
            return Err("Project must be a regular file no larger than 3 MiB.".into());
        }
        let mut bytes = Vec::new();
        file.take(MAX_PROJECT_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| error.to_string())?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() as u64 > MAX_PROJECT_BYTES {
            return Err("Project exceeded 3 MiB while reading.".into());
        }
        let mut project: Self = serde_json::from_slice(bytes)
            .map_err(|error| format!("Invalid project file: {error}"))?;
        project.validate()?;
        Ok(project)
    }

    pub fn validate(&mut self) -> Result<(), String> {
        if self.format != FORMAT || self.schema_version != SCHEMA_VERSION {
            return Err("Unsupported Aletheia project format or version.".into());
        }
        if self.sample_sha256.len() != 64
            || !self
                .sample_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err("Invalid project sample SHA-256.".into());
        }
        validate_saved_path(&self.sample_path)?;
        validate_recovered_artifacts(&self.recovered_artifacts)?;
        if self.bookmarks.len() > MAX_BOOKMARKS {
            return Err(format!(
                "A project supports up to {MAX_BOOKMARKS} bookmarks."
            ));
        }
        let mut bookmark_locations = std::collections::BTreeSet::new();
        for bookmark in &mut self.bookmarks {
            match bookmark {
                Bookmark::Code {
                    entry_rva,
                    instruction_rva,
                } if *instruction_rva == Some(*entry_rva) => *instruction_rva = None,
                _ => {}
            }
            if !bookmark_locations.insert(*bookmark) {
                return Err("A project contains duplicate bookmark locations.".into());
            }
        }
        if self.function_names.len() > MAX_FUNCTION_NAMES {
            return Err(format!(
                "A project supports up to {MAX_FUNCTION_NAMES} named functions."
            ));
        }
        for annotation in &self.function_names {
            if !is_identifier(&annotation.name, 128) {
                return Err(format!(
                    "Invalid function name at RVA {:#x}. Use a C-style identifier up to 128 characters.",
                    annotation.rva
                ));
            }
        }
        self.function_names
            .sort_unstable_by_key(|annotation| annotation.rva);
        if self
            .function_names
            .windows(2)
            .any(|pair| pair[0].rva == pair[1].rva)
        {
            return Err("A project contains duplicate function RVAs.".into());
        }
        if self.function_comments.len() > MAX_FUNCTION_COMMENTS {
            return Err(format!(
                "A project supports up to {MAX_FUNCTION_COMMENTS} function comments."
            ));
        }
        for comment in &self.function_comments {
            if !valid_comment(&comment.text) {
                return Err(format!(
                    "Invalid comment at RVA {:#x}. Comments must contain text and fit in {MAX_COMMENT_BYTES} UTF-8 bytes.",
                    comment.rva
                ));
            }
        }
        self.function_comments
            .sort_unstable_by_key(|comment| comment.rva);
        if self
            .function_comments
            .windows(2)
            .any(|pair| pair[0].rva == pair[1].rva)
        {
            return Err("A project contains duplicate function comment RVAs.".into());
        }
        if self.function_signatures.len() > MAX_FUNCTION_SIGNATURES {
            return Err(format!(
                "A project supports up to {MAX_FUNCTION_SIGNATURES} function signatures."
            ));
        }
        for signature in &self.function_signatures {
            if !valid_signature(&signature.return_type, &signature.parameters) {
                return Err(format!(
                    "Invalid user signature at RVA {:#x}. Use supported scalar or pointer types and distinct parameter names.",
                    signature.rva
                ));
            }
        }
        self.function_signatures
            .sort_unstable_by_key(|signature| signature.rva);
        if self
            .function_signatures
            .windows(2)
            .any(|pair| pair[0].rva == pair[1].rva)
        {
            return Err("A project contains duplicate function signature RVAs.".into());
        }
        if self.call_references.len() > MAX_CALL_REFERENCES {
            return Err(format!(
                "A project supports up to {MAX_CALL_REFERENCES} call references."
            ));
        }
        self.call_references
            .sort_unstable_by_key(|reference| reference.site_rva);
        if self
            .call_references
            .windows(2)
            .any(|pair| pair[0].site_rva == pair[1].site_rva)
        {
            return Err("A project contains duplicate call-site RVAs.".into());
        }
        if self.function_visits.len() > MAX_FUNCTION_VISITS {
            return Err(format!(
                "A project supports up to {MAX_FUNCTION_VISITS} recorded function visits."
            ));
        }
        self.function_visits.sort_unstable_by_key(|visit| visit.rva);
        if self
            .function_visits
            .windows(2)
            .any(|pair| pair[0].rva == pair[1].rva)
        {
            return Err("A project contains duplicate function visit RVAs.".into());
        }
        Ok(())
    }

    /// Match the saved sample identity and validate saved locations against it.
    /// The snapshot is supplied explicitly and can come from a different path.
    pub fn bind(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), String> {
        let hash = snapshot.sha256(cancel).map_err(|error| error.to_string())?;
        if self.sample_sha256 != hash {
            return Err("The selected sample SHA-256 does not match the project.".into());
        }
        self.sample_checks().validate(snapshot, cancel)
    }

    /// Address checks for callers that verify byte identity before dispatch.
    pub fn sample_checks(&self) -> SampleChecks {
        SampleChecks {
            annotations: self
                .function_names
                .iter()
                .map(|name| name.rva)
                .chain(self.function_comments.iter().map(|comment| comment.rva))
                .chain(
                    self.function_signatures
                        .iter()
                        .map(|signature| signature.rva),
                )
                .collect(),
            calls: self.call_references.clone(),
            visits: self.function_visits.iter().map(|visit| visit.rva).collect(),
            bookmarks: self.bookmarks.clone(),
        }
    }
}

fn validate_saved_path(path: &str) -> Result<(), String> {
    const MAX_PATH_BYTES: usize = 32 * 1024;
    let windows_drive = matches!(
        path.as_bytes(),
        [b'A'..=b'Z' | b'a'..=b'z', b':', b'/' | b'\\', ..]
    );
    if !(path.starts_with('/') || path.starts_with(r"\\") || windows_drive)
        || path.len() > MAX_PATH_BYTES
        || path.chars().any(char::is_control)
    {
        return Err("Project paths must be absolute and contain no control characters.".into());
    }
    Ok(())
}

pub fn validate_recovered_artifacts(artifacts: &[RecoveredArtifact]) -> Result<(), String> {
    if artifacts.len() > MAX_RECOVERED_ARTIFACTS {
        return Err(format!(
            "A project supports up to {MAX_RECOVERED_ARTIFACTS} recovered artifacts."
        ));
    }
    let mut hashes = std::collections::BTreeSet::new();
    let mut paths = std::collections::BTreeSet::new();
    for artifact in artifacts {
        validate_saved_path(&artifact.path)?;
        if artifact.sha256.len() != 64
            || !artifact
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err("Invalid recovered artifact SHA-256.".into());
        }
        if !hashes.insert(&artifact.sha256) {
            return Err("A project contains duplicate recovered artifact identities.".into());
        }
        if !paths.insert(&artifact.path) {
            return Err("A project contains duplicate recovered artifact paths.".into());
        }
    }
    Ok(())
}

/// Bounded address checks after a caller has verified the sample identity.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SampleChecks {
    annotations: Vec<u32>,
    calls: Vec<CallReference>,
    visits: Vec<u32>,
    bookmarks: Vec<Bookmark>,
}

impl SampleChecks {
    pub fn annotation_addresses(annotations: Vec<u32>) -> Self {
        Self {
            annotations,
            calls: Vec::new(),
            visits: Vec::new(),
            bookmarks: Vec::new(),
        }
    }

    pub fn validate(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), String> {
        if self.annotations.len()
            > MAX_FUNCTION_NAMES + MAX_FUNCTION_COMMENTS + MAX_FUNCTION_SIGNATURES
            || self.calls.len() > MAX_CALL_REFERENCES
            || self.visits.len() > MAX_FUNCTION_VISITS
            || self.bookmarks.len() > MAX_BOOKMARKS
        {
            return Err("Project sample checks exceeded their item limits.".into());
        }
        let pe = &snapshot.pe;
        if !pe.ok || !matches!(pe.machine, 0x8664 | 0x014c) {
            return Err("Projects require an analyzable x86 or x64 PE sample.".into());
        }
        for &rva in &self.annotations {
            cancel.check().map_err(|error| error.to_string())?;
            if rva == 0 || !snapshot.has_file_backed_code_at(rva) {
                return Err(format!(
                    "Project annotation RVA {rva:#x} is outside file-backed executable code."
                ));
            }
        }
        for reference in &self.calls {
            cancel.check().map_err(|error| error.to_string())?;
            if !snapshot.has_file_backed_code_at(reference.context_rva)
                || snapshot.direct_near_call_target_rva(reference.site_rva)
                    != Some(reference.target_rva)
            {
                return Err(format!(
                    "Project call reference at RVA {:#x} does not match the sample code.",
                    reference.site_rva
                ));
            }
        }
        for &rva in &self.visits {
            cancel.check().map_err(|error| error.to_string())?;
            if rva == 0 || !snapshot.has_file_backed_code_at(rva) {
                return Err(format!(
                    "Project function visit at RVA {rva:#x} is outside file-backed executable code."
                ));
            }
        }
        for bookmark in &self.bookmarks {
            cancel.check().map_err(|error| error.to_string())?;
            match *bookmark {
                Bookmark::Code {
                    entry_rva,
                    instruction_rva,
                } => {
                    if std::iter::once(entry_rva)
                        .chain(instruction_rva)
                        .any(|rva| rva == 0 || !snapshot.has_file_backed_code_at(rva))
                    {
                        return Err(
                            "A project code bookmark is outside file-backed executable code."
                                .into(),
                        );
                    }
                }
                Bookmark::Hex { file_offset } if file_offset as usize >= snapshot.byte_len() => {
                    return Err("A project hex bookmark is outside the pinned sample.".into());
                }
                Bookmark::Hex { .. } => {}
            }
        }
        Ok(())
    }
}
