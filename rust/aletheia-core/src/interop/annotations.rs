//! Backend-neutral annotation exchange with per-item provenance.

use super::{
    Error, backend::Coverage, check_digest, check_identity, check_machine, from_json, label, text,
    to_json,
};
use crate::{
    analysis::AnalysisSnapshot,
    cancellation::Cancellation,
    project::{self, Bookmark, FunctionComment, FunctionName, FunctionSignature, SampleChecks},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const FORMAT: &str = "aletheia-annotations";
pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROWS: usize = 4_096;
const MAX_BOOKMARKS: usize = 128;
const ADDRESS_COMMENT_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub tool: String,
    pub tool_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub tool: String,
    pub tool_version: String,
    pub origin: Origin,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    User,
    Analysis,
    Import,
    Assistant,
}

/// Keep the annotation payload's shape independent of its producer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sourced<T> {
    pub value: T,
    pub source: Source,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Label {
    pub rva: u32,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CommentSlot {
    Eol,
    Pre,
    Plate,
    Repeatable,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AddressComment {
    pub rva: u32,
    pub slot: CommentSlot,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    format: String,
    schema_version: u32,
    pub producer: Producer,
    pub sample_sha256: String,
    pub pe_machine: u16,
    /// Base in the producing tool, serialized as hexadecimal for JS callers.
    #[serde(with = "hex_address")]
    pub image_base: u64,
    pub coverage: Coverage,
    #[serde(default)]
    pub function_names: Vec<Sourced<FunctionName>>,
    #[serde(default)]
    pub function_comments: Vec<Sourced<FunctionComment>>,
    #[serde(default)]
    pub address_comments: Vec<Sourced<AddressComment>>,
    #[serde(default)]
    pub labels: Vec<Sourced<Label>>,
    #[serde(default)]
    pub signatures: Vec<Sourced<FunctionSignature>>,
    #[serde(default)]
    pub bookmarks: Vec<Sourced<Bookmark>>,
    #[serde(default)]
    pub types: Vec<serde_json::Value>,
}

impl Report {
    pub fn new(
        producer: Producer,
        sample_sha256: String,
        pe_machine: u16,
        image_base: u64,
    ) -> Self {
        Self {
            format: FORMAT.into(),
            schema_version: SCHEMA_VERSION,
            producer,
            sample_sha256,
            pe_machine,
            image_base,
            coverage: Coverage::default(),
            function_names: Vec::new(),
            function_comments: Vec::new(),
            address_comments: Vec::new(),
            labels: Vec::new(),
            signatures: Vec::new(),
            bookmarks: Vec::new(),
            types: Vec::new(),
        }
    }

    pub fn decode(bytes: &[u8], sha256: &str, machine: u16) -> Result<Self, Error> {
        let report: Self = from_json(bytes, "Neutral annotation report", MAX_BYTES)?;
        report.validate()?;
        check_identity(
            (&report.sample_sha256, report.pe_machine),
            (sha256, machine),
        )?;
        Ok(report)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        to_json(self, "Neutral annotation report", MAX_BYTES)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.format != FORMAT || self.schema_version != SCHEMA_VERSION {
            return Err(Error::Schema("neutral annotation"));
        }
        check_digest(&self.sample_sha256)?;
        check_machine(self.pe_machine)?;
        if self.pe_machine == 0x014c && self.image_base > u64::from(u32::MAX) {
            return Err(Error::Invalid("x86 image base"));
        }
        if !self.types.is_empty() {
            return Err(Error::ReservedTypes);
        }
        let rows = self.function_names.len()
            + self.function_comments.len()
            + self.address_comments.len()
            + self.labels.len()
            + self.signatures.len()
            + self.bookmarks.len();
        if rows > MAX_ROWS || self.bookmarks.len() > MAX_BOOKMARKS {
            return Err(Error::Invalid("neutral annotation row count"));
        }
        if !label(&self.producer.tool, 64)
            || !label(&self.producer.tool_version, 64)
            || !self.coverage.valid_for(self.function_rvas().len())
        {
            return Err(Error::Invalid("neutral annotation producer or coverage"));
        }
        valid_rows(
            &self.function_names,
            "function name rows",
            |row| row.rva,
            |row| row.rva != 0 && project::is_identifier(&row.name, 128),
        )?;
        valid_rows(
            &self.function_comments,
            "function comment rows",
            |row| row.rva,
            |row| row.rva != 0 && project::valid_comment(&row.text),
        )?;
        valid_rows(
            &self.address_comments,
            "address comment rows",
            |row| (row.rva, row.slot),
            |row| row.rva != 0 && text(&row.text, ADDRESS_COMMENT_BYTES, &['\r', '\n', '\t']),
        )?;
        valid_rows(
            &self.labels,
            "label rows",
            |row| row.rva,
            |row| row.rva != 0 && project::is_identifier(&row.name, 128),
        )?;
        valid_rows(
            &self.signatures,
            "signature rows",
            |row| row.rva,
            |row| row.rva != 0 && project::valid_signature(&row.return_type, &row.parameters),
        )?;
        valid_rows(
            &self.bookmarks,
            "bookmark rows",
            |row| match *row {
                Bookmark::Code {
                    entry_rva,
                    instruction_rva: Some(instruction_rva),
                } if instruction_rva == entry_rva => Bookmark::Code {
                    entry_rva,
                    instruction_rva: None,
                },
                bookmark => bookmark,
            },
            |row| match row {
                Bookmark::Code {
                    entry_rva,
                    instruction_rva,
                } => *entry_rva != 0 && *instruction_rva != Some(0),
                Bookmark::Hex { .. } => true,
            },
        )
    }

    fn function_rvas(&self) -> BTreeSet<u32> {
        self.function_names
            .iter()
            .map(|row| row.value.rva)
            .chain(self.function_comments.iter().map(|row| row.value.rva))
            .chain(self.signatures.iter().map(|row| row.value.rva))
            .collect()
    }

    /// Check RVAs and hex offsets against the original sample's bytes.
    /// The producer's image base is provenance, so a rebased report is valid.
    pub fn validate_sample(
        &self,
        snapshot: &AnalysisSnapshot,
        cancel: Cancellation<'_>,
    ) -> Result<(), String> {
        self.validate().map_err(|error| error.to_string())?;
        let sha256 = snapshot.sha256(cancel).map_err(|error| error.to_string())?;
        check_identity(
            (&self.sample_sha256, self.pe_machine),
            (sha256, snapshot.pe.machine),
        )
        .map_err(|error| error.to_string())?;
        let mut addresses = self.function_rvas();
        addresses.extend(self.address_comments.iter().map(|row| row.value.rva));
        addresses.extend(self.labels.iter().map(|row| row.value.rva));
        SampleChecks::annotation_addresses(addresses.into_iter().collect())
            .validate(snapshot, cancel)?;

        // The project API owns validation for both code and file bookmarks.
        let mut bookmarks = project::Project::new(String::new(), self.sample_sha256.clone());
        bookmarks.bookmarks = self.bookmarks.iter().map(|row| row.value).collect();
        bookmarks.sample_checks().validate(snapshot, cancel)
    }
}

fn valid_rows<T, Key: Ord>(
    rows: &[Sourced<T>],
    kind: &'static str,
    key: impl Fn(&T) -> Key,
    valid: impl Fn(&T) -> bool,
) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    for row in rows {
        if !label(&row.source.tool, 64)
            || !label(&row.source.tool_version, 64)
            || !valid(&row.value)
            || !seen.insert(key(&row.value))
        {
            return Err(Error::Invalid(kind));
        }
    }
    Ok(())
}

mod hex_address {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub(super) fn serialize<S: Serializer>(
        address: &u64,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("{address:#x}"))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = String::deserialize(deserializer)?;
        let digits = value
            .strip_prefix("0x")
            .filter(|digits| {
                !digits.is_empty()
                    && digits.len() <= 16
                    && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .ok_or_else(|| D::Error::custom("expected a 0x-prefixed hexadecimal image base"))?;
        u64::from_str_radix(digits, 16).map_err(D::Error::custom)
    }
}
