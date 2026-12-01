//! Read uncompressed x64dbg annotations and export native dd32/dd64 JSON.

use super::{Error, Export, check_digest, check_size, from_json, text, to_json, validate_export};
use crate::project::Project;
use serde::{Deserialize, Serialize};
use serde_json::json;

pub const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROWS: usize = 4_352;
const MAX_COMMENT_BYTES: usize = 510;

pub fn extension(machine: u16) -> Result<&'static str, Error> {
    match machine {
        0x014c => Ok("dd32"),
        0x8664 => Ok("dd64"),
        other => Err(Error::Machine(other)),
    }
}

#[derive(Serialize)]
struct ExportRow<'a> {
    module: &'a str,
    address: String,
    manual: bool,
    text: &'a str,
}

fn valid_module(module: &str) -> bool {
    !module.is_empty() && module.len() < 256 && !module.chars().any(char::is_control)
}

pub fn encode(project: &Project, module: &str) -> Result<Export, Error> {
    validate_export(project)?;
    if !valid_module(module) {
        return Err(Error::Invalid("x64dbg module name"));
    }
    let annotation = |rva, text| ExportRow {
        module,
        address: format!("{rva:#x}"),
        manual: true,
        text,
    };
    let labels: Vec<_> = project
        .function_names
        .iter()
        .map(|row| annotation(row.rva, &row.name))
        .collect();
    let comments: Vec<_> = project
        .function_comments
        .iter()
        .filter(|row| row.text.len() <= MAX_COMMENT_BYTES)
        .map(|row| annotation(row.rva, &row.text))
        .collect();
    let omitted_comments = project.function_comments.len() - comments.len();
    if labels.is_empty() && comments.is_empty() {
        return Err(Error::EmptyX64dbg);
    }
    let document = json!({
        "labels": labels, "comments": comments,
        "aletheia": {
            "schema_version": 1, "sample_sha256": project.sample_sha256,
            "omitted_comments": omitted_comments,
        },
    });
    Ok(Export {
        bytes: to_json(&document, "x64dbg annotation database", MAX_BYTES)?,
        names: labels.len(),
        comments: comments.len(),
        omitted_comments,
    })
}

/// A database may hold rows for many modules. These records carry the
/// debugger's module-relative offsets and still need a sample association.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnboundAnnotations {
    pub labels: Vec<Annotation>,
    pub comments: Vec<Annotation>,
    pub provenance: Option<Provenance>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub module: String,
    pub rva: u32,
    pub manual: bool,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    schema_version: u32,
    pub sample_sha256: String,
    pub omitted_comments: usize,
}

#[derive(Deserialize)]
struct Database {
    #[serde(default)]
    labels: Vec<Row>,
    #[serde(default)]
    comments: Vec<Row>,
    aletheia: Option<Provenance>,
}

#[derive(Deserialize)]
struct Row {
    module: String,
    address: Address,
    manual: bool,
    text: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Address {
    Hex(String),
    Number(u32),
}

impl Address {
    fn rva(self) -> Option<u32> {
        match self {
            Self::Number(value) => Some(value),
            Self::Hex(encoded) => {
                let hex = encoded
                    .strip_prefix("0x")
                    .or_else(|| encoded.strip_prefix("0X"))
                    .unwrap_or(&encoded);
                if hex.is_empty()
                    || hex.len() > 16
                    || !hex.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    return None;
                }
                u32::from_str_radix(hex, 16).ok()
            }
        }
    }
}

/// Read the label and comment tables without associating them with a sample.
/// Other x64dbg database tables are irrelevant to annotation exchange.
pub fn decode(bytes: &[u8]) -> Result<UnboundAnnotations, Error> {
    check_size(bytes, "x64dbg annotation database", MAX_BYTES)?;
    let bytes = bytes
        .strip_prefix(b"\xef\xbb\xbf")
        .unwrap_or(bytes)
        .trim_ascii_start();
    if !bytes.starts_with(b"{") {
        return Err(Error::UncompressedX64dbg);
    }
    let database: Database = from_json(bytes, "x64dbg annotation database", MAX_BYTES)?;
    if database.labels.len() + database.comments.len() > MAX_ROWS {
        return Err(Error::Invalid("x64dbg annotation row count"));
    }
    if let Some(provenance) = &database.aletheia {
        if provenance.schema_version != 1 {
            return Err(Error::Schema("x64dbg annotation provenance"));
        }
        check_digest(&provenance.sample_sha256)?;
    }
    let convert = |row: Row, limit, controls: &[char]| {
        let rva = row
            .address
            .rva()
            .ok_or(Error::Invalid("x64dbg annotation RVA"))?;
        if !valid_module(&row.module) || !text(&row.text, limit, controls) {
            return Err(Error::Annotation(rva));
        }
        Ok(Annotation {
            module: row.module,
            rva,
            manual: row.manual,
            text: row.text,
        })
    };
    Ok(UnboundAnnotations {
        labels: database
            .labels
            .into_iter()
            .map(|row| convert(row, 255, &[]))
            .collect::<Result<_, _>>()?,
        comments: database
            .comments
            .into_iter()
            .map(|row| convert(row, MAX_COMMENT_BYTES, &['\r', '\n', '\t']))
            .collect::<Result<_, _>>()?,
        provenance: database.aletheia,
    })
}
