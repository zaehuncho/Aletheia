//! Export the legacy manifest consumed by the IDAPython import script.

use super::{Error, Export, to_json, validate_export};
use crate::project::Project;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;

pub const EXTENSION: &str = "json";
pub const MAX_BYTES: usize = 2 * 1024 * 1024;

#[derive(Default, Serialize)]
struct Function<'a> {
    rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
}

pub fn encode(project: &Project) -> Result<Export, Error> {
    validate_export(project)?;
    let mut functions: BTreeMap<u32, Function<'_>> = BTreeMap::new();
    for row in &project.function_names {
        functions.entry(row.rva).or_default().name = Some(&row.name);
    }
    for row in &project.function_comments {
        functions.entry(row.rva).or_default().comment = Some(&row.text);
    }
    let functions: Vec<_> = functions
        .into_iter()
        .map(|(rva, mut row)| {
            row.rva = rva;
            row
        })
        .collect();
    let document = json!({
        "format": "aletheia-ida-annotations",
        "schema_version": 1,
        "sample_sha256": project.sample_sha256,
        "functions": functions,
    });
    Ok(Export {
        bytes: to_json(&document, "IDA annotation manifest", MAX_BYTES)?,
        names: project.function_names.len(),
        comments: project.function_comments.len(),
        omitted_comments: 0,
    })
}
