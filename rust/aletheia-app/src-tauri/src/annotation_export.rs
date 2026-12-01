use crate::project::Project;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// x64dbg's CommentSet accepts UTF-8 strings shorter than MAX_COMMENT_SIZE - 1.
const X64DBG_MAX_COMMENT_BYTES: usize = 510;

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Format {
    X64dbg,
    Ida,
}

impl Format {
    pub(crate) fn extension(self, pe_machine: u16) -> &'static str {
        match self {
            Self::X64dbg if pe_machine == 0x014c => "dd32",
            Self::X64dbg => "dd64",
            Self::Ida => "json",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::X64dbg => "x64dbg Annotation Database",
            Self::Ida => "IDA Annotations",
        }
    }
}

pub(crate) struct Export {
    pub bytes: Vec<u8>,
    pub names: usize,
    pub comments: usize,
    pub omitted_comments: usize,
}

#[derive(Default, Serialize)]
struct IdaFunction<'a> {
    rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    comment: Option<&'a str>,
}

#[derive(Serialize)]
struct DebuggerAnnotation<'a> {
    module: &'a str,
    address: String,
    manual: bool,
    text: &'a str,
}

pub(crate) fn encode(project: &Project, module: &str, format: Format) -> Result<Export, String> {
    if project.function_names.is_empty() && project.function_comments.is_empty() {
        return Err("Add a function name or comment before exporting annotations.".into());
    }
    match format {
        Format::Ida => {
            let mut functions = BTreeMap::new();
            for name in &project.function_names {
                functions
                    .entry(name.rva)
                    .or_insert_with(IdaFunction::default)
                    .name = Some(&name.name);
            }
            for comment in &project.function_comments {
                functions
                    .entry(comment.rva)
                    .or_insert_with(IdaFunction::default)
                    .comment = Some(&comment.text);
            }
            let functions = functions
                .into_iter()
                .map(|(rva, mut entry)| {
                    entry.rva = rva;
                    entry
                })
                .collect::<Vec<_>>();
            let document = serde_json::json!({
                "format": "aletheia-ida-annotations", "schema_version": 1,
                "sample_sha256": project.sample_sha256, "functions": functions,
            });
            Ok(Export {
                bytes: serde_json::to_vec_pretty(&document).map_err(|error| error.to_string())?,
                names: project.function_names.len(),
                comments: project.function_comments.len(),
                omitted_comments: 0,
            })
        }
        Format::X64dbg => {
            if module.is_empty() || module.len() >= 256 || module.chars().any(char::is_control) {
                return Err("The sample name exceeds x64dbg’s module name limits.".into());
            }
            let annotation = |rva, text| DebuggerAnnotation {
                module,
                address: format!("{rva:#x}"),
                manual: true,
                text,
            };
            let labels = project
                .function_names
                .iter()
                .map(|item| annotation(item.rva, &item.name))
                .collect::<Vec<_>>();
            let comments = project
                .function_comments
                .iter()
                .filter(|item| item.text.len() <= X64DBG_MAX_COMMENT_BYTES)
                .map(|item| annotation(item.rva, &item.text))
                .collect::<Vec<_>>();
            let omitted_comments = project.function_comments.len() - comments.len();
            if labels.is_empty() && comments.is_empty() {
                return Err("No annotations fit x64dbg’s limits. Its comments can contain up to 510 UTF-8 bytes.".into());
            }
            let document = serde_json::json!({
                "labels": labels, "comments": comments,
                "aletheia": { "schema_version": 1, "sample_sha256": project.sample_sha256, "omitted_comments": omitted_comments },
            });
            Ok(Export {
                bytes: serde_json::to_vec_pretty(&document).map_err(|error| error.to_string())?,
                names: labels.len(),
                comments: comments.len(),
                omitted_comments,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn external_annotation_formats_keep_hashes_relocatable_rvas_and_destination_limits() {
        let sha256 = "a".repeat(64);
        let long = "é".repeat(256);
        let project = serde_json::from_value(json!({
            "format": "aletheia-native-project", "schema_version": 1,
            "sample_path": "base.dll", "sample_sha256": sha256,
            "function_names": [{ "rva": 0x1008, "name": "ReviewedAlpha" }],
            "function_comments": [{ "rva": 0x1008, "text": "line 1\nline 2" }, { "rva": 0x1200, "text": long }],
            "call_references": [],
        })).unwrap();
        assert_eq!(Format::X64dbg.extension(0x8664), "dd64");
        assert_eq!(Format::X64dbg.extension(0x014c), "dd32");
        let x64dbg = encode(&project, "base.dll", Format::X64dbg).unwrap();
        let database: serde_json::Value = serde_json::from_slice(&x64dbg.bytes).unwrap();
        assert_eq!(
            database["labels"][0],
            json!({
                "module": "base.dll", "address": "0x1008", "manual": true, "text": "ReviewedAlpha"
            })
        );
        assert_eq!(database["comments"][0]["text"], "line 1\nline 2");
        assert_eq!(database["aletheia"]["sample_sha256"], sha256);
        assert_eq!(
            (x64dbg.names, x64dbg.comments, x64dbg.omitted_comments),
            (1, 1, 1)
        );
        let ida = encode(&project, "base.dll", Format::Ida).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&ida.bytes).unwrap();
        assert_eq!(manifest["sample_sha256"], sha256);
        assert_eq!(
            manifest["functions"][0],
            json!({
                "rva": 0x1008, "name": "ReviewedAlpha", "comment": "line 1\nline 2"
            })
        );
        assert_eq!(manifest["functions"][1]["comment"], long);
        assert_eq!((ida.names, ida.comments, ida.omitted_comments), (1, 2, 0));
    }
}
