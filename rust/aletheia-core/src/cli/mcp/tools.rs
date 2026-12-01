use super::jsonrpc::{Error, Request, bounded_json_text};
use crate::{
    analysis::{AnalysisSnapshot, MAX_INSTRUCTION_COUNT},
    cancellation::Cancellation,
    project::Project,
};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

const DEFAULT_COUNT: u64 = 128;
const SESSION_INSTRUCTIONS: u64 = 2_000_000;
const DEFAULT_PAGE: u64 = 50;
const MAX_PAGE: u64 = 200;

const SAMPLE_INFO: &str = "sample_info";
const LIST_FUNCTIONS: &str = "list_functions";
const GET_DISASSEMBLY: &str = "get_disassembly";
const GET_PSEUDOCODE: &str = "get_pseudocode";
const GET_ANNOTATIONS: &str = "get_annotations";

pub(super) fn definitions() -> [Value; 5] {
    let rva = json!({"type": "integer", "minimum": 0, "maximum": u32::MAX, "description": "Function RVA. Zero selects the recorded entry for a code view."});
    let count = json!({"type": "integer", "minimum": 0, "default": DEFAULT_COUNT, "description": "Instruction count. Clamped to 1 through 10000."});
    let offset = json!({"type": "integer", "minimum": 0, "default": 0});
    let limit = json!({"type": "integer", "minimum": 0, "default": DEFAULT_PAGE, "description": "Page size. Clamped to 1 through 200."});
    let code = json!({"rva": rva, "count": count});
    [
        definition(
            GET_ANNOTATIONS,
            "Read project names, comments and signatures. An RVA filters the annotation rows.",
            json!({"rva": rva, "offset": offset, "limit": limit}),
        ),
        definition(
            GET_DISASSEMBLY,
            "Read bounded disassembly and traversal diagnostics for one function.",
            code.clone(),
        ),
        definition(
            GET_PSEUDOCODE,
            "Read bounded pseudocode and instruction source links for one function.",
            code,
        ),
        definition(
            LIST_FUNCTIONS,
            "List a page of file-backed PE function candidates.",
            json!({"offset": offset, "limit": limit}),
        ),
        definition(
            SAMPLE_INFO,
            "Read the identity and format of the sample selected at launch.",
            json!({}),
        ),
    ]
}

fn definition(name: &str, description: &str, properties: Value) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": {"type": "object", "properties": properties, "additionalProperties": false},
        "annotations": {"readOnlyHint": true, "openWorldHint": false},
    })
}

pub(super) struct Inspection<'a> {
    snapshot: &'a AnalysisSnapshot,
    basename: &'a str,
    project: Option<&'a Project>,
    remaining: u64,
}

impl<'a> Inspection<'a> {
    pub(super) fn new(
        snapshot: &'a AnalysisSnapshot,
        basename: &'a str,
        project: Option<&'a Project>,
    ) -> Self {
        Self {
            snapshot,
            basename,
            project,
            remaining: SESSION_INSTRUCTIONS,
        }
    }

    pub(super) fn call(&mut self, request: &Request<'_>) -> Result<Value, Error> {
        let name = request
            .param("name")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::invalid_params("Expected a tool name."))?;
        let expected: &[&str] = match name {
            SAMPLE_INFO => &[],
            LIST_FUNCTIONS => &["offset", "limit"],
            GET_DISASSEMBLY | GET_PSEUDOCODE => &["rva", "count"],
            GET_ANNOTATIONS => &["rva", "offset", "limit"],
            _ => return Err(Error::invalid_params("Unknown inspection tool.")),
        };
        let args = Arguments::parse(request.param("arguments"), expected)?;
        match name {
            SAMPLE_INFO => self.sample_info(),
            LIST_FUNCTIONS => self.list_functions(args.page()?),
            GET_ANNOTATIONS => self.annotations(args.rva()?, args.page()?),
            _ => self.code(name == GET_PSEUDOCODE, args),
        }
    }

    fn sample_info(&self) -> Result<Value, Error> {
        let hash = self
            .snapshot
            .sha256(Cancellation::NEVER)
            .map_err(|_| Error::new(-32603, "Sample hashing failed."))?;
        let pe = &self.snapshot.pe;
        tool_result(
            json!({
                "basename": untrusted(self.basename, json!({"kind": "launch_basename"}), 1024),
                "sha256": hash,
                "byte_len": self.snapshot.byte_len(),
                "format": self.snapshot.format(),
                "pe": pe.ok.then(|| json!({"machine": pe.machine, "entry_rva": pe.entry_rva, "image_base": pe.image_base})),
                "project_loaded": self.project.is_some(),
            }),
            false,
        )
    }

    fn list_functions(&self, page: Page) -> Result<Value, Error> {
        let catalog = &self.snapshot.function_catalog;
        let total = catalog.candidates.len();
        let functions = catalog
            .candidates
            .iter()
            .skip(page.offset)
            .take(page.limit)
            .map(|entry| json!({"rva": entry.rva, "sources": entry.sources}))
            .collect::<Vec<_>>();
        tool_result(
            json!({
                "functions": functions,
                "total": total,
                "next_offset": page.next(total),
                "warnings": warnings(&catalog.warnings, json!({"kind": "function_catalog"})),
            }),
            false,
        )
    }

    fn annotations(&self, rva: Option<u32>, page: Page) -> Result<Value, Error> {
        let Some(project) = self.project else {
            return tool_result(
                json!({"project_loaded": false, "annotations": [], "total": 0, "next_offset": null}),
                false,
            );
        };
        let addresses: BTreeSet<_> = project
            .function_names
            .iter()
            .map(|row| row.rva)
            .chain(project.function_comments.iter().map(|row| row.rva))
            .chain(project.function_signatures.iter().map(|row| row.rva))
            .filter(|&at| rva.is_none_or(|rva| at == rva))
            .collect();
        let rows: Vec<_> = addresses
            .iter()
            .skip(page.offset)
            .take(page.limit)
            .map(|&rva| {
                let origin = || json!({"kind": "project_annotation", "rva": rva});
                let name = project
                    .function_names
                    .binary_search_by_key(&rva, |row| row.rva)
                    .ok()
                    .map(|index| untrusted(&project.function_names[index].name, origin(), 512));
                let comment = project
                    .function_comments
                    .binary_search_by_key(&rva, |row| row.rva)
                    .ok()
                    .map(|index| untrusted(&project.function_comments[index].text, origin(), 4096));
                let signature = project
                    .function_signatures
                    .binary_search_by_key(&rva, |row| row.rva)
                    .ok()
                    .map(|index| {
                        let row = &project.function_signatures[index];
                        json!({
                            "return_type": untrusted(&row.return_type, origin(), 512),
                            "parameters": row.parameters.iter().map(|param| json!({
                                "name": untrusted(&param.name, origin(), 512),
                                "type": untrusted(&param.ty, origin(), 512),
                            })).collect::<Vec<_>>(),
                        })
                    });
                json!({"rva": rva, "name": name, "comment": comment, "signature": signature})
            })
            .collect();
        tool_result(
            json!({
                "project_loaded": true,
                "annotations": rows,
                "total": addresses.len(),
                "next_offset": page.next(addresses.len()),
            }),
            false,
        )
    }

    fn code(&mut self, pseudocode: bool, args: Arguments<'_>) -> Result<Value, Error> {
        let rva = args.rva()?.unwrap_or(0);
        let count = args
            .unsigned("count")?
            .unwrap_or(DEFAULT_COUNT)
            .clamp(1, u64::from(MAX_INSTRUCTION_COUNT));
        let Some(remaining) = self.remaining.checked_sub(count) else {
            return tool_result(
                json!({
                    "code": "budget_exhausted",
                    "remaining_instructions": self.remaining,
                    "requested_instructions": count,
                }),
                true,
            );
        };
        self.remaining = remaining;
        let address = u64::from(rva);
        let count = count as u32;
        if pseudocode {
            let view = match self.snapshot.decompile(address, count) {
                Ok(view) => view,
                Err(error) => return analysis_failed(&error.to_string(), remaining),
            };
            let rva = if rva == 0 {
                self.snapshot.pe.entry_rva
            } else {
                rva
            };
            let origin = json!({"kind": "pseudocode", "rva": rva});
            let source = untrusted(&view.source, origin.clone(), 32 * 1024);
            let complete_lines = if source.truncated {
                view.source.as_bytes()[..source.retained_bytes]
                    .iter()
                    .filter(|&&byte| byte == b'\n')
                    .count()
            } else {
                usize::MAX
            };
            let locations: Vec<_> = view
                .source_locations
                .iter()
                .filter(|row| row.line <= complete_lines)
                .collect();
            return tool_result(
                json!({
                    "rva": rva,
                    "name": untrusted(&view.name, origin.clone(), 512),
                    "source": source,
                    "source_locations": locations,
                    "warnings": warnings(&view.warnings, origin),
                    "control_flow": view.control_flow,
                    "remaining_instructions": remaining,
                }),
                false,
            );
        }
        let view = match self.snapshot.disassemble_function(address, count) {
            Ok(view) => view,
            Err(error) => return analysis_failed(&error.to_string(), remaining),
        };
        let instructions: Vec<_> = view
            .instructions
            .iter()
            .map(|row| {
                let origin = json!({"kind": "instruction", "va": row.address});
                json!({
                    "address": row.address,
                    "size": row.size,
                    "bytes": row.bytes,
                    "mnemonic": untrusted(&row.mnemonic, origin.clone(), 128),
                    "operands": untrusted(&row.op_str, origin, 512),
                    "target": row.target,
                })
            })
            .collect();
        tool_result(
            json!({
                "rva": view.base_rva,
                "instructions": instructions,
                "diagnostics": view.diagnostics,
                "warnings": warnings(&view.warnings, json!({"kind": "disassembly", "rva": view.base_rva})),
                "remaining_instructions": remaining,
            }),
            false,
        )
    }
}

fn analysis_failed(message: &str, remaining: u64) -> Result<Value, Error> {
    tool_result(
        json!({
            "code": "analysis_failed",
            "message": untrusted(message, json!({"kind": "analysis_diagnostic"}), 1024),
            "remaining_instructions": remaining,
        }),
        true,
    )
}

fn tool_result(data: Value, is_error: bool) -> Result<Value, Error> {
    let text = bounded_json_text(&data)?;
    Ok(json!({
        "content": [{"type": "text", "text": text}],
        "structuredContent": data,
        "isError": is_error,
    }))
}

#[derive(Serialize)]
struct UntrustedText {
    untrusted_text: String,
    truncated: bool,
    origin: Value,
    #[serde(skip)]
    retained_bytes: usize,
}

fn untrusted(input: &str, origin: Value, limit: usize) -> UntrustedText {
    let mut text = String::new();
    let mut retained_bytes = 0;
    for character in input.chars() {
        let escaped = match character {
            '\\' | '\n' | '\r' | '\t' => Some(character.escape_debug().to_string()),
            '\u{061c}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}' => Some(character.escape_unicode().to_string()),
            character if character.is_control() => Some(character.escape_unicode().to_string()),
            _ => None,
        };
        if let Some(escaped) = escaped {
            if text.len() + escaped.len() > limit {
                break;
            }
            text.push_str(&escaped);
        } else {
            if text.len() + character.len_utf8() > limit {
                break;
            }
            text.push(character);
        }
        retained_bytes += character.len_utf8();
    }
    UntrustedText {
        untrusted_text: text,
        truncated: retained_bytes != input.len(),
        origin,
        retained_bytes,
    }
}

fn warnings(rows: &[String], origin: Value) -> Vec<UntrustedText> {
    rows.iter()
        .map(|row| untrusted(row, origin.clone(), 1024))
        .collect()
}

struct Arguments<'a>(Option<&'a Map<String, Value>>);

impl<'a> Arguments<'a> {
    fn parse(value: Option<&'a Value>, allowed: &[&str]) -> Result<Self, Error> {
        let map = value
            .map(|value| {
                value
                    .as_object()
                    .ok_or_else(|| Error::invalid_params("Tool arguments must be a JSON object."))
            })
            .transpose()?;
        if map.is_some_and(|map| map.keys().any(|name| !allowed.contains(&name.as_str()))) {
            return Err(Error::invalid_params(
                "Unexpected argument for the inspection tool.",
            ));
        }
        Ok(Self(map))
    }

    fn unsigned(&self, key: &str) -> Result<Option<u64>, Error> {
        self.0
            .and_then(|map| map.get(key))
            .map(|value| {
                value.as_u64().ok_or_else(|| {
                    Error::invalid_params("Expected nonnegative integer tool arguments.")
                })
            })
            .transpose()
    }

    fn rva(&self) -> Result<Option<u32>, Error> {
        self.unsigned("rva")?
            .map(|rva| {
                u32::try_from(rva).map_err(|_| Error::invalid_params("Expected a 32-bit RVA."))
            })
            .transpose()
    }

    fn page(&self) -> Result<Page, Error> {
        Ok(Page {
            offset: usize::try_from(self.unsigned("offset")?.unwrap_or(0)).unwrap_or(usize::MAX),
            limit: self
                .unsigned("limit")?
                .unwrap_or(DEFAULT_PAGE)
                .clamp(1, MAX_PAGE) as usize,
        })
    }
}

struct Page {
    offset: usize,
    limit: usize,
}

impl Page {
    fn next(&self, total: usize) -> Option<usize> {
        let next = self.offset.saturating_add(self.limit);
        (next < total).then_some(next)
    }
}
