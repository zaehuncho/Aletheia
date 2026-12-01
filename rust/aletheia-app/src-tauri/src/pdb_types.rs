use aletheia_core::{
    debug_types,
    ir::frame::{FieldAccess, IndexedAccess},
    pe::codeview::Rsds,
};
use serde::{Deserialize, Serialize};

const MAX_DISPLAY_FIELDS: usize = 4096;

#[derive(Debug, Serialize, Deserialize)]
pub struct TypeReport {
    pub identity: Rsds,
    pub procedure_name: String,
    pub procedure_rva: u32,
    pub procedure_size: u32,
    pub procedure_type: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub procedure_id: Option<u32>,
    pub arguments: Vec<Argument>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enumerations: Vec<debug_types::Enumeration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub omitted_enumerations: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_lines: Option<debug_types::SourceLines>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Argument {
    position: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    abi_position: Option<usize>,
    by_pointer: bool,
    declared_type_index: u32,
    #[serde(flatten)]
    layout: DisplayLayout,
}

#[derive(Debug, Serialize, Deserialize)]
struct DisplayLayout {
    type_index: u32,
    name: String,
    kind: String,
    byte_size: String,
    complete: bool,
    omitted_fields: usize,
    fields: Vec<Field>,
    #[serde(skip_serializing_if = "Option::is_none")]
    omitted_base_classes: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    base_classes: Vec<BaseClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    bitfield_storage: Vec<BitfieldStorage>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BaseClass {
    name: String,
    type_index: u32,
    offset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    object_byte_size: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Field {
    name: String,
    offset: String,
    type_index: u32,
    byte_size: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    array: Option<Array>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bitfield: Option<debug_types::BitfieldLayout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    enum_type_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    embedded: Option<Box<DisplayLayout>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    embedded_stop: Option<debug_types::EmbeddedStop>,
    observed_accesses: Vec<FieldAccess>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Array {
    element_type_index: u32,
    element_byte_size: String,
    count: String,
    indexed_accesses: Vec<IndexedAccess>,
}

#[derive(Debug, Serialize, Deserialize)]
struct BitfieldStorage {
    offset: String,
    byte_size: String,
    accesses: Vec<FieldAccess>,
}

impl DisplayLayout {
    fn from_core(layout: debug_types::Layout, remaining: &mut usize) -> Self {
        let take = layout.fields.len().min(*remaining);
        let omitted_fields = layout.fields.len() - take;
        *remaining -= take;
        let take_bases = layout.base_classes.len().min(*remaining);
        let omitted_bases = layout.base_classes.len() - take_bases;
        *remaining -= take_bases;
        Self {
            type_index: layout.type_index,
            name: layout.name,
            kind: layout.kind.into(),
            byte_size: layout.byte_size.to_string(),
            complete: layout.complete,
            omitted_fields,
            omitted_base_classes: (omitted_bases > 0).then_some(omitted_bases),
            base_classes: layout
                .base_classes
                .into_iter()
                .take(take_bases)
                .map(|base| BaseClass {
                    name: base.name,
                    type_index: base.type_index,
                    offset: format!("{:#x}", base.offset),
                    object_byte_size: base.object_byte_size.map(|size| size.to_string()),
                })
                .collect(),
            bitfield_storage: layout
                .bitfield_storage
                .into_iter()
                .map(|unit| BitfieldStorage {
                    offset: format!("{:#x}", unit.offset),
                    byte_size: unit.byte_size.to_string(),
                    accesses: unit.accesses,
                })
                .collect(),
            fields: layout
                .fields
                .into_iter()
                .take(take)
                .map(|field| Field {
                    name: field.name,
                    offset: format!("{:#x}", field.offset),
                    type_index: field.type_index,
                    byte_size: field.byte_size.map(|size| size.to_string()),
                    array: field.array.map(|array| Array {
                        element_type_index: array.element_type_index,
                        element_byte_size: array.element_byte_size.to_string(),
                        count: array.count.to_string(),
                        indexed_accesses: array.indexed_accesses,
                    }),
                    bitfield: field.bitfield,
                    enum_type_index: field.enum_type_index,
                    embedded: field
                        .embedded
                        .map(|nested| Box::new(Self::from_core(*nested, remaining))),
                    embedded_stop: field.embedded_stop,
                    observed_accesses: field.observed_accesses,
                })
                .collect(),
        }
    }
}

impl TypeReport {
    pub(crate) fn from_core(report: debug_types::Report, warnings: Vec<String>) -> Self {
        let mut remaining = MAX_DISPLAY_FIELDS;
        let arguments = report
            .arguments
            .into_iter()
            .map(|argument| Argument {
                position: argument.position,
                abi_position: argument.abi_position,
                by_pointer: argument.by_pointer,
                declared_type_index: argument.declared_type_index,
                layout: DisplayLayout::from_core(argument.layout, &mut remaining),
            })
            .collect();
        Self {
            identity: report.identity,
            procedure_name: report.procedure.name,
            procedure_rva: report.procedure.rva,
            procedure_size: report.procedure.byte_size,
            procedure_type: report.procedure.type_index,
            procedure_id: report.procedure.id_index,
            arguments,
            enumerations: report.enumerations,
            omitted_enumerations: report.omitted_enumerations,
            source_lines: report.source_lines,
            warnings,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Report {
    pub pdb_sha256: String,
    pub types: TypeReport,
}
