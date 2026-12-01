//! Validated core WebAssembly module metadata and file-backed spans.

use crate::{cancellation::Cancellation, image::FileSpan};
use std::ops::Range;
use wasmparser::{
    BinaryReaderError, ConstExpr, DataKind, ElementItems, ElementKind, Encoding, FromReader,
    FuncToValidate, FuncValidatorAllocations, FunctionBody, IndirectNameMap, MemoryType, Name,
    NameMap, NameSectionReader, Parser, Payload, ProducersSectionReader, RecGroup, RefType,
    SectionLimited, TableInit, TableType, TagType, TypeRef, ValType, ValidPayload, Validator,
    WasmModuleResources,
};

const MAX_MODULE_BYTES: usize = 128 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_FUNCTIONS: u32 = 1_000_000;
const MAX_CONTROL_DEPTH: u32 = 1024;
const MAX_OPERAND_STACK: u32 = 4096;
const MAX_LOCAL_GROUPS: u32 = 50_000;
const MAX_METADATA_RECORDS: usize = 2_000_000;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub module_bytes: usize,
    pub body_bytes: usize,
    pub functions: u32,
    pub control_depth: u32,
    pub operand_stack: u32,
    pub metadata_records: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            module_bytes: MAX_MODULE_BYTES,
            body_bytes: MAX_BODY_BYTES,
            functions: MAX_FUNCTIONS,
            control_depth: MAX_CONTROL_DEPTH,
            operand_stack: MAX_OPERAND_STACK,
            metadata_records: MAX_METADATA_RECORDS,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Limit {
    ModuleBytes,
    BodyBytes,
    Functions,
    ControlDepth,
    OperandStack,
    LocalGroups,
    MetadataRecords,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WasmError {
    Malformed { at: usize, message: String },
    Limit { at: usize, kind: Limit },
    UnsupportedEncoding { at: usize },
    Cancelled,
}

impl From<BinaryReaderError> for WasmError {
    fn from(error: BinaryReaderError) -> Self {
        Self::Malformed {
            at: error.offset(),
            message: error.message().into(),
        }
    }
}

#[derive(Debug)]
pub struct WasmModule<'a> {
    pub header: FileSpan,
    pub sections: Vec<Section<'a>>,
    pub types: Vec<Entry<RecGroup>>,
    pub imports: Vec<Import<'a>>,
    pub imported_functions: u32,
    pub functions: Vec<Function>,
    pub exports: Vec<Entry<wasmparser::Export<'a>>>,
    pub tables: Vec<Entry<Table>>,
    pub memories: Vec<Entry<MemoryType>>,
    pub globals: Vec<Entry<Global>>,
    pub tags: Vec<Entry<TagType>>,
    pub elements: Vec<Entry<ElementSegment>>,
    pub data: Vec<Entry<DataSegment>>,
    pub start: Option<Entry<u32>>,
    pub declared_data_count: Option<Entry<u32>>,
    pub names: Vec<Entry<NameEntry<'a>>>,
    pub producers: Vec<Entry<Producer<'a>>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Section<'a> {
    pub id: u8,
    pub source: FileSpan,
    pub payload: FileSpan,
    pub custom_name: Option<&'a str>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Entry<T> {
    pub source: FileSpan,
    pub value: T,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Import<'a> {
    pub offset: usize,
    pub module: &'a str,
    pub name: &'a str,
    pub ty: TypeRef,
    pub index: u32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Function {
    pub index: u32,
    pub type_index: u32,
    /// Includes the local declarations and final `end` opcode.
    pub body: FileSpan,
    pub operators: FileSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Table {
    pub ty: TableType,
    pub initializer: Option<FileSpan>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Global {
    pub ty: wasmparser::GlobalType,
    pub initializer: FileSpan,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElementMode {
    Passive,
    Declared,
    Active {
        table_index: u32,
        offset_expr: FileSpan,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ElementValues {
    Functions(Vec<Entry<u32>>),
    Expressions {
        ty: RefType,
        expressions: Vec<FileSpan>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ElementSegment {
    pub mode: ElementMode,
    pub items: ElementValues,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DataMode {
    Passive,
    Active {
        memory_index: u32,
        offset_expr: FileSpan,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DataSegment {
    pub mode: DataMode,
    pub bytes: FileSpan,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NameKind {
    Module,
    Function,
    Local,
    Label,
    Type,
    Table,
    Memory,
    Global,
    Element,
    Data,
    Field,
    Tag,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NameEntry<'a> {
    pub kind: NameKind,
    pub owner_index: Option<u32>,
    pub index: Option<u32>,
    pub name: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Producer<'a> {
    pub field: &'a str,
    pub name: &'a str,
    pub version: &'a str,
}

impl WasmModule<'_> {
    fn new() -> Self {
        Self {
            header: span(0..0),
            sections: Vec::new(),
            types: Vec::new(),
            imports: Vec::new(),
            imported_functions: 0,
            functions: Vec::new(),
            exports: Vec::new(),
            tables: Vec::new(),
            memories: Vec::new(),
            globals: Vec::new(),
            tags: Vec::new(),
            elements: Vec::new(),
            data: Vec::new(),
            start: None,
            declared_data_count: None,
            names: Vec::new(),
            producers: Vec::new(),
        }
    }
}

struct Budget<'a> {
    cancel: Cancellation<'a>,
    records: usize,
    remaining: usize,
}

impl Budget<'_> {
    fn record(&mut self, at: usize) -> Result<(), WasmError> {
        if self.records.is_multiple_of(256) {
            self.check()?;
        }
        if self.remaining == 0 {
            return Err(WasmError::Limit {
                at,
                kind: Limit::MetadataRecords,
            });
        }
        self.remaining -= 1;
        self.records += 1;
        Ok(())
    }

    fn check(&self) -> Result<(), WasmError> {
        self.cancel.check().map_err(|_| WasmError::Cancelled)
    }
}

pub fn read<'a>(
    bytes: &'a [u8],
    limits: &Limits,
    cancel: Cancellation<'_>,
) -> Result<WasmModule<'a>, WasmError> {
    let limits = Limits {
        module_bytes: limits.module_bytes.min(MAX_MODULE_BYTES),
        body_bytes: limits.body_bytes.min(MAX_BODY_BYTES),
        functions: limits.functions.min(MAX_FUNCTIONS),
        control_depth: limits.control_depth.min(MAX_CONTROL_DEPTH),
        operand_stack: limits.operand_stack.min(MAX_OPERAND_STACK),
        metadata_records: limits.metadata_records.min(MAX_METADATA_RECORDS),
    };
    if bytes.len() > limits.module_bytes {
        return Err(WasmError::Limit {
            at: 0,
            kind: Limit::ModuleBytes,
        });
    }
    let mut budget = Budget {
        cancel,
        records: 0,
        remaining: limits.metadata_records,
    };
    budget.check()?;
    let mut module = WasmModule::new();
    let mut validator = Validator::new();
    let mut function_allocs = FuncValidatorAllocations::default();
    let mut section_start = 0;
    for payload in Parser::new(0).parse_all(bytes) {
        let payload = payload?;
        match &payload {
            Payload::Version {
                encoding, range, ..
            } => {
                if *encoding != Encoding::Module {
                    return Err(WasmError::UnsupportedEncoding { at: range.start });
                }
                section_start = range.end;
                module.header = span(range.clone());
            }
            Payload::ImportSection(reader) => {
                collect_imports(&mut module, reader.clone(), limits.functions, &mut budget)?
            }
            Payload::FunctionSection(reader) => check_functions(
                module.imported_functions,
                reader.count(),
                limits.functions,
                reader.range().start,
            )?,
            Payload::CodeSectionStart { count, range, .. } => check_functions(
                module.imported_functions,
                *count,
                limits.functions,
                range.start,
            )?,
            Payload::CodeSectionEntry(body) if body.range().len() > limits.body_bytes => {
                return Err(WasmError::Limit {
                    at: body.range().start,
                    kind: Limit::BodyBytes,
                });
            }
            _ => {}
        }
        if let Some((id, range)) = payload.as_section() {
            budget.record(range.start)?;
            let custom_name = match &payload {
                Payload::CustomSection(reader) => Some(reader.name()),
                _ => None,
            };
            module.sections.push(Section {
                id,
                source: span(section_start..range.end),
                payload: span(range.clone()),
                custom_name,
            });
            section_start = range.end;
        }

        if let ValidPayload::Func(func, body) = validator.payload(&payload)? {
            let (function, reusable) =
                validate_function(func, &body, function_allocs, &limits, &budget)?;
            function_allocs = reusable;
            module.functions.push(function);
        }
        collect_payload(&mut module, payload, &mut budget)?;
    }
    Ok(module)
}

fn check_functions(imported: u32, defined: u32, limit: u32, at: usize) -> Result<(), WasmError> {
    if imported
        .checked_add(defined)
        .is_none_or(|total| total > limit)
    {
        return Err(WasmError::Limit {
            at,
            kind: Limit::Functions,
        });
    }
    Ok(())
}

fn collect_imports<'a>(
    module: &mut WasmModule<'a>,
    reader: wasmparser::ImportSectionReader<'a>,
    limit: u32,
    budget: &mut Budget<'_>,
) -> Result<(), WasmError> {
    let (mut tables, mut memories, mut globals, mut tags) = (0, 0, 0, 0);
    for item in reader.into_imports_with_offsets() {
        let (offset, import) = item?;
        budget.record(offset)?;
        let counter = match import.ty {
            TypeRef::Func(_) | TypeRef::FuncExact(_) => {
                check_functions(module.imported_functions, 1, limit, offset)?;
                &mut module.imported_functions
            }
            TypeRef::Table(_) => &mut tables,
            TypeRef::Memory(_) => &mut memories,
            TypeRef::Global(_) => &mut globals,
            TypeRef::Tag(_) => &mut tags,
        };
        let index = *counter;
        *counter += 1;
        module.imports.push(Import {
            offset,
            module: import.module,
            name: import.name,
            ty: import.ty,
            index,
        });
    }
    Ok(())
}

fn validate_function<T: WasmModuleResources>(
    func: FuncToValidate<T>,
    body: &FunctionBody<'_>,
    allocs: FuncValidatorAllocations,
    limits: &Limits,
    budget: &Budget<'_>,
) -> Result<(Function, FuncValidatorAllocations), WasmError> {
    budget.check()?;
    let index = func.index;
    let type_index = func.ty;
    let mut function = func.into_validator(allocs);
    let mut reader = body.get_binary_reader();
    let groups = reader.read_var_u32()?;
    if groups > MAX_LOCAL_GROUPS {
        return Err(WasmError::Limit {
            at: body.range().start,
            kind: Limit::LocalGroups,
        });
    }
    for entry in 0..groups {
        if entry.is_multiple_of(256) {
            budget.check()?;
        }
        let at = reader.original_position();
        let count = reader.read_var_u32()?;
        let ty = reader.read::<ValType>()?;
        function.define_locals(at, count, ty)?;
    }
    let operators_start = reader.original_position();
    let implicit_control = function.control_stack_height();
    let mut operators = 0usize;
    while !reader.eof() {
        if operators.is_multiple_of(256) {
            budget.check()?;
        }
        operators += 1;
        let at = reader.original_position();
        reader.visit_operator(&mut function.visitor(at))??;
        if function
            .control_stack_height()
            .saturating_sub(implicit_control)
            > limits.control_depth
        {
            return Err(WasmError::Limit {
                at,
                kind: Limit::ControlDepth,
            });
        }
        if function.operand_stack_height() > limits.operand_stack {
            return Err(WasmError::Limit {
                at,
                kind: Limit::OperandStack,
            });
        }
    }
    reader.finish_expression(&function.visitor(reader.original_position()))?;
    let range = body.range();
    let result = Function {
        index,
        type_index,
        body: span(range.clone()),
        operators: span(operators_start..range.end),
    };
    Ok((result, function.into_allocations()))
}

fn collect_payload<'a>(
    module: &mut WasmModule<'a>,
    payload: Payload<'a>,
    budget: &mut Budget<'_>,
) -> Result<(), WasmError> {
    match payload {
        Payload::TypeSection(reader) => module.types = entries(reader, budget)?,
        Payload::ExportSection(reader) => module.exports = entries(reader, budget)?,
        Payload::TableSection(reader) => {
            module.tables = section_rows(reader, budget, |table, source, _| {
                let initializer = match table.init {
                    TableInit::RefNull => None,
                    TableInit::Expr(expr) => Some(expr_span(&expr)),
                };
                Ok(Entry {
                    source,
                    value: Table {
                        ty: table.ty,
                        initializer,
                    },
                })
            })?;
        }
        Payload::MemorySection(reader) => module.memories = entries(reader, budget)?,
        Payload::TagSection(reader) => module.tags = entries(reader, budget)?,
        Payload::GlobalSection(reader) => {
            module.globals = section_rows(reader, budget, |global, source, _| {
                Ok(Entry {
                    source,
                    value: Global {
                        ty: global.ty,
                        initializer: expr_span(&global.init_expr),
                    },
                })
            })?;
        }
        Payload::ElementSection(reader) => {
            module.elements = section_rows(reader, budget, |element, source, budget| {
                let mode = match element.kind {
                    ElementKind::Passive => ElementMode::Passive,
                    ElementKind::Declared => ElementMode::Declared,
                    ElementKind::Active {
                        table_index,
                        offset_expr,
                    } => ElementMode::Active {
                        table_index: table_index.unwrap_or(0),
                        offset_expr: expr_span(&offset_expr),
                    },
                };
                let items = match element.items {
                    ElementItems::Functions(items) => {
                        ElementValues::Functions(entries(items, budget)?)
                    }
                    ElementItems::Expressions(ty, items) => ElementValues::Expressions {
                        ty,
                        expressions: section_rows(items, budget, |_, source, _| Ok(source))?,
                    },
                };
                Ok(Entry {
                    source,
                    value: ElementSegment { mode, items },
                })
            })?;
        }
        Payload::DataSection(reader) => {
            module.data = section_rows(reader, budget, |segment, source, _| {
                let mode = match segment.kind {
                    DataKind::Passive => DataMode::Passive,
                    DataKind::Active {
                        memory_index,
                        offset_expr,
                    } => DataMode::Active {
                        memory_index,
                        offset_expr: expr_span(&offset_expr),
                    },
                };
                let end = segment.range.end;
                Ok(Entry {
                    source,
                    value: DataSegment {
                        mode,
                        bytes: span(end - segment.data.len()..end),
                    },
                })
            })?;
        }
        Payload::StartSection { func, range } => {
            module.start = Some(Entry {
                source: span(range),
                value: func,
            })
        }
        Payload::DataCountSection { count, range } => {
            module.declared_data_count = Some(Entry {
                source: span(range),
                value: count,
            })
        }
        Payload::CustomSection(section) => match section.name() {
            "name" => collect_names(
                module,
                NameSectionReader::new(section.data_reader()),
                budget,
            )?,
            "producers" => {
                let reader = ProducersSectionReader::new(section.data_reader())?;
                for field in reader.into_iter_with_offsets() {
                    let (at, field) = field?;
                    budget.record(at)?;
                    module.producers.extend(section_rows(
                        field.values,
                        budget,
                        |value, source, _| {
                            Ok(Entry {
                                source,
                                value: Producer {
                                    field: field.name,
                                    name: value.name,
                                    version: value.version,
                                },
                            })
                        },
                    )?);
                }
            }
            _ => {}
        },
        _ => {}
    }
    Ok(())
}

fn collect_names<'a>(
    module: &mut WasmModule<'a>,
    reader: NameSectionReader<'a>,
    budget: &mut Budget<'_>,
) -> Result<(), WasmError> {
    let mut reader = reader;
    loop {
        let at = reader.original_position();
        let Some(item) = reader.next() else {
            break;
        };
        budget.record(at)?;
        let names = &mut module.names;
        match item? {
            Name::Module { name, name_range } => names.push(Entry {
                source: span(name_range),
                value: NameEntry {
                    kind: NameKind::Module,
                    owner_index: None,
                    index: None,
                    name,
                },
            }),
            Name::Function(map) => append_names(names, map, NameKind::Function, None, budget)?,
            Name::Local(map) => indirect_names(names, map, NameKind::Local, budget)?,
            Name::Label(map) => indirect_names(names, map, NameKind::Label, budget)?,
            Name::Type(map) => append_names(names, map, NameKind::Type, None, budget)?,
            Name::Table(map) => append_names(names, map, NameKind::Table, None, budget)?,
            Name::Memory(map) => append_names(names, map, NameKind::Memory, None, budget)?,
            Name::Global(map) => append_names(names, map, NameKind::Global, None, budget)?,
            Name::Element(map) => append_names(names, map, NameKind::Element, None, budget)?,
            Name::Data(map) => append_names(names, map, NameKind::Data, None, budget)?,
            Name::Field(map) => indirect_names(names, map, NameKind::Field, budget)?,
            Name::Tag(map) => append_names(names, map, NameKind::Tag, None, budget)?,
            Name::Unknown { .. } => {}
        }
    }
    Ok(())
}

fn append_names<'a>(
    names: &mut Vec<Entry<NameEntry<'a>>>,
    map: NameMap<'a>,
    kind: NameKind,
    owner_index: Option<u32>,
    budget: &mut Budget<'_>,
) -> Result<(), WasmError> {
    names.extend(section_rows(map, budget, |entry, source, _| {
        Ok(Entry {
            source,
            value: NameEntry {
                kind,
                owner_index,
                index: Some(entry.index),
                name: entry.name,
            },
        })
    })?);
    Ok(())
}

fn indirect_names<'a>(
    names: &mut Vec<Entry<NameEntry<'a>>>,
    map: IndirectNameMap<'a>,
    kind: NameKind,
    budget: &mut Budget<'_>,
) -> Result<(), WasmError> {
    for item in map.into_iter_with_offsets() {
        let (at, item) = item?;
        budget.record(at)?;
        append_names(names, item.names, kind, Some(item.index), budget)?;
    }
    Ok(())
}

fn section_rows<'a, T: FromReader<'a>, R>(
    section: SectionLimited<'a, T>,
    budget: &mut Budget<'_>,
    mut convert: impl FnMut(T, FileSpan, &mut Budget<'_>) -> Result<R, WasmError>,
) -> Result<Vec<R>, WasmError> {
    let mut iter = section.into_iter();
    let mut output = Vec::new();
    loop {
        let start = iter.original_position();
        let Some(item) = iter.next() else {
            break;
        };
        let item = item?;
        budget.record(start)?;
        output.push(convert(
            item,
            span(start..iter.original_position()),
            budget,
        )?);
    }
    Ok(output)
}

fn entries<'a, T: FromReader<'a>>(
    section: SectionLimited<'a, T>,
    budget: &mut Budget<'_>,
) -> Result<Vec<Entry<T>>, WasmError> {
    section_rows(section, budget, |value, source, _| {
        Ok(Entry { source, value })
    })
}

fn expr_span(expr: &ConstExpr<'_>) -> FileSpan {
    span(expr.get_binary_reader().range())
}

fn span(range: Range<usize>) -> FileSpan {
    FileSpan {
        offset: range.start as u64,
        length: range.len() as u64,
    }
}

#[cfg(test)]
mod tests;
