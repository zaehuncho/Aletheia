//! Enumerate declaration evidence from an identity-matched local PDB.

use super::{
    Enumeration, EnumeratorStatus, Error, Layout, MAX_SYMBOLS, open_matched,
    tpi::{self, CatalogRecord},
};
use crate::cancellation::Cancellation;
use crate::pe::{PeInfo, codeview::Rsds};
use pdb::FallibleIterator;
use serde::Serialize;
use std::collections::BTreeSet;

const MAX_ENTRIES: usize = 500_000;
const MAX_DETAILS: usize = 500_000;
const MAX_NAME_BYTES: usize = 512;
const MAX_DIAGNOSTIC_EXAMPLES: usize = 8;
const S_LDATA32: u16 = 0x110c;
const S_GDATA32: u16 = 0x110d;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CatalogBudget {
    /// Type records examined after the bounded type index has been built.
    pub type_records: usize,
    /// Global symbol records examined, including records of other kinds.
    pub symbol_records: usize,
    /// Combined layout, enum, procedure type, alias, and global data output.
    pub entries: usize,
    /// Combined fields, bases, enumerators, and procedure parameters.
    pub details: usize,
}

impl Default for CatalogBudget {
    fn default() -> Self {
        Self {
            type_records: tpi::MAX_TYPES,
            symbol_records: MAX_SYMBOLS,
            entries: 65_536,
            details: 262_144,
        }
    }
}

impl CatalogBudget {
    fn bounded(self) -> Self {
        Self {
            type_records: self.type_records.min(tpi::MAX_TYPES),
            symbol_records: self.symbol_records.min(MAX_SYMBOLS),
            entries: self.entries.min(MAX_ENTRIES),
            details: self.details.min(MAX_DETAILS),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Catalog {
    pub identity: Rsds,
    pub pdb_information_age: u32,
    pub pdb_linker_age: u32,
    pub records: Vec<Layout>,
    pub enumerations: Vec<Enumeration>,
    pub procedures: Vec<ProcedureType>,
    pub type_aliases: Vec<TypeAlias>,
    pub globals: Vec<GlobalData>,
    pub diagnostics: Vec<CatalogDiagnostic>,
    pub partial: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcedureType {
    pub type_index: u32,
    pub return_type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class_type_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_type_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub this_adjustment: Option<i32>,
    pub calling_convention: u8,
    /// CodeView function-attribute bits, including C++ hidden-result flags.
    pub attributes: u8,
    /// Declared parameters in source order, including primitive type indices.
    pub parameter_type_indices: Vec<u32>,
    pub variadic: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TypeAlias {
    pub type_index: u32,
    pub definition_type_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct GlobalData {
    pub rva: u32,
    pub name: String,
    pub type_index: u32,
    /// False for local-scope data with static storage duration.
    pub global: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CatalogStage {
    TypeRecords,
    SymbolRecords,
    Entries,
    Details,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CatalogDiagnostic {
    BudgetReached {
        stage: CatalogStage,
        limit: usize,
    },
    IncompleteTypes {
        count: usize,
        sample_indices: Vec<u32>,
    },
    SkippedDataSymbols {
        count: usize,
    },
    MissingSymbolStream,
}

#[derive(Default)]
struct Contents {
    records: Vec<Layout>,
    enumerations: Vec<Enumeration>,
    procedures: Vec<ProcedureType>,
    aliases: Vec<TypeAlias>,
    globals: BTreeSet<GlobalData>,
    diagnostics: Vec<CatalogDiagnostic>,
    details: usize,
}

impl Contents {
    fn entry_count(&self) -> usize {
        self.records.len()
            + self.enumerations.len()
            + self.procedures.len()
            + self.aliases.len()
            + self.globals.len()
    }

    fn reached(&mut self, stage: CatalogStage, limit: usize) {
        let diagnostic = CatalogDiagnostic::BudgetReached { stage, limit };
        if !self.diagnostics.contains(&diagnostic) {
            self.diagnostics.push(diagnostic);
        }
    }

    fn retain(&mut self, added_details: usize, budget: CatalogBudget) -> bool {
        if self.entry_count() >= budget.entries {
            self.reached(CatalogStage::Entries, budget.entries);
            return false;
        }
        if added_details > budget.details - self.details {
            self.reached(CatalogStage::Details, budget.details);
            return false;
        }
        self.details += added_details;
        true
    }
}

/// Read declarations from a local x64 PDB whose GUID and linker age match the PE.
pub fn read(
    pe_bytes: &[u8],
    pe: &PeInfo,
    pdb_bytes: &[u8],
    budget: CatalogBudget,
    cancel: Cancellation<'_>,
) -> Result<Catalog, Error> {
    cancel.check()?;
    if pe.machine != 0x8664 {
        return Err(Error::Architecture);
    }
    let budget = budget.bounded();
    let (mut pdb, _, matched) = open_matched(pe_bytes, pe, pdb_bytes)?;
    let mut contents = {
        let stream = pdb.raw_stream(pdb::StreamIndex(2))?.ok_or(Error::Types)?;
        read_types(stream.as_slice(), budget, cancel)?
    };
    match pdb.global_symbols() {
        Ok(symbols) => {
            let addresses = pdb.address_map()?;
            read_globals(&mut contents, pe, &symbols, &addresses, budget, cancel)?;
        }
        Err(pdb::Error::StreamNotFound(_)) => contents
            .diagnostics
            .push(CatalogDiagnostic::MissingSymbolStream),
        Err(error) => return Err(error.into()),
    }
    Ok(Catalog {
        identity: matched.identity,
        pdb_information_age: matched.information_age,
        pdb_linker_age: matched.linker_age,
        records: contents.records,
        enumerations: contents.enumerations,
        procedures: contents.procedures,
        type_aliases: contents.aliases,
        globals: contents.globals.into_iter().collect(),
        partial: !contents.diagnostics.is_empty(),
        diagnostics: contents.diagnostics,
    })
}

#[derive(Default)]
struct IncompleteTypes {
    count: usize,
    sample_indices: Vec<u32>,
}

impl IncompleteTypes {
    fn add(&mut self, index: u32) {
        self.count += 1;
        if self.sample_indices.len() < MAX_DIAGNOSTIC_EXAMPLES {
            self.sample_indices.push(index);
        }
    }
}

fn read_types(
    bytes: &[u8],
    budget: CatalogBudget,
    cancel: Cancellation<'_>,
) -> Result<Contents, Error> {
    let types = tpi::Types::read(bytes, cancel)?.ok_or(Error::Types)?;
    let mut contents = Contents::default();
    let mut incomplete = IncompleteTypes::default();
    for (examined, index) in types.indices().enumerate() {
        cancel.check()?;
        if examined == budget.type_records {
            contents.reached(CatalogStage::TypeRecords, budget.type_records);
            break;
        }
        let Some(kind) = types.catalog_record(index) else {
            continue;
        };
        let Some(definition) = types.catalog_definition(index, kind) else {
            incomplete.add(index);
            continue;
        };
        if contents.entry_count() >= budget.entries {
            contents.reached(CatalogStage::Entries, budget.entries);
            break;
        }
        if definition != index {
            contents.aliases.push(TypeAlias {
                type_index: index,
                definition_type_index: definition,
            });
            continue;
        }
        match kind {
            CatalogRecord::Layout => {
                let Some(layout) = types.layout_by_index(index, cancel)? else {
                    incomplete.add(index);
                    continue;
                };
                let (details, complete) = layout_details(&layout);
                if !contents.retain(details, budget) {
                    break;
                }
                if !complete {
                    incomplete.add(index);
                }
                contents.records.push(layout);
            }
            CatalogRecord::Enumeration => {
                let Some(enumeration) = types.enumeration(index) else {
                    incomplete.add(index);
                    continue;
                };
                if !contents.retain(enumeration.enumerators.len(), budget) {
                    break;
                }
                if enumeration.status != EnumeratorStatus::Complete {
                    incomplete.add(index);
                }
                contents.enumerations.push(enumeration);
            }
            CatalogRecord::Procedure => {
                let Some(procedure) = types.procedure_type(index) else {
                    incomplete.add(index);
                    continue;
                };
                if !contents.retain(procedure.parameter_type_indices.len(), budget) {
                    break;
                }
                contents.procedures.push(procedure);
            }
        }
    }
    if incomplete.count != 0 {
        contents
            .diagnostics
            .push(CatalogDiagnostic::IncompleteTypes {
                count: incomplete.count,
                sample_indices: incomplete.sample_indices,
            });
    }
    Ok(contents)
}

fn layout_details(layout: &Layout) -> (usize, bool) {
    let mut details = layout.direct_member_count();
    let mut complete = layout.complete;
    for field in &layout.fields {
        complete &= field.embedded_stop.is_none();
        if let Some(nested) = &field.embedded {
            let (nested_details, nested_complete) = layout_details(nested);
            details += nested_details;
            complete &= nested_complete;
        }
    }
    (details, complete)
}

fn read_globals(
    contents: &mut Contents,
    pe: &PeInfo,
    symbols: &pdb::SymbolTable<'_>,
    addresses: &pdb::AddressMap<'_>,
    budget: CatalogBudget,
    cancel: Cancellation<'_>,
) -> Result<(), Error> {
    let mut symbols = symbols.iter();
    let mut examined = 0;
    let mut skipped = 0;
    while let Some(symbol) = symbols.next()? {
        cancel.check()?;
        if examined == budget.symbol_records {
            contents.reached(CatalogStage::SymbolRecords, budget.symbol_records);
            break;
        }
        examined += 1;
        if !matches!(symbol.raw_kind(), S_LDATA32 | S_GDATA32) {
            continue;
        }
        let Ok(pdb::SymbolData::Data(data)) = symbol.parse() else {
            skipped += 1;
            continue;
        };
        let Some(rva) = data
            .offset
            .to_rva(addresses)
            .map(|address| address.0)
            .filter(|&rva| {
                rva != 0
                    && (pe.size_of_image == 0 || rva < pe.size_of_image)
                    && pe.sections.iter().any(|section| section.contains_rva(rva))
            })
        else {
            skipped += 1;
            continue;
        };
        let Some(name) = std::str::from_utf8(data.name.as_bytes())
            .ok()
            .filter(|name| {
                !name.is_empty()
                    && name.len() <= MAX_NAME_BYTES
                    && !name.chars().any(char::is_control)
            })
        else {
            skipped += 1;
            continue;
        };
        let entry = GlobalData {
            name: name.into(),
            rva,
            type_index: data.type_index.0,
            global: data.global,
        };
        if !contents.globals.contains(&entry) {
            if !contents.retain(0, budget) {
                break;
            }
            contents.globals.insert(entry);
        }
    }
    if skipped != 0 {
        contents
            .diagnostics
            .push(CatalogDiagnostic::SkippedDataSymbols { count: skipped });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: u32 = 0x1000;
    const CANCEL: Cancellation<'static> = Cancellation::NEVER;

    fn tpi(records: &[Vec<u8>]) -> Vec<u8> {
        let mut stream = vec![0; 56];
        for record in records {
            stream.extend_from_slice(&(u16::try_from(record.len()).unwrap()).to_le_bytes());
            stream.extend_from_slice(record);
        }
        let bytes = u32::try_from(stream.len() - 56).unwrap();
        for (offset, value) in [20040203, 56, FIRST, FIRST + records.len() as u32, bytes]
            .into_iter()
            .enumerate()
        {
            stream[offset * 4..offset * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }
        stream
    }

    fn layout(name: &str, unique: Option<&str>, fields: u32, count: u16, forward: bool) -> Vec<u8> {
        let mut record = 0x1505u16.to_le_bytes().to_vec();
        record.extend_from_slice(&count.to_le_bytes());
        let mut properties = if forward { 0x80u16 } else { 0 };
        if unique.is_some() {
            properties |= 0x200;
        }
        record.extend_from_slice(&properties.to_le_bytes());
        record.extend_from_slice(&fields.to_le_bytes());
        record.extend_from_slice(&[0; 8]);
        record.extend_from_slice(&4u16.to_le_bytes());
        record.extend_from_slice(name.as_bytes());
        record.push(0);
        if let Some(unique) = unique {
            record.extend_from_slice(unique.as_bytes());
            record.push(0);
        }
        record
    }

    fn enumeration(name: &str, forward: bool) -> Vec<u8> {
        let mut record = 0x1507u16.to_le_bytes().to_vec();
        record.extend_from_slice(&0u16.to_le_bytes());
        record.extend_from_slice(&(if forward { 0x80u16 } else { 0 }).to_le_bytes());
        record.extend_from_slice(&0x75u32.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(name.as_bytes());
        record.push(0);
        record
    }

    fn argument_list(indices: &[u32]) -> Vec<u8> {
        let mut record = 0x1201u16.to_le_bytes().to_vec();
        record.extend_from_slice(&(indices.len() as u32).to_le_bytes());
        for &index in indices {
            record.extend_from_slice(&index.to_le_bytes());
        }
        record
    }

    fn procedure(arguments: u32, count: u16) -> Vec<u8> {
        let mut record = 0x1008u16.to_le_bytes().to_vec();
        record.extend_from_slice(&0x75u32.to_le_bytes());
        record.extend_from_slice(&[0, 1]); // near C and C++ return attribute
        record.extend_from_slice(&count.to_le_bytes());
        record.extend_from_slice(&arguments.to_le_bytes());
        record
    }

    #[test]
    fn resolves_class_and_enum_forward_declarations_without_duplicate_layouts() {
        let bytes = tpi(&[
            layout("node", Some("scope_a::node"), 0, 0, true),
            layout("node", Some("scope_a::node"), 0, 0, false),
            layout("node", Some("scope_b::node"), 0, 0, false),
            enumeration("state", true),
            enumeration("state", false),
        ]);
        let result = read_types(&bytes, CatalogBudget::default(), CANCEL).unwrap();
        assert!(result.diagnostics.is_empty());
        assert_eq!(
            result
                .records
                .iter()
                .map(|layout| layout.type_index)
                .collect::<Vec<_>>(),
            [FIRST + 1, FIRST + 2]
        );
        assert_eq!(result.enumerations[0].type_index, FIRST + 4);
        assert_eq!(
            result.aliases,
            [
                TypeAlias {
                    type_index: FIRST,
                    definition_type_index: FIRST + 1
                },
                TypeAlias {
                    type_index: FIRST + 3,
                    definition_type_index: FIRST + 4
                },
            ]
        );
    }

    #[test]
    fn ambiguous_forward_references_keep_both_definitions_and_diagnose_the_reference() {
        let bytes = tpi(&[
            layout("node", None, 0, 0, true),
            layout("node", None, 0, 0, false),
            layout("node", None, 0, 0, false),
        ]);
        let result = read_types(&bytes, CatalogBudget::default(), CANCEL).unwrap();
        assert_eq!(result.records.len(), 2);
        assert!(result.aliases.is_empty());
        assert_eq!(
            result.diagnostics,
            [CatalogDiagnostic::IncompleteTypes {
                count: 1,
                sample_indices: vec![FIRST]
            }]
        );
    }

    #[test]
    fn cyclic_fields_and_oversized_procedures_do_not_hide_following_records() {
        let mut cycle = 0x1203u16.to_le_bytes().to_vec();
        cycle.extend_from_slice(&0x1404u16.to_le_bytes());
        cycle.extend_from_slice(&0u16.to_le_bytes());
        cycle.extend_from_slice(&(FIRST + 1).to_le_bytes());
        let bytes = tpi(&[
            layout("cyclic", None, FIRST + 1, 1, false),
            cycle,
            procedure(FIRST + 3, 65),
            argument_list(&[0x75; 65]),
            layout("retained", None, 0, 0, false),
        ]);
        let result = read_types(&bytes, CatalogBudget::default(), CANCEL).unwrap();
        assert_eq!(result.records.len(), 1);
        assert_eq!(result.records[0].name, "retained");
        assert!(result.procedures.is_empty());
        assert_eq!(
            result.diagnostics,
            [CatalogDiagnostic::IncompleteTypes {
                count: 2,
                sample_indices: vec![FIRST, FIRST + 2]
            }]
        );
    }

    #[test]
    fn procedure_types_keep_scalar_parameters_and_budget_boundaries() {
        let bytes = tpi(&[
            procedure(FIRST + 1, 4),
            argument_list(&[0x75, 0x40, 0x23, 0]),
            layout("retained", None, 0, 0, false),
        ]);
        let budget = CatalogBudget::default();
        let complete = read_types(&bytes, budget, CANCEL).unwrap();
        let item = &complete.procedures[0];
        assert_eq!(item.parameter_type_indices, [0x75, 0x40, 0x23]);
        assert_eq!(item.return_type_index, 0x75);
        assert!(item.variadic);
        assert_eq!(item.attributes, 1);
        assert!(complete.diagnostics.is_empty());
        for (limit, stage, budget) in [
            (
                2,
                CatalogStage::TypeRecords,
                CatalogBudget {
                    type_records: 2,
                    ..budget
                },
            ),
            (
                1,
                CatalogStage::Entries,
                CatalogBudget {
                    entries: 1,
                    ..budget
                },
            ),
            (
                2,
                CatalogStage::Details,
                CatalogBudget {
                    details: 2,
                    ..budget
                },
            ),
        ] {
            let partial = read_types(&bytes, budget, CANCEL).unwrap();
            assert!(partial.records.is_empty());
            assert_eq!(
                partial.diagnostics,
                [CatalogDiagnostic::BudgetReached { stage, limit }]
            );
        }
    }

    #[test]
    fn truncated_oversized_and_mutated_streams_retire_safely() {
        let bytes = tpi(&[
            layout("record", None, 0, 0, false),
            procedure(FIRST + 2, 2),
            argument_list(&[0x75, 0x40]),
        ]);
        let budget = CatalogBudget {
            entries: 2,
            details: 2,
            ..CatalogBudget::default()
        };
        for end in 0..bytes.len() {
            assert!(matches!(
                read_types(&bytes[..end], budget, CANCEL),
                Err(Error::Types)
            ));
        }
        let mut oversized = bytes.clone();
        oversized[12..16].copy_from_slice(&(FIRST + tpi::MAX_TYPES as u32 + 1).to_le_bytes());
        assert!(matches!(
            read_types(&oversized, budget, CANCEL),
            Err(Error::Types)
        ));
        assert!(matches!(
            read_types(&bytes, budget, Cancellation::new(&|| true)),
            Err(Error::Cancelled(_))
        ));
        for n in 0..1024usize {
            let mut mutated = bytes.clone();
            let pos = (n * 71 + 13) % mutated.len();
            mutated[pos] ^= ((n >> 3) as u8) | 1;
            if let Ok(result) = read_types(&mutated, budget, CANCEL) {
                assert!(result.entry_count() <= budget.entries);
                assert!(result.details <= budget.details);
            }
        }
    }
}
