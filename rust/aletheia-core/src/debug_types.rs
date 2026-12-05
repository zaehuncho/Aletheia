//! Read selected-function compound types from a local PDB matched to the PE.

mod catalog;
mod lines;
mod publics;
mod tpi;

pub use catalog::{
    Catalog, CatalogBudget, CatalogDiagnostic, CatalogStage, GlobalData, ProcedureType, TypeAlias,
    read as read_catalog,
};
pub use lines::{
    ChecksumAlgorithm, InlineLocation, InlineSite, SourceChecksum, SourceLine, SourceLines,
};
pub(crate) use publics::read as read_public_symbols;
pub use publics::{PublicFunction, PublicSymbol, PublicSymbols};

use crate::pe::{
    PeInfo,
    codeview::{Rsds, mapped_offset},
};
use pdb::{FallibleIterator, IdData, PDB, Source, SourceSlice, SourceView};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt, io,
};

pub const MAX_PDB_BYTES: u64 = 128 * 1024 * 1024;
const MAX_VIEW_BYTES: usize = 32 * 1024 * 1024;
const TOTAL_VIEW_BYTES: usize = 192 * 1024 * 1024;
const MAX_MODULES: usize = 4096;
const MAX_SYMBOLS: usize = 1_000_000;
const MAX_ID_RECORDS: usize = 131_072;
const MAX_PROCEDURE_IDS: usize = 128;
const S_LPROC32: u16 = 0x110f;
const S_GPROC32: u16 = 0x1110;
const S_LPROC32_ID: u16 = 0x1146;
const S_GPROC32_ID: u16 = 0x1147;
const IPI_MARKER: u32 = 0x8000_0000;
const LF_FUNC_ID: u16 = 0x1601;
const LF_MFUNC_ID: u16 = 0x1602;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub identity: Rsds,
    pub pdb_information_age: u32,
    pub pdb_linker_age: u32,
    pub procedure: Procedure,
    /// An unadjusted instance constructor declared by the matched Win64 PDB.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub constructor: Option<Constructor>,
    /// An unadjusted, non-deleting instance destructor from the matched PDB.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub destructor: bool,
    /// The register return width declared by a supported narrow integer prototype.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub narrow_integer_result: Option<crate::ir::Width>,
    #[serde(skip)]
    pub(crate) declared_signature: Option<crate::ir::types::solve::DeclaredSignature>,
    /// Compound layouts reachable from the selected procedure's explicit arguments and `this`.
    pub arguments: Vec<ParameterLayout>,
    #[serde(skip)]
    pub(crate) direct_base_layouts: BTreeMap<u32, Layout>,
    #[serde(skip)]
    pub(crate) virtual_method_abis: BTreeMap<(u32, u32), VirtualMethodAbi>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub enumerations: Vec<Enumeration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub omitted_enumerations: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_lines: Option<SourceLines>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Constructor {
    /// CodeView flags construction of a class with virtual bases.
    pub virtual_bases: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Procedure {
    pub name: String,
    pub rva: u32,
    pub byte_size: u32,
    pub type_index: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParameterLayout {
    /// One-based declared parameter position. Zero represents the implicit `this` pointer.
    pub position: usize,
    /// One-based Windows x64 ABI position when the declaration determines it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub abi_position: Option<usize>,
    pub by_pointer: bool,
    pub declared_type_index: u32,
    pub layout: Layout,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Layout {
    pub type_index: u32,
    pub name: String,
    pub kind: &'static str,
    pub byte_size: u64,
    pub fields: Vec<Field>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub base_classes: Vec<BaseClass>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub vtable_pointers: Vec<VtablePointer>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub nested_types: Vec<NestedType>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub introduced_virtual_methods: Vec<IntroducedVirtualMethod>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bitfield_storage: Vec<BitfieldStorage>,
    /// False if any member data or type size could not be decoded.
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VtablePointer {
    pub type_index: u32,
    pub shape_type_index: u32,
    pub declared_slots: u16,
    /// Present only when the field record explicitly supplies a displacement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_offset: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NestedType {
    pub name: String,
    pub type_index: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IntroducedVirtualMethod {
    pub name: String,
    pub type_index: u32,
    /// Byte offset declared by the member record. Table ownership is separate.
    pub slot_offset: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CallValue {
    Integer(crate::ir::Width),
    Scalar(crate::ir::ScalarWidth),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VirtualMethodAbi {
    pub(crate) this_const: bool,
    pub(crate) this_volatile: bool,
    pub(crate) parameters: Vec<CallValue>,
    pub(crate) result: Option<CallValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BaseClass {
    pub name: String,
    pub type_index: u32,
    pub offset: u64,
    /// Size of the declared base type as a complete object.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_byte_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Field {
    pub name: String,
    pub offset: u64,
    pub type_index: u32,
    pub byte_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub array: Option<ArrayLayout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bitfield: Option<BitfieldLayout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enum_type_index: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded: Option<Box<Layout>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub embedded_stop: Option<EmbeddedStop>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observed_accesses: Vec<crate::ir::frame::FieldAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EmbeddedStop {
    DepthLimit,
    MemberLimit,
    RecursiveType,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Enumeration {
    pub type_index: u32,
    pub name: String,
    pub underlying_type_index: u32,
    pub byte_size: u8,
    pub signed: bool,
    pub declared_count: u16,
    pub status: EnumeratorStatus,
    pub enumerators: Vec<Enumerator>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnumeratorStatus {
    Complete,
    Truncated,
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Enumerator {
    pub name: String,
    /// Decimal text preserves the full value in JSON consumers.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArrayLayout {
    pub element_type_index: u32,
    pub element_byte_size: u64,
    pub count: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub indexed_accesses: Vec<crate::ir::frame::IndexedAccess>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct BitfieldLayout {
    pub storage_type_index: u32,
    pub bit_offset: u8,
    pub bit_size: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BitfieldStorage {
    pub offset: u64,
    pub byte_size: u64,
    pub accesses: Vec<crate::ir::frame::FieldAccess>,
}

impl Report {
    /// Attach decoded evidence for fields, array elements, and shared storage.
    pub fn corroborate(&mut self, frame: &crate::ir::frame::Analysis) {
        for argument in &mut self.arguments {
            argument.corroborate(frame);
        }
    }
}

impl ParameterLayout {
    pub(crate) fn corroborate(&mut self, frame: &crate::ir::frame::Analysis) {
        use crate::ir::frame::RegionEvidence;

        self.layout.clear_accesses();
        if !self.by_pointer || !self.layout.complete || self.layout.kind == "union" {
            return;
        }
        let Some(abi_position) = self.abi_position else {
            return;
        };
        let observed = frame
            .argument_layouts
            .iter()
            .find(|layout| usize::from(layout.position) == abi_position);
        if observed.is_some_and(|layout| u64::from(layout.minimum_size) > self.layout.byte_size) {
            return;
        }
        for region in observed.into_iter().flat_map(|layout| &layout.regions) {
            let RegionEvidence::Field { accesses, .. } = &region.evidence else {
                continue;
            };
            let start = u64::from(region.offset);
            let size = u64::from(region.size);
            self.layout.corroborate_fixed(start, size, accesses);
        }
        for indexed in &frame.indexed_arguments {
            if usize::from(indexed.position) != abi_position || !indexed.pointer_path.is_empty() {
                continue;
            }
            let Some(width) = indexed.element_width else {
                continue;
            };
            if let Some((_, array)) = self.layout.indexed_array_at(u64::from(indexed.offset))
                && array.element_byte_size == u64::from(width.bits() / 8)
                && array.element_byte_size == u64::from(indexed.stride)
            {
                array.indexed_accesses.extend_from_slice(&indexed.accesses);
            }
        }
    }
}

impl Layout {
    fn direct_member_count(&self) -> usize {
        self.fields.len()
            + self.base_classes.len()
            + self.vtable_pointers.len()
            + self.nested_types.len()
            + self.introduced_virtual_methods.len()
    }

    fn clear_accesses(&mut self) {
        self.bitfield_storage.clear();
        for field in &mut self.fields {
            field.observed_accesses.clear();
            if let Some(array) = &mut field.array {
                array.indexed_accesses.clear();
            }
            if let Some(nested) = &mut field.embedded {
                nested.clear_accesses();
            }
        }
    }

    fn corroborate_fixed(
        &mut self,
        start: u64,
        size: u64,
        accesses: &[crate::ir::frame::FieldAccess],
    ) {
        if !self.complete || self.kind == "union" || overlaps_base(&self.base_classes, start, size)
        {
            return;
        }
        if let Some(field) =
            unique_field_index(&self.fields, start, size).map(|index| &mut self.fields[index])
            && field.bitfield.is_none()
        {
            let exact = field.offset == start && field.byte_size == Some(size);
            let relative = start.checked_sub(field.offset);
            let element = field.array.as_ref().is_some_and(|array| {
                size == array.element_byte_size
                    && relative.is_some_and(|offset| {
                        offset.is_multiple_of(size) && offset / size < array.count
                    })
            });
            if exact || element {
                field.observed_accesses.extend_from_slice(accesses);
            } else if let (Some(nested), Some(offset)) = (&mut field.embedded, relative)
                && offset
                    .checked_add(size)
                    .is_some_and(|end| end <= nested.byte_size)
            {
                nested.corroborate_fixed(offset, size, accesses);
            }
        } else if matches_bitfield_storage(&self.fields, start, size) {
            self.bitfield_storage.push(BitfieldStorage {
                offset: start,
                byte_size: size,
                accesses: accesses.to_vec(),
            });
        }
    }

    /// Resolve the declared array start and validate its entire span at each level.
    fn indexed_array_at(&mut self, start: u64) -> Option<(u64, &mut ArrayLayout)> {
        if !self.complete || self.kind == "union" {
            return None;
        }
        let index = unique_field_index(&self.fields, start, 1)?;
        let (before, rest) = self.fields.split_at_mut(index);
        let (field, after) = rest.split_first_mut()?;
        let relative = start.checked_sub(field.offset)?;
        let field_size = field.byte_size?;
        let (size, array) = if relative == 0
            && let Some(array) = &mut field.array
        {
            (field_size, array)
        } else {
            field.embedded.as_mut()?.indexed_array_at(relative)?
        };
        let end = start.checked_add(size)?;
        if relative.checked_add(size)? > field_size
            || end > self.byte_size
            || overlaps_base(&self.base_classes, start, size)
            || before
                .iter()
                .chain(after.iter())
                .any(|other| overlaps_field(other, start, end))
        {
            return None;
        }
        Some((size, array))
    }
}

fn overlaps_base(bases: &[BaseClass], start: u64, size: u64) -> bool {
    let end = start.saturating_add(size);
    bases.iter().any(|base| {
        base.offset < end
            && base
                .object_byte_size
                .is_none_or(|width| base.offset.saturating_add(width) > start)
    })
}

fn unique_field_index(fields: &[Field], start: u64, size: u64) -> Option<usize> {
    if size == 0 {
        return None;
    }
    let end = start.checked_add(size)?;
    let mut matching = fields
        .iter()
        .enumerate()
        .filter(|(_, field)| overlaps_field(field, start, end));
    let (index, _) = matching.next()?;
    matching.next().is_none().then_some(index)
}

fn overlaps_field(field: &Field, start: u64, end: u64) -> bool {
    field.offset < end
        && field
            .byte_size
            .is_some_and(|size| size > 0 && field.offset.saturating_add(size) > start)
}

fn matches_bitfield_storage(fields: &[Field], start: u64, size: u64) -> bool {
    let Some(end) = start.checked_add(size) else {
        return false;
    };
    let mut occupied = [false; 128];
    let mut found = false;
    for field in fields
        .iter()
        .filter(|field| overlaps_field(field, start, end))
    {
        let Some(bits) = field.bitfield else {
            return false;
        };
        if field.offset != start || field.byte_size != Some(size) || bits.bit_size == 0 {
            return false;
        }
        let first = u16::from(bits.bit_offset);
        let stop = first + u16::from(bits.bit_size);
        if u64::from(stop) > size.saturating_mul(8) {
            return false;
        }
        let Some(range) = occupied.get_mut(usize::from(first)..usize::from(stop)) else {
            return false;
        };
        if range.iter().any(|&used| used) {
            return false;
        }
        range.fill(true);
        found = true;
    }
    found
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    CodeView(#[from] crate::pe::codeview::Error),
    #[error("sample has no file-backed RSDS identity")]
    NoIdentity,
    #[error("PDB GUID or linker age differs from the PE CodeView identity")]
    IdentityMismatch,
    #[error("PDB and PE machine types must agree on a supported Windows architecture")]
    Architecture,
    #[error(transparent)]
    Cancelled(#[from] crate::cancellation::Cancelled),
    #[error("PDB is malformed or exceeds its read budget: {0}")]
    Pdb(#[from] pdb::Error),
    #[error("malformed or oversized MSF header")]
    Container,
    #[error("PDB symbol enumeration reached its module or record limit")]
    SymbolLimit,
    #[error("no supported PDB procedure begins at RVA {0:#x}")]
    ProcedureMissing(u32),
    #[error("PDB has conflicting procedures at RVA {0:#x}")]
    ProcedureConflict(u32),
    #[error("PDB procedure range at RVA {0:#x} is outside file-backed executable bytes")]
    ProcedureRange(u32),
    #[error("malformed, oversized, or unsupported PDB type data")]
    Types,
    #[error(transparent)]
    Selection(#[from] crate::analysis::AnalysisError),
}

struct BoundedSource<'a> {
    bytes: &'a [u8],
    remaining: usize,
}

impl fmt::Debug for BoundedSource<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedSource")
            .field("size", &self.bytes.len())
            .finish()
    }
}

struct View(Vec<u8>);

impl fmt::Debug for View {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("View").field(&self.0.len()).finish()
    }
}

impl SourceView<'_> for View {
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl<'a> Source<'a> for BoundedSource<'a> {
    fn view(&mut self, slices: &[SourceSlice]) -> io::Result<Box<dyn SourceView<'a>>> {
        let fail = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "PDB page extent exceeds the input or read budget",
            )
        };
        let slice_bytes = |slice: &SourceSlice| {
            let start = usize::try_from(slice.offset).ok()?;
            self.bytes.get(start..start.checked_add(slice.size)?)
        };
        let len = slices.iter().try_fold(0_usize, |total, slice| {
            total.checked_add(slice_bytes(slice)?.len())
        });
        let len = len
            .filter(|&len| len <= MAX_VIEW_BYTES && len <= self.remaining)
            .ok_or_else(fail)?;
        let mut result = Vec::with_capacity(len);
        for slice in slices {
            result.extend_from_slice(slice_bytes(slice).ok_or_else(fail)?);
        }
        self.remaining -= len;
        Ok(Box::new(View(result)))
    }
}

fn visit_procedures<'a>(
    pdb: &mut PDB<'a, BoundedSource<'a>>,
    dbi: &pdb::DebugInformation<'a>,
    cancel: crate::cancellation::Cancellation<'_>,
    mut visit: impl FnMut(
        usize,
        pdb::SymbolIndex,
        pdb::ProcedureSymbol<'_>,
        bool,
        u32,
    ) -> Result<(), Error>,
) -> Result<(), Error> {
    let map = pdb.address_map()?;
    let mut modules = dbi.modules()?;
    let mut module_count = 0;
    let mut symbol_count = 0_usize;
    while let Some(module) = modules.next()? {
        cancel.check()?;
        module_count += 1;
        if module_count > MAX_MODULES {
            return Err(Error::SymbolLimit);
        }
        let Some(info) = pdb.module_info(&module)? else {
            continue;
        };
        let mut symbols = info.symbols()?;
        while let Some(symbol) = symbols.next()? {
            symbol_count += 1;
            if symbol_count.is_multiple_of(256) {
                cancel.check()?;
            }
            if symbol_count > MAX_SYMBOLS {
                return Err(Error::SymbolLimit);
            }
            let is_id = match symbol.raw_kind() {
                S_LPROC32 | S_GPROC32 => false,
                S_LPROC32_ID | S_GPROC32_ID => true,
                _ => continue,
            };
            if let pdb::SymbolData::Procedure(data) = symbol.parse()?
                && let Some(rva) = data.offset.to_rva(&map)
            {
                visit(module_count - 1, symbol.index(), data, is_id, rva.0)?;
            }
        }
    }
    Ok(())
}

fn procedure_file_offset(pe_bytes: &[u8], pe: &PeInfo, rva: u32, size: u32) -> Option<usize> {
    if size == 0
        || !pe.sections.iter().any(|section| {
            section.executable
                && rva.checked_sub(section.vaddr).is_some_and(|offset| {
                    offset
                        .checked_add(size)
                        .is_some_and(|end| end <= section.raw_size)
                })
        })
    {
        return None;
    }
    mapped_offset(pe_bytes, pe, rva, size as usize)
}

/// Recover extents only for the requested entries, using one identity and
/// symbol pass for all targets. Conflicting records leave the entry unproved.
pub(crate) fn procedure_extents(
    pe_bytes: &[u8],
    pe: &PeInfo,
    pdb_bytes: &[u8],
    targets: &BTreeSet<u32>,
    cancel: crate::cancellation::Cancellation<'_>,
) -> Result<std::collections::BTreeMap<u32, u32>, Error> {
    let (mut pdb, dbi, _) = open_matched(pe_bytes, pe, pdb_bytes)?;
    let mut found = std::collections::BTreeMap::new();
    visit_procedures(&mut pdb, &dbi, cancel, |_, _, data, _, rva| {
        if targets.contains(&rva) {
            let entry = found
                .entry(rva)
                .or_insert_with(|| Some((data.len, data.name.as_bytes().to_vec())));
            if entry
                .as_ref()
                .is_some_and(|(size, name)| *size != data.len || name != data.name.as_bytes())
            {
                *entry = None;
            }
        }
        Ok(())
    })?;
    Ok(found
        .into_iter()
        .filter_map(|(rva, record)| {
            let (size, _) = record?;
            procedure_file_offset(pe_bytes, pe, rva, size).map(|_| (rva, size))
        })
        .collect())
}

pub(crate) fn read(
    pe_bytes: &[u8],
    pe: &PeInfo,
    pdb_bytes: &[u8],
    rva: u32,
    cancel: crate::cancellation::Cancellation<'_>,
) -> Result<Report, Error> {
    cancel.check()?;
    if pe.machine != 0x8664 {
        return Err(Error::Architecture);
    }
    let (mut pdb, dbi, matched) = open_matched(pe_bytes, pe, pdb_bytes)?;
    let mut procedure: Option<Procedure> = None;
    let mut type_index = None;
    let mut ids = BTreeSet::new();
    let mut location = None;
    let mut ambiguous_location = false;
    let mut ambiguous_symbols = false;
    let mut procedure_name: Option<Vec<u8>> = None;
    let mut ambiguous_name = false;
    visit_procedures(
        &mut pdb,
        &dbi,
        cancel,
        |module, symbol, data, is_id, entry| {
            if entry != rva {
                return Ok(());
            }
            let index = data.type_index.0;
            let id_index = (is_id || index & IPI_MARKER != 0).then_some(index & !IPI_MARKER);
            let raw_name = data.name.as_bytes();
            if let Some(prior) = &procedure_name {
                ambiguous_name |= raw_name != prior.as_slice();
            } else {
                procedure_name = Some(raw_name.to_vec());
            }
            let candidate = Procedure {
                name: display_name(data.name.as_bytes()),
                rva,
                byte_size: data.len,
                type_index: index,
                id_index,
            };
            if procedure.as_ref().is_some_and(|prior| {
                prior.name != candidate.name || prior.byte_size != candidate.byte_size
            }) {
                return Err(Error::ProcedureConflict(rva));
            }
            if let Some(id) = id_index {
                ids.insert(id);
                if ids.len() > MAX_PROCEDURE_IDS {
                    return Err(Error::SymbolLimit);
                }
            } else if type_index
                .replace(index)
                .is_some_and(|prior| prior != index)
            {
                return Err(Error::ProcedureConflict(rva));
            }
            let source_location = (module, data.offset, symbol, data.end);
            if let Some((module, offset, symbol, end)) = location {
                ambiguous_location |= (module, offset) != (source_location.0, source_location.1);
                ambiguous_symbols |= (symbol, end) != (source_location.2, source_location.3);
            }
            location = Some(source_location);
            procedure = Some(candidate);
            Ok(())
        },
    )?;
    let mut procedure = procedure.ok_or(Error::ProcedureMissing(rva))?;
    let file_offset = procedure_file_offset(pe_bytes, pe, rva, procedure.byte_size)
        .ok_or(Error::ProcedureRange(rva))?;
    procedure.type_index = resolve_procedure_type(&mut pdb, type_index, ids, rva, cancel)?;
    let stream = pdb.raw_stream(pdb::StreamIndex(2))?.ok_or(Error::Types)?;
    let unambiguous_name = procedure_name.as_deref().filter(|_| !ambiguous_name);
    let types = tpi::read_arguments_cancellable(
        stream.as_slice(),
        procedure.type_index,
        unambiguous_name,
        cancel,
    )?
    .ok_or(Error::Types)?;
    let declaration_matches = if (types.narrow_integer_result.is_some()
        || types.declared_signature.is_some())
        && let Some(name) = unambiguous_name
    {
        match publics::name_agrees_at(&mut pdb, rva, name, cancel) {
            Ok(true) => true,
            Err(Error::Cancelled(error)) => return Err(error.into()),
            Ok(false) | Err(_) => false,
        }
    } else {
        false
    };
    let source_lines = if ambiguous_location {
        Some(SourceLines {
            warning: Some("Several PDB module records claim this procedure's source lines.".into()),
            ..SourceLines::default()
        })
    } else {
        let (module, offset, symbol, end) = location.ok_or(Error::ProcedureMissing(rva))?;
        let descriptor = dbi
            .modules()?
            .nth(module)?
            .ok_or(Error::ProcedureMissing(rva))?;
        let direct_pe_rva = usize::from(offset.section)
            .checked_sub(1)
            .and_then(|index| pe.sections.get(index))
            .and_then(|section| section.vaddr.checked_add(offset.offset));
        match lines::read(
            &mut pdb,
            lines::ProcedureLocation {
                module,
                descriptor: &descriptor,
                offset,
                symbols: (!ambiguous_symbols).then_some(symbol.0..end.0),
            },
            &procedure,
            file_offset,
            direct_pe_rva,
            cancel,
        ) {
            Ok(lines) => lines,
            Err(lines::Error::Cancelled(error)) => return Err(error.into()),
            Err(error) => Some(SourceLines {
                warning: Some(error.to_string()),
                ..SourceLines::default()
            }),
        }
    };
    Ok(Report {
        identity: matched.identity,
        pdb_information_age: matched.information_age,
        pdb_linker_age: matched.linker_age,
        procedure,
        constructor: types.constructor,
        destructor: types.destructor,
        narrow_integer_result: types.narrow_integer_result.filter(|_| declaration_matches),
        declared_signature: types.declared_signature.filter(|_| declaration_matches),
        arguments: types.arguments,
        direct_base_layouts: types.direct_base_layouts,
        virtual_method_abis: types.virtual_method_abis,
        enumerations: types.enumerations,
        omitted_enumerations: types.omitted_enumerations,
        source_lines,
    })
}

fn resolve_procedure_type<'a>(
    pdb: &mut PDB<'a, BoundedSource<'a>>,
    mut type_index: Option<u32>,
    mut needed: BTreeSet<u32>,
    rva: u32,
    cancel: crate::cancellation::Cancellation<'_>,
) -> Result<u32, Error> {
    if needed.is_empty() {
        return type_index.ok_or(Error::Types);
    }
    let info = pdb.id_information()?;
    let mut records = info.iter();
    for _ in 0..MAX_ID_RECORDS {
        cancel.check()?;
        let Some(record) = records.next()? else { break };
        if !needed.remove(&record.index().0) {
            continue;
        }
        if !matches!(record.raw_kind(), LF_FUNC_ID | LF_MFUNC_ID) {
            return Err(Error::Types);
        }
        let index = match record.parse()? {
            IdData::Function(data) => data.function_type.0,
            IdData::MemberFunction(data) => data.function_type.0,
            _ => return Err(Error::Types),
        };
        if type_index
            .replace(index)
            .is_some_and(|prior| prior != index)
        {
            return Err(Error::ProcedureConflict(rva));
        }
        if needed.is_empty() {
            return Ok(index);
        }
    }
    Err(Error::Types)
}

struct Match {
    identity: Rsds,
    information_age: u32,
    linker_age: u32,
}

type MatchedPdb<'a> = (
    pdb::PDB<'a, BoundedSource<'a>>,
    pdb::DebugInformation<'a>,
    Match,
);

fn open_matched<'a>(
    pe_bytes: &[u8],
    pe: &PeInfo,
    pdb_bytes: &'a [u8],
) -> Result<MatchedPdb<'a>, Error> {
    let identity = crate::pe::codeview::read(pe_bytes, pe)?.ok_or(Error::NoIdentity)?;
    let machine = match pe.machine {
        0x014c => pdb::MachineType::X86,
        0x8664 => pdb::MachineType::Amd64,
        _ => return Err(Error::Architecture),
    };
    check_msf_header(pdb_bytes)?;
    let mut pdb = pdb::PDB::open(BoundedSource {
        bytes: pdb_bytes,
        remaining: TOTAL_VIEW_BYTES,
    })?;
    let info = pdb.pdb_information()?;
    let dbi = pdb.debug_information()?;
    let linker_age = dbi.age().unwrap_or(info.age);
    if info.guid.to_string() != identity.guid || linker_age != identity.age || info.age < linker_age
    {
        return Err(Error::IdentityMismatch);
    }
    if dbi.machine_type()? != machine {
        return Err(Error::Architecture);
    }
    Ok((
        pdb,
        dbi,
        Match {
            identity,
            information_age: info.age,
            linker_age,
        },
    ))
}

fn check_msf_header(bytes: &[u8]) -> Result<(), Error> {
    let header = bytes.get(..56).ok_or(Error::Container)?;
    let u32_at = |i| u32::from_le_bytes(header[i..i + 4].try_into().expect("bounded MSF header"));
    let page = u64::from(u32_at(32));
    let pages = u64::from(u32_at(40));
    let directory = u64::from(u32_at(44));
    if !header.starts_with(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0")
        || !(512..=65536).contains(&page)
        || !page.is_power_of_two()
        || pages * page != bytes.len() as u64
        || bytes.len() as u64 > MAX_PDB_BYTES
        || directory > pages * page
        || directory > MAX_VIEW_BYTES as u64
    {
        return Err(Error::Container);
    }
    Ok(())
}

fn display_name(raw: &[u8]) -> String {
    String::from_utf8_lossy(&raw[..raw.len().min(512)])
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}
